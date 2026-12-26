package services

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	"github.com/authsec-ai/authsec/internal/tenancy"
)

// GuardDuty findings (SPEC-authsec-iga-backend §5.2, §6.5 R-GUARDDUTY;
// SecOps C4).
//
// DECISION C4-14: findings are taken PUSHED, on the existing event-stream
// ingest (POST /authsec/ingest/aws/events, the connector's event secret), from
// a separate EventBridge rule matching source aws.guardduty and detail type
// "GuardDuty Finding" (the connect flow adds that rule, track C1). Not pulled
// with GetFindings: the stream is real time, needs no new permission on the
// discovery role, and is idempotent by the same agent_event_seen mark as
// CloudTrail events (the mark is "guardduty:<id>:<updatedAt>", so each
// update of a finding is a new delivery and a redelivery is not).
//
// Each finding is stored typed (agent_guardduty_finding; a later update
// replaces an older one, never the reverse), attached to an identity -- by
// its access key (the newest evidence row naming the key gives the
// principal, then the resolver), else by its principal id (the immutable
// AROA/AIDA id of an inventory identity), else as an unresolved principal
// keyed by the access key or the instance -- and raises (or extends) the
// identity's R-GUARDDUTY alert with the finding's severity (7+ high, 4+
// medium, else low), evidence result "reported". Findings of another account
// than the connector's are refused at the ingest, as CloudTrail events are.

// GuardDutyHeartbeatRef is the source_heartbeat ref of a connector's
// GuardDuty deliveries (source kind "other").
func GuardDutyHeartbeatRef(connectorID uuid.UUID) string {
	return HeartbeatRef(connectorID) + "/guardduty"
}

// GuardDutyFindingRow is one agent_guardduty_finding row as the API lists it.
type GuardDutyFindingRow struct {
	ID                 uuid.UUID  `json:"id" gorm:"column:id"`
	ConnectorID        *uuid.UUID `json:"connector_id" gorm:"column:connector_id"`
	FindingID          string     `json:"finding_id" gorm:"column:finding_id"`
	FindingType        string     `json:"finding_type" gorm:"column:finding_type"`
	Severity           float64    `json:"severity" gorm:"column:severity"`
	SeverityLabel      string     `json:"severity_label" gorm:"column:severity_label"`
	Title              string     `json:"title" gorm:"column:title"`
	AccountID          string     `json:"account_id" gorm:"column:account_id"`
	Region             string     `json:"region" gorm:"column:region"`
	ResourceType       string     `json:"resource_type" gorm:"column:resource_type"`
	AccessKeyID        string     `json:"access_key_id" gorm:"column:access_key_id"`
	PrincipalID        string     `json:"principal_id" gorm:"column:principal_id"`
	UserName           string     `json:"user_name" gorm:"column:user_name"`
	UserType           string     `json:"user_type" gorm:"column:user_type"`
	InstanceID         string     `json:"instance_id" gorm:"column:instance_id"`
	InstanceProfileARN string     `json:"instance_profile_arn" gorm:"column:instance_profile_arn"`
	API                string     `json:"api" gorm:"column:api"`
	APIService         string     `json:"api_service" gorm:"column:api_service"`
	RemoteIP           string     `json:"remote_ip" gorm:"column:remote_ip"`
	RemoteOrg          string     `json:"remote_org" gorm:"column:remote_org"`
	FindingCount       int        `json:"count" gorm:"column:finding_count"`
	Archived           bool       `json:"archived" gorm:"column:archived"`
	AWSUpdatedAt       time.Time  `json:"updated_at" gorm:"column:aws_updated_at"`
	IdentityID         *uuid.UUID `json:"identity_id" gorm:"column:identity_id"`
	AlertID            *uuid.UUID `json:"alert_id" gorm:"column:alert_id"`
	ReceivedAt         time.Time  `json:"received_at" gorm:"column:received_at"`
	// Sample: a GuardDuty sample finding (migration 456), shown with Label
	// "TEST"; it raised no alert. Label is null for a real finding.
	Sample bool    `json:"sample" gorm:"column:sample"`
	Label  *string `json:"label" gorm:"-"`
}

// GuardDutyTestLabel labels a GuardDuty sample finding.
const GuardDutyTestLabel = "TEST"

// labelGuardDutyRows sets Label on sample rows.
func labelGuardDutyRows(rows []GuardDutyFindingRow) {
	for i := range rows {
		if rows[i].Sample {
			l := GuardDutyTestLabel
			rows[i].Label = &l
		}
	}
}

var (
	gdSampleMu sync.Mutex
	gdSampleOK bool
	gdSampleAt time.Time
)

// guardDutySampleColumn reports whether agent_guardduty_finding has the
// sample column (migration 456). Cached once true, re-checked at most once
// a minute until then.
func guardDutySampleColumn(db *gorm.DB) bool {
	gdSampleMu.Lock()
	defer gdSampleMu.Unlock()
	if gdSampleOK || (!gdSampleAt.IsZero() && time.Since(gdSampleAt) < time.Minute) {
		return gdSampleOK
	}
	gdSampleAt = time.Now()
	var n int64
	// TENANT-EXEMPT: Postgres catalog (information_schema), a schema precondition check.
	if err := db.Raw(`SELECT count(*) FROM information_schema.columns
	                   WHERE table_schema = 'public' AND table_name = 'agent_guardduty_finding' AND column_name = 'sample'`).
		Scan(&n).Error; err != nil {
		return false
	}
	gdSampleOK = n > 0
	return gdSampleOK
}

// guardDutyColumnsOf is guardDutyColumns plus sample when 456 is applied.
func guardDutyColumnsOf(db *gorm.DB) string {
	if guardDutySampleColumn(db) {
		return guardDutyColumns + `, sample`
	}
	return guardDutyColumns
}

const guardDutyColumns = `id, connector_id, finding_id, finding_type, severity, severity_label, title, account_id, region,
	resource_type, access_key_id, principal_id, user_name, user_type, instance_id, instance_profile_arn, api, api_service,
	remote_ip, remote_org, finding_count, archived, aws_updated_at, identity_id, alert_id, received_at`

// guardDutySubject attaches a finding to a subject (see the file comment).
func guardDutySubject(ctx context.Context, db *gorm.DB, ws, connectorID uuid.UUID, f agentruntime.GuardDutyFinding) (agentruntime.Subject, agentruntime.Event, error) {
	e := agentruntime.Event{Provider: agentruntime.ProviderAWS, EventID: f.SeenID(), EventTime: f.UpdatedAt,
		EventSource: "guardduty.amazonaws.com", EventName: f.Type, EventType: "GuardDutyFinding",
		AccountID: f.AccountID, Region: f.Region, SourceIP: f.RemoteIP, AccessKeyID: f.AccessKeyID, PrincipalType: f.UserType,
		PrincipalID: f.PrincipalID}
	var a agentruntime.Attribution
	if err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		if f.AccessKeyID != "" {
			var rows []struct {
				Principal, PrincipalKind, SessionIssuer string
			}
			if err := tx.Raw(`SELECT principal, principal_kind, session_issuer FROM agent_evidence_event
			                   WHERE workspace_id = ? AND access_key_id = ? ORDER BY event_time DESC LIMIT 1`, ws, f.AccessKeyID).
				Scan(&rows).Error; err != nil {
				return err
			}
			if len(rows) == 1 && rows[0].Principal != "" {
				a.ARN = rows[0].Principal
				a.How = agentruntime.AttributionPrincipalARN
				if rows[0].SessionIssuer != "" {
					a.How = agentruntime.AttributionSessionIssuer
				}
				return nil
			}
		}
		if uid, _, _ := strings.Cut(f.PrincipalID, ":"); uid != "" {
			var rows []struct{ NativeID string }
			if err := tx.Raw(`SELECT native_id FROM cloud_identity WHERE workspace_id = ? AND connector_id = ?
			                   AND attrs->>'unique_id' = ? ORDER BY id LIMIT 1`, ws, connectorID, uid).Scan(&rows).Error; err != nil {
				return err
			}
			if len(rows) == 1 {
				a = agentruntime.Attribution{How: agentruntime.AttributionPrincipalARN, ARN: rows[0].NativeID, UniqueID: uid}
				if strings.HasPrefix(uid, "AROA") {
					a.How = agentruntime.AttributionSessionIssuer
				}
			}
		}
		return nil
	}); err != nil {
		return agentruntime.Subject{}, e, err
	}
	if a.ARN != "" {
		if a.How == agentruntime.AttributionSessionIssuer {
			e.SessionIssuerARN, e.SessionIssuerPrincipalID = a.ARN, a.UniqueID
		} else {
			e.PrincipalARN = a.ARN
		}
		if r := agentruntime.Resolver(); r != nil {
			subj, err := r.Resolve(ctx, ws, connectorID, a)
			if err != nil {
				return agentruntime.Subject{}, e, err
			}
			if subj.IdentityID != uuid.Nil {
				if subj.ConnectorID == uuid.Nil {
					subj.ConnectorID = connectorID
				}
				return subj, e, nil
			}
		}
		return unresolvedSubject(ws, connectorID, "arn:"+a.ARN, a.ARN), e, nil
	}
	switch {
	case f.AccessKeyID != "":
		return unresolvedSubject(ws, connectorID, "key:"+f.AccessKeyID, "access key "+f.AccessKeyID), e, nil
	case f.InstanceID != "":
		return unresolvedSubject(ws, connectorID, "instance:"+f.InstanceID, "instance "+f.InstanceID), e, nil
	}
	return unresolvedSubject(ws, connectorID, "guardduty:"+f.AccountID+":"+f.ResourceTyp, "GuardDuty resource "+f.ResourceTyp+" in account "+f.AccountID), e, nil
}

// guardDutyDetail is the alert's finding detail.
func guardDutyDetail(f agentruntime.GuardDutyFinding) string {
	d := fmt.Sprintf("GuardDuty reported %s (severity %.1f)", f.Type, f.Severity)
	if f.Title != "" {
		d += ": " + f.Title
	}
	if f.API != "" {
		d += "; API " + strings.TrimSuffix(f.APIService, ".amazonaws.com") + ":" + f.API
	}
	if f.RemoteIP != "" {
		d += " from " + f.RemoteIP
		if f.RemoteOrgAS != "" {
			d += " (" + f.RemoteOrgAS + ")"
		}
	}
	return truncate(d, 300)
}

// ProcessGuardDutyFindings stores one connector's findings and raises their
// R-GUARDDUTY alerts. Without migrations 271-272 it does nothing.
func ProcessGuardDutyFindings(ctx context.Context, db *gorm.DB, ws, connectorID uuid.UUID, findings []agentruntime.GuardDutyFinding, now time.Time) error {
	if db == nil || ws == uuid.Nil || len(findings) == 0 {
		return nil
	}
	// TENANT-EXEMPT: the alert schema check reads the Postgres catalog only.
	if ok, reason := AgentAlertsStatus(db); !ok {
		agentAlertsGate.logWait("guardduty findings", reason)
		return nil
	}
	now = now.UTC()
	var settings AgentAlertSettings
	if err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		var err error
		settings, err = readAgentAlertSettings(tx, ws)
		return err
	}); err != nil {
		return err
	}
	window := time.Duration(settings.DedupeWindowMinutes) * time.Minute
	sampleCol := guardDutySampleColumn(db)
	var conn *uuid.UUID
	if connectorID != uuid.Nil {
		conn = &connectorID
	}
	var first error
	var newest time.Time
	for _, f := range findings {
		if f.Sample && !sampleCol {
			// Without 456 a sample could only be stored as a real finding:
			// it is dropped (never alerted on).
			log.Printf("[guardduty] workspace=%s connector=%s sample finding dropped: migration 456 not applied", ws, connectorID)
			continue
		}
		subj, e, err := guardDutySubject(ctx, db, ws, connectorID, f)
		if err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		if f.UpdatedAt.After(newest) {
			newest = f.UpdatedAt
		}
		// Shadow tracking decision (agent_tracking_decisions.go): set only
		// when this update is stored, written after the commit.
		var trk *trackingBatch
		recoverable := trackingRecoverable(db) // TENANT-EXEMPT: catalog-only schema checks
		err = tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
			trk = nil
			if err := tx.Exec(`SELECT pg_advisory_xact_lock(hashtext(?))`, "agent_alert:"+ws.String()+":"+subj.IdentityID.String()).Error; err != nil {
				return err
			}
			var cur []struct {
				ID           uuid.UUID
				AWSUpdatedAt time.Time
			}
			if err := tx.Raw(`SELECT id, aws_updated_at FROM agent_guardduty_finding WHERE workspace_id = ? AND finding_id = ? FOR UPDATE`,
				ws, f.ID).Scan(&cur).Error; err != nil {
				return err
			}
			if len(cur) == 1 && !f.UpdatedAt.After(cur[0].AWSUpdatedAt) {
				return nil // this update, or a newer one, is already stored
			}
			var rowIDs []uuid.UUID
			sampleIns, sampleVal, sampleUpd := "", "", ""
			if sampleCol {
				sampleIns, sampleVal, sampleUpd = ", sample", ", "+strconv.FormatBool(f.Sample), ", sample = EXCLUDED.sample"
			}
			if err := tx.Raw(`INSERT INTO agent_guardduty_finding (workspace_id, connector_id, finding_id, finding_arn, finding_type,
			        severity, severity_label, title, account_id, region, resource_type, access_key_id, principal_id, user_name,
			        user_type, instance_id, instance_profile_arn, api, api_service, remote_ip, remote_org, finding_count, archived,
			        aws_created_at, aws_updated_at, first_seen, last_seen, identity_id, received_at`+sampleIns+`)
			    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?`+sampleVal+`)
			    ON CONFLICT (workspace_id, finding_id) DO UPDATE SET finding_type = EXCLUDED.finding_type,
			        severity = EXCLUDED.severity, severity_label = EXCLUDED.severity_label, title = EXCLUDED.title,
			        access_key_id = EXCLUDED.access_key_id, principal_id = EXCLUDED.principal_id, user_name = EXCLUDED.user_name,
			        user_type = EXCLUDED.user_type, instance_id = EXCLUDED.instance_id,
			        instance_profile_arn = EXCLUDED.instance_profile_arn, api = EXCLUDED.api, api_service = EXCLUDED.api_service,
			        remote_ip = EXCLUDED.remote_ip, remote_org = EXCLUDED.remote_org, finding_count = EXCLUDED.finding_count,
			        archived = EXCLUDED.archived, aws_updated_at = EXCLUDED.aws_updated_at, last_seen = EXCLUDED.last_seen,
			        identity_id = EXCLUDED.identity_id, received_at = EXCLUDED.received_at`+sampleUpd+`
			    RETURNING id`,
				ws, conn, f.ID, f.ARN, f.Type, f.Severity, f.SeverityLabel(), f.Title, truncate(f.AccountID, 32), truncate(f.Region, 64),
				f.ResourceTyp, f.AccessKeyID, f.PrincipalID, f.UserName, f.UserType, f.InstanceID, f.InstanceProfileARN, f.API,
				f.APIService, f.RemoteIP, f.RemoteOrgAS, max(f.Count, 1), f.Archived, nilIfZeroTime(f.CreatedAt), f.UpdatedAt,
				f.FirstSeen, f.LastSeen, subj.IdentityID, now).Scan(&rowIDs).Error; err != nil {
				return err
			}
			if len(rowIDs) != 1 {
				return fmt.Errorf("guardduty finding upsert returned %d rows", len(rowIDs))
			}
			rowID := rowIDs[0]
			trk = trackingGuardDuty(subj, e, f, rowID, settings)
			trk.recoverable = recoverable
			if err := touchSourceHeartbeat(tx, ws, agentruntime.Delivery{Kind: agentruntime.DeliveryOther,
				Ref: GuardDutyHeartbeatRef(connectorID)}, conn, &f.UpdatedAt, now); err != nil {
				return err
			}
			// A GuardDuty sample (P3 health, §H.6) is delivery evidence only:
			// stored and labelled TEST, never an alert, so never a case, a
			// Slack or SIEM delivery, a containment or a remediation.
			if f.Sample || f.Archived || !settings.DetectConfig().Enabled(detect.RGuardDuty) {
				prepareTracking(ws, nil, trk)
				enqueueTrackingWork(tx, ws, connectorID, trk, now)
				return nil
			}
			fd := detect.Finding{Detection: detect.RGuardDuty, Severity: f.SeverityLabel(), Detail: guardDutyDetail(f)}
			fd = settings.applySeverity([]detect.Finding{fd})[0]
			cov, err := ruleCoverageTx(tx, ws, now)
			if err != nil {
				return err
			}
			c := cov[detect.RGuardDuty]
			// A finding is evidence that GuardDuty delivers: the rule is
			// available now, whatever the cached state said.
			c.State, c.Reason = detect.CoverageAvailable, ""
			// A suppression in force (identity or scope) covers the finding
			// as it covers any other rule's (L2); its hits are counted.
			sups, err := loadAgentSuppressions(tx, ws, now)
			if err != nil {
				return err
			}
			hit := agentAlertHit{f: fd, e: e, sup: sups.match(subj.IdentityID, detect.RGuardDuty, e)}
			if hit.sup != nil {
				if err := countAgentSuppressionHits(tx, ws, *hit.sup, 1, e.EventTime.UTC()); err != nil {
					return err
				}
			}
			alertID, err := upsertAgentAlert(tx, ws, subj, settings, hit, window, now, nil,
				agentAlertCoverage{State: c.State, Reason: c.Reason})
			if err != nil {
				return err
			}
			trk.suppressed(e.EventID, detect.RGuardDuty, hit.sup)
			trk.alerted(e.EventID, detect.RGuardDuty, alertID)
			if err := tx.Exec(`UPDATE agent_guardduty_finding SET alert_id = ? WHERE workspace_id = ? AND id = ?`, alertID, ws, rowID).Error; err != nil {
				return err
			}
			prepareTracking(ws, nil, trk)
			enqueueTrackingWork(tx, ws, connectorID, trk, now)
			return nil
		})
		if err != nil && first == nil {
			first = fmt.Errorf("guardduty finding %s: %w", f.ID, err)
		}
		if err == nil && trk != nil {
			writeTrackingDecisions(ctx, db, ws, connectorID, nil, trk, now)
		}
	}
	return first
}

func nilIfZeroTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// ListGuardDutyFindings is GET /agent-runtime/guardduty-findings: newest
// update first, limit 1..200 (default 50), optionally one access key.
func ListGuardDutyFindings(ctx context.Context, db *gorm.DB, ws uuid.UUID, accessKeyID string, limit int) ([]GuardDutyFindingRow, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	if len(accessKeyID) > 128 {
		return nil, GovBadParam("access_key_id", "access_key_id is too long.")
	}
	// DECISION PV-3: a removed integration's GuardDuty findings are not
	// current (the purge deletes them).
	q := `SELECT ` + guardDutyColumnsOf(db) + ` FROM agent_guardduty_finding WHERE workspace_id = ? AND ` +
		notRemovedConnectorSQL("agent_guardduty_finding", "connector_id")
	args := []any{ws}
	if accessKeyID != "" {
		q += ` AND access_key_id = ?`
		args = append(args, accessKeyID)
	}
	q += ` ORDER BY aws_updated_at DESC, id DESC LIMIT ?`
	args = append(args, limit)
	var rows []GuardDutyFindingRow
	if err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		return tx.Raw(q, args...).Scan(&rows).Error
	}); err != nil {
		return nil, err
	}
	if rows == nil {
		rows = []GuardDutyFindingRow{}
	}
	labelGuardDutyRows(rows)
	return rows, nil
}

// NewGuardDutyFindingSink is the GuardDuty consumer the stream ingest hands
// new findings to (C1's SetGuardDutyFindingSink): each finding is stored and
// raised as an R-GUARDDUTY alert by ProcessGuardDutyFindings, which is
// idempotent by (finding id, updatedAt). cmd/main.go installs it once.
func NewGuardDutyFindingSink(db *gorm.DB) GuardDutyFindingSink {
	return func(ctx context.Context, ws, connectorID uuid.UUID, findings []GuardDutyFinding) error {
		typed := make([]agentruntime.GuardDutyFinding, 0, len(findings))
		for _, f := range findings {
			typed = append(typed, f.Finding)
		}
		return ProcessGuardDutyFindings(ctx, db, ws, connectorID, typed, time.Now())
	}
}
