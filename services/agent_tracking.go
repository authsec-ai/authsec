package services

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/tenancy"
)

// AWS action tracking, read side (tracking/1; Ritam-IGA-Tracking-and-Alerts
// §1). GET /agent-runtime/tracking/events lists stored evidence -- every
// event, whether or not a rule fired -- with what an analyst needs to judge
// it: the action and its outcome, the target and where it came from, the
// target's sensitivity as classified at the event's time, the alerts that
// already cite the event, and a SHADOW candidate decision.
//
// Read only. The candidate is computed at read time from the stored record
// and the classification; it opens, changes and sends nothing, and the
// alert pipeline does not read it. Policy tracking/1 maps only the named
// scenarios (S01-S03; S10 is the evidence store's one row per event);
// every other combination is "unmapped", for Aditya to decide.
//
// Every statement runs under row-level security for the caller's workspace
// (tenancy.InWorkspaceRead); the workspace comes from the token.

// TrackingPolicyVersion is the candidate policy's version. tracking/2
// (Aditya's decisions of 2026-12-21, agent_tracking_policy2.go): S07 by
// effective privilege change, history with retrospective severity, scoring
// as metadata, mapping states, S04 only on a strong run link. A decision of
// an earlier version is kept as it was written and still read. tracking/3
// (round 2, agent_tracking_policy3.go): the privilege change's severity
// table with its effect and approval checks, the own-setup comparison, and
// stack deletion while connected as unexpected loss.
//
// tracking/4 (2026-12-22, agent_tracking_privilege.go): effective privilege
// states (configured, potentially_effective, confirmed_effective,
// restricted_by_known_controls, unknown) from the restrictions AuthSec can
// check (permissions boundary, SCP, explicit deny, conditions).
const TrackingPolicyVersion = "tracking/4"

// Candidate dispositions (tracking/1). Only timeline and queue are mapped
// in this version; urgent and immediate are reserved for S04, S07 and S12.
const (
	TrackingTimeline = "timeline"
	TrackingQueue    = "queue"
	TrackingUnmapped = "unmapped"
)

// TrackingTarget is the event's target and its provenance.
type TrackingTarget struct {
	Ref           *string `json:"ref"`
	Basis         string  `json:"basis"` // resources, request_field, validated_error_resource, unknown, not_tracked, not_recorded
	UnknownReason string  `json:"unknown_reason,omitempty"`
}

// TrackingSensitivity is the target's classification as it applies at the
// event's time (Q10 temporal classification): a classification counts at
// the event's time only when evidence shows it was in force then.
//
// Value and CrownJewel are the classification AT THE EVENT'S TIME: the
// classification when ValidAtEvent is "true", else "unknown" and false, so
// no later classification leaks into a past event (replay, training data).
// Current is the classification today, shown apart.
type TrackingSensitivity struct {
	Value      string `json:"value"` // high, med, low, unknown
	CrownJewel bool   `json:"crown_jewel"`
	// Basis is the classification's source: customer_classification,
	// aws_tag, provider_metadata, heuristic_service, unknown,
	// not_inventoried, no_target.
	Basis string `json:"basis"`
	// EffectiveAt is a person's classification time (classified_at).
	EffectiveAt *time.Time `json:"effective_at"`
	// ObservedAt is when AuthSec first saw the current classification: a
	// person's classified_at, else cloud_resource.classification_observed_at
	// (migration 495); null when unknown.
	ObservedAt *time.Time `json:"observed_at"`
	// ValidAtEvent is "true" when the classification was observed at or
	// before the event, else "unknown" -- never "false": a classification
	// observed later says nothing about the event's time.
	ValidAtEvent string `json:"valid_at_event"`
	// ValidAtEventTime is ValidAtEvent as a bool: true, or null (unknown).
	ValidAtEventTime *bool `json:"valid_at_event_time"`
	// UnknownReason says why ValidAtEvent is unknown: observed_after_event,
	// observation_time_unknown, not_a_classification, not_inventoried,
	// no_target.
	UnknownReason string `json:"unknown_reason,omitempty"`
	// Verified: sensitive (crown jewel or high) and valid at the event's time.
	Verified bool `json:"verified"`
	// Current is the classification today; null when the target is not
	// inventoried.
	Current *TrackingClassification `json:"current"`
}

// TrackingClassification is a target's classification as stored today.
type TrackingClassification struct {
	Value        string     `json:"value"`
	CrownJewel   bool       `json:"crown_jewel"`
	Source       string     `json:"source"`
	ObservedAt   *time.Time `json:"observed_at"`
	ClassifiedAt *time.Time `json:"classified_at,omitempty"`
}

// Temporal classification values (Q10).
const (
	TrackingValidTrue    = "true"
	TrackingValidUnknown = "unknown"
)

// TrackingScope is the agent-scope result; tracking/1 has no scope source.
type TrackingScope struct {
	Value string `json:"value"` // unknown
	Basis string `json:"basis"`
}

// TrackingObservedAlert is an existing alert that cites the event.
type TrackingObservedAlert struct {
	ID        uuid.UUID `json:"id" gorm:"column:id"`
	Detection string    `json:"detection" gorm:"column:detection"`
	Severity  string    `json:"severity" gorm:"column:severity"`
	State     string    `json:"state" gorm:"column:state"`
	EventID   string    `json:"-" gorm:"column:event_id"`
}

// TrackingCandidate is the shadow decision.
type TrackingCandidate struct {
	Mode          string   `json:"mode"`       // shadow
	Evaluation    string   `json:"evaluation"` // read_time
	PolicyVersion string   `json:"policy_version"`
	Disposition   string   `json:"disposition"`
	Severity      *string  `json:"severity"`
	Reasons       []string `json:"reasons"`
	EvidenceRefs  []string `json:"evidence_refs"`
	// Persisted decisions only (evaluation "persisted", migration 475): the
	// revision shown (1 first), when it was decided, its three separate
	// levels (none, low, medium, high, unknown), and the history and TEST
	// marks.
	Revision        *int       `json:"revision,omitempty"`
	DecidedAt       *time.Time `json:"decided_at,omitempty"`
	Impact          string     `json:"impact,omitempty"`
	Suspicion       string     `json:"suspicion,omitempty"`
	EvidenceQuality string     `json:"evidence_quality,omitempty"`
	Historical      *bool      `json:"historical,omitempty"`
	Test            *bool      `json:"test,omitempty"`

	// tracking/2 metadata (agent_tracking_policy2.go). Scoring is on every
	// candidate: the deterministic engine decides, a model is metadata
	// (Q3). Mapping says how many of the event's findings have a defined
	// interpretation (Q5). Retrospective is what a historical event would
	// have been (Q2; never notified). Privilege is the effective privilege
	// change an IAM write made or attempted (Q1).
	Scoring       TrackingScoring        `json:"scoring"`
	Mapping       *TrackingMapping       `json:"mapping"`
	Retrospective *TrackingRetrospective `json:"retrospective,omitempty"`
	Privilege     *TrackingPrivilege     `json:"privilege,omitempty"`
}

// TrackingItem is one row of GET /agent-runtime/tracking/events.
type TrackingItem struct {
	EventRef      uuid.UUID  `json:"event_ref"`
	EventID       string     `json:"event_id"`
	Provider      string     `json:"provider"`
	ConnectorID   *uuid.UUID `json:"connector_id"`
	AccountID     string     `json:"account_id"`
	Region        string     `json:"region"`
	Source        string     `json:"source"`
	DeliveryPaths []string   `json:"delivery_paths"`
	EventTime     time.Time  `json:"event_time"`
	FirstReceived time.Time  `json:"first_received_at"`
	Action        string     `json:"action"`
	Outcome       string     `json:"outcome"`
	ErrorCode     string     `json:"error_code,omitempty"`
	// DeniedBy is "aws" for a refusal CloudTrail records: AWS's own
	// authorization refused it; no AuthSec intervention is implied.
	DeniedBy  *string `json:"denied_by"`
	Principal struct {
		Kind          string `json:"kind"`
		Ref           string `json:"ref"`
		SessionIssuer string `json:"session_issuer,omitempty"`
		SessionName   string `json:"session_name,omitempty"`
		// InvokedBy is the AWS service that made the call
		// (userIdentity.invokedBy, "lambda.amazonaws.com"). A service that
		// calls as itself has no Ref: this is who it was.
		InvokedBy string `json:"invoked_by,omitempty"`
		// AccountID is the caller's account (userIdentity.accountId), which
		// can differ from the item's. A caller in another account has no Ref:
		// this is what AWS says of it ("anonymous" when it wasn't signed in).
		AccountID string `json:"account_id,omitempty"`
		// ActorKind is who that was, normalized (agentruntime.ActorKindOf):
		// Kind alone cannot tell an anonymous caller from another account's.
		ActorKind string `json:"actor_kind"`
	} `json:"principal"`
	Target TrackingTarget `json:"target"`
	// Facts are the names the request carried, redacted as the evidence
	// record keeps them ("log_group", "bucket", "role_arn"). They are what
	// the caller wrote, not a resolved resource: Target, sensitivity and the
	// candidate never read them.
	Facts map[string]string `json:"facts,omitempty"`
	// Resources are the ARNs AWS listed on the call, redacted the same way:
	// a kms:Decrypt names its key only here. Read by nothing else, as Facts.
	Resources     []string                `json:"resources,omitempty"`
	Sensitivity   TrackingSensitivity     `json:"sensitivity"`
	Scope         TrackingScope           `json:"scope"`
	RunRef        *string                 `json:"run_ref"`
	LinkStrength  string                  `json:"link_strength"`
	Observed      []TrackingObservedAlert `json:"observed_alerts"`
	ObservedState string                  `json:"observed_state"` // read, unavailable
	Candidate     TrackingCandidate       `json:"candidate"`
	// Decision says whether the candidate is a stored decision and, if not,
	// why there is none: a read-time candidate alone looks like one.
	Decision TrackingDecisionState `json:"decision_state"`
	// LiveDecision is what the live pipeline decided when the persisted
	// candidate was recorded (detections, severities, suppressed or quiet,
	// alert ids); absent for a read-time candidate.
	LiveDecision json.RawMessage `json:"observed,omitempty"`
	// Missing names the fields this item could not establish, and why.
	Missing map[string]string `json:"missing"`

	// OwnActivity is what the call was proven to be when it is AuthSec's own
	// (OwnCall*, agent_own_activity.go); absent for anyone else's and for one
	// AuthSec can't tell.
	OwnActivity string `json:"own_activity,omitempty"`

	// RunLink is how run_ref was established (agent_tracking_link.go);
	// null when nothing AuthSec issued names the call.
	RunLink *TrackingRunLink `json:"run_link"`

	// Marks (round 2 Q6): actual_alert (an alert cites the event) and/or
	// retrospective_recommendation (a historical decision that would have
	// alerted; never notified).
	Marks []string `json:"marks"`
}

// TrackingFilter is GET /agent-runtime/tracking/events' filter: the
// evidence filter, and Queue (only candidates in the queue).
type TrackingFilter struct {
	AgentEvidenceFilter
	Queue bool
	// Undecided: only events that should have a decision and have none.
	Undecided bool
	// Resource: only calls whose record names this S3 bucket or object, by ARN
	// (trackingResourceSQL).
	Resource string
	// Alert: only the calls this alert's rule matched: those it cites, and
	// those a stored decision links to it, which are more once the alert has
	// reached its citation limit.
	Alert *uuid.UUID
	// WouldHaveAlerted: only historical events whose persisted decision
	// would have alerted (queue, urgent or immediate) had they been live
	// (Q2). Never notified.
	WouldHaveAlerted bool
	// HasExistingFinding: only events an alert cites (an actual finding,
	// historical or not); View "combined": either (round 2 Q6).
	HasExistingFinding bool
	View               string
	// ExcludeSelf leaves out AuthSec's routine calls (selfTrafficIndex.routine,
	// AS-422). One an alert cites is always listed.
	ExcludeSelf bool
}

type trackingRow struct {
	AgentEvidenceEvent
	DeliveryPaths pq.StringArray `gorm:"column:delivery_paths;type:text[]"`
}

type trackingClass struct {
	NativeID          string     `gorm:"column:native_id"`
	Sensitivity       string     `gorm:"column:sensitivity"`
	SensitivitySource string     `gorm:"column:sensitivity_source"`
	CrownJewel        bool       `gorm:"column:crown_jewel"`
	ClassifiedAt      *time.Time `gorm:"column:classified_at"`
	// ObservedAt is classification_observed_at (495); null before 495.
	ObservedAt *time.Time `gorm:"column:classification_observed_at"`
}

// trackingClassesOf reads the current inventory's classification of refs
// (native ids) in tx. A removed integration's resources classify nothing.
// classification_observed_at is read through to_jsonb so the read works on a
// database without migration 495 (null: unknown).
func trackingClassesOf(tx *gorm.DB, ws uuid.UUID, refs []string) (map[string]trackingClass, error) {
	classes := map[string]trackingClass{}
	if len(refs) == 0 {
		return classes, nil
	}
	var cs []trackingClass
	if err := tx.Raw(`SELECT native_id, sensitivity, sensitivity_source, crown_jewel, classified_at,
	                         (to_jsonb(r) ->> 'classification_observed_at')::timestamptz AS classification_observed_at
	                    FROM cloud_resource r
	                   WHERE r.workspace_id = ? AND r.native_id = ANY(?) AND `+
		notRemovedConnectorSQL("r", "connector_id"), ws, pq.Array(refs)).Scan(&cs).Error; err != nil {
		return nil, err
	}
	for _, c := range cs {
		classes[c.NativeID] = c
	}
	return classes, nil
}

// Tracking lists tracked events, newest first, keyset-paginated like the
// evidence list. With f.Queue only denied events with a target are read,
// and only those whose candidate is queued are returned; with f.ExcludeSelf
// AuthSec's routine calls are left out. Either way a page may hold fewer than
// limit items while next_cursor continues the scan.
func (s *AgentEvidenceService) Tracking(ctx context.Context, ws uuid.UUID, f TrackingFilter, cursor string, limit int) ([]TrackingItem, string, error) {
	if f.Source != "" && !validEvidenceSource(f.Source) {
		return nil, "", GovBadParam("source", "source must be one of aws_stream, cloudtrail_poll, trail_backfill, azure_diag, gcp_pubsub, k8s_audit, gateway, other.")
	}
	if len(f.Principal) > 2048 {
		return nil, "", GovBadParam("principal", "principal is too long.")
	}
	if f.From != nil && f.To != nil && f.To.Before(*f.From) {
		return nil, "", GovBadParam("to", "to must not be before from.")
	}
	if err := f.validate(); err != nil {
		return nil, "", err
	}
	if limit <= 0 {
		limit = agentEvidenceDefaultListLimit
	}
	if limit > agentEvidenceMaxListLimit {
		limit = agentEvidenceMaxListLimit
	}
	// TENANT-EXEMPT: the 470 schema check reads the Postgres catalog only.
	paths, _ := agentEvidencePathsGate.status(s.db)
	// TENANT-EXEMPT: the alert schema check reads the Postgres catalog only.
	alerts, _ := agentAlertsGate.status(s.db)
	if f.ExcludeSelf {
		// Without the alerts there is no telling which calls one cites.
		// TENANT-EXEMPT: the alert schema check reads the Postgres catalog only.
		if err := RequireAgentAlerts(s.db); err != nil {
			return nil, "", err
		}
		alerts = true
	}
	cols := agentEvidenceColumns
	if paths {
		cols += `, delivery_paths`
	}
	q := `SELECT ` + cols + ` FROM agent_evidence_event WHERE workspace_id = ? AND ` +
		notPurgedConnectorSQL("agent_evidence_event", "connector_id")
	args := []any{ws}
	if f.Principal != "" {
		q += ` AND (principal = ? OR principal_detail = ?)`
		args = append(args, f.Principal, f.Principal)
	}
	if f.Source != "" {
		q += ` AND source = ?`
		args = append(args, f.Source)
	}
	if f.Queue {
		f.Outcome = "denied"
		q += ` AND coalesce(body->>'target', '') <> ''`
	}
	if err := TrackingView(f.View, f.WouldHaveAlerted, f.HasExistingFinding); err != nil {
		return nil, "", err
	}
	if f.WouldHaveAlerted || f.HasExistingFinding || f.View != "" {
		// TENANT-EXEMPT: the 475 schema check reads the Postgres catalog only.
		dec, _ := agentTrackingDecisionGate.status(s.db)
		hist, ok := trackingHistoryFilterSQL("agent_evidence_event", f.WouldHaveAlerted, f.HasExistingFinding, f.View, dec, alerts)
		if !ok {
			return nil, "", trackingFilterUnavailable()
		}
		q += hist
	}
	g := trackingGatesOf(s.db) // TENANT-EXEMPT: catalog-only schema checks
	if f.Undecided {
		if err := requireTrackingDecisions(s.db); err != nil { // TENANT-EXEMPT: catalog-only schema check
			return nil, "", err
		}
		q += ` AND id IN (SELECT e.id FROM agent_evidence_event e WHERE e.workspace_id = ? AND ` + trackingUndecidedSQL + `)`
		args = append(args, ws)
	}
	if f.Resource != "" {
		if agentruntime.RedactFree(f.Resource) != f.Resource {
			return nil, "", GovBadParam("resource", "This object's name is stored redacted, so its calls can't be picked out. Use the bucket's ARN.")
		}
		on, vals, ok := trackingResourceSQL(f.Resource)
		if !ok {
			return nil, "", GovBadParam("resource", "resource must be the ARN of an S3 bucket or object.")
		}
		q += ` AND ` + on
		args = append(args, vals...)
	}
	if f.Alert != nil {
		// TENANT-EXEMPT: the alert schema check reads the Postgres catalog only.
		if err := RequireAgentAlerts(s.db); err != nil {
			return nil, "", err
		}
		on, vals := trackingAlertSQL(ws, *f.Alert, g.decisions)
		q += ` AND ` + on
		args = append(args, vals...)
	}
	q, args = f.where(q, args)
	if f.From != nil {
		q += ` AND event_time >= ?`
		args = append(args, f.From.UTC())
	}
	if f.To != nil {
		q += ` AND event_time < ?`
		args = append(args, f.To.UTC())
	}
	if cursor != "" {
		t, id, err := decodeAgentAlertCursor(cursor)
		if err != nil {
			return nil, "", GovBadParam("cursor", "The cursor is not valid.")
		}
		q += ` AND (event_time, id) < (?, ?)`
		args = append(args, t, id)
	}
	q += ` ORDER BY event_time DESC, id DESC LIMIT ?`
	args = append(args, limit+1)

	var rows []trackingRow
	classes := map[string]trackingClass{}
	observed := map[string][]TrackingObservedAlert{}
	persisted := map[string]trackingDecisionRow{}
	var named map[uuid.UUID]agentruntime.EvidenceRecord
	var self *selfTrafficIndex
	var states map[uuid.UUID]TrackingDecisionState
	var own map[uuid.UUID]string
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		if err := tx.Raw(q, args...).Scan(&rows).Error; err != nil {
			return err
		}
		var targets, ids []string
		var oldest time.Time
		for i := range rows {
			if t := recordTarget(rows[i].Body).Target; t != "" {
				targets = append(targets, t)
			}
			ids = append(ids, rows[i].EventID)
			if oldest.IsZero() || rows[i].EventTime.Before(oldest) {
				oldest = rows[i].EventTime
			}
		}
		var err error
		if f.ExcludeSelf {
			if self, _, _, err = loadSelfTrafficIndex(tx, ws); err != nil {
				return err
			}
		}
		if own, err = trackingOwnActivity(tx, ws, rows, self); err != nil {
			return err
		}
		// AS-386: a secret read by name, resolved against the inventory.
		var more []string
		if named, more, err = trackingNameMatchedRecords(tx, ws, rows); err != nil {
			return err
		}
		targets = append(targets, more...)
		// Current inventory only: a removed integration's resources do not
		// classify anything.
		if classes, err = trackingClassesOf(tx, ws, targets); err != nil {
			return err
		}
		if alerts && len(ids) > 0 {
			var obs []TrackingObservedAlert
			// An alert cites an event by its evidence array's event_id; an
			// alert cannot be seen before its first event.
			if err := tx.Raw(`SELECT a.id, a.detection, a.severity, a.state, ref->>'event_id' AS event_id
			                    FROM agent_alert a, jsonb_array_elements(
			                         CASE WHEN jsonb_typeof(a.evidence) = 'array' THEN a.evidence ELSE '[]'::jsonb END) ref
			                   WHERE a.workspace_id = ? AND a.last_seen >= ? AND ref->>'event_id' = ANY(?)`,
				ws, oldest.Add(-time.Hour), pq.Array(ids)).Scan(&obs).Error; err != nil {
				return err
			}
			for _, o := range obs {
				observed[o.EventID] = append(observed[o.EventID], o)
			}
		}
		if g.decisions && len(ids) > 0 {
			var err error
			if persisted, err = trackingPersisted(tx, ws, agentruntime.ProviderAWS, ids); err != nil {
				return err
			}
		}
		states, err = trackingStatesOf(tx, ws, trackingRowIDs(rows), g, time.Now().UTC())
		return err
	})
	if err != nil {
		return nil, "", err
	}
	next := ""
	if len(rows) > limit {
		rows = rows[:limit]
		last := rows[len(rows)-1]
		next = encodeAgentAlertCursor(last.EventTime, last.ID)
	}
	out := make([]TrackingItem, 0, len(rows))
	links := map[uuid.UUID]trackingLinkRecord{}
	for _, r := range rows {
		it := trackingItemOfNamed(r, named, classes, observed[r.EventID], alerts)
		if d, ok := persisted[r.EventID]; ok && r.Provider == d.Provider {
			it.applyPersisted(d)
		}
		it.setDecisionState(states[r.ID])
		it.OwnActivity = own[r.ID]
		if f.Queue && it.Candidate.Disposition != TrackingQueue {
			continue
		}
		if self != nil && len(it.Observed) == 0 && self.routine(r.AgentEvidenceEvent) {
			continue
		}
		it.Marks = trackingMarks(it.Observed, it.Candidate.Retrospective != nil && it.Candidate.Retrospective.WouldHaveAlerted &&
			it.Candidate.Historical != nil && *it.Candidate.Historical)
		links[r.ID] = trackingLinkRecordOf(r.Body)
		out = append(out, it)
	}
	// Run link (S04/S05): read only. A read-time candidate takes S04 only
	// on a strong link (tracking/2); a persisted one stays as written.
	// TENANT-EXEMPT: the R3 broker schema check reads the Postgres catalog only.
	broker, _ := trackingBrokerGate.status(s.db)
	if len(out) > 0 {
		if err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
			return applyTrackingLinks(tx, ws, out, links, broker)
		}); err != nil {
			return nil, "", err
		}
		for i := range out {
			out[i].applyReadTimeLink()
		}
	}
	return out, next, nil
}

func trackingRowIDs(rows []trackingRow) []uuid.UUID {
	ids := make([]uuid.UUID, len(rows))
	for i := range rows {
		ids[i] = rows[i].ID
	}
	return ids
}

// recordTarget reads the target fields of a stored record body.
func recordTarget(body json.RawMessage) agentruntime.EvidenceRecord {
	var rec agentruntime.EvidenceRecord
	_ = json.Unmarshal(body, &rec)
	return rec
}

// trackingItemOf builds one item and its tracking/1 candidate.
func trackingItemOf(r trackingRow, classes map[string]trackingClass, obs []TrackingObservedAlert, alertsRead bool) TrackingItem {
	return trackingItemOfRecord(r, recordTarget(r.Body), classes, obs, alertsRead)
}

// trackingItemOfNamed is trackingItemOf with the record's target resolved
// from the inventory when named holds the row (AS-386,
// trackingNameMatchedRecords).
func trackingItemOfNamed(r trackingRow, named map[uuid.UUID]agentruntime.EvidenceRecord, classes map[string]trackingClass,
	obs []TrackingObservedAlert, alertsRead bool) TrackingItem {
	if rec, ok := named[r.ID]; ok {
		return trackingItemOfRecord(r, rec, classes, obs, alertsRead)
	}
	return trackingItemOf(r, classes, obs, alertsRead)
}

// trackingItemOfRecord builds one item from r and its record rec.
func trackingItemOfRecord(r trackingRow, rec agentruntime.EvidenceRecord, classes map[string]trackingClass, obs []TrackingObservedAlert, alertsRead bool) TrackingItem {
	it := TrackingItem{
		EventRef: r.ID, EventID: r.EventID, Provider: r.Provider, ConnectorID: r.ConnectorID,
		AccountID: r.AccountID, Region: r.Region, Source: r.Source, DeliveryPaths: []string(r.DeliveryPaths),
		EventTime: r.EventTime.UTC(), FirstReceived: r.ReceivedAt.UTC(),
		Action: actionOf(r.EventSource, r.EventName), Outcome: r.Outcome, ErrorCode: r.ErrorCode,
		Scope:        TrackingScope{Value: "unknown", Basis: "no_scope_declaration"},
		LinkStrength: "unknown", Observed: obs, ObservedState: "read", Missing: map[string]string{},
		Marks: []string{},
	}
	if len(it.DeliveryPaths) == 0 {
		it.DeliveryPaths = []string{r.Source}
	}
	if it.Observed == nil {
		it.Observed = []TrackingObservedAlert{}
	}
	if !alertsRead {
		it.ObservedState = "unavailable"
		it.Missing["observed_alerts"] = "alert schema not available"
	}
	if r.Outcome == "denied" {
		aws := "aws"
		it.DeniedBy = &aws
	}
	it.Principal.Kind, it.Principal.Ref = r.PrincipalKind, r.Principal
	it.Principal.SessionIssuer, it.Principal.SessionName = r.SessionIssuer, r.SessionName
	it.Principal.InvokedBy, it.Principal.AccountID = rec.InvokedBy, rec.PrincipalAccountID
	it.Principal.ActorKind = agentruntime.ActorKindOf(r.PrincipalKind, rec.PrincipalAccountID, rec.InvokedBy, r.AccountID)
	it.Facts, it.Resources = rec.Facts, rec.Resources

	// Target.
	switch {
	case rec.TargetBasis != "":
		it.Target.Basis, it.Target.UnknownReason = rec.TargetBasis, rec.TargetReason
		if rec.Target != "" {
			t := rec.Target
			it.Target.Ref = &t
		}
	case agentruntime.TracksTarget(agentruntime.Event{EventSource: r.EventSource, EventName: r.EventName}):
		it.Target.Basis = "not_recorded"
		it.Target.UnknownReason = "record written before target recovery"
	default:
		it.Target.Basis = "not_tracked"
	}
	if it.Target.Ref == nil {
		it.Missing["target"] = it.Target.Basis
		if it.Target.UnknownReason != "" {
			it.Missing["target"] += ": " + it.Target.UnknownReason
		}
	}

	// Sensitivity, as classified at the event's time.
	it.Sensitivity = trackingSensitivityOf(it.Target.Ref, it.EventTime, classes)
	it.missingSensitivity()
	it.Missing["scope"] = "no_scope_declaration"
	it.Missing["run_ref"] = "no_run_link_source"

	it.Candidate = trackingCandidate(it)
	return it
}

// missingSensitivity says why the target's sensitivity at the time of the call
// isn't established, or takes the reason away once it is.
func (it *TrackingItem) missingSensitivity() {
	delete(it.Missing, "sensitivity")
	if it.Sensitivity.Verified {
		return
	}
	it.Missing["sensitivity"] = it.Sensitivity.Basis
	if r := it.Sensitivity.UnknownReason; r != "" && r != it.Sensitivity.Basis {
		it.Missing["sensitivity"] += ": " + r
	}
}

// trackingSensitivityOf is the target's classification as it applies at
// eventTime (classes: the current inventory by native id). Q10: a
// classification is valid at the event only when evidence shows it was in
// force then:
//
//	customer_classification       classified_at <= event time          -> true
//	aws_tag, provider_metadata    classification_observed_at <= event  -> true
//	anything later, or no time    -> unknown (never false)
//	heuristic_service, unknown    -> unknown: a guess is not a classification
//
// Verified needs valid_at_event "true". Value and CrownJewel are the
// classification only when valid; Current always carries today's.
func trackingSensitivityOf(ref *string, eventTime time.Time, classes map[string]trackingClass) TrackingSensitivity {
	out := TrackingSensitivity{Value: "unknown", Basis: "no_target", ValidAtEvent: TrackingValidUnknown, UnknownReason: "no_target"}
	if ref == nil {
		return out
	}
	c, ok := classes[*ref]
	if !ok {
		out.Basis, out.UnknownReason = "not_inventoried", "not_inventoried"
		return out
	}
	out.Basis = c.SensitivitySource
	value := c.Sensitivity
	if value == "" {
		value = "unknown"
	}
	cur := &TrackingClassification{Value: value, CrownJewel: c.CrownJewel, Source: c.SensitivitySource}
	if c.ObservedAt != nil {
		at := c.ObservedAt.UTC()
		cur.ObservedAt = &at
	}
	var observed *time.Time
	switch c.SensitivitySource {
	case "customer_classification":
		if c.ClassifiedAt != nil {
			at := c.ClassifiedAt.UTC()
			out.EffectiveAt, cur.ClassifiedAt, observed = &at, &at, &at
		}
	case "aws_tag", "provider_metadata":
		observed = cur.ObservedAt
	default:
		// heuristic_service, unknown: AuthSec's guess from the service.
		out.Current, out.UnknownReason = cur, "not_a_classification"
		out.ObservedAt = cur.ObservedAt
		return out
	}
	out.Current, out.ObservedAt = cur, observed
	switch {
	case observed == nil:
		out.UnknownReason = "observation_time_unknown"
	case observed.After(eventTime):
		out.UnknownReason = "observed_after_event"
	default:
		t := true
		out.ValidAtEvent, out.ValidAtEventTime, out.UnknownReason = TrackingValidTrue, &t, ""
		out.Value, out.CrownJewel = value, c.CrownJewel
	}
	out.Verified = out.ValidAtEvent == TrackingValidTrue && (c.CrownJewel || c.Sensitivity == "high")
	return out
}

func actionOf(source, name string) string {
	svc := source
	if i := len(svc) - len(".amazonaws.com"); i > 0 && svc[i:] == ".amazonaws.com" {
		svc = svc[:i]
	}
	return svc + ":" + name
}

// trackingCandidate is policy tracking/1 for the scenarios it maps.
//
//	S03  denied, target verified sensitive at the event's time  -> queue, medium
//	S02  denied, target unknown or not tracked                  -> timeline
//	     denied, target known, sensitivity not verified          -> timeline
//	S01  success or error, no existing finding, target not verified sensitive -> timeline
//	     anything else (an existing finding, a success on a verified
//	     sensitive target)                                       -> unmapped
//
// A denial is never read as a successful access.
func trackingCandidate(it TrackingItem) (c TrackingCandidate) {
	c = TrackingCandidate{Mode: "shadow", Evaluation: "read_time", PolicyVersion: TrackingPolicyVersion,
		EvidenceRefs: []string{it.EventRef.String()}, Scoring: trackingScoringOf(nil, "")}
	defer func() { c.Mapping = trackingReadTimeMapping(it, c) }()
	medium := "medium"
	switch {
	case it.Outcome == "denied" && it.Target.Ref != nil && it.Sensitivity.Verified:
		c.Disposition, c.Severity = TrackingQueue, &medium
		c.Reasons = []string{"denied", "sensitive_target"}
	case it.Outcome == "denied" && len(it.Observed) > 0:
		c.Disposition, c.Reasons = TrackingUnmapped, []string{"denied", "existing_finding"}
	case it.Outcome == "denied" && it.Target.Ref == nil:
		c.Disposition, c.Reasons = TrackingTimeline, []string{"denied", "target_unknown"}
	case it.Outcome == "denied":
		c.Disposition, c.Reasons = TrackingTimeline, []string{"denied", "sensitivity_not_verified"}
	case len(it.Observed) > 0:
		c.Disposition, c.Reasons = TrackingUnmapped, []string{"existing_finding"}
	case it.Sensitivity.Verified:
		c.Disposition, c.Reasons = TrackingUnmapped, []string{"sensitive_target"}
	default:
		c.Disposition, c.Reasons = TrackingTimeline, []string{"no_supporting_signal"}
	}
	return c
}
