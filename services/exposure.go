package services

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

// Exposures: the open doors of an AWS estate before any attack
// (SPEC-authsec-iga-backend.md §6.3, §7.2; SecOps batch 3, track c6). Each
// exposure is one kind on one resource, with why, its evidence, WHAT IT
// REACHES (exposure_reach.go: configured path, never proven access) and THE
// FIX THAT CLOSES IT (a W8 remediation kind, or a recommendation), and a
// status:
//
//	open      observed by the last evaluation;
//	fixed     no longer observed (the evaluation closes it; a remediation
//	          that is proven closes it on the next scan);
//	accepted  a second person agreed to live with it (pending change
//	          exposure.accept, tier 3), optionally until a date; reopened
//	          (tier 1) or expired back to open.
//
// Kinds and their sources:
//
//	cognito_unauthenticated_role    an identity pool that hands its
//	                                unauthenticated role to guests;
//	cognito_self_signup             a user pool anyone may sign up to,
//	                                linked to an identity pool whose
//	                                authenticated (or rule) role reaches
//	                                resources;
//	public_s3_bucket                cloud_s3_public_access.effective_public;
//	old_access_key                  an active key 90 days unrotated (its
//	                                own create date, N3-5) or unused
//	                                (cloud_secret.last_used_at) on an
//	                                identity that reaches a crown jewel;
//	log_group_searched_for_secrets  R-LOG-SECRET-SEARCH alerts (C4):
//	                                observed attacker interest, never a
//	                                claim that a secret is in the log group.
//
// Every statement runs under row-level security for the token's workspace;
// another workspace's exposure is 404.

// Exposure kinds.
const (
	ExposureCognitoUnauth   = "cognito_unauthenticated_role"
	ExposureCognitoSelfSign = "cognito_self_signup"
	ExposurePublicS3        = "public_s3_bucket"
	ExposureOldAccessKey    = "old_access_key"
	ExposureLogSearched     = "log_group_searched_for_secrets"
)

// ExposureKinds lists the kinds.
var ExposureKinds = []string{ExposureCognitoUnauth, ExposureCognitoSelfSign, ExposurePublicS3, ExposureOldAccessKey, ExposureLogSearched}

// Statuses.
const (
	ExposureOpen     = "open"
	ExposureFixed    = "fixed"
	ExposureAccepted = "accepted"
	// ExposureClosed left the open list without being fixed (migration 370):
	// its integration was removed (status_reason says so). Fixed keeps
	// meaning fixed. Observed again by a live integration, it reopens.
	ExposureClosed = "closed"
)

// Exposure thresholds.
const (
	ExposureKeyAge          = 90 * 24 * time.Hour
	ExposureLogSearchWindow = 90 * 24 * time.Hour
	exposureMaxAcceptDays   = 365
	PendingChangeKindExpAcc = "exposure.accept"
	GovCodeExposureUnavail  = "exposures_unavailable"
)

// Event names.
const (
	GovCatExposure              = "exposure"
	GovObjExposure              = "exposure"
	GovEventExposureOpened      = "exposure.opened"
	GovEventExposureFixed       = "exposure.fixed"
	GovEventExposureAcceptAsked = "exposure.accept_requested"
	GovEventExposureAccepted    = "exposure.accepted"
	GovEventExposureReopened    = "exposure.reopened"
	GovEventExposureClosed      = "exposure.closed"
)

func init() {
	GovEventVocabulary = append(GovEventVocabulary,
		GovEventKind{GovEventExposureOpened, GovCatExposure, GovObjExposure, "An exposure (an open door: public Cognito sign-up or guests, public S3, an old key on a crown-jewel path, a log group searched for secrets) was observed."},
		GovEventKind{GovEventExposureFixed, GovCatExposure, GovObjExposure, "An exposure is no longer observed."},
		GovEventKind{GovEventExposureAcceptAsked, GovCatExposure, GovObjExposure, "Accepting an exposure (tier 3) waits for a second person with governance:approve."},
		GovEventKind{GovEventExposureAccepted, GovCatExposure, GovObjExposure, "An exposure was accepted by a second person (or break-glass by the only approver)."},
		GovEventKind{GovEventExposureReopened, GovCatExposure, GovObjExposure, "An accepted exposure was reopened (by a person, or its acceptance expired)."},
		GovEventKind{GovEventExposureClosed, GovCatExposure, GovObjExposure, "An exposure left the open list unfixed: the integration that observed it was removed."},
	)
	registerPendingChangeKind(PendingChangeKindExpAcc, applyExposureAccept)
}

// ExposuresSchemaHead is the migration exposures need.
const ExposuresSchemaHead = "571"

var exposuresGate = &agentSchemaGate{head: ExposuresSchemaHead, relations: []string{
	"cloud_cognito_user_pool", "cloud_cognito_identity_pool", "cloud_cognito_identity_pool_role",
	"cloud_s3_public_access", "exposure_scan_state", "exposure", "exposure_reassessment", "pending_change"},
	columns: [][2]string{{"exposure", "remediation_id"}, {"cloud_s3_public_access", "public_statements"}}}

// ExposuresStatus is whether exposures can serve.
func ExposuresStatus(db *gorm.DB) (bool, string) { return exposuresGate.status(db) }

// RequireExposures is nil while exposures serve, else the 503.
func RequireExposures(db *gorm.DB) error {
	if ok, reason := ExposuresStatus(db); !ok {
		return govErr(http.StatusServiceUnavailable, GovCodeExposureUnavail, "Exposures are not available on this server.",
			map[string]any{"reason": reason})
	}
	return nil
}

// ExposureCapabilities is /capabilities' exposures block.
func ExposureCapabilities(db *gorm.DB) map[string]any {
	ok, reason := ExposuresStatus(db)
	logOK, logReason := false, "exposures are not available"
	if ok && db != nil {
		_ = db.Transaction(func(tx *gorm.DB) error {
			logOK, logReason = logSecretSearchSource().Available(tx)
			return nil
		})
	}
	return map[string]any{"available": ok, "reason": nullable(reason), "kinds": ExposureKinds,
		"reach_source":      exposureReachSource().Name(),
		"log_secret_search": map[string]any{"available": logOK, "reason": nullable(logReason), "rule": LogSecretSearchRule},
		"fixes":             ExposureFixKinds()}
}

// ExposureFixKinds maps each kind to the remediation that closes it.
func ExposureFixKinds() map[string]string {
	return map[string]string{
		ExposureCognitoUnauth:   RemediationCognitoUnauth + " (or " + RemediationCognitoSetRoles + ")",
		ExposureCognitoSelfSign: RemediationCognitoSignUp,
		ExposurePublicS3:        RemediationS3BlockPublic,
		ExposureOldAccessKey:    RemediationRotateIAMKey,
		ExposureLogSearched:     "recommendation (AuthSec never reads or deletes log content)",
	}
}

/* ---------------------------------- views ---------------------------------- */

// ExposureView is an exposure as the API shows it.
type ExposureView struct {
	ID            uuid.UUID       `json:"id" gorm:"column:id"`
	Kind          string          `json:"kind" gorm:"column:kind"`
	Severity      string          `json:"severity" gorm:"column:severity"`
	Status        string          `json:"status" gorm:"column:status"`
	StatusReason  string          `json:"status_reason" gorm:"column:status_reason"`
	ConnectorID   *uuid.UUID      `json:"connector_id" gorm:"column:connector_id"`
	AccountID     string          `json:"account_id" gorm:"column:account_id"`
	Region        string          `json:"region" gorm:"column:region"`
	ResourceType  string          `json:"resource_type" gorm:"column:resource_type"`
	ResourceRef   string          `json:"resource_ref" gorm:"column:resource_ref"`
	ResourceName  string          `json:"resource_name" gorm:"column:resource_name"`
	Title         string          `json:"title" gorm:"column:title"`
	Why           string          `json:"why" gorm:"column:why"`
	Evidence      json.RawMessage `json:"evidence" gorm:"-"`
	Reaches       json.RawMessage `json:"reaches" gorm:"-"`
	Fix           json.RawMessage `json:"fix" gorm:"-"`
	AcceptedBy    *uuid.UUID      `json:"accepted_by" gorm:"column:accepted_by"`
	AcceptedAt    *time.Time      `json:"accepted_at" gorm:"column:accepted_at"`
	AcceptedUntil *time.Time      `json:"accepted_until" gorm:"column:accepted_until"`
	PendingChange *uuid.UUID      `json:"pending_change_id" gorm:"column:pending_change_id"`
	FixedAt       *time.Time      `json:"fixed_at" gorm:"column:fixed_at"`
	RemediationID *uuid.UUID      `json:"remediation_id" gorm:"column:remediation_id"`
	FirstSeenAt   time.Time       `json:"first_seen_at" gorm:"column:first_seen_at"`
	LastSeenAt    time.Time       `json:"last_seen_at" gorm:"column:last_seen_at"`
	UpdatedAt     time.Time       `json:"updated_at" gorm:"column:updated_at"`
	// FixHref is the console page that shows this exposure and its fix, in
	// its workspace (§5.4 item 4: the IGA console origin + ?ws=; console_link.go). ""
	// when no console origin is configured. Additive (track a4-console).
	FixHref string `json:"fix_href" gorm:"-"`
	// AfterFix compares the verified fix with a later detection (GET
	// /exposures/:id only; absent unless a scan found it again after that).
	AfterFix *ExposureAfterFix `json:"after_fix,omitempty" gorm:"-"`
	// Resolution is where the finding and its fix stand together (AS-510).
	Resolution *ExposureResolution `json:"resolution,omitempty" gorm:"-"`
	// Reading is what the last reading of its resource showed, which can be
	// later than the finding's evidence (GET /exposures/:id only).
	Reading     *ExposureResourceReading `json:"reading,omitempty" gorm:"-"`
	WorkspaceID uuid.UUID                `json:"-" gorm:"column:workspace_id"`
}

// ExposureConsolePath is an exposure's console page.
func ExposureConsolePath(id uuid.UUID) string { return "/iga/exposures/" + id.String() }

const exposureCols = `workspace_id, id, kind, severity, status, status_reason, connector_id, account_id, region, resource_type, resource_ref, resource_name,
	title, why, evidence::text AS evidence, reaches::text AS reaches, fix::text AS fix, accepted_by, accepted_at, accepted_until,
	pending_change_id, fixed_at, remediation_id, first_seen_at, last_seen_at, updated_at`

type exposureRow struct {
	ExposureView
	EvidenceText string `gorm:"column:evidence"`
	ReachesText  string `gorm:"column:reaches"`
	FixText      string `gorm:"column:fix"`
}

func (r exposureRow) view() ExposureView {
	v := r.ExposureView
	v.Evidence, v.Reaches, v.Fix = rawOr(r.EvidenceText, "{}"), rawOr(r.ReachesText, "{}"), rawOr(r.FixText, "{}")
	v.FirstSeenAt, v.LastSeenAt, v.UpdatedAt = v.FirstSeenAt.UTC(), v.LastSeenAt.UTC(), v.UpdatedAt.UTC()
	v.AcceptedAt, v.AcceptedUntil, v.FixedAt = utcPtr(v.AcceptedAt), utcPtr(v.AcceptedUntil), utcPtr(v.FixedAt)
	v.FixHref = ConsoleLink(v.WorkspaceID, ExposureConsolePath(v.ID))
	return v
}

func scanExposures(tx *gorm.DB, q string, args ...any) ([]ExposureView, error) {
	var rows []exposureRow
	if err := tx.Raw(q, args...).Scan(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]ExposureView, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.view())
	}
	return out, nil
}

// exposureStatusAll lists exposures in every status (GET /exposures?status=all).
const exposureStatusAll = "all"

// ExposureReasonSubjectDeleted is the status reason of an exposure closed
// because its subject is no longer in the account (DECISION PV-6): deleted,
// never "fixed".
const ExposureReasonSubjectDeleted = "subject_deleted"

// exposureSubjectInventory and exposureSubjectColumn name, per kind, the
// inventory row of an exposure's subject (resource_ref): a subject with no
// row was deleted in AWS (each table is pruned by the scan that read it
// completely). Kinds not listed (log groups searched for secrets) have no
// inventory and are never taken as deleted.
var (
	exposureSubjectInventory = map[string]string{
		ExposurePublicS3: "cloud_s3_public_access", ExposureCognitoSelfSign: "cloud_cognito_user_pool",
		ExposureCognitoUnauth: "cloud_cognito_identity_pool", ExposureOldAccessKey: "cloud_secret",
	}
	exposureSubjectColumn = map[string]string{
		ExposurePublicS3: "bucket_arn", ExposureCognitoSelfSign: "arn",
		ExposureCognitoUnauth: "arn", ExposureOldAccessKey: "native_id",
	}
)

// ExposureFilter narrows GET /exposures.
type ExposureFilter struct {
	Kind, Account, Severity, Status string
	// Class is configuration or activity; Queue is where the work stands
	// (ListExposureQueue).
	Class, Queue string
	Limit        int
}

// exposureOrder is the most severe first, then the most recent.
const exposureOrder = ` ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, last_seen_at DESC, id`

// where checks the filter and is its condition on exposure, but for the status
// and the queue. It sets the default limit.
func (f *ExposureFilter) where(ws uuid.UUID) (string, []any, error) {
	if f.Kind != "" && !oneOf(f.Kind, ExposureKinds) {
		return "", nil, GovBadParam("kind", "kind must be one of "+strings.Join(ExposureKinds, ", ")+".")
	}
	if f.Severity != "" && !oneOf(f.Severity, exposureSeverities) {
		return "", nil, GovBadParam("severity", "severity must be one of critical, high, medium, low.")
	}
	if f.Account != "" && (len(f.Account) > 64 || strings.ContainsAny(f.Account, " %_")) {
		return "", nil, GovBadParam("account", "account must be an AWS account id.")
	}
	if f.Limit <= 0 || f.Limit > MaxGovPage {
		f.Limit = 100
	}
	q, args := `workspace_id = ?`, []any{ws}
	for _, c := range []struct{ col, v string }{{"kind", f.Kind}, {"account_id", f.Account}, {"severity", f.Severity}} {
		if c.v != "" {
			q += ` AND ` + c.col + ` = ?`
			args = append(args, c.v)
		}
	}
	if f.Class != "" {
		kinds, ok := exposureClassKinds[f.Class]
		if !ok {
			return "", nil, GovBadParam("class", "class must be configuration or activity.")
		}
		q += ` AND kind IN ?`
		args = append(args, kinds)
	}
	return q, args, nil
}

var exposureSeverities = []string{"critical", "high", "medium", "low"}

func oneOf(v string, list []string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// ListExposures lists ws's exposures, most severe and most recent first.
func ListExposures(ctx context.Context, db *gorm.DB, ws uuid.UUID, f ExposureFilter) ([]ExposureView, error) {
	if err := RequireExposures(db); err != nil {
		return nil, err
	}
	if f.Status != "" && f.Status != exposureStatusAll && !oneOf(f.Status, []string{ExposureOpen, ExposureFixed, ExposureAccepted, ExposureClosed}) {
		return nil, GovBadParam("status", "status must be open, fixed, accepted, closed or all.")
	}
	where, args, err := f.where(ws)
	if err != nil {
		return nil, err
	}
	var out []ExposureView
	err = tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		q := `SELECT ` + exposureCols + ` FROM exposure WHERE ` + where
		// DECISION PV-3: no status is the current attack surface (open and
		// accepted), never a removed integration's; fixed, closed or all is
		// history, kept until the purge.
		switch f.Status {
		case "":
			q += ` AND status IN ('open', 'accepted') AND ` + notRemovedConnectorSQL("exposure", "connector_id")
		case ExposureOpen, ExposureAccepted:
			q += ` AND status = ? AND ` + notRemovedConnectorSQL("exposure", "connector_id")
			args = append(args, f.Status)
		case exposureStatusAll:
			q += ` AND ` + notPurgedConnectorSQL("exposure", "connector_id")
		default:
			q += ` AND status = ? AND ` + notPurgedConnectorSQL("exposure", "connector_id")
			args = append(args, f.Status)
		}
		q += exposureOrder + ` LIMIT ?`
		args = append(args, f.Limit)
		var err error
		if out, err = scanExposures(tx, q, args...); err != nil {
			return err
		}
		return setExposureResolutions(tx, ws, out)
	})
	return out, err
}

// GetExposure reads one exposure; another workspace's is 404.
func GetExposure(ctx context.Context, db *gorm.DB, ws, id uuid.UUID) (*ExposureView, error) {
	if err := RequireExposures(db); err != nil {
		return nil, err
	}
	var out *ExposureView
	err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		v, err := readExposure(tx, ws, id, false)
		if err != nil {
			return err
		}
		one := []ExposureView{*v}
		if err := setExposureResolutions(tx, ws, one); err != nil {
			return err
		}
		out = &one[0]
		if out.AfterFix, err = readExposureAfterFix(tx, ws, out); err != nil {
			return err
		}
		out.Reading, err = readExposureResourceNow(tx, ws, out)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func readExposure(tx *gorm.DB, ws, id uuid.UUID, lock bool) (*ExposureView, error) {
	q := `SELECT ` + exposureCols + ` FROM exposure WHERE workspace_id = ? AND id = ?`
	if lock {
		q += ` FOR UPDATE`
	}
	l, err := scanExposures(tx, q, ws, id)
	if err != nil {
		return nil, err
	}
	if len(l) == 0 {
		return nil, GovNotFound()
	}
	return &l[0], nil
}

/* -------------------------------- evaluation ------------------------------- */

// exposureFinding is one exposure an evaluation observed.
type exposureFinding struct {
	Kind, Fingerprint, Severity string
	ConnectorID                 *uuid.UUID
	Account, Region             string
	ResourceType, Ref, Name     string
	Title, Why                  string
	Evidence, Reaches, Fix      any
	// First and Last are when its evidence says it was so: the reading of the
	// source, or the recorded calls. The sweep re-evaluates stored evidence
	// every few minutes, and its own time confirms nothing (AS-441). A zero
	// Last takes the evaluation's time, a zero First takes Last.
	First, Last time.Time
	// Undetermined: the source could not say whether the exposure exists
	// (N3-4: a bucket whose Block Public Access, policy status or ACL could
	// not be read). It is never opened, and an exposure already recorded
	// for it is neither closed as fixed nor re-observed: its status reason
	// says it could not be read, and why (Why).
	Undetermined bool
}

// ExposureRefreshResult counts one evaluation.
type ExposureRefreshResult struct {
	Observed int            `json:"observed"`
	Opened   int            `json:"opened"`
	Fixed    int            `json:"fixed"`
	Reopened int            `json:"reopened"`
	ByKind   map[string]int `json:"by_kind"`
	Notes    []string       `json:"notes"`
}

// exposureFixAnswers: remediation r is one of exposure e's fix kind on its
// target. A key's rotation targets the user, who can have two keys: it
// answers only for the key it replaces.
func exposureFixAnswers(e, r string) string {
	return e + `.fix->>'remediation_kind' = ` + r + `.kind AND ` + e + `.fix->'target'->>'ref' = ` + r + `.target_ref
		      AND (` + r + `.kind <> 'rotate_iam_key' OR ` + e + `.fix->'target'->'detail'->>'access_key_id' = ` + r + `.target_detail->>'access_key_id')`
}

// RefreshExposures evaluates every kind from the stored inventory and the
// other producers' rows, in one transaction under ws's row-level security:
// observed exposures are upserted (a fixed one reopens), the rest of each
// kind's are closed as fixed, and expired acceptances reopen.
func RefreshExposures(ctx context.Context, db *gorm.DB, ws uuid.UUID, now time.Time) (*ExposureRefreshResult, error) {
	if err := RequireExposures(db); err != nil {
		return nil, err
	}
	res := &ExposureRefreshResult{ByKind: map[string]int{}, Notes: []string{}}
	err := tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
		// One evaluation of a workspace at a time: one that read the inventory
		// before a newer reading was stored would reopen what that one closed.
		if err := tx.Exec(`SELECT pg_advisory_xact_lock(hashtextextended(?, 0))`, "exposures:"+ws.String()).Error; err != nil {
			return err
		}
		found, evaluated, notes, err := evaluateExposures(tx, ws, now)
		if err != nil {
			return err
		}
		res.Notes = notes
		removed, err := removedIntegrations(tx, ws)
		if err != nil {
			return err
		}
		seen := map[string][]string{}
		var unread []string
		for _, f := range found {
			seen[f.Kind] = append(seen[f.Kind], f.Fingerprint)
			// A removed integration's inventory is not current evidence: what
			// it last read neither opens nor reopens an exposure (its own were
			// closed when it was removed), and is never taken as fixed.
			if f.ConnectorID != nil && removed[*f.ConnectorID] {
				continue
			}
			if f.Undetermined {
				// Could not read (N3-4): kept as it is, never fixed on a guess.
				unread = append(unread, f.Name+" ("+f.Why+")")
				if err := tx.Exec(`UPDATE exposure SET status_reason = ?, updated_at = now()
				    WHERE workspace_id = ? AND kind = ? AND fingerprint = ? AND status IN ('open', 'accepted')`,
					truncate("could not read on the last scan: "+f.Why, 1000), ws, f.Kind, f.Fingerprint).Error; err != nil {
					return err
				}
				continue
			}
			res.ByKind[f.Kind]++
			res.Observed++
			opened, reopened, id, err := upsertExposure(tx, ws, f, now)
			if err != nil {
				return err
			}
			if opened || reopened {
				if opened {
					res.Opened++
				} else {
					res.Reopened++
				}
				if err := appendGovEvent(tx, ws, GovEventExposureOpened, models.GovActorSystem, "exposures", govEventRefs{},
					map[string]any{"exposure_id": id, "kind": f.Kind, "resource_ref": f.Ref, "severity": f.Severity, "reopened": reopened}); err != nil {
					return err
				}
			}
		}
		if len(unread) > 0 {
			sort.Strings(unread)
			if len(unread) > 20 {
				unread = append(unread[:20], fmt.Sprintf("and %d more", len(unread)-20))
			}
			res.Notes = append(res.Notes, fmt.Sprintf("%s: could not read whether %d bucket(s) are public: %s", ExposurePublicS3,
				len(unread), strings.Join(unread, "; ")))
		}
		for kind := range evaluated {
			// A subject gone from the account's inventory was deleted, not
			// fixed: its exposure closes as subject_deleted (DECISION PV-6).
			if inv, ok := exposureSubjectInventory[kind]; ok {
				q := `UPDATE exposure SET status = 'closed', status_reason = ?, accepted_at = NULL,
				        accepted_by = NULL, accepted_until = NULL, updated_at = now()
				    WHERE workspace_id = ? AND kind = ? AND status IN ('open', 'accepted')
				      AND NOT EXISTS (SELECT 1 FROM ` + inv + ` t WHERE t.workspace_id = exposure.workspace_id AND t.` +
					exposureSubjectColumn[kind] + ` = exposure.resource_ref)`
				args := []any{ExposureReasonSubjectDeleted, ws, kind}
				if l := seen[kind]; len(l) > 0 {
					q += ` AND fingerprint NOT IN ?`
					args = append(args, l)
				}
				var gone []uuid.UUID
				if err := tx.Raw(q+` RETURNING id`, args...).Scan(&gone).Error; err != nil {
					return err
				}
				for _, id := range gone {
					if err := appendGovEvent(tx, ws, GovEventExposureClosed, models.GovActorSystem, "exposures", govEventRefs{},
						map[string]any{"exposure_id": id, "kind": kind, "reason": ExposureReasonSubjectDeleted}); err != nil {
						return err
					}
				}
			}
			q := `UPDATE exposure SET status = 'fixed', fixed_at = ?, status_reason = 'no longer observed', accepted_at = NULL,
			        accepted_by = NULL, accepted_until = NULL, updated_at = now()
			    WHERE workspace_id = ? AND kind = ? AND status IN ('open', 'accepted')`
			args := []any{now, ws, kind}
			if l := seen[kind]; len(l) > 0 {
				q += ` AND fingerprint NOT IN ?`
				args = append(args, l)
			}
			q += ` RETURNING id`
			var ids []uuid.UUID
			if err := tx.Raw(q, args...).Scan(&ids).Error; err != nil {
				return err
			}
			for _, id := range ids {
				res.Fixed++
				if err := appendGovEvent(tx, ws, GovEventExposureFixed, models.GovActorSystem, "exposures", govEventRefs{},
					map[string]any{"exposure_id": id, "kind": kind}); err != nil {
					return err
				}
			}
		}
		// The remediation of each exposure's fix: the latest one of its kind
		// on its target. A link to the rotation of the user's other key is
		// taken back.
		if err := tx.Exec(`UPDATE exposure e SET remediation_id = NULL FROM agent_remediation r
		    WHERE e.workspace_id = ? AND r.workspace_id = e.workspace_id AND r.id = e.remediation_id AND r.kind = 'rotate_iam_key'
		      AND e.fix->'target'->'detail'->>'access_key_id' <> r.target_detail->>'access_key_id'`, ws).Error; err != nil {
			return err
		}
		if err := tx.Exec(`UPDATE exposure e SET remediation_id = r.id FROM agent_remediation r
		    WHERE e.workspace_id = ? AND r.workspace_id = e.workspace_id AND `+exposureFixAnswers("e", "r")+` AND e.remediation_id IS DISTINCT FROM r.id
		      AND r.id = (SELECT l.id FROM agent_remediation l WHERE l.workspace_id = r.workspace_id AND l.kind = r.kind AND l.target_ref = r.target_ref
		                     AND (r.kind <> 'rotate_iam_key' OR l.target_detail->>'access_key_id' = r.target_detail->>'access_key_id')
		                   ORDER BY l.created_at DESC, l.id LIMIT 1)`, ws).Error; err != nil {
			return err
		}
		// Expired acceptances reopen.
		var expired []uuid.UUID
		if err := tx.Raw(`UPDATE exposure SET status = 'open', status_reason = 'acceptance expired', accepted_at = NULL, accepted_by = NULL,
		        accepted_until = NULL, updated_at = now()
		    WHERE workspace_id = ? AND status = 'accepted' AND accepted_until IS NOT NULL AND accepted_until < ? RETURNING id`, ws, now).
			Scan(&expired).Error; err != nil {
			return err
		}
		for _, id := range expired {
			res.Reopened++
			if err := appendGovEvent(tx, ws, GovEventExposureReopened, models.GovActorSystem, "exposures", govEventRefs{},
				map[string]any{"exposure_id": id, "reason": "acceptance expired"}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

func upsertExposure(tx *gorm.DB, ws uuid.UUID, f exposureFinding, now time.Time) (opened, reopened bool, id uuid.UUID, err error) {
	var prior []struct {
		ID     uuid.UUID
		Status string
	}
	if err = tx.Raw(`SELECT id, status FROM exposure WHERE workspace_id = ? AND kind = ? AND fingerprint = ? FOR UPDATE`,
		ws, f.Kind, f.Fingerprint).Scan(&prior).Error; err != nil {
		return
	}
	title, why := truncate(f.Title, 500), truncate(f.Why, 4000)
	first, last := f.First.UTC(), f.Last.UTC()
	if f.Last.IsZero() {
		last = now
	}
	if f.First.IsZero() {
		first = last
	}
	if len(prior) == 0 {
		id = uuid.New()
		err = tx.Exec(`INSERT INTO exposure (id, workspace_id, connector_id, kind, fingerprint, severity, account_id, region, resource_type,
		        resource_ref, resource_name, title, why, evidence, reaches, fix, first_seen_at, last_seen_at)
		    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?::jsonb, ?::jsonb, ?::jsonb, ?, ?)`,
			id, ws, f.ConnectorID, f.Kind, truncate(f.Fingerprint, 2048), f.Severity, truncate(f.Account, 64), truncate(f.Region, 32),
			f.ResourceType, truncate(f.Ref, 2048), truncate(f.Name, 512), title, why, jsonOf(f.Evidence), jsonOf(f.Reaches), jsonOf(f.Fix),
			first, last).Error
		return true, false, id, err
	}
	id = prior[0].ID
	reopened = prior[0].Status == ExposureFixed || prior[0].Status == ExposureClosed
	set := `connector_id = ?, severity = ?, account_id = ?, region = ?, resource_type = ?, resource_ref = ?, resource_name = ?,
	    title = ?, why = ?, evidence = ?::jsonb, reaches = ?::jsonb, fix = ?::jsonb,
	    first_seen_at = LEAST(first_seen_at, ?), last_seen_at = ?, updated_at = now()`
	if reopened {
		set += `, status = 'open', fixed_at = NULL, status_reason = 'observed again'`
	}
	err = tx.Exec(`UPDATE exposure SET `+set+` WHERE workspace_id = ? AND id = ?`, f.ConnectorID, f.Severity, truncate(f.Account, 64),
		truncate(f.Region, 32), f.ResourceType, truncate(f.Ref, 2048), truncate(f.Name, 512), title, why, jsonOf(f.Evidence),
		jsonOf(f.Reaches), jsonOf(f.Fix), first, last, ws, id).Error
	return false, reopened, id, err
}

// evaluateExposures computes every kind. evaluated holds the kinds whose
// sources could be read (only those are closed when not observed).
func evaluateExposures(tx *gorm.DB, ws uuid.UUID, now time.Time) ([]exposureFinding, map[string]bool, []string, error) {
	evaluated := map[string]bool{}
	var notes []string
	var out []exposureFinding
	cog, err := evaluateCognito(tx, ws)
	if err != nil {
		return nil, nil, nil, err
	}
	out = append(out, cog...)
	evaluated[ExposureCognitoUnauth], evaluated[ExposureCognitoSelfSign] = true, true
	s3, err := evaluatePublicS3(tx, ws)
	if err != nil {
		return nil, nil, nil, err
	}
	out = append(out, s3...)
	evaluated[ExposurePublicS3] = true
	keys, knote, err := evaluateOldKeys(tx, ws, now)
	if err != nil {
		return nil, nil, nil, err
	}
	out = append(out, keys...)
	evaluated[ExposureOldAccessKey] = true
	if knote != "" {
		notes = append(notes, knote)
	}
	src := logSecretSearchSource()
	if ok, reason := src.Available(tx); ok {
		logs, err := evaluateLogSearches(tx, ws, src, now)
		if err != nil {
			return nil, nil, nil, err
		}
		out = append(out, logs...)
		evaluated[ExposureLogSearched] = true
	} else {
		notes = append(notes, ExposureLogSearched+": "+reason)
	}
	return out, evaluated, notes, nil
}

/* -------------------------------- severities ------------------------------- */

// SeverityUnauthRole: anyone on the internet gets the role's credentials.
func SeverityUnauthRole(r ExposureReach) string {
	switch {
	case !r.Known:
		return "high"
	case len(r.CrownJewels) > 0 || r.HasClass(ActionClassPermissions, ActionClassCredentials, ActionClassWrite, ActionClassDelete):
		return "critical"
	case r.HasClass(ActionClassRead, ActionClassUnknown):
		return "high"
	}
	return "medium"
}

// SeveritySelfSignUp: anyone who signs up gets the role's credentials.
func SeveritySelfSignUp(r ExposureReach) string {
	switch {
	case !r.Known:
		return "medium"
	case len(r.CrownJewels) > 0 || r.HasClass(ActionClassPermissions, ActionClassCredentials):
		return "critical"
	case r.HasClass(ActionClassWrite, ActionClassDelete):
		return "high"
	case r.HasClass(ActionClassRead, ActionClassUnknown):
		return "medium"
	}
	return "low"
}

// SeverityPublicBucket: write or a crown jewel is critical, read high.
func SeverityPublicBucket(access string, crownJewel bool) string {
	if access == "write" || crownJewel {
		return "critical"
	}
	return "high"
}

// SeverityOldKey: a key on a crown-jewel path; critical when the path
// writes, deletes or changes permissions or credentials.
func SeverityOldKey(r ExposureReach) string {
	for _, j := range r.CrownJewels {
		for _, c := range j.Classes {
			if c != ActionClassRead && c != ActionClassUnknown {
				return "critical"
			}
		}
	}
	if r.HasClass(ActionClassPermissions, ActionClassCredentials) {
		return "critical"
	}
	return "high"
}

// mergeReach combines the reach of several roles (an identity pool's).
func mergeReach(rs ...ExposureReach) ExposureReach {
	out := ExposureReach{Known: len(rs) > 0, Statement: reachStatement, Classes: []string{}, Resources: []ExposureReachResource{},
		CrownJewels: []ExposureReachResource{}, Notes: []string{}}
	srcs := map[string]bool{}
	notes := map[string]bool{}
	jew := map[string]bool{}
	for _, r := range rs {
		out.Known = out.Known && r.Known
		srcs[r.Source] = true
		out.Classes = mergeClasses(out.Classes, r.Classes)
		for _, x := range r.Resources {
			if len(out.Resources) < reachMaxResources {
				out.Resources = append(out.Resources, x)
			} else {
				out.Truncated = true
			}
		}
		for _, j := range r.CrownJewels {
			if !jew[j.Ref] {
				jew[j.Ref] = true
				out.CrownJewels = append(out.CrownJewels, j)
			}
		}
		out.Truncated = out.Truncated || r.Truncated
		for _, n := range r.Notes {
			notes[n] = true
		}
	}
	delete(srcs, "")
	out.Source = strings.Join(sortedKeys(srcs), ",")
	if out.Source == "" {
		out.Source = exposureReachSource().Name()
	}
	out.Notes = sortedKeys(notes)
	return out
}

func reachOf(m map[string]ExposureReach, arn string) ExposureReach {
	if r, ok := m[arn]; ok {
		return r
	}
	return ExposureReach{Known: false, Source: exposureReachSource().Name(), Statement: reachStatement, Classes: []string{},
		Resources: []ExposureReachResource{}, CrownJewels: []ExposureReachResource{},
		Notes: []string{"the role is not in discovery's inventory: what it reaches is unknown"}}
}

/* ---------------------------------- cognito -------------------------------- */

type cognitoIdentityPoolRow struct {
	ID                     uuid.UUID
	ConnectorID            uuid.UUID
	AccountID              string
	Region                 string
	PoolID                 string
	ARN                    string
	Name                   string
	AllowUnauthenticated   bool
	AllowClassicFlow       bool
	UnauthenticatedRoleARN string
	RolesError             string
	LastSeenAt             time.Time
}

type cognitoRoleRow struct {
	IdentityPoolRowID uuid.UUID
	RoleKind          string
	RoleARN           string
	Audience          string
	ViaUserPools      string
	IdentityID        *uuid.UUID
}

func evaluateCognito(tx *gorm.DB, ws uuid.UUID) ([]exposureFinding, error) {
	var pools []cognitoIdentityPoolRow
	if err := tx.Raw(`SELECT id, connector_id, account_id, region, pool_id, arn, name, allow_unauthenticated, allow_classic_flow,
	        unauthenticated_role_arn, roles_error, last_seen_at FROM cloud_cognito_identity_pool WHERE workspace_id = ? ORDER BY arn`, ws).Scan(&pools).Error; err != nil {
		return nil, err
	}
	var roles []cognitoRoleRow
	if err := tx.Raw(`SELECT identity_pool_row_id, role_kind, role_arn, audience, via_user_pools::text AS via_user_pools, identity_id
	    FROM cloud_cognito_identity_pool_role WHERE workspace_id = ? ORDER BY role_kind, role_arn`, ws).Scan(&roles).Error; err != nil {
		return nil, err
	}
	var userPools []struct {
		ARN            string
		PoolID         string
		Name           string
		Region         string
		AccountID      string
		ConnectorID    uuid.UUID
		EstimatedUsers *int
		MfaConfig      string `gorm:"column:mfa_configuration"`
		SelfSignUp     bool
		LastSeenAt     time.Time
	}
	if err := tx.Raw(`SELECT arn, pool_id, name, region, account_id, connector_id, estimated_users, mfa_configuration, self_sign_up, last_seen_at
	    FROM cloud_cognito_user_pool WHERE workspace_id = ?`, ws).Scan(&userPools).Error; err != nil {
		return nil, err
	}
	upByARN := map[string]int{}
	for i, u := range userPools {
		upByARN[u.ARN] = i
	}
	var arns []string
	byPool := map[uuid.UUID][]cognitoRoleRow{}
	for _, r := range roles {
		byPool[r.IdentityPoolRowID] = append(byPool[r.IdentityPoolRowID], r)
		arns = append(arns, r.RoleARN)
	}
	reach, err := exposureReachSource().Reach(tx, ws, arns)
	if err != nil {
		return nil, err
	}
	var out []exposureFinding
	for _, p := range pools {
		conn := p.ConnectorID
		var unauth, auth []cognitoRoleRow
		for _, r := range byPool[p.ID] {
			switch {
			case r.Audience == "anonymous_internet":
				unauth = append(unauth, r)
			case r.Audience == "self_signup_users":
				auth = append(auth, r)
			}
		}
		if p.AllowUnauthenticated && len(unauth) > 0 {
			rs := make([]ExposureReach, 0, len(unauth))
			var roleARNs []string
			for _, r := range unauth {
				rs = append(rs, reachOf(reach, r.RoleARN))
				roleARNs = append(roleARNs, r.RoleARN)
			}
			rc := mergeReach(rs...)
			why := fmt.Sprintf("Identity pool %s accepts guests, who don't sign in, and gives them role %s. Anyone on the internet can get "+
				"AWS credentials for that role.", nonEmptyStr(p.Name, p.PoolID), exposureRoleNames(roleARNs))
			if p.AllowClassicFlow {
				why += " Its classic flow is on too, so a guest can ask for any role that trusts the pool."
			}
			out = append(out, exposureFinding{Kind: ExposureCognitoUnauth, Fingerprint: p.ARN, Severity: SeverityUnauthRole(rc),
				ConnectorID: &conn, Account: p.AccountID, Region: p.Region, ResourceType: "cognito_identity_pool", Ref: p.ARN, Name: p.Name,
				Title: "Anyone on the internet can get AWS credentials from identity pool " + nonEmptyStr(p.Name, p.PoolID),
				Why:   why, Last: p.LastSeenAt,
				Evidence: map[string]any{"identity_pool_id": p.PoolID, "allow_unauthenticated_identities": true, "allow_classic_flow": p.AllowClassicFlow,
					"unauthenticated_roles": roleARNs, "audience": "anonymous_internet", "source": "cognito-identity:DescribeIdentityPool, GetIdentityPoolRoles"},
				Reaches: rc,
				Fix: map[string]any{"kind": "remediation", "remediation_kind": RemediationCognitoUnauth,
					"target":      RemediationTarget{Provider: "aws", Ref: p.ARN},
					"description": "Stop accepting guests. The pool keeps its roles, so undoing this is one setting.",
					"alternatives": []any{map[string]any{"remediation_kind": RemediationCognitoSetRoles,
						"target":      RemediationTarget{Provider: "aws", Ref: p.ARN, Detail: map[string]any{"roles": rolesWithout(byPool[p.ID], "unauthenticated")}},
						"description": "Keep guests, but take their role away, so they get no AWS credentials."}}}})
		}
		if len(auth) == 0 {
			continue
		}
		rs := make([]ExposureReach, 0, len(auth))
		var roleARNs []string
		via := map[string]bool{}
		for _, r := range auth {
			rs = append(rs, reachOf(reach, r.RoleARN))
			roleARNs = append(roleARNs, r.RoleARN)
			var v []string
			_ = json.Unmarshal([]byte(r.ViaUserPools), &v)
			for _, x := range v {
				via[x] = true
			}
		}
		rc := mergeReach(rs...)
		if rc.Empty() {
			// Known to grant nothing: not a door to anything (§6.3: "whose
			// roles reach resources").
			continue
		}
		for _, upARN := range sortedKeys(via) {
			i, ok := upByARN[upARN]
			if !ok || !userPools[i].SelfSignUp {
				continue
			}
			up := userPools[i]
			upConn := up.ConnectorID
			read := up.LastSeenAt // both pools hold only as of the older reading
			if p.LastSeenAt.Before(read) {
				read = p.LastSeenAt
			}
			out = append(out, exposureFinding{Kind: ExposureCognitoSelfSign, Fingerprint: up.ARN + "|" + p.ARN, Severity: SeveritySelfSignUp(rc), Last: read,
				ConnectorID: &upConn, Account: up.AccountID, Region: up.Region, ResourceType: "cognito_user_pool", Ref: up.ARN, Name: up.Name,
				Title: "Anyone can sign up to user pool " + nonEmptyStr(up.Name, up.PoolID) + " and get AWS credentials from identity pool " + nonEmptyStr(p.Name, p.PoolID),
				Why: fmt.Sprintf("User pool %s lets anyone sign themselves up, and identity pool %s gives its signed-in users role %s. "+
					"Anyone who signs up gets AWS credentials for that role.", nonEmptyStr(up.Name, up.PoolID), nonEmptyStr(p.Name, p.PoolID),
					exposureRoleNames(roleARNs)),
				Evidence: map[string]any{"user_pool_id": up.PoolID, "allow_admin_create_user_only": false, "mfa_configuration": up.MfaConfig,
					"estimated_users": up.EstimatedUsers, "identity_pool_id": p.PoolID, "identity_pool_arn": p.ARN, "roles": roleARNs,
					"audience": "self_signup_users", "source": "cognito-idp:DescribeUserPool, cognito-identity:DescribeIdentityPool, GetIdentityPoolRoles"},
				Reaches: rc,
				Fix: map[string]any{"kind": "remediation", "remediation_kind": RemediationCognitoSignUp,
					"target":      RemediationTarget{Provider: "aws", Ref: up.ARN},
					"description": "Turn self sign-up off, so only administrators create users. It counts as verified only when a later sign-up is refused.",
					"alternatives": []any{map[string]any{"remediation_kind": RemediationCognitoSetRoles, "target": RemediationTarget{Provider: "aws", Ref: p.ARN},
						"description": "Give signed-in users a role that can do less."}}}})
		}
	}
	return out, nil
}

// exposureRoleNames is the roles by name: their ARNs are in the evidence.
func exposureRoleNames(arns []string) string {
	names := make([]string, len(arns))
	for i, a := range arns {
		names[i] = nonEmptyStr(roleNameOfARN(a), a)
	}
	return strings.Join(names, ", ")
}

func rolesWithout(rs []cognitoRoleRow, kind string) map[string]any {
	out := map[string]any{}
	for _, r := range rs {
		if r.RoleKind != "rule" && r.RoleKind != kind {
			out[r.RoleKind] = r.RoleARN
		}
	}
	return out
}

func nonEmptyStr(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

/* --------------------------------- public S3 ------------------------------- */

// evaluatePublicS3 re-evaluates each stored bucket posture with
// awsdiscovery.EvaluateBucketPublic (DECISION N3-4): a bucket is an
// exposure only when a door is open on Block Public Access settings that
// were READ; one whose settings, policy status or ACL could not be read is
// "could not read" (an undetermined finding, with the failed calls), never
// public and never fixed on a guess. Rows written before N3 (a refused
// account read stored as every flag off, effective_public true) are
// corrected here without waiting for the next scan.
func evaluatePublicS3(tx *gorm.DB, ws uuid.UUID) ([]exposureFinding, error) {
	var rows []struct {
		ConnectorID         uuid.UUID
		AccountID           string
		Region              string
		BucketName          string
		BucketARN           string `gorm:"column:bucket_arn"`
		AccountBlock        string
		BucketBlock         string
		PolicyPublic        *bool
		ACLPublicRead       bool `gorm:"column:acl_public_read"`
		ACLPublicWrite      bool `gorm:"column:acl_public_write"`
		PublicPolicyActions string
		PublicStatements    string
		PublicVia           string
		Access              string
		ReadErrors          string
		CrownJewel          bool
		LastSeenAt          time.Time
	}
	jewel := `false`
	if remHasColumn(tx, "cloud_resource", "crown_jewel") {
		jewel = `EXISTS (SELECT 1 FROM cloud_resource r WHERE r.workspace_id = s.workspace_id AND r.native_id = s.bucket_arn AND r.crown_jewel)`
	}
	if err := tx.Raw(`SELECT s.connector_id, s.account_id, s.region, s.bucket_name, s.bucket_arn, s.account_block::text AS account_block,
	        s.bucket_block::text AS bucket_block, s.policy_public, s.acl_public_read, s.acl_public_write,
	        s.public_policy_actions::text AS public_policy_actions, s.public_statements::text AS public_statements,
	        s.public_via::text AS public_via, s.access,
	        s.read_errors::text AS read_errors, `+jewel+` AS crown_jewel, s.last_seen_at
	    FROM cloud_s3_public_access s
	   WHERE s.workspace_id = ? AND (s.effective_public OR s.policy_public IS NULL OR s.read_errors <> '[]'::jsonb
	         OR (s.account_block->>'known') IS DISTINCT FROM 'true' OR (s.bucket_block->>'known') IS DISTINCT FROM 'true')
	   ORDER BY s.bucket_arn`, ws).Scan(&rows).Error; err != nil {
		return nil, err
	}
	var out []exposureFinding
	for _, b := range rows {
		conn := b.ConnectorID
		var actions, readErrors []string
		_ = json.Unmarshal([]byte(b.PublicPolicyActions), &actions)
		_ = json.Unmarshal([]byte(b.ReadErrors), &readErrors)
		p := awsdiscovery.BucketPublicPosture{Name: b.BucketName, ARN: b.BucketARN, Region: b.Region, PolicyPublic: b.PolicyPublic,
			ACLKnown: true, ACLPublicRead: b.ACLPublicRead, ACLPublicWrite: b.ACLPublicWrite, PublicPolicyActions: actions}
		_ = json.Unmarshal([]byte(b.AccountBlock), &p.Account) // unreadable: unknown
		_ = json.Unmarshal([]byte(b.BucketBlock), &p.Bucket)
		for _, e := range readErrors {
			if strings.HasPrefix(e, "s3:GetBucketAcl") {
				p.ACLKnown = false
			}
		}
		awsdiscovery.EvaluateBucketPublic(&p)
		if p.Verdict == awsdiscovery.BucketUnknown {
			out = append(out, exposureFinding{Kind: ExposurePublicS3, Fingerprint: b.BucketARN, ConnectorID: &conn, Account: b.AccountID,
				Region: b.Region, ResourceType: "s3_bucket", Ref: b.BucketARN, Name: b.BucketName, Undetermined: true,
				Title: "Could not read whether bucket " + b.BucketName + " is public",
				Why:   strings.Join(p.UnknownReasons, "; ")})
			continue
		}
		if !p.EffectivePublic {
			continue
		}
		via := p.PublicVia
		b.Access = p.Access
		what := "read"
		if b.Access == "write" {
			what = "write to"
		}
		reach := ExposureReach{Known: true, Source: "s3_public_posture", Statement: reachStatement, Classes: []string{},
			Resources: []ExposureReachResource{}, CrownJewels: []ExposureReachResource{}, Notes: []string{}}
		cl := []string{ActionClassRead}
		if b.Access == "write" {
			cl = []string{ActionClassDelete, ActionClassRead, ActionClassWrite}
		}
		reach.Classes = cl
		rr := ExposureReachResource{Ref: b.BucketARN, Name: b.BucketName, Classes: cl, CrownJewel: b.CrownJewel, Path: "public " + strings.Join(via, " and ")}
		reach.Resources = append(reach.Resources, rr)
		if b.CrownJewel {
			reach.CrownJewels = append(reach.CrownJewels, rr)
		}
		out = append(out, exposureFinding{Kind: ExposurePublicS3, Fingerprint: b.BucketARN, Severity: SeverityPublicBucket(b.Access, b.CrownJewel), Last: b.LastSeenAt,
			ConnectorID: &conn, Account: b.AccountID, Region: b.Region, ResourceType: "s3_bucket", Ref: b.BucketARN, Name: b.BucketName,
			Title: "Bucket " + b.BucketName + " is public",
			Why: fmt.Sprintf("Anyone can %s this bucket through its public %s. Neither the account's nor the bucket's Block Public Access setting stops it.",
				what, strings.Join(via, " and ")),
			Evidence: map[string]any{"account_block": json.RawMessage(rawOr(b.AccountBlock, "{}")), "bucket_block": json.RawMessage(rawOr(b.BucketBlock, "{}")),
				"policy_public": b.PolicyPublic, "acl_public_read": b.ACLPublicRead, "acl_public_write": b.ACLPublicWrite,
				"public_policy_actions": nonNilStrings(actions), "public_statements": rawOr(b.PublicStatements, "[]"), "public_via": nonNilStrings(via),
				"source": "s3:GetAccountPublicAccessBlock, GetBucketPublicAccessBlock, GetBucketPolicyStatus, GetBucketAcl"},
			Reaches: reach,
			Fix: map[string]any{"kind": "remediation", "remediation_kind": RemediationS3BlockPublic,
				"target":      RemediationTarget{Provider: "aws", Ref: b.BucketARN},
				"description": "Turn on all four Block Public Access settings for the bucket. Undoing this restores the settings it has now."}})
	}
	return out, nil
}

/* --------------------------------- old keys -------------------------------- */

// evaluateOldKeys finds the old or unused keys on crown-jewel paths.
//
// DECISION N3-5 (PR #114 review §2): "old" is computed here from the key's
// own create date (cloud_secret.created_at, from the credential report /
// ListAccessKeys the scan already collects): created more than 90 days ago
// = not rotated for 90 days. Before, it was W7's open overdue_key finding,
// so a key the identity sweep had not (yet) flagged, or whose finding was
// closed, was never old. "Unused" is the key's last use (credential report
// / GetAccessKeyLastUsed): none for 90 days, or none recorded and created
// more than 90 days ago. The W7 finding is only cited as evidence, and
// stands in for the age when the create date was not collected.
func evaluateOldKeys(tx *gorm.DB, ws uuid.UUID, now time.Time) ([]exposureFinding, string, error) {
	cutoff := now.Add(-ExposureKeyAge)
	type keyRow struct {
		NativeID    string
		ConnectorID uuid.UUID
		CreatedAt   *time.Time
		LastUsedAt  *time.Time
		IdentityARN string
		AccountID   string
		LastSeenAt  time.Time
		FindingID   *uuid.UUID
	}
	finding := `NULL::uuid`
	if remHasRelation(tx, "agent_hygiene_finding") {
		finding = `(SELECT f.id FROM agent_hygiene_finding f WHERE f.workspace_id = s.workspace_id AND f.kind = 'overdue_key'
		    AND f.subject_key = s.native_id AND f.state = 'open' LIMIT 1)`
	}
	var keys []keyRow
	// Old: created more than 90 days ago (N3-5; the W7 finding only when
	// the create date is unknown). Unused: no recorded use for 90 days.
	if err := tx.Raw(`SELECT * FROM (SELECT s.native_id, s.connector_id, s.created_at, s.last_used_at, i.native_id AS identity_arn,
	        c.scope_id AS account_id, s.last_seen_at, `+finding+` AS finding_id
	    FROM cloud_secret s
	    JOIN cloud_identity i ON i.workspace_id = s.workspace_id AND i.id = s.identity_id
	    JOIN cloud_connector c ON c.workspace_id = s.workspace_id AND c.id = s.connector_id
	   WHERE s.workspace_id = ? AND s.kind = 'access_key' AND s.status = 'active') k
	   WHERE (k.created_at IS NOT NULL AND k.created_at < ?) OR (k.last_used_at IS NOT NULL AND k.last_used_at < ?)
	      OR (k.created_at IS NULL AND k.finding_id IS NOT NULL)
	   ORDER BY k.native_id`, ws, cutoff, cutoff).Scan(&keys).Error; err != nil {
		return nil, "", err
	}
	if len(keys) == 0 {
		return nil, "", nil
	}
	var arns []string
	for _, k := range keys {
		arns = append(arns, k.IdentityARN)
	}
	reach, err := exposureReachSource().Reach(tx, ws, arns)
	if err != nil {
		return nil, "", err
	}
	var out []exposureFinding
	noJewels := 0
	for _, k := range keys {
		r := reachOf(reach, k.IdentityARN)
		if len(r.CrownJewels) == 0 {
			noJewels++
			continue
		}
		conn := k.ConnectorID
		var reasons []string
		ev := map[string]any{"access_key_id": k.NativeID, "identity_arn": k.IdentityARN, "created_at": k.CreatedAt, "last_used_at": k.LastUsedAt,
			"threshold_days": int(ExposureKeyAge.Hours() / 24)}
		switch {
		case k.CreatedAt != nil && k.CreatedAt.Before(cutoff):
			reasons = append(reasons, fmt.Sprintf("not rotated for %d days (created %s)", int(now.Sub(*k.CreatedAt).Hours()/24),
				k.CreatedAt.UTC().Format("2006-01-02")))
			ev["old"] = true
		case k.CreatedAt == nil && k.FindingID != nil:
			reasons = append(reasons, "not rotated for more than 90 days (the identity sweep's finding; the create date was not collected)")
			ev["old"] = true
		}
		if k.FindingID != nil {
			ev["overdue_key_finding_id"] = *k.FindingID
		}
		if k.CreatedAt != nil {
			ev["age_source"] = "key_created_at"
		} else {
			ev["age_source"] = "identity_sweep"
		}
		if k.LastUsedAt != nil && k.LastUsedAt.Before(cutoff) {
			reasons = append(reasons, fmt.Sprintf("unused since %s", k.LastUsedAt.UTC().Format("2006-01-02")))
		} else if k.LastUsedAt == nil && k.CreatedAt != nil && k.CreatedAt.Before(cutoff) {
			reasons = append(reasons, "no recorded use in 90 days")
		}
		if k.CreatedAt != nil {
			ev["age_days"] = int(now.Sub(*k.CreatedAt).Hours() / 24)
		}
		names := make([]string, 0, len(r.CrownJewels))
		for _, j := range r.CrownJewels {
			names = append(names, nonEmptyStr(j.Name, j.Ref))
		}
		user := k.IdentityARN[strings.LastIndex(k.IdentityARN, "/")+1:]
		out = append(out, exposureFinding{Kind: ExposureOldAccessKey, Fingerprint: k.NativeID, Severity: SeverityOldKey(r), ConnectorID: &conn, Last: k.LastSeenAt,
			Account: k.AccountID, ResourceType: "iam_access_key", Ref: k.NativeID, Name: user,
			Title: "Old access key " + k.NativeID + " of " + user + " reaches crown jewels",
			Why: fmt.Sprintf("Key %s of %s is %s, and %s can reach what matters most: %s. A long-term key that leaks works until someone turns it off.",
				k.NativeID, user, strings.Join(reasons, " and "), user, strings.Join(names, ", ")),
			Evidence: ev, Reaches: r,
			Fix: map[string]any{"kind": "remediation", "remediation_kind": RemediationRotateIAMKey,
				"target":      RemediationTarget{Provider: "aws", Ref: k.IdentityARN, Detail: map[string]any{"access_key_id": k.NativeID}},
				"description": "Rotate the key: the new one is handed over in a secret. If nothing uses the key, stop it instead."}})
	}
	note := ""
	if noJewels > 0 {
		note = fmt.Sprintf("%s: %d old or unused key(s) are on identities that reach no classified crown jewel and are not exposures", ExposureOldAccessKey, noJewels)
	}
	return out, note, nil
}

/* ------------------------------- log searches ------------------------------ */

func evaluateLogSearches(tx *gorm.DB, ws uuid.UUID, src LogSecretSearchSource, now time.Time) ([]exposureFinding, error) {
	obs, err := src.Observations(tx, ws, now.Add(-ExposureLogSearchWindow))
	if err != nil {
		return nil, err
	}
	type agg struct {
		o        LogSecretSearchObservation
		alerts   map[string]bool
		classes  map[string]bool
		searches int
	}
	by := map[string]*agg{}
	for _, o := range obs {
		a := by[o.LogGroupARN]
		if a == nil {
			a = &agg{o: o, alerts: map[string]bool{}, classes: map[string]bool{}}
			by[o.LogGroupARN] = a
		}
		a.alerts[o.AlertID.String()] = true
		for _, c := range o.QueryClasses {
			a.classes[c] = true
		}
		a.searches += o.Searches
		if o.Outcome == "succeeded" {
			a.o.Outcome = "succeeded"
		}
		if o.FirstSeen.Before(a.o.FirstSeen) {
			a.o.FirstSeen = o.FirstSeen
		}
		if o.LastSeen.After(a.o.LastSeen) {
			a.o.LastSeen, a.o.Principal = o.LastSeen, o.Principal
		}
	}
	keys := make([]string, 0, len(by))
	for k := range by {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []exposureFinding
	for _, lg := range keys {
		a := by[lg]
		sev, result := "medium", "AWS refused the search."
		if a.o.Outcome == "succeeded" {
			sev, result = "high", "The search succeeded."
		}
		name := lg
		if i := strings.Index(lg, ":log-group:"); i >= 0 {
			name = strings.TrimSuffix(lg[i+len(":log-group:"):], ":*")
		}
		out = append(out, exposureFinding{Kind: ExposureLogSearched, Fingerprint: lg, Severity: sev, ConnectorID: a.o.ConnectorID, First: a.o.FirstSeen, Last: a.o.LastSeen,
			Account: a.o.AccountID, Region: a.o.Region, ResourceType: "log_group", Ref: lg, Name: name,
			Title: "Log group " + name + " was searched for secrets",
			Why: fmt.Sprintf("%s searched this log group for text that looks like credentials. %s AuthSec doesn't read logs, so it can't say "+
				"whether a secret was there to find.", nonEmptyStr(roleNameOfARN(a.o.Principal), "An identity"), result),
			Evidence: map[string]any{"rule": LogSecretSearchRule, "alert_ids": sortedKeys(a.alerts), "searches": a.searches,
				"outcome": a.o.Outcome, "query_classes": sortedKeys(a.classes), "first_seen": a.o.FirstSeen, "last_seen": a.o.LastSeen,
				"label": "observed attacker interest", "claim": "searched for secrets, not secrets exposed"},
			Reaches: ExposureReach{Known: true, Source: "log_group", Statement: reachStatement, Classes: []string{ActionClassRead},
				Resources:   []ExposureReachResource{{Ref: lg, Name: name, Classes: []string{ActionClassRead}, Path: "logs search by the alert's identity"}},
				CrownJewels: []ExposureReachResource{}, Notes: []string{}},
			Fix: map[string]any{"kind": "recommendation", "description": "Stop the search, then make sure these logs hold no credentials. AuthSec never reads or deletes them.",
				"steps": []string{
					"If the search wasn't expected, stop the identity that made it, from its alert.",
					"Check whether credentials are written to this log group, and rotate any you find.",
					"Stop writing credentials to it, and allow logs:FilterLogEvents and logs:StartQuery only for the identities that need them.",
				}}})
	}
	return out, nil
}

/* ------------------------------ accept, reopen ----------------------------- */

type exposureAcceptPayload struct {
	ExposureID uuid.UUID  `json:"exposure_id"`
	Until      *time.Time `json:"until,omitempty"`
}

// ExposureAcceptResult is POST /exposures/:id/accept's answer.
type ExposureAcceptResult struct {
	Exposure      *ExposureView      `json:"exposure"`
	PendingChange *PendingChangeView `json:"pending_change,omitempty"`
	BreakGlass    bool               `json:"break_glass"`
}

// AcceptExposure is POST /exposures/:id/accept (tier 3, DECISION C6-8:
// accepting a risk is a suppression): a second person holding
// governance:approve approves it through pending change exposure.accept;
// when the requester is the workspace's only approver it applies at once as
// break-glass, with a review due in 24 h.
func AcceptExposure(ctx context.Context, db *gorm.DB, ws, id, actor uuid.UUID, reason string, until *time.Time, now time.Time) (*ExposureAcceptResult, error) {
	if err := RequireExposures(db); err != nil {
		return nil, err
	}
	if err := CheckTier3Requester(ctx); err != nil {
		return nil, err
	}
	reason, err := checkReason("reason", reason, 2000)
	if err != nil {
		return nil, err
	}
	if until != nil {
		u := until.UTC()
		if !u.After(now) || u.After(now.Add(exposureMaxAcceptDays*24*time.Hour)) {
			return nil, GovBadParam("until", "until must be in the future and within 365 days.")
		}
		until = &u
	}
	res := &ExposureAcceptResult{}
	err = tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
		e, err := readExposure(tx, ws, id, true)
		if err != nil {
			return err
		}
		if e.Status != ExposureOpen {
			return govConflict("exposure_state", "Only an open exposure can be accepted.", map[string]any{"status": e.Status})
		}
		payload := exposureAcceptPayload{ExposureID: id, Until: until}
		target := "exposure:" + id.String()
		alone, err := BreakGlassAllowed(ctx, tx, ws, actor)
		if err != nil {
			return err
		}
		if alone {
			pc, err := insertBreakGlassChangeTx(tx, ws, PendingChangeKindExpAcc, target, payload, reason, actor, now)
			if err != nil {
				return err
			}
			v := pc.view()
			res.PendingChange, res.BreakGlass = &v, true
			if err := markExposureAccepted(tx, ws, id, actor, until, pc.ID, "accepted alone (break-glass): "+reason, now); err != nil {
				return err
			}
		} else {
			pc, err := insertPendingChangeTx(tx, ws, PendingChangeKindExpAcc, target, payload, reason, actor, now)
			if err != nil {
				return err
			}
			v := pc.view()
			res.PendingChange = &v
			if err := tx.Exec(`UPDATE exposure SET pending_change_id = ?, updated_at = now() WHERE workspace_id = ? AND id = ?`, pc.ID, ws, id).Error; err != nil {
				return err
			}
			if err := appendGovEvent(tx, ws, GovEventExposureAcceptAsked, models.GovActorUser, actor.String(), govEventRefs{},
				map[string]any{"exposure_id": id, "pending_change_id": pc.ID, "until": until}); err != nil {
				return err
			}
		}
		res.Exposure, err = readExposure(tx, ws, id, false)
		return err
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

func markExposureAccepted(tx *gorm.DB, ws, id, by uuid.UUID, until *time.Time, pc uuid.UUID, reason string, now time.Time) error {
	if err := tx.Exec(`UPDATE exposure SET status = 'accepted', accepted_by = ?, accepted_at = ?, accepted_until = ?, pending_change_id = ?,
	        status_reason = ?, updated_at = now() WHERE workspace_id = ? AND id = ?`, by, now, until, pc, truncate(reason, 2000), ws, id).Error; err != nil {
		return err
	}
	return appendGovEvent(tx, ws, GovEventExposureAccepted, models.GovActorUser, by.String(), govEventRefs{},
		map[string]any{"exposure_id": id, "pending_change_id": pc, "until": until})
}

// applyExposureAccept is the pending change applier: a second person
// approved the acceptance.
func applyExposureAccept(tx *gorm.DB, ws uuid.UUID, pc *pendingChangeRow) (func(), error) {
	var p exposureAcceptPayload
	if err := json.Unmarshal([]byte(pc.Payload), &p); err != nil {
		return nil, fmt.Errorf("pending change %s: payload: %w", pc.ID, err)
	}
	e, err := readExposure(tx, ws, p.ExposureID, true)
	if err != nil {
		return nil, err
	}
	if e.Status != ExposureOpen || e.PendingChange == nil || *e.PendingChange != pc.ID {
		return nil, govConflict("change_stale", "The exposure no longer waits for this acceptance; reject it.", map[string]any{"status": e.Status})
	}
	if pc.ApprovedBy == nil || *pc.ApprovedBy == pc.RequestedBy {
		return nil, govErr(http.StatusForbidden, GovCodeSelfApproval, "You asked to accept this exposure; another approver must decide.", nil)
	}
	now := time.Now().UTC()
	if p.Until != nil && !p.Until.After(now) {
		return nil, govConflict("change_stale", "The acceptance's end date has passed; reject it.", nil)
	}
	return nil, markExposureAccepted(tx, ws, p.ExposureID, *pc.ApprovedBy, p.Until, pc.ID, "accepted: "+pc.Reason, now)
}

// ReopenExposure is POST /exposures/:id/reopen (tier 1: it tightens): an
// accepted exposure is open again.
func ReopenExposure(ctx context.Context, db *gorm.DB, ws, id, actor uuid.UUID, reason string) (*ExposureView, error) {
	if err := RequireExposures(db); err != nil {
		return nil, err
	}
	reason = strings.TrimSpace(reason)
	if len(reason) > 2000 {
		return nil, GovBadParam("reason", "reason is too long.")
	}
	var out *ExposureView
	err := tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
		e, err := readExposure(tx, ws, id, true)
		if err != nil {
			return err
		}
		if e.Status != ExposureAccepted {
			return govConflict("exposure_state", "Only an accepted exposure can be reopened.", map[string]any{"status": e.Status})
		}
		if err := tx.Exec(`UPDATE exposure SET status = 'open', accepted_at = NULL, accepted_by = NULL, accepted_until = NULL,
		        status_reason = ?, updated_at = now() WHERE workspace_id = ? AND id = ?`, truncate("reopened: "+reason, 2000), ws, id).Error; err != nil {
			return err
		}
		if err := appendGovEvent(tx, ws, GovEventExposureReopened, models.GovActorUser, actor.String(), govEventRefs{},
			map[string]any{"exposure_id": id, "reason": reason}); err != nil {
			return err
		}
		out, err = readExposure(tx, ws, id, false)
		return err
	})
	return out, err
}

/* --------------------------- Cognito inventory read ------------------------ */

// CognitoInventoryView is GET /exposures/cognito: the pools and the roles
// they hand out, with the audience and the role's identity in discovery.
type CognitoInventoryView struct {
	UserPools     []map[string]any `json:"user_pools"`
	IdentityPools []map[string]any `json:"identity_pools"`
}

// GetCognitoInventory reads ws's Cognito inventory.
func GetCognitoInventory(ctx context.Context, db *gorm.DB, ws uuid.UUID) (*CognitoInventoryView, error) {
	if err := RequireExposures(db); err != nil {
		return nil, err
	}
	out := &CognitoInventoryView{UserPools: []map[string]any{}, IdentityPools: []map[string]any{}}
	err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		var ups []struct {
			ConnectorID      uuid.UUID
			AccountID        string
			Region           string
			PoolID           string
			ARN              string
			Name             string
			SelfSignUp       bool
			MfaConfiguration string
			EstimatedUsers   *int
			Attrs            string
			LastSeenAt       time.Time
		}
		if err := tx.Raw(`SELECT connector_id, account_id, region, pool_id, arn, name, self_sign_up, mfa_configuration, estimated_users,
		        attrs::text AS attrs, last_seen_at FROM cloud_cognito_user_pool WHERE workspace_id = ?
		      AND `+notRemovedConnectorSQL("cloud_cognito_user_pool", "connector_id")+` ORDER BY arn LIMIT 2000`, ws).Scan(&ups).Error; err != nil {
			return err
		}
		for _, u := range ups {
			out.UserPools = append(out.UserPools, map[string]any{"connector_id": u.ConnectorID, "account_id": u.AccountID, "region": u.Region,
				"pool_id": u.PoolID, "arn": u.ARN, "name": u.Name, "self_sign_up": u.SelfSignUp, "mfa_configuration": u.MfaConfiguration,
				"estimated_users": u.EstimatedUsers, "attrs": json.RawMessage(rawOr(u.Attrs, "{}")), "last_seen_at": u.LastSeenAt.UTC()})
		}
		var ips []struct {
			ID                   uuid.UUID
			ConnectorID          uuid.UUID
			AccountID            string
			Region               string
			PoolID               string
			ARN                  string
			Name                 string
			AllowUnauthenticated bool
			AllowClassicFlow     bool
			Providers            string
			RoleMappings         string
			RolesError           string
			LastSeenAt           time.Time
		}
		if err := tx.Raw(`SELECT id, connector_id, account_id, region, pool_id, arn, name, allow_unauthenticated, allow_classic_flow,
		        providers::text AS providers, role_mappings::text AS role_mappings, roles_error, last_seen_at
		    FROM cloud_cognito_identity_pool WHERE workspace_id = ?
		     AND `+notRemovedConnectorSQL("cloud_cognito_identity_pool", "connector_id")+` ORDER BY arn LIMIT 2000`, ws).Scan(&ips).Error; err != nil {
			return err
		}
		var roles []struct {
			IdentityPoolRowID uuid.UUID
			RoleKind          string
			RoleARN           string
			Audience          string
			ViaUserPools      string
			IdentityID        *uuid.UUID
		}
		// The role's identity is re-resolved by ARN: a role discovered after
		// the pool was read is linked too.
		if err := tx.Raw(`SELECT r.identity_pool_row_id, r.role_kind, r.role_arn, r.audience, r.via_user_pools::text AS via_user_pools,
		        COALESCE(r.identity_id, (SELECT ci.id FROM cloud_identity ci WHERE ci.workspace_id = r.workspace_id AND ci.native_id = r.role_arn LIMIT 1)) AS identity_id
		    FROM cloud_cognito_identity_pool_role r WHERE r.workspace_id = ? ORDER BY r.role_kind, r.role_arn`, ws).Scan(&roles).Error; err != nil {
			return err
		}
		byPool := map[uuid.UUID][]map[string]any{}
		for _, r := range roles {
			byPool[r.IdentityPoolRowID] = append(byPool[r.IdentityPoolRowID], map[string]any{"role_kind": r.RoleKind, "role_arn": r.RoleARN,
				"audience": r.Audience, "via_user_pools": json.RawMessage(rawOr(r.ViaUserPools, "[]")), "identity_id": r.IdentityID})
		}
		for _, p := range ips {
			rs := byPool[p.ID]
			if rs == nil {
				rs = []map[string]any{}
			}
			out.IdentityPools = append(out.IdentityPools, map[string]any{"connector_id": p.ConnectorID, "account_id": p.AccountID,
				"region": p.Region, "pool_id": p.PoolID, "arn": p.ARN, "name": p.Name, "allow_unauthenticated": p.AllowUnauthenticated,
				"allow_classic_flow": p.AllowClassicFlow, "providers": json.RawMessage(rawOr(p.Providers, "[]")),
				"role_mappings": json.RawMessage(rawOr(p.RoleMappings, "[]")), "roles": rs, "roles_error": p.RolesError,
				"last_seen_at": p.LastSeenAt.UTC()})
		}
		return nil
	})
	return out, err
}

// ExposureScanState is one connector's last exposure scan.
type ExposureScanState struct {
	ConnectorID    uuid.UUID       `json:"connector_id" gorm:"column:connector_id"`
	RequestedAt    *time.Time      `json:"requested_at" gorm:"column:requested_at"`
	LastStartedAt  *time.Time      `json:"last_started_at" gorm:"column:last_started_at"`
	LastFinishedAt *time.Time      `json:"last_finished_at" gorm:"column:last_finished_at"`
	Running        bool            `json:"running" gorm:"column:running"`
	Coverage       json.RawMessage `json:"coverage" gorm:"-"`
	CoverageText   string          `json:"-" gorm:"column:coverage"`
	Error          string          `json:"error" gorm:"column:error"`
}

// ListExposureScanStates is GET /exposures/scans.
func ListExposureScanStates(ctx context.Context, db *gorm.DB, ws uuid.UUID) ([]ExposureScanState, error) {
	if err := RequireExposures(db); err != nil {
		return nil, err
	}
	var out []ExposureScanState
	err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		return tx.Raw(`SELECT connector_id, requested_at, last_started_at, last_finished_at, (lease_until IS NOT NULL AND lease_until > now()) AS running,
		        coverage::text AS coverage, error FROM exposure_scan_state WHERE workspace_id = ?
		     AND `+notRemovedConnectorSQL("exposure_scan_state", "connector_id")+` ORDER BY connector_id`, ws).Scan(&out).Error
	})
	for i := range out {
		out[i].Coverage = rawOr(out[i].CoverageText, "{}")
	}
	if out == nil {
		out = []ExposureScanState{}
	}
	return out, err
}
