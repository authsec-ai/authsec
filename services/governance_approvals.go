package services

import (
	"context"
	"log"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

// One approvals inbox (SPEC-secops-backend-upgrade.md P3, W5) over the
// second-person mechanisms, each of which keeps its own table and its own
// approve / reject routes (second_person.go lists them). Containment release
// requests joined in A1 (SPEC-authsec-iga-backend.md §5.0, DECISION A1-5)
// once their path was traced: producer AgentContain.RequestRelease (POST
// /containments/:id/release and /holds/:case/release write
// agent_containment_release_request), authorization requireApproverTx
// (CheckApprover since A1-4), and the queries below. Case holds are not a
// kind: adding a hold is a one-person tier-1 action, and RELEASING one is a
// release request (subkind hold_release). Gateway holds are out of scope.
//
//	GET  /api/iga/v1/approvals                    pending requests of every kind
//	GET  /api/iga/v1/approvals/reviews            break-glass changes whose review is due or overdue
//	POST /api/iga/v1/approvals/reviews/:kind/:id  record the review (a second person)
//
// Every statement runs under row-level security for the token's workspace;
// another workspace's request is never listed and its id is 404.
//
// RunBreakGlassReviewWorker raises one governance.review_overdue event (and
// one operator alert for the person who applied it) per break-glass change
// whose review is overdue, of every kind.

// Approval kinds (the inbox's "kind").
const (
	ApprovalKindPendingChange   = "pending_change"
	ApprovalKindRuleVersion     = "detection_rule_version"
	ApprovalKindSuppression     = "alert_suppression"
	ApprovalKindCoverageDeclare = "coverage_declaration"
	ApprovalKindAuditChange     = "audit_change"
	ApprovalKindAgentChange     = "agent_change"
	ApprovalKindHistoryChange   = "history_change"
	// ApprovalKindContainmentRelease is agent_containment_release_request
	// (W2, migration 194): subkind containment_release (no case holds the
	// stop) or hold_release (one case's hold). Its routes are under the
	// containment, so its links name both ids.
	ApprovalKindContainmentRelease = "containment_release"
)

// Events of the inbox and the worker.
const (
	GovCatSecondPerson         = "second_person"
	GovEventReviewOverdue      = "governance.review_overdue"
	GovEventBreakGlassReviewed = "governance.break_glass_reviewed"
	BreakGlassReviewInterval   = 15 * time.Minute
	breakGlassReviewWorkerName = "breakglass-review-worker"
	breakGlassReviewKillSwitch = "AUTHSEC_DISABLE_BREAKGLASS_REVIEW_WORKER"
)

func init() {
	GovEventVocabulary = append(GovEventVocabulary,
		GovEventKind{GovEventReviewOverdue, GovCatSecondPerson, "", "A break-glass change (applied alone by the workspace's only approver) was not reviewed by a second person within 24 hours."},
		GovEventKind{GovEventBreakGlassReviewed, GovCatSecondPerson, "", "A second person reviewed a break-glass change."},
	)
}

// approvalKindSpec says where a kind lives and how its rows read.
type approvalKindSpec struct {
	table string
	// pending selects the kind's open requests: kind, subkind, id, target,
	// reason, requested_by, requested_at, expires_at (ws, now bound), and the
	// subject_* columns of governance_approval_subjects.go.
	pending string
	// breakGlass selects the kind's unreviewed break-glass rows: kind,
	// subkind, id, target, reason, requested_by, requested_at, review_due_at
	// (ws bound), and the subject_* columns.
	breakGlass string
	// requester is the requester's column.
	requester string
	approve   string // route of the kind's own approve (and reject) under /api/iga/v1
	reject    string
}

var approvalKinds = map[string]approvalKindSpec{
	ApprovalKindPendingChange: {
		table: "pending_change", requester: "requested_by",
		pending: `SELECT 'pending_change' AS kind, kind AS subkind, id, target_ref AS target, reason, requested_by, requested_at, expires_at,
		                     ` + pendingChangeSubject + `, ` + pendingChangePlanner + ` AS planned_by
		            FROM pending_change WHERE workspace_id = ? AND state = 'pending' AND expires_at > ?`,
		breakGlass: `SELECT 'pending_change' AS kind, kind AS subkind, id, target_ref AS target, reason, requested_by, requested_at, review_due_at,
		                        ` + pendingChangeSubject + `
		               FROM pending_change WHERE workspace_id = ? AND break_glass AND reviewed_at IS NULL AND review_due_at IS NOT NULL`,
		approve: "/pending-changes/%s/approve", reject: "/pending-changes/%s/reject",
	},
	ApprovalKindRuleVersion: {
		table: "agent_detection_rule_version", requester: "proposed_by",
		pending: `SELECT 'detection_rule_version' AS kind, 'rule_change' AS subkind, id, 'alert-settings v' || version_no AS target,
		                 reason, proposed_by AS requested_by, proposed_at AS requested_at, NULL::timestamptz AS expires_at,
		                     ` + ruleVersionSubject + `
		            FROM agent_detection_rule_version WHERE workspace_id = ? AND state = 'proposed' AND ?::timestamptz IS NOT NULL`,
		breakGlass: `SELECT 'detection_rule_version' AS kind, 'rule_change' AS subkind, id, 'alert-settings v' || version_no AS target,
		                    reason, proposed_by AS requested_by, proposed_at AS requested_at, review_due_at,
		                        ` + ruleVersionSubject + `
		               FROM agent_detection_rule_version WHERE workspace_id = ? AND break_glass AND reviewed_at IS NULL AND review_due_at IS NOT NULL`,
		approve: "/agent-runtime/alert-settings/versions/%s/approve", reject: "/agent-runtime/alert-settings/versions/%s/reject",
	},
	ApprovalKindSuppression: {
		table: "agent_alert_suppression", requester: "requested_by",
		pending: `SELECT 'alert_suppression' AS kind, CASE WHEN renewal_of IS NULL THEN 'suppression' ELSE 'renewal' END AS subkind, id,
		                 identity_id::text || '/' || detection AS target, reason, requested_by, requested_at, NULL::timestamptz AS expires_at,
		                 identity_id AS concerns_identity,
		                     ` + suppressionSubject + `
		            FROM agent_alert_suppression WHERE workspace_id = ? AND state = 'proposed' AND ?::timestamptz IS NOT NULL`,
		breakGlass: `SELECT 'alert_suppression' AS kind, CASE WHEN renewal_of IS NULL THEN 'suppression' ELSE 'renewal' END AS subkind, id,
		                    identity_id::text || '/' || detection AS target, reason, requested_by, requested_at, review_due_at,
		                    identity_id AS concerns_identity,
		                        ` + suppressionSubject + `
		               FROM agent_alert_suppression WHERE workspace_id = ? AND break_glass AND reviewed_at IS NULL AND review_due_at IS NOT NULL`,
		approve: "/agent-runtime/suppressions/%s/approve", reject: "/agent-runtime/suppressions/%s/reject",
	},
	ApprovalKindCoverageDeclare: {
		table: "agent_capability_declaration", requester: "requested_by",
		pending: `SELECT 'coverage_declaration' AS kind, 'gap_declaration' AS subkind, id, capability_state_id::text AS target, reason,
		                 requested_by, requested_at, NULL::timestamptz AS expires_at,
		                     ` + coverageSubject + `
		            FROM agent_capability_declaration WHERE workspace_id = ? AND state = 'pending' AND ?::timestamptz IS NOT NULL`,
		breakGlass: `SELECT 'coverage_declaration' AS kind, 'gap_declaration' AS subkind, id, capability_state_id::text AS target, reason,
		                    requested_by, requested_at, review_due_at,
		                        ` + coverageSubject + `
		               FROM agent_capability_declaration WHERE workspace_id = ? AND break_glass AND reviewed_at IS NULL AND review_due_at IS NOT NULL`,
		approve: "/coverage/declarations/%s/approve", reject: "/coverage/declarations/%s/reject",
	},
	ApprovalKindAuditChange: {
		table: "audit_governance_change", requester: "requested_by",
		pending: `SELECT 'audit_change' AS kind, kind AS subkind, id, target, reason, requested_by, requested_at, expires_at,
		                     ` + auditChangeSubject + `
		            FROM audit_governance_change WHERE workspace_id = ? AND status = 'pending' AND expires_at > ?`,
		breakGlass: `SELECT 'audit_change' AS kind, kind AS subkind, id, target, reason, requested_by, requested_at, review_due_at,
		                        ` + auditChangeSubject + `
		               FROM audit_governance_change WHERE workspace_id = ? AND break_glass AND reviewed_at IS NULL AND review_due_at IS NOT NULL`,
		approve: "/audit/changes/%s/approve", reject: "/audit/changes/%s/reject",
	},
	ApprovalKindAgentChange: {
		table: "agent_pending_change", requester: "requested_by",
		pending: `SELECT 'agent_change' AS kind, kind AS subkind, id, subject_id::text AS target, reason, requested_by, requested_at,
		                 NULL::timestamptz AS expires_at,
		                     ` + agentChangeSubject + `
		            FROM agent_pending_change WHERE workspace_id = ? AND state = 'pending' AND ?::timestamptz IS NOT NULL`,
		breakGlass: `SELECT 'agent_change' AS kind, kind AS subkind, id, subject_id::text AS target, reason, requested_by, requested_at, review_due_at,
		                        ` + agentChangeSubject + `
		               FROM agent_pending_change WHERE workspace_id = ? AND break_glass AND reviewed_at IS NULL AND review_due_at IS NOT NULL`,
		approve: "/agent-changes/%s/approve", reject: "/agent-changes/%s/reject",
	},
	// W9 history's own kind is declared with the history code
	// (iga_history_changes.go): the inbox is SecOps code and names no IGA
	// table in SQL (scripts/ci-iga-isolation-check.sh).
	ApprovalKindHistoryChange: historyApprovalKind,
	ApprovalKindContainmentRelease: {
		table: "agent_containment_release_request", requester: "requested_by",
		pending: `SELECT 'containment_release' AS kind, CASE WHEN case_id IS NULL THEN 'containment_release' ELSE 'hold_release' END AS subkind,
		                 id, containment_id::text AS target, reason, requested_by, requested_at, NULL::timestamptz AS expires_at,
		                 containment_id AS parent_id, case_id,
		                 ` + releaseConcernsIdentity + ` AS concerns_identity,
		                     ` + containmentReleaseSubject + `
		            FROM agent_containment_release_request WHERE workspace_id = ? AND state = 'pending' AND ?::timestamptz IS NOT NULL`,
		breakGlass: `SELECT 'containment_release' AS kind, CASE WHEN case_id IS NULL THEN 'containment_release' ELSE 'hold_release' END AS subkind,
		                    id, containment_id::text AS target, reason, requested_by, requested_at, review_due_at,
		                    containment_id AS parent_id, case_id,
		                    ` + releaseConcernsIdentity + ` AS concerns_identity,
		                        ` + containmentReleaseSubject + `
		               FROM agent_containment_release_request WHERE workspace_id = ? AND break_glass AND reviewed_at IS NULL AND review_due_at IS NOT NULL`,
		approve: "/agent-runtime/containments/%c/release-requests/%s/approve",
		reject:  "/agent-runtime/containments/%c/release-requests/%s/reject",
	},
}

// approvalKindOrder is the order kinds are read in (stable output).
var approvalKindOrder = []string{ApprovalKindPendingChange, ApprovalKindRuleVersion, ApprovalKindSuppression,
	ApprovalKindCoverageDeclare, ApprovalKindAuditChange, ApprovalKindAgentChange, ApprovalKindHistoryChange,
	ApprovalKindContainmentRelease}

// ApprovalKinds lists the inbox's kinds.
func ApprovalKinds() []string { return append([]string(nil), approvalKindOrder...) }

const approvalsBase = "/api/iga/v1"

// approvalLink fills a kind's route pattern: %s is the item's id, %c its
// parent's (a release request's containment).
func approvalLink(pattern string, id uuid.UUID, parent *uuid.UUID) string {
	out := strings.Replace(pattern, "%s", id.String(), 1)
	if parent != nil {
		out = strings.Replace(out, "%c", parent.String(), 1)
	}
	return approvalsBase + out
}

// ApprovalReviewLink is the shared review route of a break-glass item.
func ApprovalReviewLink(kind string, id uuid.UUID) string {
	return approvalsBase + "/approvals/reviews/" + kind + "/" + id.String()
}

// ApprovalLinks are the routes that act on an item.
type ApprovalLinks struct {
	Approve string `json:"approve,omitempty"`
	Reject  string `json:"reject,omitempty"`
	Review  string `json:"review,omitempty"`
	// Console is the absolute console page of the item (ConsoleLink, with
	// ws=): for a containment release request, the containment's page with
	// release=<request id> so the page opens that request (SPEC §5.4 item 4;
	// SecOps review fix F4). "" for kinds without a page, or without an origin.
	Console string `json:"console,omitempty"`
}

// ReleaseRequestParam names the release request on a containment's console
// page.
const ReleaseRequestParam = "release"

// ReleaseApprovalConsoleLink is the console page that answers a containment
// release request: the containment's page with release=<request id> and
// ws=<workspace> ("" without a console origin).
func ReleaseApprovalConsoleLink(ws, containmentID, requestID uuid.UUID) string {
	if containmentID == uuid.Nil || requestID == uuid.Nil {
		return ""
	}
	return ConsoleLink(ws, "/iga/agent-runtime/containments/"+containmentID.String()+"?"+ReleaseRequestParam+"="+requestID.String())
}

// approvalConsoleLink is an item's console page (release requests only).
func approvalConsoleLink(ws uuid.UUID, r approvalRow) string {
	if r.Kind != ApprovalKindContainmentRelease || r.ParentID == nil {
		return ""
	}
	return ReleaseApprovalConsoleLink(ws, *r.ParentID, r.ID)
}

// ApprovalItem is a pending second-person request in the inbox.
type ApprovalItem struct {
	Kind    string    `json:"kind"`
	Subkind string    `json:"subkind"`
	ID      uuid.UUID `json:"id"`
	Target  string    `json:"target"`
	// Subject is what the item acts on, by name (never an id).
	Subject     ApprovalSubject `json:"subject"`
	Reason      string          `json:"reason"`
	RequestedBy *uuid.UUID      `json:"requested_by"`
	RequestedAt time.Time       `json:"requested_at"`
	ExpiresAt   *time.Time      `json:"expires_at"`
	// ContainmentID and CaseID name a containment release request's stop and
	// the case whose hold it releases (kind containment_release only).
	ContainmentID *uuid.UUID `json:"containment_id,omitempty"`
	CaseID        *uuid.UUID `json:"case_id,omitempty"`
	// Decision is what the person asking may do with it; absent when the
	// caller is not a person.
	Decision *ApprovalDecision `json:"decision,omitempty"`
	Links    ApprovalLinks     `json:"links"`
}

// BreakGlassReviewItem is a break-glass change awaiting its review.
type BreakGlassReviewItem struct {
	Kind    string    `json:"kind"`
	Subkind string    `json:"subkind"`
	ID      uuid.UUID `json:"id"`
	Target  string    `json:"target"`
	// Subject is what the item acts on, by name (never an id).
	Subject     ApprovalSubject `json:"subject"`
	Reason      string          `json:"reason"`
	RequestedBy *uuid.UUID      `json:"requested_by"`
	RequestedAt time.Time       `json:"requested_at"`
	ReviewDueAt time.Time       `json:"review_due_at"`
	Overdue     bool            `json:"overdue"`
	// ContainmentID, CaseID and Decision: as on ApprovalItem.
	ContainmentID *uuid.UUID        `json:"containment_id,omitempty"`
	CaseID        *uuid.UUID        `json:"case_id,omitempty"`
	Decision      *ApprovalDecision `json:"decision,omitempty"`
	Links         ApprovalLinks     `json:"links"`
}

type approvalRow struct {
	Kind        string
	Subkind     string
	ID          uuid.UUID
	Target      string
	Reason      string
	RequestedBy *uuid.UUID
	RequestedAt time.Time
	ExpiresAt   *time.Time
	ReviewDueAt *time.Time
	ParentID    *uuid.UUID
	CaseID      *uuid.UUID
	SubjectName string
	SubjectKind string
	SubjectFrom string
	SubjectTo   string
	// PlannedBy is who planned the fix a pending change applies; the identity
	// a request concerns is ConcernsIdentity.
	PlannedBy        *uuid.UUID
	ConcernsIdentity *uuid.UUID
}

// ApprovalsService reads the inbox and records reviews.
type ApprovalsService struct {
	db  *gorm.DB
	now func() time.Time
}

// NewApprovalsService builds the service.
func NewApprovalsService(db *gorm.DB) *ApprovalsService {
	return &ApprovalsService{db: db, now: time.Now}
}

// WithClock replaces the clock (tests).
func (s *ApprovalsService) WithClock(now func() time.Time) *ApprovalsService {
	s.now = now
	return s
}

func approvalKindFilter(kind string) ([]string, error) {
	if kind == "" {
		return approvalKindOrder, nil
	}
	if _, ok := approvalKinds[kind]; !ok {
		return nil, GovBadParam("kind", "kind must be one of "+strings.Join(approvalKindOrder, ", ")+".")
	}
	return []string{kind}, nil
}

// Pending lists ws's open second-person requests of every kind (or one),
// oldest first: what a holder of governance:approve has to decide.
// Requests past their expiry are not listed (they can no longer be approved).
// Each says what viewer may do with it; uuid.Nil (not a person) leaves that out.
func (s *ApprovalsService) Pending(ctx context.Context, ws, viewer uuid.UUID, kind string) ([]ApprovalItem, error) {
	kinds, err := approvalKindFilter(kind)
	if err != nil {
		return nil, err
	}
	now := s.now().UTC()
	var rows []approvalRow
	var decisions []*ApprovalDecision
	err = tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		var err error
		if rows, err = pendingApprovalRows(tx, ws, kinds, now); err != nil {
			return err
		}
		decisions, err = approvalDecisions(ctx, tx, ws, viewer, rows)
		return err
	})
	if err != nil {
		return nil, err
	}
	out := make([]ApprovalItem, 0, len(rows))
	for i, r := range rows {
		spec := approvalKinds[r.Kind]
		out = append(out, ApprovalItem{Kind: r.Kind, Subkind: r.Subkind, ID: r.ID, Target: r.Target, Subject: r.subject(), Reason: r.Reason,
			RequestedBy: r.RequestedBy, RequestedAt: r.RequestedAt.UTC(), ExpiresAt: utcPtr(r.ExpiresAt),
			ContainmentID: r.ParentID, CaseID: r.CaseID, Decision: decisions[i],
			Links: ApprovalLinks{Approve: approvalLink(spec.approve, r.ID, r.ParentID), Reject: approvalLink(spec.reject, r.ID, r.ParentID),
				Console: approvalConsoleLink(ws, r)}})
	}
	return out, nil
}

// pendingApprovalRows reads the open requests of kinds, oldest first.
func pendingApprovalRows(tx *gorm.DB, ws uuid.UUID, kinds []string, now time.Time) ([]approvalRow, error) {
	var rows []approvalRow
	for _, k := range kinds {
		var part []approvalRow
		if err := tx.Raw(approvalKinds[k].pending, ws, now).Scan(&part).Error; err != nil {
			return nil, err
		}
		rows = append(rows, part...)
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].RequestedAt.Before(rows[j].RequestedAt) })
	return rows, nil
}

func breakGlassRows(tx *gorm.DB, ws uuid.UUID, kinds []string) ([]approvalRow, error) {
	var rows []approvalRow
	for _, k := range kinds {
		var part []approvalRow
		if err := tx.Raw(approvalKinds[k].breakGlass, ws).Scan(&part).Error; err != nil {
			return nil, err
		}
		rows = append(rows, part...)
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].ReviewDueAt.Before(*rows[j].ReviewDueAt) })
	return rows, nil
}

// Reviews lists ws's break-glass changes not yet reviewed, earliest due
// first; overdueOnly keeps those past their due time. viewer is as in Pending.
func (s *ApprovalsService) Reviews(ctx context.Context, ws, viewer uuid.UUID, kind string, overdueOnly bool) ([]BreakGlassReviewItem, error) {
	kinds, err := approvalKindFilter(kind)
	if err != nil {
		return nil, err
	}
	now := s.now().UTC()
	var rows []approvalRow
	var decisions []*ApprovalDecision
	err = tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		var err error
		if rows, err = breakGlassRows(tx, ws, kinds); err != nil {
			return err
		}
		decisions, err = approvalDecisions(ctx, tx, ws, viewer, rows)
		return err
	})
	if err != nil {
		return nil, err
	}
	out := make([]BreakGlassReviewItem, 0, len(rows))
	for i, r := range rows {
		overdue := r.ReviewDueAt.Before(now)
		if overdueOnly && !overdue {
			continue
		}
		out = append(out, BreakGlassReviewItem{Kind: r.Kind, Subkind: r.Subkind, ID: r.ID, Target: r.Target, Subject: r.subject(), Reason: r.Reason,
			RequestedBy: r.RequestedBy, RequestedAt: r.RequestedAt.UTC(), ReviewDueAt: r.ReviewDueAt.UTC(), Overdue: overdue,
			ContainmentID: r.ParentID, CaseID: r.CaseID, Decision: decisions[i],
			Links: ApprovalLinks{Review: ApprovalReviewLink(r.Kind, r.ID), Console: approvalConsoleLink(ws, r)}})
	}
	return out, nil
}

// ReviewKindHasOwnRoute reports whether a kind's break-glass review is
// recorded by its own service (coverage, audit, history, containment
// release), which the shared route delegates to.
func ReviewKindHasOwnRoute(kind string) bool {
	switch kind {
	case ApprovalKindCoverageDeclare, ApprovalKindAuditChange, ApprovalKindHistoryChange, ApprovalKindContainmentRelease:
		return true
	}
	return false
}

// IsApprovalKind reports whether kind is one of the inbox's kinds.
func IsApprovalKind(kind string) bool {
	_, ok := approvalKinds[kind]
	return ok
}

// ReviewBreakGlass records a second person's review of a break-glass change
// of a kind that has no review route of its own (pending_change,
// detection_rule_version, alert_suppression, agent_change). The reviewer
// passes CheckApprover; another workspace's id is 404.
func (s *ApprovalsService) ReviewBreakGlass(ctx context.Context, ws uuid.UUID, kind string, id, reviewer uuid.UUID, note string) (*BreakGlassReviewItem, error) {
	spec, ok := approvalKinds[kind]
	if !ok || ReviewKindHasOwnRoute(kind) {
		return nil, GovNotFound()
	}
	note = strings.TrimSpace(note)
	if len(note) > 1000 {
		return nil, GovBadParam("note", "note must be at most 1000 characters.")
	}
	now := s.now().UTC()
	var out *BreakGlassReviewItem
	err := tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		var cur []struct {
			BreakGlass  bool
			ReviewedAt  *time.Time
			RequestedBy *uuid.UUID
			IdentityID  *uuid.UUID
		}
		identity := "NULL::uuid"
		if kind == ApprovalKindSuppression {
			identity = "identity_id"
		}
		// The table and columns come from approvalKinds, never the request.
		if err := tx.Raw(`SELECT break_glass, reviewed_at, `+spec.requester+` AS requested_by, `+identity+` AS identity_id
		                    FROM `+spec.table+` WHERE workspace_id = ? AND id = ? FOR UPDATE`, ws, id).Scan(&cur).Error; err != nil {
			return err
		}
		if len(cur) == 0 {
			return GovNotFound()
		}
		c := cur[0]
		if !c.BreakGlass {
			return govConflict(GovCodeNotBreakGlass, "Only a break-glass change is reviewed after the fact.", nil)
		}
		if c.ReviewedAt != nil {
			return govConflict("already_reviewed", "The change was already reviewed.", nil)
		}
		var opts []SecondPersonOption
		if c.IdentityID != nil {
			opts = append(opts, ConcerningIdentities(*c.IdentityID))
		}
		if err := CheckApprover(ctx, tx, ws, uuidOrNil(c.RequestedBy), reviewer, opts...); err != nil {
			return err
		}
		if err := tx.Exec(`UPDATE `+spec.table+` SET reviewed_by = ?, reviewed_at = ? WHERE workspace_id = ? AND id = ?`,
			reviewer, now, ws, id).Error; err != nil {
			return err
		}
		if err := appendGovEvent(tx, ws, GovEventBreakGlassReviewed, models.GovActorUser, reviewer.String(), govEventRefs{},
			map[string]any{"kind": kind, "item_id": id, "requested_by": c.RequestedBy, "note": note}); err != nil {
			return err
		}
		rows, err := s.breakGlassRowsAll(tx, ws, kind, id)
		if err != nil {
			return err
		}
		out = &BreakGlassReviewItem{Kind: kind, ID: id, RequestedBy: c.RequestedBy}
		if len(rows) == 1 {
			r := rows[0]
			out.Subkind, out.Target, out.Subject, out.Reason, out.RequestedAt = r.Subkind, r.Target, r.subject(), r.Reason, r.RequestedAt.UTC()
			if r.ReviewDueAt != nil {
				out.ReviewDueAt = r.ReviewDueAt.UTC()
				out.Overdue = r.ReviewDueAt.Before(now)
			}
		}
		return nil
	})
	return out, err
}

// breakGlassRowsAll reads one break-glass row whatever its review state.
func (s *ApprovalsService) breakGlassRowsAll(tx *gorm.DB, ws uuid.UUID, kind string, id uuid.UUID) ([]approvalRow, error) {
	q := strings.Replace(approvalKinds[kind].breakGlass, "reviewed_at IS NULL", "id = ?", 1)
	var rows []approvalRow
	return rows, tx.Raw(q, ws, id).Scan(&rows).Error
}

/* ------------------------------------------------------------------------- */
/*                               Overdue reviews                              */
/* ------------------------------------------------------------------------- */

// RaiseOverdueReviews raises, for every break-glass change of ws whose
// review is overdue and was not raised before, one governance.review_overdue
// event and one operator alert (metric review_overdue) for the person who
// applied it. It returns the items raised.
func RaiseOverdueReviews(ctx context.Context, db *gorm.DB, ws uuid.UUID, now time.Time) ([]BreakGlassReviewItem, error) {
	s := NewApprovalsService(db)
	now = now.UTC()
	var raised []BreakGlassReviewItem
	err := tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		rows, err := breakGlassRows(tx, ws, approvalKindOrder)
		if err != nil {
			return err
		}
		for _, r := range rows {
			if r.ReviewDueAt == nil || !r.ReviewDueAt.Before(now) {
				continue
			}
			var ins []uuid.UUID
			if err := tx.Raw(`INSERT INTO governance_review_overdue (workspace_id, kind, item_id, requested_by, review_due_at, raised_at)
			                  VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING RETURNING item_id`,
				ws, r.Kind, r.ID, r.RequestedBy, *r.ReviewDueAt, now).Scan(&ins).Error; err != nil {
				return err
			}
			if len(ins) == 0 {
				continue
			}
			link := ApprovalReviewLink(r.Kind, r.ID)
			if err := appendGovEvent(tx, ws, GovEventReviewOverdue, models.GovActorSystem, breakGlassReviewWorkerName, govEventRefs{},
				map[string]any{"kind": r.Kind, "subkind": r.Subkind, "item_id": r.ID, "target": r.Target,
					"requested_by": r.RequestedBy, "requested_at": r.RequestedAt.UTC(), "review_due_at": r.ReviewDueAt.UTC(),
					"review_link": link}); err != nil {
				return err
			}
			if r.RequestedBy != nil {
				if err := tx.Exec(`INSERT INTO operator_alert (workspace_id, user_id, hour, metric, observed, baseline_p95, threshold)
				                   VALUES (?, ?, date_trunc('hour', ?::timestamptz), 'review_overdue', 1, 0, 0)
				                   ON CONFLICT (workspace_id, user_id, hour, metric) DO NOTHING`,
					ws, r.RequestedBy.String(), r.ReviewDueAt.UTC()).Error; err != nil {
					return err
				}
			}
			log.Printf("[second-person] ALERT workspace=%s %s %s applied alone by %v: review overdue since %s",
				ws, r.Kind, r.ID, r.RequestedBy, r.ReviewDueAt.UTC().Format(time.RFC3339))
			raised = append(raised, BreakGlassReviewItem{Kind: r.Kind, Subkind: r.Subkind, ID: r.ID, Target: r.Target, Subject: r.subject(),
				Reason: r.Reason, RequestedBy: r.RequestedBy, RequestedAt: r.RequestedAt.UTC(), ReviewDueAt: r.ReviewDueAt.UTC(),
				Overdue: true, Links: ApprovalLinks{Review: link}})
		}
		return nil
	})
	return raised, err
}

// RunBreakGlassReviewWorker raises overdue break-glass reviews in every
// workspace every BreakGlassReviewInterval until ctx ends
// (AUTHSEC_DISABLE_BREAKGLASS_REVIEW_WORKER=true turns it off).
func RunBreakGlassReviewWorker(ctx context.Context, db *gorm.DB) {
	if os.Getenv(breakGlassReviewKillSwitch) == "true" {
		log.Printf("[second-person] break-glass review worker not started: %s=true", breakGlassReviewKillSwitch)
		return
	}
	for {
		// Each workspace is read and written in its own workspace-bound transaction (tenancy.InWorkspace).
		wss, err := listWorkspaceIDs(ctx, db)
		if err != nil && ctx.Err() == nil {
			log.Printf("[second-person] list workspaces: %v", err)
		}
		for _, ws := range wss {
			if ctx.Err() != nil {
				return
			}
			if _, err := RaiseOverdueReviews(ctx, db, ws, time.Now()); err != nil {
				log.Printf("[second-person] overdue reviews of workspace %s: %v", ws, err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(BreakGlassReviewInterval):
		}
	}
}

// ApprovalKindError is the error a route answers for an unknown kind (404).
func ApprovalKindError() error { return govErr(http.StatusNotFound, "not_found", "Not found.", nil) }

// pendingChangeCurrentSQL is true for a pending_change whose subject is
// current (DECISION PV-3): its target_ref names no exposure, fix or AI-label
// connector of a removed (or purged) integration.
var pendingChangeCurrentSQL = `CASE split_part(pending_change.target_ref, ':', 1)
	  WHEN 'exposure' THEN NOT EXISTS (SELECT 1 FROM exposure pe WHERE pe.workspace_id = pending_change.workspace_id
	         AND pe.id::text = split_part(pending_change.target_ref, ':', 2) AND NOT ` + notRemovedConnectorSQL("pe", "connector_id") + `)
	  WHEN 'agent_remediation' THEN NOT EXISTS (SELECT 1 FROM agent_remediation pr WHERE pr.workspace_id = pending_change.workspace_id
	         AND pr.id::text = split_part(pending_change.target_ref, ':', 2) AND NOT ` + notRemovedConnectorSQL("pr", "connector_id") + `)
	  WHEN 'ai_label' THEN ` + notRemovedConnectorTextSQL("pending_change", "split_part(pending_change.target_ref, ':', 2)") + `
	  ELSE true END`

// The inbox lists only requests about current subjects (DECISION PV-3): a
// request about a removed integration's exposure, fix, identity, stop or
// coverage, or about an ended agent, waits for no one (the removal
// withdraws it; until then it is not shown). Break-glass reviews are
// history of a change already applied and stay.
func init() {
	extra := map[string]string{
		ApprovalKindPendingChange: pendingChangeCurrentSQL,
		ApprovalKindSuppression:   suppressionCurrentSQL,
		ApprovalKindCoverageDeclare: `NOT EXISTS (SELECT 1 FROM agent_capability_state cs WHERE cs.workspace_id = agent_capability_declaration.workspace_id
		    AND cs.id = agent_capability_declaration.capability_state_id AND NOT ` + notRemovedConnectorSQL("cs", "connector_id") + `)`,
		ApprovalKindAgentChange: notEndedAgentSQL("agent_pending_change", "subject_id"),
		ApprovalKindContainmentRelease: `NOT EXISTS (SELECT 1 FROM agent_containment rct WHERE rct.workspace_id = agent_containment_release_request.workspace_id
		    AND rct.id = agent_containment_release_request.containment_id AND NOT ` + notRemovedConnectorSQL("rct", "connector_id") + `)`,
	}
	for kind, cond := range extra {
		spec := approvalKinds[kind]
		spec.pending += "\n\t\t\t\t AND " + cond
		approvalKinds[kind] = spec
	}
}
