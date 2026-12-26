package services

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/tenancy"
)

// The case close rule (PR #114 review fix L4; the reviewer's §1.6 / plan
// §5.4 item 9). Closing a case is one transaction, under the workspace's
// case lock, that:
//
//  1. refuses with 409 case_changed when the caller named the revision it
//     read (If-Match, or "revision" in the body) and the case moved on;
//  2. refuses with 409 case_has_pending, listing them, while the case has a
//     pending approval (a release request of a stop the case holds or
//     started, a pending change on one of its fixes) or an unfinished fix
//     (a remediation of the case awaiting approval, applying, or with its
//     pull request open);
//  3. resolves every alert of the case still open, acknowledged or
//     reopened, with the case's outcome (AgentCaseAlertOutcome);
//  4. withdraws every live ask of the case (its own, about the case, or
//     about one of its alerts), telling those each ask reached;
//  5. pins the evidence, closes the row, links a duplicate, logs
//     case.closed with the alert and ask ids it changed, and answers them.
//
// What closing leaves behind is answered beside the case (impact: reach,
// controls, activity; agent_case_impact.go).
//
// DECISIONS (L4):
//   - L4-1 revision: agent_case.revision (345) rises on every update of the
//     case row (a trigger); every case change touches the row: alert added
//     or removed, note, assignment, link (both cases), suggestion recorded
//     or decided, severity, close, reopen. An alert's own state change, an
//     ask, a stop or a fix are not case changes: the close rule checks them
//     itself. Every case write takes the revision it was based on (If-Match
//     or body "revision") and answers 409 case_changed {revision, expected}
//     when stale. A write without one is unconditional (today's console
//     sends none; §5.0), like a preview revision (A4-15).
//   - L4-2 outcome: close still needs an outcome (400, unchanged since W3).
//     Today's console has no case screens, so no console in the rollback
//     window closes without one; the alerts therefore always get the case's
//     outcome, never not_recorded (that stays the old alert resolve's).
//     Each case outcome maps to the alert outcome of the same name.
//   - L4-3 stops do not block: a stop outlives its case (it is released by
//     its own tier-3 request); active stops and holds are listed in the
//     impact's controls. A PENDING release request of a stop the case holds
//     or started does block.
//   - L4-4 unfinished fixes are awaiting_approval, applying and pr_open. A
//     draft, prepared or pr_closed fix runs nothing and does not block; it
//     is listed in the impact.
//   - L4-5 reopen does not un-resolve alerts nor revive asks: each alert is
//     reopened on its own (POST /alerts/:id/reopen, with a reason); the
//     case log keeps the close's case.closed event naming them.
//   - L4-6 an emptied case (C5-9: its only alert joined another case through
//     an accepted suggestion) is closed by the same rule as a duplicate. If
//     it has something pending it stays open (the accept succeeds), logged.
//   - L4-7 an ask withdrawal (this rule or POST /asks/:id/withdraw) queues an
//     agent_ask_withdrawn notice (346) to every recipient and channel the
//     ask's notice was sent to.

// Error codes.
const (
	GovCodeCaseChanged    = "case_changed"
	GovCodeCaseHasPending = "case_has_pending"

	agentCaseCloseVia = "case_close"
)

// Pending kinds of a case (case_has_pending details and the impact).
const (
	AgentCasePendingReleaseRequest = "release_request"
	AgentCasePendingChange         = "pending_change"
	AgentCasePendingFix            = "fix"
)

// agentCaseUnfinishedFixStates are the remediation states that block a close
// (DECISION L4-4).
var agentCaseUnfinishedFixStates = []string{RemediationAwaitingApproval, RemediationApplying, RemediationPROpen}

// AgentCaseClose is POST /cases/:id/close.
type AgentCaseClose struct {
	Outcome     string     `json:"outcome"`
	Reason      string     `json:"reason"`
	DuplicateOf *uuid.UUID `json:"duplicate_of"`
	// Revision is the case revision the close is based on (or If-Match).
	Revision *int64 `json:"revision"`
}

// ValidAgentCaseOutcome reports whether o is an outcome code.
func ValidAgentCaseOutcome(o string) bool {
	switch o {
	case AgentCaseOutcomeTruePositive, AgentCaseOutcomeBenign, AgentCaseOutcomeFalsePositive, AgentCaseOutcomeDuplicate:
		return true
	}
	return false
}

// AgentCaseAlertOutcome is the outcome a case close gives its alerts: the
// alert outcome of the same name (DECISION L4-2); not_recorded for a system
// close (integration_removed, subject_deleted), which classifies nothing.
func AgentCaseAlertOutcome(caseOutcome string) string {
	switch caseOutcome {
	case AgentCaseOutcomeTruePositive:
		return AgentAlertOutcomeTruePositive
	case AgentCaseOutcomeBenign:
		return AgentAlertOutcomeBenign
	case AgentCaseOutcomeFalsePositive:
		return AgentAlertOutcomeFalsePositive
	case AgentCaseOutcomeDuplicate:
		return AgentAlertOutcomeDuplicate
	case AgentCaseOutcomeIntegrationRemoved:
		return AgentAlertOutcomeIntegrationRemoved
	}
	return AgentAlertOutcomeNotRecorded
}

// AgentCasePendingItem is one thing that keeps a case from closing.
type AgentCasePendingItem struct {
	Kind          string     `json:"kind" gorm:"column:kind"`
	ID            uuid.UUID  `json:"id" gorm:"column:id"`
	Subkind       string     `json:"subkind" gorm:"column:subkind"`
	State         string     `json:"state" gorm:"column:state"`
	Target        string     `json:"target" gorm:"column:target"`
	ContainmentID *uuid.UUID `json:"containment_id" gorm:"column:containment_id"`
	RemediationID *uuid.UUID `json:"remediation_id" gorm:"column:remediation_id"`
	RequestedAt   *time.Time `json:"requested_at" gorm:"column:requested_at"`
}

// AgentCaseCloseChanges are the alerts and asks a close changed.
type AgentCaseCloseChanges struct {
	AlertIDs     []uuid.UUID `json:"alert_ids"`
	AlertOutcome string      `json:"alert_outcome"`
	AskIDs       []uuid.UUID `json:"ask_ids"`
}

// AgentCaseCloseResult is the close answer: the case, what changed and what
// closing leaves behind (nil when it could not be read).
type AgentCaseCloseResult struct {
	Case    *AgentCase
	Changed AgentCaseCloseChanges
	Impact  *AgentCaseImpact
	// HeldStops are the case's stops still in force after the close, each
	// with its release step (AS-407; closing releases nothing, L4-3).
	// Empty when none; nil when they could not be read.
	HeldStops []AgentCaseHeldStop
}

// ExpectRevision makes the service's next case write conditional on the
// case being at rev (nil: unconditional).
func (s *AgentCaseService) ExpectRevision(rev *int64) *AgentCaseService {
	s.expect = rev
	return s
}

// ValidAgentCaseRevision is nil when rev is absent or a revision number.
func ValidAgentCaseRevision(rev *int64) error {
	if rev != nil && *rev < 1 {
		return GovBadParam("revision", "revision must be a case revision (a positive number).")
	}
	return nil
}

// checkAgentCaseRevision refuses a write based on another revision.
func checkAgentCaseRevision(c *AgentCase, expect *int64) error {
	if expect == nil || *expect == c.Revision {
		return nil
	}
	return govErr(http.StatusConflict, GovCodeCaseChanged, "The incident changed since you read it; read it again.",
		map[string]any{"revision": c.Revision, "expected": *expect})
}

// caseForWrite reads case id for a write: 404 when it is not ws's, 409
// case_changed when the expected revision is stale, 409 case_closed when
// open is required and it is closed.
func (s *AgentCaseService) caseForWrite(tx *gorm.DB, ws, id uuid.UUID, open bool) (*AgentCase, error) {
	c, err := getAgentCase(tx, ws, id)
	if err != nil {
		return nil, err
	}
	if err := checkAgentCaseRevision(c, s.expect); err != nil {
		return nil, err
	}
	if open && c.State != AgentCaseOpen {
		return nil, errAgentCaseClosed(c.State)
	}
	return c, nil
}

// tableExists reports whether public.<name> exists (a schema the case
// rule reads may predate its migration).
func agentCaseTableExists(tx *gorm.DB, name string) (bool, error) {
	var ok bool
	err := tx.Raw(`SELECT to_regclass(?) IS NOT NULL`, "public."+name).Scan(&ok).Error
	return ok, err
}

// readAgentCasePending lists what keeps case id from closing (DECISIONS
// L4-3, L4-4): pending release requests of stops the case holds, started
// or names (rr.case_id), pending changes on its fixes, unfinished fixes.
func readAgentCasePending(tx *gorm.DB, ws, id uuid.UUID, now time.Time) ([]AgentCasePendingItem, error) {
	out := []AgentCasePendingItem{}
	ok, err := agentCaseTableExists(tx, "agent_containment_release_request")
	if err != nil {
		return nil, err
	}
	if ok {
		// Stops the case holds (W2) or started (C7, 290: from the case or
		// one of its alerts).
		stops := `SELECT h.containment_id FROM agent_containment_hold h WHERE h.workspace_id = ? AND h.case_id = ?`
		args := []any{ws, id}
		var originCols int64
		// TENANT-EXEMPT: Postgres catalog (information_schema), whether 290's origin columns are there.
		if err := tx.Raw(`SELECT count(*) FROM information_schema.columns
		                   WHERE table_schema = 'public' AND table_name = 'agent_containment'
		                     AND column_name IN ('origin_alert_id', 'origin_case_id')`).Scan(&originCols).Error; err != nil {
			return nil, err
		}
		if originCols == 2 {
			stops += ` UNION SELECT c.id FROM agent_containment c WHERE c.workspace_id = ?
			             AND (c.origin_case_id = ? OR c.origin_alert_id IN
			                  (SELECT m.alert_id FROM agent_case_alert m WHERE m.workspace_id = ? AND m.case_id = ?))`
			args = append(args, ws, id, ws, id)
		}
		var rows []AgentCasePendingItem
		if err := tx.Raw(`SELECT 'release_request' AS kind, r.id,
		                         CASE WHEN r.case_id IS NULL THEN 'containment_release' ELSE 'hold_release' END AS subkind,
		                         r.state, r.containment_id::text AS target, r.containment_id, NULL::uuid AS remediation_id,
		                         r.requested_at
		                    FROM agent_containment_release_request r
		                   WHERE r.workspace_id = ? AND r.state = 'pending'
		                     AND (r.case_id = ? OR r.containment_id IN (`+stops+`))
		                   ORDER BY r.requested_at, r.id`, append([]any{ws, id}, args...)...).Scan(&rows).Error; err != nil {
			return nil, err
		}
		out = append(out, rows...)
	}
	if ok, err = agentCaseTableExists(tx, "agent_remediation"); err != nil || !ok {
		return out, err
	}
	if ok, err = agentCaseTableExists(tx, "pending_change"); err != nil {
		return nil, err
	}
	if ok {
		var rows []AgentCasePendingItem
		if err := tx.Raw(`SELECT 'pending_change' AS kind, p.id, p.kind AS subkind, p.state, p.target_ref AS target,
		                         NULL::uuid AS containment_id, r.id AS remediation_id, p.requested_at
		                    FROM pending_change p
		                    JOIN agent_remediation r ON r.workspace_id = p.workspace_id AND p.target_ref = 'agent_remediation:' || r.id::text
		                   WHERE p.workspace_id = ? AND p.state = 'pending' AND p.expires_at > ? AND r.case_id = ?
		                   ORDER BY p.requested_at, p.id`, ws, now, id).Scan(&rows).Error; err != nil {
			return nil, err
		}
		out = append(out, rows...)
	}
	var fixes []AgentCasePendingItem
	if err := tx.Raw(`SELECT 'fix' AS kind, id, kind AS subkind, state, target_ref AS target, NULL::uuid AS containment_id,
	                         id AS remediation_id, COALESCE(apply_requested_at, created_at) AS requested_at
	                    FROM agent_remediation
	                   WHERE workspace_id = ? AND case_id = ? AND state IN ?
	                   ORDER BY created_at, id`, ws, id, agentCaseUnfinishedFixStates).Scan(&fixes).Error; err != nil {
		return nil, err
	}
	return append(out, fixes...), nil
}

// agentCaseLiveAsks lists the live asks of case id: its own, about the case,
// or about one of its alerts (members). None when agent_ask is absent.
func agentCaseLiveAsks(tx *gorm.DB, ws, id uuid.UUID, members []uuid.UUID) ([]uuid.UUID, error) {
	ok, err := agentCaseTableExists(tx, "agent_ask")
	if err != nil || !ok {
		return nil, err
	}
	alertRefs := make(pq.StringArray, 0, len(members))
	for _, m := range members {
		alertRefs = append(alertRefs, m.String())
	}
	var asks []uuid.UUID
	err = tx.Raw(`SELECT id FROM agent_ask
	               WHERE workspace_id = ? AND state IN ?
	                 AND (case_id = ? OR (about_kind = 'case' AND about_id = ?) OR (about_kind = 'alert' AND about_id = ANY(?::text[])))
	               ORDER BY id`, ws, []string{AskStateOpen, AskStatePendingStepUp}, id, id.String(), alertRefs).Scan(&asks).Error
	return asks, err
}

// clipReason cuts s to at most n bytes on a character boundary.
func clipReason(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// agentCaseCloseSpec is what one close does.
type agentCaseCloseSpec struct {
	outcome     string
	reason      string
	duplicateOf *uuid.UUID
	// emptied: the system closes a case left without alerts (L4-6).
	emptied bool
	// system: the system closes the case (outcome integration_removed, an AWS
	// integration removed, integration_lifecycle.go; outcome subject_deleted,
	// every identity of the case deleted, agent_case_auto_close.go):
	// closed_by stays NULL and no classification is recorded. alertActor is
	// the person whose act caused it (the removal), named on the alerts the
	// close resolves; nil when no person did (subject_deleted): the alerts
	// then resolve by the system, outcome not_recorded (migration 385).
	system     bool
	alertActor *uuid.UUID
	// ignorePending: the case closes even with something pending (the
	// integration was removed: removal wins, and its stops, fixes and
	// requests were ended or withdrawn first; DECISION PR-3).
	ignorePending bool
}

// closeAgentCaseTx closes open case c of ws by the rule above (the case
// lock held; act is a user). It returns what it changed, or 409
// case_has_pending (nothing changed).
func closeAgentCaseTx(tx *gorm.DB, ws uuid.UUID, c *AgentCase, spec agentCaseCloseSpec, act agentCaseActor, now time.Time) (AgentCaseCloseChanges, error) {
	ch := AgentCaseCloseChanges{AlertIDs: []uuid.UUID{}, AskIDs: []uuid.UUID{}, AlertOutcome: AgentCaseAlertOutcome(spec.outcome)}
	alertActor := act
	switch {
	case spec.system && spec.alertActor != nil:
		alertActor = agentCaseUserActor(*spec.alertActor)
	case !spec.system && act.user == nil:
		return ch, errors.New("a case is closed by a person")
	}
	pending, err := readAgentCasePending(tx, ws, c.ID, now)
	if err != nil {
		return ch, err
	}
	if len(pending) > 0 && !spec.ignorePending {
		return ch, govErr(http.StatusConflict, GovCodeCaseHasPending,
			"The incident has approvals or fixes still pending; finish or withdraw them, then close it.",
			map[string]any{"pending": pending, "revision": c.Revision})
	}
	// Alerts: every member still open, acknowledged or reopened.
	var members []uuid.UUID
	if err := tx.Raw(`SELECT a.id FROM agent_case_alert ca
	                    JOIN agent_alert a ON a.workspace_id = ca.workspace_id AND a.id = ca.alert_id
	                   WHERE ca.workspace_id = ? AND ca.case_id = ? ORDER BY a.id`, ws, c.ID).Scan(&members).Error; err != nil {
		return ch, err
	}
	why := fmt.Sprintf("Incident #%d closed as %s", c.Number, spec.outcome)
	if spec.reason != "" {
		why += ": " + spec.reason
	}
	alertReason := clipReason(why, 1000)
	if len(members) > 0 {
		var open []uuid.UUID
		if err := tx.Raw(`SELECT id FROM agent_alert WHERE workspace_id = ? AND id IN ? AND state IN ?
		                   ORDER BY id FOR UPDATE`, ws, members,
			[]string{AgentAlertOpen, AgentAlertAcknowledged, AgentAlertReopened}).Scan(&open).Error; err != nil {
			return ch, err
		}
		for _, aid := range open {
			if _, err := transitionAgentAlertTx(tx, ws, aid, alertActor, AgentAlertResolved, ch.AlertOutcome, alertReason, now,
				map[string]any{"case_id": c.ID, "via": agentCaseCloseVia}); err != nil {
				return ch, err
			}
			ch.AlertIDs = append(ch.AlertIDs, aid)
		}
	}
	asks, err := agentCaseLiveAsks(tx, ws, c.ID, members)
	if err != nil {
		return ch, err
	}
	askReason := truncateRunes(why, AskMaxReason)
	for _, qid := range asks {
		row, err := readAgentAsk(tx, ws, qid, true)
		if err != nil {
			return ch, err
		}
		if !row.live() {
			continue
		}
		if _, err := closeAskTx(tx, ws, row, AskStateWithdrawn, act.user, askReason, now); err != nil {
			return ch, err
		}
		ch.AskIDs = append(ch.AskIDs, qid)
	}
	if err := pinAgentCaseEvidenceNow(tx, ws, c.ID, act.by, now); err != nil {
		return ch, err
	}
	if act.user == nil {
		// A system close (migrations 370, 385): no person closed it, and
		// nothing about the case was classified.
		if err := tx.Exec(`UPDATE agent_case SET state = 'closed', outcome = ?, closed_by = NULL, closed_at = ?, close_reason = ?, updated_at = ?
		                    WHERE workspace_id = ? AND id = ?`, spec.outcome, now, spec.reason, now, ws, c.ID).Error; err != nil {
			return ch, err
		}
	} else if err := tx.Exec(`UPDATE agent_case SET state = 'closed', outcome = ?, closed_by = ?, closed_at = ?, close_reason = ?,
	                          classified_at = COALESCE(classified_at, ?), classified_by = COALESCE(classified_by, ?), updated_at = ?
	                    WHERE workspace_id = ? AND id = ?`,
		spec.outcome, *act.user, now, spec.reason, now, *act.user, now, ws, c.ID).Error; err != nil {
		return ch, err
	}
	if spec.duplicateOf != nil {
		if err := linkAgentCases(tx, ws, c.ID, *spec.duplicateOf, AgentCaseLinkDuplicateOf, act, now, "", nil); err != nil {
			return ch, err
		}
	}
	payload := map[string]any{"case_id": c.ID, "outcome": spec.outcome, "reason": spec.reason, "alert_count": c.AlertCount,
		"severity": c.Severity, "alert_ids": ch.AlertIDs, "alert_outcome": ch.AlertOutcome, "ask_ids": ch.AskIDs}
	if spec.duplicateOf != nil {
		payload["duplicate_of"] = *spec.duplicateOf
	}
	if spec.emptied {
		payload["emptied"] = true
	}
	if err := appendGovEvent(tx, ws, GovEventAgentCaseClosed, act.kind, act.id, govEventRefs{}, payload); err != nil {
		return ch, err
	}
	return ch, nil
}

// Close is POST /cases/:id/close: the close rule above. An outcome is
// required (DECISION L4-2).
func (s *AgentCaseService) Close(ctx context.Context, ws, id, actor uuid.UUID, in AgentCaseClose) (*AgentCaseCloseResult, error) {
	in.Outcome = strings.TrimSpace(in.Outcome)
	in.Reason = strings.TrimSpace(in.Reason)
	if in.Outcome == "" {
		return nil, GovBadParam("outcome", "Closing an incident needs an outcome: true_positive, benign, false_positive or duplicate.")
	}
	if !ValidAgentCaseOutcome(in.Outcome) {
		return nil, GovBadParam("outcome", "outcome must be true_positive, benign, false_positive or duplicate.")
	}
	if utf8.RuneCountInString(in.Reason) > agentCaseMaxReason {
		return nil, GovBadParam("reason", "reason must be at most 1000 characters.")
	}
	if in.Outcome == AgentCaseOutcomeDuplicate && in.DuplicateOf == nil {
		return nil, GovBadParam("duplicate_of", "outcome duplicate needs duplicate_of: the incident this one duplicates.")
	}
	if in.Outcome != AgentCaseOutcomeDuplicate && in.DuplicateOf != nil {
		return nil, GovBadParam("duplicate_of", "duplicate_of goes with outcome duplicate only.")
	}
	if in.DuplicateOf != nil && *in.DuplicateOf == id {
		return nil, GovBadParam("duplicate_of", "An incident cannot duplicate itself.")
	}
	if err := ValidAgentCaseRevision(in.Revision); err != nil {
		return nil, err
	}
	if s.expect == nil {
		s.expect = in.Revision
	}
	act := agentCaseUserActor(actor)
	res := &AgentCaseCloseResult{}
	err := s.write(ctx, ws, func(tx *gorm.DB, now time.Time) error {
		c, err := s.caseForWrite(tx, ws, id, true)
		if err != nil {
			return err
		}
		if in.DuplicateOf != nil {
			ok, err := AgentCaseExistsTx(tx, ws, *in.DuplicateOf)
			if err != nil {
				return err
			}
			if !ok {
				return govErr(http.StatusNotFound, "not_found", "Not found.", map[string]any{"duplicate_of": *in.DuplicateOf})
			}
		}
		ch, err := closeAgentCaseTx(tx, ws, c, agentCaseCloseSpec{outcome: in.Outcome, reason: in.Reason, duplicateOf: in.DuplicateOf}, act, now)
		if err != nil {
			return err
		}
		res.Changed = ch
		res.Case, err = getAgentCase(tx, ws, id)
		return err
	})
	if err != nil {
		return nil, err
	}
	res.Impact = s.impactBestEffort(ctx, ws, id)
	res.HeldStops = s.heldStopsBestEffort(ctx, ws, id)
	return res, nil
}

// heldStopsBestEffort reads the case's held stops after a close; nil (and a
// log line) when they cannot be read: the close itself is done.
func (s *AgentCaseService) heldStopsBestEffort(ctx context.Context, ws, id uuid.UUID) []AgentCaseHeldStop {
	var out []AgentCaseHeldStop
	if err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		var err error
		out, err = readAgentCaseHeldStops(tx, ws, id, nil)
		return err
	}); err != nil {
		log.Printf("[agent-cases] workspace %s case %s: held stops: %v", ws, id, err)
		return nil
	}
	return out
}

// closeEmptiedAgentCase closes an open case left without alerts as a
// duplicate of into (DECISIONS C5-9, L4-6) by the close rule; a case with
// something pending, or a call a person opened it on, stays open.
func closeEmptiedAgentCase(tx *gorm.DB, ws, id, into uuid.UUID, act agentCaseActor, now time.Time) error {
	c, err := getAgentCase(tx, ws, id)
	if err != nil {
		return err
	}
	if c.State != AgentCaseOpen || c.AlertCount > 0 || act.user == nil {
		return nil
	}
	calls, err := readAgentCasePinnedCalls(tx, ws, id)
	if err != nil || len(calls) > 0 {
		return err // a person opened it on a call it still holds
	}
	const why = "Its only alert joined another incident through an accepted suggested link."
	_, err = closeAgentCaseTx(tx, ws, c, agentCaseCloseSpec{outcome: AgentCaseOutcomeDuplicate, reason: why, duplicateOf: &into, emptied: true}, act, now)
	var ge *GovError
	if errors.As(err, &ge) && ge.Code == GovCodeCaseHasPending {
		log.Printf("[agent-cases] workspace %s: case %s left empty stays open: it has approvals or fixes pending", ws, id)
		return nil
	}
	return err
}
