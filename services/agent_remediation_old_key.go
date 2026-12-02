package services

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentcontain"
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/awsremediate"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

// A rotation's old key (SPEC-authsec-iga-backend §7.1 key row, §7.2;
// SecOps review fix F1). The planned-rotation workflow:
//
//	rotate      the new key is created and handed over (the remediation's
//	            apply: tier 4, a second person);
//	switch      AuthSec watches the evidence: the switch is confirmed when a
//	            call signed by the NEW key succeeded after the handover and
//	            no call signed by the OLD key succeeded after the new key's
//	            first use (CloudTrail received past it);
//	hold        the old key is deactivated -- an explicit action, offered
//	            once the switch is confirmed (POST .../old-key/deactivate,
//	            tier 4);
//	delete      the old key is deleted -- an explicit action a SECOND PERSON
//	            approves (POST .../old-key/delete, tier 4, pending change
//	            remediation.delete_old_key, no break-glass), offered once the
//	            key is Inactive, the new key is in use and no call signed by
//	            the old key succeeded after the deactivation's cutoff
//	            (CloudTrail received past it).
//
// Nothing here runs by time (DECISION F1-1): the 24-hour automatic
// deactivation is gone, and a step a database still holds scheduled
// ('waiting', written before F1) is refused and held (DECISION F1-2). A key
// is never reactivated (awsremediate.RefuseReactivation on every account the
// executor writes through, and the live writer). A held step's write is
// recorded in_flight before AWS is called; a run that finds it in_flight
// reads AWS first and writes again only when the read shows the write did
// not happen.
//
// The compromise-recovery workflow (agent_leaked_key.go) uses the same
// steps: its key stop (a C7 containment) counts as the old key's
// deactivation here.

// Step state added by F1 (migration 310). in_flight (also 310) and
// needs_attention (341) are L3's (agent_remediation_inflight.go): a held
// step goes through the same in-flight machine as every other AWS write.
const RemStepHeld = "held"

// Old-key error codes.
const (
	RemCodeNotRotation            = "not_a_key_rotation"
	RemCodeRotationNotApplied     = "rotation_not_applied"
	RemCodeNewKeyNotInUse         = "new_key_not_in_use"
	RemCodeOldKeyStillUsed        = "old_key_still_used"
	RemCodeOldKeyNotDeactivated   = "old_key_not_deactivated"
	RemCodeOldKeyUsedAfterStop    = "old_key_used_after_deactivation"
	RemCodeEvidenceNotReceived    = "evidence_not_received"
	RemCodeOldKeyAlreadyInactive  = "old_key_already_inactive"
	RemCodeStepDone               = "step_already_done"
	RemCodeDeletePending          = "delete_pending"
	RemCodeSecondPersonRequired   = "second_person_required"
	RemCodeKeyWorkflowOff         = "key_workflow_unavailable"
	RemCodeBusy                   = "remediation_busy"
	PendingChangeKindOldKeyDelete = "remediation.delete_old_key"
	oldKeyEvidenceCap             = 20
)

// KeyWorkflowSchemaHead is the migrations the key workflows need: 310, and
// 343, which restores 'held' in the step state CHECK after L3's 341 rebuilt
// it (on a fresh install 341 runs after 310).
const KeyWorkflowSchemaHead = "310, 343"

var keyWorkflowGate = &agentSchemaGate{head: KeyWorkflowSchemaHead, relations: []string{
	"agent_leaked_key", "agent_leaked_key_stop", "agent_remediation_step"},
	checks: [][3]string{{"agent_remediation_step", "agent_remediation_step_state_check", "'held'"},
		{"agent_remediation_step", "agent_remediation_step_state_check", "'needs_attention'"}}}

// KeyWorkflowStatus is whether the key workflows can run (migration 310).
func KeyWorkflowStatus(db *gorm.DB) (bool, string) { return keyWorkflowGate.status(db) }

// RequireKeyWorkflow is nil while they can, else the 503.
func RequireKeyWorkflow(db *gorm.DB) error {
	if ok, reason := KeyWorkflowStatus(db); !ok {
		return govErr(http.StatusServiceUnavailable, RemCodeKeyWorkflowOff, "Access-key workflows are not available on this server.",
			map[string]any{"reason": reason})
	}
	return nil
}

// remHeldByKind reports whether op is a step of kind held for an explicit
// action: a rotation's old-key deactivation and deletion.
func remHeldByKind(kind, op string) bool {
	return kind == RemediationRotateIAMKey && (op == awsremediate.OpDeactivateAccessKey || op == awsremediate.OpDeleteAccessKey)
}

// refuseTimedStep holds a step a database still has scheduled by time and
// records why (DECISION F1-2).
func (s *RemediationService) refuseTimedStep(ctx context.Context, ws uuid.UUID, r *remediationRow, row remediationStepRow) error {
	why := "refused: AuthSec no longer runs a step by time (DECISION F1-2); it waits for an explicit action"
	if row.DueAt != nil {
		why += " (it was scheduled for " + row.DueAt.UTC().Format(time.RFC3339) + ")"
	}
	return tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		res := tx.Exec(`UPDATE agent_remediation_step SET state = 'held', error = ?, updated_at = now()
		    WHERE workspace_id = ? AND remediation_id = ? AND seq = ? AND state = 'waiting'`, why, ws, r.ID, row.Seq)
		if res.Error != nil || res.RowsAffected == 0 {
			return res.Error
		}
		log.Printf("[remediation] workspace %s remediation %s step %d (%s): a time-scheduled step was refused and held", ws, r.ID, row.Seq, row.Op)
		return appendGovEvent(tx, ws, GovEventRemediationTimerRefused, models.GovActorSystem, "remediation", govEventRefs{},
			map[string]any{"remediation_id": r.ID, "seq": row.Seq, "op": row.Op, "due_at": utcPtr(row.DueAt), "reason": why})
	})
}

/* --------------------------------- status ---------------------------------- */

// OldKeyKnownState is what AuthSec last knows of the old key.
type OldKeyKnownState struct {
	// State: active | inactive | deleted | unknown.
	State      string     `json:"state"`
	Source     string     `json:"source"`
	ObservedAt *time.Time `json:"observed_at"`
}

// OldKeyDeactivation is how the old key was made Inactive.
type OldKeyDeactivation struct {
	// By: remediation (its held step) or containment (a C7 key stop).
	By            string     `json:"by"`
	ContainmentID *uuid.UUID `json:"containment_id,omitempty"`
	At            time.Time  `json:"at"`
	CutoffAt      time.Time  `json:"cutoff_at"`
}

// OldKeyOffer is one held step and whether it is offered now.
type OldKeyOffer struct {
	Seq       int        `json:"seq"`
	Op        string     `json:"op"`
	State     string     `json:"state"`
	Error     string     `json:"error"`
	AppliedAt *time.Time `json:"applied_at"`
	Offered   bool       `json:"offered"`
	// Refusals: why it is not offered (codes and sentences).
	Refusals []KeyStepRefusal `json:"refusals"`
	// PendingChangeID: a delete waiting for its second person.
	PendingChangeID *uuid.UUID `json:"pending_change_id,omitempty"`
	Route           string     `json:"route"`
	Tier            int        `json:"tier"`
	SecondPerson    bool       `json:"second_person"`
}

// KeyStepRefusal is a code and a sentence.
type KeyStepRefusal struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// OldKeyStatus is GET /remediations/:id/old-key: the old key's state, the
// switch and deactivation evidence, and the held steps' offers. Every
// evidence id is an agent_evidence_event event id (CloudTrail), or a
// "coverage:<source>@<time>" reference.
type OldKeyStatus struct {
	RemediationID     uuid.UUID        `json:"remediation_id"`
	RemediationState  string           `json:"remediation_state"`
	UserARN           string           `json:"user_arn"`
	OldKeyID          string           `json:"old_key_id"`
	NewKeyID          string           `json:"new_key_id"`
	RotatedAt         *time.Time       `json:"rotated_at"`
	OldKey            OldKeyKnownState `json:"old_key"`
	NewKeyInUse       bool             `json:"new_key_in_use"`
	NewKeyFirstUseAt  *time.Time       `json:"new_key_first_use_at"`
	NewKeyEvidence    []string         `json:"new_key_evidence_ids"`
	SwitchConfirmed   bool             `json:"switch_confirmed"`
	OldKeyAfterSwitch []string         `json:"old_key_success_after_switch_ids"`
	// OldKeyStillUsed: the old key's last success is not before the new
	// key's last success (DECISION F1-5).
	OldKeyStillUsed bool                 `json:"old_key_still_used"`
	Deactivation    *OldKeyDeactivation  `json:"deactivation"`
	OldKeyAfterStop []string             `json:"old_key_success_after_deactivation_ids"`
	Coverage        []string             `json:"coverage_ids"`
	Deactivate      OldKeyOffer          `json:"deactivate"`
	Delete          OldKeyOffer          `json:"delete"`
	Timers          bool                 `json:"timers"`
	Reactivation    string               `json:"reactivation"`
	steps           []remediationStepRow `json:"-"`
	connectorID     *uuid.UUID
	planHash        string
	requestedBy     uuid.UUID
}

// oldKeyStatusTx computes the status from the database alone (no AWS call):
// the remediation's steps, the evidence store and the C7 key stops.
func oldKeyStatusTx(tx *gorm.DB, ws, id uuid.UUID, now time.Time) (*OldKeyStatus, error) {
	r, err := readRemediation(tx, ws, id, false)
	if err != nil {
		return nil, err
	}
	if r.Kind != RemediationRotateIAMKey {
		return nil, govConflict(RemCodeNotRotation, "Only an IAM key rotation has an old key.", map[string]any{"kind": r.Kind})
	}
	steps, err := readRemediationSteps(tx, ws, id)
	if err != nil {
		return nil, err
	}
	st := &OldKeyStatus{RemediationID: id, RemediationState: r.State, UserARN: r.TargetRef, OldKey: OldKeyKnownState{State: "unknown"},
		NewKeyEvidence: []string{}, OldKeyAfterSwitch: []string{}, OldKeyAfterStop: []string{}, Coverage: []string{},
		Reactivation: "refused", steps: steps, connectorID: r.ConnectorID, planHash: r.PlanHash, requestedBy: r.RequestedBy}
	var rotate, deact, del *remediationStepRow
	for i := range steps {
		switch steps[i].Op {
		case awsremediate.OpRotateAccessKey:
			rotate = &steps[i]
		case awsremediate.OpDeactivateAccessKey:
			deact = &steps[i]
		case awsremediate.OpDeleteAccessKey:
			del = &steps[i]
		}
	}
	if rotate == nil {
		return nil, govConflict(RemCodeNotRotation, "This remediation has no rotation step.", nil)
	}
	before := rotate.step().Before
	st.OldKeyID, _ = before["old_key_id"].(string)
	after := rotate.step().After
	st.NewKeyID, _ = after["new_key_id"].(string)
	if rotate.State == "applied" && st.NewKeyID != "" {
		st.RotatedAt = utcPtr(rotate.AppliedAt)
	}
	st.Deactivate = OldKeyOffer{Op: awsremediate.OpDeactivateAccessKey, Refusals: []KeyStepRefusal{},
		Route: "POST /api/iga/v1/remediations/" + id.String() + "/old-key/deactivate", Tier: int(GovTier4)}
	st.Delete = OldKeyOffer{Op: awsremediate.OpDeleteAccessKey, Refusals: []KeyStepRefusal{}, SecondPerson: true,
		Route: "POST /api/iga/v1/remediations/" + id.String() + "/old-key/delete", Tier: int(GovTier4)}
	fill := func(o *OldKeyOffer, row *remediationStepRow) {
		if row == nil {
			o.Refusals = append(o.Refusals, KeyStepRefusal{"step_missing", "This rotation was planned without the step (planned before F1); plan a new rotation."})
			return
		}
		o.Seq, o.State, o.Error, o.AppliedAt = row.Seq, row.State, row.Error, utcPtr(row.AppliedAt)
	}
	fill(&st.Deactivate, deact)
	fill(&st.Delete, del)

	// The old key's last known state: the steps' read-backs, then the key
	// stops (below).
	if rb := rotate.Readback; rb != "" {
		st.OldKey = keyFromReadback(rb, st.OldKeyID, rotate.AppliedAt, "rotation readback", st.OldKey)
	}
	if deact != nil && deact.State == "applied" {
		st.OldKey = keyFromReadback(deact.Readback, st.OldKeyID, deact.AppliedAt, "deactivation readback", st.OldKey)
		if deact.AppliedAt != nil {
			at := deact.AppliedAt.UTC()
			st.Deactivation = &OldKeyDeactivation{By: "remediation", At: at, CutoffAt: at.Add(agentcontain.VerifyGrace)}
		}
	}
	if del != nil && del.State == "applied" {
		st.OldKey = OldKeyKnownState{State: "deleted", Source: "deletion readback", ObservedAt: utcPtr(del.AppliedAt)}
	}
	// A C7 key stop of the same key is a deactivation too (compromise
	// recovery stops the key before the rotation). DECISION F1-7: the
	// deactivation's cutoff is the EARLIEST of the step's applied time plus
	// the propagation grace and every key stop's C7 cutoff; "no success
	// since" needs CloudTrail received past that cutoff (C7's
	// containEvidenceCovers), else the delete is not offered.
	var stops []AgentContainment
	if err := tx.Where("workspace_id = ? AND level = ? AND target = ? AND identity_arn = ? AND contained_at IS NOT NULL",
		ws, agentcontain.LevelKey, st.OldKeyID, r.TargetRef).Order("contained_at").Find(&stops).Error; err != nil {
		return nil, err
	}
	for _, c := range stops {
		cut := containedOf(c).CutOff()
		if st.Deactivation == nil || cut.Before(st.Deactivation.CutoffAt) {
			cid := c.ID
			st.Deactivation = &OldKeyDeactivation{By: "containment", ContainmentID: &cid, At: c.ContainedAt.UTC(), CutoffAt: cut.UTC()}
		}
		if st.OldKey.State != "deleted" && (st.OldKey.ObservedAt == nil || c.ContainedAt.After(*st.OldKey.ObservedAt)) {
			st.OldKey = OldKeyKnownState{State: "inactive", Source: "key stop " + c.ID.String(), ObservedAt: utcPtr(c.ContainedAt)}
		}
	}

	// Evidence (the W1/C4 store: one row per CloudTrail event, typed key).
	evOK, _ := agentEvidenceSchemaOK(tx)
	if st.RotatedAt != nil && evOK {
		ids, first, err := keySuccesses(tx, ws, st.NewKeyID, *st.RotatedAt)
		if err != nil {
			return nil, err
		}
		st.NewKeyEvidence, st.NewKeyFirstUseAt, st.NewKeyInUse = ids, first, len(ids) > 0
		if first != nil {
			old, _, err := keySuccesses(tx, ws, st.OldKeyID, first.Add(time.Nanosecond))
			if err != nil {
				return nil, err
			}
			st.OldKeyAfterSwitch = old
			// DECISION F1-5: switched = since the old key's last success
			// (after the handover) the new key has succeeded, with CloudTrail
			// received past that success. A consumer that went back to the
			// old key turns it unconfirmed again.
			newLast, err := keyLastSuccess(tx, ws, st.NewKeyID, *st.RotatedAt)
			if err != nil {
				return nil, err
			}
			oldLast, err := keyLastSuccess(tx, ws, st.OldKeyID, *st.RotatedAt)
			if err != nil {
				return nil, err
			}
			st.OldKeyStillUsed = oldLast != nil && newLast != nil && !oldLast.Before(*newLast)
			covered := false
			if r.ConnectorID != nil && newLast != nil {
				ok, src, err := containEvidenceCovers(tx, ws, *r.ConnectorID, *newLast)
				if err != nil {
					return nil, err
				}
				if ok {
					covered = true
					st.Coverage = append(st.Coverage, "coverage:"+src+"@"+newLast.UTC().Format(time.RFC3339))
				}
			}
			st.SwitchConfirmed = !st.OldKeyStillUsed && covered
		}
	}
	deactCovered := false
	if st.Deactivation != nil && evOK {
		old, _, err := keySuccesses(tx, ws, st.OldKeyID, st.Deactivation.CutoffAt)
		if err != nil {
			return nil, err
		}
		st.OldKeyAfterStop = old
		if r.ConnectorID != nil {
			ok, src, err := containEvidenceCovers(tx, ws, *r.ConnectorID, st.Deactivation.CutoffAt)
			if err != nil {
				return nil, err
			}
			if ok {
				deactCovered = true
				st.Coverage = append(st.Coverage, "coverage:"+src+"@"+st.Deactivation.CutoffAt.UTC().Format(time.RFC3339))
			}
		}
	}

	// Offers.
	refuse := func(o *OldKeyOffer, code, msg string) { o.Refusals = append(o.Refusals, KeyStepRefusal{code, msg}) }
	rotated := st.RotatedAt != nil && (r.State == RemediationApplied || r.State == RemediationProven)
	for _, o := range []*OldKeyOffer{&st.Deactivate, &st.Delete} {
		switch o.State {
		case "applied", "skipped":
			refuse(o, RemCodeStepDone, "This step is "+o.State+".")
		case RemStepInFlight:
			refuse(o, RemCodeBusy, "This step's write is in flight; AuthSec reads AWS before writing again.")
		}
		if !rotated {
			refuse(o, RemCodeRotationNotApplied, "The new key has not been created and handed over yet.")
		}
	}
	if rotated && !st.NewKeyInUse {
		msg := "No call signed by the new key " + st.NewKeyID + " has succeeded since the handover (CloudTrail)."
		refuse(&st.Deactivate, RemCodeNewKeyNotInUse, msg)
		refuse(&st.Delete, RemCodeNewKeyNotInUse, msg)
	}
	// The remediation role deletes keys only of users tagged
	// authsec:key-rotation=true (F3, DECISION F3-4), read from the stored
	// identity as at planning: an untagged user's delete is refused here, not
	// left to fail at AWS. Deactivation stays offered (any user's key may be
	// deactivated).
	if del != nil && del.State != "applied" && del.State != "skipped" {
		owner, err := remIdentityByARN(tx, ws, r.TargetRef)
		if err != nil {
			return nil, err
		}
		if !keyRotationOptedIn(owner) {
			refuse(&st.Delete, RemReasonKeyRotationNotEnabled, "The user is not tagged "+awsdiscovery.RemediationKeyRotationTag+
				"=true: the remediation role deletes access keys only of users you opted in. Tag the user (AuthSec sees the tag after the next "+
				"discovery scan), or delete the old key yourself once it stays unused.")
		}
	}
	if st.Deactivate.State != "applied" && st.Deactivate.State != "skipped" {
		switch {
		case st.OldKey.State == "inactive" || st.OldKey.State == "deleted":
			refuse(&st.Deactivate, RemCodeOldKeyAlreadyInactive, "The old key is already "+st.OldKey.State+" ("+st.OldKey.Source+").")
		case st.NewKeyInUse && st.OldKeyStillUsed:
			refuse(&st.Deactivate, RemCodeOldKeyStillUsed, "The latest successful call is signed by the old key: a consumer has not switched to the new key.")
		case st.NewKeyInUse && !st.SwitchConfirmed:
			refuse(&st.Deactivate, RemCodeEvidenceNotReceived, "CloudTrail has not been received past the new key's first use; the switch cannot be confirmed yet.")
		}
	}
	switch {
	case st.Deactivation == nil:
		refuse(&st.Delete, RemCodeOldKeyNotDeactivated, "The old key has not been deactivated (by this rotation's step or a key stop).")
	case len(st.OldKeyAfterStop) > 0:
		refuse(&st.Delete, RemCodeOldKeyUsedAfterStop, "A call signed by the old key succeeded after its deactivation: the stop did not hold.")
	case !deactCovered:
		refuse(&st.Delete, RemCodeEvidenceNotReceived, "CloudTrail has not been received past the deactivation's cutoff; no success cannot be shown yet.")
	}
	if del != nil {
		var pcs []uuid.UUID
		if err := tx.Raw(`SELECT id FROM pending_change WHERE workspace_id = ? AND kind = ? AND target_ref = ? AND state = 'pending' AND expires_at > ?
		    ORDER BY requested_at DESC LIMIT 1`, ws, PendingChangeKindOldKeyDelete, oldKeyTarget(id), now).Scan(&pcs).Error; err != nil {
			return nil, err
		}
		if len(pcs) > 0 {
			st.Delete.PendingChangeID = &pcs[0]
			refuse(&st.Delete, RemCodeDeletePending, "The deletion waits for a second person (pending change "+pcs[0].String()+").")
		}
	}
	st.Deactivate.Offered = len(st.Deactivate.Refusals) == 0
	st.Delete.Offered = len(st.Delete.Refusals) == 0
	return st, nil
}

func oldKeyTarget(id uuid.UUID) string { return "agent_remediation:" + id.String() + ":old_key" }

// keyFromReadback reads a key's state from a step's readback {observed:{keys}}.
func keyFromReadback(raw, key string, at *time.Time, source string, prev OldKeyKnownState) OldKeyKnownState {
	var rb struct {
		Observed struct {
			Keys []struct {
				ID     string `json:"id"`
				Active bool   `json:"active"`
			} `json:"keys"`
		} `json:"observed"`
	}
	if json.Unmarshal([]byte(raw), &rb) != nil || rb.Observed.Keys == nil {
		return prev
	}
	out := OldKeyKnownState{State: "deleted", Source: source, ObservedAt: utcPtr(at)}
	for _, k := range rb.Observed.Keys {
		if k.ID == key {
			out.State = "inactive"
			if k.Active {
				out.State = "active"
			}
		}
	}
	return out
}

// keySuccesses lists (up to oldKeyEvidenceCap) the event ids of calls signed
// by key that succeeded at or after since, oldest first, and the first's time.
func keySuccesses(tx *gorm.DB, ws uuid.UUID, key string, since time.Time) ([]string, *time.Time, error) {
	out := []string{}
	if key == "" {
		return out, nil, nil
	}
	var rows []struct {
		EventID   string
		EventTime time.Time
	}
	if err := tx.Raw(`SELECT event_id, event_time FROM agent_evidence_event
	    WHERE workspace_id = ? AND access_key_id = ? AND outcome = 'success' AND event_time >= ?
	    ORDER BY event_time, id LIMIT ?`, ws, key, since.UTC(), oldKeyEvidenceCap).Scan(&rows).Error; err != nil {
		return nil, nil, err
	}
	var first *time.Time
	for i, r := range rows {
		out = append(out, r.EventID)
		if i == 0 {
			t := r.EventTime.UTC()
			first = &t
		}
	}
	return out, first, nil
}

// agentEvidenceSchemaOK reports whether the evidence store's typed key
// column exists (migration 270).
func agentEvidenceSchemaOK(tx *gorm.DB) (bool, error) {
	var n int64
	// TENANT-EXEMPT: reads the Postgres catalog only, no workspace data.
	err := tx.Raw(`SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public'
	    AND table_name = 'agent_evidence_event' AND column_name = 'access_key_id'`).Scan(&n).Error
	return n > 0, err
}

// OldKey is GET /remediations/:id/old-key.
func (s *RemediationService) OldKey(ctx context.Context, ws, id uuid.UUID) (*OldKeyStatus, error) {
	// TENANT-EXEMPT: not a statement here: the schema gates read the Postgres catalog only.
	if err := RequireRemediation(s.db); err != nil {
		return nil, err
	}
	// TENANT-EXEMPT: not a statement here: the schema gate reads the Postgres catalog only.
	if err := RequireKeyWorkflow(s.db); err != nil {
		return nil, err
	}
	var out *OldKeyStatus
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		var err error
		out, err = oldKeyStatusTx(tx, ws, id, s.now().UTC())
		return err
	})
	return out, err
}

/* --------------------------------- actions --------------------------------- */

// OldKeyDeleteResult is POST /remediations/:id/old-key/delete's answer.
type OldKeyDeleteResult struct {
	OldKey        *OldKeyStatus      `json:"old_key"`
	PendingChange *PendingChangeView `json:"pending_change"`
}

// PendingRef implements PendingAnswer (§5.4 item 3).
func (r OldKeyDeleteResult) PendingRef() (string, uuid.UUID, bool) {
	return pendingChangeRef(r.PendingChange)
}

func refusedOffer(o OldKeyOffer, what string) error {
	if len(o.Refusals) == 0 {
		return nil
	}
	return govConflict(o.Refusals[0].Code, what+" is not offered: "+o.Refusals[0].Message, map[string]any{"refusals": o.Refusals})
}

// DeactivateOldKey is POST /remediations/:id/old-key/deactivate: tier 4
// (governance:remediate held now). Offered once the switch is confirmed;
// never by time. DECISION F1-3: no second person -- deactivating tightens
// (the same change a tier-1 key stop makes) and the rotation it follows was
// already approved by one; the deletion, which cannot be undone, needs one.
func (s *RemediationService) DeactivateOldKey(ctx context.Context, ws, id, actor uuid.UUID, reason string) (*OldKeyStatus, error) {
	if _, err := s.OldKey(ctx, ws, id); err != nil {
		return nil, err
	}
	reason = strings.TrimSpace(reason)
	if len(reason) > maxRemediationReason {
		return nil, GovBadParam("reason", "reason is too long.")
	}
	var seq int
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		ok, err := holdsRemediate(tx, ws, actor)
		if err != nil {
			return err
		}
		if !ok {
			return govErr(http.StatusForbidden, RemCodeRemediateRequired, "Deactivating a key needs governance:remediate (tier 4).", nil)
		}
		st, err := oldKeyStatusTx(tx, ws, id, s.now().UTC())
		if err != nil {
			return err
		}
		if err := refusedOffer(st.Deactivate, "Deactivating the old key"); err != nil {
			return err
		}
		seq = st.Deactivate.Seq
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := s.RunHeldStep(ctx, ws, id, seq, actor, reason); err != nil {
		return nil, err
	}
	return s.OldKey(ctx, ws, id)
}

type oldKeyDeletePayload struct {
	RemediationID uuid.UUID `json:"remediation_id"`
	Seq           int       `json:"seq"`
	OldKeyID      string    `json:"old_key_id"`
	PlanHash      string    `json:"plan_hash"`
}

// RequestOldKeyDelete is POST /remediations/:id/old-key/delete: tier 4, and
// a SECOND PERSON holding governance:approve applies it through the pending
// change (remediation.delete_old_key). DECISION F1-4: no break-glass -- a
// workspace with no other approver cannot delete a key through AuthSec (409
// second_person_required); deleting cannot be undone, and an Inactive key
// harms nothing while it waits.
func (s *RemediationService) RequestOldKeyDelete(ctx context.Context, ws, id, actor uuid.UUID, reason string) (*OldKeyDeleteResult, error) {
	if _, err := s.OldKey(ctx, ws, id); err != nil {
		return nil, err
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "delete the old access key after rotation"
	}
	if len(reason) > MaxPendingChangeReason {
		return nil, GovBadParam("reason", "reason is too long.")
	}
	now := s.now().UTC()
	res := &OldKeyDeleteResult{}
	err := tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		ok, err := holdsRemediate(tx, ws, actor)
		if err != nil {
			return err
		}
		if !ok {
			return govErr(http.StatusForbidden, RemCodeRemediateRequired, "Deleting a key needs governance:remediate (tier 4).", nil)
		}
		if _, err := readRemediation(tx, ws, id, true); err != nil {
			return err
		}
		st, err := oldKeyStatusTx(tx, ws, id, now)
		if err != nil {
			return err
		}
		if err := refusedOffer(st.Delete, "Deleting the old key"); err != nil {
			return err
		}
		approvers, err := WorkspaceUsersHoldingPermission(tx, ws, "governance", "approve")
		if err != nil {
			return err
		}
		second := false
		for _, a := range approvers {
			second = second || a != actor
		}
		if !second {
			return govConflict(RemCodeSecondPersonRequired, "Deleting a key needs a second person holding governance:approve; this workspace has none "+
				"besides you. The key stays Inactive (it harms nothing) until one approves.", nil)
		}
		pc, err := insertPendingChangeTx(tx, ws, PendingChangeKindOldKeyDelete, oldKeyTarget(id),
			oldKeyDeletePayload{RemediationID: id, Seq: st.Delete.Seq, OldKeyID: st.OldKeyID, PlanHash: st.planHash}, reason, actor, now)
		if err != nil {
			return err
		}
		v := pc.view()
		res.PendingChange = &v
		return appendGovEvent(tx, ws, GovEventRemediationOldKeyDeleteRequested, models.GovActorUser, actor.String(), govEventRefs{},
			map[string]any{"remediation_id": id, "pending_change_id": pc.ID, "seq": st.Delete.Seq, "old_key_id": st.OldKeyID,
				"new_key_evidence_ids": st.NewKeyEvidence, "deactivation": st.Deactivation, "coverage_ids": st.Coverage})
	})
	if err != nil {
		return nil, err
	}
	if res.OldKey, err = s.OldKey(ctx, ws, id); err != nil {
		return nil, err
	}
	return res, nil
}

// applyOldKeyDelete is the pending change applier: a second person approved
// the deletion. Every condition is checked again in the approving
// transaction (a success of the old key since the request refuses it); the
// step is marked approved and run after commit (and by the worker, should
// the process stop first).
func applyOldKeyDelete(tx *gorm.DB, ws uuid.UUID, pc *pendingChangeRow) (func(), error) {
	var p oldKeyDeletePayload
	if err := json.Unmarshal([]byte(pc.Payload), &p); err != nil {
		return nil, fmt.Errorf("pending change %s: payload: %w", pc.ID, err)
	}
	if pc.ApprovedBy == nil || *pc.ApprovedBy == pc.RequestedBy {
		return nil, govErr(http.StatusForbidden, GovCodeSelfApproval, "You requested this deletion; another approver must decide.", nil)
	}
	r, err := readRemediation(tx, ws, p.RemediationID, true)
	if err != nil {
		return nil, err
	}
	if r.PlanHash != p.PlanHash {
		return nil, govConflict("change_stale", "The rotation changed since this was requested; reject it.", nil)
	}
	st, err := oldKeyStatusTx(tx, ws, p.RemediationID, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	// The open request itself is the only refusal allowed now.
	var left []KeyStepRefusal
	for _, rf := range st.Delete.Refusals {
		if rf.Code != RemCodeDeletePending {
			left = append(left, rf)
		}
	}
	if len(left) > 0 {
		return nil, govConflict(left[0].Code, "The deletion can no longer be approved: "+left[0].Message, map[string]any{"refusals": left})
	}
	if st.Delete.Seq != p.Seq || st.OldKeyID != p.OldKeyID {
		return nil, govConflict("change_stale", "The step changed since this was requested; reject it.", nil)
	}
	approved, _ := json.Marshal(map[string]any{"approved_change_id": pc.ID.String(), "approved_by": pc.ApprovedBy.String()})
	if err := tx.Exec(`UPDATE agent_remediation_step SET after = after || ?::jsonb, updated_at = now()
	    WHERE workspace_id = ? AND remediation_id = ? AND seq = ?`, string(approved), ws, p.RemediationID, p.Seq).Error; err != nil {
		return nil, err
	}
	if err := appendGovEvent(tx, ws, GovEventRemediationApproved, models.GovActorUser, pc.ApprovedBy.String(), govEventRefs{},
		map[string]any{"remediation_id": p.RemediationID, "pending_change_id": pc.ID, "requested_by": pc.RequestedBy, "old_key_delete": true,
			"seq": p.Seq}); err != nil {
		return nil, err
	}
	approver, rid, seq := *pc.ApprovedBy, p.RemediationID, p.Seq
	return func() { kickHeldStep(ws, rid, seq, approver) }, nil
}

func init() { registerPendingChangeKind(PendingChangeKindOldKeyDelete, applyOldKeyDelete) }

var heldRun = struct {
	sync.RWMutex
	f func(ws, id uuid.UUID, seq int, actor uuid.UUID)
}{}

// SetRemediationHeldRun replaces what runs an approved held step after
// commit (tests: synchronously); nil restores the default (a background run
// on the process database; the worker runs an approved step the process did
// not). It returns the undo.
func SetRemediationHeldRun(f func(ws, id uuid.UUID, seq int, actor uuid.UUID)) (restore func()) {
	heldRun.Lock()
	prev := heldRun.f
	heldRun.f = f
	heldRun.Unlock()
	return func() { SetRemediationHeldRun(prev) }
}

func kickHeldStep(ws, id uuid.UUID, seq int, actor uuid.UUID) {
	heldRun.RLock()
	f := heldRun.f
	heldRun.RUnlock()
	if f != nil {
		f(ws, id, seq, actor)
		return
	}
	db := remediationDB()
	if db == nil {
		return
	}
	go func() {
		if err := NewRemediationService(db).RunHeldStep(context.Background(), ws, id, seq, actor, "approved by a second person"); err != nil {
			log.Printf("[remediation] workspace %s remediation %s step %d: %v", ws, id, seq, err)
		}
	}()
}

// RunHeldStep runs one held step of an applied rotation (the caller decided
// it may: an offer, or an approved deletion). It is the same in-flight
// machine as the executor's (L3, agent_remediation_inflight.go): the step is
// recorded in_flight with its intent BEFORE AWS is called; a step found
// in_flight (a run that stopped) or needs_attention is first reconciled by
// reading AWS (awsremediate.Engine.Reconcile): applied -> applied, not
// applied -> the write is made, unknown -> needs_attention (nothing is
// written; a person runs the step again to reconcile again). A failure
// leaves the step failed (offered again); the rotation itself stays applied
// (a held step never moves the remediation to failed or needs_attention).
func (s *RemediationService) RunHeldStep(ctx context.Context, ws, id uuid.UUID, seq int, actor uuid.UUID, note string) error {
	now := s.now().UTC()
	var r *remediationRow
	var row *remediationStepRow
	reconcile := false
	err := tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		var ids []uuid.UUID
		if err := tx.Raw(`UPDATE agent_remediation SET lease_until = ?
		    WHERE workspace_id = ? AND id = ? AND state IN ('applied', 'proven') AND (lease_until IS NULL OR lease_until < ?)
		    RETURNING id`, now.Add(remediationLease), ws, id, now).Scan(&ids).Error; err != nil {
			return err
		}
		if len(ids) == 0 {
			if _, err := readRemediation(tx, ws, id, false); err != nil {
				return err
			}
			return govConflict(RemCodeBusy, "The remediation is running, or not applied; try again shortly.", nil)
		}
		var err error
		if r, err = readRemediation(tx, ws, id, false); err != nil {
			return err
		}
		steps, err := readRemediationSteps(tx, ws, id)
		if err != nil {
			return err
		}
		for i := range steps {
			if steps[i].Seq == seq {
				row = &steps[i]
			}
		}
		if row == nil || !remHeldByKind(r.Kind, row.Op) {
			return GovNotFound()
		}
		switch row.State {
		case RemStepHeld, "failed":
		case RemStepInFlight, RemStepNeedsAttention:
			reconcile = true
		default:
			return govConflict(RemCodeStepDone, "This step is "+row.State+".", nil)
		}
		// Intent first: in flight before any AWS call. A step being
		// reconciled keeps the intent of the write whose outcome is unknown.
		attempt, _ := json.Marshal(map[string]any{"attempt_started_at": now.Format(time.RFC3339Nano), "attempt_by": actor.String()})
		if reconcile {
			return tx.Exec(`UPDATE agent_remediation_step SET state = 'in_flight', after = after || ?::jsonb, updated_at = now()
			    WHERE workspace_id = ? AND remediation_id = ? AND seq = ?`, string(attempt), ws, id, seq).Error
		}
		return tx.Exec(`UPDATE agent_remediation_step SET state = 'in_flight', error = '', after = after || ?::jsonb, intent = ?::jsonb,
		        in_flight_at = ?, attempts = attempts + 1, updated_at = now()
		    WHERE workspace_id = ? AND remediation_id = ? AND seq = ?`, string(attempt), remJSON(heldStepIntent(*row, now, actor)), now,
			ws, id, seq).Error
	})
	if err != nil {
		return err
	}
	defer func() {
		_ = tenancy.InWorkspace(context.Background(), s.db, ws, func(tx *gorm.DB) error {
			return tx.Exec(`UPDATE agent_remediation SET lease_until = NULL WHERE workspace_id = ? AND id = ?`, ws, id).Error
		})
	}()
	st := row.step()
	failStep := func(code, msg string) error {
		_ = s.updateStep(ctx, ws, id, seq, "failed", nil, nil, code+": "+msg, nil, nil)
		_ = tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
			return appendGovEvent(tx, ws, GovEventRemediationFailed, models.GovActorSystem, "remediation", govEventRefs{},
				map[string]any{"remediation_id": id, "step": seq, "op": row.Op, "code": code, "message": truncate(msg, 500), "held_step": true})
		})
		return govErr(http.StatusBadGateway, code, "The step failed: "+msg, map[string]any{"seq": seq})
	}
	acc := remediationAccess()
	if acc == nil || r.ConnectorID == nil {
		_ = s.updateStep(ctx, ws, id, seq, RemStepHeld, nil, nil, "remediation_unavailable: AWS access for remediation is not configured", nil, nil)
		return govErr(http.StatusServiceUnavailable, GovCodeRemediationUnavailable, "AWS access for remediation is not configured.", nil)
	}
	a, err := acc.Open(ctx, ws, *r.ConnectorID, id)
	if err != nil {
		code, msg := "remediation_role_unavailable", "The remediation role could not be used."
		if ge, ok := err.(*GovError); ok {
			code, msg = ge.Code, ge.Message
		}
		_ = s.updateStep(ctx, ws, id, seq, RemStepHeld, nil, nil, code+": "+msg, nil, nil)
		return govErr(http.StatusServiceUnavailable, code, msg, nil)
	}
	acct := awsremediate.RefuseReactivation(a)
	done := func(rb map[string]any, reconciled bool) error {
		at := s.now().UTC()
		if err := s.updateStep(ctx, ws, id, seq, "applied", st.After, rb, "", nil, &at); err != nil {
			return err
		}
		return tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
			if err := appendGovEvent(tx, ws, GovEventRemediationStepApplied, models.GovActorUser, actor.String(), govEventRefs{},
				map[string]any{"remediation_id": id, "seq": seq, "op": row.Op, "key_id": st.After["key_id"], "reconciled": reconciled,
					"note": truncate(note, 500)}); err != nil {
				return err
			}
			if row.Op == awsremediate.OpDeleteAccessKey {
				return closeLeakedKeysTx(tx, ws, id, at)
			}
			return nil
		})
	}
	eng := &awsremediate.Engine{A: acct}
	if reconcile {
		// The outcome of an earlier write is unknown: read before writing
		// (L3's reconcile, the same as the executor's).
		rec, rerr := eng.Reconcile(ctx, &st, intentOf(*row))
		if rerr != nil {
			_ = s.updateStep(ctx, ws, id, seq, RemStepInFlight, nil, nil, "reconcile: the read failed; nothing was written", nil, nil)
			return govErr(http.StatusBadGateway, "reconcile_failed", "AWS could not be read to settle an earlier write; nothing was written.", nil)
		}
		if err := s.recordReconcile(ctx, ws, id, seq, row.Op, rec); err != nil {
			return err
		}
		switch rec.Result {
		case awsremediate.ReconcileApplied:
			ok, obs, _ := awsremediate.Readback(ctx, acct, &st)
			return done(map[string]any{"ok": ok, "observed": obs, "reconciled": true}, true)
		case awsremediate.ReconcileNotApplied:
			// Nothing was written (DECISION L3-4): write it now, under a new
			// intent.
			if err := tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
				return tx.Exec(`UPDATE agent_remediation_step SET intent = ?::jsonb, in_flight_at = ?, attempts = attempts + 1, updated_at = now()
				    WHERE workspace_id = ? AND remediation_id = ? AND seq = ? AND state = 'in_flight'`,
					remJSON(heldStepIntent(*row, s.now().UTC(), actor)), s.now().UTC(), ws, id, seq).Error
			}); err != nil {
				return err
			}
		default:
			// Unknown: nothing more is written until a person runs the step
			// again (it is reconciled again first).
			_ = s.updateStep(ctx, ws, id, seq, RemStepNeedsAttention, nil, nil, "reconcile: "+rec.Detail, nil, nil)
			return govConflict(RemCodeNeedsAttention, "The earlier write's outcome is unknown ("+rec.Detail+"); nothing was written. "+
				"Check the key in AWS, then run the step again to reconcile.", map[string]any{"reconcile": rec.Result})
		}
	}
	if err := eng.Check(ctx, &st); err != nil {
		return failStep(awsremediate.CodeOf(err), err.Error())
	}
	out, aerr := eng.Apply(ctx, &st)
	for k, v := range out {
		st.After[k] = v
	}
	if aerr != nil {
		return failStep(awsremediate.CodeOf(aerr), aerr.Error())
	}
	ok, obs, rerr := awsremediate.Readback(ctx, acct, &st)
	rb := map[string]any{"ok": ok, "observed": obs}
	if rerr != nil {
		rb["error"] = "the readback could not be made"
	}
	if err := done(rb, false); err != nil {
		return err
	}
	if _, err := s.Proof(ctx, ws, id); err != nil {
		log.Printf("[remediation] workspace %s remediation %s: proof after step %d: %v", ws, id, seq, err)
	}
	return nil
}

// heldStepIntent is a held step's write intent (L3's Intent shape; the
// deactivate and delete ops carry no idempotency token).
func heldStepIntent(row remediationStepRow, now time.Time, actor uuid.UUID) awsremediate.Intent {
	st := row.step()
	return awsremediate.Intent{"op": st.Op, "target": st.Target, "event_name": st.EventName, "expected": st.After,
		"attempt": row.Attempts + 1, "started_at": now.Format(time.RFC3339Nano), "attempt_by": actor.String()}
}

// runApprovedHeldSteps runs the approved deletions the process did not run
// (the worker): a held step whose after names its approved change; and it
// reconciles a held step left in flight (L3: the run stopped after recording
// its intent), as the executor's sweep does for every other step.
func (s *RemediationService) runApprovedHeldSteps(ctx context.Context, ws uuid.UUID) {
	// TENANT-EXEMPT: not a statement here: the schema gate reads the Postgres catalog only.
	if ok, _ := KeyWorkflowStatus(s.db); !ok {
		return
	}
	var rows []struct {
		RemediationID uuid.UUID
		Seq           int
		ApprovedBy    string
	}
	if err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		return tx.Raw(`SELECT st.remediation_id, st.seq, COALESCE(st.after->>'approved_by', st.after->>'attempt_by') AS approved_by FROM agent_remediation_step st
		    JOIN agent_remediation r ON r.workspace_id = st.workspace_id AND r.id = st.remediation_id
		   WHERE st.workspace_id = ? AND r.kind = ? AND r.state IN ('applied', 'proven') AND (r.lease_until IS NULL OR r.lease_until < now())
		     AND ((st.op = ? AND st.state IN ('held', 'in_flight') AND (st.after->>'approved_change_id') IS NOT NULL)
		       OR (st.op IN (?, ?) AND st.state = 'in_flight'))
		   LIMIT 20`, ws, RemediationRotateIAMKey, awsremediate.OpDeleteAccessKey, awsremediate.OpDeleteAccessKey,
			awsremediate.OpDeactivateAccessKey).Scan(&rows).Error
	}); err != nil {
		log.Printf("[remediation] workspace %s: approved held steps: %v", ws, err)
		return
	}
	for _, r := range rows {
		actor, _ := uuid.Parse(r.ApprovedBy)
		if err := s.RunHeldStep(ctx, ws, r.RemediationID, r.Seq, actor, "approved by a second person (worker)"); err != nil {
			log.Printf("[remediation] workspace %s remediation %s step %d: %v", ws, r.RemediationID, r.Seq, err)
		}
	}
}

// closeLeakedKeysTx closes the open leaked-key workflows of a rotation whose
// old key was just deleted (agent_leaked_key.go).
func closeLeakedKeysTx(tx *gorm.DB, ws, remediationID uuid.UUID, at time.Time) error {
	return tx.Exec(`UPDATE agent_leaked_key SET state = 'closed', closed_at = ?, closed_reason = 'the old key was deleted', updated_at = now()
	    WHERE workspace_id = ? AND remediation_id = ? AND state = 'open'`, at, ws, remediationID).Error
}

// keyLastSuccess is the time of the newest successful call signed by key at
// or after since (nil: none).
func keyLastSuccess(tx *gorm.DB, ws uuid.UUID, key string, since time.Time) (*time.Time, error) {
	if key == "" {
		return nil, nil
	}
	var ts []time.Time
	if err := tx.Raw(`SELECT event_time FROM agent_evidence_event WHERE workspace_id = ? AND access_key_id = ? AND outcome = 'success'
	    AND event_time >= ? ORDER BY event_time DESC LIMIT 1`, ws, key, since.UTC()).Scan(&ts).Error; err != nil {
		return nil, err
	}
	if len(ts) == 0 {
		return nil, nil
	}
	t := ts[0].UTC()
	return &t, nil
}
