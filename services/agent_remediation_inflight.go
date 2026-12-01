package services

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/awsremediate"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

// A fix never repeats a write whose outcome is unknown (PR #114 review §1.5;
// SPEC-authsec-iga-backend.md §5.4.1, §7.2; migration 341).
//
// Step states (agent_remediation_step.state):
//
//	pending | waiting --(intent recorded, BEFORE the call)--> in_flight
//	in_flight --(definitive answer)--> applied | failed
//	in_flight --(no answer: timeout, crash, lease lapsed)--> stays in_flight
//	in_flight --(next run: reconcile, reads only)-->
//	    applied       -> applied (readback recorded), the run goes on
//	    not_applied   -> the write is sent again (a new intent, attempt+1)
//	    unknown       -> needs_attention
//	    undelivered   -> needs_attention, proposed: remove the new key
//	needs_attention --(a person applies the fix again: tier 4, second
//	    person or break-glass)--> the proposed action (remove the undelivered
//	    key; then failed, so the rotation can be applied afresh), or a
//	    reconcile that may write only when it reads not_applied
//
// The remediation moves to needs_attention with its step, raises an ask (W4,
// role remediator) and writes nothing more until a person applies it again.
// A read that fails during a reconcile leaves the step in_flight and the
// remediation applying: the sweep reconciles again a minute later, reading
// only.
//
// DECISION L3-3: a step's outcome is "unknown" unless AWS answered (a
// client-fault API error is a definitive "not applied", awsremediate.
// Definitive); a timeout, a connection error, a server fault, a crash and a
// lapsed lease are all unknown. DECISION L3-4: a not_applied reconcile of an
// in_flight step may retry automatically (nothing was written, the
// before-state is checked again); unknown and undelivered never do.
// DECISION L3-5: the executor's lease is renewed while it runs
// (remediationLease/3), and its lapse no longer means "run the step again":
// it means "reconcile it".

// Step states and codes (341).
const (
	RemStepInFlight           = "in_flight"
	RemStepNeedsAttention     = "needs_attention"
	RemediationNeedsAttention = "needs_attention"
	// RemCodeNeedsAttention: the remediation waits for a person after an
	// unknown outcome.
	RemCodeNeedsAttention = "remediation_needs_attention"
)

// Governance events of the in-flight machinery.
const (
	GovEventRemediationNeedsAttention = "remediation.needs_attention"
	GovEventRemediationReconciled     = "remediation.step_reconciled"
)

func init() {
	GovEventVocabulary = append(GovEventVocabulary,
		GovEventKind{GovEventRemediationNeedsAttention, GovCatRemediation, GovObjRemediation,
			"A remediation step's outcome is unknown (or a new key nobody received exists): nothing is written again until a person applies the fix again."},
		GovEventKind{GovEventRemediationReconciled, GovCatRemediation, GovObjRemediation,
			"A remediation step found in flight was reconciled by reading AWS: applied, not applied, unknown or undelivered."})
}

// remediationRunLease renews the executor's lease while a run lasts
// (DECISION L3-5). The returned stop ends the renewal.
func (s *RemediationService) holdLease(ws, id uuid.UUID) (stop func()) {
	done := make(chan struct{})
	every := remediationLease / 3
	go func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				until := s.now().UTC().Add(remediationLease)
				if err := tenancy.InWorkspace(context.Background(), s.db, ws, func(tx *gorm.DB) error {
					return tx.Exec(`UPDATE agent_remediation SET lease_until = ? WHERE workspace_id = ? AND id = ? AND lease_until IS NOT NULL`,
						until, ws, id).Error
				}); err != nil {
					log.Printf("[remediation] workspace %s remediation %s: renew the lease: %v", ws, id, err)
				}
			}
		}
	}()
	return func() { close(done) }
}

func intentOf(row remediationStepRow) awsremediate.Intent {
	in := awsremediate.Intent{}
	_ = json.Unmarshal([]byte(row.Intent), &in)
	return in
}

func reconcileOf(row remediationStepRow) map[string]any {
	m := map[string]any{}
	_ = json.Unmarshal([]byte(row.Reconcile), &m)
	return m
}

// markInFlight records the step's intent and moves it in_flight, BEFORE its
// write is sent. Nothing is sent when this fails.
func (s *RemediationService) markInFlight(ctx context.Context, ws, id uuid.UUID, seq, attempts int, in awsremediate.Intent) error {
	return tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		res := tx.Exec(`UPDATE agent_remediation_step SET state = 'in_flight', intent = ?::jsonb, in_flight_at = ?, attempts = ?, error = '',
		        updated_at = now()
		    WHERE workspace_id = ? AND remediation_id = ? AND seq = ? AND state IN ('pending', 'waiting', 'in_flight', 'needs_attention')`,
			remJSON(in), s.now().UTC(), attempts, ws, id, seq)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			return fmt.Errorf("remediation %s step %d: not in a state that may be written", id, seq)
		}
		return nil
	})
}

// checkpointIntent records what a multi-call write learnt (a new key's id)
// before its next call.
func (s *RemediationService) checkpointIntent(ctx context.Context, ws, id uuid.UUID, seq int, in awsremediate.Intent) error {
	return tenancy.InWorkspace(context.WithoutCancel(ctx), s.db, ws, func(tx *gorm.DB) error {
		return tx.Exec(`UPDATE agent_remediation_step SET intent = ?::jsonb, updated_at = now()
		    WHERE workspace_id = ? AND remediation_id = ? AND seq = ? AND state = 'in_flight'`, remJSON(in), ws, id, seq).Error
	})
}

// recordReconcile keeps the reconcile's result on the step and its event.
func (s *RemediationService) recordReconcile(ctx context.Context, ws, id uuid.UUID, seq int, op string, rec *awsremediate.Reconciled) error {
	return tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		if err := tx.Exec(`UPDATE agent_remediation_step SET reconcile = ?::jsonb, updated_at = now()
		    WHERE workspace_id = ? AND remediation_id = ? AND seq = ?`, remJSON(reconcileView(rec, s.now)), ws, id, seq).Error; err != nil {
			return err
		}
		return appendGovEvent(tx, ws, GovEventRemediationReconciled, models.GovActorSystem, "remediation", govEventRefs{},
			map[string]any{"remediation_id": id, "step": seq, "op": op, "result": rec.Result, "detail": rec.Detail})
	})
}

func reconcileView(rec *awsremediate.Reconciled, now func() time.Time) map[string]any {
	m := map[string]any{"result": rec.Result, "detail": rec.Detail, "observed": rec.Observed, "at": now().UTC()}
	if rec.Proposed != nil {
		m["proposed"] = rec.Proposed
	}
	return m
}

// needsAttention stops the remediation at step seq after an unknown outcome
// (or an undelivered key): the step and the remediation move to
// needs_attention, an ask is raised (W4), and nothing more is written until a
// person applies the fix again.
func (s *RemediationService) needsAttention(ctx context.Context, ws uuid.UUID, r *remediationRow, row remediationStepRow,
	after map[string]any, rec *awsremediate.Reconciled) error {
	reason := "outcome_unknown"
	question := fmt.Sprintf("AuthSec cannot tell whether step %d (%s on %s) of a fix was applied: %s. It will not write it again by itself. "+
		"Check the target in AWS, then apply the fix again to reconcile it (it is written again only if it reads not applied).",
		row.Seq, row.Op, row.Target, rec.Detail)
	choices := []string{"Apply the fix again (reconcile)", "Leave it; I will fix it by hand"}
	if rec.Result == awsremediate.ReconcileUndelivered {
		reason = "undelivered_key"
		question = fmt.Sprintf("A key rotation was interrupted: %s. The old key is unchanged. Apply the fix again to approve removing the undelivered key "+
			"(a second person decides, as for any fix); then the rotation can be applied afresh.", rec.Detail)
		choices = []string{"Remove the undelivered key", "Leave it; I will remove it by hand"}
	}
	msg := RemCodeNeedsAttention + ": step " + fmt.Sprint(row.Seq) + " " + row.Op + ": " + rec.Detail
	return tenancy.InWorkspace(context.WithoutCancel(ctx), s.db, ws, func(tx *gorm.DB) error {
		set := `state = 'needs_attention', reconcile = ?::jsonb, error = ?, updated_at = now()`
		args := []any{remJSON(reconcileView(rec, s.now)), truncate(rec.Detail, 2000)}
		if after != nil {
			set += `, after = ?::jsonb`
			args = append(args, remJSON(after))
		}
		args = append(args, ws, r.ID, row.Seq)
		if err := tx.Exec(`UPDATE agent_remediation_step SET `+set+` WHERE workspace_id = ? AND remediation_id = ? AND seq = ?`, args...).Error; err != nil {
			return err
		}
		if err := tx.Exec(`UPDATE agent_remediation SET state = 'needs_attention', state_reason = ?, error = ?, updated_at = now()
		    WHERE workspace_id = ? AND id = ? AND state IN ('applying', 'applied')`, reason, truncate(msg, 2000), ws, r.ID).Error; err != nil {
			return err
		}
		ask := RemediationAsk{RemediationID: r.ID, CaseID: r.CaseID, Role: "remediator", Question: question, Choices: choices,
			Reason: reason, RequestedBy: r.RequestedBy}
		ref, err := remediationAsks().CreateAsk(tx, ws, ask)
		if err != nil {
			return err
		}
		entry := []map[string]any{{"ref": ref, "role": ask.Role, "reason": reason, "seq": row.Seq}}
		if err := tx.Exec(`UPDATE agent_remediation SET asks = asks || ?::jsonb WHERE workspace_id = ? AND id = ?`, remJSON(entry), ws, r.ID).Error; err != nil {
			return err
		}
		payload := map[string]any{"remediation_id": r.ID, "step": row.Seq, "op": row.Op, "target": row.Target, "result": rec.Result,
			"detail": rec.Detail, "ask": ref}
		if rec.Proposed != nil {
			payload["proposed"] = rec.Proposed["action"]
		}
		return appendGovEvent(tx, ws, GovEventRemediationNeedsAttention, models.GovActorSystem, "remediation", govEventRefs{}, payload)
	})
}

// awsStepResult is what runAWSStep did.
type awsStepResult int

const (
	awsStepApplied awsStepResult = iota
	// awsStepStopped: the run ended here (failed or needs_attention); the
	// remediation's state says which.
	awsStepStopped
)

// runAWSStep runs one AWS step under the in-flight rules above. A returned
// error leaves the step as it is (pending, or in_flight to be reconciled)
// and the run is retried by the sweep.
func (s *RemediationService) runAWSStep(ctx context.Context, ws uuid.UUID, r *remediationRow, row remediationStepRow, st *awsremediate.Step,
	eng *awsremediate.Engine, acct awsremediate.Account) (awsStepResult, error) {
	id := r.ID
	in := intentOf(row)
	if row.State == RemStepInFlight || row.State == RemStepNeedsAttention {
		if prop, _ := reconcileOf(row)["proposed"].(map[string]any); row.State == RemStepNeedsAttention &&
			prop != nil && prop["action"] == awsremediate.ProposedRemoveUndeliveredKey {
			// A person approved the proposed action.
			return s.removeUndeliveredKey(ctx, ws, r, row, eng, prop)
		}
		if in.Op() == awsremediate.ProposedRemoveUndeliveredKey {
			return s.removeUndeliveredKey(ctx, ws, r, row, eng, map[string]any{"user_name": in["user_name"], "key_id": in["key_id"]})
		}
		if row.State == RemStepInFlight || len(in) > 0 {
			rec, err := eng.Reconcile(ctx, st, in)
			if err != nil {
				_ = s.updateStep(ctx, ws, id, row.Seq, row.State, nil, nil, "reconcile could not read AWS (retried by the sweep): "+err.Error(), nil, nil)
				return awsStepStopped, fmt.Errorf("reconcile step %d: %w", row.Seq, err)
			}
			if err := s.recordReconcile(ctx, ws, id, row.Seq, row.Op, rec); err != nil {
				return awsStepStopped, err
			}
			switch rec.Result {
			case awsremediate.ReconcileApplied:
				for k, v := range rec.After {
					st.After[k] = v
				}
				return awsStepApplied, s.stepApplied(ctx, ws, id, row.Seq, st, acct)
			case awsremediate.ReconcileNotApplied:
				// DECISION L3-4: nothing was written; write it (a new intent).
			default:
				after := st.After
				for k, v := range rec.After {
					after[k] = v
				}
				return awsStepStopped, s.needsAttention(ctx, ws, r, row, after, rec)
			}
		}
	}
	if err := eng.Check(ctx, st); err != nil {
		if awsremediate.OutcomeUnknown(err) {
			// A read failed: nothing was sent; retried by the sweep.
			return awsStepStopped, err
		}
		return awsStepStopped, s.fail(ctx, ws, id, row.Seq, awsremediate.CodeOf(err), err.Error())
	}
	attempts := row.Attempts + 1
	intent, err := eng.PrepareIntent(ctx, st, attempts, s.now())
	if err != nil {
		if awsremediate.OutcomeUnknown(err) {
			return awsStepStopped, err
		}
		return awsStepStopped, s.fail(ctx, ws, id, row.Seq, awsremediate.CodeOf(err), err.Error())
	}
	if err := s.markInFlight(ctx, ws, id, row.Seq, attempts, intent); err != nil {
		return awsStepStopped, err
	}
	out, aerr := eng.ApplyIntent(ctx, st, intent, func(in awsremediate.Intent) error {
		return s.checkpointIntent(ctx, ws, id, row.Seq, in)
	})
	for k, v := range out {
		st.After[k] = v
	}
	if aerr != nil {
		if awsremediate.CodeOf(aerr) == awsremediate.CodeUndelivered {
			row.State = RemStepInFlight
			if rec, rerr := eng.Reconcile(ctx, st, intent); rerr == nil && rec.Result == awsremediate.ReconcileUndelivered {
				_ = s.recordReconcile(ctx, ws, id, row.Seq, row.Op, rec)
				return awsStepStopped, s.needsAttention(ctx, ws, r, row, st.After, rec)
			}
		}
		if awsremediate.OutcomeUnknown(aerr) {
			// No definitive answer: the step stays in_flight; the sweep
			// reconciles it before anything else (never a blind re-send).
			_ = s.updateStep(ctx, ws, id, row.Seq, RemStepInFlight, st.After, nil, "no definitive answer from AWS; reconciling: "+aerr.Error(), nil, nil)
			return awsStepStopped, fmt.Errorf("step %d: outcome unknown: %w", row.Seq, aerr)
		}
		_ = s.updateStep(ctx, ws, id, row.Seq, "failed", st.After, nil, aerr.Error(), nil, nil)
		return awsStepStopped, s.fail(ctx, ws, id, row.Seq, awsremediate.CodeOf(aerr), aerr.Error())
	}
	return awsStepApplied, s.stepApplied(ctx, ws, id, row.Seq, st, acct)
}

// stepApplied reads the end state back and records the step applied.
func (s *RemediationService) stepApplied(ctx context.Context, ws, id uuid.UUID, seq int, st *awsremediate.Step, acct awsremediate.Account) error {
	ok, obs, rerr := awsremediate.Readback(ctx, acct, st)
	rb := map[string]any{"ok": ok, "observed": obs}
	if rerr != nil {
		rb["error"] = "the readback could not be made"
	}
	at := s.now().UTC()
	return s.updateStep(ctx, ws, id, seq, "applied", st.After, rb, "", nil, &at)
}

// removeUndeliveredKey runs the approved proposed action of an undelivered
// rotation: deactivate and delete the new key nobody received (idempotent;
// in_flight while it runs). The old key is never touched. The step then
// reads failed and the remediation failed, so the rotation can be applied
// afresh.
func (s *RemediationService) removeUndeliveredKey(ctx context.Context, ws uuid.UUID, r *remediationRow, row remediationStepRow,
	eng *awsremediate.Engine, prop map[string]any) (awsStepResult, error) {
	user, _ := prop["user_name"].(string)
	key, _ := prop["key_id"].(string)
	if user == "" || key == "" {
		return awsStepStopped, s.fail(ctx, ws, r.ID, row.Seq, awsremediate.CodeUndelivered, "the proposed removal names no key")
	}
	gone, err := eng.KeyGone(ctx, user, key)
	if err != nil {
		return awsStepStopped, err
	}
	if !gone {
		in := awsremediate.Intent{"op": awsremediate.ProposedRemoveUndeliveredKey, "user_name": user, "key_id": key,
			"started_at": s.now().UTC().Format(time.RFC3339Nano)}
		if err := s.markInFlight(ctx, ws, r.ID, row.Seq, row.Attempts, in); err != nil {
			return awsStepStopped, err
		}
		if err := eng.RemoveUndeliveredKey(ctx, user, key); err != nil {
			if awsremediate.OutcomeUnknown(err) {
				return awsStepStopped, err
			}
			rec := &awsremediate.Reconciled{Result: awsremediate.ReconcileUndelivered, Detail: "removing undelivered key " + key + " was refused: " + err.Error(),
				Proposed: prop, Observed: map[string]any{}}
			row.State = RemStepInFlight
			return awsStepStopped, s.needsAttention(ctx, ws, r, row, nil, rec)
		}
		if gone, err = eng.KeyGone(ctx, user, key); err != nil {
			return awsStepStopped, err
		}
		if !gone {
			return awsStepStopped, fmt.Errorf("undelivered key %s still listed after its removal", key)
		}
	}
	after := map[string]any{}
	_ = json.Unmarshal([]byte(row.After), &after)
	after["undelivered_key_id"], after["undelivered_key_deleted"] = key, true
	msg := "the rotation was interrupted and new key " + key + " was never delivered; it was removed (approved). The old key is unchanged: apply the fix again to rotate."
	if err := s.updateStep(ctx, ws, r.ID, row.Seq, row.State, after, nil, msg, nil, nil); err != nil {
		return awsStepStopped, err
	}
	return awsStepStopped, s.fail(ctx, ws, r.ID, row.Seq, awsremediate.CodeUndelivered, msg)
}
