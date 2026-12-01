package services

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentcontain"
)

// A containment step's write is never sent again after an unknown outcome
// (PR #114 review §1.5 and §5; migration 342).
//
//	pending --(in_flight_at + intent recorded, BEFORE the write)--> in flight
//	in flight --(definitive answer)--> applied | failed (in_flight_at cleared)
//	in flight --(no answer, the worker died, the lease lapsed)--> in flight
//	in flight --(next run: Reconcile, reads only)-->
//	    applied      -> applied with what was read (no write)
//	    not_applied  -> the write is sent (a new attempt)
//	    unknown      -> the containment needs attention: needs_attention_at,
//	                    an ask (W4); the job writes nothing more. A person
//	                    releases it (the release restores every step,
//	                    newest first, to its recorded before-state) or
//	                    contains again.
//
// DECISION L3-6: a containment that needs attention stays in its state
// (containing) with needs_attention_at set, instead of a new state, so every
// reader of the containment states (proof, overview, release) is unchanged;
// the job returns at once for it, and release is the way out. Kubernetes
// steps are not marked: their write is an instruction the in-cluster agent
// takes once (dedupe) and the job only polls its answer (ErrWaiting).
//
// The drift re-apply (check) already reads every applied step back right
// before it writes, and restores (release) are set-to-recorded-value with a
// read first for policies, so neither repeats a write blindly.

// GovEventContainmentNeedsAttention: a step's outcome could not be decided.
const GovEventContainmentNeedsAttention = "containment.needs_attention"

func init() {
	GovEventVocabulary = append(GovEventVocabulary,
		GovEventKind{GovEventContainmentNeedsAttention, GovCatAgentContainment, GovObjContainment,
			"A containment step's write may have been sent and what AWS shows is neither its before-state nor its change: AuthSec writes nothing more; a person releases the containment or contains again."})
}

// errContainNeedsAttention ends the run: the containment waits for a person.
var errContainNeedsAttention = errors.New("the containment needs attention")

// marksInFlight reports whether the level family's steps are marked.
func (j *containJob) marksInFlight() bool {
	switch agentcontain.FamilyOf(j.row.Level) {
	case agentcontain.FamilyKubernetes, agentcontain.FamilyRecord:
		return false
	}
	return true
}

// markInFlight records the step in flight with its intent, BEFORE its write.
// Nothing is sent when this fails.
func (j *containJob) markInFlight(ctx context.Context, _ agentcontain.StepRunner, s AgentContainmentStep) error {
	if !j.marksInFlight() {
		return nil
	}
	now := j.now()
	in, _ := json.Marshal(map[string]any{"kind": s.Kind, "target": s.Target, "region": s.Region, "attempt": s.Attempts + 1,
		"started_at": now.Format(time.RFC3339Nano), "level": j.row.Level})
	return j.stepUpdate(ctx, s.ID, map[string]any{"in_flight_at": now, "intent": gorm.Expr("?::jsonb", string(in)),
		"attempts": s.Attempts + 1}, nil)
}

// reconcileInFlight decides whether a pending step's write may be sent: yes
// when it was never sent; when it may have been, only after a reconcile reads
// not_applied. An applied reconcile records the step applied; unknown makes
// the containment need attention (errContainNeedsAttention).
func (j *containJob) reconcileInFlight(ctx context.Context, eng agentcontain.StepRunner, s AgentContainmentStep, st *agentcontain.Step) (bool, error) {
	if s.InFlightAt == nil || !j.marksInFlight() {
		return true, nil
	}
	rc, ok := eng.(agentcontain.Reconciler)
	if !ok {
		return true, nil
	}
	var result, detail string
	err := j.run.External(ctx, 0, func(ctx context.Context) error {
		var err error
		result, detail, err = rc.Reconcile(ctx, st)
		return err
	})
	if err != nil {
		if isLeaseErr(err) {
			return false, err
		}
		j.note(ctx, "reconciling "+s.Kind+" "+s.Target+" (its write may have been sent): "+err.Error())
		return false, PolicyJobRetryLater(containRetry, "reconciling "+s.Target+": "+err.Error())
	}
	now := j.now()
	rec, _ := json.Marshal(map[string]any{"result": result, "detail": detail, "at": now})
	switch result {
	case agentcontain.ReconcileApplied:
		return false, j.stepUpdate(ctx, s.ID, map[string]any{"state": agentcontain.StepApplied, "after": string(jsonOrEmpty(st.After)),
			"error": "", "applied_at": now, "in_flight_at": nil, "reconcile": gorm.Expr("?::jsonb", string(rec))}, func(tx *gorm.DB) error {
			return j.event(tx, j.ws, GovEventContainmentStepApplied, map[string]any{"kind": s.Kind, "target": s.Target, "reconciled": true,
				"before": json.RawMessage(jsonOrEmpty(st.Before)), "after": json.RawMessage(jsonOrEmpty(st.After)), "detail": detail})
		})
	case agentcontain.ReconcileNotApplied:
		if err := j.stepUpdate(ctx, s.ID, map[string]any{"reconcile": gorm.Expr("?::jsonb", string(rec))}, nil); err != nil {
			return false, err
		}
		return true, nil
	}
	return false, j.needsAttention(ctx, s, result, detail, rec)
}

// needsAttention stops the containment's job for a person (DECISION L3-6).
func (j *containJob) needsAttention(ctx context.Context, s AgentContainmentStep, result, detail string, rec []byte) error {
	now := j.now()
	att, _ := json.Marshal(map[string]any{"step_id": s.ID, "kind": s.Kind, "target": s.Target, "result": result, "detail": detail, "at": now,
		"next": "release the containment (every step is restored to its recorded before-state), or contain again"})
	err := j.run.InTx(ctx, func(tx *gorm.DB) error {
		if err := tx.Model(&AgentContainmentStep{}).Where("workspace_id = ? AND containment_id = ? AND id = ?", j.ws, j.row.ID, s.ID).
			Updates(map[string]any{"reconcile": gorm.Expr("?::jsonb", string(rec)), "error": truncateReason("outcome unknown: " + detail),
				"updated_at": now}).Error; err != nil {
			return err
		}
		if err := tx.Model(&AgentContainment{}).Where("workspace_id = ? AND id = ?", j.ws, j.row.ID).
			Updates(map[string]any{"needs_attention_at": now, "attention": gorm.Expr("?::jsonb", string(att)),
				"state_reason": truncateReason("needs attention: " + s.Kind + " " + s.Target + ": " + detail), "updated_at": now}).Error; err != nil {
			return err
		}
		req := j.row.CreatedBy
		in := AskInput{AboutKind: AskAboutContainment, AboutID: j.row.ID.String(),
			Question: "A containment step may have been written and AWS shows neither its before-state nor its change (" + s.Kind + " " + s.Target + ": " + detail +
				"). AuthSec writes nothing more for it. Check the target, then release the containment (its steps go back to their recorded before-state) or contain again.",
			Choices:   []AskChoice{{ID: "release", Label: "Release it"}, {ID: "keep", Label: "Keep it as it is"}},
			DedupeKey: "containment_attention:" + j.row.ID.String() + ":" + s.ID.String()}
		if req != uuid.Nil {
			in.RequesterUserID = &req
		}
		if _, _, err := createAskTx(tx, j.ws, in, now); err != nil {
			return err
		}
		return j.event(tx, j.ws, GovEventContainmentNeedsAttention, map[string]any{"kind": s.Kind, "target": s.Target, "result": result, "detail": detail})
	})
	if err != nil {
		return j.settled(err)
	}
	return errContainNeedsAttention
}
