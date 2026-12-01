package services

import (
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentcontain"
	"github.com/authsec-ai/authsec/models"
)

// When a stop, a release or a fix step will be tried again (PR #114 review
// §2 "Release": "reads do not show when a step will be retried next"; N4).
//
// DECISION N4-8: containment reads (GET /containments/:id, and every answer
// built from it: create, release, holds, approve, probe) and fix reads (GET
// /remediations/:id) give each unfinished step a `retry` block, and a
// containment a containment-level one (its agent_contain job):
//
//	{"will_retry": bool, "next_retry_at": time|null, "attempts": n,
//	 "last_error": "...", "reason": "..."}
//
// will_retry is false -- and next_retry_at null -- for a step whose outcome
// is unknown (L3: a fix step in needs_attention, a containment step in
// flight when the containment needs attention): it is never retried; a
// person applies the fix again (reconcile) or releases the stop. Likewise
// for a step AWS refused (nothing changed) and a failed fix (applied again
// by a person). attempts is the writes sent for the step (L3's count), and
// last_error its last error (else the job's). next_retry_at is:
//   - a containment step: its job's run_after while the job is queued; null
//     while it runs ("running") or when no job is queued ("awaiting_schedule":
//     the schedule queues one within 10 minutes); a deferred restore's own
//     restore_after;
//   - a fix step: a deferred step's due_at; otherwise the executor's lease
//     end while a run holds it ("running"), else the next sweep, at most
//     remediationSweepEvery from now (an upper bound).
// A finished step (applied while containing, restored, skipped, asked) has
// no block (null).

// Retry reasons.
const (
	RetryScheduled        = "scheduled"
	RetryRetrying         = "retrying"
	RetryRunning          = "running"
	RetryReconcileFirst   = "reconcile_first"
	RetryDeferred         = "deferred"
	RetryAwaitingSchedule = "awaiting_schedule"
	RetryOutcomeUnknown   = "outcome_unknown"
	RetryNeedsPerson      = "needs_person"
	RetryRefused          = "refused"
	RetryExhausted        = "attempts_exhausted"
)

// remediationSweepEvery is RunRemediationWorker's cadence.
const remediationSweepEvery = time.Minute

// StepRetry is a step's (or a containment's) retry block.
type StepRetry struct {
	WillRetry   bool       `json:"will_retry"`
	NextRetryAt *time.Time `json:"next_retry_at"`
	Attempts    int        `json:"attempts"`
	LastError   string     `json:"last_error"`
	Reason      string     `json:"reason"`
}

// containJobState is the newest agent_contain job of a containment.
type containJobState struct {
	Status      string
	RunAfter    time.Time
	Attempts    int
	MaxAttempts int
	LastError   string
}

// loadContainJob reads the containment's newest job (nil: none).
func loadContainJob(tx *gorm.DB, ws, id uuid.UUID) (*containJobState, error) {
	var rows []containJobState
	if err := tx.Raw(`SELECT status, run_after, attempts, max_attempts, last_error FROM iga_gov_job
		WHERE workspace_id = ? AND kind = ? AND dedupe_key = ? ORDER BY created_at DESC LIMIT 1`,
		ws, GovJobAgentContain, "agent_containment:"+id.String()).Scan(&rows).Error; err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	return &rows[0], nil
}

// containTerminal: a containment its job no longer acts on.
func containTerminal(state string) bool {
	return state == agentcontain.StateReleased || state == agentcontain.StateFailed || state == agentcontain.StatePreviewed
}

// jobNext is when the job runs next, and why (will it at all).
func jobNext(job *containJobState) (bool, *time.Time, string) {
	if job == nil {
		return true, nil, RetryAwaitingSchedule
	}
	switch job.Status {
	case models.GovJobQueued:
		t := job.RunAfter.UTC()
		return true, &t, RetryScheduled
	case models.GovJobRunning:
		return true, nil, RetryRunning
	}
	// complete, failed or abandoned: the schedule queues a new one for an
	// open containment.
	return true, nil, RetryAwaitingSchedule
}

// decorateContainRetry sets the containment's and each step's retry block.
func decorateContainRetry(v *AgentContainmentView, job *containJobState) {
	if containTerminal(v.State) {
		return
	}
	releasing := v.State == agentcontain.StateReleasing
	halted := v.NeedsAttentionAt != nil && !releasing // L3-6: nothing is written
	will, next, reason := jobNext(job)
	cr := &StepRetry{WillRetry: will && !halted, NextRetryAt: next, Reason: reason}
	if job != nil {
		cr.Attempts, cr.LastError = job.Attempts, job.LastError
	}
	if halted {
		cr.NextRetryAt, cr.Reason = nil, RetryOutcomeUnknown
	}
	v.Retry = cr
	for i := range v.Steps {
		st := &v.Steps[i]
		r := &StepRetry{Attempts: st.Attempts, LastError: st.Error}
		if r.LastError == "" && job != nil {
			r.LastError = job.LastError
		}
		switch {
		case st.State == agentcontain.StepFailed:
			r.Reason = RetryRefused // AWS refused: nothing changed, not retried
		case releasing && (st.State == agentcontain.StepApplied || st.State == agentcontain.StepRestoring || st.State == agentcontain.StepRestoreFailed):
			r.WillRetry, r.NextRetryAt, r.Reason = will, next, reason
			switch {
			case st.RestoreAfter != nil && st.RestoreAfter.After(time.Now()):
				t := st.RestoreAfter.UTC()
				r.NextRetryAt, r.Reason = &t, RetryDeferred
			case st.InFlightAt != nil:
				r.Reason = RetryReconcileFirst
			case st.State == agentcontain.StepRestoreFailed && reason == RetryScheduled:
				r.Reason = RetryRetrying
			}
		case !releasing && st.State == agentcontain.StepPending:
			if halted {
				r.Reason = RetryNeedsPerson
				if st.InFlightAt != nil {
					r.Reason = RetryOutcomeUnknown // never retried (L3-6)
				}
				break
			}
			r.WillRetry, r.NextRetryAt, r.Reason = will, next, reason
			switch {
			case st.InFlightAt != nil:
				r.Reason = RetryReconcileFirst
			case (st.Attempts > 0 || st.Error != "") && reason == RetryScheduled:
				r.Reason = RetryRetrying
			}
		default:
			continue // finished, or not this phase's step
		}
		st.Retry = r
	}
}

// decorateRemediationRetry sets each fix step's retry block. lease is the
// executor's lease end (nil: none held).
func decorateRemediationRetry(v *RemediationView, lease *time.Time, now time.Time) {
	running := lease != nil && lease.After(now)
	runs := v.State == RemediationApplying || v.State == RemediationApplied
	nextRun := func() (*time.Time, string) {
		if running {
			t := lease.UTC()
			return &t, RetryRunning
		}
		t := now.Add(remediationSweepEvery).UTC().Truncate(time.Second)
		return &t, RetryScheduled
	}
	for i := range v.Steps {
		st := &v.Steps[i]
		r := &StepRetry{Attempts: st.Attempts, LastError: st.Error}
		switch st.State {
		case RemStepNeedsAttention:
			r.Reason = RetryOutcomeUnknown // L3: a person applies the fix again
		case RemStepFailed:
			r.Reason = RetryNeedsPerson
		case "waiting":
			if !runs || st.DueAt == nil {
				continue
			}
			t := st.DueAt.UTC()
			r.WillRetry, r.NextRetryAt, r.Reason = true, &t, RetryDeferred
		case RemStepInFlight:
			if !runs {
				continue
			}
			r.WillRetry = true
			r.NextRetryAt, _ = nextRun()
			r.Reason = RetryReconcileFirst
		case "pending":
			if v.State != RemediationApplying {
				continue
			}
			r.WillRetry = true
			r.NextRetryAt, r.Reason = nextRun()
			if !running && (st.Attempts > 0 || st.Error != "") {
				r.Reason = RetryRetrying
			}
		default:
			continue
		}
		st.Retry = r
	}
}

// loadRemediationLease reads a fix's executor lease end.
func loadRemediationLease(tx *gorm.DB, ws, id uuid.UUID) (*time.Time, error) {
	var rows []struct{ LeaseUntil *time.Time }
	if err := tx.Raw(`SELECT lease_until FROM agent_remediation WHERE workspace_id = ? AND id = ?`, ws, id).Scan(&rows).Error; err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	return rows[0].LeaseUntil, nil
}
