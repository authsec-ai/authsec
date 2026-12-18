package services

import (
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// The retry blocks of a fix's steps (N4, DECISION N4-8; step_retry.go holds
// the block and the rules).

// remediationSweepEvery is RunRemediationWorker's cadence.
const remediationSweepEvery = time.Minute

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
