package services

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// Where a finding and its fix stand together (AS-510). A finding's status says
// what the last reading of its resource showed; a fix's state says what AuthSec
// did about it. Neither alone says whether the risk is gone, so one rule joins
// them here and every reader (the finding, the list, the fix, the overview)
// shows its answer.

// The stages of a finding.
const (
	StageOpen           = "open"
	StageRequestEnded   = "request_ended" // the last fix was cancelled, rejected, expired or its pull request closed
	StagePlanned        = "planned"
	StageApproval       = "awaiting_approval"
	StageChangeOpen     = "change_open" // a pull request or a prepared change waits for someone to make it
	StageApplying       = "applying"
	StageFixFailed      = "fix_failed"
	StageVerifying      = "verifying"               // applied; AWS or CloudTrail hasn't confirmed it yet
	StageAwaitingRead   = "awaiting_reassessment"   // the fix is verified; the resource hasn't been read since
	StageFixUndone      = "fix_not_holding"         // a later check found the verified fix undone; the resource hasn't been read since
	StageReassessing    = "reassessing"             // it is being read now
	StageReadIncomplete = "reassessment_incomplete" // it couldn't be read
	StageStillExposed   = "still_exposed"           // read after the fix was applied, and still exposed
	StageReturned       = "returned"                // read after the fix was verified, and exposed again
	StageOldKeyActive   = "old_key_active"          // the key was replaced and the old one still works
	StageAccepted       = "accepted"
	StageResolved       = "resolved"
	StageClosed         = "closed" // its resource or its integration is gone
)

// The queues a finding is worked from: every stage is in exactly one.
const (
	QueueOpen         = "open"
	QueueInProgress   = "in_progress"
	QueueVerification = "verification"
	QueueReturned     = "returned"
	QueueAccepted     = "accepted"
	QueueResolved     = "resolved"
)

// ExposureQueues lists the queues in the order they are worked.
var ExposureQueues = []string{QueueOpen, QueueInProgress, QueueVerification, QueueReturned, QueueAccepted, QueueResolved}

var exposureStageQueue = map[string]string{
	StageOpen: QueueOpen, StageRequestEnded: QueueOpen,
	StagePlanned: QueueInProgress, StageApproval: QueueInProgress, StageChangeOpen: QueueInProgress, StageApplying: QueueInProgress,
	StageFixFailed: QueueInProgress,
	StageVerifying: QueueVerification, StageAwaitingRead: QueueVerification, StageFixUndone: QueueVerification, StageReassessing: QueueVerification,
	StageReadIncomplete: QueueVerification, StageOldKeyActive: QueueVerification,
	StageStillExposed: QueueReturned, StageReturned: QueueReturned,
	StageAccepted: QueueAccepted,
	StageResolved: QueueResolved, StageClosed: QueueResolved,
}

// ExposureFixState is the fix a finding's stage rests on.
type ExposureFixState struct {
	ID          uuid.UUID            `json:"id"`
	Kind        string               `json:"kind"`
	Mode        string               `json:"mode"`
	State       string               `json:"state"`
	StateReason string               `json:"state_reason"`
	CreatedAt   time.Time            `json:"created_at"`
	AppliedAt   *time.Time           `json:"applied_at"`
	ProvenAt    *time.Time           `json:"proven_at"`
	CancelledAt *time.Time           `json:"cancelled_at"`
	Approval    *RemediationApproval `json:"approval_request" gorm:"-"`
	LastCheck   *RemediationCheck    `json:"last_check" gorm:"-"` // null: never checked, or before checks were kept
}

// ended: nothing more happens to it, and it changed nothing.
func (f *ExposureFixState) ended() bool {
	switch f.State {
	case RemediationCancelled, RemediationPRClosed:
		return true
	case RemediationAwaitingApproval:
		return f.Approval != nil && (f.Approval.State == PendingChangeRejected || f.Approval.State == PendingChangeExpired)
	}
	return false
}

// changedAt is when the fix took effect, as far as AuthSec knows: its own
// write, or the verification of a change someone else made. Nil before that.
func (f *ExposureFixState) changedAt() *time.Time {
	switch f.State {
	case RemediationApplied, RemediationPRMerged, RemediationProven, RemediationProofFailed:
		if f.AppliedAt != nil {
			return f.AppliedAt
		}
		return f.ProvenAt
	}
	return nil
}

// ExposureResolution is where a finding and its fix stand.
type ExposureResolution struct {
	Stage string            `json:"stage"`
	Queue string            `json:"queue"`
	Fix   *ExposureFixState `json:"fix"` // null when none was ever planned
	// Fixes is how many fixes were planned for the finding, this one included.
	Fixes        int                   `json:"fixes"`
	Reassessment *ExposureReassessment `json:"reassessment"` // the last one; null when none was asked for
	CanReassess  bool                  `json:"can_reassess"`
	// EvidenceAt is when the finding's evidence was read. BeforeFix: that was
	// before the fix changed anything, so the evidence says how it was.
	EvidenceAt        time.Time  `json:"evidence_at"`
	EvidenceBeforeFix bool       `json:"evidence_before_fix"`
	VerifiedAt        *time.Time `json:"verified_at"` // the last fix verified for it, whatever is planned now
	ReturnedAt        *time.Time `json:"returned_at"` // found again after that
}

// exposureFixes are a finding's fixes, newest first.
type exposureFixes []ExposureFixState

// current is the fix the stage rests on: the newest that hasn't ended, else
// the newest.
func (fs exposureFixes) current() *ExposureFixState {
	for i := range fs {
		if !fs[i].ended() {
			return &fs[i]
		}
	}
	if len(fs) > 0 {
		return &fs[0]
	}
	return nil
}

// lastVerified is when the last fix that sets one of the resource's settings
// was verified (a key rotation sets none: the old key still works).
func (fs exposureFixes) lastVerified() *time.Time {
	var last *time.Time
	for i := range fs {
		f := &fs[i]
		if _, sets := exposureFixChanges[f.Kind]; sets && f.ProvenAt != nil && (last == nil || f.ProvenAt.After(*last)) {
			last = f.ProvenAt
		}
	}
	return last
}

// resolveExposure is the one rule: e's stage from its fixes and its last
// reassessment.
func resolveExposure(e *ExposureView, fixes exposureFixes, last *ExposureReassessment) *ExposureResolution {
	r := &ExposureResolution{Fix: fixes.current(), Fixes: len(fixes), Reassessment: last, CanReassess: canReassessExposure(e),
		EvidenceAt: e.LastSeenAt.UTC(), VerifiedAt: fixes.lastVerified()}
	if r.VerifiedAt != nil && e.LastSeenAt.After(*r.VerifiedAt) {
		at := e.LastSeenAt.UTC()
		r.ReturnedAt = &at
	}
	if r.Fix != nil {
		if at := r.Fix.changedAt(); at != nil {
			r.EvidenceBeforeFix = e.LastSeenAt.Before(*at)
		}
	}
	r.Stage = exposureStage(e, r)
	r.Queue = exposureStageQueue[r.Stage]
	return r
}

func exposureStage(e *ExposureView, r *ExposureResolution) string {
	switch e.Status {
	case ExposureAccepted:
		return StageAccepted
	case ExposureFixed:
		return StageResolved
	case ExposureClosed:
		return StageClosed
	}
	if r.Fix == nil || r.Fix.ended() {
		switch {
		case r.ReturnedAt != nil:
			return StageReturned
		case r.Fix != nil:
			return StageRequestEnded
		}
		return StageOpen
	}
	switch r.Fix.State {
	case RemediationDraft:
		return StagePlanned
	case RemediationAwaitingApproval:
		return StageApproval
	case RemediationPrepared, RemediationPROpen:
		return StageChangeOpen
	case RemediationApplying:
		return StageApplying
	case RemediationApplied, RemediationPRMerged:
		return stageAfterChange(e, r, StageVerifying)
	case RemediationProven, RemediationProofFailed:
		if _, sets := exposureFixChanges[r.Fix.Kind]; !sets {
			return StageOldKeyActive
		}
		if r.ReturnedAt != nil {
			return StageReturned
		}
		if r.Fix.State == RemediationProofFailed {
			return stageAfterChange(e, r, StageFixUndone)
		}
		return stageAfterChange(e, r, StageAwaitingRead)
	}
	return StageFixFailed
}

// stageAfterChange is the stage of a fix that changed AWS, from what was read
// since; waiting is the stage when nothing was.
func stageAfterChange(e *ExposureView, r *ExposureResolution, waiting string) string {
	at := r.Fix.changedAt()
	if last := r.Reassessment; last != nil {
		switch {
		case last.FinishedAt == nil:
			return StageReassessing
		case at != nil && last.Outcome == ReassessIncomplete && last.FinishedAt.After(*at) && !e.LastSeenAt.After(*at):
			return StageReadIncomplete
		}
	}
	if at != nil && e.LastSeenAt.After(*at) {
		return StageStillExposed
	}
	return waiting
}

// setExposureResolutions sets each finding's resolution in three reads,
// whatever their number.
func setExposureResolutions(tx *gorm.DB, ws uuid.UUID, list []ExposureView) error {
	if len(list) == 0 {
		return nil
	}
	ids := make([]uuid.UUID, len(list))
	for i := range list {
		ids[i] = list[i].ID
	}
	fixes, err := readExposureFixes(tx, ws, ids)
	if err != nil {
		return err
	}
	last, err := lastReassessments(tx, ws, ids)
	if err != nil {
		return err
	}
	var current []uuid.UUID
	for i := range list {
		var re *ExposureReassessment
		if x, ok := last[list[i].ID]; ok {
			re = &x
		}
		r := resolveExposure(&list[i], fixes[list[i].ID], re)
		if r.Fix != nil {
			// The link of the last evaluation lags a fix planned since.
			current = append(current, r.Fix.ID)
			list[i].RemediationID = &r.Fix.ID
		}
		list[i].Resolution = r
	}
	checks, err := lastRemediationChecks(tx, ws, current)
	if err != nil {
		return err
	}
	for i := range list {
		if f := list[i].Resolution.Fix; f != nil {
			if c, ok := checks[f.ID]; ok {
				f.LastCheck = &c
			}
		}
	}
	return nil
}

// readExposureFixes is every fix of each finding, newest first. A fix the
// schema gate doesn't vouch for is not read: the finding then shows none.
func readExposureFixes(tx *gorm.DB, ws uuid.UUID, ids []uuid.UUID) (map[uuid.UUID]exposureFixes, error) {
	out := map[uuid.UUID]exposureFixes{}
	// TENANT-EXEMPT: the remediation schema check reads the Postgres catalog only.
	if ok, _ := RemediationStatus(tx); !ok {
		return out, nil
	}
	var rows []struct {
		ExposureID uuid.UUID
		ExposureFixState
		ApprovalText string
	}
	if err := tx.Raw(`SELECT DISTINCT ON (e.id, agent_remediation.created_at, agent_remediation.id) e.id AS exposure_id, agent_remediation.id,
	        agent_remediation.kind, agent_remediation.mode, agent_remediation.state, agent_remediation.state_reason, agent_remediation.created_at,
	        agent_remediation.applied_at, agent_remediation.proven_at, agent_remediation.cancelled_at,
	        COALESCE(`+remediationApproval+`, '') AS approval_text
	    FROM exposure e `+exposureOffersSQL+`
	    JOIN agent_remediation ON agent_remediation.workspace_id = e.workspace_id AND `+exposureFixAnswers("o", "agent_remediation")+`
	   WHERE e.workspace_id = ? AND e.id = ANY(?::uuid[])
	   ORDER BY e.id, agent_remediation.created_at DESC, agent_remediation.id`, ws, uuidStrings(ids)).Scan(&rows).Error; err != nil {
		return nil, fmt.Errorf("read the fixes of findings: %w", err)
	}
	for _, r := range rows {
		f := r.ExposureFixState
		f.CreatedAt = f.CreatedAt.UTC()
		f.AppliedAt, f.ProvenAt, f.CancelledAt = utcPtr(f.AppliedAt), utcPtr(f.ProvenAt), utcPtr(f.CancelledAt)
		if r.ApprovalText != "" {
			var a RemediationApproval
			if err := json.Unmarshal([]byte(r.ApprovalText), &a); err != nil {
				return nil, fmt.Errorf("approval of fix %s: %w", f.ID, err)
			}
			f.Approval = &a
		}
		out[r.ExposureID] = append(out[r.ExposureID], f)
	}
	return out, nil
}

func lastReassessments(tx *gorm.DB, ws uuid.UUID, ids []uuid.UUID) (map[uuid.UUID]ExposureReassessment, error) {
	var rows []struct {
		ExposureID uuid.UUID
		ExposureReassessment
	}
	if err := tx.Raw(`SELECT DISTINCT ON (exposure_id) exposure_id, `+reassessmentCols+` FROM exposure_reassessment
	    WHERE workspace_id = ? AND exposure_id = ANY(?::uuid[]) ORDER BY exposure_id, requested_at DESC, id`,
		ws, uuidStrings(ids)).Scan(&rows).Error; err != nil {
		return nil, fmt.Errorf("read the last reassessments: %w", err)
	}
	out := make(map[uuid.UUID]ExposureReassessment, len(rows))
	for _, r := range rows {
		out[r.ExposureID] = r.utc()
	}
	return out, nil
}
