package services

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

// AS-510: one stage for a finding and its fix, whatever either says alone.
func TestResolveExposureStages(t *testing.T) {
	t0 := time.Date(2026, 12, 30, 7, 0, 0, 0, time.UTC)
	at := func(h int) *time.Time { x := t0.Add(time.Duration(h) * time.Hour); return &x }
	conn := uuid.New()
	finding := func(status string, seen int) *ExposureView {
		return &ExposureView{Kind: ExposurePublicS3, Status: status, LastSeenAt: *at(seen), ConnectorID: &conn}
	}
	fix := func(state string, applied, proven *time.Time) ExposureFixState {
		return ExposureFixState{ID: uuid.New(), Kind: RemediationS3BlockPublic, State: state, AppliedAt: applied, ProvenAt: proven}
	}
	rejected := fix(RemediationAwaitingApproval, nil, nil)
	rejected.Approval = &RemediationApproval{State: PendingChangeRejected}
	key := fix(RemediationProven, at(1), at(2))
	key.Kind = RemediationRotateIAMKey
	verified := fix(RemediationProven, at(1), at(2))
	undone := fix(RemediationProofFailed, at(1), at(2))
	usedKey := fix(RemediationProofFailed, at(1), at(2))
	usedKey.Kind = RemediationRotateIAMKey
	read := func(outcome string, finished *time.Time) *ExposureReassessment {
		return &ExposureReassessment{Outcome: outcome, FinishedAt: finished}
	}
	for name, c := range map[string]struct {
		e           *ExposureView
		fixes       exposureFixes
		last        *ExposureReassessment
		stage       string
		beforeFix   bool
		returnedNow bool
	}{
		"nothing planned":                    {finding(ExposureOpen, 0), nil, nil, StageOpen, false, false},
		"planned":                            {finding(ExposureOpen, 0), exposureFixes{fix(RemediationDraft, nil, nil)}, nil, StagePlanned, false, false},
		"waiting for approval":               {finding(ExposureOpen, 0), exposureFixes{fix(RemediationAwaitingApproval, nil, nil)}, nil, StageApproval, false, false},
		"approval rejected":                  {finding(ExposureOpen, 0), exposureFixes{rejected}, nil, StageRequestEnded, false, false},
		"cancelled":                          {finding(ExposureOpen, 0), exposureFixes{fix(RemediationCancelled, nil, nil)}, nil, StageRequestEnded, false, false},
		"a newer fix was cancelled":          {finding(ExposureOpen, 0), exposureFixes{fix(RemediationCancelled, nil, nil), verified}, nil, StageAwaitingRead, true, false},
		"failed":                             {finding(ExposureOpen, 0), exposureFixes{fix(RemediationFailed, nil, nil)}, nil, StageFixFailed, false, false},
		"applied, nothing read since":        {finding(ExposureOpen, 0), exposureFixes{fix(RemediationApplied, at(1), nil)}, nil, StageVerifying, true, false},
		"applied, being read":                {finding(ExposureOpen, 0), exposureFixes{fix(RemediationApplied, at(1), nil)}, read("", nil), StageReassessing, true, false},
		"applied, still exposed":             {finding(ExposureOpen, 3), exposureFixes{fix(RemediationApplied, at(1), nil)}, read(ReassessPresent, at(3)), StageStillExposed, false, false},
		"verified, nothing read since":       {finding(ExposureOpen, 0), exposureFixes{verified}, nil, StageAwaitingRead, true, false},
		"verified, the read failed":          {finding(ExposureOpen, 0), exposureFixes{verified}, read(ReassessIncomplete, at(3)), StageReadIncomplete, true, false},
		"a failed read from before the fix":  {finding(ExposureOpen, 0), exposureFixes{verified}, read(ReassessIncomplete, at(0)), StageAwaitingRead, true, false},
		"verified, then exposed again":       {finding(ExposureOpen, 5), exposureFixes{verified}, read(ReassessPresent, at(5)), StageReturned, false, true},
		"returned, a new fix is planned":     {finding(ExposureOpen, 5), exposureFixes{fix(RemediationDraft, nil, nil), verified}, nil, StagePlanned, false, true},
		"returned, the new fix is cancelled": {finding(ExposureOpen, 5), exposureFixes{fix(RemediationCancelled, nil, nil), fix(RemediationCancelled, at(1), nil)}, nil, StageRequestEnded, false, false},
		"key replaced, the old one works":    {finding(ExposureOpen, 5), exposureFixes{key}, nil, StageOldKeyActive, false, false},
		"undone, nothing read since":         {finding(ExposureOpen, 0), exposureFixes{undone}, nil, StageFixUndone, true, false},
		"undone, being read":                 {finding(ExposureOpen, 0), exposureFixes{undone}, read("", nil), StageReassessing, true, false},
		"undone, exposed again":              {finding(ExposureOpen, 5), exposureFixes{undone}, read(ReassessPresent, at(5)), StageReturned, false, true},
		"undone, a new fix is planned":       {finding(ExposureOpen, 5), exposureFixes{fix(RemediationDraft, nil, nil), undone}, nil, StagePlanned, false, true},
		"undone, but the resource is safe":   {finding(ExposureFixed, 0), exposureFixes{undone}, nil, StageResolved, true, false},
		"the replaced key was used again":    {finding(ExposureOpen, 5), exposureFixes{usedKey}, nil, StageOldKeyActive, false, false},
		"accepted":                           {finding(ExposureAccepted, 0), exposureFixes{verified}, nil, StageAccepted, true, false},
		"gone":                               {finding(ExposureFixed, 0), exposureFixes{verified}, nil, StageResolved, true, false},
		"resource deleted":                   {finding(ExposureClosed, 0), nil, nil, StageClosed, false, false},
	} {
		r := resolveExposure(c.e, c.fixes, c.last)
		if r.Stage != c.stage || r.Queue != exposureStageQueue[c.stage] || r.Queue == "" || r.EvidenceBeforeFix != c.beforeFix || (r.ReturnedAt != nil) != c.returnedNow {
			t.Errorf("%s: %s in %q, before the fix %v, returned %v; want %s, %v, %v", name, r.Stage, r.Queue, r.EvidenceBeforeFix, r.ReturnedAt, c.stage, c.beforeFix, c.returnedNow)
		}
	}
}

// One step that differs undoes a fix, whatever couldn't be read beside it.
func TestCheckSettingsTakesTheWorstStep(t *testing.T) {
	for _, c := range []struct {
		steps []string
		want  string
	}{
		{nil, CheckNotApplied},
		{[]string{CheckHolds, CheckHolds}, CheckHolds},
		{[]string{CheckHolds, CheckUnreadable}, CheckUnreadable},
		{[]string{CheckUnreadable, CheckDiffers, CheckHolds}, CheckDiffers},
		{[]string{CheckHolds, CheckNotApplied}, CheckNotApplied},
		{[]string{"", CheckHolds}, CheckHolds},
	} {
		var steps []RemediationStepProof
		for _, s := range c.steps {
			steps = append(steps, RemediationStepProof{Settings: s})
		}
		if got := checkSettings(steps); got != c.want {
			t.Errorf("%v: %s, want %s", c.steps, got, c.want)
		}
	}
}
