package services

import (
	"encoding/json"

	"github.com/authsec-ai/authsec/internal/awsremediate"
)

// Fixes report partial results (SPEC-authsec-iga-backend.md §5.4 item 8,
// SecOps batch 3 track a4-console). A remediation's steps (W8, C6 writers)
// carry, additively:
//
//	status     the step's outcome in the console's words:
//	             pending | waiting | asked | skipped -- as state
//	             applied_confirmed      the write succeeded and the readback
//	                                    shows the change
//	             applied_not_confirmed  the write succeeded, the readback
//	                                    failed or does not show it
//	             failed                 the write failed (after keeps any
//	                                    partial output, e.g. a new key id)
//	readback_error  why it is not confirmed (null otherwise)
//	recovery   the supported recovery of the step's operation:
//	             {kind: rollback | rotate | recreate | none, by: person |
//	              authsec | null, description}
//
// and the remediation a "progress" block: counts per status and an outcome
// (not_started, in_progress, complete, applied_not_confirmed, partial,
// failed, needs_attention: L3). "partial" is a run that wrote some steps and failed or stopped
// before the rest -- the steps already written stay written (W8 never
// undoes them by itself) and each one's recovery says how to undo it.
//
// DECISION A4-11: recovery is per operation, static, and honest: AuthSec
// undoes nothing by itself here (by: person) except a key rotation whose
// handover failed (the engine deletes the new key; by: authsec, recorded in
// after.new_key_deleted). A deactivated key is never reactivated (§7.1): its
// recovery is a rotation. Unknown operations are "none".

// Step statuses.
const (
	RemStepAppliedConfirmed    = "applied_confirmed"
	RemStepAppliedNotConfirmed = "applied_not_confirmed"
	RemStepFailed              = "failed"
)

// Recovery kinds.
const (
	RecoveryRollback = "rollback"
	RecoveryRotate   = "rotate"
	RecoveryRecreate = "recreate"
	RecoveryNone     = "none"
)

// RemediationRecovery is a step's supported recovery.
type RemediationRecovery struct {
	Kind        string  `json:"kind"`
	By          *string `json:"by"`
	Description string  `json:"description"`
}

// RemediationProgress is a remediation's partial-result summary.
type RemediationProgress struct {
	Outcome             string `json:"outcome"`
	Steps               int    `json:"steps"`
	AppliedConfirmed    int    `json:"applied_confirmed"`
	AppliedNotConfirmed int    `json:"applied_not_confirmed"`
	Failed              int    `json:"failed"`
	// NotRun: pending, waiting (a step due later, e.g. a key deactivated
	// after its grace period) or asked; Skipped: not needed.
	NotRun  int `json:"not_run"`
	Skipped int `json:"skipped"`
	// NeedsAttention: steps whose outcome is unknown (or with a key nobody
	// received), waiting for a person (L3). In flight steps count as NotRun.
	NeedsAttention int `json:"needs_attention"`
}

var byPerson = "person"

// remediationRecoveries is the recovery of each operation (DECISION A4-11).
var remediationRecoveries = map[string]RemediationRecovery{
	awsremediate.OpDetachPolicy:        {RecoveryRollback, &byPerson, "Attach the policy again (its ARN is in the step's before-state)."},
	awsremediate.OpAttachPolicy:        {RecoveryRollback, &byPerson, "Detach the policy that was attached."},
	awsremediate.OpCreatePolicy:        {RecoveryRollback, &byPerson, "Delete the policy that was created (its ARN is in the step's after-state)."},
	awsremediate.OpPutInlinePolicy:     {RecoveryRollback, &byPerson, "Put back the previous inline policy document (kept in the before-state), or delete it if there was none."},
	awsremediate.OpDeleteInlinePolicy:  {RecoveryRollback, &byPerson, "Put the inline policy back from the document kept in the step's before-state."},
	awsremediate.OpCreatePolicyVersion: {RecoveryRollback, &byPerson, "Set the previous default version again (named in the before-state)."},
	awsremediate.OpDeletePolicyVersion: {RecoveryRecreate, &byPerson, "A deleted policy version cannot be restored: create a new version from the document kept in the before-state."},
	awsremediate.OpRotateAccessKey:     {RecoveryRotate, &byPerson, "Rotate again. If the handover of the new key failed, AuthSec deleted the new key (after.new_key_deleted) and the old key is unchanged."},
	awsremediate.OpDeactivateAccessKey: {RecoveryRotate, &byPerson, "AuthSec never reactivates a key (§7.1): issue a new key to the owner (rotate). Sessions issued from the key stay valid until they expire."},
	awsremediate.OpDeleteAccessKey:     {RecoveryRotate, &byPerson, "A deleted key cannot be restored: its owner uses the key the rotation handed over."},
	awsremediate.OpRotateSecret:        {RecoveryRotate, &byPerson, "Rotate the secret again, or move AWSCURRENT back to the AWSPREVIOUS version."},
	awsremediate.OpCognitoAdminOnlySignUp: {RecoveryRollback, &byPerson,
		"Allow self sign-up again (the previous setting, kept in the remediation's before-state)."},
	awsremediate.OpCognitoDisableUnauth: {RecoveryRollback, &byPerson, "Allow guest identities again (the previous setting is in the before-state)."},
	awsremediate.OpCognitoSetRoles:      {RecoveryRollback, &byPerson, "Restore the previous roles (kept in the before-state)."},
	awsremediate.OpS3BlockPublicAccess:  {RecoveryRollback, &byPerson, "Restore the bucket's previous Block Public Access (kept in the before-state; none configured: delete the block)."},
	awsremediate.OpIAMDeleteUser: {RecoveryRecreate, &byPerson,
		"A deleted user cannot be restored: recreate it with the same name, groups and policies (kept in the before-state). Its keys and password cannot be restored."},
}

// RemediationRecoveryFor returns an operation's supported recovery.
func RemediationRecoveryFor(op string) RemediationRecovery {
	if r, ok := remediationRecoveries[op]; ok {
		return r
	}
	return RemediationRecovery{Kind: RecoveryNone, Description: "No supported recovery for this operation."}
}

// RemediationRecoveryOps lists the operations with a recovery (capabilities).
func RemediationRecoveryOps() map[string]string {
	out := make(map[string]string, len(remediationRecoveries))
	for op, r := range remediationRecoveries {
		out[op] = r.Kind
	}
	return out
}

type stepReadback struct {
	OK    *bool  `json:"ok"`
	Error string `json:"error"`
}

// decorateRemediationStep fills status, readback_error and recovery (pure).
func decorateRemediationStep(v *RemediationStepView) {
	v.Recovery = RemediationRecoveryFor(v.Op)
	v.Status = v.State
	switch v.State {
	case RemStepFailed:
		v.Status = RemStepFailed
	case "applied":
		var rb stepReadback
		_ = json.Unmarshal(v.Readback, &rb)
		switch {
		case rb.OK != nil && *rb.OK:
			v.Status = RemStepAppliedConfirmed
		default:
			v.Status = RemStepAppliedNotConfirmed
			msg := rb.Error
			switch {
			case msg != "":
			case rb.OK == nil:
				msg = "no readback was recorded"
			default:
				msg = "the readback does not show the change"
			}
			v.ReadbackError = &msg
		}
	}
}

// decorateRemediation fills every step and the progress block (pure).
func decorateRemediation(v *RemediationView) {
	if v.Steps == nil {
		return
	}
	p := RemediationProgress{Steps: len(v.Steps)}
	waiting := false
	for i := range v.Steps {
		decorateRemediationStep(&v.Steps[i])
		switch v.Steps[i].Status {
		case RemStepAppliedConfirmed:
			p.AppliedConfirmed++
		case RemStepAppliedNotConfirmed:
			p.AppliedNotConfirmed++
		case RemStepFailed:
			p.Failed++
		case "skipped":
			p.Skipped++
		case RemStepNeedsAttention:
			p.NeedsAttention++
		default:
			p.NotRun++
			if v.Steps[i].Status == "waiting" || v.Steps[i].Status == RemStepHeld {
				waiting = true
			}
		}
	}
	written := p.AppliedConfirmed + p.AppliedNotConfirmed
	switch {
	case p.NeedsAttention > 0:
		p.Outcome = RemStepNeedsAttention
	case p.Steps == 0 || (written == 0 && p.Failed == 0):
		p.Outcome = "not_started"
		if v.State == "applying" {
			p.Outcome = "in_progress"
		}
	case p.Failed > 0 && written > 0:
		p.Outcome = "partial"
	case p.Failed > 0:
		p.Outcome = "failed"
	case p.NotRun > 0:
		p.Outcome = "in_progress"
		if v.State != "applying" && !waiting {
			p.Outcome = "partial"
		}
	case p.AppliedNotConfirmed > 0:
		p.Outcome = RemStepAppliedNotConfirmed
	default:
		p.Outcome = "complete"
	}
	v.Progress = &p
}
