package services

import (
	"context"
	"strings"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/awsremediate"
)

// Least privilege (SecOps review fix F3; docs/remediation-role.md;
// SPEC-authsec-iga-backend.md §7.2 "the remediation role gains only these
// permissions"). The remediation role can only take access away. What that
// means for each writer, decided here when a plan would otherwise be a
// write:
//
//	remove_grant, detach            write (removal only)
//	remove_grant, inline policy     write when the grant is its only
//	                                statement (DeleteRolePolicy); prepared
//	                                when other statements stay (it would
//	                                need PutRolePolicy)
//	remove_grant, managed policy    prepared (CreatePolicyVersion)
//	revert_snapshot                 prepared (it writes a document)
//	retire_agent                    write on template 2026-12-01: attach the
//	                                stack's own deny-all policy; prepared on
//	                                an older stack (its role would create a
//	                                policy)
//	rotate_iam_key                  write only for a user tagged
//	                                authsec:key-rotation=true; prepared
//	                                otherwise
//	rotate_secret                   write (unchanged)
//	cognito_set_identity_pool_roles prepared (iam:PassRole)
//	other exposure fixes            unchanged (exposureFixMode)
//
// An IaC-managed target still gets its pull request (decideMode looks at
// IaC first): code owners review a document a person can read.
//
// DECISION F3-1: a change that writes a policy document is never written by
// AuthSec, on any stack. IAM has no condition key that limits
// PutRolePolicy / PutUserPolicy / CreatePolicyVersion / CreatePolicy to a
// document, so a role that can make the rewrite AuthSec computed can make
// any rewrite, including Allow * on a principal it then uses. Older stacks
// still hold those permissions; AuthSec no longer uses them, and the plan
// says why (mode_reason granting_write_prepared_only).
//
// DECISION F3-2: a retire attaches one deny-all policy the STACK creates
// (CloudFormation writes its document; the role may attach that exact ARN
// and no other), instead of creating a deny policy per retire. Attaching a
// deny can only take permissions away. The role cannot detach it again:
// undoing a retire is a person's change. A retire on an older stack is
// prepared (reason remediation_template_outdated) and its prepared change
// still creates and attaches a deny, which a person may do.
//
// DECISION F3-3: SetIdentityPoolRoles is prepared on every stack. It needs
// iam:PassRole on the roles it sets, and IAM cannot limit PassRole to the
// roles a pool already hands out (only to the service it is passed to), so
// the role could hand any role that trusts Cognito to a pool and then use
// it. Turning guests off (UpdateIdentityPool) stays a write.
//
// DECISION F3-4: CreateAccessKey (and DeleteAccessKey, used to delete a key
// that could not be handed over and, F1, a rotation's old key on its
// second-person delete) needs the customer's opt-in tag
// authsec:key-rotation=true on the user; the old-key delete of an untagged
// user is not offered (oldKeyStatusTx, key_rotation_not_enabled). A role that can create a key for
// any user can act as any user. The planner reads the tag from discovery's
// stored attributes; a tag added since the last scan is seen on the next.
//
// DECISION F3-5: a remediation planned as a write before this rule, whose
// steps the role may no longer make, is refused at apply
// (remediation_replan_required): cancel it and create it again. The engine
// refuses such a step too (prepared_only) before AWS is called.

// Mode reasons (F3).
const (
	// RemReasonGrantingWrite: the plan writes a policy document or hands out
	// a role, which the remediation role may not do.
	RemReasonGrantingWrite = "granting_write_prepared_only"
	// RemReasonKeyRotationNotEnabled: the user is not tagged
	// authsec:key-rotation=true.
	RemReasonKeyRotationNotEnabled = "key_rotation_not_enabled"
	// RemCodeReplan refuses applying a write planned before F3 that the
	// role may no longer make.
	RemCodeReplan = "remediation_replan_required"
)

// leastPrivilegeMode refines a write (r reads the account through the
// discovery role, nil without one).
func leastPrivilegeMode(ctx context.Context, r awsremediate.Reader, p *remPlan, b *RemediationBinding) {
	if p.mode != RemediationModeWrite || b == nil || !p.awsSteps {
		return
	}
	if p.kind == RemediationRetireAgent {
		suffix := awsdiscovery.RemediationSuffixOfRole(b.RoleARN)
		if b.TemplateVersion < awsdiscovery.LeastPrivilegeTemplateVersion || suffix == "" {
			p.mode, p.modeReason = RemediationModePrepared, RemReasonTemplateOutdated
			p.notes = append(p.notes, "Update the remediation stack to template "+awsdiscovery.LeastPrivilegeTemplateVersion+
				" to let AuthSec retire an agent: it creates the deny-all policy AuthSec attaches (the older stack's role would create the policy itself, which AuthSec no longer does).")
			return
		}
		p.steps = retireWithStackDeny(ctx, r, p, awsdiscovery.RemediationRetireDenyARN(p.partition, p.account, suffix))
	}
	for _, st := range p.steps {
		if !awsremediate.IsAWSOp(st.Op) {
			continue
		}
		if why := awsremediate.PreparedOnlyReason(st); why != "" {
			p.mode, p.modeReason = RemediationModePrepared, RemReasonGrantingWrite
			p.notes = append(p.notes, "AuthSec's remediation role only removes access, so it does not make this change: "+why+
				". Run the prepared change (or map an IaC source to get a pull request).")
			return
		}
	}
}

// retireWithStackDeny replaces a retire's per-remediation deny (create a
// policy, attach it) with an attach of the stack's deny-all policy, and
// drops an attach that is already in place (a shared identity retired
// before).
func retireWithStackDeny(ctx context.Context, r awsremediate.Reader, p *remPlan, denyARN string) []awsremediate.Step {
	out := make([]awsremediate.Step, 0, len(p.steps))
	for _, st := range p.steps {
		switch st.Op {
		case awsremediate.OpCreatePolicy:
			continue
		case awsremediate.OpAttachPolicy:
			at := awsremediate.RetargetAttach(st, denyARN)
			if r != nil {
				pr := awsremediate.Principal{Kind: lpStr(at.Before, "principal_kind"), Name: lpStr(at.Before, "principal_name"),
					ARN: lpStr(at.Before, "principal_arn")}
				if attached, err := r.ListAttachedPolicies(ctx, pr); err == nil && containsString(attached, denyARN) {
					p.notes = append(p.notes, pr.Name+" already has AuthSec's deny-all policy attached (retired before).")
					continue
				}
			}
			out = append(out, at)
			continue
		}
		out = append(out, st)
	}
	return out
}

func lpStr(m map[string]any, k string) string { s, _ := m[k].(string); return s }

// remReplanReason is why a write planned before F3 cannot be applied ("" if
// it can).
func remReplanReason(steps []remediationStepRow) string {
	for _, row := range steps {
		if row.State != "pending" && row.State != "failed" && row.State != "waiting" {
			continue
		}
		if !awsremediate.IsAWSOp(row.Op) {
			continue
		}
		if why := awsremediate.PreparedOnlyReason(row.step()); why != "" {
			return why
		}
	}
	return ""
}

// keyRotationOptedIn reads the authsec:key-rotation tag from a user's stored
// attributes.
func keyRotationOptedIn(id *remIdentity) bool {
	return id != nil && strings.EqualFold(id.attrs().Tags[awsdiscovery.RemediationKeyRotationTag], "true")
}

// remReader is the discovery reader of a connector, nil without one.
func remReader(ctx context.Context, ws uuid.UUID, connectorID *uuid.UUID) awsremediate.Reader {
	if connectorID == nil {
		return nil
	}
	acc := remediationAccess()
	if acc == nil {
		return nil
	}
	r, err := acc.Reader(ctx, ws, *connectorID)
	if err != nil {
		return nil
	}
	return r
}
