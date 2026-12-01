package awsremediate

import (
	"errors"
	"strings"
)

// Least privilege (SecOps review fix F3; docs/remediation-role.md). The
// remediation role can only take access away. Every op that writes a policy
// document or hands out a role could GRANT, and IAM cannot limit such a
// write to the document AuthSec computed, so the role does not hold it and
// the op is a prepared change (or an IaC pull request) on every stack:
//
//	create_policy                    iam:CreatePolicy (any document)
//	put_inline_policy                iam:PutRolePolicy / PutUserPolicy
//	create_policy_version            iam:CreatePolicyVersion (+ default)
//	delete_policy_version            only ever made room for the above
//	cognito_set_identity_pool_roles  needs iam:PassRole, which IAM cannot
//	                                 limit to the pool's own roles
//	iam_delete_user                  never written (DECISION C6-6)
//
// An attach is written only for the stack's own deny-all policy
// (/authsec/remediation/AuthSecRetireDenyAll-<suffix>), a detach only for a
// policy outside /authsec/. The engine refuses anything else before it
// calls AWS, so a plan made before this rule (or a bug in planning) can
// never reach the role; the role's policy refuses it again.

// PreparedOnlyReason is why the remediation role may not write st ("" when
// it may).
func PreparedOnlyReason(st Step) string {
	switch st.Op {
	case OpCreatePolicy:
		return "creating a policy writes a document that could grant; AuthSec's role only attaches the remediation stack's own deny-all policy"
	case OpPutInlinePolicy:
		return "writing an inline policy could grant anything; IAM cannot limit PutRolePolicy/PutUserPolicy to the document AuthSec computed"
	case OpCreatePolicyVersion:
		return "a new policy version could grant anything; IAM cannot limit CreatePolicyVersion to the document AuthSec computed"
	case OpDeletePolicyVersion:
		return "a version is deleted only to make room for a new one, which is a prepared change"
	case OpCognitoSetRoles:
		return "setting an identity pool's roles needs iam:PassRole, which IAM cannot limit to the pool's own roles"
	case OpIAMDeleteUser:
		return "AuthSec never deletes an IAM user: run the prepared change"
	case OpAttachPolicy:
		if !IsRetireDenyARN(str(st.After, "policy_arn")) {
			return "AuthSec's role attaches only the remediation stack's own deny-all policy"
		}
	case OpDetachPolicy:
		if IsAuthSecPolicyARN(str(st.After, "policy_arn")) {
			return "detaching an AuthSec policy would give access back"
		}
	}
	return ""
}

// IsRetireDenyARN reports whether arn is a remediation stack's deny-all
// policy (/authsec/remediation/AuthSecRetireDenyAll-<suffix>).
func IsRetireDenyARN(arn string) bool {
	_, rest, ok := strings.Cut(arn, ":policy/authsec/remediation/")
	return ok && strings.HasPrefix(rest, "AuthSecRetireDenyAll-") && !strings.Contains(rest, "/") &&
		len(rest) > len("AuthSecRetireDenyAll-")
}

// IsAuthSecPolicyARN reports whether arn is an AuthSec policy (path /authsec/).
func IsAuthSecPolicyARN(arn string) bool { return strings.Contains(arn, ":policy/authsec/") }

// ErrReactivateKey: AuthSec never sets an access key Active. The role's
// iam:UpdateAccessKey cannot be limited to Inactive by IAM, so the writer
// refuses it before AWS is called.
var ErrReactivateKey = errors.New("AuthSec never reactivates an access key")

// refusePreparedOnly is the engine's guard.
func refusePreparedOnly(st *Step) error {
	if r := PreparedOnlyReason(*st); r != "" {
		return stepErr(CodePreparedOnly, "%s", r)
	}
	return nil
}

// RetargetAttach is an attach step of the same principal to policyARN (a
// retire's per-remediation deny becomes the stack's deny-all policy).
func RetargetAttach(st Step, policyARN string) Step {
	out := AttachStep(principalOf(st.Before), policyARN)
	out.Seq, out.DueAt = st.Seq, st.DueAt
	return out
}
