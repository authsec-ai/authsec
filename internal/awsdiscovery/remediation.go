package awsdiscovery

import (
	_ "embed"
	"strings"
	"sync"
)

// The remediation stack (SPEC-secops-backend-upgrade.md W8, decision 2): a
// SEPARATE, customer-consented CloudFormation stack, distinct from the
// read-only discovery stack and from the enforcement stack, whose role can
// carry out the remediations a person approved in AuthSec -- remove a grant,
// rotate an IAM user's key through a tagged handover secret, start a
// configured Secrets Manager rotation, block a retired agent's identity --
// and never read a secret value. It has its own template, TemplateVersion,
// ExternalId and binding (cloud_remediation_binding). A workspace has none
// until the customer deploys it; until then every remediation is a prepared
// change or a pull request (services/agent_remediation*.go).
//
// This file is the adapter half: the template and its names. The binding
// is services/agent_remediation_binding.go.

// RemediationCloudFormationTemplate is the remediation stack's template.
//
//go:embed authsec-aws-remediation-role.yaml
var RemediationCloudFormationTemplate string

// RemediationTemplateVersion identifies the remediation permission set. It
// must match the template's Metadata.AuthSec.TemplateVersion, its
// TemplateVersion output and its registration's property (the template test
// checks all three).
//
// 2026-12-18 (AWS unified onboarding): the optional
// Custom::AuthSecRemediationRegistration (CallbackTopicArn, RequestId,
// RootStackId), so the role is verified without pasting its ARN, and
// ProtectAuthSecManagedPrincipals (roles and users tagged
// authsec:managed-by=authsec, outside /authsec/split/: the event stream's
// roles). The grants are those of 2026-12-01; the Description was shortened
// under CloudFormation's 1024-byte limit (2026-12-01's was 1155).
const RemediationTemplateVersion = "2026-12-18"

// LeastPrivilegeTemplateVersion is the oldest remediation template that
// cannot grant (SecOps review fix F3, docs/remediation-role.md): no inline
// policy writes, no policy versions, no CreatePolicy, no iam:PassRole, an
// attach limited to the stack's own deny-all policy, CreateAccessKey only on
// users tagged authsec:key-rotation=true, and explicit denies of every
// IAM permission-granting action. On an older stack a retire is a prepared
// change (the old role would need CreatePolicy to block an identity), and
// every change that writes a policy document is prepared on any stack.
const LeastPrivilegeTemplateVersion = "2026-12-01"

// ExposureFixTemplateVersion is the oldest remediation template that grants
// the exposure fixes (UpdateUserPool, UpdateIdentityPool,
// SetIdentityPoolRoles with iam:PassRole to cognito-identity only,
// PutBucketPublicAccessBlock). A binding on an older stack gets these fixes
// as prepared changes.
const ExposureFixTemplateVersion = "2026-11-27"

// The remediation callback resource, as the template declares it (template
// RemediationTemplateVersion; condition HasCallback).
const (
	RemediationRegistrationLogicalID    = "AuthSecRemediationRegistration"
	RemediationRegistrationResourceType = "Custom::AuthSecRemediationRegistration"
)

// remediationTemplateFile is the published object name of the template.
const remediationTemplateFile = "authsec-aws-remediation-role.yaml"

// Names the remediation template derives from its NameSuffix parameter.
func RemediationStackName(suffix string) string { return "AuthSec-Remediation-" + suffix }
func RemediationRoleName(suffix string) string  { return "AuthSecRemediation-" + suffix }

// RemediationPolicyPath is the IAM path of AuthSec's remediation policies:
// the stack's own deny-all (template LeastPrivilegeTemplateVersion and
// later) and, in a prepared retire on an older stack, the deny a person
// creates.
const RemediationPolicyPath = "/authsec/remediation/"

// RemediationRetireDenyPrefix names the deny-all managed policy the
// remediation STACK creates (CloudFormation, i.e. the customer, writes its
// document; the role can only attach it): AuthSecRetireDenyAll-<suffix>.
const RemediationRetireDenyPrefix = "AuthSecRetireDenyAll-"

// RemediationRetireDenyName is the stack's deny-all policy name.
func RemediationRetireDenyName(suffix string) string { return RemediationRetireDenyPrefix + suffix }

// RemediationRetireDenyARN is the ARN of the stack's deny-all policy.
func RemediationRetireDenyARN(partition, account, suffix string) string {
	if partition == "" {
		partition = "aws"
	}
	return "arn:" + partition + ":iam::" + account + ":policy" + RemediationPolicyPath + RemediationRetireDenyName(suffix)
}

// RemediationSuffixOfRole is the NameSuffix of a remediation role ARN
// (AuthSecRemediation-<suffix>), "" when the ARN names another role.
func RemediationSuffixOfRole(roleARN string) string {
	i := strings.LastIndex(roleARN, ":role/")
	if i < 0 {
		return ""
	}
	name := roleARN[i+len(":role/"):]
	name = name[strings.LastIndex(name, "/")+1:]
	if !strings.HasPrefix(name, "AuthSecRemediation-") {
		return ""
	}
	return strings.TrimPrefix(name, "AuthSecRemediation-")
}

// RemediationKeyRotationTag is the tag a customer puts on an IAM user to let
// the remediation role create (and, when the handover fails, delete) an
// access key of that user (template LeastPrivilegeTemplateVersion and
// later). Without it a key rotation is a prepared change: a role that could
// mint a key for any user could act as any user.
const RemediationKeyRotationTag = "authsec:key-rotation"

// RemediationKeyHandoverTag is the tag a customer puts on a Secrets Manager
// secret to let AuthSec write a rotated access key into it (and no other).
const RemediationKeyHandoverTag = "authsec:key-handover"

// RemediationTemplateURL returns the published remediation template URL, or
// "" without a base URL.
func (c CallbackConfig) RemediationTemplateURL() string {
	if c.TemplateBaseURL == "" {
		return ""
	}
	return c.TemplateBaseURL + "/aws/remediation/" + RemediationTemplateVersion + "/" + remediationTemplateFile
}

var (
	remediationParamsOnce     sync.Once
	remediationDeclaredParams map[string]struct{}
	remediationNoEchoParams   map[string]struct{}
)

// RemediationQuickCreateURL builds a Quick Create link for the remediation
// template, with the same checks as the discovery and enforcement links
// (commercial partition, https template, valid stack name, every parameter
// declared by the embedded template and none NoEcho).
func RemediationQuickCreateURL(region, templateURL, stackName string, params map[string]string) (string, error) {
	remediationParamsOnce.Do(func() {
		remediationDeclaredParams, remediationNoEchoParams = scanTemplateParameters(RemediationCloudFormationTemplate)
	})
	return buildQuickCreateURL(region, templateURL, stackName, params, remediationDeclaredParams, remediationNoEchoParams)
}
