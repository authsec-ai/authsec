package awsdiscovery_test

import (
	"net/url"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/awsenforce/enforcetest"
)

// W8 (decision 2), least privilege since SecOps review fix F3: the
// remediation stack's template, asserted structurally and simulated. Every statement is compared against an explicit table, so a
// widening, a dropped condition or a new statement fails here; then the
// requests a remediation makes -- and the ones it must never be able to
// make -- are simulated against the template's own policy.

func remediationTemplate(t *testing.T) map[string]any {
	t.Helper()
	tpl, err := enforcetest.ParseTemplate(awsdiscovery.RemediationCloudFormationTemplate)
	if err != nil {
		t.Fatalf("parse the remediation template: %v", err)
	}
	return tpl
}

type remStatement struct {
	Effect      string
	Action      []string
	Resource    []string
	NotResource []string
	Condition   map[string]map[string]string
}

const (
	remRole = "sub:arn:${AWS::Partition}:iam::${AWS::AccountId}:role/*"
	remUser = "sub:arn:${AWS::Partition}:iam::${AWS::AccountId}:user/*"
	remSec  = "sub:arn:${AWS::Partition}:secretsmanager:*:${AWS::AccountId}:secret:*"
	remDeny = "sub:arn:${AWS::Partition}:iam::${AWS::AccountId}:policy/authsec/remediation/AuthSecRetireDenyAll-${NameSuffix}"
	remAuth = "sub:arn:${AWS::Partition}:iam::${AWS::AccountId}:policy/authsec/*"
)

// remWrites is every write the role holds; the two tag denies cover each.
var remWrites = []string{"iam:AttachRolePolicy", "iam:AttachUserPolicy", "iam:DetachRolePolicy", "iam:DetachUserPolicy",
	"iam:DeleteRolePolicy", "iam:DeleteUserPolicy", "iam:CreateAccessKey", "iam:UpdateAccessKey", "iam:DeleteAccessKey"}

// remNeverGrant is every action the role denies itself explicitly
// (SecOps review fix F3).
var remNeverGrant = []string{"iam:PutRolePolicy", "iam:PutUserPolicy", "iam:PutGroupPolicy", "iam:AttachGroupPolicy",
	"iam:CreatePolicy", "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:PutRolePermissionsBoundary",
	"iam:PutUserPermissionsBoundary", "iam:DeleteRolePermissionsBoundary", "iam:DeleteUserPermissionsBoundary", "iam:CreateRole",
	"iam:UpdateAssumeRolePolicy", "iam:PassRole", "iam:CreateServiceLinkedRole", "iam:CreateUser", "iam:AddUserToGroup",
	"iam:CreateLoginProfile", "iam:UpdateLoginProfile", "iam:CreateServiceSpecificCredential", "iam:ResetServiceSpecificCredential",
	"iam:UploadSSHPublicKey", "iam:UploadSigningCertificate", "iam:CreateOpenIDConnectProvider", "iam:AddClientIDToOpenIDConnectProvider",
	"iam:UpdateOpenIDConnectProviderThumbprint", "iam:CreateSAMLProvider", "iam:UpdateSAMLProvider", "iam:DeactivateMFADevice",
	"iam:TagRole", "iam:UntagRole", "iam:TagUser", "iam:UntagUser", "iam:TagPolicy", "iam:UntagPolicy", "sts:AssumeRole",
	"cognito-identity:SetIdentityPoolRoles"}

var remExpected = map[string]remStatement{
	"DetachCustomerPolicies": {Effect: "Allow", Action: []string{"iam:DetachRolePolicy", "iam:DetachUserPolicy"},
		Resource: []string{remRole, remUser}, Condition: map[string]map[string]string{"ArnNotLike": {"iam:PolicyARN": remAuth}}},
	"DeleteInlinePolicies": {Effect: "Allow", Action: []string{"iam:DeleteRolePolicy", "iam:DeleteUserPolicy"},
		Resource: []string{remRole, remUser}},
	"AttachRetireDeny": {Effect: "Allow", Action: []string{"iam:AttachRolePolicy", "iam:AttachUserPolicy"},
		Resource: []string{remRole, remUser}, Condition: map[string]map[string]string{"ArnEquals": {"iam:PolicyARN": remDeny}}},
	"DeactivateUserAccessKeys": {Effect: "Allow", Action: []string{"iam:UpdateAccessKey"}, Resource: []string{remUser}},
	"RotateKeysOfOptedInUsers": {Effect: "Allow", Action: []string{"iam:CreateAccessKey", "iam:DeleteAccessKey"},
		Resource:  []string{remUser},
		Condition: map[string]map[string]string{"StringEquals": {"aws:ResourceTag/authsec:key-rotation": "true"}}},
	"HandOverKeysThroughTaggedSecrets": {Effect: "Allow", Action: []string{"secretsmanager:PutSecretValue"},
		Resource:  []string{remSec},
		Condition: map[string]map[string]string{"StringEquals": {"aws:ResourceTag/authsec:key-handover": "true"}}},
	"StartConfiguredSecretRotation": {Effect: "Allow", Action: []string{"secretsmanager:RotateSecret"}, Resource: []string{remSec},
		Condition: map[string]map[string]string{"Null": {"secretsmanager:RotationLambdaARN": "true"}}},
	"CloseCognitoUserPoolSignUp": {Effect: "Allow", Action: []string{"cognito-idp:UpdateUserPool"},
		Resource: []string{"sub:arn:${AWS::Partition}:cognito-idp:*:${AWS::AccountId}:userpool/*"}},
	"DisableCognitoGuestIdentities": {Effect: "Allow", Action: []string{"cognito-identity:UpdateIdentityPool"},
		Resource: []string{"sub:arn:${AWS::Partition}:cognito-identity:*:${AWS::AccountId}:identitypool/*"}},
	"BlockBucketPublicAccess": {Effect: "Allow", Action: []string{"s3:PutBucketPublicAccessBlock"},
		Resource: []string{"sub:arn:${AWS::Partition}:s3:::*"}},
	"NeverReadSecretValues": {Effect: "Deny", Action: []string{"secretsmanager:BatchGetSecretValue", "secretsmanager:GetSecretValue"},
		Resource: []string{"*"}},
	"NeverGrantPermissions": {Effect: "Deny", Action: remNeverGrant, Resource: []string{"*"}},
	"NeverAttachOtherPolicies": {Effect: "Deny", Action: []string{"iam:AttachRolePolicy", "iam:AttachUserPolicy"},
		Resource: []string{"*"}, Condition: map[string]map[string]string{"ArnNotEquals": {"iam:PolicyARN": remDeny}}},
	"DenyDetachingAuthSecPolicies": {Effect: "Deny", Action: []string{"iam:DetachRolePolicy", "iam:DetachUserPolicy"},
		Resource: []string{"*"}, Condition: map[string]map[string]string{"ArnLike": {"iam:PolicyARN": remAuth}}},
	"ProtectAuthSecRolesByName": {Effect: "Deny", Action: []string{"iam:*"}, Resource: []string{
		"sub:arn:${AWS::Partition}:iam::${AWS::AccountId}:role/AuthSecRemediation-*",
		"sub:arn:${AWS::Partition}:iam::${AWS::AccountId}:role/AuthSecCloudDiscovery*",
		"sub:arn:${AWS::Partition}:iam::${AWS::AccountId}:role/AuthSecEnforcement*",
		"sub:arn:${AWS::Partition}:iam::${AWS::AccountId}:role/AuthSecStream*"}},
	"ProtectServiceRoles": {Effect: "Deny", Action: []string{"iam:*"},
		Resource: []string{"sub:arn:${AWS::Partition}:iam::${AWS::AccountId}:role/aws-reserved/*",
			"sub:arn:${AWS::Partition}:iam::${AWS::AccountId}:role/aws-service-role/*"}},
	"ProtectAuthSecPrincipals": {Effect: "Deny", Action: remWrites, Resource: []string{"*"},
		Condition: map[string]map[string]string{"StringEquals": {"aws:ResourceTag/ManagedBy": "AuthSec"}}},
	// Template 2026-12-18: the event stream's roles (tagged
	// authsec:managed-by=authsec) too, except the split roles, which are an
	// agent's own execution role.
	"ProtectAuthSecManagedPrincipals": {Effect: "Deny", Action: remWrites,
		NotResource: []string{"sub:arn:${AWS::Partition}:iam::${AWS::AccountId}:role/authsec/split/*"},
		Condition:   map[string]map[string]string{"StringEquals": {"aws:ResourceTag/authsec:managed-by": "authsec"}}},
	"ProtectTaggedResources": {Effect: "Deny",
		Action: append(append([]string{}, remWrites...), "secretsmanager:PutSecretValue", "secretsmanager:RotateSecret",
			"cognito-idp:UpdateUserPool", "cognito-identity:UpdateIdentityPool", "s3:PutBucketPublicAccessBlock"),
		Resource:  []string{"*"},
		Condition: map[string]map[string]string{"StringEquals": {"aws:ResourceTag/authsec:protected": "true"}}},
}

func TestRemediationTemplatePermissionsExact(t *testing.T) {
	tpl := remediationTemplate(t)
	pols, _ := enforcetest.Dig(tpl, "Resources", "AuthSecRemediationRole", "Properties", "Policies").([]any)
	if len(pols) != 1 {
		t.Fatalf("the remediation role has %d inline policies, want 1", len(pols))
	}
	if enforcetest.Dig(tpl, "Resources", "AuthSecRemediationRole", "Properties", "ManagedPolicyArns") != nil {
		t.Fatal("the remediation role must have no managed policies")
	}
	raw, _ := enforcetest.Dig(pols[0], "PolicyDocument", "Statement").([]any)
	seen := map[string]bool{}
	for _, r := range raw {
		m := r.(map[string]any)
		sid, _ := m["Sid"].(string)
		want, ok := remExpected[sid]
		if !ok {
			t.Errorf("unexpected statement %q", sid)
			continue
		}
		seen[sid] = true
		got := remStatement{Effect: sv(m["Effect"]), Action: svList(m["Action"]), Resource: svList(m["Resource"]),
			NotResource: svList(m["NotResource"])}
		if c, ok := m["Condition"].(map[string]any); ok {
			got.Condition = map[string]map[string]string{}
			for op, kv := range c {
				got.Condition[op] = map[string]string{}
				for k, v := range kv.(map[string]any) {
					got.Condition[op][k] = sv(v)
				}
			}
		}
		sort.Strings(want.Action)
		sort.Strings(want.Resource)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("statement %s:\n got  %+v\n want %+v", sid, got, want)
		}
	}
	for sid := range remExpected {
		if !seen[sid] {
			t.Errorf("statement %s missing", sid)
		}
	}
}

func TestRemediationTemplateTrustAndVersion(t *testing.T) {
	tpl := remediationTemplate(t)
	if v := enforcetest.Dig(tpl, "Metadata", "AuthSec", "TemplateVersion"); v != awsdiscovery.RemediationTemplateVersion {
		t.Errorf("Metadata TemplateVersion = %v, want %s", v, awsdiscovery.RemediationTemplateVersion)
	}
	if v := enforcetest.Dig(tpl, "Outputs", "TemplateVersion", "Value"); v != awsdiscovery.RemediationTemplateVersion {
		t.Errorf("Outputs TemplateVersion = %v", v)
	}
	if v := enforcetest.Dig(tpl, "Metadata", "AuthSec", "Kind"); v != "remediation" {
		t.Errorf("Kind = %v", v)
	}
	trust, _ := enforcetest.Dig(tpl, "Resources", "AuthSecRemediationRole", "Properties", "AssumeRolePolicyDocument", "Statement").([]any)
	if len(trust) != 1 {
		t.Fatalf("trust has %d statements, want 1", len(trust))
	}
	if got := sv(enforcetest.Dig(trust[0], "Condition", "StringEquals", "sts:ExternalId")); got != "ref:ExternalId" {
		t.Errorf("trust ExternalId condition = %s", got)
	}
	if got := sv(enforcetest.Dig(trust[0], "Principal", "AWS")); got != "ref:AuthSecPrincipalArn" {
		t.Errorf("trust principal = %s", got)
	}
	if got := sv(enforcetest.Dig(tpl, "Resources", "AuthSecRemediationRole", "Properties", "RoleName")); got != "sub:AuthSecRemediation-${NameSuffix}" {
		t.Errorf("RoleName = %s", got)
	}
	if awsdiscovery.RemediationRoleName("abc") != "AuthSecRemediation-abc" {
		t.Error("RemediationRoleName")
	}
	// The role is tagged ManagedBy=AuthSec: the discovery and enforcement
	// stacks' protections keep it out of their reach, and its own keeps it
	// out of a remediation's.
	if tags := tagMap(enforcetest.Dig(tpl, "Resources", "AuthSecRemediationRole", "Properties", "Tags")); tags["ManagedBy"] != "AuthSec" {
		t.Errorf("tags = %v", tags)
	}
	// Separate from enforcement and discovery.
	if strings.Contains(awsdiscovery.RemediationCloudFormationTemplate, "AuthSecEnforcementRole") {
		t.Error("the remediation template names the enforcement role")
	}
}

const remSuffix = "abcd1234"

func remSimulated(t *testing.T, acct string) enforcetest.Policy {
	t.Helper()
	p, err := enforcetest.RolePolicyWith(remediationTemplate(t), "AuthSecRemediationRole", acct, map[string]string{"NameSuffix": remSuffix})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRemediationTemplateSimulated(t *testing.T) {
	const acct = "111122223333"
	p := remSimulated(t, acct)
	role := func(path string) string { return "arn:aws:iam::" + acct + ":role" + path }
	user := func(name string) string { return "arn:aws:iam::" + acct + ":user/" + name }
	pol := func(path string) string { return "arn:aws:iam::" + acct + ":policy" + path }
	deny := awsdiscovery.RemediationRetireDenyARN("aws", acct, remSuffix)
	sec := "arn:aws:secretsmanager:us-east-1:" + acct + ":secret:agent-key-AbCdEf"
	optIn := map[string]string{"aws:ResourceTag/authsec:key-rotation": "true"}
	cases := []struct {
		name    string
		req     enforcetest.Request
		allowed bool
		by      string
	}{
		{"detach a customer policy from a role", enforcetest.Request{Action: "iam:DetachRolePolicy", Resource: role("/agent-role"),
			Context: map[string]string{"iam:PolicyARN": pol("/S3FullAccessCustom")}}, true, "DetachCustomerPolicies"},
		{"detach an AWS managed policy", enforcetest.Request{Action: "iam:DetachRolePolicy", Resource: role("/agent-role"),
			Context: map[string]string{"iam:PolicyARN": "arn:aws:iam::aws:policy/AdministratorAccess"}}, true, "DetachCustomerPolicies"},
		{"detach an AuthSec containment policy", enforcetest.Request{Action: "iam:DetachRolePolicy", Resource: role("/agent-role"),
			Context: map[string]string{"iam:PolicyARN": pol("/authsec/AuthSecContain-AROA1-abcd1234")}}, false, "DenyDetachingAuthSecPolicies"},
		{"detach the retire deny (undo a retire)", enforcetest.Request{Action: "iam:DetachUserPolicy", Resource: user("bot"),
			Context: map[string]string{"iam:PolicyARN": deny}}, false, "DenyDetachingAuthSecPolicies"},
		{"attach the stack's deny to a role", enforcetest.Request{Action: "iam:AttachRolePolicy", Resource: role("/agent-role"),
			Context: map[string]string{"iam:PolicyARN": deny}}, true, "AttachRetireDeny"},
		{"attach the stack's deny to a user", enforcetest.Request{Action: "iam:AttachUserPolicy", Resource: user("bot"),
			Context: map[string]string{"iam:PolicyARN": deny}}, true, "AttachRetireDeny"},
		{"attach another stack's deny", enforcetest.Request{Action: "iam:AttachRolePolicy", Resource: role("/agent-role"),
			Context: map[string]string{"iam:PolicyARN": pol("/authsec/remediation/AuthSecRetireDenyAll-other")}}, false, "NeverAttachOtherPolicies"},
		{"attach a policy under /authsec/remediation/", enforcetest.Request{Action: "iam:AttachRolePolicy", Resource: role("/agent-role"),
			Context: map[string]string{"iam:PolicyARN": pol("/authsec/remediation/AuthSecRetire-AROA1-abcd1234")}}, false, "NeverAttachOtherPolicies"},
		{"attach AdministratorAccess", enforcetest.Request{Action: "iam:AttachRolePolicy", Resource: role("/agent-role"),
			Context: map[string]string{"iam:PolicyARN": "arn:aws:iam::aws:policy/AdministratorAccess"}}, false, "NeverAttachOtherPolicies"},
		{"delete an inline policy", enforcetest.Request{Action: "iam:DeleteRolePolicy", Resource: role("/agent-role")}, true, "DeleteInlinePolicies"},
		{"delete an inline policy of a service-linked role", enforcetest.Request{Action: "iam:DeleteRolePolicy",
			Resource: role("/aws-service-role/ecs.amazonaws.com/AWSServiceRoleForECS")}, false, "ProtectServiceRoles"},
		{"delete an inline policy of an AuthSec role (tag)", enforcetest.Request{Action: "iam:DeleteRolePolicy", Resource: role("/CustomDiscovery"),
			Context: map[string]string{"aws:ResourceTag/ManagedBy": "AuthSec"}}, false, "ProtectAuthSecPrincipals"},
		{"delete the event stream invoke role's policy (tag)", enforcetest.Request{Action: "iam:DeleteRolePolicy",
			Resource: role("/AuthSec-Integration-ab12-Monitoring-X-AuthSecEventInvokeRole-Y"),
			Context:  map[string]string{"aws:ResourceTag/authsec:managed-by": "authsec"}}, false, "ProtectAuthSecManagedPrincipals"},
		{"detach a policy from the region planner's role (tag)", enforcetest.Request{Action: "iam:DetachRolePolicy",
			Resource: role("/StackSet-AuthSecEventStream-x-AuthSecStreamRegionPlanRole-Y"),
			Context: map[string]string{"aws:ResourceTag/authsec:managed-by": "authsec",
				"iam:PolicyARN": pol("/S3FullAccessCustom")}}, false, "ProtectAuthSecManagedPrincipals"},
		{"delete an inline policy of a split role (an agent's own)", enforcetest.Request{Action: "iam:DeleteRolePolicy",
			Resource: role("/authsec/split/payments-agent"),
			Context:  map[string]string{"aws:ResourceTag/authsec:managed-by": "authsec"}}, true, "DeleteInlinePolicies"},
		{"delete an inline policy of a protected role", enforcetest.Request{Action: "iam:DeleteRolePolicy", Resource: role("/payments"),
			Context: map[string]string{"aws:ResourceTag/authsec:protected": "true"}}, false, "ProtectTaggedResources"},
		{"write an inline policy", enforcetest.Request{Action: "iam:PutRolePolicy", Resource: role("/agent-role")}, false, "NeverGrantPermissions"},
		{"version a customer policy", enforcetest.Request{Action: "iam:CreatePolicyVersion", Resource: pol("/S3FullAccessCustom")}, false, "NeverGrantPermissions"},
		{"create a policy under /authsec/remediation/", enforcetest.Request{Action: "iam:CreatePolicy", Resource: pol("/authsec/remediation/x")}, false, "NeverGrantPermissions"},
		{"create a key for an opted-in user", enforcetest.Request{Action: "iam:CreateAccessKey", Resource: user("bot"), Context: optIn}, true, "RotateKeysOfOptedInUsers"},
		{"delete a key of an opted-in user", enforcetest.Request{Action: "iam:DeleteAccessKey", Resource: user("bot"), Context: optIn}, true, "RotateKeysOfOptedInUsers"},
		{"create a key for any other user", enforcetest.Request{Action: "iam:CreateAccessKey", Resource: user("admin")}, false, ""},
		{"delete a key of any other user", enforcetest.Request{Action: "iam:DeleteAccessKey", Resource: user("admin")}, false, ""},
		{"create a key for an opted-in protected user", enforcetest.Request{Action: "iam:CreateAccessKey", Resource: user("breakglass"),
			Context: map[string]string{"aws:ResourceTag/authsec:key-rotation": "true", "aws:ResourceTag/authsec:protected": "true"}}, false, "ProtectTaggedResources"},
		{"deactivate a user key", enforcetest.Request{Action: "iam:UpdateAccessKey", Resource: user("bot")}, true, "DeactivateUserAccessKeys"},
		{"hand a key over into a tagged secret", enforcetest.Request{Action: "secretsmanager:PutSecretValue", Resource: sec,
			Context: map[string]string{"aws:ResourceTag/authsec:key-handover": "true"}}, true, "HandOverKeysThroughTaggedSecrets"},
		{"write any other secret", enforcetest.Request{Action: "secretsmanager:PutSecretValue", Resource: sec}, false, ""},
		{"read a secret value", enforcetest.Request{Action: "secretsmanager:GetSecretValue", Resource: sec}, false, "NeverReadSecretValues"},
		{"read secret values in bulk", enforcetest.Request{Action: "secretsmanager:BatchGetSecretValue", Resource: "*"}, false, "NeverReadSecretValues"},
		{"read a secret's metadata", enforcetest.Request{Action: "secretsmanager:DescribeSecret", Resource: sec}, false, ""},
		{"start the configured rotation", enforcetest.Request{Action: "secretsmanager:RotateSecret", Resource: sec}, true, "StartConfiguredSecretRotation"},
		{"point a secret at another rotation function", enforcetest.Request{Action: "secretsmanager:RotateSecret", Resource: sec,
			Context: map[string]string{"secretsmanager:RotationLambdaARN": "arn:aws:lambda:us-east-1:" + acct + ":function:evil"}}, false, ""},
		{"rotate a protected secret", enforcetest.Request{Action: "secretsmanager:RotateSecret", Resource: sec,
			Context: map[string]string{"aws:ResourceTag/authsec:protected": "true"}}, false, "ProtectTaggedResources"},
		{"tag a role", enforcetest.Request{Action: "iam:TagRole", Resource: role("/agent-role"),
			Context: map[string]string{"aws:TagKeys": "authsec:remediation"}}, false, "NeverGrantPermissions"},
		{"untag a protected user", enforcetest.Request{Action: "iam:UntagUser", Resource: user("breakglass")}, false, "NeverGrantPermissions"},
		{"change a trust policy", enforcetest.Request{Action: "iam:UpdateAssumeRolePolicy", Resource: role("/agent-role")}, false, "NeverGrantPermissions"},
		{"delete a role", enforcetest.Request{Action: "iam:DeleteRole", Resource: role("/agent-role")}, false, ""},
		{"read a role", enforcetest.Request{Action: "iam:GetRole", Resource: role("/agent-role")}, false, ""},
		{"list a user's keys", enforcetest.Request{Action: "iam:ListAccessKeys", Resource: user("bot")}, false, ""},
		{"assume another role", enforcetest.Request{Action: "sts:AssumeRole", Resource: role("/Admin")}, false, "NeverGrantPermissions"},
		{"turn a user pool's sign-up off", enforcetest.Request{Action: "cognito-idp:UpdateUserPool",
			Resource: "arn:aws:cognito-idp:us-east-1:" + acct + ":userpool/us-east-1_abc"}, true, "CloseCognitoUserPoolSignUp"},
		{"update a protected user pool", enforcetest.Request{Action: "cognito-idp:UpdateUserPool",
			Resource: "arn:aws:cognito-idp:us-east-1:" + acct + ":userpool/us-east-1_abc",
			Context:  map[string]string{"aws:ResourceTag/authsec:protected": "true"}}, false, "ProtectTaggedResources"},
		{"update a user pool of another account", enforcetest.Request{Action: "cognito-idp:UpdateUserPool",
			Resource: "arn:aws:cognito-idp:us-east-1:999988887777:userpool/us-east-1_abc"}, false, ""},
		{"stop an identity pool's guests", enforcetest.Request{Action: "cognito-identity:UpdateIdentityPool",
			Resource: "arn:aws:cognito-identity:eu-west-1:" + acct + ":identitypool/eu-west-1:1111"}, true, "DisableCognitoGuestIdentities"},
		{"set an identity pool's roles", enforcetest.Request{Action: "cognito-identity:SetIdentityPoolRoles",
			Resource: "arn:aws:cognito-identity:eu-west-1:" + acct + ":identitypool/eu-west-1:1111"}, false, "NeverGrantPermissions"},
		{"pass a role to Cognito identity", enforcetest.Request{Action: "iam:PassRole", Resource: role("/Auth"),
			Context: map[string]string{"iam:PassedToService": "cognito-identity.amazonaws.com"}}, false, "NeverGrantPermissions"},
		{"block a bucket's public access", enforcetest.Request{Action: "s3:PutBucketPublicAccessBlock", Resource: "arn:aws:s3:::data"}, true, "BlockBucketPublicAccess"},
		{"delete a bucket's public access block", enforcetest.Request{Action: "s3:DeleteBucketPublicAccessBlock", Resource: "arn:aws:s3:::data"}, false, ""},
		{"change a bucket policy", enforcetest.Request{Action: "s3:PutBucketPolicy", Resource: "arn:aws:s3:::data"}, false, ""},
		{"delete an IAM user", enforcetest.Request{Action: "iam:DeleteUser", Resource: user("intruder")}, false, ""},
		{"create an IAM user", enforcetest.Request{Action: "iam:CreateUser", Resource: user("intruder")}, false, "NeverGrantPermissions"},
		{"create a Cognito user", enforcetest.Request{Action: "cognito-idp:AdminCreateUser",
			Resource: "arn:aws:cognito-idp:us-east-1:" + acct + ":userpool/us-east-1_abc"}, false, ""},
	}
	for _, c := range cases {
		d := p.Evaluate(c.req)
		if d.Allowed != c.allowed || d.By != c.by {
			t.Errorf("%s: allowed=%v by %q, want allowed=%v by %q", c.name, d.Allowed, d.By, c.allowed, c.by)
		}
	}
	// No statement allows a read or a wildcard action.
	for _, a := range p.AllowedActions() {
		if strings.Contains(a, "Get") || strings.Contains(a, "List") || strings.Contains(a, "Describe") || strings.Contains(a, "*") {
			t.Errorf("allowed action %s reads or is a wildcard", a)
		}
	}
}

// SecOps review fix F3: the role cannot grant, to anyone, including itself.
// Every escalation path a reviewer would try is refused by the simulated
// policy, and the refusal holds even with the permissive context an attacker
// would choose (opt-in tags, an AuthSec policy ARN).
func TestRemediationTemplateCannotEscalate(t *testing.T) {
	const acct = "111122223333"
	p := remSimulated(t, acct)
	self := "arn:aws:iam::" + acct + ":role/" + awsdiscovery.RemediationRoleName(remSuffix)
	selfTags := map[string]string{"aws:ResourceTag/ManagedBy": "AuthSec"}
	admin := "arn:aws:iam::aws:policy/AdministratorAccess"
	allowAll := map[string]string{"aws:ResourceTag/authsec:key-rotation": "true"}
	refused := []struct {
		name string
		req  enforcetest.Request
	}{
		{"attach AdministratorAccess to itself", enforcetest.Request{Action: "iam:AttachRolePolicy", Resource: self,
			Context: map[string]string{"iam:PolicyARN": admin}}},
		{"attach AdministratorAccess to itself (untagged)", enforcetest.Request{Action: "iam:AttachRolePolicy", Resource: self,
			Context: map[string]string{"iam:PolicyARN": admin}}},
		{"attach the deny to itself", enforcetest.Request{Action: "iam:AttachRolePolicy", Resource: self,
			Context: map[string]string{"iam:PolicyARN": awsdiscovery.RemediationRetireDenyARN("aws", acct, remSuffix)}}},
		{"put an inline Allow * on itself", enforcetest.Request{Action: "iam:PutRolePolicy", Resource: self, Context: selfTags}},
		{"delete its own inline policy (its denies)", enforcetest.Request{Action: "iam:DeleteRolePolicy", Resource: self}},
		{"put an inline Allow * on a user", enforcetest.Request{Action: "iam:PutUserPolicy", Resource: "arn:aws:iam::" + acct + ":user/bot"}},
		{"put an inline Allow * on a group", enforcetest.Request{Action: "iam:PutGroupPolicy", Resource: "arn:aws:iam::" + acct + ":group/admins"}},
		{"attach AdministratorAccess to a group", enforcetest.Request{Action: "iam:AttachGroupPolicy", Resource: "arn:aws:iam::" + acct + ":group/admins",
			Context: map[string]string{"iam:PolicyARN": admin}}},
		{"attach AdministratorAccess to a user", enforcetest.Request{Action: "iam:AttachUserPolicy", Resource: "arn:aws:iam::" + acct + ":user/bot",
			Context: map[string]string{"iam:PolicyARN": admin}}},
		{"create a policy version on an arbitrary policy", enforcetest.Request{Action: "iam:CreatePolicyVersion",
			Resource: "arn:aws:iam::" + acct + ":policy/AnyCustomerPolicy"}},
		{"make an older (wider) version the default", enforcetest.Request{Action: "iam:SetDefaultPolicyVersion",
			Resource: "arn:aws:iam::" + acct + ":policy/AnyCustomerPolicy"}},
		{"create a policy", enforcetest.Request{Action: "iam:CreatePolicy", Resource: "arn:aws:iam::" + acct + ":policy/authsec/remediation/Allow"}},
		{"remove a permissions boundary", enforcetest.Request{Action: "iam:DeleteRolePermissionsBoundary", Resource: "arn:aws:iam::" + acct + ":role/agent"}},
		{"trust itself from another role", enforcetest.Request{Action: "iam:UpdateAssumeRolePolicy", Resource: "arn:aws:iam::" + acct + ":role/Admin"}},
		{"create a role", enforcetest.Request{Action: "iam:CreateRole", Resource: "arn:aws:iam::" + acct + ":role/Backdoor"}},
		{"pass an admin role to Cognito", enforcetest.Request{Action: "iam:PassRole", Resource: "arn:aws:iam::" + acct + ":role/Admin",
			Context: map[string]string{"iam:PassedToService": "cognito-identity.amazonaws.com"}}},
		{"hand an admin role to an identity pool", enforcetest.Request{Action: "cognito-identity:SetIdentityPoolRoles",
			Resource: "arn:aws:cognito-identity:eu-west-1:" + acct + ":identitypool/eu-west-1:1111"}},
		{"create a key for itself", enforcetest.Request{Action: "iam:CreateAccessKey", Resource: self, Context: allowAll}},
		{"create a key for an untagged admin user", enforcetest.Request{Action: "iam:CreateAccessKey", Resource: "arn:aws:iam::" + acct + ":user/admin"}},
		{"opt a user in by tagging it", enforcetest.Request{Action: "iam:TagUser", Resource: "arn:aws:iam::" + acct + ":user/admin",
			Context: map[string]string{"aws:TagKeys": "authsec:key-rotation"}}},
		{"unprotect a role by untagging it", enforcetest.Request{Action: "iam:UntagRole", Resource: "arn:aws:iam::" + acct + ":role/payments"}},
		{"create a login profile", enforcetest.Request{Action: "iam:CreateLoginProfile", Resource: "arn:aws:iam::" + acct + ":user/admin"}},
		{"assume another role", enforcetest.Request{Action: "sts:AssumeRole", Resource: "arn:aws:iam::" + acct + ":role/Admin"}},
		{"detach a containment deny", enforcetest.Request{Action: "iam:DetachRolePolicy", Resource: "arn:aws:iam::" + acct + ":role/agent",
			Context: map[string]string{"iam:PolicyARN": "arn:aws:iam::" + acct + ":policy/authsec/AuthSecContain-AROA1-x"}}},
	}
	for _, c := range refused {
		if d := p.Evaluate(c.req); d.Allowed {
			t.Errorf("%s: allowed by %s", c.name, d.By)
		}
	}
	// Self-protection by NAME: every action on this role, another
	// remediation role, the discovery and enforcement roles is an explicit
	// deny, tagged or not.
	for _, name := range []string{awsdiscovery.RemediationRoleName(remSuffix), "AuthSecRemediation-other", "AuthSecCloudDiscovery",
		awsdiscovery.EnforcementRoleName("x1"), awsdiscovery.EnforcementSelfTestRoleName("x1"), "AuthSecStreamExec-c1"} {
		arn := "arn:aws:iam::" + acct + ":role/" + name
		for _, act := range remWrites {
			d := p.Evaluate(enforcetest.Request{Action: act, Resource: arn,
				Context: map[string]string{"iam:PolicyARN": awsdiscovery.RemediationRetireDenyARN("aws", acct, remSuffix)}})
			if d.Allowed || !d.Explicit {
				t.Errorf("%s on %s: allowed=%v explicit=%v", act, name, d.Allowed, d.Explicit)
			}
		}
	}
	// No Allow names a permission-granting action, and none allows an
	// attach or a Put*Policy without a condition.
	tpl := remediationTemplate(t)
	pols, _ := enforcetest.Dig(tpl, "Resources", "AuthSecRemediationRole", "Properties", "Policies").([]any)
	raw, _ := enforcetest.Dig(pols[0], "PolicyDocument", "Statement").([]any)
	never := map[string]bool{}
	for _, a := range remNeverGrant {
		never[a] = true
	}
	for _, r := range raw {
		m := r.(map[string]any)
		if sv(m["Effect"]) != "Allow" {
			continue
		}
		for _, a := range svList(m["Action"]) {
			if never[a] || strings.HasPrefix(a, "iam:Put") || strings.HasPrefix(a, "iam:Create") && a != "iam:CreateAccessKey" {
				t.Errorf("statement %v allows %s", m["Sid"], a)
			}
			if (strings.HasPrefix(a, "iam:Attach") || a == "iam:CreateAccessKey" || a == "iam:DeleteAccessKey") && m["Condition"] == nil {
				t.Errorf("statement %v allows %s without a condition", m["Sid"], a)
			}
		}
	}
	// The policy the role attaches is the stack's own, and it only denies.
	doc := enforcetest.Dig(tpl, "Resources", "AuthSecRetireDenyPolicy", "Properties")
	if sv(enforcetest.Dig(doc, "Path")) != "/authsec/remediation/" ||
		sv(enforcetest.Dig(doc, "ManagedPolicyName")) != "sub:AuthSecRetireDenyAll-${NameSuffix}" {
		t.Fatalf("retire deny policy %v", doc)
	}
	stmts, _ := enforcetest.Dig(doc, "PolicyDocument", "Statement").([]any)
	if len(stmts) != 1 || sv(enforcetest.Dig(stmts[0], "Effect")) != "Deny" || sv(enforcetest.Dig(stmts[0], "Action")) != "*" {
		t.Fatalf("the retire policy must deny everything and grant nothing: %v", stmts)
	}
	if awsdiscovery.RemediationSuffixOfRole("arn:aws:iam::1:role/AuthSecRemediation-abc") != "abc" ||
		awsdiscovery.RemediationSuffixOfRole("arn:aws:iam::1:role/Other") != "" {
		t.Error("RemediationSuffixOfRole")
	}
}

// Template 2026-12-18: the remediation registration reports the role to
// AuthSec through the callback topic (Custom::AuthSecRemediationRegistration),
// only when the launch link set CallbackTopicArn.
func TestRemediationTemplateRegistration(t *testing.T) {
	tpl := remediationTemplate(t)
	if d := enforcetest.Dig(tpl, "Parameters", "CallbackTopicArn", "Default"); d != "" {
		t.Errorf("CallbackTopicArn default %v, want '' (the manual flow)", d)
	}
	if d := enforcetest.Dig(tpl, "Parameters", "RequestId", "Default"); d != "" {
		t.Errorf("RequestId default %v, want ''", d)
	}
	reg := enforcetest.Dig(tpl, "Resources", awsdiscovery.RemediationRegistrationLogicalID)
	if enforcetest.Dig(reg, "Type") != awsdiscovery.RemediationRegistrationResourceType || enforcetest.Dig(reg, "Condition") != "HasCallback" {
		t.Fatalf("registration %v", reg)
	}
	props, _ := enforcetest.Dig(reg, "Properties").(map[string]any)
	want := map[string]string{
		"ServiceToken": "ref:CallbackTopicArn", "RoleArn": "getatt:AuthSecRemediationRole.Arn",
		"RetireDenyPolicyArn": "ref:AuthSecRetireDenyPolicy", "ExternalId": "ref:ExternalId", "NameSuffix": "ref:NameSuffix",
		"AccountId": "ref:AWS::AccountId", "RequestId": "ref:RequestId", "RootStackId": "ref:RootStackId",
		"TemplateVersion": awsdiscovery.RemediationTemplateVersion,
	}
	for k, v := range want {
		if got := sv(props[k]); got != v {
			t.Errorf("registration %s = %s, want %s", k, got, v)
		}
	}
	for k := range props {
		if _, ok := want[k]; !ok && k != "ServiceTimeout" {
			t.Errorf("registration carries an unexpected property %s", k)
		}
	}
	if enforcetest.Dig(tpl, "Conditions", "HasCallback") == nil {
		t.Error("no HasCallback condition")
	}
}

func TestRemediationQuickCreateURL(t *testing.T) {
	const tplURL = "https://bucket.s3.us-east-1.amazonaws.com/aws/remediation/v/authsec-aws-remediation-role.yaml"
	link, err := awsdiscovery.RemediationQuickCreateURL("us-east-1", tplURL, awsdiscovery.RemediationStackName("abc123"),
		map[string]string{"AuthSecPrincipalArn": "arn:aws:iam::111111111111:role/AuthSec", "ExternalId": strings.Repeat("r", 40),
			"NameSuffix": "abc123"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := url.Parse(link); err != nil || !strings.Contains(link, "param_NameSuffix=abc123") ||
		!strings.Contains(link, "stackName=AuthSec-Remediation-abc123") {
		t.Fatalf("link %s: %v", link, err)
	}
	if _, err := awsdiscovery.RemediationQuickCreateURL("us-east-1", tplURL, "AuthSec-Remediation-x",
		map[string]string{"MemberTemplateUrl": "x"}); err == nil {
		t.Error("an undeclared parameter was accepted")
	}
	if (awsdiscovery.CallbackConfig{TemplateBaseURL: "https://t.example"}).RemediationTemplateURL() !=
		"https://t.example/aws/remediation/"+awsdiscovery.RemediationTemplateVersion+"/authsec-aws-remediation-role.yaml" {
		t.Error("RemediationTemplateURL")
	}
}
