package services

import (
	"testing"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
)

// An operation is present or missing only when it was compared; every other
// one is unverified with its reason, and the totals count operations.
func TestSetupComparisonSaysOnlyWhatWasCompared(t *testing.T) {
	role := func(version string, actions ...string) *awsManagedResource {
		return &awsManagedResource{Kind: awsdiscovery.ManagedStackSetExecRole, LogicalID: "AuthSecStackSetExecutionRole", TemplateVersion: version,
			parsed: true, exp: awsdiscovery.ManagedExpected{PolicyActions: actions}}
	}
	r := role(awsdiscovery.AgentEventStreamTemplateVersion, "s3:GetObject")
	for _, c := range []struct {
		role                            *awsManagedResource
		source, name                    string
		permission, comparison, because string
		named                           bool
	}{
		// Granted on every resource, with no condition.
		{r, "cloudwatch.amazonaws.com", "DescribeAlarms", "cloudwatch:DescribeAlarms", SetupPermissionPresent, "", true},
		{r, "monitoring.amazonaws.com", "DescribeAlarms", "cloudwatch:DescribeAlarms", SetupPermissionPresent, "", true},
		// Named, for certain rules or roles only: the policy may be what refused it.
		{r, "events.amazonaws.com", "PutTargets", "events:PutTargets", SetupPermissionUnverified, SetupReasonScopeNotCompared, true},
		{r, "iam.amazonaws.com", "GetRole", "iam:GetRole", SetupPermissionUnverified, SetupReasonScopeNotCompared, true},
		{r, "iam.amazonaws.com", "ListRolePolicies", "iam:ListRolePolicies", SetupPermissionUnverified, SetupReasonScopeNotCompared, true},
		// Before 2026-12-31 the execution role had no ListRolePolicies (AS-513).
		{role("2026-12-24", "s3:GetObject"), "iam.amazonaws.com", "ListRolePolicies", "iam:ListRolePolicies", SetupPermissionMissing, "", false},
		{role("2026-12-24", "s3:GetObject"), "events.amazonaws.com", "ListTagsForResource", "events:ListTagsForResource", SetupPermissionMissing, "", false},
		// The stack's own version decides, not this build's.
		{r, "iam.amazonaws.com", "CreateServiceLinkedRole", "iam:CreateServiceLinkedRole", SetupPermissionUnverified, SetupReasonScopeNotCompared, true},
		{role("2026-11-27", "s3:GetObject"), "iam.amazonaws.com", "CreateServiceLinkedRole", "iam:CreateServiceLinkedRole", SetupPermissionMissing, "", false},
		// Two documents went out as 2026-12-16; a version never published, or none.
		{role("2026-12-16", "s3:GetObject"), "iam.amazonaws.com", "ListRolePolicies", "iam:ListRolePolicies", SetupPermissionUnverified, SetupReasonVersionUnknown, false},
		{role("2020-01-01", "s3:GetObject"), "iam.amazonaws.com", "ListRolePolicies", "iam:ListRolePolicies", SetupPermissionUnverified, SetupReasonVersionUnknown, false},
		{role("", "s3:GetObject"), "iam.amazonaws.com", "ListRolePolicies", "iam:ListRolePolicies", SetupPermissionUnverified, SetupReasonVersionUnknown, false},
		// CloudTrail names both auto scaling services the same.
		{r, "autoscaling.amazonaws.com", "DescribeScalableTargets", "application-autoscaling:DescribeScalableTargets", SetupPermissionMissing, "", false},
		// The vendored AWS reference doesn't cover EC2 Auto Scaling: not compared.
		{r, "autoscaling.amazonaws.com", "DescribeAutoScalingGroups", "", SetupPermissionUnverified, SetupReasonPermissionUnknown, false},
		{r, "autoscaling.amazonaws.com", "PutScalingPolicy", "", SetupPermissionUnverified, SetupReasonServiceAmbiguous, false},
		// A CloudTrail name AWS lists no action for is not a gap in the policy.
		{r, "iam.amazonaws.com", "NoSuchCallAnywhere", "", SetupPermissionUnverified, SetupReasonPermissionUnknown, false},
		{role(awsdiscovery.AgentEventStreamTemplateVersion), "iam.amazonaws.com", "GetRole", "iam:GetRole", SetupPermissionUnverified, SetupReasonPolicyUnknown, false},
	} {
		o := c.role.setupComparisonOf(c.source, c.name)
		if o.Permission != c.permission || o.Comparison != c.comparison || o.Reason != c.because || o.InPolicy != c.named {
			t.Errorf("%s %s under %q: %+v, want %q %s %q", c.source, c.name, c.role.TemplateVersion, o, c.permission, c.comparison, c.because)
		}
	}
	// The same call name of two services is two operations.
	var ops []SetupRefusedOperation
	for _, c := range [][2]string{{"monitoring.amazonaws.com", "DescribeAlarms"}, {"logs.amazonaws.com", "ListTagsForResource"}, {"events.amazonaws.com", "ListTagsForResource"},
		{"events.amazonaws.com", "ListTagsForResource"}, {"autoscaling.amazonaws.com", "PutScalingPolicy"}} {
		ops = addSetupRefusal(ops, r, c[0], c[1])
	}
	sortSetupRefusals(ops)
	if want := (SetupComparisonTotals{Operations: 4, Evaluated: 2, Present: 1, Missing: 1, Unverified: 2}); setupTotalsOf(ops) != want ||
		ops[0].EventSource != "events.amazonaws.com" || ops[0].Calls != 2 {
		t.Errorf("totals %+v of %+v, want %+v", setupTotalsOf(ops), ops, want)
	}
}
