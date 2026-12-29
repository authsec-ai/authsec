package services

import (
	"testing"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
)

// An operation is present or missing only when it was compared; every other
// one is unverified with its reason, and the totals count operations.
func TestSetupComparisonSaysOnlyWhatWasCompared(t *testing.T) {
	role := func(actions ...string) *awsManagedResource {
		return &awsManagedResource{Kind: awsdiscovery.ManagedStackSetExecRole, parsed: true, exp: awsdiscovery.ManagedExpected{PolicyActions: actions}}
	}
	r := role("iam:GetRole", "logs:Describe*")
	for _, c := range []struct {
		role                            *awsManagedResource
		source, name                    string
		permission, comparison, because string
	}{
		{r, "iam.amazonaws.com", "GetRole", "iam:GetRole", SetupPermissionPresent, ""},
		{r, "logs.amazonaws.com", "DescribeLogGroups", "logs:DescribeLogGroups", SetupPermissionPresent, ""},
		{r, "iam.amazonaws.com", "ListRolePolicies", "iam:ListRolePolicies", SetupPermissionMissing, ""},
		// CloudTrail names both auto scaling services the same.
		{r, "autoscaling.amazonaws.com", "DescribeScalableTargets", "application-autoscaling:DescribeScalableTargets", SetupPermissionMissing, ""},
		// The vendored AWS reference doesn't cover EC2 Auto Scaling: not compared.
		{r, "autoscaling.amazonaws.com", "DescribeAutoScalingGroups", "", SetupPermissionUnverified, SetupReasonPermissionUnknown},
		{r, "autoscaling.amazonaws.com", "PutScalingPolicy", "", SetupPermissionUnverified, SetupReasonServiceAmbiguous},
		// A CloudTrail name AWS lists no action for is not a gap in the policy.
		{r, "iam.amazonaws.com", "NoSuchCallAnywhere", "", SetupPermissionUnverified, SetupReasonPermissionUnknown},
		{role(), "iam.amazonaws.com", "GetRole", "iam:GetRole", SetupPermissionUnverified, SetupReasonPolicyUnknown},
	} {
		o := c.role.setupComparisonOf(c.source, c.name)
		if o.Permission != c.permission || o.Comparison != c.comparison || o.Reason != c.because || o.InPolicy != (c.comparison == SetupPermissionPresent) {
			t.Errorf("%s %s: %+v, want %q %s %q", c.source, c.name, o, c.permission, c.comparison, c.because)
		}
	}
	// The same call name of two services is two operations.
	var ops []SetupRefusedOperation
	for _, c := range [][2]string{{"iam.amazonaws.com", "GetRole"}, {"logs.amazonaws.com", "ListTagsForResource"}, {"events.amazonaws.com", "ListTagsForResource"},
		{"events.amazonaws.com", "ListTagsForResource"}, {"autoscaling.amazonaws.com", "PutScalingPolicy"}} {
		ops = addSetupRefusal(ops, r, c[0], c[1])
	}
	sortSetupRefusals(ops)
	if want := (SetupComparisonTotals{Operations: 4, Evaluated: 3, Present: 1, Missing: 2, Unverified: 1}); setupTotalsOf(ops) != want ||
		ops[0].EventSource != "events.amazonaws.com" || ops[0].Calls != 2 {
		t.Errorf("totals %+v of %+v, want %+v", setupTotalsOf(ops), ops, want)
	}
}
