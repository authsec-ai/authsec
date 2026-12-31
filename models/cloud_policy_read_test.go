package models

import "testing"

// B2 (AS-481): a surface's cause and remedy come only from its stored state
// and code. grant_permission needs an AccessDenied-family code, and never for
// a refused assume-role.
func TestSurfaceCause(t *testing.T) {
	for _, c := range []struct {
		surface, state, api, code string
		cause, remedy             string
	}{
		{"iam_roles", CloudCoverageReached, "", "", "", ""},
		{"resource_policies", CloudCoverageDenied, "s3:GetBucketPolicy", "AccessDenied", PolicyCauseCollectorDenied, RemedyGrantPermission},
		{"resource_policies", CloudCoveragePartial, "kms:GetKeyPolicy", "AccessDeniedException", PolicyCauseCollectorDenied, RemedyGrantPermission},
		{"ssm_parameters", CloudCoverageDenied, "sts:AssumeRole", "AccessDenied", PolicyCauseCollectorDenied, RemedySetupChange},
		{"resource_policies", CloudCoverageThrottled, "", "", PolicyCauseIncompleteScan, RemedyRetry},
		{"resource_policies", CloudCoverageDenied, "s3:GetBucketPolicy", "ExpiredToken", PolicyCauseIncompleteScan, RemedyRetry},
		{"resource_policies", CloudCoverageDenied, "", "RequestTimeout", PolicyCauseIncompleteScan, RemedyRetry},
		{"resource_policies", CloudCoverageDenied, "", "", PolicyCauseUnknown, RemedyRetry},
		{"resource_policies", CloudCoverageDenied, "s3:GetBucketPolicy", "Bizarre", PolicyCauseUnknown, RemedyRetry},
		{"iam_policies", CloudCoveragePartial, "", "", PolicyCauseIncompleteScan, RemedyRetry},
		{SurfacePolicyDocuments, CloudCoveragePartial, "", "", PolicyCauseUnreadableDocument, RemedyNone},
		{"eks_pod_identity", CloudCoverageNotSelected, "", "", PolicyCauseOutsideSelectedRegion, RemedySetupChange},
		{"organizations", CloudCoverageUnsupported, "", "", PolicyCauseUnsupported, RemedyNone},
		{"x", CloudCoverageNotConfigured, "", "", PolicyCauseDisabled, RemedySetupChange},
		{"x", CloudCoverageConstrained, "", "AccessDenied", PolicyCauseCollectorDenied, RemedySetupChange},
		{"x", CloudCoverageUnknown, "", "", PolicyCauseUnknown, RemedyRetry},
	} {
		cause, remedy := SurfaceCause(c.surface, c.state, c.api, c.code)
		if cause != c.cause || remedy != c.remedy {
			t.Errorf("SurfaceCause(%s, %s, %s, %s) = %s/%s, want %s/%s",
				c.surface, c.state, c.api, c.code, cause, remedy, c.cause, c.remedy)
		}
	}
}
