package services

import (
	"errors"
	"testing"

	"github.com/aws/smithy-go"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/models"
)

// B2 (AS-481): what a read's failure evidences, and nothing more. A refusal
// suggests a grant only when AWS's phrase names the discovery role's own
// identity policy or nothing; AWS's message is never kept.
func TestPolicyReadFailed(t *testing.T) {
	const arn = "arn:aws:s3:::b"
	for _, c := range []struct {
		name                    string
		err                     error
		cause, remedy, code, by string
	}{
		{"implicit deny", &smithy.GenericAPIError{Code: "AccessDenied",
			Message: "User: x is not authorized to perform: s3:GetBucketPolicy because no identity-based policy allows the s3:GetBucketPolicy action"},
			models.PolicyCauseCollectorDenied, models.RemedyGrantPermission, "AccessDenied", "identity_policy"},
		{"no reason", &smithy.GenericAPIError{Code: "AccessDenied", Message: "Access Denied"},
			models.PolicyCauseCollectorDenied, models.RemedyGrantPermission, "AccessDenied", ""},
		{"scp", &smithy.GenericAPIError{Code: "AccessDenied",
			Message: "User: x is not authorized to perform: s3:GetBucketPolicy with an explicit deny in a service control policy"},
			models.PolicyCauseCollectorDenied, models.RemedySetupChange, "AccessDenied", "scp"},
		{"bucket policy", &smithy.GenericAPIError{Code: "AccessDenied",
			Message: "User: x is not authorized to perform: s3:GetBucketPolicy with an explicit deny in a resource-based policy"},
			models.PolicyCauseCollectorDenied, models.RemedySetupChange, "AccessDenied", "resource_policy"},
		{"throttled", &smithy.GenericAPIError{Code: "SlowDown", Message: "slow"},
			models.PolicyCauseIncompleteScan, models.RemedyRetry, "SlowDown", ""},
		{"expired", &smithy.GenericAPIError{Code: "ExpiredToken", Message: "expired"},
			models.PolicyCauseIncompleteScan, models.RemedyRetry, "ExpiredToken", ""},
		{"odd", &smithy.GenericAPIError{Code: "Bizarre", Message: "?"},
			models.PolicyCauseUnknown, models.RemedyRetry, "Bizarre", ""},
		{"no code", errors.New("boom"), models.PolicyCauseUnknown, models.RemedyRetry, "", ""},
		// Our own label is not AWS's answer: no code, no grant.
		{"no AWS answer", awsdiscovery.ErrNotAssumable, models.PolicyCauseUnknown, models.RemedyRetry, "", ""},
	} {
		r := policyReadFailed("s3_bucket", arn, c.err)
		if r.Outcome != models.PolicyReadFailed || r.Cause != c.cause || r.Remedy != c.remedy ||
			r.ErrorCode != c.code || r.DeniedBy != c.by || r.API != "s3:GetBucketPolicy" {
			t.Errorf("%s: %+v, want %s/%s code %q by %q", c.name, r, c.cause, c.remedy, c.code, c.by)
		}
	}
}

// A refused assume-role underneath the policy call names STS's call and is
// the integration's trust to fix, never a grant on the role.
func TestPolicyReadFailedAssume(t *testing.T) {
	err := &smithy.OperationError{ServiceID: "S3", OperationName: "GetBucketPolicy",
		Err: &smithy.OperationError{ServiceID: "STS", OperationName: "AssumeRole",
			Err: &smithy.GenericAPIError{Code: "AccessDenied", Message: "not authorized to perform: sts:AssumeRole"}}}
	r := policyReadFailed("s3_bucket", "arn:aws:s3:::b", err)
	if r.API != "sts:AssumeRole" || r.Cause != models.PolicyCauseCollectorDenied || r.Remedy != models.RemedySetupChange ||
		r.ErrorCode != "AccessDenied" {
		t.Errorf("assume refused: %+v, want sts:AssumeRole, collector_permission_denied, setup_change", r)
	}
}

func TestPolicyReadAnswered(t *testing.T) {
	for _, c := range []struct {
		policy awsdiscovery.ResourcePolicy
		cause  string
	}{
		{awsdiscovery.ResourcePolicy{Document: "{}"}, ""},
		{awsdiscovery.ResourcePolicy{Absent: true}, models.PolicyCauseNoPolicy},
		{awsdiscovery.ResourcePolicy{Missing: true}, models.PolicyCauseMissingResource},
		{awsdiscovery.ResourcePolicy{Document: "x", ParseFailed: true}, models.PolicyCauseUnreadableDocument},
	} {
		r := policyReadAnswered("kms_key", "arn:aws:kms:us-east-1:111122223333:key/k", c.policy)
		if r.Outcome != models.PolicyReadRead || r.Cause != c.cause || r.Remedy != models.RemedyNone || r.API != "kms:GetKeyPolicy" {
			t.Errorf("%+v: %+v, want read, cause %q, remedy none", c.policy, r, c.cause)
		}
	}
}
