package awsdiscovery

import (
	"errors"
	"testing"

	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/smithy-go"
)

// B2 (AS-481): "no policy", "no such resource" and a failed read are three
// answers, never one.
func TestResourcePolicyAnswers(t *testing.T) {
	for _, c := range []struct {
		name            string
		doc             string
		err             error
		absent, missing bool
		failed          bool
	}{
		{"no bucket policy", "", &smithy.GenericAPIError{Code: "NoSuchBucketPolicy"}, true, false, false},
		{"no bucket", "", &smithy.GenericAPIError{Code: "NoSuchBucket"}, false, true, false},
		{"no key", "", &kmstypes.NotFoundException{Message: new(string)}, false, true, false},
		{"empty success", "", nil, true, false, false},
		{"refused", "", &smithy.GenericAPIError{Code: "AccessDenied"}, false, false, true},
		{"present", `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:*","Resource":"*"}]}`, nil, false, false, false},
	} {
		p, err := resourcePolicyFrom("s3:GetBucketPolicy", c.doc, c.err)
		if (err != nil) != c.failed || p.Absent != c.absent || p.Missing != c.missing {
			t.Errorf("%s: %+v, err %v", c.name, p, err)
		}
		if c.failed && !errors.As(err, new(smithy.APIError)) {
			t.Errorf("%s: the failure lost AWS's code: %v", c.name, err)
		}
	}
}
