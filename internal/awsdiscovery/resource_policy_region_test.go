package awsdiscovery

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
)

// policyWire answers the real S3 and KMS clients as AWS does for a bucket and
// a key that live in eu-west-1, and records the hosts asked.
type policyWire struct {
	hosts    []string
	noRegion bool // the redirect names no region
}

const wirePolicy = `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"*","Resource":"*"}]}`

func (w *policyWire) Do(r *http.Request) (*http.Response, error) {
	w.hosts = append(w.hosts, r.URL.Host)
	answer := func(code int, header http.Header, body string) (*http.Response, error) {
		return &http.Response{StatusCode: code, Header: header, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	}
	home := strings.Contains(r.URL.Host, "eu-west-1")
	switch {
	case strings.Contains(r.URL.Host, "kms.") && home:
		return answer(200, http.Header{}, `{"Policy":`+quoteJSON(wirePolicy)+`,"PolicyName":"default"}`)
	case strings.Contains(r.URL.Host, "kms."):
		return answer(400, http.Header{"X-Amzn-Errortype": {"NotFoundException"}}, `{"__type":"NotFoundException","message":"Invalid arn eu-west-1"}`)
	case home:
		return answer(200, http.Header{}, wirePolicy)
	}
	h := http.Header{"Content-Type": {"application/xml"}}
	if !w.noRegion {
		h.Set("x-amz-bucket-region", "eu-west-1")
	}
	return answer(301, h, `<Error><Code>PermanentRedirect</Code><Message>The bucket must be addressed using the specified endpoint.</Message></Error>`)
}

func quoteJSON(s string) string { return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"` }

// AS-442: a statement's bucket or key may live in a region other than the
// client's; its policy is read there, never taken as unreadable or absent.
func TestResourcePolicyIsReadWhereItLives(t *testing.T) {
	reader := func(w *policyWire) *ResourcePolicyReader {
		cfg := aws.Config{Region: "us-east-1", HTTPClient: w, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(
			func(context.Context) (aws.Credentials, error) {
				return aws.Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "example"}, nil
			})}
		return NewResourcePolicyReader(NewS3PolicyClient(cfg), NewKMSPolicyClient(cfg))
	}
	w := &policyWire{}
	if p, err := reader(w).BucketPolicy(context.Background(), "elsewhere"); err != nil || !p.HasDeny || len(w.hosts) != 2 {
		t.Fatalf("bucket: %+v %v, asked %v", p, err, w.hosts)
	}
	w = &policyWire{}
	p, err := reader(w).KeyPolicy(context.Background(), "arn:aws:kms:eu-west-1:111122223333:key/11111111-2222-3333-4444-555555555555")
	if err != nil || !p.HasDeny || len(w.hosts) != 1 {
		t.Fatalf("key: %+v %v, asked %v", p, err, w.hosts)
	}
	// A redirect that names no region stays a failed read, asked once.
	w = &policyWire{noRegion: true}
	if _, err := reader(w).BucketPolicy(context.Background(), "elsewhere"); err == nil || !strings.Contains(err.Error(), "PermanentRedirect") || len(w.hosts) != 1 {
		t.Fatalf("a redirect without a region: %v, asked %v", err, w.hosts)
	}
}
