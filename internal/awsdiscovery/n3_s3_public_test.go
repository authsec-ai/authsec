package awsdiscovery

import (
	"context"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/s3control"
)

// refusedS3Control refuses the account-level Block Public Access read.
type refusedS3Control struct{}

func (refusedS3Control) GetPublicAccessBlock(context.Context, *s3control.GetPublicAccessBlockInput, ...func(*s3control.Options)) (*s3control.GetPublicAccessBlockOutput, error) {
	return nil, c6Err{"AccessDenied"}
}

// DECISION N3-4 (PR #114 review §2): a refused Block Public Access read is
// unknown, never "off"; a bucket is public only when a door is open on
// settings that were read.
func TestN3RefusedBlockPublicAccessReadIsUnknownNotPublic(t *testing.T) {
	allUsers := &s3types.Grantee{URI: aws.String(aclAllUsers), Type: s3types.TypeGroup}
	f := &fakeS3{
		buckets: []s3types.Bucket{{Name: aws.String("policy-public"), BucketRegion: aws.String("us-east-1")},
			{Name: aws.String("acl-public"), BucketRegion: aws.String("us-east-1")},
			{Name: aws.String("bucket-restricts"), BucketRegion: aws.String("us-east-1")},
			{Name: aws.String("bucket-bpa-refused"), BucketRegion: aws.String("us-east-1")},
			{Name: aws.String("private"), BucketRegion: aws.String("us-east-1")}},
		bpa: map[string]*s3types.PublicAccessBlockConfiguration{
			"bucket-restricts": {RestrictPublicBuckets: aws.Bool(true), IgnorePublicAcls: aws.Bool(true)}},
		status: map[string]bool{"policy-public": true, "bucket-restricts": true, "bucket-bpa-refused": true},
		grants: map[string][]s3types.Grant{"acl-public": {{Grantee: allUsers, Permission: s3types.PermissionRead}}},
		policies: map[string]string{
			"policy-public":      `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"*"}]}`,
			"bucket-restricts":   `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"*"}]}`,
			"bucket-bpa-refused": `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"*"}]}`},
		errs: map[string]error{"bpa:bucket-bpa-refused": c6Err{"AccessDenied"}},
	}
	// The account-level read is refused (the account setting may protect
	// every bucket).
	inv := CollectS3Public(context.Background(), "aws", "111122223333", "us-east-1",
		func(context.Context, string) (S3PublicClients, error) {
			return S3PublicClients{S3: f, Control: refusedS3Control{}}, nil
		}, 0)
	if inv.Account.Known || !strings.Contains(inv.Account.ReadError, "s3:GetAccountPublicAccessBlock AccessDenied") {
		t.Fatalf("a refused account read must be unknown with its reason: %+v", inv.Account)
	}
	got := map[string]BucketPublicPosture{}
	for _, b := range inv.Buckets {
		got[b.Name] = b
	}
	for _, name := range []string{"policy-public", "acl-public"} {
		p := got[name]
		if p.EffectivePublic || p.Verdict != BucketUnknown || len(p.UnknownReasons) == 0 ||
			!strings.Contains(strings.Join(p.UnknownReasons, ";"), "account Block Public Access setting could not be read (s3:GetAccountPublicAccessBlock AccessDenied)") {
			t.Errorf("%s with the account read refused must be unknown, never public: %+v", name, p)
		}
	}
	// The bucket's own settings, read, close both doors: not public
	// whatever the account says.
	if p := got["bucket-restricts"]; p.EffectivePublic || p.Verdict != BucketNotPublic {
		t.Errorf("bucket-restricts: %+v", p)
	}
	// Both levels unread: unknown, with both reasons.
	if p := got["bucket-bpa-refused"]; p.EffectivePublic || p.Verdict != BucketUnknown || p.Bucket.Known ||
		!strings.Contains(strings.Join(p.UnknownReasons, ";"), "bucket Block Public Access setting could not be read") {
		t.Errorf("bucket-bpa-refused: %+v", p)
	}
	// Nothing public to begin with: not public even with the account unread.
	if p := got["private"]; p.EffectivePublic || p.Verdict != BucketNotPublic {
		t.Errorf("private: %+v", p)
	}

	// The same buckets with the account read working and every flag off:
	// the open doors are public.
	inv = CollectS3Public(context.Background(), "aws", "111122223333", "us-east-1",
		func(context.Context, string) (S3PublicClients, error) {
			return S3PublicClients{S3: f, Control: fakeS3Control{}}, nil
		}, 0)
	for _, b := range inv.Buckets {
		if (b.Name == "policy-public" || b.Name == "acl-public") && (!b.EffectivePublic || b.Verdict != BucketPublic) {
			t.Errorf("%s with the account read: %+v", b.Name, b)
		}
	}

	// A stored posture re-evaluated (the exposure scan's path): an account
	// block that was not read never counts as off.
	p := BucketPublicPosture{Name: "b", Account: PublicAccessBlock{ReadError: "s3:GetAccountPublicAccessBlock AccessDenied"},
		Bucket: PublicAccessBlock{Known: true}, PolicyPublic: aws.Bool(true), ACLKnown: true}
	EvaluateBucketPublic(&p)
	if p.EffectivePublic || p.Verdict != BucketUnknown {
		t.Errorf("re-evaluated stored posture: %+v", p)
	}
}
