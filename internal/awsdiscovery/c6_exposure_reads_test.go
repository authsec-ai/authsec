package awsdiscovery

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentity"
	citypes "github.com/aws/aws-sdk-go-v2/service/cognitoidentity/types"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
	cidptypes "github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/s3control"
	s3ctypes "github.com/aws/aws-sdk-go-v2/service/s3control/types"
	"github.com/aws/smithy-go"
)

type c6Err struct{ code string }

func (e c6Err) Error() string                 { return e.code }
func (e c6Err) ErrorCode() string             { return e.code }
func (e c6Err) ErrorMessage() string          { return e.code }
func (e c6Err) ErrorFault() smithy.ErrorFault { return smithy.FaultClient }

type fakeIDP struct {
	pools    map[string]*cidptypes.UserPoolType
	listErr  error
	calls    []string
	descErrs map[string]error
}

func (f *fakeIDP) ListUserPools(_ context.Context, in *cognitoidentityprovider.ListUserPoolsInput, _ ...func(*cognitoidentityprovider.Options)) (*cognitoidentityprovider.ListUserPoolsOutput, error) {
	f.calls = append(f.calls, "ListUserPools")
	if f.listErr != nil {
		return nil, f.listErr
	}
	out := &cognitoidentityprovider.ListUserPoolsOutput{}
	for id := range f.pools {
		out.UserPools = append(out.UserPools, cidptypes.UserPoolDescriptionType{Id: aws.String(id)})
	}
	return out, nil
}

func (f *fakeIDP) DescribeUserPool(_ context.Context, in *cognitoidentityprovider.DescribeUserPoolInput, _ ...func(*cognitoidentityprovider.Options)) (*cognitoidentityprovider.DescribeUserPoolOutput, error) {
	f.calls = append(f.calls, "DescribeUserPool")
	if err := f.descErrs[aws.ToString(in.UserPoolId)]; err != nil {
		return nil, err
	}
	return &cognitoidentityprovider.DescribeUserPoolOutput{UserPool: f.pools[aws.ToString(in.UserPoolId)]}, nil
}

type fakeIdentity struct {
	pools    map[string]*cognitoidentity.DescribeIdentityPoolOutput
	roles    map[string]*cognitoidentity.GetIdentityPoolRolesOutput
	rolesErr error
}

func (f *fakeIdentity) ListIdentityPools(_ context.Context, _ *cognitoidentity.ListIdentityPoolsInput, _ ...func(*cognitoidentity.Options)) (*cognitoidentity.ListIdentityPoolsOutput, error) {
	out := &cognitoidentity.ListIdentityPoolsOutput{}
	for id := range f.pools {
		out.IdentityPools = append(out.IdentityPools, citypes.IdentityPoolShortDescription{IdentityPoolId: aws.String(id)})
	}
	return out, nil
}

func (f *fakeIdentity) DescribeIdentityPool(_ context.Context, in *cognitoidentity.DescribeIdentityPoolInput, _ ...func(*cognitoidentity.Options)) (*cognitoidentity.DescribeIdentityPoolOutput, error) {
	return f.pools[aws.ToString(in.IdentityPoolId)], nil
}

func (f *fakeIdentity) GetIdentityPoolRoles(_ context.Context, in *cognitoidentity.GetIdentityPoolRolesInput, _ ...func(*cognitoidentity.Options)) (*cognitoidentity.GetIdentityPoolRolesOutput, error) {
	if f.rolesErr != nil {
		return nil, f.rolesErr
	}
	return f.roles[aws.ToString(in.IdentityPoolId)], nil
}

func TestC6CollectCognito(t *testing.T) {
	idp := &fakeIDP{pools: map[string]*cidptypes.UserPoolType{
		"us-east-1_open": {Id: aws.String("us-east-1_open"), Name: aws.String("open"),
			AdminCreateUserConfig: &cidptypes.AdminCreateUserConfigType{AllowAdminCreateUserOnly: false},
			MfaConfiguration:      cidptypes.UserPoolMfaTypeOff, EstimatedNumberOfUsers: 12},
		"us-east-1_closed": {Id: aws.String("us-east-1_closed"),
			AdminCreateUserConfig: &cidptypes.AdminCreateUserConfigType{AllowAdminCreateUserOnly: true},
			LambdaConfig:          &cidptypes.LambdaConfigType{PreSignUp: aws.String("arn:aws:lambda:us-east-1:111122223333:function:x")}},
	}}
	ident := &fakeIdentity{
		pools: map[string]*cognitoidentity.DescribeIdentityPoolOutput{
			"us-east-1:guest": {IdentityPoolId: aws.String("us-east-1:guest"), IdentityPoolName: aws.String("guest"),
				AllowUnauthenticatedIdentities: true,
				CognitoIdentityProviders: []citypes.CognitoIdentityProvider{{ProviderName: aws.String("cognito-idp.us-east-1.amazonaws.com/us-east-1_open"),
					ClientId: aws.String("client1")}},
				SupportedLoginProviders: map[string]string{"accounts.google.com": "appid"}},
		},
		roles: map[string]*cognitoidentity.GetIdentityPoolRolesOutput{
			"us-east-1:guest": {Roles: map[string]string{"authenticated": "arn:aws:iam::111122223333:role/Auth",
				"unauthenticated": "arn:aws:iam::111122223333:role/Guest"},
				RoleMappings: map[string]citypes.RoleMapping{"cognito-idp.us-east-1.amazonaws.com/us-east-1_open:client1": {
					Type: citypes.RoleMappingTypeRules, RulesConfiguration: &citypes.RulesConfigurationType{Rules: []citypes.MappingRule{
						{RoleARN: aws.String("arn:aws:iam::111122223333:role/Admins")}}}}}},
		},
	}
	inv := CollectCognito(context.Background(), "aws", "111122223333", []string{"us-east-1"},
		func(context.Context, string) (CognitoClients, error) {
			return CognitoClients{IDP: idp, Identity: ident}, nil
		}, CognitoOptions{})
	if len(inv.UserPools) != 2 || len(inv.IdentityPools) != 1 {
		t.Fatalf("inventory %+v", inv)
	}
	by := map[string]CognitoUserPool{}
	for _, p := range inv.UserPools {
		by[p.ID] = p
	}
	if !by["us-east-1_open"].SelfSignUp || by["us-east-1_closed"].SelfSignUp || !by["us-east-1_closed"].PreSignUpTrigger {
		t.Errorf("self sign-up read wrong: %+v", by)
	}
	if by["us-east-1_open"].ARN != "arn:aws:cognito-idp:us-east-1:111122223333:userpool/us-east-1_open" {
		t.Errorf("arn %s", by["us-east-1_open"].ARN)
	}
	ip := inv.IdentityPools[0]
	if !ip.AllowUnauthenticated || ip.UnauthenticatedRoleARN != "arn:aws:iam::111122223333:role/Guest" ||
		ip.AuthenticatedRoleARN != "arn:aws:iam::111122223333:role/Auth" {
		t.Errorf("identity pool %+v", ip)
	}
	if len(ip.Providers) != 2 || ip.Providers[0].UserPoolID != "us-east-1_open" || ip.Providers[0].UserPoolARN != by["us-east-1_open"].ARN {
		t.Errorf("providers %+v", ip.Providers)
	}
	if len(ip.RoleMappings) != 1 || !reflect.DeepEqual(ip.RoleMappings[0].RoleARNs, []string{"arn:aws:iam::111122223333:role/Admins"}) {
		t.Errorf("role mappings %+v", ip.RoleMappings)
	}
	for _, c := range inv.Coverage {
		if c.State != CoverageComplete {
			t.Errorf("coverage %+v", c)
		}
	}
	for _, c := range idp.calls {
		if c != "ListUserPools" && c != "DescribeUserPool" {
			t.Errorf("unexpected call %s", c)
		}
	}
}

func TestC6CollectCognitoDeniedAndRolesError(t *testing.T) {
	idp := &fakeIDP{listErr: c6Err{"AccessDeniedException"}}
	ident := &fakeIdentity{pools: map[string]*cognitoidentity.DescribeIdentityPoolOutput{
		"eu-west-1:p": {IdentityPoolId: aws.String("eu-west-1:p"), AllowUnauthenticatedIdentities: true}},
		rolesErr: c6Err{"AccessDeniedException"}}
	inv := CollectCognito(context.Background(), "aws", "111122223333", []string{"eu-west-1"},
		func(context.Context, string) (CognitoClients, error) {
			return CognitoClients{IDP: idp, Identity: ident}, nil
		}, CognitoOptions{})
	if inv.Coverage[0].State != CoverageDenied || inv.Coverage[0].Call != "cognito-idp:ListUserPools" {
		t.Errorf("user pools coverage %+v", inv.Coverage[0])
	}
	if len(inv.IdentityPools) != 1 || inv.IdentityPools[0].RolesError == "" || inv.IdentityPools[0].UnauthenticatedRoleARN != "" {
		t.Errorf("a roles read failure must be recorded, never read as no role: %+v", inv.IdentityPools)
	}
	if inv.Coverage[1].State == CoverageComplete {
		t.Errorf("identity pool coverage must not be complete: %+v", inv.Coverage[1])
	}
	inv = CollectCognito(context.Background(), "aws", "111122223333", []string{"eu-west-1"},
		func(context.Context, string) (CognitoClients, error) { return CognitoClients{}, errors.New("no role") }, CognitoOptions{})
	if inv.Coverage[0].State != CoverageError {
		t.Errorf("clients failure: %+v", inv.Coverage)
	}
}

func TestC6ParseCognitoProviderName(t *testing.T) {
	if r, id, ok := ParseCognitoProviderName("cognito-idp.eu-west-2.amazonaws.com/eu-west-2_AbC"); !ok || r != "eu-west-2" || id != "eu-west-2_AbC" {
		t.Errorf("got %s %s %v", r, id, ok)
	}
	for _, bad := range []string{"accounts.google.com", "cognito-idp.amazonaws.com/x", "cognito-idp.us-east-1.amazonaws.com/", ""} {
		if _, _, ok := ParseCognitoProviderName(bad); ok {
			t.Errorf("%q parsed", bad)
		}
	}
}

type fakeS3 struct {
	buckets  []s3types.Bucket
	bpa      map[string]*s3types.PublicAccessBlockConfiguration
	status   map[string]bool
	grants   map[string][]s3types.Grant
	policies map[string]string
	errs     map[string]error // "<op>:<bucket>"
	calls    []string
}

func (f *fakeS3) err(op, b string) error { return f.errs[op+":"+b] }

func (f *fakeS3) ListBuckets(context.Context, *s3.ListBucketsInput, ...func(*s3.Options)) (*s3.ListBucketsOutput, error) {
	f.calls = append(f.calls, "ListBuckets")
	return &s3.ListBucketsOutput{Buckets: f.buckets}, nil
}
func (f *fakeS3) GetBucketLocation(_ context.Context, in *s3.GetBucketLocationInput, _ ...func(*s3.Options)) (*s3.GetBucketLocationOutput, error) {
	f.calls = append(f.calls, "GetBucketLocation")
	return &s3.GetBucketLocationOutput{}, nil
}
func (f *fakeS3) GetPublicAccessBlock(_ context.Context, in *s3.GetPublicAccessBlockInput, _ ...func(*s3.Options)) (*s3.GetPublicAccessBlockOutput, error) {
	b := aws.ToString(in.Bucket)
	f.calls = append(f.calls, "GetPublicAccessBlock")
	if e := f.err("bpa", b); e != nil {
		return nil, e
	}
	c, ok := f.bpa[b]
	if !ok {
		return nil, c6Err{"NoSuchPublicAccessBlockConfiguration"}
	}
	return &s3.GetPublicAccessBlockOutput{PublicAccessBlockConfiguration: c}, nil
}
func (f *fakeS3) GetBucketPolicyStatus(_ context.Context, in *s3.GetBucketPolicyStatusInput, _ ...func(*s3.Options)) (*s3.GetBucketPolicyStatusOutput, error) {
	b := aws.ToString(in.Bucket)
	f.calls = append(f.calls, "GetBucketPolicyStatus")
	if e := f.err("status", b); e != nil {
		return nil, e
	}
	v, ok := f.status[b]
	if !ok {
		return nil, c6Err{"NoSuchBucketPolicy"}
	}
	return &s3.GetBucketPolicyStatusOutput{PolicyStatus: &s3types.PolicyStatus{IsPublic: aws.Bool(v)}}, nil
}
func (f *fakeS3) GetBucketAcl(_ context.Context, in *s3.GetBucketAclInput, _ ...func(*s3.Options)) (*s3.GetBucketAclOutput, error) {
	f.calls = append(f.calls, "GetBucketAcl")
	return &s3.GetBucketAclOutput{Grants: f.grants[aws.ToString(in.Bucket)]}, nil
}
func (f *fakeS3) GetBucketPolicy(_ context.Context, in *s3.GetBucketPolicyInput, _ ...func(*s3.Options)) (*s3.GetBucketPolicyOutput, error) {
	f.calls = append(f.calls, "GetBucketPolicy")
	return &s3.GetBucketPolicyOutput{Policy: aws.String(f.policies[aws.ToString(in.Bucket)])}, nil
}

type fakeS3Control struct {
	cfg *s3ctypes.PublicAccessBlockConfiguration
}

func (f fakeS3Control) GetPublicAccessBlock(context.Context, *s3control.GetPublicAccessBlockInput, ...func(*s3control.Options)) (*s3control.GetPublicAccessBlockOutput, error) {
	if f.cfg == nil {
		return nil, c6Err{"NoSuchPublicAccessBlockConfiguration"}
	}
	return &s3control.GetPublicAccessBlockOutput{PublicAccessBlockConfiguration: f.cfg}, nil
}

func TestC6CollectS3Public(t *testing.T) {
	allUsers := &s3types.Grantee{URI: aws.String(aclAllUsers), Type: s3types.TypeGroup}
	f := &fakeS3{
		buckets: []s3types.Bucket{{Name: aws.String("public-policy"), BucketRegion: aws.String("us-east-1")},
			{Name: aws.String("public-acl"), BucketRegion: aws.String("us-east-1")},
			{Name: aws.String("restricted"), BucketRegion: aws.String("us-east-1")},
			{Name: aws.String("private"), BucketRegion: aws.String("us-east-1")},
			{Name: aws.String("unknown"), BucketRegion: aws.String("us-east-1")}},
		bpa: map[string]*s3types.PublicAccessBlockConfiguration{
			"restricted": {RestrictPublicBuckets: aws.Bool(true), BlockPublicPolicy: aws.Bool(true)}},
		status: map[string]bool{"public-policy": true, "restricted": true},
		grants: map[string][]s3types.Grant{"public-acl": {{Grantee: allUsers, Permission: s3types.PermissionRead}}},
		policies: map[string]string{"public-policy": `{"Statement":[{"Effect":"Allow","Principal":"*","Action":["s3:GetObject","s3:PutObject"],"Resource":"*"},
			{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::1:root"},"Action":"s3:DeleteObject","Resource":"*"}]}`},
		errs: map[string]error{"status:unknown": c6Err{"AccessDenied"}},
	}
	inv := CollectS3Public(context.Background(), "aws", "111122223333", "us-east-1",
		func(context.Context, string) (S3PublicClients, error) {
			return S3PublicClients{S3: f, Control: fakeS3Control{}}, nil
		}, 0)
	got := map[string]BucketPublicPosture{}
	for _, b := range inv.Buckets {
		got[b.Name] = b
	}
	if p := got["public-policy"]; !p.EffectivePublic || p.Access != "write" || !reflect.DeepEqual(p.PublicVia, []string{"policy"}) ||
		!reflect.DeepEqual(p.PublicPolicyActions, []string{"s3:GetObject", "s3:PutObject"}) {
		t.Errorf("public-policy %+v", p)
	}
	if p := got["public-acl"]; !p.EffectivePublic || p.Access != "read" || !reflect.DeepEqual(p.PublicVia, []string{"acl"}) {
		t.Errorf("public-acl %+v", p)
	}
	if got["restricted"].EffectivePublic || got["private"].EffectivePublic {
		t.Errorf("restricted/private reported public")
	}
	if p := got["unknown"]; p.EffectivePublic || p.PolicyPublic != nil || len(p.ReadErrors) != 1 ||
		!strings.HasPrefix(p.ReadErrors[0], "s3:GetBucketPolicyStatus") {
		t.Errorf("unreadable policy status must stay unknown: %+v", p)
	}
	if inv.Coverage.State != CoveragePartial {
		t.Errorf("coverage %+v", inv.Coverage)
	}
	for _, c := range f.calls {
		if strings.Contains(c, "Object") {
			t.Errorf("an object call was made: %s", c)
		}
	}
	// The account's IgnorePublicAcls closes the ACL door for every bucket.
	inv = CollectS3Public(context.Background(), "aws", "111122223333", "us-east-1",
		func(context.Context, string) (S3PublicClients, error) {
			return S3PublicClients{S3: f, Control: fakeS3Control{cfg: &s3ctypes.PublicAccessBlockConfiguration{IgnorePublicAcls: aws.Bool(true)}}}, nil
		}, 0)
	for _, b := range inv.Buckets {
		if b.Name == "public-acl" && b.EffectivePublic {
			t.Error("account IgnorePublicAcls must close the ACL door")
		}
	}
}

// The template grants exactly the five Cognito reads and the public-S3 reads,
// and hard-denies DescribeUserPoolClient (it returns a client secret).
func TestC6TemplateGrantsExposureReads(t *testing.T) {
	tpl := strings.ReplaceAll(CloudFormationTemplate, "\r\n", "\n")
	for _, a := range append(CognitoReadActions(), S3PublicReadActions()...) {
		if !regexp.MustCompile(`(?m)^\s+- ` + regexp.QuoteMeta(a) + `\s*$`).MatchString(tpl) {
			t.Errorf("template does not grant %s", a)
		}
	}
	n := strings.Count(tpl, "cognito-idp:") + strings.Count(tpl, "cognito-identity:")
	if n != 6 { // five reads + the DescribeUserPoolClient deny
		t.Errorf("template names %d Cognito actions, want 6", n)
	}
	deny := regexp.MustCompile(`(?s)Sid: NeverReadSecretValues.*?Resource`).FindString(tpl)
	if !strings.Contains(deny, "cognito-idp:DescribeUserPoolClient") {
		t.Error("DescribeUserPoolClient must be hard-denied")
	}
	if strings.Contains(tpl, "logs:FilterLogEvents") || strings.Contains(tpl, "logs:GetLogEvents") {
		t.Error("the discovery role must not read log content")
	}
	if !GrantsExposureReads(TemplateVersion) || GrantsExposureReads("2026-11-07") || GrantsExposureReads("") {
		t.Error("GrantsExposureReads")
	}
}

// AS-512: which files a public statement opens, never a condition's values.
func TestPublicPolicyStatements(t *testing.T) {
	got := PublicPolicyStatements(`{"Statement":[
		{"Sid":"PartnerRead","Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/licenses/*"},
		{"Sid":"Team","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"s3:*","Resource":"*"},
		{"Effect":"Deny","Principal":"*","Action":"s3:DeleteObject","Resource":"*"},
		{"Effect":"Allow","Principal":{"AWS":"*"},"Action":["s3:ListBucket"],"Resource":["arn:aws:s3:::b"],"Condition":{"IpAddress":{"aws:SourceIp":"203.0.113.9/32"}}}]}`)
	if len(got) != 2 || got[0].Sid != "PartnerRead" || got[0].Conditional || len(got[0].Resources) != 1 || got[0].Resources[0] != "arn:aws:s3:::b/licenses/*" ||
		got[1].Sid != "" || !got[1].Conditional || got[1].Actions[0] != "s3:ListBucket" {
		t.Fatalf("%+v", got)
	}
	if out, _ := json.Marshal(got); strings.Contains(string(out), "203.0.113.9") {
		t.Fatalf("a condition's value was kept: %s", out)
	}
	if one := PublicPolicyStatements(`{"Statement":{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"*"}}`); len(one) != 1 {
		t.Fatalf("a single statement: %+v", one)
	}
	if none := PublicPolicyStatements(`not json`); none == nil || len(none) != 0 {
		t.Fatalf("an unreadable document: %+v", none)
	}
}
