package awsremediate_test

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentity"
	citypes "github.com/aws/aws-sdk-go-v2/service/cognitoidentity/types"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
	cidptypes "github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider/types"

	"github.com/authsec-ai/authsec/internal/awsremediate"
	"github.com/authsec-ai/authsec/internal/awsremediate/remediatetest"
)

func c6Fake(t *testing.T) *remediatetest.Exposure {
	t.Helper()
	x, err := remediatetest.NewExposure("111122223333")
	if err != nil {
		t.Fatal(err)
	}
	return x
}

func c6Run(t *testing.T, acct awsremediate.Account, st awsremediate.Step) (bool, error) {
	t.Helper()
	e := &awsremediate.Engine{A: acct}
	ctx := context.Background()
	if err := e.Check(ctx, &st); err != nil {
		return false, err
	}
	if _, err := e.Apply(ctx, &st); err != nil {
		return false, err
	}
	ok, _, err := awsremediate.Readback(ctx, acct, &st)
	return ok, err
}

func TestC6CognitoSignUpOffKeepsSettings(t *testing.T) {
	x := c6Fake(t)
	p := x.AddUserPool("us-east-1", "us-east-1_open", false)
	cfg, err := x.DescribeUserPoolConfig(context.Background(), p.ARN)
	if err != nil {
		t.Fatal(err)
	}
	st := awsremediate.AdminOnlySignUpStep(*cfg)
	if st.EventSource != "cognito-idp.amazonaws.com" || st.EventName != "UpdateUserPool" || st.Before["allow_admin_create_user_only"] != false {
		t.Fatalf("step %+v", st)
	}
	ok, err := c6Run(t, x.Session("authsec-remediate-1"), st)
	if err != nil || !ok {
		t.Fatalf("applied=%v err=%v", ok, err)
	}
	if !p.AdminCreateUserOnly || p.Settings["mfa"] != "OPTIONAL" {
		t.Errorf("pool %+v", p)
	}
	if n := x.Count("cognito-idp:UpdateUserPool"); n != 1 {
		t.Errorf("UpdateUserPool calls %d", n)
	}
	// Planned against a state that no longer holds: refused, nothing written.
	ok, err = c6Run(t, x.Session("authsec-remediate-2"), st)
	if awsremediate.CodeOf(err) != awsremediate.CodeTargetChanged {
		t.Errorf("second run: %v %v", ok, err)
	}
	prep := awsremediate.Prepare(st)
	if prep.API != "cognito-idp:UpdateUserPool" || prep.Rollback == nil || !strings.Contains(prep.Rollback.CLI[0], "AllowAdminCreateUserOnly=false") ||
		!strings.Contains(prep.Description, "resets every setting") {
		t.Errorf("prepared %+v", prep)
	}
}

func TestC6ProtectedPoolRefused(t *testing.T) {
	x := c6Fake(t)
	p := x.AddUserPool("us-east-1", "us-east-1_crown", false)
	p.Tags = map[string]string{"authsec:protected": "true"}
	cfg, _ := x.DescribeUserPoolConfig(context.Background(), p.ARN)
	_, err := c6Run(t, x.Session("s"), awsremediate.AdminOnlySignUpStep(*cfg))
	if awsremediate.CodeOf(err) != awsremediate.CodeDenied || p.AdminCreateUserOnly {
		t.Fatalf("a protected pool must be refused: %v", err)
	}
}

func TestC6IdentityPoolFixes(t *testing.T) {
	x := c6Fake(t)
	auth, guest := x.RoleARN("Auth"), x.RoleARN("Guest")
	p := x.AddIdentityPool("eu-west-1", "eu-west-1:1111", true, map[string]string{"authenticated": auth, "unauthenticated": guest})
	cfg, _ := x.DescribeIdentityPoolConfig(context.Background(), p.ARN)
	if ok, err := c6Run(t, x.Session("s1"), awsremediate.DisableUnauthenticatedStep(*cfg)); err != nil || !ok {
		t.Fatalf("disable guests: %v %v", ok, err)
	}
	if p.AllowUnauthenticated || p.Roles["unauthenticated"] != guest {
		t.Errorf("guests off must keep the roles mapped: %+v", p)
	}
	cfg, _ = x.DescribeIdentityPoolConfig(context.Background(), p.ARN)
	st := awsremediate.SetRolesStep(*cfg, map[string]string{"authenticated": auth})
	// F3 (DECISION F3-3): setting a pool's roles is a prepared change; the
	// engine refuses it, and the role holds neither SetIdentityPoolRoles
	// nor iam:PassRole.
	if _, err := c6Run(t, x.Session("s2"), st); awsremediate.CodeOf(err) != awsremediate.CodePreparedOnly {
		t.Fatalf("set roles: %v", err)
	}
	admin := x.RoleARN("Admin")
	w := remediatetest.ExposureWriter{Writer: remediatetest.Writer{A: x.Account, Session: "s3"}, X: x}
	if err := w.SetIdentityPoolRoles(context.Background(), cfg, map[string]string{"unauthenticated": admin}); err == nil {
		t.Fatal("the role handed an admin role to guests")
	}
	if !reflect.DeepEqual(p.Roles, map[string]string{"authenticated": auth, "unauthenticated": guest}) {
		t.Errorf("roles %v", p.Roles)
	}
	prep := awsremediate.Prepare(st)
	if !strings.Contains(prep.CLI[0], "authenticated="+auth) || !strings.Contains(prep.Rollback.CLI[0], "unauthenticated="+guest) {
		t.Errorf("prepared %+v", prep)
	}
}

func TestC6BucketBlockAndRollback(t *testing.T) {
	x := c6Fake(t)
	b := x.AddBucket("public-data", "us-west-2")
	before, _ := x.GetBucketPublicAccessBlock(context.Background(), "public-data", "us-west-2")
	st := awsremediate.BlockPublicAccessStep("arn:aws:s3:::public-data", *before)
	if ok, err := c6Run(t, x.Session("s"), st); err != nil || !ok {
		t.Fatalf("block: %v %v", ok, err)
	}
	if !b.Block.Configured || !b.Block.RestrictPublicBuckets || !b.Block.IgnorePublicAcls {
		t.Errorf("block %+v", b.Block)
	}
	if prep := awsremediate.Prepare(st); !strings.Contains(prep.Rollback.CLI[0], "delete-public-access-block") {
		t.Errorf("a bucket with no previous configuration rolls back by deleting it: %+v", prep.Rollback)
	}
}

func TestC6DeleteUserPreparedOnly(t *testing.T) {
	x := c6Fake(t)
	user, _ := awsremediate.PrincipalOf(x.UserARN("intruder"))
	x.Users["intruder"] = &awsremediate.IAMUserState{Name: "intruder", Exists: true, LoginProfile: true,
		Keys: []awsremediate.AccessKey{{ID: "AKIAEXAMPLE1", Active: true}}, Attached: []string{"arn:aws:iam::aws:policy/AdministratorAccess"},
		Groups: []string{"admins"}}
	st := awsremediate.DeleteUserStep(user, *x.Users["intruder"])
	_, err := c6Run(t, x.Session("s"), st)
	if awsremediate.CodeOf(err) != awsremediate.CodePreparedOnly {
		t.Fatalf("AuthSec must never delete a user: %v", err)
	}
	prep := awsremediate.Prepare(st)
	cli := strings.Join(prep.CLI, "\n")
	for _, want := range []string{"delete-login-profile", "delete-access-key", "detach-user-policy", "remove-user-from-group", "delete-user --user-name 'intruder'"} {
		if !strings.Contains(cli, want) {
			t.Errorf("prepared CLI misses %s:\n%s", want, cli)
		}
	}
	ok, _, err := awsremediate.Readback(context.Background(), x, &st)
	if err != nil || ok {
		t.Errorf("the user still exists: readback must be false (%v %v)", ok, err)
	}
	delete(x.Users, "intruder")
	if ok, _, _ := awsremediate.Readback(context.Background(), x, &st); !ok {
		t.Error("the user is gone: readback must be true")
	}
}

// UpdateUserPool resets every setting it is not given (DECISION C6-5): each
// UpdateUserPoolInput field must be filled from DescribeUserPool's pool.
func TestC6UserPoolUpdateCopiesEverySetting(t *testing.T) {
	src := reflect.TypeOf(cidptypes.UserPoolType{})
	in := reflect.TypeOf(cognitoidentityprovider.UpdateUserPoolInput{})
	for i := 0; i < in.NumField(); i++ {
		f := in.Field(i)
		if !f.IsExported() || f.Name == "UserPoolId" || f.Name == "PoolName" {
			continue
		}
		sf, ok := src.FieldByName(f.Name)
		if !ok || sf.Type != f.Type {
			t.Errorf("UpdateUserPoolInput.%s has no same-typed source in UserPoolType: the write would reset it", f.Name)
		}
	}
	up := &cidptypes.UserPoolType{Id: aws.String("us-east-1_x"), Name: aws.String("x"), MfaConfiguration: cidptypes.UserPoolMfaTypeOn,
		AdminCreateUserConfig: &cidptypes.AdminCreateUserConfigType{AllowAdminCreateUserOnly: false, UnusedAccountValidityDays: 7},
		LambdaConfig:          &cidptypes.LambdaConfigType{PreSignUp: aws.String("arn:aws:lambda:us-east-1:1:function:f")},
		UserPoolTags:          map[string]string{"team": "a"}, AutoVerifiedAttributes: []cidptypes.VerifiedAttributeType{"email"}}
	got, err := awsremediate.UserPoolUpdateInput(up)
	if err != nil {
		t.Fatal(err)
	}
	if aws.ToString(got.UserPoolId) != "us-east-1_x" || aws.ToString(got.PoolName) != "x" || got.MfaConfiguration != cidptypes.UserPoolMfaTypeOn ||
		!got.AdminCreateUserConfig.AllowAdminCreateUserOnly || got.AdminCreateUserConfig.UnusedAccountValidityDays != 7 ||
		aws.ToString(got.LambdaConfig.PreSignUp) == "" || got.UserPoolTags["team"] != "a" || len(got.AutoVerifiedAttributes) != 1 {
		t.Errorf("update input %+v", got)
	}
	if up.AdminCreateUserConfig.AllowAdminCreateUserOnly {
		t.Error("the source description was modified")
	}
}

func TestC6IdentityPoolUpdateCopiesEverySetting(t *testing.T) {
	src := reflect.TypeOf(cognitoidentity.DescribeIdentityPoolOutput{})
	in := reflect.TypeOf(cognitoidentity.UpdateIdentityPoolInput{})
	for i := 0; i < in.NumField(); i++ {
		f := in.Field(i)
		if !f.IsExported() {
			continue
		}
		if sf, ok := src.FieldByName(f.Name); !ok || sf.Type != f.Type {
			t.Errorf("UpdateIdentityPoolInput.%s has no same-typed source", f.Name)
		}
	}
	out := &cognitoidentity.DescribeIdentityPoolOutput{IdentityPoolId: aws.String("eu-west-1:1"), IdentityPoolName: aws.String("p"),
		AllowUnauthenticatedIdentities: true, AllowClassicFlow: aws.Bool(true),
		CognitoIdentityProviders: []citypes.CognitoIdentityProvider{{ProviderName: aws.String("cognito-idp.eu-west-1.amazonaws.com/eu-west-1_a"), ClientId: aws.String("c")}},
		SupportedLoginProviders:  map[string]string{"accounts.google.com": "app"}}
	got, err := awsremediate.IdentityPoolUpdateInput(out, false)
	if err != nil {
		t.Fatal(err)
	}
	if got.AllowUnauthenticatedIdentities || !aws.ToBool(got.AllowClassicFlow) || len(got.CognitoIdentityProviders) != 1 ||
		got.SupportedLoginProviders["accounts.google.com"] != "app" || aws.ToString(got.IdentityPoolName) != "p" {
		t.Errorf("update input %+v", got)
	}
}
