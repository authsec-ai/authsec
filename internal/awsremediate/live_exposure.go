package awsremediate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentity"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
	cidptypes "github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

// The live exposure-fix reads (discovery role) and writes (remediation
// role). Regional services get a client in the target's region. Writes
// never retry; reads may.

func (l liveReader) idp(region string) *cognitoidentityprovider.Client {
	return cognitoidentityprovider.NewFromConfig(l.cfg, func(o *cognitoidentityprovider.Options) {
		if region != "" {
			o.Region = region
		}
	})
}

func (l liveReader) identity(region string) *cognitoidentity.Client {
	return cognitoidentity.NewFromConfig(l.cfg, func(o *cognitoidentity.Options) {
		if region != "" {
			o.Region = region
		}
	})
}

func (l liveReader) DescribeUserPoolConfig(ctx context.Context, arn string) (*UserPoolConfig, error) {
	region, id := CognitoPoolID(arn)
	out, err := l.idp(region).DescribeUserPool(ctx, &cognitoidentityprovider.DescribeUserPoolInput{UserPoolId: aws.String(id)})
	if err != nil {
		return nil, err
	}
	if out.UserPool == nil {
		return nil, errors.New("DescribeUserPool returned no pool")
	}
	up := out.UserPool
	return &UserPoolConfig{ARN: arn, ID: id, Region: region,
		AdminCreateUserOnly: up.AdminCreateUserConfig != nil && up.AdminCreateUserConfig.AllowAdminCreateUserOnly, raw: up}, nil
}

func (l liveReader) DescribeIdentityPoolConfig(ctx context.Context, arn string) (*IdentityPoolConfig, error) {
	region, id := CognitoPoolID(arn)
	c := l.identity(region)
	out, err := c.DescribeIdentityPool(ctx, &cognitoidentity.DescribeIdentityPoolInput{IdentityPoolId: aws.String(id)})
	if err != nil {
		return nil, err
	}
	roles, err := c.GetIdentityPoolRoles(ctx, &cognitoidentity.GetIdentityPoolRolesInput{IdentityPoolId: aws.String(id)})
	if err != nil {
		return nil, err
	}
	cfg := &IdentityPoolConfig{ARN: arn, ID: id, Region: region, Name: aws.ToString(out.IdentityPoolName),
		AllowUnauthenticated: out.AllowUnauthenticatedIdentities, Roles: map[string]string{}, raw: out, rawRoles: roles}
	for k, v := range roles.Roles {
		cfg.Roles[k] = v
	}
	return cfg, nil
}

func (l liveReader) GetBucketPublicAccessBlock(ctx context.Context, bucket, region string) (*BucketBlock, error) {
	c := s3.NewFromConfig(l.cfg, func(o *s3.Options) {
		if region != "" {
			o.Region = region
		}
	})
	out, err := c.GetPublicAccessBlock(ctx, &s3.GetPublicAccessBlockInput{Bucket: aws.String(bucket)})
	b := &BucketBlock{Bucket: bucket, Region: region}
	if err != nil {
		var ae smithy.APIError
		if errors.As(err, &ae) && ae.ErrorCode() == "NoSuchPublicAccessBlockConfiguration" {
			return b, nil
		}
		return nil, err
	}
	if cf := out.PublicAccessBlockConfiguration; cf != nil {
		b.Configured = true
		b.BlockPublicAcls, b.IgnorePublicAcls = aws.ToBool(cf.BlockPublicAcls), aws.ToBool(cf.IgnorePublicAcls)
		b.BlockPublicPolicy, b.RestrictPublicBuckets = aws.ToBool(cf.BlockPublicPolicy), aws.ToBool(cf.RestrictPublicBuckets)
	}
	return b, nil
}

func (l liveReader) DescribeIAMUser(ctx context.Context, name string) (*IAMUserState, error) {
	st := &IAMUserState{Name: name}
	if _, err := l.iam.GetUser(ctx, &iam.GetUserInput{UserName: aws.String(name)}); err != nil {
		if IsNotFound(err) {
			return st, nil
		}
		return nil, err
	}
	st.Exists = true
	if _, err := l.iam.GetLoginProfile(ctx, &iam.GetLoginProfileInput{UserName: aws.String(name)}); err == nil {
		st.LoginProfile = true
	} else if !IsNotFound(err) {
		return nil, err
	}
	keys, err := l.ListAccessKeys(ctx, name)
	if err != nil {
		return nil, err
	}
	st.Keys = keys
	if st.Attached, err = l.ListAttachedPolicies(ctx, Principal{Kind: PrincipalUser, Name: name}); err != nil {
		return nil, err
	}
	ip := iam.NewListUserPoliciesPaginator(l.iam, &iam.ListUserPoliciesInput{UserName: aws.String(name)})
	for ip.HasMorePages() {
		page, err := ip.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		st.Inline = append(st.Inline, page.PolicyNames...)
	}
	gp := iam.NewListGroupsForUserPaginator(l.iam, &iam.ListGroupsForUserInput{UserName: aws.String(name)})
	for gp.HasMorePages() {
		page, err := gp.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, g := range page.Groups {
			st.Groups = append(st.Groups, aws.ToString(g.GroupName))
		}
	}
	mp := iam.NewListMFADevicesPaginator(l.iam, &iam.ListMFADevicesInput{UserName: aws.String(name)})
	for mp.HasMorePages() {
		page, err := mp.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, d := range page.MFADevices {
			st.MFADevices = append(st.MFADevices, aws.ToString(d.SerialNumber))
		}
	}
	return st, nil
}

/* --------------------------------- writes ---------------------------------- */

// UserPoolUpdateInput is the UpdateUserPool request that changes only
// AllowAdminCreateUserOnly: every field DescribeUserPool returned that
// UpdateUserPool accepts is copied by name (DECISION C6-5: UpdateUserPool
// resets every setting it is not given to its default, so a partial request
// would silently change MFA, triggers, email or SMS settings). The copy is
// by JSON field name so a setting AWS adds later is copied too;
// TestC6UserPoolUpdateCopiesEverySetting checks every input field has its
// source.
func UserPoolUpdateInput(up *cidptypes.UserPoolType) (*cognitoidentityprovider.UpdateUserPoolInput, error) {
	if up == nil {
		return nil, errors.New("no user pool description")
	}
	raw, err := json.Marshal(up)
	if err != nil {
		return nil, err
	}
	in := &cognitoidentityprovider.UpdateUserPoolInput{}
	if err := json.Unmarshal(raw, in); err != nil {
		return nil, fmt.Errorf("copy the user pool's settings: %w", err)
	}
	in.UserPoolId = up.Id
	in.PoolName = up.Name
	cfg := cidptypes.AdminCreateUserConfigType{}
	if up.AdminCreateUserConfig != nil {
		cfg = *up.AdminCreateUserConfig
	}
	cfg.AllowAdminCreateUserOnly = true
	in.AdminCreateUserConfig = &cfg
	return in, nil
}

// IdentityPoolUpdateInput is the UpdateIdentityPool request that changes
// only AllowUnauthenticatedIdentities (every other setting copied).
func IdentityPoolUpdateInput(out *cognitoidentity.DescribeIdentityPoolOutput, allow bool) (*cognitoidentity.UpdateIdentityPoolInput, error) {
	if out == nil {
		return nil, errors.New("no identity pool description")
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	in := &cognitoidentity.UpdateIdentityPoolInput{}
	if err := json.Unmarshal(raw, in); err != nil {
		return nil, fmt.Errorf("copy the identity pool's settings: %w", err)
	}
	in.IdentityPoolId, in.IdentityPoolName = out.IdentityPoolId, out.IdentityPoolName
	in.AllowUnauthenticatedIdentities = allow
	return in, nil
}

func (w liveWriter) UpdateUserPoolAdminOnly(ctx context.Context, c *UserPoolConfig) error {
	up, _ := c.raw.(*cidptypes.UserPoolType)
	in, err := UserPoolUpdateInput(up)
	if err != nil {
		return err
	}
	_, err = cognitoidentityprovider.NewFromConfig(w.cfg, func(o *cognitoidentityprovider.Options) {
		o.Region, o.Retryer = c.Region, aws.NopRetryer{}
	}).UpdateUserPool(ctx, in)
	return err
}

func (w liveWriter) identity(region string) *cognitoidentity.Client {
	return cognitoidentity.NewFromConfig(w.cfg, func(o *cognitoidentity.Options) { o.Region, o.Retryer = region, aws.NopRetryer{} })
}

func (w liveWriter) UpdateIdentityPoolUnauthenticated(ctx context.Context, c *IdentityPoolConfig, allow bool) error {
	out, _ := c.raw.(*cognitoidentity.DescribeIdentityPoolOutput)
	in, err := IdentityPoolUpdateInput(out, allow)
	if err != nil {
		return err
	}
	_, err = w.identity(c.Region).UpdateIdentityPool(ctx, in)
	return err
}

func (w liveWriter) SetIdentityPoolRoles(ctx context.Context, c *IdentityPoolConfig, roles map[string]string) error {
	in := &cognitoidentity.SetIdentityPoolRolesInput{IdentityPoolId: aws.String(c.ID), Roles: map[string]string{}}
	for k, v := range roles {
		if v != "" {
			in.Roles[k] = v
		}
	}
	// Role mappings are sent back unchanged: SetIdentityPoolRoles replaces
	// them too.
	if cur, ok := c.rawRoles.(*cognitoidentity.GetIdentityPoolRolesOutput); ok && cur != nil {
		in.RoleMappings = cur.RoleMappings
	}
	_, err := w.identity(c.Region).SetIdentityPoolRoles(ctx, in)
	return err
}

func (w liveWriter) PutBucketPublicAccessBlock(ctx context.Context, b BucketBlock) error {
	_, err := s3.NewFromConfig(w.cfg, func(o *s3.Options) {
		if b.Region != "" {
			o.Region = b.Region
		}
		o.Retryer = aws.NopRetryer{}
	}).PutPublicAccessBlock(ctx, &s3.PutPublicAccessBlockInput{Bucket: aws.String(b.Bucket),
		PublicAccessBlockConfiguration: &s3types.PublicAccessBlockConfiguration{BlockPublicAcls: aws.Bool(b.BlockPublicAcls),
			IgnorePublicAcls: aws.Bool(b.IgnorePublicAcls), BlockPublicPolicy: aws.Bool(b.BlockPublicPolicy),
			RestrictPublicBuckets: aws.Bool(b.RestrictPublicBuckets)}})
	return err
}
