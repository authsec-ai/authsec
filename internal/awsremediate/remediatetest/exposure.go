package remediatetest

import (
	"context"

	"github.com/authsec-ai/authsec/internal/awsremediate"
)

// The exposure fixes (SecOps batch 3, track c6) on the fake account: Cognito
// user and identity pools, bucket Block Public Access and IAM users to
// delete. Writes are authorised by the remediation template's real policy,
// as every other write of the fake.

// UserPool is a fake Cognito user pool.
type UserPool struct {
	ARN, Region, ID     string
	AdminCreateUserOnly bool
	// Settings stands for every other setting; a write must keep it.
	Settings map[string]string
	Tags     map[string]string
}

// IdentityPool is a fake identity pool.
type IdentityPool struct {
	ARN, Region, ID, Name string
	AllowUnauthenticated  bool
	Roles                 map[string]string
	// RoleMappings stands for the role mappings a write must keep.
	RoleMappings int
	Tags         map[string]string
}

// Bucket is a fake bucket's Block Public Access.
type Bucket struct {
	Block awsremediate.BucketBlock
	Tags  map[string]string
}

// Exposure is the fake account with the exposure resources.
type Exposure struct {
	*Account
	UserPools     map[string]*UserPool     // by ARN
	IdentityPools map[string]*IdentityPool // by ARN
	Buckets       map[string]*Bucket       // by name
	Users         map[string]*awsremediate.IAMUserState
}

// NewExposure builds the fake.
func NewExposure(account string) (*Exposure, error) {
	a, err := New(account)
	if err != nil {
		return nil, err
	}
	return &Exposure{Account: a, UserPools: map[string]*UserPool{}, IdentityPools: map[string]*IdentityPool{},
		Buckets: map[string]*Bucket{}, Users: map[string]*awsremediate.IAMUserState{}}, nil
}

// AddUserPool adds a user pool (self sign-up on when adminOnly is false).
func (x *Exposure) AddUserPool(region, id string, adminOnly bool) *UserPool {
	p := &UserPool{ARN: "arn:aws:cognito-idp:" + region + ":" + x.AccountID + ":userpool/" + id, Region: region, ID: id,
		AdminCreateUserOnly: adminOnly, Settings: map[string]string{"mfa": "OPTIONAL", "pre_sign_up": "lambda"}}
	x.UserPools[p.ARN] = p
	return p
}

// AddIdentityPool adds an identity pool.
func (x *Exposure) AddIdentityPool(region, id string, guests bool, roles map[string]string) *IdentityPool {
	p := &IdentityPool{ARN: "arn:aws:cognito-identity:" + region + ":" + x.AccountID + ":identitypool/" + id, Region: region, ID: id,
		Name: "pool-" + id, AllowUnauthenticated: guests, Roles: roles, RoleMappings: 1}
	x.IdentityPools[p.ARN] = p
	return p
}

// AddBucket adds a bucket with no Block Public Access.
func (x *Exposure) AddBucket(name, region string) *Bucket {
	b := &Bucket{Block: awsremediate.BucketBlock{Bucket: name, Region: region}}
	x.Buckets[name] = b
	return b
}

// Session is the account as one remediation's ExposureAccount.
func (x *Exposure) Session(session string) awsremediate.Account {
	return awsremediate.Join(x, ExposureWriter{Writer: Writer{A: x.Account, Session: session}, X: x})
}

func notFound(what string) error {
	return apiErr{code: "ResourceNotFoundException", msg: what + " not found"}
}

// DescribeUserPoolConfig implements awsremediate.ExposureReader.
func (x *Exposure) DescribeUserPoolConfig(_ context.Context, arn string) (*awsremediate.UserPoolConfig, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	p := x.UserPools[arn]
	if p == nil {
		return nil, notFound("user pool")
	}
	return &awsremediate.UserPoolConfig{ARN: p.ARN, ID: p.ID, Region: p.Region, AdminCreateUserOnly: p.AdminCreateUserOnly}, nil
}

// DescribeIdentityPoolConfig implements awsremediate.ExposureReader.
func (x *Exposure) DescribeIdentityPoolConfig(_ context.Context, arn string) (*awsremediate.IdentityPoolConfig, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	p := x.IdentityPools[arn]
	if p == nil {
		return nil, notFound("identity pool")
	}
	roles := map[string]string{}
	for k, v := range p.Roles {
		roles[k] = v
	}
	return &awsremediate.IdentityPoolConfig{ARN: p.ARN, ID: p.ID, Name: p.Name, Region: p.Region,
		AllowUnauthenticated: p.AllowUnauthenticated, Roles: roles}, nil
}

// GetBucketPublicAccessBlock implements awsremediate.ExposureReader.
func (x *Exposure) GetBucketPublicAccessBlock(_ context.Context, bucket, _ string) (*awsremediate.BucketBlock, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	b := x.Buckets[bucket]
	if b == nil {
		return nil, apiErr{code: "NoSuchBucket", msg: "bucket not found"}
	}
	cp := b.Block
	return &cp, nil
}

// DescribeIAMUser implements awsremediate.ExposureReader.
func (x *Exposure) DescribeIAMUser(_ context.Context, name string) (*awsremediate.IAMUserState, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	u := x.Users[name]
	if u == nil {
		return &awsremediate.IAMUserState{Name: name}, nil
	}
	cp := *u
	return &cp, nil
}

// ExposureWriter is the fake's remediation session for the exposure fixes.
type ExposureWriter struct {
	Writer
	X *Exposure
}

func (w ExposureWriter) UpdateUserPoolAdminOnly(ctx context.Context, c *awsremediate.UserPoolConfig) error {
	x := w.X
	x.mu.Lock()
	defer x.mu.Unlock()
	p := x.UserPools[c.ARN]
	var tags map[string]string
	if p != nil {
		tags = p.Tags
	}
	if err := x.authorise(w.ctx(ctx), "cognito-idp:UpdateUserPool", c.ARN, tagCtx(tags, nil)); err != nil {
		return err
	}
	if p == nil {
		return notFound("user pool")
	}
	p.AdminCreateUserOnly = true
	return nil
}

func (w ExposureWriter) UpdateIdentityPoolUnauthenticated(ctx context.Context, c *awsremediate.IdentityPoolConfig, allow bool) error {
	x := w.X
	x.mu.Lock()
	defer x.mu.Unlock()
	p := x.IdentityPools[c.ARN]
	var tags map[string]string
	if p != nil {
		tags = p.Tags
	}
	if err := x.authorise(w.ctx(ctx), "cognito-identity:UpdateIdentityPool", c.ARN, tagCtx(tags, nil)); err != nil {
		return err
	}
	if p == nil {
		return notFound("identity pool")
	}
	p.AllowUnauthenticated = allow
	return nil
}

func (w ExposureWriter) SetIdentityPoolRoles(ctx context.Context, c *awsremediate.IdentityPoolConfig, roles map[string]string) error {
	x := w.X
	x.mu.Lock()
	defer x.mu.Unlock()
	p := x.IdentityPools[c.ARN]
	var tags map[string]string
	if p != nil {
		tags = p.Tags
	}
	if err := x.authorise(w.ctx(ctx), "cognito-identity:SetIdentityPoolRoles", c.ARN, tagCtx(tags, nil)); err != nil {
		return err
	}
	// AWS checks iam:PassRole on every role set.
	for _, r := range roles {
		if err := x.authorise(w.ctx(ctx), "iam:PassRole", r, map[string]string{"iam:PassedToService": "cognito-identity.amazonaws.com"}); err != nil {
			return err
		}
	}
	if p == nil {
		return notFound("identity pool")
	}
	p.Roles = map[string]string{}
	for k, v := range roles {
		p.Roles[k] = v
	}
	return nil
}

func (w ExposureWriter) PutBucketPublicAccessBlock(ctx context.Context, b awsremediate.BucketBlock) error {
	x := w.X
	x.mu.Lock()
	defer x.mu.Unlock()
	bk := x.Buckets[b.Bucket]
	var tags map[string]string
	if bk != nil {
		tags = bk.Tags
	}
	if err := x.authorise(w.ctx(ctx), "s3:PutBucketPublicAccessBlock", "arn:aws:s3:::"+b.Bucket, tagCtx(tags, nil)); err != nil {
		return err
	}
	if bk == nil {
		return apiErr{code: "NoSuchBucket", msg: "bucket not found"}
	}
	bk.Block = b
	bk.Block.Configured = true
	return nil
}
