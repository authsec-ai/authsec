package awsremediate

import (
	"context"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"time"
)

// The fixes that close exposures (SPEC-authsec-iga-backend.md §7.2, §7.1
// Cognito row; SecOps batch 3, track c6): Cognito admin-only sign-up,
// identity pool roles, no guest identities, S3 Block Public Access on one
// bucket, and the deletion of an IAM user an attacker created (prepared
// only). Each op is one write (and its readback), with the same contract as
// the IAM ops in remediate.go: Before is the state the fix was planned
// against (checked again right before the write, and what the rollback
// restores), After the intended end state, and the prepared form names the
// exact call, the CLI and the rollback.
//
// Reads go through the discovery role (ExposureReader), writes through the
// remediation role (ExposureWriter); the remediation template grants only
// UpdateUserPool, UpdateIdentityPool and PutBucketPublicAccessBlock for
// these, and never a read. SetIdentityPoolRoles (and the iam:PassRole it
// needs) was granted by template 2026-11-27 and is not any more (SecOps
// review fix F3): IAM cannot limit PassRole to the pool's own roles, so
// cognito_set_identity_pool_roles is a prepared change (PreparedOnlyReason).

// Exposure-fix ops.
const (
	OpCognitoAdminOnlySignUp = "cognito_admin_only_signup"
	OpCognitoDisableUnauth   = "cognito_disable_unauthenticated"
	OpCognitoSetRoles        = "cognito_set_identity_pool_roles"
	// agent_remediation_step.op admits [a-z_] only (230).
	OpS3BlockPublicAccess = "bucket_block_public_access"
	// OpIAMDeleteUser is never written by AuthSec (DECISION C6-6): it is a
	// prepared change only; Apply refuses it.
	OpIAMDeleteUser = "iam_delete_user"
)

// Event sources of the exposure-fix ops.
const (
	SourceCognitoIDP      = "cognito-idp.amazonaws.com"
	SourceCognitoIdentity = "cognito-identity.amazonaws.com"
	SourceS3              = "s3.amazonaws.com"
)

// CodePreparedOnly refuses a write of a prepared-only op.
const CodePreparedOnly = "prepared_only"

// IsExposureOp reports whether op is an exposure-fix op.
func IsExposureOp(op string) bool {
	switch op {
	case OpCognitoAdminOnlySignUp, OpCognitoDisableUnauth, OpCognitoSetRoles, OpS3BlockPublicAccess, OpIAMDeleteUser:
		return true
	}
	return false
}

func exposureEvent(op string) (string, string) {
	switch op {
	case OpCognitoAdminOnlySignUp:
		return SourceCognitoIDP, "UpdateUserPool"
	case OpCognitoDisableUnauth:
		return SourceCognitoIdentity, "UpdateIdentityPool"
	case OpCognitoSetRoles:
		return SourceCognitoIdentity, "SetIdentityPoolRoles"
	case OpS3BlockPublicAccess:
		return SourceS3, "PutBucketPublicAccessBlock"
	case OpIAMDeleteUser:
		return SourceIAM, "DeleteUser"
	}
	return "", ""
}

// UserPoolConfig is a user pool's settings as DescribeUserPool returned
// them. raw keeps the SDK's full description so the live writer can send
// every setting back (UpdateUserPool resets what it is not given).
type UserPoolConfig struct {
	ARN                 string
	ID                  string
	Region              string
	AdminCreateUserOnly bool
	raw                 any
}

// IdentityPoolConfig is an identity pool's settings and roles.
type IdentityPoolConfig struct {
	ARN                  string
	ID                   string
	Name                 string
	Region               string
	AllowUnauthenticated bool
	// Roles is GetIdentityPoolRoles' Roles map (authenticated,
	// unauthenticated); RoleMappings are kept unchanged by every write.
	Roles    map[string]string
	raw      any
	rawRoles any
}

// BucketBlock is one bucket's Block Public Access.
type BucketBlock struct {
	Bucket                string
	Region                string
	Configured            bool
	BlockPublicAcls       bool
	IgnorePublicAcls      bool
	BlockPublicPolicy     bool
	RestrictPublicBuckets bool
}

// IAMUserState is what must go before a user can be deleted.
type IAMUserState struct {
	Name         string
	Exists       bool
	LoginProfile bool
	Keys         []AccessKey
	Attached     []string
	Inline       []string
	Groups       []string
	MFADevices   []string
}

// ExposureReader is the discovery role's reads of the exposure fixes. A
// missing object is an error IsNotFound recognises, except DescribeIAMUser
// (Exists=false).
type ExposureReader interface {
	DescribeUserPoolConfig(ctx context.Context, poolARN string) (*UserPoolConfig, error)
	DescribeIdentityPoolConfig(ctx context.Context, poolARN string) (*IdentityPoolConfig, error)
	GetBucketPublicAccessBlock(ctx context.Context, bucket, region string) (*BucketBlock, error)
	DescribeIAMUser(ctx context.Context, name string) (*IAMUserState, error)
}

// ExposureWriter is the remediation role's writes of the exposure fixes.
type ExposureWriter interface {
	// UpdateUserPoolAdminOnly sets AllowAdminCreateUserOnly=true and sends
	// every other setting of current back unchanged.
	UpdateUserPoolAdminOnly(ctx context.Context, current *UserPoolConfig) error
	// UpdateIdentityPoolUnauthenticated sets AllowUnauthenticatedIdentities
	// and sends every other setting of current back unchanged.
	UpdateIdentityPoolUnauthenticated(ctx context.Context, current *IdentityPoolConfig, allow bool) error
	// SetIdentityPoolRoles replaces the Roles map, keeping RoleMappings.
	SetIdentityPoolRoles(ctx context.Context, current *IdentityPoolConfig, roles map[string]string) error
	PutBucketPublicAccessBlock(ctx context.Context, b BucketBlock) error
}

// ExposureAccount is an Account that can also run the exposure fixes.
type ExposureAccount interface {
	Account
	ExposureReader
	ExposureWriter
}

type joinedExposure struct {
	joined
	ExposureReader
	ExposureWriter
}

/* ------------------------------ step builders ------------------------------ */

func exposureStep(op, target string, before, after map[string]any) Step {
	src, name := exposureEvent(op)
	return Step{Op: op, Target: target, EventSource: src, EventName: name, Before: before, After: after}
}

// CognitoPoolID is the pool id of a user or identity pool ARN, and its region.
func CognitoPoolID(arn string) (region, id string) {
	p := strings.SplitN(arn, ":", 6)
	if len(p) != 6 {
		return "", ""
	}
	_, id, _ = strings.Cut(p[5], "/")
	return p[3], id
}

// AdminOnlySignUpStep turns a user pool's self sign-up off.
func AdminOnlySignUpStep(c UserPoolConfig) Step {
	b := map[string]any{"pool_arn": c.ARN, "pool_id": c.ID, "region": c.Region, "allow_admin_create_user_only": c.AdminCreateUserOnly}
	a := map[string]any{"pool_arn": c.ARN, "pool_id": c.ID, "region": c.Region, "allow_admin_create_user_only": true}
	return exposureStep(OpCognitoAdminOnlySignUp, c.ARN, b, a)
}

// DisableUnauthenticatedStep stops an identity pool's guest identities
// (its roles stay mapped: a rollback is one flag).
func DisableUnauthenticatedStep(c IdentityPoolConfig) Step {
	b := map[string]any{"pool_arn": c.ARN, "pool_id": c.ID, "region": c.Region, "pool_name": c.Name,
		"allow_unauthenticated": c.AllowUnauthenticated, "roles": rolesAny(c.Roles)}
	a := map[string]any{"pool_arn": c.ARN, "pool_id": c.ID, "region": c.Region, "pool_name": c.Name, "allow_unauthenticated": false}
	return exposureStep(OpCognitoDisableUnauth, c.ARN, b, a)
}

// SetRolesStep replaces an identity pool's roles with roles (a missing key
// removes that role).
func SetRolesStep(c IdentityPoolConfig, roles map[string]string) Step {
	b := map[string]any{"pool_arn": c.ARN, "pool_id": c.ID, "region": c.Region, "roles": rolesAny(c.Roles)}
	a := map[string]any{"pool_arn": c.ARN, "pool_id": c.ID, "region": c.Region, "roles": rolesAny(roles)}
	return exposureStep(OpCognitoSetRoles, c.ARN, b, a)
}

func blockMap(b BucketBlock) map[string]any {
	return map[string]any{"bucket": b.Bucket, "region": b.Region, "configured": b.Configured,
		"block_public_acls": b.BlockPublicAcls, "ignore_public_acls": b.IgnorePublicAcls,
		"block_public_policy": b.BlockPublicPolicy, "restrict_public_buckets": b.RestrictPublicBuckets}
}

// BlockPublicAccessStep turns every Block Public Access flag of a bucket on.
func BlockPublicAccessStep(bucketARN string, before BucketBlock) Step {
	after := BucketBlock{Bucket: before.Bucket, Region: before.Region, Configured: true, BlockPublicAcls: true,
		IgnorePublicAcls: true, BlockPublicPolicy: true, RestrictPublicBuckets: true}
	return exposureStep(OpS3BlockPublicAccess, bucketARN, blockMap(before), blockMap(after))
}

// DeleteUserStep deletes an IAM user and everything that keeps it from
// being deleted. Prepared only.
func DeleteUserStep(user Principal, st IAMUserState) Step {
	keys := make([]any, 0, len(st.Keys))
	for _, k := range st.Keys {
		keys = append(keys, map[string]any{"id": k.ID, "active": k.Active})
	}
	b := principalFields(user, map[string]any{"exists": true, "login_profile": st.LoginProfile, "keys": keys,
		"attached": strAny(st.Attached), "inline": strAny(st.Inline), "groups": strAny(st.Groups), "mfa_devices": strAny(st.MFADevices)})
	return exposureStep(OpIAMDeleteUser, user.ARN, b, principalFields(user, map[string]any{"exists": false}))
}

func strAny(l []string) []any {
	out := make([]any, 0, len(l))
	for _, s := range l {
		out = append(out, s)
	}
	return out
}

func rolesAny(r map[string]string) map[string]any {
	out := map[string]any{}
	for k, v := range r {
		if v != "" {
			out[k] = v
		}
	}
	return out
}

func rolesOf(v any) map[string]string {
	out := map[string]string{}
	if m, ok := v.(map[string]any); ok {
		for k, x := range m {
			if s, ok := x.(string); ok && s != "" {
				out[k] = s
			}
		}
	}
	if m, ok := v.(map[string]string); ok {
		for k, x := range m {
			if x != "" {
				out[k] = x
			}
		}
	}
	return out
}

func sameRoles(a, b map[string]string) bool {
	return reflect.DeepEqual(rolesOf(rolesAny(a)), rolesOf(rolesAny(b)))
}

func boolOf(m map[string]any, k string) bool { b, _ := m[k].(bool); return b }

func blockOf(m map[string]any) BucketBlock {
	return BucketBlock{Bucket: str(m, "bucket"), Region: str(m, "region"), Configured: boolOf(m, "configured"),
		BlockPublicAcls: boolOf(m, "block_public_acls"), IgnorePublicAcls: boolOf(m, "ignore_public_acls"),
		BlockPublicPolicy: boolOf(m, "block_public_policy"), RestrictPublicBuckets: boolOf(m, "restrict_public_buckets")}
}

// sameBlock compares the flags (no configuration reads as every flag off).
func sameBlock(a, b BucketBlock) bool {
	return a.BlockPublicAcls == b.BlockPublicAcls && a.IgnorePublicAcls == b.IgnorePublicAcls &&
		a.BlockPublicPolicy == b.BlockPublicPolicy && a.RestrictPublicBuckets == b.RestrictPublicBuckets
}

/* --------------------------------- engine --------------------------------- */

func exposureReaderOf(r Reader) (ExposureReader, error) {
	x, ok := r.(ExposureReader)
	if !ok {
		return nil, stepErr(CodeFailed, "this account's discovery reads do not cover Cognito, S3 Block Public Access or IAM users")
	}
	return x, nil
}

func (e *Engine) checkExposure(ctx context.Context, st *Step) error {
	if st.Op == OpIAMDeleteUser {
		return stepErr(CodePreparedOnly, "AuthSec never deletes an IAM user: run the prepared change")
	}
	x, err := exposureReaderOf(e.A)
	if err != nil {
		return err
	}
	b := st.Before
	switch st.Op {
	case OpCognitoAdminOnlySignUp:
		c, err := x.DescribeUserPoolConfig(ctx, st.Target)
		if err != nil {
			return writeErr("read user pool", err)
		}
		if c.AdminCreateUserOnly != boolOf(b, "allow_admin_create_user_only") {
			return stepErr(CodeTargetChanged, "the user pool's sign-up setting changed since the fix was planned")
		}
	case OpCognitoDisableUnauth, OpCognitoSetRoles:
		c, err := x.DescribeIdentityPoolConfig(ctx, st.Target)
		if err != nil {
			return writeErr("read identity pool", err)
		}
		if st.Op == OpCognitoDisableUnauth && c.AllowUnauthenticated != boolOf(b, "allow_unauthenticated") {
			return stepErr(CodeTargetChanged, "the identity pool's guest setting changed since the fix was planned")
		}
		if st.Op == OpCognitoSetRoles && !sameRoles(c.Roles, rolesOf(b["roles"])) {
			return stepErr(CodeTargetChanged, "the identity pool's roles changed since the fix was planned")
		}
	case OpS3BlockPublicAccess:
		bb := blockOf(b)
		c, err := x.GetBucketPublicAccessBlock(ctx, bb.Bucket, bb.Region)
		if err != nil {
			return writeErr("read bucket Block Public Access", err)
		}
		if !sameBlock(*c, bb) {
			return stepErr(CodeTargetChanged, "the bucket's Block Public Access changed since the fix was planned")
		}
	default:
		return fmt.Errorf("awsremediate: unknown op %q", st.Op)
	}
	return nil
}

func (e *Engine) applyExposure(ctx context.Context, st *Step) (map[string]any, error) {
	if st.Op == OpIAMDeleteUser {
		return nil, stepErr(CodePreparedOnly, "AuthSec never deletes an IAM user: run the prepared change")
	}
	x, err := exposureReaderOf(e.A)
	if err != nil {
		return nil, err
	}
	w, ok := e.A.(ExposureWriter)
	if !ok {
		return nil, stepErr(CodeFailed, "this account's remediation session cannot write Cognito or S3 Block Public Access")
	}
	switch st.Op {
	case OpCognitoAdminOnlySignUp:
		// Re-read through the discovery role and send every setting back:
		// UpdateUserPool resets whatever it is not given (DECISION C6-5).
		c, err := x.DescribeUserPoolConfig(ctx, st.Target)
		if err != nil {
			return nil, writeErr("read user pool", err)
		}
		return nil, writeErr("UpdateUserPool", w.UpdateUserPoolAdminOnly(ctx, c))
	case OpCognitoDisableUnauth:
		c, err := x.DescribeIdentityPoolConfig(ctx, st.Target)
		if err != nil {
			return nil, writeErr("read identity pool", err)
		}
		return nil, writeErr("UpdateIdentityPool", w.UpdateIdentityPoolUnauthenticated(ctx, c, false))
	case OpCognitoSetRoles:
		c, err := x.DescribeIdentityPoolConfig(ctx, st.Target)
		if err != nil {
			return nil, writeErr("read identity pool", err)
		}
		return nil, writeErr("SetIdentityPoolRoles", w.SetIdentityPoolRoles(ctx, c, rolesOf(st.After["roles"])))
	case OpS3BlockPublicAccess:
		return nil, writeErr("PutBucketPublicAccessBlock", w.PutBucketPublicAccessBlock(ctx, blockOf(st.After)))
	}
	return nil, fmt.Errorf("awsremediate: unknown op %q", st.Op)
}

func readbackExposure(ctx context.Context, r Reader, st *Step) (bool, map[string]any, error) {
	obs := map[string]any{"read_at": time.Now().UTC().Format(time.RFC3339)}
	x, err := exposureReaderOf(r)
	if err != nil {
		return false, obs, err
	}
	a := st.After
	switch st.Op {
	case OpCognitoAdminOnlySignUp:
		c, err := x.DescribeUserPoolConfig(ctx, st.Target)
		if err != nil {
			return false, obs, err
		}
		obs["allow_admin_create_user_only"] = c.AdminCreateUserOnly
		return c.AdminCreateUserOnly, obs, nil
	case OpCognitoDisableUnauth, OpCognitoSetRoles:
		c, err := x.DescribeIdentityPoolConfig(ctx, st.Target)
		if err != nil {
			return false, obs, err
		}
		obs["allow_unauthenticated"], obs["roles"] = c.AllowUnauthenticated, rolesAny(c.Roles)
		if st.Op == OpCognitoDisableUnauth {
			return !c.AllowUnauthenticated, obs, nil
		}
		return sameRoles(c.Roles, rolesOf(a["roles"])), obs, nil
	case OpS3BlockPublicAccess:
		want := blockOf(a)
		c, err := x.GetBucketPublicAccessBlock(ctx, want.Bucket, want.Region)
		if err != nil {
			return false, obs, err
		}
		for k, v := range blockMap(*c) {
			obs[k] = v
		}
		return c.Configured && c.BlockPublicAcls && c.IgnorePublicAcls && c.BlockPublicPolicy && c.RestrictPublicBuckets, obs, nil
	case OpIAMDeleteUser:
		c, err := x.DescribeIAMUser(ctx, str(st.Before, "principal_name"))
		if err != nil {
			return false, obs, err
		}
		obs["exists"] = c.Exists
		return !c.Exists, obs, nil
	}
	return false, obs, fmt.Errorf("awsremediate: unknown op %q", st.Op)
}

/* -------------------------------- prepared --------------------------------- */

// PreparedRollback is how a person undoes a fix.
type PreparedRollback struct {
	Description string   `json:"description"`
	CLI         []string `json:"cli"`
}

func prepareExposure(st Step, out *Prepared) {
	b, a := st.Before, st.After
	region := str(b, "region")
	switch st.Op {
	case OpCognitoAdminOnlySignUp:
		id := str(b, "pool_id")
		out.API = "cognito-idp:UpdateUserPool"
		out.Description = "Turn self sign-up off on user pool " + id + " (only administrators create users). " +
			"UpdateUserPool resets every setting it is not given to its default: pass the pool's current settings " +
			"(aws cognito-idp describe-user-pool) with this one change. AuthSec's own write does that."
		out.Params = map[string]any{"user_pool_id": id, "admin_create_user_config": map[string]any{"AllowAdminCreateUserOnly": true}}
		out.CLI = []string{
			fmt.Sprintf("aws cognito-idp describe-user-pool --region %s --user-pool-id %s", shq(region), shq(id)),
			fmt.Sprintf("aws cognito-idp update-user-pool --region %s --user-pool-id %s --admin-create-user-config AllowAdminCreateUserOnly=true <every other current setting>", shq(region), shq(id)),
		}
		out.Rollback = &PreparedRollback{Description: "Allow self sign-up again (the previous setting, kept in the remediation's before-state).",
			CLI: []string{fmt.Sprintf("aws cognito-idp update-user-pool --region %s --user-pool-id %s --admin-create-user-config AllowAdminCreateUserOnly=false <every other current setting>", shq(region), shq(id))}}
	case OpCognitoDisableUnauth:
		id, name := str(b, "pool_id"), str(b, "pool_name")
		out.API = "cognito-identity:UpdateIdentityPool"
		out.Description = "Stop identity pool " + id + " handing credentials to unauthenticated (guest) identities. Its roles stay mapped. " +
			"UpdateIdentityPool replaces the pool's configuration: pass its current providers too (aws cognito-identity describe-identity-pool)."
		out.Params = map[string]any{"identity_pool_id": id, "allow_unauthenticated_identities": false}
		out.CLI = []string{
			fmt.Sprintf("aws cognito-identity describe-identity-pool --region %s --identity-pool-id %s", shq(region), shq(id)),
			fmt.Sprintf("aws cognito-identity update-identity-pool --region %s --identity-pool-id %s --identity-pool-name %s --no-allow-unauthenticated-identities <every current provider setting>", shq(region), shq(id), shq(name)),
		}
		out.Rollback = &PreparedRollback{Description: "Allow guest identities again.",
			CLI: []string{fmt.Sprintf("aws cognito-identity update-identity-pool --region %s --identity-pool-id %s --identity-pool-name %s --allow-unauthenticated-identities <every current provider setting>", shq(region), shq(id), shq(name))}}
	case OpCognitoSetRoles:
		id := str(b, "pool_id")
		out.API = "cognito-identity:SetIdentityPoolRoles"
		out.Description = "Replace the roles identity pool " + id + " hands out (a role left out is removed). Its role mappings are kept: pass them too."
		out.Params = map[string]any{"identity_pool_id": id, "roles": a["roles"]}
		out.CLI = []string{fmt.Sprintf("aws cognito-identity set-identity-pool-roles --region %s --identity-pool-id %s --roles %s <current --role-mappings>",
			shq(region), shq(id), shq(rolesArg(rolesOf(a["roles"]))))}
		out.Rollback = &PreparedRollback{Description: "Restore the previous roles.",
			CLI: []string{fmt.Sprintf("aws cognito-identity set-identity-pool-roles --region %s --identity-pool-id %s --roles %s <current --role-mappings>",
				shq(region), shq(id), shq(rolesArg(rolesOf(b["roles"]))))}}
	case OpS3BlockPublicAccess:
		bucket := str(b, "bucket")
		out.API = "s3:PutBucketPublicAccessBlock"
		out.Description = "Turn every Block Public Access setting on for bucket " + bucket + ": its public policy and ACL stop applying, and no new public grant can be made."
		out.Params = map[string]any{"bucket": bucket, "public_access_block_configuration": map[string]any{"BlockPublicAcls": true,
			"IgnorePublicAcls": true, "BlockPublicPolicy": true, "RestrictPublicBuckets": true}}
		out.CLI = []string{fmt.Sprintf("aws s3api put-public-access-block --bucket %s --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true", shq(bucket))}
		prev := blockOf(b)
		rb := &PreparedRollback{Description: "Restore the bucket's previous Block Public Access."}
		if prev.Configured {
			rb.CLI = []string{fmt.Sprintf("aws s3api put-public-access-block --bucket %s --public-access-block-configuration BlockPublicAcls=%t,IgnorePublicAcls=%t,BlockPublicPolicy=%t,RestrictPublicBuckets=%t",
				shq(bucket), prev.BlockPublicAcls, prev.IgnorePublicAcls, prev.BlockPublicPolicy, prev.RestrictPublicBuckets)}
		} else {
			rb.CLI = []string{fmt.Sprintf("aws s3api delete-public-access-block --bucket %s", shq(bucket))}
		}
		out.Rollback = rb
	case OpIAMDeleteUser:
		u := str(b, "principal_name")
		out.API = "iam:DeleteUser"
		out.Description = "Delete IAM user " + u + " (created by the attacker): first everything that keeps it from being deleted. AuthSec never runs this."
		out.Params = map[string]any{"user_name": u}
		var cli []string
		if boolOf(b, "login_profile") {
			cli = append(cli, fmt.Sprintf("aws iam delete-login-profile --user-name %s", shq(u)))
		}
		for _, k := range anyList(b["keys"]) {
			if m, ok := k.(map[string]any); ok {
				cli = append(cli, fmt.Sprintf("aws iam delete-access-key --user-name %s --access-key-id %s", shq(u), shq(str(m, "id"))))
			}
		}
		for _, d := range strList(b["mfa_devices"]) {
			cli = append(cli, fmt.Sprintf("aws iam deactivate-mfa-device --user-name %s --serial-number %s", shq(u), shq(d)),
				fmt.Sprintf("aws iam delete-virtual-mfa-device --serial-number %s", shq(d)))
		}
		for _, p := range strList(b["attached"]) {
			cli = append(cli, fmt.Sprintf("aws iam detach-user-policy --user-name %s --policy-arn %s", shq(u), shq(p)))
		}
		for _, p := range strList(b["inline"]) {
			cli = append(cli, fmt.Sprintf("aws iam delete-user-policy --user-name %s --policy-name %s", shq(u), shq(p)))
		}
		for _, g := range strList(b["groups"]) {
			cli = append(cli, fmt.Sprintf("aws iam remove-user-from-group --user-name %s --group-name %s", shq(u), shq(g)))
		}
		cli = append(cli, "# also delete any signing certificate, SSH public key or service-specific credential the user holds (aws iam list-signing-certificates / list-ssh-public-keys / list-service-specific-credentials)",
			fmt.Sprintf("aws iam delete-user --user-name %s", shq(u)))
		out.CLI = cli
		out.Rollback = &PreparedRollback{Description: "A deleted user cannot be restored: recreate it with the same name, groups and policies (kept in the remediation's before-state). Its keys and password cannot be restored."}
	}
}

func rolesArg(r map[string]string) string {
	keys := make([]string, 0, len(r))
	for k := range r {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+r[k])
	}
	return strings.Join(parts, ",")
}

func anyList(v any) []any {
	if l, ok := v.([]any); ok {
		return l
	}
	return nil
}

func strList(v any) []string {
	var out []string
	switch t := v.(type) {
	case []any:
		for _, x := range t {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
	case []string:
		out = t
	}
	return out
}
