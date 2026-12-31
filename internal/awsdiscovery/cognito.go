package awsdiscovery

import (
	"context"
	"sort"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentity"
	citypes "github.com/aws/aws-sdk-go-v2/service/cognitoidentity/types"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
)

// Cognito collection (SPEC-authsec-iga-backend.md §6.3 "Open doors"; SecOps
// batch 3, track c6): which user pools let anyone sign themselves up, which
// identity pools hand AWS credentials to anonymous (guest) identities, and
// which IAM roles those pools hand out -- the configured path from "anyone
// on the internet" or "anyone who signs up" to an IAM role.
//
// Read through the DISCOVERY role with exactly five actions
// (CognitoReadActions): cognito-idp:ListUserPools, DescribeUserPool;
// cognito-identity:ListIdentityPools, DescribeIdentityPool,
// GetIdentityPoolRoles. No app client is described (DescribeUserPoolClient
// returns a client secret and is hard-denied by the template), and no user
// is listed. This file is an adapter: it returns what AWS said, per region,
// with coverage; storage and exposures are the services layer's.

// CognitoReadActions are the discovery template's Cognito reads (template
// 2026-11-27, statement ExposureReads).
func CognitoReadActions() []string {
	return []string{
		"cognito-idp:ListUserPools",
		"cognito-idp:DescribeUserPool",
		"cognito-identity:ListIdentityPools",
		"cognito-identity:DescribeIdentityPool",
		"cognito-identity:GetIdentityPoolRoles",
	}
}

// CognitoIDPAPI is the slice of the user-pool API this package uses.
type CognitoIDPAPI interface {
	ListUserPools(ctx context.Context, in *cognitoidentityprovider.ListUserPoolsInput, opts ...func(*cognitoidentityprovider.Options)) (*cognitoidentityprovider.ListUserPoolsOutput, error)
	DescribeUserPool(ctx context.Context, in *cognitoidentityprovider.DescribeUserPoolInput, opts ...func(*cognitoidentityprovider.Options)) (*cognitoidentityprovider.DescribeUserPoolOutput, error)
}

// CognitoIdentityAPI is the slice of the identity-pool API this package uses.
type CognitoIdentityAPI interface {
	ListIdentityPools(ctx context.Context, in *cognitoidentity.ListIdentityPoolsInput, opts ...func(*cognitoidentity.Options)) (*cognitoidentity.ListIdentityPoolsOutput, error)
	DescribeIdentityPool(ctx context.Context, in *cognitoidentity.DescribeIdentityPoolInput, opts ...func(*cognitoidentity.Options)) (*cognitoidentity.DescribeIdentityPoolOutput, error)
	GetIdentityPoolRoles(ctx context.Context, in *cognitoidentity.GetIdentityPoolRolesInput, opts ...func(*cognitoidentity.Options)) (*cognitoidentity.GetIdentityPoolRolesOutput, error)
}

// CognitoClients are one region's clients.
type CognitoClients struct {
	IDP      CognitoIDPAPI
	Identity CognitoIdentityAPI
}

// CognitoClientsFunc returns a region's clients (assumed discovery role in
// production; fakes in tests).
type CognitoClientsFunc func(ctx context.Context, region string) (CognitoClients, error)

// NewCognitoClients builds real clients from one region's config.
func NewCognitoClients(cfg aws.Config) CognitoClients {
	return CognitoClients{IDP: cognitoidentityprovider.NewFromConfig(cfg), Identity: cognitoidentity.NewFromConfig(cfg)}
}

// CognitoUserPool is one user pool.
type CognitoUserPool struct {
	ID     string `json:"id"`
	ARN    string `json:"arn"`
	Name   string `json:"name"`
	Region string `json:"region"`
	// SelfSignUp: AdminCreateUserConfig.AllowAdminCreateUserOnly is false.
	SelfSignUp         bool     `json:"self_sign_up"`
	MFA                string   `json:"mfa_configuration"`
	EstimatedUsers     *int     `json:"estimated_users,omitempty"`
	DeletionProtection string   `json:"deletion_protection,omitempty"`
	AutoVerified       []string `json:"auto_verified_attributes,omitempty"`
	UsernameAttributes []string `json:"username_attributes,omitempty"`
	PreSignUpTrigger   bool     `json:"pre_sign_up_trigger"`
	Status             string   `json:"status,omitempty"`
}

// CognitoProvider is one login provider linked to an identity pool.
type CognitoProvider struct {
	// Kind: user_pool | oidc | saml | login | developer.
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	ClientID   string `json:"client_id,omitempty"`
	UserPoolID string `json:"user_pool_id,omitempty"`
	// UserPoolARN is the linked pool's ARN, derived from its provider name.
	UserPoolARN string `json:"user_pool_arn,omitempty"`
}

// CognitoRoleMapping is one provider's role mapping.
type CognitoRoleMapping struct {
	Provider                string   `json:"provider"`
	Type                    string   `json:"type"`
	AmbiguousRoleResolution string   `json:"ambiguous_role_resolution,omitempty"`
	RoleARNs                []string `json:"role_arns"`
}

// CognitoIdentityPool is one identity pool.
type CognitoIdentityPool struct {
	ID                     string               `json:"id"`
	ARN                    string               `json:"arn"`
	Name                   string               `json:"name"`
	Region                 string               `json:"region"`
	AllowUnauthenticated   bool                 `json:"allow_unauthenticated"`
	AllowClassicFlow       bool                 `json:"allow_classic_flow"`
	Providers              []CognitoProvider    `json:"providers"`
	AuthenticatedRoleARN   string               `json:"authenticated_role_arn,omitempty"`
	UnauthenticatedRoleARN string               `json:"unauthenticated_role_arn,omitempty"`
	RoleMappings           []CognitoRoleMapping `json:"role_mappings"`
	// RolesError: GetIdentityPoolRoles failed ("call code"); the role fields
	// are then unknown, never "no role".
	RolesError string `json:"roles_error,omitempty"`
}

// CoverageError is a surface the discovery role could not be used for (the
// other coverage states are resource_policies.go's).
const CoverageError = "error"

// SurfaceCoverage is what one surface read in one region.
type SurfaceCoverage struct {
	Surface string `json:"surface"`
	Region  string `json:"region"`
	State   string `json:"state"`
	// Call and Code name the first failure ("cognito-idp:ListUserPools",
	// "AccessDeniedException").
	Call   string `json:"call,omitempty"`
	Code   string `json:"code,omitempty"`
	Reason string `json:"reason,omitempty"`
	Items  int    `json:"items"`
}

// CognitoInventory is one account's Cognito, every region read.
type CognitoInventory struct {
	UserPools     []CognitoUserPool     `json:"user_pools"`
	IdentityPools []CognitoIdentityPool `json:"identity_pools"`
	Coverage      []SurfaceCoverage     `json:"coverage"`
}

// CognitoOptions bounds a collection.
type CognitoOptions struct {
	// MaxPoolsPerRegion caps each pool kind per region; more is partial.
	MaxPoolsPerRegion int
}

// DefaultCognitoMaxPools is the per-region, per-kind cap (DECISION C6-3: a
// cap keeps one account from holding the scan; an account with more pools
// is reported partial, never complete).
const DefaultCognitoMaxPools = 500

// CognitoUserPoolARN is a user pool's ARN.
func CognitoUserPoolARN(partition, region, account, poolID string) string {
	if partition == "" {
		partition = "aws"
	}
	return "arn:" + partition + ":cognito-idp:" + region + ":" + account + ":userpool/" + poolID
}

// CognitoIdentityPoolARN is an identity pool's ARN.
func CognitoIdentityPoolARN(partition, region, account, poolID string) string {
	if partition == "" {
		partition = "aws"
	}
	return "arn:" + partition + ":cognito-identity:" + region + ":" + account + ":identitypool/" + poolID
}

// ParseCognitoProviderName reads a user-pool provider name
// ("cognito-idp.<region>.amazonaws.com/<pool id>"): the region and the pool
// id, ok=false for any other provider.
func ParseCognitoProviderName(name string) (region, poolID string, ok bool) {
	host, pool, found := strings.Cut(name, "/")
	if !found || pool == "" || !strings.HasPrefix(host, "cognito-idp.") || !strings.HasSuffix(host, ".amazonaws.com") {
		return "", "", false
	}
	region = strings.TrimSuffix(strings.TrimPrefix(host, "cognito-idp."), ".amazonaws.com")
	if region == "" || strings.Contains(region, ".") {
		return "", "", false
	}
	return region, pool, true
}

// CollectCognito reads every user pool and identity pool of the regions.
// Every AWS failure is a coverage fact, never an error.
func CollectCognito(ctx context.Context, partition, account string, regions []string, clients CognitoClientsFunc, opts CognitoOptions) CognitoInventory {
	if opts.MaxPoolsPerRegion <= 0 {
		opts.MaxPoolsPerRegion = DefaultCognitoMaxPools
	}
	inv := CognitoInventory{UserPools: []CognitoUserPool{}, IdentityPools: []CognitoIdentityPool{}, Coverage: []SurfaceCoverage{}}
	rs := append([]string(nil), regions...)
	sort.Strings(rs)
	for _, region := range rs {
		if ctx.Err() != nil {
			inv.Coverage = append(inv.Coverage,
				SurfaceCoverage{Surface: "cognito_user_pools", Region: region, State: CoverageNotCollected, Reason: "scan stopped"},
				SurfaceCoverage{Surface: "cognito_identity_pools", Region: region, State: CoverageNotCollected, Reason: "scan stopped"})
			continue
		}
		c, err := clients(ctx, region)
		if err != nil {
			inv.Coverage = append(inv.Coverage,
				SurfaceCoverage{Surface: "cognito_user_pools", Region: region, State: CoverageError, Reason: "the discovery role could not be used"},
				SurfaceCoverage{Surface: "cognito_identity_pools", Region: region, State: CoverageError, Reason: "the discovery role could not be used"})
			continue
		}
		ups, ucov := collectUserPools(ctx, partition, account, region, c.IDP, opts.MaxPoolsPerRegion)
		ips, icov := collectIdentityPools(ctx, partition, account, region, c.Identity, opts.MaxPoolsPerRegion)
		inv.UserPools = append(inv.UserPools, ups...)
		inv.IdentityPools = append(inv.IdentityPools, ips...)
		inv.Coverage = append(inv.Coverage, ucov, icov)
	}
	return inv
}

func failCoverage(cov *SurfaceCoverage, call string, err error) {
	_, code := FailedCall(err)
	if code == "" {
		code = "error"
	}
	if cov.State == CoverageComplete || cov.State == "" {
		cov.State = CoveragePartial
		if isAccessDeniedCode(code) {
			cov.State = CoverageDenied
		}
		cov.Call, cov.Code = call, code
	}
}

func isAccessDeniedCode(code string) bool {
	switch code {
	case "AccessDenied", "AccessDeniedException", "NotAuthorizedException", "UnauthorizedOperation":
		return true
	}
	return false
}

func collectUserPools(ctx context.Context, partition, account, region string, api CognitoIDPAPI, max int) ([]CognitoUserPool, SurfaceCoverage) {
	cov := SurfaceCoverage{Surface: "cognito_user_pools", Region: region, State: CoverageComplete}
	if api == nil {
		cov.State, cov.Reason = CoverageNotCollected, "no client"
		return nil, cov
	}
	var ids []string
	var token *string
	for {
		out, err := api.ListUserPools(ctx, &cognitoidentityprovider.ListUserPoolsInput{MaxResults: aws.Int32(60), NextToken: token})
		if err != nil {
			failCoverage(&cov, "cognito-idp:ListUserPools", err)
			if cov.State == CoverageDenied {
				return nil, cov
			}
			break
		}
		for _, p := range out.UserPools {
			if id := aws.ToString(p.Id); id != "" {
				ids = append(ids, id)
			}
		}
		token = out.NextToken
		if token == nil || aws.ToString(token) == "" {
			break
		}
		if len(ids) >= max {
			cov.State, cov.Reason = CoveragePartial, "more user pools than the per-region cap"
			break
		}
	}
	if len(ids) > max {
		ids = ids[:max]
		cov.State, cov.Reason = CoveragePartial, "more user pools than the per-region cap"
	}
	var pools []CognitoUserPool
	for _, id := range ids {
		if ctx.Err() != nil {
			cov.State, cov.Reason = CoveragePartial, "scan stopped"
			break
		}
		p, ok := readUserPool(ctx, api, cognitoPlace{partition, account, region}, id, &cov)
		if !ok {
			continue
		}
		pools = append(pools, p)
	}
	cov.Items = len(pools)
	return pools, cov
}

func collectIdentityPools(ctx context.Context, partition, account, region string, api CognitoIdentityAPI, max int) ([]CognitoIdentityPool, SurfaceCoverage) {
	cov := SurfaceCoverage{Surface: "cognito_identity_pools", Region: region, State: CoverageComplete}
	if api == nil {
		cov.State, cov.Reason = CoverageNotCollected, "no client"
		return nil, cov
	}
	var ids []string
	var token *string
	for {
		out, err := api.ListIdentityPools(ctx, &cognitoidentity.ListIdentityPoolsInput{MaxResults: aws.Int32(60), NextToken: token})
		if err != nil {
			failCoverage(&cov, "cognito-identity:ListIdentityPools", err)
			if cov.State == CoverageDenied {
				return nil, cov
			}
			break
		}
		for _, p := range out.IdentityPools {
			if id := aws.ToString(p.IdentityPoolId); id != "" {
				ids = append(ids, id)
			}
		}
		token = out.NextToken
		if token == nil || aws.ToString(token) == "" {
			break
		}
		if len(ids) >= max {
			cov.State, cov.Reason = CoveragePartial, "more identity pools than the per-region cap"
			break
		}
	}
	if len(ids) > max {
		ids = ids[:max]
		cov.State, cov.Reason = CoveragePartial, "more identity pools than the per-region cap"
	}
	var pools []CognitoIdentityPool
	for _, id := range ids {
		if ctx.Err() != nil {
			cov.State, cov.Reason = CoveragePartial, "scan stopped"
			break
		}
		p, ok := readIdentityPool(ctx, api, cognitoPlace{partition, account, region}, id, &cov)
		if !ok {
			continue
		}
		pools = append(pools, p)
	}
	cov.Items = len(pools)
	return pools, cov
}

// cognitoPlace is where a pool is.
type cognitoPlace struct{ partition, account, region string }

// readUserPool reads one user pool; false when AWS didn't return it (cov says why).
func readUserPool(ctx context.Context, api CognitoIDPAPI, at cognitoPlace, id string, cov *SurfaceCoverage) (CognitoUserPool, bool) {
	out, err := api.DescribeUserPool(ctx, &cognitoidentityprovider.DescribeUserPoolInput{UserPoolId: aws.String(id)})
	if err != nil || out == nil || out.UserPool == nil {
		if err != nil {
			failCoverage(cov, "cognito-idp:DescribeUserPool", err)
		}
		return CognitoUserPool{}, false
	}
	up := out.UserPool
	p := CognitoUserPool{ID: id, Name: aws.ToString(up.Name), Region: at.region, ARN: aws.ToString(up.Arn),
		MFA: string(up.MfaConfiguration), DeletionProtection: string(up.DeletionProtection), Status: string(up.Status)}
	if p.ARN == "" {
		p.ARN = CognitoUserPoolARN(at.partition, at.region, at.account, id)
	}
	// AdminCreateUserConfig absent: AWS's default is AllowAdminCreateUserOnly=false (self sign-up on).
	p.SelfSignUp = up.AdminCreateUserConfig == nil || !up.AdminCreateUserConfig.AllowAdminCreateUserOnly
	n := int(up.EstimatedNumberOfUsers)
	p.EstimatedUsers = &n
	for _, a := range up.AutoVerifiedAttributes {
		p.AutoVerified = append(p.AutoVerified, string(a))
	}
	for _, a := range up.UsernameAttributes {
		p.UsernameAttributes = append(p.UsernameAttributes, string(a))
	}
	p.PreSignUpTrigger = up.LambdaConfig != nil && aws.ToString(up.LambdaConfig.PreSignUp) != ""
	return p, true
}

// readIdentityPool reads one identity pool and its roles; false when AWS
// didn't return the pool. Unreadable roles are RolesError, never "no role".
func readIdentityPool(ctx context.Context, api CognitoIdentityAPI, at cognitoPlace, id string, cov *SurfaceCoverage) (CognitoIdentityPool, bool) {
	out, err := api.DescribeIdentityPool(ctx, &cognitoidentity.DescribeIdentityPoolInput{IdentityPoolId: aws.String(id)})
	if err != nil || out == nil {
		if err != nil {
			failCoverage(cov, "cognito-identity:DescribeIdentityPool", err)
		}
		return CognitoIdentityPool{}, false
	}
	p := CognitoIdentityPool{ID: id, Name: aws.ToString(out.IdentityPoolName), Region: at.region,
		ARN: CognitoIdentityPoolARN(at.partition, at.region, at.account, id), AllowUnauthenticated: out.AllowUnauthenticatedIdentities,
		AllowClassicFlow: aws.ToBool(out.AllowClassicFlow), Providers: identityPoolProviders(at.partition, at.account, out),
		RoleMappings: []CognitoRoleMapping{}}
	roles, rerr := api.GetIdentityPoolRoles(ctx, &cognitoidentity.GetIdentityPoolRolesInput{IdentityPoolId: aws.String(id)})
	if rerr != nil {
		_, code := FailedCall(rerr)
		if code == "" {
			code = "error"
		}
		p.RolesError = "cognito-identity:GetIdentityPoolRoles " + code
		failCoverage(cov, "cognito-identity:GetIdentityPoolRoles", rerr)
	} else if roles != nil {
		p.AuthenticatedRoleARN = roles.Roles["authenticated"]
		p.UnauthenticatedRoleARN = roles.Roles["unauthenticated"]
		p.RoleMappings = roleMappings(roles.RoleMappings)
	}
	return p, true
}

func identityPoolProviders(partition, account string, out *cognitoidentity.DescribeIdentityPoolOutput) []CognitoProvider {
	ps := []CognitoProvider{}
	for _, c := range out.CognitoIdentityProviders {
		name := aws.ToString(c.ProviderName)
		p := CognitoProvider{Kind: "user_pool", Name: name, ClientID: aws.ToString(c.ClientId)}
		if r, id, ok := ParseCognitoProviderName(name); ok {
			p.UserPoolID, p.UserPoolARN = id, CognitoUserPoolARN(partition, r, account, id)
		}
		ps = append(ps, p)
	}
	for _, a := range out.OpenIdConnectProviderARNs {
		ps = append(ps, CognitoProvider{Kind: "oidc", Name: a})
	}
	for _, a := range out.SamlProviderARNs {
		ps = append(ps, CognitoProvider{Kind: "saml", Name: a})
	}
	keys := make([]string, 0, len(out.SupportedLoginProviders))
	for k := range out.SupportedLoginProviders {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		// The value is the provider's app id: not a secret, but not needed.
		ps = append(ps, CognitoProvider{Kind: "login", Name: k})
	}
	if d := aws.ToString(out.DeveloperProviderName); d != "" {
		ps = append(ps, CognitoProvider{Kind: "developer", Name: d})
	}
	return ps
}

func roleMappings(m map[string]citypes.RoleMapping) []CognitoRoleMapping {
	out := []CognitoRoleMapping{}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		rm := m[k]
		r := CognitoRoleMapping{Provider: k, Type: string(rm.Type), AmbiguousRoleResolution: string(rm.AmbiguousRoleResolution), RoleARNs: []string{}}
		if rm.RulesConfiguration != nil {
			seen := map[string]bool{}
			for _, rule := range rm.RulesConfiguration.Rules {
				if a := aws.ToString(rule.RoleARN); a != "" && !seen[a] {
					seen[a] = true
					r.RoleARNs = append(r.RoleARNs, a)
				}
			}
		}
		out = append(out, r)
	}
	return out
}
