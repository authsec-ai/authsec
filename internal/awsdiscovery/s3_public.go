package awsdiscovery

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/s3control"
	"github.com/aws/smithy-go"
)

// Public S3 (SPEC-authsec-iga-backend.md §6.3; SecOps batch 3, track c6):
// a bucket is an exposure when Block Public Access leaves a door open AND the
// bucket's policy is public or its ACL grants everyone. Read through the
// DISCOVERY role (S3PublicReadActions); no object is ever listed or read.
//
// DECISION C6-4 (what "Block Public Access off" means): the flags that
// matter are the ones that neutralise each door, from the account OR the
// bucket setting (AWS applies the most restrictive of the two):
//   - a public policy is effective unless RestrictPublicBuckets is on;
//   - a public ACL is effective unless IgnorePublicAcls is on.
// BlockPublicPolicy and BlockPublicAcls only stop NEW public grants; an
// existing one stays effective, so they do not close the door.
// A bucket whose Block Public Access or policy status cannot be read is
// recorded with its read errors and never reported public on a guess.
//
// DECISION N3-4 (PR #114 review §2): a refused or failed Block Public Access
// read is UNKNOWN, never "off". Before, a refused account-level read left
// every flag false, so a bucket the account setting protects was reported
// public. Each door is now open, closed or unknown: closed when a setting
// that was READ closes it (either level: AWS applies the most restrictive),
// open only when both levels were read and neither closes it, unknown
// otherwise (a level could not be read, or the policy status / ACL could not
// be read). The verdict is "public" when a door is open, "unknown" when none
// is open and one is unknown (with the reasons: the failed calls), else
// "not_public". Only "public" sets EffectivePublic.

// S3PublicReadActions are the discovery template's public-S3 reads beyond
// s3:ListAllMyBuckets and s3:GetBucketPolicy (granted since 2026-10-07).
func S3PublicReadActions() []string {
	return []string{
		"s3:GetAccountPublicAccessBlock",
		"s3:GetBucketPublicAccessBlock",
		"s3:GetBucketPolicyStatus",
		"s3:GetBucketAcl",
		"s3:GetBucketLocation",
	}
}

// S3PublicAPI is the slice of S3 this file uses (one region's client).
type S3PublicAPI interface {
	ListBuckets(ctx context.Context, in *s3.ListBucketsInput, opts ...func(*s3.Options)) (*s3.ListBucketsOutput, error)
	GetBucketLocation(ctx context.Context, in *s3.GetBucketLocationInput, opts ...func(*s3.Options)) (*s3.GetBucketLocationOutput, error)
	GetPublicAccessBlock(ctx context.Context, in *s3.GetPublicAccessBlockInput, opts ...func(*s3.Options)) (*s3.GetPublicAccessBlockOutput, error)
	GetBucketPolicyStatus(ctx context.Context, in *s3.GetBucketPolicyStatusInput, opts ...func(*s3.Options)) (*s3.GetBucketPolicyStatusOutput, error)
	GetBucketAcl(ctx context.Context, in *s3.GetBucketAclInput, opts ...func(*s3.Options)) (*s3.GetBucketAclOutput, error)
	GetBucketPolicy(ctx context.Context, in *s3.GetBucketPolicyInput, opts ...func(*s3.Options)) (*s3.GetBucketPolicyOutput, error)
}

// S3ControlPublicAPI reads the account's Block Public Access.
type S3ControlPublicAPI interface {
	GetPublicAccessBlock(ctx context.Context, in *s3control.GetPublicAccessBlockInput, opts ...func(*s3control.Options)) (*s3control.GetPublicAccessBlockOutput, error)
}

// S3PublicClients are the clients of one region.
type S3PublicClients struct {
	S3      S3PublicAPI
	Control S3ControlPublicAPI
}

// S3PublicClientsFunc returns a region's clients.
type S3PublicClientsFunc func(ctx context.Context, region string) (S3PublicClients, error)

// NewS3PublicClients builds real clients from one region's config.
func NewS3PublicClients(cfg aws.Config) S3PublicClients {
	return S3PublicClients{S3: s3.NewFromConfig(cfg), Control: s3control.NewFromConfig(cfg)}
}

// PublicAccessBlock is one Block Public Access setting.
type PublicAccessBlock struct {
	// Known: the setting was read (or AWS said there is none).
	Known bool `json:"known"`
	// ReadError is the failed call when the setting could not be read
	// ("s3:GetAccountPublicAccessBlock AccessDenied"; N3-4).
	ReadError string `json:"read_error,omitempty"`
	// Configured: a setting exists (absent = every flag off).
	Configured            bool `json:"configured"`
	BlockPublicAcls       bool `json:"block_public_acls"`
	IgnorePublicAcls      bool `json:"ignore_public_acls"`
	BlockPublicPolicy     bool `json:"block_public_policy"`
	RestrictPublicBuckets bool `json:"restrict_public_buckets"`
}

// AllOn reports whether every flag is on.
func (b PublicAccessBlock) AllOn() bool {
	return b.BlockPublicAcls && b.IgnorePublicAcls && b.BlockPublicPolicy && b.RestrictPublicBuckets
}

// BucketPublicPosture is one bucket's public posture.
type BucketPublicPosture struct {
	Name    string            `json:"name"`
	ARN     string            `json:"arn"`
	Region  string            `json:"region"`
	Account PublicAccessBlock `json:"account_block"`
	Bucket  PublicAccessBlock `json:"bucket_block"`
	// PolicyPublic is S3's own verdict (GetBucketPolicyStatus); nil unknown.
	PolicyPublic   *bool `json:"policy_public"`
	ACLKnown       bool  `json:"acl_known"`
	ACLPublicRead  bool  `json:"acl_public_read"`
	ACLPublicWrite bool  `json:"acl_public_write"`
	// PublicPolicyActions are the Allow actions of statements whose
	// principal is "*" (or {"AWS": "*"}).
	PublicPolicyActions []string `json:"public_policy_actions"`
	// PublicStatements are those statements: which files, not only which actions.
	PublicStatements []PublicStatement `json:"public_statements"`
	EffectivePublic  bool              `json:"effective_public"`
	PublicVia        []string          `json:"public_via"`
	// Access is "write" when the public door allows writing or deleting,
	// "read" otherwise ("" when not public).
	Access     string   `json:"access"`
	ReadErrors []string `json:"read_errors"`
	// Verdict is public, not_public or unknown (DECISION N3-4);
	// UnknownReasons say what could not be read when it is unknown.
	Verdict        string   `json:"verdict"`
	UnknownReasons []string `json:"unknown_reasons"`
}

// Bucket public verdicts (DECISION N3-4).
const (
	BucketPublic    = "public"
	BucketNotPublic = "not_public"
	BucketUnknown   = "unknown"
)

// S3PublicInventory is one account's buckets.
type S3PublicInventory struct {
	Account  PublicAccessBlock     `json:"account_block"`
	Buckets  []BucketPublicPosture `json:"buckets"`
	Coverage SurfaceCoverage       `json:"coverage"`
}

// DefaultS3PublicMaxBuckets caps one scan (DECISION C6-3).
const DefaultS3PublicMaxBuckets = 1000

// CollectS3Public reads the account's and every bucket's posture. home is
// the region the account-level read and ListBuckets run in.
func CollectS3Public(ctx context.Context, partition, account, home string, clients S3PublicClientsFunc, maxBuckets int) S3PublicInventory {
	if maxBuckets <= 0 {
		maxBuckets = DefaultS3PublicMaxBuckets
	}
	if partition == "" {
		partition = "aws"
	}
	inv := S3PublicInventory{Buckets: []BucketPublicPosture{}, Coverage: SurfaceCoverage{Surface: "s3_public", Region: home, State: CoverageComplete}}
	cov := &inv.Coverage
	hc, err := clients(ctx, home)
	if err != nil || hc.S3 == nil {
		cov.State, cov.Reason = CoverageError, "the discovery role could not be used"
		return inv
	}
	inv.Account = readAccountBlock(ctx, account, hc.Control, cov)
	type b struct{ name, region string }
	var buckets []b
	var token *string
	for {
		out, err := hc.S3.ListBuckets(ctx, &s3.ListBucketsInput{ContinuationToken: token, MaxBuckets: aws.Int32(1000)})
		if err != nil {
			failCoverage(cov, "s3:ListAllMyBuckets", err)
			if cov.State == CoverageDenied {
				return inv
			}
			break
		}
		for _, x := range out.Buckets {
			buckets = append(buckets, b{aws.ToString(x.Name), aws.ToString(x.BucketRegion)})
		}
		token = out.ContinuationToken
		if aws.ToString(token) == "" || len(buckets) >= maxBuckets {
			break
		}
	}
	if len(buckets) > maxBuckets || aws.ToString(token) != "" {
		if len(buckets) > maxBuckets {
			buckets = buckets[:maxBuckets]
		}
		cov.State, cov.Reason = CoveragePartial, "more buckets than the per-scan cap"
	}
	sort.Slice(buckets, func(i, j int) bool { return buckets[i].name < buckets[j].name })
	regional := map[string]S3PublicClients{home: hc}
	for _, bk := range buckets {
		if ctx.Err() != nil {
			cov.State, cov.Reason = CoveragePartial, "scan stopped"
			break
		}
		p := BucketPublicPosture{Name: bk.name, ARN: "arn:" + partition + ":s3:::" + bk.name, Region: bk.region, Account: inv.Account,
			PublicPolicyActions: []string{}, PublicStatements: []PublicStatement{}, PublicVia: []string{}, ReadErrors: []string{}}
		readBucketRegion(ctx, hc.S3, &p)
		c := hc
		if p.Region != "" && p.Region != home {
			rc, ok := regional[p.Region]
			if !ok {
				if x, err := clients(ctx, p.Region); err == nil && x.S3 != nil {
					rc = x
				} else {
					rc = hc
				}
				regional[p.Region] = rc
			}
			c = rc
		}
		readBucketPosture(ctx, c.S3, &p)
		EvaluateBucketPublic(&p)
		if len(p.ReadErrors) > 0 && cov.State == CoverageComplete {
			cov.State, cov.Reason = CoveragePartial, "some bucket reads failed"
		}
		inv.Buckets = append(inv.Buckets, p)
	}
	cov.Items = len(inv.Buckets)
	return inv
}

// readBucketRegion asks where the bucket is when its listing didn't say.
func readBucketRegion(ctx context.Context, api S3PublicAPI, p *BucketPublicPosture) {
	if p.Region != "" {
		return
	}
	out, err := api.GetBucketLocation(ctx, &s3.GetBucketLocationInput{Bucket: aws.String(p.Name)})
	if err != nil {
		p.ReadErrors = append(p.ReadErrors, callCode("s3:GetBucketLocation", err))
		return
	}
	p.Region = string(out.LocationConstraint)
	if p.Region == "" {
		p.Region = "us-east-1" // AWS reports us-east-1 as an empty constraint.
	}
}

func callCode(call string, err error) string {
	_, code := FailedCall(err)
	if code == "" {
		var ae smithy.APIError
		if errors.As(err, &ae) {
			code = ae.ErrorCode()
		}
	}
	if code == "" {
		code = "error"
	}
	return call + " " + code
}

func readAccountBlock(ctx context.Context, account string, api S3ControlPublicAPI, cov *SurfaceCoverage) PublicAccessBlock {
	if api == nil {
		// Never read: unknown, not off (N3-4).
		return PublicAccessBlock{ReadError: "s3:GetAccountPublicAccessBlock not called (no client)"}
	}
	out, err := api.GetPublicAccessBlock(ctx, &s3control.GetPublicAccessBlockInput{AccountId: aws.String(account)})
	if err != nil {
		if apiCode(err) == "NoSuchPublicAccessBlockConfiguration" {
			return PublicAccessBlock{Known: true}
		}
		failCoverage(cov, "s3:GetAccountPublicAccessBlock", err)
		if cov.State == CoverageDenied {
			// The account read alone was refused: the bucket reads may still
			// work. Partial, with the call named.
			cov.State = CoveragePartial
		}
		// Unknown, never "off" (N3-4): the failed call is the reason.
		return PublicAccessBlock{ReadError: callCode("s3:GetAccountPublicAccessBlock", err)}
	}
	pb := PublicAccessBlock{Known: true}
	if c := out.PublicAccessBlockConfiguration; c != nil {
		pb.Configured = true
		pb.BlockPublicAcls, pb.IgnorePublicAcls = aws.ToBool(c.BlockPublicAcls), aws.ToBool(c.IgnorePublicAcls)
		pb.BlockPublicPolicy, pb.RestrictPublicBuckets = aws.ToBool(c.BlockPublicPolicy), aws.ToBool(c.RestrictPublicBuckets)
	}
	return pb
}

// BucketBlockFrom converts an S3 configuration (nil: none).
func BucketBlockFrom(c *s3types.PublicAccessBlockConfiguration) PublicAccessBlock {
	pb := PublicAccessBlock{Known: true}
	if c != nil {
		pb.Configured = true
		pb.BlockPublicAcls, pb.IgnorePublicAcls = aws.ToBool(c.BlockPublicAcls), aws.ToBool(c.IgnorePublicAcls)
		pb.BlockPublicPolicy, pb.RestrictPublicBuckets = aws.ToBool(c.BlockPublicPolicy), aws.ToBool(c.RestrictPublicBuckets)
	}
	return pb
}

const (
	aclAllUsers  = "http://acs.amazonaws.com/groups/global/AllUsers"
	aclAuthUsers = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"
)

func readBucketPosture(ctx context.Context, api S3PublicAPI, p *BucketPublicPosture) {
	bucket := aws.String(p.Name)
	if out, err := api.GetPublicAccessBlock(ctx, &s3.GetPublicAccessBlockInput{Bucket: bucket}); err != nil {
		if apiCode(err) == "NoSuchPublicAccessBlockConfiguration" {
			p.Bucket = PublicAccessBlock{Known: true}
		} else {
			code := callCode("s3:GetBucketPublicAccessBlock", err)
			p.Bucket = PublicAccessBlock{ReadError: code}
			p.ReadErrors = append(p.ReadErrors, code)
		}
	} else {
		p.Bucket = BucketBlockFrom(out.PublicAccessBlockConfiguration)
	}
	if out, err := api.GetBucketPolicyStatus(ctx, &s3.GetBucketPolicyStatusInput{Bucket: bucket}); err != nil {
		if apiCode(err) == "NoSuchBucketPolicy" {
			f := false
			p.PolicyPublic = &f
		} else {
			p.ReadErrors = append(p.ReadErrors, callCode("s3:GetBucketPolicyStatus", err))
		}
	} else {
		v := out.PolicyStatus != nil && aws.ToBool(out.PolicyStatus.IsPublic)
		p.PolicyPublic = &v
	}
	if out, err := api.GetBucketAcl(ctx, &s3.GetBucketAclInput{Bucket: bucket}); err != nil {
		p.ReadErrors = append(p.ReadErrors, callCode("s3:GetBucketAcl", err))
	} else {
		p.ACLKnown = true
		for _, g := range out.Grants {
			if g.Grantee == nil {
				continue
			}
			u := aws.ToString(g.Grantee.URI)
			if u != aclAllUsers && u != aclAuthUsers {
				continue
			}
			switch g.Permission {
			case s3types.PermissionRead, s3types.PermissionReadAcp:
				p.ACLPublicRead = true
			case s3types.PermissionWrite, s3types.PermissionWriteAcp:
				p.ACLPublicWrite = true
			case s3types.PermissionFullControl:
				p.ACLPublicRead, p.ACLPublicWrite = true, true
			}
		}
	}
	if p.PolicyPublic != nil && *p.PolicyPublic {
		out, err := api.GetBucketPolicy(ctx, &s3.GetBucketPolicyInput{Bucket: bucket})
		if err != nil {
			p.ReadErrors = append(p.ReadErrors, callCode("s3:GetBucketPolicy", err))
		} else {
			p.PublicPolicyActions = PublicPolicyActions(aws.ToString(out.Policy))
			p.PublicStatements = PublicPolicyStatements(aws.ToString(out.Policy))
		}
	}
}

// PublicStatement is a bucket policy statement that allows everyone something.
// Conditional: it has a condition, whose keys and values are not kept.
type PublicStatement struct {
	Sid          string   `json:"sid"`
	Actions      []string `json:"actions"`
	NotActions   []string `json:"not_actions,omitempty"`
	Resources    []string `json:"resources"`
	NotResources []string `json:"not_resources,omitempty"`
	Conditional  bool     `json:"conditional"`
}

// What is kept of a policy's public statements.
const (
	maxPublicStatements     = 20
	maxPublicStatementItems = 50
	maxPublicStatementText  = 1100 // an S3 object ARN's longest form
)

// PublicPolicyStatements lists the Allow statements of a bucket policy whose
// principal is everyone ("*" or {"AWS": "*"}), in the policy's order.
// Conditions are not evaluated: S3's own policy status says whether the
// policy is public; this only says what its public statements allow.
func PublicPolicyStatements(doc string) []PublicStatement {
	out := []PublicStatement{}
	for _, s := range policyStatements(doc) {
		if !strings.EqualFold(stringOf(s["Effect"]), "allow") || !principalIsEveryone(s["Principal"]) {
			continue
		}
		cond, _ := s["Condition"].(map[string]any)
		out = append(out, PublicStatement{Sid: clip(stringOf(s["Sid"]), maxPublicStatementText), Actions: statementItems(s["Action"]),
			NotActions: statementItems(s["NotAction"]), Resources: statementItems(s["Resource"]), NotResources: statementItems(s["NotResource"]),
			Conditional: len(cond) > 0})
		if len(out) == maxPublicStatements {
			break
		}
	}
	return out
}

func policyStatements(doc string) []map[string]any {
	var m struct {
		Statement json.RawMessage `json:"Statement"`
	}
	if json.Unmarshal([]byte(doc), &m) != nil {
		return nil
	}
	var stmts []map[string]any
	if json.Unmarshal(m.Statement, &stmts) == nil {
		return stmts
	}
	var one map[string]any
	if json.Unmarshal(m.Statement, &one) != nil {
		return nil
	}
	return []map[string]any{one}
}

func statementItems(v any) []string {
	out := []string{}
	for _, x := range stringsOf(v) {
		if len(out) == maxPublicStatementItems {
			break
		}
		out = append(out, clip(x, maxPublicStatementText))
	}
	return out
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

// PublicPolicyActions lists the actions the policy's public statements allow, sorted.
func PublicPolicyActions(doc string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, s := range policyStatements(doc) {
		if !strings.EqualFold(stringOf(s["Effect"]), "allow") || !principalIsEveryone(s["Principal"]) {
			continue
		}
		for _, a := range stringsOf(s["Action"]) {
			if !seen[a] {
				seen[a] = true
				out = append(out, a)
			}
		}
	}
	sort.Strings(out)
	return out
}

func stringOf(v any) string { s, _ := v.(string); return s }

func stringsOf(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []any:
		var out []string
		for _, x := range t {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func principalIsEveryone(v any) bool {
	switch t := v.(type) {
	case string:
		return t == "*"
	case map[string]any:
		for _, s := range stringsOf(t["AWS"]) {
			if s == "*" {
				return true
			}
		}
	}
	return false
}

// publicWriteVerbs mark an action that changes or removes bucket content.
var publicWriteVerbs = []string{"Put", "Delete", "Restore", "Abort", "Create", "Replicate"}

// blockUnread names the Block Public Access levels that could not be read.
func blockUnread(p *BucketPublicPosture) []string {
	var out []string
	for _, b := range []struct {
		level string
		pb    PublicAccessBlock
	}{{"account", p.Account}, {"bucket", p.Bucket}} {
		if b.pb.Known {
			continue
		}
		why := b.pb.ReadError
		if why == "" {
			why = "not read"
		}
		out = append(out, "the "+b.level+" Block Public Access setting could not be read ("+why+")")
	}
	return out
}

// EvaluateBucketPublic sets the effective verdict (DECISIONS C6-4, N3-4).
func EvaluateBucketPublic(p *BucketPublicPosture) {
	p.EffectivePublic, p.PublicVia, p.Access, p.Verdict, p.UnknownReasons = false, []string{}, "", BucketNotPublic, []string{}
	// A flag of a level that was not read is false here; only a READ flag
	// closes a door (the most restrictive of the two levels applies).
	restrict := (p.Account.Known && p.Account.RestrictPublicBuckets) || (p.Bucket.Known && p.Bucket.RestrictPublicBuckets)
	ignoreACL := (p.Account.Known && p.Account.IgnorePublicAcls) || (p.Bucket.Known && p.Bucket.IgnorePublicAcls)
	unread := blockUnread(p)
	unknown := map[string]bool{}
	// The policy door.
	switch {
	case restrict:
	case p.PolicyPublic == nil:
		unknown["the bucket policy status could not be read"] = true
	case *p.PolicyPublic && len(unread) > 0:
		for _, u := range unread {
			unknown[u] = true
		}
	}
	// The ACL door.
	switch {
	case ignoreACL:
	case !p.ACLKnown:
		unknown["the bucket ACL could not be read"] = true
	case (p.ACLPublicRead || p.ACLPublicWrite) && len(unread) > 0:
		for _, u := range unread {
			unknown[u] = true
		}
	}
	defer func() {
		if !p.EffectivePublic && len(unknown) > 0 {
			p.Verdict = BucketUnknown
			for r := range unknown {
				p.UnknownReasons = append(p.UnknownReasons, r)
			}
			sort.Strings(p.UnknownReasons)
		}
	}()
	if len(unread) > 0 {
		// A level was not read: no door is open on a guess (it is closed
		// by a read flag, or unknown above).
		restrict, ignoreACL = true, true
	}
	write := false
	if p.PolicyPublic != nil && *p.PolicyPublic && !restrict {
		p.PublicVia = append(p.PublicVia, "policy")
		for _, a := range p.PublicPolicyActions {
			if a == "*" || a == "s3:*" {
				write = true
				continue
			}
			verb := a
			if i := strings.Index(a, ":"); i >= 0 {
				verb = a[i+1:]
			}
			for _, w := range publicWriteVerbs {
				if strings.HasPrefix(verb, w) {
					write = true
				}
			}
		}
	}
	if p.ACLKnown && (p.ACLPublicRead || p.ACLPublicWrite) && !ignoreACL {
		p.PublicVia = append(p.PublicVia, "acl")
		write = write || p.ACLPublicWrite
	}
	if len(p.PublicVia) > 0 {
		p.EffectivePublic = true
		p.Verdict = BucketPublic
		p.Access = "read"
		if write {
			p.Access = "write"
		}
	}
}
