// Package awsdiscovery is the AWS adapter for cloud discovery: the
// CloudFormation template a customer deploys, and the cross-account assume-role
// plumbing every AWS scan runs on top of.
//
// It is an adapter in the same sense as internal/vault — it knows about AWS and
// nothing about AuthSec. Policy (what to validate, what to persist, what to put
// in the secrets store) belongs in services/cloud_aws_onboarding.go. Keeping
// the split means the scanners in later tickets share one authenticated path
// instead of each building their own.
package awsdiscovery

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
)

// CloudFormationTemplate is the template the customer deploys to create the
// read-only role. Embedded rather than hosted so that the template a customer
// runs is exactly the one this build expects, and an air-gapped or
// self-hosted deployment needs no outbound fetch to onboard an account.
//
//go:embed authsec-aws-discovery-role.yaml
var CloudFormationTemplate string

// TemplateVersion identifies the permission set the template grants. Recorded
// on the connector so that when a later ticket adds a surface, an operator can
// find the accounts still running an older stack instead of debugging a
// mysterious AccessDenied.
//
// Bumped by ticket [2], which adds iam:ListOpenIDConnectProviders. Bumped
// again to add s3:GetBucketPolicy/kms:GetKeyPolicy for resource-policy reads.
// Bumped for IGA Phase 2 (T2.4, D-54) to add bedrock-agentcore:GetGateway --
// the gateway's ARN and execution role, which ListGateways does not return --
// and ec2:DescribeRegions, which GET .../connectors/:id/regions calls to list
// the regions enabled in the account. Both granted explicitly, in one bump,
// rather than assumed covered by SecurityAudit (see the template's header).
//
// Must match BOTH the Metadata.AuthSec.TemplateVersion and the TemplateVersion
// output in the YAML; TestTemplateCallbackResource checks that the version
// appears exactly three times.
//
// Bumped again for Quick Create (2026-09-24): ExternalId lost NoEcho, and the
// optional CallbackTopicArn / Custom::AuthSecRegistration callback was added.
// Role permissions are unchanged by that bump. The AuthSecRegistration
// resource also carries the version, as a property.
//
// Bumped for IGA Phase 3 (T3.03b, 2026-10-07): the ResourcePolicies statement
// lists the enumerate and read actions of every collected policy-bearing form
// (SPEC-iga-phase3-policy.md §3.9), and a MigrationEvidence statement adds the
// read-only ECS / Lambda / Auto Scaling / EC2 reads of §11. Both explicit,
// never assumed covered by SecurityAudit. Stacks on an older version keep
// working: their resource-policy coverage is recorded not_collected
// ("discovery template update needed") and nothing else changes.
//
// Bumped for DNS-based detection of direct model-provider calls
// (2026-11-05, SPEC-agent-runtime-visibility.md §11): Route 53 Resolver query
// logging configurations and associations, Logs Insights over their
// CloudWatch Logs destinations, and ec2:DescribeNetworkInterfaces. Stacks on
// an older version keep working: the dns-query-logs surface is reported
// denied with the call and AWS's code, and the scan goes on.
//
// Bumped again (2026-11-06): logs:StartQuery is granted only on the log
// groups named in the DnsQueryLogGroupArns parameter, never on every log
// group of the account. Role permissions otherwise unchanged.
//
// Bumped again (2026-11-07): AgentActivitySpans grants logs:StartQuery and
// StopQuery on the aws/spans log group only, for the activity timeline's
// AgentCore span reader (2026-11-06 had left it without, once StartQuery
// stopped covering every log group).
//
// Bumped again (2026-11-27, ResourceTagsTemplateVersion): ResourceTags grants
// tag:GetResources, so a scan reads which resources carry the workspace's
// crown-jewel tag (SPEC-authsec-iga-backend.md §6.3). Stacks on an older
// version keep working: the resource_tags surface is reported denied with
// the call and AWS's code, and nothing is classified from tags.
//
// Also 2026-11-27 (SecOps C2, AgentConfigTemplateVersion): BedrockAgents
// grants the action group, knowledge base and data source reads. Stacks on
// an older version keep working: each agent records the denied call in
// agent_config_errors and the surface is unaffected (DECISION C2-2).
//
// Also 2026-11-27 (SecOps C6, ExposureReadsTemplateVersion): ExposureReads
// grants the five Cognito reads (CognitoReadActions) and the public-S3 reads
// (S3PublicReadActions), and NeverReadSecretValues also denies
// cognito-idp:DescribeUserPoolClient (it returns a client secret). Stacks on
// an older version keep working: the exposure scan records Cognito and
// public S3 not_collected ("discovery template update needed") and calls
// nothing.
//
// Bumped again (2026-12-01, SecOps review fix F4, StackStatusTemplateVersion):
// StackStatusRead grants cloudformation:DescribeStacks, so the event stream
// setup reads whether its stack exists. SecurityAudit already grants it, so
// PermissionsVersion does not move: a stack on 2026-11-27 is not outdated,
// and a denied read reads "unknown" with the update as its remedy.
//
// Bumped again (2026-12-17, AWS unified onboarding P1,
// MonitoringReadsTemplateVersion): MonitoringReadiness grants the trail,
// GuardDuty, organization, EventBridge, CloudWatch metric and stack-resource
// reads the event stream's readiness needs. SecurityAudit grants most of
// them, so PermissionsVersion does not move: a refused read is
// insufficient_permissions with "update the discovery stack" as its action.
//
// Bumped again (2026-12-18, AWS unified onboarding): the registration carries
// RequestId and RootStackId (parameters, default empty), and a request-bound
// stack (callback and RequestId set) exposes AuthSec's answer Data as the
// outputs TrailAction, GuardDutyAction, CreateTrail and
// EnableGuardDutyDetector, which the integration stack hands to its
// monitoring child. Role permissions are unchanged, so PermissionsVersion
// does not move.
//
// Bumped again (2026-12-21, AS-335, SSMParameterInventoryTemplateVersion):
// SsmParameterInventory names ssm:DescribeParameters for the SSM parameter
// inventory (ssm_parameters.go), which had relied on SecurityAudit granting
// it. NeverReadSecretValues still denies every GetParameter* call.
// SecurityAudit is expected to grant it (unverified against a live policy),
// so PermissionsVersion does not move: an older stack is not reported
// outdated, and a refusal on one stays the ssm_parameters surface's denied
// coverage state, with the update as its remedy.
const TemplateVersion = "2026-12-21"

// SSMParameterInventoryTemplateVersion is the oldest template version that
// names ssm:DescribeParameters explicitly (SsmParameterInventory).
const SSMParameterInventoryTemplateVersion = "2026-12-21"

// MonitoringReadsTemplateVersion is the oldest template version that names
// the monitoring readiness reads explicitly (MonitoringReadinessActions).
const MonitoringReadsTemplateVersion = "2026-12-17"

// StackStatusTemplateVersion is the oldest template version that names
// cloudformation:DescribeStacks explicitly (StackStatusRead).
const StackStatusTemplateVersion = "2026-12-01"

// PermissionsVersion is the oldest template version that grants every
// permission this build reads with: the last bump that changed the role's
// permissions. A bump that changes only the template's plumbing (2026-09-24,
// the Quick Create callback) leaves it where it is, so existing stacks are not
// reported outdated for permissions they already hold. 2026-10-07 changed the
// role's permissions (ResourcePolicyTemplateVersion), and so did 2026-11-05
// (DNSQueryLogTemplateVersion), 2026-11-07 (ActivitySpansTemplateVersion)
// and 2026-11-27 (ResourceTagsTemplateVersion, AgentConfigTemplateVersion,
// ExposureReadsTemplateVersion; one template version carries every batch 3
// statement), so it moves with them.
const PermissionsVersion = ResourceTagsTemplateVersion

// ResourceTagsTemplateVersion is the oldest template version that grants
// tag:GetResources (crown jewels from AWS tags, C3).
const ResourceTagsTemplateVersion = "2026-11-27"

// AgentConfigTemplateVersion is the oldest template version that grants a
// Bedrock agent's configuration reads: action groups, knowledge bases and
// their data sources (SecOps C2).
const AgentConfigTemplateVersion = "2026-11-27"

// ExposureReadsTemplateVersion is the oldest template version that grants
// the exposure reads (Cognito and public S3, statement ExposureReads).
const ExposureReadsTemplateVersion = "2026-11-27"

// GrantsExposureReads reports whether a connector's recorded template grants
// the exposure reads ("" -- unknown vintage -- is older, as every gate reads it).
func GrantsExposureReads(recorded string) bool {
	return recorded != "" && recorded >= ExposureReadsTemplateVersion
}

// ActivitySpansTemplateVersion is the oldest template version that grants the
// activity timeline's AgentCore span reads (logs:StartQuery on aws/spans).
const ActivitySpansTemplateVersion = "2026-11-07"

// DNSQueryLogTemplateVersion is the oldest template version that grants the
// DNS query-log reads (DNSQueryLogActions). A denied DNS read on a connector
// whose stack reports an older version says so, as a fact beside AWS's code.
const DNSQueryLogTemplateVersion = "2026-11-05"

// DNSScopedQueryTemplateVersion is the first template version that grants
// logs:StartQuery only on the log groups its DnsQueryLogGroupArns parameter
// names. A query refused on a stack of this version or later most likely
// names a log group the customer did not list.
const DNSScopedQueryTemplateVersion = "2026-11-06"

// ResourcePolicyTemplateVersion is the oldest template version that grants
// resource-policy collection (§3.9) and the migration-evidence reads (§11). A
// connector whose recorded template is older -- or not recorded at all -- has
// every collected form recorded not_collected and is offered no isolation
// (migration_evidence_unavailable), with the template update as the remedy.
const ResourcePolicyTemplateVersion = "2026-10-07"

// templateVersionPattern is the shape of a template version: a date.
var templateVersionPattern = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

// NormalizeTemplateVersion is a stack-reported template version as it is
// recorded: trimmed, and "" (unknown, read as older by every gate) unless it
// is a YYYY-MM-DD date -- a version string is compared as a date, so nothing
// else may be stored as one.
func NormalizeTemplateVersion(reported string) string {
	v := strings.TrimSpace(reported)
	if !templateVersionPattern.MatchString(v) {
		return ""
	}
	return v
}

// GrantsResourcePolicyCollection reports whether a connector's recorded
// template version grants §3.9's collection. Versions are dates (YYYY-MM-DD),
// so string order is date order. An empty value is a connector of unknown
// vintage: not proven, so false (DECISION T3.03b-5: a proof that a role's
// first boundary cuts off no resource-policy route must never rest on a grant
// nobody recorded).
func GrantsResourcePolicyCollection(recorded string) bool {
	return recorded != "" && recorded >= ResourcePolicyTemplateVersion
}

// TemplateOutdated reports whether a connector's recorded template version is
// older than the permissions this build needs -- a FACT about the two versions, never
// a diagnosis of a denial (§2.14.13: an SCP or a boundary refuses the same
// call). Versions are dates (YYYY-MM-DD), so string order is date order.
//
// nil when nothing was recorded: a connector onboarded before versions were
// stamped is of unknown vintage, and "not outdated" would claim more than the
// row proves. The recorded value is the one stamped at onboarding; nothing
// refreshes it after the customer updates the stack.
func TemplateOutdated(recorded string) *bool {
	if recorded == "" {
		return nil
	}
	outdated := recorded < PermissionsVersion
	return &outdated
}

// maxRetryAttempts bounds the SDK's built-in backoff. Above the SDK default of
// 3 because IAM and CloudTrail throttle readily on a large account and a scan
// that gives up on the first ThrottlingException reports a partial estate as if
// it were the whole one. Standard mode rather than adaptive: adaptive adds
// client-side rate limiting whose behaviour is hard to reason about when a
// scan is already slow for unrelated reasons.
const maxRetryAttempts = 8

// baseCredentialTimeout bounds resolving AuthSec's OWN AWS identity before an
// assume-role call is attempted.
//
// Base credentials should resolve locally and instantly — environment,
// shared config file, container endpoint, or EC2 metadata on a real host.
// Capping the resolution means a deployment with no usable identity fails
// here, quickly, as ErrNoBaseCredentials (an AuthSec-side 500) instead of
// grinding through unreachable metadata endpoints until the caller's context
// dies and surfacing as a misleading 400. Well under the service's 45s probe
// budget, so the honest failure always arrives before any client timeout.
const baseCredentialTimeout = 10 * time.Second

// roleARNPattern matches an IAM role ARN and captures the partition and the
// account. Paths are allowed: a role created inside an OU-managed path has an
// ARN of the form arn:aws:iam::123456789012:role/some/path/RoleName.
var roleARNPattern = regexp.MustCompile(
	`^arn:(aws|aws-us-gov|aws-cn):iam::(\d{12}):role/(.+)$`)

// regionPattern matches every current AWS region shape, commercial, GovCloud
// and China. Deliberately a shape check and not an allow-list: a hard-coded
// list of regions goes stale every time AWS launches one, and the failure mode
// is refusing to scan a region the customer legitimately uses.
var regionPattern = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-\d{1,2}$`)

// sessionNamePattern is AWS's own constraint on RoleSessionName.
var sessionNamePattern = regexp.MustCompile(`^[\w+=,.@-]{2,64}$`)

// Errors the service layer maps to HTTP status codes. Everything else is a 502:
// the failure was AWS's, not the caller's.
var (
	// ErrNotAssumable means AWS refused the assume-role call. Almost always a
	// customer-side mismatch — wrong ExternalId, or a trust policy naming a
	// different principal — so it is a 400, not a 500.
	ErrNotAssumable = errors.New("the role could not be assumed")
	// ErrCallDenied means AWS refused one call made WITH the assumed role --
	// lambda:ListFunctions, iam:GetPolicyVersion -- to the role. The role was
	// assumed: the connection is fine, and the trust-policy remedy of
	// ErrNotAssumable would send the customer to the wrong place. Why it was
	// refused (the role's grant, an SCP, a permissions boundary, a region
	// opt-out) the response does not say, so neither does the message: it
	// names the call and AWS's code, never a guessed cause (§2.14.13).
	ErrCallDenied = errors.New("AWS refused the call")
	// ErrThrottled means AWS throttled us even after the SDK's own backoff.
	ErrThrottled = errors.New("AWS throttled the request")
	// ErrNoBaseCredentials means AuthSec's OWN AWS identity is missing or
	// unusable. Nothing the customer can fix.
	ErrNoBaseCredentials = errors.New("AuthSec has no usable AWS credentials of its own")
)

// Identity is what sts:GetCallerIdentity reported: proof of who we actually
// became, as opposed to who we asked to become.
type Identity struct {
	// AccountID is the 12-digit account the session landed in. This is the
	// scope_id of the connector — taken from AWS rather than from anything the
	// caller typed.
	AccountID string
	// ARN is the assumed-role ARN
	// (arn:aws:sts::123456789012:assumed-role/Role/Session), not the role ARN.
	ARN string
	// UserID is the RoleId:SessionName pair.
	UserID string
}

// AssumeRequest is everything needed to become a customer's discovery role.
type AssumeRequest struct {
	RoleARN     string
	ExternalID  string
	Region      string
	SessionName string
}

// Verifier proves an AssumeRequest works and reports the identity it produced.
//
// An interface with one method so the onboarding service can be exercised
// without an AWS account: the live implementation is the only one shipped, but
// the seam is what keeps AWS out of every test that touches onboarding.
type Verifier interface {
	Verify(ctx context.Context, req AssumeRequest) (*Identity, error)
}

// ConfigProvider hands back an authenticated AWS config for a request. Kept
// separate from Verifier because proving a connection and authenticating a scan
// are different jobs, and a test double that can do the first has no business
// being forced to fabricate the second.
type ConfigProvider interface {
	Config(ctx context.Context, req AssumeRequest) (aws.Config, error)
}

// LiveVerifier talks to real AWS. It satisfies both Verifier and ConfigProvider.
type LiveVerifier struct{}

// NewLiveVerifier constructs the production verifier.
func NewLiveVerifier() *LiveVerifier { return &LiveVerifier{} }

// Verify assumes the role and calls sts:GetCallerIdentity.
//
// GetCallerIdentity is the right probe for two reasons: it is the only STS call
// that requires no permission at all, so a failure is unambiguously "the assume
// did not work" rather than "the role is missing one read"; and it returns the
// account id, which is how onboarding learns the scope it just connected
// instead of trusting a caller-supplied one.
func (v *LiveVerifier) Verify(ctx context.Context, req AssumeRequest) (*Identity, error) {
	cfg, err := v.Config(ctx, req)
	if err != nil {
		return nil, err
	}
	out, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return nil, classify(err)
	}
	return &Identity{
		AccountID: aws.ToString(out.Account),
		ARN:       aws.ToString(out.Arn),
		UserID:    aws.ToString(out.UserId),
	}, nil
}

// Config returns an AWS config whose credentials are the customer's assumed
// discovery role. This is the entry point every later scan surface uses; the
// credentials refresh themselves as the session expires, so a long scan does
// not have to re-assume by hand.
//
// The BASE credentials — AuthSec's own AWS identity, the principal named in the
// customer's trust policy — come from the ambient environment: an instance
// role, IRSA, or environment variables in development. They are never stored
// per workspace, which is why onboarding needs no AuthSec-side secret at all.
func (v *LiveVerifier) Config(ctx context.Context, req AssumeRequest) (aws.Config, error) {
	if err := ValidateAssumeRequest(req); err != nil {
		return aws.Config{}, err
	}

	base, err := awsconfig.LoadDefaultConfig(ctx,
		awsconfig.WithRegion(req.Region),
		awsconfig.WithRetryMaxAttempts(maxRetryAttempts),
		awsconfig.WithRetryMode(aws.RetryModeStandard),
	)
	if err != nil {
		return aws.Config{}, fmt.Errorf("%w: %v", ErrNoBaseCredentials, err)
	}

	// Prove AuthSec has an AWS identity of its own BEFORE building the
	// assume-role provider. LoadDefaultConfig never touches the network, so
	// without this check a credential-less deployment only discovers it has
	// nothing to sign with deep inside the STS call — after seconds of
	// metadata-endpoint retries whose error classifies as neither assumable
	// nor throttled and lands on the generic 400. The resolved chain is
	// cache-backed, so on a healthy deployment this is one cheap lookup.
	if base.Credentials == nil {
		return aws.Config{}, fmt.Errorf("%w: credential chain resolved to nothing", ErrNoBaseCredentials)
	}
	credCtx, credCancel := context.WithTimeout(ctx, baseCredentialTimeout)
	defer credCancel()
	if _, err := base.Credentials.Retrieve(credCtx); err != nil {
		return aws.Config{}, fmt.Errorf("%w: %v", ErrNoBaseCredentials, err)
	}

	provider := stscreds.NewAssumeRoleProvider(
		sts.NewFromConfig(base), req.RoleARN,
		func(o *stscreds.AssumeRoleOptions) {
			o.ExternalID = aws.String(req.ExternalID)
			o.RoleSessionName = req.SessionName
		},
	)

	cfg := base.Copy()
	// The cache is what makes the credentials reusable: without it every AWS
	// call in a scan would trigger its own AssumeRole, which is both slow and a
	// reliable way to get throttled by STS.
	cfg.Credentials = aws.NewCredentialsCache(provider)
	return cfg, nil
}

// ValidateAssumeRequest checks the shape of a request before any network call.
// AWS would reject a malformed ARN too, but its error is generic and arrives
// after a round trip; this one names the field.
func ValidateAssumeRequest(req AssumeRequest) error {
	if _, _, err := ParseRoleARN(req.RoleARN); err != nil {
		return err
	}
	if err := ValidateExternalID(req.ExternalID); err != nil {
		return err
	}
	if err := ValidateRegion(req.Region); err != nil {
		return err
	}
	if !sessionNamePattern.MatchString(req.SessionName) {
		return fmt.Errorf("session name %q is not valid for AWS (2-64 of [A-Za-z0-9_+=,.@-])", req.SessionName)
	}
	return nil
}

// ParseRoleARN validates an IAM role ARN and returns its partition and account.
//
// The account matters beyond validation: onboarding cross-checks it against the
// account sts:GetCallerIdentity actually reports, so a role ARN that resolves
// somewhere other than where it claims is caught rather than recorded.
func ParseRoleARN(arn string) (partition, accountID string, err error) {
	m := roleARNPattern.FindStringSubmatch(strings.TrimSpace(arn))
	if m == nil {
		return "", "", fmt.Errorf(
			"%q is not an IAM role ARN (expected arn:aws:iam::<account>:role/<name>)", arn)
	}
	return m[1], m[2], nil
}

// ValidateExternalID applies AWS's own constraint on sts:ExternalId, plus a
// floor of 32 characters.
//
// AWS permits 2 characters; that would be trivially guessable, and a guessable
// ExternalId defeats the entire purpose of the mechanism. AuthSec generates
// these, so the floor costs nothing and closes the case where one is
// hand-edited.
func ValidateExternalID(id string) error {
	if len(id) < 32 || len(id) > 1224 {
		return errors.New("external id must be between 32 and 1224 characters")
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case strings.ContainsRune("_+=,.@:/-", r):
		default:
			return fmt.Errorf("external id contains %q, which AWS does not allow", r)
		}
	}
	return nil
}

// ValidateRegion checks a region code's shape.
func ValidateRegion(region string) error {
	if !regionPattern.MatchString(region) {
		return fmt.Errorf("%q is not an AWS region code (for example us-east-1)", region)
	}
	return nil
}

// classify turns an AWS SDK error into one of the sentinels above, keeping the
// original message as context.
//
// The distinction that matters is customer-fixable versus not. AccessDenied on
// an assume-role call means the trust policy or the ExternalId is wrong, which
// the customer must correct in their own account; a throttle means try later;
// anything else is ours to investigate. Collapsing all three into "AWS error"
// sends every case to the same unhelpful place.
//
// The SDK error stays in the chain (classifiedError), so FailedCall can still
// read the operation and the error code AWS returned, which coverage reports
// as api and error_code.
//
// AN AUTHORIZATION REFUSAL OF A CALL MADE AS THE ROLE IS NOT AN ASSUME
// FAILURE. When the SDK names the operation and it is not STS's (and no STS
// operation failed underneath it -- the credential provider assumes lazily),
// AccessDenied means the role was assumed and then refused that one call. It
// used to read "the role could not be assumed: ..." -- and that sentence was
// written into every denied surface's coverage, stating a cause the response
// never gave. It is ErrCallDenied, naming the call. An error with no operation
// in its chain (a bare API error) keeps the old classification: which call
// failed is then unknown.
func classify(err error) error {
	if err == nil {
		return nil
	}
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.ErrorCode() {
		case "AccessDenied", "AccessDeniedException":
			if api, _ := FailedCall(err); api != "" && !assumeFailed(err) {
				return &classifiedError{
					msg:      fmt.Sprintf("%v %s: %s (%s)", ErrCallDenied, api, apiErr.ErrorMessage(), apiErr.ErrorCode()),
					sentinel: ErrCallDenied, cause: err,
				}
			}
			return &classifiedError{
				msg:      fmt.Sprintf("%v: %s (%s)", ErrNotAssumable, apiErr.ErrorMessage(), apiErr.ErrorCode()),
				sentinel: ErrNotAssumable, cause: err,
			}
		case "InvalidClientTokenId", "SignatureDoesNotMatch", "ExpiredToken", "MalformedPolicyDocument":
			return &classifiedError{
				msg:      fmt.Sprintf("%v: %s (%s)", ErrNotAssumable, apiErr.ErrorMessage(), apiErr.ErrorCode()),
				sentinel: ErrNotAssumable, cause: err,
			}
		case "Throttling", "ThrottlingException", "RequestLimitExceeded", "TooManyRequestsException":
			return &classifiedError{
				msg:      fmt.Sprintf("%v: %s", ErrThrottled, apiErr.ErrorMessage()),
				sentinel: ErrThrottled, cause: err,
			}
		}
		return &classifiedError{
			msg:   fmt.Sprintf("aws %s: %s", apiErr.ErrorCode(), apiErr.ErrorMessage()),
			cause: err,
		}
	}
	return err
}
