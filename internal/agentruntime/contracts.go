// Package agentruntime holds the contracts shared by agent runtime visibility
// on AWS (SPEC-agent-runtime-visibility.md, revision 2): the normalised
// CloudTrail event every reader produces, the labels the console shows, the
// model-call evidence stored in cloud_usage, and the interfaces that let the
// poller, the event-stream ingest, inference, detections and containment be
// built separately.
//
// It imports nothing from the rest of the tree, so any package may import it.
package agentruntime

import (
	"context"
	"time"

	"github.com/google/uuid"
)

// Labels (spec §1). The console uses exactly these words.
const (
	// LabelAIWorkload: seen calling a model. Evidence only, never an agent.
	LabelAIWorkload = "ai_workload"
	// LabelSuggestedAgent: an AI workload that, in the same window, also acted
	// on other resources under its own identity. A suggestion; never sets the
	// graph's classification.
	LabelSuggestedAgent = "suggested_agent"
	// LabelAgent: provider-native (projector) or classified by a person.
	LabelAgent = "agent"
	// LabelPossibleAIWorkload: no model-call evidence, but its configuration
	// names a model provider (env var names, layers, readable model-key
	// secrets). The weakest label: agent > suggested_agent > ai_workload >
	// possible_ai_workload > "". Never suggested as an agent from names.
	// Also the label of an identity whose model calls are outside the time
	// window, or look like a person's (console sign-in, a human role used
	// from outside AWS only): the label's reasons say which.
	LabelPossibleAIWorkload = "possible_ai_workload"
	// LabelNotAIWorkload: an analyst said the identity is not an AI workload
	// (agent_label_override). Shown by the AI-workloads list so the decision
	// can be seen and undone; to every other reader the identity has no AI
	// label ("").
	LabelNotAIWorkload = "not_ai_workload"
)

// Event is one CloudTrail record, normalised. Produced by the LookupEvents
// poller (from CloudTrailEvent JSON) and by the EventBridge ingest (from the
// event's detail), both through ParseCloudTrailRecord.
//
// It never carries request or response bodies beyond the sanitised
// RequestFacts below: no prompts, no secret values, no policy documents.
type Event struct {
	EventID     string    // CloudTrail eventID; the idempotency key
	EventTime   time.Time // eventTime
	EventSource string    // e.g. "bedrock.amazonaws.com"
	EventName   string    // e.g. "Converse"
	// EventType is "AwsApiCall" for a real API call. A streaming call's
	// completion record is "AwsServiceEvent" with the same EventName and must
	// not be counted as a call (spec §5.1).
	EventType string
	// EventCategory is "Management" or "Data" (CloudTrail's eventCategory).
	EventCategory string
	ReadOnly      *bool  // readOnly when the record states it
	AccountID     string // recipientAccountId
	Region        string // awsRegion
	SourceIP      string // sourceIPAddress
	UserAgent     string

	// The caller (userIdentity), as awsdiscovery.TrailEvent reads it.
	PrincipalType            string // userIdentity.type
	PrincipalARN             string
	PrincipalID              string
	SessionIssuerType        string
	SessionIssuerARN         string
	SessionIssuerPrincipalID string
	SessionName              string // RoleSessionName of an assumed role
	UserName                 string // userIdentity.userName (IAM user)
	// InvokedBy is userIdentity.invokedBy, set when an AWS service made the
	// call on the principal's behalf.
	InvokedBy string
	// AccessKeyID is userIdentity.accessKeyId: the long-term key (AKIA...)
	// or the temporary credential (ASIA...) the call was signed with.
	AccessKeyID string
	// SourceIdentity is userIdentity.sessionContext.sourceIdentity (set by
	// whoever opened the role session, e.g. AuthSec's broker), "" when none.
	SourceIdentity string
	// SessionCreatedAt is sessionContext.attributes.creationDate: when the
	// temporary credentials were issued (aws:TokenIssueTime), nil when none.
	SessionCreatedAt *time.Time
	// PrincipalAccountID is userIdentity.accountId: the caller's account
	// ("anonymous" for an unauthenticated S3 request), "" when not stated.
	PrincipalAccountID string
	// EC2RoleDelivery is sessionContext.ec2RoleDelivery ("1.0" or "2.0"):
	// the session's credentials came from an EC2 instance's metadata service.
	EC2RoleDelivery string
	// WebIDProvider is sessionContext.webIdFederationData.federatedProvider
	// (e.g. "cognito-identity.amazonaws.com") of a web-identity session.
	// UNVERIFIED against a lab record (SPEC-authsec-iga-backend §5.2 confirm).
	WebIDProvider string
	// VPCEndpointID is vpcEndpointId: the call came through a VPC endpoint.
	VPCEndpointID string
	// FromConsole is userIdentity.sessionCredentialFromConsole: the call was
	// signed with the credentials of an AWS console sign-in (a person).
	FromConsole bool

	ErrorCode    string
	ErrorMessage string
	// AuthorizationDenied: ErrorCode is one of the authorization denials
	// (AccessDenied, AccessDeniedException, UnauthorizedOperation, ...).
	AuthorizationDenied bool

	// RequestFacts are the few request parameters detections and evidence
	// need, by fixed key (FactModelID, FactSecretID, ...). Never a body.
	RequestFacts map[string]string
	// Resources are the ARNs the record lists in resources[].
	Resources []string
	// Target is the one resource the operation acted on (or tried to), for
	// the operations target.go lists: a validated, redacted ARN, "" when
	// unknown. TargetBasis says where it came from (TargetFrom*, or
	// TargetUnknown with TargetReason). Not part of Resources or
	// RequestFacts: detections never read it (tracking/1).
	Target, TargetBasis, TargetReason string
	// Shadow: request details only the tracking shadow work reads
	// (shadow_facts.go); never stored, never serialised.
	Shadow ShadowFacts `json:"-"`
	// Succeeded: an Azure or Google Cloud record states that the operation finished and
	// worked. An activity-log operation is logged several times (Start,
	// Accept, Success), and the earlier ones carry no error either, so a
	// missing ErrorCode is not enough. Never stored; false for every other
	// provider, whose records are one per call.
	Succeeded bool `json:"-"`

	// Provider is the event id's namespace: "" or ProviderAWS for a
	// CloudTrail record, ProviderAzure, ProviderK8s (evidence.go).
	Provider string
	// RawHash is sha256 (lower-case hex) of the record as received, set by
	// the parsers; "" when the event was built in memory.
	RawHash string
}

// Request fact keys (Event.RequestFacts).
const (
	FactModelID   = "model_id"   // bedrock modelId / mantle model
	FactSecretID  = "secret_id"  // secretsmanager secretId
	FactParameter = "parameter"  // ssm parameter name(s), comma-joined
	FactRoleARN   = "role_arn"   // sts AssumeRole roleArn; iam roleName as ARN when known
	FactRoleName  = "role_name"  // iam role name in IAM write calls
	FactUserName  = "user_name"  // iam userName in CreateAccessKey etc.
	FactPolicyARN = "policy_arn" // iam Attach*Policy policyArn
	// FactPolicyName is iam Put*Policy's inline policyName: D3's own-setup
	// check, and what a title and the case call the policy. In the evidence
	// record since 2026-12-26; absent on earlier ones.
	FactPolicyName = "policy_name"
	// FactTrustPrincipals are the principals a CreateRole or
	// UpdateAssumeRolePolicy trust document allows (TrustPrincipals),
	// comma-joined; FactPolicyActions the actions an inline policy
	// (Put*Policy) allows (PolicyActions), comma-joined. Detection only
	// (AuthSec's own-provisioning check, AS-260); never part of the evidence
	// record, and not cut at the record's 512 characters.
	FactTrustPrincipals = "trust_principals"
	FactPolicyActions   = "policy_actions"
	// FactPolicyAdmin is what a policy document an IAM write carries
	// (Put*Policy, CreatePolicyVersion) grants, as a class (PolicyAdminClass*);
	// FactPolicyVersionID the version a CreatePolicyVersion created or a
	// SetDefaultPolicyVersion made default; FactSetAsDefault
	// CreatePolicyVersion's setAsDefault ("true" / "false"); FactGroupName
	// iam's groupName. Tracking only (tracking/2 S07): set in Event.Shadow.Facts,
	// never in RequestFacts (the activity timeline and alert titles show those),
	// never in the evidence record; the document itself is never kept anywhere.
	FactPolicyAdmin = "policy_admin"
	// FactPolicyDeny is the class of what the same document's Deny
	// statements take away (PolicyDenyClass; tracking/4). Tracking only, in
	// Event.Shadow.Facts, like FactPolicyAdmin.
	FactPolicyDeny      = "policy_deny"
	FactPolicyVersionID = "policy_version_id"
	FactSetAsDefault    = "set_as_default"
	FactGroupName       = "group_name"
	FactTrailName       = "trail_name" // cloudtrail name
	// FactLoggingEffect is what a CloudTrail configuration call's request
	// does to logging (LoggingEffect*), set for UpdateTrail,
	// PutEventSelectors and PutAdvancedEventSelectors when the request could
	// be read; absent otherwise (D4 then keeps its severity).
	FactLoggingEffect = "logging_effect"
	FactKeyID         = "key_id"   // kms keyId
	FactFunction      = "function" // lambda functionName
	FactBucket        = "bucket"   // s3 bucketName
	// FactWithDecryption is ssm's requestParameters.withDecryption, stored
	// as "true" or "false"; absent when the record does not state it.
	FactWithDecryption = "with_decryption"
	// FactSecretContext is "true" when a kms request's encryptionContext has a
	// key naming a Secrets Manager secret or SSM parameter (SecretARN,
	// PARAMETER_ARN, aws:secretsmanager:*, aws:ssm:*). Keys only, never values.
	FactSecretContext = "secret_context"

	// Typed facts of the evidence contract (SPEC-authsec-iga-backend §5.1.3,
	// parse_facts.go). Free text is never kept: a log search keeps the CLASS
	// of its pattern, never the pattern.
	FactQueryClass = "query_class" // logs search: QueryClass*
	FactLimit      = "limit"       // logs search limit
	FactLogGroup   = "log_group"   // logs group name(s) or ARN(s), comma-joined
	FactObjectKey  = "object_key"  // s3 object key (redacted)
	// FactAuthMethod is how an s3 object call was signed ("AuthHeader";
	// "QueryString": a presigned URL, which whoever holds it sends). Detection
	// only, never part of the evidence record.
	FactAuthMethod        = "auth_method"
	FactUserPoolID        = "user_pool_id"        // cognito-idp userPoolId
	FactClientID          = "client_id"           // cognito-idp app clientId
	FactIdentityPoolID    = "identity_pool_id"    // cognito-identity identityPoolId
	FactCognitoIdentityID = "cognito_identity_id" // cognito-identity identityId
	// FactCognitoLogins is "true" when GetCredentialsForIdentity / GetId
	// named logins (an authenticated identity), "false" when it named none.
	FactCognitoLogins = "cognito_logins"
	// FactCognitoLoginPools are the user pool ids the logins of a
	// cognito-identity call name (provider keys only, never tokens),
	// comma-joined: how R-COGNITO-CHAIN links an identity to a pool's
	// sign-ups (L2).
	FactCognitoLoginPools = "cognito_login_pools"
	FactTargetAccount     = "target_account"    // sts: the account of roleArn
	FactRoleSessionName   = "role_session_name" // sts AssumeRole roleSessionName (redacted)
	// FactSAMLSubjectType is AssumeRoleWithSAML's subjectType, the format of
	// the name id ("persistent"; "transient": made up for this sign-in).
	// Detection only (AS-458), never part of the evidence record.
	FactSAMLSubjectType = "saml_subject_type"
	// FactPassedRole is the role ARN(s) a call hands to a service (iam:PassRole
	// use): lambda role, cloudformation roleARN, ecs task/execution role.
	FactPassedRole = "passed_role_arn"
	// FactInstanceProfile is the instance profile (ARN or name) RunInstances or
	// an instance-profile association passes: a role, by its profile.
	FactInstanceProfile = "instance_profile"
	// FactLambdaChange lists what UpdateFunctionConfiguration changed, by
	// field name only: role, layers, environment (never values).
	FactLambdaChange = "lambda_change"
	// FactIssuedKeyID is the access key id a call issued (responseElements:
	// sts credentials, iam CreateAccessKey, cognito-identity credentials).
	// A key id, never the secret key or session token.
	FactIssuedKeyID = "issued_key_id"
	// FactSharedAccounts are the 12-digit accounts a sharing call names
	// (snapshot/AMI permissions, resource and key policies, RAM shares).
	FactSharedAccounts = "shared_accounts"
)

// Log search query classes (FactQueryClass).
const (
	QueryClassCredential = "credential_like"
	QueryClassPassword   = "password_like"
	QueryClassFinancial  = "financial_like"
	QueryClassOther      = "other"
)

// Attribution is how an event is tied to an identity, mirroring
// awsdiscovery.TrailEvent.Attribution: by the session issuer (role ARN +
// RoleId) for any session, by the user ARN + AIDA id for an IAM user, and to
// nothing otherwise. Never by a name.
type Attribution struct {
	How      string // AttributionSessionIssuer | AttributionPrincipalARN | ""
	ARN      string
	UniqueID string
}

// Attribution kinds.
const (
	AttributionSessionIssuer = "session_issuer"
	AttributionPrincipalARN  = "principal_arn"
)

// Attribution returns the key the caller resolves against its inventory.
func (e Event) Attribution() Attribution {
	switch {
	case e.SessionIssuerARN != "":
		return Attribution{How: AttributionSessionIssuer, ARN: e.SessionIssuerARN, UniqueID: e.SessionIssuerPrincipalID}
	case e.PrincipalType == "IAMUser" && e.PrincipalARN != "":
		return Attribution{How: AttributionPrincipalARN, ARN: e.PrincipalARN, UniqueID: e.PrincipalID}
	}
	return Attribution{}
}

// IsAPICall reports whether the record is a real API call (not a streaming
// completion record or an AWS service event).
func (e Event) IsAPICall() bool { return e.EventType == "" || e.EventType == "AwsApiCall" }

// Model-call event sources and names (spec §5.1).
const (
	SourceBedrock = "bedrock.amazonaws.com"
	// SourceBedrockMantle is the OpenAI/Anthropic-compatible endpoint's event
	// source. UNVERIFIED: confirm against a lab call before relying on it
	// (spec §5.1); ModelCallSources matches it by prefix as well.
	SourceBedrockMantle = "bedrock-mantle.amazonaws.com"
	SourceAgentCore     = "bedrock-agentcore.amazonaws.com"
)

// modelCallNames are the Bedrock Runtime operations that run inference.
var modelCallNames = map[string]bool{
	"InvokeModel": true, "InvokeModelWithResponseStream": true,
	"Converse": true, "ConverseStream": true,
	"InvokeAgent": true, "InvokeInlineAgent": true,
	"RetrieveAndGenerate": true, "RetrieveAndGenerateStream": true, "InvokeFlow": true,
}

// IsModelCall reports whether the event is an inference call by its caller:
// a real API call to a Bedrock inference operation, or any API call to the
// mantle endpoint whose name is an inference operation there.
func (e Event) IsModelCall() bool {
	if !e.IsAPICall() {
		return false
	}
	switch {
	case e.EventSource == SourceBedrock:
		return modelCallNames[e.EventName]
	case isMantleSource(e.EventSource):
		return true
	}
	return false
}

func isMantleSource(src string) bool {
	return src == SourceBedrockMantle || (len(src) > len("bedrock-mantle") && src[:len("bedrock-mantle")] == "bedrock-mantle")
}

// ModelCallUsage is the attrs document of a cloud_usage row with
// source='cloudtrail', service='bedrock' (spec §5.1): one row per identity,
// cumulative over the windows read, with the coverage of what was read.
type ModelCallUsage struct {
	Calls  int `json:"calls"`  // successful AwsApiCall model calls
	Errors int `json:"errors"` // non-authorization errors
	// Denied counts authorization refusals: with the tag-gated template in
	// deny mode these are the untagged AI workloads (spec §5.4).
	Denied       int            `json:"denied"`
	Models       map[string]int `json:"models"`        // model id -> calls
	Endpoints    map[string]int `json:"endpoints"`     // event source -> calls
	SessionNames []string       `json:"session_names"` // capped; weak evidence only (§5.2)
	FirstCallAt  *time.Time     `json:"first_call_at,omitempty"`
	LastCallAt   *time.Time     `json:"last_call_at,omitempty"`
	// Tokens is the sum of token counts from stream-completion records and
	// responses that state them; 0 when none did.
	Tokens int64 `json:"tokens"`
	// CoveredFrom / CoveredTo bound what was read; Partial says a cap was hit
	// inside it, so "no calls" is not claimed for the gap (§5.1).
	CoveredFrom *time.Time `json:"covered_from,omitempty"`
	CoveredTo   *time.Time `json:"covered_to,omitempty"`
	Partial     bool       `json:"partial"`
	// OtherServices are the other AWS services the identity called in the
	// same windows (event source -> successful calls): the "acted on other
	// resources" evidence of a suggested agent (§5.3).
	OtherServices map[string]int `json:"other_services"`
	// Human signals among the model calls counted above (succeeded or
	// refused): Interactive were signed with a console sign-in's credentials
	// (Event.FromConsole); OffAWS came from an address outside AWS (a laptop,
	// an office network). A workload in AWS makes neither.
	Interactive int `json:"interactive,omitempty"`
	OffAWS      int `json:"off_aws,omitempty"`

	// Live evidence (the "agent_runtime_live" sink): model calls seen on the
	// event stream (or a poll's dispatch) AFTER the scan's exact coverage of
	// their region, so a new AI workload shows before the next scan. Never
	// added to the exact counts above, which only the scan writes. An event
	// inside the scan's coverage of its region is not counted live (the scan
	// counts it). LiveCalls, LiveDenied, LiveModels and LiveRegions are
	// cleared once the scan's coverage of every region in LiveRegions reaches
	// that region's latest live call (the scan now counts those calls
	// exactly); LiveLastCallAt is kept, so "seen live" stays answerable.
	LiveCalls      int            `json:"live_calls"`
	LiveDenied     int            `json:"live_denied"`
	LiveLastCallAt *time.Time     `json:"live_last_call_at,omitempty"`
	LiveModels     map[string]int `json:"live_models,omitempty"`
	// LiveRegions is each region's latest live call: the counters are
	// cleared only once the scan covers every one of them.
	LiveRegions map[string]time.Time `json:"live_regions,omitempty"`
	// LiveInteractive / LiveOffAWS: the human signals among the live calls
	// (cleared with them).
	LiveInteractive int `json:"live_interactive,omitempty"`
	LiveOffAWS      int `json:"live_off_aws,omitempty"`
}

// Usage keys in cloud_usage.
const (
	UsageSource  = "cloudtrail"
	UsageService = "bedrock"
)

// Subject is what an event's identity is, resolved within one workspace.
type Subject struct {
	IdentityID  uuid.UUID   // cloud_identity id; uuid.Nil when unresolved
	ConnectorID uuid.UUID   // the account's connector
	WorkloadIDs []uuid.UUID // cloud_workload rows that run as the identity
	// Label is the strongest of LabelAgent, LabelSuggestedAgent,
	// LabelAIWorkload, LabelPossibleAIWorkload, or "" when the identity is
	// none of them.
	Label string
	// SharedRole: more than one workload runs as the identity.
	SharedRole bool
	Name       string // display name for alerts
	// DormantAI: no AI label, because every model call on record is older
	// than the label's window, but the identity was an AI workload on
	// evidence (and no analyst said otherwise). The AI-only detections still
	// run for it: a dormant AI identity calling a model again is what they
	// are for, and a call they miss is learned into the baseline for good.
	DormantAI bool
	// VendorApp: one of Microsoft's own apps in an Azure tenant.
	VendorApp bool
}

// SubjectResolver resolves an event's attribution to a Subject. Implemented
// by inference (it knows the labels); used by detections and containment.
type SubjectResolver interface {
	Resolve(ctx context.Context, workspaceID, connectorID uuid.UUID, a Attribution) (Subject, error)
}

// EventSink receives normalised events of one connector, from the scan
// poller and from the stream ingest. Sinks must be idempotent by EventID: the
// same event can arrive from both paths.
type EventSink interface {
	Name() string
	Process(ctx context.Context, workspaceID, connectorID uuid.UUID, events []Event) error
}
