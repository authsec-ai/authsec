package detect

// The telemetry contract (SPEC-authsec-iga-backend §5.2): what each rule
// needs to see -- its producer, the EventBridge detail type and source, the
// trail selectors, the fields it reads -- and its coverage state when that
// source is missing. The workspace's actual state is computed from what has
// arrived (services/agent_rule_coverage.go) and shown in /capabilities and on
// Coverage: a rule whose source is missing is "unavailable", never silently
// quiet.
//
// Rows the spec marks *confirm* (how CloudTrail records CloudWatch Logs
// searches and the Cognito user-pool and identity APIs) could not be checked
// against an AWS sandbox here: Confirm is set and Verification reads
// "unverified". No rule has been run against a live AWS account in this
// build (see docs/PROGRESS.md 2026-11-27).

// Coverage states.
const (
	CoverageAvailable   = "available"
	CoverageDegraded    = "degraded"
	CoverageUnavailable = "unavailable"
)

// Source needs: what a rule's coverage is computed from.
const (
	NeedTrail    = "trail"     // CloudTrail management events (stream or poll)
	NeedReadOnly = "read_only" // ... including read-only events (CloudTrail readOnly true)
	// NeedSecretReads: R-SECRET-SWEEP's own read-only calls recorded --
	// ListSecrets, DescribeParameters, GetSecretValue, GetParameter(s).
	NeedSecretReads = "secret_reads"
	NeedLogSearch   = "log_search"  // CloudWatch Logs search calls recorded
	NeedCognito     = "cognito"     // Cognito user-pool / identity calls recorded
	NeedS3Data      = "s3_data"     // S3 data events on the buckets in scope
	NeedAWSRanges   = "aws_ranges"  // AWS ip-ranges.json loaded and fresh
	NeedModelCalls  = "model_calls" // Bedrock model-call events
	NeedIndicators  = "indicators"  // the indicator feed, within its stated age
	NeedGuardDuty   = "guardduty"   // GuardDuty findings through their own rule
	NeedHistory     = "history"     // the daily analysis runs and evidence is kept long enough for it
)

// Telemetry is one rule's row of the contract.
type Telemetry struct {
	Rules      []ID     `json:"rules"`
	Producer   string   `json:"producer"`
	DetailType string   `json:"detail_type"`
	Selectors  string   `json:"selectors"`
	Fields     []string `json:"fields"`
	Needs      []string `json:"needs"`
	// MissingState is the state when the primary need is missing; Degrades
	// lists needs whose absence only degrades the rule.
	MissingState string   `json:"missing_state"`
	Degrades     []string `json:"degrades,omitempty"`
	Confirm      bool     `json:"confirm"`
	Verification string   `json:"verification"`
	// Events are the exact management events the rule reads (SecOps N2):
	// a connection covers the rule only when a CloudTrail feeder that is
	// receiving delivers every one of them -- the scan's CloudTrail read
	// (event history: every management event), or the event stream when it
	// forwards every management event or its selection names them
	// (ForwardAllManagementEvents 'false'). Missing: the event's Degrade
	// decides between degraded and the row's MissingState.
	Events []EventNeed `json:"events,omitempty"`
}

// EventNeed is one group of management events a rule reads.
type EventNeed struct {
	// What names the group in coverage reasons ("sharing calls").
	What string `json:"what"`
	// Source is the event source; AnySource: a call to any service.
	Source string `json:"source"`
	// Names are the event names (empty: any call of Source).
	Names []string `json:"names,omitempty"`
	// Write: the calls are writes (CloudTrail readOnly false).
	Write bool `json:"write,omitempty"`
	// Refusals: only the authorization refusals of these calls are read.
	Refusals bool `json:"refusals,omitempty"`
	// Degrade: without these events the rule still works, degraded.
	Degrade bool `json:"degrade,omitempty"`
}

// AnySource stands for a call to any service.
const AnySource = "*"

const (
	producerTrail = "CloudTrail via the event stream (EventBridge) and the CloudTrail poll"
	detailAPICall = "AWS API Call via CloudTrail"
)

// The exact events each rule reads (SecOps N2). A call in the stream's
// selection (awsdiscovery.StreamSelection) reaches AuthSec with
// ForwardAllManagementEvents 'false' too; the rest only when the stream
// forwards every management event or a scan read CloudTrail.
const (
	srcSecrets = "secretsmanager.amazonaws.com"
	srcSSM     = "ssm.amazonaws.com"
	srcSTS     = "sts.amazonaws.com"
	srcIAM     = "iam.amazonaws.com"
)

var (
	evSecretReads = []EventNeed{
		{What: "secret listing and reads", Source: srcSecrets, Names: []string{"ListSecrets", "GetSecretValue", "BatchGetSecretValue"}},
		{What: "parameter listing and reads", Source: srcSSM, Names: []string{"DescribeParameters", "GetParameter", "GetParameters", "GetParametersByPath"}},
	}
	evIssuance = []EventNeed{
		{What: "credential issuance", Source: srcSTS, Names: []string{"AssumeRole", "GetSessionToken", "GetFederationToken"}},
		{What: "access key creation", Source: srcIAM, Names: []string{"CreateAccessKey"}, Write: true},
	}
	// evPassRole are the calls that hand a role to a service (D3's PassRole
	// use): Lambda's are in the stream's selection; EC2's, ECS's and
	// CloudFormation's are not.
	evPassRole = []EventNeed{
		{What: "PassRole use through Lambda", Source: "lambda.amazonaws.com", Names: []string{"CreateFunction20150331",
			"UpdateFunctionConfiguration20150331v2"}, Write: true},
		{What: "PassRole use through EC2 instance profiles", Source: "ec2.amazonaws.com", Names: []string{"RunInstances",
			"RequestSpotInstances", "AssociateIamInstanceProfile", "ReplaceIamInstanceProfileAssociation"}, Write: true, Degrade: true},
		{What: "PassRole use through ECS task roles", Source: "ecs.amazonaws.com", Names: []string{"RegisterTaskDefinition", "RunTask", "StartTask"},
			Write: true, Degrade: true},
		{What: "PassRole use through CloudFormation", Source: "cloudformation.amazonaws.com", Names: []string{"CreateStack", "UpdateStack",
			"CreateStackSet", "UpdateStackSet"}, Write: true, Degrade: true},
	}
	// evAnyCall: calls to every service (rules that follow a key, a session
	// or an identity wherever it goes).
	evAnyCall     = EventNeed{What: "calls to services outside the stream's selection", Source: AnySource, Degrade: true}
	evAnyRefusals = EventNeed{What: "authorization refusals of services outside the stream's selection", Source: AnySource,
		Refusals: true, Degrade: true}
)

// TelemetryContract is the §5.2 table, one row per rule group.
var TelemetryContract = []Telemetry{
	{Rules: []ID{D7}, Producer: producerTrail, DetailType: detailAPICall,
		Selectors: "Management events, read-only included", Fields: []string{"event", "outcome", "principal", "request facts"},
		Needs: []string{NeedTrail}, MissingState: CoverageUnavailable, Verification: "unverified",
		Events: []EventNeed{
			{What: "role assumption", Source: srcSTS, Names: []string{"AssumeRole"}},
			{What: "sign-ins through an identity provider", Source: srcSTS,
				Names: []string{"AssumeRoleWithSAML", "AssumeRoleWithWebIdentity"}, Degrade: true}}},
	{Rules: []ID{D1, D2, D4, D6, D8}, Producer: producerTrail, DetailType: detailAPICall,
		Selectors: "Management events (read and write)", Fields: []string{"event", "outcome", "principal", "key", "request facts"},
		Needs: []string{NeedTrail}, MissingState: CoverageUnavailable, Verification: "unverified",
		Events: append([]EventNeed{
			{What: "key decryption", Source: "kms.amazonaws.com", Names: []string{"Decrypt"}},
			{What: "secret reads", Source: srcSecrets, Names: []string{"GetSecretValue"}},
			{What: "parameter reads", Source: srcSSM, Names: []string{"GetParameter", "GetParameters", "GetParametersByPath"}},
			{What: "trail changes", Source: "cloudtrail.amazonaws.com"},
			{What: "log group deletion", Source: "logs.amazonaws.com", Names: []string{"DeleteLogGroup"}},
			{What: "model calls", Source: "bedrock.amazonaws.com"},
		}, evIssuance...)},
	{Rules: []ID{D3}, Producer: producerTrail, DetailType: detailAPICall,
		Selectors: "Management events (read and write)", Fields: []string{"event", "outcome", "principal", "key", "passed role"},
		Needs: []string{NeedTrail}, MissingState: CoverageUnavailable, Verification: "unverified",
		Events: append([]EventNeed{{What: "IAM changes", Source: srcIAM}}, evPassRole...)},
	{Rules: []ID{D5}, Producer: producerTrail, DetailType: detailAPICall,
		Selectors: "Management events (read and write)", Fields: []string{"outcome", "error code", "event source", "principal"},
		Needs: []string{NeedTrail}, MissingState: CoverageUnavailable, Verification: "unverified",
		Events: []EventNeed{evAnyRefusals}},
	{Rules: []ID{RRefusedSweep}, Producer: producerTrail, DetailType: detailAPICall,
		Selectors: "Management events, read-only included", Fields: []string{"outcome", "error code", "event source", "key"},
		Needs: []string{NeedTrail, NeedReadOnly}, MissingState: CoverageUnavailable, Degrades: []string{NeedReadOnly}, Verification: "unverified",
		Events: []EventNeed{evAnyRefusals}},
	{Rules: []ID{RLogSecretSearch}, Producer: producerTrail, DetailType: detailAPICall,
		Selectors: "Confirm whether FilterLogEvents, StartQuery and GetLogEvents are management or data events",
		Fields:    []string{"query_class", "log group", "key"}, Needs: []string{NeedTrail, NeedLogSearch},
		MissingState: CoverageUnavailable, Confirm: true, Verification: "unverified",
		Events: []EventNeed{{What: "log searches", Source: "logs.amazonaws.com", Names: []string{"FilterLogEvents", "StartQuery", "GetLogEvents", "StartLiveTail"}}}},
	{Rules: []ID{RSecretSweep}, Producer: producerTrail, DetailType: detailAPICall,
		Selectors: "Management events, read-only included: ListSecrets, GetSecretValue, BatchGetSecretValue, DescribeParameters, GetParameter(s)",
		Fields:    []string{"event", "key", "secret/parameter ARN"},
		Needs:     []string{NeedTrail, NeedSecretReads}, MissingState: CoverageUnavailable, Verification: "unverified",
		Events: evSecretReads},
	{Rules: []ID{RCognitoChain}, Producer: producerTrail, DetailType: detailAPICall,
		Selectors: "Confirm how Cognito user-pool SignUp/InitiateAuth and identity GetId/GetCredentialsForIdentity are logged",
		Fields:    []string{"pool ids", "identity id", "session issuer"}, Needs: []string{NeedTrail, NeedCognito},
		MissingState: CoverageUnavailable, Confirm: true, Verification: "unverified",
		Events: []EventNeed{
			{What: "Cognito sign-ups", Source: "cognito-idp.amazonaws.com", Names: []string{"SignUp"}},
			{What: "Cognito identity credentials", Source: "cognito-identity.amazonaws.com", Names: []string{"GetId", "GetCredentialsForIdentity"}},
			evAnyCall}},
	{Rules: []ID{RAnonS3, RWriteDelete}, Producer: producerTrail, DetailType: detailAPICall,
		Selectors: "S3 data events on the buckets in scope (charged by AWS)", Fields: []string{"bucket", "key", "principal type", "outcome"},
		Needs: []string{NeedTrail, NeedS3Data}, MissingState: CoverageUnavailable, Verification: "unverified"},
	{Rules: []ID{RRhythm, RFastPivot, RKeyNewPlace}, Producer: producerTrail, DetailType: detailAPICall,
		Selectors: "Management events", Fields: []string{"event time", "key", "session", "IP", "user agent"},
		Needs: []string{NeedTrail}, MissingState: CoverageUnavailable, Verification: "unverified",
		Events: append(append([]EventNeed{}, evIssuance...), evAnyCall)},
	{Rules: []ID{ROffAWSRoleCreds}, Producer: producerTrail + ", plus AWS ip-ranges.json", DetailType: detailAPICall,
		Selectors: "Management events", Fields: []string{"key prefix", "session issuer", "source IP"},
		Needs: []string{NeedTrail, NeedAWSRanges}, MissingState: CoverageUnavailable, Degrades: []string{NeedAWSRanges}, Verification: "unverified",
		Events: []EventNeed{evAnyCall}},
	{Rules: []ID{RXAccount}, Producer: producerTrail, DetailType: detailAPICall,
		Selectors: "Management events", Fields: []string{"target account", "resource policy facts"},
		Needs: []string{NeedTrail}, MissingState: CoverageUnavailable, Verification: "unverified",
		Events: []EventNeed{
			{What: "role assumption", Source: srcSTS, Names: []string{"AssumeRole"}},
			{What: "sharing calls (Lambda)", Source: "lambda.amazonaws.com", Names: []string{"AddPermission20150331v2", "AddLayerVersionPermission20181031"}, Write: true},
			{What: "sharing calls (S3)", Source: "s3.amazonaws.com", Names: []string{"PutBucketPolicy", "PutBucketAcl"}, Write: true},
			{What: "sharing calls (KMS)", Source: "kms.amazonaws.com", Names: []string{"CreateGrant", "PutKeyPolicy"}, Write: true},
			{What: "sharing calls (Secrets Manager)", Source: srcSecrets, Names: []string{"PutResourcePolicy"}, Write: true},
			{What: "sharing calls (IAM trust)", Source: srcIAM, Names: []string{"UpdateAssumeRolePolicy", "CreateRole"}, Write: true},
			{What: "sharing calls (EC2 snapshots and images)", Source: "ec2.amazonaws.com", Names: []string{"ModifySnapshotAttribute", "ModifyImageAttribute"}, Write: true, Degrade: true},
			{What: "sharing calls (RDS snapshots)", Source: "rds.amazonaws.com", Names: []string{"ModifyDBSnapshotAttribute", "ModifyDBClusterSnapshotAttribute"}, Write: true, Degrade: true},
			{What: "sharing calls (SNS)", Source: "sns.amazonaws.com", Names: []string{"AddPermission", "SetTopicAttributes"}, Write: true, Degrade: true},
			{What: "sharing calls (SQS)", Source: "sqs.amazonaws.com", Names: []string{"AddPermission", "SetQueueAttributes"}, Write: true, Degrade: true},
			{What: "sharing calls (RAM)", Source: "ram.amazonaws.com", Names: []string{"CreateResourceShare", "AssociateResourceShare"}, Write: true, Degrade: true},
			{What: "sharing calls (ECR)", Source: "ecr.amazonaws.com", Names: []string{"SetRepositoryPolicy"}, Write: true, Degrade: true},
			{What: "sharing calls (Backup)", Source: "backup.amazonaws.com", Names: []string{"PutBackupVaultAccessPolicy"}, Write: true, Degrade: true},
			evAnyCall}},
	{Rules: []ID{RModelThenAct}, Producer: producerTrail, DetailType: detailAPICall,
		Selectors: "Management events, plus Bedrock data events for agents runtime", Fields: []string{"model call", "action class"},
		Needs: []string{NeedTrail, NeedModelCalls}, MissingState: CoverageUnavailable, Degrades: []string{NeedModelCalls}, Verification: "unverified",
		Events: []EventNeed{{What: "model calls", Source: "bedrock.amazonaws.com"}, evAnyCall}},
	{Rules: []ID{RUnusualAction}, Producer: producerTrail, DetailType: detailAPICall,
		Selectors: "Management events", Fields: []string{"event", "outcome", "principal", "action class"},
		Needs: []string{NeedTrail}, MissingState: CoverageUnavailable, Verification: "unverified",
		Events: []EventNeed{evAnyCall}},
	{Rules: []ID{RDormantKey}, Producer: producerTrail, DetailType: detailAPICall,
		Selectors: "Management events", Fields: []string{"event time", "outcome", "key"},
		Needs: []string{NeedTrail}, MissingState: CoverageUnavailable, Verification: "unverified",
		Events: []EventNeed{evAnyCall}},
	{Rules: []ID{RSessionPlaces}, Producer: producerTrail, DetailType: detailAPICall,
		Selectors: "Management events", Fields: []string{"event time", "key", "source IP", "user agent"},
		Needs: []string{NeedTrail}, MissingState: CoverageUnavailable, Verification: "unverified",
		Events: []EventNeed{evAnyCall}},
	{Rules: []ID{RSlowSpread}, Producer: producerTrail, DetailType: detailAPICall,
		Selectors: "Management events", Fields: []string{"event time", "principal", "service"},
		Needs: []string{NeedTrail, NeedHistory}, MissingState: CoverageUnavailable, Verification: "unverified",
		Events: []EventNeed{evAnyCall}},
	{Rules: []ID{ROutsidePolicy}, Producer: producerTrail, DetailType: detailAPICall,
		Selectors: "Management events", Fields: []string{"event", "outcome", "principal"},
		Needs: []string{NeedTrail}, MissingState: CoverageUnavailable, Verification: "unverified",
		Events: []EventNeed{evAnyCall}},
	{Rules: []ID{RIndicator}, Producer: producerTrail, DetailType: detailAPICall,
		Selectors: "Management events", Fields: []string{"user agent", "source IP"},
		Needs: []string{NeedTrail, NeedIndicators}, MissingState: CoverageUnavailable, Degrades: []string{NeedIndicators}, Verification: "unverified",
		Events: []EventNeed{evAnyCall}},
	{Rules: []ID{RGuardDuty}, Producer: "GuardDuty through a separate EventBridge rule", DetailType: "GuardDuty Finding (source aws.guardduty)",
		Selectors: "GuardDuty enabled in the region (or in the delegated admin account)",
		Fields:    []string{"finding type", "severity", "resource.accessKeyDetails", "instance or role"},
		Needs:     []string{NeedGuardDuty}, MissingState: CoverageUnavailable, Verification: "unverified"},
}

// TelemetryOf is id's contract row.
func TelemetryOf(id ID) (Telemetry, bool) {
	for _, t := range TelemetryContract {
		for _, r := range t.Rules {
			if r == id {
				return t, true
			}
		}
	}
	return Telemetry{}, false
}
