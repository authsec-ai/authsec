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
	NeedTrail      = "trail"       // CloudTrail management events (stream or poll)
	NeedReadOnly   = "read_only"   // ... including read-only events
	NeedLogSearch  = "log_search"  // CloudWatch Logs search calls recorded
	NeedCognito    = "cognito"     // Cognito user-pool / identity calls recorded
	NeedS3Data     = "s3_data"     // S3 data events on the buckets in scope
	NeedAWSRanges  = "aws_ranges"  // AWS ip-ranges.json loaded and fresh
	NeedModelCalls = "model_calls" // Bedrock model-call events
	NeedIndicators = "indicators"  // the indicator feed, within its stated age
	NeedGuardDuty  = "guardduty"   // GuardDuty findings through their own rule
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
}

const (
	producerTrail = "CloudTrail via the event stream (EventBridge) and the CloudTrail poll"
	detailAPICall = "AWS API Call via CloudTrail"
)

// TelemetryContract is the §5.2 table, one row per rule group.
var TelemetryContract = []Telemetry{
	{Rules: []ID{D1, D2, D3, D4, D5, D6, D7, D8}, Producer: producerTrail, DetailType: detailAPICall,
		Selectors: "Management events (read and write)", Fields: []string{"event", "outcome", "principal", "key", "request facts"},
		Needs: []string{NeedTrail}, MissingState: CoverageUnavailable, Verification: "unverified"},
	{Rules: []ID{RRefusedSweep}, Producer: producerTrail, DetailType: detailAPICall,
		Selectors: "Management events, read-only included", Fields: []string{"outcome", "error code", "event source", "key"},
		Needs: []string{NeedTrail, NeedReadOnly}, MissingState: CoverageUnavailable, Degrades: []string{NeedReadOnly}, Verification: "unverified"},
	{Rules: []ID{RLogSecretSearch}, Producer: producerTrail, DetailType: detailAPICall,
		Selectors: "Confirm whether FilterLogEvents, StartQuery and GetLogEvents are management or data events",
		Fields:    []string{"query_class", "log group", "key"}, Needs: []string{NeedTrail, NeedLogSearch},
		MissingState: CoverageUnavailable, Confirm: true, Verification: "unverified"},
	{Rules: []ID{RSecretSweep}, Producer: producerTrail, DetailType: detailAPICall,
		Selectors: "Management events, read-only included", Fields: []string{"event", "key", "secret/parameter ARN"},
		Needs: []string{NeedTrail, NeedReadOnly}, MissingState: CoverageUnavailable, Verification: "unverified"},
	{Rules: []ID{RCognitoChain}, Producer: producerTrail, DetailType: detailAPICall,
		Selectors: "Confirm how Cognito user-pool SignUp/InitiateAuth and identity GetId/GetCredentialsForIdentity are logged",
		Fields:    []string{"pool ids", "identity id", "session issuer"}, Needs: []string{NeedTrail, NeedCognito},
		MissingState: CoverageUnavailable, Confirm: true, Verification: "unverified"},
	{Rules: []ID{RAnonS3, RWriteDelete}, Producer: producerTrail, DetailType: detailAPICall,
		Selectors: "S3 data events on the buckets in scope (charged by AWS)", Fields: []string{"bucket", "key", "principal type", "outcome"},
		Needs: []string{NeedTrail, NeedS3Data}, MissingState: CoverageUnavailable, Verification: "unverified"},
	{Rules: []ID{RRhythm, RFastPivot, RKeyNewPlace}, Producer: producerTrail, DetailType: detailAPICall,
		Selectors: "Management events", Fields: []string{"event time", "key", "session", "IP", "user agent"},
		Needs: []string{NeedTrail}, MissingState: CoverageUnavailable, Verification: "unverified"},
	{Rules: []ID{ROffAWSRoleCreds}, Producer: producerTrail + ", plus AWS ip-ranges.json", DetailType: detailAPICall,
		Selectors: "Management events", Fields: []string{"key prefix", "session issuer", "source IP"},
		Needs: []string{NeedTrail, NeedAWSRanges}, MissingState: CoverageUnavailable, Degrades: []string{NeedAWSRanges}, Verification: "unverified"},
	{Rules: []ID{RXAccount}, Producer: producerTrail, DetailType: detailAPICall,
		Selectors: "Management events", Fields: []string{"target account", "resource policy facts"},
		Needs: []string{NeedTrail}, MissingState: CoverageUnavailable, Verification: "unverified"},
	{Rules: []ID{RModelThenAct}, Producer: producerTrail, DetailType: detailAPICall,
		Selectors: "Management events, plus Bedrock data events for agents runtime", Fields: []string{"model call", "action class"},
		Needs: []string{NeedTrail, NeedModelCalls}, MissingState: CoverageUnavailable, Degrades: []string{NeedModelCalls}, Verification: "unverified"},
	{Rules: []ID{RIndicator}, Producer: producerTrail, DetailType: detailAPICall,
		Selectors: "Management events", Fields: []string{"user agent", "source IP"},
		Needs: []string{NeedTrail, NeedIndicators}, MissingState: CoverageUnavailable, Degrades: []string{NeedIndicators}, Verification: "unverified"},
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
