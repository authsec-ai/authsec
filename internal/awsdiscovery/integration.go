package awsdiscovery

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// The AWS unified onboarding's callbacks (P2 core; wt/CONTRACT-aws-unified.md
// Part B). The parent stack AuthSec-Integration-<suffix> nests the discovery,
// monitoring, enforcement and remediation children; each registration reaches
// AuthSec through the same callback topics and queue as the Quick Create
// discovery stack and names the onboarding request it belongs to (RequestId).
// Like cfn_callback.go, this file knows the shapes only: nothing a message
// carries is trusted beyond them (the topics accept publishes from any
// account). What AuthSec does with a request is services/aws_onboarding_*.go.

// Data keys of the discovery registration's SUCCESS answer for a
// request-bound stack (contract §B.4).
const (
	DataTrailAction             = "TrailAction"
	DataCreateTrail             = "CreateTrail"
	DataTrailReason             = "TrailReason"
	DataGuardDutyAction         = "GuardDutyAction"
	DataEnableGuardDutyDetector = "EnableGuardDutyDetector"
	DataGuardDutyReason         = "GuardDutyReason"
	DataConnectorID             = "ConnectorId"
	DataAccountID               = "AccountId"
)

// TrailAction values.
const (
	TrailActionCreate = "create"
	TrailActionReuse  = "reuse"
	TrailActionNone   = "none"
)

// GuardDutyAction values.
const (
	GuardDutyActionEnable     = "enable"
	GuardDutyActionReuse      = "reuse"
	GuardDutyActionOrgManaged = "org_managed"
	GuardDutyActionNone       = "none"
)

// SessionFlowData is what the old Quick Create session flow answers with on
// SUCCESS (contract T-1): the four keys a newer discovery template's outputs
// read, all "nothing to do".
func SessionFlowData() map[string]string {
	return map[string]string{
		DataTrailAction: TrailActionNone, DataCreateTrail: "false",
		DataGuardDutyAction: GuardDutyActionNone, DataEnableGuardDutyDetector: "false",
	}
}

// CFNList is a list property: CloudFormation sends a !Join'ed string or a
// JSON array; both decode to the non-empty, trimmed items.
type CFNList []string

// UnmarshalJSON implements json.Unmarshaler.
func (l *CFNList) UnmarshalJSON(b []byte) error {
	var out []string
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		for _, p := range strings.Split(s, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		*l = out
		return nil
	}
	var arr []string
	if err := json.Unmarshal(b, &arr); err != nil {
		return fmt.Errorf("expected a string or a list of strings")
	}
	for _, p := range arr {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	*l = out
	return nil
}

// EventStreamRegistrationProperties are Custom::AuthSecEventStreamRegistration's
// ResourceProperties (contract §B.5).
type EventStreamRegistrationProperties struct {
	RequestID          string  `json:"RequestId"`
	RootStackID        string  `json:"RootStackId"`
	ConnectorID        string  `json:"ConnectorId"`
	AccountID          string  `json:"AccountId"`
	TemplateVersion    string  `json:"TemplateVersion"`
	Regions            CFNList `json:"Regions"`
	StackSetArn        string  `json:"StackSetArn"`
	StackSetID         string  `json:"StackSetId"`
	AdminRoleArn       string  `json:"AdminRoleArn"`
	ExecutionRoleArn   string  `json:"ExecutionRoleArn"`
	RegionPlanRoleArn  string  `json:"RegionPlanRoleArn"`
	RuleArns           CFNList `json:"RuleArns"`
	GuardDutyRuleArns  CFNList `json:"GuardDutyRuleArns"`
	APIDestinationArns CFNList `json:"ApiDestinationArns"`
	ConnectionArns     CFNList `json:"ConnectionArns"`
	InvokeRoleArns     CFNList `json:"InvokeRoleArns"`
	TrailArn           string  `json:"TrailArn"`
	DetectorID         string  `json:"DetectorId"`
}

// RemediationRegistrationProperties are Custom::AuthSecRemediationRegistration's
// ResourceProperties (contract §B.7).
type RemediationRegistrationProperties struct {
	RoleArn         string `json:"RoleArn"`
	ExternalID      string `json:"ExternalId"`
	AccountID       string `json:"AccountId"`
	TemplateVersion string `json:"TemplateVersion"`
	RequestID       string `json:"RequestId"`
	RootStackID     string `json:"RootStackId"`
}

// IsEventStreamRegistration reports whether a request names the event stream
// registration resource (type and logical id).
func IsEventStreamRegistration(message string) bool {
	rt, lid := CFNResourceKind(message)
	return rt == EventStreamRegistrationResourceType && lid == EventStreamRegistrationLogicalID
}

// IsRemediationRegistration reports whether a request names the remediation
// registration resource (type and logical id).
func IsRemediationRegistration(message string) bool {
	rt, lid := CFNResourceKind(message)
	return rt == RemediationRegistrationResourceType && lid == RemediationRegistrationLogicalID
}

// IsDiscoveryRegistration reports whether a request names the discovery
// registration resource.
func IsDiscoveryRegistration(message string) bool {
	rt, lid := CFNResourceKind(message)
	return rt == RegistrationResourceType && lid == RegistrationLogicalID
}

// ParseRegistrationRequest decodes and shape-checks a request for the
// registration resource (logicalID, resourceType) and its properties into
// props (a pointer). As ParseCFNRequest: nothing it returns is trusted beyond
// its shape.
func ParseRegistrationRequest(message, logicalID, resourceType string, props any) (*CFNRequest, error) {
	var raw struct {
		RequestType        string          `json:"RequestType"`
		RequestID          string          `json:"RequestId"`
		StackID            string          `json:"StackId"`
		ResponseURL        string          `json:"ResponseURL"`
		ResourceType       string          `json:"ResourceType"`
		LogicalResourceID  string          `json:"LogicalResourceId"`
		PhysicalResourceID string          `json:"PhysicalResourceId"`
		ResourceProperties json.RawMessage `json:"ResourceProperties"`
	}
	if err := json.Unmarshal([]byte(message), &raw); err != nil {
		return nil, fmt.Errorf("%w: request: %v", ErrMalformedCallback, err)
	}
	switch raw.RequestType {
	case CFNRequestCreate, CFNRequestUpdate, CFNRequestDelete:
	default:
		return nil, fmt.Errorf("%w: unknown RequestType %q", ErrMalformedCallback, raw.RequestType)
	}
	if raw.LogicalResourceID != logicalID || raw.ResourceType != resourceType {
		return nil, fmt.Errorf("%w: not the %s resource", ErrMalformedCallback, logicalID)
	}
	if raw.RequestID == "" || raw.StackID == "" || raw.ResponseURL == "" {
		return nil, fmt.Errorf("%w: missing RequestId, StackId or ResponseURL", ErrMalformedCallback)
	}
	if len(raw.ResourceProperties) > 0 && string(raw.ResourceProperties) != "null" {
		if err := json.Unmarshal(raw.ResourceProperties, props); err != nil {
			return nil, fmt.Errorf("%w: ResourceProperties: %v", ErrMalformedCallback, err)
		}
	}
	return &CFNRequest{
		RequestType: raw.RequestType, RequestID: raw.RequestID, StackID: raw.StackID, ResponseURL: raw.ResponseURL,
		ResourceType: raw.ResourceType, LogicalResourceID: raw.LogicalResourceID, PhysicalResourceID: raw.PhysicalResourceID,
	}, nil
}

// uuidPattern matches a canonical lower- or upper-case UUID.
var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// ValidRequestID reports whether a registration's RequestId property has the
// shape of an onboarding request id.
func ValidRequestID(s string) bool { return uuidPattern.MatchString(strings.TrimSpace(s)) }

// ValidStackID reports whether s is a CloudFormation stack ARN.
func ValidStackID(s string) bool { _, err := ParseStackID(s); return err == nil }
