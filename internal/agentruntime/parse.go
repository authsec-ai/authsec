package agentruntime

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

// authorizationErrorCodes mirrors awsdiscovery.AuthorizationErrorCodes.
var authorizationErrorCodes = map[string]bool{
	"AccessDenied":                 true,
	"AccessDeniedException":        true,
	"UnauthorizedOperation":        true,
	"Client.UnauthorizedOperation": true,
}

type rawIdentity struct {
	Type        string `json:"type"`
	ARN         string `json:"arn"`
	PrincipalID string `json:"principalId"`
	UserName    string `json:"userName"`
	InvokedBy   string `json:"invokedBy"`
	AccessKeyID string `json:"accessKeyId"`
	AccountID   string `json:"accountId"`
	// SessionCredentialFromConsole is "true" when the call was signed with a
	// console sign-in's credentials (a person in the AWS console).
	SessionCredentialFromConsole string `json:"sessionCredentialFromConsole"`
	SessionContext               *struct {
		SourceIdentity      string `json:"sourceIdentity"`
		EC2RoleDelivery     string `json:"ec2RoleDelivery"`
		WebIDFederationData *struct {
			FederatedProvider string `json:"federatedProvider"`
		} `json:"webIdFederationData"`
		Attributes *struct {
			CreationDate string `json:"creationDate"`
		} `json:"attributes"`
		SessionIssuer *struct {
			Type        string `json:"type"`
			ARN         string `json:"arn"`
			PrincipalID string `json:"principalId"`
		} `json:"sessionIssuer"`
	} `json:"sessionContext"`
}

type rawRecord struct {
	EventID            string                     `json:"eventID"`
	EventTime          string                     `json:"eventTime"`
	EventSource        string                     `json:"eventSource"`
	EventName          string                     `json:"eventName"`
	EventType          string                     `json:"eventType"`
	EventCategory      string                     `json:"eventCategory"`
	ReadOnly           *bool                      `json:"readOnly"`
	RecipientAccountID string                     `json:"recipientAccountId"`
	AWSRegion          string                     `json:"awsRegion"`
	SourceIPAddress    string                     `json:"sourceIPAddress"`
	UserAgent          string                     `json:"userAgent"`
	UserIdentity       *rawIdentity               `json:"userIdentity"`
	ErrorCode          string                     `json:"errorCode"`
	ErrorMessage       string                     `json:"errorMessage"`
	RequestParameters  map[string]json.RawMessage `json:"requestParameters"`
	ResponseElements   map[string]json.RawMessage `json:"responseElements"`
	VPCEndpointID      string                     `json:"vpcEndpointId"`
	// AdditionalEventData is read for cognito-idp's userPoolId and s3's
	// AuthenticationMethod only.
	AdditionalEventData map[string]json.RawMessage `json:"additionalEventData"`
	Resources           []struct {
		ARN string `json:"ARN"`
	} `json:"resources"`
}

// requestFactKeys maps a requestParameters key to the RequestFacts key it
// fills. Only scalar strings (or string arrays, comma-joined) and booleans
// ("true" / "false") are kept.
var requestFactKeys = map[string]string{
	"modelId":  FactModelID,
	"model":    FactModelID,
	"secretId": FactSecretID,
	// "name" / "names" are ssm's and cloudtrail's only (serviceFacts):
	// elsewhere a "name" is free text.
	"roleArn":      FactRoleARN,
	"roleName":     FactRoleName,
	"userName":     FactUserName,
	"policyArn":    FactPolicyARN,
	"policyName":   FactPolicyName,
	"trailName":    FactTrailName,
	"keyId":        FactKeyID,
	"functionName": FactFunction,
	"bucketName":   FactBucket,
	// ssm GetParameter*: a bool, kept as "true" / "false" (detect D1).
	"withDecryption": FactWithDecryption,
}

// ParseCloudTrailRecord normalises one CloudTrail record (the JSON of
// LookupEvents' CloudTrailEvent, or EventBridge's detail).
func ParseCloudTrailRecord(raw []byte) (Event, error) {
	var r rawRecord
	if err := json.Unmarshal(raw, &r); err != nil {
		return Event{}, fmt.Errorf("cloudtrail record: %w", err)
	}
	if r.EventID == "" || r.EventName == "" {
		return Event{}, fmt.Errorf("cloudtrail record: missing eventID or eventName")
	}
	e := Event{
		Provider: ProviderAWS, RawHash: RawHash(raw),
		EventID: r.EventID, EventSource: r.EventSource, EventName: r.EventName,
		EventType: r.EventType, EventCategory: r.EventCategory, ReadOnly: r.ReadOnly,
		AccountID: r.RecipientAccountID, Region: r.AWSRegion, SourceIP: r.SourceIPAddress,
		UserAgent: r.UserAgent, ErrorCode: r.ErrorCode, ErrorMessage: r.ErrorMessage,
		AuthorizationDenied: authorizationErrorCodes[r.ErrorCode], VPCEndpointID: r.VPCEndpointID,
	}
	if t, err := time.Parse(time.RFC3339, r.EventTime); err == nil {
		e.EventTime = t.UTC()
	}
	if id := r.UserIdentity; id != nil {
		e.PrincipalType, e.PrincipalARN, e.PrincipalID = id.Type, id.ARN, id.PrincipalID
		e.UserName, e.InvokedBy, e.AccessKeyID = id.UserName, id.InvokedBy, id.AccessKeyID
		e.PrincipalAccountID = id.AccountID
		e.FromConsole = strings.EqualFold(strings.TrimSpace(id.SessionCredentialFromConsole), "true")
		if id.SessionContext != nil {
			e.SourceIdentity = id.SessionContext.SourceIdentity
			e.EC2RoleDelivery = id.SessionContext.EC2RoleDelivery
			if w := id.SessionContext.WebIDFederationData; w != nil {
				e.WebIDProvider = w.FederatedProvider
			}
			if a := id.SessionContext.Attributes; a != nil && a.CreationDate != "" {
				if t, err := time.Parse(time.RFC3339, a.CreationDate); err == nil {
					t = t.UTC()
					e.SessionCreatedAt = &t
				}
			}
		}
		if id.SessionContext != nil && id.SessionContext.SessionIssuer != nil {
			si := id.SessionContext.SessionIssuer
			e.SessionIssuerType, e.SessionIssuerARN, e.SessionIssuerPrincipalID = si.Type, si.ARN, si.PrincipalID
		}
		if id.Type == "AssumedRole" {
			if i := strings.LastIndex(id.ARN, "/"); i >= 0 {
				e.SessionName = id.ARN[i+1:]
			}
		}
	}
	for k, v := range r.RequestParameters {
		fk, ok := requestFactKeys[k]
		if !ok {
			continue
		}
		if s := scalarString(v); s != "" {
			if e.RequestFacts == nil {
				e.RequestFacts = map[string]string{}
			}
			e.RequestFacts[fk] = s
		}
	}
	if raw, ok := r.RequestParameters["encryptionContext"]; ok {
		var ctx map[string]json.RawMessage
		if json.Unmarshal(raw, &ctx) == nil {
			for k := range ctx {
				lk := strings.ToLower(k)
				if lk == "secretarn" || lk == "parameter_arn" || strings.HasPrefix(lk, "aws:secretsmanager:") || strings.HasPrefix(lk, "aws:ssm:") {
					if e.RequestFacts == nil {
						e.RequestFacts = map[string]string{}
					}
					e.RequestFacts[FactSecretContext] = "true"
					break
				}
			}
		}
	}
	for _, res := range r.Resources {
		if res.ARN != "" {
			e.Resources = append(e.Resources, res.ARN)
		}
	}
	serviceFacts(&e, r.RequestParameters, r.ResponseElements)
	setShadowFacts(&e, r.RequestParameters)
	if e.EventSource == "cognito-idp.amazonaws.com" && e.RequestFacts[FactUserPoolID] == "" {
		// SignUp and InitiateAuth name the app client, not the pool: the pool
		// is read from the record's user pool resource, else from
		// additionalEventData.userPoolId. UNVERIFIED (§5.2 confirm row).
		pool := ""
		for _, arn := range e.Resources {
			if i := strings.Index(arn, ":userpool/"); i > 0 && strings.HasPrefix(arn, "arn:") {
				pool = arn[i+len(":userpool/"):]
				break
			}
		}
		if pool == "" {
			pool = rawString(r.AdditionalEventData["userPoolId"])
		}
		setFact(&e, FactUserPoolID, pool)
	}
	if e.EventSource == "s3.amazonaws.com" {
		setFact(&e, FactAuthMethod, rawString(r.AdditionalEventData["AuthenticationMethod"]))
	}
	// The operation's one target, before redaction (target.go). The error
	// message is read here only; it is never kept.
	resolveTarget(&e, r.ErrorMessage)
	// Caller-chosen free text is redacted at the parser, so no sink sees it
	// (SPEC-authsec-iga-backend §5.1.2; the evidence record redacts again).
	// Every request fact and resource ARN gets the record's redaction too
	// (DECISION L1-3): SSM parameter names and secret ids are free text.
	e.UserAgent, e.SessionName = RedactFree(e.UserAgent), RedactFree(e.SessionName)
	e.PrincipalARN = RedactPrincipalARN(e.PrincipalARN)
	for k, v := range e.RequestFacts {
		e.RequestFacts[k] = RedactFact(k, v)
	}
	for i, res := range e.Resources {
		e.Resources[i] = RedactResource(res)
	}
	if e.Target != "" {
		e.Target = RedactResource(e.Target)
	}
	if e.PrincipalAccountID == "" && e.PrincipalType != "AWSService" {
		e.PrincipalAccountID = AccountOfARN(e.PrincipalARN)
	}
	return e, nil
}

func scalarString(v json.RawMessage) string {
	var s string
	if json.Unmarshal(v, &s) == nil {
		return truncate(s, 512)
	}
	var arr []string
	if json.Unmarshal(v, &arr) == nil && len(arr) > 0 {
		if len(arr) > 20 {
			arr = arr[:20]
		}
		return truncate(strings.Join(arr, ","), 512)
	}
	var b bool
	if json.Unmarshal(v, &b) == nil {
		if b {
			return "true"
		}
		return "false"
	}
	return ""
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// EventBridgeEnvelope is the part of an EventBridge event the ingest reads.
type EventBridgeEnvelope struct {
	ID         string          `json:"id"`
	DetailType string          `json:"detail-type"`
	Source     string          `json:"source"`
	Account    string          `json:"account"`
	Region     string          `json:"region"`
	Detail     json.RawMessage `json:"detail"`
}

// CloudTrail detail types EventBridge delivers.
const (
	DetailTypeAPICall     = "AWS API Call via CloudTrail"
	DetailTypeServiceEvt  = "AWS Service Event via CloudTrail"
	DetailTypeConsoleSign = "AWS Console Sign In via CloudTrail"
)

// ParseEventBridge normalises one EventBridge event carrying a CloudTrail
// record. The account in the envelope must match the record's recipient
// account; the caller checks it against the connector's account.
func ParseEventBridge(raw []byte) (Event, error) {
	var env EventBridgeEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return Event{}, fmt.Errorf("eventbridge event: %w", err)
	}
	switch env.DetailType {
	case DetailTypeAPICall, DetailTypeServiceEvt, DetailTypeConsoleSign:
	default:
		return Event{}, fmt.Errorf("eventbridge event: unsupported detail-type %q", env.DetailType)
	}
	e, err := ParseCloudTrailRecord(env.Detail)
	if err != nil {
		return Event{}, err
	}
	if e.AccountID == "" {
		e.AccountID = env.Account
	}
	if e.Region == "" {
		e.Region = env.Region
	}
	return e, nil
}

/* ---------------------------------------------------------------------------- */
/*                                   Registry                                   */
/* ---------------------------------------------------------------------------- */

var registry struct {
	sync.RWMutex
	sinks    []EventSink
	resolver SubjectResolver
}

// RegisterSink adds a sink (cmd/main.go; tests). Order is registration order.
func RegisterSink(s EventSink) {
	registry.Lock()
	defer registry.Unlock()
	for _, x := range registry.sinks {
		if x.Name() == s.Name() {
			return
		}
	}
	registry.sinks = append(registry.sinks, s)
}

// Sinks returns the registered sinks.
func Sinks() []EventSink {
	registry.RLock()
	defer registry.RUnlock()
	return append([]EventSink(nil), registry.sinks...)
}

// ResetSinks clears the registry (tests).
func ResetSinks() {
	registry.Lock()
	registry.sinks = nil
	registry.resolver = nil
	registry.Unlock()
}

// SetResolver installs the subject resolver (inference installs it).
func SetResolver(r SubjectResolver) {
	registry.Lock()
	registry.resolver = r
	registry.Unlock()
}

// Resolver returns the installed resolver, or nil.
func Resolver() SubjectResolver {
	registry.RLock()
	defer registry.RUnlock()
	return registry.resolver
}

// Dispatch hands events of one connector to every sink. A sink's error does
// not stop the others; the first is returned, as an UnfinishedError naming the
// events any sink left unprocessed.
func Dispatch(ctx context.Context, workspaceID, connectorID uuid.UUID, events []Event) error {
	if len(events) == 0 {
		return nil
	}
	var bad UnfinishedError
	for _, s := range Sinks() {
		if err := s.Process(ctx, workspaceID, connectorID, events); err != nil {
			bad.Add(fmt.Errorf("sink %s: %w", s.Name(), err), events)
		}
	}
	return bad.OrNil()
}
