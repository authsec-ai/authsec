package agentruntime

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// GuardDuty findings (SPEC-authsec-iga-backend §5.2, §6.5 R-GUARDDUTY)
// arrive on the same ingest endpoint as CloudTrail events, from a SEPARATE
// EventBridge rule (source aws.guardduty, detail-type "GuardDuty Finding")
// that the connect flow adds (track C1). The parser keeps typed fields only:
// the finding's id, type, severity, AWS-written title (redacted), the
// resource's access key, principal, user name and type, the instance and its
// profile, and the API call, caller IP and ASN organisation of the action.
// The description and every other field are dropped.

// GuardDuty EventBridge source and detail type.
const (
	GuardDutySource     = "aws.guardduty"
	DetailTypeGuardDuty = "GuardDuty Finding"
)

// GuardDutyFinding is one finding, typed.
type GuardDutyFinding struct {
	ID          string
	ARN         string
	Type        string
	Severity    float64
	Title       string
	AccountID   string
	Region      string
	CreatedAt   time.Time
	UpdatedAt   time.Time
	Count       int
	Archived    bool
	FirstSeen   *time.Time
	LastSeen    *time.Time
	ResourceTyp string
	// The resource's access key details (resource.accessKeyDetails).
	AccessKeyID string
	PrincipalID string
	UserName    string
	UserType    string
	// The instance (resource.instanceDetails).
	InstanceID         string
	InstanceProfileARN string
	// The action (service.action.awsApiCallAction).
	API         string
	APIService  string
	RemoteIP    string
	RemoteOrgAS string
	// Sample: GuardDuty generated the finding as a sample
	// (service.additionalInfo.sample; "Generate sample findings"). A sample
	// is stored and labelled TEST and never raises an alert (P3 health,
	// wt/CONTRACT-aws-health.md §H.6).
	Sample bool
}

type rawGuardDuty struct {
	AccountID string          `json:"accountId"`
	Region    string          `json:"region"`
	ID        string          `json:"id"`
	ARN       string          `json:"arn"`
	Type      string          `json:"type"`
	Severity  json.Number     `json:"severity"`
	Title     string          `json:"title"`
	CreatedAt string          `json:"createdAt"`
	UpdatedAt string          `json:"updatedAt"`
	Resource  json.RawMessage `json:"resource"`
	Service   *struct {
		Archived       bool            `json:"archived"`
		Count          int             `json:"count"`
		AdditionalInfo json.RawMessage `json:"additionalInfo"`
		EventFirstSeen string          `json:"eventFirstSeen"`
		EventLastSeen  string          `json:"eventLastSeen"`
		Action         *struct {
			AwsAPICallAction *struct {
				API             string `json:"api"`
				ServiceName     string `json:"serviceName"`
				RemoteIPDetails *struct {
					IPAddressV4  string `json:"ipAddressV4"`
					Organization *struct {
						ASN    string `json:"asn"`
						ASNOrg string `json:"asnOrg"`
					} `json:"organization"`
				} `json:"remoteIpDetails"`
			} `json:"awsApiCallAction"`
		} `json:"action"`
	} `json:"service"`
}

type rawGDResource struct {
	ResourceType     string `json:"resourceType"`
	AccessKeyDetails *struct {
		AccessKeyID string `json:"accessKeyId"`
		PrincipalID string `json:"principalId"`
		UserName    string `json:"userName"`
		UserType    string `json:"userType"`
	} `json:"accessKeyDetails"`
	InstanceDetails *struct {
		InstanceID         string `json:"instanceId"`
		IamInstanceProfile *struct {
			ARN string `json:"arn"`
		} `json:"iamInstanceProfile"`
	} `json:"instanceDetails"`
}

// IsGuardDutyEnvelope reports whether an EventBridge envelope carries a
// GuardDuty finding.
func IsGuardDutyEnvelope(env EventBridgeEnvelope) bool {
	return env.Source == GuardDutySource && env.DetailType == DetailTypeGuardDuty
}

func parseTimePtr(s string) *time.Time {
	if s == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return nil
	}
	t = t.UTC()
	return &t
}

// ParseGuardDutyFinding parses an EventBridge "GuardDuty Finding" event.
func ParseGuardDutyFinding(raw []byte) (GuardDutyFinding, error) {
	var env EventBridgeEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return GuardDutyFinding{}, fmt.Errorf("guardduty event: %w", err)
	}
	if !IsGuardDutyEnvelope(env) {
		return GuardDutyFinding{}, errors.New("guardduty event: not a GuardDuty finding")
	}
	var r rawGuardDuty
	if err := json.Unmarshal(env.Detail, &r); err != nil {
		return GuardDutyFinding{}, fmt.Errorf("guardduty finding: %w", err)
	}
	if r.ID == "" || r.Type == "" {
		return GuardDutyFinding{}, errors.New("guardduty finding: missing id or type")
	}
	f := GuardDutyFinding{ID: truncate(r.ID, 128), ARN: truncate(r.ARN, 512), Type: truncate(r.Type, 256),
		Title: truncate(RedactFree(r.Title), 300), AccountID: r.AccountID, Region: r.Region}
	if f.AccountID == "" {
		f.AccountID = env.Account
	}
	if f.Region == "" {
		f.Region = env.Region
	}
	if v, err := r.Severity.Float64(); err == nil {
		f.Severity = v
	}
	if t := parseTimePtr(r.CreatedAt); t != nil {
		f.CreatedAt = *t
	}
	if t := parseTimePtr(r.UpdatedAt); t != nil {
		f.UpdatedAt = *t
	}
	if f.UpdatedAt.IsZero() {
		f.UpdatedAt = f.CreatedAt
	}
	if f.UpdatedAt.IsZero() {
		return GuardDutyFinding{}, errors.New("guardduty finding: missing updatedAt")
	}
	if s := r.Service; s != nil {
		f.Archived, f.Count = s.Archived, s.Count
		f.Sample = guardDutySample(s.AdditionalInfo)
		f.FirstSeen, f.LastSeen = parseTimePtr(s.EventFirstSeen), parseTimePtr(s.EventLastSeen)
		if a := s.Action; a != nil && a.AwsAPICallAction != nil {
			c := a.AwsAPICallAction
			f.API, f.APIService = truncate(c.API, 128), truncate(c.ServiceName, 128)
			if d := c.RemoteIPDetails; d != nil {
				f.RemoteIP = truncate(d.IPAddressV4, 64)
				if o := d.Organization; o != nil {
					f.RemoteOrgAS = truncate(strings.TrimSpace(o.ASN+" "+o.ASNOrg), 200)
				}
			}
		}
	}
	var res rawGDResource
	if len(r.Resource) > 0 && json.Unmarshal(r.Resource, &res) == nil {
		f.ResourceTyp = truncate(res.ResourceType, 64)
		if d := res.AccessKeyDetails; d != nil {
			f.AccessKeyID, f.PrincipalID = truncate(d.AccessKeyID, 128), truncate(d.PrincipalID, 256)
			f.UserName, f.UserType = truncate(RedactFree(d.UserName), 256), truncate(d.UserType, 64)
		}
		if d := res.InstanceDetails; d != nil {
			f.InstanceID = truncate(d.InstanceID, 64)
			if d.IamInstanceProfile != nil {
				f.InstanceProfileARN = truncate(d.IamInstanceProfile.ARN, 512)
			}
		}
	}
	return f, nil
}

// guardDutySample reads service.additionalInfo's sample flag in the forms
// GuardDuty uses: {"sample": true} (or "true"), and {"value":
// "{\"sample\":true}", "type": "default"} (the value a JSON string).
func guardDutySample(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var info map[string]json.RawMessage
	if json.Unmarshal(raw, &info) != nil {
		return false
	}
	if truthy(info["sample"]) {
		return true
	}
	var value string
	if v, ok := info["value"]; ok && json.Unmarshal(v, &value) == nil && value != "" {
		var inner map[string]json.RawMessage
		if json.Unmarshal([]byte(value), &inner) == nil {
			return truthy(inner["sample"])
		}
	}
	return false
}

func truthy(v json.RawMessage) bool {
	var b bool
	if json.Unmarshal(v, &b) == nil {
		return b
	}
	var s string
	return json.Unmarshal(v, &s) == nil && strings.EqualFold(strings.TrimSpace(s), "true")
}

// SeenID is the finding's idempotency key: GuardDuty re-sends a finding
// with the same id as it updates, so an update is a new delivery.
func (f GuardDutyFinding) SeenID() string {
	return "guardduty:" + f.ID + ":" + f.UpdatedAt.UTC().Format(time.RFC3339Nano)
}

// SeverityLabel maps GuardDuty's numeric severity to AuthSec's: 7.0 and up
// high, 4.0 to 6.9 medium, below low (GuardDuty's own bands; its "critical"
// 9.0+ is high here).
func (f GuardDutyFinding) SeverityLabel() string {
	switch {
	case f.Severity >= 7:
		return "high"
	case f.Severity >= 4:
		return "medium"
	}
	return "low"
}
