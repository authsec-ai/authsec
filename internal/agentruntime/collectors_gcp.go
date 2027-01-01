package agentruntime

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Google Cloud audit logs, as a log sink exports them to Pub/Sub and a push
// subscription delivers them: one LogEntry per message.

// Facts of a Google Cloud record. FactCredentialID holds the id of the service
// account key a call was signed with.
const (
	// FactAccessChange is what a SetIamPolicy record says it granted:
	// AccessPublic, AccessAdmin, AccessOther or AccessRemoved; absent when the
	// record doesn't list its changes.
	FactAccessChange = "access_change"

	AccessPublic  = "public"  // to everyone on the internet, or everyone with a Google account
	AccessAdmin   = "admin"   // a role that administers, or acts as another identity
	AccessOther   = "other"   // any other role
	AccessRemoved = "removed" // access was only taken away
)

// GCPLogActivity and GCPLogData are Event.EventCategory of the two audit logs
// the rules read.
const (
	GCPLogActivity = "activity"
	GCPLogData     = "data_access"
)

// GCPRecord is one parsed LogEntry.
type GCPRecord struct {
	Event Event
	// Container is "projects/<id>", "folders/<id>", "organizations/<id>" or
	// "billingAccounts/<id>": whose log the entry is from.
	Container string
	Skipped   bool // a log entry that is not an audit log
	Err       error
}

type gcpEntry struct {
	InsertID  string `json:"insertId"`
	LogName   string `json:"logName"`
	Timestamp string `json:"timestamp"`
	Resource  struct {
		Labels map[string]any `json:"labels"`
	} `json:"resource"`
	Operation *struct {
		Last bool `json:"last"`
	} `json:"operation"`
	Payload struct {
		Type         string `json:"@type"`
		ServiceName  string `json:"serviceName"`
		MethodName   string `json:"methodName"`
		ResourceName string `json:"resourceName"`
		Status       struct {
			Code int `json:"code"`
		} `json:"status"`
		Authentication struct {
			PrincipalEmail        string `json:"principalEmail"`
			PrincipalSubject      string `json:"principalSubject"`
			ServiceAccountKeyName string `json:"serviceAccountKeyName"`
		} `json:"authenticationInfo"`
		Request struct {
			CallerIP  string `json:"callerIp"`
			UserAgent string `json:"callerSuppliedUserAgent"`
		} `json:"requestMetadata"`
		ServiceData struct {
			PolicyDelta struct {
				Bindings []struct {
					Action string `json:"action"`
					Role   string `json:"role"`
					Member string `json:"member"`
				} `json:"bindingDeltas"`
				AuditConfigs []struct {
					Action         string `json:"action"`
					ExemptedMember string `json:"exemptedMember"`
				} `json:"auditConfigDeltas"`
			} `json:"policyDelta"`
		} `json:"serviceData"`
	} `json:"protoPayload"`
}

// SplitPubSubBody is the message a Pub/Sub push request carries, which is the
// whole body when the subscription has payload unwrapping on.
func SplitPubSubBody(body []byte) (json.RawMessage, error) {
	var env struct {
		LogName string `json:"logName"`
		Message struct {
			Data string `json:"data"`
		} `json:"message"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, ErrCollectorBody
	}
	if env.Message.Data == "" {
		if env.LogName != "" {
			return body, nil
		}
		return nil, ErrCollectorBody
	}
	raw, err := base64.StdEncoding.DecodeString(env.Message.Data)
	if err != nil {
		return nil, ErrCollectorBody
	}
	return raw, nil
}

// gcpCodes name the google.rpc.Code values of AuditLog.status.
var gcpCodes = []string{"", "CANCELLED", "UNKNOWN", "INVALID_ARGUMENT", "DEADLINE_EXCEEDED", "NOT_FOUND", "ALREADY_EXISTS",
	"PERMISSION_DENIED", "RESOURCE_EXHAUSTED", "FAILED_PRECONDITION", "ABORTED", "OUT_OF_RANGE", "UNIMPLEMENTED", "INTERNAL",
	"UNAVAILABLE", "DATA_LOSS", "UNAUTHENTICATED"}

// ParseGCPRecord normalises one LogEntry holding an AuditLog. The request, the
// response and the free-text status message are not read.
func ParseGCPRecord(raw json.RawMessage) GCPRecord {
	var r gcpEntry
	if err := json.Unmarshal(raw, &r); err != nil {
		return GCPRecord{Err: err}
	}
	container, log, ok := strings.Cut(r.LogName, "/logs/")
	log, err := url.PathUnescape(log)
	log, audit := strings.CutPrefix(log, "cloudaudit.googleapis.com/")
	if !ok || err != nil || !audit || r.Payload.Type != "type.googleapis.com/google.cloud.audit.AuditLog" {
		return GCPRecord{Skipped: true}
	}
	p := r.Payload
	t, err := time.Parse(time.RFC3339Nano, r.Timestamp)
	if err != nil || r.InsertID == "" || p.MethodName == "" || p.ServiceName == "" {
		return GCPRecord{Err: errors.New("gcp record: missing or bad insertId, timestamp, serviceName or methodName")}
	}
	e := Event{
		// An insertId is unique only with its log and its time.
		EventID:     r.InsertID + "@" + RawHash([]byte(r.LogName + "|" + t.UTC().Format(time.RFC3339Nano)))[:16],
		EventTime:   t.UTC(),
		EventSource: "gcp:" + strings.ToLower(clip(p.ServiceName)), EventName: clip(p.MethodName),
		EventType: "GCPAudit", EventCategory: clip(log),
		SourceIP: clip(p.Request.CallerIP), UserAgent: clip(p.Request.UserAgent),
		Provider: ProviderGCP, RawHash: RawHash(raw),
	}
	setFact := func(k, v string) {
		if v = strings.TrimSpace(v); v != "" {
			if e.RequestFacts == nil {
				e.RequestFacts = map[string]string{}
			}
			e.RequestFacts[k] = clip(v)
		}
	}
	label := func(names ...string) string {
		for _, n := range names {
			if s, _ := r.Resource.Labels[n].(string); s != "" {
				return s
			}
		}
		return ""
	}
	if e.AccountID = label("project_id"); e.AccountID == "" {
		_, e.AccountID, _ = strings.Cut(container, "/")
	}
	e.AccountID = clip(e.AccountID)
	e.Region = clip(label("location", "region", "zone"))

	a := p.Authentication
	email := strings.ToLower(strings.TrimSpace(a.PrincipalEmail))
	switch {
	case log == "system_event":
		e.PrincipalType = "GoogleService"
	case gcpServiceAgentRe.MatchString(email):
		e.PrincipalType, e.PrincipalID = "GoogleService", clip(email)
	case strings.HasSuffix(email, ".gserviceaccount.com"):
		e.PrincipalType, e.PrincipalID = "ServiceAccount", clip(email)
		if _, key, ok := strings.Cut(a.ServiceAccountKeyName, "/keys/"); ok {
			setFact(FactCredentialID, key)
		}
	case email != "":
		e.PrincipalType, e.PrincipalID = "User", clip(email)
	case a.PrincipalSubject != "":
		e.PrincipalType, e.PrincipalID = "Federated", clip(strings.TrimSpace(a.PrincipalSubject))
	}
	e.PrincipalARN = e.PrincipalID
	if p.ResourceName != "" {
		e.Resources = []string{clip(p.ResourceName)}
	}
	if log == GCPLogActivity {
		ro := false
		e.ReadOnly = &ro
	}

	switch code := p.Status.Code; {
	case code > 0 && code < len(gcpCodes):
		e.ErrorCode = gcpCodes[code]
	case code != 0:
		e.ErrorCode = "UNKNOWN"
	}
	e.AuthorizationDenied = e.ErrorCode == "PERMISSION_DENIED"
	// A long-running operation is logged when it starts and when it ends; only
	// the end says how it went.
	e.Succeeded = e.ErrorCode == "" && (r.Operation == nil || r.Operation.Last)

	change := ""
	for _, b := range p.ServiceData.PolicyDelta.Bindings {
		got := AccessRemoved
		if !strings.EqualFold(b.Action, "REMOVE") {
			got = gcpGrant(b.Role, b.Member)
		}
		if gcpGrantRank[got] > gcpGrantRank[change] {
			change = got
		}
	}
	setFact(FactAccessChange, change)
	for _, a := range p.ServiceData.PolicyDelta.AuditConfigs {
		// An exemption is the one entry whose removal logs more.
		if strings.EqualFold(a.Action, "REMOVE") == (a.ExemptedMember == "") {
			setFact(FactLoggingEffect, LoggingEffectWeakens)
		}
	}
	return GCPRecord{Event: e, Container: clip(container)}
}

// gcpServiceAgentRe matches the accounts Google's own services act as. Their
// behaviour is not the customer's to explain, so only the risky changes they
// make are reported. Cloud Build's, Compute's and App Engine's accounts run the
// customer's code and are not here.
var gcpServiceAgentRe = regexp.MustCompile(`^(service-[0-9]+@(gcp-sa-[a-z0-9-]+|gcp-gae-service|gae-api-prod|compute-system|container-engine-robot|` +
	`containerregistry|container-analysis|serverless-robot-prod|gcf-admin-robot|gs-project-accounts|dataproc-accounts|dataflow-service-producer-prod|` +
	`cloudcomposer-accounts|cloud-filer|cloud-redis|cloud-memcache-sa|cloud-ml|cloud-tpu|dlp-api|firebase-rules|security-center-api|` +
	`service-networking|service-consumer-management|remotebuildexecution)\.iam|[0-9]+@cloudservices)\.gserviceaccount\.com$`)

var gcpGrantRank = map[string]int{AccessRemoved: 1, AccessOther: 2, AccessAdmin: 3, AccessPublic: 4}

// gcpGrant classifies one role given to one member.
func gcpGrant(role, member string) string {
	if member == "allUsers" || member == "allAuthenticatedUsers" {
		return AccessPublic
	}
	name := strings.ToLower(role[strings.LastIndex(role, "/")+1:])
	switch name {
	case "owner", "editor", "iam.serviceaccountuser", "iam.serviceaccounttokencreator", "iam.workloadidentityuser":
		return AccessAdmin
	}
	if strings.Contains(name, "admin") {
		return AccessAdmin
	}
	return AccessOther
}
