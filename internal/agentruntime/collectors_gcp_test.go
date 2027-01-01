package agentruntime

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
)

const gcpKeyName = "//iam.googleapis.com/projects/p-1/serviceAccounts/bot@p-1.iam.gserviceaccount.com/keys/0a1b"

func gcpLog(log, auth, rest string) []byte {
	return []byte(fmt.Sprintf(`{"insertId":"i-1","logName":"projects/p-1/logs/cloudaudit.googleapis.com%%2F%s","timestamp":"2027-01-01T10:00:00.5Z",
		"resource":{"type":"project","labels":{"project_id":"p-1","location":"europe-west1"}},
		"protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","serviceName":"cloudresourcemanager.googleapis.com","methodName":"SetIamPolicy",
		"resourceName":"projects/p-1","authenticationInfo":%s,"requestMetadata":{"callerIp":"198.51.100.7","callerSuppliedUserAgent":"gcloud/1"},
		"request":{"secret":"do-not-keep"}%s}`, log, auth, rest))
}

func TestParseGCPRecord(t *testing.T) {
	const sa = `{"principalEmail":"Bot@p-1.iam.gserviceaccount.com","serviceAccountKeyName":"` + gcpKeyName + `"}`
	r := ParseGCPRecord(gcpLog("activity", sa, `,"status":{}}`))
	e := r.Event
	if r.Err != nil || r.Skipped || r.Container != "projects/p-1" {
		t.Fatalf("%+v", r)
	}
	if e.Provider != ProviderGCP || e.EventSource != "gcp:cloudresourcemanager.googleapis.com" || e.EventName != "SetIamPolicy" || e.EventCategory != GCPLogActivity ||
		e.PrincipalType != "ServiceAccount" || e.PrincipalID != "bot@p-1.iam.gserviceaccount.com" || e.AccountID != "p-1" || e.Region != "europe-west1" ||
		e.SourceIP != "198.51.100.7" || !e.Succeeded || e.ReadOnly == nil || *e.ReadOnly || e.RequestFacts[FactCredentialID] != "0a1b" || !strings.HasPrefix(e.EventID, "i-1@") {
		t.Errorf("%+v", e)
	}
	if strings.Contains(fmt.Sprintf("%+v", e), "do-not-keep") {
		t.Error("the request is kept")
	}
	if later := ParseGCPRecord([]byte(strings.Replace(string(gcpLog("activity", sa, "}")), "00.5Z", "00.6Z", 1))); later.Event.EventID == e.EventID {
		t.Error("one insertId at two times is two entries")
	}

	for _, c := range []struct {
		name, log, auth, rest string
		kind, code            string
		ok                    bool
	}{
		{"person", "activity", `{"principalEmail":"a@example.com"}`, "}", "User", "", true},
		{"federated", "activity", `{"principalSubject":"principal://iam.googleapis.com/x"}`, "}", "Federated", "", true},
		{"nobody", "data_access", `{}`, "}", "", "", true},
		{"Google", "system_event", `{"principalEmail":"system@google.com"}`, "}", "GoogleService", "", true},
		{"refused", "activity", sa, `,"status":{"code":7}}`, "ServiceAccount", "PERMISSION_DENIED", false},
		{"failed", "activity", sa, `,"status":{"code":5}}`, "ServiceAccount", "NOT_FOUND", false},
		{"odd code", "activity", sa, `,"status":{"code":99}}`, "ServiceAccount", "UNKNOWN", false},
		{"started", "activity", sa, `},"operation":{"id":"o","first":true}`, "ServiceAccount", "", false},
		{"ended", "activity", sa, `},"operation":{"id":"o","last":true}`, "ServiceAccount", "", true},
		{"at once", "activity", sa, `},"operation":{"id":"o","first":true,"last":true}`, "ServiceAccount", "", true},
	} {
		e := ParseGCPRecord(gcpLog(c.log, c.auth, c.rest)).Event
		if e.PrincipalType != c.kind || e.ErrorCode != c.code || e.Succeeded != c.ok || e.AuthorizationDenied != (c.code == "PERMISSION_DENIED") || e.EventID == "" {
			t.Errorf("%s: %+v", c.name, e)
		}
	}
	for name, raw := range map[string]string{
		"another log":  strings.Replace(string(gcpLog("activity", sa, "}")), "cloudaudit.googleapis.com", "run.googleapis.com", 1),
		"another type": strings.Replace(string(gcpLog("activity", sa, "}")), "audit.AuditLog", "other.Thing", 1),
	} {
		if r := ParseGCPRecord([]byte(raw)); !r.Skipped || r.Err != nil {
			t.Errorf("%s: %+v", name, r)
		}
	}
	for _, drop := range []string{`"insertId":"i-1",`, `"methodName":"SetIamPolicy",`, `"timestamp":"2027-01-01T10:00:00.5Z",`} {
		if r := ParseGCPRecord([]byte(strings.Replace(string(gcpLog("activity", sa, "}")), drop, "", 1))); r.Err == nil {
			t.Errorf("accepted without %s", drop)
		}
	}
}

func TestGCPAccessChange(t *testing.T) {
	for deltas, want := range map[string]string{
		``: "",
		`{"action":"REMOVE","role":"roles/owner","member":"user:a"}`:                                                             AccessRemoved,
		`{"action":"ADD","role":"roles/viewer","member":"user:a"}`:                                                               AccessOther,
		`{"action":"ADD","role":"roles/storage.objectViewer","member":"allUsers"}`:                                               AccessPublic,
		`{"action":"ADD","role":"roles/viewer","member":"allAuthenticatedUsers"}`:                                                AccessPublic,
		`{"action":"ADD","role":"roles/owner","member":"user:a"}`:                                                                AccessAdmin,
		`{"action":"ADD","role":"roles/iam.serviceAccountTokenCreator","member":"user:a"}`:                                       AccessAdmin,
		`{"action":"ADD","role":"roles/storage.admin","member":"user:a"},{"action":"REMOVE","role":"roles/v","member":"user:b"}`: AccessAdmin,
	} {
		e := ParseGCPRecord(gcpLog("activity", `{}`, `,"serviceData":{"policyDelta":{"bindingDeltas":[`+deltas+`]}}}`)).Event
		if got := e.RequestFacts[FactAccessChange]; got != want {
			t.Errorf("%s: %q, want %q", deltas, got, want)
		}
	}
}

func TestGCPAuditConfigChange(t *testing.T) {
	for deltas, want := range map[string]string{
		`{"action":"REMOVE","service":"allServices","logType":"DATA_READ"}`:                           LoggingEffectWeakens,
		`{"action":"ADD","service":"allServices","exemptedMember":"user:a","logType":"DATA_READ"}`:    LoggingEffectWeakens,
		`{"action":"ADD","service":"allServices","logType":"DATA_READ"}`:                              "",
		`{"action":"REMOVE","service":"allServices","exemptedMember":"user:a","logType":"DATA_READ"}`: "",
	} {
		e := ParseGCPRecord(gcpLog("activity", `{}`, `,"serviceData":{"policyDelta":{"auditConfigDeltas":[`+deltas+`]}}}`)).Event
		if got := e.RequestFacts[FactLoggingEffect]; got != want {
			t.Errorf("%s: %q, want %q", deltas, got, want)
		}
	}
}

// Only Google's own agents: an account of a customer can't pass for one.
func TestGCPServiceAgents(t *testing.T) {
	for who, want := range map[string]string{
		"service-123@compute-system.iam.gserviceaccount.com": "GoogleService",
		"service-123@gcp-sa-pubsub.iam.gserviceaccount.com":  "GoogleService",
		"123@cloudservices.gserviceaccount.com":              "GoogleService",
		"service-123@my-project.iam.gserviceaccount.com":     "ServiceAccount",
		"bot@compute-system.iam.gserviceaccount.com":         "ServiceAccount",
		"123@cloudbuild.gserviceaccount.com":                 "ServiceAccount",
		"123-compute@developer.gserviceaccount.com":          "ServiceAccount",
	} {
		if e := ParseGCPRecord(gcpLog("activity", `{"principalEmail":"`+who+`"}`, "}")).Event; e.PrincipalType != want || e.PrincipalID != who {
			t.Errorf("%s: %s %s", who, e.PrincipalType, e.PrincipalID)
		}
	}
}

func TestSplitPubSubBody(t *testing.T) {
	if raw, err := SplitPubSubBody([]byte(`{"message":{"data":"` + base64.StdEncoding.EncodeToString([]byte(`{"a":1}`)) + `","messageId":"1"},"subscription":"s"}`)); err != nil || string(raw) != `{"a":1}` {
		t.Errorf("%s %v", raw, err)
	}
	// A subscription with payload unwrapping on sends the entry itself.
	if raw, err := SplitPubSubBody([]byte(`{"logName":"projects/p/logs/x"}`)); err != nil || string(raw) != `{"logName":"projects/p/logs/x"}` {
		t.Errorf("%s %v", raw, err)
	}
	for _, bad := range []string{``, `[]`, `{}`, `{"message":{}}`, `{"message":{"data":"%%"}}`} {
		if _, err := SplitPubSubBody([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
