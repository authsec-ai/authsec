package services

import (
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
)

func TestGCPAlertTitles(t *testing.T) {
	const who = "Principal `deployer` (Google Cloud service account) "
	call := func(service, method, access string) agentruntime.Event {
		return agentruntime.Event{Provider: agentruntime.ProviderGCP, EventType: "GCPAudit", EventSource: "gcp:" + service + ".googleapis.com", EventName: method,
			AccountID: "p-1", PrincipalType: "ServiceAccount", PrincipalID: "bot@p-1.iam.gserviceaccount.com", Succeeded: true,
			RequestFacts: map[string]string{agentruntime.FactAccessChange: access}}
	}
	for _, c := range []struct {
		rule detect.ID
		e    agentruntime.Event
		want string
	}{
		{detect.D2, call("iam", "google.iam.admin.v1.CreateServiceAccountKey", ""), "created a service account key in project `p-1` (`google.iam.admin.v1.CreateServiceAccountKey`)"},
		{detect.D3, call("cloudresourcemanager", "SetIamPolicy", agentruntime.AccessPublic), "gave everyone access to a resource in project `p-1` (`SetIamPolicy`)"},
		{detect.D3, call("run", "google.cloud.run.v2.Services.SetIamPolicy", agentruntime.AccessOther), "changed who has access to a resource in project `p-1` (`google.cloud.run.v2.Services.SetIamPolicy`)"},
		{detect.D4, call("logging", "google.logging.v2.ConfigServiceV2.DeleteSink", ""), "deleted a log export (sink) in project `p-1` (`google.logging.v2.ConfigServiceV2.DeleteSink`)"},
		{detect.D4, call("cloudresourcemanager", "SetIamPolicy", agentruntime.AccessAdmin), "reduced audit logging in project `p-1` (`SetIamPolicy`)"},
		{detect.D4, call("logging", "google.logging.v2.ConfigServiceV2.CreateSink", ""), "created a log export (sink) in project `p-1` (`google.logging.v2.ConfigServiceV2.CreateSink`)"},
		{detect.RDormantKey, call("storage", "storage.objects.get", ""), "called `storage.objects.get` on project `p-1` with a service account key unused for 45 days or more"},
	} {
		detail := ""
		if c.rule == detect.D4 && detect.GCPSetsAccess(c.e) {
			detail = c.e.EventName + detect.GCPAuditReducedDetail
		}
		got := agentAlertTitle(agentTitleInput{Subject: agentruntime.Subject{Name: "deployer"}, Finding: detect.Finding{Detection: c.rule, Detail: detail}, Event: c.e})
		if got != who+c.want {
			t.Errorf("title\n%s\nwant\n%s", got, who+c.want)
		}
	}
}

func TestGCPKeyNewPlaceTitle(t *testing.T) {
	e := agentruntime.Event{Provider: agentruntime.ProviderGCP, EventSource: "gcp:storage.googleapis.com", EventName: "storage.objects.get", AccountID: "p-1",
		PrincipalType: "ServiceAccount", PrincipalID: "bot@p-1.iam.gserviceaccount.com", Succeeded: true,
		RequestFacts: map[string]string{agentruntime.FactCredentialID: "0a1b2c3d4e5f60718293"}}
	got := agentAlertTitle(agentTitleInput{Subject: agentruntime.Subject{Name: "deployer"}, Event: e, Finding: detect.Finding{Detection: detect.RKeyNewPlace,
		Detail: "succeeded: service account key 0a1b2c3d4e5f60718293 used from new client curl (storage.objects.get)"}})
	if !strings.HasPrefix(got, "Service account key `") || strings.Contains(got, "``") || !strings.Contains(got, "was used from a new client curl") {
		t.Error(got)
	}
	t.Log(got)
}

// A Google Cloud caller is looked up, and named when unknown, by its address.
func TestGCPCallerKeys(t *testing.T) {
	sa := agentruntime.Event{Provider: agentruntime.ProviderGCP, PrincipalType: "ServiceAccount", PrincipalID: "Bot@p-1.iam.gserviceaccount.com"}
	if a := alertSubjectAttribution(sa); a.How != attributionGCPEmail || a.ARN != "bot@p-1.iam.gserviceaccount.com" {
		t.Errorf("%+v", a)
	}
	person := agentruntime.Event{Provider: agentruntime.ProviderGCP, PrincipalType: "User", PrincipalID: "a@example.com"}
	if a := alertSubjectAttribution(person); a.How != "" {
		t.Errorf("%+v", a)
	}
	key, name, ok := unresolvedPrincipalKey(person)
	if !ok || key != "gcp:a@example.com" || name != "a@example.com" {
		t.Errorf("%q %q %v", key, name, ok)
	}
	if _, _, ok := unresolvedPrincipalKey(agentruntime.Event{Provider: agentruntime.ProviderGCP, PrincipalType: "GoogleService"}); ok {
		t.Error("Google's own action has a subject")
	}
	// A call a person adds to a case is the same subject as its alert.
	ws := uuid.New()
	c := agentCasePinnedCall{PrincipalType: "User", PrincipalID: "a@example.com", PrincipalARN: "a@example.com"}
	c.Provider, c.Principal = agentruntime.ProviderGCP, "a@example.com"
	if got, ok := c.caller(ws); !ok || got.IdentityID != unresolvedSubject(ws, uuid.Nil, key, "").IdentityID {
		t.Errorf("caller %+v", got)
	}
}
