package services

import (
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
)

func TestAzureAlertTitles(t *testing.T) {
	user := agentruntime.Event{Provider: agentruntime.ProviderAzure, EventType: "AzureActivity", EventName: "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE",
		EventSource: "azure:microsoft.authorization", AccountID: "tenant-1", Resources: []string{"/SUBSCRIPTIONS/S-1/providers/x"},
		PrincipalType: "User", PrincipalID: "OID-1", PrincipalARN: "alice@example.com", Succeeded: true}
	key, name, ok := unresolvedPrincipalKey(user)
	if !ok || key != "azure:oid-1" || name != "alice@example.com" {
		t.Fatalf("key %q name %q", key, name)
	}
	in := agentTitleInput{Subject: agentruntime.Subject{Label: AgentAlertLabelUnresolved, Name: name}, Finding: detect.Finding{Detection: detect.D3}, Event: user}
	const want = "Unknown principal `alice@example.com` (Microsoft Entra user, not in AuthSec's inventory) assigned an Azure role in subscription `s-1` (`MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE`)"
	if got := agentAlertTitle(in); got != want {
		t.Errorf("title\n%s\nwant\n%s", got, want)
	}
	app := user
	app.EventType, app.EventSource, app.EventName = "AzureAudit", "azure:entra-audit", "Add service principal credentials"
	app.PrincipalType, app.AccountID, app.Resources = "ServicePrincipal", "", nil
	in.Subject, in.Event = agentruntime.Subject{Name: "deployer"}, app
	if got := agentAlertTitle(in); got != "Principal `deployer` (Microsoft Entra service principal) added credentials to a service principal (`Add service principal credentials`)" {
		t.Errorf("title %s", got)
	}
	// An operation with no phrase is named as it is.
	app.EventName = "Delete group"
	in.Event = app
	if got := agentAlertTitle(in); !strings.HasSuffix(got, "called `azure:entra-audit:Delete group`") {
		t.Errorf("title %s", got)
	}
}

// The rules shared with AWS name Azure's credentials, not AWS's.
func TestAzureBehaviourAlertTitles(t *testing.T) {
	const who = "Principal `deployer` (Microsoft Entra service principal) "
	sign := agentruntime.Event{Provider: agentruntime.ProviderAzure, EventType: "AzureSignIn", EventSource: "azure:entra-signin", EventName: "Sign-in activity",
		PrincipalType: "ServicePrincipal", PrincipalID: "oid-1", Succeeded: true}
	failed := sign
	failed.Succeeded, failed.ErrorCode = false, "7000215"
	graph := sign
	graph.EventType, graph.EventSource, graph.EventName = "AzureGraph", "azure:microsoft.graph", "GET request"
	change := sign
	change.EventType, change.EventSource, change.EventName = "AzureActivity", "azure:microsoft.storage", "MICROSOFT.STORAGE/STORAGEACCOUNTS/DELETE"
	change.Resources = []string{"/subscriptions/s-1/providers/x"}
	for _, c := range []struct {
		rule detect.ID
		e    agentruntime.Event
		want string
	}{
		{detect.RDormantKey, sign, "signed in to Microsoft Entra (`Sign-in activity`) with a client secret or certificate unused for 45 days or more"},
		{detect.RDormantKey, failed, "tried to sign in to Microsoft Entra and it failed (7000215) with a client secret or certificate unused for 45 days or more"},
		{detect.RSessionPlaces, graph, "made a `GET request` to Microsoft Graph with an access token also in use from another network and client"},
		{detect.RUnusualAction, change, "called `MICROSOFT.STORAGE/STORAGEACCOUNTS/DELETE` on subscription `s-1`, which this agent had not done before"},
	} {
		got := agentAlertTitle(agentTitleInput{Subject: agentruntime.Subject{Name: "deployer"}, Finding: detect.Finding{Detection: c.rule}, Event: c.e})
		if got != who+c.want {
			t.Errorf("title\n%s\nwant\n%s", got, who+c.want)
		}
	}
}

// A call a person adds to a case is the same subject as its alert.
func TestAzureCaseCallerIsTheAlertSubject(t *testing.T) {
	ws := uuid.New()
	c := agentCasePinnedCall{PrincipalType: "User", PrincipalID: "OID-1", PrincipalARN: "alice@example.com"}
	c.Provider, c.Principal = agentruntime.ProviderAzure, "OID-1"
	got, ok := c.caller(ws)
	if want := unresolvedSubject(ws, uuid.Nil, "azure:oid-1", ""); !ok || got.IdentityID != want.IdentityID || got.SubjectName != "alice@example.com" {
		t.Errorf("caller %+v", got)
	}
}
