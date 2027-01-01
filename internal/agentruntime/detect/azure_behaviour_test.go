package detect

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

const azSub = "11111111-2222-3333-4444-555555555555"

func azChange(t *testing.T, op, result, sub string) agentruntime.Event {
	t.Helper()
	return azParse(t, `{"time":"2026-11-24T10:00:00Z","resourceId":"/SUBSCRIPTIONS/`+sub+`/providers/x","operationName":"`+op+`","category":"Administrative",
		"resultType":"`+result+`","identity":{"claims":{"http://schemas.microsoft.com/identity/claims/objectidentifier":"oid-1","appid":"app-1","idtyp":"app"}}}`)
}

// azAgent is an agent that changed storage accounts in azSub for ten days.
func azAgent() *Baseline {
	b := NewBaseline(t0.Add(-40 * 24 * time.Hour))
	b.KnowKey("azure-activity:"+azSub, t0.Add(-10*24*time.Hour))
	b.Know(KindAction, "azure:microsoft.storage:microsoft.storage/storageaccounts/write")
	return b
}

func TestAzureUnusualAction(t *testing.T) {
	const other = "99999999-2222-3333-4444-555555555555"
	for _, c := range []struct {
		op, result, sub string
		ai, want        bool
	}{
		{"MICROSOFT.STORAGE/STORAGEACCOUNTS/DELETE", "Success", azSub, true, true},
		{"MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTKEYS/ACTION", "Success", azSub, true, true},
		{"Microsoft.Web/sites/config/list/action", "Success", azSub, true, true},
		{"Microsoft.Web/sites/publishxml/Action", "Success", azSub, true, true},
		{"Microsoft.ContainerService/managedClusters/listClusterAdminCredential/action", "Success", azSub, true, true},
		{"Microsoft.Compute/virtualMachines/write", "Success", azSub, true, true},
		{"Microsoft.Storage/storageAccounts/write", "Success", azSub, true, false},              // usual
		{"Microsoft.Storage/storageAccounts/blobServices/write", "Success", azSub, true, false}, // a service it uses
		{"Microsoft.Compute/virtualMachines/start/action", "Success", azSub, true, false},       // no class
		{"Microsoft.Storage/storageAccounts/delete", "Start", azSub, true, false},
		{"Microsoft.Storage/storageAccounts/delete", "Failure", azSub, true, false},
		{"Microsoft.Storage/storageAccounts/delete", "Success", other, true, false}, // a subscription seen for the first time
		{"Microsoft.Storage/storageAccounts/delete", "Success", azSub, false, false},
		{"Microsoft.Authorization/roleAssignments/write", "Success", azSub, true, false}, // D3 says it
	} {
		got := has(EvaluateCtx(DefaultConfig(), azAgent(), azChange(t, c.op, c.result, c.sub), t0, EvalContext{AI: c.ai}), RUnusualAction)
		if got != c.want {
			t.Errorf("%s %s sub=%s ai=%v: %v, want %v", c.op, c.result, c.sub[:2], c.ai, got, c.want)
		}
	}
	b := azAgent()
	del := azChange(t, "MICROSOFT.STORAGE/STORAGEACCOUNTS/DELETE", "Success", azSub)
	own := EvalContext{AI: true, AzureOwnApp: func(agentruntime.Event) bool { return true }}
	if has(EvaluateCtx(DefaultConfig(), b, del, t0, own), RUnusualAction) {
		t.Error("AuthSec's own app")
	}
	if !has(EvaluateCtx(DefaultConfig(), b, del, t0, EvalContext{AI: true}), RUnusualAction) ||
		has(EvaluateCtx(DefaultConfig(), b, del, t0, EvalContext{AI: true}), RUnusualAction) {
		t.Error("the same deletion must be reported once")
	}
}

func azSignIn(t *testing.T, at time.Time, kind, code string) agentruntime.Event {
	t.Helper()
	return azParse(t, fmt.Sprintf(`{"time":%q,"operationName":"Sign-in activity","category":"ServicePrincipalSignInLogs","resultType":%q,
		"properties":{"id":"s-%d","servicePrincipalId":"oid-1","appId":"app-1","ipAddress":"198.51.100.1","servicePrincipalCredentialKeyId":"cred-1",
		"clientCredentialType":%q}}`, at.Format(time.RFC3339), code, at.Unix(), kind))
}

func TestAzureDormantCredential(t *testing.T) {
	read := EvalContext{AzureSignInsRead: func(time.Time) bool { return true }}
	day := 24 * time.Hour
	eval := func(b *Baseline, x EvalContext, kind, code string, at time.Time) bool {
		return has(EvaluateCtx(DefaultConfig(), b, azSignIn(t, at, kind, code), at, x), RDormantKey)
	}
	used := func() *Baseline {
		b := NewBaseline(t0.Add(-90 * day))
		b.KnowKeyRow(KindKeyUA, "entra:cred-1|sign-in", t0.Add(-80*day), t0.Add(-46*day))
		return b
	}
	if !eval(used(), read, "clientSecret", "0", t0) || !eval(used(), read, "", "0", t0) || !eval(used(), read, "certificate", "7000222", t0) {
		t.Error("a credential unused for 46 days")
	}
	for name, x := range map[string]EvalContext{
		"logs not known to have arrived": {},
		"a break in the logs":            {AzureSignInsRead: func(time.Time) bool { return false }},
		"Microsoft's app":                {AzureSignInsRead: read.AzureSignInsRead, VendorApp: true},
	} {
		if eval(used(), x, "clientSecret", "0", t0) {
			t.Error(name)
		}
	}
	for _, kind := range []string{"managedIdentity", "federatedIdentityCredential"} {
		if eval(used(), read, kind, "0", t0) {
			t.Error(kind)
		}
	}
	if eval(used(), read, "clientSecret", "0", t0.Add(-5*day)) {
		t.Error("41 days")
	}
	b := used()
	if !eval(b, read, "clientSecret", "7000215", t0) || eval(b, read, "clientSecret", "7000215", t0.Add(day)) || eval(b, read, "clientSecret", "0", t0.Add(2*day)) {
		t.Error("one awakening must speak once")
	}
	// A retry loop must not read the stored logs each time.
	asked := 0
	count := EvalContext{AzureSignInsRead: func(time.Time) bool { asked++; return true }}
	for b, i := used(), 0; i < 5; i++ {
		eval(b, count, "clientSecret", "7000222", t0.Add(time.Duration(i)*time.Minute))
	}
	if asked != 1 {
		t.Errorf("the logs were read %d times for 5 tries", asked)
	}
	// The use is stored as KnowKeyRow reads it back.
	b = NewBaseline(t0)
	eval(b, read, "clientSecret", "0", t0)
	stored := NewBaseline(t0)
	for _, c := range b.Changes() {
		if strings.HasPrefix(c.Key, "entra:") {
			stored.KnowKeyRow(c.Kind, c.Key, c.First, c.Last)
		}
	}
	if !eval(stored, read, "clientSecret", "0", t0.Add(46*day)) {
		t.Error("the last use was not stored")
	}
}

func azGraph(t *testing.T, at time.Time, token, who, ip, ua string, code int) agentruntime.Event {
	t.Helper()
	return azParse(t, fmt.Sprintf(`{"time":%q,"operationName":"Microsoft Graph Activity","category":"MicrosoftGraphActivityLogs","resultSignature":"%d",
		"properties":{"requestId":"r-%d-%s","signInActivityId":%q,%s,"appId":"app-1","ipAddress":%q,"userAgent":%q,"requestMethod":"GET",
		"requestUri":"https://graph.microsoft.com/v1.0/users/private-name","responseStatusCode":%d}}`, at.Format(time.RFC3339), code, at.Unix(), ip, token, who, ip, ua, code))
}

func TestAzureTokenTwoPlaces(t *testing.T) {
	const app, user = `"servicePrincipalId":"oid-1"`, `"userId":"oid-1"`
	for name, c := range map[string]struct {
		token, who, ip, ua string
		code               int
		after              time.Duration
		x                  EvalContext
		want               bool
	}{
		"another network and client": {"tok", app, "203.0.113.9", "curl/8", 200, 5 * time.Minute, EvalContext{}, true},
		"refused by permission":      {"tok", app, "203.0.113.9", "curl/8", 403, 5 * time.Minute, EvalContext{}, true},
		"token refused":              {"tok", app, "203.0.113.9", "curl/8", 401, 5 * time.Minute, EvalContext{}, false},
		"same client":                {"tok", app, "203.0.113.9", "python-requests/2.32", 200, 5 * time.Minute, EvalContext{}, false},
		"same network":               {"tok", app, "198.51.100.7", "curl/8", 200, 5 * time.Minute, EvalContext{}, false},
		"IPv6":                       {"tok", app, "2001:db8::1", "curl/8", 200, 5 * time.Minute, EvalContext{}, false},
		"private address":            {"tok", app, "10.0.0.4", "curl/8", 200, 5 * time.Minute, EvalContext{}, false},
		"another token":              {"TOK", app, "203.0.113.9", "curl/8", 200, 5 * time.Minute, EvalContext{}, false},
		"too late":                   {"tok", app, "203.0.113.9", "curl/8", 200, 16 * time.Minute, EvalContext{}, false},
		"a person":                   {"tok", user, "203.0.113.9", "curl/8", 200, 5 * time.Minute, EvalContext{}, false},
		"Microsoft's app":            {"tok", app, "203.0.113.9", "curl/8", 200, 5 * time.Minute, EvalContext{VendorApp: true}, false},
	} {
		b := established()
		EvaluateCtx(DefaultConfig(), b, azGraph(t, t0, "tok", c.who, "198.51.100.1", "python-requests/2.31", 200), t0, c.x)
		e := azGraph(t, t0.Add(c.after), c.token, c.who, c.ip, c.ua, c.code)
		fs := EvaluateCtx(DefaultConfig(), b, e, t0, c.x)
		if has(fs, RSessionPlaces) != c.want {
			t.Errorf("%s: %+v", name, fs)
		}
		if c.want && (len(fs) != 1 || len(fs[0].Cites) != 2 || has(EvaluateCtx(DefaultConfig(), b, e, t0, c.x), RSessionPlaces)) {
			t.Errorf("%s: must cite both calls and speak once: %+v", name, fs)
		}
		if s := fmt.Sprintf("%+v", e); strings.Contains(s, "private-name") {
			t.Errorf("the request's URL reached the event: %s", s)
		}
	}
}

func has(fs []Finding, id ID) bool {
	for _, f := range fs {
		if f.Detection == id {
			return true
		}
	}
	return false
}
