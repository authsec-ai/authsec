package detect

import (
	"encoding/json"
	"testing"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

func azActivity(t *testing.T, op, result, appID string) agentruntime.Event {
	t.Helper()
	return azParse(t, `{"time":"2026-11-24T10:00:00Z","resourceId":"/SUBSCRIPTIONS/S-1/providers/x","operationName":"`+op+`","category":"Administrative",
		"resultType":"`+result+`","identity":{"claims":{"http://schemas.microsoft.com/identity/claims/objectidentifier":"oid-1","appid":"`+appID+`",
		"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn":"alice@example.com"}}}`)
}

func azAudit(t *testing.T, op, resultType, result, by string) agentruntime.Event {
	t.Helper()
	return azParse(t, `{"time":"2026-11-24T10:00:00Z","operationName":"`+op+`","category":"AuditLogs","resultType":"`+resultType+`",
		"properties":{"id":"a-1","result":"`+result+`","initiatedBy":`+by+`}}`)
}

func azParse(t *testing.T, raw string) agentruntime.Event {
	t.Helper()
	r := agentruntime.ParseAzureRecord(json.RawMessage(raw))
	if r.Err != nil {
		t.Fatal(r.Err)
	}
	return r.Event
}

const azUser = `{"user":{"id":"oid-1","userPrincipalName":"alice@example.com"}}`

func azEval(e agentruntime.Event, x EvalContext) []Finding {
	return EvaluateCtx(DefaultConfig(), established(), e, t0, x)
}

func TestAzureChanges(t *testing.T) {
	for _, c := range []struct {
		e   agentruntime.Event
		id  ID
		sev string
	}{
		{azActivity(t, "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE", "Success", "app-1"), D3, SeverityMedium},
		{azActivity(t, "Microsoft.Authorization/roleDefinitions/write", "Succeeded", "app-1"), D3, SeverityHigh},
		{azActivity(t, "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/DELETE", "Success", "app-1"), D4, SeverityHigh},
		{azActivity(t, "MICROSOFT.MANAGEDIDENTITY/USERASSIGNEDIDENTITIES/FEDERATEDIDENTITYCREDENTIALS/WRITE", "Success", "app-1"), D2, SeverityHigh},
		{azAudit(t, "Add member to role", "", "success", azUser), D3, SeverityHigh},
		{azAudit(t, "Add service principal credentials", "Success", "", azUser), D2, SeverityHigh},
		{azAudit(t, "Update application – Certificates and secrets management ", "", "success", azUser), D2, SeverityHigh},
		{azAudit(t, "Consent to application", "", "success", azUser), D3, SeverityMedium},
		{azAudit(t, "Update Conditional Access policy", "", "success", azUser), D3, SeverityMedium},
	} {
		fs := azEval(c.e, EvalContext{Unresolved: true})
		if len(fs) != 1 || fs[0].Detection != c.id || fs[0].Severity != c.sev {
			t.Errorf("%s: %+v, want %s %s", c.e.EventName, fs, c.id, c.sev)
		}
	}
}

func TestAzureRaisesNothing(t *testing.T) {
	const assign = "Microsoft.Authorization/roleAssignments/write"
	aws := azActivity(t, assign, "Success", "")
	aws.Provider = agentruntime.ProviderAWS
	k8s := azActivity(t, assign, "Success", "")
	k8s.Provider = agentruntime.ProviderK8s
	swapped := azAudit(t, assign, "", "success", azUser) // an activity-log name in the audit log
	for name, e := range map[string]agentruntime.Event{
		"started, not finished": azActivity(t, assign, "Start", ""), "accepted, not finished": azActivity(t, assign, "Accept", ""),
		"failed": azActivity(t, assign, "Failure", ""), "no outcome": azActivity(t, assign, "", ""),
		"audit failed in properties": azAudit(t, "Add member to role", "", "failure", azUser),
		"audit timed out":            azAudit(t, "Add member to role", "", "timeout", azUser),
		"audit failed, disagreeing":  azAudit(t, "Add member to role", "Success", "failure", azUser),
		"audit no outcome":           azAudit(t, "Add member to role", "", "", azUser),
		"a read":                     azActivity(t, "Microsoft.Authorization/roleAssignments/read", "Success", ""),
		"another provider":           aws, "kubernetes": k8s, "wrong log": swapped,
	} {
		if fs := azEval(e, EvalContext{}); len(fs) != 0 {
			t.Errorf("%s: %+v", name, fs)
		}
	}
	cfg := DefaultConfig()
	cfg.Disabled = map[ID]bool{D3: true}
	if fs := EvaluateCtx(cfg, established(), azActivity(t, assign, "Success", ""), t0, EvalContext{}); len(fs) != 0 {
		t.Errorf("a rule that is off: %+v", fs)
	}
}

func TestAzureLoweredNeverHidden(t *testing.T) {
	own := EvalContext{AzureOwnApp: func(e agentruntime.Event) bool { return e.RequestFacts[agentruntime.FactAppID] == "ours" }}
	pim := `{"app":{"displayName":"MS-PIM"}}`
	for name, c := range map[string]struct {
		e   agentruntime.Event
		sev string
	}{
		"our app assigns a role":   {azActivity(t, "Microsoft.Authorization/roleAssignments/write", "Success", "ours"), SeverityLow},
		"another app does":         {azActivity(t, "Microsoft.Authorization/roleAssignments/write", "Success", "theirs"), SeverityMedium},
		"our app defines a role":   {azActivity(t, "Microsoft.Authorization/roleDefinitions/write", "Success", "ours"), SeverityHigh},
		"an activation":            {azAudit(t, "Add member to role", "", "success", pim), SeverityMedium},
		"a person named like it":   {azAudit(t, "Add member to role", "", "success", `{"user":{"id":"u","userPrincipalName":"MS-PIM"}}`), SeverityHigh},
		"PIM grants an app a role": {azAudit(t, "Add app role assignment to service principal", "", "success", pim), SeverityHigh},
		"made eligible for good":   {azAudit(t, "Add eligible member to role in PIM completed (permanent)", "", "success", azUser), SeverityHigh},
	} {
		if fs := azEval(c.e, own); len(fs) != 1 || fs[0].Detection != D3 || fs[0].Severity != c.sev {
			t.Errorf("%s: %+v, want D3 %s", name, fs, c.sev)
		}
	}
}
