package detect

import (
	"testing"
	"time"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

const gcpBot = "bot@p-1.iam.gserviceaccount.com"

func gcpCall(service, method string, at time.Time) agentruntime.Event {
	return agentruntime.Event{Provider: agentruntime.ProviderGCP, EventID: method + at.String(), EventTime: at, EventType: "GCPAudit", EventCategory: agentruntime.GCPLogActivity,
		EventSource: "gcp:" + service + ".googleapis.com", EventName: method, AccountID: "p-1", PrincipalType: "ServiceAccount", PrincipalID: gcpBot, PrincipalARN: gcpBot,
		SourceIP: "198.51.100.1", UserAgent: "google-cloud-sdk/1", Succeeded: true, RequestFacts: map[string]string{}}
}

func TestGCPChanges(t *testing.T) {
	for _, c := range []struct {
		service, method, access string
		want                    ID
		severity                string
	}{
		{"cloudresourcemanager", "SetIamPolicy", "", D3, SeverityMedium},
		{"cloudresourcemanager", "SetIamPolicy", agentruntime.AccessOther, D3, SeverityMedium},
		{"cloudresourcemanager", "SetIamPolicy", agentruntime.AccessAdmin, D3, SeverityHigh},
		{"storage", "storage.setIamPermissions", agentruntime.AccessPublic, D3, SeverityHigh},
		{"run", "google.cloud.run.v2.Services.SetIamPolicy", agentruntime.AccessPublic, D3, SeverityHigh},
		{"cloudresourcemanager", "SetIamPolicy", agentruntime.AccessRemoved, "", ""},
		{"iam", "google.iam.admin.v1.CreateServiceAccountKey", "", D2, SeverityHigh},
		{"iam", "google.iam.v1beta.WorkloadIdentityPools.CreateWorkloadIdentityPoolProvider", "", D2, SeverityHigh},
		{"iam", "google.iam.admin.v1.UpdateRole", "", D3, SeverityHigh},
		{"logging", "google.logging.v2.ConfigServiceV2.DeleteSink", "", D4, SeverityHigh},
		{"logging", "google.logging.v2.ConfigServiceV2.UpdateSink", "", D4, SeverityMedium},
		{"storage", "google.logging.v2.ConfigServiceV2.DeleteSink", "", "", ""}, // another service's
		{"logging", "google.logging.v2.ConfigServiceV2.CreateSink", "", D4, SeverityMedium},
		{"logging", "google.logging.v2.ConfigServiceV2.CreateBucket", "", "", ""},
		{"iam", "google.iam.admin.v1.WorkforcePools.CreateWorkforcePoolProvider", "", D2, SeverityHigh},
	} {
		e := gcpCall(c.service, c.method, t0)
		if c.access != "" {
			e.RequestFacts[agentruntime.FactAccessChange] = c.access
		}
		if id, sev, _, ok := gcpChange(e); ok != (c.want != "") || id != c.want || ok && sev != c.severity {
			t.Errorf("%s %s: %s %s %v", c.method, c.access, id, sev, ok)
		}
		e.Succeeded = false
		if _, _, _, ok := gcpChange(e); ok {
			t.Errorf("%s: not known to have worked", c.method)
		}
		e.Succeeded, e.Provider = true, agentruntime.ProviderAzure
		if _, _, _, ok := gcpChange(e); ok {
			t.Errorf("%s: another provider's", c.method)
		}
	}
}

// An access policy can also turn audit logging down: D4, whatever else it did.
func TestGCPAuditReduced(t *testing.T) {
	for access, want := range map[string]bool{agentruntime.AccessRemoved: false, agentruntime.AccessAdmin: true} {
		e := gcpCall("cloudresourcemanager", "SetIamPolicy", t0)
		e.RequestFacts[agentruntime.FactAccessChange] = access
		if has(EvaluateCtx(DefaultConfig(), NewBaseline(t0), e, t0, EvalContext{}), D4) {
			t.Error("D4 with logging untouched")
		}
		e.RequestFacts[agentruntime.FactLoggingEffect] = agentruntime.LoggingEffectWeakens
		if fs := EvaluateCtx(DefaultConfig(), NewBaseline(t0), e, t0, EvalContext{}); !has(fs, D4) || has(fs, D3) != want {
			t.Errorf("%s: %+v", access, fs)
		}
		e.Succeeded = false
		if has(EvaluateCtx(DefaultConfig(), NewBaseline(t0), e, t0, EvalContext{}), D4) {
			t.Error("not known to have worked")
		}
	}
}

func TestGCPUnusualAction(t *testing.T) {
	day := 24 * time.Hour
	agent := func() *Baseline {
		b := NewBaseline(t0.Add(-30 * day))
		b.KnowKey("gcp-activity:p-1", t0.Add(-30*day))
		EvaluateCtx(DefaultConfig(), b, gcpCall("storage", "storage.objects.create", t0.Add(-day)), t0.Add(-day), EvalContext{AI: true})
		return b
	}
	for name, c := range map[string]struct {
		change func(*agentruntime.Event)
		ai     bool
		want   bool
	}{
		"deletes":             {nil, true, true},
		"not an agent":        {nil, false, false},
		"failed":              {func(e *agentruntime.Event) { e.ErrorCode, e.Succeeded = "NOT_FOUND", false }, true, false},
		"only started":        {func(e *agentruntime.Event) { e.Succeeded = false }, true, false},
		"a new project":       {func(e *agentruntime.Event) { e.AccountID = "p-2" }, true, false},
		"the Data Access log": {func(e *agentruntime.Event) { e.EventCategory = agentruntime.GCPLogData }, true, false},
		"a usual service":     {func(e *agentruntime.Event) { e.EventName = "storage.objects.update" }, true, false},
		"a new service": {func(e *agentruntime.Event) {
			e.EventSource, e.EventName = "gcp:compute.googleapis.com", "v1.compute.instances.insert"
		}, true, true},
		"D3 says it": {func(e *agentruntime.Event) { e.EventName = "storage.setIamPermissions" }, true, false},
	} {
		e := gcpCall("storage", "storage.buckets.delete", t0)
		if c.change != nil {
			c.change(&e)
		}
		b := agent()
		if got := has(EvaluateCtx(DefaultConfig(), b, e, t0, EvalContext{AI: c.ai}), RUnusualAction); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
		if has(EvaluateCtx(DefaultConfig(), b, e, t0, EvalContext{AI: c.ai}), RUnusualAction) {
			t.Errorf("%s: reported twice", name)
		}
	}
}

func TestGCPKeyRules(t *testing.T) {
	day := 24 * time.Hour
	with := func(at time.Time, ip, ua string) agentruntime.Event {
		e := gcpCall("storage", "storage.objects.create", at)
		e.SourceIP, e.UserAgent, e.RequestFacts[agentruntime.FactCredentialID] = ip, ua, "0a1b"
		return e
	}
	read := EvalContext{GCPKeyUseRead: func(p string, _ time.Time) bool { return p == "p-1" }}
	known := func(last time.Duration) *Baseline {
		b := NewBaseline(t0.Add(-90 * day))
		b.KnowKey("gcp:0a1b", t0.Add(-90*day))
		b.KnowKeyRow(KindKeyNet, "gcp:0a1b|198.51.100.0/24", t0.Add(-90*day), t0.Add(-last))
		b.KnowKeyRow(KindKeyUA, "gcp:0a1b|google-cloud-sdk", t0.Add(-90*day), t0.Add(-last))
		return b
	}
	const home, sdk = "198.51.100.1", "google-cloud-sdk/1"
	failed := with(t0, "203.0.113.9", sdk)
	failed.ErrorCode, failed.Succeeded = "PERMISSION_DENIED", false
	user := with(t0, "203.0.113.9", sdk)
	user.PrincipalType = "User"
	for name, c := range map[string]struct {
		b            *Baseline
		x            EvalContext
		e            agentruntime.Event
		woke, placed bool
	}{
		"as usual":                {known(day), read, with(t0, home, sdk), false, false},
		"a new network":           {known(day), read, with(t0, "203.0.113.9", sdk), false, true},
		"a new client":            {known(day), read, with(t0, home, "curl/8"), false, true},
		"inside Google":           {known(day), read, with(t0, "private", sdk), false, false},
		"a private address":       {known(day), read, with(t0, "10.1.2.3", sdk), false, false},
		"refused there":           {known(day), read, failed, false, false},
		"not a service account":   {known(day), read, user, false, false},
		"a key just seen":         {NewBaseline(t0.Add(-90 * day)), read, with(t0, home, sdk), false, false},
		"unused for 46 days":      {known(46 * day), read, with(t0, home, sdk), true, false},
		"unused for 44 days":      {known(44 * day), read, with(t0, home, sdk), false, false},
		"its reads are not known": {known(46 * day), EvalContext{}, with(t0, home, sdk), false, false},
		"its reads did not come":  {known(46 * day), EvalContext{GCPKeyUseRead: func(string, time.Time) bool { return false }}, with(t0, home, sdk), false, false},
	} {
		fs := EvaluateCtx(DefaultConfig(), c.b, c.e, t0, c.x)
		if has(fs, RDormantKey) != c.woke || has(fs, RKeyNewPlace) != c.placed {
			t.Errorf("%s: %+v", name, fs)
		}
		if fs := EvaluateCtx(DefaultConfig(), c.b, c.e, t0.Add(time.Minute), c.x); has(fs, RDormantKey) || has(fs, RKeyNewPlace) {
			t.Errorf("%s: reported twice", name)
		}
	}
}
