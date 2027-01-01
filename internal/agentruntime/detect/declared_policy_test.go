package detect

import (
	"testing"
	"time"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

func TestOutsidePolicy(t *testing.T) {
	yes := true
	az := agentruntime.Event{EventID: "a", EventTime: t0, Provider: agentruntime.ProviderAzure, EventType: "AzureActivity", Succeeded: true,
		EventName: "MICROSOFT.STORAGE/STORAGEACCOUNTS/DELETE", EventSource: "azure:microsoft.storage"}
	gc := agentruntime.Event{EventID: "g", EventTime: t0, Provider: agentruntime.ProviderGCP, EventType: "GCPAudit", Succeeded: true,
		EventCategory: agentruntime.GCPLogData, EventName: "storage.objects.get", EventSource: "gcp:storage.googleapis.com"}
	change := func(e agentruntime.Event, f func(*agentruntime.Event)) agentruntime.Event { f(&e); return e }
	for name, c := range map[string]struct {
		allow []string
		e     agentruntime.Event
		want  string // the severity, "" none
	}{
		"listed":                    {[]string{"s3:Get*"}, ev("s3", "GetObject"), ""},
		"listed by the full source": {[]string{"s3.amazonaws.com:GetObject"}, ev("s3", "GetObject"), ""},
		"not listed":                {[]string{"s3:Get*"}, ev("s3", "DeleteBucket"), SeverityHigh},
		"a read not listed":         {[]string{"s3:Put*"}, change(ev("s3", "GetObject"), func(e *agentruntime.Event) { e.ReadOnly = &yes }), SeverityMedium},
		"harm another rule reports": {[]string{"s3:*"}, ev("iam", "CreateUser"), SeverityHigh},
		"refused":                   {[]string{"s3:*"}, cdenied(ev("dynamodb", "DeleteTable")), ""},
		"made by a service":         {[]string{"s3:*"}, change(ev("kms", "Decrypt"), func(e *agentruntime.Event) { e.InvokedBy = "s3.amazonaws.com" }), ""},
		"who am I":                  {[]string{"s3:*"}, ev("sts", "GetCallerIdentity"), ""},
		"before the policy":         {[]string{"s3:*"}, change(ev("sqs", "DeleteQueue"), func(e *agentruntime.Event) { e.EventTime = t0.Add(-time.Hour) }), ""},
		"azure listed":              {[]string{"Microsoft.Storage/*"}, az, ""},
		"azure not listed":          {[]string{"Microsoft.Compute/*"}, az, SeverityHigh},
		"azure not finished":        {[]string{"Microsoft.Compute/*"}, change(az, func(e *agentruntime.Event) { e.Succeeded = false }), ""},
		"azure sign-in":             {[]string{"Microsoft.Compute/*"}, change(az, func(e *agentruntime.Event) { e.EventType = "AzureSignIn" }), ""},
		"google listed":             {[]string{"storage.googleapis.com:storage.objects.*"}, gc, ""},
		"azure policy's own check":  {[]string{"Microsoft.Compute/*"}, change(az, func(e *agentruntime.Event) { e.EventName = "Microsoft.Authorization/policies/audit/action" }), ""},
		"google delete of data":     {[]string{"storage.googleapis.com:storage.buckets.*"}, change(gc, func(e *agentruntime.Event) { e.EventName = "storage.objects.delete" }), SeverityHigh},
		"google secret read": {[]string{"storage.googleapis.com:*"}, change(gc, func(e *agentruntime.Event) {
			e.EventSource, e.EventName = "gcp:secretmanager.googleapis.com", "google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion"
		}), SeverityMedium},
		"google read not listed": {[]string{"storage.googleapis.com:storage.buckets.*"}, gc, SeverityMedium},
	} {
		p := DeclaredPolicy{Since: t0.Add(-time.Minute)}
		for _, a := range c.allow {
			p.Allow = append(p.Allow, NormalPolicyPattern(a))
		}
		got := ""
		for _, f := range EvaluateCtx(DefaultConfig(), NewBaseline(t0), c.e, t0, EvalContext{Policies: []DeclaredPolicy{p}}) {
			if f.Detection == ROutsidePolicy {
				got += f.Severity
			}
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
		if has(EvaluateCtx(DefaultConfig(), NewBaseline(t0), c.e, t0, EvalContext{AI: true}), ROutsidePolicy) {
			t.Errorf("%s: reported without a policy", name)
		}
	}
}

// A call is judged by the policy in force when it was made.
func TestPolicyAt(t *testing.T) {
	wide := DeclaredPolicy{Allow: []string{"s3:*"}, Since: t0, Until: t0.Add(time.Hour)}
	tight := DeclaredPolicy{Allow: []string{"s3:get*"}, Since: t0.Add(time.Hour)}
	for d, want := range map[time.Duration]string{-time.Second: "", 0: "s3:*", 59 * time.Minute: "s3:*", time.Hour: "s3:get*", 48 * time.Hour: "s3:get*"} {
		got := ""
		if p := policyAt([]DeclaredPolicy{tight, wide}, t0.Add(d)); p != nil {
			got = p.Allow[0]
		}
		if got != want {
			t.Errorf("%s: %q, want %q", d, got, want)
		}
	}
}

// A new pattern is covered only when everything it matches was allowed before.
func TestPolicyAllowsPattern(t *testing.T) {
	for _, c := range []struct {
		old, new string
		want     bool
	}{
		{"s3:*", "s3:get*", true}, {"s3:*", "s3:*", true}, {"s3:get*", "s3:*", false}, {"s3:get*", "s3:getobject", true},
		{"s3:g*t", "s3:g*t*", false}, {"s3:g*", "s3:g*t*", true}, {"s3:getobject", "s3:get*", false}, {"s3:*t", "s3:*", false},
	} {
		if got := PolicyAllows([]string{c.old}, c.new); got != c.want {
			t.Errorf("%s covers %s: %v", c.old, c.new, got)
		}
	}
}
