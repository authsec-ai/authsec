package services

import (
	"testing"
	"time"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
)

func TestDiscoveryAssumeBoundary(t *testing.T) {
	const src = "111111111111"
	const dst = "222222222222"
	const role = "arn:aws:iam::222222222222:role/Reader"
	env := &agentDetectEnv{
		connectorAccount: dst, principalAccount: src,
		principalARN: "arn:aws:iam::111111111111:user/scanner", principalID: "AIDAEXAMPLE",
		discoveryRole: role, discoverySession: "authsec-discovery-0123456789abcdef",
	}
	now := time.Now().UTC()
	e := agentruntime.Event{
		EventTime: now, EventID: "probe", EventType: "AwsApiCall",
		EventSource: "sts.amazonaws.com", EventName: "AssumeRole",
		PrincipalType: "AWSAccount", PrincipalAccountID: src, PrincipalID: env.principalID, AccountID: dst,
		RequestFacts: map[string]string{
			agentruntime.FactRoleARN: role, agentruntime.FactTargetAccount: dst,
			agentruntime.FactRoleSessionName: "authsec-onboarding-0123abcd",
		},
	}
	x := env.evalContext(agentruntime.Subject{Label: AgentAlertLabelUnresolved}, false, false)
	b := detect.NewBaseline(now)
	check := func(want bool) {
		t.Helper()
		found := false
		for _, f := range detect.EvaluateCtx(detect.Config{}, b, e, now, x) {
			if f.Detection == detect.RXAccount {
				found = true
			}
		}
		if found != want {
			t.Fatalf("cross-account finding %v, want %v", found, want)
		}
	}
	check(false)
	e.RequestFacts[agentruntime.FactRoleSessionName] = env.discoverySession
	check(false)
	e.RequestFacts[agentruntime.FactRoleARN] = role + "Other"
	check(true)
	e.RequestFacts[agentruntime.FactRoleARN] = role
	b = detect.NewBaseline(now)
	e.PrincipalID = "OTHER"
	check(true)
	e.PrincipalID = env.principalID
	for _, change := range []func(*agentruntime.Event){
		func(a *agentruntime.Event) { a.PrincipalID = "OTHER" },
		func(a *agentruntime.Event) { a.PrincipalAccountID = "333333333333" },
		func(a *agentruntime.Event) { a.AccountID = src },
		func(a *agentruntime.Event) { a.ErrorCode = "AccessDenied" },
		func(a *agentruntime.Event) { a.EventName = "AssumeRoleWithSAML" },
	} {
		a := e
		change(&a)
		if x.DiscoveryAssume(a) {
			t.Errorf("unexpected match %+v", a)
		}
	}
	for _, name := range []string{"", "authsec-onboarding-", "authsec-onboarding-xyz12345", env.discoverySession + "9"} {
		e.RequestFacts[agentruntime.FactRoleSessionName] = name
		if x.DiscoveryAssume(e) {
			t.Errorf("unexpected session %s", name)
		}
	}
	e.RequestFacts[agentruntime.FactRoleSessionName] = env.discoverySession
	env.principalID = ""
	if x.DiscoveryAssume(e) {
		t.Error("unconfigured caller")
	}
}
