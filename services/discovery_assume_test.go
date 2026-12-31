package services

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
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

// AS-385: AuthSec's own principal opening this connector's enforcement,
// self-test or remediation role (the self-test right after connect, before
// any provenance) is quiet; a different unique id, a customer role, a
// lookalike name or another connector's role still raise R-XACCOUNT.
func TestConnectorRoleAssumeBoundary(t *testing.T) {
	const src = "111111111111"
	const dst = "222222222222"
	const enforce = "arn:aws:iam::222222222222:role/authsec/AuthSecEnforcement-ab12cd34"
	const selftest = "arn:aws:iam::222222222222:role/authsec/AuthSecSelfTest-ab12cd34"
	const remediate = "arn:aws:iam::222222222222:role/authsec/remediation/AuthSecRemediation-ab12cd34"
	env := &agentDetectEnv{
		connectorAccount: dst, principalAccount: src,
		principalARN: "arn:aws:iam::111111111111:user/authsec-discovery", principalID: "AIDAEXAMPLE",
		discoveryRole: "arn:aws:iam::222222222222:role/AuthSecDiscovery", discoverySession: "authsec-discovery-0123456789abcdef",
		connectorActuators: map[string]bool{
			// Stored lower-cased, as loadAgentDetectEnv keeps them.
			"arn:aws:iam::222222222222:role/authsec/authsecenforcement-ab12cd34":              true,
			"arn:aws:iam::222222222222:role/authsec/authsecselftest-ab12cd34":                 true,
			"arn:aws:iam::222222222222:role/authsec/remediation/authsecremediation-ab12cd34":  true,
			"arn:aws:iam::333333333333:role/authsec/remediation/authsecremediation-elsewhere": true,
		},
	}
	now := time.Now().UTC()
	assume := func(role, pid string) agentruntime.Event {
		return agentruntime.Event{
			EventTime: now, EventID: "assume-" + role + pid, EventType: "AwsApiCall",
			EventSource: "sts.amazonaws.com", EventName: "AssumeRole",
			PrincipalType: "AWSAccount", PrincipalAccountID: src, PrincipalID: pid, AccountID: dst,
			RequestFacts: map[string]string{
				agentruntime.FactRoleARN: role, agentruntime.FactTargetAccount: dst,
				agentruntime.FactRoleSessionName: "authsec-selftest-0123456789abcdef",
			},
		}
	}
	x := env.evalContext(agentruntime.Subject{Label: AgentAlertLabelUnresolved}, false, false)
	fires := func(e agentruntime.Event) bool {
		t.Helper()
		for _, f := range detect.EvaluateCtx(detect.Config{}, detect.NewBaseline(now), e, now, x) {
			if f.Detection == detect.RXAccount {
				return true
			}
		}
		return false
	}
	for _, role := range []string{enforce, selftest, remediate} {
		if fires(assume(role, env.principalID)) {
			t.Errorf("own principal assuming %s raised R-XACCOUNT", role)
		}
		// The same with a session suffix on the unique id (AROA...:session).
		if fires(assume(role, env.principalID+":authsec-session")) {
			t.Errorf("own principal session assuming %s raised R-XACCOUNT", role)
		}
		if !fires(assume(role, "AIDAOTHER")) {
			t.Errorf("another unique id assuming %s stayed quiet", role)
		}
	}
	for _, role := range []string{
		"arn:aws:iam::222222222222:role/CustomerAdmin",                                 // a customer role
		"arn:aws:iam::222222222222:role/AuthSecRemediation-ab12cd34",                   // lookalike name, other path
		"arn:aws:iam::222222222222:role/authsec/remediation/AuthSecRemediation-zz99",   // lookalike suffix
		"arn:aws:iam::222222222222:role/authsec/remediation/AuthSecRemediation-ab12cd", // prefix of the real one
	} {
		if !fires(assume(role, env.principalID)) {
			t.Errorf("own principal assuming %s stayed quiet", role)
		}
	}
	// Another account's binding role named into this connector's account.
	other := assume("arn:aws:iam::333333333333:role/authsec/remediation/AuthSecRemediation-elsewhere", env.principalID)
	other.RequestFacts[agentruntime.FactTargetAccount] = "333333333333"
	if x.ConnectorRoleAssume(other) {
		t.Error("a role outside the connector's account matched")
	}
	// Without a unique id configured, cross-account assumptions teach nothing.
	noID := *env
	noID.principalID = ""
	if noID.connectorRoleAssume(assume(remediate, env.principalID)) {
		t.Error("unconfigured principal id matched")
	}
	// A refused assumption is not AuthSec's own success.
	refused := assume(remediate, env.principalID)
	refused.ErrorCode = "AccessDenied"
	if x.ConnectorRoleAssume(refused) {
		t.Error("refused assumption matched")
	}
	// No bindings: nothing to exempt, the hook is not set.
	bare := *env
	bare.connectorActuators = nil
	if bx := bare.evalContext(agentruntime.Subject{Label: AgentAlertLabelUnresolved}, false, false); bx.ConnectorRoleAssume != nil {
		t.Error("hook set without bindings")
	}
}

// An older alert on AuthSec's own principal opening its discovery role says
// so; the same principal opening any other role never does.
func TestCaseSaysWhenAuthSecOpenedItsOwnRole(t *testing.T) {
	const src, dst, role = "111111111111", "222222222222", "arn:aws:iam::222222222222:role/Reader"
	env := &agentDetectEnv{connectorAccount: dst, principalAccount: src, principalARN: "arn:aws:iam::111111111111:user/scanner",
		principalID: "AIDAEXAMPLE", discoveryRole: role, discoverySession: "authsec-0123"}
	assume := func(principal, opened string) agentruntime.Event {
		return agentruntime.Event{EventTime: time.Now(), EventSource: "sts.amazonaws.com", EventName: "AssumeRole", PrincipalType: "AWSAccount",
			PrincipalAccountID: src, PrincipalID: principal, AccountID: dst, RequestFacts: map[string]string{
				agentruntime.FactRoleARN: opened, agentruntime.FactTargetAccount: dst, agentruntime.FactRoleSessionName: "authsec-0123"}}
	}
	own := assume(env.principalID, role)
	for name, tc := range map[string]struct {
		records map[string]agentruntime.Event
		want    bool
	}{
		"its own role":      {map[string]agentruntime.Event{"a": own, "b": own}, true},
		"another role too":  {map[string]agentruntime.Event{"a": own, "b": assume(env.principalID, role+"Other")}, false},
		"another principal": {map[string]agentruntime.Event{"a": own, "b": assume("AIDAOTHER", role)}, false},
		"a record is gone":  {map[string]agentruntime.Event{"a": own}, false},
	} {
		v := &AgentCaseView{Alerts: []AgentCaseAlert{{AgentAlert: AgentAlert{Evidence: json.RawMessage(`[{"event_id":"a"},{"event_id":"b"}]`)}}}}
		got := false
		for _, r := range agentCaseHarmless(v, &caseSummaryFacts{records: tc.records}, env) {
			got = got || r.Code == CaseHarmlessAuthSecOwn
		}
		if got != tc.want {
			t.Errorf("%s: says it is AuthSec's own: %v, want %v", name, got, tc.want)
		}
	}
}

// Refused calls CloudFormation made with a role AuthSec's stack is recorded
// to have created say so; a lookalike role, or a call made directly, doesn't.
func TestCaseSaysWhenAuthSecsStackMadeTheCalls(t *testing.T) {
	const acct, role = "222222222222", "arn:aws:iam::222222222222:role/AuthSecStreamExec-0123"
	env := &agentDetectEnv{connectorAccount: acct, managed: []awsManagedResource{{Kind: awsdiscovery.ManagedStackSetExecRole, AccountID: acct, PhysicalARN: role}}}
	call := func(issuer, invokedBy string) agentruntime.Event {
		return agentruntime.Event{EventTime: time.Now(), EventSource: "iam.amazonaws.com", EventName: "ListRolePolicies", ErrorCode: "AccessDenied",
			PrincipalType: "AssumedRole", SessionIssuerARN: issuer, AccountID: acct, InvokedBy: invokedBy}
	}
	for name, tc := range map[string]struct {
		event agentruntime.Event
		want  bool
	}{
		"the recorded role":  {call(role, "cloudformation.amazonaws.com"), true},
		"a role named alike": {call(role+"4", "cloudformation.amazonaws.com"), false},
		"a direct call":      {call(role, ""), false},
	} {
		v := &AgentCaseView{Alerts: []AgentCaseAlert{{AgentAlert: AgentAlert{Evidence: json.RawMessage(`[{"event_id":"a"}]`)}}}}
		got := false
		for _, r := range agentCaseHarmless(v, &caseSummaryFacts{records: map[string]agentruntime.Event{"a": tc.event}}, env) {
			got = got || r.Code == CaseHarmlessAuthSecStack
		}
		if got != tc.want {
			t.Errorf("%s: says AuthSec's stack made it: %v, want %v", name, got, tc.want)
		}
	}
}

func TestShortNameKeepsAModelsVersion(t *testing.T) {
	for arn, want := range map[string]string{
		"arn:aws:bedrock:us-east-1:111122223333:inference-profile/us.amazon.nova-lite-v1:0": "us.amazon.nova-lite-v1:0",
		"arn:aws:bedrock:us-east-1::foundation-model/amazon.nova-lite-v1:0":                 "amazon.nova-lite-v1:0",
		"arn:aws:lambda:us-east-1:111122223333:function:menu-writer":                        "menu-writer",
	} {
		if got := agentTitleShortName(arn); got != want {
			t.Errorf("%s: %q, want %q", arn, got, want)
		}
	}
}
