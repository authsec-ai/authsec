package services

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
)

// AuthSec's own verified activity opens no behavioural finding, and any
// mismatch opens the one it always did.

const (
	ownPlatformAcct = "111122223333"
	ownPrincipalID  = "AIDAOWNEXAMPLE"
)

// ownActivityEnv is ownEnv's connector with AuthSec's principal and the
// connector's discovery and enforcement roles.
func ownActivityEnv(t *testing.T) *agentDetectEnv {
	t.Helper()
	conn := uuid.MustParse(ownConn)
	env := ownEnv(t, conn)
	env.connectorID = conn
	env.principalARN = "arn:aws:iam::" + ownPlatformAcct + ":user/platform"
	env.principalAccount, env.principalID = ownPlatformAcct, ownPrincipalID
	env.discoveryRole, env.discoverySession = ownRoleARN("Discovery"), scanSessionName(conn)
	env.connectorActuators = map[string]bool{"arn:aws:iam::" + ownAcct + ":role/enforcement": true}
	return env
}

// findingsOf evaluates events in order on one settled baseline and returns
// how often each detection fired.
func findingsOf(env *agentDetectEnv, events []agentruntime.Event) map[detect.ID]int {
	b := detect.NewBaseline(events[0].EventTime.Add(-60 * 24 * time.Hour))
	x := env.evalContext(agentruntime.Subject{Label: AgentAlertLabelUnresolved}, false, false)
	out := map[detect.ID]int{}
	for _, e := range events {
		for _, f := range detect.EvaluateCtx(detect.Config{}, b, e, e.EventTime, x) {
			out[f.Detection]++
		}
	}
	return out
}

// refusedSetupReads are n reads AWS refused AuthSec's setup role while
// CloudFormation created its stack; mutate changes one (nil: none).
func refusedSetupReads(n int, mutate func(i int, e *agentruntime.Event)) []agentruntime.Event {
	ops := [][2]string{{"iam.amazonaws.com", "GetAccountSummary"}, {"iam.amazonaws.com", "ListAttachedRolePolicies"},
		{"iam.amazonaws.com", "ListRolePolicies"}, {"events.amazonaws.com", "ListTagsForResource"}}
	readOnly := true
	var out []agentruntime.Event
	for i := 0; i < n; i++ {
		op := ops[i%len(ops)]
		e := agentruntime.Event{EventID: fmt.Sprintf("refused-%d", i), EventTime: ownLauncherCreated.Add(72*time.Second + time.Duration(3*i)*time.Second),
			EventType: "AwsApiCall", EventCategory: "Management", ReadOnly: &readOnly, EventSource: op[0], EventName: op[1],
			PrincipalType: "AssumedRole", PrincipalAccountID: ownAcct, SessionIssuerARN: ownRoleARN(ownExecRole),
			PrincipalARN: "arn:aws:sts::" + ownAcct + ":assumed-role/" + ownExecRole + "/setup", SessionName: "setup",
			AccessKeyID: fmt.Sprintf("ASIASETUP%d", i%3), InvokedBy: "cloudformation.amazonaws.com", SourceIP: "cloudformation.amazonaws.com",
			UserAgent: "cloudformation.amazonaws.com", AccountID: ownAcct, Region: "us-east-1",
			ErrorCode: "AccessDenied", AuthorizationDenied: true}
		if mutate != nil {
			mutate(i, &e)
		}
		out = append(out, e)
	}
	return out
}

// setupRoleAt records the connector's setup role as made from version.
func setupRoleAt(env *agentDetectEnv, version string) {
	for i := range env.managed {
		if env.managed[i].Kind == awsdiscovery.ManagedStackSetExecRole {
			env.managed[i].TemplateVersion = version
		}
	}
}

func TestSetupRoleRefusalsOpenNoBehaviouralFinding(t *testing.T) {
	env := ownActivityEnv(t)
	// 2026-12-24's setup role lacked these reads (AS-513): AWS refusing them is expected.
	setupRoleAt(env, "2026-12-24")
	if got := findingsOf(env, refusedSetupReads(12, nil)); len(got) != 0 {
		t.Fatalf("AuthSec's setup role refused reads its stack makes raised %v", got)
	}
	// From 2026-12-31 its policy grants them: something else refused them.
	current := ownActivityEnv(t)
	setupRoleAt(current, awsdiscovery.AgentEventStreamTemplateVersion)
	if got := findingsOf(current, refusedSetupReads(12, nil)); len(got) == 0 {
		t.Fatalf("refusals of reads the setup role's own version grants raised nothing")
	}
	at := func(only int, change func(e *agentruntime.Event)) func(int, *agentruntime.Event) {
		return func(i int, e *agentruntime.Event) {
			if only < 0 || i == only {
				change(e)
			}
		}
	}
	const all = -1
	for name, mutate := range map[string]func(int, *agentruntime.Event){
		"another role in the account": at(all, func(e *agentruntime.Event) { e.SessionIssuerARN = ownRoleARN("deployer") }),
		"a role named like it":        at(all, func(e *agentruntime.Event) { e.SessionIssuerARN = ownRoleARN("x/" + ownExecRole) }),
		"another connector's setup role": at(all, func(e *agentruntime.Event) {
			e.SessionIssuerARN = ownRoleARN("AuthSecStreamExec-" + uuid.NewString())
		}),
		"another account": at(all, func(e *agentruntime.Event) { e.AccountID = "444455556666" }),
		"not made by CloudFormation": at(all, func(e *agentruntime.Event) {
			e.InvokedBy, e.SourceIP = "", "198.51.100.7"
		}),
		"outside the stack's window": at(all, func(e *agentruntime.Event) { e.EventTime = e.EventTime.Add(3 * time.Hour) }),
		// One call that does not match keeps the whole burst visible, whether
		// it comes first, completes the burst or follows it.
		"a refused write in it": at(4, func(e *agentruntime.Event) {
			no := false
			e.EventName, e.ReadOnly = "CreateUser", &no
		}),
		"a refused privilege change after it": at(11, func(e *agentruntime.Event) {
			no := false
			e.EventName, e.ReadOnly = "AttachRolePolicy", &no
		}),
		"a refused logging change first": at(0, func(e *agentruntime.Event) {
			no := false
			e.EventSource, e.EventName, e.ReadOnly = "cloudtrail.amazonaws.com", "StopLogging", &no
		}),
		"a read setup never makes": at(9, func(e *agentruntime.Event) {
			e.EventSource, e.EventName = "secretsmanager.amazonaws.com", "ListSecrets"
		}),
		// The template allows it, so AWS should not have refused it.
		"a read its own policy allows": at(9, func(e *agentruntime.Event) { e.EventName = "GetRole"; e.EventSource = "iam.amazonaws.com" }),
		"a role AuthSec did not make": at(9, func(e *agentruntime.Event) {
			e.EventSource, e.EventName = "iam.amazonaws.com", "ListRolePolicies"
			e.RequestFacts = map[string]string{agentruntime.FactRoleName: "payroll"}
		}),
		"a role AWS names in the refusal, not AuthSec's": at(9, func(e *agentruntime.Event) {
			e.EventSource, e.EventName = "iam.amazonaws.com", "ListRolePolicies"
			e.ErrorMessage = "User: x is not authorized to perform: iam:ListRolePolicies on resource: role payroll because no identity-based policy allows the iam:ListRolePolicies action"
		}),
	} {
		if got := findingsOf(env, refusedSetupReads(12, mutate)); got[detect.D5] != 1 {
			t.Errorf("%s: D5 fired %d times, want 1", name, got[detect.D5])
		}
	}
	// The stack recorded for a removed integration proves nothing new.
	gone := ownActivityEnv(t)
	gone.connectorRemoved = true
	if got := findingsOf(gone, refusedSetupReads(12, nil)); got[detect.D5] != 1 {
		t.Errorf("after the integration was removed: %v", got)
	}
	// AuthSec's own recorded role as the target still matches.
	named := refusedSetupReads(12, func(_ int, e *agentruntime.Event) {
		if e.EventName == "ListRolePolicies" {
			e.RequestFacts = map[string]string{agentruntime.FactRoleName: ownMemberInvokeRole}
		}
	})
	if got := findingsOf(env, named); len(got) != 0 {
		t.Errorf("reads of AuthSec's own recorded role: %v", got)
	}
}

// discoveryOpens are n successful AssumeRole calls by AuthSec's principal on
// the discovery role, 26 seconds apart.
func discoveryOpens(env *agentDetectEnv, n int, mutate func(i int, e *agentruntime.Event)) []agentruntime.Event {
	var out []agentruntime.Event
	for i := 0; i < n; i++ {
		e := agentruntime.Event{EventID: fmt.Sprintf("open-%d", i), EventTime: ownLauncherCreated.Add(time.Duration(26*i) * time.Second),
			EventType: "AwsApiCall", EventCategory: "Management", EventSource: "sts.amazonaws.com", EventName: "AssumeRole",
			PrincipalType: "AWSAccount", PrincipalAccountID: ownPlatformAcct, PrincipalID: ownPrincipalID, AccountID: ownAcct,
			Region: "us-east-1", SourceIP: "198.51.100.9", UserAgent: "aws-sdk-go-v2/1.30",
			RequestFacts: map[string]string{agentruntime.FactRoleARN: env.discoveryRole, agentruntime.FactTargetAccount: ownAcct,
				agentruntime.FactRoleSessionName: env.discoverySession}}
		if mutate != nil {
			mutate(i, &e)
		}
		out = append(out, e)
	}
	return out
}

func TestDiscoveryAtARegularPaceOpensNoBehaviouralFinding(t *testing.T) {
	env := ownActivityEnv(t)
	if got := findingsOf(env, discoveryOpens(env, 6, nil)); len(got) != 0 {
		t.Fatalf("AuthSec opening its own discovery role raised %v", got)
	}
	enforcement := discoveryOpens(env, 6, func(_ int, e *agentruntime.Event) {
		e.RequestFacts[agentruntime.FactRoleARN] = ownRoleARN("enforcement")
	})
	if got := findingsOf(env, enforcement); len(got) != 0 {
		t.Errorf("AuthSec opening its own enforcement role raised %v", got)
	}
	for name, change := range map[string]func(e *agentruntime.Event){
		"another caller of the same account": func(e *agentruntime.Event) { e.PrincipalID = "AIDAOTHER" },
		"another account":                    func(e *agentruntime.Event) { e.PrincipalAccountID = "444455556666" },
		"another role":                       func(e *agentruntime.Event) { e.RequestFacts[agentruntime.FactRoleARN] = ownRoleARN("Admin") },
		"another target account":             func(e *agentruntime.Event) { e.RequestFacts[agentruntime.FactTargetAccount] = "444455556666" },
		"another connector's session": func(e *agentruntime.Event) {
			e.RequestFacts[agentruntime.FactRoleSessionName] = scanSessionName(uuid.New())
		},
		"no session name": func(e *agentruntime.Event) { delete(e.RequestFacts, agentruntime.FactRoleSessionName) },
	} {
		got := findingsOf(env, discoveryOpens(env, 6, func(_ int, e *agentruntime.Event) { change(e) }))
		if got[detect.RRhythm] != 1 || got[detect.D7] != 1 {
			t.Errorf("%s: %v, want R-RHYTHM and D7", name, got)
		}
		// One call that does not match keeps the rhythm it is part of visible.
		one := findingsOf(env, discoveryOpens(env, 6, func(i int, e *agentruntime.Event) {
			if i == 3 {
				change(e)
			}
		}))
		if one[detect.RRhythm] == 0 && name != "another caller of the same account" && name != "another account" {
			t.Errorf("%s once in six: %v, want R-RHYTHM", name, one)
		}
		if one[detect.D7] != 1 {
			t.Errorf("%s once in six: %v, want D7", name, one)
		}
	}
	// AWS refusing AuthSec its own role is a failure where success is expected.
	refused := discoveryOpens(env, 12, func(_ int, e *agentruntime.Event) {
		e.ErrorCode, e.AuthorizationDenied = "AccessDenied", true
	})
	if got := findingsOf(env, refused); got[detect.D5] == 0 || got[detect.RRhythm] == 0 {
		t.Errorf("refused assumptions of the discovery role: %v, want D5 and R-RHYTHM", got)
	}
}

// A case is AuthSec's or the customer's only when every cited call was
// settled; a lookup that failed settles nothing.
func TestCaseActivityClassNeedsEveryCitedCallSettled(t *testing.T) {
	env := ownActivityEnv(t)
	env.ownRoles[strings.ToLower(ownRoleARN("Discovery"))] = true
	stored := func(e agentruntime.Event) agentCaseActivityRow {
		body, err := json.Marshal(agentruntime.NewEvidenceRecord(e, "aws_stream", env.connectorID, e.EventTime))
		if err != nil {
			t.Fatal(err)
		}
		return agentCaseActivityRow{Held: true, Provider: agentruntime.ProviderAWS, Body: body}
	}
	own := stored(discoveryOpens(env, 1, nil)[0])
	noID := stored(discoveryOpens(env, 1, func(_ int, e *agentruntime.Event) { e.PrincipalID = "" })[0])
	opened := stored(discoveryOpens(env, 1, func(_ int, e *agentruntime.Event) { e.PrincipalAccountID = "444455556666" })[0])
	person := stored(agentruntime.Event{EventID: "p", EventTime: ownLauncherCreated, EventType: "AwsApiCall", EventSource: "s3.amazonaws.com",
		EventName: "PutBucketPolicy", PrincipalType: "IAMUser", PrincipalARN: "arn:aws:iam::" + ownAcct + ":user/example",
		PrincipalAccountID: ownAcct, AccountID: ownAcct})
	missing := agentCaseActivityRow{}
	azure := agentCaseActivityRow{Held: true, Provider: "azure"}
	for name, c := range map[string]struct {
		env   *agentDetectEnv
		calls []agentCaseActivityRow
		want  string
		doubt string
	}{
		"all AuthSec's":                     {env, []agentCaseActivityRow{own, own}, AgentCaseActivityAuthSec, ""},
		"none AuthSec's":                    {env, []agentCaseActivityRow{person, person}, AgentCaseActivityCustomer, ""},
		"both":                              {env, []agentCaseActivityRow{own, person}, AgentCaseActivityMixed, ""},
		"nothing cited":                     {env, nil, AgentCaseActivityUnresolved, ""},
		"a record not held":                 {env, []agentCaseActivityRow{own, missing}, AgentCaseActivityUnresolved, OwnDoubtNoRecord},
		"a person's, and a record not held": {env, []agentCaseActivityRow{person, missing}, AgentCaseActivityUnresolved, OwnDoubtNoRecord},
		"no integration":                    {nil, []agentCaseActivityRow{person}, AgentCaseActivityUnresolved, OwnDoubtNoConnector},
		"another cloud":                     {env, []agentCaseActivityRow{azure}, AgentCaseActivityUnresolved, OwnDoubtProvider},
		"AuthSec's account without its id":  {env, []agentCaseActivityRow{noID}, AgentCaseActivityUnresolved, OwnDoubtPrincipal},
		"someone opening AuthSec's role":    {env, []agentCaseActivityRow{opened}, AgentCaseActivityUnresolved, OwnDoubtRoleOpened},
	} {
		tally := &agentCaseTally{checks: map[string]int{}, unproven: map[string]int{}}
		for _, r := range c.calls {
			tally.add(c.env, r)
		}
		got := tally.result()
		if got.class != c.want || (c.doubt != "" && (len(got.basis.Unproven) != 1 || got.basis.Unproven[0].Code != c.doubt)) {
			t.Errorf("%s: %s %+v, want %s %s", name, got.class, got.basis, c.want, c.doubt)
		}
	}
}

// A case the checks didn't settle as AuthSec's own is never called harmless
// for being made with AuthSec's role.
func TestAuthSecRoleAloneDoesNotMakeACaseHarmless(t *testing.T) {
	env := ownActivityEnv(t)
	env.ownRoles[strings.ToLower(ownRoleARN("Discovery"))] = true
	no := false
	refusedWrite := refusedSetupReads(1, func(_ int, e *agentruntime.Event) { e.EventName, e.ReadOnly = "CreateUser", &no })[0]
	records := map[string]agentruntime.Event{"a": refusedWrite}
	for class, want := range map[string]bool{AgentCaseActivityAuthSec: true, AgentCaseActivityUnresolved: false, AgentCaseActivityMixed: false} {
		for name, arn := range map[string]string{"the setup role": "", "the discovery role": ownRoleARN("Discovery")} {
			v := &AgentCaseView{AgentCase: AgentCase{ActivityClass: class}, Alerts: []AgentCaseAlert{{AgentAlert: AgentAlert{
				PrincipalARN: arn, Evidence: json.RawMessage(`[{"event_id":"a"}]`)}}}}
			if got := len(agentCaseHarmless(v, &caseSummaryFacts{records: records}, env)) > 0; got != want {
				t.Errorf("%s, %s: called harmless: %v, want %v", class, name, got, want)
			}
		}
	}
}
