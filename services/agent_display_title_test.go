package services

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
)

func modelCall(code, model string) agentruntime.Event {
	e := agentruntime.Event{EventID: "e1", EventSource: "bedrock.amazonaws.com", EventName: "Converse", AccountID: "111122223333",
		PrincipalType: "AssumedRole", SessionIssuerARN: "arn:aws:iam::111122223333:role/example-app", ErrorCode: code,
		AuthorizationDenied: code == "AccessDeniedException"}
	if model != "" {
		e.RequestFacts = map[string]string{agentruntime.FactModelID: model}
	}
	return e
}

// An old alert's title says `0` for a model whose id ends in ":0"; the display
// title keeps the whole id, and names no model when the record holds none.
func TestDisplayTitleOfAModelCall(t *testing.T) {
	const profile = "arn:aws:bedrock:us-east-1:111122223333:inference-profile/us.amazon.nova-lite-v1:0"
	for name, c := range map[string]struct {
		code, model, want string
	}{
		"inference profile ARN":  {"AccessDeniedException", profile, "Bedrock model request denied: us.amazon.nova-lite-v1:0"},
		"foundation model ARN":   {"AccessDeniedException", "arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude-3-5-sonnet-20241022-v2:0", "Bedrock model request denied: anthropic.claude-3-5-sonnet-20241022-v2:0"},
		"cross-region id":        {"AccessDeniedException", "eu.anthropic.claude-3-haiku-20240307-v1:0", "Bedrock model request denied: eu.anthropic.claude-3-haiku-20240307-v1:0"},
		"unversioned id":         {"AccessDeniedException", "amazon.titan-embed-text-v1", "Bedrock model request denied: amazon.titan-embed-text-v1"},
		"no model":               {"AccessDeniedException", "", "Bedrock model request denied"},
		"only a version":         {"AccessDeniedException", "0", "Bedrock model request denied"},
		"a redacted value":       {"AccessDeniedException", "[redacted]", "Bedrock model request denied"},
		"failed, not denied":     {"ValidationException", profile, "Bedrock model request failed: us.amazon.nova-lite-v1:0"},
		"succeeded":              {"", profile, "Bedrock model us.amazon.nova-lite-v1:0 called for the first time"},
		"succeeded, no model id": {"", "", "Bedrock model called for the first time"},
	} {
		if got := displayFinding(detect.Finding{Detection: detect.D6, Detail: "new model"}, modelCall(c.code, c.model), false); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	// The record is gone: the alert's own reference still says it was refused.
	ref := `[{"event_id":"gone","source":"bedrock.amazonaws.com","name":"Converse","error":"AccessDeniedException","detail":"new model","result":"attempted"}]`
	stored := "AI workload `x` (IAM role) was refused `bedrock:Converse` on model `0`"
	if got := displayAlert(displayCaseAlert{Detection: string(detect.D6), Title: stored, Evidence: ref}, nil); got != (displayTitle{"Bedrock model request denied", TitleSourceGenerated}) {
		t.Errorf("without the record: %+v", got)
	}
	ref = `[{"event_id":"gone","source":"iam.amazonaws.com","name":"CreateUser","detail":"changes IAM","result":"succeeded"}]`
	if got := displayAlert(displayCaseAlert{Detection: string(detect.D3), Title: "as stored", Evidence: ref}, nil); got != (displayTitle{"as stored", TitleSourceStored}) {
		t.Errorf("nothing to write it from: %+v", got)
	}
}

// An alert that covers several addresses says how many, never only the first.
func TestDisplayTitleOfACallerThatMoved(t *testing.T) {
	call := modelCall("", "us.amazon.nova-lite-v1:0")
	refs := `[{"event_id":"` + call.EventID + `","ip":"203.0.113.1","detail":"model call from new source IP 203.0.113.1","result":"succeeded"},
		{"event_id":"b","ip":"203.0.113.2","detail":"model call from new source IP 203.0.113.2","result":"succeeded"}`
	const region = `,{"event_id":"c","ip":"203.0.113.3","detail":"model call from new source IP 203.0.113.3 and region eu-west-1","result":"succeeded"}`
	for name, c := range map[string]struct {
		a    displayCaseAlert
		want string
	}{
		"all cited":            {displayCaseAlert{Evidence: refs + "]", EventCount: 2}, "Bedrock model us.amazon.nova-lite-v1:0 called from 2 new source IPs"},
		"more than it cites":   {displayCaseAlert{Evidence: refs + "]", EventCount: 9}, "Bedrock model us.amazon.nova-lite-v1:0 called from 2 or more new source IPs"},
		"whichever model":      {displayCaseAlert{Evidence: refs + "]", EventCount: 2, OverCapCount: 1}, "Bedrock called from 2 new source IPs"},
		"a new region besides": {displayCaseAlert{Evidence: refs + region + "]", EventCount: 3}, "Bedrock model us.amazon.nova-lite-v1:0 called from a new source IP 203.0.113.1"},
	} {
		c.a.Detection = string(detect.D8)
		if got := displayAlert(c.a, map[string]agentruntime.Event{call.EventID: call}); got.text != c.want {
			t.Errorf("%s: %q, want %q", name, got.text, c.want)
		}
	}
}

// An alert that covers searches of several log groups says how many, never
// only the first. The same group by name and by ARN is one.
func TestDisplayTitleOfLogSearches(t *testing.T) {
	search := func(id, code, class, group string) agentruntime.Event {
		return agentruntime.Event{EventID: id, EventSource: "logs.amazonaws.com", EventName: "FilterLogEvents", AccountID: "111122223333", Region: "us-east-1",
			ErrorCode: code, AuthorizationDenied: code != "", RequestFacts: map[string]string{agentruntime.FactLogGroup: group, agentruntime.FactQueryClass: class}}
	}
	const cred, denied = agentruntime.QueryClassCredential, "AccessDeniedException"
	const appARN = "arn:aws:logs:us-east-1:111122223333:log-group:/example/app:*"
	for name, c := range map[string]struct {
		calls  []agentruntime.Event
		events int
		want   string
	}{
		"one group, by name and by ARN": {[]agentruntime.Event{search("a", "", cred, "/example/app"), search("b", "", cred, appARN)}, 2,
			"Searched log group /example/app for credential-like text"},
		"several": {[]agentruntime.Event{search("a", "", cred, "/example/app"), search("b", "", cred, "/example/api,/example/web")}, 2,
			"Searched 3 log groups for credential-like text"},
		"more than it cites": {[]agentruntime.Event{search("a", "", cred, "/example/app"), search("b", "", cred, "/example/api")}, 900,
			"Searched 2 or more log groups for credential-like text"},
		"for more than one thing": {[]agentruntime.Event{search("a", "", cred, "/example/app"), search("b", "", agentruntime.QueryClassFinancial, "/example/api")}, 2,
			"Searched 2 log groups for sensitive text"},
		"a refused one is not searched": {[]agentruntime.Event{search("a", "", cred, "/example/app"), search("b", denied, cred, "/example/api")}, 2,
			"Searched log group /example/app for credential-like text"},
		"all refused": {[]agentruntime.Event{search("a", denied, cred, "/example/app"), search("b", denied, cred, "/example/api")}, 2,
			"Attempt to search 2 log groups for credential-like text, denied by AWS"},
	} {
		var refs []AgentAlertEventRef
		records := map[string]agentruntime.Event{}
		for _, e := range c.calls {
			result := "succeeded"
			if e.ErrorCode != "" {
				result = "attempted"
			}
			refs = append(refs, AgentAlertEventRef{EventID: e.EventID, Source: e.EventSource, Name: e.EventName, Detail: "searched logs", Result: result})
			records[e.EventID] = e
		}
		evidence, _ := json.Marshal(refs)
		a := displayCaseAlert{Detection: string(detect.RLogSecretSearch), Evidence: string(evidence), EventCount: c.events}
		if got := displayAlert(a, records); got != (displayTitle{c.want, TitleSourceGenerated}) {
			t.Errorf("%s: %+v, want %q", name, got, c.want)
		}
	}
}

// Incidents that read the same secrets read alike, whichever came first.
func TestDisplayTitleOfSecretsHasOneOrder(t *testing.T) {
	read := []string{"prod/stripe", "prod/db"}
	if got := displaySecrets(read); got != "Secrets prod/db and prod/stripe read" || got != displaySecrets([]string{"prod/db", "prod/stripe"}) {
		t.Errorf("two secrets: %q", got)
	}
	if read[0] != "prod/stripe" {
		t.Error("naming the secrets changed the order they were read in")
	}
	if got := displaySecrets([]string{"c", "b", "a"}); got != "Secrets a, b and others read" {
		t.Errorf("three secrets: %q", got)
	}
}

func iamCall(id, name, code string, at time.Time, facts map[string]string) agentruntime.Event {
	return agentruntime.Event{EventID: id, EventSource: "iam.amazonaws.com", EventName: name, EventTime: at, AccountID: "111122223333",
		PrincipalType: "AssumedRole", SessionIssuerARN: "arn:aws:iam::111122223333:role/example-deploy", ErrorCode: code,
		AuthorizationDenied: code == "AccessDenied", RequestFacts: facts}
}

// #70: an inline policy written through CloudFormation leads with the role it
// changed. Neither the deploying role nor administrator access is claimed.
func TestDisplayTitleOfAnInlinePolicy(t *testing.T) {
	e := iamCall("e1", "PutRolePolicy", "", time.Now(), map[string]string{agentruntime.FactRoleName: "example-app", agentruntime.FactPolicyName: "app-access"})
	f := detect.Finding{Detection: detect.D3, Detail: "changes IAM: PutRolePolicy"}
	for _, c := range []struct {
		via, code, want string
		unnamed         bool
	}{
		{want: "Role example-app: inline policy app-access written"},
		{via: "cloudformation.amazonaws.com", want: "Role example-app: inline policy app-access written through CloudFormation"},
		{via: "cloudformation.amazonaws.com", unnamed: true, want: "Role example-app: inline policy written through CloudFormation"},
		{code: "AccessDenied", want: "Attempt to write inline policy app-access on role example-app, denied by AWS"},
		{code: "MalformedPolicyDocument", unnamed: true, want: "Attempt to write an inline policy on role example-app, failed"},
	} {
		x := e
		x.InvokedBy, x.ErrorCode, x.AuthorizationDenied = c.via, c.code, c.code == "AccessDenied"
		if c.unnamed {
			x.RequestFacts = map[string]string{agentruntime.FactRoleName: "example-app"}
		}
		if got := displayFinding(f, x, false); got != c.want {
			t.Errorf("%q, want %q", got, c.want)
		}
	}
}

// The evidence record keeps the policy's name, so a title can say it.
func TestEvidenceKeepsTheInlinePolicysName(t *testing.T) {
	e := iamCall("e1", "PutRolePolicy", "", time.Now(), map[string]string{agentruntime.FactRoleName: "example-app", agentruntime.FactPolicyName: "app-access"})
	r := agentruntime.NewEvidenceRecord(e, agentruntime.DeliveryOther, uuid.New(), time.Now())
	if r.Facts[agentruntime.FactPolicyName] != "app-access" {
		t.Fatalf("facts %v", r.Facts)
	}
}

func TestDisplayTitleOfOtherFindings(t *testing.T) {
	iam := iamCall("e1", "ListUsers", "AccessDenied", time.Now(), nil)
	param := agentruntime.Event{EventID: "e2", EventSource: "ssm.amazonaws.com", EventName: "GetParameter", ErrorCode: "AccessDeniedException",
		AuthorizationDenied: true, RequestFacts: map[string]string{agentruntime.FactParameter: "/example/ledger"}}
	assume := agentruntime.Event{EventID: "e3", EventSource: "sts.amazonaws.com", EventName: "AssumeRole", AccountID: "111122223333",
		PrincipalType: "AWSAccount", PrincipalAccountID: "444455556666", PrincipalID: "AROAEXAMPLE",
		RequestFacts: map[string]string{agentruntime.FactRoleARN: "arn:aws:iam::111122223333:role/path/partner"}}
	for _, c := range []struct {
		f    detect.Finding
		e    agentruntime.Event
		bg   bool
		want string
	}{
		{detect.Finding{Detection: detect.D5, Detail: "10 authorization denials within 5 minutes"}, iam, false, "10 AWS API calls denied in 5 minutes"},
		{detect.Finding{Detection: detect.RRefusedSweep, Detail: "attempted and refused on 4 distinct services within 5 minutes (iam, s3; x)"}, iam, false,
			"AWS API calls to 4 services denied in 5 minutes (iam, s3)"},
		{detect.Finding{Detection: detect.D3, Detail: "x"}, iam, true, "Denied: iam:ListUsers on the account's IAM users, a read the AWS console makes by itself while a person browses"},
		{detect.Finding{Detection: detect.RFastPivot, Detail: "x"}, param, false,
			"Denied: ssm:GetParameter on parameter /example/ledger with a new credential from a new place"},
		{detect.Finding{Detection: detect.RXAccount, Detail: "x"}, assume, false, "AWS account 444455556666 assumed role partner"},
		{detect.Finding{Detection: detect.RGuardDuty, Detail: "GuardDuty reported Recon:X (severity 5.0): Unusual calls; API iam:ListUsers"}, iam, false, "GuardDuty: Unusual calls"},
	} {
		if got := displayFinding(c.f, c.e, c.bg); got != c.want {
			t.Errorf("%s: %q, want %q", c.f.Detection, got, c.want)
		}
	}
}

// A person's title is never rewritten; one AuthSec put there is.
func TestDisplayTitleOfACase(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	made := iamCall("e1", "CreateRole", "", at, map[string]string{agentruntime.FactRoleName: "example-app"})
	admin := iamCall("e2", "AttachRolePolicy", "", at.Add(time.Minute), map[string]string{agentruntime.FactRoleName: "example-app",
		agentruntime.FactPolicyARN: "arn:aws:iam::aws:policy/AdministratorAccess"})
	id := uuid.New()
	refs, _ := json.Marshal([]AgentAlertEventRef{{EventID: "e1", Source: made.EventSource, Name: made.EventName, Detail: "x", Result: "succeeded"}})
	alert := displayCaseAlert{CaseID: id, Detection: string(detect.D3), Severity: "medium", Title: "Role `example-deploy` (IAM role) created role `example-app` (`CreateRole`)", Evidence: string(refs)}
	records := map[string]agentruntime.Event{"e1": made}
	for name, c := range map[string]struct {
		openedBy, title string
		later           []agentruntime.Event
		want            displayTitle
	}{
		"system":                       {"system", alert.Title, nil, displayTitle{"Role example-app created", TitleSourceGenerated}},
		"system, a later admin grant":  {"system", alert.Title, []agentruntime.Event{admin}, displayTitle{"AdministratorAccess attached to example-app", TitleSourceGenerated}},
		"a person, the alert's title":  {uuid.NewString(), alert.Title, nil, displayTitle{"Role example-app created", TitleSourceGenerated}},
		"a person's own title":         {uuid.NewString(), "Check this deploy", []agentruntime.Event{admin}, displayTitle{"Check this deploy", TitleSourceAnalyst}},
		"a person's edit of the title": {uuid.NewString(), alert.Title + " again", nil, displayTitle{alert.Title + " again", TitleSourceAnalyst}},
	} {
		d := &displaySet{alerts: []displayCaseAlert{alert}, cited: map[uuid.UUID][]string{id: {"e1"}},
			later: map[uuid.UUID][]agentruntime.Event{id: c.later}, records: records}
		got := d.title(AgentCase{ID: id, OpenedBy: c.openedBy, Title: c.title})
		if got != c.want {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
}

// The title proposed for a case opened on one call: what AWS answered decides
// the verb, and a target that isn't known is never named.
func TestCallTitle(t *testing.T) {
	read := agentruntime.Event{EventSource: "ssm.amazonaws.com", EventName: "GetParameter", PrincipalType: "AssumedRole",
		SessionIssuerARN: "arn:aws:iam::111122223333:role/service/app-role", RequestFacts: map[string]string{agentruntime.FactParameter: "/example/ledger"}}
	for _, c := range []struct{ code, target, want string }{
		{"AccessDeniedException", "ledger", "app-role attempted to read ledger"},
		{"", "ledger", "app-role read ledger"},
		{"ThrottlingException", "ledger", "app-role tried to read ledger; the call failed"},
		{"AccessDeniedException", "", "app-role attempted to read a parameter"},
	} {
		e := read
		e.ErrorCode, e.AuthorizationDenied = c.code, c.code == "AccessDeniedException"
		if got := agentCaseCallTitle(e, c.target); got != c.want {
			t.Errorf("%q, want %q", got, c.want)
		}
	}
	if got := agentCaseCallTitle(modelCall("AccessDeniedException", "0"), ""); got != "example-app attempted to call a Bedrock model" {
		t.Errorf("model: %q", got)
	}
	ec2 := agentruntime.Event{EventSource: "ec2.amazonaws.com", EventName: "DescribeVpcs", PrincipalType: "IAMUser", PrincipalARN: "arn:aws:iam::111122223333:user/ci"}
	if got := agentCaseCallTitle(ec2, ""); got != "ci called ec2:DescribeVpcs" {
		t.Errorf("another call: %q", got)
	}
}

// Reads by callers who were not signed in: what succeeded leads, whatever else
// was refused, and a count is said only when every read is still cited.
func TestDisplayTitleOfAnonymousReads(t *testing.T) {
	read := func(id, key, code string) agentruntime.Event {
		e := agentruntime.Event{EventID: id, EventSource: "s3.amazonaws.com", EventName: "GetObject", AccountID: "111122223333", PrincipalType: "AWSAccount",
			PrincipalAccountID: "anonymous", ErrorCode: code, AuthorizationDenied: code != "", RequestFacts: map[string]string{agentruntime.FactBucket: "example-docs"}}
		if key != "" {
			e.RequestFacts[agentruntime.FactObjectKey] = key
		}
		return e
	}
	list := read("l", "", "")
	list.EventName = "ListObjects"
	signedIn := read("s", "a/other.txt", "")
	signedIn.PrincipalAccountID = "444455556666"
	refused := read("r", "a/x.txt", "AccessDenied")
	for name, c := range map[string]struct {
		calls   []agentruntime.Event
		uncited int
		want    string
	}{
		"one object twice, and a refusal": {[]agentruntime.Event{refused, read("1", "a/report.pdf", ""), read("2", "a/report.pdf", "")}, 0, "Anonymous caller read report.pdf twice"},
		"one object three times":          {[]agentruntime.Event{read("1", "k.txt", ""), read("2", "k.txt", ""), read("3", "k.txt", "")}, 0, "Anonymous caller read k.txt 3 times"},
		"three objects":                   {[]agentruntime.Event{read("1", "a/x", ""), read("2", "b/x", ""), read("3", "c", "")}, 0, "Anonymous caller read 3 S3 objects"},
		"no key":                          {[]agentruntime.Event{read("1", "", "")}, 0, "Anonymous caller read an S3 object"},
		"none succeeded":                  {[]agentruntime.Event{refused}, 0, "Attempt by an anonymous caller to read S3 objects"},
		"one object, citations cut":       {[]agentruntime.Event{read("1", "a/report.pdf", ""), read("2", "a/report.pdf", "")}, 9, "Anonymous caller read report.pdf"},
		"several, citations cut":          {[]agentruntime.Event{read("1", "a", ""), read("2", "b", "")}, 9, "Anonymous caller read S3 objects"},
		"only a listing succeeded":        {[]agentruntime.Event{refused, list}, 0, "Anonymous caller listed bucket example-docs"},
		"not a signed-in caller's":        {[]agentruntime.Event{read("1", "a/report.pdf", ""), signedIn}, 0, "Anonymous caller read report.pdf"},
		"a long name": {[]agentruntime.Event{read("1", "a/a-very-long-file-name-that-goes-on-for-far-more-than-a-title-can-hold-2026.pdf", "")}, 0,
			"Anonymous caller read a-very-long-file-name-that-goes-on-for-far-…an-hold-2026.pdf"},
	} {
		var refs []AgentAlertEventRef
		records, result := map[string]agentruntime.Event{}, "attempted"
		for _, e := range c.calls {
			r := AgentAlertEventRef{EventID: e.EventID, Source: e.EventSource, Name: e.EventName, Detail: "x", Result: agentEvidenceResult(e)}
			if e.ActorKind() != agentruntime.ActorAnonymous {
				continue // another alert's
			}
			if r.Result == "succeeded" {
				result = r.Result
			}
			refs, records[e.EventID] = append(refs, r), e
		}
		raw, _ := json.Marshal(refs)
		a := displayCaseAlert{Detection: string(detect.RAnonS3), Title: "stored", Evidence: string(raw), EventCount: len(refs) + c.uncited, EvidenceResult: result}
		if got := displayAlert(a, records); got != (displayTitle{c.want, TitleSourceGenerated}) {
			t.Errorf("%s: %+v, want %q", name, got, c.want)
		}
	}
}

// An identity that made model calls is called an AI workload only when compute
// runs as it: a role nothing runs as is a role.
func TestAlertTitleCallsNoRoleAWorkload(t *testing.T) {
	e := agentruntime.Event{PrincipalType: "AssumedRole", PrincipalARN: "arn:aws:sts::111122223333:assumed-role/ops/session",
		AccountID: "111122223333", EventSource: "iam.amazonaws.com", EventName: "ListUsers"}
	for label, want := range map[string]string{
		agentruntime.LabelAIWorkload:     "Role `ops` (IAM role)",
		agentruntime.LabelSuggestedAgent: "Role `ops` (IAM role)",
	} {
		in := agentTitleInput{Subject: agentruntime.Subject{Name: "ops", Label: label}, Event: e}
		if got := agentTitleActorOf(in).phrase(); got != want {
			t.Errorf("%s with no workload: %q, want %q", label, got, want)
		}
		in.Facts.Workloads = 2
		if got := agentTitleActorOf(in).phrase(); got != "AI workload `ops` (IAM role shared by 2 workloads)" {
			t.Errorf("%s with two workloads: %q", label, got)
		}
	}
}
