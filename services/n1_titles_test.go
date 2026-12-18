package services

import (
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
)

// N1-6 (PR #114 review §2, SPEC §3 claim boundaries), in the title grammar
// (agent_alert_title.go): a refused call's title says "was refused", a
// failed one "failed"; only a call that succeeded is said as done. An
// identity without an AI label is never called "not an agent". A title is
// delivered to Slack and the SIEM, so it never names the secret.
func TestN1TitlesClaimOnlyWhatTheEvidenceShows(t *testing.T) {
	s3 := func(code string, denied bool) agentruntime.Event {
		return agentruntime.Event{PrincipalType: "AWSAccount", PrincipalAccountID: "anonymous", AccountID: "111111111111",
			EventSource: "s3.amazonaws.com", EventName: "GetObject", ErrorCode: code, AuthorizationDenied: denied,
			RequestFacts: map[string]string{agentruntime.FactBucket: "b", agentruntime.FactObjectKey: "k"}}
	}
	anon := agentruntime.Subject{Name: "anonymous caller (account 1)", Label: AgentAlertLabelUnresolved}
	title := func(subj agentruntime.Subject, d detect.ID, e agentruntime.Event) string {
		return agentAlertTitle(agentTitleInput{Subject: subj, Finding: detect.Finding{Detection: d}, Event: e})
	}
	for _, c := range []struct {
		d    detect.ID
		e    agentruntime.Event
		want string
	}{
		{detect.RAnonS3, s3("AccessDenied", true), "Anonymous caller (not signed in) was refused `s3:GetObject` on object `k` in bucket `b`"},
		{detect.RAnonS3, s3("NoSuchKey", false), "Anonymous caller (not signed in) tried `s3:GetObject` on object `k` in bucket `b` and it failed (NoSuchKey)"},
		{detect.RAnonS3, s3("", false), "Anonymous caller (not signed in) read object `k` in bucket `b` (`GetObject`)"},
	} {
		if got := title(anon, c.d, c.e); got != c.want {
			t.Errorf("%s on %q: title %q, want %q", c.d, c.e.ErrorCode, got, c.want)
		}
	}
	read := agentruntime.Event{PrincipalType: "AssumedRole", SessionIssuerARN: "arn:aws:iam::111111111111:role/ci", AccountID: "111111111111",
		EventSource: "secretsmanager.amazonaws.com", EventName: "GetSecretValue",
		RequestFacts: map[string]string{agentruntime.FactSecretID: "db-password"}}
	for _, subj := range []agentruntime.Subject{{IdentityID: uuid.New(), Name: "ci"}, {Name: "ci", Label: AgentAlertLabelUnresolved}} {
		if got := title(subj, detect.D1, read); strings.Contains(got, "not an agent") || !strings.Contains(got, "`ci` (IAM role") {
			t.Errorf("unlabelled subject %q: title %q", subj.Label, got)
		}
	}
	if got := title(agentruntime.Subject{Name: "ci", Label: AgentAlertLabelUnresolved}, detect.D1, read); !strings.Contains(got, "not in AuthSec's inventory") {
		t.Errorf("unresolved title %q", got)
	}
	if got := title(agentruntime.Subject{Name: "bot", Label: agentruntime.LabelAgent}, detect.D1, read); got != "AI agent `ci` (IAM role) read a secret (`GetSecretValue`)" {
		t.Errorf("agent title %q", got)
	}
}

func TestCrossAccountCallerNamedOnce(t *testing.T) {
	e := agentruntime.Event{PrincipalType: "AWSAccount", PrincipalID: "AIDAEXAMPLE", PrincipalAccountID: "111111111111", AccountID: "222222222222", EventSource: "sts.amazonaws.com", EventName: "AssumeRole", RequestFacts: map[string]string{agentruntime.FactRoleARN: "arn:aws:iam::222222222222:role/Example"}}
	got := agentAlertTitle(agentTitleInput{Subject: agentruntime.Subject{Label: AgentAlertLabelUnresolved}, Finding: detect.Finding{Detection: detect.RXAccount}, Event: e})
	if strings.Count(got, e.PrincipalAccountID) != 1 || !strings.Contains(got, "Example") {
		t.Fatal(got)
	}
}
