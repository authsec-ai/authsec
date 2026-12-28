package services

import (
	"strings"
	"testing"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
)

// AS-458: a caller is the part of its name that is the same next time.
func TestFederatedCallerOf(t *testing.T) {
	const (
		github = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com:sts.amazonaws.com:"
		eks    = "arn:aws:iam::111122223333:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE:sts.amazonaws.com:"
		pool   = "cognito-identity.amazonaws.com:us-east-1:00000000-0000-0000-0000-000000000001:"
	)
	web := func(provider, name string) agentruntime.Event {
		return agentruntime.Event{EventSource: "sts.amazonaws.com", EventName: "AssumeRoleWithWebIdentity",
			PrincipalType: "WebIdentityUser", PrincipalID: provider + name, UserName: name}
	}
	saml := func(name, format, session string) agentruntime.Event {
		return agentruntime.Event{EventSource: "sts.amazonaws.com", EventName: "AssumeRoleWithSAML", PrincipalType: "SAMLUser",
			PrincipalID: "idp=:" + name, UserName: name, RequestFacts: map[string]string{
				agentruntime.FactSAMLSubjectType: format, agentruntime.FactRoleSessionName: session}}
	}
	for name, c := range map[string]struct {
		e      agentruntime.Event
		want   string
		person bool
	}{
		"a lasting SAML name":            {saml("alex@example.com", "persistent", "alex"), "idp=:alex@example.com", true},
		"a SAML name for one sign-in":    {saml("_a1b2c3", "transient", "alex@example.com"), "idp=:alex@example.com", true},
		"the same without a session":     {saml("_a1b2c3", "transient", ""), "idp=:_a1b2c3", true},
		"a GitHub branch":                {web(github, "repo:acme/app:ref:refs/heads/main"), github + "repo:acme/app", false},
		"a GitHub pull request":          {web(github, "repo:acme/app:pull_request"), github + "repo:acme/app", false},
		"a GitHub environment, with ids": {web(github, "repo:acme@1/app@2:environment:prod"), github + "repo:acme@1/app@2", false},
		"a GitLab branch":                {web("gitlab.com:aud:", "project_path:acme/app:ref_type:branch:ref:main"), "gitlab.com:aud:project_path:acme/app", false},
		"a commit":                       {web("ci:aud:", "organization:acme:pipeline:app:ref:refs/heads/main:commit:abc:step:1"), "ci:aud:organization:acme:pipeline:app", false},
		"a Kubernetes service account":   {web(eks, "system:serviceaccount:ops:deployer"), eks + "system:serviceaccount:ops:deployer", false},
		"an app user of a Cognito pool":  {web(pool, "us-east-1:00000000-0000-0000-0000-0000000000aa"), pool, false},
	} {
		if got, ok := federatedCallerOf(c.e); !ok || got.key() != c.want || got.Person != c.person {
			t.Errorf("%s: %q person=%v ok=%v, want %q person=%v", name, got.key(), got.Person, ok, c.want, c.person)
		}
	}
	// Opaque ids that read like secrets: two people stay two, and neither id is kept.
	one, two := "Ab1"+strings.Repeat("x", 37), "Ab1"+strings.Repeat("y", 37)
	a, _ := federatedCallerOf(saml(one, "persistent", "s"))
	b, _ := federatedCallerOf(saml(two, "persistent", "s"))
	if a.key() == b.key() || strings.Contains(a.key(), one) || !strings.HasPrefix(a.key(), "idp=:sha256:") {
		t.Errorf("opaque ids: %q and %q", a.key(), b.key())
	}
	refused := web(github, "repo:acme/app:pull_request")
	refused.ErrorCode = "AccessDenied"
	other := saml("alex@example.com", "persistent", "alex")
	other.EventName = "AssumeRole"
	for name, e := range map[string]agentruntime.Event{"a refused sign-in": refused, "another call": other} {
		if got, ok := federatedCallerOf(e); ok {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// The title names who signed in and what the role is, never "for the first time".
func TestTitleOfAFederatedAdminOpening(t *testing.T) {
	const role = "arn:aws:iam::111122223333:role/ops-admin"
	person := agentruntime.Event{EventID: "e1", EventSource: "sts.amazonaws.com", EventName: "AssumeRoleWithSAML", AccountID: "111122223333",
		PrincipalType: "SAMLUser", PrincipalID: "idp=:_a1b2c3", UserName: "_a1b2c3", RequestFacts: map[string]string{agentruntime.FactRoleARN: role,
			agentruntime.FactSAMLSubjectType: "transient", agentruntime.FactRoleSessionName: "alex@example.com"}}
	repository := agentruntime.Event{EventID: "e2", EventSource: "sts.amazonaws.com", EventName: "AssumeRoleWithWebIdentity", AccountID: "111122223333",
		PrincipalType: "WebIdentityUser", PrincipalID: "ci:aud:repo:acme/app:pull_request", UserName: "repo:acme/app:pull_request",
		RequestFacts: map[string]string{agentruntime.FactRoleARN: role}}
	f := detect.Finding{Detection: detect.D7, Detail: "assumed " + role + detect.FederatedAdminDetail}
	for name, c := range map[string]struct {
		e           agentruntime.Event
		actor, call string
	}{
		"a person":     {person, "Person `alex@example.com` (SAML federated user)", "AssumeRoleWithSAML"},
		"a repository": {repository, "Federated user `repo:acme/app:pull_request` (signed in with web identity)", "AssumeRoleWithWebIdentity"},
	} {
		_, called, ok := unresolvedPrincipalKey(c.e)
		if !ok {
			t.Fatalf("%s: no subject", name)
		}
		in := agentTitleInput{Finding: f, Event: c.e, Subject: agentruntime.Subject{Label: AgentAlertLabelUnresolved, Name: called}}
		if got := agentTitleActorOf(in).phrase(); got != c.actor {
			t.Errorf("%s: actor %q, want %q", name, got, c.actor)
		}
		if got, want := agentTitlePredicate(in), "assumed role `ops-admin` (`"+c.call+"`), a role configured with administrative permissions"; got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
		if got, want := displayFinding(f, c.e, false), "Assumed role ops-admin, a role configured with administrative permissions"; got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}
