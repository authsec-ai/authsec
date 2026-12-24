package services

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// SecOps C5 (§6.6): indicator strength, joining, attribution.

func TestAgentCaseStrongSession(t *testing.T) {
	for key, want := range map[string]bool{
		"key:AKIAIOSFODNN7EXAMPLE": true,
		"key:":                     false,
		"sess:arn:aws:iam::111111111111:role/ci/deploy/run-42@2026-11-27T10:00:00Z":            true,
		"sess:arn:aws:iam::111111111111:role/ci/deploy/alice@example.com@2026-11-27T10:00:00Z": true,
		"sess:arn:aws:iam::111111111111:role/ci/@2026-11-27T10:00:00Z":                         false, // no name
		"sess:arn:aws:iam::111111111111:role/ci/run-42@":                                       false, // no issue time
		"principal:arn:aws:iam::111111111111:user/alice":                                       false,
		"unknown": false,
		"":        false,
	} {
		if got := AgentCaseStrongSession(key); got != want {
			t.Errorf("AgentCaseStrongSession(%q) = %v, want %v", key, got, want)
		}
	}
	iss, name, at, ok := ParseAgentCaseSession("sess:arn:aws:iam::111111111111:role/ci/deploy/alice@example.com@2026-11-27T10:00:00Z")
	if !ok || iss != "arn:aws:iam::111111111111:role/ci/deploy" || name != "alice@example.com" || at != "2026-11-27T10:00:00Z" {
		t.Fatalf("parse: %q %q %q %v", iss, name, at, ok)
	}
}

func c5Sig(identity uuid.UUID, workloads []uuid.UUID, key, session, ip, ua string) agentCaseSignals {
	wl, _ := json.Marshal(workloads)
	return agentCaseSignalsOf(identity, wl, key, nil, session, ip, nil, ua)
}

func TestAgentCaseMatchStrengths(t *testing.T) {
	role, other, wl := uuid.New(), uuid.New(), uuid.New()
	sessA := "sess:arn:aws:iam::111111111111:role/app/attacker@2026-11-27T10:00:00Z"
	sessB := "sess:arn:aws:iam::111111111111:role/app/ci-run-7@2026-11-27T09:00:00Z"
	cases := []struct {
		name     string
		a, m     agentCaseSignals
		strength string
		matched  string
	}{
		{"same key", c5Sig(role, nil, "AKIAKEY1", "key:AKIAKEY1", "198.51.100.1", "boto3/1"),
			c5Sig(other, nil, "AKIAKEY1", "key:AKIAKEY1", "203.0.113.9", "curl/8"), "strong", "access_key:AKIAKEY1"},
		{"same session", c5Sig(role, nil, "", sessA, "", ""), c5Sig(role, nil, "", sessA, "", ""), "strong", "session:"},
		{"same identity, IP, no credential on one side", c5Sig(role, nil, "", "", "198.51.100.1", ""),
			c5Sig(role, nil, "AKIAKEY1", "key:AKIAKEY1", "198.51.100.1", ""), "medium", "ip:198.51.100.1"},
		{"same identity, UA family, no credentials", c5Sig(role, nil, "", "", "", "Boto3/1.34 md/x"),
			c5Sig(role, nil, "", "", "", "boto3/1.20"), "medium", "ua:boto3"},
		// N3-1: the same role re-assumed from the same address is a
		// suggested link (medium), never a join, and says the credentials differ.
		{"the same role re-assumed from the same IP: medium between different credentials (N3-1)",
			c5Sig(role, nil, "", sessA, "198.51.100.1", "python-requests/2"), c5Sig(role, nil, "", sessB, "198.51.100.1", "aws-cli/2"), "medium", "other_credential"},
		{"another session of the same role, same UA family only (N3-1)",
			c5Sig(role, nil, "", sessA, "198.51.100.1", "boto3/1"), c5Sig(role, nil, "", sessB, "203.0.113.7", "Boto3/1.34"), "medium", "ua:boto3"},
		// The CI-vs-attacker case: another session, another address, another tool.
		{"CI session vs attacker session of one role: different IP and UA stay weak",
			c5Sig(role, nil, "", sessA, "203.0.113.66", "python-requests/2.31"), c5Sig(role, nil, "", sessB, "198.51.100.20", "aws-cli/2.15.0"), "weak", "identity:"},
		{"service-invoked sessions share a service host and aws internal: weak between credentials",
			c5Sig(role, nil, "", sessA, "lambda.amazonaws.com", "AWS Internal"), c5Sig(role, nil, "", sessB, "lambda.amazonaws.com", "AWS Internal"), "weak", "identity:"},
		{"another key of the same user", c5Sig(role, nil, "AKIAKEY1", "key:AKIAKEY1", "", ""),
			c5Sig(role, nil, "AKIAKEY2", "key:AKIAKEY2", "", ""), "weak", "identity:"},
		{"same workload only", c5Sig(role, []uuid.UUID{wl}, "", "", "", ""), c5Sig(other, []uuid.UUID{wl}, "", "", "", ""), "weak", "workload:"},
		{"same identity, nothing else", c5Sig(role, nil, "", "", "", ""), c5Sig(role, nil, "", "", "", ""), "weak", "identity:"},
		{"nothing shared", c5Sig(role, nil, "AKIAKEY1", "", "198.51.100.1", ""), c5Sig(other, nil, "AKIAKEY2", "", "198.51.100.1", ""), "", ""},
		{"an incomplete session is no credential (C5-3)", c5Sig(role, nil, "", "sess:arn:aws:iam::1:role/app/@", "198.51.100.1", ""),
			c5Sig(role, nil, "", "sess:arn:aws:iam::1:role/app/@", "198.51.100.1", ""), "medium", "ip:"},
	}
	for _, c := range cases {
		got := matchAgentCaseSignals(c.a, c.m)
		if got.Strength != c.strength {
			t.Errorf("%s: strength %q, want %q (%v)", c.name, got.Strength, c.strength, got.Matched)
			continue
		}
		if c.matched != "" && !strings.Contains(strings.Join(got.Matched, ","), c.matched) {
			t.Errorf("%s: matched %v, want %q", c.name, got.Matched, c.matched)
		}
	}
}

func TestChooseAgentCaseMatch(t *testing.T) {
	c := func(s string) agentCaseCandidateMatch {
		return agentCaseCandidateMatch{agentCaseCandidate: agentCaseCandidate{ID: uuid.New()}, AgentCaseMatch: AgentCaseMatch{Strength: s}}
	}
	// Most recently active first: the strong one wins over a fresher medium.
	ms := []agentCaseCandidateMatch{c("weak"), c("medium"), c("strong"), c("strong")}
	if j, m, w := chooseAgentCaseMatch(ms, nil); j == nil || j.ID != ms[2].ID || m != nil || w != nil {
		t.Fatalf("strong: %v %v %v", j, m, w)
	}
	// Medium never joins (§6.6 as revised): it is suggested; weak links.
	ms = []agentCaseCandidateMatch{c("weak"), c("medium")}
	if j, m, w := chooseAgentCaseMatch(ms, nil); j != nil || len(m) != 1 || m[0].ID != ms[1].ID || len(w) != 1 || w[0].ID != ms[0].ID {
		t.Fatalf("medium: %v %v %v", j, m, w)
	}
	var weak []agentCaseCandidateMatch
	for i := 0; i < 8; i++ {
		weak = append(weak, c("weak"), c("medium"))
	}
	if j, m, w := chooseAgentCaseMatch(weak, nil); j != nil || len(w) != agentCaseWeakLinks || len(m) != agentCaseWeakLinks || w[0].ID != weak[0].ID {
		t.Fatalf("at most %d suggestions and links: %v %d %d", agentCaseWeakLinks, j, len(m), len(w))
	}
}

func TestAgentCaseSuggestionReason(t *testing.T) {
	r := AgentCaseSuggestionReason([]string{"identity:x", "ip:198.51.100.1", "ua:boto3"})
	if r != "Same identity, same source IP 198.51.100.1, same client boto3, but no session or key in common, so AuthSec didn't join them." {
		t.Fatal(r)
	}
	if r := AgentCaseSuggestionReason([]string{"identity:x", "ip:198.51.100.1", "other_credential"}); !strings.Contains(r, "a different session or key") {
		t.Fatal(r)
	}
	if r := AgentCaseSuggestionReason(nil); r != "Partial match, but no session or key in common, so AuthSec didn't join them." {
		t.Fatal(r)
	}
	if !strings.Contains(AgentCaseWhy("medium", []string{"ip:198.51.100.1"}), "operator accepted") {
		t.Fatal("why of an accepted suggestion")
	}
}

func TestBestAgentCaseMatches(t *testing.T) {
	role := uuid.New()
	a := c5Sig(role, nil, "AKIAKEY1", "key:AKIAKEY1", "198.51.100.1", "")
	c1, c2 := uuid.New(), uuid.New()
	cands := []agentCaseCandidate{{ID: c1}, {ID: c2}}
	members := []agentCaseMemberSignals{
		// c1: the same role from another key (weak) and the same key (strong).
		{CaseID: c1, IdentityID: role, AccessKeyID: "AKIAKEY9", SessionKey: "key:AKIAKEY9"},
		{CaseID: c1, IdentityID: role, AccessKeyID: "AKIAKEY1", SessionKey: "key:AKIAKEY1"},
		// c2: the same role from another key only.
		{CaseID: c2, IdentityID: role, AccessKeyID: "AKIAKEY8", SessionKey: "key:AKIAKEY8", SourceIP: "198.51.100.1"},
	}
	got := bestAgentCaseMatches(a, cands, members)
	// c2: another key of the role from the same IP is medium (N3-1), suggested only.
	if len(got) != 2 || got[0].Strength != "strong" || got[0].Matched[0] != "access_key:AKIAKEY1" || got[1].Strength != "medium" {
		t.Fatalf("best matches: %+v", got)
	}
}

func TestAgentCaseWhy(t *testing.T) {
	if w := AgentCaseWhy("strong", []string{"access_key:AKIAKEY1"}); !strings.Contains(w, "strong") || !strings.Contains(w, "AKIAKEY1") {
		t.Error(w)
	}
	if w := AgentCaseWhy("medium", []string{"identity:x", "ip:198.51.100.1"}); !strings.Contains(w, "medium confidence") || !strings.Contains(w, "198.51.100.1") {
		t.Error(w)
	}
	for _, j := range []string{"opened", "manual", "unrecorded"} {
		if AgentCaseWhy(j, nil) == "" {
			t.Error(j)
		}
	}
}

func TestAgentCaseAttributionAndScopeWhere(t *testing.T) {
	id := uuid.New()
	sess := "sess:arn:aws:iam::111111111111:role/app/attacker@2026-11-27T10:00:00Z"
	att := agentCaseAttributionOf([]AgentCaseAlert{
		{AgentAlert: AgentAlert{IdentityID: id, AccessKeyID: "AKIAKEY1", AccessKeyIDs: []string{"AKIAKEY1", "ASIAKEY2"},
			SessionKey: "key:AKIAKEY1", SourceIP: "198.51.100.1", SourceIPs: []string{"198.51.100.1"}, UserAgent: "boto3/1",
			PrincipalARN: "arn:aws:iam::111111111111:user/leaked", PrincipalType: "IAMUser"}},
		{AgentAlert: AgentAlert{IdentityID: id, SessionKey: sess, SourceIP: "203.0.113.5", UserAgent: "curl/8",
			PrincipalARN: "arn:aws:iam::111111111111:user/leaked", PrincipalType: "IAMUser"}},
	})
	if strings.Join(att.AccessKeys, ",") != "AKIAKEY1,ASIAKEY2" || len(att.Sessions) != 1 || att.Sessions[0].Name != "attacker" ||
		len(att.Identities) != 1 || len(att.SourceIPs) != 2 || len(att.UserAgents) != 2 {
		t.Fatalf("attribution: %+v", att)
	}
	now := time.Now().UTC()
	sc := &AgentCaseTimelineScope{AccessKeys: att.AccessKeys, Sessions: att.Sessions, From: &now, To: &now}
	where, args := agentCaseScopeWhere(sc)
	if !strings.Contains(where, "access_key_id = ANY") || !strings.Contains(where, "session_created_at") || len(args) != 6 {
		t.Fatalf("scope where: %s %v", where, args)
	}
	r := "none"
	if w, _ := agentCaseScopeWhere(&AgentCaseTimelineScope{Reason: &r}); w != "" {
		t.Fatal("a scope with a reason selects nothing")
	}
	for in, want := range map[[2]string]string{{"denied", "AccessDenied"}: "refused", {"error", "NoSuchKey"}: "failed",
		{"success", ""}: "succeeded", {"", "Throttling"}: "failed"} {
		if got := agentCaseCallResult(in[0], in[1]); got != want {
			t.Errorf("result %v = %q, want %q", in, got, want)
		}
	}
}

// N3-2: the split rule reads the alert's outcome, not its rule.
func TestAgentAlertOutcomeByEvidenceResult(t *testing.T) {
	for _, c := range []struct{ det, result, want string }{
		{"R-FAST-PIVOT", "succeeded", AgentAlertClassSuccess}, // a signal by rule
		{"D1", "attempted", AgentAlertClassAttempt},           // a success by rule
		{"R-REFUSED-SWEEP", "attempted", AgentAlertClassAttempt},
		{"D1", "", AgentAlertClassSuccess},        // before 271: the rule's class
		{"D5", "", AgentAlertClassAttempt},        // before 271
		{"D6", "reported", AgentAlertClassSignal}, // a GuardDuty finding: the rule's class
	} {
		if got := AgentAlertOutcome(c.det, c.result); got != c.want {
			t.Errorf("AgentAlertOutcome(%q, %q) = %q, want %q", c.det, c.result, got, c.want)
		}
	}
}

// N3-3: an operator's decision is named in the why.
func TestAgentCaseMemberWhyNamesTheOperator(t *testing.T) {
	op := uuid.NewString()
	if w := AgentCaseMemberWhy("manual", []string{"identity:x"}, op); !strings.Contains(w, "An operator put") ||
		!strings.Contains(w, "the same identity") || !strings.Contains(w, op) {
		t.Error(w)
	}
	if w := AgentCaseMemberWhy("manual", nil, op); !strings.Contains(w, "no indicator") {
		t.Error(w)
	}
	if w := AgentCaseMemberWhy("medium", []string{"identity:x", "ip:198.51.100.1", "other_credential"}, op); !strings.Contains(w, "operator accepted") ||
		!strings.Contains(w, "different credential") || !strings.Contains(w, op) {
		t.Error(w)
	}
	if w := AgentCaseMemberWhy("strong", []string{"access_key:AKIAKEY1"}, "system"); strings.Contains(w, "decided by") {
		t.Error(w)
	}
}

// AS-272 (D-272-1): EventBridge's service-linked role reads its connection
// secret in a new session every time, from the service's host name with the
// service's host name as user agent. Those sessions share what every
// service-invoked session shares: a weak tie, never a suggestion.
func TestAgentCaseServiceHostUserAgentTiesNothingBetweenCredentials(t *testing.T) {
	slr := uuid.New()
	sessA := "sess:arn:aws:iam::268257862962:role/aws-service-role/apidestinations.events.amazonaws.com/AWSServiceRoleForAmazonEventBridgeApiDestinations/a@2026-12-16T11:00:00Z"
	sessB := "sess:arn:aws:iam::268257862962:role/aws-service-role/apidestinations.events.amazonaws.com/AWSServiceRoleForAmazonEventBridgeApiDestinations/b@2026-12-16T12:00:00Z"
	host := "apidestinations.events.amazonaws.com"
	got := matchAgentCaseSignals(c5Sig(slr, nil, "ASIA1", sessA, host, host), c5Sig(slr, nil, "ASIA2", sessB, host, host))
	if got.Strength != AgentCaseStrengthWeak {
		t.Fatalf("service host user agent between two sessions: %q %v, want weak", got.Strength, got.Matched)
	}
	// Without a credential on either side the shared user agent still says
	// medium (N3-1 unchanged), and the same session is still strong.
	if got := matchAgentCaseSignals(c5Sig(slr, nil, "", "", "", host), c5Sig(slr, nil, "", "", "", host)); got.Strength != AgentCaseStrengthMedium {
		t.Fatalf("no credentials: %q", got.Strength)
	}
	if got := matchAgentCaseSignals(c5Sig(slr, nil, "", sessA, host, host), c5Sig(slr, nil, "", sessA, host, host)); got.Strength != AgentCaseStrengthStrong {
		t.Fatalf("same session: %q", got.Strength)
	}
}

// AS-272 (D-272-2, D-272-3): N alerts of one kind (identity and detection)
// that each opened a case are tied to one case each -- the most recently
// active of that kind -- never pairwise; a case an operator refused this kind
// into is not suggested again; other kinds keep their own ties.
func TestAgentCaseNoCombinatorialSuggestions(t *testing.T) {
	role := uuid.New()
	newAlert := c5Sig(role, nil, "", "", "198.51.100.1", "boto3/1")
	newAlert.detection = "D1"
	var cands []agentCaseCandidate
	var members []agentCaseMemberSignals
	// Six earlier cases of the same kind (most recently active first), each
	// tied medium (same identity, same IP), and one of another detection.
	for i := 0; i < 6; i++ {
		id := uuid.New()
		cands = append(cands, agentCaseCandidate{ID: id})
		members = append(members, agentCaseMemberSignals{CaseID: id, IdentityID: role, SourceIP: "198.51.100.1", Detection: "D1"})
	}
	otherKind := uuid.New()
	cands = append(cands, agentCaseCandidate{ID: otherKind})
	members = append(members, agentCaseMemberSignals{CaseID: otherKind, IdentityID: role, SourceIP: "198.51.100.1", Detection: "D7"})

	ms := bestAgentCaseMatches(newAlert, cands, members)
	j, medium, weak := chooseAgentCaseMatch(ms, nil)
	if j != nil || len(weak) != 0 || len(medium) != 2 || medium[0].ID != cands[0].ID || medium[1].ID != otherKind {
		t.Fatalf("one suggestion for the kind (the most recent) and one for the other kind; got join %v medium %d weak %d", j, len(medium), len(weak))
	}

	// The operator refused the most recent one for this kind: the next of
	// the kind is suggested instead, never the refused one again.
	_, medium, _ = chooseAgentCaseMatch(ms, map[uuid.UUID]bool{cands[0].ID: true})
	if len(medium) != 2 || medium[0].ID != cands[1].ID {
		t.Fatalf("after a refusal: %d suggestions, first %v", len(medium), medium)
	}

	// Simulate N alerts of the kind arriving one after another: each opens
	// a case (no strong tie) and ties to the previous one only, so N cases
	// carry N-1 suggestions instead of up to 5 each.
	var open []agentCaseCandidate
	var mem []agentCaseMemberSignals
	ties := 0
	pairs := map[[2]uuid.UUID]bool{}
	for n := 0; n < 10; n++ {
		ms := bestAgentCaseMatches(newAlert, open, mem)
		_, med, wk := chooseAgentCaseMatch(ms, nil)
		id := uuid.New()
		for _, m := range append(med, wk...) {
			k := [2]uuid.UUID{id, m.ID}
			if pairs[k] {
				t.Fatalf("repeated tie %v", k)
			}
			pairs[k] = true
			ties++
		}
		open = append([]agentCaseCandidate{{ID: id}}, open...) // most recent first
		mem = append(mem, agentCaseMemberSignals{CaseID: id, IdentityID: role, SourceIP: "198.51.100.1", Detection: "D1"})
	}
	if ties != 9 {
		t.Fatalf("10 alerts of one kind made %d ties, want 9", ties)
	}
}
