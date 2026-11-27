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
		{"another session of the same role, same IP and UA: different credentials (C5-2)",
			c5Sig(role, nil, "", sessA, "198.51.100.1", "boto3/1"), c5Sig(role, nil, "", sessB, "198.51.100.1", "boto3/1"), "weak", "identity:"},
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
	if j, m, w := chooseAgentCaseMatch(ms); j == nil || j.ID != ms[2].ID || m != nil || w != nil {
		t.Fatalf("strong: %v %v %v", j, m, w)
	}
	// Medium never joins (§6.6 as revised): it is suggested; weak links.
	ms = []agentCaseCandidateMatch{c("weak"), c("medium")}
	if j, m, w := chooseAgentCaseMatch(ms); j != nil || len(m) != 1 || m[0].ID != ms[1].ID || len(w) != 1 || w[0].ID != ms[0].ID {
		t.Fatalf("medium: %v %v %v", j, m, w)
	}
	var weak []agentCaseCandidateMatch
	for i := 0; i < 8; i++ {
		weak = append(weak, c("weak"), c("medium"))
	}
	if j, m, w := chooseAgentCaseMatch(weak); j != nil || len(w) != agentCaseWeakLinks || len(m) != agentCaseWeakLinks || w[0].ID != weak[0].ID {
		t.Fatalf("at most %d suggestions and links: %v %d %d", agentCaseWeakLinks, j, len(m), len(w))
	}
}

func TestAgentCaseSuggestionReason(t *testing.T) {
	r := AgentCaseSuggestionReason([]string{"identity:x", "ip:198.51.100.1", "ua:boto3"})
	if !strings.Contains(r, "not joined") || !strings.Contains(r, "198.51.100.1") || !strings.Contains(r, "boto3") {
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
	if len(got) != 2 || got[0].Strength != "strong" || got[0].Matched[0] != "access_key:AKIAKEY1" || got[1].Strength != "weak" {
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
