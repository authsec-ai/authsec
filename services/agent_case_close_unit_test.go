package services

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"
)

// PR #114 review fix L4: the close rule's pure parts.

func TestL4CaseOutcomeMapsToTheAlertOutcomeOfTheSameName(t *testing.T) {
	for _, o := range []string{AgentCaseOutcomeTruePositive, AgentCaseOutcomeBenign, AgentCaseOutcomeFalsePositive, AgentCaseOutcomeDuplicate} {
		got := AgentCaseAlertOutcome(o)
		if got != o || !ValidAgentAlertOutcome(got) {
			t.Errorf("case outcome %s -> alert outcome %s", o, got)
		}
	}
	if got := AgentCaseAlertOutcome(""); got != AgentAlertOutcomeNotRecorded {
		t.Errorf("no outcome -> %s, want not_recorded", got)
	}
}

func TestL4RevisionCheck(t *testing.T) {
	c := &AgentCase{Revision: 7}
	if err := checkAgentCaseRevision(c, nil); err != nil {
		t.Fatalf("no expectation: %v", err)
	}
	seven, six := int64(7), int64(6)
	if err := checkAgentCaseRevision(c, &seven); err != nil {
		t.Fatalf("current revision: %v", err)
	}
	err := checkAgentCaseRevision(c, &six)
	var ge *GovError
	if !errors.As(err, &ge) || ge.Status != http.StatusConflict || ge.Code != GovCodeCaseChanged ||
		ge.Detail["revision"] != int64(7) || ge.Detail["expected"] != int64(6) {
		t.Fatalf("stale revision: %#v", err)
	}
	zero := int64(0)
	if ValidAgentCaseRevision(&zero) == nil || ValidAgentCaseRevision(nil) != nil || ValidAgentCaseRevision(&seven) != nil {
		t.Fatal("revision validation")
	}
}

func TestL4UnfinishedFixStates(t *testing.T) {
	for state, want := range map[string]bool{RemediationAwaitingApproval: true, RemediationApplying: true, RemediationPROpen: true,
		RemediationDraft: false, RemediationPrepared: false, RemediationApplied: false, RemediationProven: false,
		RemediationFailed: false, RemediationPRMerged: false, RemediationPRClosed: false, RemediationCancelled: false} {
		if agentCaseFixUnfinished(state) != want {
			t.Errorf("%s unfinished = %v, want %v", state, !want, want)
		}
	}
}

func TestL4ClipReasonKeepsCharacters(t *testing.T) {
	s := strings.Repeat("é", 600) // 1200 bytes
	got := clipReason(s, 1000)
	if len(got) > 1000 || !utf8.ValidString(got) || len(got) != 1000 {
		t.Fatalf("clip: %d bytes, valid %v", len(got), utf8.ValidString(got))
	}
	if clipReason("short", 1000) != "short" {
		t.Fatal("short reason changed")
	}
}
