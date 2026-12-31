package services

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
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

// AS-407: closing a case releases none of its stops; the close answer and
// the export list each one still in force with its release step: a stop the
// case holds is released by "Release hold", one it only started by
// "Release stop". Released or failed stops, and stops on an identity of the
// case it neither holds nor started, are not listed.
func TestAS407HeldStopsNameTheReleaseStep(t *testing.T) {
	caseID := uuid.MustParse("11111111-2222-4333-8444-555555555555")
	held, origin, released, other := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	now := time.Now()
	stops := []AgentCaseStop{
		{ID: held, Level: "sessions_before", State: "contained", ProofState: "cannot_verify", LinkedBy: "hold"},
		{ID: origin, Level: "identity", State: "contained", ProofState: "applied", LinkedBy: "origin"},
		{ID: released, Level: "identity", State: "released", ReleasedAt: &now, LinkedBy: "hold"},
		{ID: other, Level: "identity", State: "contained", LinkedBy: "identity"},
	}
	out := agentCaseHeldStopsOf(caseID, stops, map[uuid.UUID]bool{held: true, released: true})
	if len(out) != 2 {
		t.Fatalf("two stops still in force: %+v", out)
	}
	if out[0].ContainmentID != held || !out[0].HeldByCase || out[0].Release.Action != AgentCaseReleaseHold || out[0].Release.Label != "Release hold" ||
		out[0].Release.Path != "/api/iga/v1/agent-runtime/containments/"+held.String()+"/holds/"+caseID.String()+"/release" ||
		!strings.Contains(out[0].Note, "does not release this stop") {
		t.Fatalf("held stop: %+v", out[0])
	}
	if out[1].ContainmentID != origin || out[1].HeldByCase || out[1].Release.Action != AgentCaseReleaseStop ||
		out[1].Release.Path != "/api/iga/v1/agent-runtime/containments/"+origin.String()+"/release" {
		t.Fatalf("started stop: %+v", out[1])
	}
	if got := agentCaseHeldStopsOf(caseID, nil, nil); got == nil || len(got) != 0 {
		t.Fatalf("none: an empty list, never null: %+v", got)
	}
}
