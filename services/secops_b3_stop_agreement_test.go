package services

import (
	"slices"
	"testing"
	"time"

	"github.com/authsec-ai/authsec/internal/agentcontain"
)

// SecOps batch 3 integration: the overview's "inconclusive stops" (A2,
// DECISION A2-6, overviewStops' WHERE: proof_state IN overviewInconclusive
// AND effective IS NOT FALSE) and a stop's own proof status (C7's scope
// result, A4's stop_state.proof) agree on every level, proof state and
// effective value: a stop counts as inconclusive on the overview exactly
// when its stop_state.proof.status reads "inconclusive".
func TestB3OverviewInconclusiveAgreesWithStopProof(t *testing.T) {
	levels := []string{agentcontain.LevelKey, agentcontain.LevelSessionsBefore, agentcontain.LevelIdentity,
		agentcontain.LevelChain, agentcontain.LevelSourceIdentity, agentcontain.LevelGateway, agentcontain.LevelPlatform, "workload", "model"}
	states := []string{agentcontain.ProofRequested, agentcontain.ProofApplied, agentcontain.ProofProven,
		agentcontain.ProofUnproven, agentcontain.ProofCannotVerify, agentcontain.ProofKept}
	yes, no := true, false
	for _, level := range levels {
		for _, ps := range states {
			for _, eff := range []*bool{nil, &yes, &no} {
				r := AgentContainment{Level: level, ProofState: ps, Effective: eff, Target: "AKIAEXAMPLE",
					IdentityARN: "arn:aws:iam::111111111111:role/x", CreatedAt: time.Now()}
				proof := stopProofOf(r, stopScopeOf(r))
				overview := slices.Contains(overviewInconclusive, ps) && (eff == nil || *eff)
				if (proof.Status == ScopeInconclusive) != overview {
					t.Errorf("level %s proof_state %s effective %v: stop_state.proof %q, overview inconclusive %v",
						level, ps, eff, proof.Status, overview)
				}
			}
		}
	}
}

// AS-405: the stop state keeps the effect (applied and confirmed in AWS by
// its read-back) and the proof (by activity) apart, and never calls a stop
// proven that no refusal proved.
func TestAS405StopSummaryKeepsEffectAndProofApart(t *testing.T) {
	at := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	notObservable := []byte(`{"drift": [], "read_back_at": "2026-12-24T09:15:00Z",
		"unverifiable": {"reason": "x", "final": true, "reason_code": "scope_activity_not_observable"},
		"scope_observability": {"observable": false, "reason_code": "scope_activity_not_observable", "actions": [],
			"needs": ["data_events_logged_and_forwarded", "management_call_made_before"]}}`)
	r := AgentContainment{Level: agentcontain.LevelSessionsBefore, State: agentcontain.StateContained, ContainedAt: &at,
		ProofState: agentcontain.ProofCannotVerify, Verification: notObservable, IdentityARN: "arn:aws:iam::111111111111:role/x", CreatedAt: at}
	st := stopStateOf(r, stopScopeOf(r), nil)
	if !st.Effect.ConfirmedInAWS || st.Effect.ConfirmedAt == nil || !st.Effect.ConfirmedAt.Equal(at.Add(15*time.Minute)) {
		t.Fatalf("confirmed in AWS at the latest read-back: %+v", st.Effect)
	}
	if st.Summary != "Applied and confirmed in AWS. No refusal observable for this scope. Not proven by activity." ||
		st.Proof.Status != ScopeInconclusive || st.Proof.ReasonCode == nil || *st.Proof.ReasonCode != agentcontain.ReasonScopeNotObservable ||
		st.Proof.Observability == nil || st.Proof.ProofState != agentcontain.ProofCannotVerify {
		t.Fatalf("not observable: %q %+v", st.Summary, st.Proof)
	}
	if sc := stopScopeOf(r); sc.ReasonCode != agentcontain.ReasonScopeNotObservable {
		t.Fatalf("scope reason: %+v", sc)
	}
	// Drift found at the latest read-back: not confirmed.
	r2 := r
	r2.Verification = []byte(`{"drift": [{"kind": "x"}], "read_back_at": "2026-12-24T09:15:00Z"}`)
	r2.ProofState = agentcontain.ProofApplied
	if st := stopStateOf(r2, stopScopeOf(r2), nil); st.Effect.ConfirmedInAWS || st.Summary == "" ||
		st.Summary[:len(StopTextConfirmed)] == StopTextConfirmed {
		t.Fatalf("drift: not confirmed: %+v %q", st.Effect, st.Summary)
	}
	// Proven: says so; waiting: says not yet.
	yes := true
	r3 := r
	r3.Verification, r3.ProofState, r3.Effective, r3.VerifiedAt = []byte(`{}`), agentcontain.ProofProven, &yes, &at
	if st := stopStateOf(r3, stopScopeOf(r3), nil); st.Summary != StopTextConfirmed+" "+StopTextProven || st.Proof.ReasonCode != nil {
		t.Fatalf("proven: %q", st.Summary)
	}
	r4 := r
	r4.Verification, r4.ProofState = []byte(`{}`), agentcontain.ProofApplied
	if st := stopStateOf(r4, stopScopeOf(r4), nil); st.Summary != StopTextConfirmed+" "+StopTextWaiting {
		t.Fatalf("waiting: %q", st.Summary)
	}
}

// A release never reads as proof: the summary says that the stop was released
// and, apart from it, whether it was shown to work.
func TestReleasedStopSaysItsEffectivenessApart(t *testing.T) {
	at := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	yes, no := true, false
	for _, c := range []struct {
		level     string
		proof     string
		effective *bool
		want      string
	}{
		{agentcontain.LevelIdentity, agentcontain.ProofUnproven, nil, "Released. Effectiveness unproven."},
		{agentcontain.LevelIdentity, agentcontain.ProofKept, nil, "Released. Effectiveness unproven."},
		{agentcontain.LevelSessionsBefore, agentcontain.ProofCannotVerify, nil,
			"Released. Effectiveness unproven. Calls from sessions issued after the cutoff neither prove nor disprove it."},
		{agentcontain.LevelIdentity, agentcontain.ProofProven, &yes, "Released. Effectiveness proven while it was in place."},
		{agentcontain.LevelIdentity, agentcontain.ProofUnproven, &no,
			"Released. Not effective: a call in its scope succeeded while it was in place."},
	} {
		r := AgentContainment{Level: c.level, State: agentcontain.StateReleased, ReleasedAt: &at, ProofState: c.proof, Effective: c.effective,
			Verification: []byte(`{}`), IdentityARN: "arn:aws:iam::111111111111:role/x", CreatedAt: at}
		st := stopStateOf(r, stopScopeOf(r), nil)
		if st.Effect.Status != StopEffectReleased || st.Summary != c.want {
			t.Errorf("%s %s: %s %q, want %q", c.level, c.proof, st.Effect.Status, st.Summary, c.want)
		}
	}
}
