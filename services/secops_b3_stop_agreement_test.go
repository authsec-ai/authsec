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
