package services

import (
	"github.com/google/uuid"
	"gorm.io/gorm"
)

// Held stops after a case closes (AS-407). Closing a case does not release
// the stops it holds or started (DECISION L4-3: a stop outlives its case and
// is released only by its own deliberate, tier-3 request). That rule stays;
// what was missing is saying so. The close answer ("held_stops") and the
// case export (bundle "held_stops") list every active stop of the case that
// is still in force, and name the release step for each, so the console can
// show "still held" and the button that ends it:
//
//	release_hold  the case holds the stop (an active hold): POST
//	              .../containments/:id/holds/:case/release ("Release hold",
//	              a release request a second person approves)
//	release_stop  the stop was started from the case or one of its alerts
//	              and this case holds nothing on it: POST
//	              .../containments/:id/release ("Release stop")

// Release steps of a held stop.
const (
	AgentCaseReleaseHold = "release_hold"
	AgentCaseReleaseStop = "release_stop"
)

// AgentCaseHeldStopNote is the sentence each held stop carries.
const AgentCaseHeldStopNote = "Closing the incident does not release this stop: it stays in force in AWS until it is released on purpose. " +
	"The release is a request a second person approves."

// AgentCaseReleaseStep names the step that releases a held stop.
type AgentCaseReleaseStep struct {
	Action string `json:"action"`
	Label  string `json:"label"`
	Method string `json:"method"`
	Path   string `json:"path"`
}

// AgentCaseHeldStop is one active stop still in force after the case closes.
type AgentCaseHeldStop struct {
	ContainmentID uuid.UUID            `json:"containment_id"`
	Level         string               `json:"level"`
	IdentityARN   string               `json:"identity_arn"`
	Target        string               `json:"target,omitempty"`
	State         string               `json:"state"`
	ProofState    string               `json:"proof_state"`
	LinkedBy      string               `json:"linked_by"`
	HeldByCase    bool                 `json:"held_by_case"`
	Release       AgentCaseReleaseStep `json:"release"`
	Note          string               `json:"note"`
}

const agentRuntimeContainmentsPath = "/api/iga/v1/agent-runtime/containments/"

// agentCaseHeldStopsOf lists the case's active stops with their release
// step (pure): held marks the stops this case holds with an active hold.
func agentCaseHeldStopsOf(caseID uuid.UUID, stops []AgentCaseStop, held map[uuid.UUID]bool) []AgentCaseHeldStop {
	out := []AgentCaseHeldStop{}
	for _, st := range stops {
		if !agentCaseStopActive(st) || st.State == "ended" {
			continue
		}
		if st.LinkedBy != "hold" && st.LinkedBy != "origin" && !held[st.ID] {
			continue // on an identity of the case only: not the case's stop
		}
		h := AgentCaseHeldStop{ContainmentID: st.ID, Level: st.Level, IdentityARN: st.IdentityARN, Target: st.Target, State: st.State,
			ProofState: st.ProofState, LinkedBy: st.LinkedBy, HeldByCase: held[st.ID], Note: AgentCaseHeldStopNote}
		if h.HeldByCase {
			h.Release = AgentCaseReleaseStep{Action: AgentCaseReleaseHold, Label: "Release hold", Method: "POST",
				Path: agentRuntimeContainmentsPath + st.ID.String() + "/holds/" + caseID.String() + "/release"}
		} else {
			h.Release = AgentCaseReleaseStep{Action: AgentCaseReleaseStop, Label: "Release stop", Method: "POST",
				Path: agentRuntimeContainmentsPath + st.ID.String() + "/release"}
		}
		out = append(out, h)
	}
	return out
}

// readAgentCaseActiveHolds is the set of stops the case holds with an active
// hold (empty when W2's hold table is not there).
func readAgentCaseActiveHolds(tx *gorm.DB, ws, caseID uuid.UUID) (map[uuid.UUID]bool, error) {
	out := map[uuid.UUID]bool{}
	ok, err := agentCaseTableExists(tx, "agent_containment_hold")
	if err != nil || !ok {
		return out, err
	}
	var ids []uuid.UUID
	if err := tx.Model(&AgentContainmentHold{}).Where("workspace_id = ? AND case_id = ? AND state = ?", ws, caseID, HoldActive).
		Pluck("containment_id", &ids).Error; err != nil {
		return nil, err
	}
	for _, id := range ids {
		out[id] = true
	}
	return out, nil
}

// readAgentCaseHeldStops reads the case's held stops on tx (under RLS for
// ws). stops nil: read from the case.
func readAgentCaseHeldStops(tx *gorm.DB, ws, caseID uuid.UUID, stops []AgentCaseStop) ([]AgentCaseHeldStop, error) {
	if stops == nil {
		_, alerts, err := agentCaseScope(tx, ws, caseID)
		if err != nil {
			return nil, err
		}
		if stops, err = readAgentCaseStops(tx, ws, caseID, alerts); err != nil {
			return nil, err
		}
	}
	held, err := readAgentCaseActiveHolds(tx, ws, caseID)
	if err != nil {
		return nil, err
	}
	return agentCaseHeldStopsOf(caseID, stops, held), nil
}
