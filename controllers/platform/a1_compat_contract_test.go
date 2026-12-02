package platform

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/services"
)

// SPEC-authsec-iga-backend.md §5.0, row 2 (DECISION A1-3): today's console
// (Authsec-ui authsec-staging, igaAgentRuntimeApi.ts:646) reads the release
// answer's data as a Containment. Pin the shape: data is the containment at
// the top of data, release_request and applied are siblings of data.
func TestA1ReleaseAnswerKeepsDataAsTheContainment(t *testing.T) {
	cid, rid, user := uuid.New(), uuid.New(), uuid.New()
	now := time.Now().UTC()
	out := &services.AgentContainReleaseOutcome{
		Request: services.AgentContainmentReleaseRequest{ID: rid, ContainmentID: cid, Reason: "rotated", State: services.ReleaseRequestPending,
			RequestedBy: user, RequestedAt: now},
		Containment: services.AgentContainmentView{AgentContainment: services.AgentContainment{ID: cid, State: "contained", Level: "model",
			Reason: "stop it"}},
		Applied: false,
	}
	raw, err := json.Marshal(ReleaseCompatBody(out))
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"data", "release_request", "applied", "meta"} {
		if _, ok := got[k]; !ok {
			t.Fatalf("top-level %q missing: %s", k, raw)
		}
	}
	if len(got) != 4 {
		t.Fatalf("unexpected top-level keys: %s", raw)
	}
	data, _ := got["data"].(map[string]any)
	// The fields today's console reads from a Containment (igaAgentRuntimeApi.ts
	// Containment: id, state, level, reason, release_reason, released_at, ...).
	for _, k := range []string{"id", "state", "level", "reason", "release_reason", "released_at", "released_by", "release_requested_at"} {
		if _, ok := data[k]; !ok {
			t.Errorf("data.%s missing (data must be the Containment): %v", k, data)
		}
	}
	if data["id"] != cid.String() || data["state"] != "contained" {
		t.Fatalf("data: %v", data)
	}
	for _, k := range []string{"release_request", "applied", "containment"} {
		if _, ok := data[k]; ok {
			t.Errorf("data.%s present: the request's outcome sits beside data, not in it", k)
		}
	}
	rr, _ := got["release_request"].(map[string]any)
	if rr["id"] != rid.String() || rr["state"] != "pending" || rr["containment_id"] != cid.String() || got["applied"] != false {
		t.Fatalf("release_request/applied: %v %v", rr, got["applied"])
	}
}
