package services

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// DECISION C5-6a: every call a case's alerts cite is in the timeline, even
// when another session or key of the identity made it (D5 counts denials
// across an identity's sessions). The case timeline used to select only the
// alerts' own keys and sessions, so a "10 denied calls" case showed one.
func TestAgentCaseScopeWhereAlwaysSelectsCitedCalls(t *testing.T) {
	now := time.Now().UTC()
	conn := uuid.New()
	cited := []string{"ev-other-session", "ev-own-session"}

	// Credentials and cited calls: the cited calls are ORed outside the
	// window and the credentials, on the alerts' connectors only.
	sc := &AgentCaseTimelineScope{AccessKeys: []string{"ASIAOWNSESSION0001"}, From: &now, To: &now,
		cited: cited, citeConnectors: []uuid.UUID{conn}}
	where, args := agentCaseScopeWhere(sc)
	if !strings.Contains(where, "access_key_id = ANY") ||
		!strings.Contains(where, ") OR (provider IN ('aws', 'azure', 'gcp', 'k8s', 'gateway') AND event_id = ANY(?::text[]) AND connector_id = ANY(?::uuid[])))") {
		t.Fatalf("cited calls are not ORed in: %s", where)
	}
	if len(args) != 5 || strings.Join(args[3].(pq.StringArray), ",") != strings.Join(cited, ",") ||
		args[4].(pq.StringArray)[0] != conn.String() {
		t.Fatalf("args: %v", args)
	}

	// No credential at all (the alerts name no key or complete session):
	// the cited calls alone, never an empty timeline.
	sc = &AgentCaseTimelineScope{From: &now, To: &now, cited: cited, citeConnectors: []uuid.UUID{conn}}
	where, args = agentCaseScopeWhere(sc)
	if where != ` AND ((provider IN ('aws', 'azure', 'gcp', 'k8s', 'gateway') AND event_id = ANY(?::text[]) AND connector_id = ANY(?::uuid[])))` || len(args) != 2 {
		t.Fatalf("cited only: %s %v", where, args)
	}

	// Pinned and cited calls together, no credential.
	pin := agentCasePinnedCall{}
	pin.ID = uuid.New()
	sc = &AgentCaseTimelineScope{From: &now, To: &now, calls: []agentCasePinnedCall{pin}, cited: cited,
		citeConnectors: []uuid.UUID{conn}}
	where, args = agentCaseScopeWhere(sc)
	if where != ` AND (id = ANY(?::uuid[]) OR (provider IN ('aws', 'azure', 'gcp', 'k8s', 'gateway') AND event_id = ANY(?::text[]) AND connector_id = ANY(?::uuid[])))` || len(args) != 3 {
		t.Fatalf("pinned and cited: %s %v", where, args)
	}

	// Nothing cited: unchanged (window and credentials only).
	sc = &AgentCaseTimelineScope{AccessKeys: []string{"ASIAOWNSESSION0001"}, From: &now, To: &now}
	where, args = agentCaseScopeWhere(sc)
	if where != ` AND event_time >= ? AND event_time <= ? AND (access_key_id = ANY(?::text[]))` || len(args) != 3 {
		t.Fatalf("no citation: %s %v", where, args)
	}

	// Cited ids with no connector to match them on select nothing extra.
	sc = &AgentCaseTimelineScope{From: &now, To: &now, cited: cited}
	if where, _ := agentCaseScopeWhere(sc); where != "" {
		t.Fatalf("cited ids without a connector: %s", where)
	}

	// A scope with a reason still selects nothing.
	r := "the case holds no alert"
	if where, _ := agentCaseScopeWhere(&AgentCaseTimelineScope{Reason: &r, cited: cited, citeConnectors: []uuid.UUID{conn}}); where != "" {
		t.Fatalf("a scope with a reason: %s", where)
	}
}
