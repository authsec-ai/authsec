package services

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

// One case timeline (Ritam-IGA-Tracking-and-Alerts §3): GET
// /cases/:id/timeline keeps its records and adds, for each, the tracked view
// (target, sensitivity at the event's time, run link, shadow candidate and
// persisted decisions) and whether it was an ATTEMPTED access (refused or
// failed) or an ACTUAL one (succeeded). What the case's identities could
// still reach by configured path is a third, separate thing (GET
// /cases/:id/reach); it is referenced, never mixed into the records. The
// case's notes and handoff history (assignments, closes, reopens) and the
// coverage of its window come beside the records.
//
// Read only, under row-level security in a READ ONLY transaction.

// Access kinds of a timeline record.
const (
	AgentCaseAccessAttempted = "attempted"
	AgentCaseAccessActual    = "actual"
)

// AgentCaseTrackedEntry is a timeline record with its tracked view.
type AgentCaseTrackedEntry struct {
	AgentCaseTimelineEntry
	// Access: attempted (AWS refused it, or it failed: no access shown) or
	// actual (it succeeded).
	Access    string             `json:"access"`
	Tracking  *TrackingItem      `json:"tracking"`
	Decisions []TrackingDecision `json:"decisions"`
}

// AgentCaseHandoff is one step of the case's handoff history.
type AgentCaseHandoff struct {
	At        time.Time       `json:"at"`
	Event     string          `json:"event"` // case.opened, case.assigned, case.closed, case.reopened
	ActorKind string          `json:"actor_kind"`
	ActorID   string          `json:"actor_id"`
	Detail    json.RawMessage `json:"detail"`
}

// AgentCaseTimelineTracking is the additive block beside the records.
type AgentCaseTimelineTracking struct {
	Available     bool    `json:"available"`
	Reason        *string `json:"reason"`
	PolicyVersion string  `json:"policy_version"`
	Mode          string  `json:"mode"`      // shadow
	Decisions     string  `json:"decisions"` // persisted, decisions_unavailable
	// Reach is configured reach: what the case's identities and keys could
	// reach by configured path. It is not activity and is read apart.
	Reach    map[string]string  `json:"reach"`
	Notes    []AgentCaseNote    `json:"notes"`
	Handoffs []AgentCaseHandoff `json:"handoffs"`
	Coverage TrackingCoverage   `json:"coverage"`
	// Replay says whether the case's events can still be replayed in full:
	// a decision lives as long as its evidence (tracking/2 Q4), so an event
	// a case alert cites whose evidence has expired cannot be replayed.
	Replay AgentCaseReplayState `json:"replay"`
}

// AgentCaseReplayState is whether a case's evidence is all still held.
type AgentCaseReplayState struct {
	Complete        bool    `json:"complete"`
	MissingEvidence int64   `json:"missing_evidence"`
	Reason          *string `json:"reason"`
}

// agentCaseHandoffEvents are the case events that hand it from one person
// or state to another.
var agentCaseHandoffEvents = []string{GovEventAgentCaseOpened, GovEventAgentCaseAssigned, GovEventAgentCaseClosed, GovEventAgentCaseReopened}

// TimelineTracking adds the tracked view to a page of the case's timeline.
func (s *AgentCaseService) TimelineTracking(ctx context.Context, ws, id uuid.UUID, rows []AgentCaseTimelineEntry, sc *AgentCaseTimelineScope) (
	[]AgentCaseTrackedEntry, *AgentCaseTimelineTracking, error) {
	// TENANT-EXEMPT: schema checks read the Postgres catalog only.
	g := trackingGatesOf(s.db)
	out := make([]AgentCaseTrackedEntry, 0, len(rows))
	block := &AgentCaseTimelineTracking{Available: true, PolicyVersion: TrackingPolicyVersion, Mode: "shadow", Decisions: "persisted",
		Reach: map[string]string{"kind": "configured_path", "read": "/agent-runtime/cases/" + id.String() + "/reach",
			"note": "Configured reach is what could be reached by configuration, not what was attempted or done."},
		Notes: []AgentCaseNote{}, Handoffs: []AgentCaseHandoff{}}
	if !g.decisions {
		block.Decisions = TrackingDecisionsUnavailable
	}
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		trs := make([]trackingRow, 0, len(rows))
		for _, r := range rows {
			trs = append(trs, trackingRow{AgentEvidenceEvent: r.AgentEvidenceEvent})
		}
		items, decisions, err := trackingReadItems(tx, ws, trs, g)
		if err != nil {
			return err
		}
		connectors := []uuid.UUID{}
		for i, r := range rows {
			it := items[i]
			e := AgentCaseTrackedEntry{AgentCaseTimelineEntry: r, Access: AgentCaseAccessActual, Tracking: &it,
				Decisions: decisions[r.EventID]}
			if e.Decisions == nil {
				e.Decisions = []TrackingDecision{}
			}
			if r.Outcome != "success" {
				e.Access = AgentCaseAccessAttempted
			}
			if r.ConnectorID != nil {
				connectors = append(connectors, *r.ConnectorID)
			}
			out = append(out, e)
		}
		if err := tx.Raw(`SELECT id, case_id, author_user_id, body, created_at FROM agent_case_note
		                   WHERE workspace_id = ? AND case_id = ? ORDER BY created_at, id`, ws, id).Scan(&block.Notes).Error; err != nil {
			return err
		}
		var evs []models.IGAGovEvent
		if err := tx.Model(&models.IGAGovEvent{}).
			Where("workspace_id = ? AND event IN ? AND payload->>'case_id' = ?", ws, agentCaseHandoffEvents, id.String()).
			Order("occurred_at, id").Limit(500).Find(&evs).Error; err != nil {
			return err
		}
		for _, e := range evs {
			block.Handoffs = append(block.Handoffs, AgentCaseHandoff{At: e.OccurredAt.UTC(), Event: e.Event, ActorKind: e.ActorKind,
				ActorID: e.ActorID, Detail: RedactGovEventPayload(e.Payload)})
		}
		var alertConnectors []uuid.UUID
		if err := tx.Raw(`SELECT DISTINCT a.connector_id FROM agent_alert a
		                   JOIN agent_case_alert m ON m.workspace_id = a.workspace_id AND m.alert_id = a.id
		                  WHERE a.workspace_id = ? AND m.case_id = ? AND a.connector_id IS NOT NULL`, ws, id).Scan(&alertConnectors).Error; err != nil {
			return err
		}
		connectors = append(connectors, alertConnectors...)
		// Events the case's alerts cite whose evidence is no longer held.
		if err := tx.Raw(`SELECT count(DISTINCT ref->>'event_id') FROM agent_alert a
		                   JOIN agent_case_alert m ON m.workspace_id = a.workspace_id AND m.alert_id = a.id,
		                        jsonb_array_elements(CASE WHEN jsonb_typeof(a.evidence) = 'array' THEN a.evidence ELSE '[]'::jsonb END) ref
		                  WHERE a.workspace_id = ? AND m.case_id = ? AND coalesce(ref->>'event_id', '') <> ''
		                    AND NOT EXISTS (SELECT 1 FROM agent_evidence_event ev
		                                     WHERE ev.workspace_id = a.workspace_id AND ev.event_id = ref->>'event_id')`,
			ws, id).Scan(&block.Replay.MissingEvidence).Error; err != nil {
			return err
		}
		block.Replay.Complete = block.Replay.MissingEvidence == 0
		if !block.Replay.Complete {
			r := "evidence_expired: complete replay is no longer available"
			block.Replay.Reason = &r
		}
		if sc != nil && sc.From != nil {
			block.Coverage, err = trackingCoverageOf(tx, ws, connectors, *sc.From, *sc.To)
			return err
		}
		block.Coverage = TrackingCoverage{State: "unknown", Regions: []TrackingCoverageRegion{}, Note: "The incident has no time window."}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return out, block, nil
}
