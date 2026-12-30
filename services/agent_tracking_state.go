package services

import (
	"context"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/tenancy"
)

// Whether a stored event has its tracking decision, and if not, why. A
// read-time candidate looks like a decision, so an event without one says so
// here: nothing recorded must never read as nothing to see.
const (
	// TrackingStateRecorded: a decision is stored.
	TrackingStateRecorded = "recorded"
	// TrackingStatePending: its inputs are captured, it only just arrived, or a
	// consumer failed on it and it is offered again: the decision is on its way.
	TrackingStatePending = "pending"
	// TrackingStateFailed: writing it kept failing; still retried daily.
	TrackingStateFailed = "failed"
	// TrackingStateMissing: it should have one and has none, and the inputs of
	// its time were not kept. Only a retrospective reading is possible.
	TrackingStateMissing = "missing"
	// TrackingStateUnavailable: received before AuthSec recorded decisions, or
	// the decision store is not there.
	TrackingStateUnavailable = "unavailable"
	// TrackingStateUnsupported: this provider's events are not assessed.
	TrackingStateUnsupported = "unsupported"
)

// Reasons.
const (
	trackingReasonProcessed   = "processed_without_decision" // the alert pipeline handled it (its marker, or an alert citing it)
	trackingReasonNoMarker    = "no_processing_record"       // nothing says it was handled; markers are kept eight days
	trackingReasonJustArrived = "just_received"
	trackingReasonOffered     = "offered_again" // a consumer failed on it: the next scan or backfill run offers it again (AS-482)
	trackingReasonBefore      = "received_before_assessment"
	trackingReasonProvider    = "provider_not_assessed"
)

// trackingArrivalGrace: how long after its receipt an event without a
// decision is still on its way.
const trackingArrivalGrace = 5 * time.Minute

// TrackingDecisionState is one event's state.
type TrackingDecisionState struct {
	State  string     `json:"state"`
	Reason string     `json:"reason,omitempty"`
	Since  *time.Time `json:"since,omitempty"` // when its inputs were captured
}

// trackingUndecidedSQL is true for an assessed provider's evidence row (alias
// e) that has no decision. Needs migration 475.
const trackingUndecidedSQL = `(e.provider = 'aws' AND NOT EXISTS (SELECT 1 FROM agent_tracking_decision d
	        WHERE d.workspace_id = e.workspace_id AND d.provider = e.provider AND d.event_id = e.event_id))`

// trackingOwedSQL is, for an evidence row (alias e) the alert pipeline has not
// judged, whether it will be offered again: its state and reason, else null.
// Needs migration 572. An event tried ten times is offered once a day, as a
// failed decision is.
const trackingOwedSQL = `(SELECT CASE WHEN o.attempts >= 10 THEN 'failed|' ELSE 'pending|' END || '` + trackingReasonOffered + `'
	        FROM (SELECT p.attempts FROM agent_poll_pending_event p WHERE p.workspace_id = e.workspace_id AND p.event_id = e.event_id
	              UNION ALL
	              SELECT b.attempts FROM agent_trail_backfill b WHERE b.workspace_id = e.workspace_id AND b.connector_id = e.connector_id
	                 AND b.state IN ('queued', 'running') AND b.attempts > 0 AND e.source = 'trail_backfill'
	                 AND e.event_time >= b.window_from AND e.event_time < b.window_to) o
	       WHERE NOT EXISTS (SELECT 1 FROM agent_alert_event_seen s WHERE s.workspace_id = e.workspace_id AND s.event_id = left(e.event_id, 128))
	       ORDER BY o.attempts LIMIT 1)`

// trackingStateSQL classifies evidence rows (alias e), "state|reason".
// Arguments: the time decisions began (null = unknown) twice, then now minus
// trackingArrivalGrace. With g.work, agent_tracking_work must be joined as w.
func trackingStateSQL(g trackingGates) string {
	waiting := ""
	if g.work {
		waiting = ` WHEN w.event_id IS NOT NULL THEN w.state || '|' || w.last_error`
	}
	if g.owed {
		waiting += ` WHEN ` + trackingOwedSQL + ` IS NOT NULL THEN ` + trackingOwedSQL
	}
	return `CASE WHEN e.provider <> 'aws' THEN 'unsupported|` + trackingReasonProvider + `'
	             WHEN NOT ` + trackingUndecidedSQL + ` THEN 'recorded|'` + waiting + `
	             WHEN ?::timestamptz IS NOT NULL AND e.received_at < ?::timestamptz THEN 'unavailable|` + trackingReasonBefore + `'
	             WHEN e.received_at > ?::timestamptz THEN 'pending|` + trackingReasonJustArrived + `'
	             WHEN EXISTS (SELECT 1 FROM agent_alert_event_seen s WHERE s.workspace_id = e.workspace_id AND s.event_id = left(e.event_id, 128))
	                  THEN 'missing|` + trackingReasonProcessed + `'
	             ELSE 'missing|` + trackingReasonNoMarker + `' END`
}

const trackingWorkJoin = ` LEFT JOIN agent_tracking_work w ON w.workspace_id = e.workspace_id AND w.provider = e.provider AND w.event_id = e.event_id`

// trackingDecisionsBegan is when this installation could first store a
// decision (migration 475's own record); nil when that is not recorded, and
// nothing then reads as received before it. db is the base handle.
func trackingDecisionsBegan(db *gorm.DB) (*time.Time, error) {
	var ok bool
	// TENANT-EXEMPT: reads the Postgres catalog only.
	if err := db.Raw(`SELECT to_regclass('public.migration_logs') IS NOT NULL`).Scan(&ok).Error; err != nil || !ok {
		return nil, err
	}
	var at []time.Time
	// TENANT-EXEMPT: migration_logs is platform state (the schema version), not a workspace's.
	if err := db.Raw(`SELECT executed_at FROM migration_logs WHERE db_type = 'master' AND version = 475 AND success
	                                    ORDER BY executed_at LIMIT 1`).Scan(&at).Error; err != nil || len(at) == 0 {
		return nil, err
	}
	t := at[0].UTC()
	return &t, nil
}

// requireTrackingDecisions is nil while decisions can be read, else the 503.
func requireTrackingDecisions(db *gorm.DB) error {
	// TENANT-EXEMPT: the 475 schema check reads the Postgres catalog only.
	if ok, reason := agentTrackingDecisionGate.status(db); !ok {
		return govErr(http.StatusServiceUnavailable, TrackingDecisionsUnavailable, "Stored assessments are not available on this server.",
			map[string]any{"reason": reason})
	}
	return nil
}

// trackingStatesOf reads the decision state of the evidence rows ids, in tx.
func trackingStatesOf(tx *gorm.DB, ws uuid.UUID, ids []uuid.UUID, g trackingGates, now time.Time) (map[uuid.UUID]TrackingDecisionState, error) {
	out := make(map[uuid.UUID]TrackingDecisionState, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	if !g.decisions {
		for _, id := range ids {
			out[id] = TrackingDecisionState{State: TrackingStateUnavailable, Reason: TrackingDecisionsUnavailable}
		}
		return out, nil
	}
	if g.beganErr != nil {
		return nil, g.beganErr
	}
	join, since := "", "NULL::timestamptz"
	if g.work {
		join, since = trackingWorkJoin, "w.captured_at"
	}
	var rows []struct {
		ID    uuid.UUID  `gorm:"column:id"`
		State string     `gorm:"column:state"`
		Since *time.Time `gorm:"column:since"`
	}
	if err := tx.Raw(`SELECT e.id, `+trackingStateSQL(g)+` AS state, `+since+` AS since
	                    FROM agent_evidence_event e`+join+`
	                   WHERE e.workspace_id = ? AND e.id = ANY(?)`,
		g.began, g.began, now.Add(-trackingArrivalGrace), ws, uuidStrings(ids)).Scan(&rows).Error; err != nil {
		return nil, err
	}
	for _, r := range rows {
		state, reason, _ := strings.Cut(r.State, "|")
		st := TrackingDecisionState{State: state, Reason: reason}
		if r.Since != nil {
			t := r.Since.UTC()
			st.Since = &t
		}
		out[r.ID] = st
	}
	return out, nil
}

// setDecisionState puts st on the item. An alert citing the event proves it
// was processed, whatever became of its marker.
func (it *TrackingItem) setDecisionState(st TrackingDecisionState) {
	if st.State == TrackingStateMissing && len(it.Observed) > 0 {
		st.Reason = trackingReasonProcessed
	}
	it.Decision = st
	if st.State != TrackingStateRecorded {
		it.Missing["decision"] = st.State
		if st.Reason != "" {
			it.Missing["decision"] += ": " + st.Reason
		}
	}
}

/* ------------------------------------------------------------------------- */
/*                             The difference report                          */
/* ------------------------------------------------------------------------- */

const (
	// TrackingGapsMaxRange bounds one report.
	TrackingGapsMaxRange = 90 * 24 * time.Hour
	trackingGapsListed   = 200
)

// TrackingGapCount is how many events of one integration are in one state.
type TrackingGapCount struct {
	Provider      string     `json:"provider" gorm:"column:provider"`
	ConnectorID   *uuid.UUID `json:"connector_id" gorm:"column:connector_id"`
	State         string     `json:"state" gorm:"column:state"`
	Reason        string     `json:"reason,omitempty" gorm:"column:reason"`
	Events        int64      `json:"events" gorm:"column:events"`
	FirstReceived time.Time  `json:"first_received_at" gorm:"column:first_received"`
	LastReceived  time.Time  `json:"last_received_at" gorm:"column:last_received"`
}

// TrackingGapEvent is one event without a decision, and what could be done.
type TrackingGapEvent struct {
	EventRef      uuid.UUID               `json:"event_ref"`
	EventID       string                  `json:"event_id"`
	Provider      string                  `json:"provider"`
	ConnectorID   *uuid.UUID              `json:"connector_id"`
	EventTime     time.Time               `json:"event_time"`
	FirstReceived time.Time               `json:"first_received_at"`
	Action        string                  `json:"action"`
	Outcome       string                  `json:"outcome"`
	Decision      TrackingDecisionState   `json:"decision"`
	Alerts        []TrackingObservedAlert `json:"observed_alerts"`
	Proposal      TrackingGapProposal     `json:"proposal"`
}

// TrackingGapProposal is what a repair would do. Nothing here is applied.
type TrackingGapProposal struct {
	// Action: recover (the worker decides it from its captured inputs, or the
	// next scan or backfill run offers it again) or retrospective_only (today's
	// rules over the stored evidence, to be marked as a later reading and never
	// as the decision of its time).
	Action string `json:"action"`
	// Candidate is what today's rules read from the stored evidence.
	Candidate *TrackingGapCandidate `json:"candidate,omitempty"`
	// NotKept names the inputs a retrospective reading lacks.
	NotKept []string `json:"not_kept,omitempty"`
}

// TrackingGapCandidate is a retrospective reading.
type TrackingGapCandidate struct {
	PolicyVersion string   `json:"policy_version"`
	Disposition   string   `json:"disposition"`
	Severity      *string  `json:"severity"`
	Reasons       []string `json:"reasons"`
}

// trackingNotKept: what only the live pipeline knew.
var trackingNotKept = []string{"baseline_before_event", "live_findings", "provenance_checks", "policy_version_of_its_time"}

// TrackingGapReport reconciles stored evidence with decisions (dry run: it
// writes nothing and there is no apply).
type TrackingGapReport struct {
	Mode          string    `json:"mode"` // dry_run
	PolicyVersion string    `json:"policy_version"`
	AsOf          time.Time `json:"as_of"`
	From          time.Time `json:"from"`
	To            time.Time `json:"to"`
	// DecisionsSince is when decisions could first be stored; null when that
	// is not recorded (nothing then reads as received before it).
	DecisionsSince *time.Time `json:"decisions_since"`
	// Evidence is every stored event received in [from, to); the states add
	// up to it.
	Evidence int64              `json:"evidence_events"`
	States   map[string]int64   `json:"states"`
	Counts   []TrackingGapCount `json:"counts"`
	// ExcludedAtCollection were left out on purpose before storage, so they
	// are not among the evidence: a running total per integration, not of
	// this window.
	ExcludedAtCollection []TrackingExcluded `json:"excluded_at_collection"`
	// ProcessedWithoutEvidence: events the alert pipeline handled (markers of
	// the last eight days, in the window) with no stored evidence.
	ProcessedWithoutEvidence int64 `json:"processed_without_evidence"`
	// Backlog is every waiting decision, whatever the window.
	Backlog TrackingBacklog `json:"backlog"`
	// Events are the newest without a decision; Truncated when there are more.
	Events    []TrackingGapEvent `json:"events"`
	Truncated bool               `json:"truncated"`
}

// TrackingExcluded is one integration's events left out at collection.
type TrackingExcluded struct {
	ConnectorID uuid.UUID `json:"connector_id" gorm:"column:connector_id"`
	Reason      string    `json:"reason" gorm:"column:reason"`
	Events      int64     `json:"events" gorm:"column:events"`
}

// TrackingGaps builds the report for the evidence received in [from, to).
func (s *AgentEvidenceService) TrackingGaps(ctx context.Context, ws uuid.UUID, from, to, now time.Time) (*TrackingGapReport, error) {
	if err := requireTrackingDecisions(s.db); err != nil { // TENANT-EXEMPT: catalog-only schema check
		return nil, err
	}
	if err := RequireAgentAlerts(s.db); err != nil { // TENANT-EXEMPT: catalog-only schema check
		return nil, err
	}
	g := trackingGatesOf(s.db) // TENANT-EXEMPT: catalog-only schema checks
	if g.beganErr != nil {
		return nil, g.beganErr
	}
	began := g.began
	out := &TrackingGapReport{Mode: "dry_run", PolicyVersion: TrackingPolicyVersion, AsOf: now.UTC(), From: from.UTC(), To: to.UTC(),
		States: map[string]int64{}, Counts: []TrackingGapCount{}, ExcludedAtCollection: []TrackingExcluded{}, Events: []TrackingGapEvent{}}
	out.DecisionsSince = began
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		join := ""
		if g.work {
			join = trackingWorkJoin
			var err error
			if out.Backlog, err = readTrackingBacklog(tx, ws); err != nil {
				return err
			}
		}
		base := ` FROM agent_evidence_event e` + join + `
		         WHERE e.workspace_id = ? AND e.received_at >= ? AND e.received_at < ? AND ` + notPurgedConnectorSQL("e", "connector_id")
		grace := now.Add(-trackingArrivalGrace)
		// An alert citing an event proves it was processed; its evidence keeps
		// at most fifty references, so this stays small.
		if err := tx.Raw(`WITH st AS MATERIALIZED (SELECT e.provider, e.connector_id, e.event_id, e.received_at, `+trackingStateSQL(g)+` AS s`+base+`),
		        cited AS MATERIALIZED (SELECT DISTINCT ref->>'event_id' AS event_id FROM agent_alert a, jsonb_array_elements(
		                CASE WHEN jsonb_typeof(a.evidence) = 'array' THEN a.evidence ELSE '[]'::jsonb END) ref WHERE a.workspace_id = ?)
		        SELECT provider, connector_id, split_part(s, '|', 1) AS state,
		               CASE WHEN s = 'missing|`+trackingReasonNoMarker+`' AND event_id IN (SELECT event_id FROM cited)
		                    THEN '`+trackingReasonProcessed+`' ELSE split_part(s, '|', 2) END AS reason,
		               count(*) AS events, min(received_at) AS first_received, max(received_at) AS last_received
		          FROM st GROUP BY 1, 2, 3, 4 ORDER BY 3, 5 DESC, 1, 2`,
			began, began, grace, ws, from, to, ws).Scan(&out.Counts).Error; err != nil {
			return err
		}
		for _, c := range out.Counts {
			out.States[c.State] += c.Events
			out.Evidence += c.Events
		}
		if err := tx.Raw(`SELECT count(*) FROM agent_alert_event_seen s WHERE s.workspace_id = ? AND s.seen_at >= ? AND s.seen_at < ?
		                    AND NOT EXISTS (SELECT 1 FROM agent_evidence_event e WHERE e.workspace_id = s.workspace_id AND e.provider = 'aws'
		                                       AND e.event_id = s.event_id)`, ws, from, to).Scan(&out.ProcessedWithoutEvidence).Error; err != nil {
			return err
		}
		var excluded bool
		if err := tx.Raw(`SELECT to_regclass('public.agent_poll_exclusion') IS NOT NULL`).Scan(&excluded).Error; err != nil {
			return err
		}
		if excluded {
			if err := tx.Raw(`SELECT connector_id, reason, sum(total_count) AS events FROM agent_poll_exclusion
			                   WHERE workspace_id = ? GROUP BY 1, 2 HAVING sum(total_count) > 0 ORDER BY 1, 2`, ws).Scan(&out.ExcludedAtCollection).Error; err != nil {
				return err
			}
		}
		cols := "e." + strings.Join(strings.Split(strings.Join(strings.Fields(agentEvidenceColumns), ""), ","), ", e.")
		if g.paths {
			cols += ", e.delivery_paths"
		}
		var rows []trackingRow
		if err := tx.Raw(`SELECT `+cols+base+` AND `+trackingUndecidedSQL+` ORDER BY e.event_time DESC, e.id DESC LIMIT ?`,
			ws, from, to, trackingGapsListed+1).Scan(&rows).Error; err != nil {
			return err
		}
		if out.Truncated = len(rows) > trackingGapsListed; out.Truncated {
			rows = rows[:trackingGapsListed]
		}
		items, _, err := trackingReadItems(tx, ws, rows, g)
		if err != nil {
			return err
		}
		for _, it := range items {
			ev := TrackingGapEvent{EventRef: it.EventRef, EventID: it.EventID, Provider: it.Provider, ConnectorID: it.ConnectorID,
				EventTime: it.EventTime, FirstReceived: it.FirstReceived, Action: it.Action, Outcome: it.Outcome,
				Decision: it.Decision, Alerts: it.Observed}
			switch it.Decision.State {
			case TrackingStatePending, TrackingStateFailed:
				ev.Proposal.Action = "recover"
			default:
				c := it.Candidate
				ev.Proposal = TrackingGapProposal{Action: "retrospective_only", NotKept: trackingNotKept,
					Candidate: &TrackingGapCandidate{PolicyVersion: c.PolicyVersion, Disposition: c.Disposition, Severity: c.Severity, Reasons: c.Reasons}}
			}
			out.Events = append(out.Events, ev)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.SliceStable(out.Events, func(i, j int) bool { return out.Events[i].EventTime.After(out.Events[j].EventTime) })
	return out, nil
}
