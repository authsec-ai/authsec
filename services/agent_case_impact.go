package services

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/igaread"
	"github.com/authsec-ai/authsec/internal/tenancy"
)

// What closing a case leaves behind (PR #114 review fix L4, the reviewer's
// §1.6): the case detail and the close answer carry `impact`, so the console
// can show it before and after the close.
//
//   - reach: C3 reach (configured path, never proven access) for the case's
//     identities and long-term keys, summarised per subject (the full walk
//     is GET /cases/:id/reach);
//   - controls: the stops still active (held, started from the case, or on
//     its identities and keys), every fix of the case with whether it is
//     unfinished, and what is pending (the close rule's list);
//   - activity: calls by the case's keys and complete sessions SINCE its last
//     alert's last event, from the §5.1 evidence: counts by result and the
//     newest records.
//
// Each part fails on its own (available false, with the reason); the case
// read never fails because of its impact.

const (
	agentCaseImpactRecent   = 20
	agentCaseImpactCountCap = 1000
)

// AgentCaseImpact is what the case leaves behind.
type AgentCaseImpact struct {
	Reach    AgentCaseImpactReach    `json:"reach"`
	Controls AgentCaseImpactControls `json:"controls"`
	Activity AgentCaseImpactActivity `json:"activity"`
}

// AgentCaseImpactReach summarises the case's reach.
type AgentCaseImpactReach struct {
	Available bool                          `json:"available"`
	Reason    string                        `json:"reason"`
	Claim     string                        `json:"claim"`
	ClaimText string                        `json:"claim_text"`
	Subjects  []AgentCaseImpactReachSubject `json:"subjects"`
	Truncated bool                          `json:"truncated"`
}

// AgentCaseImpactReachSubject is one identity or key and its reach summary.
type AgentCaseImpactReachSubject struct {
	Kind        string                `json:"kind"`
	Ref         string                `json:"ref"`
	State       string                `json:"state"`
	Reason      string                `json:"reason"`
	Identity    string                `json:"identity"`
	Summary     *igaread.ReachSummary `json:"summary"`
	ActiveStops int                   `json:"active_stops"`
}

// AgentCaseImpactFix is a fix of the case and whether it is unfinished.
type AgentCaseImpactFix struct {
	AgentCaseFix
	Unfinished bool `json:"unfinished"`
}

// AgentCaseImpactControls are the stops and fixes the case leaves.
type AgentCaseImpactControls struct {
	Available   bool                   `json:"available"`
	Reason      string                 `json:"reason"`
	ActiveStops []AgentCaseStop        `json:"active_stops"`
	Fixes       []AgentCaseImpactFix   `json:"fixes"`
	Pending     []AgentCasePendingItem `json:"pending"`
}

// AgentCaseImpactActivity is what the case's credentials did after its last
// alert or pinned call.
type AgentCaseImpactActivity struct {
	Available bool `json:"available"`
	// Reason: why the part is unavailable, or why it is empty by
	// construction (no alert, no credential).
	Reason    string                   `json:"reason"`
	Since     *time.Time               `json:"since"`
	Succeeded int                      `json:"succeeded"`
	Refused   int                      `json:"refused"`
	Failed    int                      `json:"failed"`
	Capped    bool                     `json:"capped"`
	Recent    []AgentCaseTimelineEntry `json:"recent"`
}

func agentCaseFixUnfinished(state string) bool {
	for _, s := range agentCaseUnfinishedFixStates {
		if s == state {
			return true
		}
	}
	return false
}

// readAgentCaseControls reads the controls part on tx.
func readAgentCaseControls(tx *gorm.DB, ws, id uuid.UUID, alerts []AgentCaseAlert, now time.Time) (AgentCaseImpactControls, error) {
	out := AgentCaseImpactControls{Available: true, ActiveStops: []AgentCaseStop{}, Fixes: []AgentCaseImpactFix{}}
	stops, err := readAgentCaseStops(tx, ws, id, alerts)
	if err != nil {
		return out, err
	}
	for _, st := range stops {
		if agentCaseStopActive(st) {
			out.ActiveStops = append(out.ActiveStops, st)
		}
	}
	fixes, err := readAgentCaseFixes(tx, ws, id)
	if err != nil {
		return out, err
	}
	for _, f := range fixes {
		out.Fixes = append(out.Fixes, AgentCaseImpactFix{AgentCaseFix: f, Unfinished: agentCaseFixUnfinished(f.State)})
	}
	out.Pending, err = readAgentCasePending(tx, ws, id, now)
	return out, err
}

// readAgentCaseActivity reads the activity part on tx.
func readAgentCaseActivity(tx *gorm.DB, ws, id uuid.UUID) (AgentCaseImpactActivity, error) {
	out := AgentCaseImpactActivity{Available: true, Recent: []AgentCaseTimelineEntry{}}
	sc, alerts, err := agentCaseScope(tx, ws, id)
	if err != nil {
		return out, err
	}
	var since time.Time
	for _, a := range alerts {
		if a.LastSeen.After(since) {
			since = a.LastSeen
		}
	}
	for _, c := range sc.calls {
		if c.EventTime.After(since) {
			since = c.EventTime
		}
	}
	if !since.IsZero() {
		t := since.UTC()
		out.Since = &t
	}
	// Activity selects by credential only (never the cited calls), so it
	// keeps the credential reason (DECISION C5-6a).
	if sc.credReason != nil {
		out.Reason = *sc.credReason
		return out, nil
	}
	cred, args := agentCaseCredentialWhere(sc)
	if cred == "" || out.Since == nil {
		return out, nil
	}
	ok, err := agentCaseTableExists(tx, "agent_evidence_event")
	if err != nil || !ok {
		if err == nil {
			out.Available, out.Reason = false, "the evidence store is not there yet"
		}
		return out, err
	}
	where := ` FROM agent_evidence_event WHERE workspace_id = ? AND event_time > ? AND ` + cred
	qargs := append([]any{ws, *out.Since}, args...)
	var results []struct {
		Outcome   string
		ErrorCode string
	}
	if err := tx.Raw(`SELECT outcome, error_code`+where+` ORDER BY event_time DESC, id DESC LIMIT ?`,
		append(qargs, agentCaseImpactCountCap+1)...).Scan(&results).Error; err != nil {
		return out, err
	}
	if len(results) > agentCaseImpactCountCap {
		results, out.Capped = results[:agentCaseImpactCountCap], true
	}
	for _, r := range results {
		switch agentCaseCallResult(r.Outcome, r.ErrorCode) {
		case "refused":
			out.Refused++
		case "failed":
			out.Failed++
		default:
			out.Succeeded++
		}
	}
	var rows []AgentEvidenceEvent
	if err := tx.Raw(`SELECT `+agentEvidenceColumns+where+` ORDER BY event_time DESC, id DESC LIMIT ?`,
		append(qargs, agentCaseImpactRecent)...).Scan(&rows).Error; err != nil {
		return out, err
	}
	for _, r := range rows {
		out.Recent = append(out.Recent, agentCaseTimelineEntry(r, nil))
	}
	return out, nil
}

// Impact reads what case id leaves behind (404 when it is not ws's; every
// other failure marks its part unavailable).
func (s *AgentCaseService) Impact(ctx context.Context, ws, id uuid.UUID) (*AgentCaseImpact, error) {
	out := &AgentCaseImpact{
		Reach:    AgentCaseImpactReach{Subjects: []AgentCaseImpactReachSubject{}, Claim: igaread.ReachClaim, ClaimText: igaread.ReachClaimText},
		Controls: AgentCaseImpactControls{ActiveStops: []AgentCaseStop{}, Fixes: []AgentCaseImpactFix{}, Pending: []AgentCasePendingItem{}},
		Activity: AgentCaseImpactActivity{Recent: []AgentCaseTimelineEntry{}},
	}
	now := s.now().UTC()
	var alerts []AgentCaseAlert
	if err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		var err error
		_, alerts, err = agentCaseScope(tx, ws, id)
		return err
	}); err != nil {
		return nil, err
	}
	part := func(name string, fn func(tx *gorm.DB) error) string {
		err := tenancy.InWorkspaceRead(ctx, s.db, ws, fn)
		if err == nil {
			return ""
		}
		log.Printf("[agent-cases] workspace %s case %s: impact %s: %v", ws, id, name, err)
		var ge *GovError
		if errors.As(err, &ge) {
			return ge.Message
		}
		return "This part could not be read now."
	}
	if why := part("controls", func(tx *gorm.DB) error {
		c, err := readAgentCaseControls(tx, ws, id, alerts, now)
		out.Controls = c
		return err
	}); why != "" {
		out.Controls = AgentCaseImpactControls{Reason: why, ActiveStops: []AgentCaseStop{}, Fixes: []AgentCaseImpactFix{}, Pending: []AgentCasePendingItem{}}
	}
	if why := part("activity", func(tx *gorm.DB) error {
		a, err := readAgentCaseActivity(tx, ws, id)
		out.Activity = a
		return err
	}); why != "" {
		out.Activity = AgentCaseImpactActivity{Reason: why, Recent: []AgentCaseTimelineEntry{}}
	}
	reach, err := s.Reach(ctx, ws, id)
	if err != nil {
		log.Printf("[agent-cases] workspace %s case %s: impact reach: %v", ws, id, err)
		out.Reach.Reason = "Reach could not be read now."
		var ge *GovError
		if errors.As(err, &ge) {
			out.Reach.Reason = ge.Message
		}
		return out, nil
	}
	out.Reach.Available, out.Reach.Truncated = true, reach.Truncated
	for _, sub := range reach.Subjects {
		is := AgentCaseImpactReachSubject{Kind: sub.Kind, Ref: sub.Ref, State: sub.State, Reason: sub.Reason,
			Identity: sub.Identity, ActiveStops: len(sub.Stops)}
		if sub.Reach != nil {
			sum := sub.Reach.Summary
			is.Summary = &sum
		}
		out.Reach.Subjects = append(out.Reach.Subjects, is)
	}
	return out, nil
}

// impactBestEffort is Impact for an answer that must not fail over it.
func (s *AgentCaseService) impactBestEffort(ctx context.Context, ws, id uuid.UUID) *AgentCaseImpact {
	im, err := s.Impact(ctx, ws, id)
	if err != nil {
		log.Printf("[agent-cases] workspace %s case %s: impact: %v", ws, id, err)
		return nil
	}
	return im
}
