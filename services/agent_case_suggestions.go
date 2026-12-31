package services

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/tenancy"
)

// Suggested links (SecOps C5, SPEC-authsec-iga-backend.md §6.6 as revised;
// migration 286). A medium indicator -- the same identity with the same
// source IP or user-agent family, also between two different credentials of
// the identity (DECISION N3-1) -- never joins an alert to a case by itself. Clustering opens
// the alert's own case and records a suggested link from the case it is tied
// to (agent_case_suggestion: case, alert, matched indicators, a reason in
// words). An operator decides:
//
//   - accept: the alert moves into the suggesting case with join_strength
//     'medium' and added_by the operator (so the case's confidence becomes
//     medium and the alert's why says an operator accepted it); a case the
//     move leaves empty is closed as a duplicate of the accepting case
//     (DECISION C5-9);
//   - reject: the alert stays where it is; the pair is never suggested again
//     (UNIQUE (workspace, case, alert)).
//
// Routes (agent_runtime_cases_controller.go):
//
//	GET  /cases/:id/suggestions?state=pending|accepted|rejected   read
//	POST /cases/:id/suggestions/:sid/accept   {reason?}            tier 1
//	POST /cases/:id/suggestions/:sid/reject   {reason?}            tier 1
//
// A suggestion is decided through the case it suggests (case_id); another
// workspace's case or suggestion is 404.

// Suggestion states.
const (
	AgentCaseSuggestionPending  = "pending"
	AgentCaseSuggestionAccepted = "accepted"
	AgentCaseSuggestionRejected = "rejected"

	// Directions of a suggestion seen from a case.
	AgentCaseSuggestionInto = "into_case" // the case is the one suggested
	AgentCaseSuggestionFrom = "from_case" // the suggested alert is in the case
)

// AgentCaseSuggestion is one agent_case_suggestion row, with the alert and
// where it is now.
type AgentCaseSuggestion struct {
	ID             uuid.UUID `json:"id" gorm:"column:id"`
	CaseID         uuid.UUID `json:"case_id" gorm:"column:case_id"`
	CaseNumber     int       `json:"case_number" gorm:"column:case_number"`
	AlertID        uuid.UUID `json:"alert_id" gorm:"column:alert_id"`
	AlertDetection string    `json:"alert_detection" gorm:"column:alert_detection"`
	AlertTitle     string    `json:"alert_title" gorm:"column:alert_title"`
	// AlertDisplayTitle is the alert's display title (agent_display_title.go).
	AlertDisplayTitle string `json:"alert_display_title,omitempty" gorm:"-"`

	AlertCaseID     *uuid.UUID     `json:"alert_case_id" gorm:"column:alert_case_id"`
	AlertCaseNumber *int           `json:"alert_case_number" gorm:"column:alert_case_number"`
	Strength        string         `json:"strength" gorm:"column:strength"`
	Indicators      pq.StringArray `json:"indicators" gorm:"column:indicators;type:text[]"`
	Reason          string         `json:"reason" gorm:"column:reason"`
	State           string         `json:"state" gorm:"column:state"`
	CreatedAt       time.Time      `json:"created_at" gorm:"column:created_at"`
	DecidedBy       *uuid.UUID     `json:"decided_by" gorm:"column:decided_by"`
	DecidedAt       *time.Time     `json:"decided_at" gorm:"column:decided_at"`
	DecisionReason  string         `json:"decision_reason" gorm:"column:decision_reason"`
	Direction       string         `json:"direction" gorm:"-"`
}

// AgentCaseSuggestionReason is the suggestion's reason in words: what the two
// share, and why AuthSec did not join them itself. It names no incident: the
// same suggestion is read on both.
func AgentCaseSuggestionReason(matched []string) string {
	var same []string
	differs := "no session or key in common"
	for _, m := range matched {
		switch {
		case strings.HasPrefix(m, agentCaseIndIdentity):
			same = append(same, "same identity")
		case strings.HasPrefix(m, agentCaseIndIP):
			same = append(same, "same source IP "+strings.TrimPrefix(m, agentCaseIndIP))
		case strings.HasPrefix(m, agentCaseIndUA):
			same = append(same, "same client "+strings.TrimPrefix(m, agentCaseIndUA))
		case m == agentCaseIndOtherCredential:
			differs = "a different session or key"
		}
	}
	what := "partial match"
	if len(same) > 0 {
		what = strings.Join(same, ", ")
	}
	return truncateRunes(strings.ToUpper(what[:1])+what[1:]+", but "+differs+", so AuthSec didn't join them.", 2000)
}

// suggestAgentCaseLink records that alertID (placed in alertCase) is tied to
// caseID by a medium indicator. A pair already suggested -- pending, accepted
// or rejected -- is left as it is: a rejected pair is never suggested again.
func suggestAgentCaseLink(tx *gorm.DB, ws, caseID, alertID, alertCase uuid.UUID, matched []string, act agentCaseActor, now time.Time) error {
	if matched == nil {
		matched = []string{}
	}
	var ids []uuid.UUID
	if err := tx.Raw(`INSERT INTO agent_case_suggestion (workspace_id, case_id, alert_id, strength, indicators, reason, state, created_at)
	                  VALUES (?, ?, ?, 'medium', ?::text[], ?, 'pending', ?)
	                  ON CONFLICT (workspace_id, case_id, alert_id) DO NOTHING RETURNING id`,
		ws, caseID, alertID, pq.StringArray(matched), AgentCaseSuggestionReason(matched), now).Scan(&ids).Error; err != nil {
		return err
	}
	if len(ids) == 0 {
		return nil
	}
	for _, c := range []uuid.UUID{caseID, alertCase} {
		if err := touchAgentCase(tx, ws, c, now); err != nil {
			return err
		}
		if err := appendGovEvent(tx, ws, GovEventAgentCaseLinkSuggested, act.kind, act.id, govEventRefs{},
			map[string]any{"case_id": c, "suggestion_id": ids[0], "suggested_case_id": caseID, "alert_id": alertID,
				"alert_case_id": alertCase, "strength": AgentCaseStrengthMedium, "indicators": matched}); err != nil {
			return err
		}
	}
	return nil
}

const agentCaseSuggestionSelect = `SELECT s.id, s.case_id, c.number AS case_number, s.alert_id, a.detection AS alert_detection,
	a.title AS alert_title, ca.case_id AS alert_case_id, oc.number AS alert_case_number, s.strength, s.indicators, s.reason,
	s.state, s.created_at, s.decided_by, s.decided_at, s.decision_reason
	FROM agent_case_suggestion s
	JOIN agent_case c ON c.workspace_id = s.workspace_id AND c.id = s.case_id
	JOIN agent_alert a ON a.workspace_id = s.workspace_id AND a.id = s.alert_id
	LEFT JOIN agent_case_alert ca ON ca.workspace_id = s.workspace_id AND ca.alert_id = s.alert_id
	LEFT JOIN agent_case oc ON oc.workspace_id = ca.workspace_id AND oc.id = ca.case_id`

// readAgentCaseSuggestions lists the suggestions of case id: those
// suggesting it, and those suggesting the alerts it holds elsewhere.
func readAgentCaseSuggestions(tx *gorm.DB, ws, id uuid.UUID, state string) ([]AgentCaseSuggestion, error) {
	q := agentCaseSuggestionSelect + ` WHERE s.workspace_id = ? AND (s.case_id = ? OR ca.case_id = ?)`
	args := []any{ws, id, id}
	if state != "" {
		q += ` AND s.state = ?`
		args = append(args, state)
	}
	q += ` ORDER BY s.created_at, s.id LIMIT 500`
	var rows []AgentCaseSuggestion
	if err := tx.Raw(q, args...).Scan(&rows).Error; err != nil {
		return nil, err
	}
	for i := range rows {
		rows[i].Direction = AgentCaseSuggestionFrom
		if rows[i].CaseID == id {
			rows[i].Direction = AgentCaseSuggestionInto
		}
		if rows[i].Indicators == nil {
			rows[i].Indicators = pq.StringArray{}
		}
		// Said from the indicators, so a suggestion stored in an earlier
		// release's words reads like a new one.
		if len(rows[i].Indicators) > 0 {
			rows[i].Reason = AgentCaseSuggestionReason(rows[i].Indicators)
		}
	}
	if rows == nil {
		rows = []AgentCaseSuggestion{}
	}
	return rows, nil
}

// Suggestions is GET /cases/:id/suggestions.
func (s *AgentCaseService) Suggestions(ctx context.Context, ws, id uuid.UUID, state string) ([]AgentCaseSuggestion, error) {
	switch state {
	case "", AgentCaseSuggestionPending, AgentCaseSuggestionAccepted, AgentCaseSuggestionRejected:
	default:
		return nil, GovBadParam("state", "state must be pending, accepted or rejected.")
	}
	var out []AgentCaseSuggestion
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		if _, err := getAgentCase(tx, ws, id); err != nil {
			return err
		}
		var err error
		if out, err = readAgentCaseSuggestions(tx, ws, id, state); err != nil {
			return err
		}
		return setSuggestedAlertTitles(tx, ws, out, true)
	})
	return out, err
}

// pendingAgentCaseSuggestion reads suggestion sid of case id for a decision
// (404 when absent or another case's or workspace's; 409 once decided).
func pendingAgentCaseSuggestion(tx *gorm.DB, ws, id, sid uuid.UUID) (*AgentCaseSuggestion, error) {
	var rows []AgentCaseSuggestion
	if err := tx.Raw(`SELECT id, case_id, alert_id, strength, indicators, reason, state, created_at, decided_by, decided_at, decision_reason
	                    FROM agent_case_suggestion WHERE workspace_id = ? AND case_id = ? AND id = ? FOR UPDATE`,
		ws, id, sid).Scan(&rows).Error; err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, GovNotFound()
	}
	if rows[0].State != AgentCaseSuggestionPending {
		return nil, govErr(http.StatusConflict, "suggestion_decided", "The suggested link was already decided.",
			map[string]any{"state": rows[0].State})
	}
	return &rows[0], nil
}

func decideAgentCaseSuggestion(tx *gorm.DB, ws uuid.UUID, sg *AgentCaseSuggestion, state string, from *uuid.UUID, act agentCaseActor,
	reason string, now time.Time) error {
	if err := tx.Exec(`UPDATE agent_case_suggestion SET state = ?, decided_by = ?, decided_at = ?, decision_reason = ?
	                    WHERE workspace_id = ? AND id = ?`, state, act.user, now, reason, ws, sg.ID).Error; err != nil {
		return err
	}
	cases := []uuid.UUID{sg.CaseID}
	if from != nil && *from != sg.CaseID {
		cases = append(cases, *from)
	}
	for _, c := range cases {
		if err := touchAgentCase(tx, ws, c, now); err != nil {
			return err
		}
		if err := appendGovEvent(tx, ws, GovEventAgentCaseSuggestionDecided, act.kind, act.id, govEventRefs{},
			map[string]any{"case_id": c, "suggestion_id": sg.ID, "suggested_case_id": sg.CaseID, "alert_id": sg.AlertID,
				"decision": state, "reason": reason}); err != nil {
			return err
		}
	}
	return nil
}

func validAgentCaseDecisionReason(reason string) (string, error) {
	reason = strings.TrimSpace(reason)
	if utf8.RuneCountInString(reason) > agentCaseMaxReason {
		return "", GovBadParam("reason", "reason must be at most 1000 characters.")
	}
	return reason, nil
}

// AcceptSuggestion is POST /cases/:id/suggestions/:sid/accept: the alert
// joins case id (join_strength medium, added by the operator); a case the
// move leaves empty is closed as a duplicate of case id.
func (s *AgentCaseService) AcceptSuggestion(ctx context.Context, ws, id, sid, actor uuid.UUID, reason string) (*AgentCaseSuggestion, error) {
	reason, err := validAgentCaseDecisionReason(reason)
	if err != nil {
		return nil, err
	}
	act := agentCaseUserActor(actor)
	var out *AgentCaseSuggestion
	err = s.write(ctx, ws, func(tx *gorm.DB, now time.Time) error {
		if _, err := s.caseForWrite(tx, ws, id, true); err != nil {
			return err
		}
		sg, err := pendingAgentCaseSuggestion(tx, ws, id, sid)
		if err != nil {
			return err
		}
		rows, err := movableAgentCaseAlerts(tx, ws, []uuid.UUID{sg.AlertID})
		if err != nil {
			return err
		}
		a := rows[0]
		from := a.CaseID
		if from == nil || *from != id {
			if from != nil {
				if err := removeAlertFromAgentCase(tx, ws, *from, a.ID, id, act, now); err != nil {
					return err
				}
			}
			if err := addAlertToAgentCase(tx, ws, id, a, from, act, now, AgentCaseJoinMedium, sg.Indicators); err != nil {
				return err
			}
		}
		if err := decideAgentCaseSuggestion(tx, ws, sg, AgentCaseSuggestionAccepted, from, act, reason, now); err != nil {
			return err
		}
		if from != nil && *from != id {
			if err := closeEmptiedAgentCase(tx, ws, *from, id, act, now); err != nil {
				return err
			}
		}
		rs, err := readAgentCaseSuggestions(tx, ws, id, "")
		if err != nil {
			return err
		}
		for i := range rs {
			if rs[i].ID == sid {
				out = &rs[i]
			}
		}
		if out == nil {
			return errors.New("accepted suggestion not readable")
		}
		return nil
	})
	return out, err
}

// RejectSuggestion is POST /cases/:id/suggestions/:sid/reject: the alert
// stays where it is and the pair is never suggested again.
func (s *AgentCaseService) RejectSuggestion(ctx context.Context, ws, id, sid, actor uuid.UUID, reason string) (*AgentCaseSuggestion, error) {
	reason, err := validAgentCaseDecisionReason(reason)
	if err != nil {
		return nil, err
	}
	act := agentCaseUserActor(actor)
	var out *AgentCaseSuggestion
	err = s.write(ctx, ws, func(tx *gorm.DB, now time.Time) error {
		if _, err := s.caseForWrite(tx, ws, id, false); err != nil {
			return err
		}
		sg, err := pendingAgentCaseSuggestion(tx, ws, id, sid)
		if err != nil {
			return err
		}
		var from []uuid.UUID
		if err := tx.Raw(`SELECT case_id FROM agent_case_alert WHERE workspace_id = ? AND alert_id = ?`, ws, sg.AlertID).Scan(&from).Error; err != nil {
			return err
		}
		var f *uuid.UUID
		if len(from) == 1 {
			f = &from[0]
		}
		if err := decideAgentCaseSuggestion(tx, ws, sg, AgentCaseSuggestionRejected, f, act, reason, now); err != nil {
			return err
		}
		rs, err := readAgentCaseSuggestions(tx, ws, id, "")
		if err != nil {
			return err
		}
		for i := range rs {
			if rs[i].ID == sid {
				out = &rs[i]
			}
		}
		return nil
	})
	return out, err
}
