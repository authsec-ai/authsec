package services

// The answer of an ask about an agent takes effect (lead audit 2026-12-14,
// item 7: before this, answering "Retire it" changed nothing).
//
//	deleted_at_source  retire       the agent retires (EndAgent's rule, the
//	                                answerer as actor)
//	                   transferred  the agent is transferred; to whom is the
//	                                answer's note (or "not named")
//	                   keep         the agent is active again and is not asked
//	                                about again until a source changes
//	                                (agent.gone_kept_at, sweepDeletedAtSource)
//	decider_left       retire       the agent retires
//	                   assign_group recorded only: the group is chosen on the
//	                                agent's responder page
//	unknown_deployer   expected     the deployer joins the agent's recorded
//	                                deployers; its finding resolves
//	                   investigate  recorded only: the finding stays open
//
// An agent that already ended (another answer, a person on its page, a
// removed integration) is left as it is: the answer is the record.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/models"
)

// GovEventAgentKept: a person answered "keep" for an agent every source of
// which reported it gone.
const GovEventAgentKept = "agent.kept"

func init() {
	GovEventVocabulary = append(GovEventVocabulary,
		GovEventKind{GovEventAgentKept, GovCatAgentLifecycle, GovObjAgent,
			"A person kept an agent every source of which reported it gone (it will come back); it is not asked about again until a source changes."})
	RegisterAskAnsweredHook(AskAboutAgent, agentAskAnswered)
}

// agentAskContext is what an agent ask's context records.
type agentAskContext struct {
	Reason  string         `json:"reason"`
	Subject map[string]any `json:"subject"`
}

func agentAskAnswered(tx *gorm.DB, ws uuid.UUID, ask AgentAskView) error {
	if ask.AnswerChoice == nil || ask.AnsweredBy == nil {
		return nil
	}
	id := uuid.Nil
	if ask.AgentID != nil {
		id = *ask.AgentID
	} else if u, err := uuid.Parse(ask.AboutID); err == nil {
		id = u
	}
	if id == uuid.Nil {
		return nil
	}
	var actx agentAskContext
	_ = json.Unmarshal(ask.Context, &actx)
	a, err := loadAgent(tx, ws, id, true)
	if err != nil {
		var ge *GovError
		if errors.As(err, &ge) && ge.Status == http.StatusNotFound {
			return nil
		}
		return err
	}
	live := a.State == AgentStateActive || a.State == AgentStateDeletedAtSource
	user, choice := *ask.AnsweredBy, *ask.AnswerChoice
	note := strings.TrimSpace(ask.AnswerNote)
	why := "Answered ask " + ask.ID.String() + ": " + choice
	if note != "" {
		why += " (" + note + ")"
	}
	why = clipText(why, maxAgentReason)
	switch {
	case choice == "retire" && live:
		_, err := endAgentTx(tx, ws, id, user, AgentEndRequest{Action: AgentEndRetire}, why, AgentStateRetired, GovEventAgentRetired)
		return err
	case choice == "transferred" && live:
		to := note
		if to == "" {
			to = "not named in the ask's answer"
		}
		if utf8.RuneCountInString(to) > 200 {
			to = string([]rune(to)[:200])
		}
		_, err := endAgentTx(tx, ws, id, user, AgentEndRequest{Action: AgentEndTransfer, TransferTo: to}, why,
			AgentStateTransferred, GovEventAgentTransferred)
		return err
	case choice == "keep" && actx.Reason == AskReasonDeletedAtSource && live:
		if err := tx.Exec(`UPDATE agent SET state = 'active', ended_reason = '', ended_by = NULL, ended_at = NULL,
		        gone_kept_at = ?, version = version + 1, updated_at = ? WHERE workspace_id = ? AND id = ?`,
			time.Now().UTC(), time.Now().UTC(), ws, id).Error; err != nil {
			return err
		}
		return appendGovEvent(tx, ws, GovEventAgentKept, models.GovActorUser, user.String(), govEventRefs{},
			map[string]any{"agent_id": id, "ask_id": ask.ID, "previous_state": a.State, "note": note})
	case choice == "expected" && actx.Reason == AskReasonUnknownDeployer:
		dep, _ := actx.Subject["deployer"].(string)
		dep = clipText(strings.TrimSpace(dep), 2048)
		if dep == "" {
			return nil
		}
		if err := tx.Exec(`INSERT INTO agent_deployer (workspace_id, agent_id, deployer, recorded_by) VALUES (?, ?, ?, ?)
		        ON CONFLICT (workspace_id, agent_id, deployer) DO NOTHING`, ws, id, dep, user.String()).Error; err != nil {
			return err
		}
		if err := tx.Exec(`UPDATE agent_hygiene_finding SET state = 'resolved', resolved_at = now()
		        WHERE workspace_id = ? AND kind = 'unknown_deployer' AND subject_key = ? AND state = 'open'`,
			ws, id.String()+"|"+dep).Error; err != nil {
			return err
		}
		return appendGovEvent(tx, ws, GovEventAgentDeployerAdded, models.GovActorUser, user.String(), govEventRefs{},
			map[string]any{"agent_id": id, "deployer": dep, "ask_id": ask.ID, "via": fmt.Sprintf("ask answer %q", choice)})
	}
	return nil
}
