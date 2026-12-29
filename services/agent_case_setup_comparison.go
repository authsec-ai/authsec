package services

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/tenancy"
)

/* agent_case_setup_comparison.go: GET /agent-runtime/cases/:id/setup-comparison.
   What AWS refused AuthSec's own setup role in THIS incident, each operation
   compared with the policy AuthSec's template gives that role. The integration
   health's setup_refusals is the same comparison for the stack's last create
   or update window, a different set of calls at another time; the two must
   never be read as one. It is a comparison with the template, not with the
   policy attached in AWS today, and says which version and since when. */

// agentCaseSetupCallCap bounds the refused calls one comparison reads.
const agentCaseSetupCallCap = 1000

// Why a comparison can't be made.
const (
	SetupCompareNoCalls   = "no_refused_setup_calls"
	SetupCompareNotStored = "evidence_unavailable"
)

// AgentCaseSetupComparison is the comparison of one incident.
type AgentCaseSetupComparison struct {
	Available   bool       `json:"available"`
	Reason      string     `json:"reason"` // why not, else ""
	ConnectorID *uuid.UUID `json:"connector_id"`
	RoleARN     string     `json:"role_arn"`
	// Calls are the incident's refused calls by the setup role, and when.
	Calls   int        `json:"calls"`
	Capped  bool       `json:"capped"` // more calls than were read: the counts are lower bounds
	FirstAt *time.Time `json:"first_at"`
	LastAt  *time.Time `json:"last_at"`
	// ComparedAt is now; PolicySince is when the compared policy was last
	// written by the stack, and PolicyNewer whether that was after the calls,
	// which were then refused under an earlier policy.
	ComparedAt  time.Time               `json:"compared_at"`
	PolicySince *time.Time              `json:"policy_since"`
	PolicyNewer bool                    `json:"policy_newer_than_calls"`
	DefinedIn   *SetupPolicyPlace       `json:"defined_in"`
	Totals      SetupComparisonTotals   `json:"totals"`
	Operations  []SetupRefusedOperation `json:"operations"`
}

// setupCallRow is one refused call as the evidence store keeps it.
type setupCallRow struct {
	ConnectorID *uuid.UUID
	Body        json.RawMessage
}

// SetupComparison compares a case's refused setup calls with the role's
// template policy. Another workspace's case is 404.
func (s *AgentCaseService) SetupComparison(ctx context.Context, ws, id uuid.UUID) (*AgentCaseSetupComparison, error) {
	out := &AgentCaseSetupComparison{ComparedAt: time.Now().UTC(), Operations: []SetupRefusedOperation{}}
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		sc, _, err := agentCaseScope(tx, ws, id)
		if err != nil {
			return err
		}
		// TENANT-EXEMPT: the evidence schema check reads the Postgres catalog only.
		if ok, _ := AgentEvidenceStatus(tx); !ok {
			out.Reason = SetupCompareNotStored
			return nil
		}
		where, args := agentCaseEvidenceWhere(sc)
		if where == "" {
			out.Reason = SetupCompareNoCalls
			return nil
		}
		var rows []setupCallRow
		q := `SELECT connector_id, body - 'provenance' AS body FROM agent_evidence_event
		       WHERE workspace_id = ? AND provider = 'aws' AND outcome = 'denied'` + where + ` ORDER BY event_time, id LIMIT ?`
		if err := tx.Raw(q, append(append([]any{ws}, args...), agentCaseSetupCallCap+1)...).Scan(&rows).Error; err != nil {
			return err
		}
		if len(rows) > agentCaseSetupCallCap {
			rows, out.Capped = rows[:agentCaseSetupCallCap], true
		}
		envs, err := loadOwnProvenance(tx, ws, sc.citeConnectors)
		if err != nil {
			return err
		}
		out.read(rows, envs)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// read counts the refused calls of the first setup role the case names. A
// case's alerts are one connector's, so there is one.
func (c *AgentCaseSetupComparison) read(rows []setupCallRow, envs map[uuid.UUID]*agentDetectEnv) {
	var role *awsManagedResource
	for _, row := range rows {
		if row.ConnectorID == nil {
			continue
		}
		e, ok := agentEventFromRecord(row.Body)
		if !ok || !e.AuthorizationDenied {
			continue
		}
		r := envs[*row.ConnectorID].setupRole(e)
		if r == nil || r.Kind != awsdiscovery.ManagedStackSetExecRole || (role != nil && role.PhysicalARN != r.PhysicalARN) {
			continue
		}
		at := e.EventTime.UTC()
		if role == nil {
			role, c.FirstAt, c.ConnectorID = r, &at, row.ConnectorID
		}
		c.Calls, c.LastAt = c.Calls+1, &at
		c.Operations = addSetupRefusal(c.Operations, r, e.EventSource, e.EventName)
	}
	if role == nil {
		c.Reason = SetupCompareNoCalls
		return
	}
	sortSetupRefusals(c.Operations)
	since := role.StackCreatedAt.UTC()
	if role.StackUpdatedAt != nil && role.StackUpdatedAt.After(since) {
		since = role.StackUpdatedAt.UTC()
	}
	place := setupPolicyPlaceOf(role)
	c.Available, c.RoleARN, c.DefinedIn = true, role.PhysicalARN, &place
	c.PolicySince, c.PolicyNewer = &since, since.After(*c.LastAt)
	c.Totals = setupTotalsOf(c.Operations)
}
