package services

import (
	"context"
	"encoding/json"
	"slices"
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
	// SetupCompareNoCalls: every call the incident cites was read, and AWS
	// refused the setup role none of them.
	SetupCompareNoCalls = "no_refused_setup_calls"
	// SetupCompareNotStored: the records of some or all of its calls aren't
	// held (or none can be), so refusals may be among them.
	SetupCompareNotStored = "evidence_unavailable"
	// SetupCompareNoRole: calls were refused, but AuthSec has no setup role on
	// record for the integration to tell whether they were its own.
	SetupCompareNoRole = "setup_role_not_recorded"
)

// AgentCaseSetupComparison is the comparison of one incident.
type AgentCaseSetupComparison struct {
	Available   bool       `json:"available"`
	Reason      string     `json:"reason"` // why not, else ""
	ConnectorID *uuid.UUID `json:"connector_id"`
	RoleARN     string     `json:"role_arn"`
	// Calls are the incident's refused calls by the setup role, and when.
	Calls int `json:"calls"`
	// Capped: the incident has more calls than were compared (past the read's
	// limit, past what its alerts cite, or no longer held), so the counts are
	// lower bounds.
	Capped  bool       `json:"capped"`
	FirstAt *time.Time `json:"first_at"`
	LastAt  *time.Time `json:"last_at"`
	// ComparedAt is now; PolicySince is when the compared policy was last
	// written by the stack, and PolicyNewer whether that was after the first
	// call, so that some or all of them were refused under an earlier policy.
	ComparedAt  time.Time               `json:"compared_at"`
	PolicySince *time.Time              `json:"policy_since"`
	PolicyNewer bool                    `json:"policy_newer_than_calls"`
	DefinedIn   *SetupPolicyPlace       `json:"defined_in"`
	Totals      SetupComparisonTotals   `json:"totals"`
	Operations  []SetupRefusedOperation `json:"operations"`

	roleKnown bool // a setup role is on record for the integration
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
		sc, alerts, err := agentCaseScope(tx, ws, id)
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
		// Which of the incident's own calls are held at all, refused or not.
		var held int
		if err := tx.Raw(`SELECT count(DISTINCT event_id) FROM agent_evidence_event WHERE workspace_id = ? AND provider = 'aws'`+where,
			append([]any{ws}, args...)...).Scan(&held).Error; err != nil {
			return err
		}
		out.read(rows, envs)
		out.bound(alerts, held < len(sc.cited), len(rows) > 0)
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
	for _, env := range envs {
		c.roleKnown = c.roleKnown || slices.ContainsFunc(env.managed,
			func(m awsManagedResource) bool { return m.Kind == awsdiscovery.ManagedStackSetExecRole })
	}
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
	c.PolicySince, c.PolicyNewer = &since, since.After(*c.FirstAt)
	c.Totals = setupTotalsOf(c.Operations)
}

// bound says what the comparison can't cover: calls whose records aren't
// held, and ones the alerts matched beyond those they cite.
func (c *AgentCaseSetupComparison) bound(alerts []AgentCaseAlert, notHeld, refused bool) {
	if !c.Available {
		switch {
		case notHeld:
			c.Reason = SetupCompareNotStored
		case refused && !c.roleKnown:
			c.Reason = SetupCompareNoRole
		}
		return
	}
	c.Capped = c.Capped || notHeld || slices.ContainsFunc(alerts, func(a AgentCaseAlert) bool {
		var refs []AgentAlertEventRef
		return len(a.Evidence) > 0 && json.Unmarshal(a.Evidence, &refs) == nil &&
			agentCaseAlertTotalsOf(a.AgentAlert, refs).LimitReached && int(a.EventCount) > len(refs)
	})
}
