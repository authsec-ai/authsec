package services

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

// The policies and trusts a case's calls changed (GET /cases/:id iam_changes).
// Stopping the caller undoes none of them, so each says whose access changed,
// apart from who called and the service that called for them; what AuthSec
// decided about it when it arrived; and what runs as the changed role. The
// policy's document is never kept, so which permissions changed is not here.

const (
	agentCaseIAMChangeMax   = 20 // the latest changes shown
	agentCaseIAMWorkloadMax = 5  // workloads named per changed role
)

// AgentCaseIAMPrincipal is a role, user or group. IdentityID is its
// cloud_identity, nil when the inventory holds none or more than one.
type AgentCaseIAMPrincipal struct {
	Kind       string     `json:"kind,omitempty"` // role, user, group
	Name       string     `json:"name"`
	ARN        string     `json:"arn,omitempty"`
	IdentityID *uuid.UUID `json:"identity_id"`
	// AccountID is the account the call changed it in: two accounts can hold
	// the same name. "" for a caller, whose ARN says it.
	AccountID string `json:"account_id,omitempty"`
}

// AgentCaseIAMWorkload runs as a changed role.
type AgentCaseIAMWorkload struct {
	ID   uuid.UUID `json:"id"`
	Name string    `json:"name"`
	Kind string    `json:"kind"`
}

// AgentCaseIAMAssessment is AuthSec's stored reading of the change: Admin and
// Replaced and EffectiveAccess as TrackingPrivilege's.
type AgentCaseIAMAssessment struct {
	Admin           string    `json:"admin"`
	Replaced        string    `json:"replaced,omitempty"`
	EffectiveAccess string    `json:"effective_access"`
	Effect          string    `json:"effect,omitempty"`
	DecidedAt       time.Time `json:"decided_at"`
}

// AgentCaseIAMChange is one change that AWS made.
type AgentCaseIAMChange struct {
	EventRef  uuid.UUID `json:"event_ref"`
	EventTime time.Time `json:"event_time"`
	EventName string    `json:"event_name"`
	// Change: inline_policy, attached_policy or trust_policy.
	Change string `json:"change"`
	// PolicyName is "" when the call's record didn't keep it.
	PolicyName string                `json:"policy_name,omitempty"`
	PolicyARN  string                `json:"policy_arn,omitempty"`
	Changed    AgentCaseIAMPrincipal `json:"changed"`
	Caller     AgentCaseIAMPrincipal `json:"caller"`
	// Through is "cloudformation" when CloudFormation made the call for the
	// caller (invokedBy).
	Through string `json:"through,omitempty"`
	// Assessment is nil when AuthSec stored none.
	Assessment *AgentCaseIAMAssessment `json:"assessment"`
	// Workloads run as the changed role now, by the inventory: at most
	// agentCaseIAMWorkloadMax of WorkloadCount.
	Workloads     []AgentCaseIAMWorkload `json:"workloads"`
	WorkloadCount int                    `json:"workload_count"`
}

// agentCaseIAMChangeOf is the change e made, ok false when it made none.
func agentCaseIAMChangeOf(e agentruntime.Event) (AgentCaseIAMChange, bool) {
	kind, name := displayPrincipal(e)
	if kind == "" || agentruntime.EventOutcome(e) != "success" {
		return AgentCaseIAMChange{}, false
	}
	c := AgentCaseIAMChange{EventTime: e.EventTime, EventName: e.EventName, Workloads: []AgentCaseIAMWorkload{},
		Changed: AgentCaseIAMPrincipal{Kind: kind, Name: name}}
	switch {
	case strings.HasPrefix(e.EventName, "Put") && strings.HasSuffix(e.EventName, "Policy"):
		c.Change, c.PolicyName = "inline_policy", e.RequestFacts[agentruntime.FactPolicyName]
	case strings.HasPrefix(e.EventName, "Attach") && strings.HasSuffix(e.EventName, "Policy"):
		c.Change, c.PolicyARN = "attached_policy", e.RequestFacts[agentruntime.FactPolicyARN]
		c.PolicyName = agentTitleShortName(c.PolicyARN)
	case e.EventName == "UpdateAssumeRolePolicy":
		c.Change = "trust_policy"
	default:
		return AgentCaseIAMChange{}, false
	}
	c.Caller = AgentCaseIAMPrincipal{Name: callTitleActor(e), ARN: firstNonEmpty(e.SessionIssuerARN, e.PrincipalARN)}
	if byCloudFormation(e) {
		c.Through = "cloudformation"
	}
	return c, true
}

// readAgentCaseIAMChanges are the changes calls made (oldest first), the latest
// agentCaseIAMChangeMax. decisions: the tracking decisions can be read.
func readAgentCaseIAMChanges(tx *gorm.DB, ws uuid.UUID, calls []agentruntime.Event, decisions bool) ([]AgentCaseIAMChange, error) {
	var out []AgentCaseIAMChange
	var events, names, arns []string
	accounts := map[string]string{} // by event id
	for _, e := range calls {
		if c, ok := agentCaseIAMChangeOf(e); ok {
			out, events = append(out, c), append(events, e.EventID)
			names, arns = append(names, c.Changed.Name), append(arns, c.Caller.ARN)
			accounts[e.EventID] = e.AccountID
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	if n := len(out) - agentCaseIAMChangeMax; n > 0 {
		out, events = out[n:], events[n:]
	}
	var refs []struct {
		ID      uuid.UUID
		EventID string
	}
	if err := tx.Raw(`SELECT DISTINCT ON (event_id) event_id, id FROM agent_evidence_event
	                   WHERE workspace_id = ? AND provider = 'aws' AND event_id = ANY(?) ORDER BY event_id, received_at DESC`,
		ws, pq.StringArray(events)).Scan(&refs).Error; err != nil {
		return nil, err
	}
	refOf := map[string]uuid.UUID{}
	for _, r := range refs {
		refOf[r.EventID] = r.ID
	}
	decided := map[string]trackingDecisionRow{}
	if decisions {
		var err error
		if decided, err = trackingPersisted(tx, ws, agentruntime.ProviderAWS, events); err != nil {
			return nil, err
		}
	}
	var idents []struct {
		ID       uuid.UUID
		Kind     string
		Name     string
		NativeID string
	}
	if err := tx.Raw(`SELECT i.id, i.kind, i.name, i.native_id FROM cloud_identity i
	                   WHERE i.workspace_id = ? AND i.kind IN ('iam_role', 'iam_user') AND (i.name = ANY(?) OR i.native_id = ANY(?))
	                     AND `+notRemovedConnectorSQL("i", "connector_id")+` ORDER BY i.id`,
		ws, pq.StringArray(names), pq.StringArray(arns)).Scan(&idents).Error; err != nil {
		return nil, err
	}
	var changed []uuid.UUID
	for i := range out {
		c, account := &out[i], accounts[events[i]]
		c.EventRef, c.Changed.AccountID = refOf[events[i]], account
		if d, ok := decided[events[i]]; ok {
			c.Assessment = agentCaseIAMAssessmentOf(d)
		}
		named := 0
		for _, x := range idents {
			id := x.ID
			if x.NativeID == c.Caller.ARN && c.Caller.ARN != "" {
				c.Caller.Kind, c.Caller.IdentityID = strings.TrimPrefix(x.Kind, "iam_"), &id
			}
			// The exact name in the call's own account; two are never guessed between.
			if x.Kind == "iam_"+c.Changed.Kind && x.Name == c.Changed.Name && account != "" && agentruntime.AccountOfARN(x.NativeID) == account {
				named++
				c.Changed.ARN, c.Changed.IdentityID = x.NativeID, &id
			}
		}
		if named != 1 {
			c.Changed.ARN, c.Changed.IdentityID = "", nil
			continue
		}
		changed = append(changed, *c.Changed.IdentityID)
	}
	if len(changed) == 0 {
		return out, nil
	}
	var works []struct {
		ID          uuid.UUID
		Name        string
		RuntimeKind string
		IdentityID  uuid.UUID
	}
	if err := tx.Raw(`SELECT w.id, w.name, w.runtime_kind, w.identity_id FROM cloud_workload w
	                   WHERE w.workspace_id = ? AND w.identity_id IN ? AND `+notRemovedConnectorSQL("w", "connector_id")+`
	                   ORDER BY w.name, w.id LIMIT 1000`, ws, changed).Scan(&works).Error; err != nil {
		return nil, err
	}
	for i := range out {
		c := &out[i]
		for _, w := range works {
			if c.Changed.IdentityID == nil || w.IdentityID != *c.Changed.IdentityID {
				continue
			}
			if c.WorkloadCount++; c.WorkloadCount <= agentCaseIAMWorkloadMax {
				c.Workloads = append(c.Workloads, AgentCaseIAMWorkload{ID: w.ID, Name: w.Name, Kind: agentTitleWorkloadKind(w.RuntimeKind)})
			}
		}
	}
	return out, nil
}

// agentCaseIAMAssessmentOf is the privilege reading a decision stored, nil when
// it holds none.
func agentCaseIAMAssessmentOf(d trackingDecisionRow) *AgentCaseIAMAssessment {
	var ctx struct {
		Privilege *TrackingPrivilege `json:"privilege"`
	}
	if json.Unmarshal(d.Context, &ctx) != nil || ctx.Privilege == nil {
		return nil
	}
	p := ctx.Privilege
	return &AgentCaseIAMAssessment{Admin: p.Admin, Replaced: p.Replaced, EffectiveAccess: p.EffectiveAccess, Effect: p.Effect, DecidedAt: d.DecidedAt.UTC()}
}
