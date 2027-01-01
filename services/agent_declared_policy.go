package services

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

// Declared policies (migration 584).
//
// The other rules compare an identity with its own past. Here a workspace says
// what one cloud identity is for, as the operations it may perform, and
// R-OUTSIDE-POLICY alerts on any other that succeeds
// (internal/agentruntime/detect/declared_policy.go). It only reports: nothing is
// blocked, and the identity's permissions don't change.
//
// The first policy of an identity, and one that allows no more than the policy
// in force, tighten: tier 1, at once. One that allows more, and ending one,
// loosen: a pending_change (kind agent_declared_policy) a second person holding
// governance:approve applies, without break-glass, as for an AI label.

const (
	AgentDeclaredPolicyActive = "active"
	AgentDeclaredPolicyEnded  = "ended"

	PendingChangeKindDeclaredPolicy = "agent_declared_policy"

	GovEventAgentDeclaredPolicyRequested = "agent_declared_policy.requested"
	GovEventAgentDeclaredPolicySet       = "agent_declared_policy.set"
	GovEventAgentDeclaredPolicyEnded     = "agent_declared_policy.ended"

	declaredPolicySet = "set"
	declaredPolicyEnd = "end"

	// maxDeclaredPolicyPatterns bounds one policy.
	maxDeclaredPolicyPatterns = 500
)

var declaredPolicyPatternRe = regexp.MustCompile(`^[a-z0-9][\x20-\x7e]{1,255}$`)

func init() {
	registerPendingChangeKind(PendingChangeKindDeclaredPolicy, applyDeclaredPolicyChange)
}

// AgentDeclaredPolicy is one agent_declared_policy row.
type AgentDeclaredPolicy struct {
	ID              uuid.UUID       `json:"id" gorm:"column:id"`
	IdentityID      uuid.UUID       `json:"identity_id" gorm:"column:identity_id"`
	Allow           json.RawMessage `json:"allow" gorm:"column:allow"`
	Reason          string          `json:"reason" gorm:"column:reason"`
	State           string          `json:"state" gorm:"column:state"`
	PendingChangeID *uuid.UUID      `json:"pending_change_id" gorm:"column:pending_change_id"`
	RequestedBy     uuid.UUID       `json:"requested_by" gorm:"column:requested_by"`
	ApprovedBy      *uuid.UUID      `json:"approved_by" gorm:"column:approved_by"`
	CreatedAt       time.Time       `json:"created_at" gorm:"column:created_at"`
	EndedBy         *uuid.UUID      `json:"ended_by" gorm:"column:ended_by"`
	EndedAt         *time.Time      `json:"ended_at" gorm:"column:ended_at"`
	EndReason       string          `json:"end_reason" gorm:"column:end_reason"`
}

const declaredPolicyColumns = `id, identity_id, allow, reason, state, pending_change_id, requested_by, approved_by, created_at,
	ended_by, ended_at, end_reason`

func (p *AgentDeclaredPolicy) patterns() ([]string, error) {
	var out []string
	err := json.Unmarshal(p.Allow, &out)
	return out, err
}

// AgentDeclaredPolicyResult is the answer of both writes: the policy now in
// force, and whether the change applied or waits for a second person.
type AgentDeclaredPolicyResult struct {
	Policy        *AgentDeclaredPolicy `json:"policy"`
	Applied       bool                 `json:"applied"`
	Pending       bool                 `json:"pending"`
	PendingChange *PendingChangeView   `json:"pending_change"`
}

// PendingRef implements PendingAnswer.
func (r AgentDeclaredPolicyResult) PendingRef() (string, uuid.UUID, bool) {
	return pendingChangeRef(r.PendingChange)
}

// declaredPolicyChange is the pending change's payload. Replaces is the policy
// in force when it was asked for: an approval refuses a request it has moved on
// from.
type declaredPolicyChange struct {
	Op          string    `json:"op"`
	IdentityID  uuid.UUID `json:"identity_id"`
	IdentityARN string    `json:"identity_arn"`
	Allow       []string  `json:"allow,omitempty"`
	Replaces    uuid.UUID `json:"replaces"`
}

func validDeclaredPolicy(allow []string) ([]string, error) {
	out := make([]string, 0, len(allow))
	for _, p := range allow {
		p = detect.NormalPolicyPattern(p)
		if !declaredPolicyPatternRe.MatchString(p) {
			return nil, GovBadParam("allow", `Each entry of allow must be an operation as the cloud's log names it, "*" matching any run of characters: "s3:Get*", "Microsoft.Storage/storageAccounts/*", "storage.googleapis.com:storage.objects.*".`)
		}
		out = append(out, p)
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) == 0 || len(out) > maxDeclaredPolicyPatterns {
		return nil, GovBadParam("allow", fmt.Sprintf("allow must list between 1 and %d operations.", maxDeclaredPolicyPatterns))
	}
	return out, nil
}

func declaredPolicyReason(reason string) (string, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" || len(reason) > 1000 || strings.ContainsRune(reason, 0) {
		return "", GovBadParam("reason", "reason is required (at most 1000 characters).")
	}
	return reason, nil
}

// declaredPolicyIdentity is the identity's native id, under a lock that makes
// the changes of one identity wait for each other; 404 for another workspace's.
func declaredPolicyIdentity(tx *gorm.DB, ws, id uuid.UUID) (string, error) {
	if err := tx.Exec(`SELECT pg_advisory_xact_lock(hashtext(?))`, "agent_declared_policy:"+ws.String()+":"+id.String()).Error; err != nil {
		return "", err
	}
	var rows []string
	if err := tx.Raw(`SELECT native_id FROM cloud_identity WHERE workspace_id = ? AND id = ?`, ws, id).Scan(&rows).Error; err != nil {
		return "", err
	}
	if len(rows) == 0 {
		return "", GovNotFound()
	}
	return rows[0], nil
}

func currentDeclaredPolicy(tx *gorm.DB, ws, identity uuid.UUID) (*AgentDeclaredPolicy, error) {
	var rows []AgentDeclaredPolicy
	if err := tx.Raw(`SELECT `+declaredPolicyColumns+` FROM agent_declared_policy
	                   WHERE workspace_id = ? AND identity_id = ? AND state = 'active' FOR UPDATE`, ws, identity).Scan(&rows).Error; err != nil || len(rows) == 0 {
		return nil, err
	}
	return &rows[0], nil
}

// SetAgentDeclaredPolicy is PUT /declared-policies/:id (the identity's id).
func SetAgentDeclaredPolicy(ctx context.Context, db *gorm.DB, ws, identity, actor uuid.UUID, allow []string, reason string) (*AgentDeclaredPolicyResult, error) {
	allow, err := validDeclaredPolicy(allow)
	if err != nil {
		return nil, err
	}
	return changeDeclaredPolicy(ctx, db, ws, actor, declaredPolicyChange{Op: declaredPolicySet, IdentityID: identity, Allow: allow}, reason)
}

// EndAgentDeclaredPolicy is POST /declared-policies/:id/end.
func EndAgentDeclaredPolicy(ctx context.Context, db *gorm.DB, ws, identity, actor uuid.UUID, reason string) (*AgentDeclaredPolicyResult, error) {
	return changeDeclaredPolicy(ctx, db, ws, actor, declaredPolicyChange{Op: declaredPolicyEnd, IdentityID: identity}, reason)
}

func changeDeclaredPolicy(ctx context.Context, db *gorm.DB, ws, actor uuid.UUID, c declaredPolicyChange, reason string) (*AgentDeclaredPolicyResult, error) {
	if err := RequireAgentAlerts(db); err != nil {
		return nil, err
	}
	reason, err := declaredPolicyReason(reason)
	if err != nil {
		return nil, err
	}
	out := &AgentDeclaredPolicyResult{}
	err = tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
		var err error
		if c.IdentityARN, err = declaredPolicyIdentity(tx, ws, c.IdentityID); err != nil {
			return err
		}
		if out.Policy, err = currentDeclaredPolicy(tx, ws, c.IdentityID); err != nil {
			return err
		}
		loosens := false
		if out.Policy == nil {
			if c.Op == declaredPolicyEnd {
				return GovNotFound()
			}
		} else {
			c.Replaces = out.Policy.ID
			before, err := out.Policy.patterns()
			if err != nil {
				return err
			}
			if c.Op == declaredPolicySet && slices.Equal(before, c.Allow) {
				out.Applied = true // as it is
				return nil
			}
			loosens = c.Op == declaredPolicyEnd || slices.ContainsFunc(c.Allow, func(p string) bool { return !detect.PolicyAllows(before, p) })
		}
		now := time.Now().UTC()
		if !loosens {
			out.Applied = true
			out.Policy, err = writeDeclaredPolicy(tx, ws, c, reason, actor, nil, nil, now)
			return err
		}
		if err := CheckTier3Requester(ctx); err != nil {
			return err
		}
		pc, err := insertPendingChangeTx(tx, ws, PendingChangeKindDeclaredPolicy, "declared_policy:"+c.IdentityID.String(), c, reason, actor, now)
		if err != nil {
			return err
		}
		v := pc.view()
		out.Pending, out.PendingChange = true, &v
		return appendGovEvent(tx, ws, GovEventAgentDeclaredPolicyRequested, models.GovActorUser, actor.String(), govEventRefs{},
			map[string]any{"pending_change_id": pc.ID, "op": c.Op, "identity_id": c.IdentityID, "policy_id": c.Replaces, "allow": c.Allow, "reason": reason})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// applyDeclaredPolicyChange applies an approved change (in the approver's
// transaction).
func applyDeclaredPolicyChange(tx *gorm.DB, ws uuid.UUID, pc *pendingChangeRow) (func(), error) {
	var c declaredPolicyChange
	if err := json.Unmarshal([]byte(pc.Payload), &c); err != nil {
		return nil, fmt.Errorf("pending change %s: payload: %w", pc.ID, err)
	}
	if pc.ApprovedBy == nil || *pc.ApprovedBy == pc.RequestedBy || pc.ApprovedAt == nil {
		return nil, govErr(http.StatusForbidden, GovCodeSelfApproval, "You asked for this change; another approver must decide.", nil)
	}
	if _, err := declaredPolicyIdentity(tx, ws, c.IdentityID); err != nil {
		return nil, err
	}
	cur, err := currentDeclaredPolicy(tx, ws, c.IdentityID)
	if err != nil {
		return nil, err
	}
	if cur == nil || cur.ID != c.Replaces {
		return nil, govConflict("change_stale", "The identity's declared policy changed since this was requested; reject it.", nil)
	}
	_, err = writeDeclaredPolicy(tx, ws, c, pc.Reason, pc.RequestedBy, pc.ApprovedBy, &pc.ID, pc.ApprovedAt.UTC())
	return nil, err
}

// writeDeclaredPolicy ends the policy in force and, for a set, brings the new
// one into force.
func writeDeclaredPolicy(tx *gorm.DB, ws uuid.UUID, c declaredPolicyChange, reason string, requester uuid.UUID, approver, pcID *uuid.UUID, now time.Time) (*AgentDeclaredPolicy, error) {
	payload := map[string]any{"identity_id": c.IdentityID, "identity_arn": c.IdentityARN, "reason": reason}
	if approver != nil {
		payload["approved_by"], payload["pending_change_id"] = *approver, *pcID
	}
	if c.Replaces != uuid.Nil {
		if err := tx.Exec(`UPDATE agent_declared_policy SET state = 'ended', ended_by = ?, ended_at = ?, end_reason = ?
		                    WHERE workspace_id = ? AND id = ? AND state = 'active'`, requester, now, reason, ws, c.Replaces).Error; err != nil {
			return nil, err
		}
		payload["replaces"] = c.Replaces
	}
	if c.Op == declaredPolicyEnd {
		payload["policy_id"] = c.Replaces
		return nil, appendGovEvent(tx, ws, GovEventAgentDeclaredPolicyEnded, models.GovActorUser, requester.String(), govEventRefs{}, payload)
	}
	allow, err := json.Marshal(c.Allow)
	if err != nil {
		return nil, err
	}
	var rows []AgentDeclaredPolicy
	if err := tx.Raw(`INSERT INTO agent_declared_policy (workspace_id, identity_id, allow, reason, state, pending_change_id, requested_by, approved_by, created_at)
	                  VALUES (?, ?, ?::jsonb, ?, 'active', ?, ?, ?, ?) RETURNING `+declaredPolicyColumns,
		ws, c.IdentityID, string(allow), reason, pcID, requester, approver, now).Scan(&rows).Error; err != nil {
		return nil, err
	}
	payload["policy_id"], payload["allow"] = rows[0].ID, c.Allow
	return &rows[0], appendGovEvent(tx, ws, GovEventAgentDeclaredPolicySet, models.GovActorUser, requester.String(), govEventRefs{}, payload)
}

// ListAgentDeclaredPolicies is GET /declared-policies: newest first, optionally
// of one state or identity.
func ListAgentDeclaredPolicies(ctx context.Context, db *gorm.DB, ws uuid.UUID, state string, identity *uuid.UUID) ([]AgentDeclaredPolicy, error) {
	switch state {
	case "", AgentDeclaredPolicyActive, AgentDeclaredPolicyEnded:
	default:
		return nil, GovBadParam("state", "state must be active or ended.")
	}
	q, args := `SELECT `+declaredPolicyColumns+` FROM agent_declared_policy WHERE workspace_id = ?`, []any{ws}
	if state != "" {
		q, args = q+` AND state = ?`, append(args, state)
	}
	if identity != nil {
		q, args = q+` AND identity_id = ?`, append(args, *identity)
	}
	rows := []AgentDeclaredPolicy{}
	err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		return tx.Raw(q+` ORDER BY created_at DESC, id DESC LIMIT 500`, args...).Scan(&rows).Error
	})
	return rows, err
}

// loadAgentDeclaredPolicies reads ws's policies, as detect reads them: those in
// force, and the ended ones a late record may still fall under. Without them, a
// change of policy would excuse the calls whose records had not arrived yet.
func loadAgentDeclaredPolicies(tx *gorm.DB, ws uuid.UUID) (map[uuid.UUID][]detect.DeclaredPolicy, error) {
	var rows []AgentDeclaredPolicy
	if err := tx.Raw(`SELECT `+declaredPolicyColumns+` FROM agent_declared_policy 
	                   WHERE workspace_id = ? AND (state = 'active' OR ended_at > ?)`, ws, time.Now().Add(-agentAlertMaxEventAge-time.Hour)).Scan(&rows).Error; err != nil {
		return nil, err
	}
	out := make(map[uuid.UUID][]detect.DeclaredPolicy, len(rows))
	for i := range rows {
		allow, err := rows[i].patterns()
		if err != nil {
			return nil, fmt.Errorf("declared policy %s: %w", rows[i].ID, err)
		}
		p := detect.DeclaredPolicy{Allow: allow, Since: rows[i].CreatedAt}
		if rows[i].EndedAt != nil {
			p.Until = *rows[i].EndedAt
		}
		out[rows[i].IdentityID] = append(out[rows[i].IdentityID], p)
	}
	return out, nil
}
