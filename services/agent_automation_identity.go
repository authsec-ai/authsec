package services

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

// Declared automation identities (L2, PR #114 review §1.3, migration 335).
//
// A workspace declares, as data, that a principal pattern is its IaC
// (Terraform, CDK, CloudFormation), secrets-sync (External Secrets) or CI
// (GitHub Actions OIDC) identity; the detections then treat its normal
// automation as such (internal/agentruntime/detect/automation.go):
//
//	iac           D3 lowered to low (d3_effect "low", the default), or quiet:
//	              no alert, the hit counted on the declaration ("quiet")
//	secrets_sync  R-SECRET-SWEEP at its normal cadence (only secrets the
//	              identity read before) is quiet; a new secret fires
//	ci_oidc       R-FAST-PIVOT for its GitHub Actions OIDC sessions ignores
//	              network changes (hosted runners); a new client still fires
//
// Declaring loosens detection, so it is tier 3: POST /automation-identities
// stores a pending_change (kind agent_automation.declare) and a second person
// holding governance:approve applies it through POST
// /pending-changes/:id/approve; the declaration row exists only once applied.
// DECISION L2-4: there is no break-glass for a declaration (it can quiet D3
// and R-SECRET-SWEEP, which record harmful outcomes that succeeded), like a
// harmful detection's suppression. Ending a declaration tightens: tier 1,
// at once. Quiet hits are counted on the declaration (hit_count,
// last_hit_at), so what it silenced stays visible.
//
// DECISION L2-3: recognition of automation from a record (a Terraform user
// agent, a CloudFormation service call) is context on the alert only; it
// never lowers a severity by itself, because a user agent is caller-chosen.
// Only a declaration, bound to a principal pattern naming a literal account
// and approved by a second person, does.

// Declaration states, pending change kind, events, error codes.
const (
	AgentAutomationActive = "active"
	AgentAutomationEnded  = "ended"

	PendingChangeKindAgentAutomation = "agent_automation.declare"

	GovEventAgentAutomationRequested = "agent_automation.requested"
	GovEventAgentAutomationDeclared  = "agent_automation.declared"
	GovEventAgentAutomationEnded     = "agent_automation.ended"

	GovCodeAutomationExists = "automation_exists"
)

var agentAutomationPatternRe = regexp.MustCompile(`^arn:aws[a-z-]*:iam::[0-9]{12}:[\x21-\x7e]{1,480}$`)

func init() {
	registerPendingChangeKind(PendingChangeKindAgentAutomation, applyAgentAutomationDeclare)
}

// AgentAutomationIdentity is one agent_automation_identity row.
type AgentAutomationIdentity struct {
	ID               uuid.UUID  `json:"id" gorm:"column:id"`
	Kind             string     `json:"kind" gorm:"column:kind"`
	PrincipalPattern string     `json:"principal_pattern" gorm:"column:principal_pattern"`
	UserAgentProduct string     `json:"user_agent_product" gorm:"column:user_agent_product"`
	OIDCProvider     string     `json:"oidc_provider" gorm:"column:oidc_provider"`
	D3Effect         string     `json:"d3_effect" gorm:"column:d3_effect"`
	Reason           string     `json:"reason" gorm:"column:reason"`
	State            string     `json:"state" gorm:"column:state"`
	PendingChangeID  *uuid.UUID `json:"pending_change_id" gorm:"column:pending_change_id"`
	RequestedBy      uuid.UUID  `json:"requested_by" gorm:"column:requested_by"`
	ApprovedBy       uuid.UUID  `json:"approved_by" gorm:"column:approved_by"`
	CreatedAt        time.Time  `json:"created_at" gorm:"column:created_at"`
	EndedBy          *uuid.UUID `json:"ended_by" gorm:"column:ended_by"`
	EndedAt          *time.Time `json:"ended_at" gorm:"column:ended_at"`
	EndReason        string     `json:"end_reason" gorm:"column:end_reason"`
	HitCount         int64      `json:"hit_count" gorm:"column:hit_count"`
	LastHitAt        *time.Time `json:"last_hit_at" gorm:"column:last_hit_at"`
}

const agentAutomationColumns = `id, kind, principal_pattern, user_agent_product, oidc_provider, d3_effect, reason, state,
	pending_change_id, requested_by, approved_by, created_at, ended_by, ended_at, end_reason, hit_count, last_hit_at`

// AgentAutomationRequest is POST /automation-identities.
type AgentAutomationRequest struct {
	Kind             string `json:"kind"`
	PrincipalPattern string `json:"principal_pattern"`
	UserAgentProduct string `json:"user_agent_product"`
	OIDCProvider     string `json:"oidc_provider"`
	D3Effect         string `json:"d3_effect"`
	Reason           string `json:"reason"`
}

// target is the pending_change target of the request's scope (one waiting
// request per scope).
func (r AgentAutomationRequest) target() string {
	return "automation:" + r.Kind + ":" + r.PrincipalPattern + "|" + r.UserAgentProduct + "|" + r.OIDCProvider
}

func (r *AgentAutomationRequest) validate() error {
	r.Kind = strings.TrimSpace(r.Kind)
	r.PrincipalPattern = strings.TrimSpace(r.PrincipalPattern)
	r.UserAgentProduct = strings.ToLower(strings.TrimSpace(r.UserAgentProduct))
	r.OIDCProvider = strings.TrimSpace(r.OIDCProvider)
	r.D3Effect = strings.TrimSpace(r.D3Effect)
	r.Reason = strings.TrimSpace(r.Reason)
	if !detect.ValidDeclKind(r.Kind) {
		return GovBadParam("kind", "kind must be iac, secrets_sync or ci_oidc.")
	}
	if !agentAutomationPatternRe.MatchString(r.PrincipalPattern) {
		return GovBadParam("principal_pattern",
			`principal_pattern must be a role or user ARN naming a literal account (arn:aws:iam::<account>:role/...), "*" matching any run of characters.`)
	}
	if r.UserAgentProduct != "" && !agentUAProductRe.MatchString(r.UserAgentProduct) {
		return GovBadParam("user_agent_product", `user_agent_product must be one user-agent product name ("terraform", "external-secrets").`)
	}
	if r.OIDCProvider != "" && !agentOIDCProviderRe.MatchString(r.OIDCProvider) {
		return GovBadParam("oidc_provider", "oidc_provider must be an OIDC provider host or ARN.")
	}
	switch r.Kind {
	case detect.DeclIaC:
		if r.D3Effect == "" {
			r.D3Effect = detect.EffectLow
		}
		if r.D3Effect != detect.EffectLow && r.D3Effect != detect.EffectQuiet {
			return GovBadParam("d3_effect", "d3_effect must be low or quiet.")
		}
	default:
		if r.D3Effect != "" {
			return GovBadParam("d3_effect", "d3_effect applies to an iac declaration only.")
		}
	}
	if r.Reason == "" {
		return GovBadParam("reason", "reason is required.")
	}
	if len(r.Reason) > 2000 {
		return GovBadParam("reason", "reason must be at most 2000 characters.")
	}
	return nil
}

// AgentAutomationRequestResult is POST /automation-identities' answer: the
// pending change a second person approves.
type AgentAutomationRequestResult struct {
	PendingChange PendingChangeView `json:"pending_change"`
	Pending       bool              `json:"pending"`
}

func activeAgentAutomationOfScope(tx *gorm.DB, ws uuid.UUID, r AgentAutomationRequest) ([]uuid.UUID, error) {
	var ids []uuid.UUID
	err := tx.Raw(`SELECT id FROM agent_automation_identity WHERE workspace_id = ? AND state = 'active' AND kind = ?
	                 AND principal_pattern = ? AND user_agent_product = ? AND oidc_provider = ?`,
		ws, r.Kind, r.PrincipalPattern, r.UserAgentProduct, r.OIDCProvider).Scan(&ids).Error
	return ids, err
}

// RequestAgentAutomation is POST /automation-identities (tier 3): it stores
// the declaration as a pending change for a second person.
func RequestAgentAutomation(ctx context.Context, db *gorm.DB, ws, actor uuid.UUID, req AgentAutomationRequest) (*AgentAutomationRequestResult, error) {
	if err := RequireAgentAlerts(db); err != nil {
		return nil, err
	}
	if err := CheckTier3Requester(ctx); err != nil {
		return nil, err
	}
	if err := req.validate(); err != nil {
		return nil, err
	}
	var out *AgentAutomationRequestResult
	err := tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
		active, err := activeAgentAutomationOfScope(tx, ws, req)
		if err != nil {
			return err
		}
		if len(active) > 0 {
			return govConflict(GovCodeAutomationExists, "A declaration of this scope is in force.", map[string]any{"automation_id": active[0]})
		}
		pc, err := insertPendingChangeTx(tx, ws, PendingChangeKindAgentAutomation, req.target(), req, req.Reason, actor, time.Now().UTC())
		if err != nil {
			return err
		}
		if err := appendGovEvent(tx, ws, GovEventAgentAutomationRequested, models.GovActorUser, actor.String(), govEventRefs{},
			map[string]any{"pending_change_id": pc.ID, "kind": req.Kind, "principal_pattern": req.PrincipalPattern,
				"user_agent_product": req.UserAgentProduct, "oidc_provider": req.OIDCProvider, "d3_effect": req.D3Effect}); err != nil {
			return err
		}
		out = &AgentAutomationRequestResult{PendingChange: pc.view(), Pending: true}
		return nil
	})
	return out, err
}

// applyAgentAutomationDeclare brings an approved declaration into force.
func applyAgentAutomationDeclare(tx *gorm.DB, ws uuid.UUID, pc *pendingChangeRow) (func(), error) {
	var req AgentAutomationRequest
	if err := json.Unmarshal([]byte(pc.Payload), &req); err != nil {
		return nil, fmt.Errorf("pending change %s: payload: %w", pc.ID, err)
	}
	if err := req.validate(); err != nil {
		return nil, err
	}
	if pc.ApprovedBy == nil || *pc.ApprovedBy == pc.RequestedBy {
		return nil, govErr(http.StatusForbidden, GovCodeSelfApproval, "You asked for this declaration; another approver must decide.", nil)
	}
	active, err := activeAgentAutomationOfScope(tx, ws, req)
	if err != nil {
		return nil, err
	}
	if len(active) > 0 {
		return nil, govConflict("change_stale", "A declaration of this scope is already in force; reject this request.",
			map[string]any{"automation_id": active[0]})
	}
	var ids []uuid.UUID
	if err := tx.Raw(`INSERT INTO agent_automation_identity (workspace_id, kind, principal_pattern, user_agent_product, oidc_provider,
	                         d3_effect, reason, state, pending_change_id, requested_by, approved_by, created_at)
	                  VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?) RETURNING id`,
		ws, req.Kind, req.PrincipalPattern, req.UserAgentProduct, req.OIDCProvider, req.D3Effect, req.Reason, pc.ID,
		pc.RequestedBy, *pc.ApprovedBy, *pc.ApprovedAt).Scan(&ids).Error; err != nil {
		return nil, err
	}
	return nil, appendGovEvent(tx, ws, GovEventAgentAutomationDeclared, models.GovActorUser, pc.ApprovedBy.String(), govEventRefs{},
		map[string]any{"automation_id": ids[0], "pending_change_id": pc.ID, "kind": req.Kind, "principal_pattern": req.PrincipalPattern,
			"user_agent_product": req.UserAgentProduct, "oidc_provider": req.OIDCProvider, "d3_effect": req.D3Effect,
			"requested_by": pc.RequestedBy})
}

// ListAgentAutomations is GET /automation-identities: newest first,
// optionally one state.
func ListAgentAutomations(ctx context.Context, db *gorm.DB, ws uuid.UUID, state string) ([]AgentAutomationIdentity, error) {
	if err := RequireAgentAlerts(db); err != nil {
		return nil, err
	}
	switch state {
	case "", AgentAutomationActive, AgentAutomationEnded:
	default:
		return nil, GovBadParam("state", "state must be active or ended.")
	}
	q := `SELECT ` + agentAutomationColumns + ` FROM agent_automation_identity WHERE workspace_id = ?`
	args := []any{ws}
	if state != "" {
		q += ` AND state = ?`
		args = append(args, state)
	}
	var rows []AgentAutomationIdentity
	if err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		return tx.Raw(q+` ORDER BY created_at DESC, id DESC LIMIT 500`, args...).Scan(&rows).Error
	}); err != nil {
		return nil, err
	}
	if rows == nil {
		rows = []AgentAutomationIdentity{}
	}
	return rows, nil
}

// EndAgentAutomation is POST /automation-identities/:id/end (tier 1: it
// tightens): the declaration stops applying at once.
func EndAgentAutomation(ctx context.Context, db *gorm.DB, ws, id, actor uuid.UUID, reason string) (*AgentAutomationIdentity, error) {
	if err := RequireAgentAlerts(db); err != nil {
		return nil, err
	}
	reason = strings.TrimSpace(reason)
	if reason == "" || len(reason) > 1000 {
		return nil, GovBadParam("reason", "reason is required (at most 1000 characters).")
	}
	var out *AgentAutomationIdentity
	err := tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
		var rows []AgentAutomationIdentity
		if err := tx.Raw(`SELECT `+agentAutomationColumns+` FROM agent_automation_identity WHERE workspace_id = ? AND id = ? FOR UPDATE`,
			ws, id).Scan(&rows).Error; err != nil {
			return err
		}
		if len(rows) == 0 {
			return GovNotFound()
		}
		if rows[0].State != AgentAutomationActive {
			return govConflict("invalid_state", "Only a declaration in force can be ended.", map[string]any{"state": rows[0].State})
		}
		now := time.Now().UTC()
		if err := tx.Raw(`UPDATE agent_automation_identity SET state = 'ended', ended_by = ?, ended_at = ?, end_reason = ?
		                   WHERE workspace_id = ? AND id = ? RETURNING `+agentAutomationColumns, actor, now, reason, ws, id).Scan(&rows).Error; err != nil {
			return err
		}
		out = &rows[0]
		return appendGovEvent(tx, ws, GovEventAgentAutomationEnded, models.GovActorUser, actor.String(), govEventRefs{},
			map[string]any{"automation_id": id, "kind": out.Kind, "principal_pattern": out.PrincipalPattern, "reason": reason})
	})
	return out, err
}

// loadAgentAutomations reads ws's declarations in force, as detect reads
// them (tx is under RLS for ws).
func loadAgentAutomations(tx *gorm.DB, ws uuid.UUID) ([]detect.Automation, error) {
	var rows []AgentAutomationIdentity
	if err := tx.Raw(`SELECT `+agentAutomationColumns+` FROM agent_automation_identity WHERE workspace_id = ? AND state = 'active'
	                   ORDER BY created_at, id`, ws).Scan(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]detect.Automation, 0, len(rows))
	for _, r := range rows {
		out = append(out, detect.Automation{ID: r.ID.String(), Kind: r.Kind, D3Effect: r.D3Effect,
			Scope: detect.Scope{PrincipalPattern: r.PrincipalPattern, UserAgentProduct: r.UserAgentProduct, OIDCProvider: r.OIDCProvider}})
	}
	return out, nil
}

// countAgentAutomationHits adds n quiet hits (the latest at last) to a
// declaration's counters.
func countAgentAutomationHits(tx *gorm.DB, ws, id uuid.UUID, n int, last time.Time) error {
	return tx.Exec(`UPDATE agent_automation_identity SET hit_count = hit_count + ?, last_hit_at = GREATEST(last_hit_at, ?)
	                WHERE workspace_id = ? AND id = ?`, n, last, ws, id).Error
}
