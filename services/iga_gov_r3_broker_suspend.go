package services

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

// Dedicated broker role suspension and legacy conversion (decisions Q2 and
// Q3 of 2026-12-21 round 2; migration 515; AS-342, AS-343).
//
// Q2. A CONFIRMED trust drift on a DEDICATED binding suspends NEW brokered
// sessions until the trust is read exclusive again. Confirmed means the
// role's trust policy was read and classified, and the verdict is not
// exclusive for a reason in the document (brokerTrustLoss): an unreadable
// GetRole, or AuthSec's own principal or ExternalId not being configured, is
// never evidence of a change (the binding stays as it was). BrokerSession
// refuses a suspended binding before the decision is spent
// (409 broker_role_trust_suspended, broker_session.refused). Sessions issued
// before the suspension are listed in the suspension's detail and on GET
// /runtime/broker-roles/:id/sessions; they are never revoked (they end at
// their expiry, at most an hour; a stop is the containment's job). Shared
// and legacy bindings are never suspended: their behaviour does not depend
// on the check (CHECK iga_gov_rtbr_suspend_chk).
//
// Q3. A legacy (or shared) binding becomes dedicated through the existing
// POST /runtime/broker-roles with dedicated: true, an explicit
// confirm_dedicated_conversion: true from an interactive administrator
// (governance:enforce; never an automation identity) and a trust verified
// exclusive at that moment. The old row is disabled and kept
// (superseded_by names the dedicated row); its sessions stay on it, so they
// never read as dedicated. The events broker_role.disabled,
// broker_role.bound (supersedes) and broker_role.converted record it; the
// controller writes the audit row.

// Suspension and conversion events and codes.
const (
	GovEventBrokerRoleSuspended   = "broker_role.suspended"
	GovEventBrokerRoleRestored    = "broker_role.restored"
	GovEventBrokerRoleConverted   = "broker_role.converted"
	GovEventBrokerSessionRefused  = "broker_session.refused"
	GovCodeBrokerRoleSuspended    = "broker_role_trust_suspended"
	GovCodeConversionUnconfirmed  = "dedicated_conversion_unconfirmed"
	GovCodeInteractiveAdminNeeded = "interactive_admin_required"

	// BrokerSuspendTrustDrift is the one suspension reason.
	BrokerSuspendTrustDrift = "trust_drift"
)

// brokerSuspendListed caps the live sessions named in a suspension.
const brokerSuspendListed = 20

// brokerSuspendGate: migration 515's columns and constraint.
var brokerSuspendGate = &agentSchemaGate{head: "515", relations: []string{"iga_gov_runtime_broker_role"},
	columns: [][2]string{{"iga_gov_runtime_broker_role", "suspended_at"}, {"iga_gov_runtime_broker_role", "suspended_reason"},
		{"iga_gov_runtime_broker_role", "suspended_detail"}, {"iga_gov_runtime_broker_role", "restored_at"},
		{"iga_gov_runtime_broker_role", "superseded_by"}},
	checks: [][3]string{{"iga_gov_runtime_broker_role", "iga_gov_rtbr_suspend_chk", "trust_drift"}}}

// brokerTrustLocalReasons are verdict reasons about AuthSec's own
// configuration, not the customer's document: never a confirmed drift.
var brokerTrustLocalReasons = map[string]bool{
	"authsec_principal_not_configured": true, "external_id_not_known": true,
	"trust_reader_not_configured": true, "role_arn_unreadable": true, "connector_unavailable": true, "trust_read_failed": true,
}

// brokerTrustLoss reports whether a verdict READ from the role confirms the
// trust is no longer exclusive. A document that is now unreadable or holds
// a statement the classifier cannot read counts: it can no longer be
// verified exclusive (fail closed).
func brokerTrustLoss(v awsdiscovery.BrokerTrustVerdict) bool {
	if v.State == awsdiscovery.BrokerTrustExclusive {
		return false
	}
	for _, r := range v.Reasons {
		if brokerTrustLocalReasons[r] {
			return false
		}
	}
	return true
}

// brokerLiveSession is one session still live when a binding is suspended.
type brokerLiveSession struct {
	ID        uuid.UUID  `json:"id"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// brokerLiveSessions are the binding's sessions that may still be in use at
// now: issued and not expired, or requested (may have been issued) within
// the longest session life. At most brokerSuspendListed are named.
func brokerLiveSessions(tx *gorm.DB, ws, roleID uuid.UUID, now time.Time) ([]brokerLiveSession, int64, error) {
	q := func() *gorm.DB {
		return tx.Model(&models.IGAGovRuntimeBrokerSession{}).Where("workspace_id = ? AND broker_role_id = ?", ws, roleID).
			Where("(state = 'issued' AND expires_at > ?) OR (state = 'requested' AND created_at > ?)", now, now.Add(-time.Hour))
	}
	var n int64
	if err := q().Count(&n).Error; err != nil {
		return nil, 0, err
	}
	var rows []models.IGAGovRuntimeBrokerSession
	if err := q().Order("created_at DESC").Limit(brokerSuspendListed).Find(&rows).Error; err != nil {
		return nil, 0, err
	}
	out := make([]brokerLiveSession, 0, len(rows))
	for _, r := range rows {
		out = append(out, brokerLiveSession{ID: r.ID, ExpiresAt: r.ExpiresAt})
	}
	return out, n, nil
}

// applyBrokerSuspension is decision Q2 for one successful read of a
// binding's trust, under recordBrokerTrust's transaction (row is the row as
// it was before this check). Only an active dedicated binding changes.
func applyBrokerSuspension(tx *gorm.DB, ws uuid.UUID, row models.IGAGovRuntimeBrokerRole, v awsdiscovery.BrokerTrustVerdict, docChanged bool, now time.Time) error {
	if row.BindingKind != BrokerBindingDedicated || row.State != "active" {
		return nil
	}
	where := tx.Model(&models.IGAGovRuntimeBrokerRole{}).Where("workspace_id = ? AND id = ?", ws, row.ID)
	switch {
	case row.SuspendedAt == nil && brokerTrustLoss(v):
		live, n, err := brokerLiveSessions(tx, ws, row.ID, now)
		if err != nil {
			return err
		}
		detail := map[string]any{"trust_state": v.State, "previous_trust_state": row.TrustState, "reasons": v.Reasons,
			"document_changed": docChanged, "classifier": v.Classifier,
			"existing_sessions": map[string]any{"live": n, "listed": live, "revoked": false}}
		raw, _ := json.Marshal(detail)
		if err := where.Updates(map[string]any{"suspended_at": now, "suspended_reason": BrokerSuspendTrustDrift,
			"suspended_detail": json.RawMessage(raw), "updated_at": now}).Error; err != nil {
			return err
		}
		ids := make([]uuid.UUID, 0, len(live))
		for _, s := range live {
			ids = append(ids, s.ID)
		}
		log.Printf("[runtime] workspace %s: dedicated broker role %s suspended: trust %s (%d live sessions kept)", ws, row.ID, v.State, n)
		return appendGovEvent(tx, ws, GovEventBrokerRoleSuspended, models.GovActorSystem, runtimeSystemActor, govEventRefs{},
			map[string]any{"broker_role_id": row.ID, "role_arn": row.RoleARN, "binding_kind": row.BindingKind,
				"reason": BrokerSuspendTrustDrift, "trust_state": v.State, "previous_trust_state": row.TrustState,
				"reasons": v.Reasons, "document_changed": docChanged, "new_sessions": "refused",
				"existing_sessions": "not_revoked", "live_session_count": n, "live_session_ids": ids})
	case row.SuspendedAt != nil && v.State == awsdiscovery.BrokerTrustExclusive:
		if err := where.Updates(map[string]any{"suspended_at": nil, "suspended_reason": nil,
			"suspended_detail": json.RawMessage(`{}`), "restored_at": now, "updated_at": now}).Error; err != nil {
			return err
		}
		log.Printf("[runtime] workspace %s: dedicated broker role %s restored: trust verified exclusive", ws, row.ID)
		return appendGovEvent(tx, ws, GovEventBrokerRoleRestored, models.GovActorSystem, runtimeSystemActor, govEventRefs{},
			map[string]any{"broker_role_id": row.ID, "role_arn": row.RoleARN, "binding_kind": row.BindingKind,
				"suspended_at": row.SuspendedAt, "suspended_reason": row.SuspendedReason, "trust_state": v.State,
				"document_changed": docChanged, "verified_by": "discovery_role"})
	}
	return nil
}

// brokerSuspendedError is BrokerSession's refusal of a suspended binding.
func brokerSuspendedError(role models.IGAGovRuntimeBrokerRole) error {
	return govConflict(GovCodeBrokerRoleSuspended,
		"The dedicated broker role's trust policy is no longer verified exclusive to AuthSec; new sessions are suspended until it is restored and verified again. The decision was not spent.",
		map[string]any{"broker_role_id": role.ID, "suspended_at": role.SuspendedAt, "reason": role.SuspendedReason,
			"trust_state": role.TrustState})
}

// recordBrokerSessionRefused records a refusal of a suspended binding in
// its own transaction (the refused one rolled back). A failure is logged.
func (s *GovR3) recordBrokerSessionRefused(ctx context.Context, ws uuid.UUID, d *models.IGAGovRuntimeDecision, role models.IGAGovRuntimeBrokerRole) {
	if d == nil {
		return
	}
	err := tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		return s.event(tx, ws, GovEventBrokerSessionRefused, nil, d.PolicyID, d.VersionID, map[string]any{
			"decision_id": d.ID, "broker_role_id": role.ID, "role_arn": role.RoleARN, "binding_kind": role.BindingKind,
			"code": GovCodeBrokerRoleSuspended, "reason": role.SuspendedReason, "suspended_at": role.SuspendedAt,
			"decision_spent": false})
	})
	if err != nil {
		log.Printf("[runtime] workspace %s: broker session refusal of decision %s: recording: %v", ws, d.ID, err)
	}
}

// checkDedicatedConversion is Q3's precondition for turning the live
// binding of the role into a dedicated one (before the trust is read).
func checkDedicatedConversion(old *models.IGAGovRuntimeBrokerRole, connectorID uuid.UUID, req BrokerRoleRequest) error {
	detail := map[string]any{"broker_role_id": old.ID, "binding_kind": old.BindingKind, "trust_state": old.TrustState}
	if old.ConnectorID != connectorID {
		return govUnprocessable(GovCodeBrokerConnector, "Convert the binding on its own connector.", detail)
	}
	if !req.Interactive {
		return govErr(http.StatusForbidden, GovCodeInteractiveAdminNeeded,
			"Converting a binding to dedicated needs an administrator's interactive session, never an automation identity.", detail)
	}
	if !req.ConfirmDedicatedConversion {
		return govConflict(GovCodeConversionUnconfirmed,
			"The role is already bound ("+old.BindingKind+"). Send confirm_dedicated_conversion: true to replace that binding with a dedicated one: its trust must verify exclusive now; the old binding is disabled and kept with its sessions, and new sessions of a dedicated binding are suspended whenever its trust drifts.",
			detail)
	}
	return nil
}

// convertBrokerRole replaces the live legacy or shared binding oldID with
// the dedicated row (decision Q3), under the caller's workspace
// transaction. The old row is disabled and kept; superseded_by names row.
func (s *GovR3) convertBrokerRole(tx *gorm.DB, ws, actor, oldID uuid.UUID, row *models.IGAGovRuntimeBrokerRole, bound map[string]any) error {
	var old models.IGAGovRuntimeBrokerRole
	if err := tx.Where("workspace_id = ? AND id = ?", ws, oldID).Clauses(lockForUpdate()).Take(&old).Error; err != nil {
		return err
	}
	if old.State != "active" || old.BindingKind == BrokerBindingDedicated || old.RoleARN != row.RoleARN {
		return govConflict(GovCodeBrokerRoleExists, "The role's binding changed while converting; re-read it and retry.",
			map[string]any{"broker_role_id": old.ID, "state": old.State, "binding_kind": old.BindingKind})
	}
	now := s.now()
	oldWhere := func() *gorm.DB {
		return tx.Model(&models.IGAGovRuntimeBrokerRole{}).Where("workspace_id = ? AND id = ?", ws, old.ID)
	}
	// Disable first (one live row per role), insert, then link.
	if err := oldWhere().Updates(map[string]any{"state": "disabled", "disabled_by": actor, "disabled_at": now, "updated_at": now}).Error; err != nil {
		return err
	}
	if err := tx.Create(row).Error; err != nil {
		return err
	}
	if err := oldWhere().Update("superseded_by", row.ID).Error; err != nil {
		return err
	}
	if err := s.event(tx, ws, GovEventBrokerRoleDisabled, &actor, nil, nil, map[string]any{"broker_role_id": old.ID,
		"role_arn": old.RoleARN, "reason": "converted_to_dedicated", "superseded_by": row.ID}); err != nil {
		return err
	}
	bound["supersedes"] = old.ID
	if err := s.event(tx, ws, GovEventBrokerRoleBound, &actor, nil, nil, bound); err != nil {
		return err
	}
	row.Supersedes = &old.ID
	return s.event(tx, ws, GovEventBrokerRoleConverted, &actor, nil, nil, map[string]any{"from_broker_role_id": old.ID,
		"to_broker_role_id": row.ID, "role_arn": row.RoleARN, "from_binding_kind": old.BindingKind,
		"binding_kind": row.BindingKind, "trust_state": row.TrustState, "confirmed": true,
		"previous_sessions": "kept_on_previous_binding"})
}

// BrokerRoleSessionView is one session of a binding (never credentials).
type BrokerRoleSessionView struct {
	ID              uuid.UUID  `json:"id"`
	DecisionID      uuid.UUID  `json:"decision_id"`
	SessionName     string     `json:"session_name"`
	State           string     `json:"state"`
	CreatedAt       time.Time  `json:"created_at"`
	ExpiresAt       *time.Time `json:"expires_at,omitempty"`
	Live            bool       `json:"live"`
	BeforeSuspended bool       `json:"issued_before_suspension"`
}

// BrokerRoleSessionsView is GET /runtime/broker-roles/:id/sessions.
type BrokerRoleSessionsView struct {
	BrokerRole models.IGAGovRuntimeBrokerRole `json:"broker_role"`
	Sessions   []BrokerRoleSessionView        `json:"sessions"`
	// Existing sessions are accounted for here; a suspension never revokes them.
	Revoked bool `json:"revoked"`
}

// BrokerRoleSessions lists a binding's sessions, newest first (another
// workspace's binding is 404).
func (s *GovR3) BrokerRoleSessions(ctx context.Context, ws, id uuid.UUID, liveOnly bool) (*BrokerRoleSessionsView, error) {
	out := &BrokerRoleSessionsView{Sessions: []BrokerRoleSessionView{}}
	now := s.now()
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		if err := tx.Where("workspace_id = ? AND id = ?", ws, id).Take(&out.BrokerRole).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return GovNotFound()
			}
			return err
		}
		q := tx.Where("workspace_id = ? AND broker_role_id = ?", ws, id)
		if liveOnly {
			q = q.Where("(state = 'issued' AND expires_at > ?) OR (state = 'requested' AND created_at > ?)", now, now.Add(-time.Hour))
		}
		var rows []models.IGAGovRuntimeBrokerSession
		if err := q.Order("created_at DESC").Limit(MaxGovPage).Find(&rows).Error; err != nil {
			return err
		}
		for _, r := range rows {
			live := (r.State == "issued" && r.ExpiresAt != nil && r.ExpiresAt.After(now)) ||
				(r.State == "requested" && r.CreatedAt.After(now.Add(-time.Hour)))
			before := out.BrokerRole.SuspendedAt != nil && !r.CreatedAt.After(*out.BrokerRole.SuspendedAt)
			out.Sessions = append(out.Sessions, BrokerRoleSessionView{ID: r.ID, DecisionID: r.DecisionID, SessionName: r.SessionName,
				State: r.State, CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, Live: live, BeforeSuspended: before})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// VerifyBrokerRoleTrust re-reads an active binding's trust now
// (governance:enforce) instead of waiting for the hourly worker: for a
// suspended dedicated binding an exclusive read restores new sessions.
func (s *GovR3) VerifyBrokerRoleTrust(ctx context.Context, ws, id uuid.UUID) (*models.IGAGovRuntimeBrokerRole, error) {
	var row models.IGAGovRuntimeBrokerRole
	load := func() error {
		row = models.IGAGovRuntimeBrokerRole{} // a reused struct keeps fields a NULL does not reset
		return tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
			if err := tx.Where("workspace_id = ? AND id = ?", ws, id).Take(&row).Error; err != nil {
				if errors.Is(err, gorm.ErrRecordNotFound) {
					return GovNotFound()
				}
				return err
			}
			return nil
		})
	}
	if err := load(); err != nil {
		return nil, err
	}
	if row.State != "active" {
		return nil, govConflict(GovCodeNotPending, "The broker role is disabled; only an active binding is checked.", nil)
	}
	// TENANT-EXEMPT: CheckBrokerRoleTrust opens its own transactions for ws (InWorkspaceRead, InWorkspace).
	if _, _, err := CheckBrokerRoleTrust(ctx, s.db, ws, id); err != nil {
		return nil, err
	}
	if err := load(); err != nil {
		return nil, err
	}
	return &row, nil
}
