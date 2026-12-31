package services

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

// AI label assessment and the analyst's override (migration 390).
//
// The label is computed on every read from the evidence
// (agent_runtime_inference.go). This file adds what a mature classifier
// needs around it:
//   - a time window: only model calls in the last AgentRuntimeWindowDays days
//     (and live calls not yet in the scan) make an AI workload; one call long
//     ago no longer labels an identity for good;
//   - human signals: calls signed with a console sign-in's credentials, and
//     a person's identity (an IAM user, an Identity Center or SAML role) used
//     only from outside AWS, are a person trying a model, not a workload;
//   - a confidence and the reasons, so the console can say why;
//   - an analyst's override (agent_label_override), which wins over the
//     evidence until removed or expired. A classified agent still wins over
//     it (a person's statement about the workload).

// Label reasons (AILabelAssessment.Reasons). Stable machine codes; the
// console words them.
const (
	AIReasonAnalystOverride     = "analyst_override"
	AIReasonModelCallsInWindow  = "model_calls_in_window"
	AIReasonLiveModelCalls      = "live_model_calls"
	AIReasonNetworkTraffic      = "network_traffic_at_lookup"
	AIReasonCallsFromInsideAWS  = "calls_from_inside_aws"
	AIReasonNoCallsInWindow     = "no_model_calls_in_window"
	AIReasonConsoleCallsOnly    = "console_session_calls_only"
	AIReasonHumanOutsideAWSOnly = "human_identity_outside_aws_only"
	AIReasonConfigHintsOnly     = "config_hints_only"
	AIReasonClassifiedAgent     = "classified_agent"
	AIReasonFewCalls            = "few_model_calls"
)

// Confidence levels (AILabelAssessment.Confidence).
const (
	AIConfidenceHigh   = "high"
	AIConfidenceMedium = "medium"
	AIConfidenceLow    = "low"
)

// Audit events of the override.
const (
	GovEventAILabelOverrideSet       = "agent_label_override.set"
	GovEventAILabelOverrideClear     = "agent_label_override.cleared"
	GovEventAILabelOverrideRequested = "agent_label_override.requested"
)

const (
	// aiFewCallsThreshold: fewer calls in the window than this is "few"
	// (medium confidence at most).
	aiFewCallsThreshold     = 3
	maxLabelOverrideReason  = 2000
	maxLabelOverrideDays    = 366
	agentLabelOverrideTable = "agent_label_override"
)

// AILabelOverride is one agent_label_override row as the API shows it.
type AILabelOverride struct {
	ID               uuid.UUID  `json:"id" gorm:"column:id"`
	ConnectorID      uuid.UUID  `json:"connector_id" gorm:"column:connector_id"`
	IdentityARN      string     `json:"identity_arn" gorm:"column:identity_arn"`
	IdentityUniqueID string     `json:"identity_unique_id" gorm:"column:identity_unique_id"`
	Label            string     `json:"label" gorm:"column:label"`
	Reason           string     `json:"reason" gorm:"column:reason"`
	DecidedBy        uuid.UUID  `json:"decided_by" gorm:"column:decided_by"`
	DecidedAt        time.Time  `json:"decided_at" gorm:"column:decided_at"`
	ExpiresAt        *time.Time `json:"expires_at" gorm:"column:expires_at"`
	// ApprovedBy is the second person who applied a loosening change (nil
	// when it applied at once).
	ApprovedBy *uuid.UUID `json:"approved_by" gorm:"column:approved_by"`
}

// AIHumanSignals are what the assessment read inside the window.
type AIHumanSignals struct {
	// WindowCalls: model calls (succeeded or refused) in the window, scan and
	// live together.
	WindowCalls int `json:"window_calls"`
	// Interactive: of those, signed with a console sign-in's credentials.
	Interactive int `json:"interactive"`
	// OffAWS: of those, made from an address outside AWS.
	OffAWS int `json:"off_aws"`
	// HumanIdentity: an IAM user, or a role a person signs in to.
	HumanIdentity bool `json:"human_identity"`
}

// AILabelAssessment is why an identity carries its label.
type AILabelAssessment struct {
	// IdentityID is the cloud_identity whose evidence was judged: the :id of
	// the label-override routes.
	IdentityID uuid.UUID        `json:"identity_id"`
	Confidence string           `json:"confidence"`
	Reasons    []string         `json:"reasons"`
	WindowDays int              `json:"window_days"`
	LastCallAt *time.Time       `json:"last_call_at"`
	Signals    AIHumanSignals   `json:"signals"`
	Override   *AILabelOverride `json:"override"`
}

// signals is the window's human signals.
func (ai *AIWorkload) signals() AIHumanSignals {
	w := ai.win
	return AIHumanSignals{
		WindowCalls:   w.Calls + w.Denied + w.LiveCalls + w.LiveDenied,
		Interactive:   w.Interactive + w.LiveInteractive,
		OffAWS:        w.OffAWS + w.LiveOffAWS,
		HumanIdentity: ai.humanRole,
	}
}

// humanOnly: every model call in the window looks like a person's -- signed
// with a console sign-in's credentials, or (for a person's identity with no
// workload running as it) made from outside AWS. Evidence written before the
// signals were counted has none, and is never human-only.
func (ai *AIWorkload) humanOnly() bool {
	s := ai.signals()
	if s.WindowCalls == 0 {
		return false
	}
	if s.Interactive >= s.WindowCalls {
		return true
	}
	return s.HumanIdentity && len(ai.wls) == 0 && len(ai.K8sServiceAccounts) == 0 && s.OffAWS >= s.WindowCalls
}

// assess explains the label already set on ai.
func (ai *AIWorkload) assess() AILabelAssessment {
	s := ai.signals()
	a := AILabelAssessment{IdentityID: ai.Identity.ID, WindowDays: AgentRuntimeWindowDays, Signals: s, Override: ai.override,
		Reasons: []string{}}
	a.LastCallAt = ai.LastCallAt
	if l := ai.Live.LastCallAt; l != nil && (a.LastCallAt == nil || l.After(*a.LastCallAt)) {
		a.LastCallAt = l
	}
	add := func(r string) { a.Reasons = append(a.Reasons, r) }
	if ai.Label == agentruntime.LabelAgent {
		add(AIReasonClassifiedAgent)
		a.Confidence = AIConfidenceHigh
		return a
	}
	if ai.override != nil {
		add(AIReasonAnalystOverride)
		a.Confidence = AIConfidenceHigh
		return a
	}
	if ai.win.Calls+ai.win.Denied > 0 {
		add(AIReasonModelCallsInWindow)
	}
	if ai.win.LiveCalls+ai.win.LiveDenied > 0 {
		add(AIReasonLiveModelCalls)
	}
	network := ai.networkEvidenced()
	if network {
		add(AIReasonNetworkTraffic)
	}
	inside := s.WindowCalls - max(s.Interactive, s.OffAWS)
	switch {
	case s.WindowCalls == 0 && !network && isAIWorkload(ai.usageR.usage):
		add(AIReasonNoCallsInWindow)
	case s.WindowCalls == 0 && !network:
		add(AIReasonConfigHintsOnly)
	case ai.humanOnly() && s.Interactive >= s.WindowCalls:
		add(AIReasonConsoleCallsOnly)
	case ai.humanOnly():
		add(AIReasonHumanOutsideAWSOnly)
	case inside > 0:
		add(AIReasonCallsFromInsideAWS)
	}
	switch {
	case !ai.evidenced():
		a.Confidence = AIConfidenceLow
	case inside > 0 && s.WindowCalls >= aiFewCallsThreshold:
		a.Confidence = AIConfidenceHigh
	default:
		if s.WindowCalls > 0 && s.WindowCalls < aiFewCallsThreshold {
			add(AIReasonFewCalls)
		}
		a.Confidence = AIConfidenceMedium
	}
	return a
}

// loadLabelOverrides reads the overrides in force for the state's
// identities: same connector, same ARN, same incarnation (an override
// recorded without one covers any). Nothing when migration 390 is absent.
func (st *agentRuntimeState) loadLabelOverrides(tx *gorm.DB, ws uuid.UUID) error {
	st.overrides = map[uuid.UUID]*AILabelOverride{}
	if len(st.identities) == 0 {
		return nil
	}
	ok, err := relExists(tx, agentLabelOverrideTable)
	if err != nil || !ok {
		return err
	}
	connIDs := make([]uuid.UUID, 0, len(st.identities))
	seen := map[uuid.UUID]bool{}
	for _, i := range st.identities {
		if !seen[i.ConnectorID] {
			seen[i.ConnectorID] = true
			connIDs = append(connIDs, i.ConnectorID)
		}
	}
	var rows []*AILabelOverride
	if err := tx.Raw(`SELECT id, connector_id, identity_arn, identity_unique_id, label, reason, decided_by, decided_at, expires_at,
	                         approved_by
	                    FROM agent_label_override
	                   WHERE workspace_id = ? AND connector_id IN ? AND (expires_at IS NULL OR expires_at > now())`,
		ws, connIDs).Scan(&rows).Error; err != nil {
		return fmt.Errorf("read label overrides: %w", err)
	}
	if len(rows) == 0 {
		return nil
	}
	type key struct {
		conn uuid.UUID
		arn  string
	}
	byKey := map[key][]*AILabelOverride{}
	for _, r := range rows {
		k := key{r.ConnectorID, r.IdentityARN}
		byKey[k] = append(byKey[k], r)
	}
	for id, ident := range st.identities {
		uid := ident.uniqueID()
		for _, r := range byKey[key{ident.ConnectorID, ident.NativeID}] {
			if r.IdentityUniqueID == "" || r.IdentityUniqueID == uid {
				st.overrides[id] = r
				if r.IdentityUniqueID != "" {
					break // the incarnation's own row wins
				}
			}
		}
	}
	return nil
}

/* ------------------------------- the API writes ------------------------------ */

// DECISION (2026-12-14, label override tiers; services/governance_tiers.go
// agent_runtime.label_override.*, gt13): an AI label decides whether the
// AI-only detections run for the identity (D6, D8, R-UNUSUAL-ACTION, and R-MODEL-THEN-ACT when
// no workload runs as it). So:
//   - "not an AI workload" loosens detection: tier 3, stored as a
//     pending_change (kind agent_label_override) that another member holding
//     governance:approve applies. No break-glass: it can hide
//     R-MODEL-THEN-ACT, a harmful-on-success rule, as an automation
//     declaration can hide D3 (DECISION L2-4).
//   - removing an "AI workload" override, or shortening its expiry, loosens
//     too: the same.
//   - "AI workload", and removing a "not an AI workload" override, tighten:
//     tier 1, applied at once.

// PendingChangeKindAILabel is an AI-label change waiting for a second person.
const PendingChangeKindAILabel = "agent_label_override"

// Label override operations (the pending change's payload op).
const (
	labelOverrideOpSet   = "set"
	labelOverrideOpClear = "clear"
)

func init() { registerPendingChangeKind(PendingChangeKindAILabel, applyAILabelChange) }

// SetLabelOverrideRequest is PUT .../ai-workloads/:identity_id/label-override.
type SetLabelOverrideRequest struct {
	IdentityID uuid.UUID
	Label      string
	Reason     string
	ExpiresAt  *time.Time
	Actor      uuid.UUID
}

// AILabelOverrideResult is the answer of both override writes: the identity's
// AI workload as it now reads, and whether the change applied or waits for a
// second person (PendingChange).
type AILabelOverrideResult struct {
	AIWorkload    *AIWorkload        `json:"ai_workload"`
	Applied       bool               `json:"applied"`
	Pending       bool               `json:"pending"`
	PendingChange *PendingChangeView `json:"pending_change"`
}

// PendingRef implements PendingAnswer.
func (r AILabelOverrideResult) PendingRef() (string, uuid.UUID, bool) {
	return pendingChangeRef(r.PendingChange)
}

// aiLabelChange is the pending change's payload: what was asked, about which
// incarnation, and the override in force when it was asked (PrevLabel, ""
// none): the approval refuses a request the override has moved on from.
type aiLabelChange struct {
	Op               string     `json:"op"`
	IdentityID       uuid.UUID  `json:"identity_id"`
	ConnectorID      uuid.UUID  `json:"connector_id"`
	IdentityARN      string     `json:"identity_arn"`
	IdentityUniqueID string     `json:"identity_unique_id"`
	Label            string     `json:"label,omitempty"`
	ExpiresAt        *time.Time `json:"expires_at,omitempty"`
	PrevLabel        string     `json:"prev_label"`
}

func (p aiLabelChange) target() string {
	return "ai_label:" + p.ConnectorID.String() + ":" + p.IdentityARN + "#" + p.IdentityUniqueID
}

func validOverrideReason(reason string) (string, error) {
	reason = strings.TrimSpace(reason)
	switch {
	case reason == "":
		return "", GovBadParam("reason", "reason is required: it is the audit record.")
	case strings.ContainsRune(reason, 0):
		return "", GovBadParam("reason", "reason must not contain a NUL (U+0000) character.")
	case utf8.RuneCountInString(reason) > maxLabelOverrideReason:
		return "", GovBadParam("reason", fmt.Sprintf("reason must be at most %d characters.", maxLabelOverrideReason))
	}
	return reason, nil
}

// overrideIdentity reads the AWS identity the override is for (404 when it
// is not the workspace's).
func overrideIdentity(tx *gorm.DB, ws, id uuid.UUID) (*arIdentity, error) {
	var rows []*arIdentity
	if err := tx.Raw(`SELECT ci.id, ci.connector_id, ci.kind, ci.native_id, ci.name, ci.attrs
	                    FROM cloud_identity ci
	                    JOIN cloud_connector cc ON cc.workspace_id = ci.workspace_id AND cc.id = ci.connector_id
	                   WHERE ci.workspace_id = ? AND ci.id = ? AND cc.provider = ?`,
		ws, id, models.CloudProviderAWS).Scan(&rows).Error; err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, GovNotFound()
	}
	return rows[0], nil
}

// currentOverride is the override in force for the identity's incarnation
// (its own row first, else one recorded without an incarnation), nil none.
func currentOverride(tx *gorm.DB, ws uuid.UUID, ident *arIdentity, lock bool) (*AILabelOverride, error) {
	q := `SELECT id, connector_id, identity_arn, identity_unique_id, label, reason, decided_by, decided_at, expires_at, approved_by
	        FROM agent_label_override
	       WHERE workspace_id = ? AND connector_id = ? AND identity_arn = ? AND identity_unique_id IN (?, '')
	         AND (expires_at IS NULL OR expires_at > now())
	       ORDER BY (identity_unique_id = '') LIMIT 1`
	if lock {
		q += ` FOR UPDATE`
	}
	var rows []*AILabelOverride
	if err := tx.Raw(q, ws, ident.ConnectorID, ident.NativeID, ident.uniqueID()).Scan(&rows).Error; err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	return rows[0], nil
}

func requireLabelOverrideSchema(tx *gorm.DB) error {
	ok, err := relExists(tx, agentLabelOverrideTable)
	if err != nil {
		return err
	}
	if !ok {
		return govErr(http.StatusServiceUnavailable, "schema_pending",
			"Label corrections need migration 390, which has not been applied yet.", nil)
	}
	return nil
}

// loosensSet reports whether setting label (with expiry) loosens detection
// against the override in force (cur, nil none): "not an AI workload"
// always does; "AI workload" only when it shortens an AI-workload override
// already in force (an earlier expiry, or one where there was none).
func loosensSet(cur *AILabelOverride, label string, expires *time.Time) bool {
	if label == agentruntime.LabelNotAIWorkload {
		return true
	}
	if cur == nil || cur.Label != agentruntime.LabelAIWorkload {
		return false
	}
	switch {
	case expires == nil:
		return false
	case cur.ExpiresAt == nil:
		return true
	default:
		return expires.Before(*cur.ExpiresAt)
	}
}

// SetLabelOverride records (or replaces) an analyst's label for the identity:
// at once when it tightens detection, else as a pending change for a second
// person (the DECISION above).
func (s *AgentRuntimeService) SetLabelOverride(ctx context.Context, ws uuid.UUID, req SetLabelOverrideRequest) (*AILabelOverrideResult, error) {
	switch req.Label {
	case agentruntime.LabelAIWorkload, agentruntime.LabelNotAIWorkload:
	default:
		return nil, GovBadParam("label", "label must be ai_workload or not_ai_workload.")
	}
	reason, err := validOverrideReason(req.Reason)
	if err != nil {
		return nil, err
	}
	if req.Actor == uuid.Nil {
		return nil, GovForbidden("Correcting a label requires a verified workspace member.")
	}
	now := time.Now().UTC()
	if req.ExpiresAt != nil {
		e := req.ExpiresAt.UTC()
		if !e.After(now) || e.After(now.AddDate(0, 0, maxLabelOverrideDays)) {
			return nil, GovBadParam("expires_at", fmt.Sprintf("expires_at must be in the future and within %d days.", maxLabelOverrideDays))
		}
		req.ExpiresAt = &e
	}
	out := &AILabelOverrideResult{}
	err = tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		if err := requireLabelOverrideSchema(tx); err != nil {
			return err
		}
		ident, err := overrideIdentity(tx, ws, req.IdentityID)
		if err != nil {
			return err
		}
		cur, err := currentOverride(tx, ws, ident, true)
		if err != nil {
			return err
		}
		change := aiLabelChange{Op: labelOverrideOpSet, IdentityID: ident.ID, ConnectorID: ident.ConnectorID,
			IdentityARN: ident.NativeID, IdentityUniqueID: ident.uniqueID(), Label: req.Label, ExpiresAt: req.ExpiresAt}
		if cur != nil {
			change.PrevLabel = cur.Label
		}
		if loosensSet(cur, req.Label, req.ExpiresAt) {
			if err := s.requestAILabelChange(ctx, tx, ws, req.Actor, change, reason, now, out); err != nil {
				return err
			}
		} else {
			if err := writeAILabelOverride(tx, ws, change, reason, req.Actor, nil, nil, now); err != nil {
				return err
			}
			out.Applied = true
		}
		out.AIWorkload, err = readAIWorkload(tx, ws, ident)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ClearLabelOverride removes the analyst's label so the evidence decides
// again: at once for a "not an AI workload" override (tightens), as a pending
// change for an "AI workload" one (loosens). Removing an override that does
// not exist is not an error (replayed).
func (s *AgentRuntimeService) ClearLabelOverride(ctx context.Context, ws, identityID, actor uuid.UUID, reason string) (*AILabelOverrideResult, bool, error) {
	reason, err := validOverrideReason(reason)
	if err != nil {
		return nil, false, err
	}
	if actor == uuid.Nil {
		return nil, false, GovForbidden("Correcting a label requires a verified workspace member.")
	}
	now := time.Now().UTC()
	out := &AILabelOverrideResult{}
	replayed := false
	err = tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		if err := requireLabelOverrideSchema(tx); err != nil {
			return err
		}
		ident, err := overrideIdentity(tx, ws, identityID)
		if err != nil {
			return err
		}
		cur, err := currentOverride(tx, ws, ident, true)
		if err != nil {
			return err
		}
		change := aiLabelChange{Op: labelOverrideOpClear, IdentityID: ident.ID, ConnectorID: ident.ConnectorID,
			IdentityARN: ident.NativeID, IdentityUniqueID: ident.uniqueID()}
		switch {
		case cur == nil:
			replayed = true
		case cur.Label == agentruntime.LabelAIWorkload:
			change.PrevLabel = cur.Label
			if err := s.requestAILabelChange(ctx, tx, ws, actor, change, reason, now, out); err != nil {
				return err
			}
		default:
			change.PrevLabel = cur.Label
			if err := clearAILabelOverride(tx, ws, change, reason, actor, nil, nil); err != nil {
				return err
			}
			out.Applied = true
		}
		out.AIWorkload, err = readAIWorkload(tx, ws, ident)
		return err
	})
	if err != nil {
		return nil, false, err
	}
	return out, replayed, nil
}

// requestAILabelChange stores a loosening change for a second person (tier 3,
// no break-glass) and records the request.
func (s *AgentRuntimeService) requestAILabelChange(ctx context.Context, tx *gorm.DB, ws, actor uuid.UUID, change aiLabelChange,
	reason string, now time.Time, out *AILabelOverrideResult) error {
	if err := CheckTier3Requester(ctx); err != nil {
		return err
	}
	pc, err := insertPendingChangeTx(tx, ws, PendingChangeKindAILabel, change.target(), change, reason, actor, now)
	if err != nil {
		return err
	}
	v := pc.view()
	out.Pending, out.PendingChange = true, &v
	return appendGovEvent(tx, ws, GovEventAILabelOverrideRequested, models.GovActorUser, actor.String(), govEventRefs{},
		map[string]any{"pending_change_id": pc.ID, "op": change.Op, "identity_id": change.IdentityID,
			"connector_id": change.ConnectorID, "identity_arn": change.IdentityARN, "label": change.Label, "reason": reason})
}

// writeAILabelOverride upserts the override (approvedBy and pcID set when a
// second person applied it) and records it.
func writeAILabelOverride(tx *gorm.DB, ws uuid.UUID, c aiLabelChange, reason string, decidedBy uuid.UUID,
	approvedBy, pcID *uuid.UUID, now time.Time) error {
	if err := tx.Exec(`INSERT INTO agent_label_override
	                       (workspace_id, connector_id, identity_arn, identity_unique_id, label, reason, decided_by, decided_at,
	                        expires_at, approved_by, pending_change_id)
	                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	                   ON CONFLICT (workspace_id, connector_id, identity_arn, identity_unique_id) DO UPDATE
	                      SET label = excluded.label, reason = excluded.reason, decided_by = excluded.decided_by,
	                          decided_at = excluded.decided_at, expires_at = excluded.expires_at,
	                          approved_by = excluded.approved_by, pending_change_id = excluded.pending_change_id`,
		ws, c.ConnectorID, c.IdentityARN, c.IdentityUniqueID, c.Label, reason, decidedBy, now, c.ExpiresAt,
		approvedBy, pcID).Error; err != nil {
		return err
	}
	payload := map[string]any{"identity_id": c.IdentityID, "connector_id": c.ConnectorID, "identity_arn": c.IdentityARN,
		"label": c.Label, "reason": reason}
	if c.ExpiresAt != nil {
		payload["expires_at"] = *c.ExpiresAt
	}
	if approvedBy != nil {
		payload["approved_by"], payload["pending_change_id"] = *approvedBy, *pcID
	}
	return appendGovEvent(tx, ws, GovEventAILabelOverrideSet, models.GovActorUser, decidedBy.String(), govEventRefs{}, payload)
}

// clearAILabelOverride deletes the incarnation's overrides and records it.
func clearAILabelOverride(tx *gorm.DB, ws uuid.UUID, c aiLabelChange, reason string, actor uuid.UUID, approvedBy, pcID *uuid.UUID) error {
	if err := tx.Exec(`DELETE FROM agent_label_override
	                    WHERE workspace_id = ? AND connector_id = ? AND identity_arn = ? AND identity_unique_id IN (?, '')`,
		ws, c.ConnectorID, c.IdentityARN, c.IdentityUniqueID).Error; err != nil {
		return err
	}
	payload := map[string]any{"identity_id": c.IdentityID, "connector_id": c.ConnectorID, "identity_arn": c.IdentityARN,
		"label": c.PrevLabel, "reason": reason}
	if approvedBy != nil {
		payload["approved_by"], payload["pending_change_id"] = *approvedBy, *pcID
	}
	return appendGovEvent(tx, ws, GovEventAILabelOverrideClear, models.GovActorUser, actor.String(), govEventRefs{}, payload)
}

// applyAILabelChange applies an approved label change (the approving
// transaction, under RLS for ws): the identity must still be the same
// incarnation and the override in force the one the request saw.
func applyAILabelChange(tx *gorm.DB, ws uuid.UUID, pc *pendingChangeRow) (func(), error) {
	var c aiLabelChange
	if err := json.Unmarshal([]byte(pc.Payload), &c); err != nil {
		return nil, fmt.Errorf("pending change %s: payload: %w", pc.ID, err)
	}
	if pc.ApprovedBy == nil || *pc.ApprovedBy == pc.RequestedBy || pc.ApprovedAt == nil {
		return nil, govErr(http.StatusForbidden, GovCodeSelfApproval, "You asked for this label change; another approver must decide.", nil)
	}
	ident, err := overrideIdentity(tx, ws, c.IdentityID)
	if err != nil {
		return nil, err
	}
	if ident.ConnectorID != c.ConnectorID || ident.NativeID != c.IdentityARN || ident.uniqueID() != c.IdentityUniqueID {
		return nil, govConflict("change_stale", "The identity changed since this was requested; reject it.", nil)
	}
	cur, err := currentOverride(tx, ws, ident, true)
	if err != nil {
		return nil, err
	}
	prev := ""
	if cur != nil {
		prev = cur.Label
	}
	if prev != c.PrevLabel {
		return nil, govConflict("change_stale", "The identity's label override changed since this was requested; reject it.",
			map[string]any{"label": prev})
	}
	now := pc.ApprovedAt.UTC()
	if c.Op == labelOverrideOpClear {
		return nil, clearAILabelOverride(tx, ws, c, pc.Reason, pc.RequestedBy, pc.ApprovedBy, &pc.ID)
	}
	if c.ExpiresAt != nil && !c.ExpiresAt.After(now) {
		return nil, govConflict("change_stale", "The requested expiry has passed; reject this request.", nil)
	}
	return nil, writeAILabelOverride(tx, ws, c, pc.Reason, pc.RequestedBy, pc.ApprovedBy, &pc.ID, now)
}

// readAIWorkload is the identity's AI workload as it now reads (nil when it
// has no AI evidence and no override).
func readAIWorkload(tx *gorm.DB, ws uuid.UUID, ident *arIdentity) (*AIWorkload, error) {
	st, err := loadAgentRuntimeState(tx, ws, nil, &ident.ID)
	if err != nil {
		return nil, err
	}
	i := st.identities[ident.ID]
	if i == nil || !st.aiCandidate(ident.ID) {
		return nil, nil
	}
	return st.buildAIWorkload(i, st.usageOf(ident.ID)), nil
}
