package services

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

/* agent_tracking_privilege.go: tracking/4 effective privilege (Aditya,
   2026-12-22, wt/BRIEF-tracking-round5.md Agent N; AS-365..368). SHADOW only,
   like tracking/1-3: nothing here opens, changes or sends an alert, a case, a
   severity, a suppression or a notification.

   A successful administrator grant is no longer confirmed effective because
   it succeeded. Five states (TrackingPrivilege.Effect):

     configured                    an administrator policy is written or
                                   attached but not in force (a version not
                                   made default, a policy attached to nobody)
                                                                     medium
     potentially_effective         in force as far as AuthSec can see, but
                                   not every applicable restriction is
                                   established                         high
     confirmed_effective           in force, a FULL administrator grant, every
                                   applicable restriction established with
                                   evidence and none limits it     critical (S07)
     restricted_by_known_controls  a permissions boundary, an explicit deny or
                                   a condition AuthSec can see limits it
                                                                     medium
     unknown                       insufficient evidence: the document is
                                   unknown (low, as before), or it is the
                                   operative version of a policy whose holders
                                   are unknown (high)

   The controls (TrackingPrivilegeControls), each checked, not_applicable or
   unavailable with the reason and when its evidence was read:

     permissions_boundary  the holder's boundary from the inventory
                           (cloud_policy_attachment kind boundary): absent,
                           or present and allowing "*" on "*" with no
                           condition and no deny -> does not limit; anything
                           less -> limits.
     scp                   organization policies (SCPs, RCPs): AuthSec never
                           reads their documents, so only an account outside
                           any organization, or the management account
                           (aws_account_organization, 530), makes them not
                           applicable; a member account leaves them
                           unavailable (scp_documents_not_collected).
     explicit_deny         Deny statements of the granting document and of
                           the holder's other policies (attached, inline,
                           and for a user its groups'): a deny of "*" or of
                           NotAction on "*" limits; a narrower deny limits
                           partly; a conditional deny may limit (conditions
                           are never evaluated); an unreadable document leaves
                           the control unavailable unless another limits.
     conditions            the granting statement: AWS's AdministratorAccess
                           or an unconditional "*" statement does not limit;
                           a conditional one limits (whether the condition
                           holds is not evaluated: it is a restriction AuthSec
                           can see).

   Inventory evidence counts for an event only when it was read at or before
   the event and not longer before than the context window (7 days):
   otherwise the control is unavailable (inventory_read_after_event,
   inventory_reading_stale). A change made between the reading and the event
   (a boundary removed, a deny detached) is not seen: the reading time is
   recorded. Group targets and policy versions (many holders) leave the
   holder's controls unavailable. Missing evidence is never proof of safety:
   confirmed_effective needs every control checked or not applicable and none
   limiting even partly. Policy documents are classified in memory and
   dropped: only classes, reasons, times and cloud_policy refs are kept. */

// tracking/4 effect states beyond tracking/3's.
const (
	TrackingEffectRestricted = "restricted_by_known_controls"
	TrackingEffectUnknown    = "unknown"
)

// tracking/4 severity bases.
const (
	TrackingSevRestricted    = "admin_restricted_by_known_controls"
	TrackingSevEffectUnknown = "admin_potentially_effective_holders_unknown"
	// Conditional administrative grants (Aditya 2026-12-22): the condition's
	// keys decide, never its presence.
	TrackingSevConditionReadily       = "admin_condition_readily_satisfiable"
	TrackingSevConditionNotEvaluable  = "admin_condition_not_evaluable"
	TrackingSevConditionUnestablished = "admin_condition_deployment_context_not_established"
	TrackingSevConditionEstablished   = "admin_condition_restriction_established"
)

// Administrative capability levels (TrackingPrivilege.AdminCapability).
const (
	TrackingCapFullAdmin      = "full_admin"
	TrackingCapAdminPotential = "admin_potential"
	TrackingCapUnderCondition = "admin_under_condition"
	TrackingCapBelowAdmin     = "below_admin"
	TrackingCapNotAdmin       = "not_admin"
	TrackingCapUnknown        = "unknown"
)

// TrackingControlsVersion versions the control evaluation.
const TrackingControlsVersion = "privilege-controls/2"

// Control states and results.
const (
	TrackingControlChecked       = "checked"
	TrackingControlNotApplicable = "not_applicable"
	TrackingControlUnavailable   = "unavailable"

	TrackingControlDoesNotLimit    = "does_not_limit"
	TrackingControlLimits          = "limits"
	TrackingControlPartiallyLimits = "partially_limits"
	TrackingControlMayLimit        = "may_limit"
	// TrackingControlMateriallyLimits: a condition ties the grant to a
	// tightly scoped deployment context (medium; never confirmed).
	TrackingControlMateriallyLimits = "materially_limits"
)

// Control verdicts.
const (
	TrackingControlsNoneLimit      = "none_limit"
	TrackingControlsLimited        = "limited"
	TrackingControlsQualified      = "partially_or_possibly_limited"
	TrackingControlsNotEstablished = "not_established"
)

// TrackingControl is one restriction and the evidence for it.
type TrackingControl struct {
	State      string     `json:"state"`
	Result     string     `json:"result,omitempty"`
	Reason     string     `json:"reason"`
	ObservedAt *time.Time `json:"observed_at,omitempty"`
	Refs       []string   `json:"refs,omitempty"`
}

// TrackingPrivilegeControls are the restrictions checked for one grant.
type TrackingPrivilegeControls struct {
	Version string `json:"version"`
	Holder  string `json:"holder,omitempty"`
	// HolderStatus: inventoried, or why the holder could not be assessed.
	HolderStatus        string          `json:"holder_status"`
	PermissionsBoundary TrackingControl `json:"permissions_boundary"`
	SCP                 TrackingControl `json:"scp"`
	ExplicitDeny        TrackingControl `json:"explicit_deny"`
	Conditions          TrackingControl `json:"conditions"`
	Checked             []string        `json:"checked"`
	Unavailable         []string        `json:"unavailable"`
	Limiting            []string        `json:"limiting"`
	// Qualified: checked controls that limit the grant partly or may limit
	// it (a narrower or conditional deny): never confirmed, never restricted.
	Qualified []string `json:"qualified"`
	Verdict   string   `json:"verdict"`
}

// settle fills the lists and the verdict (pure).
func (c *TrackingPrivilegeControls) settle() {
	c.Checked, c.Unavailable, c.Limiting, c.Qualified = []string{}, []string{}, []string{}, []string{}
	for _, x := range []struct {
		name string
		ctl  TrackingControl
	}{{"permissions_boundary", c.PermissionsBoundary}, {"scp", c.SCP}, {"explicit_deny", c.ExplicitDeny}, {"conditions", c.Conditions}} {
		if x.ctl.State == TrackingControlUnavailable || x.ctl.State == "" {
			c.Unavailable = append(c.Unavailable, x.name)
			continue
		}
		c.Checked = append(c.Checked, x.name)
		switch x.ctl.Result {
		case TrackingControlLimits:
			c.Limiting = append(c.Limiting, x.name)
		case TrackingControlPartiallyLimits, TrackingControlMayLimit, TrackingControlMateriallyLimits:
			c.Qualified = append(c.Qualified, x.name)
		}
	}
	switch {
	case len(c.Limiting) > 0:
		c.Verdict = TrackingControlsLimited
	case len(c.Unavailable) > 0:
		c.Verdict = TrackingControlsNotEstablished
	case len(c.Qualified) > 0:
		c.Verdict = TrackingControlsQualified
	default:
		c.Verdict = TrackingControlsNoneLimit
	}
}

func trackingCtl(state, result, reason string) TrackingControl {
	return TrackingControl{State: state, Result: result, Reason: reason}
}

func trackingUnavailableCtl(reason string) TrackingControl {
	return TrackingControl{State: TrackingControlUnavailable, Reason: reason}
}

// controlledEffect is the effect and effective access of an administrative
// document that is in force (inForce) or the operative version of a policy
// whose holders are unknown (pure; tracking/4). Confirmed only for a FULL
// grant in force with every control established and none limiting.
func (p *TrackingPrivilege) controlledEffect(inForce bool) (effect, access string) {
	verdict := TrackingControlsNotEstablished
	if p.Controls != nil {
		verdict = p.Controls.Verdict
	}
	switch {
	case verdict == TrackingControlsLimited:
		return TrackingEffectRestricted, "restricted"
	case inForce && verdict == TrackingControlsNoneLimit && p.Admin == agentruntime.PolicyAdminFull:
		return TrackingEffectConfirmed, "granted"
	}
	return TrackingEffectPotential, "potential"
}

// conditionResult is the conditions control's result ("" without controls).
func (p *TrackingPrivilege) conditionResult() string {
	if p.Controls == nil {
		return ""
	}
	return p.Controls.Conditions.Result
}

// judgeEffective sets the class and severity of an unapproved
// administrative document in force or operative (Aditya's table,
// 2026-12-22): confirmed critical; restricted (a control, or a condition
// proven to prevent) medium; a material condition medium; a readily
// satisfiable or not evaluable condition high; potentially effective high,
// holders known or not.
func (p *TrackingPrivilege) judgeEffective(inForce bool) {
	p.Effect, p.EffectiveAccess = p.controlledEffect(inForce)
	switch {
	case p.Effect == TrackingEffectConfirmed:
		p.Class, p.Severity, p.SeverityBasis = TrackingPrivS07, "critical", TrackingSevConfirmedGrant
	case p.Effect == TrackingEffectRestricted:
		p.Severity, p.SeverityBasis = "medium", TrackingSevRestricted
	case p.Admin == agentruntime.PolicyAdminConditional && p.conditionResult() == TrackingControlMateriallyLimits:
		p.Severity, p.SeverityBasis = "medium", TrackingSevConditionEstablished
	case p.Admin == agentruntime.PolicyAdminConditional && p.ConditionClass == agentruntime.ConditionReadily:
		p.Severity, p.SeverityBasis = "high", TrackingSevConditionReadily
	case p.Admin == agentruntime.PolicyAdminConditional && p.ConditionClass == agentruntime.ConditionRestrictsUnestablished:
		p.Severity, p.SeverityBasis = "high", TrackingSevConditionUnestablished
	case p.Admin == agentruntime.PolicyAdminConditional:
		p.Severity, p.SeverityBasis = "high", TrackingSevConditionNotEvaluable
	case !inForce:
		p.Severity, p.SeverityBasis = "high", TrackingSevEffectUnknown
	default:
		p.Severity, p.SeverityBasis = "high", TrackingSevPotentialSupported
	}
}

// annotate records, beside the severity and the effect, the administrative
// capability, the holder status, the missing evidence, why confirmation is
// unavailable and the evidence confidence (independent fields; pure).
func (p *TrackingPrivilege) annotate(inForce bool) {
	if !p.setCapability() || p.Outcome != "success" {
		return
	}
	p.annotateEvidence(inForce)
}

// setCapability records the administrative capability of the document and
// why; false when it is below administrator or not administrative.
func (p *TrackingPrivilege) setCapability() bool {
	switch p.Admin {
	case agentruntime.PolicyAdminFull:
		p.AdminCapability, p.AdminCapabilityReason = TrackingCapFullAdmin, "allow_all_actions_on_all_resources"
	case agentruntime.PolicyAdminBroad:
		p.AdminCapability, p.AdminCapabilityReason = TrackingCapAdminPotential, "not_action_leaves_iam_escalation_reachable"
	case agentruntime.PolicyAdminConditional:
		p.AdminCapability, p.AdminCapabilityReason = TrackingCapUnderCondition, "condition_"+orUnknown(p.ConditionClass)
	case agentruntime.PolicyAdminBroadLimited:
		p.AdminCapability, p.AdminCapabilityReason = TrackingCapBelowAdmin, "not_action_excludes_every_iam_escalation_action"
		return false
	case agentruntime.PolicyAdminNone:
		p.AdminCapability = TrackingCapNotAdmin
		return false
	default:
		p.AdminCapability, p.AdminCapabilityReason = TrackingCapUnknown, "document_not_recorded"
	}
	return true
}

// annotateEvidence records the holder status, the missing evidence, why
// confirmation is unavailable and the evidence confidence.
func (p *TrackingPrivilege) annotateEvidence(inForce bool) {
	p.MissingEvidence, p.ConfirmationUnavailable = []string{}, []string{}
	unavailable := 0
	if c := p.Controls; c != nil {
		p.HolderStatus = c.HolderStatus
		for _, x := range []struct {
			n string
			c TrackingControl
		}{{"permissions_boundary", c.PermissionsBoundary}, {"scp", c.SCP}, {"explicit_deny", c.ExplicitDeny}, {"conditions", c.Conditions}} {
			switch {
			case x.c.State == TrackingControlUnavailable || x.c.State == "":
				unavailable++
				p.MissingEvidence = append(p.MissingEvidence, x.n+":"+x.c.Reason)
				p.ConfirmationUnavailable = append(p.ConfirmationUnavailable, x.n+":"+x.c.Reason)
			case x.c.Result != TrackingControlDoesNotLimit:
				p.ConfirmationUnavailable = append(p.ConfirmationUnavailable, x.n+":"+x.c.Reason)
			}
		}
	} else {
		unavailable = 4
		p.MissingEvidence = append(p.MissingEvidence, "controls:not_checked")
		p.ConfirmationUnavailable = append(p.ConfirmationUnavailable, "controls:not_checked")
	}
	if !inForce {
		p.ConfirmationUnavailable = append(p.ConfirmationUnavailable, "holders:"+orUnknown(p.HolderStatus))
	}
	if p.Admin != agentruntime.PolicyAdminFull {
		p.ConfirmationUnavailable = append(p.ConfirmationUnavailable, "admin_capability:"+p.AdminCapability)
	}
	if p.Effect == TrackingEffectConfirmed {
		p.ConfirmationUnavailable = []string{}
	}
	switch {
	case p.Admin == "unknown" || unavailable >= 2:
		p.EvidenceConfidence = trackingLevelLow
	case unavailable == 1:
		p.EvidenceConfidence = trackingLevelMedium
	default:
		p.EvidenceConfidence = trackingLevelHigh
	}
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

// trackingPrivilegeNeedsControls: a successful administrator-class change
// that may be in force.
func trackingPrivilegeNeedsControls(p *TrackingPrivilege) bool {
	if p == nil || p.Outcome != "success" || !trackingAdminish(p.Admin) {
		return false
	}
	return !(p.Change == "policy_version_created" && (p.SetDefault == nil || !*p.SetDefault))
}

// trackingControlPolicy is one policy of the holder, classified in memory.
type trackingControlPolicy struct {
	ID         uuid.UUID       `gorm:"column:id"`
	NativeID   string          `gorm:"column:native_id"`
	Name       string          `gorm:"column:name"`
	PolicyKind string          `gorm:"column:policy_kind"`
	Attachment string          `gorm:"column:attachment_kind"`
	HolderID   *uuid.UUID      `gorm:"column:holder_identity_id"`
	Document   json.RawMessage `gorm:"column:document"`
	Unreadable bool            `gorm:"column:unreadable"`
}

// trackingDenyRank orders deny classes; "" (unknown) is handled apart.
var trackingDenyRank = map[string]int{agentruntime.PolicyDenyNone: 0, agentruntime.PolicyDenyConditional: 1,
	agentruntime.PolicyDenyPartial: 2, agentruntime.PolicyDenyBroad: 3, agentruntime.PolicyDenyAll: 4}

// trackingDenyCtl turns the strongest deny class into the explicit_deny
// control; unknown: why some document's denies are not known ("" = all known).
func trackingDenyCtl(strongest, unknown string) TrackingControl {
	switch strongest {
	case agentruntime.PolicyDenyAll:
		return trackingCtl(TrackingControlChecked, TrackingControlLimits, "explicit_deny_all_actions")
	case agentruntime.PolicyDenyBroad:
		return trackingCtl(TrackingControlChecked, TrackingControlLimits, "explicit_deny_not_action_on_all_resources")
	}
	if unknown != "" {
		return trackingUnavailableCtl(unknown)
	}
	switch strongest {
	case agentruntime.PolicyDenyPartial:
		return trackingCtl(TrackingControlChecked, TrackingControlPartiallyLimits, "explicit_deny_some_actions")
	case agentruntime.PolicyDenyConditional:
		return trackingCtl(TrackingControlChecked, TrackingControlMayLimit, "conditional_explicit_deny_not_evaluated")
	}
	return trackingCtl(TrackingControlChecked, TrackingControlDoesNotLimit, "no_explicit_deny")
}

// trackingBoundaryCtl judges a boundary document (pure).
func trackingBoundaryCtl(doc json.RawMessage) TrackingControl {
	admin, deny := agentruntime.PolicyAdminClass(doc), agentruntime.PolicyDenyClass(doc)
	switch {
	case admin == "" || deny == "":
		return trackingUnavailableCtl("boundary_unreadable")
	case admin == agentruntime.PolicyAdminConditional:
		return trackingCtl(TrackingControlChecked, TrackingControlLimits, "boundary_allows_administrator_access_conditionally")
	case admin != agentruntime.PolicyAdminFull:
		return trackingCtl(TrackingControlChecked, TrackingControlLimits, "boundary_does_not_allow_administrator_access")
	case deny == agentruntime.PolicyDenyAll || deny == agentruntime.PolicyDenyBroad:
		return trackingCtl(TrackingControlChecked, TrackingControlLimits, "boundary_denies_all_actions")
	case deny == agentruntime.PolicyDenyPartial:
		return trackingCtl(TrackingControlChecked, TrackingControlPartiallyLimits, "boundary_denies_some_actions")
	case deny == agentruntime.PolicyDenyConditional:
		return trackingCtl(TrackingControlChecked, TrackingControlMayLimit, "boundary_conditional_deny_not_evaluated")
	}
	return trackingCtl(TrackingControlChecked, TrackingControlDoesNotLimit, "boundary_allows_administrator_access")
}

// trackingPrivilegeControlsOf checks the restrictions on p's grant from the
// inventory and the organization state, in the decision's workspace
// transaction (tx). Documents are classified in memory and dropped.
func trackingPrivilegeControlsOf(tx *gorm.DB, ws uuid.UUID, e agentruntime.Event, p *TrackingPrivilege) (*TrackingPrivilegeControls, error) {
	c := &TrackingPrivilegeControls{Version: TrackingControlsVersion}
	at := e.EventTime.UTC()

	// conditions: the granting statement.
	switch {
	case p.AdminBasis == "aws_managed_policy":
		c.Conditions = trackingCtl(TrackingControlChecked, TrackingControlDoesNotLimit, "aws_managed_administrator_access")
	case p.Admin == agentruntime.PolicyAdminFull || p.Admin == agentruntime.PolicyAdminBroad:
		c.Conditions = trackingCtl(TrackingControlChecked, TrackingControlDoesNotLimit, "granting_statement_unconditional")
	}

	// The granting document's own denies.
	grantDeny, grantWhy := "", ""
	switch p.AdminBasis {
	case "aws_managed_policy":
		grantDeny = agentruntime.PolicyDenyNone // AdministratorAccess: one Allow of "*" on "*"
	case "request_document":
		grantDeny = e.Shadow.Facts[agentruntime.FactPolicyDeny]
		if grantDeny == "" {
			grantWhy = "granting_document_denies_not_recorded"
		}
	case "inventory_version":
		pol, err := trackingManagedPolicy(tx, ws, p.PolicyARN)
		if err != nil {
			return nil, err
		}
		if pol != nil && len(pol.Document) > 0 && (p.VersionID == "" || pol.VersionID == p.VersionID) {
			grantDeny = agentruntime.PolicyDenyClass(pol.Document)
			// Read in memory with the holder; the document is dropped.
			if p.conds == nil {
				p.conds = agentruntime.AssessAdminConditions(pol.Document,
					agentruntime.PolicyHolder{Account: e.AccountID, Kind: p.TargetKind, Name: p.Target})
			}
			if p.EscalationReachable == nil {
				p.EscalationReachable = agentruntime.PolicyEscalationReachable(pol.Document)
			}
		}
		if grantDeny == "" {
			grantWhy = "granting_document_unreadable"
		}
	default:
		grantWhy = "granting_document_denies_unknown"
	}

	// conditions of a conditional grant: what its keys restrict (the
	// presence of a condition never lowers it by itself).
	if p.Admin == agentruntime.PolicyAdminConditional {
		var lookErr error
		v := p.conds.Settle(func(pins []string) bool {
			ok, err := trackingPinsEstablished(tx, ws, pins, at)
			if err != nil {
				lookErr = err
			}
			return ok
		})
		if lookErr != nil {
			return nil, lookErr
		}
		if v == nil {
			c.Conditions = trackingUnavailableCtl("condition_keys_unknown")
		} else {
			p.ConditionClass, p.ConditionResult, p.ConditionResultReason, p.ConditionEvidence = v.Evaluation, v.Result, v.Reason, v.Keys
			switch v.Evaluation {
			case agentruntime.ConditionReadily:
				c.Conditions = trackingCtl(TrackingControlChecked, TrackingControlMayLimit, "condition_readily_satisfiable")
			case agentruntime.ConditionNotEvaluable:
				c.Conditions = trackingCtl(TrackingControlChecked, TrackingControlMayLimit, "condition_not_evaluable")
			case agentruntime.ConditionRestrictsUnestablished:
				c.Conditions = trackingCtl(TrackingControlChecked, TrackingControlMayLimit, "deployment_context_not_established")
			case agentruntime.ConditionRestrictsEstablished:
				c.Conditions = trackingCtl(TrackingControlChecked, TrackingControlMateriallyLimits, "condition_restriction_established")
			case agentruntime.ConditionProvenImpossible:
				c.Conditions = trackingCtl(TrackingControlChecked, TrackingControlLimits, "condition_proven_impossible")
			}
		}
	}

	// scp: organization policies. AuthSec collects none in this build: the
	// control stays unavailable (organization_not_read) unless an
	// organization-state reader is installed (trackingOrgControlFn).
	c.SCP = trackingUnavailableCtl("organization_not_read")
	if trackingOrgControlFn != nil {
		ctl, err := trackingOrgControlFn(tx, ws, e.AccountID, at)
		if err != nil {
			return nil, err
		}
		c.SCP = ctl
	}

	// The holder's own controls.
	var holder *uuid.UUID
	holderWhy := ""
	switch p.TargetKind {
	case "group":
		holderWhy = "group_members_not_assessed"
	case "policy":
		holderWhy = "holders_unknown"
		if p.Attached == "yes" {
			holderWhy = "policy_holders_not_assessed"
		}
	case "role", "user":
		var ids []struct {
			ID       uuid.UUID `gorm:"column:id"`
			LastSeen time.Time `gorm:"column:last_seen_at"`
		}
		if p.Target != "" && e.AccountID != "" {
			if err := tx.Raw(`SELECT i.id, i.last_seen_at FROM cloud_identity i
			                   WHERE i.workspace_id = ? AND i.kind = ? AND i.name = ? AND i.native_id LIKE ? AND `+
				notRemovedConnectorSQL("i", "connector_id")+` LIMIT 2`,
				ws, "iam_"+p.TargetKind, p.Target, "arn:%:iam::"+e.AccountID+":"+p.TargetKind+"/%").Scan(&ids).Error; err != nil {
				return nil, err
			}
		}
		switch {
		case len(ids) != 1:
			holderWhy = "holder_not_inventoried"
		case ids[0].LastSeen.After(at):
			holderWhy = "inventory_read_after_event"
		case ids[0].LastSeen.Before(at.Add(-TrackingWindowContext)):
			holderWhy = "inventory_reading_stale"
		default:
			id, seen := ids[0].ID, ids[0].LastSeen.UTC()
			holder = &id
			c.Holder, c.HolderStatus = "cloud_identity:"+id.String(), "inventoried"
			c.PermissionsBoundary.ObservedAt, c.ExplicitDeny.ObservedAt = &seen, &seen
		}
	default:
		holderWhy = "holder_unknown"
	}
	if holder == nil {
		c.HolderStatus = holderWhy
		c.PermissionsBoundary = trackingUnavailableCtl(holderWhy)
		// The granting document's own deny can still limit; nothing else can
		// be established without the holder.
		c.ExplicitDeny = trackingDenyCtl(grantDeny, holderWhy)
		c.settle()
		return c, nil
	}

	// The holder's policies: attached, inline, boundary, and its groups'.
	ids := []uuid.UUID{*holder}
	if p.TargetKind == "user" {
		var groups []uuid.UUID
		if err := tx.Raw(`SELECT m.group_identity_id FROM cloud_group_membership m
		                   WHERE m.workspace_id = ? AND m.user_identity_id = ? AND `+notRemovedConnectorSQL("m", "connector_id"),
			ws, *holder).Scan(&groups).Error; err != nil {
			return nil, err
		}
		ids = append(ids, groups...)
	}
	var pols []trackingControlPolicy
	if err := tx.Raw(`SELECT p.id, p.native_id, p.name, p.policy_kind, a.attachment_kind, p.holder_identity_id, p.document,
	                         (p.document IS NULL OR p.document_error <> '') AS unreadable
	                    FROM cloud_policy_attachment a
	                    JOIN cloud_policy p ON p.workspace_id = a.workspace_id AND p.id = a.policy_row_id
	                   WHERE a.workspace_id = ? AND a.principal_identity_id = ANY(?) AND `+notRemovedConnectorSQL("p", "connector_id")+`
	                     AND (a.attachment_kind <> 'boundary' OR a.principal_identity_id = ?)
	                  UNION ALL
	                  SELECT p.id, p.native_id, p.name, p.policy_kind, 'inline' AS attachment_kind, p.holder_identity_id, p.document,
	                         (p.document IS NULL OR p.document_error <> '') AS unreadable
	                    FROM cloud_policy p
	                   WHERE p.workspace_id = ? AND p.policy_kind = 'inline' AND p.holder_identity_id = ANY(?) AND `+
		notRemovedConnectorSQL("p", "connector_id"),
		ws, pq.Array(ids), *holder, ws, pq.Array(ids)).Scan(&pols).Error; err != nil {
		return nil, err
	}
	inlineName := e.RequestFacts[agentruntime.FactPolicyName]
	strongest, unknown := grantDeny, grantWhy
	if strongest == "" {
		strongest = agentruntime.PolicyDenyNone
	}
	seenPol := map[uuid.UUID]bool{}
	// A NotAction's reachable escalation actions the holder's other policies
	// deny on every resource (all of them denied: the path is removed).
	escDenied := map[string]bool{}
	c.PermissionsBoundary = trackingCtl(TrackingControlChecked, TrackingControlDoesNotLimit, "no_permissions_boundary")
	for _, pol := range pols {
		if pol.Attachment == "boundary" {
			b := trackingCtl(TrackingControlUnavailable, "", "boundary_unreadable")
			if !pol.Unreadable {
				b = trackingBoundaryCtl(pol.Document)
			}
			b.Refs = []string{"cloud_policy:" + pol.ID.String()}
			c.PermissionsBoundary = b
			continue
		}
		// The granting policy itself is judged above.
		if (p.Change == "attach_policy" && pol.PolicyKind == "managed" && pol.NativeID == p.PolicyARN) ||
			(p.Change == "inline_policy" && pol.PolicyKind == "inline" && pol.HolderID != nil && *pol.HolderID == *holder && pol.Name == inlineName) {
			continue
		}
		if seenPol[pol.ID] {
			continue
		}
		seenPol[pol.ID] = true
		d := ""
		if !pol.Unreadable {
			d = agentruntime.PolicyDenyClass(pol.Document)
			for _, a := range agentruntime.PolicyDeniedActions(pol.Document, p.EscalationReachable) {
				escDenied[a] = true
			}
		}
		if d == "" {
			if unknown == "" {
				unknown = "holder_policy_unreadable"
			}
			continue
		}
		if trackingDenyRank[d] > trackingDenyRank[strongest] {
			strongest = d
		}
		if d != agentruntime.PolicyDenyNone {
			c.ExplicitDeny.Refs = append(c.ExplicitDeny.Refs, "cloud_policy:"+pol.ID.String())
		}
	}
	seen, refs := c.ExplicitDeny.ObservedAt, c.ExplicitDeny.Refs
	c.ExplicitDeny = trackingDenyCtl(strongest, unknown)
	if p.Admin == agentruntime.PolicyAdminBroad && len(p.EscalationReachable) > 0 && c.ExplicitDeny.Result != TrackingControlLimits {
		all := true
		for _, a := range p.EscalationReachable {
			if !escDenied[a] {
				all = false
			}
		}
		if all {
			c.ExplicitDeny = trackingCtl(TrackingControlChecked, TrackingControlLimits, "explicit_deny_removes_escalation_path")
		}
	}
	c.ExplicitDeny.ObservedAt, c.ExplicitDeny.Refs = seen, refs
	c.PermissionsBoundary.ObservedAt = seen
	c.settle()
	return c, nil
}

// trackingOrgControlFn reads the scp control from the account's
// organization state; nil (this build collects no organization state): the
// control stays unavailable, organization_not_read, and no grant is
// confirmed effective.
var trackingOrgControlFn func(tx *gorm.DB, ws uuid.UUID, account string, at time.Time) (TrackingControl, error)

// trackingPinsEstablished reports whether every principal ARN a condition
// pins is ESTABLISHED from evidence AuthSec already collects: an IAM role or
// user of a current integration in the inventory, read at or before the
// event and within the context window, and for a role its trust policy read
// (who can act as it is on record). Values are compared in memory and
// dropped; nothing new is collected.
func trackingPinsEstablished(tx *gorm.DB, ws uuid.UUID, pins []string, at time.Time) (bool, error) {
	if len(pins) == 0 {
		return false, nil
	}
	var rows []struct {
		NativeID  string    `gorm:"column:native_id"`
		Kind      string    `gorm:"column:kind"`
		LastSeen  time.Time `gorm:"column:last_seen_at"`
		TrustRead bool      `gorm:"column:trust_read"`
	}
	if err := tx.Raw(`SELECT i.native_id, i.kind, i.last_seen_at,
	                         (i.trust_document IS NOT NULL AND i.trust_parse_error = '') AS trust_read
	                    FROM cloud_identity i
	                   WHERE i.workspace_id = ? AND i.native_id = ANY(?) AND `+notRemovedConnectorSQL("i", "connector_id"),
		ws, pq.Array(pins)).Scan(&rows).Error; err != nil {
		return false, err
	}
	ok := map[string]bool{}
	for _, r := range rows {
		if r.LastSeen.After(at) || r.LastSeen.Before(at.Add(-TrackingWindowContext)) {
			continue
		}
		switch r.Kind {
		case "iam_role":
			ok[r.NativeID] = r.TrustRead
		case "iam_user":
			ok[r.NativeID] = true
		}
	}
	for _, p := range pins {
		if !ok[p] {
			return false, nil
		}
	}
	return true, nil
}

// trackingRevisionChange is why a decision got a new revision.
type trackingRevisionChange struct {
	PreviousRevision int      `json:"previous_revision"`
	Changed          []string `json:"changed"`
	Rules            string   `json:"rules"`
}

// trackingWithRevisionReason adds context.revision_reason to row: the
// fields whose interpretation changed from prev (classes and levels only,
// never a value from the record). Pure; on a malformed context row's
// context is returned unchanged.
func trackingWithRevisionReason(prev, row trackingDecisionRow) []byte {
	var ctx map[string]json.RawMessage
	if json.Unmarshal(row.Context, &ctx) != nil || ctx == nil {
		return row.Context
	}
	type priv struct {
		Class, Effect, SeverityBasis, ConditionClass, AdminCapability, EvidenceConfidence string
	}
	read := func(b []byte) (string, priv) {
		var m struct {
			WouldBe   string `json:"would_be"`
			Privilege *struct {
				Class              string `json:"class"`
				Effect             string `json:"effect"`
				SeverityBasis      string `json:"severity_basis"`
				ConditionClass     string `json:"condition_class"`
				AdminCapability    string `json:"admin_capability"`
				EvidenceConfidence string `json:"evidence_confidence"`
			} `json:"privilege"`
		}
		_ = json.Unmarshal(b, &m)
		var p priv
		if m.Privilege != nil {
			p = priv{m.Privilege.Class, m.Privilege.Effect, m.Privilege.SeverityBasis, m.Privilege.ConditionClass,
				m.Privilege.AdminCapability, m.Privilege.EvidenceConfidence}
		}
		return m.WouldBe, p
	}
	sev := func(s *string) string {
		if s == nil {
			return "none"
		}
		return *s
	}
	or := func(s string) string {
		if s == "" {
			return "none"
		}
		return s
	}
	ch := trackingRevisionChange{PreviousRevision: prev.Revision, Changed: []string{},
		Rules: TrackingPolicyVersion + " " + TrackingControlsVersion}
	diff := func(name, a, b string) {
		if a != b {
			ch.Changed = append(ch.Changed, name+":"+or(a)+"->"+or(b))
		}
	}
	diff("disposition", prev.Disposition, row.Disposition)
	diff("severity", sev(prev.Severity), sev(row.Severity))
	diff("impact", prev.Impact, row.Impact)
	diff("suspicion", prev.Suspicion, row.Suspicion)
	pw, pp := read(prev.Context)
	rw, rp := read(row.Context)
	diff("would_be", pw, rw)
	diff("privilege.class", pp.Class, rp.Class)
	diff("privilege.effect", pp.Effect, rp.Effect)
	diff("privilege.severity_basis", pp.SeverityBasis, rp.SeverityBasis)
	diff("privilege.condition_class", pp.ConditionClass, rp.ConditionClass)
	diff("privilege.admin_capability", pp.AdminCapability, rp.AdminCapability)
	diff("privilege.evidence_confidence", pp.EvidenceConfidence, rp.EvidenceConfidence)
	if len(ch.Changed) == 0 {
		ch.Changed = append(ch.Changed, "reasons")
	}
	b, err := json.Marshal(ch)
	if err != nil {
		return row.Context
	}
	ctx["revision_reason"] = b
	out, err := json.Marshal(ctx)
	if err != nil {
		return row.Context
	}
	return out
}

// trackingPrivilegeStatements explains a stored decision's privilege
// judgement (tracking/4): the effect, severity and evidence confidence as
// independent facts, and, per condition key, why it was judged; a key that
// cannot be evaluated is "unavailable", one proven impossible "inferred".
// Names, classes and fixed sentences only.
func trackingPrivilegeStatements(context []byte, decRef string) []TrackingExplainStatement {
	var m struct {
		Privilege *TrackingPrivilege `json:"privilege"`
	}
	if json.Unmarshal(context, &m) != nil || m.Privilege == nil || m.Privilege.AdminCapability == "" {
		return nil
	}
	p := m.Privilege
	refs := []string{decRef}
	out := []TrackingExplainStatement{{Question: "privilege", Status: TrackingInferredFact, Basis: "effect_" + orUnknown(p.Effect),
		Statement: fmt.Sprintf("Administrative capability %s (%s); effect %s; severity %s (%s); evidence confidence %s.",
			p.AdminCapability, orUnknown(p.AdminCapabilityReason), orUnknown(p.Effect), orUnknown(p.Severity),
			orUnknown(p.SeverityBasis), orUnknown(p.EvidenceConfidence)),
		Facts: map[string]any{"effect": p.Effect, "severity": p.Severity, "severity_basis": p.SeverityBasis,
			"evidence_confidence": p.EvidenceConfidence, "admin_capability": p.AdminCapability, "holder_status": p.HolderStatus,
			"missing_evidence": p.MissingEvidence, "confirmation_unavailable": p.ConfirmationUnavailable,
			"escalation_reachable": p.EscalationReachable},
		EvidenceRefs: refs}}
	if len(p.ConfirmationUnavailable) > 0 {
		out = append(out, TrackingExplainStatement{Question: "privilege", Status: TrackingUnavailable, Basis: "confirmation_unavailable",
			Statement: "Effective administrative access is not confirmed because: " + strings.Join(p.ConfirmationUnavailable, ", ") +
				". Missing evidence is never read as proof of safety.",
			Facts: map[string]any{"confirmation_unavailable": p.ConfirmationUnavailable}, EvidenceRefs: refs})
	}
	if p.ConditionResult != "" {
		out = append(out, TrackingExplainStatement{Question: "privilege_condition", Status: TrackingInferredFact,
			Basis: "condition_" + p.ConditionClass, Statement: fmt.Sprintf("The condition as a restriction is %s: %s", p.ConditionResult, p.ConditionResultReason),
			Facts: map[string]any{"result": p.ConditionResult, "evaluation": p.ConditionClass}, EvidenceRefs: refs})
	}
	for _, k := range p.ConditionEvidence {
		status := TrackingInferredFact
		if k.Evaluation == agentruntime.ConditionNotEvaluable || k.Evaluation == agentruntime.ConditionRestrictsUnestablished {
			status = TrackingUnavailable
		}
		out = append(out, TrackingExplainStatement{Question: "privilege_condition", Status: status, Basis: "condition_" + k.Evaluation,
			Statement: fmt.Sprintf("%s %s (%s): %s", k.Operator, k.Key, k.Classification, k.Reasoning),
			Facts: map[string]any{"key": k.Key, "operator": k.Operator, "classification": k.Classification,
				"evaluation": k.Evaluation, "statement": k.Statement}, EvidenceRefs: refs})
	}
	return out
}
