package services

import (
	"strings"

	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
)

// What an approvals-inbox item acts on, in names a person knows. An item's
// target is the kind's own reference (often an id), which says nothing to the
// person who has to decide it; each kind's query therefore also reads the
// object's name and, where the request changes a value, that value before and
// after. They are columns of the item's own query, in its workspace
// transaction, so a list costs no read per item, and every subquery is bound
// to the item's own workspace. A name that cannot be read is "", never a guess.

// ApprovalSubject is the object an item acts on.
type ApprovalSubject struct {
	// Name is the object's name: a fix's target, a stopped identity's ARN, an
	// exposure's title, what a rule version loosens.
	Name string `json:"name"`
	// Kind says which sort of object or action it is: a fix kind, a stop
	// level or a declaration kind as their own codes, a detection or a coverage
	// capability by its name.
	Kind string `json:"kind"`
	// From and To are the value now and the value asked for, for a request
	// that changes one.
	From string `json:"from"`
	To   string `json:"to"`
}

func (r approvalRow) subject() ApprovalSubject {
	s := ApprovalSubject{Name: r.SubjectName, Kind: r.SubjectKind, From: r.SubjectFrom, To: r.SubjectTo}
	switch r.Kind {
	case ApprovalKindSuppression:
		s.Kind = detect.Name(detect.ID(r.SubjectKind))
	case ApprovalKindRuleVersion:
		s.Name = strings.Join(agentRuleLooseningWords(AgentRuleLoosening(r.SubjectName).Codes()), "; ")
	case ApprovalKindCoverageDeclare:
		s.Kind = CoverageCapabilityNames[r.SubjectKind]
	}
	return s
}

// The id inside a fix's target ("agent_remediation:<id>[:old_key]"), an
// exposure's and a gateway's.
const (
	uuidPattern       = `([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})`
	pendingFixID      = `substring(pending_change.target_ref from '^agent_remediation:` + uuidPattern + `')::uuid`
	pendingExposureID = `substring(pending_change.target_ref from '^exposure:` + uuidPattern + `$')::uuid`
	pendingGatewayID  = `substring(pending_change.target_ref from '^agent_gateway:` + uuidPattern + `$')::uuid`
)

const pendingChangeSubject = `COALESCE(
	    (SELECT COALESCE(a.display_name, ` + remediationTargetName + `, target_ref) FROM agent_remediation
	      LEFT JOIN agent a ON target_provider = 'authsec' AND a.workspace_id = agent_remediation.workspace_id AND a.id::text = target_ref
	      WHERE agent_remediation.workspace_id = pending_change.workspace_id AND agent_remediation.id = ` + pendingFixID + `),
	    (SELECT x.title FROM exposure x WHERE x.workspace_id = pending_change.workspace_id AND x.id = ` + pendingExposureID + `),
	    (SELECT g.name FROM agent_gateway g WHERE g.workspace_id = pending_change.workspace_id AND g.id = ` + pendingGatewayID + `),
	    payload->>'principal_pattern', payload->>'identity_arn', payload->>'value', '') AS subject_name,
	  COALESCE(
	    (SELECT f.kind FROM agent_remediation f WHERE f.workspace_id = pending_change.workspace_id AND f.id = ` + pendingFixID + `),
	    payload->>'kind', payload->>'op', '') AS subject_kind,
	  CASE kind
	    WHEN '` + PendingChangeKindAILabel + `' THEN COALESCE(payload->>'prev_label', '')
	    WHEN '` + PendingChangeKindGatewayRuntime + `' THEN COALESCE(payload->'from'->>'fail_mode', '')
	    ELSE '' END AS subject_from,
	  CASE kind
	    WHEN '` + PendingChangeKindAILabel + `' THEN COALESCE(payload->>'label', '')
	    WHEN '` + PendingChangeKindGatewayRuntime + `' THEN COALESCE(payload->'to'->>'fail_mode', '')
	    WHEN '` + PendingChangeKindExpAcc + `' THEN COALESCE(payload->>'until', '')
	    WHEN '` + PendingChangeKindAgentAutomation + `' THEN COALESCE(payload->>'d3_effect', '')
	    ELSE '' END AS subject_to`

// ruleVersionSubject is what the version loosens, as the codes recorded when
// it was proposed; subject says them in words.
const ruleVersionSubject = `loosening::text AS subject_name, '' AS subject_kind, '' AS subject_from, version_no::text AS subject_to`

const suppressionSubject = `COALESCE(NULLIF(principal_pattern, ''),
	    (SELECT COALESCE(NULLIF(i.name, ''), i.native_id) FROM cloud_identity i
	      WHERE i.workspace_id = agent_alert_suppression.workspace_id AND i.id = agent_alert_suppression.identity_id), '') AS subject_name,
	  detection AS subject_kind, '' AS subject_from, duration_days::text AS subject_to`

const coverageSubject = `COALESCE((SELECT c.estate_scope FROM agent_capability_state c
	      WHERE c.workspace_id = agent_capability_declaration.workspace_id AND c.id = agent_capability_declaration.capability_state_id), '') AS subject_name,
	  COALESCE((SELECT c.capability FROM agent_capability_state c
	      WHERE c.workspace_id = agent_capability_declaration.workspace_id AND c.id = agent_capability_declaration.capability_state_id), '') AS subject_kind,
	  '' AS subject_from, '' AS subject_to`

// auditChangeSubject: a hold is known by why it was placed, an operator by the
// email of their membership in this workspace.
const auditChangeSubject = `CASE kind
	    WHEN '` + AuditChangeHoldRelease + `' THEN COALESCE((SELECT h.reason FROM audit_legal_hold h
	      WHERE h.workspace_id = audit_governance_change.workspace_id AND h.id::text = audit_governance_change.target), '')
	    WHEN '` + AuditChangeUnsuspend + `' THEN COALESCE((SELECT u.email FROM users u
	      JOIN workspace_memberships m ON m.user_id = u.id AND m.workspace_id = audit_governance_change.workspace_id
	      WHERE u.id::text = audit_governance_change.target LIMIT 1), '')
	    WHEN '` + AuditChangeRetentionShorten + `' THEN target ELSE '' END AS subject_name,
	  '' AS subject_kind, COALESCE(payload->>'from_days', '') AS subject_from, COALESCE(payload->>'to_days', '') AS subject_to`

const agentChangeSubject = `CASE kind
	    WHEN '` + PendingRiskClassLower + `' THEN COALESCE((SELECT a.display_name FROM agent a
	      WHERE a.workspace_id = agent_pending_change.workspace_id AND a.id = agent_pending_change.subject_id), '')
	    WHEN '` + PendingClassificationLower + `' THEN COALESCE((SELECT COALESCE(NULLIF(r.name, ''), r.native_id) FROM cloud_resource r
	      WHERE r.workspace_id = agent_pending_change.workspace_id AND r.id = agent_pending_change.subject_id), '')
	    ELSE '' END AS subject_name,
	  '' AS subject_kind,
	  CASE kind
	    WHEN '` + PendingRiskClassLower + `' THEN COALESCE(payload->>'previous', '')
	    WHEN '` + PendingClassificationLower + `' THEN concat_ws(', ', NULLIF(payload->'previous'->>'sensitivity', ''),
	      CASE WHEN payload->'previous'->>'crown_jewel' = 'true' THEN 'crown_jewel' END)
	    ELSE concat_ws('=', payload->'previous'->>'key', payload->'previous'->>'value') END AS subject_from,
	  CASE kind
	    WHEN '` + PendingRiskClassLower + `' THEN COALESCE(payload->>'risk_class', '')
	    WHEN '` + PendingClassificationLower + `' THEN concat_ws(', ', NULLIF(payload->>'sensitivity', ''),
	      CASE WHEN payload->>'crown_jewel' = 'true' THEN 'crown_jewel' END)
	    ELSE concat_ws('=', payload->>'key', payload->>'value') END AS subject_to`

const containmentReleaseSubject = `COALESCE((SELECT s.identity_arn FROM agent_containment s
	      WHERE s.workspace_id = agent_containment_release_request.workspace_id AND s.id = agent_containment_release_request.containment_id), '') AS subject_name,
	  COALESCE((SELECT s.level FROM agent_containment s
	      WHERE s.workspace_id = agent_containment_release_request.workspace_id AND s.id = agent_containment_release_request.containment_id), '') AS subject_kind,
	  '' AS subject_from, '' AS subject_to`
