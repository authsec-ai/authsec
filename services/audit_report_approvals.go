package services

import (
	"github.com/google/uuid"
	"gorm.io/gorm"
)

// The approvals section of the audit report: one row per place AuthSec records
// a decision that needs a second person (governance_approvals.go lists most of
// them). This file holds the rows of no IGA table.

const auditApprovalToolCall = "tool_call"

// auditApprovalSource is one row of the section.
type auditApprovalSource struct {
	kind, label, table string
	cols               []string
	// query answers state, n and, where the kind has them, changes,
	// break_glass and unreviewed; it binds workspace, from, to.
	query    string
	noReview bool
}

// auditSecondPersonSQL counts a table with break_glass and reviewed_at. date
// dates a request (a break-glass row is written when it is applied), changes
// says which rows authorise a change, only which rows need a second person.
func auditSecondPersonSQL(table, state, date, changes, only string) string {
	return `SELECT ` + state + ` AS state, count(*) AS n, count(*) FILTER (WHERE ` + changes + `) AS changes,
	               count(*) FILTER (WHERE break_glass) AS break_glass,
	               count(*) FILTER (WHERE break_glass AND reviewed_at IS NULL) AS unreviewed
	          FROM ` + table + ` WHERE workspace_id = ? AND ` + date + ` >= ? AND ` + date + ` < ? AND ` + only + ` GROUP BY 1`
}

var auditSecOpsApprovals = []auditApprovalSource{
	// pending_change also holds every remediation's approval and break-glass
	// (agent_remediation only carries the latest one), so the two rows split
	// it rather than count a remediation twice.
	{kind: "settings_change", label: "Changes to settings and accepted exposures",
		table: "pending_change", cols: []string{"kind", "state", "requested_at", "break_glass", "reviewed_at"},
		query: auditSecondPersonSQL("pending_change", "state", "requested_at", "true", "kind NOT LIKE 'remediation.%'")},
	{kind: "remediation", label: "Remediations of a finding or agent",
		table: "pending_change", cols: []string{"kind", "state", "requested_at", "break_glass", "reviewed_at"},
		query: auditSecondPersonSQL("pending_change", "state", "requested_at", "true", "kind LIKE 'remediation.%'")},
	{kind: "agent_change", label: "Lowering an agent's risk class or a resource's classification",
		table: "agent_pending_change", cols: []string{"state", "requested_at", "break_glass", "reviewed_at"},
		query: auditSecondPersonSQL("agent_pending_change", "state", "requested_at", "true", "true")},
	// A change that only tightens the rules needs no approval.
	{kind: "detection_rules", label: "Detection rules made less strict",
		table: "agent_detection_rule_version", cols: []string{"loosening", "state", "proposed_at", "break_glass", "reviewed_at"},
		query: auditSecondPersonSQL("agent_detection_rule_version", "state", "proposed_at", "true", "loosening <> '[]'::jsonb")},
	{kind: "alert_suppression", label: "Alert suppressions",
		table: "agent_alert_suppression", cols: []string{"state", "requested_at", "break_glass", "reviewed_at"},
		query: auditSecondPersonSQL("agent_alert_suppression", "state", "requested_at", "true", "true")},
	{kind: "audit_change", label: "Shorter audit retention, legal-hold releases and operator reinstatements",
		table: "audit_governance_change", cols: []string{"status", "requested_at", "break_glass", "reviewed_at"},
		query: auditSecondPersonSQL("audit_governance_change", "status", "requested_at", "true", "true")},
	{kind: "coverage_declaration", label: "Declared monitoring gaps",
		table: "agent_capability_declaration", cols: []string{"state", "requested_at", "break_glass", "reviewed_at"},
		query: auditSecondPersonSQL("agent_capability_declaration", "state", "requested_at", "true", "true")},
	{kind: "containment_release", label: "Releases of a containment",
		table: "agent_containment_release_request", cols: []string{"state", "requested_at", "break_glass", "reviewed_at"},
		query: auditSecondPersonSQL("agent_containment_release_request", "state", "requested_at", "true", "true")},
}

// auditApprovals counts the requests of w that need a second person.
func auditApprovals(tx *gorm.DB, ws uuid.UUID, p SchemaProbe, w MetricWindow) ([]AuditApprovals, error) {
	sources := []auditApprovalSource{{kind: auditApprovalToolCall, label: "Agent tool calls held for a person",
		table: "agent_gateway_hold", cols: []string{"state", "created_at"},
		query: `SELECT state, count(*) AS n FROM agent_gateway_hold
		         WHERE workspace_id = ? AND created_at >= ? AND created_at < ? GROUP BY state`}}
	sources = append(append(sources, auditIGAApprovals...), auditSecOpsApprovals...)
	out := make([]AuditApprovals, 0, len(sources))
	for _, s := range sources {
		a := AuditApprovals{Kind: s.kind, Label: s.label, Status: AuditEvidenceNotAvailable, States: map[string]int64{}, NoReviewRecord: s.noReview}
		if p.Has(s.table, s.cols...) {
			var rows []struct {
				State                              string
				N, Changes, BreakGlass, Unreviewed int64
			}
			if err := tx.Raw(s.query, ws, w.From, w.To).Scan(&rows).Error; err != nil {
				return nil, err
			}
			for _, r := range rows {
				a.States[r.State] += r.N
				a.Total += r.N
				a.changes += r.Changes
				a.BreakGlass += r.BreakGlass
				a.Unreviewed += r.Unreviewed
			}
			a.Status = auditEvidence(true, a.Total)
		}
		out = append(out, a)
	}
	return out, nil
}
