package services

import (
	"bytes"
	"context"
	_ "embed"
	"fmt"
	"html/template"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

// The audit report (GET /api/iga/v1/reports/audit): one document for an
// auditor over a window, built from what the other reports already compute.
// It holds counts and outcomes, never the records themselves: those stay
// behind the population report and the approved exports.
//
// It must not claim more than AuthSec recorded. A source that is missing is
// "not_available", never zero, and the control list says which evidence is in
// the report, not whether a control is met.

// AuditReportFormat names the JSON shape.
const AuditReportFormat = "authsec.audit-report/v1"

const (
	auditReportMaxRange  = 400 * 24 * time.Hour
	auditReportCampaigns = 200
	// auditHistoryRowCap is where VerifyChain stops reading snapshot rows.
	auditHistoryRowCap = 200000
)

// Evidence statuses of a section and of a control.
const (
	AuditEvidencePresent      = "present"       // recorded in the window
	AuditEvidencePartial      = "partial"       // some of a control's sections are present
	AuditEvidenceNoRecords    = "no_records"    // the source works; nothing was recorded
	AuditEvidenceNotAvailable = "not_available" // this deployment has no such source
)

// AuditReport is GET /reports/audit.
type AuditReport struct {
	Format        string                 `json:"format"`
	WorkspaceID   uuid.UUID              `json:"workspace_id"`
	WorkspaceName string                 `json:"workspace_name"`
	Window        MetricWindow           `json:"window"`
	GeneratedAt   time.Time              `json:"generated_at"`
	Controls      []AuditControl         `json:"controls"`
	Records       []PopulationKindStatus `json:"records"`
	AccessReviews AuditAccessReviews     `json:"access_reviews"`
	Approvals     []AuditApprovals       `json:"approvals"`
	Response      []MetricResult         `json:"response"`
	Posture       []MetricResult         `json:"posture"`
	PostureAsOf   time.Time              `json:"posture_as_of"`
	AuditLog      *AuditVerifyReport     `json:"audit_log"`
	History       *ChainVerification     `json:"history"`
	// HistoryTruncated: more snapshot rows than one verification reads.
	HistoryTruncated bool     `json:"history_truncated"`
	Limits           []string `json:"limits"`
}

// AuditControl is a control this report holds evidence for.
type AuditControl struct {
	Framework string   `json:"framework"`
	Ref       string   `json:"ref"`
	Topic     string   `json:"topic"`
	Sections  []string `json:"sections"`
	Evidence  string   `json:"evidence"`
}

// AuditAccessReviews lists the review campaigns that ran in the window.
type AuditAccessReviews struct {
	Status    string                `json:"status"`
	Total     int64                 `json:"total"`
	Campaigns []AuditReviewCampaign `json:"campaigns"`
}

// AuditReviewCampaign is a campaign as it stands when the report is made.
type AuditReviewCampaign struct {
	ID       uuid.UUID  `json:"id"`
	Name     string     `json:"name"`
	Status   string     `json:"status"`
	OpenedAt time.Time  `json:"opened_at"`
	DueAt    *time.Time `json:"due_at"`
	ClosedAt *time.Time `json:"closed_at"`
	Overdue  bool       `json:"overdue"`
	Items    int        `json:"items"`
	Decided  int        `json:"decided"`
	Kept     int        `json:"kept"`
	Revoked  int        `json:"revoked"`
	// RevocationsOpen are revoke decisions with no recorded execution.
	RevocationsOpen int `json:"revocations_open"`
}

// AuditApprovals counts one kind of second-person decision by its state.
type AuditApprovals struct {
	Kind   string           `json:"kind"`
	Label  string           `json:"label"`
	Status string           `json:"status"`
	Total  int64            `json:"total"`
	States map[string]int64 `json:"states"`
	// BreakGlass were applied by the requester alone; Unreviewed of them no
	// second person has reviewed since.
	BreakGlass int64 `json:"break_glass"`
	Unreviewed int64 `json:"unreviewed"`
	// NoReviewRecord: AuthSec records no review of this kind, so every
	// break-glass one counts as unreviewed.
	NoReviewRecord bool `json:"no_review_record,omitempty"`
	// changes are the records that are evidence of change authorisation.
	changes int64
}

// Report sections a control can point at.
const (
	auditSecChanges      = "access_changes"
	auditSecDecisions    = "access_decisions"
	auditSecExceptions   = "exceptions"
	auditSecAlerts       = "alerts"
	auditSecCases        = "cases"
	auditSecContainments = "containments"
	auditSecReviews      = "access_reviews"
	auditSecApprovals    = "approvals"
	auditSecAuditLog     = "audit_log"
)

var auditSectionOfKind = map[string]string{
	PopulationAccessChange: auditSecChanges, PopulationAccessDecision: auditSecDecisions, PopulationException: auditSecExceptions,
	PopulationAlert: auditSecAlerts, PopulationCase: auditSecCases, PopulationContainment: auditSecContainments,
}

// auditControls maps sections to the SOC 2 trust services criteria and the
// ISO/IEC 27001:2022 Annex A controls they are evidence for. Topics are our
// short names, not the standards' text.
var auditControls = []AuditControl{
	{Framework: "SOC 2", Ref: "CC6.1", Topic: "Logical access is restricted", Sections: []string{auditSecDecisions, auditSecExceptions}},
	{Framework: "SOC 2", Ref: "CC6.3", Topic: "Access is changed, reviewed and removed", Sections: []string{auditSecChanges, auditSecReviews}},
	{Framework: "SOC 2", Ref: "CC7.2", Topic: "Activity is monitored for anomalies", Sections: []string{auditSecAlerts}},
	{Framework: "SOC 2", Ref: "CC7.3", Topic: "Security events are evaluated", Sections: []string{auditSecAlerts, auditSecCases}},
	{Framework: "SOC 2", Ref: "CC7.4", Topic: "Incidents are responded to", Sections: []string{auditSecCases, auditSecContainments}},
	{Framework: "SOC 2", Ref: "CC8.1", Topic: "Changes are authorised", Sections: []string{auditSecChanges, auditSecApprovals}},
	{Framework: "ISO 27001", Ref: "A.5.15", Topic: "Access control", Sections: []string{auditSecDecisions, auditSecExceptions}},
	{Framework: "ISO 27001", Ref: "A.5.18", Topic: "Access rights", Sections: []string{auditSecChanges, auditSecReviews}},
	{Framework: "ISO 27001", Ref: "A.5.25", Topic: "Assessment of security events", Sections: []string{auditSecAlerts, auditSecCases}},
	{Framework: "ISO 27001", Ref: "A.5.26", Topic: "Response to incidents", Sections: []string{auditSecCases, auditSecContainments}},
	{Framework: "ISO 27001", Ref: "A.8.15", Topic: "Logging", Sections: []string{auditSecAuditLog}},
	{Framework: "ISO 27001", Ref: "A.8.16", Topic: "Monitoring activities", Sections: []string{auditSecAlerts}},
	{Framework: "ISO 27001", Ref: "A.8.32", Topic: "Change management", Sections: []string{auditSecChanges, auditSecApprovals}},
}

var auditReportLimits = []string{
	"This report covers what AuthSec recorded for this workspace. It is evidence for an audit, not an audit opinion or a certification.",
	"The control list shows where evidence was found. It does not say that a control is met.",
	"Counts are not the records. The population report and an approved export give each record with its SHA-256.",
	"Access reviews and approvals are shown as they stood when the report was made, not at the end of the window.",
	"A request is counted in the window it was made in. One applied without a second person is dated when it was applied, even if what it changes was asked for earlier.",
	"The audit log check shows that recorded entries were not altered. It cannot show that every action was recorded.",
}

func auditEvidence(available bool, n int64) string {
	switch {
	case !available:
		return AuditEvidenceNotAvailable
	case n == 0:
		return AuditEvidenceNoRecords
	}
	return AuditEvidencePresent
}

// controlsWith answers each control from the evidence its sections have.
func controlsWith(sections map[string]string) []AuditControl {
	out := make([]AuditControl, len(auditControls))
	for i, c := range auditControls {
		present, noRecords := 0, 0
		for _, s := range c.Sections {
			switch sections[s] {
			case AuditEvidencePresent:
				present++
			case AuditEvidenceNoRecords:
				noRecords++
			}
		}
		switch {
		case present == len(c.Sections):
			c.Evidence = AuditEvidencePresent
		case present > 0:
			c.Evidence = AuditEvidencePartial
		case noRecords > 0:
			c.Evidence = AuditEvidenceNoRecords
		default:
			c.Evidence = AuditEvidenceNotAvailable
		}
		out[i] = c
	}
	return out
}

// AuditReport builds the report for [from, to). A window that ends in the
// future is cut at now.
func (s *HistoryService) AuditReport(ctx context.Context, ws uuid.UUID, from, to time.Time) (*AuditReport, error) {
	now := s.now().UTC()
	from, to = from.UTC(), to.UTC()
	if to.After(now) {
		to = now
	}
	if !from.Before(to) {
		return nil, GovBadParam("from", "from must be before to, and not in the future.")
	}
	if to.Sub(from) > auditReportMaxRange {
		return nil, GovBadParam("to", "The window must be at most 400 days.")
	}
	out := &AuditReport{Format: AuditReportFormat, WorkspaceID: ws, Window: MetricWindow{From: from, To: to}, GeneratedAt: now, Limits: auditReportLimits}
	last := to.Add(-time.Microsecond) // the window's last instant, for the readers that include their end

	pop, err := s.Population(ctx, ws, from, to, nil, "", 1)
	if err != nil {
		return nil, err
	}
	out.Records = pop.Kinds
	err = tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		if err := tx.Raw(`SELECT name FROM workspaces WHERE id = ?`, ws).Scan(&out.WorkspaceName).Error; err != nil {
			return err
		}
		probe := newSchemaProbe(tx)
		if err := auditReviews(tx, ws, probe, out.Window, now, &out.AccessReviews); err != nil {
			return err
		}
		if out.Approvals, err = auditApprovals(tx, ws, probe, out.Window); err != nil {
			return err
		}
		v := probeSOC(probe)
		if probe.err != nil {
			return probe.err
		}
		cov, err := streamCoverage(tx, ws, probe, now)
		if err != nil {
			return err
		}
		for _, id := range SOCMetricIDs {
			m, err := socMetric(tx, ws, v, id, out.Window, now, cov)
			if err != nil {
				return err
			}
			out.Response = append(out.Response, m)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	posture, err := s.Posture(ctx, ws, &last)
	if err != nil {
		return nil, err
	}
	out.PostureAsOf = posture.AsOf
	for _, m := range posture.Metrics {
		m.Previous = nil // 30 days earlier, not the window before this one
		out.Posture = append(out.Posture, m)
	}
	// TENANT-EXEMPT: only passes the handle on; Verify opens a workspace transaction under RLS on it.
	if out.AuditLog, err = NewAuditGovService(s.db).Verify(ctx, ws, from, last); err != nil {
		return nil, err
	}
	if out.History, err = s.VerifyChain(ctx, ws, from, last); err != nil {
		return nil, err
	}
	out.HistoryTruncated = out.History.RowsChecked >= auditHistoryRowCap

	sections := map[string]string{
		auditSecReviews:  out.AccessReviews.Status,
		auditSecAuditLog: auditEvidence(true, out.AuditLog.RowsChecked+out.AuditLog.UnchainedRows),
	}
	for _, r := range out.Records {
		sections[auditSectionOfKind[r.Kind]] = auditEvidence(r.Status == MetricAvailable, r.Count)
	}
	// Change management is judged from the approvals of changes only: a held
	// tool call or an export is not a change.
	var changes int64
	known := false
	for _, a := range out.Approvals {
		changes += a.changes
		known = known || (a.Status != AuditEvidenceNotAvailable)
	}
	sections[auditSecApprovals] = auditEvidence(known, changes)
	out.Controls = controlsWith(sections)
	return out, nil
}

// auditReviews reads the campaigns open at some time in w; drafts never ran.
func auditReviews(tx *gorm.DB, ws uuid.UUID, p SchemaProbe, w MetricWindow, now time.Time, out *AuditAccessReviews) error {
	out.Campaigns = []AuditReviewCampaign{}
	if !p.Has("certification_campaigns", "generated_at", "closed_at") || !p.Has("certification_items", "revocation_executed_at") {
		out.Status = AuditEvidenceNotAvailable
		return nil
	}
	const in = ` FROM certification_campaigns c
		WHERE c.workspace_id = ? AND c.status <> 'draft' AND COALESCE(c.generated_at, c.created_at) < ?
		  AND (c.closed_at IS NULL OR c.closed_at >= ?)`
	if err := tx.Raw(`SELECT count(*)`+in, ws, w.To, w.From).Scan(&out.Total).Error; err != nil {
		return err
	}
	err := tx.Raw(`SELECT c.id, c.name, c.status, COALESCE(c.generated_at, c.created_at) AS opened_at, c.due_at, c.closed_at,
		       c.items_total AS items, c.items_decided AS decided, c.items_kept AS kept, c.items_revoked AS revoked,
		       (SELECT count(*) FROM certification_items i WHERE i.workspace_id = c.workspace_id AND i.campaign_id = c.id
		           AND i.decision = ? AND i.revocation_executed_at IS NULL) AS revocations_open`+in+
		` ORDER BY opened_at DESC, c.id LIMIT ?`, models.DecisionRevoke, ws, w.To, w.From, auditReportCampaigns).Scan(&out.Campaigns).Error
	for i, c := range out.Campaigns {
		out.Campaigns[i].Overdue = c.Status == models.CampaignStatusActive && c.DueAt != nil && c.DueAt.Before(now) && c.Decided < c.Items
	}
	out.Status = auditEvidence(true, out.Total)
	return err
}

// auditIGAApprovals are the second-person records of the history and of
// access governance. The rest are in audit_report_approvals.go, which names no
// IGA table.
var auditIGAApprovals = []auditApprovalSource{
	{kind: "history_change", label: "Exports, redactions and legal-hold releases",
		table: "iga_history_approval", cols: []string{"action", "state", "requested_at", "break_glass", "reviewed_at"},
		query: auditSecondPersonSQL("iga_history_approval", "state", "requested_at", "action <> 'bulk_export'", "true")},
	// A plan approval is stored as the decision, so it is dated by it;
	// proposals still waiting have no row here.
	{kind: "access_policy", label: "Access policy plan decisions (dated when decided)",
		table: "iga_gov_approval", cols: []string{"decision", "decided_at", "revoked_at"},
		query: `SELECT CASE WHEN revoked_at IS NOT NULL THEN 'revoked' WHEN decision = 'approve' THEN 'approved' ELSE 'rejected' END AS state,
		               count(*) AS n, count(*) AS changes
		          FROM iga_gov_approval WHERE workspace_id = ? AND decided_at >= ? AND decided_at < ? GROUP BY 1`},
	// Only the deployments made without an approval: the others are counted by
	// the plan decision above.
	{kind: "emergency_deployment", label: "Emergency undo or removal of an access control", noReview: true,
		table: "iga_gov_deployment", cols: []string{"emergency_by", "state", "created_at"},
		query: `SELECT state, count(*) AS n, count(*) AS changes, count(*) AS break_glass, count(*) AS unreviewed
		          FROM iga_gov_deployment WHERE workspace_id = ? AND created_at >= ? AND created_at < ? AND emergency_by IS NOT NULL
		         GROUP BY state`},
	{kind: "session_revocation", label: "Session revocations", noReview: true,
		table: "iga_gov_session_revocation", cols: []string{"emergency", "state", "created_at"},
		query: `SELECT state, count(*) AS n, count(*) AS changes, count(*) FILTER (WHERE emergency) AS break_glass,
		               count(*) FILTER (WHERE emergency) AS unreviewed
		          FROM iga_gov_session_revocation WHERE workspace_id = ? AND created_at >= ? AND created_at < ? GROUP BY state`},
}

/* ----------------------------------- page ----------------------------------- */

//go:embed iga_audit_report.html
var auditReportHTML string

var auditReportPage = template.Must(template.New("audit").Funcs(template.FuncMap{
	"day":  func(t time.Time) string { return t.UTC().Format("2 Jan 2006") },
	"when": func(t time.Time) string { return t.UTC().Format("2 Jan 2006 15:04 MST") },
	"dayp": func(t *time.Time) string {
		if t == nil {
			return "—"
		}
		return t.UTC().Format("2 Jan 2006")
	},
	"evidence": func(s string) string {
		switch s {
		case AuditEvidencePresent:
			return "Evidence found"
		case AuditEvidencePartial:
			return "Some evidence found"
		case AuditEvidenceNoRecords:
			return "Nothing recorded"
		}
		return "Not available"
	},
	"words":  func(s string) string { return strings.ReplaceAll(s, "_", " ") },
	"list":   func(s []string) string { return strings.ReplaceAll(strings.Join(s, ", "), "_", " ") },
	"metric": auditMetricText,
	"counts": func(m map[string]int64) string {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for i, k := range keys {
			keys[i] = fmt.Sprintf("%s: %d", strings.ReplaceAll(k, "_", " "), m[k])
		}
		return strings.Join(keys, ", ")
	},
}).Parse(auditReportHTML))

// auditMetricText is a metric's value for reading.
func auditMetricText(m MetricResult) string {
	if m.Status != MetricAvailable {
		return "Not available"
	}
	if m.Unit == "seconds" {
		if m.Median == nil {
			return "None in the window"
		}
		t := "median " + auditDuration(*m.Median)
		if m.P90 != nil {
			t += ", 90th percentile " + auditDuration(*m.P90)
		}
		return t
	}
	if m.Value != nil {
		if m.Unit == "ratio" {
			return strconv.FormatFloat(round2(*m.Value*100), 'f', -1, 64) + "%"
		}
		return strconv.FormatFloat(*m.Value, 'f', -1, 64)
	}
	if len(m.Breakdown) == 0 {
		return "No value"
	}
	keys := make([]string, 0, len(m.Breakdown))
	for k := range m.Breakdown {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for i, k := range keys {
		keys[i] = strings.ReplaceAll(k, "_", " ") + ": " + strconv.FormatFloat(m.Breakdown[k], 'f', -1, 64)
	}
	return strings.Join(keys, ", ")
}

func auditDuration(secs float64) string {
	switch {
	case secs < 120:
		return strconv.FormatFloat(round2(secs), 'f', -1, 64) + " s"
	case secs < 2*3600:
		return strconv.FormatFloat(round2(secs/60), 'f', -1, 64) + " min"
	case secs < 48*3600:
		return strconv.FormatFloat(round2(secs/3600), 'f', -1, 64) + " h"
	}
	return strconv.FormatFloat(round2(secs/86400), 'f', -1, 64) + " days"
}

// LastDay is a time on the last day the window covers (its end is excluded).
func (r *AuditReport) LastDay() time.Time { return r.Window.To.Add(-time.Microsecond) }

// HTML renders the report as one printable page without scripts or links to
// other files.
func (r *AuditReport) HTML() ([]byte, error) {
	var b bytes.Buffer
	err := auditReportPage.Execute(&b, r)
	return b.Bytes(), err
}
