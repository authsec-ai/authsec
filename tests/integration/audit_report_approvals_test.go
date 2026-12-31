package integration

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/services"
)

// Every place a second-person decision or a break-glass is recorded has its
// own row, for one workspace and one window.
func TestAuditReportApprovals(t *testing.T) {
	e := agSetup(t)
	services.ResetHistorySchemaCache()
	a, b := e.gov("audit-appr-a"), e.gov("audit-appr-b")
	now := time.Now().UTC()
	in, before := now.Add(-time.Hour), now.AddDate(0, 0, -60)
	due := now.Add(24 * time.Hour)
	tables := []string{"pending_change", "agent_pending_change", "agent_detection_rule_version", "agent_alert_suppression",
		"audit_governance_change", "agent_capability_declaration", "agent_containment_release_request", "iga_gov_approval",
		"iga_gov_deployment", "iga_gov_session_revocation", "iga_gov_temp_grant", "iga_gov_runtime_version", "iga_gov_runtime_hold"}
	t.Cleanup(func() {
		for _, table := range tables {
			e.superuser(`DELETE FROM `+table+` WHERE workspace_id IN (?, ?)`, a.ws, b.ws)
		}
	})
	hash := strings.Repeat("a", 64)
	// seed writes one row of every kind: applied alone, or waiting.
	version := 0
	seed := func(g *p3Gov, at time.Time, alone bool) {
		t.Helper()
		version++
		var decidedAt, reviewDue *time.Time
		var decidedBy *uuid.UUID
		state := func(waiting, done string) string {
			if alone {
				return done
			}
			return waiting
		}
		if alone {
			decidedAt, reviewDue, decidedBy = &at, &due, &g.author
		}
		for _, kind := range []string{"exposure.accept", "remediation.apply"} {
			e.superuser(`INSERT INTO pending_change (workspace_id, kind, target_ref, state, requested_by, requested_at, expires_at, break_glass, review_due_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, g.ws, kind, uuid.NewString(), state("pending", "applied"), g.author, at, due, alone, reviewDue)
		}
		e.superuser(`INSERT INTO agent_pending_change (workspace_id, kind, subject_id, reason, requested_by, requested_at, state, decided_by, decided_at, break_glass, review_due_at)
			VALUES (?, 'agent_risk_class_lower', gen_random_uuid(), 'r', ?, ?, ?, ?, ?, ?, ?)`,
			g.ws, g.author, at, state("pending", "applied"), decidedBy, decidedAt, alone, reviewDue)
		e.superuser(`INSERT INTO agent_detection_rule_version (workspace_id, version_no, loosening, state, proposed_by, proposed_at, break_glass, review_due_at)
			VALUES (?, ?, '["x"]', ?, ?, ?, ?, ?)`, g.ws, version*2, state("proposed", "superseded"), g.author, at, alone, reviewDue)
		// A tightening needs no approval.
		e.superuser(`INSERT INTO agent_detection_rule_version (workspace_id, version_no, loosening, state, proposed_by, proposed_at)
			VALUES (?, ?, '[]', 'superseded', ?, ?)`, g.ws, version*2+1, g.author, at)
		e.superuser(`INSERT INTO agent_alert_suppression (workspace_id, identity_id, detection, reason, duration_days, state, requested_by, requested_at,
			starts_at, ends_at, break_glass, review_due_at) VALUES (?, gen_random_uuid(), 'D1', 'r', 1, ?, ?, ?, ?, ?, ?, ?)`,
			g.ws, state("proposed", "active"), g.author, at, decidedAt, reviewDue, alone, reviewDue)
		e.superuser(`INSERT INTO audit_governance_change (workspace_id, kind, target, reason, status, requested_by, requested_at, expires_at, break_glass, review_due_at)
			VALUES (?, 'retention_shorten', ?, 'r', ?, ?, ?, ?, ?, ?)`, g.ws, uuid.NewString(), state("pending", "applied"), g.author, at, due, alone, reviewDue)
		e.superuser(`INSERT INTO agent_capability_declaration (workspace_id, capability_state_id, reason, requested_by, requested_at, state, decided_by, decided_at, break_glass, review_due_at)
			VALUES (?, gen_random_uuid(), 'r', ?, ?, ?, ?, ?, ?, ?)`, g.ws, g.author, at, state("pending", "applied"), decidedBy, decidedAt, alone, reviewDue)
		e.superuser(`INSERT INTO agent_containment_release_request (workspace_id, containment_id, reason, state, requested_by, requested_at, decided_by, decided_at, break_glass, review_due_at)
			VALUES (?, gen_random_uuid(), 'r', ?, ?, ?, ?, ?, ?, ?)`, g.ws, state("pending", "approved"), g.author, at, decidedBy, decidedAt, alone, reviewDue)
		e.superuser(`INSERT INTO iga_gov_approval (workspace_id, version_id, decision, decided_by, channel, intent_hash, impact_hashes, plan_hashes, material_hashes, evidence_rev, expires_at, decided_at)
			VALUES (?, gen_random_uuid(), 'approve', ?, 'ui', 'h', '{}', '{}', '{}', 1, ?, ?)`, g.ws, g.author, due, at)
		var emergencyBy, approval *uuid.UUID
		id := uuid.New()
		reason := ""
		if alone {
			emergencyBy, reason = &g.author, "r"
		} else {
			approval = &id
		}
		e.superuser(`INSERT INTO iga_gov_deployment (workspace_id, version_id, plan_id, control_id, approval_id, emergency_by, emergency_reason, kind, delivery, created_at)
			VALUES (?, gen_random_uuid(), gen_random_uuid(), gen_random_uuid(), ?, ?, ?, 'undo', 'direct', ?)`, g.ws, approval, emergencyBy, reason, at)
		var doc, approved *string
		var issued, remove *time.Time
		if alone {
			until := at.Add(14 * time.Hour)
			doc, approved, issued, remove = &hash, &hash, &at, &until
		}
		e.superuser(`INSERT INTO iga_gov_session_revocation (workspace_id, connector_id, identity_account_id, account_id, role_id, role_arn, reason, emergency,
			policy_name, policy_arn, request_hash, state, requested_by, decided_by, decided_at, approved_request_hash, issued_before, remove_after, document_hash, created_at)
			VALUES (?, gen_random_uuid(), gen_random_uuid(), '111111111111', ?, 'arn', 'r', ?, 'p', 'arn', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			g.ws, uuid.NewString(), alone, hash, state("requested", "approved"), g.author, decidedBy, decidedAt, approved, issued, remove, doc, at)
		e.superuser(`INSERT INTO iga_gov_runtime_version (workspace_id, policy_id, version_no, intent, intent_hash, created_by, created_at)
			VALUES (?, gen_random_uuid(), 1, '{}', ?, ?, ?)`, g.ws, "sha256:"+hash, g.author, at)
		e.superuser(`INSERT INTO iga_gov_runtime_hold (workspace_id, decision_id, policy_id, version_id, agent_ref, human_user_id, tool, args_digest, idempotency_key, expires_at, created_at)
			VALUES (?, gen_random_uuid(), gen_random_uuid(), gen_random_uuid(), 'a', ?, 't', ?, ?, ?, ?)`, g.ws, g.author, "sha256:"+hash, uuid.NewString(), due, at)
		// Beside the grant asked for, one of an access policy, which needs no
		// second person.
		for _, policy := range []*uuid.UUID{nil, &id} {
			e.superuser(`INSERT INTO iga_gov_temp_grant (workspace_id, connector_id, identity_account_id, account_id, role_id, role_arn, actions, resources, reason,
				expires_at, policy_name, policy_arn, document_hash, request_hash, request_key, state, requested_by, policy_id, version_id, created_at)
				VALUES (?, gen_random_uuid(), gen_random_uuid(), '111111111111', ?, 'arn', '["s3:GetObject"]', '["*"]', 'r', ?, 'p', 'arn', ?, ?, ?, 'requested', ?, ?, ?, ?)`,
				g.ws, uuid.NewString(), at.Add(time.Hour), hash, hash, uuid.NewString(), g.author, policy, policy, at)
		}
	}
	seed(a, in, true)
	seed(a, in, false)
	seed(a, before, true)
	seed(b, in, true)

	svc := services.NewHistoryService(e.db)
	r, err := svc.AuditReport(context.Background(), a.ws, now.AddDate(0, 0, -30), now)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]services.AuditApprovals{}
	for _, k := range r.Approvals {
		got[k.Kind] = k
	}
	for _, c := range []struct {
		kind              string
		total, breakGlass int64
		noReview          bool
	}{
		{"settings_change", 2, 1, false}, {"remediation", 2, 1, false}, {"agent_change", 2, 1, false}, {"detection_rules", 2, 1, false},
		{"alert_suppression", 2, 1, false}, {"audit_change", 2, 1, false}, {"coverage_declaration", 2, 1, false},
		{"containment_release", 2, 1, false}, {"access_policy", 2, 0, false}, {"temporary_access", 2, 0, false},
		{"runtime_policy", 2, 0, false}, {"runtime_hold", 2, 0, false}, {"emergency_deployment", 1, 1, true},
		{"session_revocation", 2, 1, true},
	} {
		k := got[c.kind]
		if k.Status != services.AuditEvidencePresent || k.Total != c.total || k.BreakGlass != c.breakGlass ||
			k.Unreviewed != c.breakGlass || k.NoReviewRecord != c.noReview {
			t.Errorf("%s: %+v, want total %d, break-glass %d", c.kind, k, c.total, c.breakGlass)
		}
	}
	evidence := func(r *services.AuditReport, ref string) string {
		for _, c := range r.Controls {
			if c.Ref == ref {
				return c.Evidence
			}
		}
		t.Fatalf("no control %s", ref)
		return ""
	}
	if ev := evidence(r, "CC8.1"); ev != services.AuditEvidencePartial && ev != services.AuditEvidencePresent {
		t.Errorf("CC8.1 with change approvals: %s", ev)
	}
	// A held tool call alone is no evidence of change management.
	c := e.gov("audit-appr-c")
	e.superuser(`INSERT INTO agent_gateway_hold (workspace_id, gateway_id, subject_id, kind, resource_id, args_digest, state, created_at, expires_at)
		VALUES (?, gen_random_uuid(), 's', 'mcp_tool', 'r', ?, 'pending', ?, ?)`, c.ws, "sha256:"+hash, in, due)
	t.Cleanup(func() { e.superuser(`DELETE FROM agent_gateway_hold WHERE workspace_id = ?`, c.ws) })
	rc, err := svc.AuditReport(context.Background(), c.ws, now.AddDate(0, 0, -30), now)
	if err != nil {
		t.Fatal(err)
	}
	if ev := evidence(rc, "CC8.1"); ev != services.AuditEvidenceNoRecords {
		t.Errorf("CC8.1 with a held tool call only: %s", ev)
	}
}

// A date as the window's end includes that day; other times are used as given.
func TestAuditReportEndDateAndRowCap(t *testing.T) {
	e := agSetup(t)
	services.ResetHistorySchemaCache()
	a := e.gov("audit-window-a")
	now := time.Now().UTC()
	day := now.AddDate(0, 0, -10).Truncate(24 * time.Hour)
	histSeedRuntime(t, a, day.Add(12*time.Hour)) // two alerts on the last day
	reader := e.api.token(a.ws, a.author, a.authorMember, "governance:read")
	date := day.Format("2006-01-02")
	window := func(to string) (string, float64) {
		t.Helper()
		code, out, _ := histCall(t, e.api, "GET", "/reports/audit?from="+date+"&to="+to, reader, nil)
		if code != http.StatusOK {
			t.Fatalf("to=%s: %d %v", to, code, out)
		}
		data := out["data"].(map[string]any)
		alerts := -1.0
		for _, r := range data["records"].([]any) {
			if m := r.(map[string]any); m["kind"] == "alert" {
				alerts = m["count"].(float64)
			}
		}
		return data["window"].(map[string]any)["to"].(string), alerts
	}
	next := day.AddDate(0, 0, 1).Format(time.RFC3339)
	if to, alerts := window(date); to != next || alerts != 2 {
		t.Fatalf("to=%s: window ends %s with %v alerts, want %s with 2", date, to, alerts, next)
	}
	noon := day.Add(12 * time.Hour).Add(30 * time.Second).Format(time.RFC3339)
	if to, alerts := window(noon); to != noon || alerts != 1 {
		t.Fatalf("to=%s: window ends %s with %v alerts", noon, to, alerts)
	}
	code, _, rec := histCall(t, e.api, "GET", "/reports/audit?format=html&from="+date+"&to="+date, reader, nil)
	name := day.Format("20060102") + "-" + day.Format("20060102") + ".html"
	title := day.Format("2 Jan 2006") + " to " + day.Format("2 Jan 2006") + "</title>"
	if code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Disposition"), name) || !strings.Contains(rec.Body.String(), title) {
		t.Fatalf("file of one day: %d %v", code, rec.Header())
	}
	today := now.Format("2006-01-02")
	if code, out, _ := histCall(t, e.api, "GET", "/reports/audit?from="+today+"&to="+today, reader, nil); code != http.StatusOK {
		t.Fatalf("today: %d %v", code, out)
	}

	// The response measures say when the window holds more rows than they read.
	report := func() *services.AuditReport {
		t.Helper()
		r, err := services.NewHistoryService(e.db).AuditReport(context.Background(), a.ws, day, now)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	defer services.SetMetricRowCap(2)()
	for _, m := range report().Response {
		if m.Truncated {
			t.Errorf("%s: truncated with exactly the bound", m.ID)
		}
	}
	services.SetMetricRowCap(1)
	r := report()
	cut := map[string]bool{}
	for _, m := range r.Response {
		cut[m.ID] = m.Truncated
		if m.Truncated && m.Breakdown["alerts"] > 1 {
			t.Errorf("%s reads more than the bound: %v", m.ID, m.Breakdown)
		}
	}
	for _, id := range []string{services.SOCTimeToFirstAction, services.SOCTimeToContain, services.SOCUnprovenStops, services.SOCTimeToResolve} {
		if !cut[id] {
			t.Errorf("%s: a cut measure does not say so", id)
		}
	}
	page, err := r.HTML()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(page), "the rest was not counted") {
		t.Error("the page does not say a measure was cut")
	}
}
