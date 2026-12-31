package integration

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/services"
)

// GET /reports/audit: one workspace's evidence, never another's; a broken
// audit log is reported as broken; the file's sha256 is in the audit log.
func TestAuditReport(t *testing.T) {
	e := agSetup(t)
	services.ResetHistorySchemaCache()
	a, b := e.gov("audit-report-a"), e.gov("audit-report-b")
	ctx := context.Background()
	now := time.Now().UTC()
	histSeedRuntime(t, a, now.Add(-2*time.Hour))
	campaign := func(ws uuid.UUID, name, status string, opened time.Time, closed *time.Time) uuid.UUID {
		id := uuid.New()
		p3exec(t, e.db, `INSERT INTO certification_campaigns (id, workspace_id, name, status, generated_at, closed_at, due_at, items_total, items_decided, items_revoked, export, created_at)
			VALUES (?, ?, ?, ?, ?, ?, now() - interval '1 hour', 3, 2, 1, '{}', ?)`, id, ws, name, status, opened, closed, opened)
		t.Cleanup(func() {
			e.db.Exec(`DELETE FROM certification_items WHERE campaign_id = ?`, id)
			e.db.Exec(`DELETE FROM certification_campaigns WHERE id = ?`, id)
		})
		return id
	}
	long := now.AddDate(0, 0, -200)
	open := campaign(a.ws, "Q4 agents", "active", now.AddDate(0, 0, -5), nil)
	campaign(a.ws, "A draft", "draft", now.AddDate(0, 0, -5), nil)
	campaign(a.ws, "Long closed", "closed", long, &long)
	campaign(b.ws, "B only", "active", now.AddDate(0, 0, -5), nil)
	p3exec(t, e.db, `INSERT INTO certification_items (campaign_id, workspace_id, subject_type, subject_id, decision, decided_at)
		VALUES (?, ?, 'user', gen_random_uuid(), 'revoke', now())`, open, a.ws)
	// Generated again after the window: it was open all the same.
	again := campaign(a.ws, "Q3 agents", "active", now.AddDate(0, 0, 2), nil)
	p3exec(t, e.db, `INSERT INTO certification_items (campaign_id, workspace_id, subject_type, subject_id, decision, created_at)
		VALUES (?, ?, 'user', gen_random_uuid(), 'pending', ?)`, again, a.ws, now.AddDate(0, 0, -20))
	bad := e.event(a.ws, a.author.String(), "thing.changed", "POST", "admin_change", now.Add(-time.Hour))

	svc := services.NewHistoryService(e.db)
	report := func(ws uuid.UUID) *services.AuditReport {
		t.Helper()
		r, err := svc.AuditReport(ctx, ws, now.AddDate(0, 0, -30), now.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	count := func(r *services.AuditReport, kind string) int64 {
		for _, k := range r.Records {
			if k.Kind == kind {
				return k.Count
			}
		}
		t.Fatalf("no %s", kind)
		return 0
	}
	r := report(a.ws)
	if count(r, "alert") != 2 || count(r, "containment") != 2 {
		t.Fatalf("records: %+v", r.Records)
	}
	if rv := r.AccessReviews; rv.Total != 2 || len(rv.Campaigns) != 2 || rv.Campaigns[0].Name != "Q4 agents" ||
		rv.Campaigns[1].Name != "Q3 agents" || !rv.Campaigns[1].OpenedAt.Before(now.AddDate(0, 0, -19)) ||
		!rv.Campaigns[0].Overdue || rv.Campaigns[0].RevocationsOpen != 1 {
		t.Fatalf("reviews: %+v", rv)
	}
	if !r.AuditLog.OK || r.AuditLog.RowsChecked == 0 {
		t.Fatalf("audit log: %+v", r.AuditLog)
	}
	if r.Window.To.After(time.Now()) {
		t.Fatalf("the window ends in the future: %v", r.Window)
	}
	if rb := report(b.ws); count(rb, "alert") != 0 || len(rb.AccessReviews.Campaigns) != 1 || rb.AccessReviews.Campaigns[0].Name != "B only" {
		t.Fatalf("B sees A's evidence: %+v", rb)
	}
	if _, err := svc.AuditReport(ctx, a.ws, now.AddDate(0, 0, -500), now); err == nil {
		t.Fatal("a 500-day window was accepted")
	}
	if _, err := svc.AuditReport(ctx, a.ws, now.AddDate(0, 0, 1), now.AddDate(0, 0, 2)); err == nil {
		t.Fatal("a future window was accepted")
	}

	// Over HTTP.
	reader := e.api.token(a.ws, a.author, a.authorMember, "governance:read")
	if code, out, _ := histCall(t, e.api, "GET", "/reports/audit", reader, nil); code != http.StatusOK ||
		out["data"].(map[string]any)["format"] != services.AuditReportFormat {
		t.Fatalf("json: %d %v", code, out)
	}
	if code, _, _ := histCall(t, e.api, "GET", "/reports/audit", e.api.token(a.ws, a.author, a.authorMember, "openid"), nil); code != http.StatusForbidden {
		t.Fatalf("without governance:read: %d", code)
	}
	if code, _, _ := histCall(t, e.api, "GET", "/reports/audit?format=pdf", reader, nil); code != http.StatusBadRequest {
		t.Fatalf("unknown format: %d", code)
	}
	code, _, rec := histCall(t, e.api, "GET", "/reports/audit?format=html", reader, nil)
	sum := sha256.Sum256(rec.Body.Bytes())
	hash := hex.EncodeToString(sum[:])
	if code != http.StatusOK || rec.Header().Get("X-Content-SHA256") != hash || !strings.Contains(rec.Body.String(), "Q4 agents") ||
		strings.Contains(rec.Body.String(), "B only") {
		t.Fatalf("html: %d %v", code, rec.Header())
	}
	var logged int64
	for deadline := time.Now().Add(10 * time.Second); logged == 0 && time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		e.db.Raw(`SELECT count(*) FROM audit_events WHERE workspace_id = ? AND action = 'history.audit_report_created' AND resource_id = ?`,
			a.ws.String(), hash).Scan(&logged)
	}
	if logged != 1 {
		t.Fatalf("the file's hash is in the audit log %d times", logged)
	}

	// Someone with database access alters an entry.
	e.superuser(`UPDATE audit_events SET action = 'nothing.happened' WHERE id = ?`, bad.ID)
	r = report(a.ws)
	page, err := r.HTML()
	if err != nil {
		t.Fatal(err)
	}
	if r.AuditLog.OK || !strings.Contains(string(page), "problem(s) found") {
		t.Fatalf("an altered audit log passed: %+v", r.AuditLog)
	}
}
