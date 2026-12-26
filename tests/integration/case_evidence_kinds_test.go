package integration

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/services"
)

// caseCiting is ws's case holding an alert of detection.
func caseCiting(t *testing.T, db *gorm.DB, ws uuid.UUID, detection string) *services.AgentCaseView {
	t.Helper()
	svc := services.NewAgentCaseService(db)
	if _, err := svc.ClusterPending(context.Background(), ws); err != nil {
		t.Fatal(err)
	}
	var ids []uuid.UUID
	db.Raw(`SELECT ca.case_id FROM agent_case_alert ca JOIN agent_alert a ON a.workspace_id = ca.workspace_id AND a.id = ca.alert_id
	         WHERE a.workspace_id = ? AND a.detection = ?`, ws, detection).Scan(&ids)
	if len(ids) != 1 {
		t.Fatalf("%s alerts in cases: %d", detection, len(ids))
	}
	v, err := svc.Get(context.Background(), ws, ids[0])
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func recordStates(v *services.AgentCaseView) map[string]int {
	out := map[string]int{}
	for _, r := range v.EvidenceRecords {
		out[r.Kind+"/"+r.State]++
	}
	return out
}

// An alert about unexplained key usage cites usage records, not API calls: the
// case reads them from their own table, whatever its pins call them, and keeps
// them past retention.
func TestCaseReadsUsageRecordsByTheirOwnReader(t *testing.T) {
	db := igaDB(t)
	if ok, reason := services.AgentCasesStatus(db); !ok {
		t.Skipf("case schema not present: %s", reason)
	}
	a, b := p3NewGov(t, db, "case-usage-a"), p3NewGov(t, db, "case-usage-b")
	p3Audit(t, db, a.ws, b.ws)
	mv := newMemVault()
	t.Cleanup(services.SetModelProviderVault(mv))
	ctx, now := context.Background(), time.Now().UTC()
	minute := func(ago int) time.Time { return now.Add(-time.Duration(ago) * time.Minute).Truncate(time.Minute) }
	// The same key id in the same minutes in both workspaces; a colon in it.
	const key = "key:shared"
	for ws, requests := range map[uuid.UUID]int{a.ws: 3, b.ws: 9} {
		conn := w6Connection(t, db, mv, ws, a.author)
		for ago := 47; ago <= 50; ago++ {
			p3exec(t, db, `INSERT INTO model_provider_usage_minute (workspace_id, connection_id, provider, provider_key_id, bucket_start,
				resolution, requests, input_tokens, output_tokens) VALUES (?, ?, 'openai', ?, ?, '1m', ?, 100, 20)`, ws, conn, key, minute(ago), requests)
		}
		if _, err := services.NewUsageReconcileService(db).ReconcileWorkspace(ctx, ws); err != nil {
			t.Fatal(err)
		}
	}
	svc := services.NewAgentCaseService(db)
	v := caseCiting(t, db, a.ws, "USAGE-02")
	check := func(step string, v *services.AgentCaseView, want map[string]int) {
		t.Helper()
		if got := recordStates(v); fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("%s: records %v, want %v", step, got, want)
		}
	}
	check("fresh", v, map[string]int{"usage_reconciliation/held": 4})
	for _, r := range v.EvidenceRecords {
		if r.Usage == nil || r.Usage.ProviderRequests == nil || *r.Usage.ProviderRequests != 3 || r.Usage.KeyRef != key || len(r.AlertIDs) != 1 {
			t.Fatalf("workspace A's own record: %+v", r)
		}
	}
	if tot := v.EvidenceTotals; tot.Citations != 4 || tot.Records != 4 || tot.Calls != 0 || tot.Alerts[0].Occurrences != 4 {
		t.Fatalf("totals %+v", tot)
	}
	if b := v.ActivityBasis; b == nil || b.Cited != 0 || len(b.Unproven) != 0 {
		t.Fatalf("a usage record is not a call whose record is lost: %+v", b)
	}
	rows, scope, _, err := svc.Evidence(ctx, a.ws, v.ID, "", 0)
	if err != nil || len(rows) != 0 || scope.Reason == nil {
		t.Fatalf("no API call is made up for them, and the timeline says why it is empty: %d %v %v", len(rows), scope, err)
	}
	if _, err := svc.Get(ctx, b.ws, v.ID); err == nil {
		t.Fatal("another workspace read the case")
	}

	// Pins made before kinds were told apart: read as what they are, not
	// rewritten, and not doubled by pinning again.
	p3exec(t, db, `UPDATE agent_case_evidence SET source = 'cloudtrail' WHERE workspace_id = ?`, a.ws)
	pins := c5Count(t, db, `SELECT count(*) FROM agent_case_evidence WHERE workspace_id = ?`, a.ws)
	out, err := svc.Export(ctx, a.ws, v.ID, a.author)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out.Bundle), `"kind":"usage_reconciliation"`) || !strings.Contains(string(out.Bundle), `"source":"cloudtrail"`) ||
		!strings.Contains(string(out.Bundle), `"evidence_records":[`) {
		t.Fatalf("the export carries the records and what the pins were called: %s", out.Bundle)
	}
	if v = caseCiting(t, db, a.ws, "USAGE-02"); len(v.Evidence) != 4 {
		t.Fatalf("four records are four pins, not %d (first pin set: %d)", len(v.Evidence), pins)
	}
	check("old pins", v, map[string]int{"usage_reconciliation/held": 4})

	// Retention spares what a case rests on, under either label, and nothing else.
	p3exec(t, db, `INSERT INTO model_usage_reconciliation (workspace_id, provider, key_ref, minute, label) VALUES (?, 'openai', 'uncited', ?, 'observed')`,
		a.ws, minute(48))
	later := func() time.Time { return now.Add(31 * 24 * time.Hour) }
	if _, err := services.NewUsageReconcileService(db).WithClock(later).ReconcileWorkspace(ctx, a.ws); err != nil {
		t.Fatal(err)
	}
	if n := c5Count(t, db, `SELECT count(*) FROM model_usage_reconciliation WHERE workspace_id = ?`, a.ws); n != 4 {
		t.Fatalf("%d records left, want the four the case cites", n)
	}

	// One is explained later, one is lost, and an older one was pinned after it expired.
	at := v.EvidenceRecords
	p3exec(t, db, `UPDATE model_usage_reconciliation SET label = 'observed' WHERE workspace_id = ? AND id = ?`, a.ws, at[0].Usage.ID)
	p3exec(t, db, `DELETE FROM model_usage_reconciliation WHERE workspace_id = ? AND id = ?`, a.ws, at[1].Usage.ID)
	old := now.Add(-40 * 24 * time.Hour).Truncate(time.Minute).Format(time.RFC3339)
	p3exec(t, db, `INSERT INTO agent_case_evidence (workspace_id, case_id, source, event_id, alert_event_ref, pinned_by)
		VALUES (?, ?, 'cloudtrail', ?, jsonb_build_object('event_id', ?::text, 'time', ?::text, 'source', 'usage_reconciliation', 'name', 'outside_use'), 'system')`,
		a.ws, v.ID, "usage:openai:gone:"+old, "usage:openai:gone:"+old, old)
	check("states", caseCiting(t, db, a.ws, "USAGE-02"), map[string]int{"usage_reconciliation/held": 2, "usage_reconciliation/updated": 1,
		"usage_reconciliation/missing": 1, "usage_reconciliation/expired": 1})
}

// A model provider's address looked up with no gateway call is about a workload,
// not an identity, and a lookup is not a connection. Alerts stored before that
// named the workload by its id and said the provider was reached.
func TestCaseNamesTheWorkloadBehindUsageRecords(t *testing.T) {
	db := igaDB(t)
	if ok, reason := services.AgentCasesStatus(db); !ok {
		t.Skipf("case schema not present: %s", reason)
	}
	a, b := p3NewGov(t, db, "case-workload-a"), p3NewGov(t, db, "case-workload-b")
	p3Audit(t, db, a.ws, b.ws)
	ctx, workload := context.Background(), uuid.New()
	held := func(g *p3Gov, name string) {
		p3exec(t, db, `INSERT INTO cloud_workload (id, workspace_id, connector_id, runtime_kind, native_id, name, region)
			VALUES (?, ?, ?, 'lambda_function', ?, ?, 'us-east-1')`, workload, g.ws, g.conn, "arn:aws:lambda:us-east-1:111111111111:function:"+name, name)
	}
	held(a, "menu-writer")
	p3exec(t, db, `INSERT INTO agent_dns_lookup (workspace_id, connector_id, source, observed_at, src_ip, query_name, host_kind, provider,
		queries, holder_workload_id) VALUES (?, ?, 'route53', ?, '10.0.0.5', 'api.openai.com', 'provider', 'openai', 2, ?)`,
		a.ws, a.conn, time.Now().UTC().Add(-40*time.Minute).Truncate(time.Minute), workload)
	if _, err := services.NewUsageReconcileService(db).ReconcileWorkspace(ctx, a.ws); err != nil {
		t.Fatal(err)
	}
	v := caseCiting(t, db, a.ws, "USAGE-03")
	old := "Model provider reached around the gateway: workload " + workload.String() + " to openai"
	p3exec(t, db, `UPDATE agent_alert SET title = ?, subject_name = ? WHERE workspace_id = ?`, old, "workload "+workload.String()+" to openai", a.ws)
	p3exec(t, db, `UPDATE agent_case SET title = ? WHERE workspace_id = ? AND id = ?`, old, a.ws, v.ID)

	cases, alerts := services.NewAgentCaseService(db), services.NewAgentAlertService(db)
	says := func(step, title, subject string) {
		t.Helper()
		v = caseCiting(t, db, a.ws, "USAGE-03")
		rows, _, err := cases.List(ctx, a.ws, services.AgentCaseFilter{}, "", 50)
		if err != nil || len(rows) != 1 {
			t.Fatalf("%s: list %+v %v", step, rows, err)
		}
		al, err := alerts.Get(ctx, a.ws, v.Alerts[0].ID)
		if err != nil {
			t.Fatal(err)
		}
		for where, got := range map[string]string{"case": v.DisplayTitle, "list": rows[0].DisplayTitle, "its alert": v.Alerts[0].DisplayTitle,
			"alert": al.DisplayTitle} {
			if got != title {
				t.Fatalf("%s: the %s is called %q, want %q", step, where, got, title)
			}
		}
		if v.Title != old || al.Title != old {
			t.Fatalf("%s: a stored title changed: %q %q", step, v.Title, al.Title)
		}
		who := v.Attribution.Identities
		if len(who) != 1 || who[0].SubjectName != subject || who[0].ActorKind != agentruntime.ActorWorkload || who[0].WorkloadID == nil ||
			*who[0].WorkloadID != workload || al.SubjectName != subject || al.ActorKind != agentruntime.ActorWorkload {
			t.Fatalf("%s: who %+v, alert %q %q", step, who, al.SubjectName, al.ActorKind)
		}
	}
	hash := func() string {
		t.Helper()
		out, err := cases.Export(ctx, a.ws, v.ID, a.author)
		if err != nil {
			t.Fatal(err)
		}
		if s := string(out.Bundle); !strings.Contains(s, `"display_title":"A workload looked up OpenAI's address, with no call through AuthSec's gateway"`) {
			t.Fatalf("export: %s", s)
		}
		return out.SHA256
	}
	says("named", "menu-writer looked up OpenAI's address, with no call through AuthSec's gateway", "menu-writer")
	first := hash()

	// It leaves the inventory; another workspace's workload is never read for it.
	p3exec(t, db, `DELETE FROM cloud_workload WHERE workspace_id = ? AND id = ?`, a.ws, workload)
	held(b, "someone-elses")
	says("gone", "A workload no longer in the inventory looked up OpenAI's address, with no call through AuthSec's gateway",
		"a workload no longer in the inventory")
	if hash() != first {
		t.Fatal("an export doesn't change with the inventory")
	}

	p3exec(t, db, `UPDATE model_usage_reconciliation SET flow_bytes = 900 WHERE workspace_id = ?`, a.ws)
	says("traffic", "A workload no longer in the inventory sent traffic to OpenAI outside AuthSec's gateway", "a workload no longer in the inventory")
	p3exec(t, db, `DELETE FROM model_usage_reconciliation WHERE workspace_id = ?`, a.ws)
	says("record lost", "A workload no longer in the inventory looked up or reached OpenAI with no call through AuthSec's gateway",
		"a workload no longer in the inventory")
}

// How often a rule fired, the references its alert keeps and the calls behind
// them are different numbers; a GuardDuty finding is not a call.
func TestCaseEvidenceTotalsStayApart(t *testing.T) {
	db := igaDB(t)
	r := c4Setup(t, db)
	if ok, reason := services.AgentCasesStatus(db); !ok {
		t.Skipf("case schema not present: %s", reason)
	}
	w, other := c4NewWorld(t, db, "case-totals"), c4NewWorld(t, db, "case-totals-other")
	ws, ctx := w.g.ws, context.Background()
	r.set(ws, c4LeakedUser, agentruntime.Subject{IdentityID: uuid.New(), ConnectorID: w.g.conn, Label: agentruntime.LabelAgent, Name: "reader"})
	base := time.Now().UTC().Add(-40 * time.Minute).Truncate(time.Second)
	const reads = 60
	var batch []map[string]any
	for i := 0; i < reads; i++ {
		batch = append(batch, c4Rec(fmt.Sprintf("tot-%02d-%s", i, uuid.NewString()[:8]), base.Add(time.Duration(i)*time.Second), "secretsmanager.amazonaws.com",
			"GetSecretValue", c4Leaked(), map[string]any{"requestParameters": map[string]any{"secretId": "app/db"}}))
		if len(batch) == 20 {
			c5Post(t, w, batch...)
			batch = nil
		}
	}
	v := caseCiting(t, db, ws, "D1")
	var d1 services.AgentCaseAlertTotals
	for i, a := range v.Alerts {
		if a.Detection == "D1" {
			d1 = v.EvidenceTotals.Alerts[i]
		}
	}
	if d1.Occurrences != reads || d1.Citations != 50 || !d1.LimitReached || d1.OmittedAfter == nil || d1.OmittedBefore == nil ||
		!d1.OmittedAfter.Equal(base.Add(24*time.Second)) || !d1.OmittedBefore.Equal(base.Add((reads-25)*time.Second)) {
		t.Fatalf("60 reads, 50 kept, ten between them left out: %+v", d1)
	}
	if tot := v.EvidenceTotals; tot.Calls != tot.CallsHeld || tot.Calls < 50 || tot.Records != 0 {
		t.Fatalf("totals %+v", tot)
	}
	// The calls the rule matched, cited or not; in this workspace alone.
	ev := services.NewAgentEvidenceService(db)
	matched := func(ws uuid.UUID) int {
		t.Helper()
		items, _, err := ev.Tracking(ctx, ws, services.TrackingFilter{Alert: &d1.AlertID}, "", 200)
		if err != nil {
			t.Fatal(err)
		}
		return len(items)
	}
	if n := matched(ws); n != reads {
		t.Fatalf("%d calls matched, want %d", n, reads)
	}
	if n := matched(other.g.ws); n != 0 {
		t.Fatalf("another workspace's alert id matched %d calls", n)
	}

	// A throttled call is an error with a code of its own.
	model := func(code string) map[string]any {
		return c4Rec("thr-"+uuid.NewString()[:12], base, "bedrock.amazonaws.com", "Converse", c4Leaked(), map[string]any{"errorCode": code})
	}
	c5Post(t, w, model("ThrottlingException"), model("ValidationException"))
	for outcome, want := range map[string]int{"throttled": 1, "error": 2} {
		items, _, err := ev.Tracking(ctx, ws, services.TrackingFilter{AgentEvidenceFilter: services.AgentEvidenceFilter{Outcome: outcome}}, "", 200)
		if err != nil || len(items) != want {
			t.Fatalf("outcome %s: %d calls, want %d (%v)", outcome, len(items), want, err)
		}
	}

	// Ten refused calls cross a threshold once.
	var refused []map[string]any
	ident := c5Session("setup-run", c5CIKey, base.Add(-time.Hour))
	for i := 0; i < 10; i++ {
		refused = append(refused, c4Rec("ref-"+uuid.NewString()[:12], base.Add(time.Duration(i)*time.Second), "iam.amazonaws.com", "GetRole", ident,
			map[string]any{"errorCode": "AccessDenied"}))
	}
	c5Post(t, w, refused...)
	v = caseCiting(t, db, ws, "D5")
	for i, a := range v.Alerts {
		if tot := v.EvidenceTotals.Alerts[i]; a.Detection == "D5" && (tot.Occurrences != 1 || tot.Citations != 10 || tot.LimitReached) {
			t.Fatalf("one crossing, ten calls: %+v", tot)
		}
	}

	// A finding GuardDuty sent again says something else than when it was cited.
	first := time.Now().UTC().Add(-9 * time.Minute).Truncate(time.Millisecond)
	for _, at := range []time.Time{first, first.Add(4 * time.Minute)} {
		if code, body := c4Post(t, c4Engine(db), w.secret, c4GuardDuty("gd-"+ws.String()[:8], c4Account, c4LeakedKey, at, 8)); code != http.StatusAccepted {
			t.Fatalf("finding: %d %s", code, body)
		}
	}
	v = caseCiting(t, db, ws, "R-GUARDDUTY")
	if got := recordStates(v); got["guardduty/held"] != 1 || got["guardduty/updated"] != 1 {
		t.Fatalf("the finding as sent twice: %v", got)
	}
	for _, r := range v.EvidenceRecords {
		if r.Finding == nil || !strings.HasPrefix(r.Finding.FindingType, "UnauthorizedAccess") {
			t.Fatalf("finding %+v", r)
		}
	}
}
