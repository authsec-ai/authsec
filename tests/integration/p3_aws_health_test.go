package integration

// AWS unified onboarding P3, health track (wt/CONTRACT-aws-health.md Part H):
// GET .../health from the P1 readiness readers (fake AWS here), Test
// connection end to end through the REAL stream ingest, its timeout, and
// GuardDuty sample findings (labelled TEST, no alert, case or delivery).
//
// Needs IGA_TEST_DSN (skipped otherwise).

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"

	platform "github.com/authsec-ai/authsec/controllers/platform"
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/services"
)

const p3hRole = "arn:aws:iam::111111111111:role/AuthSecCloudDiscovery-p3health"

// p3hProber is the end-to-end test's AWS side: it "makes" the call and
// "finds" it in CloudTrail.
type p3hProber struct{ generated, looked int }

func (p *p3hProber) Generate(context.Context, uuid.UUID, uuid.UUID, string) (string, string, error) {
	p.generated++
	return p3hRole, "req-p3h-1", nil
}

func (p *p3hProber) Recorded(context.Context, uuid.UUID, uuid.UUID, string, time.Time) (string, error) {
	p.looked++
	return "lookup-evt-1", nil
}

// p3hAPI serves the health routes (and the ingest) for one workspace.
func p3hAPI(t *testing.T, db *gorm.DB, ctl *platform.AgentRuntimeIngestController, ws uuid.UUID) *connectAPI {
	t.Helper()
	gin.SetMode(gin.TestMode)
	a := &connectAPI{t: t, ws: ws}
	eng := gin.New()
	eng.POST("/authsec/ingest/aws/events", ctl.IngestAWSEvents)
	g := eng.Group("/authsec/discovery")
	g.Use(func(c *gin.Context) {
		tenancy.Set(c, tenancy.Context{WorkspaceID: a.ws, PrincipalKind: "user"})
		c.Set("client_id", "console")
		c.Next()
	})
	g.GET("/aws/connectors/:id/health", ctl.GetAWSHealth)
	g.POST("/aws/connectors/:id/health/test", ctl.StartAWSConnectionTest)
	g.GET("/aws/connectors/:id/health/test", ctl.ListAWSConnectionTests)
	g.GET("/aws/connectors/:id/health/test/:tid", ctl.GetAWSConnectionTest)
	a.eng = eng
	return a
}

// p3hTestEvent is the test's CloudTrail record as EventBridge forwards it.
func p3hTestEvent(id, session, role string, at time.Time) map[string]any {
	ident := map[string]any{"type": "AssumedRole", "principalId": "AROAEXAMPLEP3H:" + session,
		"arn":       "arn:aws:sts::111111111111:assumed-role/" + role[strings.LastIndex(role, "/")+1:] + "/" + session,
		"accountId": c4Account, "accessKeyId": "ASIAEXAMPLEP3H00001",
		"sessionContext": map[string]any{"sessionIssuer": map[string]any{"type": "Role", "arn": role,
			"principalId": "AROAEXAMPLEP3H", "accountId": c4Account, "userName": role[strings.LastIndex(role, "/")+1:]},
			"attributes": map[string]any{"creationDate": at.Add(-time.Second).UTC().Format(time.RFC3339), "mfaAuthenticated": "false"}}}
	rec := c4Rec(id, at, "iam.amazonaws.com", "GetAccountSummary", ident, map[string]any{"readOnly": true})
	return c4Envelope(rec)
}

func p3hWorld(t *testing.T, db *gorm.DB, name string) (*p3Gov, string) {
	t.Helper()
	g := p3NewGov(t, db, name)
	p3exec(t, db, `UPDATE cloud_connector SET status = 'active', verified_at = now(),
	                 attrs = jsonb_build_object('regions', jsonb_build_array('us-east-1'), 'role_arn', ?::text)
	               WHERE workspace_id = ? AND id = ?`, p3hRole, g.ws, g.conn)
	_, secret, _, err := services.NewAgentRuntimeIngestService(db).EnableOrRotate(context.Background(), g.ws, g.conn, "admin", nil)
	if err != nil {
		t.Fatal(err)
	}
	return g, secret
}

func p3hNeedSchema(t *testing.T, db *gorm.DB) {
	t.Helper()
	connectSetup(t, db)
	if ok, reason := services.ConnectionTestStatus(db); !ok {
		t.Skipf("migration 455 not present: %s", reason)
	}
}

func TestP3AWSHealthUberXAndHealthy(t *testing.T) {
	db := igaDB(t)
	p3hNeedSchema(t, db)
	t.Setenv("AUTHSEC_AWS_TEMPLATE_BASE_URL", "https://authsec-templates.s3.us-east-1.amazonaws.com")
	t.Setenv(services.AgentEventIngestURLEnv, p1Endpoint)
	a, _ := p3hWorld(t, db, "p3h-health-a")
	b := p3NewGov(t, db, "p3h-health-b")

	fake := &p1FakeAWS{}
	t.Cleanup(services.SetMonitoringProbe(services.NewLiveMonitoringProbe(db, func(context.Context, uuid.UUID, uuid.UUID) (awsdiscovery.MonitoringAPI, error) {
		return fake, nil
	})))
	t.Cleanup(services.SetEventStreamStackProbe(p1Stacks{}))
	ctl := platform.NewAgentRuntimeIngestController(db)
	api := p3hAPI(t, db, ctl, a.ws)
	path := "/authsec/discovery/aws/connectors/" + a.conn.String() + "/health"

	// UberX: the stack is complete, the rule and destination are fine, NO trail.
	code, out := api.do("GET", path, nil, nil)
	if code != http.StatusOK {
		t.Fatalf("GET health: %d %v", code, out)
	}
	ct := dig(out, "data", "components", "cloudtrail")
	if dig(ct, "status") != "action_required" || dig(ct, "reason") != "cloudtrail_missing" || dig(ct, "action") != "configure_cloudtrail" ||
		dig(ct, "impact") == "" || dig(ct, "action_target", "parameter") != "CreateTrail" {
		t.Fatalf("cloudtrail component: %v", ct)
	}
	if dig(out, "data", "overall") != "action_required" || dig(out, "data", "next", "component") != "cloudtrail" {
		t.Fatalf("overall/next: %v %v", dig(out, "data", "overall"), dig(out, "data", "next"))
	}
	if dig(out, "data", "components", "eventbridge", "status") != "ready" || dig(out, "data", "components", "aws_access", "status") != "ready" ||
		dig(out, "data", "components", "enforcement", "status") != "not_selected" || dig(out, "data", "components", "remediation", "status") != "not_selected" ||
		dig(out, "data", "components", "guardduty", "status") != "not_selected" {
		t.Fatalf("components: %v", dig(out, "data", "components"))
	}
	for _, name := range services.HealthOrder {
		if s, _ := dig(out, "data", "components", name, "impact").(string); s == "" {
			t.Errorf("component %s has no impact", name)
		}
	}
	regs, _ := dig(out, "data", "diagnostics", "regions").([]any)
	if len(regs) == 0 || dig(regs[0], "trail", "logging") != false || dig(regs[0], "destination", "state") != "ACTIVE" ||
		dig(regs[0], "rule", "target_ok") != true || dig(out, "data", "diagnostics", "stream", "state") != "active" {
		t.Fatalf("diagnostics: %v", dig(out, "data", "diagnostics"))
	}
	stacks, _ := dig(out, "data", "diagnostics", "stacks").([]any)
	if len(stacks) == 0 {
		t.Fatalf("no stacks in diagnostics")
	}
	// No secret, hash or ExternalId anywhere in the answer.
	raw := strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(fmt.Sprint(out))), " "))
	for _, bad := range []string{"aev_", "secret_hash", "external_id"} {
		if strings.Contains(raw, bad) {
			t.Errorf("health answer contains %q", bad)
		}
	}

	// Healthy: a compatible trail. Everything verified, nothing arrived yet.
	fake.mu.Lock()
	fake.trails = []awsdiscovery.TrailFact{{ARN: "arn:aws:cloudtrail:us-east-1:111111111111:trail/main", Name: "main", HomeRegion: "us-east-1",
		Account: "111111111111", MultiRegion: true, GlobalEvents: true}}
	fake.mu.Unlock()
	t.Cleanup(services.SetMonitoringProbe(services.NewLiveMonitoringProbe(db, func(context.Context, uuid.UUID, uuid.UUID) (awsdiscovery.MonitoringAPI, error) {
		return fake, nil
	})))
	_, out = api.do("GET", path, nil, nil)
	if dig(out, "data", "overall") != "healthy" || dig(out, "data", "next") != nil ||
		dig(out, "data", "components", "cloudtrail", "status") != "ready" ||
		dig(out, "data", "components", "eventbridge", "reason") != "awaiting_first_event" ||
		dig(out, "data", "components", "eventbridge", "action") != "wait_for_events" {
		t.Fatalf("healthy: %v %v", dig(out, "data", "overall"), dig(out, "data", "components"))
	}

	// Another workspace never reads it.
	apiB := p3hAPI(t, db, ctl, b.ws)
	if code, _ := apiB.do("GET", path, nil, nil); code != http.StatusNotFound {
		t.Fatalf("B reading A's health: %d", code)
	}
}

func TestP3AWSConnectionTestEndToEndNoAlert(t *testing.T) {
	db := igaDB(t)
	p3hNeedSchema(t, db)
	c4Setup(t, db)
	t.Setenv(services.AgentEventIngestURLEnv, p1Endpoint)
	a, secret := p3hWorld(t, db, "p3h-test-a")
	b := p3NewGov(t, db, "p3h-test-b")
	fake := &p1FakeAWS{trails: []awsdiscovery.TrailFact{{ARN: "arn:aws:cloudtrail:us-east-1:111111111111:trail/main", Name: "main",
		HomeRegion: "us-east-1", Account: "111111111111", MultiRegion: true, GlobalEvents: true}}}
	t.Cleanup(services.SetMonitoringProbe(services.NewLiveMonitoringProbe(db, func(context.Context, uuid.UUID, uuid.UUID) (awsdiscovery.MonitoringAPI, error) {
		return fake, nil
	})))
	t.Cleanup(services.SetEventStreamStackProbe(p1Stacks{}))
	prober := &p3hProber{}
	t.Cleanup(services.SetConnectionTestProber(prober))
	ctl := platform.NewAgentRuntimeIngestController(db)
	api := p3hAPI(t, db, ctl, a.ws)
	base := "/authsec/discovery/aws/connectors/" + a.conn.String() + "/health/test"

	code, out := api.do("POST", base, nil, nil)
	if code != http.StatusAccepted || dig(out, "data", "status") != "running" || prober.generated != 1 {
		t.Fatalf("POST test: %d %v", code, out)
	}
	tid, _ := dig(out, "data", "id").(string)
	session, _ := dig(out, "data", "session_name").(string)
	if !strings.HasPrefix(session, "authsec-test-") || dig(out, "data", "destination_check", "label") != "synthetic" ||
		dig(out, "data", "destination_check", "result") != "passed" || dig(out, "data", "end_to_end", "label") != "end_to_end" {
		t.Fatalf("test view: %v", out)
	}
	stages, _ := dig(out, "data", "end_to_end", "stages").([]any)
	if len(stages) != 5 || dig(stages[0], "state") != "done" || dig(stages[0], "evidence", "aws_request_id") != "req-p3h-1" ||
		dig(stages[3], "state") != "pending" {
		t.Fatalf("stages after generate: %v", stages)
	}
	// One running test per connector.
	if code, out := api.do("POST", base, nil, nil); code != http.StatusConflict || !strings.Contains(fmt.Sprint(out), "connection_test_running") ||
		!strings.Contains(fmt.Sprint(out), tid) {
		t.Fatalf("second POST: %d %v", code, out)
	}
	// A read while it runs checks CloudTrail (optional stage).
	_, out = api.do("GET", base+"/"+tid, nil, nil)
	stages, _ = dig(out, "data", "end_to_end", "stages").([]any)
	if prober.looked != 1 || dig(stages[1], "state") != "done" || dig(stages[1], "evidence", "event_id") != "lookup-evt-1" {
		t.Fatalf("recorded_by_aws: %v", stages)
	}

	// The same session name from ANOTHER role never completes it.
	now := time.Now().UTC().Truncate(time.Second)
	if code, body := c4Post(t, c4Engine(db), secret, p3hTestEvent("p3h-other-"+uuid.NewString()[:8], session,
		"arn:aws:iam::111111111111:role/NotTheDiscoveryRole", now)); code != http.StatusAccepted {
		t.Fatalf("other role event: %d %s", code, body)
	}
	_, out = api.do("GET", base+"/"+tid, nil, nil)
	if dig(out, "data", "status") != "running" {
		t.Fatalf("another role completed the test: %v", out)
	}

	// The real test event through the stream ingest.
	evID := "p3h-evt-" + uuid.NewString()[:8]
	if code, body := c4Post(t, c4Engine(db), secret, p3hTestEvent(evID, session, p3hRole, now)); code != http.StatusAccepted {
		t.Fatalf("test event: %d %s", code, body)
	}
	_, out = api.do("GET", base+"/"+tid, nil, nil)
	stages, _ = dig(out, "data", "end_to_end", "stages").([]any)
	if dig(out, "data", "status") != "passed" || dig(out, "data", "end_to_end", "result") != "passed" ||
		dig(stages[2], "state") != "done" || dig(stages[3], "state") != "done" || dig(stages[3], "evidence", "event_id") != evID ||
		dig(stages[4], "state") != "done" {
		t.Fatalf("after the event: %v", out)
	}
	// Processed as any event (evidence kept), and NO alert: AuthSec's own read.
	if n := evCount(t, db, `SELECT count(*) FROM agent_evidence_event WHERE workspace_id = ? AND event_id = ?`, a.ws, evID); n != 1 {
		t.Errorf("evidence rows for the test event: %d", n)
	}
	if n := evCount(t, db, `SELECT count(*) FROM agent_alert WHERE workspace_id = ?`, a.ws); n != 0 {
		t.Errorf("the test read raised %d alert(s)", n)
	}
	// Health shows the last test.
	_, out = api.do("GET", "/authsec/discovery/aws/connectors/"+a.conn.String()+"/health", nil, nil)
	if dig(out, "data", "last_test", "id") != tid || dig(out, "data", "last_test", "status") != "passed" {
		t.Fatalf("health last_test: %v", dig(out, "data", "last_test"))
	}
	// Another workspace reads neither the test nor the list.
	apiB := p3hAPI(t, db, ctl, b.ws)
	if code, _ := apiB.do("GET", base+"/"+tid, nil, nil); code != http.StatusNotFound {
		t.Errorf("B reading A's test: %d", code)
	}
	if code, _ := apiB.do("POST", base, nil, nil); code != http.StatusNotFound {
		t.Errorf("B starting A's test: %d", code)
	}
	// B's own connector cannot read A's test id either.
	if code, _ := apiB.do("GET", "/authsec/discovery/aws/connectors/"+b.conn.String()+"/health/test/"+tid, nil, nil); code != http.StatusNotFound {
		t.Errorf("A's test under B's connector: %d", code)
	}
}

func TestP3AWSConnectionTestTimesOut(t *testing.T) {
	db := igaDB(t)
	p3hNeedSchema(t, db)
	a, _ := p3hWorld(t, db, "p3h-timeout-a")
	t.Cleanup(services.SetConnectionTestProber(&p3hProber{}))
	ctl := platform.NewAgentRuntimeIngestController(db)
	api := p3hAPI(t, db, ctl, a.ws)
	base := "/authsec/discovery/aws/connectors/" + a.conn.String() + "/health/test"
	code, out := api.do("POST", base, nil, nil)
	if code != http.StatusAccepted {
		t.Fatalf("POST: %d %v", code, out)
	}
	tid, _ := dig(out, "data", "id").(string)
	// Without a monitoring probe the destination check cannot be read.
	if dig(out, "data", "destination_check", "result") != "unable_to_verify" {
		t.Errorf("destination check without a probe: %v", dig(out, "data", "destination_check"))
	}
	// Nothing arrives; the deadline passes.
	p3exec(t, db, `UPDATE aws_connection_test SET deadline_at = now() - interval '1 minute' WHERE workspace_id = ? AND id = ?`, a.ws, tid)
	_, out = api.do("GET", base+"/"+tid, nil, nil)
	if dig(out, "data", "status") != "timed_out" || dig(out, "data", "end_to_end", "error", "code") != "not_received" ||
		dig(out, "data", "finished_at") == nil {
		t.Fatalf("timed out: %v", out)
	}
	// A new test can start.
	if code, out := api.do("POST", base, nil, nil); code != http.StatusAccepted {
		t.Fatalf("POST after timeout: %d %v", code, out)
	}
	code, out = api.do("GET", base, nil, nil)
	if list, _ := dig(out, "data").([]any); code != http.StatusOK || len(list) != 2 {
		t.Fatalf("list: %d %v", code, out)
	}
}

func TestP3GuardDutySampleFindingIsATest(t *testing.T) {
	db := igaDB(t)
	c4Setup(t, db)
	if ok, reason := services.ConnectionTestStatus(db); !ok {
		t.Skipf("P3 migrations not present: %s", reason)
	}
	a := c4NewWorld(t, db, "p3h-gd-a")
	eng := c4Engine(db)
	now := time.Now().UTC().Truncate(time.Second)
	fid := "gd-sample-" + uuid.NewString()[:8]
	gd := c4GuardDuty(fid, c4Account, "ASIAGENERATEDFINDING", now.Add(-time.Minute), 8)
	// GuardDuty's form: additionalInfo.value is a JSON string.
	gd["detail"].(map[string]any)["service"].(map[string]any)["additionalInfo"] = map[string]any{"value": `{"sample":true}`, "type": "default"}
	if code, body := c4Post(t, eng, a.secret, gd); code != http.StatusAccepted {
		t.Fatalf("sample finding: %d %s", code, body)
	}
	var rows []struct {
		Sample  bool
		AlertID *uuid.UUID
	}
	db.Raw(`SELECT sample, alert_id FROM agent_guardduty_finding WHERE workspace_id = ? AND finding_id = ?`, a.g.ws, fid).Scan(&rows)
	if len(rows) != 1 || !rows[0].Sample || rows[0].AlertID != nil {
		t.Fatalf("sample finding row %+v", rows)
	}
	for q, what := range map[string]string{
		`SELECT count(*) FROM agent_alert WHERE workspace_id = ?`:          "alerts",
		`SELECT count(*) FROM agent_case WHERE workspace_id = ?`:           "cases",
		`SELECT count(*) FROM agent_alert_delivery WHERE workspace_id = ?`: "Slack/SIEM deliveries",
		`SELECT count(*) FROM agent_containment WHERE workspace_id = ?`:    "containments",
	} {
		if n := evCount(t, db, q, a.g.ws); n != 0 {
			t.Errorf("a sample finding made %d %s", n, what)
		}
	}
	// Still delivery evidence: the GuardDuty heartbeat moved.
	if n := evCount(t, db, `SELECT count(*) FROM source_heartbeat WHERE workspace_id = ? AND source_ref = ?`,
		a.g.ws, services.GuardDutyHeartbeatRef(a.g.conn)); n != 1 {
		t.Errorf("guardduty heartbeat rows: %d", n)
	}
	// Listed, labelled TEST.
	list, err := services.ListGuardDutyFindings(context.Background(), db, a.g.ws, "", 10)
	if err != nil || len(list) != 1 || !list[0].Sample || list[0].Label == nil || *list[0].Label != "TEST" {
		t.Fatalf("listed: %v %+v", err, list)
	}
	// Control: a real finding still raises its alert.
	real := c4GuardDuty("gd-real-"+uuid.NewString()[:8], c4Account, "ASIAGENERATEDFINDING", now, 8)
	if code, body := c4Post(t, eng, a.secret, real); code != http.StatusAccepted {
		t.Fatalf("real finding: %d %s", code, body)
	}
	if _, ok := c4Alerts(t, db, a.g.ws)["R-GUARDDUTY"]; !ok {
		t.Errorf("a real finding raised no R-GUARDDUTY alert")
	}
}
