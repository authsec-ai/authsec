package integration

// SecOps C1 (Connect, SPEC-authsec-iga-backend.md §6.1) against a real
// database, through the real routes and the real ingest path:
//   - the event stream's per-region delivery state (receiving / silent /
//     never_seen) and the connect step, written by the ingest per region;
//   - GuardDuty findings through the same ingest: accepted for the
//     connector's account, refused for another account, handed to the
//     GuardDuty sink once, recorded as their own source;
//   - the deploy block on the existing stream API carries no secret;
//   - a NEW connector gets a daily schedule at connect time, a reconnected
//     one keeps its own;
//   - backfill progress per connector;
//   - every read from a second workspace: 404 or nothing of the first's.
//
// Needs IGA_TEST_DSN (skipped otherwise).

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"

	platform "github.com/authsec-ai/authsec/controllers/platform"
	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/services"
)

type connectAPI struct {
	t   *testing.T
	eng *gin.Engine
	ws  uuid.UUID
}

func newConnectAPI(t *testing.T, db *gorm.DB, ingest *platform.AgentRuntimeIngestController, ws uuid.UUID) *connectAPI {
	gin.SetMode(gin.TestMode)
	a := &connectAPI{t: t, ws: ws}
	eng := gin.New()
	eng.POST("/authsec/ingest/aws/events", ingest.IngestAWSEvents)
	g := eng.Group("/authsec/discovery")
	g.Use(func(c *gin.Context) {
		if a.ws != uuid.Nil {
			tenancy.Set(c, tenancy.Context{WorkspaceID: a.ws, PrincipalKind: "user"})
		}
		c.Set("client_id", "console")
		c.Next()
	})
	g.GET("/aws/connectors/:id/event-stream", ingest.GetEventStream)
	g.GET("/aws/connectors/:id/event-stream/template", ingest.GetEventStreamTemplate)
	iga := eng.Group("/api/iga/v1")
	iga.Use(func(c *gin.Context) {
		if a.ws != uuid.Nil {
			tenancy.Set(c, tenancy.Context{WorkspaceID: a.ws, PrincipalKind: "user"})
		}
		c.Next()
	})
	pass := func(c *gin.Context) { c.Next() }
	platform.RegisterAgentEvidenceRoutes(iga, platform.NewAgentEvidenceControllerWith(db), pass, pass, pass, pass)
	a.eng = eng
	return a
}

func (a *connectAPI) do(method, path string, body []byte, header map[string]string) (int, map[string]any) {
	a.t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range header {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	a.eng.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func connectSetup(t *testing.T, db *gorm.DB) {
	t.Helper()
	if ok, reason := services.AWSConnectStatus(db); !ok {
		t.Skipf("migrations 170/250/251 not present: %s", reason)
	}
	if ok, reason := services.AgentRuntimeStatus(db); !ok {
		t.Skipf("agent runtime schema not present: %s", reason)
	}
}

func ctEvent(account, busRegion, eventID string, at time.Time) []byte {
	return []byte(fmt.Sprintf(`{"version":"0","id":%q,"detail-type":"AWS API Call via CloudTrail","source":"aws.s3",
		"account":%q,"region":%q,"time":%q,
		"detail":{"eventID":%q,"eventTime":%q,"eventSource":"s3.amazonaws.com","eventName":"ListBuckets",
		"eventType":"AwsApiCall","recipientAccountId":%q,"awsRegion":%q,
		"userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::%s:user/c1"}}}`,
		uuid.NewString(), account, busRegion, at.Format(time.RFC3339), eventID, at.Format(time.RFC3339), account, busRegion, account))
}

func gdFinding(envAccount, findingAccount, id, region string) []byte {
	return []byte(fmt.Sprintf(`{"version":"0","id":%q,"detail-type":"GuardDuty Finding","source":"aws.guardduty",
		"account":%q,"region":%q,"time":"2026-11-27T10:00:00Z",
		"detail":{"id":%q,"accountId":%q,"region":%q,"type":"Recon:IAMUser/MaliciousIPCaller","severity":5,"updatedAt":"2026-11-27T10:00:00Z"}}`,
		id, envAccount, region, id, findingAccount, region))
}

type gdRecorder struct {
	mu  sync.Mutex
	ids map[uuid.UUID][]string
}

func (r *gdRecorder) sink(_ context.Context, ws, _ uuid.UUID, fs []services.GuardDutyFinding) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, f := range fs {
		r.ids[ws] = append(r.ids[ws], f.EventID)
	}
	return nil
}

func (r *gdRecorder) of(ws uuid.UUID) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.ids[ws]...)
}

func TestAWSConnectStreamDeliveryGuardDutyAndIsolation(t *testing.T) {
	db := igaDB(t)
	connectSetup(t, db)
	agentruntime.ResetSinks()
	t.Cleanup(agentruntime.ResetSinks)
	rec := &gdRecorder{ids: map[uuid.UUID][]string{}}
	services.SetGuardDutyFindingSink(rec.sink)
	t.Cleanup(func() { services.SetGuardDutyFindingSink(nil) })
	t.Setenv("AUTHSEC_AWS_TEMPLATE_BASE_URL", "https://authsec-templates.s3.us-east-1.amazonaws.com")
	t.Setenv(services.AgentEventIngestURLEnv, "https://app.example.test/authsec/ingest/aws/events")

	a := p3NewGov(t, db, "c1-a")
	b := p3NewGov(t, db, "c1-b")
	const acct = "111111111111"
	// A scans eu-west-1 and us-west-2: expected = those plus us-east-1.
	p3exec(t, db, `UPDATE cloud_connector SET attrs = '{"regions":["eu-west-1","us-west-2"]}'::jsonb WHERE workspace_id = ? AND id = ?`, a.ws, a.conn)
	t.Cleanup(func() {
		for _, ws := range []uuid.UUID{a.ws, b.ws} {
			db.Exec(`DELETE FROM source_heartbeat WHERE workspace_id = ?`, ws)
			db.Exec(`DELETE FROM agent_event_seen WHERE workspace_id = ?`, ws)
			db.Exec(`DELETE FROM agent_event_stream WHERE workspace_id = ?`, ws)
		}
	})

	ingestSvc := services.NewAgentRuntimeIngestService(db)
	ctl := platform.NewAgentRuntimeIngestController(db).WithService(ingestSvc)
	ctx := context.Background()
	_, secretA, _, err := ingestSvc.EnableOrRotate(ctx, a.ws, a.conn, "a-admin", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, secretB, _, err := ingestSvc.EnableOrRotate(ctx, b.ws, b.conn, "b-admin", nil)
	if err != nil {
		t.Fatal(err)
	}
	apiA := newConnectAPI(t, db, ctl, a.ws)
	apiB := newConnectAPI(t, db, ctl, b.ws)
	post := func(secret string, body []byte) (int, map[string]any) {
		return apiA.do("POST", "/authsec/ingest/aws/events", body, map[string]string{services.AgentEventSecretHeader: secret})
	}

	// Before anything arrives: every expected region never_seen, step pending.
	code, out := apiA.do("GET", "/authsec/discovery/aws/connectors/"+a.conn.String()+"/event-stream", nil, nil)
	if code != http.StatusOK {
		t.Fatalf("GET stream: %d %v", code, out)
	}
	if step := dig(out, "data", "delivery", "step"); step != services.StreamStepPending {
		t.Fatalf("step before delivery %v", step)
	}

	now := time.Now().UTC().Truncate(time.Second)
	for _, region := range []string{"us-east-1", "eu-west-1"} {
		if code, out := post(secretA, ctEvent(acct, region, "c1-"+region+"-"+uuid.NewString()[:8], now.Add(-time.Minute))); code != http.StatusAccepted {
			t.Fatalf("event from %s: %d %v", region, code, out)
		}
	}
	// A GuardDuty finding of A's account, delivered twice (an EventBridge
	// retry), and a member account's finding (refused).
	gid := uuid.NewString()
	for i := 0; i < 2; i++ {
		if code, out := post(secretA, gdFinding(acct, acct, gid, "eu-west-1")); code != http.StatusAccepted {
			t.Fatalf("GuardDuty finding %d: %d %v", i, code, out)
		}
	}
	if code, _ := post(secretA, gdFinding(acct, "999999999999", uuid.NewString(), "eu-west-1")); code != http.StatusForbidden {
		t.Fatalf("a member account's finding: %d, want 403", code)
	}
	if got := rec.of(a.ws); len(got) != 1 || got[0] != "guardduty:"+gid+":2026-11-27T10:00:00Z" {
		t.Fatalf("GuardDuty sink got %v, want the finding once", got)
	}
	// A's secret cannot speak for B, and B's sink saw nothing.
	if got := rec.of(b.ws); len(got) != 0 {
		t.Fatalf("B's workspace received %v", got)
	}

	code, out = apiA.do("GET", "/authsec/discovery/aws/connectors/"+a.conn.String()+"/event-stream?launch_region=eu-west-1", nil, nil)
	if code != http.StatusOK {
		t.Fatalf("GET stream: %d %v", code, out)
	}
	if st := dig(out, "data", "state"); st != services.AgentEventStreamActive {
		t.Errorf("the view's own fields stay at the top level: state %v", st)
	}
	regions := map[string]string{}
	for _, r := range dig(out, "data", "delivery", "regions").([]any) {
		m := r.(map[string]any)
		regions[m["region"].(string)] = m["state"].(string)
	}
	if regions["us-east-1"] != "receiving" || regions["eu-west-1"] != "receiving" || regions["us-west-2"] != "never_seen" {
		t.Fatalf("regions %v", regions)
	}
	if step := dig(out, "data", "delivery", "step"); step != services.StreamStepPartial {
		t.Errorf("step %v, want partial (us-west-2 never seen)", step)
	}
	gd, _ := dig(out, "data", "delivery", "guardduty").([]any)
	if len(gd) != 1 || gd[0].(map[string]any)["region"] != "eu-west-1" {
		t.Errorf("GuardDuty regions %v", gd)
	}
	// Heartbeats: one per region and kind, with no silence threshold (no COV-01 per region).
	if n := evCount(t, db, `SELECT count(*) FROM source_heartbeat WHERE workspace_id = ? AND source_ref LIKE ? AND silent_after_seconds IS NULL`,
		a.ws, services.HeartbeatRef(a.conn)+"/region/%"); n != 3 {
		t.Errorf("per-region heartbeats %d, want 3 (2 stream + 1 GuardDuty)", n)
	}
	if n := evCount(t, db, `SELECT count(*) FROM source_heartbeat WHERE workspace_id = ? AND source_kind = 'aws_guardduty'`, a.ws); n != 1 {
		t.Errorf("GuardDuty heartbeat %d", n)
	}
	// Deploy links: present, no secret, in the asked launch region.
	ss := dig(out, "data", "deploy", "stackset", "quick_create_url")
	link, _ := ss.(string)
	if !strings.HasPrefix(link, "https://eu-west-1.console.aws.amazon.com/") || strings.Contains(link, "aev_") ||
		strings.Contains(link, "EventSecret") {
		t.Fatalf("StackSet link %q", link)
	}
	if raw, _ := json.Marshal(out); strings.Contains(string(raw), secretA) {
		t.Fatal("the secret appears in GET .../event-stream")
	}
	if code, _ := apiA.do("GET", "/authsec/discovery/aws/connectors/"+a.conn.String()+"/event-stream?launch_region=us-gov-west-1", nil, nil); code != http.StatusUnprocessableEntity {
		t.Errorf("GovCloud launch region: %d", code)
	}
	code, out = apiA.do("GET", "/authsec/discovery/aws/connectors/"+a.conn.String()+"/event-stream/template?variant=stackset", nil, nil)
	if code != http.StatusOK || dig(out, "data", "variant") != "stackset" {
		t.Fatalf("stackset template: %d %v", code, dig(out, "data", "variant"))
	}

	// ---- Isolation: A cannot read B's stream, its delivery or its template.
	for _, p := range []string{"/event-stream", "/event-stream/template?variant=stackset"} {
		if code, _ := apiA.do("GET", "/authsec/discovery/aws/connectors/"+b.conn.String()+p, nil, nil); code != http.StatusNotFound {
			t.Errorf("A reading B's %s: %d, want 404", p, code)
		}
	}
	// B's delivery shows nothing of A's.
	code, out = apiB.do("GET", "/authsec/discovery/aws/connectors/"+b.conn.String()+"/event-stream", nil, nil)
	if code != http.StatusOK {
		t.Fatalf("B GET: %d", code)
	}
	for _, r := range dig(out, "data", "delivery", "regions").([]any) {
		if st := r.(map[string]any)["state"]; st != "never_seen" {
			t.Errorf("B shows A's delivery: %v", r)
		}
	}
	if gd, _ := dig(out, "data", "delivery", "guardduty").([]any); len(gd) != 0 {
		t.Errorf("B shows A's GuardDuty: %v", gd)
	}
	// B's secret delivers into B only.
	if code, _ := post(secretB, ctEvent(acct, "ap-south-1", "c1-b-"+uuid.NewString()[:8], now)); code != http.StatusAccepted {
		t.Fatalf("B's event: %d", code)
	}
	if n := evCount(t, db, `SELECT count(*) FROM source_heartbeat WHERE workspace_id = ? AND source_ref LIKE '%/region/ap-south-1'`, a.ws); n != 0 {
		t.Error("B's delivery reached A's heartbeats")
	}
	if n := evCount(t, db, `SELECT count(*) FROM source_heartbeat WHERE workspace_id = ? AND source_ref = ?`, b.ws,
		services.RegionHeartbeatRef(b.conn, "ap-south-1")); n != 1 {
		t.Error("B's delivery not recorded under B")
	}
}

func TestAWSConnectDefaultScheduleNewConnectorsOnly(t *testing.T) {
	db := igaDB(t)
	connectSetup(t, db)
	ctx := context.Background()
	wsA := newWorkspace(t, db, "ws-c1-sched-a")
	wsB := newWorkspace(t, db, "ws-c1-sched-b")
	defer cleanConnectors(t, db, wsA)
	defer cleanConnectors(t, db, wsB)

	svc, _ := newOnboarding(db, okVerifier())
	c, created, err := svc.Onboard(ctx, wsA, validInput(mustMint(t, wsA)), "admin")
	if err != nil || !created {
		t.Fatalf("onboard: %v %v", created, err)
	}
	steps := services.ConnectSteps(ctx, db, nil, wsA, c.ID)
	if steps.ScanSchedule == nil || !steps.ScanSchedule.Enabled || steps.ScanSchedule.IntervalMinutes != 360 || !steps.ScansScheduled {
		t.Fatalf("a new connector must be scanned every 6 hours: %+v", steps.ScanSchedule)
	}
	if steps.ScanSchedule.NextDueAt == nil || time.Until(*steps.ScanSchedule.NextDueAt) < 5*time.Hour {
		t.Errorf("first scheduled scan one interval out: %v", steps.ScanSchedule.NextDueAt)
	}
	if !strings.Contains(steps.ScanScheduleNote, "scheduled") {
		t.Errorf("note %q", steps.ScanScheduleNote)
	}

	// The admin turns it off; reconnecting the same account keeps it off.
	sched := services.NewAWSScanScheduleService(db, svc)
	if _, _, err := sched.Put(ctx, wsA, c.ID, false, nil, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, created, err := svc.Onboard(ctx, wsA, validInput(mustMint(t, wsA)), "admin"); err != nil || created {
		t.Fatalf("reconnect: created=%v %v", created, err)
	}
	if v, _ := sched.Get(ctx, wsA, c.ID); v.Enabled {
		t.Fatal("a reconnect must not change an existing connector's schedule")
	}
	// An existing connector without a schedule row: EnableDefault is the
	// connect-time path only; it never runs for it outside Onboard's create.
	if _, changed, err := services.EnableDefaultScanSchedule(ctx, db, wsA, c.ID, "admin"); err != nil || changed {
		t.Fatalf("an existing row is never overwritten: changed=%v %v", changed, err)
	}
	steps = services.ConnectSteps(ctx, db, nil, wsA, c.ID)
	if steps.ScansScheduled || !strings.Contains(steps.ScanScheduleNote, "PUT /authsec/discovery/aws/connectors/") {
		t.Errorf("an off schedule says how to turn it on: %+v", steps)
	}

	// Isolation: B reading A's connector sees no schedule of A's.
	if bs := services.ConnectSteps(ctx, db, nil, wsB, c.ID); bs.ScanSchedule == nil || bs.ScanSchedule.Enabled ||
		bs.ScanSchedule.NextDueAt != nil {
		t.Errorf("B sees A's schedule: %+v", bs.ScanSchedule)
	}
}

func TestAWSConnectBackfillProgressPerConnector(t *testing.T) {
	db := igaDB(t)
	connectSetup(t, db)
	evSetup(t, db)
	a := p3NewGov(t, db, "c1-bf-a")
	b := p3NewGov(t, db, "c1-bf-b")
	ctx := context.Background()
	day := time.Now().UTC().Add(-72 * time.Hour).Truncate(24 * time.Hour)
	rec := func(id string, at time.Time) map[string]any {
		return map[string]any{"eventID": id, "eventName": "ListBuckets", "eventSource": "s3.amazonaws.com",
			"eventTime": at.Format(time.RFC3339), "recipientAccountId": "111111111111", "awsRegion": "us-east-1",
			"userIdentity": map[string]any{"type": "IAMUser", "arn": "arn:aws:iam::111111111111:user/x"}}
	}
	file := func(recs ...map[string]any) []byte {
		raw, _ := json.Marshal(map[string]any{"Records": recs})
		var gz bytes.Buffer
		zw := gzip.NewWriter(&gz)
		_, _ = zw.Write(raw)
		_ = zw.Close()
		return gz.Bytes()
	}
	key := func(region string, d time.Time, name string) string {
		return "AWSLogs/111111111111/CloudTrail/" + region + "/" + d.Format("2006/01/02") + "/111111111111_CloudTrail_" +
			region + "_" + d.Add(time.Hour).Format("20060102T1504Z") + "_" + name + ".json.gz"
	}
	bucket := &evBucket{objects: map[string][]byte{
		key("us-east-1", day, "a"):                   file(rec("c1bf-1", day.Add(30*time.Minute))),
		key("eu-west-1", day.Add(24*time.Hour), "b"): file(rec("c1bf-2", day.Add(25*time.Hour))),
	}}
	locate := func(_ context.Context, ws, conn uuid.UUID, account string) (services.TrailBucketAPI, services.TrailLocation, error) {
		return bucket, services.TrailLocation{Bucket: "trail", AccountID: account}, nil
	}
	svc := services.NewTrailBackfillService(db, locate)
	bf, err := svc.Request(ctx, a.ws, a.conn, a.author, day, day.Add(48*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if bf.Percent != nil || bf.UnitsTotal != 0 {
		t.Errorf("queued backfill: no progress yet: %+v", bf)
	}
	if ran, err := svc.Run(ctx, a.ws, bf.ID); err != nil || !ran {
		t.Fatalf("run: %v %v", ran, err)
	}
	var row struct {
		UnitsTotal  int
		UnitsDone   int
		ProgressRef string
		ProgressAt  *time.Time
	}
	if err := db.Raw(`SELECT units_total, units_done, progress_ref, progress_at FROM agent_trail_backfill WHERE workspace_id = ? AND id = ?`,
		a.ws, bf.ID).Scan(&row).Error; err != nil {
		t.Fatal(err)
	}
	// Two regions x two days.
	if row.UnitsTotal != 4 || row.UnitsDone != 4 || row.ProgressRef == "" || row.ProgressAt == nil {
		t.Fatalf("progress %+v", row)
	}

	apiA := newConnectAPI(t, db, platform.NewAgentRuntimeIngestController(db), a.ws)
	apiB := newConnectAPI(t, db, platform.NewAgentRuntimeIngestController(db), b.ws)
	code, out := apiA.do("GET", "/api/iga/v1/agent-runtime/backfill?connector_id="+a.conn.String(), nil, nil)
	if code != http.StatusOK {
		t.Fatalf("list: %d %v", code, out)
	}
	rows, _ := out["data"].([]any)
	if len(rows) != 1 || dig(rows[0], "percent") != float64(100) || dig(rows[0], "units_done") != float64(4) {
		t.Fatalf("rows %v", rows)
	}
	by, _ := dig(out, "meta", "by_connector").([]any)
	if len(by) != 1 || dig(by[0], "connector_id") != a.conn.String() || dig(by[0], "latest_state") != "done" {
		t.Fatalf("by_connector %v", by)
	}
	if code, _ := apiA.do("GET", "/api/iga/v1/agent-runtime/backfill?connector_id=nope", nil, nil); code != http.StatusBadRequest {
		t.Errorf("bad connector_id: %d", code)
	}
	// B, asking for A's connector by id: nothing.
	code, out = apiB.do("GET", "/api/iga/v1/agent-runtime/backfill?connector_id="+a.conn.String(), nil, nil)
	if rows, _ := out["data"].([]any); code != http.StatusOK || len(rows) != 0 {
		t.Fatalf("B sees A's backfills: %d %v", code, out["data"])
	}
	if by, _ := dig(out, "meta", "by_connector").([]any); len(by) != 0 {
		t.Errorf("B's by_connector %v", by)
	}
}
