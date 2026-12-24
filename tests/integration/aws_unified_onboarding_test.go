package integration

// AWS unified onboarding, P2 core (wt/CONTRACT-aws-unified.md; AS-275..AS-282)
// against a real database, through the real routes and the real callback
// worker entry (AWSQuickCreateService.HandleCallbackDelivery) with fake
// CloudFormation callbacks:
//   - create -> link -> discovery callback (reserved connector id, the pending
//     secret promoted, TrailAction/GuardDutyAction Data) -> event stream and
//     enforcement registrations -> reconcile -> ready;
//   - a duplicate callback replays the stored answer;
//   - expired, cancelled and other-account requests answer FAILED;
//   - account_already_connected carries the workspace's own connector id;
//   - a rollback Delete fails the request and removes its connector;
//   - the secret is never in a replay, a view, the logs or the audit trail;
//   - another workspace reads nothing (404); refresh recovery; regenerate.
//
// AWS is fake: STS (stub verifier), the monitoring reads (p1FakeAWS), the
// enforcement account (enforcetest) and the root stack read. Needs IGA_TEST_DSN.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/config"
	platform "github.com/authsec-ai/authsec/controllers/platform"
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/awsenforce/enforcetest"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
	"github.com/authsec-ai/authsec/monitoring"
	"github.com/authsec-ai/authsec/services"
)

// uoStacks is the root stack read: every stack complete unless told.
type uoStacks struct {
	mu     sync.Mutex
	status string
}

func (s *uoStacks) RootStack(_ context.Context, _, _ uuid.UUID, region, stackID string) (awsdiscovery.StackStatus, []awsdiscovery.StackResource, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.status
	if st == "" {
		st = "CREATE_COMPLETE"
	}
	out := awsdiscovery.StackStatus{Region: region, StackID: stackID, StackStatus: st, State: awsdiscovery.StackStateFor(st)}
	var children []awsdiscovery.StackResource
	for _, c := range []string{"Discovery", "Monitoring", "Enforcement"} {
		children = append(children, awsdiscovery.StackResource{LogicalID: c, Type: "AWS::CloudFormation::Stack", Status: "CREATE_COMPLETE",
			PhysicalID: "arn:aws:cloudformation:" + region + ":" + testAccount + ":stack/x-" + c + "/1"})
	}
	return out, children, nil
}

type uoLab struct {
	db     *gorm.DB
	vault  *memVault
	puts   *enfPuts
	clock  *enfClock
	aws    *enfAWS
	mon    *p1FakeAWS
	stacks *uoStacks
	verify *stubVerifier
	svc    *services.AWSOnboardingRequestService
	qc     *services.AWSQuickCreateService
	eng    *gin.Engine
	logs   *lockedBuf
}

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func newUOLab(t *testing.T) *uoLab {
	t.Helper()
	db := igaDB(t)
	connectSetup(t, db)
	if ok, reason := services.AWSUnifiedOnboardingSchema(db); !ok {
		t.Skipf("migrations 450/452 not present: %s", reason)
	}
	t.Setenv(services.AgentEventIngestURLEnv, p1Endpoint)
	cfg, err := awsdiscovery.ParseCallbackConfig(fmt.Sprintf(`{"us-east-1":%q}`, enfTopic),
		"https://sqs.us-east-1.amazonaws.com/111111111111/authsec-cfn-callback",
		"https://bucket.s3.us-east-1.amazonaws.com", "", "")
	if err != nil {
		t.Fatal(err)
	}
	l := &uoLab{db: db, vault: newMemVault(), puts: &enfPuts{}, clock: &enfClock{t: time.Now().UTC()},
		aws: &enfAWS{fakes: map[string]*enforcetest.FakeAWS{}}, stacks: &uoStacks{}, verify: okVerifier(), logs: &lockedBuf{}}
	l.mon = &p1FakeAWS{trails: []awsdiscovery.TrailFact{{ARN: "arn:aws:cloudtrail:us-east-1:" + testAccount + ":trail/main", Name: "main",
		HomeRegion: "us-east-1", Account: testAccount, MultiRegion: true, GlobalEvents: true}}}

	// The policy gate the enforcement callback (and the request's
	// availability check) run under.
	gateOn := services.NewPolicyGate(true, p3GraphOn(t, db))
	if err := gateOn.Verify(db); err != nil {
		t.Fatal(err)
	}
	prev := services.PolicyGateState()
	services.SetPolicyGate(gateOn)
	t.Cleanup(func() { services.SetPolicyGate(prev) })

	onb := services.NewAWSOnboardingService(db, l.vault).WithVerifier(l.verify)
	l.svc = services.NewAWSOnboardingRequestService(db, l.vault, cfg, enfPrincipal, onb).
		WithHTTPClient(&http.Client{Transport: l.puts}).WithClock(l.clock.now).WithSleep(l.clock.sleep).
		WithTemplateCheck(func(context.Context, string) error { return nil }).
		WithEndpointURL(func() string { return p1Endpoint }).
		WithMonitoringAPI(func(context.Context, uuid.UUID, uuid.UUID) (awsdiscovery.MonitoringAPI, error) { return l.mon, nil }).
		WithStackReader(l.stacks).
		WithAvailability(nil, func() (bool, string) { return false, "not in this test" })
	t.Cleanup(services.SetAWSOnboardingRequests(l.svc))
	enf := services.NewEnforcementBindingService(db, l.vault, cfg, enfPrincipal).
		WithAssumer(l.aws).WithClock(l.clock.now).WithSleep(l.clock.sleep).
		WithHTTPClient(&http.Client{Transport: l.puts}).WithPolicyGate(gateOn).
		WithTemplateCheck(func(context.Context, string) error { return nil }).
		WithRequestBinding(l.svc.EnforcementBindingForRequest)
	l.qc = services.NewAWSQuickCreateService(nil, nil, cfg, enfPrincipal).WithRequests(l.svc).WithEnforcementHandler(enf)

	// P1's readiness over the same fake account.
	t.Cleanup(services.SetMonitoringProbe(services.NewLiveMonitoringProbe(db, func(context.Context, uuid.UUID, uuid.UUID) (awsdiscovery.MonitoringAPI, error) {
		return l.mon, nil
	})))
	t.Cleanup(services.SetEventStreamStackProbe(p1Stacks{}))

	// The secret must never reach a log line or the audit trail.
	log.SetOutput(os.Stderr)
	log.SetOutput(&teeWriter{a: os.Stderr, b: l.logs})
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	prevAudit := config.AuditLogger
	config.AuditLogger = monitoring.NewAuditLogger(db)
	t.Cleanup(func() { config.AuditLogger = prevAudit })

	gin.SetMode(gin.TestMode)
	eng := gin.New()
	g := eng.Group("/authsec/discovery")
	g.Use(func(c *gin.Context) {
		if ws, err := uuid.Parse(c.GetHeader("X-Test-Workspace")); err == nil {
			tenancy.Set(c, tenancy.Context{WorkspaceID: ws, PrincipalKind: "user"})
		}
		if u := c.GetHeader("X-Test-User"); u != "" {
			c.Set("user_id", u)
		}
		c.Next()
	})
	ctl := platform.NewAWSOnboardingRequestController()
	g.POST("/aws/onboarding/requests", ctl.Create)
	g.GET("/aws/onboarding/requests", ctl.List)
	g.GET("/aws/onboarding/requests/:id", ctl.Get)
	g.POST("/aws/onboarding/requests/:id/launch", ctl.Launch)
	g.POST("/aws/onboarding/requests/:id/secret", ctl.RegenerateSecret)
	g.POST("/aws/onboarding/requests/:id/cancel", ctl.Cancel)
	l.eng = eng
	return l
}

type teeWriter struct {
	a, b interface{ Write([]byte) (int, error) }
}

func (w *teeWriter) Write(p []byte) (int, error) { _, _ = w.b.Write(p); return w.a.Write(p) }

type uoActor struct{ ws, user uuid.UUID }

func (l *uoLab) workspace(t *testing.T, name string) uoActor {
	t.Helper()
	ws := newWorkspace(t, l.db, name)
	enfPurgeOnCleanup(t, l.db, ws)
	user := uuid.New()
	if err := l.db.Exec(`INSERT INTO users (id, email, workspace_id) VALUES (?, ?, ?)`, user, user.String()+"@uo.test", ws).Error; err != nil {
		t.Fatal(err)
	}
	return uoActor{ws: ws, user: user}
}

func (l *uoLab) call(t *testing.T, who uoActor, method, path string, body any, hdr map[string]string) (int, map[string]any) {
	t.Helper()
	var rd *bytes.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	} else {
		rd = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, "/authsec/discovery/aws/onboarding/requests"+path, rd)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Test-Workspace", who.ws.String())
	req.Header.Set("X-Test-User", who.user.String())
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	l.eng.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func uoBody(monitoring, enforcement bool) map[string]any {
	return map[string]any{"regions": []string{"us-east-1"}, "deployment_region": "us-east-1", "history_days": 7,
		"capabilities": map[string]any{"discovery": true, "live_monitoring": monitoring,
			"cloudtrail": map[string]any{"create_if_missing": true}, "enforcement": enforcement}}
}

// create opens a request and returns its id, the secret and the launch link
// parameters (from POST /launch).
func (l *uoLab) create(t *testing.T, who uoActor, body map[string]any) (uuid.UUID, string, url.Values) {
	t.Helper()
	code, out := l.call(t, who, "POST", "", body, nil)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id := uuid.MustParse(dig(out, "data", "id").(string))
	secret, _ := dig(out, "data", "secret").(string)
	code, out = l.call(t, who, "POST", "/"+id.String()+"/launch", nil, nil)
	link, _ := dig(out, "data", "quick_create_url").(string)
	if code != http.StatusOK || link == "" || dig(out, "data", "status") != services.AWSReqAwaiting {
		t.Fatalf("launch: %d %v", code, out)
	}
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	params, _ := url.ParseQuery(strings.SplitN(u.Fragment, "?", 2)[1])
	return id, secret, params
}

const uoRootStack = "arn:aws:cloudformation:us-east-1:" + testAccount + ":stack/AuthSec-Integration-x/11111111-2222-3333-4444-555555555555"

func uoChildStack(name string) string {
	return "arn:aws:cloudformation:us-east-1:" + testAccount + ":stack/AuthSec-Integration-x-" + name + "-ABC/aaaaaaaa-2222-3333-4444-555555555555"
}

// envelope is the SNS notification of one CloudFormation custom-resource request.
func (l *uoLab) envelope(rtype, logical, requestType, stackID, cfnRequestID string, props map[string]any) string {
	req := map[string]any{"RequestType": requestType, "RequestId": cfnRequestID, "StackId": stackID, "ResponseURL": enfResponseURL,
		"ResourceType": rtype, "LogicalResourceId": logical, "ResourceProperties": props}
	if requestType != "Create" {
		req["PhysicalResourceId"] = "authsec-x"
	}
	raw, _ := json.Marshal(req)
	env, _ := json.Marshal(map[string]string{"Type": "Notification", "MessageId": uuid.NewString(), "TopicArn": enfTopic,
		"Message": string(raw), "Timestamp": l.clock.now().Format(time.RFC3339Nano)})
	return string(env)
}

func (l *uoLab) discovery(id uuid.UUID, ext, account, requestType string) string {
	return l.envelope(awsdiscovery.RegistrationResourceType, awsdiscovery.RegistrationLogicalID, requestType,
		strings.Replace(uoChildStack("Discovery"), testAccount, account, 1), "cfn-disc-"+id.String()[:8], map[string]any{
			"RoleArn": "arn:aws:iam::" + account + ":role/AuthSecCloudDiscovery-x", "ExternalId": ext, "AccountId": account,
			"TemplateVersion": awsdiscovery.TemplateVersion, "RequestId": id.String(),
			"RootStackId": strings.Replace(uoRootStack, testAccount, account, 1)})
}

func (l *uoLab) deliver(t *testing.T, body string) awsdiscovery.CFNResponse {
	t.Helper()
	n := l.puts.count()
	if out := l.qc.HandleCallbackDelivery(context.Background(), body, false); out != services.CallbackDone {
		t.Fatalf("callback outcome %v", out)
	}
	if l.puts.count() != n+1 {
		t.Fatalf("expected one answer, got %d", l.puts.count()-n)
	}
	return l.puts.last(t)
}

func (l *uoLab) row(t *testing.T, ws, id uuid.UUID) map[string]any {
	t.Helper()
	var rows []map[string]any
	if err := tenancy.InWorkspaceRead(context.Background(), l.db, ws, func(tx *gorm.DB) error {
		return tx.Raw(`SELECT status, connector_id::text AS connector_id, reserved_connector_id::text AS reserved,
		         enforcement_binding_id::text AS enf_binding, pending_secret_hash, secret_promoted_at, last_error_code,
		         account_id FROM aws_onboarding_request WHERE workspace_id = ? AND id = ?`, ws, id).Scan(&rows).Error
	}); err != nil || len(rows) != 1 {
		t.Fatalf("row: %v %d", err, len(rows))
	}
	return rows[0]
}

func sha(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

/* ---------------------------------- tests ---------------------------------- */

func TestAWSUnifiedOnboardingFullFlow(t *testing.T) {
	l := newUOLab(t)
	a := l.workspace(t, "uo-flow")

	id, secret, params := l.create(t, a, uoBody(true, true))
	if !strings.HasPrefix(secret, "aev_") {
		t.Fatalf("secret %q", secret)
	}
	// The link pre-fills every non-secret parameter and never the secret.
	r := l.row(t, a.ws, id)
	for k, want := range map[string]string{"RequestId": id.String(), "ConnectorId": r["reserved"].(string), "EnableMonitoring": "true",
		"EnableEnforcement": "true", "EnableRemediation": "false", "CreateTrailIfMissing": "true", "MonitoringRegions": "us-east-1",
		"EndpointUrl": p1Endpoint, "CallbackTopicArn": enfTopic, "HistoryDays": "7"} {
		if got := params.Get("param_" + k); got != want {
			t.Errorf("param %s = %q want %q", k, got, want)
		}
	}
	if params.Get("param_DiscoveryExternalId") == "" || params.Get("param_EnforcementExternalId") == "" ||
		params.Has("param_EventSecret") || strings.Contains(params.Encode(), secret) {
		t.Fatalf("link params %v", params)
	}
	enfBinding := uuid.MustParse(r["enf_binding"].(string))
	if params.Get("param_EnforcementNameSuffix") != services.EnforcementSuffix(enfBinding) {
		t.Fatal("enforcement NameSuffix is not the reserved binding's")
	}
	if r["pending_secret_hash"] != sha(secret) {
		t.Fatal("pending hash")
	}
	// A pending secret authenticates nothing: no stream row exists yet.
	var streams int64
	l.db.Raw(`SELECT count(*) FROM agent_event_stream WHERE secret_hash = ?`, sha(secret)).Scan(&streams)
	if streams != 0 {
		t.Fatal("pending secret is live before verification")
	}

	// Discovery registration: verified, connected on the reserved id, the
	// secret promoted, and the CloudTrail/GuardDuty decision as Data.
	disc := l.discovery(id, params.Get("param_DiscoveryExternalId"), testAccount, "Create")
	resp := l.deliver(t, disc)
	if resp.Status != "SUCCESS" || resp.Data["TrailAction"] != "reuse" || resp.Data["CreateTrail"] != "false" ||
		resp.Data["GuardDutyAction"] != "none" || resp.Data["ConnectorId"] != r["reserved"] || resp.Data["AccountId"] != testAccount {
		t.Fatalf("discovery answer %+v", resp)
	}
	if b, _ := resp.Encode(); len(b) > 4096 {
		t.Fatal("answer over 4096 bytes")
	}
	r = l.row(t, a.ws, id)
	if r["status"] != services.AWSReqProvisioning || r["connector_id"] != r["reserved"] || r["pending_secret_hash"] != nil ||
		r["secret_promoted_at"] == nil || r["account_id"] != testAccount {
		t.Fatalf("after discovery %v", r)
	}
	l.db.Raw(`SELECT count(*) FROM agent_event_stream WHERE workspace_id = ? AND connector_id = ? AND secret_hash = ? AND revoked_at IS NULL`,
		a.ws, r["reserved"], sha(secret)).Scan(&streams)
	if streams != 1 {
		t.Fatal("the secret was not promoted into agent_event_stream")
	}
	calls := l.verify.calls

	// A duplicate delivery replays the stored answer and connects nothing.
	again := l.deliver(t, disc)
	if again.Status != "SUCCESS" || again.Data["TrailAction"] != "reuse" || l.verify.calls != calls {
		t.Fatalf("replay %+v calls %d->%d", again, calls, l.verify.calls)
	}

	// Event stream registration: provenance recorded from it.
	es := l.envelope(awsdiscovery.EventStreamRegistrationResourceType, awsdiscovery.EventStreamRegistrationLogicalID, "Create",
		uoChildStack("Monitoring"), "cfn-es-1", map[string]any{"RequestId": id.String(), "ConnectorId": r["reserved"], "AccountId": testAccount,
			"Regions": "us-east-1", "RuleArns": "arn:aws:events:us-east-1:" + testAccount + ":rule/AuthSecAgentRuntime-" + r["reserved"].(string),
			"InvokeRoleArns": []string{"arn:aws:iam::" + testAccount + ":role/AuthSec-Integration-x-Monitoring-AuthSecEventInvokeRole-1"}})
	if resp := l.deliver(t, es); resp.Status != "SUCCESS" {
		t.Fatalf("event stream registration %+v", resp)
	}
	var provenance int64
	tenancy.InWorkspaceRead(context.Background(), l.db, a.ws, func(tx *gorm.DB) error {
		return tx.Raw(`SELECT count(*) FROM aws_managed_resource WHERE workspace_id = ? AND connector_id = ? AND source = 'registration'`,
			a.ws, r["reserved"]).Scan(&provenance).Error
	})
	if provenance != 2 {
		t.Fatalf("provenance rows %d", provenance)
	}

	// Enforcement registration: no binding yet; matched by the request.
	suffix := services.EnforcementSuffix(enfBinding)
	ext := params.Get("param_EnforcementExternalId")
	l.aws.deploy(t, testAccount, suffix, ext)
	enfBody := l.envelope(awsdiscovery.EnforcementRegistrationResourceType, awsdiscovery.EnforcementRegistrationLogicalID, "Create",
		uoChildStack("Enforcement"), "cfn-enf-1", map[string]any{
			"RoleArn":         "arn:aws:iam::" + testAccount + ":role/" + awsdiscovery.EnforcementRoleName(suffix),
			"SelfTestRoleArn": "arn:aws:iam::" + testAccount + ":role/" + awsdiscovery.EnforcementSelfTestRoleName(suffix),
			"ExternalId":      ext, "AccountId": testAccount, "TemplateVersion": awsdiscovery.EnforcementTemplateVersion, "RequestId": id.String()})
	if resp := l.deliver(t, enfBody); resp.Status != "SUCCESS" {
		t.Fatalf("enforcement registration %+v", resp)
	}
	var bound models.CloudEnforcementBinding
	if err := l.db.Where("id = ?", enfBinding).First(&bound).Error; err != nil || bound.ConnectorID.String() != r["reserved"] ||
		bound.State != models.EnforcementBindingVerified {
		t.Fatalf("binding %+v %v", bound, err)
	}

	// The reconcile settles it from evidence: ready.
	if err := l.svc.Reconcile(context.Background(), a.ws, id); err != nil {
		t.Fatal(err)
	}
	code, out := l.call(t, a, "GET", "/"+id.String(), nil, nil)
	if code != http.StatusOK || dig(out, "data", "status") != services.AWSReqReady {
		t.Fatalf("final: %d %v", code, dig(out, "data"))
	}
	for _, c := range []string{"discovery", "live_monitoring", "cloudtrail", "enforcement"} {
		if dig(out, "data", "capability_state", c, "status") != "ready" {
			t.Errorf("%s: %v", c, dig(out, "data", "capability_state", c))
		}
	}
	if dig(out, "data", "capability_state", "cloudtrail", "decision") != "reuse" || dig(out, "data", "connected") != true ||
		dig(out, "data", "quick_create_url") != nil {
		t.Fatalf("view %v", dig(out, "data"))
	}

	// The secret is nowhere: views, logs, audit.
	raw, _ := json.Marshal(out)
	if strings.Contains(string(raw), secret) || strings.Contains(l.logs.String(), secret) {
		t.Fatal("the event secret leaked into a view or a log line")
	}
	var leaked int64
	l.db.Raw(`SELECT count(*) FROM audit_events WHERE workspace_id::text = ? AND row_to_json(audit_events)::text LIKE ?`,
		a.ws.String(), "%"+secret[4:20]+"%").Scan(&leaked)
	if leaked != 0 {
		t.Fatal("the event secret is in the audit trail")
	}
}

// Idempotency-Key: a replay returns the view without the secret; another
// body under the key is refused. Regenerate only before deploying.
func TestAWSUnifiedOnboardingIdempotencyAndRegenerate(t *testing.T) {
	l := newUOLab(t)
	a := l.workspace(t, "uo-idem")
	hdr := map[string]string{"Idempotency-Key": "k-" + uuid.NewString()}
	code, first := l.call(t, a, "POST", "", uoBody(true, false), hdr)
	secret, _ := dig(first, "data", "secret").(string)
	if code != http.StatusCreated || secret == "" {
		t.Fatalf("create %d %v", code, first)
	}
	code, replay := l.call(t, a, "POST", "", uoBody(true, false), hdr)
	if code != http.StatusOK || dig(replay, "data", "id") != dig(first, "data", "id") || dig(replay, "data", "secret") != nil ||
		dig(replay, "data", "secret_issued") != true || dig(replay, "meta", "replayed") != true {
		t.Fatalf("replay %d %v", code, replay)
	}
	if raw, _ := json.Marshal(replay); strings.Contains(string(raw), secret) {
		t.Fatal("secret in the replay")
	}
	if code, out := l.call(t, a, "POST", "", uoBody(false, false), hdr); code != http.StatusConflict || out["code"] != "idempotency_conflict" {
		t.Fatalf("other body %d %v", code, out)
	}
	id := dig(first, "data", "id").(string)

	code, regen := l.call(t, a, "POST", "/"+id+"/secret", nil, nil)
	newSecret, _ := dig(regen, "data", "secret").(string)
	if code != http.StatusOK || newSecret == "" || newSecret == secret || dig(regen, "data", "secret_prefix") != newSecret[:8] {
		t.Fatalf("regenerate %d %v", code, regen)
	}
	if r := l.row(t, a.ws, uuid.MustParse(id)); r["pending_secret_hash"] != sha(newSecret) {
		t.Fatal("old hash kept")
	}
	// Without monitoring there is no secret to regenerate.
	code, noMon := l.call(t, a, "POST", "", uoBody(false, false), nil)
	if code != http.StatusCreated || dig(noMon, "data", "secret") != nil || dig(noMon, "data", "secret_issued") != false {
		t.Fatalf("no monitoring %d %v", code, noMon)
	}
	if code, out := l.call(t, a, "POST", "/"+dig(noMon, "data", "id").(string)+"/secret", nil, nil); code != http.StatusUnprocessableEntity ||
		out["code"] != "monitoring_not_requested" {
		t.Fatalf("regenerate without monitoring %d %v", code, out)
	}

	// Once a stack reported back, the secret can no longer be regenerated.
	_, _, params := func() (uuid.UUID, string, url.Values) {
		code, out := l.call(t, a, "POST", "/"+id+"/launch", nil, nil)
		link, _ := dig(out, "data", "quick_create_url").(string)
		if code != http.StatusOK || link == "" {
			t.Fatalf("launch %d %v", code, out)
		}
		u, _ := url.Parse(link)
		p, _ := url.ParseQuery(strings.SplitN(u.Fragment, "?", 2)[1])
		return uuid.Nil, "", p
	}()
	if resp := l.deliver(t, l.discovery(uuid.MustParse(id), params.Get("param_DiscoveryExternalId"), testAccount, "Create")); resp.Status != "SUCCESS" {
		t.Fatalf("discovery %+v", resp)
	}
	if code, out := l.call(t, a, "POST", "/"+id+"/secret", nil, nil); code != http.StatusConflict || out["code"] != "secret_not_regenerable" {
		t.Fatalf("regenerate after deploy %d %v", code, out)
	}
	// The promoted hash is the regenerated one, never the first.
	var hash string
	l.db.Raw(`SELECT secret_hash FROM agent_event_stream WHERE workspace_id = ?`, a.ws).Scan(&hash)
	if hash != sha(newSecret) {
		t.Fatal("promoted the wrong secret")
	}
}

// Callbacks for an expired, cancelled or other-account request answer FAILED
// with the reason; an account the workspace already has answers
// account_already_connected with its own connector's id.
func TestAWSUnifiedOnboardingRefusals(t *testing.T) {
	l := newUOLab(t)
	a := l.workspace(t, "uo-refuse")

	// Expired: 25 h later the discovery callback fails, nothing connects.
	id, _, params := l.create(t, a, uoBody(true, false))
	l.clock.mu.Lock()
	l.clock.t = l.clock.t.Add(25 * time.Hour)
	l.clock.mu.Unlock()
	resp := l.deliver(t, l.discovery(id, params.Get("param_DiscoveryExternalId"), testAccount, "Create"))
	if resp.Status != "FAILED" || !strings.Contains(resp.Reason, "expired") {
		t.Fatalf("expired %+v", resp)
	}
	if r := l.row(t, a.ws, id); r["status"] != services.AWSReqExpired || r["pending_secret_hash"] != nil || r["connector_id"] != nil {
		t.Fatalf("expired row %v", r)
	}

	// The reconcile job expires an abandoned request by itself and destroys
	// its ExternalIds: no credential stays active.
	abandoned, _, _ := l.create(t, a, uoBody(true, true))
	l.clock.mu.Lock()
	l.clock.t = l.clock.t.Add(25 * time.Hour)
	l.clock.mu.Unlock()
	if err := l.svc.Reconcile(context.Background(), a.ws, abandoned); err != nil {
		t.Fatal(err)
	}
	if r := l.row(t, a.ws, abandoned); r["status"] != services.AWSReqExpired || r["pending_secret_hash"] != nil {
		t.Fatalf("reconcile expiry %v", r)
	}
	for _, p := range l.vault.paths() {
		if strings.Contains(p, "/aws-onboarding/"+abandoned.String()+"/") {
			t.Fatalf("ExternalId kept after expiry: %s", p)
		}
	}

	// Cancelled.
	id, _, params = l.create(t, a, uoBody(false, false))
	if code, out := l.call(t, a, "POST", "/"+id.String()+"/cancel", nil, nil); code != http.StatusOK || dig(out, "data", "status") != "cancelled" {
		t.Fatalf("cancel %d %v", code, out)
	}
	if resp := l.deliver(t, l.discovery(id, params.Get("param_DiscoveryExternalId"), testAccount, "Create")); resp.Status != "FAILED" ||
		!strings.Contains(resp.Reason, "cancelled") {
		t.Fatalf("cancelled %+v", resp)
	}

	// Another account: the stack and role name 999999999999, AWS says
	// otherwise -> refused, the request fails, nothing is connected.
	id, _, params = l.create(t, a, uoBody(false, false))
	resp = l.deliver(t, l.discovery(id, params.Get("param_DiscoveryExternalId"), "999999999999", "Create"))
	if resp.Status != "FAILED" {
		t.Fatalf("other account %+v", resp)
	}
	if r := l.row(t, a.ws, id); r["status"] != services.AWSReqFailed || r["last_error_code"] != services.AWSOnbCodeAccountMismatch {
		t.Fatalf("other account row %v", r)
	}

	// A tampered ExternalId never finds the request.
	id, _, params = l.create(t, a, uoBody(false, false))
	if resp := l.deliver(t, l.discovery(id, params.Get("param_DiscoveryExternalId")+"x", testAccount, "Create")); resp.Status != "FAILED" {
		t.Fatalf("tampered %+v", resp)
	}
	if r := l.row(t, a.ws, id); r["status"] != services.AWSReqAwaiting {
		t.Fatalf("a forged callback moved the request: %v", r)
	}

	// account_already_connected: the workspace already has the account.
	onb := services.NewAWSOnboardingService(l.db, l.vault).WithVerifier(okVerifier())
	existing, _, err := onb.Onboard(context.Background(), a.ws, validInput(mustMint(t, a.ws)), "admin")
	if err != nil {
		t.Fatal(err)
	}
	id, _, params = l.create(t, a, uoBody(true, false))
	resp = l.deliver(t, l.discovery(id, params.Get("param_DiscoveryExternalId"), testAccount, "Create"))
	if resp.Status != "FAILED" || !strings.Contains(resp.Reason, "already connected") {
		t.Fatalf("already connected %+v", resp)
	}
	code, out := l.call(t, a, "GET", "/"+id.String(), nil, nil)
	if code != http.StatusOK || dig(out, "data", "status") != "failed" || dig(out, "data", "error", "code") != "account_already_connected" ||
		dig(out, "data", "error", "detail", "connector_id") != existing.ID.String() ||
		dig(out, "data", "capability_state", "discovery", "action") != "complete_setup" {
		t.Fatalf("already connected view %v", dig(out, "data"))
	}
	var streams int64
	l.db.Raw(`SELECT count(*) FROM agent_event_stream WHERE workspace_id = ?`, a.ws).Scan(&streams)
	if streams != 0 {
		t.Fatal("a refused request left a live event secret")
	}
}

// AS-396: a request may name the DNS query log groups; they are validated,
// kept on the request, shown in its view and handed to the integration
// stack's DnsQueryLogGroupArns in the launch link. A request without them
// launches exactly as before.
func TestAWSUnifiedOnboardingDNSQueryLogGroups(t *testing.T) {
	l := newUOLab(t)
	a := l.workspace(t, "uo-dns")
	groupA := "arn:aws:logs:us-east-1:" + testAccount + ":log-group:/dns/vpc-a:*"
	groupB := "arn:aws:logs:us-east-1:" + testAccount + ":log-group:/dns/vpc-b"

	body := uoBody(false, false)
	body["dns_query_log_group_arns"] = []string{groupA, " " + groupB + " ", groupA}
	id, _, params := l.create(t, a, body)
	if got := params.Get("param_DnsQueryLogGroupArns"); got != groupA+","+groupB {
		t.Fatalf("link DnsQueryLogGroupArns %q", got)
	}
	code, out := l.call(t, a, "GET", "/"+id.String(), nil, nil)
	groups, _ := dig(out, "data", "dns_query_log_group_arns").([]any)
	if code != http.StatusOK || len(groups) != 2 || groups[0] != groupA || groups[1] != groupB {
		t.Fatalf("view %d %v", code, dig(out, "data", "dns_query_log_group_arns"))
	}

	// None named: the link carries no such parameter, the view an empty list.
	plain, _, params := l.create(t, a, uoBody(false, false))
	if _, ok := params["param_DnsQueryLogGroupArns"]; ok {
		t.Errorf("a request without log groups sets DnsQueryLogGroupArns: %v", params)
	}
	_, out = l.call(t, a, "GET", "/"+plain.String(), nil, nil)
	if g, ok := dig(out, "data", "dns_query_log_group_arns").([]any); !ok || len(g) != 0 {
		t.Errorf("empty view %v", dig(out, "data", "dns_query_log_group_arns"))
	}

	// Refused: not a log-group ARN, or two accounts.
	for _, bad := range [][]string{{"/dns/vpc-a"}, {groupA, "arn:aws:logs:us-east-1:999999999999:log-group:/dns/x:*"}} {
		body := uoBody(false, false)
		body["dns_query_log_group_arns"] = bad
		code, out := l.call(t, a, "POST", "", body, nil)
		if code != http.StatusBadRequest || dig(out, "detail", "parameter") != "dns_query_log_group_arns" {
			t.Errorf("%v: %d %v", bad, code, out)
		}
	}
}

// A Delete of the discovery registration while the request is being set up
// (a rollback) fails it and removes the connector it created.
func TestAWSUnifiedOnboardingRollbackDelete(t *testing.T) {
	l := newUOLab(t)
	a := l.workspace(t, "uo-rollback")
	id, _, params := l.create(t, a, uoBody(true, false))
	ext := params.Get("param_DiscoveryExternalId")
	if resp := l.deliver(t, l.discovery(id, ext, testAccount, "Create")); resp.Status != "SUCCESS" {
		t.Fatalf("create %+v", resp)
	}
	conn := l.row(t, a.ws, id)["connector_id"].(string)
	if resp := l.deliver(t, l.discovery(id, ext, testAccount, "Delete")); resp.Status != "SUCCESS" {
		t.Fatalf("delete %+v", resp)
	}
	r := l.row(t, a.ws, id)
	if r["status"] != services.AWSReqFailed || r["last_error_code"] != services.AWSReqCodeRolledBack {
		t.Fatalf("rollback row %v", r)
	}
	var c models.CloudConnector
	if err := tenancy.InWorkspaceRead(context.Background(), l.db, a.ws, func(tx *gorm.DB) error {
		return tx.Where("workspace_id = ? AND id = ?", a.ws, conn).Take(&c).Error
	}); err != nil {
		t.Fatal(err)
	}
	if c.Status != models.CloudConnectorRevoked || c.ArchivedAt == nil || c.PurgedAt != nil {
		t.Fatalf("connector after rollback: status %s archived %v purged %v", c.Status, c.ArchivedAt, c.PurgedAt)
	}
	var live int64
	l.db.Raw(`SELECT count(*) FROM agent_event_stream WHERE workspace_id = ? AND revoked_at IS NULL`, a.ws).Scan(&live)
	if live != 0 {
		t.Fatal("the stream of a rolled back request is still live")
	}
}

// Another workspace reads, lists and changes nothing of the first's (404);
// another user of the same workspace never gets the launch link; a refresh
// recovers the open request.
func TestAWSUnifiedOnboardingIsolationAndRecovery(t *testing.T) {
	l := newUOLab(t)
	a := l.workspace(t, "uo-iso-a")
	b := l.workspace(t, "uo-iso-b")
	id, _, _ := l.create(t, a, uoBody(true, false))
	p := "/" + id.String()
	for _, c := range []struct{ method, path string }{{"GET", p}, {"POST", p + "/launch"}, {"POST", p + "/secret"}, {"POST", p + "/cancel"}} {
		if code, _ := l.call(t, b, c.method, c.path, nil, nil); code != http.StatusNotFound {
			t.Errorf("B %s %s: %d", c.method, c.path, code)
		}
	}
	if code, out := l.call(t, b, "GET", "?state=all", nil, nil); code != http.StatusOK || len(out["data"].([]any)) != 0 {
		t.Fatalf("B list %d %v", code, out)
	}

	colleague := uoActor{ws: a.ws, user: uuid.New()}
	if code, out := l.call(t, colleague, "GET", p, nil, nil); code != http.StatusOK || dig(out, "data", "quick_create_url") != nil {
		t.Fatalf("colleague read %d %v", code, out)
	}
	if code, out := l.call(t, colleague, "POST", p+"/launch", nil, nil); code != http.StatusForbidden || out["code"] != "not_request_creator" {
		t.Fatalf("colleague launch %d %v", code, out)
	}

	// Refresh recovery: the open list finds it, with its link for its creator.
	code, out := l.call(t, a, "GET", "", nil, nil)
	if code != http.StatusOK || len(out["data"].([]any)) != 1 || dig(out, "data", 0, "id") != id.String() ||
		dig(out, "data", 0, "quick_create_url") == nil || dig(out, "data", 0, "secret") != nil {
		t.Fatalf("open list %d %v", code, out)
	}
	l.call(t, a, "POST", p+"/cancel", nil, nil)
	if _, out := l.call(t, a, "GET", "", nil, nil); len(out["data"].([]any)) != 0 {
		t.Fatal("a cancelled request is still open")
	}
	if _, out := l.call(t, a, "GET", "?state=all", nil, nil); len(out["data"].([]any)) != 1 {
		t.Fatal("history lost")
	}
}
