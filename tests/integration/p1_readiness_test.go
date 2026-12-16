package integration

// AWS unified onboarding P1, track B: GET .../event-stream reads readiness
// from AWS (fake readers here) and never says "wait" while live delivery
// cannot work. The UberX case: stack complete, rule enabled, destination
// active, connection authorized, NO trail, NO GuardDuty detector.
//
// Needs IGA_TEST_DSN (skipped otherwise).

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	platform "github.com/authsec-ai/authsec/controllers/platform"
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
	"github.com/authsec-ai/authsec/services"
	"gorm.io/gorm"
)

const p1Endpoint = "https://app.example.test/authsec/ingest/aws/events"

// p1FakeAWS answers every monitoring read for account 111111111111.
type p1FakeAWS struct {
	mu     sync.Mutex
	trails []awsdiscovery.TrailFact
	reads  int
}

func (f *p1FakeAWS) DescribeTrails(context.Context, string) ([]awsdiscovery.TrailFact, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	return append([]awsdiscovery.TrailFact(nil), f.trails...), nil
}
func (f *p1FakeAWS) GetTrailStatus(context.Context, string, string) (bool, error) { return true, nil }
func (f *p1FakeAWS) GetEventSelectors(context.Context, string, string) (awsdiscovery.SelectorFacts, error) {
	return awsdiscovery.SelectorFacts{ManagementRead: true, ManagementWrite: true}, nil
}
func (f *p1FakeAWS) DescribeOrganization(context.Context) (string, error) { return "", nil }
func (f *p1FakeAWS) DescribeRule(_ context.Context, _, name string) (string, error) {
	if strings.HasPrefix(name, "AuthSecGuardDuty-") {
		return "", awsdiscovery.ErrRuleNotFound
	}
	return "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS", nil
}
func (f *p1FakeAWS) ListTargetsByRule(context.Context, string, string) ([]awsdiscovery.RuleTarget, error) {
	return []awsdiscovery.RuleTarget{{ID: "AuthSecIngest", ARN: "arn:aws:events:us-east-1:111111111111:api-destination/d/u",
		DLQArn: "arn:aws:sqs:us-east-1:111111111111:dlq"}}, nil
}
func (f *p1FakeAWS) DescribeAPIDestination(context.Context, string, string) (awsdiscovery.DestinationFact, error) {
	return awsdiscovery.DestinationFact{State: "ACTIVE", Endpoint: p1Endpoint, ConnectionName: "c"}, nil
}
func (f *p1FakeAWS) DescribeConnection(context.Context, string, string) (string, error) {
	return "AUTHORIZED", nil
}
func (f *p1FakeAWS) RuleMetrics(context.Context, string, string, string, time.Duration) (awsdiscovery.MetricsFact, error) {
	return awsdiscovery.MetricsFact{}, nil
}
func (f *p1FakeAWS) ListDetectors(context.Context, string) ([]string, error) { return nil, nil }
func (f *p1FakeAWS) GetDetector(context.Context, string, string) (string, []awsdiscovery.DetectorFeature, error) {
	return "", nil, nil
}
func (f *p1FakeAWS) GetAdministratorAccount(context.Context, string, string) (string, string, error) {
	return "", "", nil
}

// p1Stacks: every region's stack is complete; the launch region's launcher
// created a trail (CreateTrail=true, TrailArn).
type p1Stacks struct{}

const p1TrailARN = "arn:aws:cloudtrail:us-east-1:111111111111:trail/AuthSecAgentRuntime-x"

func (p1Stacks) Stack(_ context.Context, _, conn uuid.UUID, region string) (awsdiscovery.StackStatus, error) {
	st := awsdiscovery.StackStatus{Region: region, State: awsdiscovery.StackFound, StackStatus: "CREATE_COMPLETE",
		StackName: "StackSet-AuthSec-EventStream-" + region, Parameters: map[string]string{"CreateTrail": "false"}}
	if region == "us-east-1" {
		st.Launcher = &awsdiscovery.StackStatus{Region: region, State: awsdiscovery.StackFound, StackName: "AuthSec-EventStream-" + conn.String()[:8],
			StackID:    "arn:aws:cloudformation:us-east-1:111111111111:stack/AuthSec-EventStream-x/1",
			Parameters: map[string]string{"CreateTrail": "true"}, Outputs: map[string]string{"TrailArn": p1TrailARN}}
	}
	return st, nil
}

func TestP1EventStreamReadinessEndpoint(t *testing.T) {
	db := igaDB(t)
	connectSetup(t, db)
	t.Setenv("AUTHSEC_AWS_TEMPLATE_BASE_URL", "https://authsec-templates.s3.us-east-1.amazonaws.com")
	t.Setenv(services.AgentEventIngestURLEnv, p1Endpoint)

	a := p3NewGov(t, db, "p1-ready-a")
	b := p3NewGov(t, db, "p1-ready-b")
	p3exec(t, db, `UPDATE cloud_connector SET status = 'active', verified_at = now(), attrs = '{"regions":["us-east-1"]}'::jsonb
	               WHERE workspace_id = ? AND id = ?`, a.ws, a.conn)
	t.Cleanup(func() {
		for _, ws := range []uuid.UUID{a.ws, b.ws} {
			db.Exec(`DELETE FROM source_heartbeat WHERE workspace_id = ?`, ws)
			db.Exec(`DELETE FROM agent_event_stream WHERE workspace_id = ?`, ws)
		}
	})
	fake := &p1FakeAWS{}
	probe := services.NewLiveMonitoringProbe(db, func(context.Context, uuid.UUID, uuid.UUID) (awsdiscovery.MonitoringAPI, error) {
		return fake, nil
	})
	t.Cleanup(services.SetMonitoringProbe(probe))
	t.Cleanup(services.SetEventStreamStackProbe(p1Stacks{}))

	ingestSvc := services.NewAgentRuntimeIngestService(db)
	ctl := platform.NewAgentRuntimeIngestController(db).WithService(ingestSvc)
	if _, _, _, err := ingestSvc.EnableOrRotate(context.Background(), a.ws, a.conn, "a-admin", nil); err != nil {
		t.Fatal(err)
	}
	api := newConnectAPI(t, db, ctl, a.ws)
	path := "/authsec/discovery/aws/connectors/" + a.conn.String() + "/event-stream"

	// UberX: no trail. Next is the trail, events are blocked, never "wait".
	code, out := api.do("GET", path, nil, nil)
	if code != http.StatusOK {
		t.Fatalf("GET: %d %v", code, out)
	}
	if dig(out, "data", "setup", "next") != "trail_logging" || dig(out, "data", "setup", "blocker", "reason_code") != "cloudtrail_missing" ||
		dig(out, "data", "setup", "blocker", "action") != "configure_cloudtrail" {
		t.Fatalf("setup: %v", dig(out, "data", "setup"))
	}
	stages, _ := dig(out, "data", "setup", "stages").([]any)
	if len(stages) != 9 {
		t.Fatalf("stages %d", len(stages))
	}
	ev := stages[8].(map[string]any)
	if ev["stage"] != "events_received" || ev["state"] != "blocked" || ev["reason_code"] == "awaiting_first_event" {
		t.Fatalf("events: %v", ev)
	}
	if dig(out, "data", "readiness", "components", "cloudtrail", "status") != "action_required" ||
		dig(out, "data", "readiness", "components", "eventbridge", "status") != "ready" ||
		dig(out, "data", "readiness", "guardduty", "state") != "not_selected" || dig(out, "data", "readiness", "basis") != "aws" {
		t.Fatalf("readiness: %v", dig(out, "data", "readiness"))
	}
	if dig(out, "data", "deploy", "trail", "offered") != true || dig(out, "data", "deploy", "trail", "existing_stack", "name") == nil ||
		dig(out, "data", "deploy", "choices", "create_trail") != false {
		t.Fatalf("deploy: %v", dig(out, "data", "deploy"))
	}
	// The trail the launcher created is recorded on the connector, for the purge.
	var c models.CloudConnector
	if err := tenancy.InWorkspaceRead(context.Background(), db, a.ws, func(tx *gorm.DB) error {
		return tx.Where("workspace_id = ? AND id = ?", a.ws, a.conn).Take(&c).Error
	}); err != nil {
		t.Fatal(err)
	}
	if tr := c.AWSAttrs().EventStreamTrails; len(tr) != 1 || tr[0].TrailARN != p1TrailARN || c.AWSAttrs().Regions[0] != "us-east-1" {
		t.Fatalf("recorded trails %+v (attrs %s)", tr, c.Attrs)
	}

	// The console's explicit choice builds links that create the trail.
	code, out = api.do("GET", path+"?create_trail=true&forward_guardduty=true", nil, nil)
	link, _ := dig(out, "data", "deploy", "stackset", "quick_create_url").(string)
	if code != http.StatusOK || !strings.Contains(link, "param_CreateTrail=true") || !strings.Contains(link, "param_ForwardGuardDutyFindings=true") ||
		dig(out, "data", "deploy", "choices", "create_trail") != true {
		t.Fatalf("chosen: %d %v", code, dig(out, "data", "deploy"))
	}

	// A refresh within a minute is refused (the cached read is shown).
	reads := fake.reads
	_, out = api.do("GET", path+"?refresh=true", nil, nil)
	if dig(out, "data", "readiness", "refresh_refused") == nil || fake.reads != reads {
		t.Fatalf("refresh: %v reads %d->%d", dig(out, "data", "readiness", "refresh_refused"), reads, fake.reads)
	}

	// Once a compatible trail exists everything is verified: wait, and a new
	// trail is refused.
	fake.mu.Lock()
	fake.trails = []awsdiscovery.TrailFact{{ARN: "arn:aws:cloudtrail:us-east-1:111111111111:trail/main", Name: "main", HomeRegion: "us-east-1",
		Account: "111111111111", MultiRegion: true, GlobalEvents: true}}
	fake.mu.Unlock()
	t.Cleanup(services.SetMonitoringProbe(services.NewLiveMonitoringProbe(db, func(context.Context, uuid.UUID, uuid.UUID) (awsdiscovery.MonitoringAPI, error) {
		return fake, nil
	})))
	_, out = api.do("GET", path, nil, nil)
	stages, _ = dig(out, "data", "setup", "stages").([]any)
	ev = stages[8].(map[string]any)
	if dig(out, "data", "setup", "next") != "events_received" || ev["state"] != "pending" || ev["reason_code"] != "awaiting_first_event" ||
		ev["action"] != "wait_for_events" {
		t.Fatalf("verified: %v", dig(out, "data", "setup"))
	}
	if code, out := api.do("GET", path+"?create_trail=true", nil, nil); code != http.StatusUnprocessableEntity ||
		!strings.Contains(strings.ToLower(fmt.Sprint(out)), "trail_not_needed") {
		t.Fatalf("duplicate trail: %d %v", code, out)
	}

	// Another workspace never reads it.
	apiB := newConnectAPI(t, db, ctl, b.ws)
	if code, _ := apiB.do("GET", path, nil, nil); code != http.StatusNotFound {
		t.Fatalf("B reading A's readiness: %d", code)
	}
}
