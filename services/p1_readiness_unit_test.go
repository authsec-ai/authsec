package services

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/models"
)

// AWS unified onboarding P1, track B: readiness read from AWS.

const p1Account = "268257862962"

func p1Bool(b bool) *bool { return &b }

func p1Trail(name, home string, multi, logging bool, read, write bool) awsdiscovery.TrailFact {
	return awsdiscovery.TrailFact{ARN: "arn:aws:cloudtrail:" + home + ":" + p1Account + ":trail/" + name, Name: name, HomeRegion: home,
		Account: p1Account, MultiRegion: multi, GlobalEvents: true, Logging: p1Bool(logging),
		Selectors: &awsdiscovery.SelectorFacts{ManagementRead: read, ManagementWrite: write, ExcludedSources: []string{}}}
}

func p1Str(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// Spec §6, every row.
func TestP1TrailDecisionTable(t *testing.T) {
	denied := &awsdiscovery.ReadFault{Call: "cloudtrail:DescribeTrails", Code: "AccessDeniedException", Denied: true}
	orgTrail := p1Trail("org", "us-east-1", true, true, true, true)
	orgTrail.Organization, orgTrail.Account = true, "111111111111"
	orgTrail.ARN = "arn:aws:cloudtrail:us-east-1:111111111111:trail/org"
	excluded := p1Trail("t", "us-east-1", true, true, true, true)
	excluded.Selectors.ExcludedSources = []string{"kms.amazonaws.com"}
	statusDenied := p1Trail("t", "us-east-1", true, false, true, true)
	statusDenied.Logging, statusDenied.StatusFault = nil, &awsdiscovery.ReadFault{Call: "cloudtrail:GetTrailStatus", Code: "AccessDenied", Denied: true}
	selFailed := p1Trail("t", "us-east-1", true, true, true, true)
	selFailed.Selectors, selFailed.SelectorsFault = nil, &awsdiscovery.ReadFault{Call: "cloudtrail:GetEventSelectors", Code: "ThrottlingException"}
	for _, tc := range []struct {
		name           string
		f              awsdiscovery.TrailsFact
		status, reason string
		action, warn   string
	}{
		{"cannot inspect", awsdiscovery.TrailsFact{Fault: denied}, CompUnable, RRInsufficientPermissions, RAUpdateDiscoveryStack, ""},
		{"none", awsdiscovery.TrailsFact{}, CompActionRequired, RRCloudTrailMissing, RAConfigureCloudTrail, ""},
		{"single-region elsewhere", awsdiscovery.TrailsFact{Trails: []awsdiscovery.TrailFact{p1Trail("w", "eu-west-1", false, true, true, true)}},
			CompActionRequired, RRTrailNotCoveringRegion, RAConfigureCloudTrail, ""},
		{"stopped", awsdiscovery.TrailsFact{Trails: []awsdiscovery.TrailFact{p1Trail("t", "us-east-1", true, false, true, true)}},
			CompActionRequired, RRCloudTrailStopped, RAStartLogging, ""},
		{"status unreadable", awsdiscovery.TrailsFact{Trails: []awsdiscovery.TrailFact{statusDenied}}, CompUnable, RRInsufficientPermissions, RAUpdateDiscoveryStack, ""},
		{"write only", awsdiscovery.TrailsFact{Trails: []awsdiscovery.TrailFact{p1Trail("t", "us-east-1", true, true, false, true)}},
			CompActionRequired, RRManagementEventsExcluded, RAIncludeManagementEvents, ""},
		{"no management events", awsdiscovery.TrailsFact{Trails: []awsdiscovery.TrailFact{p1Trail("t", "us-east-1", true, true, false, false)}},
			CompActionRequired, RRManagementEventsExcluded, RAIncludeManagementEvents, ""},
		{"selectors unreadable", awsdiscovery.TrailsFact{Trails: []awsdiscovery.TrailFact{selFailed}}, CompUnable, RRReadFailed, RARetry, ""},
		{"compatible, this region", awsdiscovery.TrailsFact{Trails: []awsdiscovery.TrailFact{p1Trail("t", "us-east-1", false, true, true, true)}},
			CompReady, "", "", ""},
		{"compatible, multi-region of another home", awsdiscovery.TrailsFact{Trails: []awsdiscovery.TrailFact{p1Trail("t", "eu-west-1", true, true, true, true)}},
			CompReady, "", "", ""},
		{"several active", awsdiscovery.TrailsFact{Trails: []awsdiscovery.TrailFact{p1Trail("a", "us-east-1", true, true, true, true), p1Trail("b", "us-east-1", true, true, true, true)}},
			CompReady, "", "", RRWarnMultipleTrails},
		{"sources excluded", awsdiscovery.TrailsFact{Trails: []awsdiscovery.TrailFact{excluded}}, CompReady, "", "", RRWarnSourcesExcluded},
		{"organization trail of the management account", awsdiscovery.TrailsFact{Trails: []awsdiscovery.TrailFact{orgTrail}, OrgManagementAccount: "111111111111"},
			CompReady, "", "", ""},
		{"organization trail of another organization", awsdiscovery.TrailsFact{Trails: []awsdiscovery.TrailFact{orgTrail}, OrgManagementAccount: "222222222222"},
			CompActionRequired, RRTrailNotCoveringRegion, RAConfigureCloudTrail, ""},
		{"organization not readable", awsdiscovery.TrailsFact{Trails: []awsdiscovery.TrailFact{orgTrail}, OrgFault: denied},
			CompReady, "", "", RRWarnOrganizationUnchecked},
	} {
		c, warnings, _ := decideTrail("us-east-1", p1Account, tc.f, nil)
		if c.Status != tc.status || c.ReasonCode != tc.reason || c.Action != tc.action {
			t.Errorf("%s: %+v, want %s/%s/%s", tc.name, c, tc.status, tc.reason, tc.action)
		}
		if tc.warn != "" && !strings.Contains(strings.Join(warnings, ","), tc.warn) {
			t.Errorf("%s: warnings %v, want %s", tc.name, warnings, tc.warn)
		}
	}
	// us-east-1 without global service events: IAM/STS are not seen.
	noGlobal := p1Trail("t", "us-east-1", false, true, true, true)
	noGlobal.GlobalEvents = false
	if _, w, _ := decideTrail("us-east-1", p1Account, awsdiscovery.TrailsFact{Trails: []awsdiscovery.TrailFact{noGlobal}}, nil); !strings.Contains(strings.Join(w, ","), RRWarnGlobalEventsExcluded) {
		t.Errorf("global events: %v", w)
	}
}

func p1Rule(name, state string) awsdiscovery.RuleFact {
	return awsdiscovery.RuleFact{Name: name, Found: true, State: state,
		Targets: []awsdiscovery.RuleTarget{{ID: "AuthSecIngest", ARN: "arn:aws:events:us-east-1:" + p1Account + ":api-destination/d/uuid",
			DLQArn: "arn:aws:sqs:us-east-1:" + p1Account + ":dlq"}},
		Destination: &awsdiscovery.DestinationFact{Name: "d", State: "ACTIVE", Endpoint: "https://app.example.test/authsec/ingest/aws/events",
			ConnectionName: "c", ConnectionState: "AUTHORIZED"}}
}

// Spec §7, every state.
func TestP1GuardDutyDecisionTable(t *testing.T) {
	ep := "https://app.example.test/authsec/ingest/aws/events"
	enabled := awsdiscovery.DetectorFact{Present: true, ID: "d1", Status: "ENABLED"}
	suspended := awsdiscovery.DetectorFact{Present: true, ID: "d1", Status: "DISABLED"}
	none := awsdiscovery.DetectorFact{}
	gdRule := p1Rule("AuthSecGuardDuty-x", "ENABLED")
	zero := &awsdiscovery.MetricsFact{WindowHours: 24}
	failing := &awsdiscovery.MetricsFact{WindowHours: 24, Failed: 3}
	deniedM := &awsdiscovery.MetricsFact{Fault: &awsdiscovery.ReadFault{Code: "AccessDenied", Denied: true}}
	at := time.Now()
	finding := &StreamRegionState{Region: "us-east-1", LastReceivedAt: &at}
	denied := awsdiscovery.DetectorFact{Fault: &awsdiscovery.ReadFault{Call: "guardduty:ListDetectors", Code: "AccessDeniedException", Denied: true}}
	ruleDenied := awsdiscovery.RuleFact{Name: "g", Fault: &awsdiscovery.ReadFault{Code: "AccessDeniedException", Denied: true}}
	for _, tc := range []struct {
		name     string
		r        *RegionMonitoringRead
		finding  *StreamRegionState
		state    string
		reason   string
		compStat string
	}{
		{"nothing (UberX)", &RegionMonitoringRead{Detector: none}, nil, GDNotSelected, RRDetectorMissing, CompNotSelected},
		{"detector on, no forwarding", &RegionMonitoringRead{Detector: enabled}, nil, GDForwardingMissing, RRForwardingMissing, CompActionRequired},
		{"forwarding, no detector", &RegionMonitoringRead{Detector: none, GuardDutyRule: gdRule, GuardDutyMetrics: zero}, nil, GDNotEnabledInAWS, RRDetectorMissing, CompActionRequired},
		{"forwarding, detector suspended", &RegionMonitoringRead{Detector: suspended, GuardDutyRule: gdRule, GuardDutyMetrics: zero}, nil, GDNotEnabledInAWS, RRDetectorSuspended, CompActionRequired},
		{"forwarding, rule disabled", &RegionMonitoringRead{Detector: enabled, GuardDutyRule: p1Rule("g", "DISABLED")}, nil, GDForwardingMissing, RRRuleDisabled, CompActionRequired},
		{"configured, counters unreadable", &RegionMonitoringRead{Detector: enabled, GuardDutyRule: gdRule, GuardDutyMetrics: deniedM}, nil, GDForwardingConfigured, "", CompReady},
		{"no findings yet (healthy)", &RegionMonitoringRead{Detector: enabled, GuardDutyRule: gdRule, GuardDutyMetrics: zero}, nil, GDNoFindingsYet, "", CompReady},
		{"findings received", &RegionMonitoringRead{Detector: enabled, GuardDutyRule: gdRule, GuardDutyMetrics: zero}, finding, GDFindingsReceived, "", CompReady},
		{"delivery failing", &RegionMonitoringRead{Detector: enabled, GuardDutyRule: gdRule, GuardDutyMetrics: failing}, finding, GDDeliveryFailing, RRDeliveryFailing, CompActionRequired},
		{"unable to verify", &RegionMonitoringRead{Detector: denied, GuardDutyRule: ruleDenied}, nil, GDUnableToVerify, RRInsufficientPermissions, CompUnable},
		{"not read", nil, nil, GDUnableToVerify, RRNotRead, CompUnable},
	} {
		g := decideGuardDuty("us-east-1", tc.r, tc.finding, ep)
		if g.State != tc.state || p1Str(g.ReasonCode) != tc.reason || gdComponentStatus(g.State) != tc.compStat {
			t.Errorf("%s: %s/%s, want %s/%s", tc.name, g.State, p1Str(g.ReasonCode), tc.state, tc.reason)
		}
	}
	// Org-managed detectors say so.
	om := enabled
	om.AdminAccount = "999999999999"
	if g := decideGuardDuty("us-east-1", &RegionMonitoringRead{Detector: om}, nil, ep); !g.Detector.OrgManaged || p1Str(g.Detector.AdministratorAccount) != "999999999999" {
		t.Errorf("org managed: %+v", g.Detector)
	}
	// Rollup: not_selected only when every region is; the worst otherwise.
	r := rollupGuardDuty([]GuardDutyRegion{{Region: "a", State: GDNotSelected}, {Region: "b", State: GDNoFindingsYet}, {Region: "c", State: GDFindingsReceived}})
	if r.State != GDFindingsReceived {
		t.Errorf("rollup %s", r.State)
	}
	if rollupGuardDuty([]GuardDutyRegion{{Region: "a", State: GDNotSelected}}).State != GDNotSelected {
		t.Error("all not selected")
	}
}

// p1Case is the UberX layout, changeable per test.
type p1Case struct {
	view     AgentEventStreamView
	delivery StreamDelivery
	stacks   map[string]stackRead
	snap     *MonitoringSnapshot
}

func p1UberX(conn uuid.UUID) p1Case {
	active := AgentEventStreamView{ConnectorID: conn, AccountID: p1Account, State: AgentEventStreamActive}
	delivery := StreamDelivery{Available: true, ExpectedRegions: []string{"us-east-1"},
		Regions: []StreamRegionState{{Region: "us-east-1", Expected: true, State: StreamRegionNeverSeen}}, GuardDuty: []StreamRegionState{}}
	created := time.Date(2026, 12, 16, 11, 47, 0, 0, time.UTC)
	stack := awsdiscovery.StackStatus{Region: "us-east-1", State: awsdiscovery.StackFound, StackName: "AuthSec-EventStream-3c2f4e87-us-east-1",
		StackStatus: "CREATE_COMPLETE", At: &created,
		StackID:    "arn:aws:cloudformation:us-east-1:" + p1Account + ":stack/AuthSec-EventStream-3c2f4e87-us-east-1/abc",
		Parameters: map[string]string{"CreateTrail": "false", "ForwardGuardDutyFindings": "false"},
		Outputs:    map[string]string{"RuleArn": "arn:aws:events:us-east-1:" + p1Account + ":rule/AuthSecAgentRuntime-" + conn.String()}}
	rule := p1Rule("AuthSecAgentRuntime-"+conn.String(), ruleStateAllManagement)
	snap := &MonitoringSnapshot{ReadAt: time.Now().UTC(),
		Trails: map[string]awsdiscovery.TrailsFact{"us-east-1": {Region: "us-east-1", Trails: []awsdiscovery.TrailFact{}}},
		Regions: map[string]RegionMonitoringRead{"us-east-1": {Rule: rule, RuleMetrics: &awsdiscovery.MetricsFact{WindowHours: 24},
			GuardDutyRule: awsdiscovery.RuleFact{Name: "AuthSecGuardDuty-" + conn.String()}, Detector: awsdiscovery.DetectorFact{}}}}
	return p1Case{view: active, delivery: delivery, stacks: map[string]stackRead{"us-east-1": {Status: stack}}, snap: snap}
}

func (c p1Case) run() (EventStreamSetup, MonitoringReadiness) {
	verified := time.Now().Add(-time.Hour)
	base := buildEventStreamSetup(setupConnRow{Status: models.CloudConnectorActive, VerifiedAt: &verified},
		setupScanRow{FirstPublishedAt: &verified}, setupGraphRow{PublishedAt: &verified}, true, c.view, c.delivery)
	base = withStackReads(base, c.view, c.delivery, c.stacks)
	a := assessMonitoring(c.view, c.delivery, c.stacks, c.snap, nil, "https://app.example.test/authsec/ingest/aws/events", time.Now())
	setup := withMonitoringStages(base, c.view, c.delivery, a)
	a.readiness.Next = readinessNext(setup)
	return setup, a.readiness
}

func p1Stage(t *testing.T, s EventStreamSetup, name string) EventStreamSetupStage {
	t.Helper()
	for _, st := range s.Stages {
		if st.Stage == name {
			return st
		}
	}
	t.Fatalf("no stage %s", name)
	return EventStreamSetupStage{}
}

// The UberX case: everything EventBridge is fine, there is no trail and no
// detector. Never "wait for the first events".
func TestP1UberXNamesTheMissingTrail(t *testing.T) {
	conn := uuid.MustParse("3c2f4e87-6c23-478b-ab22-1a1b5ad09395")
	setup, r := p1UberX(conn).run()
	if len(setup.Stages) != len(SetupStagesAll) {
		t.Fatalf("stages %d", len(setup.Stages))
	}
	for i, st := range setup.Stages {
		if st.Stage != SetupStagesAll[i] {
			t.Fatalf("stage %d is %s", i, st.Stage)
		}
	}
	if setup.Next != SetupStageTrailLogging || setup.Blocker == nil || p1Str(setup.Blocker.ReasonCode) != RRCloudTrailMissing ||
		p1Str(setup.Blocker.Action) != RAConfigureCloudTrail || len(setup.Blocker.Regions) != 1 {
		t.Fatalf("next %q blocker %+v", setup.Next, setup.Blocker)
	}
	for _, name := range []string{SetupStageStackLaunched, SetupStageRuleReady, SetupStageDestinationReady, SetupStageDeliveryHealthy} {
		if st := p1Stage(t, setup, name); st.State != SetupDone {
			t.Errorf("%s: %+v", name, st)
		}
	}
	ev := p1Stage(t, setup, SetupStageEventsReceived)
	if ev.State != SetupBlocked || p1Str(ev.ReasonCode) != RRBlockedByPrerequisite || p1Str(ev.Action) != RAConfigureCloudTrail ||
		ev.Regions[0].State != SetupBlocked || p1Str(ev.Regions[0].ReasonCode) == RRAwaitingFirstEvent {
		t.Fatalf("events: %+v", ev)
	}
	if r.Components.CloudTrail.Status != CompActionRequired || r.Components.EventBridge.Status != CompReady ||
		r.GuardDuty.State != GDNotSelected || r.Next == nil || r.Next.Component != "cloudtrail" {
		t.Fatalf("readiness %+v", r)
	}
	// Its deploy block offers the trail, to be applied as an update of the
	// existing stack; GuardDuty forwarding is not offered (no detector).
	d := WithDeployOffers(BuildEventStreamDeploy(conn, "us-east-1", ""), r, p1UberX(conn).stacks)
	if !d.Trail.Offered || p1Str(d.Trail.ReasonCode) != RRCloudTrailMissing || d.Trail.ExistingStack == nil ||
		!strings.Contains(d.Trail.ExistingStack.How, "CreateTrail") || d.Trail.Creates == nil || !d.Trail.Creates.BucketRetained || d.GuardDuty.Offered {
		t.Fatalf("deploy offers %+v %+v", d.Trail, d.GuardDuty)
	}
	if TrailNotNeeded(r) {
		t.Fatal("create_trail must be allowed without a trail")
	}
	// JSON carries the codes.
	raw, _ := json.Marshal(setup)
	if !strings.Contains(string(raw), `"reason_code":"cloudtrail_missing"`) || !strings.Contains(string(raw), `"blocker":{`) {
		t.Fatalf("json %s", raw)
	}
}

func TestP1ReadinessOtherBlockersAndWait(t *testing.T) {
	conn := uuid.New()
	ok := p1Trail("main", "us-east-1", true, true, true, true)

	// Every prerequisite verified: wait, and only then.
	c := p1UberX(conn)
	c.snap.Trails["us-east-1"] = awsdiscovery.TrailsFact{Region: "us-east-1", Trails: []awsdiscovery.TrailFact{ok}}
	setup, r := c.run()
	ev := p1Stage(t, setup, SetupStageEventsReceived)
	if setup.Next != SetupStageEventsReceived || ev.State != SetupPending || p1Str(ev.ReasonCode) != RRAwaitingFirstEvent ||
		p1Str(ev.Action) != RAWaitForEvents || p1Str(setup.Blocker.Action) != RAWaitForEvents {
		t.Fatalf("verified: next %q %+v", setup.Next, ev)
	}
	if !TrailNotNeeded(r) || WithDeployOffers(BuildEventStreamDeploy(conn, "us-east-1", ""), r, c.stacks).Trail.Offered {
		t.Fatal("a compatible trail: no new trail offered")
	}

	type mut func(*p1Case)
	for _, tc := range []struct {
		name, stage, reason, action string
		m                           mut
	}{
		{"stopped trail", SetupStageTrailLogging, RRCloudTrailStopped, RAStartLogging, func(c *p1Case) {
			c.snap.Trails["us-east-1"] = awsdiscovery.TrailsFact{Trails: []awsdiscovery.TrailFact{p1Trail("t", "us-east-1", true, false, true, true)}}
		}},
		{"rule disabled", SetupStageRuleReady, RRRuleDisabled, RAEnableRule, func(c *p1Case) {
			r := c.snap.Regions["us-east-1"]
			r.Rule.State = ruleStateDisabled
			c.snap.Regions["us-east-1"] = r
		}},
		{"rule gone", SetupStageRuleReady, RRRuleMissing, RAUpdateEventStack, func(c *p1Case) {
			r := c.snap.Regions["us-east-1"]
			r.Rule = awsdiscovery.RuleFact{Name: r.Rule.Name}
			c.snap.Regions["us-east-1"] = r
		}},
		{"wrong target", SetupStageRuleReady, RRWrongTarget, RAUpdateEventStack, func(c *p1Case) {
			r := c.snap.Regions["us-east-1"]
			d := *r.Rule.Destination
			d.Endpoint = "https://elsewhere.example/hook"
			r.Rule.Destination = &d
			c.snap.Regions["us-east-1"] = r
		}},
		{"destination inactive", SetupStageDestinationReady, RRDestinationUnavailable, RAUpdateEventStack, func(c *p1Case) {
			r := c.snap.Regions["us-east-1"]
			d := *r.Rule.Destination
			d.State = "INACTIVE"
			r.Rule.Destination = &d
			c.snap.Regions["us-east-1"] = r
		}},
		{"connection deauthorized", SetupStageDestinationReady, RRDestinationUnavailable, RAUpdateEventStack, func(c *p1Case) {
			r := c.snap.Regions["us-east-1"]
			d := *r.Rule.Destination
			d.ConnectionState = "DEAUTHORIZED"
			r.Rule.Destination = &d
			c.snap.Regions["us-east-1"] = r
		}},
		{"wrong secret", SetupStageDeliveryHealthy, RRDeliveryFailing, RACheckEventSecret, func(c *p1Case) {
			r := c.snap.Regions["us-east-1"]
			v := 12.0
			r.RuleMetrics = &awsdiscovery.MetricsFact{WindowHours: 24, Invocations: 12, Failed: 12, SentToDLQ: 12, DLQVisible: &v}
			c.snap.Regions["us-east-1"] = r
		}},
		{"metrics denied", SetupStageDeliveryHealthy, RRInsufficientPermissions, RAUpdateDiscoveryStack, func(c *p1Case) {
			r := c.snap.Regions["us-east-1"]
			r.RuleMetrics = &awsdiscovery.MetricsFact{Fault: &awsdiscovery.ReadFault{Call: "cloudwatch:GetMetricData", Code: "AccessDenied", Denied: true}}
			c.snap.Regions["us-east-1"] = r
		}},
		{"trails denied", SetupStageTrailLogging, RRInsufficientPermissions, RAUpdateDiscoveryStack, func(c *p1Case) {
			c.snap.Trails["us-east-1"] = awsdiscovery.TrailsFact{Fault: &awsdiscovery.ReadFault{Call: "cloudtrail:DescribeTrails", Code: "AccessDeniedException", Denied: true}}
		}},
		{"no session", SetupStageTrailLogging, RRReadFailed, RARetry, func(c *p1Case) {
			c.snap = &MonitoringSnapshot{ReadAt: time.Now(), Fault: &awsdiscovery.ReadFault{Call: "sts:AssumeRole", Code: "session"}}
		}},
		{"not read", SetupStageTrailLogging, RRNotRead, "", func(c *p1Case) { c.snap = nil }},
		{"stream off", SetupStageStackLaunched, RRStreamNotEnabled, RACreateEventSecret, func(c *p1Case) {
			c.view.State = AgentEventStreamNotConfigured
		}},
	} {
		c := p1UberX(conn)
		c.snap.Trails["us-east-1"] = awsdiscovery.TrailsFact{Region: "us-east-1", Trails: []awsdiscovery.TrailFact{ok}}
		tc.m(&c)
		setup, _ := c.run()
		ev := p1Stage(t, setup, SetupStageEventsReceived)
		if setup.Next != tc.stage || setup.Blocker == nil || p1Str(setup.Blocker.ReasonCode) != tc.reason ||
			p1Str(setup.Blocker.Action) != tc.action {
			t.Errorf("%s: next %q blocker %+v", tc.name, setup.Next, setup.Blocker)
			continue
		}
		if ev.State == SetupPending || p1Str(ev.ReasonCode) == RRAwaitingFirstEvent {
			t.Errorf("%s: events say wait: %+v", tc.name, ev)
		}
	}

	// A receiving region proves what could not be read, never a fault AWS reports.
	c = p1UberX(conn)
	c.delivery.Regions[0].State = StreamRegionReceiving
	c.snap = nil
	if setup, _ := c.run(); p1Stage(t, setup, SetupStageTrailLogging).State != SetupDone || p1Stage(t, setup, SetupStageTrailLogging).Basis != basisDelivery {
		t.Errorf("receiving, not read: %+v", p1Stage(t, setup, SetupStageTrailLogging))
	}
	c = p1UberX(conn)
	c.delivery.Regions[0].State = StreamRegionReceiving
	c.snap.Trails["us-east-1"] = awsdiscovery.TrailsFact{Trails: []awsdiscovery.TrailFact{p1Trail("t", "us-east-1", true, false, true, true)}}
	if setup, _ := c.run(); p1Stage(t, setup, SetupStageTrailLogging).State != SetupFailed {
		t.Errorf("receiving but stopped now: %+v", p1Stage(t, setup, SetupStageTrailLogging))
	}
}

// Deploy links with CreateTrail / ForwardGuardDutyFindings only on choice.
func TestP1DeployLinkWithCreateTrail(t *testing.T) {
	t.Setenv(envAWSTemplateBaseURL, "https://authsec-templates.s3.us-east-1.amazonaws.com")
	t.Setenv(AgentEventIngestURLEnv, "https://app.example.test/authsec/ingest/aws/events")
	conn := uuid.MustParse("0b6c7e5e-1111-4222-8333-944444444444")
	plain := BuildEventStreamDeploy(conn, "us-east-1", "")
	for _, link := range []string{plain.StackSet.QuickCreateURL, plain.SingleRegion.QuickCreateURL} {
		if strings.Contains(link, "param_CreateTrail=true") || strings.Contains(link, "ForwardGuardDutyFindings") {
			t.Fatalf("on by default: %s", link)
		}
	}
	if plain.Choices.CreateTrail || plain.Choices.ForwardGuardDuty || plain.Trail.Parameter != "CreateTrail" || plain.Trail.Creates == nil {
		t.Fatalf("plain: %+v", plain)
	}
	d := BuildEventStreamDeployWith(conn, "us-east-1", "", EventStreamDeployChoices{CreateTrail: true, ForwardGuardDuty: true})
	if !d.StackSet.Available || !d.SingleRegion.Available {
		t.Fatalf("links: %q %q", d.StackSet.Reason, d.SingleRegion.Reason)
	}
	for _, link := range []string{d.StackSet.QuickCreateURL, d.SingleRegion.QuickCreateURL} {
		if !strings.Contains(link, "param_CreateTrail=true") || !strings.Contains(link, "param_ForwardGuardDutyFindings=true") ||
			strings.Contains(link, "EventSecret") {
			t.Errorf("chosen link: %s", link)
		}
	}
	for _, params := range [][]CFNParameter{d.StackSet.Parameters, d.SingleRegion.Parameters} {
		got := map[string]string{}
		for _, p := range params {
			got[p.ParameterKey] = p.ParameterValue
		}
		if got["CreateTrail"] != "true" || got["ForwardGuardDutyFindings"] != "true" {
			t.Errorf("parameters %v", got)
		}
	}
	if !d.Choices.CreateTrail || !strings.Contains(d.Trail.Creates.Cost, "never deletes") {
		t.Errorf("choices/consent: %+v %+v", d.Choices, d.Trail.Creates)
	}
	// GuardDuty forwarding is offered when the launch region has an enabled
	// detector and nothing forwards it.
	c := p1UberX(conn)
	r := c.snap.Regions["us-east-1"]
	r.Detector = awsdiscovery.DetectorFact{Present: true, ID: "d", Status: "ENABLED"}
	c.snap.Regions["us-east-1"] = r
	_, rd := c.run()
	if o := WithDeployOffers(plain, rd, c.stacks); !o.GuardDuty.Offered || o.GuardDuty.ExistingStack == nil {
		t.Errorf("guardduty offer %+v", o.GuardDuty)
	}
	if _, err := url.Parse(d.StackSet.QuickCreateURL); err != nil {
		t.Fatal(err)
	}
}

// Trails AuthSec's stacks created are recorded; the purge names them and
// their retained bucket, chargeable.
func TestP1CreatedTrailsAndPurgeLeftovers(t *testing.T) {
	arn := "arn:aws:cloudtrail:us-east-1:" + p1Account + ":trail/AuthSecAgentRuntime-x"
	launcher := &awsdiscovery.StackStatus{State: awsdiscovery.StackFound, StackName: "AuthSec-EventStream-abcd",
		Parameters: map[string]string{"CreateTrail": "true"}, Outputs: map[string]string{"TrailArn": arn}}
	stacks := map[string]stackRead{
		"us-east-1": {Status: awsdiscovery.StackStatus{State: awsdiscovery.StackFound, Parameters: map[string]string{"CreateTrail": "false"}, Launcher: launcher}},
		"eu-west-1": {Status: awsdiscovery.StackStatus{State: awsdiscovery.StackFound, Parameters: map[string]string{"CreateTrail": "false"}}},
	}
	snap := &MonitoringSnapshot{Trails: map[string]awsdiscovery.TrailsFact{"us-east-1": {Trails: []awsdiscovery.TrailFact{
		{ARN: arn, S3Bucket: "authsec-eventstream-trailbucket-1"}, {ARN: "arn:aws:cloudtrail:us-east-1:" + p1Account + ":trail/theirs", S3Bucket: "theirs"}}}}}
	now := time.Now()
	got := createdTrails(stacks, snap, now)
	if len(got) != 1 || got[0].TrailARN != arn || got[0].Bucket != "authsec-eventstream-trailbucket-1" || got[0].StackName != "AuthSec-EventStream-abcd" {
		t.Fatalf("created %+v", got)
	}
	merged, changed := mergeTrails(nil, got)
	if !changed || len(merged) != 1 {
		t.Fatal("merge new")
	}
	if _, changed := mergeTrails(merged, got); changed {
		t.Fatal("merge same is a change")
	}
	noBucket := []models.AWSEventStreamTrail{{TrailARN: arn}}
	if m, changed := mergeTrails(noBucket, got); !changed || m[0].Bucket == "" {
		t.Fatal("a learned bucket fills the entry")
	}
	items := eventStreamTrailLeftovers(models.AWSConnectorAttrs{EventStreamTrails: merged}, p1Account)
	if len(items) != 2 || items[0].Kind != LeftInAWSCloudTrailTrail || items[1].Kind != LeftInAWSCloudTrailBucket ||
		!items[1].Chargeable || !strings.Contains(items[1].HowToRemove, "never deletes") || !strings.Contains(items[1].ConsoleURL, "/s3/buckets/") {
		t.Fatalf("leftovers %+v", items)
	}
	raw, _ := json.Marshal(items[1].receipt())
	if !strings.Contains(string(raw), `"chargeable":true`) || !strings.Contains(string(raw), `"kind":"cloudtrail_bucket"`) {
		t.Fatalf("json %s", raw)
	}
	// A created-by-AuthSec trail is marked in the readiness view.
	_, _, views := decideTrail("us-east-1", p1Account, snap.Trails["us-east-1"], map[string]bool{arn: true})
	if !views[0].CreatedByAuthSec || views[1].CreatedByAuthSec {
		t.Fatalf("views %+v", views)
	}
}

// The probe caches, rate limits refresh and shares one read.
type p1CountingAPI struct {
	awsdiscovery.MonitoringAPI
	n int32
}

func (a *p1CountingAPI) DescribeTrails(context.Context, string) ([]awsdiscovery.TrailFact, error) {
	atomic.AddInt32(&a.n, 1)
	return nil, nil
}
func (a *p1CountingAPI) DescribeRule(context.Context, string, string) (string, error) {
	return "", awsdiscovery.ErrRuleNotFound
}
func (a *p1CountingAPI) ListDetectors(context.Context, string) ([]string, error) { return nil, nil }
func (a *p1CountingAPI) DescribeOrganization(context.Context) (string, error)    { return "", nil }

func TestP1ProbeCacheAndRateLimit(t *testing.T) {
	api := &p1CountingAPI{}
	p := NewLiveMonitoringProbe(nil, func(context.Context, uuid.UUID, uuid.UUID) (awsdiscovery.MonitoringAPI, error) { return api, nil })
	now := time.Now()
	p.now = func() time.Time { return now }
	ws, conn := uuid.New(), uuid.New()
	in := MonitoringReadInput{Account: p1Account, Regions: []string{"us-east-1"}}
	if s, _ := p.Read(context.Background(), ws, conn, in); s == nil || s.Regions["us-east-1"].Rule.Found {
		t.Fatalf("first read %+v", s)
	}
	p.Read(context.Background(), ws, conn, in)
	if atomic.LoadInt32(&api.n) != 1 {
		t.Fatalf("cached read made %d reads", api.n)
	}
	in.Refresh = true
	if _, refused := p.Read(context.Background(), ws, conn, in); refused == "" || atomic.LoadInt32(&api.n) != 1 {
		t.Fatalf("refresh within a minute: %q %d", refused, api.n)
	}
	now = now.Add(2 * time.Minute)
	if _, refused := p.Read(context.Background(), ws, conn, in); refused != "" || atomic.LoadInt32(&api.n) != 2 {
		t.Fatalf("refresh after a minute: %q %d", refused, api.n)
	}
	in.Refresh = false
	now = now.Add(6 * time.Minute)
	p.Read(context.Background(), ws, conn, in)
	if atomic.LoadInt32(&api.n) != 3 || p.Cached(ws, conn) == nil || p.Cached(uuid.New(), conn) != nil {
		t.Fatalf("expiry: %d", api.n)
	}
}
