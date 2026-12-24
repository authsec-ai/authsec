package services

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/models"
)

// P3 Complete setup, purge leftovers and the reconnect guard
// (wt/CONTRACT-aws-health.md Part U; AS-295..AS-299).

var uberConnector = uuid.MustParse("3c2f4e87-6c23-478b-ab22-1a1b5ad09395")

const uberAccount = "268257862962"

func csStr(s string) *string { return &s }

// uberShape is production's UberX integration: the single-region event
// stream stack on template 2026-11-27 (no invokedBy exclusion), no trail, a
// GuardDuty detector and no forwarding, enforcement bound, no remediation.
func uberShape(consent CompleteSetupConsent) planInput {
	stackID := "arn:aws:cloudformation:us-east-1:" + uberAccount + ":stack/AuthSec-EventStream-3c2f4e87-us-east-1/0a1b2c3d"
	var r MonitoringReadiness
	r.Basis = "aws"
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	r.ReadAt = &now
	r.Components.CloudTrail = ComponentReadiness{Status: CompActionRequired, ReasonCode: csStr(RRCloudTrailMissing),
		Regions: []ComponentRegion{{Region: "us-east-1", Status: CompActionRequired, ReasonCode: csStr(RRCloudTrailMissing)}}}
	g := GuardDutyRegion{Region: "us-east-1", State: GDForwardingMissing, ReasonCode: csStr(RRForwardingMissing)}
	g.Detector.Present = true
	r.GuardDuty = GuardDutyReadiness{State: GDForwardingMissing, Regions: []GuardDutyRegion{g}}
	return planInput{
		ConnectorID: uberConnector, Account: uberAccount, StreamActive: true, Readiness: r,
		Stacks: map[string]stackRead{"us-east-1": {Status: awsdiscovery.StackStatus{Region: "us-east-1", State: awsdiscovery.StackFound,
			StackName: "AuthSec-EventStream-3c2f4e87-us-east-1", StackStatus: "CREATE_COMPLETE", StackID: stackID,
			Parameters: map[string]string{"CreateTrail": "false", "ForwardGuardDutyFindings": "false"},
			Outputs:    map[string]string{"TemplateVersion": "2026-11-27"}}}},
		ComponentsRead: true,
		Bindings:       completeSetupBindings{Enforcement: []string{"verified"}},
		LaunchRegion:   "us-east-1", Consent: consent,
		Config: awsdiscovery.CallbackConfig{TemplateBaseURL: "https://templates.example.com"}, Now: now,
	}
}

func findAction(list []CompleteSetupAction, id string) *CompleteSetupAction {
	for i := range list {
		if list[i].ID == id {
			return &list[i]
		}
	}
	return nil
}

func TestCompleteSetupUberXShape(t *testing.T) {
	plan := planCompleteSetup(uberShape(CompleteSetupConsent{CreateTrail: true}))
	if plan.NothingToDo || plan.Layout != "separate" {
		t.Fatalf("nothing_to_do=%v layout=%s", plan.NothingToDo, plan.Layout)
	}

	// The trail-only stack, linked because consent was given.
	tr := findAction(plan.Actions, CSCreateTrail)
	if tr == nil || tr.Kind != CSKindQuickCreate || tr.Reason != RRCloudTrailMissing || !tr.Chargeable || !tr.ConsentRequired {
		t.Fatalf("create_trail %+v", tr)
	}
	if len(tr.QuickCreate.Links) != 1 || tr.QuickCreate.Links[0].URL == nil {
		t.Fatalf("trail link %+v", tr.QuickCreate)
	}
	u := *tr.QuickCreate.Links[0].URL
	for _, want := range []string{"authsec-aws-trail.yaml", "AuthSec-Trail-3c2f4e87", "param_ConnectorId=" + uberConnector.String(),
		"%2Faws%2Fcomponents%2F" + awsdiscovery.ComponentTemplateVersion + "%2F"} {
		if !strings.Contains(u, want) {
			t.Errorf("trail link lacks %q: %s", want, u)
		}
	}
	if strings.Contains(u, "EventSecret") {
		t.Errorf("trail link names the secret: %s", u)
	}

	// The old template: update the stack to the current template, secret kept.
	up := findAction(plan.Actions, CSUpdateTemplate)
	if up == nil || up.Kind != CSKindStackUpdate || up.Reason != CSReasonTemplateOutdated || up.StackUpdate == nil {
		t.Fatalf("update_event_stream_template %+v", up)
	}
	su := up.StackUpdate
	if su.TemplateURL == nil || !strings.HasSuffix(*su.TemplateURL, "/aws/agent-runtime/"+awsdiscovery.AgentEventStreamTemplateVersion+"/authsec-agent-event-stream.yaml") {
		t.Errorf("template url %v", su.TemplateURL)
	}
	if !hasParam(su.Parameters, "EventSecret", "", true) || su.Variant != "region" || !strings.Contains(su.UpdateURL, "#/stacks/update") {
		t.Errorf("stack update %+v", su)
	}

	// Forwarding off with a detector present: update the same stack.
	fw := findAction(plan.Optional, CSForwardGuardDuty)
	if fw == nil || fw.Kind != CSKindStackUpdate || fw.StackUpdate.StackName != "AuthSec-EventStream-3c2f4e87-us-east-1" {
		t.Fatalf("forward_guardduty %+v", fw)
	}
	if !hasParam(fw.StackUpdate.Parameters, "ForwardGuardDutyFindings", "true", false) || !hasParam(fw.StackUpdate.Parameters, "EventSecret", "", true) {
		t.Errorf("forward params %+v", fw.StackUpdate.Parameters)
	}
	if !strings.Contains(strings.Join(fw.StackUpdate.Steps, " "), "both changes in one update") {
		t.Errorf("forward steps do not combine with the template update: %v", fw.StackUpdate.Steps)
	}
	// Detector present: never a detector stack. Enforcement bound: not offered.
	if findAction(plan.Actions, CSEnableGuardDuty) != nil || findAction(plan.Optional, CSEnableGuardDuty) != nil {
		t.Errorf("a detector was offered where one exists")
	}
	if findAction(plan.Optional, CSSetUpEnforcement) != nil || findAction(plan.Optional, CSSetUpRemediation) == nil {
		t.Errorf("binding actions %+v", plan.Optional)
	}

	// Without consent: the same action, no link.
	plain := planCompleteSetup(uberShape(CompleteSetupConsent{}))
	if a := findAction(plain.Actions, CSCreateTrail); a == nil || a.QuickCreate.Links[0].URL != nil || a.Consented {
		t.Errorf("unconsented trail %+v", a)
	}
}

func hasParam(ps []CSStackParam, name, value string, previous bool) bool {
	for _, p := range ps {
		if p.Name == name && p.Value == value && p.UsePreviousValue == previous {
			return true
		}
	}
	return false
}

// healthy: current template, trail verified, findings forwarded, both bindings.
func healthyShape() planInput {
	p := uberShape(CompleteSetupConsent{})
	p.Readiness.Components.CloudTrail = ComponentReadiness{Status: CompReady,
		Regions: []ComponentRegion{{Region: "us-east-1", Status: CompReady}}}
	g := GuardDutyRegion{Region: "us-east-1", State: GDNoFindingsYet}
	g.Detector.Present = true
	p.Readiness.GuardDuty = GuardDutyReadiness{State: GDNoFindingsYet, Regions: []GuardDutyRegion{g}}
	sr := p.Stacks["us-east-1"]
	sr.Status.Outputs = map[string]string{"TemplateVersion": awsdiscovery.AgentEventStreamTemplateVersion}
	sr.Status.Parameters["ForwardGuardDutyFindings"] = "true"
	p.Stacks["us-east-1"] = sr
	p.Bindings = completeSetupBindings{Enforcement: []string{"verified"}, Remediation: []string{"verified"}}
	return p
}

// AS-396: DNS query log groups named in Complete setup set the integration
// stack's DnsQueryLogGroupArns: on the parent update the plan already holds,
// else as an update of the parent alone, every other parameter kept.
func TestCompleteSetupSetsDNSQueryLogGroupsOnTheIntegrationStack(t *testing.T) {
	root := "arn:aws:cloudformation:us-east-1:" + uberAccount + ":stack/AuthSec-Integration-ab12cd34/9f8e7d6c"
	groups := []string{"arn:aws:logs:us-east-1:" + uberAccount + ":log-group:/dns/vpc-a:*"}

	// Healthy integration: the parent update is the only action.
	p := healthyShape()
	p.IntegrationRoot, p.DNSQueryLogGroups = root, groups
	plan := planCompleteSetup(p)
	a := findAction(plan.Actions, CSSetDNSQueryLogGroups)
	if a == nil || plan.NothingToDo || len(plan.Actions) != 1 || a.Kind != CSKindStackUpdate || a.StackUpdate == nil {
		t.Fatalf("set_dns_query_log_groups %+v (plan %+v)", a, plan)
	}
	su := a.StackUpdate
	if su.StackID != root || su.StackName != "AuthSec-Integration-ab12cd34" || su.Region != "us-east-1" ||
		su.TemplateURL == nil || !strings.HasSuffix(*su.TemplateURL, "/aws/integration/"+awsdiscovery.IntegrationTemplateVersion+"/authsec-aws-integration.yaml") {
		t.Errorf("parent update %+v", su)
	}
	if len(su.Parameters) != 1 || !hasParam(su.Parameters, "DnsQueryLogGroupArns", groups[0], false) {
		t.Errorf("only DnsQueryLogGroupArns may change: %+v", su.Parameters)
	}
	if steps := strings.Join(su.Steps, " "); !strings.Contains(steps, "Keep every other parameter") || !strings.Contains(steps, groups[0]) {
		t.Errorf("steps %v", su.Steps)
	}

	// An outdated nested event stream: one parent update carries both.
	p = uberShape(CompleteSetupConsent{})
	launcher := awsdiscovery.StackStatus{Region: "us-east-1", State: awsdiscovery.StackFound, StackName: "AuthSec-Integration-ab12cd34-Monitoring-X",
		StackStatus: "CREATE_COMPLETE", StackID: "arn:aws:cloudformation:us-east-1:" + uberAccount + ":stack/AuthSec-Integration-ab12cd34-Monitoring-X/1",
		Outputs: map[string]string{"TemplateVersion": "2026-12-18"}}
	sr := p.Stacks["us-east-1"]
	sr.Status.Launcher = &launcher
	p.Stacks["us-east-1"] = sr
	p.IntegrationRoot, p.DNSQueryLogGroups = root, groups
	plan = planCompleteSetup(p)
	if findAction(plan.Actions, CSSetDNSQueryLogGroups) != nil {
		t.Errorf("a second parent update was offered")
	}
	var parent *CompleteSetupAction
	for i := range plan.Actions {
		if plan.Actions[i].ID == CSUpdateTemplate && plan.Actions[i].StackUpdate.StackID == root {
			parent = &plan.Actions[i]
		}
	}
	if parent == nil || !hasParam(parent.StackUpdate.Parameters, "DnsQueryLogGroupArns", groups[0], false) ||
		!strings.Contains(strings.Join(parent.StackUpdate.Steps, " "), "Set DnsQueryLogGroupArns") {
		t.Fatalf("the parent update must carry the log groups: %+v", parent)
	}

	// Nothing named: nothing changes.
	p = healthyShape()
	p.IntegrationRoot = root
	if plan := planCompleteSetup(p); !plan.NothingToDo {
		t.Errorf("no log groups, no action: %+v", plan.Actions)
	}
}

func TestCompleteSetupHealthyNothingToDo(t *testing.T) {
	plan := planCompleteSetup(healthyShape())
	if !plan.NothingToDo || len(plan.Actions) != 0 || len(plan.Optional) != 0 || len(plan.Undecided) != 0 {
		t.Fatalf("healthy plan: %+v", plan)
	}
	if len(plan.Stacks) != 1 || plan.Stacks[0].Outdated {
		t.Errorf("stacks %+v", plan.Stacks)
	}
}

func TestCompleteSetupTrailNotNeeded(t *testing.T) {
	// A compatible trail is verified: no trail offered, consent refused 409.
	p := healthyShape()
	p.Consent = CompleteSetupConsent{CreateTrail: true}
	plan := planCompleteSetup(p)
	err := completeSetupConsentError(plan, p.Consent)
	var ge *GovError
	if !errors.As(err, &ge) || ge.Status != 409 || ge.Code != CSCodeTrailNotNeeded {
		t.Fatalf("want 409 trail_not_needed, got %v", err)
	}
	// An event stream stack that already creates the trail: never a second one.
	p = uberShape(CompleteSetupConsent{CreateTrail: true})
	p.Stacks["us-east-1"].Status.Parameters["CreateTrail"] = "true"
	if plan := planCompleteSetup(p); plan.has(CSCreateTrail) {
		t.Errorf("trail offered while the stack creates one")
	}
	// A trail stack of the connector exists: listed, not offered again.
	p = uberShape(CompleteSetupConsent{CreateTrail: true})
	p.Components = []awsdiscovery.AuthSecStack{{Region: "us-east-1", StackName: "AuthSec-Trail-3c2f4e87", StackStatus: "CREATE_IN_PROGRESS",
		ConnectorID: uberConnector.String(), Component: awsdiscovery.ComponentTrail}}
	plan = planCompleteSetup(p)
	if plan.has(CSCreateTrail) || completeSetupConsentError(plan, p.Consent) == nil {
		t.Errorf("trail offered while its stack exists")
	}
	// No detector to create: enable_guardduty consent refused.
	if err := completeSetupConsentError(planCompleteSetup(healthyShape()), CompleteSetupConsent{EnableGuardDuty: true}); err == nil ||
		!strings.Contains(err.Error(), "") {
		t.Errorf("detector consent accepted")
	} else if errors.As(err, &ge) && ge.Code != CSCodeDetectorNotNeeded {
		t.Errorf("code %s", ge.Code)
	}
}

func TestCompleteSetupDetectorMissing(t *testing.T) {
	p := healthyShape()
	p.Consent = CompleteSetupConsent{EnableGuardDuty: true}
	// Forwarded but GuardDuty off in us-east-1 (required); off and not
	// forwarded in eu-west-1 is folded into the same per-region kinds.
	g := GuardDutyRegion{Region: "us-east-1", State: GDNotEnabledInAWS, ReasonCode: csStr(RRDetectorMissing)}
	org := GuardDutyRegion{Region: "eu-west-1", State: GDNotSelected, ReasonCode: csStr(RRDetectorMissing)}
	org.Detector.OrgManaged = true
	p.Readiness.GuardDuty = GuardDutyReadiness{Regions: []GuardDutyRegion{g, org}}
	plan := planCompleteSetup(p)
	a := findAction(plan.Actions, CSEnableGuardDuty)
	if a == nil || len(a.Regions) != 1 || a.Regions[0] != "us-east-1" || a.QuickCreate.Links[0].URL == nil {
		t.Fatalf("enable_guardduty %+v", a)
	}
	if !strings.Contains(*a.QuickCreate.Links[0].URL, "authsec-aws-guardduty.yaml") || !strings.Contains(a.QuickCreate.Creates, "AI_ANALYST") {
		t.Errorf("detector link %+v", a.QuickCreate)
	}
	if err := completeSetupConsentError(plan, p.Consent); err != nil {
		t.Errorf("consent refused: %v", err)
	}
}

/* ------------------------------- leftovers -------------------------------- */

func leftJSON(t *testing.T, items []leftSetupItem) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, i := range items {
		raw, err := i.receipt().MarshalJSON()
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		out = append(out, m)
	}
	return out
}

func TestPurgeLeftoversP3(t *testing.T) {
	trailStack := "arn:aws:cloudformation:us-east-1:" + uberAccount + ":stack/AuthSec-Trail-3c2f4e87/1"
	gdStack := "arn:aws:cloudformation:us-east-1:" + uberAccount + ":stack/AuthSec-GuardDuty-3c2f4e87-us-east-1/2"
	a := models.AWSConnectorAttrs{
		ComponentStacks: []models.AWSComponentStack{
			{Component: "trail", StackName: "AuthSec-Trail-3c2f4e87", StackID: trailStack, Region: "us-east-1",
				TrailARN: "arn:aws:cloudtrail:us-east-1:" + uberAccount + ":trail/AuthSecAgentRuntime-x", Bucket: "authsec-trail-bucket"},
			{Component: "guardduty", StackName: "AuthSec-GuardDuty-3c2f4e87-us-east-1", StackID: gdStack, Region: "us-east-1", DetectorID: "d1"},
		},
		EventStreamTrails: []models.AWSEventStreamTrail{{TrailARN: "arn:aws:cloudtrail:us-east-1:" + uberAccount + ":trail/AuthSecAgentRuntime-x",
			Bucket: "authsec-trail-bucket", StackName: "AuthSec-Trail-3c2f4e87", Region: "us-east-1"}},
		ReusedMonitoring: []models.AWSReusedMonitoring{
			{Kind: "trail", TrailARN: "arn:aws:cloudtrail:us-east-1:" + uberAccount + ":trail/org-main", Region: "us-east-1", Organization: true},
			{Kind: "guardduty_detector", DetectorID: "d3", Region: "ap-south-1", OrgManaged: true},
			{Kind: "guardduty_detector", DetectorID: "d1", Region: "us-east-1"}, // AuthSec's: never "yours"
		},
	}
	rows := []managedDetectorRow{{Region: "eu-west-1", PhysicalARN: "arn:aws:guardduty:eu-west-1:" + uberAccount + ":detector/d2",
		StackID: "arn:aws:cloudformation:eu-west-1:" + uberAccount + ":stack/AuthSec-Integration-ab12cd34-Monitoring-X/3"}}
	parent := &integrationParent{Suffix: "ab12cd34", StackName: "AuthSec-Integration-ab12cd34",
		RootStackID: "arn:aws:cloudformation:us-east-1:" + uberAccount + ":stack/AuthSec-Integration-ab12cd34/9"}

	items := append([]leftSetupItem{parent.item(uberAccount, "aws")}, eventStreamTrailLeftovers(a, uberAccount)...)
	items = append(items, monitoringLeftoversFrom(a, uberAccount, rows)...)
	got := leftJSON(t, items)
	byKind := map[string][]map[string]any{}
	for _, m := range got {
		byKind[m["kind"].(string)] = append(byKind[m["kind"].(string)], m)
	}
	if p := byKind[LeftInAWSIntegrationStack]; len(p) != 1 || p[0]["name"] != "AuthSec-Integration-ab12cd34" ||
		!strings.Contains(p[0]["how_to_remove"].(string), "nested stacks") {
		t.Errorf("parent %v", p)
	}
	if b := byKind[LeftInAWSCloudTrailBucket]; len(b) != 1 || b[0]["name"] != "authsec-trail-bucket" || b[0]["chargeable"] != true {
		t.Errorf("trail bucket %v", b)
	}
	if len(byKind[LeftInAWSTrailStack]) != 1 || len(byKind[LeftInAWSGuardDutyStack]) != 1 {
		t.Errorf("component stacks %v", got)
	}
	dets := byKind[LeftInAWSGuardDutyDet]
	if len(dets) != 2 || dets[0]["chargeable"] != true {
		t.Fatalf("created detectors %v", dets)
	}
	reusedDet := byKind[LeftInAWSReusedDetector]
	if len(reusedDet) != 1 || reusedDet[0]["name"] != "d3" || reusedDet[0]["left_as_is"] != true || reusedDet[0]["chargeable"] != nil {
		t.Errorf("reused detector %v", reusedDet)
	}
	reusedTrail := byKind[LeftInAWSReusedTrail]
	if len(reusedTrail) != 1 || reusedTrail[0]["left_as_is"] != true || !strings.Contains(reusedTrail[0]["how_to_remove"].(string), "Nothing to remove") {
		t.Errorf("reused trail %v", reusedTrail)
	}
	for _, m := range append(reusedDet, reusedTrail...) {
		if strings.Contains(strings.ToLower(m["how_to_remove"].(string)), "delete") {
			t.Errorf("a reused resource is suggested for deletion: %v", m)
		}
	}
}

/* ------------------------------ reconnect guard ---------------------------- */

func TestOldStacksGuard(t *testing.T) {
	root := "arn:aws:cloudformation:us-east-1:" + uberAccount + ":stack/AuthSec-Integration-newnewnn/1"
	reserved := uuid.MustParse("11111111-2222-3333-4444-555555555555")
	stacks := []awsdiscovery.AuthSecStack{
		// This request's own root and child: never old.
		{StackID: root, StackName: "AuthSec-Integration-newnewnn", StackStatus: "CREATE_IN_PROGRESS", Parent: true, TemplateVersion: "2026-12-18"},
		{StackID: "arn:x:child", StackName: "AuthSec-Integration-newnewnn-Discovery-1", RootID: root, ParentID: root, StackStatus: "CREATE_IN_PROGRESS"},
		{StackID: "arn:x:mon", StackName: "AuthSec-Integration-newnewnn-Monitoring-1", RootID: root, ParentID: root, ConnectorID: reserved.String()},
		// UberX's three old stacks.
		{StackID: "arn:old:disc", StackName: "AuthSec-Discovery-a5nuf4q6", StackStatus: "CREATE_COMPLETE", TemplateVersion: "2026-12-01"},
		{StackID: "arn:old:es", StackName: "AuthSec-EventStream-3c2f4e87-us-east-1", StackStatus: "CREATE_COMPLETE",
			ConnectorID: uberConnector.String(), TemplateVersion: "2026-11-27"},
		{StackID: "arn:old:enf", StackName: "AuthSec-Enforcement-nqgqnzfg", StackStatus: "CREATE_COMPLETE", TemplateVersion: "2026-10-13"},
		// Being deleted, a customer stack, a stack merely named like AuthSec's.
		{StackID: "arn:del", StackName: "AuthSec-Trail-3c2f4e87", StackStatus: "DELETE_IN_PROGRESS", ConnectorID: uberConnector.String()},
		{StackID: "arn:cust", StackName: "payments-prod", StackStatus: "CREATE_COMPLETE"},
		{StackID: "arn:fake", StackName: "AuthSec-Lookalike", StackStatus: "CREATE_COMPLETE"},
	}
	restore := oldStackLister
	defer func() { oldStackLister = restore }()
	oldStackLister = func(ctx context.Context, cfg aws.Config, region string) ([]awsdiscovery.AuthSecStack, error) {
		if region != "us-east-1" {
			return nil, errors.New("AccessDenied") // fail-safe: ignored
		}
		return stacks, nil
	}
	r := &awsOnbRequest{RootStackID: &root, DeploymentRegion: "us-east-1", Regions: []string{"us-east-1", "eu-west-1"},
		ReservedConnectorID: reserved}
	guard := (&AWSOnboardingRequestService{}).oldStacksGuard(r, "arn:x:child")
	cfg := func(string) (aws.Config, error) { return aws.Config{}, nil }
	err := guard(context.Background(), uberAccount, cfg)
	var oe *AWSOnbError
	if !errors.As(err, &oe) || oe.Code != AWSOnbCodeOldStacksPresent {
		t.Fatalf("want old_stacks_present, got %v", err)
	}
	old, _ := oe.Detail["stacks"].([]OldAuthSecStack)
	var names []string
	for _, o := range old {
		names = append(names, o.Name)
		if o.ConsoleURL == "" {
			t.Errorf("no console link for %s", o.Name)
		}
	}
	if strings.Join(names, ",") != "AuthSec-Discovery-a5nuf4q6,AuthSec-Enforcement-nqgqnzfg,AuthSec-EventStream-3c2f4e87-us-east-1" {
		t.Errorf("old stacks %v", names)
	}

	// Nothing old (or nothing readable): the connection goes ahead.
	oldStackLister = func(ctx context.Context, cfg aws.Config, region string) ([]awsdiscovery.AuthSecStack, error) {
		return nil, errors.New("Throttling")
	}
	if err := guard(context.Background(), uberAccount, cfg); err != nil {
		t.Errorf("unreadable stacks refused the connection: %v", err)
	}

	// The refusal is final: runOnboardWithRetry never tries again.
	calls := 0
	onboard := func(ctx context.Context, ws uuid.UUID, in AWSOnboardInput, actor string) (*models.CloudConnector, bool, error) {
		calls++
		return nil, false, onbErr(AWSOnbCodeOldStacksPresent, "old")
	}
	now := time.Now()
	_, err = runOnboardWithRetry(context.Background(), onboard, time.Now, func(context.Context, time.Duration) error { return nil },
		uuid.New(), "u", AWSOnboardInput{}, "test", now.Add(10*time.Minute))
	if !errors.As(err, &oe) || oe.Code != AWSOnbCodeOldStacksPresent || calls != 1 {
		t.Errorf("retry: calls=%d err=%v", calls, err)
	}
	if awsReqReasons[AWSOnbCodeOldStacksPresent] == "" {
		t.Errorf("no customer reason for old_stacks_present")
	}
}
