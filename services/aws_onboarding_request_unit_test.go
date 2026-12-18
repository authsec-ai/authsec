package services

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
)

// Unit tests of the unified onboarding's state machine and decisions
// (AS-275..AS-282). The database flows are tests/integration/aws_unified_onboarding_test.go.

func boolp(b bool) *bool { return &b }

func trailFact(region, home string, multi, logging, read, write bool) awsdiscovery.TrailsFact {
	t := awsdiscovery.TrailFact{ARN: "arn:aws:cloudtrail:" + home + ":111111111111:trail/t", Name: "t", HomeRegion: home,
		Account: "111111111111", MultiRegion: multi, Logging: boolp(logging),
		Selectors: &awsdiscovery.SelectorFacts{ManagementRead: read, ManagementWrite: write}}
	return awsdiscovery.TrailsFact{Region: region, Trails: []awsdiscovery.TrailFact{t}}
}

func TestDecideTrailAction(t *testing.T) {
	regions := []string{"us-east-1", "eu-west-1"}
	none := map[string]awsdiscovery.TrailsFact{"us-east-1": {Region: "us-east-1"}, "eu-west-1": {Region: "eu-west-1"}}
	multi := map[string]awsdiscovery.TrailsFact{
		"us-east-1": trailFact("us-east-1", "us-east-1", true, true, true, true),
		"eu-west-1": trailFact("eu-west-1", "us-east-1", true, true, true, true)}
	stopped := map[string]awsdiscovery.TrailsFact{
		"us-east-1": trailFact("us-east-1", "us-east-1", true, false, true, true),
		"eu-west-1": trailFact("eu-west-1", "us-east-1", true, false, true, true)}
	partial := map[string]awsdiscovery.TrailsFact{
		"us-east-1": trailFact("us-east-1", "us-east-1", false, true, true, true), "eu-west-1": {Region: "eu-west-1"}}
	denied := map[string]awsdiscovery.TrailsFact{
		"us-east-1": {Region: "us-east-1", Fault: &awsdiscovery.ReadFault{Call: "cloudtrail:DescribeTrails", Code: "AccessDenied", Denied: true}},
		"eu-west-1": {Region: "eu-west-1"}}
	for name, tc := range map[string]struct {
		facts   map[string]awsdiscovery.TrailsFact
		consent bool
		action  string
		reason  string
	}{
		"no trail, consent":     {none, true, awsdiscovery.TrailActionCreate, RRCloudTrailMissing},
		"no trail, no consent":  {none, false, awsdiscovery.TrailActionNone, "not_consented"},
		"compatible reused":     {multi, true, awsdiscovery.TrailActionReuse, ""},
		"stopped never doubled": {stopped, true, awsdiscovery.TrailActionNone, RRCloudTrailStopped},
		// One region covered, one without a trail: a new multi-region trail
		// would log the covered one twice.
		"partial coverage": {partial, true, awsdiscovery.TrailActionNone, "trail_partial_coverage"},
		"unreadable":       {denied, true, awsdiscovery.TrailActionNone, RRInsufficientPermissions},
	} {
		action, reason := decideTrailAction(tc.facts, "111111111111", regions, tc.consent)
		if action != tc.action || reason != tc.reason {
			t.Errorf("%s: got %s/%s want %s/%s", name, action, reason, tc.action, tc.reason)
		}
	}
}

func TestDecideGuardDutyAction(t *testing.T) {
	for name, tc := range map[string]struct {
		d       awsdiscovery.DetectorFact
		consent bool
		action  string
		reason  string
	}{
		"enabled reused":        {awsdiscovery.DetectorFact{Present: true, ID: "d", Status: "ENABLED"}, true, awsdiscovery.GuardDutyActionReuse, ""},
		"missing, consent":      {awsdiscovery.DetectorFact{}, true, awsdiscovery.GuardDutyActionEnable, "detector_missing"},
		"missing, no consent":   {awsdiscovery.DetectorFact{}, false, awsdiscovery.GuardDutyActionNone, "detector_missing"},
		"suspended, org admin":  {awsdiscovery.DetectorFact{Present: true, Status: "DISABLED", AdminAccount: "222222222222"}, true, awsdiscovery.GuardDutyActionOrgManaged, "detector_suspended"},
		"suspended, no admin":   {awsdiscovery.DetectorFact{Present: true, Status: "DISABLED"}, true, awsdiscovery.GuardDutyActionNone, "detector_suspended"},
		"denied, never created": {awsdiscovery.DetectorFact{Fault: &awsdiscovery.ReadFault{Denied: true}}, true, awsdiscovery.GuardDutyActionNone, RRInsufficientPermissions},
		"failed, never created": {awsdiscovery.DetectorFact{Fault: &awsdiscovery.ReadFault{Code: "Throttling"}}, true, awsdiscovery.GuardDutyActionNone, RRReadFailed},
	} {
		action, reason := decideGuardDutyAction(tc.d, tc.consent)
		if action != tc.action || reason != tc.reason {
			t.Errorf("%s: got %s/%s want %s/%s", name, action, reason, tc.action, tc.reason)
		}
	}
}

func reqWith(states map[string]*AWSReqCapState) *awsOnbRequest {
	r := &awsOnbRequest{Capabilities: json.RawMessage(`{}`), CapabilityState: json.RawMessage(`{}`)}
	r.setCapStates(states)
	return r
}

func TestFinalStatus(t *testing.T) {
	st := func(req bool, status string) *AWSReqCapState { return &AWSReqCapState{Requested: req, Status: status} }
	for name, tc := range map[string]struct {
		states  map[string]*AWSReqCapState
		want    string
		pending bool
	}{
		"all ready":          {map[string]*AWSReqCapState{CapDiscovery: st(true, CapReady), CapRemediation: st(false, CapNotSelected)}, AWSReqReady, false},
		"one blocked":        {map[string]*AWSReqCapState{CapDiscovery: st(true, CapReady), CapGuardDuty: st(true, CapActionRequired)}, AWSReqActionRequired, false},
		"failed blocks":      {map[string]*AWSReqCapState{CapDiscovery: st(true, CapReady), CapEnforcement: st(true, CapFailed)}, AWSReqActionRequired, false},
		"unverifiable":       {map[string]*AWSReqCapState{CapDiscovery: st(true, CapReady), CapLiveMonitoring: st(true, CapUnable)}, AWSReqPartiallyReady, false},
		"still provisioning": {map[string]*AWSReqCapState{CapDiscovery: st(true, CapReady), CapEnforcement: st(true, CapProvisioning)}, AWSReqPartiallyReady, true},
		// Not selected never counts, whatever it says.
		"unselected ignored": {map[string]*AWSReqCapState{CapDiscovery: st(true, CapReady), CapGuardDuty: st(false, CapActionRequired)}, AWSReqReady, false},
	} {
		got, pending := finalStatus(reqWith(tc.states))
		if got != tc.want || pending != tc.pending {
			t.Errorf("%s: got %s/%v want %s/%v", name, got, pending, tc.want, tc.pending)
		}
	}
}

// Every way a request ends clears its pending secret hash; settling keeps
// the reconcile hourly; a stack reporting back stops the clock.
func TestTransitionClearsSecretAndSchedules(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	s := &AWSOnboardingRequestService{now: func() time.Time { return now }}
	mk := func() *awsOnbRequest {
		h, p := "0000000000000000000000000000000000000000000000000000000000000000", "aev_abcd"
		exp := now.Add(time.Hour)
		return &awsOnbRequest{Status: AWSReqAwaiting, PendingSecretHash: &h, PendingSecretPrefix: &p, ExpiresAt: &exp,
			Capabilities: json.RawMessage(`{}`), CapabilityState: json.RawMessage(`{}`)}
	}
	for _, status := range []string{AWSReqFailed, AWSReqExpired, AWSReqCancelled} {
		r := mk()
		s.transition(r, status)
		if r.PendingSecretHash != nil || r.NextReconcileAt != nil || r.TerminalAt == nil || r.ExpiresAt != nil {
			t.Errorf("%s: secret %v next %v terminal %v expires %v", status, r.PendingSecretHash, r.NextReconcileAt, r.TerminalAt, r.ExpiresAt)
		}
	}
	r := mk()
	s.transition(r, AWSReqDeploying)
	if r.ExpiresAt != nil || r.NextReconcileAt == nil || !r.NextReconcileAt.Equal(now.Add(awsReqOpenEvery)) || r.PendingSecretHash == nil {
		t.Errorf("deploying: expires %v next %v", r.ExpiresAt, r.NextReconcileAt)
	}
	s.transition(r, AWSReqReady)
	if r.NextReconcileAt == nil || !r.NextReconcileAt.Equal(now.Add(awsReqSettledEvery)) || r.TerminalAt == nil {
		t.Errorf("ready: next %v", r.NextReconcileAt)
	}
	r.LastErrorCode = ""
	s.failDetail(r, AWSOnbCodeAccountAlreadyConnected, "x", map[string]any{"connector_id": "c"})
	if r.Status != AWSReqFailed || string(r.LastErrorDetail) != `{"connector_id":"c"}` {
		t.Errorf("fail detail: %s %s", r.Status, r.LastErrorDetail)
	}
}

func TestCapabilitiesNormalise(t *testing.T) {
	var c AWSReqCapabilities
	c.Discovery = true
	c.CloudTrail.CreateIfMissing = true
	c.GuardDuty.Forward, c.GuardDuty.EnableIfMissing = true, true
	c.normalise()
	if c.CloudTrail.CreateIfMissing || c.GuardDuty.Forward || c.GuardDuty.EnableIfMissing {
		t.Fatalf("consents without monitoring kept: %+v", c)
	}
	c.LiveMonitoring = true
	c.GuardDuty.EnableIfMissing = true
	c.normalise()
	if c.GuardDuty.EnableIfMissing {
		t.Fatal("enable without forward kept")
	}
	if !c.requested(CapDiscovery) || !c.requested(CapCloudTrail) || c.requested(CapGuardDuty) || c.requested(CapEnforcement) {
		t.Fatalf("requested: %+v", c)
	}
}

func TestExternalIDHashIsKeyedAndStable(t *testing.T) {
	a, b := AWSReqExternalIDHash("abc.def"), AWSReqExternalIDHash("abc.def")
	if a != b || len(a) != 64 || a == sha256Hex("abc.def") {
		t.Fatalf("hash %s %s", a, b)
	}
	if !awsReqHashEqual(a, &b) || awsReqHashEqual(a, nil) {
		t.Fatal("compare")
	}
}

func TestNextAction(t *testing.T) {
	r := reqWith(map[string]*AWSReqCapState{})
	r.Capabilities = json.RawMessage(`{"live_monitoring":true}`)
	r.Status = AWSReqDraft
	if n := awsReqNext(r, nil); n.Action != "launch_stack" {
		t.Fatalf("draft: %+v", n)
	}
	r.Status = AWSReqActionRequired
	act := RAConfigureCloudTrail
	if n := awsReqNext(r, map[string]*AWSReqCapState{CapCloudTrail: {Requested: true, Status: CapActionRequired, Action: &act}}); n.Action != act {
		t.Fatalf("action_required: %+v", n)
	}
	r.Status = AWSReqExpired
	if n := awsReqNext(r, nil); n.Action != "start_again" {
		t.Fatalf("expired: %+v", n)
	}
}

func TestGuardDutyEvalOtherRegions(t *testing.T) {
	r := &awsOnbRequest{DeploymentRegion: "us-east-1"}
	gd := GuardDutyReadiness{State: GDNotEnabledInAWS, Regions: []GuardDutyRegion{
		{Region: "us-east-1", State: GDNoFindingsYet}, {Region: "eu-west-1", State: GDNotEnabledInAWS}}}
	ev := guardDutyEval(r, gd)
	if ev.status != CapActionRequired || ev.reason != "other_regions_not_enabled" || ev.action != RAEnableGuardDuty {
		t.Fatalf("other regions: %+v", ev)
	}
	st := &AWSReqCapState{}
	ev.mod(st)
	if len(st.Regions) != 1 || st.Regions[0] != "eu-west-1" || st.GuardDutyState == nil || *st.GuardDutyState != GDNoFindingsYet {
		t.Fatalf("mod: %+v", st)
	}
	gd.Regions = gd.Regions[:1]
	if ev := guardDutyEval(r, gd); ev.status != CapReady {
		t.Fatalf("deployment region only: %+v", ev)
	}
}

func TestRegistrationManagedRowsAccountAndShape(t *testing.T) {
	conn, acct := uuid.New(), "111111111111"
	r := &awsOnbRequest{AccountID: &acct, ConnectorID: &conn, CreatedAt: time.Now()}
	p := awsdiscovery.EventStreamRegistrationProperties{
		RuleArns:       awsdiscovery.CFNList{"arn:aws:events:us-east-1:111111111111:rule/AuthSecAgentRuntime-x", "arn:aws:events:us-east-1:999999999999:rule/other"},
		InvokeRoleArns: awsdiscovery.CFNList{"arn:aws:iam::111111111111:role/AuthSec-EventStream-x-AuthSecEventInvokeRole-1"},
		TrailArn:       "not-an-arn", DetectorID: "abc123",
	}
	stack := awsdiscovery.StackRef{Partition: "aws", Region: "us-east-1", AccountID: acct}
	rows := registrationManagedRows(r, "arn:aws:cloudformation:us-east-1:111111111111:stack/s/1", stack, p, time.Now())
	kinds := map[string]bool{}
	for _, row := range rows {
		kinds[row.Kind] = true
		if row.AccountID != acct || row.ConnectorID != conn {
			t.Fatalf("row %+v", row)
		}
	}
	// Another account's ARN and a malformed one are never recorded.
	if len(rows) != 3 || !kinds[awsdiscovery.ManagedEventRule] || !kinds[awsdiscovery.ManagedEventInvokeRole] || !kinds[awsdiscovery.ManagedGuardDutyDetector] {
		t.Fatalf("rows %+v", rows)
	}
}
