package services

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
)

// SecOps review fix F4: one console variable for links, returns and
// redirect allowlists.

// DECISION F4-9: BASE_URL's compiled default never makes a link.
func TestF4ConsoleLinkNeverUsesTheDefaultBaseURL(t *testing.T) {
	prev := config.AppConfig
	config.AppConfig = &config.Config{BaseURL: config.DefaultBaseURL}
	t.Cleanup(func() { config.AppConfig = prev })
	t.Setenv(IGAUIOriginEnv, "")
	t.Setenv("BASE_URL", "")
	if got := ConsoleLink(uuid.New(), "/iga/policy"); got != "" {
		t.Fatalf("default BASE_URL made a link: %q", got)
	}
	t.Setenv("BASE_URL", config.DefaultBaseURL) // set explicitly: today's link
	if got, src := ConsoleOrigin(); got != config.DefaultBaseURL || src != "BASE_URL" {
		t.Fatalf("explicit BASE_URL: %q %q", got, src)
	}
}

func TestF4ConsolePath(t *testing.T) {
	cases := map[string]string{"/iga/policy": "/policy", "/iga": "/", "/iga?x=1": "/?x=1", "/iga#f": "/#f",
		"/igax/policy": "/igax/policy", "/discovery/x": "/discovery/x"}
	for in, want := range cases {
		if got := ConsolePath(IGAUIOriginEnv, in); got != want {
			t.Errorf("console %q -> %q, want %q", in, got, want)
		}
		if got := ConsolePath("BASE_URL", in); got != in {
			t.Errorf("BASE_URL %q -> %q", in, got)
		}
	}
}

// Redirect allowlists: connector redirect_after, the Azure and GCP returns.
func TestF4RedirectAllowlistsTakeTheConsole(t *testing.T) {
	prev := config.AppConfig
	config.AppConfig = &config.Config{UIOrigin: "https://app.authsec.test", Environment: "production"}
	t.Cleanup(func() { config.AppConfig = prev })
	t.Setenv("ENVIRONMENT", "production")
	t.Setenv(IGAUIOriginEnv, "")
	if SafeConnectRedirect("https://iga.authsec.test/connections", "") {
		t.Fatal("console redirect allowed without a console")
	}
	if consoleReturnOrigin("https://iga.authsec.test") != "" {
		t.Fatal("GCP return to an unset console")
	}
	s := &AzureOnboardingService{}
	if s.azureReturnOrigin(uuid.New(), "https://iga.authsec.test") != "" {
		t.Fatal("Azure return to an unset console")
	}

	t.Setenv(IGAUIOriginEnv, "https://iga.authsec.test")
	if !SafeConnectRedirect("https://iga.authsec.test/connections", "") {
		t.Fatal("console redirect refused")
	}
	if SafeConnectRedirect("https://evil.test/x", "") {
		t.Fatal("foreign redirect allowed")
	}
	if got := consoleReturnOrigin("https://IGA.authsec.test"); got != "https://iga.authsec.test" {
		t.Fatalf("GCP return origin %q", got)
	}
	if consoleReturnOrigin("https://evil.test") != "" {
		t.Fatal("GCP return to a foreign origin")
	}
	if got := s.azureReturnOrigin(uuid.New(), "https://iga.authsec.test"); got != "https://iga.authsec.test" {
		t.Fatalf("Azure return origin %q", got)
	}
	// The return URL on the console has no UI base path.
	cfg := &config.Config{UIOrigin: "https://app.authsec.test", UIBasePath: "/authsec"}
	if got := cfg.BuildReturnURL("https://iga.authsec.test", "/discovery/cloud/azure/oauth/callback", nil); got != "https://iga.authsec.test/discovery/cloud/azure/oauth/callback" {
		t.Fatalf("console return URL %q", got)
	}
	if got := cfg.BuildReturnURL("", "/discovery/cloud/azure/oauth/callback", nil); got != "https://app.authsec.test/authsec/discovery/cloud/azure/oauth/callback" {
		t.Fatalf("default return URL %q", got)
	}
}

var _ = context.Background

// Approval links carry release=<request id> (REVIEW-pr114 §2 "Links").
func TestF4ReleaseApprovalLink(t *testing.T) {
	prev := config.AppConfig
	config.AppConfig = &config.Config{BaseURL: "https://app.authsec.test"}
	t.Cleanup(func() { config.AppConfig = prev })
	ws, cid, rid := uuid.New(), uuid.New(), uuid.New()
	t.Setenv(IGAUIOriginEnv, "https://iga.authsec.test")
	got := ReleaseApprovalConsoleLink(ws, cid, rid)
	want := "https://iga.authsec.test/agent-runtime/containments/" + cid.String() + "?release=" + rid.String() + "&ws=" + ws.String()
	if got != want {
		t.Fatalf("console: %q, want %q", got, want)
	}
	t.Setenv(IGAUIOriginEnv, "")
	if got := ReleaseApprovalConsoleLink(ws, cid, rid); got != "https://app.authsec.test/iga/agent-runtime/containments/"+cid.String()+"?release="+rid.String()+"&ws="+ws.String() {
		t.Fatalf("fallback: %q", got)
	}
	if ReleaseApprovalConsoleLink(ws, uuid.Nil, rid) != "" {
		t.Fatal("a link without a containment")
	}
	pid := cid
	if approvalConsoleLink(ws, approvalRow{Kind: ApprovalKindContainmentRelease, ID: rid, ParentID: &pid}) == "" ||
		approvalConsoleLink(ws, approvalRow{Kind: ApprovalKindPendingChange, ID: rid}) != "" {
		t.Fatal("only release requests carry a console link")
	}
}

// DECISION F4-12: stack_launched from CloudFormation.
func TestF4StackLaunchedFromDescribeStacks(t *testing.T) {
	active := AgentEventStreamView{State: AgentEventStreamActive}
	delivery := StreamDelivery{Available: true, Regions: []StreamRegionState{
		{Region: "us-east-1", Expected: true, State: StreamRegionNeverSeen},
		{Region: "eu-west-1", Expected: true, State: StreamRegionNeverSeen},
		{Region: "ap-south-1", Expected: true, State: StreamRegionReceiving},
	}}
	base := buildEventStreamSetup(setupConnRow{}, setupScanRow{}, setupGraphRow{}, false, active, delivery)
	stage := func(s EventStreamSetup) EventStreamSetupStage {
		for _, st := range s.Stages {
			if st.Stage == SetupStageStackLaunched {
				return st
			}
		}
		t.Fatal("no stack stage")
		return EventStreamSetupStage{}
	}
	if b := stage(base); b.Basis != "first_delivery" {
		t.Fatalf("without reads: %+v", b)
	}
	if got := withStackReads(base, active, delivery, nil); stage(got).Basis != "first_delivery" {
		t.Fatal("nil reads changed the stage")
	}
	found := awsdiscovery.StackStatus{State: awsdiscovery.StackFound}
	all := map[string]stackRead{"us-east-1": {Status: found}, "eu-west-1": {Status: found}, "ap-south-1": {Status: awsdiscovery.StackStatus{State: awsdiscovery.StackNotFound}}}
	st := stage(withStackReads(base, active, delivery, all))
	if st.State != SetupDone || st.Basis != StackBasisDescribeStacks {
		t.Fatalf("all found (ap-south-1 by its deliveries): %+v", st)
	}
	missing := map[string]stackRead{"us-east-1": {Status: found}, "eu-west-1": {Status: awsdiscovery.StackStatus{State: awsdiscovery.StackNotFound}}}
	st = stage(withStackReads(base, active, delivery, missing))
	if st.State != SetupPartial {
		t.Fatalf("one missing: %+v", st)
	}
	failed := map[string]stackRead{"us-east-1": {Status: awsdiscovery.StackStatus{State: awsdiscovery.StackFailed, StackStatus: "ROLLBACK_COMPLETE"}}}
	st = stage(withStackReads(base, active, delivery, failed))
	if st.State != SetupFailed || st.Reason == nil {
		t.Fatalf("failed: %+v", st)
	}
	denied := map[string]stackRead{"us-east-1": {Err: awsdiscovery.ErrStackReadDenied}, "eu-west-1": {Err: awsdiscovery.ErrStackReadDenied}}
	st = stage(withStackReads(base, active, delivery, denied))
	if st.State != SetupPartial || st.Reason == nil {
		t.Fatalf("denied: %+v", st)
	}
	none := map[string]stackRead{"us-east-1": {Status: awsdiscovery.StackStatus{State: awsdiscovery.StackNotFound}}, "eu-west-1": {Status: awsdiscovery.StackStatus{State: awsdiscovery.StackNotFound}}}
	d2 := delivery
	d2.Regions = delivery.Regions[:2]
	st = stage(withStackReads(buildEventStreamSetup(setupConnRow{}, setupScanRow{}, setupGraphRow{}, false, active, d2), active, d2, none))
	if st.State != SetupPending || st.Reason == nil {
		t.Fatalf("none: %+v", st)
	}
	// A stream that is not on is not rewritten.
	off := AgentEventStreamView{State: "revoked"}
	if got := withStackReads(base, off, delivery, all); stage(got).Basis != "first_delivery" {
		t.Fatal("rewrote a stream that is off")
	}
}
