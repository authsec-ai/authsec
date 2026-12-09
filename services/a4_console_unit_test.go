package services

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/internal/awsremediate"
	"github.com/authsec-ai/authsec/models"
)

// SecOps batch 3, a4-console (SPEC-authsec-iga-backend.md §5.4): the pure
// parts of items 4, 5, 6 and 8, and DECISION A4-7.

func a4Config(t *testing.T, base, igaOrigin string) {
	t.Helper()
	prev := config.AppConfig
	config.AppConfig = &config.Config{BaseURL: base}
	t.Cleanup(func() { config.AppConfig = prev })
	t.Setenv(IGAUIOriginEnv, igaOrigin)
}

// a4WS asserts link is origin+path with ws=<ws> (and the extra query).
func a4WS(t *testing.T, name, link, wantPrefix string, ws uuid.UUID) {
	t.Helper()
	if !strings.HasPrefix(link, wantPrefix) {
		t.Errorf("%s: %q does not start with %q", name, link, wantPrefix)
		return
	}
	u, err := url.Parse(link)
	if err != nil {
		t.Errorf("%s: %q: %v", name, link, err)
		return
	}
	if got := u.Query().Get("ws"); got != ws.String() {
		t.Errorf("%s: ws=%q in %q, want %s", name, got, link, ws)
	}
	if n := len(u.Query()["ws"]); n != 1 {
		t.Errorf("%s: %d ws parameters in %q", name, n, link)
	}
}

// Item 4 / DECISION A4-8: IGA_UI_ORIGIN when it is an absolute URL, else
// BASE_URL; ws merged into an existing query; uuid.Nil adds none.
func TestA4ConsoleLinkOriginAndWorkspace(t *testing.T) {
	ws := uuid.New()
	a4Config(t, "https://app.authsec.test", "https://iga.authsec.test/")
	if got, src := ConsoleOrigin(); got != "https://iga.authsec.test" || src != IGAUIOriginEnv {
		t.Fatalf("origin %q from %q", got, src)
	}
	// On the console's own address the "/iga" prefix is dropped (DECISION
	// F4-10): the console serves the IGA pages at its root.
	a4WS(t, "plain", ConsoleLink(ws, "/iga/policy"), "https://iga.authsec.test/policy?ws=", ws)
	a4WS(t, "query", ConsoleLink(ws, "/iga/policy/setup/notifications?slack_link=abc"),
		"https://iga.authsec.test/policy/setup/notifications?slack_link=abc&ws=", ws)
	if got := ConsoleLink(ws, "/iga/x#frag"); got != "https://iga.authsec.test/x?ws="+ws.String()+"#frag" {
		t.Errorf("fragment: %q", got)
	}
	if got := ConsoleLink(uuid.Nil, "/iga/policy"); got != "https://iga.authsec.test/policy" {
		t.Errorf("unknown workspace: %q", got)
	}

	// Not an origin (a path, a query, not a URL): the documented fallback
	// (BASE_URL), where the app's "/iga" routes are kept (F4-2, F4-10).
	for _, bad := range []string{"https://console.example.test/iga-console", "iga.authsec.test", "ftp://iga.test", "https://iga.test/?x=1", "   "} {
		t.Setenv(IGAUIOriginEnv, bad)
		if got, src := ConsoleOrigin(); got != "https://app.authsec.test" || src != "BASE_URL" {
			t.Errorf("IGA_UI_ORIGIN=%q: origin %q from %q", bad, got, src)
		}
	}
	a4WS(t, "fallback keeps /iga", ConsoleLink(ws, "/iga/policy"), "https://app.authsec.test/iga/policy?ws=", ws)
	// Neither: no link.
	a4Config(t, "", "")
	if got := ConsoleLink(ws, "/iga/policy"); got != "" {
		t.Errorf("no origin: %q", got)
	}
	if c := ConsoleLinksCapabilities(); c["available"] != false {
		t.Errorf("capabilities without an origin: %v", c)
	}
}

// Item 4: every builder of a console link carries the workspace: asks,
// alerts (Slack/e-mail/webhook and the SIEM payload), cases, R2 notices,
// Slack refusals and outcomes, the Slack account link and an exposure's
// fix_href.
func TestA4EveryLinkBuilderCarriesTheWorkspace(t *testing.T) {
	ws, id := uuid.New(), uuid.New()
	a4Config(t, "https://app.authsec.test", "https://iga.authsec.test")
	const o = "https://iga.authsec.test"
	a4WS(t, "ask", AgentAskConsoleLink(ws, id), o+"/agent-runtime/asks/"+id.String()+"?", ws)
	a4WS(t, "alert", AgentAlertConsoleLink(ws, id), o+"/agent-runtime/alerts/"+id.String()+"?", ws)
	if AgentAlertConsoleLink(ws, uuid.Nil) != "" {
		t.Error("an alert without an id has no link")
	}
	a4WS(t, "slack", SlackConsoleLink(ws, "/iga/policy/setup/notifications"), o+"/policy/setup/notifications?", ws)
	n := models.IGAGovNotification{WorkspaceID: ws, SubjectID: id, SubjectKind: GovNoticeAgentAsk}
	a4WS(t, "ask outcome", askOutcomeLine(n), o+"/agent-runtime/asks/"+id.String()+"?", ws)
	a4WS(t, "slack notice (ask)", slackNoticeLink(n), o+"/agent-runtime/asks/", ws)
	n.SubjectKind = "policy_version"
	a4WS(t, "slack notice (policy)", slackNoticeLink(n), o+"/policy?", ws)
	gn := r2Notice("grant", "/iga/policy/"+id.String(), &n, nil, "t", map[string]any{}, nil)
	a4WS(t, "r2 notice", gn.Link, o+"/policy/"+id.String()+"?", ws)

	raw, err := BuildAgentAlertSIEMPayload(AgentAlert{ID: id, WorkspaceID: ws, FirstSeen: time.Now(), LastSeen: time.Now()}, "d1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var p struct {
		Alert struct {
			Link string `json:"link"`
		} `json:"alert"`
	}
	_ = json.Unmarshal(raw, &p)
	a4WS(t, "siem", p.Alert.Link, o+"/agent-runtime/alerts/"+id.String()+"?", ws)

	v := exposureRow{ExposureView: ExposureView{ID: id, WorkspaceID: ws}}.view()
	a4WS(t, "fix_href", v.FixHref, o+"/exposures/"+id.String()+"?", ws)
	if b, _ := json.Marshal(v); strings.Contains(string(b), `"workspace_id"`) {
		t.Error("the exposure view must not grow a workspace_id field")
	}

	s := NewSlackIntegrationService(nil, nil, nil, SlackConfig{SigningSecret: "a4-test"})
	link, _ := s.LinkURL(ws, "T1", "U1")
	a4WS(t, "slack account link", link, o+"/policy/setup/notifications?slack_link=", ws)
}

// Item 4: no absolute console link is built outside console_link.go: a file
// that names BaseURL / IGA_UI_ORIGIN together with a console path would be a
// builder that skips the workspace.
func TestA4NoConsoleLinkBuiltElsewhere(t *testing.T) {
	re := regexp.MustCompile(`"/iga/`)
	for _, dir := range []string{".", filepath.Join("..", "controllers", "platform")} {
		files, _ := filepath.Glob(filepath.Join(dir, "*.go"))
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") || filepath.Base(f) == "console_link.go" {
				continue
			}
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			src := string(b)
			if re.MatchString(src) && (strings.Contains(src, "AppConfig.BaseURL") || strings.Contains(src, "IGA_UI_ORIGIN") ||
				strings.Contains(src, "UIBaseURL()") || strings.Contains(src, "BuildUIRouteURL")) {
				t.Errorf("%s builds a console link itself; use ConsoleLink (console_link.go)", f)
			}
		}
	}
}

// Item 5: the setup stages from what was read.
func TestA4EventStreamSetupStages(t *testing.T) {
	now := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	verified, run := now.Add(-3*time.Hour), "run-1"
	active := AgentEventStreamView{State: AgentEventStreamActive}
	delivery := StreamDelivery{Available: true, Regions: []StreamRegionState{
		{Region: "us-east-1", Expected: true, State: StreamRegionReceiving, LastReceivedAt: &now},
		{Region: "eu-west-1", Expected: true, State: StreamRegionNeverSeen},
		{Region: "ap-south-1", Expected: false, State: StreamRegionSilent, LastReceivedAt: &verified, SilentSince: &verified},
	}}
	rev := int64(7)
	got := buildEventStreamSetup(setupConnRow{Status: models.CloudConnectorActive, VerifiedAt: &verified},
		setupScanRow{FirstPublishedAt: &verified, FirstRunID: &run}, setupGraphRow{Rev: &rev, PublishedAt: &now}, true, active, delivery)
	want := map[string]string{SetupStageRoleVerified: SetupDone, SetupStageFirstScan: SetupDone, SetupStageGraphPublished: SetupDone,
		SetupStageStackLaunched: SetupPartial, SetupStageEventsReceived: SetupPartial}
	if len(got.Stages) != len(SetupStages) {
		t.Fatalf("stages: %+v", got.Stages)
	}
	for i, st := range got.Stages {
		if st.Stage != SetupStages[i] || st.State != want[st.Stage] {
			t.Errorf("stage %d: %s=%s, want %s=%s", i, st.Stage, st.State, SetupStages[i], want[SetupStages[i]])
		}
		if st.Regions == nil {
			t.Errorf("%s: regions must be [] not null", st.Stage)
		}
	}
	if got.Next != SetupStageStackLaunched {
		t.Errorf("next %q", got.Next)
	}
	if got.Stages[2].Ref == nil || *got.Stages[2].Ref != "7" || got.Stages[1].Ref == nil || *got.Stages[1].Ref != run {
		t.Errorf("refs: %+v %+v", got.Stages[1].Ref, got.Stages[2].Ref)
	}
	stack, events := got.Stages[3], got.Stages[4]
	if stack.Scope != "region" || len(stack.Regions) != 3 || stack.Regions[1].State != SetupUnknown || stack.Regions[2].State != SetupDone {
		t.Errorf("stack regions: %+v", stack.Regions)
	}
	if events.Regions[0].State != SetupDone || events.Regions[1].State != SetupPending || events.Regions[2].State != SetupSilent {
		t.Errorf("event regions: %+v", events.Regions)
	}

	// Nothing yet: role pending, scan pending, graph pending, stream off.
	got = buildEventStreamSetup(setupConnRow{Status: models.CloudConnectorActive}, setupScanRow{}, setupGraphRow{}, true,
		AgentEventStreamView{State: AgentEventStreamNotConfigured}, StreamDelivery{Available: true})
	for _, st := range got.Stages {
		if st.State != SetupPending {
			t.Errorf("fresh %s = %s", st.Stage, st.State)
		}
	}
	if got.Next != SetupStageRoleVerified {
		t.Errorf("fresh next %q", got.Next)
	}
	// A failed role, a failed scan, no graph schema, delivery not served.
	got = buildEventStreamSetup(setupConnRow{Status: models.CloudConnectorError, LastErrorCode: "assume_denied", LastError: "AccessDenied"},
		setupScanRow{LatestStatus: "failed", LatestError: "boom", LatestAt: &now}, setupGraphRow{}, false, active,
		StreamDelivery{Available: false, Reason: "needs 250"})
	if got.Stages[0].State != SetupFailed || got.Stages[0].Reason == nil || *got.Stages[0].Reason != "assume_denied: AccessDenied" {
		t.Errorf("role: %+v", got.Stages[0])
	}
	if got.Stages[1].State != SetupFailed || got.Stages[2].State != SetupUnknown || got.Stages[3].State != SetupUnknown {
		t.Errorf("failed: %+v", got.Stages)
	}
	// Every expected region receiving: done.
	all := StreamDelivery{Available: true, Regions: []StreamRegionState{{Region: "us-east-1", Expected: true, State: StreamRegionReceiving, LastReceivedAt: &now}}}
	got = buildEventStreamSetup(setupConnRow{Status: models.CloudConnectorActive, VerifiedAt: &verified},
		setupScanRow{FirstPublishedAt: &verified}, setupGraphRow{PublishedAt: &now}, true, active, all)
	if got.Next != "" || got.Stages[4].State != SetupDone {
		t.Errorf("complete: next %q %+v", got.Next, got.Stages[4])
	}
}

// Item 6: the subject parsed from C4's session key, never widened.
func TestA4AlertSubjectOf(t *testing.T) {
	s := AlertSubjectOf(AgentAlert{SessionKey: "key:AKIAEXAMPLE0001"})
	if s.Kind != AlertSubjectAccessKey || s.AccessKeyID == nil || *s.AccessKeyID != "AKIAEXAMPLE0001" {
		t.Errorf("key: %+v", s)
	}
	s = AlertSubjectOf(AgentAlert{SessionKey: "sess:arn:aws:iam::111111111111:role/path/r1/bot@corp@2026-11-27T10:00:00Z",
		PrincipalARN: "arn:aws:sts::111111111111:assumed-role/r1/bot@corp"})
	if s.Kind != AlertSubjectSession || *s.SessionIssuer != "arn:aws:iam::111111111111:role/path/r1" || *s.SessionName != "bot@corp" ||
		s.SessionIssued == nil || !s.SessionIssued.Equal(time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)) || s.PrincipalARN == nil {
		t.Errorf("session: %+v", s)
	}
	s = AlertSubjectOf(AgentAlert{SessionKey: "principal:arn:aws:iam::1:user/u"})
	if s.Kind != AlertSubjectPrincipal || *s.PrincipalARN != "arn:aws:iam::1:user/u" {
		t.Errorf("principal: %+v", s)
	}
	if s = AlertSubjectOf(AgentAlert{AccessKeyID: "AKIA2"}); s.Kind != AlertSubjectAccessKey {
		t.Errorf("legacy key column: %+v", s)
	}
	if s = AlertSubjectOf(AgentAlert{SessionKey: "unknown"}); s.Kind != AlertSubjectUnknown {
		t.Errorf("unknown: %+v", s)
	}
	if p, _ := alertSubjectPredicate(AgentAlertSubject{Kind: AlertSubjectUnknown}); p != "" {
		t.Errorf("an unknown subject must not be matched in the store: %q", p)
	}
}

// Item 6: refs fallback counts, and the window's coverage state.
func TestA4AlertCountsAndWindowCoverage(t *testing.T) {
	refs, _ := json.Marshal([]AgentAlertEventRef{
		{EventID: "1", Result: "succeeded"}, {EventID: "1", Result: "succeeded"},
		{EventID: "2", Result: "attempted", Error: "AccessDenied"}, {EventID: "3", Result: "attempted", Error: "ThrottlingException"},
		{EventID: "4", Result: "reported"},
	})
	c := countsFromRefs(refs)
	if c.Succeeded != 1 || c.Refused != 1 || c.Failed != 1 || c.Total != 3 || c.Basis != "alert_evidence" || c.Complete {
		t.Errorf("refs: %+v", c)
	}
	t0 := time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)
	t1 := t0.Add(time.Hour)
	if st, _ := windowCoverageState(AgentAlertWindowCoverage{AtOpen: AgentAlertCoverageAt{State: "available"}}); st != "available" {
		t.Errorf("clean window: %s", st)
	}
	sil := AgentAlertWindowCoverage{AtOpen: AgentAlertCoverageAt{State: "available"},
		Silences: []AgentAlertSilence{{Source: "connector/x/region/us-east-1", From: t0, To: &t1}}}
	if st, r := windowCoverageState(sil); st != "degraded" || r == nil {
		t.Errorf("silent window: %s", st)
	}
	sil.Gaps = []AgentAlertGapBackfill{{From: t0.Add(-time.Minute), To: t1.Add(time.Minute), State: "done"}}
	if st, _ := windowCoverageState(sil); st != "available" {
		t.Errorf("refilled window: %s", st)
	}
	sil.Gaps[0].State = "running"
	if st, _ := windowCoverageState(sil); st != "degraded" {
		t.Errorf("refill running: %s", st)
	}
	if st, _ := windowCoverageState(AgentAlertWindowCoverage{AtOpen: AgentAlertCoverageAt{State: "unavailable"}}); st != "unavailable" {
		t.Errorf("rule unavailable: %s", st)
	}
}

// Item 8: step statuses, the progress outcome and each operation's recovery.
func TestA4RemediationPartialResults(t *testing.T) {
	step := func(op, state, readback string) RemediationStepView {
		return RemediationStepView{Op: op, State: state, Readback: json.RawMessage(readback)}
	}
	v := RemediationView{State: "failed", Steps: []RemediationStepView{
		step("detach_policy", "applied", `{"ok": true}`),
		step("delete_inline_policy", "applied", `{"ok": false, "error": "the readback could not be made"}`),
		step("rotate_access_key", "failed", `{}`),
		step("deactivate_access_key", "pending", `{}`),
	}}
	decorateRemediation(&v)
	want := []string{RemStepAppliedConfirmed, RemStepAppliedNotConfirmed, RemStepFailed, "pending"}
	for i, s := range v.Steps {
		if s.Status != want[i] {
			t.Errorf("step %d: %s, want %s", i, s.Status, want[i])
		}
		if s.Recovery.Kind == "" || s.Recovery.Description == "" {
			t.Errorf("step %d: no recovery: %+v", i, s.Recovery)
		}
	}
	if v.Steps[1].ReadbackError == nil || *v.Steps[1].ReadbackError != "the readback could not be made" || v.Steps[0].ReadbackError != nil {
		t.Errorf("readback errors: %v %v", v.Steps[0].ReadbackError, v.Steps[1].ReadbackError)
	}
	p := v.Progress
	if p == nil || p.Outcome != "partial" || p.AppliedConfirmed != 1 || p.AppliedNotConfirmed != 1 || p.Failed != 1 || p.NotRun != 1 {
		t.Fatalf("progress: %+v", p)
	}
	if r := RemediationRecoveryFor(awsremediate.OpDeactivateAccessKey); r.Kind != RecoveryRotate {
		t.Errorf("a deactivated key is recovered by rotation (§7.1), got %+v", r)
	}
	if r := RemediationRecoveryFor("retire_agent_step"); r.Kind != RecoveryNone || r.By != nil {
		t.Errorf("unknown op: %+v", r)
	}

	one := func(state, rb string) string {
		v := RemediationView{State: state, Steps: []RemediationStepView{step("detach_policy", "applied", rb)}}
		decorateRemediation(&v)
		return v.Progress.Outcome
	}
	if o := one("applied", `{"ok": true}`); o != "complete" {
		t.Errorf("complete: %s", o)
	}
	if o := one("applied", `{"ok": false}`); o != RemStepAppliedNotConfirmed {
		t.Errorf("not confirmed: %s", o)
	}
	w := RemediationView{State: "applied", Steps: []RemediationStepView{step("rotate_access_key", "applied", `{"ok": true}`),
		step("deactivate_access_key", "waiting", `{}`)}}
	decorateRemediation(&w)
	if w.Progress.Outcome != "in_progress" {
		t.Errorf("a step due later is in progress, not partial: %s", w.Progress.Outcome)
	}
	none := RemediationView{State: "prepared", Steps: []RemediationStepView{}}
	decorateRemediation(&none)
	if none.Progress == nil || none.Progress.Outcome != "not_started" {
		t.Errorf("not started: %+v", none.Progress)
	}
}

// DECISION A4-9: every second-person route's result says what waits.
func TestA4PendingRefs(t *testing.T) {
	id := uuid.New()
	cases := map[string]PendingAnswer{
		ApprovalKindRuleVersion:        AgentAlertSettingsChange{Pending: true, Version: &AgentDetectionRuleVersion{ID: id}},
		ApprovalKindSuppression:        AgentAlertSuppressionResult{Pending: true, Suppression: &AgentAlertSuppression{ID: id}},
		ApprovalKindPendingChange:      AgentGatewayRuntimeResult{PendingChange: &PendingChangeView{ID: id, State: "pending"}},
		ApprovalKindCoverageDeclare:    DeclareResult{Declaration: AgentCapabilityDeclaration{ID: id, State: "pending"}},
		ApprovalKindAuditChange:        AuditChangeResult{Change: &AuditChangeView{ID: id}},
		ApprovalKindHistoryChange:      HistoryApproval{ID: id, State: "pending"},
		ApprovalKindContainmentRelease: AgentContainReleaseOutcome{Request: AgentContainmentReleaseRequest{ID: id, State: "pending"}},
		ApprovalKindAgentChange:        RiskClassResult{PendingChange: &AgentPendingChange{ID: id, State: "pending"}},
	}
	for kind, r := range cases {
		k, got, ok := r.PendingRef()
		if !ok || k != kind || got != id {
			t.Errorf("%s: %s %s %v", kind, k, got, ok)
		}
	}
	// Nothing waits: applied at once, or break-glass.
	for name, r := range map[string]PendingAnswer{
		"settings applied":   AgentAlertSettingsChange{Applied: true},
		"break-glass accept": ExposureAcceptResult{PendingChange: &PendingChangeView{ID: id, State: "applied"}, BreakGlass: true},
		"release applied":    AgentContainReleaseOutcome{Applied: true, Request: AgentContainmentReleaseRequest{ID: id, State: "approved"}},
		"audit applied":      AuditChangeResult{Applied: true, Change: &AuditChangeView{ID: id}},
		"history applied":    HistoryApproval{ID: id, State: "applied"},
		"risk class raised":  RiskClassResult{},
		"remediation run":    RemediationApplyResult{},
		"ask policy applied": AgentAskPolicyResult{Applied: true},
		"declare applied":    DeclareResult{Declaration: AgentCapabilityDeclaration{ID: id, State: "applied"}},
	} {
		if _, _, ok := r.PendingRef(); ok {
			t.Errorf("%s: nothing waits", name)
		}
	}
}

// DECISION A4-7: every action whose answer carries a credential is in the
// tier map (so it is a write recovery route whose answer is withheld).
func TestA4SecretActionsAreTiered(t *testing.T) {
	for a := range OperationSecretActions {
		if _, ok := GovActionFor(a); !ok {
			t.Errorf("%s is not in the tier map", a)
		}
	}
}
