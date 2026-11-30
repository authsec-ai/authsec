package services

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
)

// SecOps C1 unit tests: GuardDuty findings are recognised and pinned to the
// connector's account; the per-region delivery state and the connect step;
// the deploy links never carry the secret; backfill progress.

func gdEvent(envAccount, findingAccount, id, region string) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(`{"version":"0","id":%q,"detail-type":"GuardDuty Finding","source":"aws.guardduty",
		"account":%q,"region":%q,"time":"2026-11-27T10:00:00Z",
		"detail":{"schemaVersion":"2.0","id":%q,"accountId":%q,"region":%q,"type":"UnauthorizedAccess:IAMUser/MaliciousIPCaller",
		"severity":5,"updatedAt":"2026-11-27T09:59:00.000Z"}}`, id, envAccount, region, id, findingAccount, region))
}

func TestClassifyGuardDutyFinding(t *testing.T) {
	const acct = "111111111111"
	id := uuid.NewString()
	f, reason, isGD := classifyGuardDutyFinding(gdEvent(acct, acct, id, "eu-west-1"), acct)
	if !isGD || reason != "" {
		t.Fatalf("a finding of the connector's account: isGD=%v reason=%q", isGD, reason)
	}
	// The seen mark is C4's finding key (id + updatedAt), not the
	// EventBridge id (integration of C1 and C4, batch 3).
	if f.EventID != "guardduty:"+id+":2026-11-27T09:59:00Z" || f.Finding.ID != id || f.Region != "eu-west-1" || f.AccountID != acct ||
		!f.Time.Equal(time.Date(2026, 11, 27, 9, 59, 0, 0, time.UTC)) {
		t.Fatalf("finding %+v", f)
	}
	// A delegated administrator receives a member's finding: not this connector's.
	if _, reason, _ := classifyGuardDutyFinding(gdEvent(acct, "222222222222", id, "eu-west-1"), acct); reason != agentEventRejectAccount {
		t.Errorf("member finding: %q, want account", reason)
	}
	if _, reason, _ := classifyGuardDutyFinding(gdEvent("222222222222", "222222222222", id, "eu-west-1"), acct); reason != agentEventRejectAccount {
		t.Errorf("other account: %q, want account", reason)
	}
	if _, reason, _ := classifyGuardDutyFinding(gdEvent(acct, acct, "", "eu-west-1"), acct); reason != agentEventRejectInvalid {
		t.Errorf("no id: %q", reason)
	}
	if _, reason, _ := classifyGuardDutyFinding(gdEvent(acct, acct, id, "not a region"), acct); reason != agentEventRejectInvalid {
		t.Errorf("bad region: %q", reason)
	}
	// A CloudTrail event is not a GuardDuty finding.
	ct := json.RawMessage(`{"id":"x","detail-type":"AWS API Call via CloudTrail","source":"aws.iam","account":"111111111111","region":"us-east-1","detail":{}}`)
	if _, _, isGD := classifyGuardDutyFinding(ct, acct); isGD {
		t.Error("a CloudTrail event classified as GuardDuty")
	}
}

func TestClassifyAgentEventRegionUsesTheEnvelope(t *testing.T) {
	const acct = "111111111111"
	// A global-service event (awsRegion us-east-1) delivered by the
	// eu-west-1 bus counts for eu-west-1 (DECISION C1-4).
	raw := json.RawMessage(`{"version":"0","id":"x","detail-type":"AWS API Call via CloudTrail","source":"aws.iam",
		"account":"111111111111","region":"eu-west-1","time":"2026-11-27T10:00:00Z",
		"detail":{"eventID":"e1","eventTime":"2026-11-27T10:00:00Z","eventSource":"iam.amazonaws.com","eventName":"ListRoles",
		"eventType":"AwsApiCall","recipientAccountId":"111111111111","awsRegion":"us-east-1",
		"userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::111111111111:user/a"}}}`)
	e, region, reason := classifyAgentEventRegion(raw, acct)
	if reason != "" || region != "eu-west-1" || e.EventID != "e1" {
		t.Fatalf("got %q %q %+v", region, reason, e)
	}
}

func TestBuildStreamDelivery(t *testing.T) {
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	ago := func(d time.Duration) *time.Time { t := now.Add(-d); return &t }
	conn := uuid.New()
	ref := func(r string) string { return RegionHeartbeatRef(conn, r) }
	view := AgentEventStreamView{State: AgentEventStreamActive, SilentAfterMinutes: 360}
	hbs := []heartbeatRow{
		{SourceKind: agentruntime.DeliveryAWSStream, SourceRef: ref("us-east-1"), LastReceivedAt: ago(time.Minute), LastEventAt: ago(2 * time.Minute)},
		{SourceKind: agentruntime.DeliveryAWSStream, SourceRef: ref("eu-west-1"), LastReceivedAt: ago(7 * time.Hour)},
		{SourceKind: agentruntime.DeliveryAWSStream, SourceRef: ref("ap-south-1"), LastReceivedAt: ago(time.Hour)},
		{SourceKind: DeliveryAWSGuardDuty, SourceRef: ref("us-east-1"), LastReceivedAt: ago(3 * 24 * time.Hour)},
	}
	skews := []skewRow{{Source: agentruntime.DeliveryAWSStream, Region: "us-east-1", P50: 41000, P95: 160000, Samples: 12}}
	d := buildStreamDelivery(view, []string{"eu-west-1", "us-west-2"}, hbs, skews, now)
	if strings.Join(d.ExpectedRegions, ",") != "eu-west-1,us-east-1,us-west-2" {
		t.Fatalf("expected regions %v (scan regions plus us-east-1)", d.ExpectedRegions)
	}
	got := map[string]StreamRegionState{}
	for _, r := range d.Regions {
		got[r.Region] = r
	}
	if got["us-east-1"].State != StreamRegionReceiving || got["us-east-1"].SkewMS == nil || got["us-east-1"].SkewMS.P95 != 160000 {
		t.Errorf("us-east-1 %+v", got["us-east-1"])
	}
	if got["eu-west-1"].State != StreamRegionSilent || got["eu-west-1"].SilentSince == nil {
		t.Errorf("eu-west-1 must be silent after 6 h: %+v", got["eu-west-1"])
	}
	if got["us-west-2"].State != StreamRegionNeverSeen || !got["us-west-2"].Expected {
		t.Errorf("us-west-2 %+v", got["us-west-2"])
	}
	if got["ap-south-1"].Expected || got["ap-south-1"].State != StreamRegionReceiving {
		t.Errorf("an unexpected delivering region is listed, not required: %+v", got["ap-south-1"])
	}
	if d.Step != StreamStepPartial {
		t.Errorf("step %s, want partial", d.Step)
	}
	if len(d.GuardDuty) != 1 || d.GuardDuty[0].State != StreamRegionReceiving {
		t.Errorf("GuardDuty within 7 days is receiving: %+v", d.GuardDuty)
	}
	if got["us-west-2"].SkewMS != nil {
		t.Error("no samples, no skew")
	}
	if strings.Contains(strings.ToLower(d.Note), "within") {
		t.Errorf("the note must not promise a latency: %s", d.Note)
	}

	// Every expected region receiving: complete.
	all := []heartbeatRow{
		{SourceKind: agentruntime.DeliveryAWSStream, SourceRef: ref("us-east-1"), LastReceivedAt: ago(time.Minute)},
		{SourceKind: agentruntime.DeliveryAWSStream, SourceRef: ref("eu-west-1"), LastReceivedAt: ago(time.Minute)},
	}
	if s := buildStreamDelivery(view, []string{"eu-west-1"}, all, nil, now).Step; s != StreamStepComplete {
		t.Errorf("step %s, want complete", s)
	}
	// Nothing yet: pending. Revoked: pending and nothing receiving.
	if s := buildStreamDelivery(view, nil, nil, nil, now).Step; s != StreamStepPending {
		t.Errorf("step %s, want pending", s)
	}
	revoked := buildStreamDelivery(AgentEventStreamView{State: AgentEventStreamRevoked, SilentAfterMinutes: 360}, nil, all, nil, now)
	if revoked.Step != StreamStepPending {
		t.Errorf("revoked step %s", revoked.Step)
	}
	for _, r := range revoked.Regions {
		if r.State == StreamRegionReceiving {
			t.Errorf("a revoked stream receives nothing: %+v", r)
		}
	}
	// GuardDuty silent after 7 days.
	old := []heartbeatRow{{SourceKind: DeliveryAWSGuardDuty, SourceRef: ref("us-east-1"), LastReceivedAt: ago(8 * 24 * time.Hour)}}
	if g := buildStreamDelivery(view, nil, old, nil, now).GuardDuty; len(g) != 1 || g[0].State != StreamRegionSilent {
		t.Errorf("GuardDuty after 8 days: %+v", g)
	}
}

func TestEventStreamDeployLinksCarryNoSecret(t *testing.T) {
	t.Setenv(envAWSTemplateBaseURL, "https://authsec-templates.s3.us-east-1.amazonaws.com")
	t.Setenv(AgentEventIngestURLEnv, "https://app.example.test/authsec/ingest/aws/events")
	conn := uuid.MustParse("0b6c7e5e-1111-4222-8333-944444444444")
	d := BuildEventStreamDeploy(conn, "eu-west-1", EventStreamSecretInResponse)
	if !d.StackSet.Available || !d.SingleRegion.Available {
		t.Fatalf("links unavailable: %q %q", d.StackSet.Reason, d.SingleRegion.Reason)
	}
	for _, link := range []string{d.StackSet.QuickCreateURL, d.SingleRegion.QuickCreateURL} {
		if !strings.HasPrefix(link, "https://eu-west-1.console.aws.amazon.com/") {
			t.Errorf("launch region: %s", link)
		}
		if strings.Contains(link, "EventSecret") || strings.Contains(link, "aev_") || strings.Contains(link, "secret") {
			t.Errorf("a link carries the secret: %s", link)
		}
		if !strings.Contains(link, url.QueryEscape(conn.String())) {
			t.Errorf("link without the connector: %s", link)
		}
	}
	if !strings.Contains(d.StackSet.QuickCreateURL, "param_MemberTemplateUrl="+url.QueryEscape(d.SingleRegion.TemplateURL)) {
		t.Errorf("the StackSet must deploy the published member template: %s", d.StackSet.QuickCreateURL)
	}
	for _, p := range d.StackSet.Parameters {
		if p.ParameterKey == "EventSecret" && p.ParameterValue != EventStreamSecretInResponse {
			t.Errorf("secret placeholder %q", p.ParameterValue)
		}
	}
	if !strings.Contains(strings.Join(d.Notes, " "), "EXACTLY ONE") {
		t.Error("notes must warn about duplicate trails")
	}

	// No published template location: no links, with the reason; the
	// templates stay downloadable.
	t.Setenv(envAWSTemplateBaseURL, "")
	d = BuildEventStreamDeploy(conn, "us-east-1", "")
	if d.StackSet.Available || d.StackSet.QuickCreateURL != "" || d.StackSet.Reason == "" || d.StackSet.DownloadURL == "" {
		t.Errorf("without a template base URL: %+v", d.StackSet)
	}
}

func TestNormalizeLaunchRegion(t *testing.T) {
	for in, want := range map[string]string{"": "us-east-1", " EU-WEST-1 ": "eu-west-1", "ap-south-1": "ap-south-1"} {
		if got, err := NormalizeLaunchRegion(in); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, bad := range []string{"us-gov-west-1", "cn-north-1", "nowhere", "us-east-1;x"} {
		if _, err := NormalizeLaunchRegion(bad); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
}

func TestEventStreamTemplateVariants(t *testing.T) {
	conn := uuid.New()
	r, err := EventStreamTemplateVariant(conn, "")
	if err != nil || r.Variant != awsdiscovery.EventStreamVariantRegion || r.Template != awsdiscovery.AgentEventStreamTemplate {
		t.Fatalf("default variant: %v %s", err, r.Variant)
	}
	s, err := EventStreamTemplateVariant(conn, "StackSet")
	if err != nil || s.Template != awsdiscovery.AgentEventStreamStackSetTemplate || s.TemplateVersion != awsdiscovery.AgentEventStreamTemplateVersion {
		t.Fatalf("stackset variant: %v", err)
	}
	if _, err := EventStreamTemplateVariant(conn, "org"); err == nil {
		t.Error("unknown variant must be refused")
	}
}

func TestBackfillProgress(t *testing.T) {
	c1, c2 := uuid.New(), uuid.New()
	rows := []TrailBackfill{
		{ID: uuid.New(), ConnectorID: c1, State: "running", UnitsTotal: 8, UnitsDone: 2, EventsRead: 40},
		{ID: uuid.New(), ConnectorID: c2, State: "queued"},
		{ID: uuid.New(), ConnectorID: c1, State: "done", UnitsTotal: 4, UnitsDone: 4},
		{ID: uuid.New(), ConnectorID: c1, State: "queued"},
	}
	rows = withPercent(rows)
	if rows[0].Percent == nil || *rows[0].Percent != 25 || rows[1].Percent != nil || *rows[2].Percent != 100 {
		t.Fatalf("percent %v %v %v", rows[0].Percent, rows[1].Percent, rows[2].Percent)
	}
	by := BackfillProgressByConnector(rows)
	if len(by) != 2 || by[0].ConnectorID != c1 || by[0].Active != 2 || by[0].LatestState != "running" ||
		*by[0].Percent != 25 || by[0].EventsRead != 40 || by[1].Active != 1 {
		t.Fatalf("by connector %+v", by)
	}
}

func TestReadTrailWindowReportsProgress(t *testing.T) {
	const account = "111111111111"
	api := newFakeTrailBucket(t, account)
	loc := TrailLocation{Bucket: "b", Prefix: "logs", AccountID: account}
	from := time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
	var reports []TrailProgress
	st, err := ReadTrailWindowProgress(context.Background(), api, loc, nil, from, from.Add(48*time.Hour), 0,
		func([]agentruntime.Event) error { return nil }, func(p TrailProgress) { reports = append(reports, p) })
	if err != nil {
		t.Fatal(err)
	}
	// Two regions x two days, reported once up front and after each prefix.
	if len(reports) != 5 || reports[0].UnitsTotal != 4 || reports[0].UnitsDone != 0 {
		t.Fatalf("reports %+v", reports)
	}
	last := reports[len(reports)-1]
	if last.UnitsDone != 4 || last.Stats != st || last.Ref == "" {
		t.Fatalf("last report %+v, stats %+v", last, st)
	}
	if reports[1].Ref != "eu-west-1/2026/11/20" {
		t.Errorf("first prefix %q", reports[1].Ref)
	}
}
