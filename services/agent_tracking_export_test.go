package services

import (
	"bytes"
	"encoding/json"
	"math"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/awsevent"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
)

// The training export's manifest (tracking_features/1) and its no-leakage
// rule (AS-331, AS-332). Changing a name, the order or the checksum here is
// a new features version, never an edit of this one.

var trackingFeaturesV1 = []string{
	"pk_assumed_role", "pk_iam_user", "pk_root", "pk_aws_service", "pk_federated", "pk_other",
	"invoked_by_aws_service", "from_console", "actor_unresolved", "ai_label_level", "automation_declared",
	"actor_action_familiar",
	"svc_iam", "svc_ssm", "svc_secretsmanager", "svc_s3", "svc_sts", "svc_bedrock", "svc_other",
	"read_only", "model_call", "secret_read", "iam_change", "logging_change",
	"outcome_denied", "outcome_error",
	"target_known", "target_basis_level",
	"sens_verified_at_event", "sens_crown_jewel_at_event", "sens_unknown_at_event",
	"priv_change", "priv_admin_level", "priv_potential_exposure", "priv_set_as_default",
	"live_finding_count", "live_max_severity_rank", "live_suppressed", "live_quiet",
	"live_explained_count", "live_unexplained_count",
	"link_strength_level", "historical", "test",
}

const trackingFeaturesV1Checksum = "91637159fd86aacab3050754105ee65659706ac50ad6a46ba74839fc1b43baf5"

func TestTrackingFeaturesManifest(t *testing.T) {
	if TrackingFeaturesVersion != "tracking_features/1" {
		t.Fatalf("version %q", TrackingFeaturesVersion)
	}
	if !reflect.DeepEqual(TrackingFeatureNames, trackingFeaturesV1) {
		t.Fatalf("manifest changed: a changed name or order is a new features version\n got %v", TrackingFeatureNames)
	}
	if got := TrackingFeaturesChecksum(); got != trackingFeaturesV1Checksum {
		t.Fatalf("checksum %s, pinned %s", got, trackingFeaturesV1Checksum)
	}
	seen := map[string]bool{}
	for _, n := range TrackingFeatureNames {
		if seen[n] {
			t.Fatalf("duplicate feature %q", n)
		}
		seen[n] = true
	}
	// Every feature is computed: the map has exactly the manifest's names.
	m := trackingFeatureMap(trackingFeatureInput{})
	if len(m) != len(TrackingFeatureNames) {
		t.Fatalf("feature map has %d names, manifest %d", len(m), len(TrackingFeatureNames))
	}
	// The document carries the checksum and every name, in order.
	doc, err := os.ReadFile("../docs/tracking-features-v1.md")
	if err != nil {
		t.Fatalf("docs/tracking-features-v1.md: %v", err)
	}
	text := string(doc)
	if !strings.Contains(text, trackingFeaturesV1Checksum) {
		t.Fatal("docs/tracking-features-v1.md does not carry the checksum")
	}
	at := 0
	for i, n := range TrackingFeatureNames {
		k := strings.Index(text[at:], "| "+strconv.Itoa(i+1)+" | `"+n+"` |")
		if k < 0 {
			t.Fatalf("docs/tracking-features-v1.md: row %d `%s` missing or out of order", i+1, n)
		}
		at += k
	}
}

// The input the features read has no field for a decision output, today's
// inventory or an alert outcome.
func TestTrackingFeaturesNoLeakage(t *testing.T) {
	allowed := map[string]bool{
		"Action": true, "EventOutcome": true, "TargetKnown": true, "TargetBasis": true, "SensVerified": true,
		"SensCrownJewel": true, "SensValidAtEvent": true, "ActorClass": true, "ActorLabel": true, "Familiarity": true,
		"ExplainedCount": true, "PrivEvaluated": true, "Privilege": true, "Privilege.Change": true, "Privilege.Admin": true,
		"Privilege.SetAsDefault": true, "LinkStrength": true, "Live": true, "Live.LiveSeverity": true, "Live.Quiet": true,
		"Live.Suppressed": true, "Live.Declared": true, "Historical": true, "Test": true, "Record": true,
		"Record.PrincipalKind": true, "Record.InvokedBy": true, "Record.FromConsole": true, "Record.ReadOnly": true,
		"Record.EventType": true, "Record.SecretRead": true,
	}
	var walk func(prefix string, ty reflect.Type)
	got := map[string]bool{}
	walk = func(prefix string, ty reflect.Type) {
		for ty.Kind() == reflect.Pointer || ty.Kind() == reflect.Slice {
			ty = ty.Elem()
		}
		if ty.Kind() != reflect.Struct {
			return
		}
		for i := 0; i < ty.NumField(); i++ {
			f := ty.Field(i)
			name := f.Name
			if prefix != "" {
				name = prefix + "." + f.Name
			}
			got[name] = true
			walk(name, f.Type)
		}
	}
	walk("", reflect.TypeOf(trackingFeatureInput{}))
	for n := range got {
		if !allowed[n] {
			t.Errorf("trackingFeatureInput.%s is not an allowed feature source (no decision output, inventory or label)", n)
		}
	}
	for n := range allowed {
		if !got[n] {
			t.Errorf("trackingFeatureInput.%s pinned but gone: update this test with the manifest", n)
		}
	}
	for _, bad := range []string{"Disposition", "Severity", "Reasons", "Impact", "Suspicion", "EvidenceQuality",
		"Retrospective", "WouldBe", "Class", "EffectiveAccess", "Attached", "OngoingExposure", "Mapping", "Scoring",
		"Label", "Revision", "DecidedAt"} {
		for n := range got {
			if n == bad || strings.HasSuffix(n, "."+bad) {
				t.Errorf("trackingFeatureInput has %s", n)
			}
		}
	}

	// Behaviour: a real decision (S07: AdministratorAccess attached) and its
	// evidence; changing every decision output, every inventory-derived and
	// later fact, and every identifier leaves x unchanged.
	at := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	e := agentruntime.Event{EventID: "evt-RAW-0001", EventSource: "iam.amazonaws.com", EventName: "AttachRolePolicy",
		EventType: "AwsApiCall", EventTime: at, RequestFacts: map[string]string{
			agentruntime.FactPolicyARN: "arn:aws:iam::aws:policy/AdministratorAccess", agentruntime.FactRoleName: "PayrollRunner"}}
	in := &trackingEventIn{e: e, pre: &trackingPre{ActionSeen: true},
		live: []*trackingLive{{Detection: "D3", Severity: "high"}}}
	f := trackingFacts{target: TrackingTarget{Basis: "not_tracked"}, label: agentruntime.LabelAIWorkload,
		scoring: trackingScoringOf(nil, ""), privilege: trackingPrivilegeOf(e), link: trackingLinkFacts{Strength: TrackingLinkWeak}}
	row := trackingDecide(in, f)
	row.PolicyVersion, row.EventID, row.EventTime = TrackingPolicyVersion, e.EventID, at
	ident := uuid.New()
	row.IdentityID = &ident
	ro := false
	body, _ := json.Marshal(agentruntime.EvidenceRecord{V: 2, Provider: "aws", EventID: e.EventID, EventSource: e.EventSource,
		EventName: e.EventName, EventType: "AwsApiCall", ReadOnly: &ro, Outcome: "success", PrincipalType: "AssumedRole",
		PrincipalARN: "arn:aws:sts::123456789012:assumed-role/PayrollRunner/s1", AccessKeyID: "ASIAEXAMPLEKEY0000001",
		AccountID: "123456789012", Region: "us-east-1", SourceIP: "203.0.113.7", UserAgent: "agent/1.0",
		Facts: map[string]string{agentruntime.FactPolicyARN: "arn:aws:iam::aws:policy/AdministratorAccess"}})
	ev := &trackingExportEvidence{EventID: e.EventID, Source: "aws_stream", PrincipalKind: "AssumedRole", Body: body}
	base := trackingFeatures(trackingFeatureInputOf(row, ev))
	byName := map[string]*float64{}
	for i, n := range TrackingFeatureNames {
		byName[n] = base[i]
	}
	for n, want := range map[string]float64{"pk_assumed_role": 1, "svc_iam": 1, "iam_change": 1, "read_only": 0,
		"priv_change": 1, "priv_admin_level": 3, "live_finding_count": 1, "live_max_severity_rank": 3,
		"actor_action_familiar": 1, "ai_label_level": 2, "link_strength_level": 1, "outcome_denied": 0} {
		if byName[n] == nil || *byName[n] != want {
			t.Errorf("%s = %v, want %v", n, byName[n], want)
		}
	}
	if byName["target_known"] != nil || byName["secret_read"] == nil || *byName["secret_read"] != 0 {
		t.Errorf("target_known %v (want null: not tracked), secret_read %v (want 0)", byName["target_known"], byName["secret_read"])
	}

	leak := row
	crit, low := "critical", "low"
	leak.Disposition, leak.Severity, leak.Reasons = TrackingTimeline, &low, []string{"no_supporting_signal"}
	leak.Impact, leak.Suspicion, leak.EvidenceQuality = "none", "none", "none"
	leak.Revision, leak.DecidedAt, leak.EvidenceRefs = 9, at.Add(90*24*time.Hour), []string{"x"}
	leak.ID, leak.ConnectorID, leak.EvidenceID = uuid.New(), &ident, &ident
	other := uuid.New()
	leak.IdentityID = &other
	var ctx map[string]any
	_ = json.Unmarshal(row.Context, &ctx)
	ctx["would_be"] = TrackingImmediate
	ctx["retrospective"] = map[string]any{"disposition": "immediate", "retrospective_severity": crit, "would_have_alerted": true}
	ctx["mapping"] = map[string]any{"mapping_status": "unmapped", "total_findings": 7}
	ctx["scoring"] = map[string]any{"engine": "rules-1", "ml_status": "available", "ml_score": 0.99}
	p := ctx["privilege"].(map[string]any)
	p["class"], p["effective_access"], p["attached"], p["ongoing_exposure"] = "none", "not_granted", "no", "no_longer"
	sens := ctx["sensitivity"].(map[string]any)
	sens["current"] = map[string]any{"value": "high", "crown_jewel": true, "source": "aws_tag"}
	sens["value"] = "high"
	leak.Context, _ = json.Marshal(ctx)
	var rec map[string]any
	_ = json.Unmarshal(body, &rec)
	rec["principal_arn"], rec["access_key_id"], rec["account_id"] = "arn:aws:iam::999999999999:user/x", "AKIAOTHER", "999999999999"
	rec["source_ip"], rec["user_agent"], rec["error_code"], rec["session_name"] = "198.51.100.1", "other", "", "other"
	leakBody, _ := json.Marshal(rec)
	if got := trackingFeatures(trackingFeatureInputOf(leak, &trackingExportEvidence{Source: "cloudtrail_poll",
		PrincipalKind: "AssumedRole", Body: leakBody})); !reflect.DeepEqual(got, base) {
		t.Fatalf("features read a decision output, a later fact or an identifier:\n base %v\n got  %v", trackingDerefX(base), trackingDerefX(got))
	}

	// The row: no raw id, ARN, account, key or name; labels only from an
	// analyst's outcome, never on a TEST row.
	wsID := uuid.New()
	out := trackingExportRowOf(wsID, TrackingExportRef(wsID.String()), row, ev, trackingLabelOf(AgentAlertOutcomeTruePositive))
	line, _ := json.Marshal(out)
	for _, raw := range []string{e.EventID, ident.String(), "123456789012", "PayrollRunner", "ASIAEXAMPLEKEY", "arn:", "203.0.113.7"} {
		if strings.Contains(string(line), raw) {
			t.Fatalf("export row carries %q: %s", raw, line)
		}
	}
	if out.Label != "suspicious" || out.LabelSource != "alert_outcome" || out.Baseline != row.Disposition || out.Source != "aws_stream" {
		t.Fatalf("row label %q/%q baseline %q source %q", out.Label, out.LabelSource, out.Baseline, out.Source)
	}
	for _, o := range []string{AgentAlertOutcomeDuplicate, AgentAlertOutcomeNotRecorded, "integration_removed", "subject_deleted", ""} {
		if trackingLabelOf(o) != 0 {
			t.Errorf("outcome %q labels", o)
		}
	}
	testRow := row
	testRow.Test = true
	if r := trackingExportRowOf(uuid.New(), "ws", testRow, ev, 3); r.Label != "" || r.LabelSource != "" {
		t.Fatalf("TEST row labelled %q", r.Label)
	}
}

func trackingDerefX(x []*float64) []any {
	out := make([]any, len(x))
	for i, v := range x {
		if v != nil {
			out[i] = *v
		}
	}
	return out
}

// TestAWSEventExportNoRawIdentifiers (AS-363, Aditya 2026-12-22 joint
// acceptance): the aws_event/1 meta line and a row, built exactly as
// TrackingExportAWSEvent builds them (awsEventExportMetaOf,
// awsEventExportLine) from a vector the one feature function computed, carry
// no ARN, account id, UUID, access key id, raw event id or raw name; the
// references are 64 lowercase hex (the full HMAC digest); a NaN feature
// leaves as JSON null and run_ref is null. The event is the payroll denial
// while learning: acceptance vector A8 (rules-1 P 4, review, 0.3333).
func TestAWSEventExportNoRawIdentifiers(t *testing.T) {
	ws, ident, alert := uuid.New(), uuid.New(), uuid.New()
	at := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	e := agentruntime.Event{EventID: "evt-RAW-aws-0001", EventSource: "ssm.amazonaws.com", EventName: "GetParameter",
		EventType: "AwsApiCall", EventCategory: "Management", EventTime: at, AccountID: "123456789012", Region: "us-east-1",
		PrincipalType: "AssumedRole", PrincipalARN: "arn:aws:sts::123456789012:assumed-role/PayrollRunner/s1",
		SessionIssuerARN: "arn:aws:iam::123456789012:role/PayrollRunner", PrincipalAccountID: "123456789012",
		AccessKeyID: "ASIAEXAMPLEKEY0000001", SourceIP: "203.0.113.7", UserAgent: "agent/1.0",
		ErrorCode: "AccessDenied", AuthorizationDenied: true,
		RequestFacts: map[string]string{agentruntime.FactParameter: "/hr/payroll/db-password"},
		Target:       "arn:aws:ssm:us-east-1:123456789012:parameter/hr/payroll/db-password"}
	b := detect.NewBaseline(at.Add(-time.Hour))
	b.Know(detect.KindAction, "ssm:GetParameter")
	x := detect.EvalContext{}
	subj := agentruntime.Subject{IdentityID: ident, Label: agentruntime.LabelAIWorkload, Name: "PayrollRunner"}
	v := awsevent.Observe(e, b, x, subj, detect.DefaultConfig(), at, nil)
	awsevent.Complete(v, e, nil, nil, false)
	if !awsevent.IsNaN(v[awsevent.IdxCrownJewel]) {
		t.Fatalf("res.crown_jewel = %v without a crown-jewel set, want NaN", v[awsevent.IdxCrownJewel])
	}
	xs := make([]any, len(v))
	for i, f := range v {
		if !awsevent.IsNaN(f) {
			xs[i] = f
		}
	}
	features, _ := json.Marshal(xs)
	observed, _ := json.Marshal(trackingObserved{State: "alerted", Detections: []*trackingLive{{Detection: "D5", Severity: "medium", AlertID: &alert}}})
	dec := awsEventExportDecision{ID: uuid.New(), Provider: "aws", EventID: e.EventID, IdentityID: &ident, EventTime: at,
		Observed: observed, Action: "ssm:GetParameter", Version: awsevent.Version, Bucket: awsevent.Bucket(e, x), Features: string(features)}
	k := trackingDeriveRefKey(bytes.Repeat([]byte{9}, 32), 1, ws)
	row, ok := awsEventExportLine(k, k.workspaceRef(), dec, [2]string{e.EventSource, e.EventName}, 3)
	if !ok {
		t.Fatal("row not built")
	}
	metaLine, _ := json.Marshal(map[string]any{"meta": awsEventExportMetaOf(k, at.Add(-time.Hour), at.Add(time.Hour), true)})
	rowLine, _ := json.Marshal(row)

	hex64 := regexp.MustCompile(`^[0-9a-f]{64}$`)
	for name, ref := range map[string]string{"ws": row.WS, "ident": row.Ident, "event_id_hash": row.EventIDHash} {
		if !hex64.MatchString(ref) {
			t.Errorf("%s %q is not 64 lowercase hex", name, ref)
		}
	}
	for _, line := range [][]byte{metaLine, rowLine} {
		for what, re := range map[string]*regexp.Regexp{
			"an ARN":           regexp.MustCompile(`arn:`),
			"an account id":    regexp.MustCompile(`(^|[^0-9a-f])[0-9]{12}([^0-9a-f]|$)`),
			"a UUID":           regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`),
			"an access key id": regexp.MustCompile(`(AKIA|ASIA)[A-Z0-9]{8,}`),
		} {
			if m := re.Find(line); m != nil {
				t.Errorf("export line carries %s: %s", what, line)
			}
		}
		for _, raw := range []string{e.EventID, "PayrollRunner", "payroll", "db-password", "203.0.113.7", "agent/1.0",
			ws.String(), ident.String(), alert.String()} {
			if bytes.Contains(line, []byte(raw)) {
				t.Errorf("export line carries %q: %s", raw, line)
			}
		}
	}
	if !bytes.Contains(rowLine, []byte(`"run_ref":null`)) || row.X[awsevent.IdxCrownJewel] != nil || len(row.X) != awsevent.Dim() {
		t.Errorf("run_ref or NaN not null, or x not %d values: %s", awsevent.Dim(), rowLine)
	}
	if row.Bucket != awsevent.BucketDenied || row.Level != awsevent.LevelReview || math.Abs(row.Attention-0.3333) > 1e-9 ||
		row.KeptBecause != awsevent.KeptAttention || row.Label != "suspicious" || len(row.AlertDetections) != 1 {
		t.Errorf("row %+v", row)
	}
}
