package services

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/awsevent"
	"github.com/authsec-ai/authsec/internal/agentruntime/triage/gbm"
)

// trackingTestModel is an accepted aws_event/1 model whose P(suspicious)
// rises with out.denied (feature 35).
func trackingTestModel(t *testing.T) *awsevent.Model {
	t.Helper()
	names, _ := json.Marshal(awsevent.Names)
	dump := `{"num_class": 3, "feature_names": ` + string(names) + `, "tree_info": [
 {"tree_index": 0, "tree_structure": {"leaf_value": 0.2}},
 {"tree_index": 1, "tree_structure": {"leaf_value": 0.0}},
 {"tree_index": 2, "tree_structure": {"split_feature": 35, "threshold": 0.5, "decision_type": "<=", "default_left": true, "missing_type": "NaN",
   "left_child": {"leaf_value": -1.0}, "right_child": {"leaf_value": 2.0}}}]}`
	m, err := gbm.FromLightGBM([]byte(dump), awsevent.Version, awsevent.Names, awsevent.Classes, []string{"suspicious"})
	if err != nil {
		t.Fatal(err)
	}
	bin, _ := m.MarshalBinary()
	lm, err := gbm.Load(bin)
	if err != nil {
		t.Fatal(err)
	}
	meta, _ := json.Marshal(map[string]any{"model_id": gbm.ID(bin), "features_version": awsevent.Version,
		"names_sha256": awsevent.NamesSHA256(), "classes": awsevent.Classes,
		"thresholds": map[string]float64{"review": 0.3, "investigate": 0.6}, "gates": map[string]bool{"small": true}})
	am, err := awsevent.CheckModel(lm, meta, gbm.ID(bin))
	if err != nil {
		t.Fatal(err)
	}
	return am
}

func withTrackingScorer(t *testing.T, s func(awsevent.Vector, string) TrackingScoring) {
	t.Helper()
	old := trackingScorer
	trackingScorer = s
	t.Cleanup(func() { trackingScorer = old })
}

// TestTrackingScoringStates: no model keeps today's block exactly; a refused
// model, a missing vector and an accepted model each say so.
func TestTrackingScoringStates(t *testing.T) {
	withTrackingScorer(t, nil)
	b, _ := json.Marshal(trackingScoringOf(nil, ""))
	if string(b) != `{"engine":"rules-1","ml_status":"not_configured","ml_score":null}` {
		t.Fatalf("no model: %s", b)
	}
	if trackingScorerFor(nil, gbm.ErrNoModel, "") != nil {
		t.Fatal("no model must leave the scorer nil (not_configured)")
	}
	// The build ships no model: init left the scorer nil.
	if _, err := awsevent.EmbeddedModel(); !errors.Is(err, gbm.ErrNoModel) {
		t.Fatalf("embedded model: %v", err)
	}

	withTrackingScorer(t, trackingScorerFor(nil, errors.New("model.meta.json features_version \"aws_event/2\", want \"aws_event/1\""), "abcdef012345"))
	s := trackingScoringOf(awsevent.New(), awsevent.BucketActivity)
	if s.MLStatus != TrackingMLRefused || s.MLScore != nil || s.ModelID != "abcdef012345" || s.MLReason == "" {
		t.Fatalf("refused: %+v", s)
	}

	m := trackingTestModel(t)
	withTrackingScorer(t, trackingScorerFor(m, nil, m.ID()))
	if s := trackingScoringOf(nil, ""); s.MLStatus != TrackingMLUnavailable || s.MLScore != nil || s.MLReason != "no_aws_event_vector" {
		t.Fatalf("no vector: %+v", s)
	}
	v := awsevent.New()
	v[awsevent.IdxDenied] = 1
	s = trackingScoringOf(v, awsevent.BucketDenied)
	if s.MLStatus != TrackingMLAvailable || s.MLScore == nil || *s.MLScore < 0.6 || s.MLLevel != awsevent.LevelInvestigate || s.ModelID != m.ID() {
		t.Fatalf("available: %+v", s)
	}
}

// TestTrackingScorerIsShadow: the same decisions with and without a model,
// except the scoring metadata: disposition, severity, reasons, impact,
// suspicion, evidence quality, observed and every other context field are
// unchanged, and the model never makes a new revision.
func TestTrackingScorerIsShadow(t *testing.T) {
	at := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	ref := "arn:aws:ssm:us-east-1:123456789012:parameter/payroll"
	denied := agentruntime.Event{EventID: "evt-denied", EventSource: "ssm.amazonaws.com", EventName: "GetParameter",
		EventType: "AwsApiCall", EventTime: at, ErrorCode: "AccessDenied", AuthorizationDenied: true}
	grant := agentruntime.Event{EventID: "evt-grant", EventSource: "iam.amazonaws.com", EventName: "AttachRolePolicy",
		EventType: "AwsApiCall", EventTime: at, RequestFacts: map[string]string{
			agentruntime.FactPolicyARN: "arn:aws:iam::aws:policy/AdministratorAccess", agentruntime.FactRoleName: "PayrollRunner"}}
	vDenied := awsevent.New()
	vDenied[awsevent.IdxDenied] = 1
	vGrant := awsevent.New()
	vGrant[awsevent.IdxDenied] = 0
	type tc struct {
		in     *trackingEventIn
		f      trackingFacts
		bucket string
	}
	cases := []tc{
		{&trackingEventIn{e: denied, pre: &trackingPre{}, awsEvent: vDenied, awsBucket: awsevent.BucketDenied},
			trackingFacts{target: TrackingTarget{Basis: "resources", Ref: &ref},
				sensitivity: TrackingSensitivity{Verified: true}, label: agentruntime.LabelAIWorkload}, awsevent.BucketDenied},
		{&trackingEventIn{e: grant, pre: &trackingPre{ActionSeen: true}, live: []*trackingLive{{Detection: "D3", Severity: "high"}},
			awsEvent: vGrant, awsBucket: awsevent.BucketChange},
			trackingFacts{target: TrackingTarget{Basis: "not_tracked"}, label: agentruntime.LabelAIWorkload,
				privilege: trackingPrivilegeOf(grant)}, awsevent.BucketChange},
		{&trackingEventIn{e: denied, pre: &trackingPre{}}, // no vector captured
			trackingFacts{target: TrackingTarget{Basis: "not_tracked"}}, ""},
	}
	m := trackingTestModel(t)
	for i, c := range cases {
		withTrackingScorer(t, nil)
		fWithout := c.f
		fWithout.scoring = trackingScoringOf(c.in.awsEvent, c.in.awsBucket)
		without := trackingDecide(c.in, fWithout)

		withTrackingScorer(t, trackingScorerFor(m, nil, m.ID()))
		fWith := c.f
		fWith.scoring = trackingScoringOf(c.in.awsEvent, c.in.awsBucket)
		with := trackingDecide(c.in, fWith)

		var cw, co map[string]any
		_ = json.Unmarshal(with.Context, &cw)
		_ = json.Unmarshal(without.Context, &co)
		sw, so := cw["scoring"].(map[string]any), co["scoring"].(map[string]any)
		if so["ml_status"] != TrackingMLNotConfigured || so["ml_score"] != nil {
			t.Errorf("case %d: without a model scoring %v", i, so)
		}
		wantStatus := TrackingMLAvailable
		if c.in.awsEvent == nil {
			wantStatus = TrackingMLUnavailable
		}
		if sw["ml_status"] != wantStatus || sw["model_id"] != m.ID() {
			t.Errorf("case %d: with a model scoring %v", i, sw)
		}
		delete(cw, "scoring")
		delete(co, "scoring")
		if !reflect.DeepEqual(cw, co) {
			t.Errorf("case %d: context differs beyond scoring:\nwith    %v\nwithout %v", i, cw, co)
		}
		with.Context, without.Context = nil, nil
		if !reflect.DeepEqual(with, without) {
			t.Errorf("case %d: decision differs:\nwith    %+v\nwithout %+v", i, with, without)
		}
		with.Context, _ = json.Marshal(cw)
		without.Context, _ = json.Marshal(co)
		if !with.sameInterpretation(without) {
			t.Errorf("case %d: a model score must never make a new revision", i)
		}
	}
	// The denied sensitive read is still S03 (queue, medium) with the
	// model's investigate-level score beside it.
	withTrackingScorer(t, trackingScorerFor(m, nil, m.ID()))
	f := cases[0].f
	f.scoring = trackingScoringOf(vDenied, awsevent.BucketDenied)
	row := trackingDecide(cases[0].in, f)
	if row.Disposition != TrackingQueue || row.Severity == nil || *row.Severity != "medium" {
		t.Fatalf("S03 with a model: %s %v", row.Disposition, row.Severity)
	}
}
