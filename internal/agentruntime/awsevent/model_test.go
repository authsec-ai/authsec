package awsevent

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/authsec-ai/authsec/internal/agentruntime/triage/gbm"
)

// testDump is a LightGBM dump over aws_event/1 (65 features, 3 classes):
// routine is constant, notable rises with new.action (37), suspicious with
// out.denied (35, NaN goes left).
func testDump(names []string) []byte {
	fn, _ := json.Marshal(names)
	return []byte(`{"num_class": 3, "feature_names": ` + string(fn) + `, "tree_info": [
 {"tree_index": 0, "tree_structure": {"leaf_value": 0.2}},
 {"tree_index": 1, "tree_structure": {"split_feature": 37, "threshold": 0.5, "decision_type": "<=", "default_left": true, "missing_type": "NaN",
   "left_child": {"leaf_value": -0.1}, "right_child": {"leaf_value": 0.3}}},
 {"tree_index": 2, "tree_structure": {"split_feature": 35, "threshold": 0.5, "decision_type": "<=", "default_left": true, "missing_type": "NaN",
   "left_child": {"leaf_value": -1.0}, "right_child": {"leaf_value": 2.0}}}
]}`)
}

// testModelFile is an ADM1 file of testDump and its id.
func testModelFile(t *testing.T, version string, classes []string) ([]byte, string) {
	t.Helper()
	m, err := gbm.FromLightGBM(testDump(Names), version, Names, classes, []string{"suspicious"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := m.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return b, gbm.ID(b)
}

func testMeta(id string, edit func(map[string]any)) []byte {
	m := map[string]any{"model_id": id, "features_version": Version, "names_sha256": NamesSHA256(),
		"classes": Classes, "thresholds": map[string]float64{"review": 0.3, "investigate": 0.6},
		"gates": map[string]bool{"small": true, "heldout_recall": true}}
	if edit != nil {
		edit(m)
	}
	b, _ := json.Marshal(m)
	return b
}

func TestNamesSHA256IsTheManifestChecksum(t *testing.T) {
	if NamesSHA256() != Checksum() || len(NamesSHA256()) != 64 {
		t.Fatalf("NamesSHA256 %q, Checksum %q", NamesSHA256(), Checksum())
	}
}

func TestCheckModelAcceptsAndScores(t *testing.T) {
	bin, id := testModelFile(t, Version, Classes)
	gm, err := gbm.Load(bin)
	if err != nil {
		t.Fatal(err)
	}
	m, err := CheckModel(gm, testMeta(id, nil), id)
	if err != nil {
		t.Fatalf("refused: %v", err)
	}
	if m.ID() != id {
		t.Fatalf("id %s, want %s", m.ID(), id)
	}
	v := New()
	v[IdxDenied] = 1
	s, ok := m.Score(v, BucketDenied)
	if !ok || s.Suspicious < 0.6 || s.Level != LevelInvestigate || len(s.Probs) != 3 {
		t.Fatalf("denied: %+v ok=%v", s, ok)
	}
	if s2, _ := m.Score(v, BucketAuthSecSystem); s2.Level != LevelRecord || s2.Suspicious != s.Suspicious {
		t.Fatalf("authsec_system keeps the score at record: %+v", s2)
	}
	v[IdxDenied] = 0
	if s, _ := m.Score(v, BucketActivity); s.Level != LevelRecord || s.Suspicious >= 0.3 {
		t.Fatalf("not denied: %+v", s)
	}
	if _, ok := m.Score(v[:10], BucketActivity); ok {
		t.Fatal("a short vector must not score")
	}
}

func TestCheckModelRefuses(t *testing.T) {
	bin, id := testModelFile(t, Version, Classes)
	gm, _ := gbm.Load(bin)
	other, _ := testModelFile(t, "process/3", Classes)
	ogm, _ := gbm.Load(other)
	cls, _ := testModelFile(t, Version, []string{"a", "b", "suspicious"})
	cgm, _ := gbm.Load(cls)
	cases := []struct {
		name string
		m    *gbm.Model
		meta []byte
		id   string
		want string
	}{
		{"features version", ogm, testMeta(gbm.ID(other), nil), gbm.ID(other), "features version"},
		{"classes", cgm, testMeta(gbm.ID(cls), nil), gbm.ID(cls), "classes"},
		{"model id", gm, testMeta("000000000000", nil), id, "model_id"},
		{"meta version", gm, testMeta(id, func(m map[string]any) { m["features_version"] = "aws_event/2" }), id, "features_version"},
		{"names sha", gm, testMeta(id, func(m map[string]any) { m["names_sha256"] = strings.Repeat("0", 64) }), id, "names_sha256"},
		{"thresholds", gm, testMeta(id, func(m map[string]any) { m["thresholds"] = map[string]float64{"review": 0.7, "investigate": 0.6} }), id, "thresholds"},
		{"gate failed", gm, testMeta(id, func(m map[string]any) { m["gates"] = map[string]bool{"small": true, "heldout_recall": false} }), id, "heldout_recall"},
		{"no gates", gm, testMeta(id, func(m map[string]any) { delete(m, "gates") }), id, "no gates"},
		{"empty meta", gm, []byte("{}\n"), id, "model_id"},
		{"bad json", gm, []byte("{"), id, "not valid JSON"},
	}
	for _, c := range cases {
		if _, err := CheckModel(c.m, c.meta, c.id); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err %v, want it to name %q", c.name, err, c.want)
		}
	}
}

// TestNoEmbeddedModel: this build ships none (model.bin empty).
func TestNoEmbeddedModel(t *testing.T) {
	if _, err := EmbeddedModel(); !errors.Is(err, gbm.ErrNoModel) {
		t.Fatalf("EmbeddedModel err %v, want ErrNoModel", err)
	}
	if gbm.EmbeddedID() != "" {
		t.Fatalf("EmbeddedID %q, want empty", gbm.EmbeddedID())
	}
}
