package main

import (
	"bytes"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/authsec-ai/authsec/internal/agentruntime/awsevent"
	"github.com/authsec-ai/authsec/internal/agentruntime/triage/gbm"
)

// A three-class model over three features, written as LightGBM dumps it
// (agent-detector's model_test.go builds its tiny model the same way).
const tinyDump = `{"num_class": 3, "feature_names": ["a", "b", "c"], "tree_info": [
 {"tree_index": 0, "tree_structure": {"leaf_value": 0.1}},
 {"tree_index": 1, "tree_structure": {"split_feature": 1, "threshold": 2.0, "decision_type": "<=", "default_left": false, "missing_type": "NaN",
   "left_child": {"leaf_value": -0.4}, "right_child": {"leaf_value": 0.6}}},
 {"tree_index": 2, "tree_structure": {"split_feature": 0, "threshold": 1.5, "decision_type": "<=", "default_left": true, "missing_type": "None",
   "left_child": {"leaf_value": -0.5}, "right_child": {"leaf_value": 1.25}}}
]}`

// writeParity writes the tiny model and parity rows whose probabilities are
// the engine's own predictions shifted by shift on every row (moving
// probability from routine to suspicious).
func writeParity(t *testing.T, shift float64) (modelPath, rowsPath string) {
	t.Helper()
	m, err := gbm.FromLightGBM([]byte(tinyDump), "test/1", []string{"a", "b", "c"}, awsevent.Classes, []string{"suspicious"})
	if err != nil {
		t.Fatal(err)
	}
	bin, err := m.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	modelPath, rowsPath = filepath.Join(dir, "model.bin"), filepath.Join(dir, "parity.jsonl")
	if err := os.WriteFile(modelPath, bin, 0o600); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	f := func(v float64) *float64 { return &v }
	for _, x := range [][]*float64{{f(1), f(1), f(0)}, {f(3), f(1), nil}, {nil, f(3), f(2)}, {f(1.5), nil, nil}, {f(2), f(2), f(2)}} {
		xs := make([]float32, len(x))
		for i, v := range x {
			if v == nil {
				xs[i] = float32(math.NaN())
			} else {
				xs[i] = float32(*v)
			}
		}
		p := m.Predict(xs)
		p[0], p[2] = p[0]-shift, p[2]+shift
		line, _ := json.Marshal(parityRow{X: x, P: p})
		b.Write(append(line, '\n'))
	}
	if err := os.WriteFile(rowsPath, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return modelPath, rowsPath
}

func TestParityPass(t *testing.T) {
	model, rows := writeParity(t, 0)
	var out, errw bytes.Buffer
	if code := run([]string{"parity", "-model", model, "-rows", rows}, &out, &errw); code != 0 {
		t.Fatalf("exit %d, want 0\n%s%s", code, out.String(), errw.String())
	}
	if !strings.Contains(out.String(), "PASS") {
		t.Fatalf("no PASS:\n%s", out.String())
	}
	// Within tolerance (mean |dp(suspicious)| 0.005 <= 0.01) still passes.
	model, rows = writeParity(t, 0.005)
	if code := run([]string{"parity", "-model", model, "-rows", rows}, &out, &errw); code != 0 {
		t.Fatalf("small drift: exit %d, want 0\n%s", code, out.String())
	}
}

func TestParityFail(t *testing.T) {
	model, rows := writeParity(t, 0.03) // mean |dp(suspicious)| 0.03 > 0.01
	var out, errw bytes.Buffer
	if code := run([]string{"parity", "-model", model, "-rows", rows}, &out, &errw); code != 1 {
		t.Fatalf("exit %d, want 1\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), "FAIL") {
		t.Fatalf("no FAIL:\n%s", out.String())
	}
	res, err := parity(model, rows)
	if err != nil || res.Pass || res.MeanDeltaSusp < 0.029 {
		t.Fatalf("parity %+v err %v", res, err)
	}
	// A row of the wrong width is a FAIL, never a silent skip.
	bad := filepath.Join(t.TempDir(), "bad.jsonl")
	_ = os.WriteFile(bad, []byte(`{"x":[1,2],"p":[0.3,0.3,0.4]}`+"\n"), 0o600)
	if code := run([]string{"parity", "-model", model, "-rows", bad}, &out, &errw); code != 1 {
		t.Fatalf("wrong width: exit %d, want 1", code)
	}
}

func TestManifestInfoRules(t *testing.T) {
	var out, errw bytes.Buffer
	if code := run([]string{"manifest"}, &out, &errw); code != 0 {
		t.Fatalf("manifest exit %d", code)
	}
	var man struct {
		Version  string   `json:"features_version"`
		SHA      string   `json:"names_sha256"`
		Classes  []string `json:"classes"`
		Features []manifestFeature
	}
	if err := json.Unmarshal(out.Bytes(), &man); err != nil {
		t.Fatal(err)
	}
	if man.Version != awsevent.Version || man.SHA != awsevent.NamesSHA256() || len(man.Features) != awsevent.Dim() ||
		man.Features[35].Name != "out.denied" || man.Features[35].Group != "out" || len(man.Classes) != 3 {
		t.Fatalf("manifest %+v", man)
	}
	out.Reset()
	if code := run([]string{"info"}, &out, &errw); code != 0 || !strings.Contains(out.String(), "no trained triage model in this build") {
		t.Fatalf("info exit %d:\n%s", code, out.String())
	}
	out.Reset()
	if code := run([]string{"rules"}, &out, &errw); code != 0 || strings.Contains(out.String(), "FAIL") {
		t.Fatalf("rules exit %d:\n%s", code, out.String())
	}
}
