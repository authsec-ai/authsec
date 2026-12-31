// Command triagecheck checks and receives Aman's aws_event/1 triage model
// (SPEC-aws-event-triage.md §11; AS-380..384). Offline development tool: the
// image ships only the server binary.
//
//	triagecheck manifest                              the aws_event/1 manifest (JSON)
//	triagecheck info                                  the embedded model: id, accepted or refused
//	triagecheck parity -model FILE -rows parity.jsonl AuthSec's engine copy vs Aman's predictions
//	triagecheck rules                                 rules-1 on the spec §12 acceptance vectors
//
// Receiving a model (only with Aman's package AND Aditya's approval): copy
// model.bin and model.meta.json into internal/agentruntime/triage/gbm/, run
// parity (PASS) and info (scorer gbm, the expected id, no refusal), go build
// ./..., then commit only those two files. Never commit parity.jsonl or
// report.md.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"slices"

	"github.com/authsec-ai/authsec/internal/agentruntime/awsevent"
	"github.com/authsec-ai/authsec/internal/agentruntime/triage/gbm"
)

// Parity thresholds: Aman's rule, from agent-detector's process parity test.
const (
	parityMinAgreement   = 0.995
	parityMaxMeanDeltaS  = 0.01
	parityMaxAbsDeltaAny = 0.05
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, out, errw io.Writer) int {
	if len(args) == 0 {
		usage(errw)
		return 2
	}
	switch args[0] {
	case "manifest":
		return cmdManifest(out)
	case "info":
		return cmdInfo(out)
	case "parity":
		return cmdParity(args[1:], out, errw)
	case "rules":
		return cmdRules(out)
	}
	usage(errw)
	return 2
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "usage: triagecheck manifest | info | rules | parity -model FILE -rows parity.jsonl")
}

func printJSON(w io.Writer, v any) {
	b, _ := json.MarshalIndent(v, "", "  ")
	fmt.Fprintln(w, string(b))
}

/* ------------------------------------------------------------------------- */

type manifestFeature struct {
	Index int    `json:"index"`
	Name  string `json:"name"`
	Group string `json:"group"`
}

func cmdManifest(out io.Writer) int {
	fs := make([]manifestFeature, len(awsevent.Names))
	for i, n := range awsevent.Names {
		fs[i] = manifestFeature{Index: i, Name: n, Group: awsevent.Group(n)}
	}
	printJSON(out, map[string]any{"features_version": awsevent.Version, "names_sha256": awsevent.NamesSHA256(),
		"classes": awsevent.Classes, "features": fs})
	return 0
}

/* ------------------------------------------------------------------------- */

type info struct {
	Embedded        bool   `json:"model_embedded"`
	Scorer          string `json:"scorer"` // gbm (accepted model) or rules (rules-1 only)
	ModelID         string `json:"model_id"`
	FeaturesVersion string `json:"features_version"`
	Stage           string `json:"stage"`
	Refused         string `json:"model_refused,omitempty"`
	Message         string `json:"message,omitempty"`
	Thresholds      any    `json:"thresholds,omitempty"`
}

func cmdInfo(out io.Writer) int {
	in := info{Scorer: "rules", FeaturesVersion: awsevent.Version, Stage: "shadow", ModelID: gbm.EmbeddedID()}
	m, err := awsevent.EmbeddedModel()
	switch {
	case errors.Is(err, gbm.ErrNoModel):
		in.Message = gbm.ErrNoModel.Error()
	case err != nil:
		in.Embedded, in.Refused = true, err.Error()
	default:
		in.Embedded, in.Scorer, in.ModelID, in.Thresholds = true, "gbm", m.ID(), m.Meta().Thresholds
	}
	printJSON(out, in)
	return 0
}

/* ------------------------------------------------------------------------- */

// parityRow is one line of Aman's parity.jsonl.
type parityRow struct {
	X []*float64 `json:"x"`
	P []float64  `json:"p"`
}

type parityResult struct {
	Rows           int     `json:"rows"`
	TopAgreement   float64 `json:"top_class_agreement"`
	MeanDeltaSusp  float64 `json:"mean_abs_delta_suspicious"`
	MaxDeltaAny    float64 `json:"max_abs_delta_any_class"`
	ModelID        string  `json:"model_id"`
	ModelFeatures  string  `json:"model_features_version"`
	SuspiciousName string  `json:"suspicious_class"`
	Pass           bool    `json:"pass"`
}

func cmdParity(args []string, out, errw io.Writer) int {
	fl := flag.NewFlagSet("parity", flag.ContinueOnError)
	fl.SetOutput(errw)
	modelPath := fl.String("model", "", "model.bin (ADM1)")
	rowsPath := fl.String("rows", "", "Aman's parity.jsonl")
	if err := fl.Parse(args); err != nil {
		return 2
	}
	if *modelPath == "" || *rowsPath == "" {
		usage(errw)
		return 2
	}
	res, err := parity(*modelPath, *rowsPath)
	if err != nil {
		fmt.Fprintln(errw, "parity: FAIL:", err)
		return 1
	}
	printJSON(out, res)
	if !res.Pass {
		fmt.Fprintf(out, "FAIL: need top-class agreement >= %.3f, mean |dp(suspicious)| <= %.2f, max |dp| <= %.2f\n",
			parityMinAgreement, parityMaxMeanDeltaS, parityMaxAbsDeltaAny)
		return 1
	}
	fmt.Fprintln(out, "PASS")
	return 0
}

func parity(modelPath, rowsPath string) (*parityResult, error) {
	bin, err := os.ReadFile(modelPath)
	if err != nil {
		return nil, err
	}
	m, err := gbm.Load(bin)
	if err != nil {
		return nil, err
	}
	s := slices.Index(m.Classes, "suspicious")
	if s < 0 {
		return nil, fmt.Errorf("model classes %v have no \"suspicious\"", m.Classes)
	}
	f, err := os.Open(rowsPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	res := &parityResult{ModelID: gbm.ID(bin), ModelFeatures: m.FeaturesVersion, SuspiciousName: m.Classes[s]}
	agree, sumS := 0, 0.0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	line := 0
	for sc.Scan() {
		line++
		if len(sc.Bytes()) == 0 {
			continue
		}
		var r parityRow
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		if len(r.X) != len(m.Names) || len(r.P) != len(m.Classes) {
			return nil, fmt.Errorf("line %d: %d values and %d probabilities, the model has %d features and %d classes",
				line, len(r.X), len(r.P), len(m.Names), len(m.Classes))
		}
		x := make([]float32, len(r.X))
		for i, v := range r.X {
			if v == nil {
				x[i] = float32(math.NaN())
			} else {
				x[i] = float32(*v)
			}
		}
		p := m.Predict(x)
		if argmax(p) == argmax(r.P) {
			agree++
		}
		sumS += math.Abs(p[s] - r.P[s])
		for k := range p {
			res.MaxDeltaAny = math.Max(res.MaxDeltaAny, math.Abs(p[k]-r.P[k]))
		}
		res.Rows++
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if res.Rows == 0 {
		return nil, errors.New("no rows")
	}
	res.TopAgreement = float64(agree) / float64(res.Rows)
	res.MeanDeltaSusp = sumS / float64(res.Rows)
	res.Pass = res.TopAgreement >= parityMinAgreement && res.MeanDeltaSusp <= parityMaxMeanDeltaS && res.MaxDeltaAny <= parityMaxAbsDeltaAny
	return res, nil
}

func argmax(p []float64) int {
	best := 0
	for i, v := range p {
		if v > p[best] {
			best = i
		}
	}
	return best
}

/* ------------------------------------------------------------------------- */

// rulesCase is one acceptance vector of spec §12.
type rulesCase struct {
	name      string
	set       map[string]float32
	bucket    string
	p         float64
	level     string
	attention float64
}

// nanUnlessListed are the features §12 leaves NaN unless a case lists them.
var nanUnlessListed = []string{"who.age_days", "who.long_term_key", "who.cross_account", "act.data_event", "new.service",
	"new.dest", "new.net", "new.ua", "res.sensitive_name", "res.crown_jewel", "res.other_account"}

func rulesCases() []rulesCase {
	a1 := map[string]float32{"who.role": 1, "who.ai_level": 2, "act.read": 1, "act.class_credentials": 1, "act.secret_read": 0,
		"out.denied": 1, "new.resource": 1, "res.secret_or_param": 1, "res.sensitive_name": 1, "rate.denied_15m": 1}
	a8 := map[string]float32{"who.learning": 1}
	for k, v := range a1 {
		a8[k] = v
	}
	return []rulesCase{
		{"A1", a1, awsevent.BucketDenied, 5, awsevent.LevelReview, 0.4167},
		{"A2", map[string]float32{"who.role": 1, "who.ai_level": 2, "act.read": 1, "act.class_credentials": 1, "act.secret_read": 0,
			"res.secret_or_param": 1, "res.sensitive_name": 0}, awsevent.BucketActivity, 0, awsevent.LevelRecord, 0},
		{"A3", map[string]float32{"who.role": 1, "who.via_service": 1, "who.automation_seen": 1, "act.class_permissions": 1,
			"act.changes_iam": 1, "new.action": 1, "rule.count": 1, "rule.max_severity": 3, "rule.harmful_success": 1, "rule.iam": 1},
			awsevent.BucketAWSService, 6, awsevent.LevelReview, 0.5},
		{"A4", map[string]float32{"who.role": 1, "who.console": 1, "act.class_permissions": 1, "act.changes_iam": 1, "new.action": 1,
			"rule.count": 1, "rule.max_severity": 3, "rule.harmful_success": 1, "rule.iam": 1},
			awsevent.BucketChange, 10, awsevent.LevelInvestigate, 0.8333},
		{"A5", map[string]float32{"who.role": 1, "who.authsec_own": 1, "act.read": 1}, awsevent.BucketAuthSecSystem, 0, awsevent.LevelRecord, 0},
		{"A6", map[string]float32{"who.role": 1, "who.ai_level": 2, "act.class_credentials": 1, "act.creates_credentials": 1,
			"new.action": 1, "rule.count": 2, "rule.max_severity": 3, "rule.harmful_success": 1, "rule.credentials": 1, "rule.model": 1},
			awsevent.BucketChange, 13, awsevent.LevelInvestigate, 1.0},
		{"A7", map[string]float32{"who.role": 1, "who.automation_declared": 1, "who.automation_seen": 1, "act.changes_iam": 1,
			"rule.count": 1, "rule.max_severity": 3, "rule.harmful_success": 1, "rule.iam": 1, "rule.quiet": 1},
			awsevent.BucketAutomation, -4, awsevent.LevelRecord, 0},
		{"A8", a8, awsevent.BucketDenied, 4, awsevent.LevelReview, 0.3333},
	}
}

func rulesVector(set map[string]float32) awsevent.Vector {
	v := make(awsevent.Vector, awsevent.Dim())
	for _, n := range nanUnlessListed {
		v[slices.Index(awsevent.Names, n)] = awsevent.NaN
	}
	for n, x := range set {
		v[slices.Index(awsevent.Names, n)] = x
	}
	return v
}

func cmdRules(out io.Writer) int {
	code := 0
	for _, c := range rulesCases() {
		s := awsevent.Rules1(rulesVector(c.set), c.bucket)
		ok := s.Level == c.level && math.Abs(s.Attention-c.attention) < 1e-4 && s.P == c.p
		verdict := "PASS"
		if !ok {
			verdict, code = "FAIL", 1
		}
		fmt.Fprintf(out, "%s %s bucket=%s P=%g (want %g) level=%s (want %s) attention=%.4f (want %.4f)\n",
			verdict, c.name, c.bucket, s.P, c.p, s.Level, c.level, s.Attention, c.attention)
	}
	return code
}
