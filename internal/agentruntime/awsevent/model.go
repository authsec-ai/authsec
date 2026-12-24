package awsevent

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"sync"

	"github.com/authsec-ai/authsec/internal/agentruntime/triage/gbm"
)

/* model.go: receiving Aman's aws_event/1 triage model (SPEC-aws-event-triage.md
   §6.3, §6.4, §11; AS-380..384). The engine is internal/agentruntime/triage/gbm,
   a verbatim copy of agent-detector's; this file only decides whether the
   embedded model may score aws_event/1 vectors and turns its probabilities
   into P(suspicious) and a level. Shadow: the score is metadata on a tracking
   decision and never decides anything. */

// NamesSHA256 is the lower-case hex SHA-256 of Names joined with "\n" (no
// trailing newline): the manifest checksum exports and models carry (spec
// §11). It is Checksum under the spec's name.
func NamesSHA256() string { return Checksum() }

// ModelMeta is model.meta.json as agent-detector's `quantize -kind aws_event`
// writes it: the fields AuthSec reads (Aman's spec §5.2).
type ModelMeta struct {
	ModelID         string   `json:"model_id"`
	FeaturesVersion string   `json:"features_version"`
	NamesSHA256     string   `json:"names_sha256"`
	Classes         []string `json:"classes"`
	Thresholds      struct {
		Review      float64 `json:"review"`
		Investigate float64 `json:"investigate"`
	} `json:"thresholds"`
	Gates map[string]bool `json:"gates"`
}

// Model is an accepted triage model: it scores aws_event/1 vectors.
type Model struct {
	m          *gbm.Model
	meta       ModelMeta
	id         string
	suspicious int
}

// ID is the model's id (first 12 hex digits of the SHA-256 of model.bin).
func (m *Model) ID() string { return m.id }

// Meta is the model's meta document.
func (m *Model) Meta() ModelMeta { return m.meta }

// CheckModel accepts m, whose file has id and whose model.meta.json is meta,
// for aws_event/1 only when all of spec §6.4 holds; the error says the first
// check that failed (a refusal reason: it names no value from an event).
func CheckModel(m *gbm.Model, meta []byte, id string) (*Model, error) {
	if m == nil {
		return nil, gbm.ErrNoModel
	}
	if m.FeaturesVersion != Version {
		return nil, fmt.Errorf("model features version %q, want %q", m.FeaturesVersion, Version)
	}
	if !slices.Equal(m.Names, Names) {
		return nil, fmt.Errorf("model feature names differ from %s's (%d names, want %d)", Version, len(m.Names), len(Names))
	}
	if len(m.Edges) != len(Names) {
		return nil, fmt.Errorf("model has bin edges for %d features, want %d", len(m.Edges), len(Names))
	}
	if !slices.Equal(m.Classes, Classes) {
		return nil, fmt.Errorf("model classes %v, want %v", m.Classes, Classes)
	}
	s := slices.Index(m.Classes, "suspicious")
	var mm ModelMeta
	if err := json.Unmarshal(meta, &mm); err != nil {
		return nil, errors.New("model.meta.json is not valid JSON")
	}
	switch {
	case mm.ModelID != id:
		return nil, fmt.Errorf("model.meta.json model_id %q, model.bin is %q", mm.ModelID, id)
	case mm.FeaturesVersion != Version:
		return nil, fmt.Errorf("model.meta.json features_version %q, want %q", mm.FeaturesVersion, Version)
	case mm.NamesSHA256 != NamesSHA256():
		return nil, fmt.Errorf("model.meta.json names_sha256 %q, want %q", mm.NamesSHA256, NamesSHA256())
	case len(mm.Classes) > 0 && !slices.Equal(mm.Classes, m.Classes):
		return nil, fmt.Errorf("model.meta.json classes %v differ from the model's %v", mm.Classes, m.Classes)
	}
	t := mm.Thresholds
	if !(t.Review > 0 && t.Review <= t.Investigate && t.Investigate <= 1.01) {
		return nil, errors.New("model.meta.json thresholds must satisfy 0 < review <= investigate <= 1.01")
	}
	if len(mm.Gates) == 0 {
		return nil, errors.New("model.meta.json has no gates")
	}
	var failed []string
	for g, ok := range mm.Gates {
		if !ok {
			failed = append(failed, g)
		}
	}
	if len(failed) > 0 {
		slices.Sort(failed)
		return nil, fmt.Errorf("model.meta.json gates not passed: %v", failed)
	}
	return &Model{m: m, meta: mm, id: id, suspicious: s}, nil
}

// ModelScore is the model's opinion of one event.
type ModelScore struct {
	// Suspicious is P(suspicious).
	Suspicious float64
	// Level: investigate, review or record, from the meta's thresholds;
	// record for the authsec_system bucket (spec §6.3; the score is kept).
	Level string
	// Probs are the class probabilities, in Classes order.
	Probs []float64
}

// Score scores v (bucket as awsevent.Bucket gave it). ok false: v is not an
// aws_event/1 vector.
func (m *Model) Score(v Vector, bucket string) (s ModelScore, ok bool) {
	if m == nil || len(v) != len(Names) {
		return ModelScore{}, false
	}
	p := m.m.Predict([]float32(v))
	if len(p) != len(Classes) || math.IsNaN(p[m.suspicious]) {
		return ModelScore{}, false
	}
	s = ModelScore{Suspicious: p[m.suspicious], Level: LevelRecord, Probs: p}
	switch {
	case bucket == BucketAuthSecSystem:
	case s.Suspicious >= m.meta.Thresholds.Investigate:
		s.Level = LevelInvestigate
	case s.Suspicious >= m.meta.Thresholds.Review:
		s.Level = LevelReview
	}
	return s, true
}

var (
	embeddedOnce  sync.Once
	embeddedModel *Model
	embeddedErr   error
)

// EmbeddedModel is the build's triage model, checked once: gbm.ErrNoModel
// when the build ships none (model.bin empty), another error when the
// shipped model is refused (its id is gbm.EmbeddedID()).
func EmbeddedModel() (*Model, error) {
	embeddedOnce.Do(func() {
		m, meta, err := gbm.Embedded()
		if err != nil {
			embeddedErr = err
			return
		}
		embeddedModel, embeddedErr = CheckModel(m, meta, gbm.EmbeddedID())
	})
	return embeddedModel, embeddedErr
}
