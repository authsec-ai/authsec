package gbm

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
)

// model.bin is the shipped triage model; empty means "no trained model":
// the rules scorer runs. Aman's `agent-detector quantize -kind aws_event`
// writes it; see SPEC-aws-event-triage.md §11.
//
//go:embed model.bin
var embeddedModel []byte

// model.meta.json describes model.bin: id, features version, classes,
// thresholds, metrics. "{}" when there is no model.
//
//go:embed model.meta.json
var embeddedMeta []byte

// ErrNoModel: this build ships no trained model.
var ErrNoModel = errors.New("no trained triage model in this build")

// Embedded returns the shipped model and its meta document.
func Embedded() (*Model, []byte, error) {
	if len(embeddedModel) == 0 {
		return nil, nil, ErrNoModel
	}
	m, err := Load(embeddedModel)
	if err != nil {
		return nil, nil, err
	}
	return m, embeddedMeta, nil
}

// EmbeddedID is the shipped model's id ("" when none).
func EmbeddedID() string {
	if len(embeddedModel) == 0 {
		return ""
	}
	return ID(embeddedModel)
}

// ID names a model file: the first 12 hex digits of its SHA-256.
func ID(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:6])
}
