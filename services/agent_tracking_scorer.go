package services

import (
	"errors"
	"log"
	"math"

	"github.com/authsec-ai/authsec/internal/agentruntime/awsevent"
	"github.com/authsec-ai/authsec/internal/agentruntime/triage/gbm"
)

/* agent_tracking_scorer.go: the embedded aws_event/1 triage model as tracking
   decision metadata (AS-380..384; Aman's SPEC-aws-event-triage.md §6.3, §6.4,
   §11). SHADOW only.

   The model scores the 65-value aws_event/1 vector awsevent.Observe/Complete
   computed in the alert step, before the identity's baseline learned the
   event: the same vector stored on the decision row (features_aws_event).
   Features are never recomputed later (the baseline would know the event by
   then). The result is only context.scoring of the decision: it never
   changes the rules' disposition, severity, reasons or anything else, is not
   part of the interpretation that makes a revision, and alerting never reads
   it.

   	no model in the build (gbm/model.bin empty)  -> not_configured, exactly as before
   	model refused (features version, names,
   	classes, meta, thresholds or gates)          -> refused, model_id, ml_reason
   	no vector captured for the event             -> unavailable (no_aws_event_vector)
   	the model could not score the vector         -> unavailable / failed
   	accepted model                               -> available, ml_score = P(suspicious),
   	                                                ml_level, model_id

   Receiving a model: spec §11 (CLAUDE.md §7, 2026-12-24). */

func init() {
	m, err := awsevent.EmbeddedModel()
	if err != nil && !errors.Is(err, gbm.ErrNoModel) {
		log.Printf("[tracking] triage model %s refused: %s; ml_status refused", gbm.EmbeddedID(), err)
	}
	trackingScorer = trackingScorerFor(m, err, gbm.EmbeddedID())
}

// trackingScorerFor is the decision scorer for an embedded model check's
// result (m, err) of the model file id. nil when the build ships no model:
// trackingScoringOf then says not_configured.
func trackingScorerFor(m *awsevent.Model, err error, id string) func(awsevent.Vector, string) TrackingScoring {
	switch {
	case errors.Is(err, gbm.ErrNoModel) || (err == nil && m == nil):
		return nil
	case err != nil:
		reason := err.Error()
		return func(awsevent.Vector, string) TrackingScoring {
			return TrackingScoring{Engine: TrackingEngine, MLStatus: TrackingMLRefused, ModelID: id, MLReason: reason}
		}
	}
	return func(v awsevent.Vector, bucket string) (s TrackingScoring) {
		s = TrackingScoring{Engine: TrackingEngine, MLStatus: TrackingMLUnavailable, ModelID: m.ID()}
		if v == nil {
			s.MLReason = "no_aws_event_vector"
			return s
		}
		defer func() {
			if p := recover(); p != nil {
				log.Printf("[tracking] triage model %s: panic recovered while scoring", m.ID())
				s = TrackingScoring{Engine: TrackingEngine, MLStatus: TrackingMLFailed, ModelID: m.ID(), MLReason: "panic"}
			}
		}()
		r, ok := m.Score(v, bucket)
		if !ok {
			s.MLReason = "not_an_aws_event_vector"
			return s
		}
		score := math.Round(r.Suspicious*1e6) / 1e6
		s.MLStatus, s.MLScore, s.MLLevel, s.MLReason = TrackingMLAvailable, &score, r.Level, ""
		return s
	}
}
