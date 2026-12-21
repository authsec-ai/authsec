package services

import (
	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
)

// Hooks between the tracking parts (wt/BRIEF-tracking-parallel.md §2).
// The decision writer (tracking decisions) calls them when non-nil; the
// noise work (approved provisioning, teardown) sets them in an init() of its
// own file. Shadow only: nothing live reads them.

// TrackingExplains reports which detections of e a proven expected
// operation explains (precedence 4), and why; nil: nothing explained.
var TrackingExplains func(env *agentDetectEnv, e agentruntime.Event, findings []detect.Finding) (explained []detect.ID, reason string)

// TrackingIntegrity classifies a monitoring change (precedence 3, S12):
// "planned_teardown", "unexpected_loss", or "" when e is not one.
var TrackingIntegrity func(env *agentDetectEnv, e agentruntime.Event) (kind string, reason string)
