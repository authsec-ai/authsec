package services

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/awsevent"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/monitoring"
)

// Persisted SHADOW tracking decisions (tracking/1; wt/BRIEF-tracking-parallel.md
// §2-§3, Agent A). For every event the alert pipeline receives, policy
// tracking/1 records what it would have decided -- beside what the live
// pipeline did decide (observed) -- in agent_tracking_decision (migration 475).
//
// Shadow only. The live pipeline captures in memory what it computes anyway
// (findings after the severity settings, quiet, suppression, alert ids, and
// the actor's baseline state BEFORE evaluation teaches it); the rows are
// written AFTER the alert transaction commits, in a separate workspace
// transaction. A failure (or a panic, in this code or in a hook) is logged
// "[tracking]" and counted (agent_tracking_decisions_total{result="failed"});
// it never fails, delays or rolls back alerting, and nothing live reads the
// table. What the decision needs is captured WITH the alert (migration 556),
// so a decision that was not written is written later from the same inputs
// (agent_tracking_work.go).
//
// One decision per event: the alert sink decides only the events it has not
// seen (agent_alert_event_seen), and the row is keyed (workspace, provider,
// event id, policy version, revision); an event decided again with the same
// interpretation writes nothing, a changed interpretation writes the next
// revision and keeps the earlier ones.
//
// Policy tracking/3 (agent_tracking_policy2.go, agent_tracking_policy3.go), first that applies (brief
// §1; precedence 1, the existing boundaries, never reaches here):
//
//	2 GuardDuty sample                                -> test (no severity)
//	  (an explicitly isolated replay is never written: only the live sinks call this)
//	3 successful administrator grant, effect established, not explained
//	  (attach, inline, version made default on an attached policy)
//	                                                  -> immediate, critical (S07)
//	  unexpected loss of monitoring (TrackingIntegrity) -> urgent, high (S12)
//	  planned teardown (TrackingIntegrity)            -> timeline, planned_coverage_change
//	  the same grant explained by an approved deployment -> queue, low (judged
//	                                                     against intent, never quiet)
//	  administrator grant AWS refused                 -> queue, medium (prevented_attempt)
//	  administrator document not (or not known to be) in force, or unknown
//	                                                  -> queue, high/medium/low (potential_exposure,
//	                                                     tracking/3 severity table, policy3.go)
//	4 every live finding explained (TrackingExplains) -> quiet_explained (only those;
//	  an unexplained finding keeps its own entry and decides below)
//	5 access to a verified sensitive target by a STRONGLY linked run, out of
//	  its scope                                       -> urgent, high (S04)
//	  denied read of a verified sensitive target      -> queue, medium (S03)
//	6 any other live finding                          -> unmapped (existing protection kept)
//	7 nothing                                         -> timeline
//
// Activity before monitoring started (historical) is recorded with what it
// would have been (context.would_be, context.retrospective: disposition,
// retrospective severity, why) and decided "timeline": history is never
// paged or notified. Impact, suspicion and evidence quality are kept apart:
// a missing attribution lowers evidence quality, never raises suspicion. The
// rules decide; a model's status and score are metadata only
// (context.scoring, S14): suspicion without a rule signal is "unknown",
// never "low".

// Dispositions beyond tracking/1's read-time ones.
const (
	TrackingUrgent         = "urgent"
	TrackingImmediate      = "immediate"
	TrackingTest           = "test"
	TrackingQuietExplained = "quiet_explained"
)

// Levels of impact, suspicion and evidence quality.
const (
	trackingLevelNone    = "none"
	trackingLevelLow     = "low"
	trackingLevelMedium  = "medium"
	trackingLevelHigh    = "high"
	trackingLevelUnknown = "unknown"
)

// trackingInsertChunk is how many decisions one INSERT carries.
const trackingInsertChunk = 200

// agentTrackingDecisionGate: migration 475. Without it nothing is written.
var agentTrackingDecisionGate = &agentSchemaGate{head: "475", relations: []string{"agent_tracking_decision"}}

// trackingScorer scores an event's aws_event/1 vector as captured in the
// alert step (nil when none was captured) with the build's embedded triage
// model; nil when the build ships none (S14, ml_status not_configured). Set
// once at start-up by agent_tracking_scorer.go. Its result is metadata: it
// never changes the rules' decision and nothing live reads it.
var trackingScorer func(v awsevent.Vector, bucket string) TrackingScoring

// trackingLive is one live finding of an event and what the pipeline did
// with it. Never the finding's detail text.
type trackingLive struct {
	Detection    string     `json:"detection"`
	Severity     string     `json:"severity"`
	Quiet        bool       `json:"quiet,omitempty"`
	DeclaredBy   string     `json:"declared_by,omitempty"`
	SuppressedBy *uuid.UUID `json:"suppressed_by,omitempty"`
	AlertID      *uuid.UUID `json:"alert_id,omitempty"`
}

// trackingPre is what the actor's baseline knew BEFORE the event was
// evaluated (evaluation teaches it).
type trackingPre struct {
	Learning   bool `json:"learning"`
	ActionSeen bool `json:"action_seen"`
}

// trackingEventIn is one event as the live pipeline saw it.
type trackingEventIn struct {
	e          agentruntime.Event
	pre        *trackingPre
	findings   []detect.Finding
	live       []*trackingLive
	historical bool
	// skipped: the live loop raised nothing for the event's findings
	// ("too_old"; GuardDuty: "archived", "rule_disabled").
	skipped string
	// GuardDuty: a sample finding, and the stored finding's row id.
	sample    bool
	guardDuty *uuid.UUID
	// awsEvent: the aws_event/1 features (agent_tracking_features.go), nil
	// when none were computed (a GuardDuty finding); awsBucket its bucket.
	awsEvent  awsevent.Vector
	awsBucket string
	// prep: the provenance hooks' answers and the privilege change, from
	// memory (prepareTracking) or from the capture. capturedAt: when the
	// inputs were captured (agent_tracking_work), nil when they were not.
	// recovery: set when the decision is written from that capture.
	prep       *trackingPrep
	capturedAt *time.Time
	recovery   *TrackingRecovery
}

// trackingBatch is one identity's events of one alert transaction.
type trackingBatch struct {
	subj   agentruntime.Subject
	events []*trackingEventIn
	byID   map[string]*trackingEventIn
	// recoverable: the schema can hold the inputs of a late decision
	// (allowRecovery). False captures nothing.
	recoverable bool
}

func newTrackingBatch(subj agentruntime.Subject) *trackingBatch {
	return &trackingBatch{subj: subj, byID: map[string]*trackingEventIn{}}
}

// trackingPreOf reads the baseline before e is evaluated.
func trackingPreOf(cfg detect.Config, b *detect.Baseline, e agentruntime.Event, now time.Time) *trackingPre {
	if b == nil {
		return nil
	}
	return &trackingPre{Learning: b.Learning(cfg, now), ActionSeen: b.Seen(detect.KindAction, actionOf(e.EventSource, e.EventName))}
}

// add records e and its findings (after the severity settings). Only AWS
// events are decided: tracking is an AWS policy, a decision row's provider is
// always aws, and the gap report calls every other provider unsupported. An
// Azure or Kubernetes event reaches the alert sink through the same dispatch;
// deciding it stored an "aws" decision that matched no AWS evidence (B3).
func (t *trackingBatch) add(e agentruntime.Event, pre *trackingPre, fs []detect.Finding, tooOld, historical bool) {
	if t == nil || e.EventID == "" || e.ProviderOf() != agentruntime.ProviderAWS {
		return
	}
	in := &trackingEventIn{e: e, pre: pre, findings: fs, historical: historical}
	if tooOld && len(fs) > 0 {
		in.skipped = "too_old"
	}
	for _, f := range fs {
		in.live = append(in.live, &trackingLive{Detection: string(f.Detection), Severity: f.Severity, Quiet: f.Quiet, DeclaredBy: f.DeclaredBy})
	}
	if _, ok := t.byID[e.EventID]; !ok {
		t.events = append(t.events, in)
	}
	t.byID[e.EventID] = in
}

func (t *trackingBatch) liveOf(eventID string, d detect.ID, pick func(*trackingLive) bool) *trackingLive {
	if t == nil {
		return nil
	}
	in := t.byID[eventID]
	if in == nil {
		return nil
	}
	for _, l := range in.live {
		if l.Detection == string(d) && pick(l) {
			return l
		}
	}
	return nil
}

// suppressed records the suppression a finding fell under.
func (t *trackingBatch) suppressed(eventID string, d detect.ID, sup *uuid.UUID) {
	if sup == nil {
		return
	}
	if l := t.liveOf(eventID, d, func(l *trackingLive) bool { return l.SuppressedBy == nil && !l.Quiet }); l != nil {
		id := *sup
		l.SuppressedBy = &id
	}
}

// alerted records the alert a finding opened or extended.
func (t *trackingBatch) alerted(eventID string, d detect.ID, id uuid.UUID) {
	if l := t.liveOf(eventID, d, func(l *trackingLive) bool { return l.AlertID == nil && !l.Quiet }); l != nil {
		l.AlertID = &id
	}
}

// trackingDecisionRow is one agent_tracking_decision row.
type trackingDecisionRow struct {
	ID              uuid.UUID      `gorm:"column:id"`
	WorkspaceID     uuid.UUID      `gorm:"column:workspace_id"`
	Provider        string         `gorm:"column:provider"`
	EventID         string         `gorm:"column:event_id"`
	EvidenceID      *uuid.UUID     `gorm:"column:evidence_id"`
	ConnectorID     *uuid.UUID     `gorm:"column:connector_id"`
	IdentityID      *uuid.UUID     `gorm:"column:identity_id"`
	EventTime       time.Time      `gorm:"column:event_time"`
	DecidedAt       time.Time      `gorm:"column:decided_at"`
	PolicyVersion   string         `gorm:"column:policy_version"`
	Revision        int            `gorm:"column:revision"`
	Mode            string         `gorm:"column:mode"`
	Disposition     string         `gorm:"column:disposition"`
	Severity        *string        `gorm:"column:severity"`
	Impact          string         `gorm:"column:impact"`
	Suspicion       string         `gorm:"column:suspicion"`
	EvidenceQuality string         `gorm:"column:evidence_quality"`
	Reasons         pq.StringArray `gorm:"column:reasons;type:text[]"`
	EvidenceRefs    pq.StringArray `gorm:"column:evidence_refs;type:text[]"`
	Observed        []byte         `gorm:"column:observed"`
	Context         []byte         `gorm:"column:context"`
	Historical      bool           `gorm:"column:historical"`
	Test            bool           `gorm:"column:test"`
	// features, featuresBucket: the aws_event/1 vector as a real[] literal
	// and its bucket (written only; never part of the interpretation).
	features, featuresBucket *string
}

// sameInterpretation: a new revision is written only when this differs.
func (r trackingDecisionRow) sameInterpretation(o trackingDecisionRow) bool {
	sev := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	return r.Disposition == o.Disposition && sev(r.Severity) == sev(o.Severity) && r.Impact == o.Impact &&
		r.Suspicion == o.Suspicion && r.EvidenceQuality == o.EvidenceQuality && slices.Equal(r.Reasons, o.Reasons) &&
		r.Historical == o.Historical && r.Test == o.Test && trackingInterpOf(r.Context) == trackingInterpOf(o.Context)
}

// trackingFacts is what the decision reads beside the live outcome.
type trackingFacts struct {
	target      TrackingTarget
	sensitivity TrackingSensitivity
	unresolved  bool
	label       string
	// explained: detections a proven expected operation explains (B).
	explained       []detect.ID
	explainedReason string
	// integrity: "planned_teardown" or "unexpected_loss" (B), "" otherwise.
	integrity, integrityReason string
	// tracking/2: scoring metadata, the privilege change (enriched from the
	// inventory), the run link, and the evidence's record class.
	scoring     TrackingScoring
	privilege   *TrackingPrivilege
	link        trackingLinkFacts
	recordClass string
	// tracking/3 (Q7): the live own-setup quiet vs the exact check.
	ownSetup *TrackingOwnSetupCheck
}

type trackingObserved struct {
	// State: alerted, suppressed, quiet, skipped_too_old, historical,
	// stored_sample, guardduty_archived, guardduty_rule_disabled, none.
	State      string          `json:"state"`
	Detections []*trackingLive `json:"detections"`
}

type trackingContext struct {
	Target      TrackingTarget      `json:"target"`
	Sensitivity TrackingSensitivity `json:"sensitivity"`
	Scope       TrackingScope       `json:"scope"`
	Actor       struct {
		Class       string       `json:"class"` // resolved, unresolved
		Label       string       `json:"label,omitempty"`
		Before      *trackingPre `json:"before,omitempty"`
		Familiarity string       `json:"familiarity"` // familiar, new, learning, unknown
	} `json:"actor"`
	Action       string      `json:"action"`
	Outcome      string      `json:"outcome"`
	ExplainedBy  *trackingEx `json:"explained_by,omitempty"`
	Integrity    *trackingEx `json:"integrity,omitempty"`
	AdminGrant   bool        `json:"admin_grant,omitempty"`
	WouldBe      string      `json:"would_be,omitempty"`
	RunRef       *string     `json:"run_ref"`
	LinkStrength string      `json:"link_strength"`
	// tracking/2 (agent_tracking_policy2.go).
	Scoring       TrackingScoring        `json:"scoring"`
	Mapping       *TrackingMapping       `json:"mapping"`
	Retrospective *TrackingRetrospective `json:"retrospective,omitempty"`
	Privilege     *TrackingPrivilege     `json:"privilege,omitempty"`
	Windows       string                 `json:"windows"`
	RecordClass   string                 `json:"record_class,omitempty"`
	// tracking/3 (Q7, shadow comparison only): the live own-provisioning
	// quiet decision against the exact-template check.
	OwnSetupCheck *TrackingOwnSetupCheck `json:"own_setup_check,omitempty"`
	// Recovery: this decision was written late, from captured inputs
	// (agent_tracking_work.go). Provenance, not interpretation.
	Recovery *TrackingRecovery `json:"recovery,omitempty"`
}

type trackingEx struct {
	Kind       string   `json:"kind,omitempty"`
	Detections []string `json:"detections,omitempty"`
	Reason     string   `json:"reason,omitempty"`
}

var trackingSeverityRank = map[string]int{"low": 1, "medium": 2, "high": 3, "critical": 4}

// trackingDecide is policy tracking/2 for one event: pure.
func trackingDecide(in *trackingEventIn, f trackingFacts) trackingDecisionRow {
	e := in.e
	outcome := agentruntime.EventOutcome(e)
	if in.guardDuty != nil {
		outcome = "reported"
	}
	row := trackingDecisionRow{PolicyVersion: TrackingPolicyVersion, Mode: "shadow", Historical: in.historical,
		Impact: trackingLevelUnknown, Suspicion: trackingLevelUnknown, EvidenceQuality: trackingLevelHigh}
	ctx := trackingContext{Target: f.target, Sensitivity: f.sensitivity,
		Scope:  TrackingScope{Value: "unknown", Basis: "no_scope_declaration"},
		Action: actionOf(e.EventSource, e.EventName), Outcome: outcome, LinkStrength: "unknown",
		Scoring: f.scoring, Windows: TrackingWindowsVersion, RecordClass: f.recordClass, Recovery: in.recovery}
	if ctx.Scoring.Engine == "" {
		ctx.Scoring = TrackingScoring{Engine: TrackingEngine, MLStatus: TrackingMLNotConfigured}
	}
	if f.link.Strength != "" {
		ctx.LinkStrength, ctx.RunRef = f.link.Strength, f.link.RunRef
		if f.link.Scope != "" {
			ctx.Scope = TrackingScope{Value: f.link.Scope, Basis: "run_link"}
		}
	}
	ctx.Actor.Class, ctx.Actor.Label, ctx.Actor.Before = "resolved", f.label, in.pre
	if f.unresolved {
		ctx.Actor.Class = "unresolved"
	}
	switch {
	case in.pre == nil:
		ctx.Actor.Familiarity = "unknown"
	case in.pre.Learning:
		ctx.Actor.Familiarity = "learning"
	case in.pre.ActionSeen:
		ctx.Actor.Familiarity = "familiar"
	default:
		ctx.Actor.Familiarity = "new"
	}
	var reasons []string
	sev := func(s string) *string { return &s }

	// Evidence quality: who acted, and what was acted on.
	if f.unresolved {
		row.EvidenceQuality = trackingLevelLow
		reasons = append(reasons, "attribution_missing")
	}
	switch f.target.Basis {
	case "validated_error_resource", agentruntime.TargetFromInventoryName:
		// AS-386: a target matched by name in the inventory is no stronger
		// than one AWS's error names.
		if row.EvidenceQuality == trackingLevelHigh {
			row.EvidenceQuality = trackingLevelMedium
		}
	case "unknown", "not_recorded":
		row.EvidenceQuality = trackingLevelLow
	}

	// The live findings: explained ones (B) and the rest.
	explained := map[string]bool{}
	for _, d := range f.explained {
		explained[string(d)] = true
	}
	var unexplained []*trackingLive
	var ex []string
	var findings []TrackingFinding
	for _, l := range in.live {
		if explained[l.Detection] {
			ex = append(ex, l.Detection)
			findings = append(findings, TrackingFinding{Finding: l.Detection, Kind: "live", Interpretation: "expected_operation"})
			continue
		}
		unexplained = append(unexplained, l)
		findings = append(findings, TrackingFinding{Finding: l.Detection, Kind: "live"})
	}
	if len(ex) > 0 {
		ctx.ExplainedBy = &trackingEx{Kind: "expected_operation", Detections: ex, Reason: f.explainedReason}
	}
	if f.integrity != "" {
		ctx.Integrity = &trackingEx{Kind: f.integrity, Reason: f.integrityReason}
	}
	ctx.OwnSetupCheck = f.ownSetup
	// Q1 (tracking/3 Q4/Q5): the effective privilege change, judged on
	// evidence by the severity table; an approved deployment counts only
	// when it matched operation, actor, resource, window and intent and
	// explains every live finding; a deviation is judged on its own.
	priv := f.privilege
	if priv != nil && !in.sample {
		// The approval is the exact check's, for the event itself: the hook's
		// reason when the hook ran (the event had live findings), else the
		// own-setup comparison's (live quieted every finding).
		basis := f.explainedReason
		if basis == "" && f.ownSetup != nil {
			basis = f.ownSetup.ExactBasis
		}
		priv.judge(trackingApprovalOf(basis, len(unexplained) == 0), trackingSuspicious(unexplained))
		ctx.Privilege = priv
	} else {
		priv = nil
	}
	privClass := TrackingPrivNone
	if priv != nil {
		privClass = priv.Class
	}
	ctx.AdminGrant = privClass == TrackingPrivS07 || privClass == TrackingPrivApprovedIntent
	topLive := ""
	for _, l := range unexplained {
		if !l.Quiet && trackingSeverityRank[l.Severity] > trackingSeverityRank[topLive] {
			topLive = l.Severity
		}
	}

	// Impact: what the action did (a refusal or an error did nothing).
	switch {
	case in.sample:
		row.Impact = trackingLevelNone
	case outcome == "denied" || outcome == "error":
		row.Impact = trackingLevelNone
	case ctx.AdminGrant || f.integrity == "unexpected_loss" || (outcome == "success" && f.sensitivity.Verified):
		row.Impact = trackingLevelHigh
	case outcome == "success" && f.sensitivity.ValidAtEventTime != nil && *f.sensitivity.ValidAtEventTime:
		switch f.sensitivity.Value {
		case "low":
			row.Impact = trackingLevelLow
		case "med", "medium":
			row.Impact = trackingLevelMedium
		}
	}

	// Precedence, first that applies.
	s04 := false
	switch {
	case in.sample: // 2
		row.Disposition, row.Test = TrackingTest, true
		row.Suspicion, row.EvidenceQuality = trackingLevelNone, trackingLevelHigh
		reasons = []string{"guardduty_sample"}
		findings = append(findings, TrackingFinding{Finding: "guardduty_sample", Kind: "policy", Interpretation: "S08"})
	case privClass == TrackingPrivS07: // 3, S07: never the name, never familiarity
		row.Disposition, row.Severity, row.Suspicion = TrackingImmediate, sev("critical"), trackingLevelHigh
		reasons = append(reasons, "admin_grant_success", "not_explained", "privilege_"+priv.Change)
		if priv.Approval != nil && priv.Approval.Status == TrackingApprovalDeviation {
			reasons = append(reasons, "approval_deviation")
		}
		if priv.Replaced == "restrictive_replaced" {
			reasons = append(reasons, "restrictive_replaced")
		}
	case f.integrity == "unexpected_loss": // 3, S12
		row.Disposition, row.Severity, row.Suspicion = TrackingUrgent, sev("high"), trackingLevelHigh
		reasons = append(reasons, "unexpected_monitoring_loss")
	case f.integrity == "planned_teardown": // 3, S12
		row.Disposition, row.Suspicion = TrackingTimeline, trackingLevelLow
		reasons = append(reasons, "planned_coverage_change")
	case privClass == TrackingPrivApprovedIntent: // 3: judged against intent, never quiet
		row.Disposition, row.Severity, row.Suspicion = TrackingQueue, sev(priv.Severity), trackingLevelLow
		reasons = append(reasons, "admin_grant_success", "approved_intent", "privilege_"+priv.Change, priv.SeverityBasis)
	case privClass == TrackingPrivPreventedAttempt: // 3: AWS refused it
		row.Disposition, row.Severity, row.Suspicion = TrackingQueue, sev(priv.Severity), trackingLevelMedium
		reasons = append(reasons, "prevented_attempt", "admin_grant_denied", "privilege_"+priv.Change)
	case privClass == TrackingPrivPotentialExposure: // 3: the effect is not established
		row.Disposition, row.Severity = TrackingQueue, sev(priv.Severity)
		reasons = append(reasons, "potential_exposure", "effective_access_"+priv.EffectiveAccess, "privilege_"+priv.Change,
			"effect_"+priv.Effect, priv.SeverityBasis)
		if priv.Approval != nil && priv.Approval.Status == TrackingApprovalDeviation {
			reasons = append(reasons, "approval_deviation")
		}
		if priv.Controls != nil {
			// tracking/4: which restrictions decided the effect.
			for _, n := range priv.Controls.Limiting {
				reasons = append(reasons, "control_limits_"+n)
			}
			for _, n := range priv.Controls.Unavailable {
				reasons = append(reasons, "control_unavailable_"+n)
			}
			for _, n := range priv.Controls.Qualified {
				reasons = append(reasons, "control_qualifies_"+n)
			}
		}
		if priv.ConditionClass != "" {
			reasons = append(reasons, "condition_"+priv.ConditionClass)
			if priv.ConditionClass == agentruntime.ConditionRestrictsUnestablished {
				reasons = append(reasons, "deployment_context_not_established")
			}
		}
		switch {
		case row.Impact != trackingLevelUnknown:
		case priv.Effect == TrackingEffectPotential:
			row.Impact = trackingLevelHigh // in force as far as AuthSec can see
		case priv.EffectiveAccess != "unknown":
			row.Impact = trackingLevelMedium
		}
	case len(ex) > 0 && len(unexplained) == 0: // 4
		row.Disposition, row.Suspicion = TrackingQuietExplained, trackingLevelLow
		reasons = append(reasons, "expected_operation")
	default: // 5-7: tracking/1's read-time rules over the unexplained findings
		it := TrackingItem{Outcome: outcome, Target: f.target, Sensitivity: f.sensitivity}
		for _, l := range unexplained {
			it.Observed = append(it.Observed, TrackingObservedAlert{Detection: l.Detection, Severity: l.Severity})
		}
		c := trackingCandidate(it)
		row.Disposition, row.Severity = c.Disposition, c.Severity
		reasons = append(reasons, c.Reasons...)
		if trackingS04(outcome, f.sensitivity, f.link.Strength, f.link.Scope) && f.target.Ref != nil {
			// 5, S04: only on a strong link (Q6).
			s04 = true
			row.Disposition, row.Severity = TrackingUrgent, sev("high")
			reasons = append(reasons, "linked_run", "out_of_scope")
		} else if f.link.possible() && f.sensitivity.Verified {
			// The link is a suggestion; S03 (or the existing rule) stays.
			reasons = append(reasons, "possible_run_link")
		}
		if len(ex) > 0 {
			reasons = append(reasons, "partly_explained")
		}
		if priv != nil && priv.AdminCapability == TrackingCapBelowAdmin {
			reasons = append(reasons, "privilege_below_admin")
		}
		if priv != nil && privClass == TrackingPrivUnverified {
			reasons = append(reasons, "privilege_change_unverified")
		}
		if in.skipped != "" {
			reasons = append(reasons, "live_skipped_"+in.skipped)
		}
		if in.guardDuty != nil && len(unexplained) > 0 {
			reasons = append(reasons, "guardduty")
		}
		switch {
		case s04:
			row.Suspicion = trackingLevelHigh
		case row.Disposition == TrackingQueue:
			row.Suspicion = trackingLevelMedium
		case topLive == "critical" || topLive == "high":
			row.Suspicion = trackingLevelHigh
		case topLive != "":
			row.Suspicion = topLive
		}
	}

	// Q5: the tracking signals beside the live findings.
	if priv != nil {
		interp := map[string]string{TrackingPrivS07: "S07", TrackingPrivApprovedIntent: "S07_approved_intent",
			TrackingPrivPreventedAttempt: "prevented_attempt", TrackingPrivPotentialExposure: "potential_exposure"}[privClass]
		if privClass != TrackingPrivNone {
			findings = append(findings, TrackingFinding{Finding: "privilege_change", Kind: "policy", Interpretation: interp})
		}
	}
	switch f.integrity {
	case "unexpected_loss":
		findings = append(findings, TrackingFinding{Finding: "monitoring_change", Kind: "policy", Interpretation: "S12"})
	case "planned_teardown":
		findings = append(findings, TrackingFinding{Finding: "monitoring_change", Kind: "policy", Interpretation: "S12_planned"})
	}
	if !in.sample && f.sensitivity.Verified && f.target.Ref != nil {
		switch {
		case s04:
			findings = append(findings, TrackingFinding{Finding: "sensitive_" + outcome, Kind: "policy", Interpretation: "S04"})
		case outcome == "denied":
			findings = append(findings, TrackingFinding{Finding: "sensitive_denial", Kind: "policy", Interpretation: "S03"})
		case outcome == "success":
			findings = append(findings, TrackingFinding{Finding: "sensitive_success", Kind: "policy"})
		}
	}
	ctx.Mapping = trackingMappingOf(findings)

	// Q2: history is context, never a page: what it would have been, and why.
	if in.historical && !in.sample {
		retro := &TrackingRetrospective{Disposition: row.Disposition, Severity: row.Severity, Notifications: trackingNotificationNone,
			Reasons: append([]string{}, reasons...)}
		switch row.Disposition {
		case TrackingQueue, TrackingUrgent, TrackingImmediate:
			retro.WouldHaveAlerted = true
		}
		ctx.Retrospective = retro
		if row.Disposition != TrackingTimeline {
			ctx.WouldBe = row.Disposition
			row.Disposition, row.Severity = TrackingTimeline, nil
			reasons = append(reasons, "historical")
		}
		// An independently verified ongoing risk: the historical grant
		// still holds administrator access by today's inventory (read
		// only; no exposure finding is made here).
		if privClass == TrackingPrivS07 && priv.OngoingExposure == "still_admin" {
			reasons = append(reasons, "ongoing_exposure_candidate")
		}
	}
	row.Reasons = reasons

	obs := trackingObserved{Detections: in.live}
	if obs.Detections == nil {
		obs.Detections = []*trackingLive{}
	}
	switch {
	case in.sample:
		obs.State = "stored_sample"
	case in.skipped == "too_old":
		obs.State = "skipped_too_old"
	case in.skipped != "":
		obs.State = "guardduty_" + in.skipped
	case len(in.live) == 0:
		obs.State = "none"
	default:
		obs.State = "quiet"
		for _, l := range in.live {
			switch {
			case l.AlertID != nil && l.SuppressedBy == nil:
				obs.State = "alerted"
			case l.SuppressedBy != nil && obs.State != "alerted":
				obs.State = "suppressed"
			}
		}
		if in.historical && obs.State == "alerted" {
			obs.State = "historical"
		}
	}
	row.Observed, _ = json.Marshal(obs)
	row.Context, _ = json.Marshal(ctx)
	return row
}

/* ------------------------------------------------------------------------- */
/*                                 The writer                                 */
/* ------------------------------------------------------------------------- */

// trackingErrClass is a log-safe class of err: never its text.
func trackingErrClass(err error) string {
	var se interface{ SQLState() string }
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "context"
	case errors.As(err, &se):
		return "sqlstate " + se.SQLState()
	}
	return "error"
}

// writeTrackingDecisions writes batch's decisions after its alert transaction
// committed. Shadow: it never returns an error and never panics. What it could
// not write waits in agent_tracking_work for RunTrackingDecisionRecovery.
func writeTrackingDecisions(ctx context.Context, db *gorm.DB, ws, connectorID uuid.UUID, env *agentDetectEnv, batch *trackingBatch, now time.Time) {
	if db == nil || batch == nil || len(batch.events) == 0 || ws == uuid.Nil {
		return
	}
	// Memory only, and already done when the inputs were captured.
	prepareTracking(ws, env, batch)
	if err := decideTracking(ctx, db, ws, connectorID, batch, now); err != nil {
		noteTrackingWorkError(ctx, db, ws, batch, trackingErrClass(err), now)
	}
}

// decideTracking decides batch's prepared events and writes the decisions,
// removing their agent_tracking_work rows, in one workspace transaction. The
// alert sink and the recovery worker both decide through it. A failure or a
// panic is logged, counted and returned; nothing is then written.
func decideTracking(ctx context.Context, db *gorm.DB, ws, connectorID uuid.UUID, batch *trackingBatch, now time.Time) (err error) {
	defer func() {
		if p := recover(); p != nil {
			log.Printf("[tracking] decisions not written: workspace=%s events=%d: panic recovered", ws, len(batch.events))
			monitoring.RecordTrackingDecisions("failed", len(batch.events))
			err = errors.New("panic")
		}
	}()
	// TENANT-EXEMPT: the 475 schema check reads the Postgres catalog only.
	if ok, reason := agentTrackingDecisionGate.status(db); !ok {
		agentTrackingDecisionGate.logWait("tracking decisions", reason)
		return nil
	}
	// TENANT-EXEMPT: the R3 broker schema check reads the Postgres catalog only.
	broker, _ := trackingBrokerGate.status(db)
	// TENANT-EXEMPT: the 525 schema check reads the Postgres catalog only.
	withFeatures, _ := agentTrackingFeaturesGate.status(db)
	written, unchanged := 0, 0
	err = tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
		written, unchanged = 0, 0
		ids := make([]string, 0, len(batch.events))
		for _, in := range batch.events {
			ids = append(ids, in.e.EventID)
		}
		type evRow struct {
			ID           uuid.UUID  `gorm:"column:id"`
			EventID      string     `gorm:"column:event_id"`
			ConnectorID  *uuid.UUID `gorm:"column:connector_id"`
			Target       string     `gorm:"column:target"`
			TargetBasis  string     `gorm:"column:target_basis"`
			TargetReason string     `gorm:"column:target_reason"`
			SecretID     string     `gorm:"column:secret_id"`
			RecordClass  string     `gorm:"column:record_class"`
			Issuer       string     `gorm:"column:session_issuer"`
			Session      string     `gorm:"column:session_name"`
			Body         []byte     `gorm:"column:body"`
		}
		var evs []evRow
		if err := tx.Raw(`SELECT id, event_id, connector_id, coalesce(body->>'target', '') AS target,
		                         coalesce(body->>'target_basis', '') AS target_basis, coalesce(body->>'target_reason', '') AS target_reason,
		                         coalesce(body->'facts'->>'secret_id', '') AS secret_id, record_class, coalesce(session_issuer, '') AS session_issuer, coalesce(session_name, '') AS session_name,
		                         jsonb_build_object('session_created_at', body->'session_created_at',
		                                            'source_identity', body->'source_identity')::text AS body
		                    FROM agent_evidence_event WHERE workspace_id = ? AND provider = ? AND event_id = ANY(?)`,
			ws, agentruntime.ProviderAWS, pq.Array(ids)).Scan(&evs).Error; err != nil {
			return err
		}
		evidence := map[string]evRow{}
		for _, r := range evs {
			evidence[r.EventID] = r
		}
		// The target, exactly as the evidence record (and the read path) has
		// it; a secret read by name is resolved against the inventory as the
		// read path resolves it (AS-386).
		targets := make([]TrackingTarget, len(batch.events))
		var refs []string
		nameQ := map[int]trackingSecretName{}
		var nameQs []trackingSecretName
		for i, in := range batch.events {
			if in.guardDuty != nil {
				continue
			}
			basis, reason, secretID := in.e.TargetBasis, in.e.TargetReason, agentruntime.RedactFact(agentruntime.FactSecretID, in.e.RequestFacts[agentruntime.FactSecretID])
			conn := &connectorID
			if r, ok := evidence[in.e.EventID]; ok {
				basis, reason, secretID = r.TargetBasis, r.TargetReason, r.SecretID
				if r.ConnectorID != nil {
					conn = r.ConnectorID
				}
			}
			if q, ok := trackingSecretNameOf(in.e.EventSource, in.e.EventName, conn, in.e.AccountID, in.e.Region, basis, reason,
				map[string]string{agentruntime.FactSecretID: secretID}); ok {
				nameQ[i] = q
				nameQs = append(nameQs, q)
			}
		}
		var nameMatches map[trackingSecretName]trackingSecretMatch
		if len(nameQs) > 0 {
			var err error
			if nameMatches, err = trackingResolveSecretNames(tx, ws, nameQs); err != nil {
				return err
			}
		}
		for i, in := range batch.events {
			basis, reason, target := in.e.TargetBasis, in.e.TargetReason, ""
			if in.e.Target != "" {
				target = agentruntime.RedactResource(in.e.Target)
			}
			if r, ok := evidence[in.e.EventID]; ok {
				basis, reason, target = r.TargetBasis, r.TargetReason, r.Target
			}
			if q, ok := nameQ[i]; ok {
				target, basis, reason = applySecretMatch(nameMatches[q])
			}
			t := TrackingTarget{Basis: basis, UnknownReason: reason}
			switch {
			case in.guardDuty != nil:
				t = TrackingTarget{Basis: "not_tracked"}
			case basis == "" && agentruntime.TracksTarget(in.e):
				t.Basis, t.UnknownReason = "not_recorded", "record written before target recovery"
			case basis == "":
				t.Basis = "not_tracked"
			case target != "":
				ref := target
				t.Ref = &ref
				refs = append(refs, ref)
			}
			targets[i] = t
		}
		// The one class reader (AS-326): it carries classification_observed_at,
		// so a tag classification seen before the event can be verified.
		classes, err := trackingClassesOf(tx, ws, refs)
		if err != nil {
			return err
		}
		// aws_event/1: res.crown_jewel as classified at each event's time.
		if withFeatures {
			if err := trackingFillCrownJewels(tx, ws, batch); err != nil {
				return err
			}
		}
		var latest []trackingDecisionRow
		if err := tx.Raw(`SELECT DISTINCT ON (provider, event_id) * FROM agent_tracking_decision
		                   WHERE workspace_id = ? AND policy_version = ? AND provider = ? AND event_id = ANY(?)
		                   ORDER BY provider, event_id, revision DESC`,
			ws, TrackingPolicyVersion, agentruntime.ProviderAWS, pq.Array(ids)).Scan(&latest).Error; err != nil {
			return err
		}
		prev := map[string]trackingDecisionRow{}
		var pending []trackingDecisionRow
		for _, r := range latest {
			prev[r.EventID] = r
		}
		facts := make([]trackingFacts, len(batch.events))
		// The run link (S04) of events on a verified sensitive target, read
		// exactly as the tracking read reads it (agent_tracking_link.go).
		var linkItems []TrackingItem
		var linkOf []int
		bodies := map[uuid.UUID]trackingLinkRecord{}
		// Policy versions this batch created (events in event order): a
		// version made default later in the same batch reads its class.
		created := map[string]string{}
		for i, in := range batch.events {
			prep := in.prep
			if prep == nil {
				prep = &trackingPrep{}
			}
			f := trackingFacts{target: targets[i], unresolved: batch.subj.Label == AgentAlertLabelUnresolved,
				label: storedSubjectLabel(batch.subj.Label), explained: prep.explained,
				explainedReason: prep.explainedReason, integrity: prep.integrity,
				integrityReason: prep.integrityWhy, scoring: trackingScoringOf(in.awsEvent, in.awsBucket),
				recordClass: evidenceRecordClass(in.e), ownSetup: prep.own}
			f.sensitivity = trackingSensitivityOf(f.target.Ref, in.e.EventTime.UTC(), classes)
			r, hasEv := evidence[in.e.EventID]
			if hasEv && r.RecordClass != "" {
				f.recordClass = r.RecordClass
			}
			if !in.sample && in.guardDuty == nil {
				if prep.privilege != nil {
					// A copy: the transaction may run again.
					own := *prep.privilege
					p := &own
					if err := trackingPrivilegeEnrich(tx, ws, in.e, p, in.historical); err != nil {
						return err
					}
					key := p.PolicyARN + "|" + p.VersionID
					switch {
					case p.Change == "policy_version_created" && p.Outcome == "success" && p.AdminBasis == "request_document" && p.VersionID != "":
						created[key] = p.Admin
					case p.Change == "policy_version_default" && p.Admin == "unknown" && created[key] != "":
						p.Admin, p.AdminBasis = created[key], "earlier_decision"
					}
					// tracking/4: the restrictions on a successful
					// administrator-class grant (documents classified in
					// memory and dropped).
					if trackingPrivilegeNeedsControls(p) {
						ctl, err := trackingPrivilegeControlsOf(tx, ws, in.e, p)
						if err != nil {
							return err
						}
						p.Controls = ctl
					}
					f.privilege = p
				}
			}
			if f.sensitivity.Verified && f.target.Ref != nil && in.guardDuty == nil {
				it := TrackingItem{EventRef: uuid.New(), EventTime: in.e.EventTime.UTC(), Action: actionOf(in.e.EventSource, in.e.EventName),
					Outcome: agentruntime.EventOutcome(in.e), Target: f.target, Sensitivity: f.sensitivity,
					Scope: TrackingScope{Value: "unknown", Basis: "no_scope_declaration"}, Missing: map[string]string{}}
				it.Principal.SessionIssuer, it.Principal.SessionName = in.e.SessionIssuerARN, in.e.SessionName
				rec := trackingLinkRecord{SourceIdentity: strings.TrimSpace(in.e.SourceIdentity)}
				if in.e.SessionCreatedAt != nil {
					rec.SessionCreatedAt = in.e.SessionCreatedAt.UTC().Format(time.RFC3339)
				}
				if hasEv {
					it.EventRef = r.ID
					it.Principal.SessionIssuer, it.Principal.SessionName = r.Issuer, r.Session
					rec = trackingLinkRecordOf(r.Body)
				}
				bodies[it.EventRef] = rec
				linkItems = append(linkItems, it)
				linkOf = append(linkOf, i)
			}
			facts[i] = f
		}
		if len(linkItems) > 0 {
			if err := applyTrackingLinks(tx, ws, linkItems, bodies, broker); err != nil {
				return err
			}
			for k, it := range linkItems {
				facts[linkOf[k]].link = trackingLinkFacts{Strength: it.LinkStrength, Scope: it.Scope.Value, RunRef: it.RunRef}
			}
		}
		for i, in := range batch.events {
			f := facts[i]
			row := trackingDecide(in, f)
			row.ID, row.WorkspaceID, row.Provider, row.EventID = uuid.New(), ws, agentruntime.ProviderAWS, in.e.EventID
			row.EventTime, row.DecidedAt, row.Revision = in.e.EventTime.UTC(), now, 1
			if row.EventTime.IsZero() {
				row.EventTime = now
			}
			if batch.subj.IdentityID != uuid.Nil {
				id := batch.subj.IdentityID
				row.IdentityID = &id
			}
			if connectorID != uuid.Nil {
				c := connectorID
				row.ConnectorID = &c
			}
			if r, ok := evidence[in.e.EventID]; ok {
				id := r.ID
				row.EvidenceID = &id
				row.EvidenceRefs = pq.StringArray{r.ID.String()}
				if r.ConnectorID != nil {
					row.ConnectorID = r.ConnectorID
				}
			} else if in.guardDuty != nil {
				row.EvidenceRefs = pq.StringArray{"guardduty:" + in.guardDuty.String()}
			} else {
				row.EvidenceRefs = pq.StringArray{}
			}
			if withFeatures {
				if row.features = trackingFeaturesLiteral(in.awsEvent); row.features != nil {
					b := in.awsBucket
					row.featuresBucket = &b
				}
			}
			if p, ok := prev[in.e.EventID]; ok {
				if p.sameInterpretation(row) {
					unchanged++
					continue
				}
				row.Revision = p.Revision + 1
				// tracking/4: a re-decision says what changed and keeps
				// every earlier revision (never overwritten).
				row.Context = trackingWithRevisionReason(p, row)
			}
			pending = append(pending, row)
		}
		// A concurrent writer of the same revision wins; this one adds
		// nothing (the event's decision is then the other's).
		for len(pending) > 0 {
			chunk := pending[:min(len(pending), trackingInsertChunk)]
			pending = pending[len(chunk):]
			q := strings.Builder{}
			q.WriteString(`INSERT INTO agent_tracking_decision (id, workspace_id, provider, event_id, evidence_id, connector_id,
			        identity_id, event_time, decided_at, policy_version, revision, mode, disposition, severity, impact, suspicion,
			        evidence_quality, reasons, evidence_refs, observed, context, historical, test`)
			if withFeatures {
				q.WriteString(`, features_aws_event, features_version, features_bucket`)
			}
			q.WriteString(`) VALUES `)
			args := make([]any, 0, len(chunk)*25)
			for k, row := range chunk {
				if k > 0 {
					q.WriteString(", ")
				}
				q.WriteString(`(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?::jsonb, ?::jsonb, ?, ?`)
				args = append(args, row.ID, ws, row.Provider, row.EventID, row.EvidenceID, row.ConnectorID, row.IdentityID, row.EventTime,
					row.DecidedAt, row.PolicyVersion, row.Revision, row.Mode, row.Disposition, row.Severity, row.Impact, row.Suspicion,
					row.EvidenceQuality, row.Reasons, row.EvidenceRefs, string(row.Observed), string(row.Context), row.Historical, row.Test)
				if withFeatures {
					var version *string
					if row.features != nil {
						v := awsevent.Version
						version = &v
					}
					q.WriteString(`, ?::real[], ?, ?`)
					args = append(args, row.features, version, row.featuresBucket)
				}
				q.WriteString(`)`)
			}
			q.WriteString(` ON CONFLICT (workspace_id, provider, event_id, policy_version, revision) DO NOTHING`)
			res := tx.Exec(q.String(), args...)
			if res.Error != nil {
				return res.Error
			}
			written += int(res.RowsAffected)
			unchanged += len(chunk) - int(res.RowsAffected)
		}
		return finishTrackingWork(tx, ws, batch)
	})
	if err != nil {
		log.Printf("[tracking] decisions not written: workspace=%s events=%d: %s", ws, len(batch.events), trackingErrClass(err))
		monitoring.RecordTrackingDecisions("failed", len(batch.events))
		return err
	}
	monitoring.RecordTrackingDecisions("written", written)
	monitoring.RecordTrackingDecisions("unchanged", unchanged)
	return nil
}

// trackingOrphans decides the batch's events with no principal (an AWS
// service's own events, unauthenticated Cognito calls): the alert pipeline
// raises nothing for them, and they are still tracked. Their aws_event/1
// features read an empty baseline (AuthSec keeps none for them) and no
// findings (none were raised).
func (s *AgentAlertSink) trackingOrphans(ctx context.Context, ws, connectorID uuid.UUID, orphans []agentruntime.Event,
	env *agentDetectEnv, cfg detect.Config) {
	// TENANT-EXEMPT: no statement: without a database (unit tests) there is nothing to write.
	if len(orphans) == 0 || s.db == nil {
		return
	}
	b := newTrackingBatch(agentruntime.Subject{})
	now := s.now().UTC()
	for _, e := range orphans {
		if e.ProviderOf() != agentruntime.ProviderAWS {
			continue // not assessed (trackingBatch.add)
		}
		b.add(e, nil, nil, false, false)
		b.trackingOrphanAWSEvent(e, env, cfg, now)
	}
	if len(b.events) == 0 {
		return
	}
	// Nothing was raised for them, so their inputs are captured on their own,
	// even when the delivery's deadline has just passed.
	prepareTracking(ws, env, b)
	b.recoverable = trackingRecoverable(s.db) // TENANT-EXEMPT: catalog-only schema checks
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if err := tenancy.InWorkspace(cctx, s.db, ws, func(tx *gorm.DB) error {
		enqueueTrackingWork(tx, ws, connectorID, b, now)
		return nil
	}); err != nil {
		log.Printf("[tracking] decision inputs not captured: workspace=%s events=%d: %s", ws, len(b.events), trackingErrClass(err))
		monitoring.RecordTrackingDecisions("capture_failed", len(b.events))
		for _, in := range b.events {
			in.capturedAt = nil
		}
	}
	// TENANT-EXEMPT: not a statement here: the decisions are written in their own workspace transaction.
	writeTrackingDecisions(ctx, s.db, ws, connectorID, nil, b, s.now().UTC())
}

/* ------------------------------------------------------------------------- */
/*                                 Retention                                  */
/* ------------------------------------------------------------------------- */

// RunTrackingDecisionRetention purges, hourly until ctx ends, the decisions
// whose evidence is gone (PurgeTrackingDecisions: they follow the
// workspace's evidence retention, Q4).
// AUTHSEC_DISABLE_TRACKING_DECISION_RETENTION=true turns it off.
func RunTrackingDecisionRetention(ctx context.Context, db *gorm.DB) {
	if os.Getenv("AUTHSEC_DISABLE_TRACKING_DECISION_RETENTION") == "true" {
		log.Printf("[tracking] decision retention not started: AUTHSEC_DISABLE_TRACKING_DECISION_RETENTION=true")
		return
	}
	for {
		// TENANT-EXEMPT: the 475 schema check reads the Postgres catalog only.
		if ok, reason := agentTrackingDecisionGate.status(db); !ok {
			agentTrackingDecisionGate.logWait("tracking decision retention", reason)
		} else if wss, err := listWorkspaceIDs(ctx, db); err != nil {
			log.Printf("[tracking] retention: workspaces: %s", trackingErrClass(err))
		} else {
			for _, ws := range wss {
				if ctx.Err() != nil {
					return
				}
				n, err := PurgeTrackingDecisions(ctx, db, ws, time.Now().UTC())
				if err != nil {
					log.Printf("[tracking] retention: workspace=%s: %s", ws, trackingErrClass(err))
				} else if n > 0 {
					log.Printf("[tracking] retention: workspace=%s deleted=%d", ws, n)
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Hour):
		}
	}
}

/* ------------------------------------------------------------------------- */
/*                                 The read side                              */
/* ------------------------------------------------------------------------- */

// trackingPersisted reads the newest decision of each event id: of the
// current policy version when there is one, else of an earlier version (a
// decision is kept as it was written).
func trackingPersisted(tx *gorm.DB, ws uuid.UUID, provider string, ids []string) (map[string]trackingDecisionRow, error) {
	out := map[string]trackingDecisionRow{}
	if len(ids) == 0 {
		return out, nil
	}
	var rows []trackingDecisionRow
	if err := tx.Raw(`SELECT DISTINCT ON (provider, event_id) * FROM agent_tracking_decision
	                   WHERE workspace_id = ? AND provider = ? AND event_id = ANY(?)
	                   ORDER BY provider, event_id, (policy_version = ?) DESC, decided_at DESC, revision DESC`,
		ws, provider, pq.Array(ids), TrackingPolicyVersion).Scan(&rows).Error; err != nil {
		return nil, err
	}
	for _, r := range rows {
		out[r.EventID] = r
	}
	return out, nil
}

// sensitivityThen puts back the target's sensitivity as the stored decision
// read it: what the inventory says today never rewrites what was known when
// the call was judged (AS-474). A decision that stored none changes nothing.
func (it *TrackingItem) sensitivityThen(stored []byte) {
	var c trackingContext
	if len(stored) == 0 || json.Unmarshal(stored, &c) != nil || c.Sensitivity.Basis == "" {
		return
	}
	// Current stays what the inventory says today.
	c.Sensitivity.Current = it.Sensitivity.Current
	it.Sensitivity = c.Sensitivity
	it.missingSensitivity()
}

// applyPersisted replaces it's read-time candidate with the persisted one.
func (it *TrackingItem) applyPersisted(r trackingDecisionRow) {
	c := TrackingCandidate{Mode: r.Mode, Evaluation: "persisted", PolicyVersion: r.PolicyVersion,
		Disposition: r.Disposition, Severity: r.Severity, Reasons: []string(r.Reasons), EvidenceRefs: []string(r.EvidenceRefs)}
	if c.Reasons == nil {
		c.Reasons = []string{}
	}
	if c.EvidenceRefs == nil {
		c.EvidenceRefs = []string{}
	}
	rev, at := r.Revision, r.DecidedAt.UTC()
	c.Revision, c.DecidedAt = &rev, &at
	c.Impact, c.Suspicion, c.EvidenceQuality = r.Impact, r.Suspicion, r.EvidenceQuality
	hist, test := r.Historical, r.Test
	c.Historical, c.Test = &hist, &test
	c.trackingPersistedMeta(r.Context)
	it.Candidate = c
	it.sensitivityThen(r.Context)
	if len(r.Observed) > 0 {
		it.LiveDecision = json.RawMessage(r.Observed)
	}
}

// trackingGuardDuty is the batch of one stored GuardDuty finding update: a
// sample is TEST (precedence 2, S08); an ordinary finding keeps the live
// R-GUARDDUTY decision in observed and gets one shadow row (S09). The
// finding (fd) mirrors the one ProcessGuardDutyFindings raises.
func trackingGuardDuty(subj agentruntime.Subject, e agentruntime.Event, f agentruntime.GuardDutyFinding, rowID uuid.UUID, st AgentAlertSettings) *trackingBatch {
	b := newTrackingBatch(subj)
	in := &trackingEventIn{e: e, sample: f.Sample}
	id := rowID
	in.guardDuty = &id
	if !f.Sample {
		fd := st.applySeverity([]detect.Finding{{Detection: detect.RGuardDuty, Severity: f.SeverityLabel()}})
		in.findings = fd
		in.live = []*trackingLive{{Detection: string(detect.RGuardDuty), Severity: fd[0].Severity}}
		switch {
		case f.Archived:
			in.skipped = "archived"
		case !st.DetectConfig().Enabled(detect.RGuardDuty):
			in.skipped = "rule_disabled"
		}
	}
	b.events = append(b.events, in)
	b.byID[e.EventID] = in
	return b
}
