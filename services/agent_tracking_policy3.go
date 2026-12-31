package services

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	"github.com/authsec-ai/authsec/internal/tenancy"
)

/* agent_tracking_policy3.go: tracking policy tracking/3 (Aditya's round-2
   decisions, wt/DECISIONS-tracking-aditya-round2.md; Agent I, AS-337..341).
   SHADOW only, like tracking/1 and /2: nothing here opens, changes or sends
   an alert, a case, a severity, a suppression or a notification, and no live
   decision reads what it records.

   Q4/Q5 the privilege change's severity table (TrackingPrivilege.judge):

     confirmed unexpected effective administrator grant          critical
     administrator policy potentially in force, supporting evidence  high
     administrator policy inactive or unattached                 medium
     unknown document, no additional suspicious evidence         low
     approved and verified administrator deployment              low (queue)

   and, outside the table (DECISION I-1): an administrator policy potentially
   in force with NO supporting evidence is medium; an unknown document WITH
   additional suspicious evidence is medium; an administrator grant AWS
   refused stays medium (prevented_attempt). "Supporting evidence" that a
   document is in force: it is on a known holder (attached to a user, role or
   group, an inline policy, or a version made default on a policy the
   inventory shows attached), or AWS made a FULL administrator version the
   default version. "Additional suspicious evidence": an unexplained live
   finding of the event other than D3 (D3 is the IAM change itself). Every
   severity is queued; the effect is kept as a field (effect: configured,
   potentially_effective, confirmed_effective, not_effective), never folded
   into the severity. Missing evidence never lowers below the table.

   An approval (S06's proven expected operation, TrackingExplains) counts only
   when it matched the operation, the actor, the resource, the deployment
   window and the intent (the exact template document) AND every live finding
   of the event is explained; otherwise it is a deviation, recorded with the
   check that failed, and the change is judged on its own (S07 stays).

   Q6 filters: would_have_alerted (retrospective decisions only),
   has_existing_finding (an alert cites the event, historical or not) and
   view=combined (either), each item marked actual_alert and/or
   retrospective_recommendation (marks).

   Q7 (shadow comparison only): per event, the LIVE own-provisioning quiet
   path (ownProvisioning, ownSetupWrite) against the exact-template check
   (approvedProvisioning): suppression_mismatch when live kept a detection
   from raising that the exact check does not prove. Live suppression is not
   changed.

   Q9: a monitoring loss while the integration is connected is
   unexpected_loss, a CloudFormation deletion that is part of a stack
   deletion included; only AuthSec's own disconnection (the integration
   removed, or the event stream revoked, in AuthSec before the event) makes
   it planned_teardown (agent_tracking_noise.go). */

// Effect states of a privilege change (Q4: configured vs potentially
// effective vs confirmed effective).
const (
	TrackingEffectConfirmed  = "confirmed_effective"
	TrackingEffectPotential  = "potentially_effective"
	TrackingEffectConfigured = "configured"
	TrackingEffectNone       = "not_effective"
)

// Severity bases: the row of the table a privilege change took.
const (
	TrackingSevConfirmedGrant        = "confirmed_unexpected_admin_grant"
	TrackingSevPotentialSupported    = "admin_potentially_in_force_supporting_evidence"
	TrackingSevPotentialUnsupported  = "admin_potentially_in_force_no_supporting_evidence"
	TrackingSevInactiveOrUnattached  = "admin_inactive_or_unattached"
	TrackingSevUnknownDocument       = "unknown_document"
	TrackingSevUnknownDocSuspicious  = "unknown_document_suspicious_evidence"
	TrackingSevApprovedDeployment    = "approved_verified_admin_deployment"
	TrackingSevPreventedAttempt      = "prevented_attempt"
	trackingApprovalCheckOperation   = "operation"
	trackingApprovalCheckActor       = "actor"
	trackingApprovalCheckResource    = "resource"
	trackingApprovalCheckWindow      = "window"
	trackingApprovalCheckIntent      = "intent"
	trackingApprovalVerified         = "verified"
	trackingApprovalFailed           = "failed"
	trackingApprovalNotEstablished   = "not_established"
	trackingApprovalOtherUnexplained = "other_findings_unexplained"
)

// Approval states.
const (
	TrackingApprovalMatched   = "matched"
	TrackingApprovalDeviation = "deviation"
	TrackingApprovalNone      = "none"
)

// TrackingApproval is what an approved deployment established for one
// event (Q5): matched only when all five checks hold and every live finding
// is explained.
type TrackingApproval struct {
	Status string `json:"status"` // matched, deviation, none
	// Checks: operation, actor, resource, window, intent -> verified,
	// failed, not_established.
	Checks    map[string]string `json:"checks,omitempty"`
	Basis     string            `json:"basis,omitempty"`
	Deviation string            `json:"deviation,omitempty"`
}

// trackingApprovalFailedCheck maps approvedProvisioning's reason to the
// check it failed.
var trackingApprovalFailedCheck = map[string]string{
	"outside_deployment_window":                trackingApprovalCheckWindow,
	"registration_not_active_at_event_time":    trackingApprovalCheckResource,
	"actor_not_verified":                       trackingApprovalCheckActor,
	"operation_not_expected":                   trackingApprovalCheckOperation,
	"passed_role_not_the_recorded_admin_role":  trackingApprovalCheckResource,
	"passed_role_not_the_recorded_plan_role":   trackingApprovalCheckResource,
	"not_the_recorded_connection_secret":       trackingApprovalCheckResource,
	"selectors_weaken_logging":                 trackingApprovalCheckIntent,
	"template_version_unknown":                 trackingApprovalCheckIntent,
	"template_version_unverifiable":            trackingApprovalCheckIntent,
	"template_shape_unresolved":                trackingApprovalCheckIntent,
	"policy_name_not_the_template_s":           trackingApprovalCheckIntent,
	"policy_document_differs_from_template":    trackingApprovalCheckIntent,
	"trust_document_differs_from_template":     trackingApprovalCheckIntent,
	"template_version_not_this_build":          trackingApprovalCheckIntent,
	"approved_provisioning_not_for_this_event": trackingApprovalCheckOperation,
}

// trackingApprovalOf reads the explanation hook's reason for one event
// (pure). allExplained: every live finding of the event is explained.
func trackingApprovalOf(reason string, allExplained bool) *TrackingApproval {
	checks := func(v string) map[string]string {
		return map[string]string{trackingApprovalCheckOperation: v, trackingApprovalCheckActor: v,
			trackingApprovalCheckResource: v, trackingApprovalCheckWindow: v, trackingApprovalCheckIntent: v}
	}
	switch {
	case strings.HasPrefix(reason, "approved_provisioning:"):
		a := &TrackingApproval{Status: TrackingApprovalMatched, Checks: checks(trackingApprovalVerified), Basis: reason}
		if !allExplained {
			a.Status, a.Deviation = TrackingApprovalDeviation, trackingApprovalOtherUnexplained
		}
		return a
	case strings.HasPrefix(reason, "not_proven:"):
		why := strings.TrimPrefix(reason, "not_proven:")
		a := &TrackingApproval{Status: TrackingApprovalDeviation, Checks: checks(trackingApprovalNotEstablished),
			Basis: reason, Deviation: why}
		c, ok := trackingApprovalFailedCheck[why]
		if !ok {
			c = trackingApprovalCheckIntent
		}
		a.Checks[c] = trackingApprovalFailed
		return a
	}
	return &TrackingApproval{Status: TrackingApprovalNone}
}

// judge decides p's effect, class and severity (pure; Q4/Q5, see the file
// comment). suspicious: the event has additional suspicious evidence.
func (p *TrackingPrivilege) judge(a *TrackingApproval, suspicious bool) {
	p.EffectiveAccess, p.Class, p.Effect, p.Severity, p.SeverityBasis = "unknown", TrackingPrivNone, TrackingEffectNone, "", ""
	p.Approval = a
	switch p.Outcome {
	case "denied":
		p.EffectiveAccess = "not_granted"
		if trackingAdminish(p.Admin) {
			p.Class, p.Severity, p.SeverityBasis = TrackingPrivPreventedAttempt, "medium", TrackingSevPreventedAttempt
		}
		return
	case "error":
		p.EffectiveAccess = "not_granted"
		return
	}
	if p.Admin == agentruntime.PolicyAdminNone || p.Admin == agentruntime.PolicyAdminBroadLimited {
		// tracking/4: a NotAction that excludes every IAM escalation action
		// (PowerUserAccess) is below administrator: no administrative grant.
		p.EffectiveAccess = "not_granted"
		if p.Admin == agentruntime.PolicyAdminBroadLimited {
			// Not an administrative grant: none of the five effects applies.
			p.EffectiveAccess, p.Effect = "below_admin", ""
		}
		p.annotate(false)
		return
	}
	// Where the document stands: in force on a known holder, the operative
	// version of a policy whose holders are unknown, or not in force.
	inForce, operative := false, false
	switch p.Change {
	case "attach_policy", "inline_policy":
		inForce = true
	case "policy_version_created", "policy_version_default":
		switch {
		case p.Change == "policy_version_created" && (p.SetDefault == nil || !*p.SetDefault):
			p.EffectiveAccess = "inactive"
		case p.Attached == "yes":
			inForce = true
		case p.Attached == "no":
			p.EffectiveAccess = "not_attached"
		default:
			operative = true
		}
	}
	unknownDoc := func() {
		p.Severity, p.SeverityBasis = "low", TrackingSevUnknownDocument
		if suspicious {
			p.Severity, p.SeverityBasis = "medium", TrackingSevUnknownDocSuspicious
		}
	}
	approved := a != nil && a.Status == TrackingApprovalMatched
	p.Class = TrackingPrivPotentialExposure
	switch {
	case !inForce && !operative: // inactive or not attached
		p.Effect = TrackingEffectConfigured
		p.setCapability()
		if p.Admin == "unknown" {
			unknownDoc()
		} else {
			p.Severity, p.SeverityBasis = "medium", TrackingSevInactiveOrUnattached
		}
	case p.Admin == "unknown":
		// AWS made a document operative that no evidence shows (tracking/4:
		// effect unknown, low as before).
		p.Effect, p.EffectiveAccess = TrackingEffectUnknown, "unknown"
		p.setCapability()
		p.EvidenceConfidence = trackingLevelLow
		unknownDoc()
	case approved:
		// tracking/4: the effect is the controls' (confirmed only when every
		// restriction is established and none limits it).
		p.Class, p.Severity, p.SeverityBasis = TrackingPrivApprovedIntent, "low", TrackingSevApprovedDeployment
		p.Effect, p.EffectiveAccess = p.controlledEffect(inForce)
		p.annotate(inForce)
	default:
		// tracking/4 (agent_tracking_privilege.go): confirmed critical only
		// with every restriction established and none limiting; potentially
		// effective high; restricted by a known control medium; operative
		// with unknown holders high.
		p.judgeEffective(inForce)
		p.annotate(inForce)
	}
}

// trackingSuspicious: an unexplained live finding of the event other than
// D3 (the IAM change itself).
func trackingSuspicious(unexplained []*trackingLive) bool {
	for _, l := range unexplained {
		if !l.Quiet && l.Detection != string(detect.D3) {
			return true
		}
	}
	return false
}

/* ------------------------------------------------------------------------- */
/*                     Q7: live own-setup quiet vs exact check                */
/* ------------------------------------------------------------------------- */

// Own-setup comparison states.
const (
	TrackingOwnSetupAgreeQuiet = "agree_quiet"
	TrackingOwnSetupMismatch   = "suppression_mismatch"
	TrackingOwnSetupExactOnly  = "exact_only"
	TrackingOwnSetupNoQuiet    = "no_live_suppression"
)

// TrackingOwnSetupCheck compares, for one event, the live own-provisioning
// quiet decision with the exact-template check (shadow; Q7).
type TrackingOwnSetupCheck struct {
	// LiveQuiet: own_provisioning, own_setup_write (the live paths that
	// applied); Suppressed: the detections they kept from raising (D1, D3,
	// D4; D3_widened depends on the actor's baseline).
	LiveQuiet  []string `json:"live_quiet"`
	Suppressed []string `json:"suppressed_detections"`
	// Exact: proven, not_proven, no_record; ExactReason why not.
	Exact       string `json:"exact"`
	ExactReason string `json:"exact_reason,omitempty"`
	// ExactBasis: the exact check's own reason (approved_provisioning:... or
	// not_proven:...), as TrackingExplains reports it.
	ExactBasis          string `json:"exact_basis,omitempty"`
	Comparison          string `json:"comparison"`
	SuppressionMismatch bool   `json:"suppression_mismatch"`
	MismatchReason      string `json:"mismatch_reason,omitempty"`
}

// trackingOwnSetupCheckOf runs both checks on e (env state only, no
// database); nil when neither applies to e.
func trackingOwnSetupCheckOf(env *agentDetectEnv, e agentruntime.Event) *TrackingOwnSetupCheck {
	if env == nil {
		return nil
	}
	ownProv, ownSetup := env.ownProvisioning(e), env.ownSetupWrite(e)
	primary, reason := env.approvedProvisioning(e)
	if !ownProv && !ownSetup && primary == "" && reason == "" {
		return nil
	}
	c := &TrackingOwnSetupCheck{LiveQuiet: []string{}, Suppressed: []string{}, ExactBasis: reason}
	add := func(d string) {
		for _, x := range c.Suppressed {
			if x == d {
				return
			}
		}
		c.Suppressed = append(c.Suppressed, d)
	}
	success := e.ErrorCode == "" && !e.AuthorizationDenied && e.IsAPICall()
	if ownProv {
		c.LiveQuiet = append(c.LiveQuiet, "own_provisioning")
		if success {
			if _, ok := detect.SecretRead(e); ok {
				add(string(detect.D1))
			}
			if detect.ChangesIAM(e) {
				add(string(detect.D3))
			}
			if _, ok := detect.WeakensLogging(e); ok {
				add(string(detect.D4))
			}
			if (e.EventSource == "cloudformation.amazonaws.com" && (e.EventName == "CreateStackSet" || e.EventName == "UpdateStackSet")) ||
				(e.EventSource == "lambda.amazonaws.com" && strings.HasPrefix(e.EventName, "CreateFunction")) {
				add("D3_widened")
			}
		}
	}
	if ownSetup {
		c.LiveQuiet = append(c.LiveQuiet, "own_setup_write")
		if success && detect.ChangesIAM(e) {
			add(string(detect.D3))
		}
	}
	switch {
	case primary != "":
		c.Exact = "proven"
	case strings.HasPrefix(reason, "not_proven:"):
		c.Exact, c.ExactReason = "not_proven", strings.TrimPrefix(reason, "not_proven:")
	default:
		c.Exact, c.ExactReason = "no_record", "no_recorded_resource"
	}
	switch {
	case len(c.Suppressed) > 0 && c.Exact != "proven":
		c.Comparison, c.SuppressionMismatch = TrackingOwnSetupMismatch, true
		c.MismatchReason = strings.Join(c.LiveQuiet, "+") + ":" + c.ExactReason
	case len(c.Suppressed) > 0:
		c.Comparison = TrackingOwnSetupAgreeQuiet
	case c.Exact == "proven":
		c.Comparison = TrackingOwnSetupExactOnly
	default:
		c.Comparison = TrackingOwnSetupNoQuiet
	}
	return c
}

// SelfTrafficOwnSetup summarises the Q7 comparison over a window (read from
// the persisted decisions; shadow).
type SelfTrafficOwnSetup struct {
	// State: available, decisions_unavailable.
	State               string               `json:"state"`
	Events              int                  `json:"events"`
	ByComparison        map[string]int       `json:"by_comparison"`
	Mismatches          int                  `json:"suppression_mismatches"`
	MismatchByReason    map[string]int       `json:"mismatch_by_reason"`
	MismatchByDetection map[string]int       `json:"mismatch_by_detection"`
	MismatchExamples    []SelfTrafficExample `json:"mismatch_examples"`
	Note                string               `json:"note"`
}

// selfTrafficOwnSetup reads the newest decision's own-setup check of each
// event of ws with an event time in [from, to) (tx: the report's RLS read).
func selfTrafficOwnSetup(tx *gorm.DB, ws uuid.UUID, from, to time.Time) (*SelfTrafficOwnSetup, error) {
	out := &SelfTrafficOwnSetup{State: "available", ByComparison: map[string]int{}, MismatchByReason: map[string]int{},
		MismatchByDetection: map[string]int{}, MismatchExamples: []SelfTrafficExample{},
		Note: "Shadow comparison only: live suppression is unchanged. Decisions written before tracking/3 carry no comparison."}
	var has bool
	if err := tx.Raw(`SELECT to_regclass('public.agent_tracking_decision') IS NOT NULL`).Scan(&has).Error; err != nil {
		return nil, err
	}
	if !has {
		out.State = TrackingDecisionsUnavailable
		return out, nil
	}
	var rows []struct {
		EventID   string    `gorm:"column:event_id"`
		EventTime time.Time `gorm:"column:event_time"`
		Action    string    `gorm:"column:action"`
		Check     []byte    `gorm:"column:chk"`
	}
	if err := tx.Raw(`SELECT DISTINCT ON (provider, event_id) event_id, event_time, coalesce(context->>'action', '') AS action,
	                         (context->'own_setup_check')::text AS chk
	                    FROM agent_tracking_decision
	                   WHERE workspace_id = ? AND event_time >= ? AND event_time < ? AND context->'own_setup_check' IS NOT NULL
	                     AND jsonb_typeof(context->'own_setup_check') = 'object'
	                   ORDER BY provider, event_id, decided_at DESC, revision DESC
	                   LIMIT ?`, ws, from.UTC(), to.UTC(), selfTrafficMaxRows).Scan(&rows).Error; err != nil {
		return nil, err
	}
	for _, r := range rows {
		var c TrackingOwnSetupCheck
		if json.Unmarshal(r.Check, &c) != nil || c.Comparison == "" {
			continue
		}
		out.Events++
		out.ByComparison[c.Comparison]++
		if !c.SuppressionMismatch {
			continue
		}
		out.Mismatches++
		out.MismatchByReason[c.MismatchReason]++
		for _, d := range c.Suppressed {
			out.MismatchByDetection[d]++
		}
		if len(out.MismatchExamples) < 5 {
			out.MismatchExamples = append(out.MismatchExamples, SelfTrafficExample{EventID: r.EventID, EventTime: r.EventTime.UTC(),
				Operation: r.Action, Reason: c.MismatchReason})
		}
	}
	return out, nil
}

/* ------------------------------------------------------------------------- */
/*                         Q6: existing findings, combined view               */
/* ------------------------------------------------------------------------- */

// Marks of a combined view's items.
const (
	TrackingMarkActualAlert   = "actual_alert"
	TrackingMarkRetrospective = "retrospective_recommendation"
	TrackingViewCombined      = "combined"
)

// trackingHasExistingFindingSQL selects evidence rows (alias ev) that an
// alert cites (an actual finding, historical or not).
func trackingHasExistingFindingSQL(ev string) string {
	return `EXISTS (SELECT 1 FROM agent_alert a
	                 WHERE a.workspace_id = ` + ev + `.workspace_id AND jsonb_typeof(a.evidence) = 'array'
	                   AND a.evidence @> jsonb_build_array(jsonb_build_object('event_id', ` + ev + `.event_id)))`
}

// trackingMarks: actual_alert when an alert cites the event,
// retrospective_recommendation when its persisted decision is historical
// and would have alerted. Never empty-nil.
func trackingMarks(observed []TrackingObservedAlert, retrospective bool) []string {
	out := []string{}
	if len(observed) > 0 {
		out = append(out, TrackingMarkActualAlert)
	}
	if retrospective {
		out = append(out, TrackingMarkRetrospective)
	}
	return out
}

// trackingContextWouldHaveAlerted reads a historical decision's would_be.
func trackingContextWouldHaveAlerted(historical bool, context []byte) bool {
	if !historical || len(context) == 0 {
		return false
	}
	var m struct {
		WouldBe string `json:"would_be"`
	}
	_ = json.Unmarshal(context, &m)
	switch m.WouldBe {
	case TrackingQueue, TrackingUrgent, TrackingImmediate:
		return true
	}
	return false
}

// TrackingView validates the view parameter with the two filters: combined
// is the union of would_have_alerted and has_existing_finding and is not
// given with either.
func TrackingView(view string, wouldHaveAlerted, hasExisting bool) error {
	switch view {
	case "":
		return nil
	case TrackingViewCombined:
		if wouldHaveAlerted || hasExisting {
			return GovBadParam("view", "view=combined already includes would_have_alerted and has_existing_finding; give one or the other.")
		}
		return nil
	}
	return GovBadParam("view", "view must be combined.")
}

// trackingFilterUnavailable answers a history filter this server can't apply:
// an empty page would read as "no such call" (AS-475).
func trackingFilterUnavailable() error {
	return govErr(http.StatusServiceUnavailable, TrackingDecisionsUnavailable, "This filter is not available on this server.", nil)
}

// trackingHistoryFilterSQL is the WHERE part of the history filters for
// evidence alias ev; ok false: a schema it reads is missing, so the caller
// answers trackingFilterUnavailable.
func trackingHistoryFilterSQL(ev string, wouldHaveAlerted, hasExisting bool, view string, decisions, alerts bool) (string, bool) {
	retro := func() (string, bool) {
		if !decisions {
			return "", false
		}
		return trackingWouldHaveAlertedSQL(ev), true
	}
	actual := func() (string, bool) {
		if !alerts {
			return "", false
		}
		return trackingHasExistingFindingSQL(ev), true
	}
	if view == TrackingViewCombined {
		r, rok := retro()
		a, aok := actual()
		switch {
		case rok && aok:
			return ` AND (` + r + ` OR ` + a + `)`, true
		case rok:
			return ` AND ` + r, true
		case aok:
			return ` AND ` + a, true
		}
		return "", false
	}
	q := ""
	if wouldHaveAlerted {
		r, ok := retro()
		if !ok {
			return "", false
		}
		q += ` AND ` + r
	}
	if hasExisting {
		a, ok := actual()
		if !ok {
			return "", false
		}
		q += ` AND ` + a
	}
	return q, true
}

/* ------------------------------------------------------------------------- */
/*                         Q9: AuthSec's own disconnection                    */
/* ------------------------------------------------------------------------- */

// streamRevokedBy reports whether the connector's event stream had been
// revoked in AuthSec by t (tracking shadow only).
func (env *agentDetectEnv) streamRevokedBy(t time.Time) bool {
	return env != nil && env.trackingStreamRevokedAt != nil && !t.Before(*env.trackingStreamRevokedAt)
}

// disconnectedBy: AuthSec's own disconnection workflow had run by t (the
// integration removed, or its event stream revoked, in AuthSec).
func (env *agentDetectEnv) disconnectedBy(t time.Time) (bool, string) {
	switch {
	case env.removedBy(t):
		return true, "integration_removed_in_authsec"
	case env.streamRevokedBy(t):
		return true, "event_stream_revoked_in_authsec"
	}
	return false, ""
}

// loadTrackingStreamState reads, once per env, when the connector's event
// stream was revoked in AuthSec (shadow: a failure is logged and leaves it
// unknown, which never reads as a planned teardown).
func loadTrackingStreamState(ctx context.Context, db *gorm.DB, ws uuid.UUID, env *agentDetectEnv) {
	if env == nil || env.trackingStreamLoaded || env.connectorID == uuid.Nil || db == nil {
		return
	}
	env.trackingStreamLoaded = true
	var at []time.Time
	err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		var has bool
		if err := tx.Raw(`SELECT to_regclass('public.agent_event_stream') IS NOT NULL`).Scan(&has).Error; err != nil || !has {
			return err
		}
		return tx.Raw(`SELECT revoked_at FROM agent_event_stream WHERE workspace_id = ? AND connector_id = ? AND revoked_at IS NOT NULL`,
			ws, env.connectorID).Scan(&at).Error
	})
	if err != nil {
		log.Printf("[tracking] event stream state not read: workspace=%s: %s", ws, trackingErrClass(err))
		return
	}
	if len(at) == 1 {
		t := at[0].UTC()
		env.trackingStreamRevokedAt = &t
	}
}
