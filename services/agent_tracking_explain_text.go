package services

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/models"
)

/* agent_tracking_explain_text.go: the explanation's statements, built in
   memory from what Explain read (agent_tracking_explain.go). No SQL. Every
   sentence is assembled from stored, allowlisted fields: never AWS's error
   message, a policy document, a request body or a secret. */

func trackingRef(kind string, id uuid.UUID) string { return kind + ":" + id.String() }

// trackingOffset says how far d (positive) is, in words.
func trackingOffset(d time.Duration) string {
	if d < 0 {
		d = -d
	}
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d s", int(d.Round(time.Second)/time.Second))
	case d < time.Hour:
		return fmt.Sprintf("%d min %d s", int(d/time.Minute), int((d%time.Minute).Round(time.Second)/time.Second))
	}
	return d.Round(time.Minute).String()
}

// trackingExplainNeighboursOf splits the window's events around the event:
// before (nearest last, at most trackingExplainNeighbours) and after.
func trackingExplainNeighboursOf(in trackingExplainInput) (before, after []TrackingExplainEvent) {
	before, after = []TrackingExplainEvent{}, []TrackingExplainEvent{}
	at := in.row.EventTime
	for _, n := range in.neighbours {
		rec := recordTarget(n.Body)
		e := TrackingExplainEvent{EventRef: n.ID, EventTime: n.EventTime.UTC(), OffsetSeconds: int64(n.EventTime.Sub(at) / time.Second),
			Action: actionOf(n.EventSource, n.EventName), Outcome: n.Outcome, ErrorCode: n.ErrorCode, SameSession: in.sessionKnown}
		if rec.Target != "" {
			t := rec.Target
			e.Target = &t
		}
		switch {
		case n.EventTime.Before(at), n.EventTime.Equal(at) && n.ID.String() < in.row.ID.String():
			before = append(before, e)
		default:
			after = append(after, e)
		}
	}
	if len(before) > trackingExplainNeighbours {
		before = before[len(before)-trackingExplainNeighbours:]
	}
	if len(after) > trackingExplainNeighbours {
		after = after[:trackingExplainNeighbours]
	}
	return before, after
}

// trackingDescribeEvent is "ssm:GetParameter on X succeeded".
func trackingDescribeEvent(e TrackingExplainEvent) string {
	s := e.Action
	if e.Target != nil {
		s += " on " + *e.Target
	}
	switch e.Outcome {
	case "success":
		s += " succeeded"
	case "denied":
		s += " was denied by AWS"
		if e.ErrorCode != "" {
			s += " (" + e.ErrorCode + ")"
		}
	case "error":
		s += " failed"
		if e.ErrorCode != "" {
			s += " (" + e.ErrorCode + ")"
		}
	default:
		if e.Outcome != "" {
			s += " (" + e.Outcome + ")"
		}
	}
	return s
}

// trackingWindowStatement says what happened in one direction.
func trackingWindowStatement(in trackingExplainInput, question string, evs []TrackingExplainEvent, window time.Duration) TrackingExplainStatement {
	scope := "this role session"
	if !in.sessionKnown {
		scope = "this principal"
	}
	dir := "before"
	if question == "after" {
		dir = "after"
	}
	mins := int(window / time.Minute)
	st := TrackingExplainStatement{Question: question, EvidenceRefs: []string{}, Facts: map[string]any{
		"events": len(evs), "window_minutes": mins, "scope": strings.ReplaceAll(scope, " ", "_"),
		"truncated": in.truncated[dir]}}
	if len(evs) == 0 {
		if in.coverage.State == "complete" {
			st.Status, st.Basis = TrackingObservedFact, "none_received_coverage_complete"
			st.Statement = fmt.Sprintf("No call by %s in the %d minutes %s. Every monitored region was read for that time.", scope, mins, dir)
			return st
		}
		st.Status, st.Basis = TrackingUnavailable, "none_received_coverage_"+in.coverage.State
		st.Statement = fmt.Sprintf("No call by %s was recorded in the %d minutes %s, but not every region was read for that time, so calls may be missing.",
			scope, mins, dir)
		return st
	}
	st.Status, st.Basis = TrackingObservedFact, "evidence_window"
	pick := evs
	if question == "before" && len(pick) > 3 {
		pick = pick[len(pick)-3:]
	}
	if question == "after" && len(pick) > 3 {
		pick = pick[:3]
	}
	var parts []string
	for _, e := range pick {
		parts = append(parts, fmt.Sprintf("%s %s: %s", trackingOffset(time.Duration(e.OffsetSeconds)*time.Second), dir, trackingDescribeEvent(e)))
	}
	for _, e := range evs {
		st.EvidenceRefs = append(st.EvidenceRefs, trackingRef("evidence", e.EventRef))
	}
	denied, ok := 0, 0
	for _, e := range evs {
		switch e.Outcome {
		case "denied":
			denied++
		case "success":
			ok++
		}
	}
	st.Facts["succeeded"], st.Facts["refused"] = ok, denied
	atLeast := ""
	if in.truncated[dir] {
		atLeast = "At least "
	}
	st.Statement = fmt.Sprintf("%s%s by %s in the %d minutes %s (of those read, %d succeeded and %d were denied by AWS). Nearest: %s.",
		atLeast, trackingCount(len(evs), "call", "calls"), scope, mins, dir, ok, denied, strings.Join(parts, "; "))
	st.Statement += trackingSameOperation(in, evs)
	if in.coverage.State != "complete" {
		st.Statement += " Not every region was read for that time, so calls may be missing."
	}
	return st
}

// trackingSameOperation keeps a denied call apart from the ones like it that
// succeeded: whether any was on the very target this one was denied. "" when
// that isn't known, or none succeeded.
func trackingSameOperation(in trackingExplainInput, evs []TrackingExplainEvent) string {
	if in.row.Outcome != "denied" || in.item.Target.Ref == nil {
		return ""
	}
	same, others := 0, 0
	for _, e := range evs {
		switch {
		case e.Outcome != "success" || e.Action != in.item.Action:
		case e.Target == nil:
			return ""
		case *e.Target == *in.item.Target.Ref:
			same++
		default:
			others++
		}
	}
	switch name := in.row.EventName; {
	case same > 0:
		return fmt.Sprintf(" %s on this call's own target succeeded.", trackingCount(same, name+" call", name+" calls"))
	case others > 0:
		return fmt.Sprintf(" No %s call that succeeded was on this call's target.", name)
	}
	return ""
}

// trackingSensitivityThen is the target's sensitivity as the stored decision
// read it when the call was judged, else as the inventory establishes it for
// the call's time: a later classification never rewrites what was known.
func trackingSensitivityThen(in trackingExplainInput) TrackingSensitivity {
	if in.persisted != nil {
		var c trackingContext
		if json.Unmarshal(in.persisted.Context, &c) == nil && c.Sensitivity.Basis != "" {
			return c.Sensitivity
		}
	}
	return in.item.Sensitivity
}

// trackingEarlierStatement says why the latest earlier denial like this one was
// judged differently, from what was stored for it. ok is false when none was,
// or there is none.
func trackingEarlierStatement(in trackingExplainInput) (TrackingExplainStatement, bool) {
	if in.persisted == nil || len(in.earlier) == 0 {
		return TrackingExplainStatement{}, false
	}
	sev := func(d *trackingDecisionRow) string {
		if d.Severity == nil {
			return ""
		}
		return *d.Severity
	}
	st := TrackingExplainStatement{Question: "earlier_call"}
	stored := false
	for _, x := range in.earlier {
		if x.decided == nil {
			continue
		}
		stored = true
		d := x.decided
		if d.Disposition == in.persisted.Disposition && sev(d) == sev(in.persisted) {
			continue
		}
		var c trackingContext
		_ = json.Unmarshal(d.Context, &c)
		var why []string
		for _, r := range d.Reasons {
			switch w := trackingReasonWords[r]; {
			case r == "denied": // both were
			case r == "sensitivity_not_verified":
				why = append(why, "the target wasn't verified as sensitive at that time"+because(trackingSensitivityUnknownWords[c.Sensitivity.UnknownReason]))
			case w != "":
				why = append(why, w)
			}
		}
		st.Status, st.Basis = TrackingObservedFact, "earlier_decision_differs"
		st.Statement = fmt.Sprintf("AWS also denied this caller the same call on the same target on %s. Shadow rules then recommended: %s",
			trackingWhen(x.event.EventTime), firstNonEmpty(trackingAssessmentWords[d.Disposition], "unknown"))
		if s := sev(d); s != "" {
			st.Statement += ", at " + s + " severity"
		}
		if len(why) == 0 {
			st.Statement += ". Why it was judged differently isn't recorded."
		} else {
			st.Statement += ". Why: " + strings.Join(why, "; ") + "."
		}
		st.Facts = map[string]any{"event_ref": x.event.ID, "event_time": x.event.EventTime.UTC(), "disposition": d.Disposition, "severity": d.Severity,
			"reasons": []string(d.Reasons), "policy_version": d.PolicyVersion, "decided_at": d.DecidedAt.UTC(),
			"sensitivity_unknown_reason": c.Sensitivity.UnknownReason}
		st.EvidenceRefs = []string{trackingRef("evidence", x.event.ID), trackingRef("decision", d.ID)}
		return st, true
	}
	if stored {
		return st, false // judged the same
	}
	x := in.earlier[0]
	st.Status, st.Basis = TrackingUnavailable, "earlier_decision_not_stored"
	st.Statement = fmt.Sprintf("AWS also denied this caller the same call on the same target on %s. How that call was judged isn't recorded.",
		trackingWhen(x.event.EventTime))
	st.EvidenceRefs = []string{trackingRef("evidence", x.event.ID)}
	return st, true
}

// trackingExplainStatements builds every statement. Pure.
func trackingExplainStatements(in trackingExplainInput, before, after []TrackingExplainEvent) []TrackingExplainStatement {
	it, r, rec := in.item, in.row, in.rec
	evRef := trackingRef("evidence", r.ID)
	var decRef string
	if in.persisted != nil {
		decRef = trackingRef("decision", in.persisted.ID)
	}
	var out []TrackingExplainStatement
	add := func(s TrackingExplainStatement) {
		if s.EvidenceRefs == nil {
			s.EvidenceRefs = []string{}
		}
		out = append(out, s)
	}

	/* -------------------------------- initiator ------------------------------ */
	who := TrackingExplainStatement{Question: "initiator", Status: TrackingObservedFact, Basis: "evidence_record",
		EvidenceRefs: []string{evRef}, Facts: map[string]any{"principal_kind": r.PrincipalKind, "principal": r.Principal,
			"account_id": r.AccountID, "from_console": rec.FromConsole, "invoked_by_aws_service": rec.InvokedBy != ""}}
	who.Statement = "Signed by " + firstNonEmpty(r.Principal, "a caller the record doesn't name")
	if w := trackingPrincipalWords[strings.TrimSpace(r.PrincipalKind)]; w != "" {
		who.Statement += ", " + w
	}
	if r.AccountID != "" {
		who.Statement += ", in account " + r.AccountID
	}
	who.Statement += "."
	if rec.FromConsole {
		who.Statement += " Its credentials came from a person's AWS console sign-in."
	}
	if rec.InvokedBy != "" {
		who.Statement += " An AWS service made the call on its behalf."
	}
	add(who)
	if in.identity != nil {
		add(TrackingExplainStatement{Question: "initiator", Status: TrackingObservedFact, Basis: "inventory_identity",
			Statement:    fmt.Sprintf("In the inventory as %s %s.", firstNonEmpty(trackingIdentityKindWords[in.identity.Kind], "identity"), in.identity.Name),
			Facts:        map[string]any{"identity_id": in.identity.ID, "kind": in.identity.Kind, "native_id": in.identity.NativeID},
			EvidenceRefs: []string{trackingRef("cloud_identity", in.identity.ID)}})
	} else {
		add(TrackingExplainStatement{Question: "initiator", Status: TrackingUnavailable, Basis: "not_inventoried",
			Statement: "The caller isn't in AuthSec's inventory."})
	}
	if in.persisted != nil {
		var c trackingContext
		_ = json.Unmarshal(in.persisted.Context, &c)
		label := c.Actor.Label
		if label == "" {
			label = "identity"
		}
		s := TrackingExplainStatement{Question: "initiator", Status: TrackingObservedFact, Basis: "decision_actor",
			Facts:        map[string]any{"label": label, "attribution": c.Actor.Class, "familiarity": c.Actor.Familiarity},
			EvidenceRefs: []string{decRef}}
		s.Statement = "When the call arrived, AuthSec had the caller as " +
			firstNonEmpty(trackingCallerWords[c.Actor.Label], "an identity with no agent label") + ". " +
			firstNonEmpty(trackingFamiliarityWords[c.Actor.Familiarity], "Whether it had made this kind of call before isn't known.")
		add(s)
	} else {
		add(TrackingExplainStatement{Question: "initiator", Status: TrackingUnavailable, Basis: "no_persisted_decision",
			Statement: "AuthSec stored no assessment when the call arrived, so what it knew of the caller then isn't recorded."})
	}
	if l := it.RunLink; l != nil && (l.Strength == TrackingLinkStrong || l.Strength == TrackingLinkSupporting) && l.HumanUserID != nil {
		brokered := fmt.Sprintf("AuthSec issued this session for a person using agent %s with the tool %s.", l.AgentID, l.Tool)
		if l.Strength != TrackingLinkStrong {
			brokered += " That supports the link to the agent but doesn't prove which run made the call."
		}
		s := TrackingExplainStatement{Question: "initiator", Status: TrackingInferredFact, Basis: "broker_session_" + l.Strength,
			Statement: brokered,
			Facts: map[string]any{"human_user_id": l.HumanUserID, "agent_id": l.AgentID, "decision_id": l.DecisionID,
				"link_strength": l.Strength, "execution": l.Execution}}
		if l.BrokerSessionID != nil {
			s.EvidenceRefs = []string{trackingRef("broker_session", *l.BrokerSessionID)}
		}
		add(s)
	} else {
		strength, reason := it.LinkStrength, "insufficient_linkage"
		if it.RunLink != nil {
			strength, reason = it.RunLink.Strength, it.RunLink.Reason
		}
		add(TrackingExplainStatement{Question: "initiator", Status: TrackingUnavailable, Basis: "no_run_link",
			Statement: "AWS records the credentials used, not the person or agent run behind them, and nothing AuthSec issued identifies one.",
			Facts:     map[string]any{"link_strength": strength, "reason": reason}})
	}

	/* --------------------------------- session ------------------------------- */
	switch {
	case in.sessionKnown:
		add(TrackingExplainStatement{Question: "session", Status: TrackingObservedFact, Basis: "evidence_record",
			Statement: fmt.Sprintf("Session %s of %s, started %s.", r.SessionName, r.SessionIssuer, trackingWhenText(rec.SessionCreatedAt)),
			Facts: map[string]any{"session_issuer": r.SessionIssuer, "session_name": r.SessionName, "session_created_at": rec.SessionCreatedAt,
				"access_key_id": r.AccessKeyID, "source_identity_set": rec.SourceIdentity != "",
				"replay_selector":                  "sess:" + r.SessionIssuer + "/" + r.SessionName + "@" + rec.SessionCreatedAt,
				"other_sessions_of_role_in_window": in.otherSessions},
			EvidenceRefs: []string{evRef}})
	case r.SessionIssuer != "":
		add(TrackingExplainStatement{Question: "session", Status: TrackingUnavailable, Basis: "session_creation_not_recorded",
			Statement: fmt.Sprintf("Session %s of %s. The record has no start time, so it can't be told apart from other sessions with that name.",
				r.SessionName, r.SessionIssuer),
			Facts: map[string]any{"session_issuer": r.SessionIssuer, "session_name": r.SessionName}, EvidenceRefs: []string{evRef}})
	default:
		add(TrackingExplainStatement{Question: "session", Status: TrackingObservedFact, Basis: "no_role_session",
			Statement: "The call didn't use a role session.", EvidenceRefs: []string{evRef}})
	}

	/* --------------------------------- before -------------------------------- */
	add(trackingWindowStatement(in, "before", before, in.window))

	/* --------------------------------- target -------------------------------- */
	if it.Target.Ref != nil {
		desc := map[string]string{
			"resources":                " AWS's record names it.",
			"request_field":            " The request names it.",
			"validated_error_resource": " AWS's error names it, and the request agrees.",
			agentruntime.TargetFromInventoryName: " The request names the secret only by name; it is the one secret of that name AuthSec's inventory holds" +
				" in this account and region.",
		}[it.Target.Basis]
		status := TrackingObservedFact
		if it.Target.Basis == agentruntime.TargetFromInventoryName {
			// AS-386: matched by a stated rule, never named by the record.
			status = TrackingInferredFact
		}
		s := TrackingExplainStatement{Question: "target", Status: status, Basis: "target_" + it.Target.Basis,
			Statement: "Target: " + *it.Target.Ref + "." + desc,
			Facts:     map[string]any{"target": *it.Target.Ref, "basis": it.Target.Basis}, EvidenceRefs: []string{evRef}}
		if in.resourceID != nil {
			s.EvidenceRefs = append(s.EvidenceRefs, trackingRef("cloud_resource", *in.resourceID))
		}
		add(s)
	} else {
		reason := it.Target.UnknownReason
		if reason == "" {
			reason = it.Target.Basis
		}
		add(TrackingExplainStatement{Question: "target", Status: TrackingUnavailable, Basis: "target_" + it.Target.Basis,
			Statement: "The target wasn't matched to a resource" + because(trackingTargetUnknownWords[reason]) + ".", Facts: map[string]any{"basis": it.Target.Basis}, EvidenceRefs: []string{evRef}})
	}

	/* --------------------------------- denial -------------------------------- */
	if r.Outcome == "denied" {
		add(TrackingExplainStatement{Question: "denial", Status: TrackingObservedFact, Basis: "aws_error_code",
			Statement: fmt.Sprintf("AWS denied the call (%s). AuthSec didn't block it, and it doesn't keep AWS's error message, which can name the policy that denied it.",
				firstNonEmpty(r.ErrorCode, "no error code")),
			Facts: map[string]any{"error_code": r.ErrorCode, "denied_by": "aws"}, EvidenceRefs: []string{evRef}})
		add(trackingDenialCause(in))
	}

	/* -------------------------------- severity ------------------------------- */
	c := it.Candidate
	sev := "none"
	if c.Severity != nil {
		sev = *c.Severity
	}
	if in.persisted != nil {
		d := in.persisted
		add(TrackingExplainStatement{Question: "severity", Status: TrackingObservedFact, Basis: "persisted_decision",
			Statement: trackingAssessmentSentence(d.Disposition, sev, d.Reasons) + " Assessed " + trackingWhen(d.DecidedAt) + ".",
			Facts: map[string]any{"decided_at": d.DecidedAt.UTC(), "disposition": d.Disposition, "severity": c.Severity, "reasons": []string(d.Reasons),
				"impact": d.Impact, "suspicion": d.Suspicion, "evidence_quality": d.EvidenceQuality, "revision": d.Revision,
				"policy_version": d.PolicyVersion, "mode": "shadow"},
			EvidenceRefs: append([]string{decRef}, prefixRefs("evidence", c.EvidenceRefs)...)})
		for _, st := range trackingPrivilegeStatements(d.Context, decRef) {
			add(st)
		}
	} else {
		add(TrackingExplainStatement{Question: "severity", Status: TrackingInferredFact, Basis: "read_time_candidate",
			Statement: trackingAssessmentSentence(c.Disposition, sev, c.Reasons) +
				" Nothing was stored when the call arrived, so this uses today's rules and classification.",
			Facts: map[string]any{"disposition": c.Disposition, "severity": c.Severity, "reasons": c.Reasons}, EvidenceRefs: []string{evRef}})
	}
	if has(c.Reasons, "denied") && has(c.Reasons, "sensitive_target") && c.Disposition == TrackingQueue && sev == "medium" {
		add(TrackingExplainStatement{Question: "severity", Status: TrackingObservedFact, Basis: "policy_rule_S03",
			Statement:    "A denied call to a sensitive target goes to review at medium severity. AWS denied it, so it read no data.",
			EvidenceRefs: []string{evRef}})
	}
	sens := trackingSensitivityThen(in)
	sensRefs := []string{}
	if in.resourceID != nil {
		sensRefs = append(sensRefs, trackingRef("cloud_resource", *in.resourceID))
	}
	sensFacts := map[string]any{"value": sens.Value, "crown_jewel": sens.CrownJewel, "basis": sens.Basis,
		"observed_at": sens.ObservedAt, "valid_at_event": sens.ValidAtEvent, "verified": sens.Verified}
	switch {
	case sens.Verified:
		what := trackingSensitivityWords[sens.Value] + " sensitivity"
		if sens.CrownJewel {
			what = "a crown jewel"
		}
		at := ""
		if sens.ObservedAt != nil {
			at = " AuthSec has known that since " + trackingWhen(*sens.ObservedAt) + ", before the call."
		}
		add(TrackingExplainStatement{Question: "severity", Status: TrackingObservedFact, Basis: "sensitivity_" + sens.Basis,
			Statement: strings.TrimSpace("At the time of the call, the target was classified as "+what+" "+trackingSensitivitySourceWords[sens.Basis]) + "." + at,
			Facts:     sensFacts, EvidenceRefs: sensRefs})
	case sens.ValidAtEvent == "true" && trackingSensitivityWords[sens.Value] != "":
		add(TrackingExplainStatement{Question: "severity", Status: TrackingObservedFact, Basis: "sensitivity_" + sens.Basis,
			Statement: "The target was classified as " + trackingSensitivityWords[sens.Value] + " sensitivity at the time of the call, so it isn't treated as sensitive.",
			Facts:     sensFacts, EvidenceRefs: sensRefs})
	default:
		add(TrackingExplainStatement{Question: "severity", Status: TrackingUnavailable, Basis: "sensitivity_" + sens.Basis,
			Statement: "Whether the target was sensitive at the time isn't known" + because(trackingSensitivityUnknownWords[sens.UnknownReason]) + "." +
				trackingSensitivityGuess(sens),
			Facts: sensFacts, EvidenceRefs: sensRefs})
	}

	if s, ok := trackingEarlierStatement(in); ok {
		add(s)
	}

	/* ---------------------------- missing for high --------------------------- */
	if sev == "high" || sev == "critical" {
		add(TrackingExplainStatement{Question: "missing_for_high", Status: TrackingObservedFact, Basis: "already_" + sev,
			Statement: "Already rated " + sev + "."})
	} else {
		if !sens.Verified {
			add(TrackingExplainStatement{Question: "missing_for_high", Status: TrackingUnavailable, Basis: "sensitivity_not_verified",
				Statement: "A target verified as sensitive at the time of the call."})
		}
		strength, reason, refs := it.LinkStrength, "insufficient_linkage", []string{}
		if l := it.RunLink; l != nil {
			strength, reason = l.Strength, l.Reason
			if l.BrokerSessionID != nil {
				refs = append(refs, trackingRef("broker_session", *l.BrokerSessionID))
			}
		}
		if strength != TrackingLinkStrong {
			add(TrackingExplainStatement{Question: "missing_for_high", Status: TrackingUnavailable, Basis: "run_link_" + strength,
				Statement: "Proof that one agent run made the call. AuthSec has no verified run ID for this session.",
				Facts:     map[string]any{"link_strength": strength, "reason": reason, "execution": "not_established"}, EvidenceRefs: refs})
		}
		if it.Scope.Value != "out_of_scope" {
			missingScope := "Proof that the call was outside the agent's declared scope. No scope is known for it."
			if it.Scope.Value == "in_scope" {
				missingScope = "A call outside the agent's declared scope. This one was inside it."
			}
			add(TrackingExplainStatement{Question: "missing_for_high", Status: TrackingUnavailable, Basis: "scope_" + it.Scope.Basis,
				Statement: missingScope,
				Facts:     map[string]any{"scope": it.Scope.Value, "basis": it.Scope.Basis}})
		}
		add(TrackingExplainStatement{Question: "missing_for_high", Status: TrackingUnavailable, Basis: "no_model_activity_link",
			Statement: "A reason for the call. AuthSec doesn't see prompts, so it can't tell why it was made."})
	}

	/* ---------------------------------- after -------------------------------- */
	add(trackingWindowStatement(in, "after", after, in.window))

	/* --------------------------------- alerts -------------------------------- */
	if it.ObservedState != "read" {
		add(TrackingExplainStatement{Question: "alerts", Status: TrackingUnavailable, Basis: "alerts_unavailable",
			Statement: "Alerts couldn't be read, so whether one cites this call isn't known."})
	} else if len(it.Observed) == 0 {
		none, refs := "No alert cites this call.", []string{evRef}
		if len(in.cases) > 0 {
			none += " " + trackingCount(len(in.cases), "incident holds", "incidents hold") + " it as evidence."
			for _, cid := range in.cases {
				refs = append(refs, trackingRef("case", cid))
			}
		}
		add(TrackingExplainStatement{Question: "alerts", Status: TrackingObservedFact, Basis: "no_alert",
			Statement: none, EvidenceRefs: refs})
	} else {
		refs := []string{}
		var parts []string
		for _, o := range it.Observed {
			refs = append(refs, trackingRef("alert", o.ID))
			parts = append(parts, fmt.Sprintf("%s (%s, %s)", trackingDetectionWords(o.Detection), o.Severity, strings.ReplaceAll(o.State, "_", " ")))
		}
		for _, cid := range in.cases {
			refs = append(refs, trackingRef("case", cid))
		}
		cited := trackingCount(len(it.Observed), "alert cites", "alerts cite") + " this call: " + strings.Join(parts, "; ") + "."
		if len(in.cases) > 0 {
			cited += " In " + trackingCount(len(in.cases), "incident", "incidents") + "."
		}
		add(TrackingExplainStatement{Question: "alerts", Status: TrackingObservedFact, Basis: "citing_alerts",
			Statement:    cited,
			EvidenceRefs: refs})
	}

	/* -------------------------------- coverage ------------------------------- */
	cov := TrackingExplainStatement{Question: "coverage", Basis: "coverage_" + in.coverage.State,
		Facts: map[string]any{"state": in.coverage.State}}
	var gaps, missing []string
	for _, g := range in.coverage.Regions {
		if g.State == "gap" {
			gaps = append(gaps, g.Region+" ("+strings.Join(g.Gaps, ", ")+")")
			missing = append(missing, g.Region+trackingGapSentence(g.Gaps))
		}
	}
	sort.Strings(gaps)
	sort.Strings(missing)
	if in.coverage.State == "complete" {
		cov.Status, cov.Statement = TrackingObservedFact, "Every monitored region was read for the whole window."
	} else {
		cov.Status = TrackingUnavailable
		cov.Statement = "Calls may be missing from this window."
		if len(gaps) > 0 {
			cov.Statement = "Calls may be missing from this window: " + strings.Join(missing, "; ") + "."
			cov.Facts["gaps"] = gaps
		}
	}
	add(cov)
	return out
}

// trackingDenialCause infers why AWS refused, from the identity's configured
// policies as AuthSec last read them; unavailable when it cannot.
func trackingDenialCause(in trackingExplainInput) TrackingExplainStatement {
	st := TrackingExplainStatement{Question: "denial", EvidenceRefs: []string{}}
	switch {
	case in.item.Target.Ref == nil:
		st.Status, st.Basis = TrackingUnavailable, "no_target"
		st.Statement = "Why AWS denied it isn't known: the call's target wasn't matched to a resource, so it can't be checked against the caller's policies."
		return st
	case in.identity == nil:
		st.Status, st.Basis = TrackingUnavailable, "identity_not_inventoried"
		st.Statement = "Why AWS denied it isn't known: the caller's policies aren't in AuthSec's inventory."
		return st
	case !in.policiesRead || len(in.policies) == 0:
		st.Status, st.Basis = TrackingUnavailable, "no_configured_policies"
		st.Statement = "Why AWS denied it isn't known: AuthSec has no policy for this caller."
		return st
	}
	action, target := in.item.Action, *in.item.Target.Ref
	rd := trackingReadPolicies(in.policies, action, target)
	var lastRead time.Time
	for _, p := range in.policies {
		if p.LastSeen.After(lastRead) {
			lastRead = p.LastSeen
		}
	}
	facts := map[string]any{"policies_read": rd.Policies, "unreadable_policies": rd.Unreadable,
		"inventory_read_at": lastRead.UTC(), "conditions_evaluated": false}
	if len(in.policiesUnread) > 0 {
		facts["unread_surfaces"] = in.policiesUnread
	}
	st.Facts = facts
	describe := func(ms []trackingPolicyMatch) ([]map[string]any, []string, bool) {
		var list []map[string]any
		var names []string
		later := false
		for _, m := range ms {
			p := m.Policy
			inForce := "unknown"
			if !p.FirstSeen.After(in.row.EventTime) {
				inForce = "inventoried_before_event"
			} else {
				later = true
			}
			list = append(list, map[string]any{"policy_ref": trackingRef("cloud_policy", p.ID), "name": p.Name,
				"attachment": p.Attachment, "statement_index": m.Index, "conditional": m.Conditional,
				"first_seen_at": p.FirstSeen.UTC(), "last_seen_at": p.LastSeen.UTC(), "in_force_at_event": inForce})
			names = append(names, fmt.Sprintf("%s (statement %d)", p.Name, m.Index+1))
			st.EvidenceRefs = append(st.EvidenceRefs, trackingRef("cloud_policy", p.ID))
		}
		return list, names, later
	}
	caveat := func(later bool) string {
		s := " Based on the policies AuthSec last read on " + trackingWhen(lastRead) + ", not on AWS's answer."
		if later {
			s += " AuthSec first saw that policy after the call, so it may not have applied then."
		}
		return s
	}
	switch {
	case len(rd.Deny) > 0:
		list, names, later := describe(rd.Deny)
		facts["matching"] = list
		st.Status, st.Basis = TrackingInferredFact, "explicit_deny_in_configured_policy"
		st.Statement = fmt.Sprintf("The caller's policy %s explicitly denies %s on %s, which overrides any allow.",
			strings.Join(names, ", "), action, target) + caveat(later)
		if len(rd.Allow) > 0 {
			_, allows, _ := describe(rd.Allow)
			st.Statement += " It is also allowed by " + strings.Join(allows, ", ") + "."
		}
	case len(rd.CondDeny) > 0:
		list, names, later := describe(rd.CondDeny)
		facts["matching"] = list
		st.Status, st.Basis = TrackingInferredFact, "conditional_explicit_deny"
		st.Statement = fmt.Sprintf("The caller's policy %s denies %s on %s under a condition. AuthSec doesn't evaluate conditions, so whether it applied isn't known.",
			strings.Join(names, ", "), action, target) + caveat(later)
	case rd.Unreadable > 0:
		st.Status, st.Basis = TrackingUnavailable, "policy_documents_unreadable"
		st.Statement = fmt.Sprintf("Why AWS denied it isn't known: %d of the caller's %s couldn't be read, and the others don't deny %s on %s.",
			rd.Unreadable, trackingCount(rd.Policies, "policy", "policies"), action, target)
	case rd.BoundaryPresent && !rd.BoundaryAllows:
		st.Status, st.Basis = TrackingInferredFact, "permissions_boundary_does_not_allow"
		st.Statement = fmt.Sprintf("The caller's permissions boundary doesn't allow %s on %s.", action, target) + caveat(false)
	case len(rd.Allow) == 0 && len(rd.CondAllow) == 0 && len(in.policiesUnread) > 0:
		// No allow among the policies on record proves nothing while some
		// weren't read (AS-492).
		st.Status, st.Basis = TrackingUnavailable, "policies_partly_read"
		st.Statement = fmt.Sprintf("Why AWS denied it isn't known: AuthSec's last scan didn't read all of the caller's policies. The ones it has neither allow nor deny %s on %s.",
			action, target)
	case len(rd.Allow) == 0 && len(rd.CondAllow) == 0:
		st.Status, st.Basis = TrackingInferredFact, "no_allow_in_configured_policies"
		st.Statement = fmt.Sprintf("None of the caller's policies allows %s on %s.", action, target) + caveat(false)
	default:
		list, names, _ := describe(append(append([]trackingPolicyMatch{}, rd.Allow...), rd.CondAllow...))
		facts["allowing"] = list
		st.Status, st.Basis = TrackingUnavailable, "configured_policies_allow"
		others := "a service control policy, a resource policy, a session policy or a condition"
		if len(in.policiesUnread) > 0 {
			others = "a service control policy, a resource policy, a session policy, a condition, or a policy of the caller that the last scan didn't read"
		}
		st.Statement = fmt.Sprintf("The caller's policies allow %s on %s: %s. Something AuthSec doesn't check for this call denied it: %s.",
			action, target, strings.Join(names, ", "), others)
	}
	return st
}

// because is ": <why>", or nothing when there are no words for the reason.
func because(why string) string {
	if why == "" {
		return ""
	}
	return ": " + why
}

// trackingSensitivityGuess says AuthSec's own guess when that is all there is,
// so it is never taken for a classification; else "".
func trackingSensitivityGuess(s TrackingSensitivity) string {
	c := s.Current
	if s.UnknownReason != "not_a_classification" || c == nil || c.Source != models.SensitivityFromHeuristic {
		return ""
	}
	if w := trackingSensitivityWords[c.Value]; w != "" {
		return " Going by its service, AuthSec guesses " + w + "."
	}
	return ""
}

// trackingGapSentence is " (reading CloudTrail failed)" for a region's gaps.
func trackingGapSentence(codes []string) string {
	var out []string
	for _, c := range codes {
		if w := trackingGapWords[c]; w != "" {
			out = append(out, w)
		}
	}
	if len(out) == 0 {
		return ""
	}
	return " (" + strings.Join(out, ", ") + ")"
}

func has(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func prefixRefs(kind string, ids []string) []string {
	out := []string{}
	for _, id := range ids {
		if _, err := uuid.Parse(id); err == nil {
			out = append(out, kind+":"+id)
		} else if id != "" {
			out = append(out, id)
		}
	}
	return out
}
