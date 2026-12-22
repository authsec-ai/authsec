package services

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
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
		s += " was refused by AWS"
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
		"truncated": in.neighboursTruncated}}
	if len(evs) == 0 {
		if in.coverage.State == "complete" {
			st.Status, st.Basis = TrackingObservedFact, "none_received_coverage_complete"
			st.Statement = fmt.Sprintf("No event of %s was received in the %d minutes %s; every region of the account was read for the window.", scope, mins, dir)
			return st
		}
		st.Status, st.Basis = TrackingUnavailable, "none_received_coverage_"+in.coverage.State
		st.Statement = fmt.Sprintf("No event of %s was received in the %d minutes %s, but the window's coverage is %s: absence is not evidence that nothing happened.",
			scope, mins, dir, in.coverage.State)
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
	st.Statement = fmt.Sprintf("%d event(s) of %s in the %d minutes %s (%d succeeded, %d refused by AWS); nearest: %s.",
		len(evs), scope, mins, dir, ok, denied, strings.Join(parts, "; "))
	if in.coverage.State != "complete" {
		st.Statement += " The window's coverage is " + in.coverage.State + ": events may be missing."
	}
	return st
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
	who.Statement = fmt.Sprintf("The call was signed by %s %s in account %s.", strings.TrimSpace(r.PrincipalKind), r.Principal, r.AccountID)
	if rec.FromConsole {
		who.Statement += " Its credentials came from an AWS console sign-in (a person)."
	}
	if rec.InvokedBy != "" {
		who.Statement += " An AWS service made the call on the principal's behalf."
	}
	add(who)
	if in.identity != nil {
		add(TrackingExplainStatement{Question: "initiator", Status: TrackingObservedFact, Basis: "inventory_identity",
			Statement:    fmt.Sprintf("AuthSec's inventory holds the identity as %s %q.", in.identity.Kind, in.identity.Name),
			Facts:        map[string]any{"identity_id": in.identity.ID, "kind": in.identity.Kind, "native_id": in.identity.NativeID},
			EvidenceRefs: []string{trackingRef("cloud_identity", in.identity.ID)}})
	} else {
		add(TrackingExplainStatement{Question: "initiator", Status: TrackingUnavailable, Basis: "not_inventoried",
			Statement: "The acting identity is not in AuthSec's current inventory."})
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
		s.Statement = fmt.Sprintf("When AuthSec processed the event the identity's label was %q, its attribution %s, and the action %s to it.",
			label, c.Actor.Class, map[string]string{"familiar": "familiar", "new": "new", "learning": "still being learned",
				"unknown": "of unknown familiarity"}[c.Actor.Familiarity])
		add(s)
	} else {
		add(TrackingExplainStatement{Question: "initiator", Status: TrackingUnavailable, Basis: "no_persisted_decision",
			Statement: "No stored decision records the identity's label at the event's time."})
	}
	if l := it.RunLink; l != nil && (l.Strength == TrackingLinkStrong || l.Strength == TrackingLinkSupporting) && l.HumanUserID != nil {
		s := TrackingExplainStatement{Question: "initiator", Status: TrackingInferredFact, Basis: "broker_session_" + l.Strength,
			Statement: fmt.Sprintf("AuthSec's R3 broker issued this session on behalf of a person for agent %s (tool %s); link %s: %s.",
				l.AgentID, l.Tool, l.Strength, l.Reason),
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
			Statement: "AWS telemetry names the role session, not the person or the agent run that used it, and nothing AuthSec issued " +
				"names this call (link " + strength + ", " + reason + ").",
			Facts: map[string]any{"link_strength": strength, "reason": reason}})
	}

	/* --------------------------------- session ------------------------------- */
	switch {
	case in.sessionKnown:
		add(TrackingExplainStatement{Question: "session", Status: TrackingObservedFact, Basis: "evidence_record",
			Statement: fmt.Sprintf("Role session %q of %s, created %s.", r.SessionName, r.SessionIssuer, rec.SessionCreatedAt),
			Facts: map[string]any{"session_issuer": r.SessionIssuer, "session_name": r.SessionName, "session_created_at": rec.SessionCreatedAt,
				"access_key_id": r.AccessKeyID, "source_identity_set": rec.SourceIdentity != "",
				"replay_selector":                  "sess:" + r.SessionIssuer + "/" + r.SessionName + "@" + rec.SessionCreatedAt,
				"other_sessions_of_role_in_window": in.otherSessions},
			EvidenceRefs: []string{evRef}})
	case r.SessionIssuer != "":
		add(TrackingExplainStatement{Question: "session", Status: TrackingUnavailable, Basis: "session_creation_not_recorded",
			Statement: fmt.Sprintf("Role session %q of %s; its creation time is not in the record, so the session cannot be told apart from other sessions of the same name.",
				r.SessionName, r.SessionIssuer),
			Facts: map[string]any{"session_issuer": r.SessionIssuer, "session_name": r.SessionName}, EvidenceRefs: []string{evRef}})
	default:
		add(TrackingExplainStatement{Question: "session", Status: TrackingObservedFact, Basis: "no_role_session",
			Statement: "The call was not made in an assumed-role session.", EvidenceRefs: []string{evRef}})
	}

	/* --------------------------------- before -------------------------------- */
	add(trackingWindowStatement(in, "before", before, in.window))

	/* --------------------------------- target -------------------------------- */
	if it.Target.Ref != nil {
		desc := map[string]string{
			"resources":                "named by the record's resources",
			"request_field":            "named by a validated request field",
			"validated_error_resource": "read from the resource ARN in AWS's refusal, validated against the request; the message itself is not kept",
		}[it.Target.Basis]
		if desc == "" {
			desc = it.Target.Basis
		}
		s := TrackingExplainStatement{Question: "target", Status: TrackingObservedFact, Basis: "target_" + it.Target.Basis,
			Statement: fmt.Sprintf("The target is %s (%s).", *it.Target.Ref, desc),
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
			Statement: "The target is not known: " + reason + ".", Facts: map[string]any{"basis": it.Target.Basis}, EvidenceRefs: []string{evRef}})
	}

	/* --------------------------------- denial -------------------------------- */
	if r.Outcome == "denied" {
		add(TrackingExplainStatement{Question: "denial", Status: TrackingObservedFact, Basis: "aws_error_code",
			Statement: fmt.Sprintf("AWS refused the call with error code %s: AWS's own authorization refused it; AuthSec did not intervene. "+
				"AWS's error message (which can say whether a Deny was explicit) is not kept.", r.ErrorCode),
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
			Statement: fmt.Sprintf("The stored shadow decision (%s, revision %d, decided %s) is %s / %s for reasons %s; impact %s, suspicion %s, evidence quality %s.",
				d.PolicyVersion, d.Revision, d.DecidedAt.UTC().Format(time.RFC3339), d.Disposition, sev,
				strings.Join(d.Reasons, ", "), d.Impact, d.Suspicion, d.EvidenceQuality),
			Facts: map[string]any{"disposition": d.Disposition, "severity": c.Severity, "reasons": []string(d.Reasons),
				"impact": d.Impact, "suspicion": d.Suspicion, "evidence_quality": d.EvidenceQuality, "revision": d.Revision,
				"policy_version": d.PolicyVersion, "mode": "shadow"},
			EvidenceRefs: append([]string{decRef}, prefixRefs("evidence", c.EvidenceRefs)...)})
		for _, st := range trackingPrivilegeStatements(d.Context, decRef) {
			add(st)
		}
	} else {
		add(TrackingExplainStatement{Question: "severity", Status: TrackingInferredFact, Basis: "read_time_candidate",
			Statement: fmt.Sprintf("No decision was stored for this event; the read-time candidate (%s, from the record and today's classification) is %s / %s for reasons %s.",
				c.PolicyVersion, c.Disposition, sev, strings.Join(c.Reasons, ", ")),
			Facts: map[string]any{"disposition": c.Disposition, "severity": c.Severity, "reasons": c.Reasons}, EvidenceRefs: []string{evRef}})
	}
	if has(c.Reasons, "denied") && has(c.Reasons, "sensitive_target") && c.Disposition == TrackingQueue && sev == "medium" {
		add(TrackingExplainStatement{Question: "severity", Status: TrackingObservedFact, Basis: "policy_rule_S03",
			Statement: "Rule S03: a refused operation on a target verified sensitive at the event's time, with no strong run link to an agent " +
				"execution, is queued at medium. AWS refused it, so no data access is shown (impact none).",
			EvidenceRefs: []string{evRef}})
	}
	sens := it.Sensitivity
	sensRefs := []string{}
	if in.resourceID != nil {
		sensRefs = append(sensRefs, trackingRef("cloud_resource", *in.resourceID))
	}
	sensFacts := map[string]any{"value": sens.Value, "crown_jewel": sens.CrownJewel, "basis": sens.Basis,
		"observed_at": sens.ObservedAt, "valid_at_event": sens.ValidAtEvent, "verified": sens.Verified}
	switch {
	case sens.Verified:
		at := "an unknown time"
		if sens.ObservedAt != nil {
			at = sens.ObservedAt.UTC().Format(time.RFC3339)
		}
		cj := ""
		if sens.CrownJewel {
			cj = " (a crown jewel)"
		}
		add(TrackingExplainStatement{Question: "severity", Status: TrackingObservedFact, Basis: "sensitivity_" + sens.Basis,
			Statement: fmt.Sprintf("The target was classified %s%s by %s; AuthSec observed that classification at %s, before the event at %s, so it held at the event's time.",
				sens.Value, cj, sens.Basis, at, it.EventTime.Format(time.RFC3339)),
			Facts: sensFacts, EvidenceRefs: sensRefs})
	default:
		reason := sens.UnknownReason
		if reason == "" {
			reason = "not sensitive at the event's time"
		}
		add(TrackingExplainStatement{Question: "severity", Status: TrackingUnavailable, Basis: "sensitivity_" + sens.Basis,
			Statement: "The target's sensitivity at the event's time is not established: " + reason + ".", Facts: sensFacts, EvidenceRefs: sensRefs})
	}

	/* ---------------------------- missing for high --------------------------- */
	if sev == "high" || sev == "critical" {
		add(TrackingExplainStatement{Question: "missing_for_high", Status: TrackingObservedFact, Basis: "already_" + sev,
			Statement: "The candidate is already " + sev + "."})
	} else {
		if !sens.Verified {
			add(TrackingExplainStatement{Question: "missing_for_high", Status: TrackingUnavailable, Basis: "sensitivity_not_verified",
				Statement: "High (S04) needs a target verified sensitive at the event's time; this one is not."})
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
				Statement: fmt.Sprintf("High (S04) needs a strong link from this call to one agent execution; the link is %s (%s).", strength, reason),
				Facts:     map[string]any{"link_strength": strength, "reason": reason}, EvidenceRefs: refs})
			add(TrackingExplainStatement{Question: "missing_for_high", Status: TrackingUnavailable, Basis: "execution_not_established",
				Statement: "No trusted execution id exists: nothing AuthSec issues or verifies ties a session to exactly one agent execution."})
		}
		if it.Scope.Value != "out_of_scope" {
			add(TrackingExplainStatement{Question: "missing_for_high", Status: TrackingUnavailable, Basis: "scope_" + it.Scope.Basis,
				Statement: fmt.Sprintf("High (S04) needs the call judged out of the agent's declared scope; the scope is %s (%s).", it.Scope.Value, it.Scope.Basis),
				Facts:     map[string]any{"scope": it.Scope.Value, "basis": it.Scope.Basis}})
		}
		add(TrackingExplainStatement{Question: "missing_for_high", Status: TrackingUnavailable, Basis: "no_model_activity_link",
			Statement: "No model activity is linked to this call; AuthSec does not see prompts, so nothing here says why the agent tried it."})
	}

	/* ---------------------------------- after -------------------------------- */
	add(trackingWindowStatement(in, "after", after, in.window))

	/* --------------------------------- alerts -------------------------------- */
	if it.ObservedState != "read" {
		add(TrackingExplainStatement{Question: "alerts", Status: TrackingUnavailable, Basis: "alerts_unavailable",
			Statement: "The alert schema is not available, so whether an alert cites this event is not known."})
	} else if len(it.Observed) == 0 {
		add(TrackingExplainStatement{Question: "alerts", Status: TrackingObservedFact, Basis: "no_alert",
			Statement:    "No existing alert cites this event: the live detections raised nothing for it, and the shadow decision changed nothing live.",
			EvidenceRefs: []string{evRef}})
	} else {
		refs := []string{}
		var parts []string
		for _, o := range it.Observed {
			refs = append(refs, trackingRef("alert", o.ID))
			parts = append(parts, fmt.Sprintf("%s (%s, %s)", o.Detection, o.Severity, o.State))
		}
		for _, cid := range in.cases {
			refs = append(refs, trackingRef("case", cid))
		}
		add(TrackingExplainStatement{Question: "alerts", Status: TrackingObservedFact, Basis: "citing_alerts",
			Statement:    fmt.Sprintf("%d existing alert(s) cite this event: %s; in %d case(s).", len(it.Observed), strings.Join(parts, "; "), len(in.cases)),
			EvidenceRefs: refs})
	}

	/* -------------------------------- coverage ------------------------------- */
	cov := TrackingExplainStatement{Question: "coverage", Basis: "coverage_" + in.coverage.State,
		Facts: map[string]any{"state": in.coverage.State}}
	var gaps []string
	for _, g := range in.coverage.Regions {
		if g.State == "gap" {
			gaps = append(gaps, g.Region+" ("+strings.Join(g.Gaps, ", ")+")")
		}
	}
	sort.Strings(gaps)
	if in.coverage.State == "complete" {
		cov.Status, cov.Statement = TrackingObservedFact, "Every expected region of the account was received or read for the whole window."
	} else {
		cov.Status = TrackingUnavailable
		cov.Statement = "The window's coverage is " + in.coverage.State + "."
		if len(gaps) > 0 {
			cov.Statement += " Gaps: " + strings.Join(gaps, "; ") + "."
			cov.Facts["gaps"] = gaps
		}
		cov.Statement += " What happened in a gap is not known."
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
		st.Statement = "Why AWS refused is not known: the target is not known, so the configured policies cannot be read against it."
		return st
	case in.identity == nil:
		st.Status, st.Basis = TrackingUnavailable, "identity_not_inventoried"
		st.Statement = "Why AWS refused is not known: the identity's policies are not in AuthSec's inventory."
		return st
	case !in.policiesRead || len(in.policies) == 0:
		st.Status, st.Basis = TrackingUnavailable, "no_configured_policies"
		st.Statement = "Why AWS refused is not known: AuthSec holds no configured policy of this identity."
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
			names = append(names, fmt.Sprintf("%q (%s, statement %d)", p.Name, p.Attachment, m.Index))
			st.EvidenceRefs = append(st.EvidenceRefs, trackingRef("cloud_policy", p.ID))
		}
		return list, names, later
	}
	caveat := func(later bool) string {
		s := fmt.Sprintf(" Inferred from the configured policies as AuthSec last read them (%s), not from AWS's answer.", lastRead.UTC().Format(time.RFC3339))
		if later {
			s += " AuthSec first saw that policy after the event, so it may not have been in force then."
		}
		return s
	}
	switch {
	case len(rd.Deny) > 0:
		list, names, later := describe(rd.Deny)
		facts["matching"] = list
		st.Status, st.Basis = TrackingInferredFact, "explicit_deny_in_configured_policy"
		st.Statement = fmt.Sprintf("An explicit Deny for %s on a pattern matching %s is in the identity's policy %s: AWS refuses it whatever else allows it.",
			action, target, strings.Join(names, ", ")) + caveat(later)
		if len(rd.Allow) > 0 {
			_, allows, _ := describe(rd.Allow)
			st.Statement += " The same identity's policies also allow it in " + strings.Join(allows, ", ") + "; the explicit Deny wins."
		}
	case len(rd.CondDeny) > 0:
		list, names, later := describe(rd.CondDeny)
		facts["matching"] = list
		st.Status, st.Basis = TrackingInferredFact, "conditional_explicit_deny"
		st.Statement = fmt.Sprintf("A conditional explicit Deny for %s on a pattern matching %s is in %s; AuthSec does not evaluate conditions, so whether it applied is not known.",
			action, target, strings.Join(names, ", ")) + caveat(later)
	case rd.Unreadable > 0:
		st.Status, st.Basis = TrackingUnavailable, "policy_documents_unreadable"
		st.Statement = fmt.Sprintf("Why AWS refused is not known: %d of the identity's %d policies could not be read, and the rest name no Deny for %s on %s.",
			rd.Unreadable, rd.Policies, action, target)
	case rd.BoundaryPresent && !rd.BoundaryAllows:
		st.Status, st.Basis = TrackingInferredFact, "permissions_boundary_does_not_allow"
		st.Statement = fmt.Sprintf("The identity's permissions boundary does not allow %s on %s, so AWS refuses it (implicit deny).", action, target) + caveat(false)
	case len(rd.Allow) == 0 && len(rd.CondAllow) == 0:
		st.Status, st.Basis = TrackingInferredFact, "no_allow_in_configured_policies"
		st.Statement = fmt.Sprintf("None of the identity's configured policies allows %s on %s, so AWS refuses it (implicit deny).", action, target) + caveat(false)
	default:
		list, names, _ := describe(append(append([]trackingPolicyMatch{}, rd.Allow...), rd.CondAllow...))
		facts["allowing"] = list
		st.Status, st.Basis = TrackingUnavailable, "configured_policies_allow"
		st.Statement = fmt.Sprintf("The identity's configured policies allow %s on %s (%s); the refusal came from a control AuthSec does not read for this event "+
			"(an organization SCP, a resource policy, a session policy or a condition).", action, target, strings.Join(names, ", "))
	}
	return st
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
