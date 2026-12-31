package agentruntime

import (
	"encoding/json"
	"sort"
	"strings"
)

/* shadow_facts.go: request details the tracking shadow work reads (AS-310..
   AS-312, wt/BRIEF-tracking-parallel.md §4): which AuthSec stack a
   CloudFormation call names, which EventBridge or GuardDuty resource a
   monitoring call changes, and the exact shape of an IAM policy document.

   They live on Event.Shadow, never in RequestFacts: RequestFacts flow into
   the activity timeline and alert titles, and nothing live may change. No
   sink stores them (the evidence record, the activity attrs and the alert
   evidence copy only named fields), and Event.Shadow is never serialised. */

// ShadowFacts are the shadow-only request details of one event.
type ShadowFacts struct {
	// StackName: cloudformation's stackName (a name or a stack ARN) or
	// stackSetName.
	StackName string
	// ResourceName: events' rule, connection or API destination name (name,
	// else rule); guardduty's detectorId.
	ResourceName string
	// PolicyShape: the canonical statements (CanonicalPolicyStatement) of
	// the IAM document a CreateRole / UpdateAssumeRolePolicy (trust) or a
	// PutRolePolicy (inline policy) writes; nil when the document is absent
	// or unreadable.
	PolicyShape []string
	// Facts: tracking-only request facts by fact key (FactPolicyAdmin,
	// FactPolicyVersionID, FactSetAsDefault, FactGroupName). Kept out of
	// RequestFacts, which the activity timeline and alert titles show.
	Facts map[string]string
	// RequestKeys: the sorted top-level requestParameters keys of an
	// sts:AssumeRole (never their values); nil when the record has none.
	// The poll exclusion (services/agent_poll_exclusion.go, AS-369) admits
	// only roleArn, roleSessionName and durationSeconds: a session policy,
	// tags, a source identity or an external id is never excluded.
	RequestKeys []string
	// AdminConditions: the parse of a conditional administrative grant's
	// conditions (pinned principal ARNs in memory only); EscalationReachable:
	// the IAM escalation actions an administrative NotAction leaves
	// reachable. Tracking only (tracking/4).
	AdminConditions     *AdminConditions
	EscalationReachable []string
}

// setShadowFact sets the tracking-only fact k (empty values are skipped).
func setShadowFact(e *Event, k, v string) {
	if v == "" {
		return
	}
	if e.Shadow.Facts == nil {
		e.Shadow.Facts = map[string]string{}
	}
	e.Shadow.Facts[k] = v
}

// setShadowFacts fills e.Shadow from the request (before redaction; the
// values are never stored).
func setShadowFacts(e *Event, req map[string]json.RawMessage) {
	if len(req) == 0 {
		return
	}
	str := func(k string) string { return strings.TrimSpace(rawString(req[k])) }
	switch e.EventSource {
	case "cloudformation.amazonaws.com":
		e.Shadow.StackName = str("stackName")
		if e.Shadow.StackName == "" {
			e.Shadow.StackName = str("stackSetName")
		}
	case "events.amazonaws.com":
		e.Shadow.ResourceName = str("name")
		if e.Shadow.ResourceName == "" {
			e.Shadow.ResourceName = str("rule")
		}
	case "guardduty.amazonaws.com":
		e.Shadow.ResourceName = str("detectorId")
	case "sts.amazonaws.com":
		if e.EventName == "AssumeRole" {
			keys := make([]string, 0, len(req))
			for k := range req {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			e.Shadow.RequestKeys = keys
		}
	case "iam.amazonaws.com":
		switch e.EventName {
		case "CreateRole":
			e.Shadow.PolicyShape = PolicyShape(req["assumeRolePolicyDocument"])
		case "UpdateAssumeRolePolicy", "PutRolePolicy":
			e.Shadow.PolicyShape = PolicyShape(req["policyDocument"])
		}
	}
}

// PolicyShape is a policy document's statements in canonical form
// (CanonicalPolicyStatement), sorted; nil when unreadable or empty.
func PolicyShape(raw json.RawMessage) []string {
	stmts, ok := policyStatements(raw)
	if !ok || len(stmts) == 0 {
		return nil
	}
	out := make([]string, 0, len(stmts))
	for _, st := range stmts {
		var principals []string
		notPrincipal := false
		for _, k := range []string{"Principal", "NotPrincipal"} {
			v, has := st[k]
			if !has {
				continue
			}
			if k == "NotPrincipal" {
				notPrincipal = true
			}
			if rawString(v) == "*" {
				principals = append(principals, "*")
				continue
			}
			var m map[string]json.RawMessage
			if json.Unmarshal(v, &m) != nil {
				return nil // a principal we cannot read: no shape
			}
			for kind, vals := range m {
				for _, s := range jsonScalars(vals) {
					principals = append(principals, strings.ToLower(kind)+":"+s)
				}
			}
		}
		var conds []string
		if c, has := st["Condition"]; has {
			var ops map[string]map[string]json.RawMessage
			if json.Unmarshal(c, &ops) != nil {
				return nil
			}
			for op, keys := range ops {
				for key, vals := range keys {
					conds = append(conds, ConditionEntry(op, key, jsonScalars(vals)))
				}
			}
		}
		out = append(out, CanonicalPolicyStatement(rawString(st["Effect"]),
			jsonScalars(st["Action"]), jsonScalars(st["NotAction"]),
			jsonScalars(st["Resource"]), jsonScalars(st["NotResource"]),
			principals, notPrincipal, conds))
	}
	sort.Strings(out)
	return out
}

// ConditionEntry is one condition as CanonicalPolicyStatement takes it:
// operator, key (case-insensitive in IAM, so lower-cased) and the sorted
// values.
func ConditionEntry(op, key string, values []string) string {
	vs := append([]string(nil), values...)
	sort.Strings(vs)
	return strings.TrimSpace(op) + "|" + strings.ToLower(strings.TrimSpace(key)) + "|" + strings.Join(vs, ",")
}

// CanonicalPolicyStatement is one statement as a comparable string: effect,
// actions and not-actions (lower case), resources and not-resources,
// principals ("<kind>:<value>", "*"), whether they are a NotPrincipal, and
// conditions (ConditionEntry); every list sorted. Two statements grant the
// same thing exactly when their canonical strings are equal (the Sid and
// the order of statements and values do not count).
func CanonicalPolicyStatement(effect string, actions, notActions, resources, notResources, principals []string,
	notPrincipal bool, conditions []string) string {
	lower := func(vs []string) []string {
		out := make([]string, 0, len(vs))
		for _, v := range vs {
			out = append(out, strings.ToLower(strings.TrimSpace(v)))
		}
		return out
	}
	join := func(vs []string) string {
		vs = append([]string(nil), vs...)
		for i := range vs {
			vs[i] = strings.TrimSpace(vs[i])
		}
		sort.Strings(vs)
		return strings.Join(vs, ",")
	}
	np := "0"
	if notPrincipal {
		np = "1"
	}
	return "effect=" + strings.TrimSpace(effect) + ";action=" + join(lower(actions)) + ";notaction=" + join(lower(notActions)) +
		";resource=" + join(resources) + ";notresource=" + join(notResources) + ";principal=" + join(principals) +
		";notprincipal=" + np + ";condition=" + strings.Join(sortedCopy(conditions), "&")
}

func sortedCopy(vs []string) []string {
	out := append([]string(nil), vs...)
	sort.Strings(out)
	return out
}

// jsonScalars is v as strings: a string, a number or a boolean, or a list of
// them (a JSON value of any other shape gives its raw text, which matches
// nothing a template expects).
func jsonScalars(v json.RawMessage) []string {
	if len(v) == 0 {
		return nil
	}
	var list []json.RawMessage
	if json.Unmarshal(v, &list) == nil {
		var out []string
		for _, x := range list {
			out = append(out, jsonScalars(x)...)
		}
		return out
	}
	var s string
	if json.Unmarshal(v, &s) == nil {
		return []string{s}
	}
	return []string{strings.TrimSpace(string(v))}
}
