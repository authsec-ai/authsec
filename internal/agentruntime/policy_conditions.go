package agentruntime

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"
	"time"
)

/* policy_conditions.go: what the Condition of an administrative grant
   restricts (tracking/4, Aditya 2026-12-22, AS-365). A condition alone never
   lowers a grant: each KEY is classified and evaluated. What leaves this file
   for storage is only names: the key (tag suffixes masked), the operator as
   written (ForAnyValue/ForAllValues/IfExists included), a classification, an
   evaluation and a fixed sanitised sentence. Condition values (IP ranges,
   ARNs, account ids, tags, org ids, times) are read in memory and dropped;
   pinned principal ARNs are kept in memory only (never serialised) so the
   decision can look them up in the inventory.

   Evaluation per key (ConditionKey.Evaluation):
     readily_satisfiable      met by ordinary use: MFA, MFA age, TLS, a time
                              window, a requested region, ViaAWSService false
     not_evaluable            AuthSec cannot evaluate it now: network
                              (SourceIp, SourceVpc, SourceVpce, VpcSourceIp),
                              tags, Null, negated operators, wildcard
                              principal patterns, unknown keys
     restricts_unestablished  it would restrict, but who can satisfy it is not
                              established: a deployment context
                              (CalledVia*, ViaAWSService true: anyone allowed
                              to operate the service's stacks exercises the
                              grant through it), a source pin (SourceArn,
                              SourceAccount), a principal pin not yet resolved
     restricts_established    a principal pin (aws:PrincipalArn equal to
                              literal ARNs) whose every principal the decision
                              found inventoried with its drivers on record
                              (set by Settle's callback, never here)
     proven_impossible        the statement can never hold: a key required
                              present and absent, two equalities with no
                              common value, an equality wholly excluded by a
                              negation, an empty date window, or a principal
                              pin of literal ARNs none of which is the known
                              holder
   Per statement (every key must hold): proven_impossible, else
   restricts_established when a key is, else restricts_unestablished, else
   not_evaluable, else readily_satisfiable. Across conditional administrative
   statements (any one grants): the least restrictive. not_evaluable (cannot
   evaluate now) and proven_impossible (can never hold) are never merged. */

// Condition evaluations.
const (
	ConditionReadily                = "readily_satisfiable"
	ConditionNotEvaluable           = "not_evaluable"
	ConditionRestrictsUnestablished = "restricts_unestablished"
	ConditionRestrictsEstablished   = "restricts_established"
	ConditionProvenImpossible       = "proven_impossible"
)

// Results of a condition as a restriction of the grant.
const (
	ConditionResultEffective   = "effective"   // it does restrict the grant
	ConditionResultIneffective = "ineffective" // it does not restrict who can use the grant
	ConditionResultUnknown     = "unknown"
)

var conditionRank = map[string]int{ConditionReadily: 0, ConditionNotEvaluable: 1, ConditionRestrictsUnestablished: 2,
	ConditionRestrictsEstablished: 3, ConditionProvenImpossible: 4}

// PolicyHolder is the identity a document is attached to, when known (for
// aws:PrincipalArn): Kind role or user.
type PolicyHolder struct {
	Account, Kind, Name string
}

// ConditionKey is one condition key of a conditional administrative
// statement: names, classes and a fixed sentence only, never a value.
type ConditionKey struct {
	Statement      int    `json:"statement"`
	Key            string `json:"key"`
	Operator       string `json:"operator"`
	Classification string `json:"classification"`
	Evaluation     string `json:"evaluation"`
	Reasoning      string `json:"reasoning"`
}

// ConditionVerdict is the settled judgement of a document's conditional
// administrative statements.
type ConditionVerdict struct {
	Evaluation string         `json:"evaluation"`
	Result     string         `json:"result"`
	Reason     string         `json:"reason"`
	Keys       []ConditionKey `json:"keys"`
}

type conditionStatement struct {
	keys       []ConditionKey
	impossible string   // reason code, "" when it can hold
	pins       []string // literal aws:PrincipalArn values (memory only)
	pinKeys    []int    // indexes of the principal pin keys
}

// AdminConditions is the parse of a document's conditional administrative
// statements. In memory only: its fields are unexported and never stored.
type AdminConditions struct {
	statements []conditionStatement
}

// Pins are the literal principal ARNs the statements pin (memory only).
func (a *AdminConditions) Pins() []string {
	if a == nil {
		return nil
	}
	var out []string
	for _, s := range a.statements {
		out = append(out, s.pins...)
	}
	return out
}

var (
	conditionKeyCalledVia  = map[string]bool{"aws:calledvia": true, "aws:calledviafirst": true, "aws:calledvialast": true}
	conditionKeyNetwork    = map[string]bool{"aws:sourceip": true, "aws:sourcevpc": true, "aws:sourcevpce": true, "aws:vpcsourceip": true}
	conditionKeyTag        = map[string]bool{"aws:principaltag": true, "aws:resourcetag": true, "aws:requesttag": true, "aws:tagkeys": true}
	conditionEqualityOps   = map[string]bool{"stringequals": true, "stringequalsignorecase": true, "arnequals": true, "bool": true, "numericequals": true}
	conditionPinOps        = map[string]bool{"stringequals": true, "stringequalsignorecase": true, "arnequals": true, "stringlike": true, "arnlike": true}
	conditionNegatedOps    = map[string]bool{"stringnotequals": true, "stringnotequalsignorecase": true, "arnnotequals": true, "stringnotlike": true, "arnnotlike": true, "numericnotequals": true}
	conditionNameRe        = regexp.MustCompile(`^[A-Za-z0-9:_./*-]{1,128}$`)
	conditionReadilyReason = map[string]string{
		"aws:multifactorauthpresent": "mfa",
		"aws:multifactorauthage":     "mfa_age",
		"aws:securetransport":        "secure_transport",
		"aws:currenttime":            "time_window",
		"aws:epochtime":              "time_window",
		"aws:requestedregion":        "requested_region",
	}
)

// conditionSentences are the fixed reasoning sentences by classification
// and evaluation (never a value).
var conditionSentences = map[string]string{
	"mfa|" + ConditionReadily:                                    "MFA condition: met by any MFA sign-in; it does not restrict administrative capability.",
	"mfa_age|" + ConditionReadily:                                "MFA age condition: met by a recent MFA sign-in; it does not restrict administrative capability.",
	"secure_transport|" + ConditionReadily:                       "TLS condition: met by every SDK and console call; it does not restrict administrative capability.",
	"time_window|" + ConditionReadily:                            "Time condition: met by acting inside the window; it does not restrict who can use the grant.",
	"requested_region|" + ConditionReadily:                       "Region condition: met by calling the named regions; it does not restrict who can use the grant.",
	"direct_call|" + ConditionReadily:                            "Service-call condition: met by calling AWS directly; it does not restrict who can use the grant.",
	"network|" + ConditionNotEvaluable:                           "Network condition: whether the caller can reach the named network is not known to AuthSec.",
	"tag|" + ConditionNotEvaluable:                               "Tag condition: the tag values at request time are not known to AuthSec.",
	"null_check|" + ConditionNotEvaluable:                        "Null condition: whether the key is present at request time is not known to AuthSec.",
	"negated|" + ConditionNotEvaluable:                           "Negated condition: it excludes named values; what remains is not known to AuthSec.",
	"principal_pattern|" + ConditionNotEvaluable:                 "Principal condition with a wildcard pattern: which principals match is not known to AuthSec.",
	"unknown_key|" + ConditionNotEvaluable:                       "Condition on a key AuthSec does not classify: it cannot be evaluated.",
	"deployment_context|" + ConditionRestrictsUnestablished:      "Deployment-context condition: anyone allowed to operate the named service can exercise the grant through it; who can drive it is not established.",
	"source_pin|" + ConditionRestrictsUnestablished:              "Source condition: limited to a named source; who can drive that source is not established.",
	"principal_pin|" + ConditionRestrictsUnestablished:           "Principal condition: limited to named principals, but AuthSec has not established who can act as them.",
	"principal_pin|" + ConditionRestrictsEstablished:             "Principal condition: limited to named principals, each inventoried before the event with who can act as it on record.",
	"contradiction|" + ConditionProvenImpossible:                 "Contradictory condition: the statement requires this key in ways that can never all hold.",
	"principal_pin_excludes_holder|" + ConditionProvenImpossible: "Principal condition: it names only principals other than the policy's holder, so the holder can never use the statement.",
}

// conditionTerm is one (operator, key) of a statement, values in memory only.
type conditionTerm struct {
	op, opName, set string // op: lower-cased base operator; opName: as written
	ifExists        bool
	key, keyName    string // lower-cased; as written with a tag suffix masked
	values          []string
}

// conditionTerms reads a Condition block.
func conditionTerms(raw json.RawMessage) ([]conditionTerm, bool) {
	var block map[string]map[string]json.RawMessage
	if json.Unmarshal(raw, &block) != nil {
		return nil, false
	}
	var out []conditionTerm
	for opName, keys := range block {
		op, set := opName, ""
		if i := strings.Index(op, ":"); i >= 0 {
			set, op = op[:i], op[i+1:]
		}
		lop := strings.ToLower(op)
		ifExists := strings.HasSuffix(lop, "ifexists")
		lop = strings.TrimSuffix(lop, "ifexists")
		for k, v := range keys {
			vals := rawStrings(v)
			if vals == nil {
				var arr []any
				if json.Unmarshal(v, &arr) == nil {
					for _, x := range arr {
						b, _ := json.Marshal(x)
						vals = append(vals, strings.Trim(string(b), `"`))
					}
				} else {
					vals = []string{strings.Trim(string(v), `"`)}
				}
			}
			name := k
			if i := strings.Index(name, "/"); i >= 0 {
				name = name[:i] + "/*"
			}
			out = append(out, conditionTerm{op: lop, opName: opName, set: strings.ToLower(set), ifExists: ifExists,
				key: strings.ToLower(k), keyName: name, values: vals})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].keyName != out[j].keyName {
			return out[i].keyName < out[j].keyName
		}
		return out[i].opName < out[j].opName
	})
	return out, true
}

// conditionTermClass is one key's classification and evaluation.
func conditionTermClass(t conditionTerm) (classification, evaluation string) {
	base := t.key
	if i := strings.Index(base, "/"); i >= 0 {
		base = base[:i]
	}
	wild := anyContains(t.values, "*", "?")
	switch {
	case t.op == "null":
		return "null_check", ConditionNotEvaluable
	case conditionNegatedOps[t.op]:
		return "negated", ConditionNotEvaluable
	case conditionReadilyReason[base] != "":
		return conditionReadilyReason[base], ConditionReadily
	case conditionKeyNetwork[base]:
		return "network", ConditionNotEvaluable
	case conditionKeyTag[base]:
		return "tag", ConditionNotEvaluable
	case conditionKeyCalledVia[base]:
		return "deployment_context", ConditionRestrictsUnestablished
	case base == "aws:viaawsservice" && t.op == "bool" && len(t.values) > 0 && allEqualFold(t.values, "true"):
		return "deployment_context", ConditionRestrictsUnestablished
	case base == "aws:viaawsservice" && t.op == "bool" && len(t.values) > 0 && allEqualFold(t.values, "false"):
		return "direct_call", ConditionReadily
	case base == "aws:principalarn" && conditionPinOps[t.op] && !wild && len(t.values) > 0 && t.set == "":
		return "principal_pin", ConditionRestrictsUnestablished
	case base == "aws:principalarn" && conditionPinOps[t.op]:
		return "principal_pattern", ConditionNotEvaluable
	case (base == "aws:sourcearn" || base == "aws:sourceaccount") && conditionPinOps[t.op] && !wild && len(t.values) > 0:
		return "source_pin", ConditionRestrictsUnestablished
	}
	return "unknown_key", ConditionNotEvaluable
}

func allEqualFold(vs []string, want string) bool {
	for _, v := range vs {
		if !strings.EqualFold(strings.TrimSpace(v), want) {
			return false
		}
	}
	return true
}

func anyContains(vs []string, subs ...string) bool {
	for _, v := range vs {
		for _, s := range subs {
			if strings.Contains(v, s) {
				return true
			}
		}
	}
	return false
}

func lowerSet(vs []string) map[string]bool {
	m := make(map[string]bool, len(vs))
	for _, v := range vs {
		m[strings.ToLower(strings.TrimSpace(v))] = true
	}
	return m
}

// conditionImpossible names why the statement's terms can never all hold
// (the key it concerns), or "".
func conditionImpossible(terms []conditionTerm, holder PolicyHolder) (reason, key string) {
	byKey := map[string][]conditionTerm{}
	var order []string
	for _, t := range terms {
		if t.set != "" { // multivalued keys: not reasoned about
			continue
		}
		if _, ok := byKey[t.key]; !ok {
			order = append(order, t.key)
		}
		byKey[t.key] = append(byKey[t.key], t)
	}
	for _, k := range order {
		ts := byKey[k]
		var absent, present bool
		var eqs []conditionTerm
		var negs []map[string]bool
		var after, before *time.Time
		for _, t := range ts {
			switch {
			case t.op == "null":
				if allEqualFold(t.values, "true") {
					absent = true
				}
			case conditionEqualityOps[t.op]:
				eqs = append(eqs, t)
			case t.op == "stringnotequals" || t.op == "stringnotequalsignorecase" || t.op == "arnnotequals":
				negs = append(negs, lowerSet(t.values))
			case strings.HasPrefix(t.op, "dategreaterthan") && len(t.values) == 1 && !t.ifExists:
				if at, err := time.Parse(time.RFC3339, t.values[0]); err == nil {
					after = &at
				}
			case strings.HasPrefix(t.op, "datelessthan") && len(t.values) == 1 && !t.ifExists:
				if at, err := time.Parse(time.RFC3339, t.values[0]); err == nil {
					before = &at
				}
			}
			if !t.ifExists && t.op != "null" && !conditionNegatedOps[t.op] {
				present = true
			}
		}
		if absent && present {
			return "required_present_and_absent", k
		}
		if after != nil && before != nil && !before.After(*after) {
			return "empty_date_window", k
		}
		for i := 0; i < len(eqs); i++ {
			for j := i + 1; j < len(eqs); j++ {
				a, b := lowerSet(eqs[i].values), lowerSet(eqs[j].values)
				common := false
				for v := range a {
					if b[v] {
						common = true
					}
				}
				if !common && (!eqs[i].ifExists || !eqs[j].ifExists) {
					return "no_common_value", k
				}
			}
		}
		for _, eq := range eqs {
			if eq.ifExists {
				continue
			}
			for _, n := range negs {
				all := true
				for v := range lowerSet(eq.values) {
					if !n[v] {
						all = false
					}
				}
				if all {
					return "value_excluded_by_negation", k
				}
			}
		}
		if k == "aws:principalarn" && holder.Name != "" && holder.Account != "" && (holder.Kind == "role" || holder.Kind == "user") {
			for _, eq := range eqs {
				if eq.ifExists || eq.op == "bool" || eq.op == "numericequals" || anyContains(eq.values, "*", "?") {
					continue
				}
				mayBe := false
				for _, v := range eq.values {
					v = strings.TrimSpace(v)
					if strings.Contains(v, ":iam::"+holder.Account+":"+holder.Kind+"/") && strings.HasSuffix(v, "/"+holder.Name) {
						mayBe = true
					}
				}
				if !mayBe {
					return "principal_pin_excludes_holder", k
				}
			}
		}
	}
	return "", ""
}

// AssessAdminConditions parses the conditions of a document's CONDITIONAL
// administrative statements (PolicyAdminConditional); nil when it has none
// or cannot be read.
func AssessAdminConditions(raw json.RawMessage, holder PolicyHolder) *AdminConditions {
	stmts, ok := policyStatements(raw)
	if !ok {
		return nil
	}
	denied := policyDeniedPatterns(stmts)
	out := &AdminConditions{}
	for _, st := range stmts {
		class, cond := policyAdminStatement(st, denied)
		if class != PolicyAdminConditional || !cond {
			continue
		}
		idx := len(out.statements)
		cs := conditionStatement{}
		terms, ok := conditionTerms(st["Condition"])
		if !ok || len(terms) == 0 {
			cs.keys = []ConditionKey{{Statement: idx, Key: "unreadable", Operator: "unreadable", Classification: "unknown_key",
				Evaluation: ConditionNotEvaluable, Reasoning: conditionSentences["unknown_key|"+ConditionNotEvaluable]}}
			out.statements = append(out.statements, cs)
			continue
		}
		why, whyKey := conditionImpossible(terms, holder)
		for _, t := range terms {
			cl, ev := conditionTermClass(t)
			k := ConditionKey{Statement: idx, Key: t.keyName, Operator: t.opName, Classification: cl, Evaluation: ev}
			if !conditionNameRe.MatchString(k.Key) {
				k.Key = "unrecognised"
			}
			if !conditionNameRe.MatchString(k.Operator) {
				k.Operator = "unrecognised"
			}
			if why != "" && t.key == whyKey {
				k.Evaluation = ConditionProvenImpossible
				if why == "principal_pin_excludes_holder" {
					k.Classification = why
				} else {
					k.Classification = "contradiction"
				}
			}
			k.Reasoning = conditionSentences[k.Classification+"|"+k.Evaluation]
			if cl == "principal_pin" && k.Evaluation == ConditionRestrictsUnestablished {
				cs.pins = append(cs.pins, t.values...)
				cs.pinKeys = append(cs.pinKeys, len(cs.keys))
			}
			cs.keys = append(cs.keys, k)
		}
		cs.impossible = why
		out.statements = append(out.statements, cs)
	}
	if len(out.statements) == 0 {
		return nil
	}
	return out
}

// Settle judges the statements: established reports whether every pinned
// principal of a statement is inventoried with who can act as it on record
// (nil: never). Names only in the verdict.
func (a *AdminConditions) Settle(established func(pins []string) bool) *ConditionVerdict {
	if a == nil {
		return nil
	}
	v := &ConditionVerdict{Keys: []ConditionKey{}}
	for _, s := range a.statements {
		keys := append([]ConditionKey(nil), s.keys...)
		if s.impossible == "" && len(s.pins) > 0 && established != nil && established(s.pins) {
			for _, i := range s.pinKeys {
				keys[i].Evaluation = ConditionRestrictsEstablished
				keys[i].Reasoning = conditionSentences["principal_pin|"+ConditionRestrictsEstablished]
			}
		}
		ev := ConditionReadily
		if s.impossible != "" {
			ev = ConditionProvenImpossible
		} else {
			for _, k := range keys {
				if conditionRank[k.Evaluation] > conditionRank[ev] {
					ev = k.Evaluation
				}
			}
		}
		if v.Evaluation == "" || conditionRank[ev] < conditionRank[v.Evaluation] {
			v.Evaluation = ev
		}
		v.Keys = append(v.Keys, keys...)
	}
	if len(v.Keys) > 32 {
		v.Keys = v.Keys[:32]
	}
	switch v.Evaluation {
	case ConditionProvenImpossible:
		v.Result, v.Reason = ConditionResultEffective, "Every conditional administrative statement can never hold: the condition prevents the administrative access."
	case ConditionRestrictsEstablished:
		v.Result, v.Reason = ConditionResultEffective, "The condition limits the administrative access to named principals AuthSec has inventoried with who can act as them."
	case ConditionReadily:
		v.Result, v.Reason = ConditionResultIneffective, "Every condition key is met by ordinary use: the condition does not restrict administrative capability."
	case ConditionRestrictsUnestablished:
		v.Result, v.Reason = ConditionResultUnknown, "The condition ties the access to a deployment context, source or principals, but who can drive it is not established."
	default:
		v.Result, v.Reason = ConditionResultUnknown, "At least one condition key cannot be evaluated by AuthSec, so whether the condition restricts the access is unknown."
	}
	return v
}
