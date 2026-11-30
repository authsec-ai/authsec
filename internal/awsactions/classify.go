// Package awsactions classifies IAM actions (SPEC-authsec-iga-backend.md
// §6.3, C3): every permission gets exactly one class -- read, write, delete,
// permissions (IAM, policy and trust changes), credentials (creates keys,
// tokens or passwords) or unknown. It never guesses read: an action no source
// knows is unknown.
//
// Two sources, both offline (nothing is fetched at runtime):
//
//   - the AWS service reference's access-level annotations, vendored per
//     service in servicereference.tsv by gen/main.go (DECISION C3-4): IsWrite
//     or IsTaggingOnly -> write, IsPermissionManagement -> permissions, IsList
//     or none -> read; a write whose name starts with a destructive verb
//     (Delete, BatchDelete, Terminate, Purge, Destroy) -> delete;
//   - curated lists (curated.go): the access-policy types' lists from
//     internal/igagov, and hand lists for credentials, permissions and deletes
//     the reference cannot express.
//
// One class per action (DECISION C3-3): the highest-risk class any source
// gives it, in the order read < write < delete < permissions < credentials.
// A pattern (s3:Get*, s3:*, *) gets the highest class of the vendored and
// curated actions it matches; a pattern that matches nothing known is
// unknown. A wildcard on a service that is not vendored is unknown too: the
// actions it covers cannot be listed, so no class is claimed.
package awsactions

import (
	"strings"
)

// Class is an action's class.
type Class string

// The classes (§6.3).
const (
	ClassUnknown     Class = "unknown"
	ClassRead        Class = "read"
	ClassWrite       Class = "write"
	ClassDelete      Class = "delete"
	ClassPermissions Class = "permissions"
	ClassCredentials Class = "credentials"
)

// Classes lists every class, lowest risk first (unknown, then read through
// credentials).
var Classes = []Class{ClassUnknown, ClassRead, ClassWrite, ClassDelete, ClassPermissions, ClassCredentials}

func rank(c Class) int {
	switch c {
	case ClassRead:
		return 1
	case ClassWrite:
		return 2
	case ClassDelete:
		return 3
	case ClassPermissions:
		return 4
	case ClassCredentials:
		return 5
	}
	return 0
}

// Higher reports whether a is a higher-risk class than b.
func Higher(a, b Class) bool { return rank(a) > rank(b) }

// Max is the higher-risk of a and b.
func Max(a, b Class) Class {
	if rank(a) >= rank(b) {
		if a == "" {
			return ClassUnknown
		}
		return a
	}
	return b
}

// Highlighted reports whether a class is one the console highlights: anything
// that changes state, data or access (write, delete, permissions,
// credentials).
func Highlighted(c Class) bool { return rank(c) >= rank(ClassWrite) }

// Result is the classification of one action or pattern.
type Result struct {
	// Action is the action or pattern as given.
	Action string `json:"action"`
	Class  Class  `json:"class"`
	// Source says what decided the class: service_reference, curated, both,
	// or none (unknown).
	Source string `json:"source"`
	// Matched is how many known actions the pattern covers (1 for an exact
	// known action; 0 when unknown).
	Matched int `json:"matched"`
}

const (
	sourceReference = "service_reference"
	sourceCurated   = "curated"
	sourceBoth      = "service_reference+curated"
	sourceNone      = "none"
)

// destructiveVerbs make a write a delete (DECISION C3-3).
var destructiveVerbs = []string{"delete", "batchdelete", "terminate", "purge", "destroy"}

func referenceClass(name string, f refFlags) Class {
	switch {
	case f.permissions:
		return ClassPermissions
	case f.write || f.tagging:
		lower := strings.ToLower(name)
		for _, v := range destructiveVerbs {
			if strings.HasPrefix(lower, v) {
				return ClassDelete
			}
		}
		return ClassWrite
	default:
		// IsList or no annotation: AWS's own Read and List levels.
		return ClassRead
	}
}

// splitAction splits "service:action". ok is false for anything else except
// the bare "*".
func splitAction(a string) (svc, act string, ok bool) {
	a = strings.TrimSpace(a)
	if a == "*" {
		return "*", "*", true
	}
	svc, act, ok = strings.Cut(a, ":")
	if !ok || svc == "" || act == "" {
		return "", "", false
	}
	return strings.ToLower(svc), act, true
}

// Classify returns the class of one IAM action or action pattern.
func Classify(action string) Result {
	return classifyOn(action, "")
}

// ClassifyOn classifies a pattern as it applies to ONE service -- what a
// statement's Action means for a resource of that service (s3:* or * on an S3
// bucket covers only S3's actions there). ok is false when the pattern cannot
// name any action of the service.
func ClassifyOn(action, service string) (Result, bool) {
	svc, _, ok := splitAction(action)
	service = strings.ToLower(service)
	if !ok || service == "" {
		return Result{Action: action, Class: ClassUnknown, Source: sourceNone}, false
	}
	if !Match(svc, service) {
		return Result{Action: action, Class: ClassUnknown, Source: sourceNone}, false
	}
	return classifyOn(action, service), true
}

func classifyOn(action, only string) Result {
	out := Result{Action: action, Class: ClassUnknown, Source: sourceNone}
	svcPat, actPat, ok := splitAction(action)
	if !ok {
		return out
	}
	ref, cur := reference(), curatedClasses()
	wild := strings.ContainsAny(svcPat, "*?") || strings.ContainsAny(actPat, "*?")
	fromRef, fromCur := false, false
	consider := func(key string, c Class, isRef bool) {
		out.Matched++
		if rank(c) > rank(out.Class) {
			out.Class = c
		}
		if isRef {
			fromRef = true
		} else {
			fromCur = true
		}
	}
	if !wild {
		key := svcPat + ":" + strings.ToLower(actPat)
		if only != "" && svcPat != only {
			return out
		}
		matched := false
		if f, ok := ref.index[key]; ok {
			consider(key, referenceClass(actPat, f), true)
			matched = true
		}
		if c, ok := cur.class[key]; ok {
			if matched {
				out.Matched-- // one action, two sources
			}
			consider(key, c, false)
		}
		out.Source = sourceOf(fromRef, fromCur)
		return out
	}
	// A pattern: every known action it matches, restricted to `only`.
	seen := map[string]bool{}
	for svc, acts := range ref.byService {
		if (only != "" && svc != only) || !Match(svcPat, svc) {
			continue
		}
		for _, a := range acts {
			if Match(actPat, a.name) {
				key := svc + ":" + strings.ToLower(a.name)
				seen[key] = true
				consider(key, referenceClass(a.name, a.flags), true)
			}
		}
	}
	for key, c := range cur.class {
		svc, act, _ := strings.Cut(key, ":")
		if (only != "" && svc != only) || !Match(svcPat, svc) || !Match(actPat, act) {
			continue
		}
		if seen[key] {
			out.Matched-- // counted once
		}
		if !Vendored(svc) && !strings.ContainsAny(svcPat, "*?") {
			// A wildcard over an unvendored service: its actions cannot be
			// listed, so a partial curated match claims no class.
			continue
		}
		consider(key, c, false)
	}
	if svc := svcPat; !strings.ContainsAny(svc, "*?") && !Vendored(svc) {
		out.Class, out.Matched, fromRef, fromCur = ClassUnknown, 0, false, false
	}
	if out.Matched <= 0 {
		out.Class, out.Matched, fromRef, fromCur = ClassUnknown, 0, false, false
	}
	out.Source = sourceOf(fromRef, fromCur)
	return out
}

func sourceOf(ref, cur bool) string {
	switch {
	case ref && cur:
		return sourceBoth
	case ref:
		return sourceReference
	case cur:
		return sourceCurated
	}
	return sourceNone
}

// ClassifyExcept classifies a NotAction statement as it applies to one
// service: everything of the service the NotAction patterns do not name.
// service "*" (a NotAction statement on "*") is every vendored service. An
// unvendored service is unknown: what is left of it cannot be listed.
func ClassifyExcept(service string, notActions []string) Result {
	service = strings.ToLower(strings.TrimSpace(service))
	out := Result{Action: "NotAction:" + strings.Join(notActions, ","), Class: ClassUnknown, Source: sourceNone}
	ref, cur := reference(), curatedClasses()
	excluded := func(key string) bool {
		for _, n := range notActions {
			if Matches(n, key) {
				return true
			}
		}
		return false
	}
	fromRef, fromCur := false, false
	for svc, acts := range ref.byService {
		if service != "*" && svc != service {
			continue
		}
		for _, a := range acts {
			key := svc + ":" + strings.ToLower(a.name)
			if excluded(key) {
				continue
			}
			c := referenceClass(a.name, a.flags)
			if cc, ok := cur.class[key]; ok && rank(cc) > rank(c) {
				c, fromCur = cc, true
			}
			out.Matched++
			fromRef = true
			if rank(c) > rank(out.Class) {
				out.Class = c
			}
		}
	}
	if out.Matched == 0 {
		out.Class = ClassUnknown
	}
	out.Source = sourceOf(fromRef, fromCur)
	return out
}

// Match reports whether an IAM glob (* any run, ? one character) matches s,
// case-insensitively, as IAM matches action names.
func Match(pattern, s string) bool {
	return globMatch(strings.ToLower(pattern), strings.ToLower(s))
}

// MatchARN reports whether an IAM Resource glob matches an ARN. ARN matching
// is case-sensitive in IAM.
func MatchARN(pattern, arn string) bool { return globMatch(pattern, arn) }

// Matches reports whether an action pattern ("s3:Get*", "*") covers a
// concrete "service:action".
func Matches(pattern, action string) bool {
	ps, pa, ok := splitAction(pattern)
	if !ok {
		return false
	}
	as, aa, ok := splitAction(action)
	if !ok {
		return false
	}
	if ps == "*" && pa == "*" {
		return true
	}
	return Match(ps, as) && Match(pa, aa)
}

// Covers reports how a pattern relates to another pattern: all when every
// action the inner pattern names is matched by outer (outer is "*", the same
// pattern, or a service wildcard over the inner's service), some when they
// may overlap, none when they cannot. It is a conservative reading used to
// state explicit denies (a deny "covers all" only when that is certain).
func Covers(outer, inner string) string {
	os, oa, ok1 := splitAction(outer)
	is, ia, ok2 := splitAction(inner)
	if !ok1 || !ok2 {
		return "none"
	}
	if os == "*" && oa == "*" {
		return "all"
	}
	innerWild := strings.ContainsAny(is, "*?") || strings.ContainsAny(ia, "*?")
	if !innerWild {
		if Match(os, is) && Match(oa, ia) {
			return "all"
		}
		return "none"
	}
	if strings.EqualFold(outer, inner) {
		return "all"
	}
	if !strings.ContainsAny(is, "*?") && Match(os, is) && oa == "*" {
		return "all"
	}
	// Overlap is possible when the service parts can meet and the action
	// parts share a literal prefix.
	if !(Match(os, is) || Match(is, os) || strings.ContainsAny(os, "*?") || strings.ContainsAny(is, "*?")) {
		return "none"
	}
	if prefixesMeet(strings.ToLower(oa), strings.ToLower(ia)) {
		return "some"
	}
	return "none"
}

func prefixesMeet(a, b string) bool {
	pa, pb := literalPrefix(a), literalPrefix(b)
	return strings.HasPrefix(pa, pb) || strings.HasPrefix(pb, pa)
}

func literalPrefix(p string) string {
	if i := strings.IndexAny(p, "*?"); i >= 0 {
		return p[:i]
	}
	return p
}

// globMatch is IAM's wildcard match: * any run (also across ":" and "/"),
// ? exactly one character. Iterative, no backtracking blow-up.
func globMatch(p, s string) bool {
	pi, si := 0, 0
	star, mark := -1, 0
	for si < len(s) {
		switch {
		case pi < len(p) && (p[pi] == '?' || p[pi] == s[si]):
			pi++
			si++
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, si
			pi++
		case star >= 0:
			pi = star + 1
			mark++
			si = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// ServiceOfARN is the service segment of an ARN ("s3" of arn:aws:s3:::b), or
// "" for anything that is not an ARN.
func ServiceOfARN(arn string) string {
	parts := strings.SplitN(arn, ":", 4)
	if len(parts) < 4 || parts[0] != "arn" {
		return ""
	}
	return strings.ToLower(parts[2])
}
