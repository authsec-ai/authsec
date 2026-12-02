package services

import (
	"path"
	"strings"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
)

// The exposure reach FALLBACK's evaluation (exposure_reach.go), used when
// C3's reach service has no answer for an identity (B3-2: the graph has no
// row for it, or its read is unavailable). C3's service is installed at
// boot (InstallSecOpsWiring -> installSecOpsBatch3Wiring ->
// SetExposureReachSource(NewC3ExposureReachSource)) and wins wherever it
// answers.
//
// DECISION N3-6 (PR #114 review §2: "the fallback ignores denies and
// boundaries"; replaces C6-7's "denies and boundaries are not evaluated"):
// the fallback now evaluates, from the stored policy documents
// (cloud_policy via cloud_policy_attachment):
//   - explicit Deny statements of the identity's own, its groups' and its
//     permissions boundary's documents. A deny without a Condition removes
//     an allowed action on a resource when it covers BOTH (its Action /
//     NotAction covers the whole allowed action pattern, its Resource /
//     NotResource the whole resource pattern): a deny narrower than the
//     grant leaves the grant (it may still reach part of it). A conditional
//     deny is not applied (it may not hold) and the reach says so.
//   - the permissions boundary (attachment kind 'boundary'): an allowed
//     action survives only where a boundary Allow statement covers it (the
//     narrower of the two action patterns is what remains) on an
//     overlapping resource; a crown jewel only where a boundary statement's
//     resource matches its ARN. A conditional boundary Allow counts as
//     allowing (stated). A boundary whose document was not collected or
//     cannot be parsed makes the identity's reach UNKNOWN (Known=false):
//     reporting the unbounded grants instead would claim more than the
//     boundary lets through.
// SCPs are not collected here and conditions are not evaluated: the result
// remains a configured path, an over-approximation in exactly those two
// respects, and the notes say so.

// fallbackPolicy is one policy document an identity holds.
type fallbackPolicy struct {
	Path     string // "policy <name>", "group <g> policy <name>", "boundary <name>"
	Boundary bool
	Document string // "" when not collected
}

// fallbackJewel is a crown jewel of the workspace.
type fallbackJewel struct {
	NativeID string
	Name     string
}

type fallbackStmt struct {
	awsdiscovery.PolicyStatement
	path string
}

// globCovers reports whether IAM pattern p covers every string pattern q
// matches (q's own wildcards read literally, so a narrower or equal pattern
// is covered and a wider one is not). Actions compare case-insensitively.
func globCovers(p, q string, fold bool) bool {
	if p == "*" {
		return true
	}
	if fold {
		p, q = strings.ToLower(p), strings.ToLower(q)
	}
	ok, err := path.Match(strings.ReplaceAll(p, "/", "\x00"), strings.ReplaceAll(q, "/", "\x00"))
	return err == nil && ok
}

// fallbackActionIn: the part of allowed action a inside statement st's
// action set ("" none): a when st covers it, st's narrower pattern when a
// covers it.
func fallbackActionIn(st awsdiscovery.PolicyStatement, a string) []string {
	if len(st.NotActions) > 0 {
		for _, na := range st.NotActions {
			if globCovers(na, a, true) || globCovers(a, na, true) {
				return nil // overlaps an excluded action: not wholly inside
			}
		}
		return []string{a}
	}
	var out []string
	for _, sa := range st.Actions {
		switch {
		case globCovers(sa, a, true):
			return []string{a}
		case globCovers(a, sa, true):
			out = append(out, sa)
		}
	}
	return out
}

// fallbackDenyCovers reports whether deny statement d removes action a on
// resource pattern res (both wholly covered; DECISION N3-6).
func fallbackDenyCovers(d awsdiscovery.PolicyStatement, a, res string) bool {
	acts := fallbackActionIn(d, a)
	if len(acts) != 1 || acts[0] != a {
		return false
	}
	if len(d.NotResources) > 0 {
		for _, nr := range d.NotResources {
			if globCovers(nr, res, false) || globCovers(res, nr, false) {
				return false
			}
		}
		return true
	}
	if d.Unbounded() {
		return true
	}
	for _, r := range d.Resources {
		if globCovers(r, res, false) {
			return true
		}
	}
	return false
}

// fallbackIdentityReach evaluates one identity's documents (DECISION N3-6).
func fallbackIdentityReach(pols []fallbackPolicy, jewels []fallbackJewel) ExposureReach {
	notes := map[string]bool{
		"SCPs are not evaluated by the fallback": true,
	}
	var allows, denies, bounds []fallbackStmt
	hasBoundary, boundaryUnknown := false, ""
	for _, p := range pols {
		if p.Boundary {
			hasBoundary = true
		}
		if strings.TrimSpace(p.Document) == "" {
			if p.Boundary {
				boundaryUnknown = "the permissions boundary's document was not collected (" + p.Path + ")"
			}
			continue
		}
		stmts, _, err := awsdiscovery.ParsePolicyDocument(p.Document)
		if err != nil {
			if p.Boundary {
				boundaryUnknown = "the permissions boundary's document could not be parsed (" + p.Path + ")"
				continue
			}
			notes["a policy document could not be parsed: "+p.Path] = true
			continue
		}
		for _, st := range stmts {
			s := fallbackStmt{PolicyStatement: st, path: p.Path}
			switch {
			case st.Effect == "deny" && st.Condition != "":
				notes["conditional denies are not applied (the reach may be wider than what is effective)"] = true
			case st.Effect == "deny":
				denies = append(denies, s)
			case st.Effect == "allow" && p.Boundary:
				if st.Condition != "" {
					notes["conditional permissions boundary statements count as allowing"] = true
				}
				bounds = append(bounds, s)
			case st.Effect == "allow":
				allows = append(allows, s)
			}
		}
	}
	empty := ExposureReach{Source: ExposureReachFallbackName, Statement: reachStatement, Classes: []string{},
		Resources: []ExposureReachResource{}, CrownJewels: []ExposureReachResource{}}
	if boundaryUnknown != "" {
		empty.Known = false
		empty.Notes = []string{boundaryUnknown + ": what the identity reaches is unknown"}
		return empty
	}
	denied := func(a, res string) bool {
		for _, d := range denies {
			if fallbackDenyCovers(d.PolicyStatement, a, res) {
				return true
			}
		}
		return false
	}
	// within: the parts of action a the boundary lets through on res (a
	// resource pattern, or a jewel's ARN when jewel).
	within := func(a, res string, jewel bool) []string {
		if !hasBoundary {
			return []string{a}
		}
		var out []string
		for _, b := range bounds {
			resOK := len(b.NotResources) > 0 || b.Unbounded()
			for _, r := range b.Resources {
				if (jewel && arnPatternMatch(r, res)) || (!jewel && (globCovers(r, res, false) || globCovers(res, r, false))) {
					resOK = true
				}
			}
			if resOK {
				out = append(out, fallbackActionIn(b.PolicyStatement, a)...)
			}
		}
		return out
	}
	classes := map[string]bool{}
	res := map[string]*ExposureReachResource{}
	jew := map[string]*ExposureReachResource{}
	removedDeny, removedBoundary := 0, 0
	for _, st := range allows {
		actions := st.Actions
		if len(st.NotActions) > 0 {
			actions = []string{"*"}
			notes["NotAction statements read as every class"] = true
		}
		if st.Condition != "" {
			notes["conditions are not evaluated"] = true
		}
		patterns := st.Resources
		if len(st.NotResources) > 0 || st.Unbounded() {
			patterns = []string{"*"}
		}
		for _, pat := range patterns {
			var eff []string
			for _, a := range actions {
				if denied(a, pat) {
					removedDeny++
					continue
				}
				in := within(a, pat, false)
				if len(in) == 0 {
					removedBoundary++
					continue
				}
				for _, x := range in {
					if !denied(x, pat) {
						eff = append(eff, x)
					}
				}
			}
			if len(eff) == 0 {
				continue
			}
			cl := fallbackClasses(eff)
			for _, c := range cl {
				classes[c] = true
			}
			r := res[pat]
			if r == nil {
				r = &ExposureReachResource{Ref: pat, Path: st.path}
				res[pat] = r
			}
			r.Classes = mergeClasses(r.Classes, cl)
			for _, j := range jewels {
				if !arnPatternMatch(pat, j.NativeID) || !actionsTouchService(eff, nil, j.NativeID) {
					continue
				}
				var jeff []string
				for _, a := range eff {
					// On a jewel only its service's actions apply: "*" is
					// "<service>:*" there, so a deny of the service covers it.
					a = fallbackActionOnService(a, j.NativeID)
					if denied(a, j.NativeID) {
						continue
					}
					for _, x := range within(a, j.NativeID, true) {
						if !denied(x, j.NativeID) && actionsTouchService([]string{x}, nil, j.NativeID) {
							jeff = append(jeff, x)
						}
					}
				}
				if len(jeff) == 0 {
					continue
				}
				jr := jew[j.NativeID]
				if jr == nil {
					jr = &ExposureReachResource{Ref: j.NativeID, Name: j.Name, CrownJewel: true, Path: st.path}
					jew[j.NativeID] = jr
				}
				jr.Classes = mergeClasses(jr.Classes, fallbackClasses(jeff))
			}
		}
	}
	if removedDeny > 0 {
		notes["grants an explicit deny covers are left out"] = true
	}
	if removedBoundary > 0 {
		notes["grants outside the permissions boundary are left out"] = true
	}
	if len(denies) > 0 {
		notes["explicit denies narrower than a grant leave the grant (it may still reach part of it)"] = true
	}
	r := empty
	r.Known = true
	r.Classes = sortedKeys(classes)
	for _, k := range sortedResKeys(res) {
		if len(r.Resources) == reachMaxResources {
			r.Truncated = true
			break
		}
		r.Resources = append(r.Resources, *res[k])
	}
	for _, k := range sortedResKeys(jew) {
		r.CrownJewels = append(r.CrownJewels, *jew[k])
	}
	r.Notes = sortedKeys(notes)
	return r
}

// fallbackActionOnService narrows action pattern a to the service of arn
// when a covers that whole service ("*", "s3:*" for an S3 ARN).
func fallbackActionOnService(a, arn string) string {
	parts := strings.SplitN(arn, ":", 4)
	if len(parts) < 3 || parts[2] == "" {
		return a
	}
	if svcAll := parts[2] + ":*"; globCovers(a, svcAll, true) {
		return svcAll
	}
	return a
}

func fallbackClasses(actions []string) []string {
	set := map[string]bool{}
	for _, a := range actions {
		for _, c := range classifyActionFallback(a) {
			set[c] = true
		}
	}
	return sortedKeys(set)
}
