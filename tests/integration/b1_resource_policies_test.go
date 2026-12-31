package integration

// B1 (SPEC-2026-12-28-iga-backend.md, AS-485): GET /resources/:id/policies --
// which statements could affect a resource, directly or through a pattern,
// with their holders -- through the REAL route table over graphs the REAL scan
// worker and projector built.
//
//   - exact only, "*", a prefix, overlapping selectors in one statement (one
//     statement, three matches), a policy variable;
//   - NotResource (an exclusion, never a deny; the implicit "*" of a
//     NotResource statement), NotAction (classified as it applies to S3, and
//     dropped when it excludes every S3 action), a conditional Deny (recorded,
//     never evaluated, holders only);
//   - one managed policy attached to three roles and a group (one statement,
//     four holders; the group not expanded);
//   - /access keeps its exact-only answer for the same resource;
//   - pagination with stable cursors bound to the resource, the filters and
//     the revision;
//   - forward/reverse pairing against /identities/:id/reach at one revision;
//   - a retired reference, a stale statement, missing account data (a denied
//     listing, an unconnected account), an anchor that is itself a pattern;
//   - two workspaces with similar names naming the same ARN: each sees only
//     its own, and the other's resource is 404.
//
// Needs IGA_TEST_DSN (skipped otherwise), like the rest of this package.

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/authsec-ai/authsec/services"
)

const b1Payroll = "arn:aws:s3:::b1-payroll"

// b1Lab is the matching fixture (see the package comment).
func b1Lab(t *testing.T, name string) (*p2Lab, *p2Account) {
	t.Helper()
	l := newP2Lab(t, name, true)
	a := l.account(accountA)
	return l, b1Fixture(t, a)
}

func b1Fixture(t *testing.T, a *p2Account) *p2Account {
	t.Helper()
	for i, r := range []string{"PayrollRole", "WideRole", "PrefixRole", "DenyRole", "ExclRole", "NotActRole",
		"IamRole", "MultiA", "MultiB", "MultiC", "VarRole"} {
		a.role(r, fmt.Sprintf("AROAB1%014d", i))
	}
	doc := func(stmts ...string) string {
		return `{"Version":"2012-10-17","Statement":[` + strings.Join(stmts, ",") + `]}`
	}
	exact := a.managed("B1ExactRead", doc(`{"Sid":"ExactRead","Effect":"Allow","Action":"s3:GetObject","Resource":"`+b1Payroll+`"}`))
	a.attach("PayrollRole", exact)
	a.attach("DenyRole", exact)
	a.attach("PayrollRole", a.managed("B1Other", doc(`{"Sid":"OtherRead","Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b1-other"}`)))
	a.attach("WideRole", a.managed("B1StarAll", doc(`{"Sid":"StarAll","Effect":"Allow","Action":"s3:*","Resource":"*"}`)))
	a.attach("PrefixRole", a.managed("B1PrefixRead", doc(`{"Sid":"PrefixRead","Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b1-pay*"}`)))
	a.attach("PrefixRole", a.managed("B1Overlap", doc(`{"Sid":"Overlap","Effect":"Allow","Action":"s3:ListBucket",`+
		`"Resource":["arn:aws:s3:::b1-pay*","`+b1Payroll+`","arn:aws:s3:::*"]}`)))
	a.attach("DenyRole", a.managed("B1Deny", doc(
		`{"Sid":"CondDeny","Effect":"Deny","Action":"s3:GetObject","Resource":"`+b1Payroll+`",`+
			`"Condition":{"Bool":{"aws:MultiFactorAuthPresent":"false"}}}`,
		`{"Sid":"WideDeny","Effect":"Deny","Action":"s3:PutBucketPolicy","Resource":"arn:aws:s3:::*"}`)))
	a.attach("ExclRole", a.managed("B1Except", doc(
		`{"Sid":"ExceptPay","Effect":"Allow","Action":"s3:*","NotResource":"arn:aws:s3:::b1-pay*"}`,
		`{"Sid":"ExceptOther","Effect":"Allow","Action":"s3:GetObject","NotResource":"arn:aws:s3:::b1-other"}`)))
	a.attach("NotActRole", a.managed("B1NotAction", doc(
		`{"Sid":"AllButDelete","Effect":"Allow","NotAction":"s3:DeleteObject","Resource":"arn:aws:s3:::*"}`,
		`{"Sid":"NoS3","Effect":"Allow","NotAction":"s3:*","Resource":"*"}`)))
	a.attach("IamRole", a.managed("B1IamOnly", doc(
		`{"Sid":"PassAny","Effect":"Allow","Action":"iam:PassRole","Resource":"*"}`,
		`{"Sid":"PassExact","Effect":"Allow","Action":"iam:PassRole","Resource":"`+b1Payroll+`"}`)))
	shared := a.managed("B1Shared", doc(`{"Sid":"SharedList","Effect":"Allow","Action":"s3:ListBucket","Resource":"arn:aws:s3:::b1-payroll*"}`))
	for _, r := range []string{"MultiA", "MultiB", "MultiC"} {
		a.attach(r, shared)
	}
	s3aUser(a, "pat", "AIDAB1PATPATPATPAT01")
	s3aGroup(a, "payops", "AGPAB1PAYOPSPAYOPS01")
	s3aGroupAttach(t, a, "payops", shared)
	s3aJoin(a, "pat", "payops")
	a.attach("VarRole", a.managed("B1Var", doc(`{"Sid":"VarRead","Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b1-${aws:username}"}`)))
	return a
}

// b1Lines renders /policies statements as
// category|basis|policy|sid|matches|holder names (sorted).
func b1Lines(items []any) []string {
	out := []string{}
	for _, it := range items {
		var hs []string
		for _, h := range digl(it, "holders") {
			hs = append(hs, digs(h, "name"))
		}
		sort.Strings(hs)
		out = append(out, strings.Join([]string{digs(it, "category"), digs(it, "basis"), digs(it, "policy", "name"),
			digs(it, "statement", "sid"), fmt.Sprint(len(digl(it, "matches"))), strings.Join(hs, ",")}, "|"))
	}
	return out
}

func b1Item(t *testing.T, items []any, sid string) any {
	t.Helper()
	for _, it := range items {
		if digs(it, "statement", "sid") == sid {
			return it
		}
	}
	t.Fatalf("no statement %q in %v", sid, b1Lines(items))
	return nil
}

func b1Has(xs []any, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

func b1JSON(v any) string { raw, _ := json.Marshal(v); return string(raw) }

// b1Want is the full answer for b1-payroll, in page order.
var b1Want = []string{
	"deny|exact|B1Deny|CondDeny|1|DenyRole",
	"deny|pattern|B1Deny|WideDeny|1|DenyRole",
	"allow|exact|B1ExactRead|ExactRead|1|DenyRole,PayrollRole",
	"allow|exact|B1IamOnly|PassExact|1|IamRole",
	"allow|exact|B1Overlap|Overlap|3|PrefixRole",
	"allow|pattern|B1Except|ExceptOther|1|ExclRole",
	"allow|pattern|B1NotAction|AllButDelete|1|NotActRole",
	"allow|pattern|B1PrefixRead|PrefixRead|1|PrefixRole",
	"allow|pattern|B1Shared|SharedList|1|MultiA,MultiB,MultiC,payops",
	"allow|pattern|B1StarAll|StarAll|1|WideRole",
	"allow|policy_variable|B1Var|VarRead|1|VarRole",
	"exclusion|pattern|B1Except|ExceptPay|2|ExclRole",
}

func TestB1ResourcePoliciesMatching(t *testing.T) {
	l, a := b1Lab(t, "b1-rp-matching")
	l.scanAndProject(a)
	api := l.api()
	payroll := rdetailResource(t, l, b1Payroll)
	if perm := api.requiredPermission("GET", "/resources/"+payroll+"/policies"); perm != "iga:read" {
		t.Errorf("/resources/:id/policies demands %q, want iga:read", perm)
	}

	// /access is unchanged: exact references only, grants by holder.
	acc := rdetailGet(t, api, "/resources/"+payroll+"/access")
	wantAccess := []string{
		"DenyRole|B1ExactRead|ExactRead|-|current",
		"IamRole|B1IamOnly|PassExact|-|current",
		"PayrollRole|B1ExactRead|ExactRead|-|current",
		"PrefixRole|B1Overlap|Overlap|-|current",
	}
	if got := rdetailLines(digl(acc, "data", "access")); strings.Join(got, "\n") != strings.Join(wantAccess, "\n") {
		t.Errorf("/access =\n%s\nwant the exact-only rows\n%s", strings.Join(got, "\n"), strings.Join(wantAccess, "\n"))
	}
	if num(acc, "meta", "total") != 4 {
		t.Errorf("/access total = %v, want 4 holders", dig(acc, "meta", "total"))
	}
	if got := rdetailRestrictionLines(digl(acc, "data", "deny_statements_naming")); len(got) != 1 || !strings.HasPrefix(got[0], "B1Deny|CondDeny|") {
		t.Errorf("/access deny_statements_naming = %v, want only the exact CondDeny", got)
	}

	body := rdetailGet(t, api, "/resources/"+payroll+"/policies")
	items := digl(body, "data", "statements")
	if got := b1Lines(items); strings.Join(got, "\n") != strings.Join(b1Want, "\n") {
		t.Fatalf("/policies =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(b1Want, "\n"))
	}
	d := dig(body, "data")
	if digs(d, "claim") != "could_affect" || digs(d, "resource", "ref") != payroll || digs(d, "resource", "text") != b1Payroll ||
		dig(d, "resource", "patterns_matched") != true || dig(d, "truncated") != nil {
		t.Errorf("header = claim %v resource %s truncated %v", dig(d, "claim"), b1JSON(dig(d, "resource")), dig(d, "truncated"))
	}
	sum := dig(d, "summary")
	for path, want := range map[string]int64{
		"statements.total": 12, "statements.allow": 9, "statements.deny": 2, "statements.exclusion": 1,
		"statements.exact": 4, "statements.pattern": 8, "matches": 15, "not_applicable": 2,
		"holders.total": 12, "holders.allow": 12, "holders.deny": 1,
	} {
		p := []any{}
		for _, s := range strings.Split(path, ".") {
			p = append(p, s)
		}
		if num(sum, append(p, "value")...) != want || dig(sum, append(p, "exact")...) != true {
			t.Errorf("summary.%s = %s, want {%d, exact}", path, b1JSON(dig(sum, p...)), want)
		}
	}
	m := dig(body, "meta")
	if num(m, "total") != 12 || dig(m, "total_known") != true || dig(m, "next_cursor") != nil || num(m, "rev") != 1 {
		t.Errorf("meta = %s, want total 12 statements, no next page, rev 1", b1JSON(m))
	}

	// Overlapping selectors: one statement, every match kept as evidence.
	ov := b1Item(t, items, "Overlap")
	var ovm []string
	for _, x := range digl(ov, "matches") {
		ovm = append(ovm, digs(x, "basis")+":"+digs(x, "expression")+":"+digs(x, "mode"))
	}
	sort.Strings(ovm)
	if want := "exact:" + b1Payroll + ":resource,pattern:arn:aws:s3:::*:resource,pattern:arn:aws:s3:::b1-pay*:resource"; strings.Join(ovm, ",") != want {
		t.Errorf("Overlap matches = %v, want %s", ovm, want)
	}
	// The conditional Deny: recorded, not evaluated, holders only.
	cd := b1Item(t, items, "CondDeny")
	if dig(cd, "conditions", "conditional") != true || dig(cd, "conditions", "evaluated") != false ||
		!strings.Contains(b1JSON(dig(cd, "conditions", "condition")), "aws:MultiFactorAuthPresent") ||
		digs(cd, "applies_to") != "holders_only" || digs(cd, "effect") != "deny" ||
		!b1Has(digl(cd, "limitations"), "deny_applies_to_holders_only") || !b1Has(digl(cd, "limitations"), "conditions_not_evaluated") {
		t.Errorf("CondDeny = %s, want its condition verbatim, unevaluated, applying to its holders only", b1JSON(cd))
	}
	// NotResource is an exclusion, never a deny.
	ex := b1Item(t, items, "ExceptPay")
	if digs(ex, "effect") != "allow" || digs(ex, "category") != "exclusion" ||
		b1JSON(dig(ex, "exclusions", "not_resource")) != `[{"excludes_this":true,"expression":"arn:aws:s3:::b1-pay*"}]` ||
		!b1Has(digl(ex, "limitations"), "exclusion_is_not_deny") {
		t.Errorf("ExceptPay = %s, want an Allow listed as an exclusion through its NotResource", b1JSON(ex))
	}
	eo := b1Item(t, items, "ExceptOther")
	if dig(eo, "matches", 0, "implicit") != true || digs(eo, "matches", 0, "expression") != "*" ||
		b1JSON(dig(eo, "exclusions", "not_resource")) != `[{"excludes_this":false,"expression":"arn:aws:s3:::b1-other"}]` {
		t.Errorf("ExceptOther = %s, want the implicit \"*\" match and its NotResource that does not exclude b1-payroll", b1JSON(eo))
	}
	// NotAction: classified as it applies to S3.
	na := b1Item(t, items, "AllButDelete")
	if digs(na, "action_scope", "mode") != "not_actions" || dig(na, "action_scope", "applies") != true ||
		digs(na, "action_scope", "service") != "s3" || b1JSON(dig(na, "exclusions", "not_action")) != `["s3:DeleteObject"]` ||
		!strings.HasPrefix(digs(na, "action_scope", "actions", 0, "action"), "NotAction:") {
		t.Errorf("AllButDelete = %s, want not_actions applying to S3", b1JSON(na))
	}
	// A direct statement whose actions cannot touch S3 is still listed, marked.
	pe := b1Item(t, items, "PassExact")
	if dig(pe, "action_scope", "applies") != false || !b1Has(digl(pe, "limitations"), "actions_not_applicable_to_resource") {
		t.Errorf("PassExact = %s, want applies false", b1JSON(pe))
	}
	// One managed policy, four holders; the group is not expanded.
	sh := b1Item(t, items, "SharedList")
	if num(sh, "holders_total", "value") != 4 || dig(sh, "holders_more") != false ||
		!b1Has(digl(sh, "limitations"), "group_members_not_expanded") || !b1Has(digl(sh, "limitations"), "pattern_not_proof_of_access") {
		t.Errorf("SharedList = %s, want 4 holders and the group not expanded", b1JSON(sh))
	}
	for _, h := range digl(sh, "holders") {
		if digs(h, "state") != "current" || b1JSON(dig(h, "assignments")) != `["attached"]` || digs(h, "account", "id") != accountA {
			t.Errorf("SharedList holder = %s, want current, attached, in account A", b1JSON(h))
		}
	}
	vr := b1Item(t, items, "VarRead")
	if digs(vr, "matches", 0, "basis") != "policy_variable" || !b1Has(digl(vr, "limitations"), "policy_variable_unresolved") {
		t.Errorf("VarRead = %s, want a policy-variable match, unresolved", b1JSON(vr))
	}
	for _, it := range items {
		if digs(it, "freshness", "state") != "current" || digs(it, "statement", "lifecycle") != "active" {
			t.Errorf("%s freshness = %s, want current and active", digs(it, "statement", "sid"), b1JSON(dig(it, "freshness")))
		}
	}

	// Category filter.
	dn := rdetailGet(t, api, "/resources/"+payroll+"/policies"+qs("category", "deny"))
	if got := b1Lines(digl(dn, "data", "statements")); strings.Join(got, "\n") != strings.Join(b1Want[:2], "\n") || num(dn, "meta", "total") != 2 {
		t.Errorf("category=deny = %v (total %v), want the two Denies", got, dig(dn, "meta", "total"))
	}
	if code, b := api.get("/resources/" + payroll + "/policies" + qs("category", "maybe")); code != 400 || digs(b, "error", "parameter") != "category" {
		t.Errorf("category=maybe = %d %v, want 400 naming category", code, b)
	}

	// Paging: stable cursors walk the same statements in the same order.
	var walked []string
	cursor, pages := "", 0
	for {
		q := qs("limit", "5")
		if cursor != "" {
			q = qs("limit", "5", "cursor", cursor)
		}
		p := rdetailGet(t, api, "/resources/"+payroll+"/policies"+q)
		pages++
		walked = append(walked, b1Lines(digl(p, "data", "statements"))...)
		if num(p, "meta", "total") != 12 {
			t.Errorf("page %d total = %v, want 12 on every page", pages, dig(p, "meta", "total"))
		}
		next, _ := dig(p, "meta", "next_cursor").(string)
		if next == "" {
			break
		}
		if pages == 1 {
			cursor1 := next
			// Bound to the resource and to the filters.
			other := rdetailResource(t, l, "arn:aws:s3:::b1-other")
			if code, b := api.get("/resources/" + other + "/policies" + qs("limit", "5", "cursor", cursor1)); code != 400 || errCode(b) != "cursor_invalid" {
				t.Errorf("another resource's cursor = %d %v, want 400 cursor_invalid", code, b)
			}
			if code, b := api.get("/resources/" + payroll + "/policies" + qs("limit", "5", "category", "allow", "cursor", cursor1)); code != 400 || errCode(b) != "cursor_invalid" {
				t.Errorf("cursor with a filter added = %d %v, want 400 cursor_invalid", code, b)
			}
			if code, b := api.get("/resources/" + payroll + "/access" + qs("limit", "5", "cursor", cursor1)); code != 400 || errCode(b) != "cursor_invalid" {
				t.Errorf("a /policies cursor on /access = %d %v, want 400 cursor_invalid", code, b)
			}
			// The same cursor twice: the same page.
			x := rdetailGet(t, api, "/resources/"+payroll+"/policies"+qs("limit", "5", "cursor", cursor1))
			y := rdetailGet(t, api, "/resources/"+payroll+"/policies"+qs("limit", "5", "cursor", cursor1))
			if b1JSON(dig(x, "data", "statements")) != b1JSON(dig(y, "data", "statements")) {
				t.Error("the same cursor gave two different pages")
			}
		}
		cursor = next
	}
	if pages != 3 || strings.Join(walked, "\n") != strings.Join(b1Want, "\n") {
		t.Errorf("walk = %d pages\n%s\nwant 3 pages of the full list", pages, strings.Join(walked, "\n"))
	}

	// A cursor is bound to its revision.
	p1 := rdetailGet(t, api, "/resources/"+payroll+"/policies"+qs("limit", "5"))
	next, _ := dig(p1, "meta", "next_cursor").(string)
	a.role("LateRole", "AROAB1LATEROLE000001")
	a.attach("LateRole", a.policyARN("B1ExactRead"))
	l.scanAndProject(a)
	if code, b := api.get("/resources/" + payroll + "/policies" + qs("limit", "5", "cursor", next)); code != 409 || errCode(b) != "revision_stale" {
		t.Errorf("a cursor from rev 1 at rev 2 = %d %v, want 409 revision_stale", code, b)
	}
	if code, b := api.get("/resources/" + payroll + "/policies" + qs("rev", "1")); code != 409 || errCode(b) != "revision_stale" {
		t.Errorf("rev=1 at rev 2 = %d %v, want 409 revision_stale", code, b)
	}
}

// Forward/reverse pairing at one revision: every Allow statement /policies
// lists for b1-payroll whose actions apply is on its holders' configured
// paths in /identities/:id/reach -- on the b1-payroll row itself once the
// bucket is a known classified resource (reach expands a selector only over
// those), and before that on the pattern's own row. Every listed Deny is on
// the holder's paths to b1-payroll as a restriction, conditional when it is;
// a listed exclusion never gives a path to b1-payroll; a group's statement
// reaches its member through via_group.
func TestB1ResourcePoliciesForwardReversePairing(t *testing.T) {
	l, a := b1Lab(t, "b1-rp-pairing")
	l.scanAndProject(a)
	api := l.api()

	check := func(stage string, classified bool) {
		t.Helper()
		payroll := rdetailResource(t, l, b1Payroll)
		body := rdetailGet(t, api, "/resources/"+payroll+"/policies")
		rev := num(body, "meta", "rev")
		reachOf := map[string]map[string]any{}
		reach := func(ref string) map[string]any {
			if r, ok := reachOf[ref]; ok {
				return r
			}
			r := rdetailGet(t, api, "/identities/"+ref+"/reach"+qs("assume_hops", "0"))
			if num(r, "meta", "rev") != rev {
				t.Fatalf("%s: reach at rev %v, policies at rev %d", stage, dig(r, "meta", "rev"), rev)
			}
			reachOf[ref] = r
			return r
		}
		// paths: the rows of a holder's reach carrying a path on the statement.
		paths := func(r map[string]any, stmt string) (rows []string, denies map[string]bool) {
			denies = map[string]bool{}
			for _, row := range digl(r, "data", "resources") {
				for _, p := range digl(row, "paths") {
					if digs(p, "statement", "ref") == stmt {
						rows = append(rows, digs(row, "text"))
					}
					if digs(row, "text") == b1Payroll {
						for _, dn := range digl(p, "denies") {
							denies[digs(dn, "statement")] = dig(dn, "conditional") == true
						}
					}
				}
			}
			return rows, denies
		}
		for _, it := range digl(body, "data", "statements") {
			stmt, sid := digs(it, "statement", "ref"), digs(it, "statement", "sid")
			for _, h := range digl(it, "holders") {
				name := digs(h, "name")
				if digs(h, "kind") == "iam_group" {
					continue // below, through the member
				}
				rows, denies := paths(reach(digs(h, "ref")), stmt)
				onPayroll := b1HasStr(rows, b1Payroll)
				switch digs(it, "category") {
				case "allow":
					if dig(it, "action_scope", "applies") != true {
						continue
					}
					if digs(it, "basis") == "policy_variable" {
						// Direction-specific: reach reads ${aws:username} as an
						// exact text; only the reverse matches it as a pattern.
						if onPayroll {
							t.Errorf("%s: reach matched %s's policy variable on b1-payroll", stage, sid)
						}
						continue
					}
					var patterns []string
					for _, m := range digl(it, "matches") {
						if digs(m, "mode") == "resource" {
							patterns = append(patterns, digs(m, "expression"))
						}
					}
					switch {
					case digs(it, "basis") == "exact" || classified:
						if !onPayroll {
							t.Errorf("%s: %s (%s) is not on %s's path to b1-payroll in reach (rows %v)", stage, sid, digs(it, "basis"), name, rows)
						}
					default:
						if onPayroll {
							t.Errorf("%s: %s reached b1-payroll through a pattern before it was a known resource", stage, sid)
						}
						hit := false
						for _, p := range patterns {
							hit = hit || b1HasStr(rows, p)
						}
						if !hit {
							t.Errorf("%s: %s is on none of %s's pattern rows %v in reach (rows %v)", stage, sid, name, patterns, rows)
						}
					}
				case "deny":
					// A Deny is a restriction on a path: reach shows it only on
					// a path the holder has to b1-payroll (DenyRole's, through
					// ExactRead's s3:GetObject), and only when its actions
					// overlap that path's (direction-specific: the reverse
					// lists every Deny naming the resource). CondDeny denies
					// s3:GetObject, conditionally; WideDeny s3:PutBucketPolicy.
					cond, ok := denies[stmt]
					switch sid {
					case "CondDeny":
						if !ok || !cond {
							t.Errorf("%s: CondDeny on DenyRole's b1-payroll path = present %v conditional %v, want present and conditional", stage, ok, cond)
						}
					case "WideDeny":
						if ok {
							t.Errorf("%s: WideDeny (s3:PutBucketPolicy) is on DenyRole's s3:GetObject path to b1-payroll", stage)
						}
					}
				case "exclusion":
					if onPayroll {
						t.Errorf("%s: exclusion %s gives %s a path to b1-payroll in reach", stage, sid, name)
					}
				}
			}
		}
		// The group's statement reaches its member through the group.
		var pat string
		l.db.Raw(`SELECT id::text FROM iga_identity_accounts WHERE workspace_id = ? AND display_name = 'pat'`, l.ws).Scan(&pat)
		shared := digs(b1Item(t, digl(body, "data", "statements"), "SharedList"), "statement", "ref")
		via := ""
		for _, row := range digl(reach("identity:"+pat), "data", "resources") {
			for _, p := range digl(row, "paths") {
				if digs(p, "statement", "ref") == shared {
					via = digs(p, "via_group", "name")
				}
			}
		}
		if via != "payops" {
			t.Errorf("%s: pat's reach of SharedList via %q, want via payops", stage, via)
		}
		// DenyRole's own path to b1-payroll is configured, not denied: its only
		// covering Deny is conditional (never a global deny).
		var deny string
		l.db.Raw(`SELECT id::text FROM iga_identity_accounts WHERE workspace_id = ? AND display_name = 'DenyRole'`, l.ws).Scan(&deny)
		for _, row := range digl(reach("identity:"+deny), "data", "resources") {
			if digs(row, "text") == b1Payroll && digs(row, "state") != "configured" {
				t.Errorf("%s: DenyRole's b1-payroll row = %s, want configured (its Deny is conditional)", stage, digs(row, "state"))
			}
		}
	}
	check("selectors over no known resource", false)

	// b1-payroll becomes a known, classified resource (a crown-jewel tag):
	// reach now expands every pattern over it.
	a.tagging = newFakeTagging()
	a.tagging.tag("us-east-1", services.DefaultCrownJewelTagKey, services.DefaultCrownJewelTagValue, b1Payroll)
	l.scanAndProject(a)
	check("b1-payroll classified", true)
}

func b1HasStr(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// A retired reference, a stale statement, missing account data and an anchor
// that is itself a pattern.
func TestB1ResourcePoliciesRetiredStaleAndMissingData(t *testing.T) {
	l := newP2Lab(t, "b1-rp-lifecycle", true)
	a := l.account(accountA)
	a.role("WideRole", "AROAB1WIDEROLE000001")
	a.role("GoneRole", "AROAB1GONEROLE000001")
	a.role("ArchiveRole", "AROAB1ARCHIVEROLE001")
	a.role("ExtRole", "AROAB1EXTROLE0000001")
	a.attach("WideRole", a.managed("B1StarAll", `{"Version":"2012-10-17","Statement":[{"Sid":"StarAll","Effect":"Allow","Action":"s3:*","Resource":"*"}]}`))
	gone := a.managed("B1Gone", `{"Version":"2012-10-17","Statement":[{"Sid":"Gone","Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b1-gone"}]}`)
	a.attach("GoneRole", gone)
	archive := s3aAWSManaged(a, "B1ArchiveRead", `{"Version":"2012-10-17","Statement":[{"Sid":"Archive",`+
		`"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b1-archive"}]}`)
	a.attach("ArchiveRole", archive)
	ext := "arn:aws:dynamodb:us-east-1:111122223333:table/b1-external"
	a.attach("ExtRole", a.managed("B1External", `{"Version":"2012-10-17","Statement":[{"Sid":"Ext","Effect":"Allow",`+
		`"Action":"dynamodb:GetItem","Resource":"`+ext+`"}]}`))
	l.scanAndProject(a)
	api := l.api()

	// Unknown, foreign-typed and malformed ids: 404 / 400 like every detail tab.
	if code, b := api.get("/resources/" + refOf("resource", refUUID(t, rdetailIdentity(t, l, "WideRole"))) + "/policies"); code != 404 || errCode(b) != "not_found" {
		t.Errorf("an identity's id as a resource = %d %v, want 404", code, b)
	}
	if code, b := api.get("/resources/identity:" + refUUID(t, rdetailResource(t, l, "*")).String() + "/policies"); code != 404 {
		t.Errorf("another type's ref = %d %v, want 404", code, b)
	}
	if code, b := api.get("/resources/" + rdetailResource(t, l, "*") + "/policies" + qs("sort", "x")); code != 400 || digs(b, "error", "parameter") != "sort" {
		t.Errorf("unknown parameter = %d %v, want 400 naming it", code, b)
	}

	// Missing account data: an unconnected account's table. Patterns still
	// match it ("*"); its account's own policies are not read.
	extBody := rdetailGet(t, api, "/resources/"+rdetailResource(t, l, ext)+"/policies")
	if got := b1Lines(digl(extBody, "data", "statements")); strings.Join(got, ",") != "allow|exact|B1External|Ext|1|ExtRole" {
		t.Errorf("external table = %v, want ExtRole's exact statement only (StarAll's s3:* does not apply to DynamoDB)", got)
	}
	if num(extBody, "data", "summary", "not_applicable", "value") != 1 {
		t.Errorf("external not_applicable = %v, want 1 (StarAll)", dig(extBody, "data", "summary", "not_applicable"))
	}
	if !strings.Contains(b1JSON(dig(extBody, "data", "unsupported")), `"account_not_connected"`) ||
		dig(extBody, "data", "resource", "account", "connected") != false {
		t.Errorf("external unsupported = %s, want account_not_connected", b1JSON(dig(extBody, "data", "unsupported")))
	}
	h := dig(extBody, "data", "statements", 0, "holders", 0)
	if dig(h, "cross_account") != true || !b1Has(digl(extBody, "data", "statements", 0, "limitations"), "cross_account_needs_resource_policy") {
		t.Errorf("ExtRole holder = %s, want cross_account", b1JSON(h))
	}

	// An anchor that is itself a pattern: only the same text, flagged.
	star := rdetailGet(t, api, "/resources/"+rdetailResource(t, l, "*")+"/policies")
	if got := b1Lines(digl(star, "data", "statements")); strings.Join(got, ",") != "allow|exact|B1StarAll|StarAll|1|WideRole" ||
		dig(star, "data", "resource", "patterns_matched") != false ||
		!strings.Contains(b1JSON(dig(star, "data", "unsupported")), `"anchor_is_pattern"`) {
		t.Errorf("\"*\" = %v %s, want StarAll only, patterns not matched, anchor_is_pattern", got, b1JSON(dig(star, "data", "unsupported")))
	}

	// Stale: the AWS-managed document cannot be fetched; its statement stays,
	// marked stale, and meta.coverage names the gap.
	a.iam.failPolicyVersion[archive] = denied("iam:GetPolicyVersion")
	// Retired: B1Gone is deleted; b1-gone loses its only source.
	a.detach("GoneRole", gone)
	delete(a.iam.managedPolicies, gone)
	l.scanAndProject(a)

	arch := rdetailGet(t, api, "/resources/"+rdetailResource(t, l, "arn:aws:s3:::b1-archive")+"/policies")
	ai := digl(arch, "data", "statements")
	if got := b1Lines(ai); strings.Join(got, ",") != "allow|exact|B1ArchiveRead|Archive|1|ArchiveRole,allow|pattern|B1StarAll|StarAll|1|WideRole" {
		t.Fatalf("b1-archive = %v", got)
	}
	if digs(ai[0], "freshness", "state") != "stale" || len(digl(ai[0], "holders")) != 1 {
		t.Errorf("Archive = freshness %s holders %s, want stale (kept, never dropped) with its holder", b1JSON(dig(ai[0], "freshness")), b1JSON(dig(ai[0], "holders")))
	}
	if cov := b1JSON(dig(arch, "meta", "coverage")); !strings.Contains(cov, `"surface":"policy_documents"`) {
		t.Errorf("b1-archive meta.coverage = %s, want the policy_documents gap", cov)
	}

	goneRef := rdetailResource(t, l, "arn:aws:s3:::b1-gone")
	g := rdetailGet(t, api, "/resources/"+goneRef+"/policies")
	if digs(g, "data", "resource", "lifecycle") != "retired" {
		t.Fatalf("setup: b1-gone = %s, want retired", b1JSON(dig(g, "data", "resource")))
	}
	if got := b1Lines(digl(g, "data", "statements")); strings.Join(got, ",") != "allow|pattern|B1StarAll|StarAll|1|WideRole" {
		t.Errorf("retired b1-gone = %v, want only the live pattern (the retired statement is history)", got)
	}
	ge := rdetailGet(t, api, "/resources/"+goneRef+"/policies"+qs("include_ended", "true"))
	gi := digl(ge, "data", "statements")
	if got := b1Lines(gi); strings.Join(got, ",") != "allow|exact|B1Gone|Gone|1|GoneRole,allow|pattern|B1StarAll|StarAll|1|WideRole" {
		t.Fatalf("include_ended b1-gone = %v, want the retired statement back", got)
	}
	if digs(gi[0], "statement", "lifecycle") != "retired" || digs(gi[0], "holders", 0, "state") != "ended" {
		t.Errorf("Gone = statement %s holder %s, want retired and ended", b1JSON(dig(gi[0], "statement")), b1JSON(dig(gi[0], "holders", 0)))
	}

	// Missing account data: the roles listing is denied. Roles' policies may
	// name the resource unread: meta.coverage says so, the statements stay.
	a.iam.fail["GetAccountAuthorizationDetails:Role"] = denied("iam:GetAccountAuthorizationDetails")
	l.scanAndProject(a)
	arch = rdetailGet(t, api, "/resources/"+rdetailResource(t, l, "arn:aws:s3:::b1-archive")+"/policies")
	if cov := b1JSON(dig(arch, "meta", "coverage")); !strings.Contains(cov, `"surface":"iam_roles"`) || !strings.Contains(cov, `"state":"denied"`) {
		t.Errorf("b1-archive meta.coverage after the roles listing was denied = %s, want the iam_roles gap", cov)
	}
	if got := b1Lines(digl(arch, "data", "statements")); len(got) != 2 {
		t.Errorf("b1-archive after the roles listing was denied = %v, want both statements kept", got)
	}
}

// Two workspaces with similar names name the same ARN through the same
// policies: each sees only its own statements and holders, and the other's
// resource id is 404 with no hint.
func TestB1ResourcePoliciesTwoWorkspaces(t *testing.T) {
	la := newP2Lab(t, "b1-acme", true)
	lb := newP2Lab(t, "b1-acme-2", true)
	// Both labs' rows go before the shared scan-run table is cleared.
	t.Cleanup(func() { lb.cleanup(); la.cleanup() })
	aa := b1Fixture(t, la.account(accountA))
	bb := lb.account(accountA)
	bb.role("OnlyInB", "AROAB1ONLYINB0000001")
	bb.attach("OnlyInB", bb.managed("B1OnlyB", `{"Version":"2012-10-17","Statement":[{"Sid":"OnlyB","Effect":"Deny",`+
		`"Action":"s3:*","Resource":"arn:aws:s3:::b1-*"},{"Sid":"OnlyBExact","Effect":"Allow","Action":"s3:GetObject","Resource":"`+b1Payroll+`"}]}`))
	la.scanAndProject(aa)
	lb.scanAndProject(bb)

	apiA, apiB := la.api(), lb.api()
	pa, pb := rdetailResource(t, la, b1Payroll), rdetailResource(t, lb, b1Payroll)
	if pa == pb {
		t.Fatal("setup: both workspaces share one resource row")
	}
	if got := b1Lines(digl(rdetailGet(t, apiA, "/resources/"+pa+"/policies"), "data", "statements")); strings.Join(got, "\n") != strings.Join(b1Want, "\n") {
		t.Errorf("workspace A =\n%s\nwant only its own\n%s", strings.Join(got, "\n"), strings.Join(b1Want, "\n"))
	}
	if got := b1Lines(digl(rdetailGet(t, apiB, "/resources/"+pb+"/policies"), "data", "statements")); strings.Join(got, ",") !=
		"deny|pattern|B1OnlyB|OnlyB|1|OnlyInB,allow|exact|B1OnlyB|OnlyBExact|1|OnlyInB" {
		t.Errorf("workspace B = %v, want only its own two statements", got)
	}
	for _, c := range []struct {
		api *readAPI
		ref string
	}{{apiA, pb}, {apiB, pa}} {
		code, b := c.api.get("/resources/" + c.ref + "/policies")
		if code != 404 || errCode(b) != "not_found" {
			t.Errorf("the other workspace's resource = %d %v, want 404 not_found", code, b)
		}
		if _, has := b["data"]; has {
			t.Errorf("a 404 carries data: %v", b)
		}
	}
}
