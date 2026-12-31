package integration

// AS-486: GET /identities/:id/permission-check -- what one identity's
// configured policies say about one action on one exact resource -- through
// the real routes over a real scan and projection. "None" is said only when
// every policy was read, a Deny only by the identity that holds it, and a
// conditional or variable match is never called certain.
//
// Needs IGA_TEST_DSN (skipped otherwise).

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/igaread"
	"github.com/authsec-ai/authsec/services"
)

func TestPermissionCheckSaysWhatWasCompared(t *testing.T) {
	l, a := b1Lab(t, "pcheck-a")
	// A role denied outright, by a pattern, what another statement allows it.
	a.role("HardDenied", "AROAPCHECKDENIED0001")
	a.attach("HardDenied", a.managed("PCheckHard", `{"Version":"2012-10-17","Statement":[`+
		`{"Sid":"ReadAll","Effect":"Allow","Action":"s3:Get*","Resource":"*"},`+
		`{"Sid":"NoPayroll","Effect":"Deny","Action":"s3:GetObject","Resource":"arn:aws:s3:::b1-pay*"}]}`))
	l.scanAndProject(a)
	api := l.api()
	ref := func(name string) string {
		t.Helper()
		var id string
		l.db.Raw(`SELECT id::text FROM iga_identity_accounts WHERE workspace_id = ? AND display_name = ?`, l.ws, name).Scan(&id)
		if id == "" {
			t.Fatalf("no identity %s", name)
		}
		return id
	}
	check := func(name, arn, action string) map[string]any {
		t.Helper()
		code, body := api.get("/identities/" + ref(name) + "/permission-check" + qs("resource", arn, "action", action))
		mustStatus(t, name+" "+action, code, body, http.StatusOK)
		contractCheck(t, name+" "+action, body, contractPermissionCheck)
		return body
	}
	const never = "arn:aws:s3:::b1-payday"
	for _, c := range []struct {
		who, arn, action, outcome, counts string // counts: allow/uncertain deny/uncertain
	}{
		// The Deny is found though the Allow is wider, and by its pattern.
		{"HardDenied", b1Payroll, "s3:GetObject", igaread.PermissionExplicitDeny, "1/0 1/0"},
		{"HardDenied", "arn:aws:s3:::b1-other", "s3:GetObject", igaread.PermissionAllow, "1/0 0/0"},
		// The same resource and holder, an operation the Deny doesn't name.
		{"HardDenied", b1Payroll, "s3:GetBucketPolicy", igaread.PermissionAllow, "1/0 0/0"},
		{"HardDenied", b1Payroll, "s3:DeleteObject", igaread.PermissionNoMatch, "0/0 0/0"},
		// A Deny with a condition may not apply; a call is judged by its IAM action.
		{"DenyRole", b1Payroll, "s3:GetObject", igaread.PermissionPossibleDeny, "1/0 1/1"},
		{"DenyRole", b1Payroll, "s3:HeadObject", igaread.PermissionPossibleDeny, "1/0 1/1"},
		// Another holder of the same Allow isn't denied by it.
		{"PayrollRole", b1Payroll, "s3:GetObject", igaread.PermissionAllow, "1/0 0/0"},
		// A wildcard, a prefix and a resource no policy names.
		{"WideRole", never, "s3:PutObject", igaread.PermissionAllow, "1/0 0/0"},
		{"PrefixRole", never, "s3:GetObject", igaread.PermissionAllow, "1/0 0/0"},
		{"PayrollRole", never, "s3:GetObject", igaread.PermissionNoMatch, "0/0 0/0"},
		// NotResource excludes; NotAction covers all but its own.
		{"ExclRole", b1Payroll, "s3:PutObject", igaread.PermissionNoMatch, "0/0 0/0"},
		{"ExclRole", b1Payroll, "s3:GetObject", igaread.PermissionAllow, "1/0 0/0"},
		{"NotActRole", b1Payroll, "s3:DeleteObject", igaread.PermissionNoMatch, "0/0 0/0"},
		{"NotActRole", b1Payroll, "s3:PutObject", igaread.PermissionAllow, "1/0 0/0"},
		// A policy variable, and a policy inherited through a group.
		{"VarRole", b1Payroll, "s3:GetObject", igaread.PermissionAllow, "1/1 0/0"},
		{"pat", b1Payroll, "s3:ListBucket", igaread.PermissionAllow, "1/0 0/0"},
		// What can't be compared is never "none".
		{"PayrollRole", b1Payroll, "s3:NoSuchCall", igaread.PermissionUnsupported, "0/0 0/0"},
		{"PayrollRole", "arn:aws:s3:::*", "s3:GetObject", igaread.PermissionUnsupported, "0/0 0/0"},
		{"WideRole", "arn:aws:s3:::[redacted]", "s3:GetObject", igaread.PermissionUnsupported, "0/0 0/0"},
	} {
		b := check(c.who, c.arn, c.action)
		n := func(k string) int { return int(num(b, "data", "counts", k)) }
		counts := fmt.Sprintf("%d/%d %d/%d", n("allow"), n("allow_uncertain"), n("deny"), n("deny_uncertain"))
		if digs(b, "data", "outcome") != c.outcome || counts != c.counts || dig(b, "data", "complete") != true {
			t.Errorf("%s %s on %s: %s %s complete=%v, want %s %s", c.who, c.action, c.arn, digs(b, "data", "outcome"), counts,
				dig(b, "data", "complete"), c.outcome, c.counts)
		}
	}
	// The Deny comes first and links to its statement, with the target that matched.
	b := check("HardDenied", b1Payroll, "s3:GetObject")
	if st := digl(b, "data", "statements"); len(st) != 2 || digs(st[0], "statement", "sid") != "NoPayroll" || digs(st[0], "basis") != "pattern" ||
		digs(st[0], "matched_resource", "arn") != "arn:aws:s3:::b1-pay*" || digs(b, "data", "resource", "ref") == "" {
		t.Errorf("the deny: %s", contractJSON(b["data"]))
	}
	if st := digl(check("pat", b1Payroll, "s3:ListBucket"), "data", "statements"); len(st) != 1 || digs(st[0], "via") != "group" || digs(st[0], "group", "name") != "payops" {
		t.Errorf("through the group: %s", contractJSON(st))
	}
	// An Allow by a wildcard doesn't make an unknown action known.
	if b := check("WideRole", b1Payroll, "s3:NoSuchCall"); digs(b, "data", "outcome") != igaread.PermissionAllow ||
		!slices.ContainsFunc(digl(b, "data", "limitations"), func(x any) bool { return digs(x, "code") == "action_unknown" }) {
		t.Errorf("an action AWS doesn't list: %s", contractJSON(b["data"]))
	}
	// A statement on the bucket itself doesn't cover an object in it, and that is said, not left as a bare "none".
	bucketOnly := func(b map[string]any) bool {
		return slices.ContainsFunc(digl(b, "data", "limitations"), func(x any) bool { return digs(x, "code") == "bucket_not_objects" })
	}
	if b := check("PayrollRole", b1Payroll+"/salaries.csv", "s3:GetObject"); digs(b, "data", "outcome") != igaread.PermissionNoMatch || !bucketOnly(b) {
		t.Errorf("an object of a bucket a policy names: %s", contractJSON(b["data"]))
	}
	if bucketOnly(check("PayrollRole", b1Payroll, "s3:GetObject")) || bucketOnly(check("PrefixRole", b1Payroll+"/salaries.csv", "s3:GetObject")) {
		t.Error("a statement that covers what was asked was explained as one that doesn't")
	}
	if dig(check("PrefixRole", never, "s3:GetObject"), "data", "resource", "ref") != nil {
		t.Error("a resource no policy names was given a reference")
	}

	// Part of the identity's policies wasn't read: nothing found is no longer
	// "none", and what was found still stands.
	a.iam.fail["GetAccountAuthorizationDetails:Role"] = denied("iam:GetAccountAuthorizationDetails")
	l.scanAndProject(a)
	if b := check("PayrollRole", never, "s3:GetObject"); digs(b, "data", "outcome") != igaread.PermissionIncomplete || dig(b, "data", "complete") != false ||
		len(digl(b, "meta", "coverage")) == 0 {
		t.Errorf("with policies unread: %s", contractJSON(b))
	}
	// A deny read before is still listed, but whether it is still there isn't known.
	if b := check("HardDenied", b1Payroll, "s3:GetObject"); digs(b, "data", "outcome") != igaread.PermissionPossibleDeny ||
		digs(digl(b, "data", "statements")[0], "state") != "stale" || dig(digl(b, "data", "statements")[0], "certain") != false {
		t.Errorf("a deny the last scan didn't confirm: %s", contractJSON(b["data"]))
	}

	for _, q := range []string{"", qs("resource", b1Payroll), qs("resource", b1Payroll, "action", "not an action"), qs("resource", b1Payroll, "action", "s3:GetObject", "holder", "x")} {
		if code, body := api.get("/identities/" + ref("PayrollRole") + "/permission-check" + q); code != http.StatusBadRequest {
			t.Errorf("%q: %d %v", q, code, body)
		}
	}
	other := l.api().asWorkspace(newWorkspace(t, l.db, "pcheck-b"))
	if code, body := other.get("/identities/" + ref("PayrollRole") + "/permission-check" + qs("resource", b1Payroll, "action", "s3:GetObject")); code != http.StatusNotFound {
		t.Errorf("another workspace: %d %v", code, body)
	}
}

// The permissions boundary is a ceiling: an Allow outside it isn't access, and
// a Deny written in it denies.
func TestPermissionCheckBoundary(t *testing.T) {
	l, a := c3ReachLab(t)
	l.scanAndProject(a)
	var user string
	l.db.Raw(`SELECT id::text FROM iga_identity_accounts WHERE workspace_id = ? AND display_name = 'c3-dev'`, l.ws).Scan(&user)
	for _, c := range []struct{ arn, action, outcome, allows string }{
		{c3Function, "lambda:InvokeFunction", igaread.PermissionOutsideBoundary, "outside"},
		{c3Table(), "dynamodb:Query", igaread.PermissionAllow, "inside"},
		{c3Table(), "dynamodb:DeleteItem", igaread.PermissionExplicitDeny, "inside"},
		{c3Payroll, "s3:GetObject", igaread.PermissionAllow, "inside"},
	} {
		code, b := l.api().get("/identities/" + user + "/permission-check" + qs("resource", c.arn, "action", c.action))
		mustStatus(t, c.action, code, b, http.StatusOK)
		if digs(b, "data", "outcome") != c.outcome || digs(b, "data", "boundary", "allows") != c.allows {
			t.Errorf("%s on %s: %s, boundary %v, want %s %s", c.action, c.arn, digs(b, "data", "outcome"), dig(b, "data", "boundary"), c.outcome, c.allows)
		}
	}
}

// A boundary that grants nothing is still a ceiling: one that only denies puts
// every Allow outside it, and one whose document AWS wouldn't show leaves it
// unknown. Neither reads as no boundary.
func TestPermissionCheckBoundaryWithoutAllow(t *testing.T) {
	l, a := b1Lab(t, "pcheck-bound")
	readAll := a.managed("PCheckAll", s3aDoc("All", "s3:Get*", "*"))
	hidden := s3aAWSManaged(a, "PCheckHidden", s3aDoc("Hidden", "s3:Get*", "*"))
	denies := a.managed("PCheckOnlyDeny", `{"Version":"2012-10-17","Statement":[{"Sid":"NoOther","Effect":"Deny","Action":"s3:*","Resource":"arn:aws:s3:::b1-other"}]}`)
	for i, u := range []struct{ name, boundary string }{{"only-denies", denies}, {"hidden-doc", hidden}} {
		s3aUser(a, u.name, fmt.Sprintf("AIDAPCHECKBOUND%05d", i))
		s3aEditUser(t, a, u.name, func(x *iamtypes.User) { x.PermissionsBoundary = s3aBoundary(u.boundary) })
		a.iam.attachedUserPolicies[u.name] = []iamtypes.AttachedPolicy{{PolicyArn: aws.String(readAll), PolicyName: aws.String("PCheckAll")}}
	}
	a.iam.failPolicyVersion[hidden] = denied("iam:GetPolicyVersion")
	l.scanAndProject(a)
	for _, c := range []struct{ who, arn, outcome, allows string }{
		{"only-denies", b1Payroll, igaread.PermissionIncomplete, "outside"}, // the hidden document leaves the account's policies partly read
		{"only-denies", "arn:aws:s3:::b1-other", igaread.PermissionExplicitDeny, "outside"},
		{"hidden-doc", b1Payroll, igaread.PermissionIncomplete, "unknown"},
	} {
		var id string
		l.db.Raw(`SELECT id::text FROM iga_identity_accounts WHERE workspace_id = ? AND display_name = ?`, l.ws, c.who).Scan(&id)
		code, b := l.api().get("/identities/" + id + "/permission-check" + qs("resource", c.arn, "action", "s3:GetObject"))
		mustStatus(t, c.who, code, b, http.StatusOK)
		contractCheck(t, c.who, b, contractPermissionCheck)
		if digs(b, "data", "outcome") != c.outcome || digs(b, "data", "boundary", "allows") != c.allows {
			t.Errorf("%s on %s: %s, boundary %v, want %s %s", c.who, c.arn, digs(b, "data", "outcome"), dig(b, "data", "boundary"), c.outcome, c.allows)
		}
		code, b = l.api().get("/identities/" + id + "/reach")
		mustStatus(t, c.who+" reach", code, b, http.StatusOK)
		if digs(digl(b, "data", "principals")[0], "boundary", "name") == "" {
			t.Errorf("%s: the reach states no boundary: %s", c.who, contractJSON(dig(b, "data", "principals")))
		}
	}
}

// AS-492: why AWS denied a call is inferred from the policies on record. That
// none of them allows it is said only when the last scan read them all; a
// policy it wasn't let read may be the one that decides.
func TestDenialCauseNeedsEveryPolicyRead(t *testing.T) {
	l, a := b1Lab(t, "pcheck-denial")
	l.scanAndProject(a)
	event := func(id, role, action string) uuid.UUID {
		t.Helper()
		arn, target := "arn:aws:iam::"+a.id+":role/"+role, b1Payroll+"/salaries.csv"
		if action == "ListBucket" {
			target = b1Payroll
		}
		body, _ := json.Marshal(map[string]any{"v": 3, "provider": "aws", "event_id": id, "event_source": "s3.amazonaws.com", "event_name": action,
			"outcome": "denied", "session_issuer": arn, "session_name": "job", "resources": []string{target}, "target": target, "target_basis": "resources"})
		var refs []uuid.UUID
		if err := l.db.Raw(`INSERT INTO agent_evidence_event (workspace_id, provider, source, event_id, connector_id, event_time, principal, account_id,
		                        region, event_source, event_name, outcome, raw_hash, body, session_issuer, session_name, error_code)
		                    VALUES (?, 'aws', 'cloudtrail_poll', ?, ?, now(), ?, ?, 'us-east-1', 's3.amazonaws.com', ?, 'denied',
		                           md5(?) || md5(?), ?::jsonb, ?, 'job', 'AccessDenied') RETURNING id`,
			l.ws, id, a.conn, arn, a.id, action, id, id, string(body), arn).Scan(&refs).Error; err != nil || len(refs) != 1 {
			t.Fatalf("event %s: %v %v", id, refs, err)
		}
		return refs[0]
	}
	cause := func(ref uuid.UUID) (string, string) {
		t.Helper()
		out, err := services.NewAgentEvidenceService(l.db).Explain(context.Background(), l.ws, services.TrackingExplainQuery{EventRef: ref})
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range out.Statements {
			if s.Question == "denial" && s.Basis != "aws_error_code" { // AWS's own answer comes first
				return s.Status, s.Basis
			}
		}
		t.Fatal("no statement on the denial")
		return "", ""
	}
	want := func(when string, ref uuid.UUID, status, basis string) {
		t.Helper()
		if s, b := cause(ref); s != status || b != basis {
			t.Errorf("%s: %s %s, want %s %s", when, s, b, status, basis)
		}
	}
	put, get := event("pcheck-put", "PayrollRole", "DeleteObject"), event("pcheck-get", "HardDeniedLater", "GetObject")
	want("every policy read", put, services.TrackingInferredFact, "no_allow_in_configured_policies")
	want("a caller not in the inventory", get, services.TrackingUnavailable, "identity_not_inventoried")

	// An IAM user holds its groups' policies too: payops lets pat list the bucket.
	list := event("pcheck-list", "PayrollRole", "ListBucket")
	want("a role in no group", list, services.TrackingInferredFact, "no_allow_in_configured_policies")
	pat := "arn:aws:iam::" + a.id + ":user/pat"
	p3exec(t, l.db, `UPDATE agent_evidence_event SET principal = ?, session_issuer = '', session_name = '', body = body - 'session_issuer' - 'session_name'
	    || jsonb_build_object('principal', ?::text) WHERE workspace_id = ? AND id = ?`, pat, pat, l.ws, list)
	want("allowed through a group", list, services.TrackingUnavailable, "configured_policies_allow")

	a.iam.fail["GetAccountAuthorizationDetails:Role"] = denied("iam:GetAccountAuthorizationDetails")
	l.scanAndProject(a)
	want("roles not read", put, services.TrackingUnavailable, "policies_partly_read")
	// With no scan that says what it read, nothing says the policies are all there.
	p3exec(t, l.db, `UPDATE cloud_scan_run SET coverage = '{}' WHERE workspace_id = ?`, l.ws)
	want("no coverage stated", put, services.TrackingUnavailable, "policies_partly_read")
}
