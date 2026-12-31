package integration

// B2 (AS-481) -- why policy coverage is incomplete. Scanner output through the
// REAL worker and projector (the P2-0 lab), publication, the REAL read routes
// and the response: per bucket and key, what the graph scan attempted, what
// came of it, the cause, the call, AWS's code and what can help
// (resource_policy_coverage); and on the account-level notes, the cause and
// remedy of a surface from its stored state and code.

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/aws/smithy-go"
	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/services"
)

// b2Policy is a reference's resource_policy_coverage as one line:
// cause|remedy then, per read, outcome|cause|api|error_code|denied_by|remedy|attempted.
func b2Policy(t *testing.T, api *readAPI, l *p2Lab, text string) (string, map[string]any) {
	t.Helper()
	body := rdetailGet(t, api, "/resources/"+rdetailResource(t, l, text))
	pc, _ := dig(body, "data", "resource_policy_coverage").(map[string]any)
	if pc == nil {
		t.Fatalf("%s: no resource_policy_coverage in %s", text, rdetailJSON(t, dig(body, "data")))
	}
	parts := []string{b2s(pc["cause"]) + "|" + b2s(pc["remedy"])}
	for _, r := range digl(pc, "reads") {
		parts = append(parts, strings.Join([]string{digs(r, "outcome"), b2s(dig(r, "cause")), digs(r, "api"),
			b2s(dig(r, "error_code")), b2s(dig(r, "denied_by")), digs(r, "remedy"), b2s(dig(r, "attempted"))}, "|"))
	}
	return strings.Join(parts, " / "), body
}

// b2s renders a JSON leaf, null as "-".
func b2s(v any) string {
	switch x := v.(type) {
	case nil:
		return "-"
	case string:
		return x
	case bool:
		if x {
			return "true"
		}
		return "false"
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// b2PolicyNote is the resource_policies note of a page, or nil.
func b2PolicyNote(body map[string]any) map[string]any {
	for _, n := range digl(body, "meta", "coverage") {
		if digs(n, "surface") == "resource_policies" {
			m, _ := n.(map[string]any)
			return m
		}
	}
	return nil
}

func b2Err(code, msg string) error { return &smithy.GenericAPIError{Code: code, Message: msg} }

// b2Statement is an inline policy naming resources.
func b2Statement(resources ...string) string {
	return `{"Version":"2012-10-17","Statement":[{"Sid":"B2","Effect":"Allow","Action":"s3:GetObject","Resource":["` +
		strings.Join(resources, `","`) + `"]}]}`
}

const b2Allow = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::open/*"}]}`

// Every outcome the graph scan can record, through publication and the read
// route: a policy read, no policy, no such bucket, a document that does not
// parse, refused by the role's own policy (a grant can help), refused by an
// SCP (a grant cannot), throttled and expired (a retry can), another
// account's bucket and key (skipped: not attempted), an object selector and
// an SQS queue (another surface's), a DynamoDB table (no collector). AWS's
// message is never in the answer. And the account-wide gap is not one
// bucket's diagnosis: a bucket read fine carries no resource_policies note.
func TestB2PolicyCoverageEveryOutcome(t *testing.T) {
	l := newP2Lab(t, "b2-policy-coverage-every-outcome", true)
	a := l.account(accountA)
	a.role("PolicyRole", "AROAB2POLICYROLEB2PO")
	extKey := "arn:aws:kms:us-east-1:" + accountB + ":key/ext"
	table := "arn:aws:dynamodb:us-east-1:" + accountA + ":table/Orders"
	queue := "arn:aws:sqs:us-east-1:" + accountA + ":jobs"
	a.iam.inlineRolePolicies["PolicyRole"] = map[string]string{"B2": b2Statement(
		"arn:aws:s3:::open", "arn:aws:s3:::nopolicy", "arn:aws:s3:::gone", "arn:aws:s3:::garbled",
		"arn:aws:s3:::locked", "arn:aws:s3:::fenced", "arn:aws:s3:::busy", "arn:aws:s3:::expired",
		"arn:aws:s3:::theirs", "arn:aws:s3:::open/*", extKey, table, queue)}
	const secretWords = "secret-provider-words"
	s3p := &s3bS3Policy{foreign: "theirs",
		docs: map[string]string{"open": b2Allow, "garbled": "not a policy {"},
		errs: map[string]error{
			"nopolicy": b2Err("NoSuchBucketPolicy", "The bucket policy does not exist"),
			"gone":     b2Err("NoSuchBucket", "The specified bucket does not exist"),
			"locked": b2Err("AccessDenied", secretWords+" is not authorized to perform: s3:GetBucketPolicy "+
				"because no identity-based policy allows the s3:GetBucketPolicy action"),
			"fenced": b2Err("AccessDenied", secretWords+" is not authorized to perform: s3:GetBucketPolicy "+
				"with an explicit deny in a service control policy"),
			"busy":    b2Err("SlowDown", "Please reduce your request rate"),
			"expired": b2Err("ExpiredToken", "The provided token has expired"),
			"theirs":  b2Err("AccessDenied", "Access Denied"),
		}}
	run := s3bScanAndProject(l, a, &s3bFakes{s3: s3p, kms: &fakeKMSPolicy{}})
	api := l.api()

	for text, want := range map[string]string{
		"arn:aws:s3:::open":     "-|none / read|-|s3:GetBucketPolicy|-|-|none|true",
		"arn:aws:s3:::nopolicy": "confirmed_no_policy|none / read|confirmed_no_policy|s3:GetBucketPolicy|-|-|none|true",
		"arn:aws:s3:::gone":     "missing_resource|none / read|missing_resource|s3:GetBucketPolicy|-|-|none|true",
		"arn:aws:s3:::garbled":  "unreadable_document|none / read|unreadable_document|s3:GetBucketPolicy|-|-|none|true",
		"arn:aws:s3:::locked": "collector_permission_denied|grant_permission / failed|collector_permission_denied|" +
			"s3:GetBucketPolicy|AccessDenied|identity_policy|grant_permission|true",
		"arn:aws:s3:::fenced": "collector_permission_denied|setup_change / failed|collector_permission_denied|" +
			"s3:GetBucketPolicy|AccessDenied|scp|setup_change|true",
		"arn:aws:s3:::busy":    "incomplete_scan|retry / failed|incomplete_scan|s3:GetBucketPolicy|SlowDown|-|retry|true",
		"arn:aws:s3:::expired": "incomplete_scan|retry / failed|incomplete_scan|s3:GetBucketPolicy|ExpiredToken|-|retry|true",
		"arn:aws:s3:::theirs":  "unsupported|setup_change / skipped|unsupported|s3:GetBucketPolicy|-|-|setup_change|false",
		extKey:                 "unsupported|setup_change / skipped|unsupported|kms:GetKeyPolicy|-|-|setup_change|false",
		"arn:aws:s3:::open/*":  "excluded_by_view|none",
		queue:                  "excluded_by_view|none",
		table:                  "unsupported|none",
	} {
		got, body := b2Policy(t, api, l, text)
		if got != want {
			t.Errorf("%s resource_policy_coverage =\n  %s\nwant\n  %s", text, got, want)
		}
		if raw := rdetailJSON(t, body); strings.Contains(raw, secretWords) {
			t.Errorf("%s: AWS's message reached the answer: %s", text, raw)
		}
	}

	// D-19 is unchanged: "no policy" is still not a read policy.
	_, body := b2Policy(t, api, l, "arn:aws:s3:::nopolicy")
	if got := rdetailJSON(t, dig(body, "data", "resource_policy")); got != `{"has_deny":null,"read":false}` {
		t.Errorf("nopolicy resource_policy = %s, want D-19's not read", got)
	}
	// The read names its run and its integration; last_reliable is itself.
	r0 := dig(body, "data", "resource_policy_coverage", "reads", 0)
	if digs(r0, "scan_run") != "cloud_scan_run:"+run.ID.String() || digs(r0, "integration") != "cloud_connector:"+a.conn.String() ||
		digs(r0, "account_id") != accountA || digs(r0, "last_reliable", "scan_run") != digs(r0, "scan_run") {
		t.Errorf("nopolicy's read = %s, want this run, this integration, itself as last reliable", rdetailJSON(t, r0))
	}

	// The account's resource_policies surface is partial. It is the gap of
	// the buckets whose own read failed, never of one read fine.
	_, lockedBody := b2Policy(t, api, l, "arn:aws:s3:::locked")
	if n := b2PolicyNote(lockedBody); n == nil || digs(n, "cause") == "" || digs(n, "remedy") == "" {
		t.Errorf("locked's meta.coverage = %s, want the resource_policies note with a cause and a remedy",
			rdetailJSON(t, dig(lockedBody, "meta", "coverage")))
	}
	for _, text := range []string{"arn:aws:s3:::open", "arn:aws:s3:::nopolicy", "arn:aws:s3:::theirs"} {
		_, b := b2Policy(t, api, l, text)
		if n := b2PolicyNote(b); n != nil {
			t.Errorf("%s carries the account's resource_policies note %s, but its own read was not refused", text, rdetailJSON(t, n))
		}
	}

	// Nothing stored can hold the provider's words: only the columns below.
	var leaked int64
	l.db.Raw(`SELECT count(*) FROM cloud_resource_policy_read WHERE workspace_id = ?
	           AND (api || error_code || denied_by || cause) LIKE ?`, l.ws, "%"+secretWords+"%").Scan(&leaked)
	if leaked != 0 {
		t.Errorf("%d stored reads hold AWS's message", leaked)
	}
}

// A refused read, then the permission granted: the warning clears on the
// next successful scan. In between, a run recorded before 570 (its rows
// removed here) stays unknown -- never a guessed cause -- and keeps the
// account's note as before. A later refusal keeps the last reliable answer.
func TestB2DeniedThenGrantedClearsTheWarning(t *testing.T) {
	l := newP2Lab(t, "b2-policy-coverage-cleared", true)
	a := l.account(accountA)
	a.role("BucketRole", "AROAB2BUCKETROLEB2BU")
	a.iam.inlineRolePolicies["BucketRole"] = map[string]string{"B2": b2Statement("arn:aws:s3:::payroll")}
	refuse := b2Err("AccessDenied", "not authorized to perform: s3:GetBucketPolicy because no identity-based policy allows the s3:GetBucketPolicy action")
	s3p := &s3bS3Policy{docs: map[string]string{"payroll": b2Allow}, errs: map[string]error{"payroll": refuse}}
	f := &s3bFakes{s3: s3p, kms: &fakeKMSPolicy{}}
	const payroll = "arn:aws:s3:::payroll"
	api := l.api()

	s3bScanAndProject(l, a, f)
	got, body := b2Policy(t, api, l, payroll)
	if want := "collector_permission_denied|grant_permission / failed|collector_permission_denied|" +
		"s3:GetBucketPolicy|AccessDenied|identity_policy|grant_permission|true"; got != want {
		t.Errorf("refused: %s, want %s", got, want)
	}
	if dig(body, "data", "resource_policy_coverage", "reads", 0, "last_reliable") != nil {
		t.Errorf("refused: last_reliable = %v, want null: nothing was ever answered", dig(body, "data", "resource_policy_coverage", "reads", 0, "last_reliable"))
	}
	n := b2PolicyNote(body)
	if n == nil || digs(n, "state") != "denied" || digs(n, "cause") != "collector_permission_denied" ||
		digs(n, "remedy") != "grant_permission" || digs(n, "api") != "s3:GetBucketPolicy" {
		t.Errorf("refused: note = %s, want denied, collector_permission_denied, grant_permission on s3:GetBucketPolicy", rdetailJSON(t, n))
	}
	cov := rdetailGet(t, api, "/coverage")
	if s := b2Surface(cov, accountA, "resource_policies"); digs(s, "cause") != "collector_permission_denied" || digs(s, "remedy") != "grant_permission" {
		t.Errorf("refused: GET /coverage resource_policies = %s, want its cause and remedy", rdetailJSON(t, s))
	}

	// A run before 570 recorded no read: unknown, and the note stays.
	l.db.Exec(`DELETE FROM cloud_resource_policy_read WHERE workspace_id = ?`, l.ws)
	got, body = b2Policy(t, api, l, payroll)
	if got != "unknown|retry" {
		t.Errorf("no read recorded: %s, want unknown|retry and no reads", got)
	}
	if b2PolicyNote(body) == nil {
		t.Errorf("no read recorded: the account's note must stay (historical rule)")
	}

	// The permission is granted: the next scan reads the policy.
	delete(s3p.errs, "payroll")
	granted := s3bScanAndProject(l, a, f)
	got, body = b2Policy(t, api, l, payroll)
	if want := "-|none / read|-|s3:GetBucketPolicy|-|-|none|true"; got != want {
		t.Errorf("granted: %s, want %s", got, want)
	}
	if n := b2PolicyNote(body); n != nil {
		t.Errorf("granted: the warning stayed: %s", rdetailJSON(t, n))
	}
	if s := b2Surface(rdetailGet(t, api, "/coverage"), accountA, "resource_policies"); digs(s, "state") != "reached" || dig(s, "cause") != nil {
		t.Errorf("granted: GET /coverage resource_policies = %s, want reached, no cause", rdetailJSON(t, s))
	}
	if got := rdetailJSON(t, dig(body, "data", "resource_policy")); got != `{"has_deny":false,"read":true}` {
		t.Errorf("granted: resource_policy = %s", got)
	}

	// Refused again: the newest read is the refusal, the last reliable the
	// granted scan's.
	s3p.errs["payroll"] = refuse
	s3bScanAndProject(l, a, f)
	_, body = b2Policy(t, api, l, payroll)
	r0 := dig(body, "data", "resource_policy_coverage", "reads", 0)
	if digs(r0, "outcome") != "failed" || digs(r0, "last_reliable", "scan_run") != "cloud_scan_run:"+granted.ID.String() {
		t.Errorf("refused again: %s, want failed with the granted scan as last reliable", rdetailJSON(t, r0))
	}
}

// b2Surface is one account's surface on GET /coverage, or nil.
func b2Surface(body map[string]any, account, surface string) any {
	for _, acct := range digl(body, "data") {
		if digs(acct, "account", "id") != account {
			continue
		}
		for _, s := range digl(acct, "surfaces") {
			if digs(s, "surface") == surface {
				return s
			}
		}
	}
	return nil
}

// b2DeniedSSM refuses the discovery role's ssm:DescribeParameters.
type b2DeniedSSM struct{}

func (b2DeniedSSM) DescribeParameters(context.Context, *ssm.DescribeParametersInput, ...func(*ssm.Options)) (*ssm.DescribeParametersOutput, error) {
	return nil, &smithy.OperationError{ServiceID: "SSM", OperationName: "DescribeParameters",
		Err: b2Err("AccessDeniedException", "not authorized to perform: ssm:DescribeParameters")}
}

var _ awsdiscovery.SSMParametersAPI = b2DeniedSSM{}

// A workload denied ssm:GetParameter (runtime evidence, from CloudTrail) and
// the discovery role denied a collection call (coverage) stay apart. The
// workload's refusals -- of a parameter and of the bucket's policy -- change
// no coverage and suggest no grant; the discovery role's refusal of
// ssm:DescribeParameters is coverage, with its call, its code and a grant.
func TestB2WorkloadDeniedIsNotCollectorDenied(t *testing.T) {
	l := newP2Lab(t, "b2-policy-coverage-workload", true)
	a := l.account(accountA)
	a.role("AppRole", "AROAB2APPROLEB2APPRO")
	a.iam.inlineRolePolicies["AppRole"] = map[string]string{"B2": b2Statement("arn:aws:s3:::open")}
	f := &s3bFakes{s3: &s3bS3Policy{docs: map[string]string{"open": b2Allow}, errs: map[string]error{}}, kms: &fakeKMSPolicy{}}
	hook := f.hook(a)
	scanSeq++
	queued, err := l.runs.Enqueue(l.ws, a.conn, "manual")
	if err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	w := services.NewAWSScanWorker(l.db, a.svc).WithOwner("scan-worker-b2-ssm").WithGraphProjection(l.gate).
		WithScannerHook(func(iamS *services.AWSIAMScanner, perm *services.AWSPermissionScanner, wl *services.AWSWorkloadScanner) {
			hook(iamS, perm, wl)
			perm.WithSSMParameters(func(context.Context, uuid.UUID, uuid.UUID, string) (awsdiscovery.SSMParametersAPI, error) {
				return b2DeniedSSM{}, nil
			})
		})
	if worked, err := w.RunOnce(context.Background()); err != nil || !worked {
		t.Fatalf("scan: worked=%v err=%v", worked, err)
	}
	l.project("projector-b2-ssm")
	_ = queued

	// The workload's refusals, as CloudTrail delivered them.
	param := "arn:aws:ssm:us-east-1:" + accountA + ":parameter/app/db-password"
	for i, ev := range []struct{ source, name, resource string }{
		{"ssm.amazonaws.com", "GetParameter", param},
		{"s3.amazonaws.com", "GetBucketPolicy", "arn:aws:s3:::open"},
	} {
		body, _ := json.Marshal(map[string]any{"record_version": 2, "error_code": "AccessDenied",
			"event_source": ev.source, "event_name": ev.name, "resources": []string{ev.resource}})
		p3exec(t, l.db, `INSERT INTO agent_evidence_event (workspace_id, provider, source, event_id, connector_id, event_time,
		    raw_hash, body, principal, event_source, event_name, outcome)
		  VALUES (?, 'aws', 'cloudtrail_poll', ?, ?, ?, ?, ?::jsonb, ?, ?, ?, 'denied')`,
			l.ws, "b2-workload-"+string(rune('a'+i)), a.conn, time.Now().Add(-time.Minute), strings.Repeat("cd", 32),
			string(body), a.roleARN("AppRole"), ev.source, ev.name)
	}
	t.Cleanup(func() { l.db.Exec(`DELETE FROM agent_evidence_event WHERE workspace_id = ?`, l.ws) })

	api := l.api()
	s := b2Surface(rdetailGet(t, api, "/coverage"), accountA, "ssm_parameters")
	if s == nil || digs(s, "cause") != "collector_permission_denied" || digs(s, "remedy") != "grant_permission" ||
		digs(s, "api") != "ssm:DescribeParameters" || digs(s, "error_code") != "AccessDeniedException" {
		t.Errorf("GET /coverage ssm_parameters = %s, want the discovery role's refusal of ssm:DescribeParameters, "+
			"collector_permission_denied, grant_permission", rdetailJSON(t, s))
	}
	got, body := b2Policy(t, api, l, "arn:aws:s3:::open")
	if got != "-|none / read|-|s3:GetBucketPolicy|-|-|none|true" || b2PolicyNote(body) != nil {
		t.Errorf("open = %s (note %v), want read by the discovery role: a workload's refusal is not coverage",
			got, b2PolicyNote(body))
	}
	var reads int64
	l.db.Raw(`SELECT count(*) FROM cloud_resource_policy_read WHERE workspace_id = ?`, l.ws).Scan(&reads)
	if reads != 1 {
		t.Errorf("%d policy reads stored, want the scan's one: CloudTrail evidence writes none", reads)
	}
}

// TwoTenants: two workspaces name the same bucket. Each page shows only its
// own integration's read; a bucket read fine in one is never diagnosed by the
// other's refusal, and the other's id is 404.
func TestB2PolicyCoverageTwoTenants(t *testing.T) {
	la := newP2Lab(t, "b2-policy-coverage-tenant-a", true)
	lb := newP2Lab(t, "b2-policy-coverage-tenant-b", true)
	// Cleanups run last-in first-out: A's graph rows must go before B's lab
	// clears every scan run and observation.
	t.Cleanup(la.cleanup)
	a := la.account(accountA)
	b := lb.account(accountB)
	const shared = "arn:aws:s3:::shared-bucket"
	for _, acct := range []*p2Account{a, b} {
		acct.role("SharedRole", "AROAB2SHARED"+acct.id[:8])
		acct.iam.inlineRolePolicies["SharedRole"] = map[string]string{"B2": b2Statement(shared)}
	}
	s3bScanAndProject(la, a, &s3bFakes{s3: &s3bS3Policy{docs: map[string]string{"shared-bucket": b2Allow}, errs: map[string]error{}},
		kms: &fakeKMSPolicy{}})
	s3bScanAndProject(lb, b, &s3bFakes{s3: &s3bS3Policy{docs: map[string]string{},
		errs: map[string]error{"shared-bucket": b2Err("AccessDenied", "because no identity-based policy allows the s3:GetBucketPolicy action")}},
		kms: &fakeKMSPolicy{}})

	apiA, apiB := la.api(), lb.api()
	gotA, bodyA := b2Policy(t, apiA, la, shared)
	if gotA != "-|none / read|-|s3:GetBucketPolicy|-|-|none|true" || b2PolicyNote(bodyA) != nil {
		t.Errorf("workspace A = %s (note %v), want only its own read", gotA, b2PolicyNote(bodyA))
	}
	if raw := rdetailJSON(t, bodyA); strings.Contains(raw, b.conn.String()) || strings.Contains(raw, accountB) {
		t.Errorf("workspace A's page names workspace B's integration: %s", raw)
	}
	gotB, _ := b2Policy(t, apiB, lb, shared)
	if !strings.HasPrefix(gotB, "collector_permission_denied|grant_permission / failed|") || strings.Count(gotB, " / ") != 1 {
		t.Errorf("workspace B = %s, want only its own refusal", gotB)
	}
	code, _ := apiA.get("/resources/" + rdetailResource(t, lb, shared))
	if code != 404 {
		t.Errorf("workspace B's reference under workspace A's token = %d, want 404", code)
	}
}
