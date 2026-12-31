package integration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/services"
)

const (
	oaPlatformAcct = "444455556666"
	oaPrincipalID  = "AIDAPLATFORMEXAMPLE1"
	oaDiscovery    = "arn:aws:iam::" + opAcct + ":role/ExampleDiscovery"
)

// oaRecord is one CloudTrail record of p3NewGov's account.
func oaRecord(t *testing.T, at time.Time, source, name string, ident, extra map[string]any) agentruntime.Event {
	t.Helper()
	m := map[string]any{"eventVersion": "1.09", "eventID": uuid.NewString(), "eventTime": at.Format(time.RFC3339), "eventSource": source,
		"eventName": name, "eventType": "AwsApiCall", "eventCategory": "Management", "recipientAccountId": opAcct,
		"awsRegion": "us-east-1", "sourceIPAddress": "198.51.100.20", "userAgent": "aws-sdk-go-v2/1.30", "userIdentity": ident}
	for k, v := range extra {
		m[k] = v
	}
	raw, _ := json.Marshal(m)
	e, err := agentruntime.ParseCloudTrailRecord(raw)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// oaRefusals are ten reads refused to role: as CloudFormation makes them for
// AuthSec's setup role, or (direct) made by the role's own session.
func oaRefusals(t *testing.T, role string, from time.Time, direct bool) []agentruntime.Event {
	arn, key := "arn:aws:iam::"+opAcct+":role/"+role, "ASIAEXAMPLESETUP0001"
	if direct {
		key = "ASIAEXAMPLEDEPLOY001"
	}
	ident := map[string]any{"type": "AssumedRole", "principalId": "AROAEXAMPLESETUP0001:setup", "accountId": opAcct,
		"arn": "arn:aws:sts::" + opAcct + ":assumed-role/" + role + "/setup", "accessKeyId": key,
		"sessionContext": map[string]any{"sessionIssuer": map[string]any{"type": "Role", "principalId": "AROAEXAMPLESETUP0001",
			"arn": arn, "accountId": opAcct, "userName": role}, "attributes": map[string]any{"creationDate": from.Add(-time.Minute).Format(time.RFC3339)}}}
	extra := map[string]any{"readOnly": true, "errorCode": "AccessDenied", "errorMessage": "User is not authorized to perform this action"}
	if !direct {
		ident["invokedBy"] = "cloudformation.amazonaws.com"
		extra["sourceIPAddress"], extra["userAgent"] = "cloudformation.amazonaws.com", "cloudformation.amazonaws.com"
	}
	var out []agentruntime.Event
	for i, op := range []string{"iam GetAccountSummary", "iam ListAttachedRolePolicies", "iam ListAttachedRolePolicies", "iam ListAttachedRolePolicies",
		"iam ListRolePolicies", "iam ListRolePolicies", "events ListTagsForResource", "events ListTagsForResource",
		"events ListTagsForResource", "events ListTagsForResource"} {
		var service, name string
		_, _ = fmt.Sscan(op, &service, &name)
		out = append(out, oaRecord(t, from.Add(time.Duration(3*i)*time.Second), service+".amazonaws.com", name, ident, extra))
	}
	return out
}

func oaOpens(t *testing.T, conn uuid.UUID, from time.Time) []agentruntime.Event {
	var out []agentruntime.Event
	for i := 0; i < 6; i++ {
		out = append(out, oaRecord(t, from.Add(time.Duration(26*i)*time.Second), "sts.amazonaws.com", "AssumeRole",
			map[string]any{"type": "AWSAccount", "principalId": oaPrincipalID, "accountId": oaPlatformAcct},
			map[string]any{"requestParameters": map[string]any{"roleArn": oaDiscovery,
				"roleSessionName": "authsec-discovery-" + fmt.Sprintf("%x", conn[:8])}}))
	}
	return out
}

func oaCount(t *testing.T, db *gorm.DB, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := db.Raw(sql, args...).Scan(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n
}

// AuthSec's own setup and scans open no incident and keep their evidence and
// tracking decisions; incidents opened before provenance was known stay as
// stored and are labelled when read; anyone else's stay as they were.
func TestAuthSecOwnActivityIsOperationalNotBehavioural(t *testing.T) {
	db := igaDB(t)
	c4Setup(t, db)
	if ok, reason := services.AgentCasesStatus(db); !ok {
		t.Skipf("case schema not present: %s", reason)
	}
	ctx := context.Background()
	t.Setenv("AUTHSEC_AWS_DISCOVERY_PRINCIPAL_ARN", "arn:aws:iam::"+oaPlatformAcct+":user/platform")
	t.Setenv("AUTHSEC_AWS_DISCOVERY_PRINCIPAL_ID", "")
	now, old := p3NewGov(t, db, "own-activity-new"), p3NewGov(t, db, "own-activity-old")
	other := p3NewGov(t, db, "own-activity-other")
	for _, g := range []*p3Gov{now, old} {
		p3exec(t, db, `UPDATE cloud_connector SET attrs = attrs || jsonb_build_object('role_arn', ?::text) WHERE workspace_id = ? AND id = ?`,
			oaDiscovery, g.ws, g.conn)
	}
	created := time.Now().UTC().Truncate(time.Second).Add(-40 * time.Minute)
	execRole := func(g *p3Gov) string { return "AuthSecStreamExec-" + g.conn.String() }
	reader := &opReader{reads: map[uuid.UUID]int{}, stacks: map[uuid.UUID][]awsdiscovery.EventStreamStack{}, res: map[string][]awsdiscovery.StackResource{}}
	t.Cleanup(services.SetAWSManagedStackReader(reader))
	record := func(g *p3Gov) {
		id := "arn:aws:cloudformation:us-east-1:" + opAcct + ":stack/AuthSec-EventStream-" + g.conn.String()[:8] + "/a"
		reader.mu.Lock()
		reader.stacks[g.conn] = []awsdiscovery.EventStreamStack{{Region: "us-east-1", StackID: id, StackName: "AuthSec-EventStream-" + g.conn.String()[:8],
			StackStatus: "CREATE_IN_PROGRESS", CreatedAt: created,
			// 2026-12-24: the setup role's policy lacked these reads (granted from 2026-12-31, AS-513).
			TemplateVersion: "2026-12-24"}}
		reader.res[id] = []awsdiscovery.StackResource{{LogicalID: "AuthSecStackSetExecutionRole", Type: "AWS::IAM::Role", PhysicalID: execRole(g), Status: "CREATE_COMPLETE"}}
		reader.mu.Unlock()
	}
	send := func(g *p3Gov, events ...agentruntime.Event) {
		t.Helper()
		if err := agentruntime.Dispatch(ctx, g.ws, g.conn, events); err != nil {
			t.Fatal(err)
		}
	}

	// History: the incidents were opened while nothing proved whose calls
	// these were.
	send(old, oaRefusals(t, execRole(old), created.Add(72*time.Second), false)...)
	send(old, oaOpens(t, old.conn, created.Add(10*time.Minute))...)
	send(old, oaRefusals(t, "example-deployer", created.Add(20*time.Minute), true)...)
	svc := services.NewAgentCaseService(db)
	list := func(g *p3Gov, class, cursor string, limit int) *services.AgentCasePage {
		t.Helper()
		p, err := svc.Page(ctx, g.ws, services.AgentCaseFilter{State: "open", Activity: class}, cursor, limit)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	before := list(old, "", "", 0)
	// The refusals, the regular pace, the first opening and the deployer's.
	if *before.Total != 4 || before.Activity["unresolved"] != 3 || before.Activity["customer"] != 1 {
		t.Fatalf("before provenance: %d cases, %v", *before.Total, before.Activity)
	}

	// Provenance arrives. The stored cases don't change; what is read does.
	t.Setenv("AUTHSEC_AWS_DISCOVERY_PRINCIPAL_ID", oaPrincipalID)
	record(old)
	if _, err := services.RefreshAWSManagedResources(ctx, db, old.ws, old.conn); err != nil {
		t.Fatal(err)
	}
	after := list(old, "", "", 0)
	if *after.Total != 4 || after.Activity["authsec_operational"] != 3 || after.Activity["customer"] != 1 || after.Activity["unresolved"] != 0 {
		t.Fatalf("after provenance: %d cases, %v", *after.Total, after.Activity)
	}
	checks := map[string]int{}
	for i, c := range after.Rows {
		b := before.Rows[i]
		if c.ID != b.ID || c.Title != b.Title || c.Severity != b.Severity || c.State != b.State || c.Revision != b.Revision {
			t.Errorf("reading a case changed it: %+v, was %+v", c, b)
		}
		if c.RecurrenceKey == "" {
			t.Errorf("a case of one detection and one identity has no recurrence key: %s", c.Title)
		}
		if c.ActivityClass != "authsec_operational" {
			continue
		}
		if c.ActivityBasis.Matched != c.ActivityBasis.Cited || len(c.ActivityBasis.Checks) != 1 || len(c.ActivityBasis.Unproven) != 0 {
			t.Errorf("basis: %+v", c.ActivityBasis)
		}
		checks[c.ActivityBasis.Checks[0].Code]++
		if c.ActivityBasis.Checks[0].Code == services.OwnCallSetupRefused && (c.ActivityBasis.Cited != 10 || c.ActivityBasis.TargetNotRecorded != 9) {
			t.Errorf("the refusals' basis: %+v", c.ActivityBasis)
		}
		one, err := svc.Get(ctx, old.ws, c.ID)
		if err != nil || one.ActivityClass != c.ActivityClass || one.ActivityBasis.Matched != c.ActivityBasis.Matched {
			t.Errorf("the case's own page says %+v (%v)", one, err)
		}
	}
	if checks[services.OwnCallSetupRefused] != 1 || checks[services.OwnCallDiscoveryOpened] != 2 {
		t.Errorf("matched %v, want one case of refusals and two of openings", checks)
	}

	// The filter counts and pages by class; the counts stay the unfiltered ones.
	p1 := list(old, "authsec_operational", "", 1)
	if *p1.Total != 3 || len(p1.Rows) != 1 || p1.Next == "" || p1.Activity["customer"] != 1 {
		t.Fatalf("first page of AuthSec's own: total %d, %d rows, %v", *p1.Total, len(p1.Rows), p1.Activity)
	}
	p2 := list(old, "authsec_operational", p1.Next, 2)
	if len(p2.Rows) != 2 || p2.Next != "" || p2.Rows[0].ID == p1.Rows[0].ID {
		t.Fatalf("second page: %+v", p2.Rows)
	}
	if rest := list(old, "customer,mixed,unresolved", "", 0); *rest.Total != 1 || rest.Rows[0].ActivityClass != "customer" {
		t.Fatalf("without AuthSec's own: %+v", rest.Rows)
	}

	// What no check covers keeps a case out of AuthSec's own: a GuardDuty
	// finding beside its calls, or calls the alert matched and doesn't cite.
	var refusals uuid.UUID
	for _, c := range after.Rows {
		if c.ActivityClass == "authsec_operational" && c.ActivityBasis.Checks[0].Code == services.OwnCallSetupRefused {
			refusals = c.ID
		}
	}
	unsettled := func(why, change, back string) {
		t.Helper()
		in := ` WHERE workspace_id = ? AND id IN (SELECT alert_id FROM agent_case_alert WHERE case_id = ?)`
		p3exec(t, db, `UPDATE agent_alert SET `+change+in, old.ws, refusals)
		c, err := svc.Get(ctx, old.ws, refusals)
		if err != nil || c.ActivityClass != "unresolved" || c.ActivityBasis.Matched != 10 || len(c.ActivityBasis.Unproven) != 1 ||
			c.ActivityBasis.Unproven[0].Code != why {
			t.Errorf("%s: %s %+v (%v)", why, c.ActivityClass, c.ActivityBasis, err)
		}
		if p := list(old, "customer,mixed,unresolved", "", 0); *p.Total != 2 {
			t.Errorf("%s: leaving out AuthSec's own hides the case: %d left", why, *p.Total)
		}
		p3exec(t, db, `UPDATE agent_alert SET `+back+in, old.ws, refusals)
	}
	unsettled(services.ActivityDoubtNotACall, `evidence = evidence || '[{"event_id":"guardduty:f1:2026-12-01T10:00:00Z","source":"guardduty"}]'::jsonb`, `evidence = evidence - -1`)
	unsettled(services.ActivityDoubtNotCited, `event_count = event_count + 100`, `event_count = event_count - 100`)

	var ge *services.GovError
	if _, err := svc.Page(ctx, old.ws, services.AgentCaseFilter{Activity: "authsec"}, "", 0); !errors.As(err, &ge) || ge.Status != http.StatusBadRequest {
		t.Fatalf("an unknown class: %v", err)
	}

	// New activity: provenance is read on the first refusal, so neither shape
	// opens anything, and every call keeps its record and its decision.
	record(now)
	send(now, oaRefusals(t, execRole(now), created.Add(72*time.Second), false)...)
	send(now, oaOpens(t, now.conn, created.Add(10*time.Minute))...)
	if al := arAlerts(t, db, now.ws); len(al) != 0 {
		t.Fatalf("AuthSec's own activity raised %+v", al)
	}
	if n := oaCount(t, db, `SELECT count(*) FROM agent_evidence_event WHERE workspace_id = ?`, now.ws); n != 16 {
		t.Errorf("%d records kept, want 16", n)
	}
	if n := oaCount(t, db, `SELECT count(DISTINCT event_id) FROM agent_tracking_decision WHERE workspace_id = ?`, now.ws); n != 16 {
		t.Errorf("%d tracking decisions kept, want 16", n)
	}

	st, err := services.SelfTrafficReport(ctx, db, now.ws, created, created.Add(time.Hour))
	if err != nil || st.Total != 16 || st.Self != 16 || st.Categories[services.SelfTrafficProvisioning].Count != 10 {
		t.Errorf("AuthSec's own traffic: %+v %v", st, err)
	}

	// The refusals are integration health: what was refused, and that the
	// setup role's policy lacks it.
	h, err := services.NewAgentRuntimeIngestService(db).Health(ctx, now.ws, now.conn, false)
	if err != nil {
		t.Fatal(err)
	}
	r := h.SetupRefusals
	if r == nil || r.Calls != 10 || len(r.Operations) != 4 || r.DefinedIn.Role != "AuthSecStackSetExecutionRole" || r.DefinedIn.Policy == "" {
		t.Fatalf("setup refusals: %+v", r)
	}
	for _, o := range r.Operations {
		if o.InPolicy || o.Permission == "" || o.Comparison != services.SetupPermissionMissing || o.EventSource == "" {
			t.Errorf("%+v: the setup role's policy doesn't allow it", o)
		}
	}
	if want := (services.SetupComparisonTotals{Operations: 4, Evaluated: 4, Missing: 4}); r.Totals != want {
		t.Errorf("setup totals %+v, want %+v", r.Totals, want)
	}

	// The incident's own ten calls against the same policy, whatever window
	// the integration's health reads. Counts are of operations, not calls.
	cmp, err := svc.SetupComparison(ctx, old.ws, refusals)
	if err != nil || !cmp.Available || cmp.Calls != 10 || cmp.Capped || cmp.FirstAt == nil || cmp.LastAt == nil || !cmp.LastAt.After(*cmp.FirstAt) ||
		cmp.ConnectorID == nil || *cmp.ConnectorID != old.conn || !strings.HasSuffix(cmp.RoleARN, ":role/"+execRole(old)) || cmp.PolicyNewer ||
		cmp.DefinedIn == nil || cmp.DefinedIn.TemplateVersion == nil || cmp.Totals != (services.SetupComparisonTotals{Operations: 4, Evaluated: 4, Missing: 4}) {
		t.Fatalf("the incident's comparison: %+v %v", cmp, err)
	}
	// The stack updated its policy after the calls: they were refused under
	// an earlier one, and the comparison says so.
	p3exec(t, db, `UPDATE aws_managed_resource SET stack_updated_at = now() WHERE workspace_id = ?`, old.ws)
	if cmp, err := svc.SetupComparison(ctx, old.ws, refusals); err != nil || !cmp.PolicyNewer {
		t.Fatalf("a policy written after the calls: %+v %v", cmp, err)
	}
	// Another incident has none, and another workspace can't read this one.
	for _, c := range after.Rows {
		if c.ID == refusals {
			continue
		}
		if cmp, err := svc.SetupComparison(ctx, old.ws, c.ID); err != nil || cmp.Available || cmp.Reason != services.SetupCompareNoCalls || len(cmp.Operations) != 0 {
			t.Errorf("%s: %+v %v", c.Title, cmp, err)
		}
	}
	// Records that aren't held make the counts lower bounds; with none left, or
	// no setup role on record, that is the reason, never "none refused".
	p3exec(t, db, `DELETE FROM agent_evidence_event WHERE id = (SELECT id FROM agent_evidence_event WHERE workspace_id = ? AND outcome = 'denied' ORDER BY event_time LIMIT 1)`, old.ws)
	if cmp, err := svc.SetupComparison(ctx, old.ws, refusals); err != nil || !cmp.Available || !cmp.Capped || cmp.Calls != 9 {
		t.Errorf("one record gone: %+v %v", cmp, err)
	}
	if _, err := svc.SetupComparison(ctx, other.ws, refusals); !errors.As(err, &ge) || ge.Status != http.StatusNotFound {
		t.Fatalf("another workspace read the comparison: %v", err)
	}

	// Another workspace on the same AWS account, whose stack isn't this one:
	// the incident opens as before and isn't called AuthSec's.
	send(other, oaRefusals(t, execRole(now), created.Add(72*time.Second), false)...)
	if p := list(other, "", "", 0); *p.Total != 1 || p.Rows[0].ActivityClass != "unresolved" || p.Rows[0].ActivityBasis.Matched != 0 {
		t.Fatalf("another workspace's incident: %+v", p.Rows)
	}
	if h, err := services.NewAgentRuntimeIngestService(db).Health(ctx, other.ws, other.conn, false); err != nil || h.SetupRefusals != nil {
		t.Fatalf("another workspace's health: %+v %v", h, err)
	}
}
