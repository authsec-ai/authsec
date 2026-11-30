package integration

// C3-1 (SPEC-authsec-iga-backend.md §5.3): posture.crown_jewel_reach moves
// through the REAL path -- a scan through the real worker with fake AWS
// clients, the projection, a classification through PUT
// /resources/:id/classification, and the metric read by the history service.
// No graph or classification row is inserted by the test. Another workspace
// never counts A's identities and cannot classify A's resource (404).
//
// Needs IGA_TEST_DSN (skipped otherwise).

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	bedrockagenttypes "github.com/aws/aws-sdk-go-v2/service/bedrockagent/types"
	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/services"
)

const c3PayrollBucket = "arn:aws:s3:::c3-payroll-records"

// c3AgentLab is a lab account whose Bedrock agent runs as AgentRole, which may
// read and write one bucket.
func c3AgentLab(t *testing.T, name string) (*p2Lab, *p2Account, *s3bFakes) {
	t.Helper()
	l := newP2Lab(t, name, true)
	a := l.account(accountA)
	roleARN := a.role("C3AgentRole", "AROAC3AGENTROLE00001")
	pol := a.managed("C3PayrollAccess", `{"Version":"2012-10-17","Statement":[`+
		`{"Sid":"Payroll","Effect":"Allow","Action":["s3:GetObject","s3:PutObject","s3:DeleteObject"],`+
		`"Resource":["`+c3PayrollBucket+`","`+c3PayrollBucket+`/*"]}]}`)
	a.attach("C3AgentRole", pol)
	f := &s3bFakes{bedrock: &fakeBedrock{agents: map[string]bedrockagenttypes.Agent{"C3AGENT001": {
		AgentId: aws.String("C3AGENT001"), AgentArn: aws.String("arn:aws:bedrock:us-east-1:" + accountA + ":agent/C3AGENT001"),
		AgentName: aws.String("payroll-bot"), AgentResourceRoleArn: aws.String(roleARN),
		FoundationModel: aws.String("amazon.titan-text-express-v1"), AgentStatus: bedrockagenttypes.AgentStatusPrepared,
	}}}}
	return l, a, f
}

func c3CrownJewelReach(t *testing.T, ws uuid.UUID, svc *services.HistoryService) services.MetricResult {
	t.Helper()
	services.ResetHistorySchemaCache()
	post, err := svc.Posture(context.Background(), ws, nil)
	if err != nil {
		t.Fatalf("posture: %v", err)
	}
	return histMetric(t, post.Metrics, services.PostureCrownJewelReach)
}

func TestC3CrownJewelReachThroughTheRealPath(t *testing.T) {
	l, a, f := c3AgentLab(t, "c3-cj-a")
	db := l.db
	svc := histSvc(db, &histClock{t: time.Now().UTC()})
	s3bScanAndProject(l, a, f)

	// The agent's identity holds a grant naming the bucket; nothing is a crown
	// jewel yet. The metric is AVAILABLE (it used to be source_missing forever).
	m := c3CrownJewelReach(t, l.ws, svc)
	if m.Status != services.MetricAvailable || m.Value == nil || *m.Value != 0 || m.Definition.Version != 2 {
		t.Fatalf("before classification: %+v", m)
	}

	// The scan wrote the bucket's cloud_resource row (read, never inserted).
	var ids []uuid.UUID
	db.Raw(`SELECT id FROM cloud_resource WHERE workspace_id = ? AND native_id = ?`, l.ws, c3PayrollBucket).Scan(&ids)
	if len(ids) != 1 {
		t.Fatalf("the scan wrote %d cloud_resource rows for the bucket, want 1", len(ids))
	}
	res := ids[0]

	// Classify through the route, as a workspace member.
	name := "Mira c3"
	user, membership := classMember(t, db, l.ws, &name, "mira-c3@test.local", "active")
	api := newAIAPI(t, db).as(l.ws, user, membership)
	code, body := api.do("PUT", "/resources/"+res.String()+"/classification",
		map[string]any{"crown_jewel": true, "reason": "payroll records"})
	if code != 200 {
		t.Fatalf("classify: %d %v", code, body)
	}

	// Workspace B: cannot classify A's resource, and never counts A's.
	wsB := newWorkspace(t, db, "c3-cj-b")
	nameB := "Bo c3"
	userB, memB := classMember(t, db, wsB, &nameB, "bo-c3@test.local", "active")
	apiB := newAIAPI(t, db).as(wsB, userB, memB)
	if code, _ := apiB.do("PUT", "/resources/"+res.String()+"/classification",
		map[string]any{"crown_jewel": false, "reason": "x"}); code != 404 {
		t.Fatalf("B classifying A's resource: %d, want 404", code)
	}

	m = c3CrownJewelReach(t, l.ws, svc)
	if m.Status != services.MetricAvailable || m.Value == nil || *m.Value != 1 {
		t.Fatalf("after classification: %+v", m)
	}
	if mb := c3CrownJewelReach(t, wsB, svc); mb.Value == nil || *mb.Value != 0 {
		t.Fatalf("B counts A's crown-jewel reach: %+v", mb)
	}

	// A second scan and projection keep the customer's classification and the
	// count.
	s3bScanAndProject(l, a, f)
	if m = c3CrownJewelReach(t, l.ws, svc); m.Value == nil || *m.Value != 1 {
		t.Fatalf("after a rescan: %+v", m)
	}
	var src string
	db.Raw(`SELECT sensitivity_source FROM cloud_resource WHERE id = ?`, res).Scan(&src)
	if src != "customer_classification" {
		t.Fatalf("a rescan replaced the customer's classification: %s", src)
	}

	// The grant leaving the role (policy detached) takes the identity out.
	a.detach("C3AgentRole", a.policyARN("C3PayrollAccess"))
	s3bScanAndProject(l, a, f)
	if m = c3CrownJewelReach(t, l.ws, svc); m.Value == nil || *m.Value != 0 {
		t.Fatalf("after the grant ended: %+v", m)
	}
	if !strings.Contains(m.Definition.Text, "cloud_resource.crown_jewel") {
		t.Fatalf("definition: %+v", m.Definition)
	}
}
