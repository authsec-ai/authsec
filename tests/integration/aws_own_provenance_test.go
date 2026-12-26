package integration

// AS-260..AS-263 against a real database: the provenance of AuthSec's own
// event-stream resources (aws_managed_resource, migration 451) recorded from
// a fake stack reader, the alert path's one provenance refresh on a miss,
// AuthSec's own setup raising no incident while a trust change on the same
// role does, a lookalike in another workspace alerting as before, another
// connector never taking a row over, and the read-only review list of
// earlier wrong incidents. Every read from a second workspace: nothing.
//
// Needs IGA_TEST_DSN (skipped otherwise).

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/services"
)

const opAcct = "111111111111" // p3NewGov's account

// opReader serves stacks per connector and counts its reads.
type opReader struct {
	mu     sync.Mutex
	stacks map[uuid.UUID][]awsdiscovery.EventStreamStack
	res    map[string][]awsdiscovery.StackResource
	reads  map[uuid.UUID]int
}

func (r *opReader) EventStreamStacks(_ context.Context, _, conn uuid.UUID, region string) ([]awsdiscovery.EventStreamStack, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reads[conn]++
	var out []awsdiscovery.EventStreamStack
	for _, s := range r.stacks[conn] {
		if s.Region == region {
			out = append(out, s)
		}
	}
	return out, nil
}

func (r *opReader) StackResources(_ context.Context, _, _ uuid.UUID, _, stackID string) ([]awsdiscovery.StackResource, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if rs, ok := r.res[stackID]; ok {
		return rs, nil
	}
	return nil, errors.New("no such stack")
}

func (r *opReader) readsOf(conn uuid.UUID) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reads[conn]
}

// opEvent is a sanitised UberX fixture in p3NewGov's account at at.
func opEvent(t *testing.T, file string, at time.Time, mutate func(m map[string]any)) agentruntime.Event {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "services", "testdata", "cloudtrail", file))
	if err != nil {
		t.Fatal(err)
	}
	raw = []byte(strings.ReplaceAll(string(raw), "210987654321", opAcct))
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m["eventTime"] = at.Format(time.RFC3339)
	m["eventID"] = uuid.NewString()
	if mutate != nil {
		mutate(m)
	}
	b, _ := json.Marshal(m)
	e, err := agentruntime.ParseCloudTrailRecord(b)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func opManaged(t *testing.T, db *gorm.DB, ws, conn uuid.UUID) map[string]uuid.UUID {
	t.Helper()
	var rows []struct {
		PhysicalARN string
		ConnectorID uuid.UUID
	}
	if err := tenancy.InWorkspaceRead(context.Background(), db, ws, func(tx *gorm.DB) error {
		return tx.Raw(`SELECT physical_arn, connector_id FROM aws_managed_resource WHERE workspace_id = ? AND connector_id = ?`,
			ws, conn).Scan(&rows).Error
	}); err != nil {
		t.Fatal(err)
	}
	out := map[string]uuid.UUID{}
	for _, r := range rows {
		out[r.PhysicalARN] = r.ConnectorID
	}
	return out
}

func opD3(t *testing.T, db *gorm.DB, ws uuid.UUID) int {
	n := 0
	for _, a := range arAlerts(t, db, ws) {
		if a.Detection == "D3" {
			n++
		}
	}
	return n
}

func TestAWSOwnProvenanceRecordedAndApplied(t *testing.T) {
	db := igaDB(t)
	a := p3NewGov(t, db, "own-prov-a")
	b := p3NewGov(t, db, "own-prov-b")
	p3Audit(t, db, a.ws, b.ws)
	arSetup(t, db)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	created := now.Add(-30 * time.Minute)
	at := created.Add(28 * time.Second)

	const invoke = "AuthSec-EventStream-3c2f4e87-AuthSecEventInvokeRole-bF5doi589GxS"
	invokeARN := "arn:aws:iam::" + opAcct + ":role/" + invoke
	stackA := awsdiscovery.EventStreamStack{Region: "us-east-1", StackID: "arn:aws:cloudformation:us-east-1:" + opAcct + ":stack/AuthSec-EventStream-3c2f4e87/a",
		StackName: "AuthSec-EventStream-3c2f4e87", StackStatus: "CREATE_COMPLETE", CreatedAt: created, TemplateVersion: "2026-12-16"}
	reader := &opReader{reads: map[uuid.UUID]int{},
		stacks: map[uuid.UUID][]awsdiscovery.EventStreamStack{a.conn: {stackA}},
		res: map[string][]awsdiscovery.StackResource{stackA.StackID: {
			{LogicalID: "AuthSecEventInvokeRole", Type: "AWS::IAM::Role", PhysicalID: invoke, Status: "CREATE_COMPLETE"},
			{LogicalID: "AuthSecEventConnection", Type: "AWS::Events::Connection", PhysicalID: "AuthSecEventConnection-Ab12Cd34", Status: "CREATE_COMPLETE"},
		}}}
	t.Cleanup(services.SetAWSManagedStackReader(reader))

	// 1. The UberX setup events arrive before any provenance: the alert
	//    path refreshes it once and raises nothing.
	create := opEvent(t, "own_stream_invoke_role_create.json", at, nil)
	put := opEvent(t, "own_stream_invoke_role_put_policy.json", at, nil)
	if err := agentruntime.Dispatch(ctx, a.ws, a.conn, []agentruntime.Event{create, put}); err != nil {
		t.Fatal(err)
	}
	if n := opD3(t, db, a.ws); n != 0 {
		t.Fatalf("AuthSec's own setup raised %d D3 alerts", n)
	}
	if reader.readsOf(a.conn) != 1 {
		t.Fatalf("provenance read %d times on the miss, want 1", reader.readsOf(a.conn))
	}
	got := opManaged(t, db, a.ws, a.conn)
	if len(got) != 2 || got[invokeARN] != a.conn {
		t.Fatalf("recorded: %v", got)
	}

	// 2. The connection's secret read by EventBridge's API destinations
	//    role on delivery: quiet, without another read of the stacks.
	read := opEvent(t, "own_stream_connection_secret_read.json", now.Add(-time.Minute), nil)
	if err := agentruntime.Dispatch(ctx, a.ws, a.conn, []agentruntime.Event{read}); err != nil {
		t.Fatal(err)
	}
	for _, al := range arAlerts(t, db, a.ws) {
		if al.Detection == "D1" {
			t.Fatalf("the connection secret's delivery read raised D1: %+v", al)
		}
	}

	// 3. A trust change on the same role, by CloudFormation, in the window:
	//    D3 as before, and the throttle keeps the stacks unread.
	trust := opEvent(t, "own_stream_invoke_role_put_policy.json", at.Add(time.Minute), func(m map[string]any) {
		m["eventName"] = "UpdateAssumeRolePolicy"
		m["requestParameters"] = map[string]any{"roleName": invoke,
			"policyDocument": `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}`}
	})
	if err := agentruntime.Dispatch(ctx, a.ws, a.conn, []agentruntime.Event{trust}); err != nil {
		t.Fatal(err)
	}
	if n := opD3(t, db, a.ws); n != 1 {
		t.Fatalf("the trust change raised %d D3 alerts, want 1", n)
	}
	if reader.readsOf(a.conn) != 1 {
		t.Fatalf("the stacks were read again within the throttle (%d)", reader.readsOf(a.conn))
	}

	// 4. The same role name in another workspace with no AuthSec stack: a
	//    lookalike. One refresh finds nothing; D3 as before.
	if err := agentruntime.Dispatch(ctx, b.ws, b.conn, []agentruntime.Event{opEvent(t, "own_stream_invoke_role_create.json", at, nil)}); err != nil {
		t.Fatal(err)
	}
	if n := opD3(t, db, b.ws); n != 1 {
		t.Fatalf("a lookalike without provenance raised %d D3 alerts, want 1", n)
	}
	if reader.readsOf(b.conn) != 1 || len(opManaged(t, db, b.ws, b.conn)) != 0 {
		t.Fatalf("lookalike refresh: reads %d, rows %v", reader.readsOf(b.conn), opManaged(t, db, b.ws, b.conn))
	}
	// Workspace B never reads A's provenance.
	if rows := opManaged(t, db, b.ws, a.conn); len(rows) != 0 {
		t.Fatalf("workspace B read A's provenance: %v", rows)
	}

	// 5. Another connector of A's workspace (one connector per account)
	//    shown a stack of A's account records nothing and takes nothing:
	//    a stack counts only in its own connector's account.
	other := uuid.New()
	p3exec(t, db, `INSERT INTO cloud_connector (id, workspace_id, provider, scope_kind, scope_id, auth_ref)
		VALUES (?, ?, 'aws', 'account', '222222222222', 'vault://own-prov/other')`, other, a.ws)
	stackO := stackA
	stackO.StackID = "arn:aws:cloudformation:us-east-1:" + opAcct + ":stack/other/o"
	reader.mu.Lock()
	reader.stacks[other] = []awsdiscovery.EventStreamStack{stackO}
	reader.res[stackO.StackID] = reader.res[stackA.StackID]
	reader.mu.Unlock()
	res, err := services.RefreshAWSManagedResources(ctx, db, a.ws, other)
	if err != nil {
		t.Fatal(err)
	}
	if res.Recorded != 0 || len(opManaged(t, db, a.ws, other)) != 0 || opManaged(t, db, a.ws, a.conn)[invokeARN] != a.conn {
		t.Fatalf("another connector took the row: %+v", res)
	}

	// 6. Review of earlier wrong incidents: an alert from before provenance,
	//    whose evidence names the invoke role, is listed; nothing changes.
	evID := uuid.NewString()
	body, _ := json.Marshal(map[string]any{"v": 2, "provider": "aws", "event_id": evID, "event_source": "iam.amazonaws.com",
		"event_name": "CreateRole", "outcome": "success", "facts": map[string]string{"role_name": invoke}})
	p3exec(t, db, `INSERT INTO agent_evidence_event (workspace_id, provider, source, event_id, connector_id, event_time, raw_hash, body,
		principal, event_source, event_name) VALUES (?, 'aws', 'cloudtrail_poll', ?, ?, ?, ?, ?::jsonb, ?, 'iam.amazonaws.com', 'CreateRole')`,
		a.ws, evID, a.conn, at, strings.Repeat("ab", 32), string(body), "arn:aws:iam::"+opAcct+":role/OrganizationAccountAccessRole")
	refs, _ := json.Marshal([]map[string]any{{"event_id": evID, "time": at, "source": "iam.amazonaws.com", "name": "CreateRole"}})
	old := uuid.New()
	p3exec(t, db, `INSERT INTO agent_alert (id, workspace_id, connector_id, identity_id, subject_label, detection, severity, title,
		dedupe_key, first_seen, last_seen, evidence) VALUES (?, ?, ?, ?, 'unresolved', 'D3', 'high', 'Changed IAM', ?, ?, ?, ?::jsonb)`,
		old, a.ws, a.conn, uuid.New(), "own-prov-"+old.String(), at, at, string(refs))
	items, err := services.ListAWSOwnSetupAlertsForReview(ctx, db, a.ws, a.conn)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, it := range items {
		if it.AlertID == old {
			found = len(it.Resources) == 1 && it.Resources[0] == invokeARN && len(it.EventIDs) == 1
		}
	}
	if !found {
		t.Fatalf("the earlier incident is not listed for review: %+v", items)
	}
	var state string
	db.Raw(`SELECT state FROM agent_alert WHERE id = ?`, old).Scan(&state)
	if state != "open" {
		t.Fatalf("the review changed the alert: %s", state)
	}
	if items, err := services.ListAWSOwnSetupAlertsForReview(ctx, db, b.ws, a.conn); err != nil || len(items) != 0 {
		t.Fatalf("workspace B listed A's incidents: %v %+v", err, items)
	}
}
