package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/models"
	"github.com/authsec-ai/authsec/services"
)

// One alert per workload pattern (AS-390..AS-394, migration 555). A
// scheduled Lambda's every run is a new credential; repeated runs of ONE
// recognised workload firing the same detection on the same target extend one
// alert (and so stay in one case). A shared role, another target, an IAM user
// or a person's session stay per credential (C5-1), and workspaces never mix.

const wgUA = "Boto3/1.34.0 md/Botocore#1.34.0 ua/2.0 os/linux lang/python#3.12 exec-env/AWS_Lambda_python3.12"

type wgWorld struct {
	g *p3Gov
}

// wgRole seeds an IAM role and the Lambda functions that run as it.
func (w *wgWorld) wgRole(t *testing.T, name string, functions ...string) (arn, roleID string) {
	t.Helper()
	db := w.g.db
	arn = "arn:aws:iam::111111111111:role/" + name
	roleID = "AROA" + strings.ToUpper(strings.ReplaceAll(uuid.NewString(), "-", ""))[:16]
	attrs, _ := json.Marshal(map[string]string{"unique_id": roleID})
	role := uuid.New()
	arExec(t, db, `INSERT INTO cloud_identity (id, workspace_id, connector_id, kind, native_id, name, attrs)
		VALUES (?, ?, ?, ?, ?, ?, ?::jsonb)`, role, w.g.ws, w.g.conn, models.CloudIdentityIAMRole, arn, name, string(attrs))
	for _, fn := range functions {
		arExec(t, db, `INSERT INTO cloud_workload (workspace_id, connector_id, identity_id, runtime_kind, native_id, name, region, attrs)
			VALUES (?, ?, ?, ?, ?, ?, 'us-east-1', '{}'::jsonb)`, w.g.ws, w.g.conn, role, models.WorkloadLambdaFunction,
			"arn:aws:lambda:us-east-1:111111111111:function:"+fn, fn)
	}
	return arn, roleID
}

// wgRun is one Lambda run's secret read: the execution session is named
// after the function and carries its own temporary key.
func wgRun(id, roleARN, roleID, session, key, secret string, at time.Time) agentruntime.Event {
	created := at.Add(-2 * time.Second)
	parts := strings.Split(roleARN, "/")
	return agentruntime.Event{EventID: id, EventTime: at, EventSource: "secretsmanager.amazonaws.com", EventName: "GetSecretValue",
		EventType: "AwsApiCall", AccountID: "111111111111", Region: "us-east-1", SourceIP: "10.0.1.20", UserAgent: wgUA,
		PrincipalType: "AssumedRole", PrincipalARN: "arn:aws:sts::111111111111:assumed-role/" + parts[len(parts)-1] + "/" + session,
		SessionIssuerType: "Role", SessionIssuerARN: roleARN, SessionIssuerPrincipalID: roleID, SessionName: session,
		SessionCreatedAt: &created, AccessKeyID: key,
		RequestFacts: map[string]string{agentruntime.FactSecretID: secret}}
}

type wgAlert struct {
	ID           uuid.UUID
	Detection    string
	EventCount   int
	GroupedBy    string
	GroupedRuns  int
	AccessKeyIDs pq.StringArray `gorm:"type:text[]"`
	SessionKey   string
}

func wgAlerts(t *testing.T, db *gorm.DB, ws uuid.UUID) []wgAlert {
	t.Helper()
	var rows []wgAlert
	if err := db.Raw(`SELECT id, detection, event_count, grouped_by, grouped_runs, access_key_ids, session_key
	                    FROM agent_alert WHERE workspace_id = ? ORDER BY created_at, id`, ws).Scan(&rows).Error; err != nil {
		t.Fatal(err)
	}
	return rows
}

func wgCases(t *testing.T, db *gorm.DB, ws uuid.UUID) int64 {
	t.Helper()
	var n int64
	if err := db.Raw(`SELECT count(*) FROM agent_case WHERE workspace_id = ?`, ws).Scan(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n
}

func wgSetup(t *testing.T, db *gorm.DB) {
	t.Helper()
	agentruntime.ResetSinks()
	t.Cleanup(agentruntime.ResetSinks)
	agentruntime.SetResolver(services.NewAgentRuntimeResolver(db))
	agentruntime.RegisterSink(services.NewAgentAlertSink(db))
}

func wgDispatch(t *testing.T, g *p3Gov, es ...agentruntime.Event) {
	t.Helper()
	if err := agentruntime.Dispatch(context.Background(), g.ws, g.conn, es); err != nil {
		t.Fatal(err)
	}
}

// 1. One function, five runs, five sessions, the same secret: one alert with
// five events and five runs, every key on it, one case.
func TestAS390WorkloadRunsShareOneAlert(t *testing.T) {
	db := igaDB(t)
	w := &wgWorld{g: p3NewGov(t, db, "as390-runs")}
	wgSetup(t, db)
	arn, rid := w.wgRole(t, "uberx-ureview-role", "uberx-ureview")
	now := time.Now().UTC().Truncate(time.Second)
	for i := 0; i < 5; i++ {
		at := now.Add(time.Duration(-70+15*i) * time.Minute)
		wgDispatch(t, w.g, wgRun(fmt.Sprintf("as390-run-%d", i), arn, rid, "uberx-ureview",
			fmt.Sprintf("ASIARUN%013d", i), "prod/payroll-db", at))
	}
	as := wgAlerts(t, db, w.g.ws)
	if len(as) != 1 || as[0].Detection != "D1" || as[0].EventCount != 5 || as[0].GroupedBy != "workload_pattern" || as[0].GroupedRuns != 5 {
		t.Fatalf("alerts %+v, want one grouped D1 with 5 events and 5 runs", as)
	}
	if len(as[0].AccessKeyIDs) != 5 {
		t.Fatalf("access_key_ids %v, want every run's key", as[0].AccessKeyIDs)
	}
	if n := wgCases(t, db, w.g.ws); n != 1 {
		t.Fatalf("%d cases, want 1", n)
	}
	v, err := services.NewAgentAlertService(db).Get(context.Background(), w.g.ws, as[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if v.GroupedBy != "workload_pattern" || v.GroupedRuns != 5 || v.GroupedWorkloadID == nil {
		t.Fatalf("alert view grouping: %q %d %v", v.GroupedBy, v.GroupedRuns, v.GroupedWorkloadID)
	}
	raw, _ := json.Marshal(v)
	if !strings.Contains(string(raw), `"grouped_by":"workload_pattern"`) || !strings.Contains(string(raw), `"grouped_runs":5`) {
		t.Fatalf("alert JSON lacks the grouping: %s", raw)
	}
	// Resolved, the next run opens a new alert (never hidden in a closed one).
	if _, err := services.NewAgentAlertService(db).Resolve(context.Background(), w.g.ws, as[0].ID, w.g.author, "benign", "scheduled job"); err != nil {
		t.Fatal(err)
	}
	wgDispatch(t, w.g, wgRun("as390-run-5", arn, rid, "uberx-ureview", "ASIARUN0000000000005", "prod/payroll-db", now.Add(-2*time.Minute)))
	if as := wgAlerts(t, db, w.g.ws); len(as) != 2 || as[1].EventCount != 1 || as[1].GroupedRuns != 1 {
		t.Fatalf("after resolving: %+v, want a new alert", as)
	}
}

// 2. Two functions sharing one role: never grouped, never merged.
func TestAS390SharedRoleStaysPerCredential(t *testing.T) {
	db := igaDB(t)
	w := &wgWorld{g: p3NewGov(t, db, "as390-shared")}
	wgSetup(t, db)
	arn, rid := w.wgRole(t, "shared-exec-role", "fn-alpha", "fn-beta")
	now := time.Now().UTC().Truncate(time.Second)
	wgDispatch(t, w.g, wgRun("as390-sh-a1", arn, rid, "fn-alpha", "ASIASHAREDA000000001", "prod/shared", now.Add(-50*time.Minute)))
	wgDispatch(t, w.g, wgRun("as390-sh-b1", arn, rid, "fn-beta", "ASIASHAREDB000000001", "prod/shared", now.Add(-45*time.Minute)))
	wgDispatch(t, w.g, wgRun("as390-sh-a2", arn, rid, "fn-alpha", "ASIASHAREDA000000002", "prod/shared", now.Add(-35*time.Minute)))
	wgDispatch(t, w.g, wgRun("as390-sh-b2", arn, rid, "fn-beta", "ASIASHAREDB000000002", "prod/shared", now.Add(-30*time.Minute)))
	as := wgAlerts(t, db, w.g.ws)
	if len(as) != 4 {
		t.Fatalf("alerts %+v, want one per credential (4)", as)
	}
	for _, a := range as {
		if a.GroupedBy != "" || a.EventCount != 1 || len(a.AccessKeyIDs) != 1 {
			t.Fatalf("shared-role alert grouped or merged: %+v", a)
		}
	}
}

// 3. One function reading two secrets on every run: one alert per secret.
func TestAS390DifferentTargetsAreDifferentAlerts(t *testing.T) {
	db := igaDB(t)
	w := &wgWorld{g: p3NewGov(t, db, "as390-targets")}
	wgSetup(t, db)
	arn, rid := w.wgRole(t, "two-secrets-role", "two-secrets")
	now := time.Now().UTC().Truncate(time.Second)
	for i := 0; i < 3; i++ {
		at := now.Add(time.Duration(-50+15*i) * time.Minute)
		key := fmt.Sprintf("ASIATWO%013d", i)
		wgDispatch(t, w.g,
			wgRun(fmt.Sprintf("as390-t-%d-a", i), arn, rid, "two-secrets", key, "prod/secret-a", at),
			wgRun(fmt.Sprintf("as390-t-%d-b", i), arn, rid, "two-secrets", key, "prod/secret-b", at.Add(time.Second)))
	}
	as := wgAlerts(t, db, w.g.ws)
	if len(as) != 2 {
		t.Fatalf("alerts %+v, want one per secret (2)", as)
	}
	for _, a := range as {
		if a.GroupedBy != "workload_pattern" || a.EventCount != 3 || a.GroupedRuns != 3 {
			t.Fatalf("per-secret alert: %+v, want 3 events over 3 runs", a)
		}
	}
}

// 4 and 5. An IAM user's two keys, and a person's console session named like
// the function: unchanged, one alert per credential.
func TestAS390UsersAndPeopleUnchanged(t *testing.T) {
	db := igaDB(t)
	w := &wgWorld{g: p3NewGov(t, db, "as390-people")}
	wgSetup(t, db)
	arn, rid := w.wgRole(t, "person-role", "person-fn")
	userARN := "arn:aws:iam::111111111111:user/ci-bot"
	arExec(t, db, `INSERT INTO cloud_identity (id, workspace_id, connector_id, kind, native_id, name)
		VALUES (?, ?, ?, 'iam_user', ?, 'ci-bot')`, uuid.New(), w.g.ws, w.g.conn, userARN)
	now := time.Now().UTC().Truncate(time.Second)
	user := func(id, key string, at time.Time) agentruntime.Event {
		return agentruntime.Event{EventID: id, EventTime: at, EventSource: "secretsmanager.amazonaws.com", EventName: "GetSecretValue",
			EventType: "AwsApiCall", AccountID: "111111111111", Region: "us-east-1", SourceIP: "10.0.1.30", UserAgent: wgUA,
			PrincipalType: "IAMUser", PrincipalARN: userARN, AccessKeyID: key,
			RequestFacts: map[string]string{agentruntime.FactSecretID: "prod/ci"}}
	}
	wgDispatch(t, w.g, user("as390-u-1", "AKIAUSERKEY000000001", now.Add(-40*time.Minute)))
	wgDispatch(t, w.g, user("as390-u-2", "AKIAUSERKEY000000002", now.Add(-30*time.Minute)))
	// A person in the console: a session named after themselves (not the
	// function), then a session of the role from the AWS console.
	console := func(id, session, key string, at time.Time) agentruntime.Event {
		e := wgRun(id, arn, rid, session, key, "prod/payroll-db", at)
		e.UserAgent, e.SourceIP = "AWS Internal", "198.51.100.7"
		return e
	}
	wgDispatch(t, w.g, console("as390-c-1", "alice@example.com", "ASIACONSOLE000000001", now.Add(-25*time.Minute)))
	wgDispatch(t, w.g, console("as390-c-2", "alice@example.com", "ASIACONSOLE000000002", now.Add(-20*time.Minute)))
	as := wgAlerts(t, db, w.g.ws)
	if len(as) != 4 {
		t.Fatalf("alerts %+v, want one per credential (4)", as)
	}
	for _, a := range as {
		if a.GroupedBy != "" || a.EventCount != 1 || len(a.AccessKeyIDs) != 1 {
			t.Fatalf("a user's or person's alert grouped or merged: %+v", a)
		}
	}
}

// 6. Two workspaces with the same role, function and secret: their runs never
// share an alert or a case.
func TestAS390WorkspaceIsolation(t *testing.T) {
	db := igaDB(t)
	a := &wgWorld{g: p3NewGov(t, db, "as390-iso-a")}
	b := &wgWorld{g: p3NewGov(t, db, "as390-iso-b")}
	wgSetup(t, db)
	arnA, ridA := a.wgRole(t, "iso-role", "iso-fn")
	arnB, ridB := b.wgRole(t, "iso-role", "iso-fn")
	now := time.Now().UTC().Truncate(time.Second)
	for i := 0; i < 3; i++ {
		at := now.Add(time.Duration(-40+15*i) * time.Minute)
		// The same CloudTrail event ids and keys in both workspaces.
		wgDispatch(t, a.g, wgRun(fmt.Sprintf("as390-iso-%d", i), arnA, ridA, "iso-fn", fmt.Sprintf("ASIAISO%013d", i), "prod/db", at))
		wgDispatch(t, b.g, wgRun(fmt.Sprintf("as390-iso-%d", i), arnB, ridB, "iso-fn", fmt.Sprintf("ASIAISO%013d", i), "prod/db", at))
	}
	for _, g := range []*p3Gov{a.g, b.g} {
		as := wgAlerts(t, db, g.ws)
		if len(as) != 1 || as[0].EventCount != 3 || as[0].GroupedRuns != 3 {
			t.Fatalf("workspace %s alerts %+v, want its own grouped alert of 3", g.ws, as)
		}
		if n := wgCases(t, db, g.ws); n != 1 {
			t.Fatalf("workspace %s: %d cases, want 1", g.ws, n)
		}
	}
	idA, idB := wgAlerts(t, db, a.g.ws)[0].ID, wgAlerts(t, db, b.g.ws)[0].ID
	if _, err := services.NewAgentAlertService(db).Get(context.Background(), b.g.ws, idA); err == nil {
		t.Fatal("workspace B read workspace A's grouped alert")
	}
	if idA == idB {
		t.Fatal("one alert for two workspaces")
	}
}
