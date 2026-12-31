package services

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/tenancy"
)

func TestSecretNameOfARN(t *testing.T) {
	for arn, want := range map[string]string{
		"arn:aws:secretsmanager:us-east-1:111111111111:secret:uberx/pricing/svc-pricing-bot-key-AbC123": "uberx/pricing/svc-pricing-bot-key",
		"arn:aws:secretsmanager:us-east-1:111111111111:secret:a-b-c-000000":                             "a-b-c",
	} {
		if got, ok := agentruntime.SecretNameOfARN(arn); !ok || got != want {
			t.Errorf("%s: %q %v", arn, got, ok)
		}
	}
	for _, arn := range []string{
		"arn:aws:secretsmanager:us-east-1:111111111111:secret:uberx/key",        // partial ARN
		"arn:aws:secretsmanager:us-east-1:111111111111:secret:uberx/key-??????", // policy pattern
		"arn:aws:secretsmanager:us-east-1:111111111111:secret:uberx/*",          // wildcard
		"arn:aws:secretsmanager:us-east-1:111111111111:secret:uberx/key-AbC12!", // not a suffix
		"arn:aws:ssm:us-east-1:111111111111:parameter/uberx/key-AbC123",         // another service
		"arn:aws:secretsmanager:us-east-1:111111111111:secret:-AbC123",          // no name
	} {
		if got, ok := agentruntime.SecretNameOfARN(arn); ok {
			t.Errorf("%s matched %q", arn, got)
		}
	}
}

func TestTrackingSecretNameOf(t *testing.T) {
	conn := uuid.New()
	facts := func(v string) map[string]string { return map[string]string{agentruntime.FactSecretID: v} }
	src, op, acct, region := "secretsmanager.amazonaws.com", "GetSecretValue", "111111111111", "us-east-1"
	unk, nameOnly := agentruntime.TargetUnknown, agentruntime.TargetReasonNameOnly
	if q, ok := trackingSecretNameOf(src, op, &conn, acct, region, unk, nameOnly, facts("uberx/pricing/key")); !ok ||
		q != (trackingSecretName{Connector: conn, Account: acct, Region: region, Name: "uberx/pricing/key"}) {
		t.Fatalf("name-only read: %+v %v", q, ok)
	}
	for name, c := range map[string]struct {
		src, op, acct, region, basis, reason, id string
		conn                                     *uuid.UUID
	}{
		"resolved already": {src, op, acct, region, agentruntime.TargetFromRequest, "", "uberx/k", &conn},
		"other reason":     {src, op, acct, region, unk, agentruntime.TargetReasonAmbiguous, "uberx/k", &conn},
		"ssm":              {"ssm.amazonaws.com", "GetParameter", acct, region, unk, nameOnly, "uberx/k", &conn},
		"untracked op":     {src, "ListSecrets", acct, region, unk, nameOnly, "uberx/k", &conn},
		"no connector":     {src, op, acct, region, unk, nameOnly, "uberx/k", nil},
		"bad account":      {src, op, "12345", region, unk, nameOnly, "uberx/k", &conn},
		"no region":        {src, op, acct, "", unk, nameOnly, "uberx/k", &conn},
		"redacted name":    {src, op, acct, region, unk, nameOnly, "app/token=[redacted]", &conn},
		"several names":    {src, op, acct, region, unk, nameOnly, "a,b", &conn},
		"wildcard":         {src, op, acct, region, unk, nameOnly, "uberx/*", &conn},
		"empty":            {src, op, acct, region, unk, nameOnly, "", &conn},
		"possibly clipped": {src, op, acct, region, unk, nameOnly, string(make([]byte, 512)), &conn},
	} {
		if q, ok := trackingSecretNameOf(c.src, c.op, c.conn, c.acct, c.region, c.basis, c.reason, facts(c.id)); ok {
			t.Errorf("%s: unexpected query %+v", name, q)
		}
	}
}

// TestTrackingResolveSecretNames runs the inventory match against a migrated
// database, in workspace A's RLS transaction, with workspace B holding
// secrets of the same names, account and region (cross-tenant isolation).
// Needs IGA_TEST_DSN.
func TestTrackingResolveSecretNames(t *testing.T) {
	dsn := os.Getenv("IGA_TEST_DSN")
	if dsn == "" {
		t.Skip("IGA_TEST_DSN not set")
	}
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	const acct, east, west = "111111111111", "us-east-1", "us-west-2"
	arn := func(region, name, suffix string) string {
		return "arn:aws:secretsmanager:" + region + ":" + acct + ":secret:" + name + "-" + suffix
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := db.Exec(sql, args...).Error; err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	wsA, wsB, connA, connB := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	t.Cleanup(func() { db.Exec(`DELETE FROM workspaces WHERE id IN (?, ?)`, wsA, wsB) })
	for _, w := range []struct{ ws, conn uuid.UUID }{{wsA, connA}, {wsB, connB}} {
		exec(`INSERT INTO workspaces (id,name,slug,owner_user_id,workspace_type,workspace_domain,email,status,created_at,updated_at)
		      VALUES (?,?,NULL,?,'team',?,?,'active',NOW(),NOW())`, w.ws, "trkq-"+w.ws.String()[:8], w.ws, w.ws.String()+".test", w.ws.String()+"@test.local")
		exec(`INSERT INTO cloud_connector (id, workspace_id, provider, scope_kind, scope_id, auth_ref)
		      VALUES (?, ?, 'aws', 'account', ?, 'vault://trkq/a')`, w.conn, w.ws, acct)
	}
	secret := func(ws, conn uuid.UUID, native string, deleted bool) {
		t.Helper()
		var at *time.Time
		if deleted {
			now := time.Now().UTC()
			at = &now
		}
		exec(`INSERT INTO cloud_resource (workspace_id, connector_id, kind, native_id, resource_account, deleted_at)
		      VALUES (?, ?, 'secretsmanager_secret', ?, ?, ?)`, ws, conn, native, acct, at)
	}
	// Workspace A's inventory.
	secret(wsA, connA, arn(east, "uberx/pricing/svc-pricing-bot-key", "AbC123"), false)
	secret(wsA, connA, arn(west, "uberx/pricing/svc-pricing-bot-key", "ZyX987"), false) // same name, other region
	secret(wsA, connA, arn(east, "dup/key", "AAAAAA"), false)
	secret(wsA, connA, arn(east, "dup/key", "BBBBBB"), false) // two current secrets of one name
	secret(wsA, connA, arn(east, "gone/key", "CCCCCC"), true) // deleted
	secret(wsA, connA, "arn:aws:secretsmanager:us-east-1:111111111111:secret:wild/key-??????", false)
	// The connector's latest ListSecrets reading of us-east-1 lists one more;
	// an older reading listed another that is gone.
	oldRun, run := uuid.New(), uuid.New()
	for i, r := range []uuid.UUID{oldRun, run} {
		exec(`INSERT INTO cloud_scan_run (id, workspace_id, connector_id, generation, status, published_at) VALUES (?, ?, ?, ?, 'published', now())`,
			r, wsA, connA, i+1)
		exec(`INSERT INTO cloud_resource_policy_coverage (workspace_id, connector_id, scan_run_id, resource_form, region, state, collected_at)
		      VALUES (?, ?, ?, 'secretsmanager_secret', ?, 'complete', now() - make_interval(hours => ?))`, wsA, connA, r, east, 2-i)
	}
	exec(`INSERT INTO cloud_resource_policy_observation (workspace_id, scan_run_id, resource_form, region, resource_arn, policy_present, read_at)
	      VALUES (?, ?, 'secretsmanager_secret', ?, ?, false, now())`, wsA, run, east, arn(east, "listed/only", "DDDDDD"))
	exec(`INSERT INTO cloud_resource_policy_observation (workspace_id, scan_run_id, resource_form, region, resource_arn, policy_present, read_at)
	      VALUES (?, ?, 'secretsmanager_secret', ?, ?, false, now())`, wsA, oldRun, east, arn(east, "listed/old", "EEEEEE"))
	// Workspace B holds the same account and region, with its own secrets,
	// one of a name A asks for and one only B has.
	secret(wsB, connB, arn(east, "only/in-b", "FFFFFF"), false)
	secret(wsB, connB, arn(east, "dup/key", "GGGGGG"), false)

	q := func(conn uuid.UUID, region, name string) trackingSecretName {
		return trackingSecretName{Connector: conn, Account: acct, Region: region, Name: name}
	}
	qs := []trackingSecretName{
		q(connA, east, "uberx/pricing/svc-pricing-bot-key"),
		q(connA, west, "uberx/pricing/svc-pricing-bot-key"),
		q(connA, east, "dup/key"),
		q(connA, east, "gone/key"),
		q(connA, east, "wild/key"),
		q(connA, east, "listed/only"),
		q(connA, east, "listed/old"),
		q(connA, east, "only/in-b"),
		q(connA, east, "uberx/pricing"), // a prefix of a real name
		q(connB, east, "only/in-b"),     // B's connector asked in A's workspace
	}
	var got map[trackingSecretName]trackingSecretMatch
	if err := tenancy.InWorkspaceRead(context.Background(), db, wsA, func(tx *gorm.DB) error {
		var err error
		got, err = trackingResolveSecretNames(tx, wsA, qs)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	notIn, ambiguous := agentruntime.TargetReasonNameNotInInventory, agentruntime.TargetReasonNameAmbiguous
	want := []trackingSecretMatch{
		{Target: arn(east, "uberx/pricing/svc-pricing-bot-key", "AbC123")},
		{Target: arn(west, "uberx/pricing/svc-pricing-bot-key", "ZyX987")},
		{Reason: ambiguous},
		{Reason: notIn},
		{Reason: notIn},
		{Target: arn(east, "listed/only", "DDDDDD")},
		{Reason: notIn},
		{Reason: notIn},
		{Reason: notIn},
		{Reason: notIn},
	}
	for i, qq := range qs {
		if got[qq] != want[i] {
			t.Errorf("%s %s (connector A=%v): got %+v, want %+v", qq.Region, qq.Name, qq.Connector == connA, got[qq], want[i])
		}
	}
	if tg, b, r := applySecretMatch(got[qs[0]]); tg == "" || b != agentruntime.TargetFromInventoryName || r != "" {
		t.Errorf("applied match: %q %q %q", tg, b, r)
	}
	if tg, b, r := applySecretMatch(got[qs[2]]); tg != "" || b != agentruntime.TargetUnknown || r != ambiguous {
		t.Errorf("applied ambiguity: %q %q %q", tg, b, r)
	}

	// The read path: a stored record of a name-only read gets the
	// inventory's ARN, the weaker basis, and the target's classification;
	// the stored record itself is not changed.
	row := func(name, region string) trackingRow {
		body := `{"v":2,"provider":"aws","event_source":"secretsmanager.amazonaws.com","event_name":"GetSecretValue",` +
			`"target_basis":"unknown","target_reason":"name_without_arn","facts":{"secret_id":"` + name + `"}}`
		c := connA
		return trackingRow{AgentEvidenceEvent: AgentEvidenceEvent{ID: uuid.New(), Provider: "aws", EventID: uuid.NewString(),
			ConnectorID: &c, EventTime: time.Now().UTC(), AccountID: acct, Region: region, EventSource: "secretsmanager.amazonaws.com",
			EventName: "GetSecretValue", Outcome: "success", Body: []byte(body)}}
	}
	rows := []trackingRow{row("uberx/pricing/svc-pricing-bot-key", east), row("dup/key", east), row("nowhere/key", east)}
	if err := tenancy.InWorkspaceRead(context.Background(), db, wsA, func(tx *gorm.DB) error {
		named, targets, err := trackingNameMatchedRecords(tx, wsA, rows)
		if err != nil {
			return err
		}
		classes, err := trackingClassesOf(tx, wsA, targets)
		if err != nil {
			return err
		}
		one := trackingItemOfNamed(rows[0], named, classes, nil, true)
		if one.Target.Ref == nil || *one.Target.Ref != arn(east, "uberx/pricing/svc-pricing-bot-key", "AbC123") ||
			one.Target.Basis != agentruntime.TargetFromInventoryName || one.Sensitivity.Basis != "heuristic_service" {
			t.Errorf("read path, one match: %+v %+v", one.Target, one.Sensitivity)
		}
		dup := trackingItemOfNamed(rows[1], named, classes, nil, true)
		if dup.Target.Ref != nil || dup.Target.UnknownReason != ambiguous || dup.Sensitivity.Basis != "no_target" {
			t.Errorf("read path, two matches: %+v", dup.Target)
		}
		none := trackingItemOfNamed(rows[2], named, classes, nil, true)
		if none.Target.Ref != nil || none.Target.UnknownReason != notIn {
			t.Errorf("read path, no match: %+v", none.Target)
		}
		if rec := recordTarget(rows[0].Body); rec.TargetBasis != agentruntime.TargetUnknown || rec.Target != "" {
			t.Errorf("stored record changed: %+v", rec)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// B's own resolution sees only B's secrets: its dup/key is one secret.
	if err := tenancy.InWorkspaceRead(context.Background(), db, wsB, func(tx *gorm.DB) error {
		var err error
		got, err = trackingResolveSecretNames(tx, wsB, []trackingSecretName{q(connB, east, "dup/key"), q(connB, east, "uberx/pricing/svc-pricing-bot-key")})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if m := got[q(connB, east, "dup/key")]; m.Target != arn(east, "dup/key", "GGGGGG") {
		t.Errorf("workspace B dup/key: %+v", m)
	}
	if m := got[q(connB, east, "uberx/pricing/svc-pricing-bot-key")]; m.Reason != notIn {
		t.Errorf("workspace B matched A's secret: %+v", m)
	}
}

// AS-413: the export-reference lookup finds an unresolved principal (a role
// that never reached the inventory) whose decisions carry the alert sink's
// derived id. Each event goes through the sink's own key function
// (unresolvedPrincipalKey -> unresolvedSubject); the lookup is asked with the
// IAM role ARN (as written and in another case), and with a session ARN.
// Workspace B holds the same events: its ids never answer A. Needs IGA_TEST_DSN.
func TestTrackingPrincipalIdentitiesFindsUnresolvedRoles(t *testing.T) {
	dsn := os.Getenv("IGA_TEST_DSN")
	if dsn == "" {
		t.Skip("IGA_TEST_DSN not set")
	}
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	if ok, reason := AgentEvidenceStatus(db); !ok {
		t.Skipf("evidence schema: %s", reason)
	}
	const acct = "111111111111"
	role := "arn:aws:iam::" + acct + ":role/service/Brief-Lived-Role"
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := db.Exec(sql, args...).Error; err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	// A session with its issuer, and one whose record names no issuer (the
	// sink then keys it by its access key).
	withIssuer := func(id string) agentruntime.Event {
		e, err := agentruntime.ParseCloudTrailRecord([]byte(fmt.Sprintf(`{"eventID":%q,"eventTime":"2026-12-24T08:00:00Z",
		  "eventSource":"s3.amazonaws.com","eventName":"GetObject","eventType":"AwsApiCall","recipientAccountId":%q,"awsRegion":"us-east-1",
		  "userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::%s:assumed-role/Brief-Lived-Role/run-1","principalId":"AROAX:run-1",
		   "accountId":%q,"accessKeyId":"ASIAISSUER1",
		   "sessionContext":{"sessionIssuer":{"type":"Role","arn":%q,"principalId":"AROAX"}}}}`, id, acct, acct, acct, role)))
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	noIssuer := func(id string) agentruntime.Event {
		e, err := agentruntime.ParseCloudTrailRecord([]byte(fmt.Sprintf(`{"eventID":%q,"eventTime":"2026-12-24T08:01:00Z",
		  "eventSource":"sts.amazonaws.com","eventName":"GetCallerIdentity","eventType":"AwsApiCall","recipientAccountId":%q,"awsRegion":"us-east-1",
		  "userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::%s:assumed-role/Brief-Lived-Role/run-2","principalId":"AROAX:run-2",
		   "accountId":%q,"accessKeyId":"ASIANOISSUER2"}}`, id, acct, acct, acct)))
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	wsA, wsB, connA, connB := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	t.Cleanup(func() { db.Exec(`DELETE FROM workspaces WHERE id IN (?, ?)`, wsA, wsB) })
	derived := map[uuid.UUID][]uuid.UUID{}
	for _, w := range []struct{ ws, conn uuid.UUID }{{wsA, connA}, {wsB, connB}} {
		exec(`INSERT INTO workspaces (id,name,slug,owner_user_id,workspace_type,workspace_domain,email,status,created_at,updated_at)
		      VALUES (?,?,NULL,?,'team',?,?,'active',NOW(),NOW())`, w.ws, "trkv-"+w.ws.String()[:8], w.ws, w.ws.String()+".test", w.ws.String()+"@test.local")
		exec(`INSERT INTO cloud_connector (id, workspace_id, provider, scope_kind, scope_id, auth_ref)
		      VALUES (?, ?, 'aws', 'account', ?, 'vault://trkv/a')`, w.conn, w.ws, acct)
		events := []agentruntime.Event{withIssuer("e-issuer-" + w.ws.String()[:8]), noIssuer("e-noissuer-" + w.ws.String()[:8])}
		if err := NewAgentEvidenceSink(db).Process(context.Background(), w.ws, w.conn, events); err != nil {
			t.Fatal(err)
		}
		for _, e := range events {
			// The alert sink's subject for an unresolved principal.
			key, name, ok := unresolvedPrincipalKey(e)
			if !ok {
				t.Fatalf("no key for %s", e.EventID)
			}
			id := unresolvedSubject(w.ws, w.conn, key, name).IdentityID
			derived[w.ws] = append(derived[w.ws], id)
			exec(`INSERT INTO agent_tracking_decision (workspace_id, provider, event_id, evidence_id, connector_id, identity_id, event_time,
			        policy_version, disposition)
			      SELECT ?, 'aws', ?, ev.id, ?, ?, ev.event_time, 'tracking/3', 'timeline'
			        FROM agent_evidence_event ev WHERE ev.workspace_id = ? AND ev.provider = 'aws' AND ev.event_id = ?`,
				w.ws, e.EventID, w.conn, id, w.ws, e.EventID)
		}
	}
	issuerID, keyID := derived[wsA][0], derived[wsA][1]
	if issuerID == keyID || issuerID == derived[wsB][0] {
		t.Fatalf("derived ids must differ per key and per workspace: %v", derived)
	}
	upper := "arn:aws:iam::" + acct + ":role/service/BRIEF-LIVED-ROLE"
	session := "arn:aws:sts::" + acct + ":assumed-role/Brief-Lived-Role/run-2"
	other := "arn:aws:iam::" + acct + ":role/Other-Role"
	got, err := trackingPrincipalIdentities(context.Background(), db, wsA, []string{role, upper, session, other})
	if err != nil {
		t.Fatal(err)
	}
	has := func(ids []uuid.UUID, id uuid.UUID) bool {
		for _, x := range ids {
			if x == id {
				return true
			}
		}
		return false
	}
	// The role ARN: its issuer-keyed id and its key-only session's id.
	for _, p := range []string{role, upper} {
		if len(got[p]) != 2 || !has(got[p], issuerID) || !has(got[p], keyID) {
			t.Errorf("%s: got %v, want %v and %v", p, got[p], issuerID, keyID)
		}
	}
	if len(got[session]) != 1 || got[session][0] != keyID {
		t.Errorf("session ARN: got %v, want [%v]", got[session], keyID)
	}
	if len(got[other]) != 0 {
		t.Errorf("another role: %v", got[other])
	}
	for _, ids := range got {
		for _, id := range ids {
			if has(derived[wsB], id) {
				t.Fatalf("workspace B's identity answered A: %v", id)
			}
		}
	}
	if assumedRolePrefixOf(role) != "arn:aws:sts::"+acct+":assumed-role/Brief-Lived-Role/" || assumedRolePrefixOf(session) != "" ||
		assumedRolePrefixOf("arn:aws:iam::"+acct+":user/bob") != "" {
		t.Error("assumed-role prefix")
	}
}
