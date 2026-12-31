package integration

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/models"
	repositories "github.com/authsec-ai/authsec/repository"
	"github.com/authsec-ai/authsec/services"
)

// Removing an AWS integration closes everything pending about the account,
// as the system, whoever removed it; the W7 sweep never asks about its
// agents again; workers skip it; its Vault secrets are destroyed (a failed
// delete is retried); a half-done removal is finished; another workspace is
// untouched (2026-12-14, migration 420).

// prFakeVault records destroyed paths; failing makes every delete fail.
type prFakeVault struct {
	mu        sync.Mutex
	destroyed []string
	failing   bool
}

func (v *prFakeVault) DeleteSecret(path string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.failing {
		return errors.New("vault unavailable")
	}
	v.destroyed = append(v.destroyed, path)
	return nil
}

func (v *prFakeVault) has(path string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, p := range v.destroyed {
		if p == path {
			return true
		}
	}
	return false
}

// prSeed is what one workspace's account holds before the removal.
type prSeed struct {
	agentOnly, agentGone, agentMixed uuid.UUID
	alerts                           []uuid.UUID
	caseID                           uuid.UUID
	stop, release, fix, pending      uuid.UUID
	cred                             uuid.UUID
	remPath                          string
}

func prCount(t *testing.T, db *gorm.DB, q string, args ...any) int {
	t.Helper()
	var n int
	if err := db.Raw(q, args...).Scan(&n).Error; err != nil {
		t.Fatalf("%v\n%s", err, q)
	}
	return n
}

// prAgent makes a W7 agent whose source is a workload of g's connector
// (support state given); extra adds an Agent Kit alias (a live source
// elsewhere).
func prAgent(t *testing.T, db *gorm.DB, g *p3Gov, name, support string, extra bool) (agent, workload uuid.UUID) {
	t.Helper()
	workload = g.workload(name, nil, "")
	ended := ""
	if support == "ended" {
		ended = "not_seen"
		p3exec(t, db, `UPDATE iga_workload SET lifecycle = 'retired', retired_reason = 'unsupported' WHERE workspace_id = ? AND id = ?`, g.ws, workload)
	}
	p3exec(t, db, `INSERT INTO iga_object_support (workspace_id, partition_key, connector_id, workload_id, state, ended_reason)
		VALUES (?, 'aws:111111111111', ?, ?, ?, ?)`, g.ws, g.conn, workload, support, ended)
	agent = uuid.New()
	p3exec(t, db, `INSERT INTO agent (id, workspace_id, display_name, kind) VALUES (?, ?, ?, 'cloud_workload')`, agent, g.ws, name)
	p3exec(t, db, `INSERT INTO agent_alias (workspace_id, agent_id, source_table, source_id) VALUES (?, ?, 'iga_workload', ?)`,
		g.ws, agent, workload.String())
	if extra {
		p3exec(t, db, `INSERT INTO agent_alias (workspace_id, agent_id, source_table, source_id) VALUES (?, ?, 'agentkit', ?)`,
			g.ws, agent, "kit-"+agent.String()[:8])
	}
	return agent, workload
}

func prAsk(t *testing.T, db *gorm.DB, ws uuid.UUID, kind, id string, agent *uuid.UUID) uuid.UUID {
	t.Helper()
	ask, err := services.CreateAsk(context.Background(), db, ws, services.AskInput{AboutKind: kind, AboutID: id, AgentID: agent,
		Question: "Is this expected?", Choices: []services.AskChoice{{ID: "yes", Label: "Yes"}, {ID: "no", Label: "No"}}})
	if err == nil {
		return ask
	}
	t.Logf("CreateAsk %s: %v; inserting the ask", kind, err)
	ask = uuid.New()
	p3exec(t, db, `INSERT INTO agent_ask (id, workspace_id, about_kind, about_id, agent_id, question, choices, severity, due_at, due_source, hours_per_step)
		VALUES (?, ?, ?, ?, ?, 'Is this expected?', '[{"id":"yes","label":"Yes"},{"id":"no","label":"No"}]'::jsonb, 'high',
		        now() + interval '4 hours', 'policy', 4)`, ask, ws, kind, id, agent)
	return ask
}

// prSeedAccount seeds g's account through the real paths where they exist.
func prSeedAccount(t *testing.T, db *gorm.DB, g *p3Gov) prSeed {
	t.Helper()
	ctx := context.Background()
	var s prSeed
	s.agentOnly, _ = prAgent(t, db, g, "only-"+g.ws.String()[:6], "current", false)
	s.agentGone, _ = prAgent(t, db, g, "gone-"+g.ws.String()[:6], "ended", false)
	s.agentMixed, _ = prAgent(t, db, g, "mixed-"+g.ws.String()[:6], "current", true)
	// agentGone also had an Agent Kit machine's sighting, gone too: an agent
	// whose every source is an AWS one that AWS ended retires without an ask
	// (DECISION PV-5, track V); one with a non-AWS source is asked about.
	kit := uuid.New()
	p3exec(t, db, `INSERT INTO discovered_agents (id, workspace_id, source, fingerprint, display_name, runtime_status)
		VALUES (?, ?, 'vm_sensor', ?, 'kit sighting', 'gone')`, kit, g.ws, "pr-kit:"+kit.String())
	p3exec(t, db, `INSERT INTO agent_alias (workspace_id, agent_id, source_table, source_id) VALUES (?, ?, 'discovered_agents', ?)`,
		g.ws, s.agentGone, kit.String())
	// The sweep sees agentGone's every source gone (the integration is live
	// yet) and asks: the ask the user saw.
	if _, err := services.RunAgentIdentitySweep(ctx, db, g.ws, time.Now()); err != nil {
		t.Fatal(err)
	}
	if n := prCount(t, db, `SELECT count(*) FROM agent_ask WHERE workspace_id = ? AND agent_id = ? AND state = 'open'
		AND context->>'reason' = 'deleted_at_source'`, g.ws, s.agentGone); n != 1 {
		t.Fatalf("deleted_at_source ask before removal: %d", n)
	}
	// An access key of an identity the account supports.
	ident, _ := g.identity("key-holder", nil)
	p3exec(t, db, `INSERT INTO iga_object_support (workspace_id, partition_key, connector_id, identity_account_id, state)
		VALUES (?, 'aws:111111111111', ?, ?, 'current')`, g.ws, g.conn, ident)
	s.cred = uuid.New()
	p3exec(t, db, `INSERT INTO iga_credentials (id, workspace_id, identity_account_id, credential_type, provider, source_key)
		VALUES (?, ?, ?, 'access_key', 'aws', ?)`, s.cred, g.ws, ident, "aws:key:"+s.cred.String())
	// Alerts clustered into a case, an ask about the case and one about an
	// alert, and one about agentOnly of another reason.
	t0 := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second)
	x := uuid.New()
	for _, det := range []string{"D1", "D2"} {
		s.alerts = append(s.alerts, acAlert(t, db, g.ws, g.conn, x, nil, det, "high", t0, t0))
	}
	acCluster(t, db, g.ws, t0)
	s.caseID = acCaseOf(t, db, g.ws, s.alerts[0])
	if s.caseID == uuid.Nil {
		t.Fatal("no case")
	}
	prAsk(t, db, g.ws, "case", s.caseID.String(), nil)
	prAsk(t, db, g.ws, "alert", s.alerts[1].String(), nil)
	a := s.agentOnly
	prAsk(t, db, g.ws, "agent", a.String(), &a)
	// A stop with a pending release request, a fix in progress, a pending
	// approval and a remediation binding with its ExternalId.
	s.stop = uuid.New()
	p3exec(t, db, `INSERT INTO agent_containment (id, workspace_id, connector_id, identity_id, identity_kind, identity_arn, level, reason, created_by, state)
		VALUES (?, ?, ?, ?, 'iam_role', 'arn:aws:iam::111111111111:role/x', 'identity', 'stop it', ?, 'contained')`,
		s.stop, g.ws, g.conn, uuid.New(), g.author)
	s.release = uuid.New()
	p3exec(t, db, `INSERT INTO agent_containment_release_request (id, workspace_id, containment_id, case_id, reason, requested_by)
		VALUES (?, ?, ?, ?, 'done', ?)`, s.release, g.ws, s.stop, s.caseID, g.author)
	prAsk(t, db, g.ws, "containment", s.stop.String(), nil)
	s.fix = uuid.New()
	p3exec(t, db, `INSERT INTO agent_remediation (id, workspace_id, kind, target_provider, target_kind, target_ref, mode, reason, requested_by, connector_id, state, case_id)
		VALUES (?, ?, 'remove_grant', 'aws', 'iam_role', 'arn:aws:iam::111111111111:role/x', 'write', 'fix', ?, ?, 'applying', ?)`,
		s.fix, g.ws, g.author, g.conn, s.caseID)
	prAsk(t, db, g.ws, "remediation", s.fix.String(), nil)
	s.pending = uuid.New()
	p3exec(t, db, `INSERT INTO pending_change (id, workspace_id, kind, target_ref, reason, requested_by, expires_at)
		VALUES (?, ?, 'agent_remediation.apply', ?, 'apply', ?, now() + interval '1 day')`,
		s.pending, g.ws, "agent_remediation:"+s.fix.String(), g.author)
	s.remPath = services.RemediationExternalIDPath(g.ws, "111111111111")
	p3exec(t, db, `INSERT INTO cloud_remediation_binding (workspace_id, connector_id, account_ref, consented_by, auth_ref)
		VALUES (?, ?, '111111111111', ?, ?)`, g.ws, g.conn, g.author, s.remPath)
	p3exec(t, db, `INSERT INTO source_heartbeat (workspace_id, source_kind, source_ref, connector_id)
		VALUES (?, 'cloudtrail_poll', ?, ?)`, g.ws, "connector/"+g.conn.String(), g.conn)
	return s
}

// prAssertClosed checks nothing about g's account is left open.
func prAssertClosed(t *testing.T, db *gorm.DB, g *p3Gov, s prSeed, label string) {
	t.Helper()
	checks := []struct {
		what string
		q    string
		args []any
		want int
	}{
		{"open alerts", `SELECT count(*) FROM agent_alert WHERE workspace_id = ? AND connector_id = ? AND state <> 'resolved'`, []any{g.ws, g.conn}, 0},
		{"alerts resolved integration_removed", `SELECT count(*) FROM agent_alert WHERE workspace_id = ? AND connector_id = ? AND outcome = 'integration_removed'`, []any{g.ws, g.conn}, len(s.alerts)},
		{"open case", `SELECT count(*) FROM agent_case WHERE workspace_id = ? AND id = ? AND state = 'open'`, []any{g.ws, s.caseID}, 0},
		{"open asks", `SELECT count(*) FROM agent_ask WHERE workspace_id = ? AND state IN ('open', 'pending_step_up')`, []any{g.ws}, 0},
		{"live stops", `SELECT count(*) FROM agent_containment WHERE workspace_id = ? AND connector_id = ? AND state <> 'ended'`, []any{g.ws, g.conn}, 0},
		{"stops whose end doesn't name the identity", `SELECT count(*) FROM iga_gov_event WHERE workspace_id = ? AND event = 'containment.ended'
			AND coalesce(payload->>'identity_arn', '') = ''`, []any{g.ws}, 0},
		{"pending release", `SELECT count(*) FROM agent_containment_release_request WHERE workspace_id = ? AND state = 'pending'`, []any{g.ws}, 0},
		{"fix not cancelled", `SELECT count(*) FROM agent_remediation WHERE workspace_id = ? AND id = ? AND state <> 'cancelled'`, []any{g.ws, s.fix}, 0},
		{"pending change", `SELECT count(*) FROM pending_change WHERE workspace_id = ? AND id = ? AND state IN ('pending', 'approved')`, []any{g.ws, s.pending}, 0},
		{"agents of the account not retired", `SELECT count(*) FROM agent WHERE workspace_id = ? AND id IN (?, ?) AND state <> 'retired'`, []any{g.ws, s.agentOnly, s.agentGone}, 0},
		{"mixed agent not active", `SELECT count(*) FROM agent WHERE workspace_id = ? AND id = ? AND state <> 'active'`, []any{g.ws, s.agentMixed}, 0},
		{"key not revoked", `SELECT count(*) FROM iga_credentials WHERE workspace_id = ? AND id = ? AND lifecycle <> 'revoked'`, []any{g.ws, s.cred}, 0},
		{"heartbeats", `SELECT count(*) FROM source_heartbeat WHERE workspace_id = ? AND connector_id = ?`, []any{g.ws, g.conn}, 0},
		{"not archived", `SELECT count(*) FROM cloud_connector WHERE workspace_id = ? AND id = ? AND archived_at IS NULL`, []any{g.ws, g.conn}, 0},
	}
	for _, c := range checks {
		if n := prCount(t, db, c.q, c.args...); n != c.want {
			t.Errorf("%s: %s = %d, want %d", label, c.what, n, c.want)
		}
	}
}

func TestIntegrationRemovalClosesEverything(t *testing.T) {
	db := igaDB(t)
	if ok, reason := services.AgentCasesStatus(db); !ok {
		t.Skipf("case schema not present: %s", reason)
	}
	ctx := context.Background()
	a := p3NewGov(t, db, "pr-remove-person")
	b := p3NewGov(t, db, "pr-remove-automation")
	c := p3NewGov(t, db, "pr-untouched")
	sa, sb, sc := prSeedAccount(t, db, a), prSeedAccount(t, db, b), prSeedAccount(t, db, c)
	repo := repositories.NewCloudConnectorRepository(db)
	vault := &prFakeVault{}

	// A: removed by a person; B: by an automation client (no person).
	for _, x := range []struct {
		g  *p3Gov
		by *uuid.UUID
	}{{a, &a.author}, {b, nil}} {
		if _, err := repo.Revoke(x.g.ws, x.g.conn); err != nil {
			t.Fatal(err)
		}
		got, err := repo.Get(x.g.ws, x.g.conn)
		if err != nil || got.RemovalState != models.CloudConnectorRemoving {
			t.Fatalf("before the archive: %v %q", err, got.RemovalState)
		}
		out, err := services.ArchiveAWSIntegration(ctx, db, x.g.ws, x.g.conn, x.by, vault)
		if err != nil {
			t.Fatal(err)
		}
		if out.CasesClosed != 1 || len(out.CasesLeftOpen) != 0 || out.Closed.ContainmentsEnded != 1 || out.Closed.RemediationsCancelled != 1 {
			t.Errorf("archive: %+v", out)
		}
		if got, _ := repo.Get(x.g.ws, x.g.conn); got.RemovalState != models.CloudConnectorRemoved {
			t.Errorf("after the archive: %q", got.RemovalState)
		}
		// A repeat removal closes nothing new.
		again, err := services.ArchiveAWSIntegration(ctx, db, x.g.ws, x.g.conn, x.by, vault)
		if err != nil || again.AlertsResolved != 0 || again.Closed.AsksWithdrawn != 0 || again.AgentsRetired != 0 {
			t.Errorf("repeat: %v %+v", err, again)
		}
	}
	prAssertClosed(t, db, a, sa, "person")
	prAssertClosed(t, db, b, sb, "automation")

	// The sweep asks nothing new and retires nothing more.
	for _, g := range []*p3Gov{a, b} {
		res, err := services.RunAgentIdentitySweep(ctx, db, g.ws, time.Now())
		if err != nil || res.DeletedAtSource != 0 {
			t.Fatalf("sweep after removal: %v %+v", err, res)
		}
		if n := prCount(t, db, `SELECT count(*) FROM agent_ask WHERE workspace_id = ? AND state = 'open'`, g.ws); n != 0 {
			t.Errorf("sweep raised %d asks", n)
		}
	}
	// Workers skip the removed account: a late alert of it is clustered
	// into no case.
	late := acAlert(t, db, a.ws, a.conn, uuid.New(), nil, "D3", "high", time.Now().UTC(), time.Now().UTC())
	acCluster(t, db, a.ws, time.Now().UTC())
	if acCaseOf(t, db, a.ws, late) != uuid.Nil {
		t.Error("an alert of a removed integration was clustered")
	}
	// Vault: the discovery and remediation ExternalIds were destroyed.
	for _, g := range []*p3Gov{a, b} {
		for _, p := range []string{services.RemediationExternalIDPath(g.ws, "111111111111"),
			"kv/data/secret/workspaces/" + g.ws.String() + "/cloud-discovery/aws/111111111111"} {
			if !vault.has(p) {
				t.Errorf("not destroyed: %s", p)
			}
		}
	}
	// The other workspace is untouched.
	if n := prCount(t, db, `SELECT count(*) FROM agent_alert WHERE workspace_id = ? AND state = 'open'`, c.ws); n != len(sc.alerts) {
		t.Errorf("workspace c: %d open alerts", n)
	}
	if n := prCount(t, db, `SELECT count(*) FROM agent_ask WHERE workspace_id = ? AND state = 'open'`, c.ws); n == 0 {
		t.Error("workspace c: its asks were closed")
	}
	if n := prCount(t, db, `SELECT count(*) FROM agent WHERE workspace_id = ? AND state = 'retired'`, c.ws); n != 0 {
		t.Errorf("workspace c: %d agents retired", n)
	}
	if vault.has(services.RemediationExternalIDPath(c.ws, "111111111111")) {
		t.Error("workspace c: its secret was destroyed")
	}
}

// A removal whose archive never committed (revoked, archived_at NULL: a
// failed archive, or a database removed before 420) is finished by the
// removal worker, and a failed secret delete is retried.
func TestIntegrationRemovalHalfDoneIsFinished(t *testing.T) {
	db := igaDB(t)
	if ok, reason := services.AgentCasesStatus(db); !ok {
		t.Skipf("case schema not present: %s", reason)
	}
	ctx := context.Background()
	g := p3NewGov(t, db, "pr-half-done")
	s := prSeedAccount(t, db, g)
	repo := repositories.NewCloudConnectorRepository(db)
	if _, err := repo.Revoke(g.ws, g.conn); err != nil {
		t.Fatal(err)
	}
	vault := &prFakeVault{failing: true}
	n, err := services.FinishPendingRemovals(ctx, db, g.ws, vault)
	if err != nil || n != 1 {
		t.Fatalf("finish: %d %v", n, err)
	}
	prAssertClosed(t, db, g, s, "half-done")
	if owed := prCount(t, db, `SELECT count(*) FROM integration_secret_deletion WHERE workspace_id = ? AND done_at IS NULL`, g.ws); owed < 2 {
		t.Fatalf("owed deletions: %d", owed)
	}
	// Vault is back: the next pass deletes what is owed.
	vault.failing = false
	p3exec(t, db, `UPDATE integration_secret_deletion SET next_attempt_at = now() WHERE workspace_id = ?`, g.ws)
	if n, err := services.FinishPendingRemovals(ctx, db, g.ws, vault); err != nil || n != 0 {
		t.Fatalf("second pass: %d %v", n, err)
	}
	if owed := prCount(t, db, `SELECT count(*) FROM integration_secret_deletion WHERE workspace_id = ? AND done_at IS NULL`, g.ws); owed != 0 {
		t.Errorf("still owed: %d", owed)
	}
	if !vault.has(s.remPath) {
		t.Error("remediation ExternalId not destroyed")
	}
}
