package integration

// The AWS integration lifecycle (review of PR #124 §13/§15, track lc-core;
// wt/CONTRACT-lifecycle.md): purge -> reconnect is a new connector,
// remove -> reconnect is the same one with its schedule on, a purge is
// durable (Vault unavailable, a database failure, a restart: it stays
// purging and finishes on retry or by the worker), purge and reconnect are
// serialised, a double purge is predictable, a scan in flight writes
// nothing after the purge, AuthSec access policies live in another managed
// account refuse the purge, the removed account's are reported, a purge an
// older release left is reconciled, and agent instances another live
// source supports survive.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/models"
	repositories "github.com/authsec-ai/authsec/repository"
	"github.com/authsec-ai/authsec/services"
)

/* --------------------------------- helpers -------------------------------- */

type lcEnv struct {
	t    *testing.T
	db   *gorm.DB
	ws   uuid.UUID
	user uuid.UUID
	s    *pdSeed
}

func lcSetup(t *testing.T, name string) *lcEnv {
	t.Helper()
	db := igaDB(t)
	ws := newWorkspace(t, db, name)
	u := pdUser(t, db, ws)
	t.Cleanup(func() {
		db.Exec(`SET session_replication_role = replica`)
		for _, tb := range pdWorkspaceTables(t, db) {
			db.Exec(fmt.Sprintf(`DELETE FROM %s WHERE workspace_id = ?`, tb), ws)
		}
		db.Exec(`SET session_replication_role = DEFAULT`)
	})
	return &lcEnv{t: t, db: db, ws: ws, user: u, s: &pdSeed{t: t, db: db, ws: ws, user: u}}
}

func (e *lcEnv) exec(q string, args ...any) {
	e.t.Helper()
	if err := e.db.Exec(q, args...).Error; err != nil {
		e.t.Fatalf("%s: %v", q, err)
	}
}

func (e *lcEnv) count(q string, args ...any) int64 {
	e.t.Helper()
	var n int64
	if err := e.db.Raw(q, args...).Scan(&n).Error; err != nil {
		e.t.Fatalf("%s: %v", q, err)
	}
	return n
}

// connector inserts an AWS connector row; removed connectors are revoked and
// archived (the removal committed).
func (e *lcEnv) connector(acct string, removed bool) uuid.UUID {
	e.t.Helper()
	id := uuid.New()
	if removed {
		e.exec(`INSERT INTO cloud_connector (id, workspace_id, provider, scope_kind, scope_id, status, auth_ref, revoked_at, archived_at)
			VALUES (?, ?, 'aws', 'account', ?, 'revoked', '', now(), now())`, id, e.ws, acct)
	} else {
		e.exec(`INSERT INTO cloud_connector (id, workspace_id, provider, scope_kind, scope_id, status, auth_ref, verified_at)
			VALUES (?, ?, 'aws', 'account', ?, 'active', ?, now())`, id, e.ws, acct, "vault://lc/"+acct)
	}
	return id
}

func (e *lcEnv) purge(id uuid.UUID, acct string, secrets services.SecretDeleter) (*services.IntegrationPurge, error) {
	return services.PurgeAWSIntegration(context.Background(), e.db, e.ws, id,
		services.IntegrationPurgeOptions{Actor: &e.user, Confirm: acct, Secrets: secrets})
}

func (e *lcEnv) get(id uuid.UUID) *models.CloudConnector {
	e.t.Helper()
	c, err := repositories.NewCloudConnectorRepository(e.db).Get(e.ws, id)
	if errors.Is(err, repositories.ErrCloudConnectorNotFound) {
		return nil
	}
	if err != nil {
		e.t.Fatal(err)
	}
	return c
}

// onboarding is the onboarding service for acct with a stub STS.
func (e *lcEnv) onboarding(acct string, v *lcVault) *services.AWSOnboardingService {
	stub := &stubVerifier{identity: &awsdiscovery.Identity{AccountID: acct,
		ARN: "arn:aws:sts::" + acct + ":assumed-role/AuthSecCloudDiscovery/authsec-onboarding-x", UserID: "AROAX:x"}}
	return services.NewAWSOnboardingService(e.db, v).WithVerifier(stub)
}

func (e *lcEnv) onboard(svc *services.AWSOnboardingService, acct string) (*models.CloudConnector, string, error) {
	return svc.OnboardWithTransition(context.Background(), e.ws, services.AWSOnboardInput{
		RoleARN: "arn:aws:iam::" + acct + ":role/AuthSecCloudDiscovery", ExternalID: mustMint(e.t, e.ws),
		Regions: []string{"us-east-1"}, DisplayName: "lc"}, "admin")
}

// remove is the DELETE route's sequence: revoke, then archive.
func (e *lcEnv) remove(svc *services.AWSOnboardingService, id uuid.UUID) {
	e.t.Helper()
	if err := svc.RevokeConnector(e.ws, id); err != nil {
		e.t.Fatalf("revoke: %v", err)
	}
	if _, err := services.ArchiveAWSIntegration(context.Background(), e.db, e.ws, id, &e.user, svc.SecretStore()); err != nil {
		e.t.Fatalf("archive: %v", err)
	}
}

// lcVault is a recording vault (pdVault) that can also be written to and can
// hold every destroy until released.
type lcVault struct {
	*pdVault
	mu      sync.Mutex
	data    map[string]bool
	gate    chan struct{}
	entered chan struct{}
	once    sync.Once
}

func newLCVault(block bool) *lcVault {
	v := &lcVault{pdVault: &pdVault{}, data: map[string]bool{}}
	if block {
		v.gate, v.entered = make(chan struct{}), make(chan struct{})
	}
	return v
}

func (v *lcVault) WriteSecret(p string, _ map[string]interface{}) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.data[p] = true
	return nil
}

func (v *lcVault) ReadSecret(p string) (map[string]interface{}, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.data[p] {
		return nil, fmt.Errorf("no secret at %s", p)
	}
	return map[string]interface{}{"external_id": "x"}, nil
}

func (v *lcVault) DeleteSecret(p string) error { return v.DestroySecret(p) }

func (v *lcVault) DestroySecret(p string) error {
	if v.gate != nil {
		v.once.Do(func() { close(v.entered) })
		<-v.gate
	}
	if err := v.pdVault.DestroySecret(p); err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	delete(v.data, p)
	return nil
}

func (v *lcVault) has(p string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.data[p]
}

/* ---------------------------------- tests --------------------------------- */

// Purge -> reconnect: a NEW connector, clean, with the default schedule.
// Remove -> reconnect: the SAME connector, the collected history kept, the
// schedule on again, lifecycle connected.
func TestLifecycleReconnectAfterPurgeAndAfterRemoval(t *testing.T) {
	e := lcSetup(t, "lc-reconnect")
	acct := pdAccount()
	v := newLCVault(false)
	svc := e.onboarding(acct, v)

	first, tr, err := e.onboard(svc, acct)
	if err != nil || tr != services.AWSTransitionConnected {
		t.Fatalf("first connect: %v %q", err, tr)
	}
	if !strings.Contains(first.AuthRef, "/g-") || !v.has(first.AuthRef) {
		t.Fatalf("ExternalId path is not bound to the connection: %q", first.AuthRef)
	}
	ident := uuid.New()
	e.exec(`INSERT INTO cloud_identity (id, workspace_id, connector_id, kind, native_id, name) VALUES (?, ?, ?, 'iam_role', ?, 'r')`,
		ident, e.ws, first.ID, "arn:aws:iam::"+acct+":role/r")
	sched := func(id uuid.UUID) (n int64, enabled bool) {
		var rows []struct{ Enabled bool }
		e.db.Raw(`SELECT enabled FROM cloud_scan_schedule WHERE workspace_id = ? AND connector_id = ?`, e.ws, id).Scan(&rows)
		if len(rows) == 1 {
			return 1, rows[0].Enabled
		}
		return int64(len(rows)), false
	}
	if n, on := sched(first.ID); n != 1 || !on {
		t.Fatalf("a new connector has the default schedule on: n=%d on=%v", n, on)
	}

	// Remove -> reconnect.
	e.remove(svc, first.ID)
	if c := e.get(first.ID); c.Lifecycle(false).State != "removed" {
		t.Fatalf("after removal: %q", c.Lifecycle(false).State)
	}
	if _, on := sched(first.ID); on {
		t.Fatal("the removal left the schedule on")
	}
	again, tr, err := e.onboard(svc, acct)
	if err != nil || tr != services.AWSTransitionReconnected || again.ID != first.ID {
		t.Fatalf("reconnect after removal: %v %q %s (want same id %s)", err, tr, again.ID, first.ID)
	}
	if c := e.get(first.ID); c.Lifecycle(false).State != "connected" || c.RevokedAt != nil || c.ArchivedAt != nil {
		t.Fatalf("reconnected connector: %+v", c.Lifecycle(false))
	}
	if n, on := sched(first.ID); n != 1 || !on {
		t.Fatalf("reconnect did not turn the schedule on: n=%d on=%v", n, on)
	}
	if e.count(`SELECT count(*) FROM cloud_identity WHERE id = ?`, ident) != 1 {
		t.Fatal("reconnect after removal lost the collected history")
	}

	// Remove -> purge -> reconnect.
	e.remove(svc, first.ID)
	res, err := e.purge(first.ID, acct, v)
	if err != nil {
		t.Fatalf("purge: %v", err)
	}
	if res.AuditEventID == 0 || e.count(`SELECT count(*) FROM audit_events WHERE id = ? AND action = 'purge' AND resource_id = ?`,
		res.AuditEventID, first.ID.String()) != 1 {
		t.Fatalf("the receipt's audit event %d is not the purge's", res.AuditEventID)
	}
	if res.LeftInAWS == nil || res.Deleted["cloud_identity"] != 1 {
		t.Fatalf("receipt: left_in_aws=%v deleted=%v", res.LeftInAWS, res.Deleted)
	}
	if e.get(first.ID) != nil {
		t.Fatal("purged connector still has a row")
	}
	fresh, tr, err := e.onboard(svc, acct)
	if err != nil || tr != services.AWSTransitionConnected || fresh.ID == first.ID {
		t.Fatalf("connect after purge: %v %q id %s (old %s)", err, tr, fresh.ID, first.ID)
	}
	if n, on := sched(fresh.ID); n != 1 || !on {
		t.Fatalf("connect after purge: default schedule n=%d on=%v", n, on)
	}
	for _, tb := range pdConnectorTables(t, e.db) {
		if tb == "cloud_scan_schedule" {
			continue
		}
		if n := pdCount(t, e.db, tb, "connector_id", first.ID); n != 0 {
			t.Errorf("%s: %d rows of the purged connector", tb, n)
		}
	}
	if fresh.ScanGeneration != 0 {
		t.Errorf("the new connector starts at generation %d", fresh.ScanGeneration)
	}
}

// Vault unavailable: a purge that owes a confirmed secret and has no store
// refuses (503 secret_store_unavailable) and stays purging; a connect is
// refused (purge_incomplete); with a store it finishes. A deployment that
// never had Vault (no confirmed secret) purges without one.
func TestLifecyclePurgeVaultUnavailableStaysPurging(t *testing.T) {
	e := lcSetup(t, "lc-vault")
	acct := pdAccount()
	id := e.connector(acct, true)
	e.s.row("cloud_enforcement_binding", map[string]any{"id": uuid.New(), "connector_id": id, "account_id": acct, "state": "revoked",
		"auth_ref": services.EnforcementExternalIDPath(e.ws, acct), "role_arn": "arn:aws:iam::" + acct + ":role/enf"})

	_, err := e.purge(id, acct, nil)
	if govCode(err) != services.IntegrationCodeSecretStoreUnavailable {
		t.Fatalf("purge without a store = %v, want secret_store_unavailable", err)
	}
	c := e.get(id)
	if c == nil || c.PurgeStartedAt == nil || c.PurgeErrorCode != services.IntegrationCodeSecretStoreUnavailable ||
		c.Lifecycle(false).State != "purging" || c.Lifecycle(false).Capabilities.Purge != "retry" {
		t.Fatalf("after the refusal: %+v", c)
	}
	v := newLCVault(false)
	if _, _, err := e.onboard(e.onboarding(acct, v), acct); govCode(err) != services.IntegrationCodePurgeIncomplete {
		t.Fatalf("connect while purging = %v, want purge_incomplete", err)
	}
	if e.count(`SELECT count(*) FROM cloud_connector WHERE workspace_id = ? AND scope_id = ? AND status <> 'revoked'`, e.ws, acct) != 0 {
		t.Fatal("a purging connector was reactivated")
	}
	if _, err := e.purge(id, acct, v); err != nil {
		t.Fatalf("purge with the store: %v", err)
	}
	if !strings.Contains(strings.Join(v.destroyed, " "), services.EnforcementExternalIDPath(e.ws, acct)) {
		t.Errorf("the enforcement ExternalId was not destroyed: %v", v.destroyed)
	}

	// No Vault ever (nothing confirmed): purged without a store.
	acct2 := pdAccount()
	id2 := e.connector(acct2, true)
	if _, err := e.purge(id2, acct2, nil); err != nil {
		t.Fatalf("purge on a deployment without Vault: %v", err)
	}
}

// A database failure after the Vault deletions leaves the purge purging; a
// retry finishes it (the deletions are idempotent).
func TestLifecyclePurgeDBFailureAfterVaultRetries(t *testing.T) {
	e := lcSetup(t, "lc-dbfail")
	acct := pdAccount()
	id := e.connector(acct, true)
	trig := "lc_fail_" + strings.ReplaceAll(id.String(), "-", "")[:12]
	e.exec(`CREATE OR REPLACE FUNCTION lc_test_refuse_delete() RETURNS trigger LANGUAGE plpgsql AS $$
	        BEGIN RAISE EXCEPTION 'lc test: delete refused'; END $$`)
	e.exec(fmt.Sprintf(`CREATE TRIGGER %s BEFORE DELETE ON cloud_connector FOR EACH ROW WHEN (OLD.id = '%s')
	        EXECUTE FUNCTION lc_test_refuse_delete()`, trig, id))
	t.Cleanup(func() { e.db.Exec(fmt.Sprintf(`DROP TRIGGER IF EXISTS %s ON cloud_connector`, trig)) })

	v := newLCVault(false)
	if _, err := e.purge(id, acct, v); err == nil {
		t.Fatal("purge with a failing database step succeeded")
	}
	if len(v.destroyed) == 0 {
		t.Fatal("the failure was not after the Vault deletions")
	}
	c := e.get(id)
	if c == nil || c.Lifecycle(false).State != "purging" || c.PurgeErrorCode != services.IntegrationCodePurgeFailed {
		t.Fatalf("after the failure: %+v", c)
	}
	e.exec(fmt.Sprintf(`DROP TRIGGER %s ON cloud_connector`, trig))
	res, err := e.purge(id, acct, v)
	if err != nil || e.get(id) != nil {
		t.Fatalf("retry: %v", err)
	}
	if res.AccountID != acct || res.ConnectorID != id {
		t.Errorf("receipt: %+v", res)
	}
}

// A scan in flight when the integration is removed and purged writes
// nothing afterwards: its lease was fenced at the removal and the connector
// is gone.
func TestLifecyclePurgeFencesRunningScan(t *testing.T) {
	e := lcSetup(t, "lc-scan")
	acct := pdAccount()
	id := e.connector(acct, false)
	run := uuid.New()
	e.exec(`INSERT INTO cloud_scan_run (id, workspace_id, connector_id, status, trigger, requested_at, started_at, lease_owner,
	        lease_version, lease_expires_at, generation) VALUES (?, ?, ?, 'running', 'manual', now(), now(), 'lc-test', 1, now() + interval '1 hour', 1)`,
		run, e.ws, id)
	e.exec(`UPDATE cloud_connector SET status = 'revoked', revoked_at = now() WHERE id = ?`, id)
	if _, err := services.ArchiveAWSIntegration(context.Background(), e.db, e.ws, id, &e.user, nil); err != nil {
		t.Fatalf("archive: %v", err)
	}
	var st struct {
		Status       string
		LeaseVersion int64
	}
	e.db.Raw(`SELECT status, lease_version FROM cloud_scan_run WHERE id = ?`, run).Scan(&st)
	if st.Status != "abandoned" || st.LeaseVersion != 2 {
		t.Fatalf("the removal left the running scan %+v", st)
	}
	runs := repositories.NewCloudScanRunRepository(e.db)
	if err := runs.PublishWithCoverage(run, "lc-test", 1, models.ScanCoverage{}, nil); !errors.Is(err, repositories.ErrLeaseLost) {
		t.Fatalf("a removed integration's scan published: %v", err)
	}
	if _, err := e.purge(id, acct, newLCVault(false)); err != nil {
		t.Fatalf("purge: %v", err)
	}
	if err := runs.Renew(run, "lc-test", 1, time.Minute); !errors.Is(err, repositories.ErrLeaseLost) {
		t.Errorf("renew after purge: %v", err)
	}
	if err := e.db.Exec(`INSERT INTO cloud_identity (id, workspace_id, connector_id, kind, native_id, name) VALUES (?, ?, ?, 'iam_role', 'x', 'x')`,
		uuid.New(), e.ws, id).Error; err == nil {
		t.Error("a late scan write for the purged connector was accepted")
	}
	if e.count(`SELECT count(*) FROM cloud_scan_run WHERE workspace_id = ? AND connector_id = ?`, e.ws, id) != 0 {
		t.Error("the purged connector's run is still there")
	}
}

// Purge and reconnect are serialised: while a purge runs (purging, Vault
// step held), a connect is refused and nothing is reactivated; once it is
// done, a connect is a new connector. A second purge while the first runs
// answers purge_in_progress, a third after it 404.
func TestLifecyclePurgeVsReconnectAndDoublePurge(t *testing.T) {
	e := lcSetup(t, "lc-race")
	acct := pdAccount()
	plain := newLCVault(false)
	svc := e.onboarding(acct, plain)
	c, _, err := e.onboard(svc, acct)
	if err != nil {
		t.Fatal(err)
	}
	e.remove(svc, c.ID)

	v := newLCVault(true)
	done := make(chan error, 1)
	go func() {
		_, err := e.purge(c.ID, acct, v)
		done <- err
	}()
	select {
	case <-v.entered:
	case <-time.After(20 * time.Second):
		t.Fatal("the purge never reached the vault")
	}
	if row := e.get(c.ID); row == nil || row.Lifecycle(false).State != "purging" {
		t.Fatalf("during the purge: %+v", row)
	}
	if _, _, err := e.onboard(svc, acct); govCode(err) != services.IntegrationCodePurgeIncomplete {
		t.Fatalf("connect during the purge = %v, want purge_incomplete", err)
	}
	if _, err := e.purge(c.ID, acct, plain); govCode(err) != services.IntegrationCodePurgeInProgress {
		t.Fatalf("second purge = %v, want purge_in_progress", err)
	}
	close(v.gate)
	if err := <-done; err != nil {
		t.Fatalf("first purge: %v", err)
	}
	if _, err := e.purge(c.ID, acct, plain); !errors.Is(err, repositories.ErrCloudConnectorNotFound) {
		t.Fatalf("purge after it finished = %v, want not found", err)
	}
	fresh, tr, err := e.onboard(svc, acct)
	if err != nil || tr != services.AWSTransitionConnected || fresh.ID == c.ID {
		t.Fatalf("connect after the purge: %v %q", err, tr)
	}
	if !plain.has(fresh.AuthRef) {
		t.Fatal("the new connection's ExternalId is not in the vault")
	}
}

// A purge cut off after it started (purge_started_at committed, then a
// crash) is finished by the removal worker. A purge an OLDER release left
// (purged_at only) is not resumed on its own.
func TestLifecycleWorkerFinishesStoppedPurge(t *testing.T) {
	e := lcSetup(t, "lc-worker")
	acct, old := pdAccount(), pdAccount()
	id := e.connector(acct, true)
	e.exec(`UPDATE cloud_connector SET purge_started_at = now() WHERE id = ?`, id)
	hist := e.connector(old, true)
	e.exec(`UPDATE cloud_connector SET purged_at = now() WHERE id = ?`, hist)
	if _, err := services.FinishPendingRemovals(context.Background(), e.db, e.ws, newLCVault(false)); err != nil {
		t.Fatalf("worker: %v", err)
	}
	if e.get(id) != nil {
		t.Fatal("the worker did not finish the stopped purge")
	}
	if e.get(hist) == nil {
		t.Fatal("the worker purged a historical row on its own")
	}
}

// lcPolicy seeds an AWS access policy about workload w (supported by conn
// only) and one deployment (temp grant) of it on a role in account deployAcct
// through connector deployConn, in state.
func (e *lcEnv) lcPolicy(w, deployConn uuid.UUID, deployAcct, state string) (policy, grant uuid.UUID) {
	e.t.Helper()
	n := uuid.NewString()[:8]
	policy = e.s.row("iga_gov_policy", map[string]any{"id": uuid.New(), "name": "block-" + n, "family": "cloud_access", "provider": "aws", "lifecycle": "active"})
	version := e.s.row("iga_gov_access_policy_version", map[string]any{"id": uuid.New(), "policy_id": policy, "version_no": 1,
		"intent": fmt.Sprintf(`{"resource": {"resource_id": %q}}`, w), "intent_hash": "sha256:" + strings.Repeat("a", 64)})
	doc := fmt.Sprintf(`{"Statement":[{"Effect":"Deny","Action":"s3:*","Resource":"*","Sid":%q}],"Version":"2012-10-17"}`, n)
	var hash string
	if err := e.db.Raw(`SELECT 'sha256:' || encode(sha256(convert_to(?::text, 'UTF8')), 'hex')`, doc).Scan(&hash).Error; err != nil {
		e.t.Fatal(err)
	}
	e.exec(`INSERT INTO iga_gov_document (workspace_id, document_hash, canonical, document) VALUES (?, ?, ?, ?::jsonb)`, e.ws, hash, doc, doc)
	roleARN := "arn:aws:iam::" + deployAcct + ":role/app-" + n
	grant = e.s.row("iga_gov_temp_grant", map[string]any{"id": uuid.New(), "connector_id": deployConn, "identity_account_id": uuid.New(),
		"account_id": deployAcct, "role_id": "AROA" + strings.ToUpper(n), "role_arn": roleARN, "actions": `["s3:GetObject"]`,
		"resources": `["*"]`, "reason": "r", "expires_at": time.Now().Add(24 * time.Hour), "policy_name": "AuthSecAccess-" + n,
		"policy_arn": "arn:aws:iam::" + deployAcct + ":policy/authsec/AuthSecAccess-" + n, "document_hash": hash,
		"request_hash": "h-" + n, "request_key": "k-" + n, "state": state, "decided_by": e.user, "approved_request_hash": "h-" + n,
		"effect": "deny", "policy_id": policy, "version_id": version, "deployed_at": time.Now()})
	return policy, grant
}

// lcWorkload seeds a graph workload supported by each of conns.
func (e *lcEnv) lcWorkload(acct string, conns ...uuid.UUID) uuid.UUID {
	e.t.Helper()
	n := uuid.NewString()[:8]
	w := e.s.row("iga_workload", map[string]any{"id": uuid.New(), "provider": "aws", "runtime_kind": "lambda",
		"display_name": "fn-" + n, "source_key": "aws\x1flambda\x1farn:aws:lambda:us-east-1:" + acct + ":function:fn-" + n, "lifecycle": "active",
		"continuity": "recognition_only", "classification": "unclassified", "execution_role_state": "none", "stage": "unknown"})
	for _, c := range conns {
		e.s.row("iga_object_support", map[string]any{"id": uuid.New(), "workload_id": w, "connector_id": c,
			"partition_key": "p-" + n, "state": "current"})
	}
	return w
}

// An access policy about the removed account's resource deployed in ANOTHER
// managed account refuses the purge (409, actionable details); ended, the
// purge goes on. One deployed in the removed account itself is reported in
// left_in_aws.
func TestLifecyclePurgeAccessPolicies(t *testing.T) {
	e := lcSetup(t, "lc-policy")
	acctA, acctB := pdAccount(), pdAccount()
	a, b := e.connector(acctA, true), e.connector(acctB, false)
	w := e.lcWorkload(acctA, a)
	policy, grant := e.lcPolicy(w, b, acctB, "active")

	_, err := e.purge(a, acctA, nil)
	var ge *services.GovError
	if !errors.As(err, &ge) || ge.Code != services.IntegrationCodeAccessPolicyLiveElsewhere {
		t.Fatalf("purge with a policy live in B = %v, want access_policy_live_elsewhere", err)
	}
	listed := fmt.Sprintf("%+v", ge.Detail["access_policies"])
	if !strings.Contains(listed, grant.String()) || !strings.Contains(listed, policy.String()) || !strings.Contains(listed, acctB) {
		t.Fatalf("the refusal does not name the deployment: %s", listed)
	}
	if c := e.get(a); c == nil || c.PurgeStartedAt != nil {
		t.Fatalf("a refused purge started: %+v", c)
	}

	// Ended in AuthSec (revoked): the purge goes on and deletes it.
	e.exec(`UPDATE iga_gov_temp_grant SET state = 'revoked', ended_at = now() WHERE id = ?`, grant)
	res, err := e.purge(a, acctA, nil)
	if err != nil {
		t.Fatalf("purge after the policy ended: %v", err)
	}
	if len(lcWrites(res)) != 0 || e.count(`SELECT count(*) FROM iga_gov_temp_grant WHERE id = ?`, grant) != 0 {
		t.Fatalf("ended deployment: left_in_aws=%v", res.LeftInAWS)
	}

	// Deployed in the removed account itself: reported, purge goes on.
	acctC := pdAccount()
	cc := e.connector(acctC, true)
	wc := e.lcWorkload(acctC, cc)
	_, local := e.lcPolicy(wc, cc, acctC, "active")
	// Connected through Quick Create: the stack that made the role is known.
	stackARN := "arn:aws:cloudformation:eu-west-1:" + acctC + ":stack/AuthSec-Discovery-abcd1234/0f6c1a2e-0000-4000-8000-000000000001"
	e.exec(`UPDATE cloud_connector SET attrs = attrs || jsonb_build_object('role_arn', ?::text, 'stack_id', ?::text,
	        'regions', jsonb_build_array('eu-west-1')) WHERE workspace_id = ? AND id = ?`,
		"arn:aws:iam::"+acctC+":role/AuthSecCloudDiscovery-abcd1234", stackARN, e.ws, cc)
	res, err = e.purge(cc, acctC, nil)
	if err != nil {
		t.Fatalf("purge with a local policy: %v", err)
	}
	writes := lcWrites(res)
	if len(writes) != 1 || writes[0].ID != local || writes[0].AccountID != acctC ||
		!strings.Contains(writes[0].HowToRemove, acctC) || writes[0].AWSPolicy == "" ||
		writes[0].Resource != "iam_policy" || !strings.HasPrefix(writes[0].ConsoleURL, "https://") {
		t.Fatalf("left_in_aws = %+v", res.LeftInAWS)
	}
	// The setup the owner deployed is named too: the Quick Create stack, in
	// its own region, with a link to it.
	var stack *services.IntegrationLeftInAWS
	for i := range res.LeftInAWS {
		if res.LeftInAWS[i].AWSWrite == nil && res.LeftInAWS[i].Resource == "cloudformation_stack" {
			stack = &res.LeftInAWS[i]
		}
	}
	if stack == nil || stack.Name != "AuthSec-Discovery-abcd1234" || stack.Region != "eu-west-1" ||
		!strings.HasPrefix(stack.ConsoleURL, "https://eu-west-1.console.aws.amazon.com/cloudformation/home?region=eu-west-1#/stacks/stackinfo?stackId=") ||
		!strings.Contains(stack.HowToRemove, acctC) {
		t.Fatalf("discovery stack not named in left_in_aws: %+v", res.LeftInAWS)
	}
	sb, _ := json.Marshal(stack)
	if !strings.Contains(string(sb), `"kind":"discovery_stack"`) || !strings.Contains(string(sb), `"account_id":"`+acctC+`"`) {
		t.Fatalf("setup item JSON: %s", sb)
	}
	// It is in the answer only: the audit row keeps how many, never what.
	var payload string
	if err := e.db.Raw(`SELECT COALESCE(new_values::text, '') FROM audit_events WHERE id = ?`, res.AuditEventID).Scan(&payload).Error; err != nil {
		t.Fatal(err)
	}
	if strings.Contains(payload, "AuthSec-Discovery") || strings.Contains(payload, "console.aws") {
		t.Fatalf("the audit row keeps what is left in AWS: %s", payload)
	}
}

// lcWrites is the receipt's AuthSec writes (not the setup stacks and roles).
func lcWrites(res *services.IntegrationPurge) []services.IntegrationLeftInAWS {
	var out []services.IntegrationLeftInAWS
	for _, l := range res.LeftInAWS {
		if l.AWSWrite != nil {
			out = append(out, l)
		}
	}
	return out
}

// A purge an older release left (purged_at set, data behind): connect is
// refused, the reconcile report lists what is left, the reconcile runs
// today's purge and verifies, and a connect afterwards is a new connector.
func TestLifecycleHistoricalPurgeReconciled(t *testing.T) {
	e := lcSetup(t, "lc-hist")
	acct := pdAccount()
	id := e.connector(acct, true)
	e.exec(`UPDATE cloud_connector SET purged_at = now() - interval '1 day' WHERE id = ?`, id)
	run := e.s.row("cloud_scan_run", map[string]any{"id": uuid.New(), "connector_id": id, "status": "published", "generation": 1, "published_at": time.Now()})
	e.s.row("cloud_identity", map[string]any{"id": uuid.New(), "connector_id": id, "kind": "role", "native_id": "arn:aws:iam::" + acct + ":role/x", "name": "x", "attrs": "{}"})
	e.s.row("cloud_scan_schedule", map[string]any{"connector_id": id, "enabled": false})
	w := e.lcWorkload(acct, id)
	agent := e.s.row("agent", map[string]any{"id": uuid.New(), "display_name": "ag", "kind": "ai_agent", "state": "active"})
	inst := e.s.row("iga_agent_instances", map[string]any{"id": uuid.New(), "agent_id": nil, "agent_ref": agent, "source_table": "iga_workload",
		"source_id": w.String(), "native_workload_id": "nw-" + id.String()[:8], "connector_id": id, "stage": "unknown", "lifecycle": "active"})
	_ = run

	v := newLCVault(false)
	if _, _, err := e.onboard(e.onboarding(acct, v), acct); govCode(err) != services.IntegrationCodePurgeIncomplete {
		t.Fatalf("connect onto a historical purged row = %v, want purge_incomplete", err)
	}
	if _, err := services.FinishPendingRemovals(context.Background(), e.db, e.ws, v); err != nil {
		t.Fatal(err)
	}
	if e.get(id) == nil {
		t.Fatal("the worker finished a historical purge without an operator")
	}
	list, err := services.ListPurgingAWSConnectors(context.Background(), e.db, &e.ws)
	if err != nil || len(list) != 1 || list[0].ConnectorID != id || !list[0].Historical {
		t.Fatalf("purging list = %+v %v", list, err)
	}
	r, err := services.PurgeResidueOf(context.Background(), e.db, e.ws, id, acct)
	if err != nil {
		t.Fatal(err)
	}
	if r.RowsLeft["cloud_identity"] != 1 || r.RowsLeft["cloud_scan_run"] != 1 || r.RowsLeft["iga_agent_instances"] != 1 ||
		r.GraphOwned["iga_workload"] != 1 {
		t.Fatalf("dry run: rows %v graph %v", r.RowsLeft, r.GraphOwned)
	}
	if res, after, err := services.ReconcilePurge(context.Background(), e.db, e.ws, id, v); err != nil || after.Total() != 0 || res.AuditEventID == 0 {
		t.Fatalf("reconcile: %v (left %v)", err, after)
	}
	if e.count(`SELECT count(*) FROM iga_agent_instances WHERE id = ?`, inst) != 0 ||
		e.count(`SELECT count(*) FROM iga_workload WHERE id = ?`, w) != 0 {
		t.Fatal("the reconcile left the instance or the workload")
	}
	fresh, tr, err := e.onboard(e.onboarding(acct, v), acct)
	if err != nil || tr != services.AWSTransitionConnected || fresh.ID == id {
		t.Fatalf("connect after the reconcile: %v %q", err, tr)
	}
}

// Agent instances: the removal ends the ones its integration alone
// supported and keeps those another live source supports; the purge deletes
// the first and detaches the second.
func TestLifecycleSharedAgentSourcesPreserved(t *testing.T) {
	e := lcSetup(t, "lc-agents")
	acctA, acctB := pdAccount(), pdAccount()
	a, b := e.connector(acctA, false), e.connector(acctB, false)
	shared := e.lcWorkload(acctA, a, b)
	only := e.lcWorkload(acctA, a)
	agent := e.s.row("agent", map[string]any{"id": uuid.New(), "display_name": "ag", "kind": "ai_agent", "state": "active"})
	e.s.row("agent_alias", map[string]any{"id": uuid.New(), "agent_id": agent, "source_table": "iga_workload",
		"source_id": shared.String(), "linked_by": "system"})
	inst := func(w uuid.UUID) uuid.UUID {
		return e.s.row("iga_agent_instances", map[string]any{"id": uuid.New(), "agent_id": nil, "agent_ref": agent,
			"source_table": "iga_workload", "source_id": w.String(), "native_workload_id": "nw-" + w.String()[:8],
			"connector_id": a, "stage": "unknown", "lifecycle": "active"})
	}
	iShared, iOnly := inst(shared), inst(only)

	e.exec(`UPDATE cloud_connector SET status = 'revoked', revoked_at = now() WHERE id = ?`, a)
	arch, err := services.ArchiveAWSIntegration(context.Background(), e.db, e.ws, a, &e.user, nil)
	if err != nil {
		t.Fatal(err)
	}
	life := func(id uuid.UUID) string {
		var s []string
		e.db.Raw(`SELECT lifecycle FROM iga_agent_instances WHERE id = ?`, id).Scan(&s)
		if len(s) == 0 {
			return "gone"
		}
		return s[0]
	}
	if life(iShared) != "active" || life(iOnly) != "retired" || arch.Closed.AgentInstancesEnded != 1 {
		t.Fatalf("after removal: shared=%s only=%s ended=%d", life(iShared), life(iOnly), arch.Closed.AgentInstancesEnded)
	}
	if _, err := e.purge(a, acctA, newLCVault(false)); err != nil {
		t.Fatalf("purge: %v", err)
	}
	if life(iOnly) != "gone" || life(iShared) != "active" {
		t.Fatalf("after purge: shared=%s only=%s", life(iShared), life(iOnly))
	}
	if e.count(`SELECT count(*) FROM iga_agent_instances WHERE id = ? AND connector_id IS NULL`, iShared) != 1 {
		t.Error("the shared instance still names the purged connector")
	}
	if e.count(`SELECT count(*) FROM agent WHERE id = ? AND state = 'active'`, agent) != 1 {
		t.Error("the agent with a live source was retired or deleted")
	}
	if e.count(`SELECT count(*) FROM iga_object_support WHERE workload_id = ? AND connector_id = ?`, shared, b) != 1 {
		t.Error("B's support of the shared workload is gone")
	}
}
