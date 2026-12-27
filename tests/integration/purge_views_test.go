package integration

// The console shows only the current state (PURGE-REQUIREMENT §1-2,
// DECISIONS PV-1..PV-8) against a real database:
//   - Integrations: a removed AWS connector is listed only as removed with
//     purge available and nothing it read; a purged one is never listed;
//   - current-state lists (agents, discovery agents, hygiene findings, asks,
//     alerts, cases, stops, exposures, findings, approvals, coverage
//     heartbeats, the legacy AWS identity list, the overview) leave out a
//     removed integration's subjects, while a history read keeps them;
//   - a finding of no connector is listed after a connector is removed
//     (AS-233);
//   - a resource the account deleted leaves the inventory and is recorded;
//   - an AWS agent whose every source AWS ended retires without an ask;
//   - workspace B reads none of A's.
//
// Needs IGA_TEST_DSN (skipped otherwise).

import (
	"context"
	"fmt"
	"math/rand"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/igagraph"
	"github.com/authsec-ai/authsec/internal/igaread"
	"github.com/authsec-ai/authsec/models"
	repositories "github.com/authsec-ai/authsec/repository"
	"github.com/authsec-ai/authsec/services"
)

type pvWorld struct {
	ws                     uuid.UUID
	live, removed, purged  uuid.UUID
	liveAcct, removedAcct  string
	liveIdent, removedIdnt uuid.UUID
	author                 uuid.UUID
}

func pvAcct() string { return fmt.Sprintf("%012d", rand.Int63n(1e12)) }

func pvSeed(t *testing.T, db *gorm.DB, name string) *pvWorld {
	t.Helper()
	w := &pvWorld{ws: newWorkspace(t, db, name), live: uuid.New(), removed: uuid.New(), purged: uuid.New(),
		liveAcct: pvAcct(), removedAcct: pvAcct()}
	t.Cleanup(func() {
		for _, tbl := range []string{"agent_case_alert", "agent_case", "agent_ask", "agent_containment", "agent_alert", "exposure",
			"agent_finding", "source_heartbeat", "agent_hygiene_finding", "agent_alias", "agent", "discovered_agents",
			"iga_object_support", "iga_resources", "iga_workload", "cloud_resource", "cloud_identity", "iga_gov_event", "cloud_connector"} {
			db.Exec(`DELETE FROM `+tbl+` WHERE workspace_id = ?`, w.ws)
		}
	})
	arExec(t, db, `INSERT INTO cloud_connector (id, workspace_id, provider, scope_kind, scope_id, status, auth_ref, verified_at, coverage)
		VALUES (?, ?, 'aws', 'account', ?, 'active', 'vault://aws/pv', now(), '{"surfaces":{"iam":{"state":"reached"}}}'::jsonb)`,
		w.live, w.ws, w.liveAcct)
	arExec(t, db, `INSERT INTO cloud_connector (id, workspace_id, provider, scope_kind, scope_id, status, auth_ref, revoked_at, archived_at, coverage)
		VALUES (?, ?, 'aws', 'account', ?, 'revoked', '', now(), now(), '{"surfaces":{"iam":{"state":"reached"}}}'::jsonb)`,
		w.removed, w.ws, w.removedAcct)
	arExec(t, db, `INSERT INTO cloud_connector (id, workspace_id, provider, scope_kind, scope_id, status, auth_ref, revoked_at, archived_at, purged_at)
		VALUES (?, ?, 'aws', 'account', ?, 'revoked', '', now(), now(), now())`, w.purged, w.ws, pvAcct())
	ident := func(conn uuid.UUID, acct, n string) uuid.UUID {
		id := uuid.New()
		arExec(t, db, `INSERT INTO cloud_identity (id, workspace_id, connector_id, kind, native_id, name) VALUES (?, ?, ?, 'iam_role', ?, ?)`,
			id, w.ws, conn, "arn:aws:iam::"+acct+":role/"+n, n)
		return id
	}
	w.liveIdent, w.removedIdnt = ident(w.live, w.liveAcct, "pv-live-"+name), ident(w.removed, w.removedAcct, "pv-removed-"+name)
	n := "Pia " + name
	w.author, _ = classMember(t, db, w.ws, &n, "pia-"+name+"@test.local", "active")
	return w
}

// TestPurgeViewsIntegrations: GET /authsec/discovery/connections and the
// connector repository (DECISION PV-1).
func TestPurgeViewsIntegrations(t *testing.T) {
	db := igaDB(t)
	a := pvSeed(t, db, "pv-int-a")
	b := pvSeed(t, db, "pv-int-b")
	r := igaread.NewReader(db, readTestCursorKey)
	list := func(ws uuid.UUID) map[string]igaread.Connection {
		t.Helper()
		res, err := r.ListConnections(wsCtx(context.Background(), ws))
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]igaread.Connection{}
		for _, c := range res.(igaread.ConnectionList).Connections {
			out[c.ID] = c
		}
		return out
	}
	got := list(a.ws)
	if c, ok := got[a.live.String()]; !ok || c.Connection.State != "connected" || c.PurgeAvailable || c.Capabilities.Purge {
		t.Fatalf("live connector: %+v", c)
	}
	rem, ok := got[a.removed.String()]
	if !ok {
		t.Fatal("removed connector not listed")
	}
	if rem.Connection.State != "removed" || !rem.PurgeAvailable || rem.Capabilities != (igaread.ConnectionCapabilities{Purge: true}) ||
		rem.Scan.State != "never_run" || rem.Coverage.State != "unknown" || len(rem.Coverage.Gaps) != 0 ||
		rem.Graph.State != "not_applicable" || rem.Discovery.Ready || rem.ScopeSummary != "" || rem.Connection.RemovedAt == nil {
		t.Fatalf("removed connector shows stale state: %+v", rem)
	}
	if rem.Lifecycle == nil || rem.Lifecycle.State != "removed" || rem.Lifecycle.Capabilities.Purge != "yes" {
		t.Fatalf("removed connector lifecycle: %+v", rem.Lifecycle)
	}
	// A row an older purge marked (purged_at) and left reads purging
	// (wt/CONTRACT-lifecycle.md): listed, purge resumable, never connected.
	if c, ok := got[a.purged.String()]; !ok || c.Connection.State != models.CloudConnectorPurging || !c.PurgeAvailable ||
		c.Lifecycle == nil || c.Lifecycle.State != "purging" || c.Lifecycle.Capabilities.Purge != "retry" ||
		c.Lifecycle.Capabilities.Reconnect != "no" || c.Lifecycle.Purge == nil || !c.Lifecycle.Purge.Historical {
		t.Fatalf("historical purged connector: %+v", c)
	}
	// A removal whose archive has not committed reads "removing" (track R):
	// purge waits for it (lifecycle purge "wait", purge_available false).
	arExec(t, db, `UPDATE cloud_connector SET archived_at = NULL WHERE workspace_id = ? AND id = ?`, a.ws, a.removed)
	if c := list(a.ws)[a.removed.String()]; c.Connection.State != models.CloudConnectorRemoving || c.PurgeAvailable ||
		c.Lifecycle == nil || c.Lifecycle.Capabilities.Purge != "wait" ||
		c.Scan.State != "never_run" || c.Coverage.State != "unknown" {
		t.Fatalf("removing connector: %+v", c)
	}
	arExec(t, db, `UPDATE cloud_connector SET archived_at = now() WHERE workspace_id = ? AND id = ?`, a.ws, a.removed)
	for id := range list(b.ws) {
		if id == a.live.String() || id == a.removed.String() {
			t.Fatalf("B lists A's connector %s", id)
		}
	}
	rows, err := repositories.NewCloudConnectorRepository(db).List(a.ws, models.CloudProviderAWS)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("repository List: %d rows, want 3 (live, removed, purging)", len(rows))
	}
}

// TestPurgeViewsCurrentStateLists: every current-state list leaves out a
// removed integration's subjects; history reads keep them (PV-2..PV-4).
func TestPurgeViewsCurrentStateLists(t *testing.T) {
	db := igaDB(t)
	ctx := context.Background()
	a := pvSeed(t, db, "pv-lists-a")
	b := pvSeed(t, db, "pv-lists-b")

	alert := func(w *pvWorld, conn, ident uuid.UUID, state string) uuid.UUID {
		id := uuid.New()
		arExec(t, db, `INSERT INTO agent_alert (id, workspace_id, connector_id, identity_id, subject_label, detection, severity, title, dedupe_key,
			first_seen, last_seen, state) VALUES (?, ?, ?, ?, 'agent', 'D5', 'high', 'refused calls', ?, now(), now(), ?)`,
			id, w.ws, conn, ident, "pv:"+id.String(), state)
		return id
	}
	liveAlert, remAlert := alert(a, a.live, a.liveIdent, "open"), alert(a, a.removed, a.removedIdnt, "open")
	remResolved := alert(a, a.removed, a.removedIdnt, "resolved")
	caseOf := func(alertID uuid.UUID, n int) uuid.UUID {
		id := uuid.New()
		arExec(t, db, `INSERT INTO agent_case (id, workspace_id, number, title, severity, opened_by) VALUES (?, ?, ?, 'pv case', 'high', 'system')`,
			id, a.ws, 900000+n+rand.Intn(10000))
		arExec(t, db, `INSERT INTO agent_case_alert (workspace_id, case_id, alert_id, added_by) VALUES (?, ?, ?, 'system')`, a.ws, id, alertID)
		return id
	}
	liveCase, remCase := caseOf(liveAlert, 1), caseOf(remAlert, 2)
	ask := func(kind, about string) uuid.UUID {
		id := uuid.New()
		arExec(t, db, `INSERT INTO agent_ask (id, workspace_id, about_kind, about_id, question, choices, severity, due_at, due_source, hours_per_step,
			created_by_kind) VALUES (?, ?, ?, ?, 'pv?', '[{"id":"yes","label":"Yes"},{"id":"no","label":"No"}]'::jsonb, 'high', now() + interval '4 hours', 'policy', 4, 'system')`,
			id, a.ws, kind, about)
		return id
	}
	liveAsk, remAsk := ask("alert", liveAlert.String()), ask("alert", remAlert.String())
	stop := func(conn, ident uuid.UUID) uuid.UUID {
		id := uuid.New()
		arExec(t, db, `INSERT INTO agent_containment (id, workspace_id, connector_id, identity_id, identity_kind, identity_arn, unique_id,
			level, state, reason, created_by, target) VALUES (?, ?, ?, ?, 'iam_role', 'arn:aws:iam::1:role/x', 'AROAPV', 'identity',
			'contained', 'pv', ?, ?)`, id, a.ws, conn, ident, a.author, "pv/"+id.String()[:8])
		return id
	}
	liveStop, remStop := stop(a.live, a.liveIdent), stop(a.removed, a.removedIdnt)
	exposure := func(conn uuid.UUID, status string) string {
		fp := uuid.NewString()
		arExec(t, db, `INSERT INTO exposure (workspace_id, connector_id, kind, fingerprint, severity, account_id, resource_type, resource_ref,
			title, why, status, fixed_at) VALUES (?, ?, 'public_s3_bucket', ?, 'high', '111111111111', 's3_bucket', ?, 'public bucket',
			'anyone can read it', ?, CASE WHEN ? = 'fixed' THEN now() END)`, a.ws, conn, fp, "arn:aws:s3:::pv-"+fp[:8], status, status)
		return "arn:aws:s3:::pv-" + fp[:8]
	}
	liveExp, remExp, fixedExp := exposure(a.live, "open"), exposure(a.removed, "open"), exposure(a.live, "fixed")
	mpc := uuid.New()
	arExec(t, db, `INSERT INTO model_provider_connection (id, workspace_id, provider, key_fingerprint, created_by, secret_ref)
		VALUES (?, ?, 'openai', 'pv-fp', ?, 'kv/pv')`, mpc, a.ws, a.author)
	t.Cleanup(func() { db.Exec(`DELETE FROM model_provider_connection WHERE workspace_id = ?`, a.ws) })
	arExec(t, db, `INSERT INTO agent_finding (workspace_id, connector_id, provider_connection_id, kind, subject_key, subject, evidence)
		VALUES (?, NULL, ?, 'unaccounted_model_usage', 'pv:provider-key', '{}'::jsonb, '{}'::jsonb)`, a.ws, mpc)
	arExec(t, db, `INSERT INTO agent_finding (workspace_id, connector_id, kind, subject_key, identity_id, subject, evidence)
		VALUES (?, ?, 'ai_network_traffic', 'pv:removed', ?, '{}'::jsonb, '{}'::jsonb)`, a.ws, a.removed, a.removedIdnt)
	for _, c := range []uuid.UUID{a.live, a.removed} {
		arExec(t, db, `INSERT INTO source_heartbeat (workspace_id, source_kind, source_ref, connector_id) VALUES (?, 'other', ?, ?)`,
			a.ws, "pv/"+c.String(), c)
	}
	// B has an alert of its own; A's lists never show it.
	bAlert := alert(b, b.live, b.liveIdent, "open")

	has := func(what string, ids []string, want, notWant []string) {
		t.Helper()
		set := map[string]bool{}
		for _, id := range ids {
			set[id] = true
		}
		for _, w := range want {
			if !set[w] {
				t.Errorf("%s: missing %s", what, w)
			}
		}
		for _, w := range notWant {
			if set[w] {
				t.Errorf("%s: lists %s", what, w)
			}
		}
	}

	// Alerts: the default list and open leave the removed account's out;
	// resolved (history) keeps it.
	alerts := services.NewAgentAlertService(db)
	ids := func(f services.AgentAlertFilter) []string {
		rows, _, err := alerts.List(ctx, a.ws, f, "", 200)
		if err != nil {
			t.Fatal(err)
		}
		out := []string{}
		for _, r := range rows {
			out = append(out, r.ID.String())
		}
		return out
	}
	has("alerts default", ids(services.AgentAlertFilter{}), []string{liveAlert.String()},
		[]string{remAlert.String(), remResolved.String(), bAlert.String()})
	has("alerts open", ids(services.AgentAlertFilter{State: "open"}), []string{liveAlert.String()}, []string{remAlert.String()})
	has("alerts resolved", ids(services.AgentAlertFilter{State: "resolved"}), []string{remResolved.String()}, nil)

	// Cases: open lists leave a case wholly the removed account's out;
	// closed (history) would list it.
	cases := services.NewAgentCaseService(db)
	crow, _, err := cases.List(ctx, a.ws, services.AgentCaseFilter{}, "", 200)
	if err != nil {
		t.Fatal(err)
	}
	var cids []string
	for _, c := range crow {
		cids = append(cids, c.ID.String())
	}
	has("cases", cids, []string{liveCase.String()}, []string{remCase.String()})

	// Asks: the default list is the open asks about current subjects.
	asks, _, err := services.NewAgentAskService(db).List(ctx, a.ws, uuid.Nil, services.AgentAskFilter{})
	if err != nil {
		t.Fatal(err)
	}
	var aids []string
	for _, x := range asks {
		aids = append(aids, x.ID.String())
	}
	has("asks", aids, []string{liveAsk.String()}, []string{remAsk.String()})
	all, _, err := services.NewAgentAskService(db).List(ctx, a.ws, uuid.Nil, services.AgentAskFilter{State: "all"})
	if err != nil {
		t.Fatal(err)
	}
	aids = nil
	for _, x := range all {
		aids = append(aids, x.ID.String())
	}
	has("asks all", aids, []string{liveAsk.String(), remAsk.String()}, nil)

	// Stops (containment needs the policy and R2 gates: the contain lab's).
	newACLab(t)
	stops, err := services.NewAgentContain(db).List(ctx, a.ws, "", 200)
	if err != nil {
		t.Fatal(err)
	}
	var sids []string
	for _, s := range stops {
		sids = append(sids, s.ID.String())
	}
	has("stops", sids, []string{liveStop.String()}, []string{remStop.String()})

	// Exposures: default = open and accepted of current integrations.
	exps, err := services.ListExposures(ctx, db, a.ws, services.ExposureFilter{})
	if err != nil {
		t.Fatal(err)
	}
	var fps []string
	for _, e := range exps {
		fps = append(fps, e.ResourceRef)
	}
	has("exposures", fps, []string{liveExp}, []string{remExp, fixedExp})

	// Findings: a finding of no connector stays listed (AS-233).
	fs, _, err := services.NewAgentRuntimeService(db).ListFindings(ctx, a.ws, services.FindingListFilter{})
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, f := range fs {
		keys = append(keys, f.SubjectKey)
	}
	has("findings", keys, []string{"pv:provider-key"}, []string{"pv:removed"})

	// Coverage heartbeats.
	hbs, err := services.NewAgentCoverageService(db).Sources(ctx, a.ws)
	if err != nil {
		t.Fatal(err)
	}
	var refs []string
	for _, h := range hbs {
		refs = append(refs, h.SourceRef)
	}
	has("heartbeats", refs, []string{"pv/" + a.live.String()}, []string{"pv/" + a.removed.String()})

	// Legacy AWS identity list.
	idents, _, err := repositories.NewCloudIdentityRepository(db).ListIdentities(a.ws, repositories.CloudIdentityFilter{})
	if err != nil {
		t.Fatal(err)
	}
	var iids []string
	for _, i := range idents {
		iids = append(iids, i.ID.String())
	}
	has("aws identities", iids, []string{a.liveIdent.String()}, []string{a.removedIdnt.String()})

	// Overview: one open case, one stop, one open exposure.
	view, _, err := services.Overview(ctx, db, a.ws, uuid.Nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if c := fmt.Sprint(view[services.OverviewPartCases]); !strings.Contains(c, "open:1") {
		t.Errorf("overview cases: %s", c)
	}
	if e := fmt.Sprint(view[services.OverviewPartExposures]); !strings.Contains(e, "open:1 ") {
		t.Errorf("overview exposures: %s", e)
	}
}

// TestPurgeViewsAgents: agents default to current ones; a discovery mirror
// of a removed integration is not listed; an AWS agent whose sources AWS
// ended retires without an ask (PV-2, PV-5).
func TestPurgeViewsAgents(t *testing.T) {
	db := igaDB(t)
	ctx := context.Background()
	a := pvSeed(t, db, "pv-agents-a")
	agent := func(state string) uuid.UUID {
		id := uuid.New()
		arExec(t, db, `INSERT INTO agent (id, workspace_id, display_name, kind, state, ended_at, ended_reason)
			VALUES (?, ?, ?, 'ai_agent', ?, CASE WHEN ? = 'active' THEN NULL ELSE now() END, CASE WHEN ? = 'active' THEN '' ELSE 'pv' END)`,
			id, a.ws, "pv-"+state, state, state, state)
		return id
	}
	active, retired := agent("active"), agent("retired")
	items, _, err := services.NewAgentIdentityService(db).ListAgents(ctx, a.ws, services.AgentListFilter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range items {
		if it.ID == retired {
			t.Fatal("default agent list shows a retired agent")
		}
	}
	if len(items) != 1 || items[0].ID != active {
		t.Fatalf("default agent list: %d items", len(items))
	}
	if all, _, _ := services.NewAgentIdentityService(db).ListAgents(ctx, a.ws, services.AgentListFilter{State: "all"}); len(all) != 2 {
		t.Fatalf("state=all: %d items", len(all))
	}

	// Discovery: the removed account's mirror and a gone agent are not listed.
	mirror := func(conn uuid.UUID, status string) uuid.UUID {
		id := uuid.New()
		arExec(t, db, `INSERT INTO discovered_agents (id, workspace_id, source, fingerprint, display_name, metadata, runtime_status)
			VALUES (?, ?, 'aws', ?, 'pv-mirror', jsonb_build_object('connector_id', ?::text), ?)`, id, a.ws, "pv:"+id.String(), conn.String(), status)
		return id
	}
	liveM, remM, goneM := mirror(a.live, "running"), mirror(a.removed, "running"), mirror(a.live, "gone")
	got, _, err := repositories.NewDiscoveryRepository(db).ListAgents(a.ws, repositories.AgentFilter{LiveOnly: true, Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[uuid.UUID]bool{}
	for _, d := range got {
		seen[d.ID] = true
	}
	if !seen[liveM] || seen[remM] || seen[goneM] {
		t.Fatalf("discovery agents: live %v removed %v gone %v", seen[liveM], seen[remM], seen[goneM])
	}

	// Deleted in AWS: the agent's only source is an AWS workload a scan
	// retired. The sweep retires it as deleted_in_aws and asks no one.
	wl := uuid.New()
	arExec(t, db, `INSERT INTO iga_workload (id, workspace_id, provider, runtime_kind, display_name, region, source_key, lifecycle, retired_reason)
		VALUES (?, ?, 'aws', 'lambda_function', 'pv-fn', 'us-east-1', ?, 'retired', 'unsupported')`,
		wl, a.ws, "pv\x1f"+wl.String())
	ag := agent("active")
	arExec(t, db, `INSERT INTO agent_alias (workspace_id, agent_id, source_table, source_id) VALUES (?, ?, 'iga_workload', ?)`, a.ws, ag, wl.String())
	res, err := services.RunAgentIdentitySweep(ctx, db, a.ws, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var state, why string
	db.Raw(`SELECT state, ended_reason FROM agent WHERE id = ?`, ag).Row().Scan(&state, &why)
	if state != "retired" || !strings.HasPrefix(why, services.AgentEndedDeletedInAWS) {
		t.Fatalf("deleted in AWS: %s %q (%+v)", state, why, res)
	}
	for _, e := range aiEvents(t, db, a.ws, services.GovEventAgentAskNeeded) {
		if e["agent_id"] == ag.String() {
			t.Fatal("the sweep asked about an agent deleted in AWS")
		}
	}
}

// TestPurgeViewsResourceDeletedInAWS: a DeleteBucket on the stream takes the
// bucket out of the inventory and the legacy list and records it; a later
// CreateBucket brings it back; B is untouched (PV-8).
func TestPurgeViewsResourceDeletedInAWS(t *testing.T) {
	db := igaDB(t)
	ctx := context.Background()
	a := pvSeed(t, db, "pv-del-a")
	b := pvSeed(t, db, "pv-del-b")
	bucket := "pv-bucket-" + strings.ToLower(uuid.NewString()[:8])
	arn := "arn:aws:s3:::" + bucket
	seed := func(w *pvWorld) uuid.UUID {
		arExec(t, db, `INSERT INTO cloud_resource (workspace_id, connector_id, kind, native_id, name) VALUES (?, ?, 's3_bucket', ?, ?)`,
			w.ws, w.live, arn, bucket)
		id := uuid.New()
		arExec(t, db, `INSERT INTO iga_resources (id, workspace_id, resource_kind, display_name, provider, source_key, lifecycle)
			VALUES (?, ?, 's3_bucket', ?, 'aws', ?, 'active')`, id, w.ws, bucket, igagraph.ResourceRefKey(arn))
		arExec(t, db, `INSERT INTO iga_object_support (workspace_id, resource_id, connector_id, partition_key, state, last_confirmed_at)
			VALUES (?, ?, ?, 'pv', 'current', now())`, w.ws, id, w.live)
		return id
	}
	resA, resB := seed(a), seed(b)
	inv := func(ws uuid.UUID) string {
		t.Helper()
		res, err := igaread.NewReader(db, readTestCursorKey).ListInventoryResources(wsCtx(ctx, ws), url.Values{"provider": {"aws"}})
		if err != nil {
			e := igaread.AsError(err)
			t.Fatalf("inventory: %d %v", e.Status, e.Body())
		}
		return fmt.Sprint(graphJSON(t, res))
	}
	if !strings.Contains(inv(a.ws), resA.String()) {
		t.Fatal("bucket not in A's inventory before the deletion")
	}
	ev := func(name string, at time.Time) agentruntime.Event {
		return agentruntime.Event{EventID: uuid.NewString(), EventSource: "s3.amazonaws.com", EventName: name, EventType: "AwsApiCall",
			EventCategory: "Management", EventTime: at, AccountID: a.liveAcct, Region: "us-east-1",
			RequestFacts: map[string]string{agentruntime.FactBucket: bucket}}
	}
	// A refused delete marks nothing.
	refused := ev("DeleteBucket", time.Now().Add(-time.Minute))
	refused.ErrorCode = "AccessDenied"
	if n, err := services.MarkResourcesFromEvents(ctx, db, a.ws, []agentruntime.Event{refused}); err != nil || n != 0 {
		t.Fatalf("refused delete marked %d (%v)", n, err)
	}
	if n, err := services.MarkResourcesFromEvents(ctx, db, a.ws, []agentruntime.Event{ev("DeleteBucket", time.Now())}); err != nil || n != 1 {
		t.Fatalf("delete marked %d (%v)", n, err)
	}
	if strings.Contains(inv(a.ws), resA.String()) {
		t.Fatal("deleted bucket still in A's inventory")
	}
	if !strings.Contains(inv(b.ws), resB.String()) {
		t.Fatal("A's deletion removed B's bucket")
	}
	rows, _, err := repositories.NewCloudPermissionRepository(db).ListResources(a.ws, repositories.CloudPermissionFilter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.NativeID == arn {
			t.Fatal("deleted bucket in the legacy resource list")
		}
	}
	if evs := aiEvents(t, db, a.ws, services.GovEventResourceDeletedInAWS); len(evs) != 1 {
		t.Fatalf("history: %d resource.deleted_in_aws events", len(evs))
	}
	// Recreated: it comes back.
	if _, err := services.MarkResourcesFromEvents(ctx, db, a.ws, []agentruntime.Event{ev("CreateBucket", time.Now().Add(time.Second))}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(inv(a.ws), resA.String()) {
		t.Fatal("recreated bucket not back in the inventory")
	}
}
