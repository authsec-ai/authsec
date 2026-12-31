package integration

// Current-state readers follow the integration lifecycle (REVIEW-pr124 P1 #7,
// #8, §15 read part; wt/CONTRACT-lifecycle.md §7), against a real database
// and the real scan, projection, removal and purge:
//
//   - Connect -> Scan -> Remove: Identities, Workloads, Resources, the
//     unified inventory, details, /pipeline and /coverage leave the removed
//     account out, with no coverage note about it;
//   - two accounts naming one resource: the shared object stays, as B's;
//   - purge A while B remains: B intact, A gone, freshness is B's;
//   - refresh after purge: still no note about A;
//   - purge of the only account: not_published, inventory_state
//     no_accounts, as_of null, nothing in /pipeline;
//   - workspace 2 (same AWS account as A) is unaffected throughout.
//
// Needs IGA_TEST_DSN (skipped otherwise).

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/internal/igaread"
	"github.com/authsec-ai/authsec/monitoring"
	"github.com/authsec-ai/authsec/services"
)

// lcrRemove removes an AWS integration as the DELETE route does: revoke,
// then the removal's archive.
func lcrRemove(t *testing.T, l *p2Lab, conn uuid.UUID) {
	t.Helper()
	if err := l.db.Exec(`UPDATE cloud_connector SET status = 'revoked', revoked_at = now() WHERE workspace_id = ? AND id = ?`,
		l.ws, conn).Error; err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if _, err := services.ArchiveAWSIntegration(context.Background(), l.db, l.ws, conn, nil, nil); err != nil {
		t.Fatalf("archive: %v", err)
	}
}

// lcrPurge purges a removed integration through the production handler.
func lcrPurge(t *testing.T, l *p2Lab, user uuid.UUID, a *p2Account) {
	t.Helper()
	eng := pdAPI(l.db, l.ws, user, &pdVault{})
	code, body := pdPost(t, eng, "/authsec/discovery/aws/connectors/"+a.conn.String()+"/purge", map[string]any{"confirm": a.id})
	if code != http.StatusOK {
		t.Fatalf("purge %s = %d %v, want 200", a.id, code, body)
	}
}

// lcrAccounts is every account id a list's rows name.
func lcrAccounts(body map[string]any) map[string]bool {
	out := map[string]bool{}
	for _, r := range digl(body, "data") {
		out[digs(r, "account", "id")] = true
	}
	return out
}

// lcrNoteAbout fails when a coverage note names account.
func lcrNoteAbout(t *testing.T, what string, body map[string]any, account string) {
	t.Helper()
	for _, n := range digl(body, "meta", "coverage") {
		if digs(n, "account_id") == account {
			t.Errorf("%s: coverage note about removed account %s: %v", what, account, n)
		}
	}
}

func lcrRowByText(rows []any, field, value string) map[string]any {
	for _, r := range rows {
		if digs(r, field) == value {
			return r.(map[string]any)
		}
	}
	return nil
}

func TestLifecycleReadsRemovePurgeAndFreshness(t *testing.T) {
	// Both labs first: each clears cloud_scan_run when it starts.
	l := newP2Lab(t, "lcr-home", true)
	l2 := newP2Lab(t, "lcr-other", true)
	user := pdUser(t, l.db, l.ws)
	prevAudit := config.AuditLogger
	config.AuditLogger = monitoring.NewAuditLogger(l.db)
	t.Cleanup(func() { config.AuditLogger = prevAudit })

	const shared = "arn:aws:s3:::support-tickets/*"
	seed := func(lab *p2Lab, id, roleName, roleID string, fn bool) *p2Account {
		a := lab.account(id)
		role := a.role(roleName, roleID)
		a.attach(roleName, a.managed(roleName+"Read", docToolboxRead)) // names support-tickets/*
		if fn {
			listsFunctions(a, "us-east-1", strings.ToLower(roleName)+"-fn", role)
		}
		return a
	}
	A := seed(l, accountA, "ARole", "AROALCRAROLE00000001", true)
	B := seed(l, accountB, "BRole", "AROALCRBROLE00000001", false)
	other := seed(l2, accountA, "ARole", "AROALCRAROLE00000001", true) // the same account in workspace 2
	l.scanAndProject(A)
	l.scanAndProject(B)
	l2.scanAndProject(other)
	api, api2 := l.api(), l2.api()

	// Before: both accounts are current inventory.
	ids := listsGet(t, api, "/identities")
	if acc := lcrAccounts(ids); !acc[accountA] || !acc[accountB] {
		t.Fatalf("identities before removal name %v, want both accounts", acc)
	}
	if s := digs(ids, "meta", "inventory_state"); s != igaread.InventoryReady && s != igaread.InventoryIncomplete {
		t.Fatalf("inventory_state with two scanned accounts = %q", s)
	}
	if dig(ids, "meta", "as_of") == nil || digs(ids, "meta", "inventory", "aws", "inventory_state") == "" {
		t.Fatalf("meta before removal = %v, want as_of and inventory.aws", dig(ids, "meta"))
	}
	aRole := ""
	for _, r := range digl(ids, "data") {
		if digs(r, "account", "id") == accountA {
			aRole = digs(r, "ref")
		}
	}

	/* ---------------------- Connect -> Scan -> Remove A ---------------------- */
	lcrRemove(t, l, A.conn)
	ids = listsGet(t, api, "/identities"+qs("facets", "account"))
	if acc := lcrAccounts(ids); acc[accountA] || !acc[accountB] {
		t.Errorf("identities after removing A name %v, want B only", acc)
	}
	lcrNoteAbout(t, "/identities", ids, accountA)
	for _, f := range digl(ids, "meta", "facets", "account") {
		if digs(f, "value") == accountA {
			t.Errorf("account facet after removal offers A: %v", f)
		}
	}
	wl := listsGet(t, api, "/workloads")
	if lcrRowByText(digl(wl, "data"), "name", "arole-fn") != nil {
		t.Errorf("workloads after removal still list A's function")
	}
	lcrNoteAbout(t, "/workloads", wl, accountA)
	res := listsGet(t, api, "/resources")
	lcrNoteAbout(t, "/resources", res, accountA)
	tickets := lcrRowByText(digl(res, "data"), "text", shared)
	if tickets == nil {
		t.Fatalf("the resource B's policy also names is gone after removing A")
	}
	// Shared resource: it stays, supported by B only.
	code, rd := api.get("/resources/" + digs(tickets, "ref"))
	mustStatus(t, "resource detail", code, rd, 200)
	for _, s := range digl(rd, "data", "sources") {
		if digs(s, "integration") != "cloud_connector:"+B.conn.String() {
			t.Errorf("shared resource source %v, want only B's integration", s)
		}
	}
	// A removed account's object is not current: 404 on its detail.
	if aRole == "" {
		t.Fatal("no identity of A listed before removal")
	}
	if code, body := api.get("/identities/" + aRole); code != http.StatusNotFound {
		t.Errorf("detail of removed A's role = %d %v, want 404", code, body)
	}
	pipe := listsGet(t, api, "/pipeline")
	for _, a := range digl(pipe, "data", "accounts") {
		if digs(a, "account_id") == accountA {
			t.Errorf("/pipeline lists removed A: %v", a)
		}
	}
	if n := len(digl(pipe, "data", "accounts")); n != 1 {
		t.Errorf("/pipeline accounts = %d, want 1 (B)", n)
	}
	cov := listsGet(t, api, "/coverage")
	for _, a := range digl(cov, "data") {
		if digs(a, "account", "id") == accountA {
			t.Errorf("/coverage lists removed A: %v", a)
		}
	}
	// The unified inventory leaves A out too.
	r := igaread.NewReader(l.db, readTestCursorKey)
	inv, err := r.ListInventoryIdentities(wsCtx(context.Background(), l.ws), url.Values{})
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range inv.(igaread.Envelope).Data.([]igaread.InventoryRow) {
		if row.Scope != nil && row.Scope.ID == accountA {
			t.Errorf("unified inventory lists removed A's %s", row.Name)
		}
	}
	for _, n := range inv.(igaread.Envelope).Meta.(igaread.InventoryMeta).Coverage {
		if n.AccountID == accountA {
			t.Errorf("unified inventory notes removed A: %+v", n)
		}
	}
	// Freshness is B's alone.
	asOfB := dig(listsGet(t, api, "/identities"), "meta", "as_of")
	if asOfB == nil {
		t.Errorf("as_of with B scanned is null")
	}
	for _, ia := range digl(ids, "meta", "incomplete_accounts") {
		if digs(ia, "account_id") == accountA {
			t.Errorf("incomplete_accounts names removed A: %v", ia)
		}
	}

	/* ------------------------ Purge A while B remains ------------------------ */
	lcrPurge(t, l, user, A)
	ids = listsGet(t, api, "/identities") // refresh after purge
	if acc := lcrAccounts(ids); acc[accountA] || !acc[accountB] {
		t.Errorf("identities after purging A name %v, want B", acc)
	}
	lcrNoteAbout(t, "/identities after purge", ids, accountA)
	if digs(ids, "meta", "graph_state") != igaread.GraphPublished || dig(ids, "meta", "as_of") == nil {
		t.Errorf("meta after purging A = %v, want B's published graph and as_of", dig(ids, "meta"))
	}
	if lcrRowByText(digl(listsGet(t, api, "/resources"), "data"), "text", shared) == nil {
		t.Errorf("B's resource is gone after purging A")
	}

	/* ------------------------ Purge of the only account ---------------------- */
	lcrRemove(t, l, B.conn)
	ids = listsGet(t, api, "/identities")
	if len(digl(ids, "data")) != 0 || digs(ids, "meta", "inventory_state") != igaread.InventoryNoAccounts ||
		dig(ids, "meta", "as_of") != nil || dig(ids, "meta", "published_at") != nil ||
		digs(ids, "meta", "graph_state") != igaread.GraphNotPublished {
		t.Errorf("identities with every account removed = %v, want empty, no_accounts, as_of null, not_published", ids)
	}
	lcrPurge(t, l, user, B)
	for _, route := range []string{"/identities", "/workloads", "/resources"} {
		body := listsGet(t, api, route)
		if len(digl(body, "data")) != 0 || len(digl(body, "meta", "coverage")) != 0 ||
			digs(body, "meta", "inventory_state") != igaread.InventoryNoAccounts || dig(body, "meta", "as_of") != nil ||
			dig(body, "meta", "published_at") != nil {
			t.Errorf("%s after purging the only account = %v", route, body)
		}
	}
	pipe = listsGet(t, api, "/pipeline")
	if len(digl(pipe, "data", "accounts")) != 0 || dig(pipe, "data", "current_published_at") != nil ||
		digs(pipe, "meta", "inventory_state") != igaread.InventoryNoAccounts {
		t.Errorf("/pipeline after purging the only account = %v", pipe)
	}

	/* ------------------------------ workspace 2 ------------------------------ */
	ids2 := listsGet(t, api2, "/identities")
	if acc := lcrAccounts(ids2); !acc[accountA] {
		t.Errorf("workspace 2 lost its own account %s: %v", accountA, acc)
	}
	if dig(ids2, "meta", "as_of") == nil || digs(ids2, "meta", "graph_state") != igaread.GraphPublished {
		t.Errorf("workspace 2 meta = %v, want its own freshness", dig(ids2, "meta"))
	}
	if lcrRowByText(digl(listsGet(t, api2, "/workloads"), "data"), "name", "arole-fn") == nil {
		t.Errorf("workspace 2's function is gone")
	}
}

// TestLifecycleReadsInventoryStates: no_accounts, waiting_first_scan,
// discovering (a queued run) and access_lost labelling.
func TestLifecycleReadsInventoryStates(t *testing.T) {
	l := newP2Lab(t, "lcr-states", true)
	api := l.api()
	state := func() map[string]any {
		t.Helper()
		return dig(listsGet(t, api, "/identities"), "meta").(map[string]any)
	}
	if m := state(); m["inventory_state"] != igaread.InventoryNoAccounts || m["as_of"] != nil {
		t.Errorf("empty workspace meta = %v, want no_accounts", m)
	}
	a := l.account(accountA)
	a.role("ARole", "AROALCRSTATES0000001")
	if m := state(); m["inventory_state"] != igaread.InventoryWaitingFirstScan || m["as_of"] != nil {
		t.Errorf("connected, never scanned = %v, want waiting_first_scan", m)
	}
	if _, err := l.runs.Enqueue(l.ws, a.conn, "manual"); err != nil {
		t.Fatal(err)
	}
	if m := state(); m["inventory_state"] != igaread.InventoryDiscovering || m["as_of"] != nil {
		t.Errorf("first scan queued = %v, want discovering", m)
	}
	// Run the queued scan and project it.
	scanSeq++
	w := services.NewAWSScanWorker(l.db, a.svc).WithOwner("lcr-states-scan").WithGraphProjection(l.gate).WithScannerHook(a.hook())
	if worked, err := w.RunOnce(context.Background()); err != nil || !worked {
		t.Fatalf("scan: %v %v", worked, err)
	}
	l.project("lcr-states-projector")
	m := state()
	if m["as_of"] == nil || (m["inventory_state"] != igaread.InventoryReady && m["inventory_state"] != igaread.InventoryIncomplete) {
		t.Fatalf("after the first scan = %v", m)
	}
	// Access lost (status error): still listed, labelled access_lost.
	if err := l.db.Exec(`UPDATE cloud_connector SET status = 'error', last_error = 'AccessDenied: sts:AssumeRole' WHERE id = ?`, a.conn).Error; err != nil {
		t.Fatal(err)
	}
	body := listsGet(t, api, "/identities")
	if len(digl(body, "data")) == 0 {
		t.Errorf("access-lost account's identities are not listed")
	}
	if digs(body, "meta", "inventory_state") != igaread.InventoryIncomplete ||
		digs(digl(body, "meta", "incomplete_accounts")[0], "reason") != igaread.InventoryReasonAccessLost {
		t.Errorf("access lost meta = %v, want incomplete / access_lost", dig(body, "meta"))
	}
	found := false
	for _, n := range digl(body, "meta", "coverage") {
		found = found || (digs(n, "surface") == "*" && digs(n, "state") == igaread.CoverageAccessLost)
	}
	if !found {
		t.Errorf("no access_lost note: %v", digl(body, "meta", "coverage"))
	}
}
