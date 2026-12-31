package integration

// SecOps batch 3 wiring (services/secops_b3_wiring.go) on a real database:
//
//   - C6's exposure reach from C3's reach service: the explicit Deny and the
//     permissions boundary C3 evaluates remove resources the policy-document
//     fallback would keep; an assumed role's grants count; workspace B gets
//     nothing for A's identity.
//   - C6's log-group exposure from C4's R-LOG-SECRET-SEARCH alert through
//     the real stream ingest: the log group comes from the evidence record
//     the alert cites (the alert's own evidence names no log group, so C6's
//     default source finds none); workspace B has none.
//
// Needs IGA_TEST_DSN (skipped otherwise).

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/services"
)

func b3Reach(t *testing.T, db *gorm.DB, ws uuid.UUID, arn string) map[string]services.ExposureReach {
	t.Helper()
	src := services.NewC3ExposureReachSource(db)
	var got map[string]services.ExposureReach
	if err := tenancy.InWorkspaceRead(context.Background(), db, ws, func(tx *gorm.DB) error {
		var err error
		got, err = src.Reach(tx, ws, []string{arn})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestB3ExposureReachUsesC3DeniesAndBoundaries(t *testing.T) {
	l, a := c3ReachLab(t)
	l.scanAndProject(a)
	userARN := "arn:aws:iam::" + accountA + ":user/c3-dev"

	got := b3Reach(t, l.db, l.ws, userARN)
	r, ok := got[userARN]
	if !ok || !r.Known || r.Source != services.ExposureReachC3Name {
		t.Fatalf("reach of c3-dev: %+v (%v)", r, ok)
	}
	refs := map[string]services.ExposureReachResource{}
	for _, res := range r.Resources {
		refs[res.Ref] = res
	}
	// The table: Query and DeleteItem allowed, DeleteItem's Deny covers some.
	if tbl, ok := refs[c3Table()]; !ok || !strings.Contains(strings.Join(tbl.Classes, ","), "delete") {
		t.Errorf("table %+v (%v)", tbl, ok)
	}
	// Denied by the chain role's kms:* Deny, and outside the user's boundary:
	// both left out (the fallback evaluates neither).
	if _, ok := refs[c3Key()]; ok {
		t.Error("the KMS key every path of which is denied is in the reach")
	}
	if _, ok := refs[c3Function]; ok {
		t.Error("the function outside the permissions boundary is in the reach")
	}
	notes := strings.Join(r.Notes, "|")
	if !strings.Contains(notes, "explicit deny") || !strings.Contains(notes, "permissions boundary") {
		t.Errorf("notes %q", notes)
	}
	// Through the admin role (account trust): the secret.
	if _, ok := refs[c3Secret()]; !ok {
		t.Error("the assumed role's secret is not in the reach")
	}
	jewel := false
	for _, j := range r.CrownJewels {
		jewel = jewel || j.Ref == c3Payroll
	}
	if !jewel {
		t.Errorf("crown jewels %+v", r.CrownJewels)
	}
	if !r.HasClass(services.ActionClassPermissions) || !r.HasClass(services.ActionClassCredentials) {
		t.Errorf("classes %v", r.Classes)
	}

	// Workspace B: nothing of A's identity.
	wsB := newWorkspace(t, l.db, "b3-reach-b")
	if gotB := b3Reach(t, l.db, wsB, userARN); len(gotB) != 0 {
		t.Fatalf("workspace B reached A's identity: %+v", gotB)
	}
}

func TestB3LogSearchExposureFromC4Alerts(t *testing.T) {
	db := igaDB(t)
	c4Setup(t, db)
	if err := services.RequireExposures(db); err != nil {
		t.Skipf("exposures schema: %v", err)
	}
	a := c4NewWorld(t, db, "b3-logs-a")
	b := c4NewWorld(t, db, "b3-logs-b")
	for _, ws := range []uuid.UUID{a.g.ws, b.g.ws} {
		ws := ws
		t.Cleanup(func() {
			db.Exec(`DELETE FROM exposure WHERE workspace_id = ?`, ws)
			db.Exec(`DELETE FROM exposure_scan_state WHERE workspace_id = ?`, ws)
		})
	}
	eng := c4Engine(db)
	base := time.Now().UTC().Add(-40 * time.Minute).Truncate(time.Second)
	var envs []map[string]any
	for _, r := range c4ARTEX(base) {
		envs = append(envs, c4Envelope(r))
	}
	if code, body := c4Post(t, eng, a.secret, envs...); code != http.StatusAccepted {
		t.Fatalf("stream ingest: %d %s", code, body)
	}
	if _, ok := c4Alerts(t, db, a.g.ws)["R-LOG-SECRET-SEARCH"]; !ok {
		t.Fatal("C4 raised no R-LOG-SECRET-SEARCH alert")
	}
	ctx := context.Background()
	now := time.Now().UTC()

	// C6's default source reads the log group from the alert's own
	// evidence, which C4 does not put there: nothing.
	t.Cleanup(services.SetLogSecretSearchSource(nil))
	res, err := services.RefreshExposures(ctx, db, a.g.ws, now)
	if err != nil {
		t.Fatal(err)
	}
	if res.ByKind[services.ExposureLogSearched] != 0 {
		t.Fatalf("default source: %+v", res)
	}

	// C4's source (the wiring): the evidence record names the log group.
	services.SetLogSecretSearchSource(services.C4LogSecretSearchSource{})
	if res, err = services.RefreshExposures(ctx, db, a.g.ws, now); err != nil {
		t.Fatal(err)
	}
	if res.ByKind[services.ExposureLogSearched] != 1 {
		t.Fatalf("C4 source: %+v", res)
	}
	var rows []struct {
		ResourceRef string
		Severity    string
		Evidence    string
	}
	db.Raw(`SELECT resource_ref, severity, evidence::text AS evidence FROM exposure WHERE workspace_id = ? AND kind = ?`,
		a.g.ws, services.ExposureLogSearched).Scan(&rows)
	want := "arn:aws:logs:us-east-1:" + c4Account + ":log-group:/aws/lambda/payments"
	if len(rows) != 1 || rows[0].ResourceRef != want || rows[0].Severity != "high" {
		t.Fatalf("log-group exposure %+v, want %s (high: the search succeeded)", rows, want)
	}
	if strings.Contains(rows[0].Evidence, "AKIA\"") || strings.Contains(rows[0].Evidence, c4MarkerSecret) ||
		!strings.Contains(rows[0].Evidence, "credential_like") {
		t.Errorf("evidence %s", rows[0].Evidence)
	}

	// Its alert is what there is to act on: who searched, and in which incident.
	var id uuid.UUID
	if err := db.Raw(`SELECT id FROM exposure WHERE workspace_id = ? AND kind = ?`, a.g.ws, services.ExposureLogSearched).Row().Scan(&id); err != nil {
		t.Fatal(err)
	}
	inc, err := services.GetExposureIncidents(ctx, db, a.g.ws, id)
	if err != nil || len(inc.Alerts) != 1 || inc.Alerts[0].State != "open" || inc.Alerts[0].Title == "" || inc.Alerts[0].Subject == "" {
		t.Fatalf("the finding's alerts: %+v %v", inc, err)
	}
	if _, err := services.GetExposureIncidents(ctx, db, b.g.ws, id); err == nil {
		t.Fatal("B read A's alerts")
	}

	// Workspace B: no alert, no exposure.
	if res, err = services.RefreshExposures(ctx, db, b.g.ws, now); err != nil {
		t.Fatal(err)
	}
	if res.ByKind[services.ExposureLogSearched] != 0 {
		t.Fatalf("workspace B: %+v", res)
	}
}
