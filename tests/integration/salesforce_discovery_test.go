package integration

// Salesforce orgs as a discovery source (migration 577), through the routes,
// against a fake org.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/controllers/platform"
	"github.com/authsec-ai/authsec/internal/salesforce"
	"github.com/authsec-ai/authsec/internal/salesforce/sftest"
	"github.com/authsec-ai/authsec/middlewares"
	"github.com/authsec-ai/authsec/models"
	repositories "github.com/authsec-ai/authsec/repository"
	"github.com/authsec-ai/authsec/services"
)

type sfLab struct {
	*ingestLab
	org   *sftest.Org
	vault *memVault
	svc   *services.SalesforceDiscovery
}

func newSFLab(t *testing.T) *sfLab {
	l := &sfLab{ingestLab: newIngestLab(t), org: sftest.New(), vault: newMemVault()}
	t.Cleanup(l.org.Close)
	l.svc = services.NewSalesforceDiscovery(l.db, l.vault).WithClient(salesforce.NewTestClient(l.org.URL))
	platform.SetSalesforceDiscovery(l.svc)
	t.Cleanup(func() { platform.SetSalesforceDiscovery(nil) })
	g := l.eng.Group("/authsec/discovery")
	g.Use(middlewares.AuthMiddleware())
	platform.MountSalesforceDiscoveryRoutes(g, platform.NewDiscoveryController(l.db), middlewares.Require)
	return l
}

func (l *sfLab) body(name string) map[string]any {
	return map[string]any{"display_name": name, "my_domain": "https://acme.my.salesforce.com/",
		"client_id": l.org.ClientID, "client_secret": l.org.ClientSecret}
}

func (l *sfLab) connect(ws uuid.UUID, name string) uuid.UUID {
	l.t.Helper()
	code, out, raw := l.do(http.MethodPost, "/authsec/discovery/salesforce/orgs", l.jwtFor(ws, "discovery:admin"), l.body(name))
	if code != http.StatusCreated {
		l.t.Fatalf("connect: %d %s", code, raw)
	}
	if strings.Contains(raw, l.org.ClientSecret) {
		l.t.Fatalf("the answer holds the secret: %s", raw)
	}
	return uuid.MustParse(out["source"].(map[string]any)["id"].(string))
}

func (l *sfLab) sync(ws, id uuid.UUID) (int, map[string]any) {
	return l.post("/salesforce/orgs/"+id.String()+"/sync", l.jwtFor(ws, "discovery:admin"), nil)
}

func (l *sfLab) agents(ws uuid.UUID) map[string]models.DiscoveredAgent {
	l.t.Helper()
	var rows []models.DiscoveredAgent
	if err := l.db.Where("workspace_id = ? AND source = 'salesforce'", ws).Find(&rows).Error; err != nil {
		l.t.Fatal(err)
	}
	out := map[string]models.DiscoveredAgent{}
	for _, r := range rows {
		out[r.DisplayName] = r
	}
	return out
}

func (l *sfLab) source(id uuid.UUID) models.DiscoverySource {
	l.t.Helper()
	var s models.DiscoverySource
	if err := l.db.First(&s, "id = ?", id).Error; err != nil {
		l.t.Fatal(err)
	}
	return s
}

func TestSalesforceDiscovery_ConnectAndSync(t *testing.T) {
	l := newSFLab(t)
	id := l.connect(l.wsA, "Acme")

	src := l.source(id)
	if src.InstanceID != "salesforce:"+l.org.OrgID || src.LastStatus != "ok" || src.LastSyncAt == nil || strings.Contains(string(src.Config), "secret") {
		t.Fatalf("source %+v config %s", src, src.Config)
	}
	if sec, err := l.vault.ReadSecret(models.SalesforceSecretPath(l.wsA, id)); err != nil || sec["client_secret"] != l.org.ClientSecret {
		t.Fatalf("vault: %v %v", sec, err)
	}
	got := l.agents(l.wsA)
	if len(got) != 2 {
		t.Fatalf("agents %+v", got)
	}
	a, d := got["Service Agent"], got["Draft Agent"]
	if a.RuntimeStatus != models.RuntimeStatusUnknown || a.EvidenceMode != models.EvidenceDeclared || a.LastObservedRunningAt != nil ||
		a.Archetype != models.AgentArchetypeAutonomous || a.Status != models.DiscoveredAgentUnregistered || *a.DiscoverySourceID != id {
		t.Errorf("active agent %+v", a)
	}
	if d.RuntimeStatus != models.RuntimeStatusStopped {
		t.Errorf("agent with no active version is %q", d.RuntimeStatus)
	}
	var meta struct {
		Agent   salesforce.Agent `json:"agent"`
		Signals []string         `json:"signals"`
	}
	if err := json.Unmarshal(a.Metadata, &meta); err != nil || len(meta.Agent.Actions) != 2 || meta.Agent.User.ModifyAllData == nil || !*meta.Agent.User.ModifyAllData ||
		!strings.Contains(strings.Join(meta.Signals, "|"), "1 of 2 actions run without asking a person") {
		t.Errorf("metadata %s", a.Metadata)
	}

	// Again: bumped, not doubled; an admin's decision stays.
	if err := l.db.Exec(`UPDATE discovered_agents SET status = 'ignored' WHERE id = ?`, a.ID).Error; err != nil {
		t.Fatal(err)
	}
	if code, out := l.sync(l.wsA, id); code != 200 || out["sync"].(map[string]any)["new"] != float64(0) {
		t.Fatalf("second sync %d %v", code, out)
	}
	got = l.agents(l.wsA)
	if len(got) != 2 || got["Service Agent"].SightingCount != 2 || got["Service Agent"].Status != "ignored" {
		t.Fatalf("after second sync %+v", got["Service Agent"])
	}

	// Connecting the same org again keeps the source and replaces the credential.
	l.org.Set(func(o *sftest.Org) { o.ClientSecret = "sf-rotated-value" })
	if code, _ := l.sync(l.wsA, id); code != http.StatusUnprocessableEntity {
		t.Fatalf("sync with the old secret: %d", code)
	}
	if s := l.source(id); s.LastStatus != "error" || s.LastError == "" || strings.Contains(s.LastError, "sf-") {
		t.Fatalf("failure not recorded: %q %q", s.LastStatus, s.LastError)
	}
	code, out, raw := l.do(http.MethodPost, "/authsec/discovery/salesforce/orgs", l.jwtFor(l.wsA, "discovery:admin"), l.body(""))
	if code != 200 || out["source"].(map[string]any)["id"] != id.String() || out["source"].(map[string]any)["display_name"] != "Acme" {
		t.Fatalf("reconnect: %d %s", code, raw)
	}
	if s := l.source(id); s.LastStatus != "ok" || s.LastError != "" {
		t.Fatalf("after reconnect: %q %q", s.LastStatus, s.LastError)
	}
}

func TestSalesforceDiscovery_AgentsThatWentAway(t *testing.T) {
	l := newSFLab(t)
	id := l.connect(l.wsA, "Acme")
	other := l.connect(l.wsB, "Acme B")
	all := l.org.Rows["BotDefinition"]

	// A read that fails proves nothing.
	l.org.Set(func(o *sftest.Org) { o.Refuse["BotDefinition"] = true })
	if code, _ := l.sync(l.wsA, id); code != http.StatusUnprocessableEntity {
		t.Fatalf("refused list: %d", code)
	}
	if a := l.agents(l.wsA)["Service Agent"]; a.RuntimeStatus != models.RuntimeStatusUnknown {
		t.Fatalf("a failed read changed the agent to %q", a.RuntimeStatus)
	}
	// Missing from a complete list: gone, with an event; the others stay.
	l.org.Set(func(o *sftest.Org) { delete(o.Refuse, "BotDefinition"); o.Rows["BotDefinition"] = all[1:] })
	if code, out := l.sync(l.wsA, id); code != 200 || out["sync"].(map[string]any)["no_longer_listed"] != float64(1) {
		t.Fatalf("sync: %d %v", code, out)
	}
	got := l.agents(l.wsA)
	if got["Service Agent"].RuntimeStatus != models.RuntimeStatusGone || got["Draft Agent"].RuntimeStatus != models.RuntimeStatusStopped {
		t.Fatalf("after removal %+v", got)
	}
	if n := prCount(t, l.db, `SELECT count(*) FROM discovered_agent_events WHERE workspace_id = ? AND event = 'absent'`, l.wsA); n != 1 {
		t.Fatalf("%d absent events", n)
	}
	if b := l.agents(l.wsB)["Service Agent"]; b.RuntimeStatus != models.RuntimeStatusUnknown {
		t.Fatalf("another workspace's agent became %q", b.RuntimeStatus)
	}
	// It comes back.
	l.org.Set(func(o *sftest.Org) { o.Rows["BotDefinition"] = all })
	l.sync(l.wsA, id)
	if a := l.agents(l.wsA)["Service Agent"]; a.RuntimeStatus != models.RuntimeStatusUnknown {
		t.Fatalf("listed again but %q", a.RuntimeStatus)
	}
	// An empty list may be lost sight, so nothing is called gone; repeating it adds no events.
	l.org.Set(func(o *sftest.Org) { o.Rows["BotDefinition"] = nil })
	l.sync(l.wsA, id)
	l.sync(l.wsA, id)
	for name, a := range l.agents(l.wsA) {
		if a.RuntimeStatus != models.RuntimeStatusUnknown {
			t.Errorf("empty list made %s %q", name, a.RuntimeStatus)
		}
	}
	if n := prCount(t, l.db, `SELECT count(*) FROM discovered_agent_events WHERE workspace_id = ? AND event = 'absent'`, l.wsA); n != 2 {
		t.Errorf("%d absent events, want 2", n)
	}

	// Deleting the source deletes its agents, names the secret to purge, and
	// leaves the other workspace alone.
	path, err := repositories.NewDiscoveryRepository(l.db).DeleteSource(l.wsA, id)
	if err != nil || path != models.SalesforceSecretPath(l.wsA, id) {
		t.Fatalf("delete: %q %v", path, err)
	}
	if len(l.agents(l.wsA)) != 0 || len(l.agents(l.wsB)) != 2 {
		t.Fatal("delete removed the wrong agents")
	}
	if code, _ := l.sync(l.wsA, id); code != http.StatusNotFound {
		t.Errorf("sync of a deleted source: %d", code)
	}
	_ = other
}

func TestSalesforceDiscovery_Refusals(t *testing.T) {
	l := newSFLab(t)
	url := "/authsec/discovery/salesforce/orgs"
	admin := l.jwtFor(l.wsA, "discovery:admin")
	if code, _, _ := l.do(http.MethodPost, url, "", l.body("x")); code != http.StatusUnauthorized {
		t.Errorf("no session: %d", code)
	}
	if code, _, _ := l.do(http.MethodPost, url, l.jwtFor(l.wsA, "discovery:read"), l.body("x")); code != http.StatusForbidden {
		t.Errorf("reader: %d", code)
	}
	bad := l.body("x")
	bad["my_domain"] = "evil.test"
	if code, _, raw := l.do(http.MethodPost, url, admin, bad); code != http.StatusBadRequest {
		t.Errorf("foreign host: %d %s", code, raw)
	}
	bad = l.body("x")
	bad["client_secret"] = "wrong-secret-value"
	if code, _, raw := l.do(http.MethodPost, url, admin, bad); code != http.StatusUnprocessableEntity || strings.Contains(raw, "wrong-secret-value") {
		t.Errorf("wrong secret: %d %s", code, raw)
	}
	if n := prCount(t, l.db, `SELECT count(*) FROM discovery_sources WHERE workspace_id = ? AND kind = 'salesforce'`, l.wsA); n != 0 || len(l.vault.paths()) != 0 {
		t.Errorf("a refused connection left %d sources, secrets %v", n, l.vault.paths())
	}
	if _, err := services.NewDiscoveryManager(repositories.NewDiscoveryRepository(l.db)).CreateSource(l.wsA, "t",
		services.DiscoverySourceInput{Kind: "salesforce", DisplayName: "x"}); err == nil {
		t.Error("a source with no credential was created")
	}

	id := l.connect(l.wsA, "Acme")
	if code, _ := l.sync(l.wsB, id); code != http.StatusNotFound {
		t.Errorf("another workspace's sync: %d", code)
	}
	// Another org under the same name.
	l.org.Set(func(o *sftest.Org) { o.OrgID = "00Dxx0000000002AAA" })
	if code, _, raw := l.do(http.MethodPost, url, admin, l.body("Acme")); code != http.StatusConflict {
		t.Errorf("taken name: %d %s", code, raw)
	}
	if len(l.vault.paths()) != 1 {
		t.Errorf("secrets %v", l.vault.paths())
	}
	// The address now answers for another org: its agents are not mixed in.
	if code, out := l.sync(l.wsA, id); code != http.StatusBadGateway || !strings.Contains(fmt.Sprint(out), "another org") {
		t.Errorf("other org: %d %v", code, out)
	}
	if err := l.db.Exec(`UPDATE discovery_sources SET enabled = false WHERE id = ?`, id).Error; err != nil {
		t.Fatal(err)
	}
	if code, _ := l.sync(l.wsA, id); code != http.StatusConflict {
		t.Errorf("turned off: %d", code)
	}
}

func TestSalesforceDiscovery_Schedule(t *testing.T) {
	l := newSFLab(t)
	id := l.connect(l.wsA, "Acme")
	ctx, hour := context.Background(), time.Hour
	set := func(q string) {
		t.Helper()
		if err := l.db.Exec(`UPDATE discovery_sources SET `+q+` WHERE id = ?`, id).Error; err != nil {
			t.Fatal(err)
		}
	}
	if n := l.svc.SyncDue(ctx, 12*hour); n != 0 {
		t.Errorf("read %d orgs just read", n)
	}
	set(`last_sync_at = now() - interval '13 hours'`)
	if n := l.svc.SyncDue(ctx, 12*hour); n != 1 {
		t.Errorf("read %d due orgs, want 1", n)
	}
	// One that failed waits an hour, not until the next tick.
	set(`last_sync_at = now() - interval '13 hours', last_status = 'error', updated_at = now()`)
	if n := l.svc.SyncDue(ctx, 12*hour); n != 0 {
		t.Errorf("retried at once")
	}
	set(`updated_at = now() - interval '61 minutes'`)
	if n := l.svc.SyncDue(ctx, 12*hour); n != 1 {
		t.Errorf("not retried after an hour")
	}
	set(`last_sync_at = now() - interval '13 hours', enabled = false`)
	if n := l.svc.SyncDue(ctx, 12*hour); n != 0 {
		t.Errorf("read an org that is turned off")
	}
}
