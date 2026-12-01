//go:build integration

package flows

// AuthSec Agent Kit credentials (migration 164): an admin grants an agent on
// a machine short-lived tokens for a resource server, on behalf of a user;
// the machine asks with its actuation credential; the resource server
// accepts the token through introspection like any native token. Another
// workspace can neither see, use nor revoke any of it.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/internal/testsupport"
	"github.com/google/uuid"
)

type akcSide struct {
	ws      *WorkspaceScenario
	rs      *RSScenario
	client  uuid.UUID // agent client (mcp_oauth_clients.id)
	machine uuid.UUID // vm_sensor discovery source
	act     string    // the machine's actuation credential
	admin   string    // console session
}

// akcSeed is one workspace: an admin whose role reaches the resource
// server's first scope, an agent client approved for it, and a machine with
// an actuation credential.
func akcSeed(t *testing.T, env *testsupport.Env, tag string) *akcSide {
	t.Helper()
	return akcSeedAt(t, env, tag, func(n string) string { return "https://akc-" + n + ".example.com" }, true)
}

// akcSeedAt is akcSeed with the resource server's base URL chosen, and the
// machine left out when a real daemon registers it.
func akcSeedAt(t *testing.T, env *testsupport.Env, tag string, rsBase func(n string) string, withMachine bool) *akcSide {
	t.Helper()
	n := tag + nonce(t)
	ws, err := SeedWorkspaceWithAdmin(config.DB, n)
	if err != nil {
		t.Fatalf("seed workspace: %v", err)
	}
	rs, err := AddResourceServer(config.DB, ws, rsBase(n), n)
	if err != nil {
		t.Fatalf("resource server: %v", err)
	}
	// The plain seed binds a role without permissions; the console routes
	// need discovery:read and discovery:admin.
	mustExec(t, `INSERT INTO role_permissions (role_id, permission_id)
		SELECT $1, id FROM permissions WHERE workspace_id IS NULL ON CONFLICT DO NOTHING`, ws.AdminRoleID)
	permID := uuid.New()
	mustExec(t, `INSERT INTO permissions (id, resource, action, full_permission_string, workspace_id, created_at, updated_at)
		VALUES ($1, $2, 'read', $3, $4, NOW(), NOW())`, permID, "akc-"+n, "akc-"+n+":read", ws.WorkspaceID)
	mustExec(t, `INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, ws.AdminRoleID, permID)
	mustExec(t, `INSERT INTO oauth_scope_permissions (scope_id, permission_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, rs.ScopeIDs[0], permID)

	client := uuid.New()
	mustExec(t, `INSERT INTO mcp_oauth_clients (id, client_id, hydra_client_id, client_name, token_endpoint_auth_method, is_confidential,
			allowed_token_endpoint_auth_methods, client_kind, home_workspace_id, grant_types, response_types, redirect_uris,
			registration_type, sync_status, created_at, updated_at)
		VALUES ($1, $2, $3, $4, 'none', false, ARRAY['none'], 'agent', $5, ARRAY['client_credentials'], ARRAY['token'], ARRAY[]::text[],
			'prereg', 'active', NOW(), NOW())`,
		client, "agent-codex-"+n, "hydra-akc-"+n, "Codex on laptop "+n, ws.WorkspaceID)
	mustExec(t, `INSERT INTO resource_server_client_registrations (id, resource_server_id, oauth_client_id, workspace_id, status, registration_type, created_at, updated_at)
		VALUES ($1, $2, $3, $4, 'approved', 'prereg', NOW(), NOW())`, uuid.New(), rs.RSID, client, ws.WorkspaceID)

	side := &akcSide{ws: ws, rs: rs, client: client, admin: env.MustAsAdmin(ws.AdminUserID, ws.WorkspaceID, ws.AdminEmail)}
	if !withMachine {
		return side
	}
	side.act = "authsec_act_" + uuid.NewString()
	sum := sha256.Sum256([]byte(side.act))
	side.machine = uuid.New()
	mustExec(t, `INSERT INTO discovery_sources (id, workspace_id, kind, display_name, cluster_name, enabled, actuation_token_hash)
		VALUES ($1, $2, 'vm_sensor', $3, $3, true, $4)`, side.machine, ws.WorkspaceID, "laptop-"+n, hex.EncodeToString(sum[:]))
	return side
}

func akcJSON(t *testing.T, w interface{ Result() *http.Response }, body []byte) map[string]any {
	t.Helper()
	var out map[string]any
	_ = json.Unmarshal(body, &out)
	return out
}

func Test_AgentKitCredentials(t *testing.T) {
	env := testsupport.Get(t)
	if config.AppConfig == nil || !config.AppConfig.XAANativeSealer {
		t.Skip("native tokens are off in this binary (XAA_NATIVE_SEALER)")
	}
	a := akcSeed(t, env, "a")
	b := akcSeed(t, env, "b")

	grant := func(side *akcSide, rs uuid.UUID, client uuid.UUID, user uuid.UUID) (int, map[string]any) {
		w := env.Do(http.MethodPost, "/authsec/discovery/agentkit/credential-grants", map[string]any{
			"agent_id": "codex", "discovery_source_id": side.machine, "client_id": client, "resource_server_id": rs,
			"scopes": []string{side.rs.ScopeStrings[0]}, "on_behalf_of": user, "local_user": "dev", "max_ttl_seconds": 600,
		}, side.admin)
		return w.Code, akcJSON(t, w, w.Body.Bytes())
	}

	// ── The console: references must be in the admin's workspace ───────────
	if code, body := grant(a, b.rs.RSID, a.client, a.ws.AdminUserID); code != http.StatusBadRequest {
		t.Fatalf("grant on B's resource server: %d %v", code, body)
	}
	if code, body := grant(a, a.rs.RSID, b.client, a.ws.AdminUserID); code != http.StatusBadRequest {
		t.Fatalf("grant with B's agent client: %d %v", code, body)
	}
	if code, body := grant(a, a.rs.RSID, a.client, b.ws.AdminUserID); code != http.StatusBadRequest {
		t.Fatalf("grant on behalf of B's admin: %d %v", code, body)
	}
	// The machine account the agent must run as is required, and never root.
	for _, lu := range []string{"", "root", "Bad User"} {
		w := env.Do(http.MethodPost, "/authsec/discovery/agentkit/credential-grants", map[string]any{
			"agent_id": "codex", "client_id": a.client, "resource_server_id": a.rs.RSID,
			"scopes": []string{a.rs.ScopeStrings[0]}, "on_behalf_of": a.ws.AdminUserID, "local_user": lu,
		}, a.admin)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("local_user %q accepted: %d %s", lu, w.Code, w.Body.String())
		}
	}
	code, body := grant(a, a.rs.RSID, a.client, a.ws.AdminUserID)
	if code != http.StatusCreated {
		t.Fatalf("grant: %d %v", code, body)
	}
	grantID := body["grant"].(map[string]any)["id"].(string)

	// B's admin neither sees nor revokes it.
	w := env.Do(http.MethodGet, "/authsec/discovery/agentkit/credential-grants", nil, b.admin)
	if w.Code != http.StatusOK || len(akcJSON(t, w, w.Body.Bytes())["grants"].([]any)) != 0 {
		t.Fatalf("B lists A's grants: %d %s", w.Code, w.Body.String())
	}
	if w := env.Do(http.MethodDelete, "/authsec/discovery/agentkit/credential-grants/"+grantID, nil, b.admin); w.Code != http.StatusNotFound {
		t.Fatalf("B revokes A's grant: %d %s", w.Code, w.Body.String())
	}

	// ── The machine ─────────────────────────────────────────────────────────
	mint := func(cred, agent string, ttl int) (int, map[string]any) {
		w := env.Do(http.MethodPost, "/authsec/discovery/agentkit/machine/credentials", map[string]any{
			"grant_id": grantID, "agent_id": agent, "ttl_seconds": ttl, "sandbox": "authsec-codex-1",
		}, cred)
		return w.Code, akcJSON(t, w, w.Body.Bytes())
	}
	if code, _ := mint("", "codex", 0); code != http.StatusUnauthorized {
		t.Fatalf("no credential: %d", code)
	}
	if code, _ := mint("authsec_act_not-a-real-one", "codex", 0); code != http.StatusUnauthorized {
		t.Fatalf("unknown credential: %d", code)
	}
	if code, body := mint(b.act, "codex", 0); code != http.StatusNotFound {
		t.Fatalf("B's machine minted under A's grant: %d %v", code, body)
	}
	if code, body := mint(a.act, "claude-code", 0); code != http.StatusNotFound {
		t.Fatalf("another agent minted under codex's grant: %d %v", code, body)
	}
	w = env.Do(http.MethodGet, "/authsec/discovery/agentkit/machine/credential-grants?agent_id=codex", nil, b.act)
	if w.Code != http.StatusOK || len(akcJSON(t, w, w.Body.Bytes())["grants"].([]any)) != 0 {
		t.Fatalf("B's machine sees A's grant: %d %s", w.Code, w.Body.String())
	}
	w = env.Do(http.MethodGet, "/authsec/discovery/agentkit/machine/credential-grants?agent_id=codex", nil, a.act)
	if w.Code != http.StatusOK || len(akcJSON(t, w, w.Body.Bytes())["grants"].([]any)) != 1 {
		t.Fatalf("A's machine does not see its grant: %d %s", w.Code, w.Body.String())
	}
	if g := akcJSON(t, w, w.Body.Bytes())["grants"].([]any)[0].(map[string]any); g["local_user"] != "dev" {
		t.Fatalf("the machine is not told which account may use the grant: %v", g)
	}

	before := time.Now()
	code, tok := mint(a.act, "codex", 99999) // capped at the grant's 600 s
	if code != http.StatusOK || tok["access_token"] == "" {
		t.Fatalf("mint: %d %v", code, tok)
	}
	exp, _ := time.Parse(time.RFC3339Nano, tok["expires_at"].(string))
	if exp.After(before.Add(601*time.Second)) || exp.Before(before.Add(590*time.Second)) {
		t.Errorf("ttl not capped at the grant's 600 s: expires %s", exp)
	}
	access := tok["access_token"].(string)

	// ── The resource server accepts it; B's resource server does not ────────
	intro := func(rs *RSScenario) map[string]any {
		w := env.DoBasicAuth(http.MethodPost, "/oauth/introspect", formBody("token", access), rs.RSID.String(), rs.IntrospectionSecret)
		return akcJSON(t, w, w.Body.Bytes())
	}
	got := intro(a.rs)
	if got["active"] != true || fmt.Sprint(got["aud"]) != fmt.Sprint([]any{a.rs.ResourceURI}) && got["aud"] != a.rs.ResourceURI {
		t.Fatalf("A's resource server: %v", got)
	}
	if got["sub"] != a.ws.AdminUserID.String() || got["workspace_id"] != a.ws.WorkspaceID.String() {
		t.Errorf("subject or workspace: %v", got)
	}
	if fam, ok := got["token_family"]; ok && fam != "agentkit" {
		t.Errorf("token family: %v", fam)
	}
	if got := intro(b.rs); got["active"] == true {
		t.Fatalf("B's resource server accepted A's token: %v", got)
	}

	// ── A machine revokes its own token; another machine cannot ─────────────
	code, tok2 := mint(a.act, "codex", 120)
	if code != http.StatusOK {
		t.Fatalf("second mint: %d %v", code, tok2)
	}
	if w := env.Do(http.MethodPost, "/authsec/discovery/agentkit/machine/credentials/revoke", map[string]any{"jti": tok2["jti"]}, b.act); w.Code != http.StatusNotFound {
		t.Fatalf("B's machine revoked A's token: %d %s", w.Code, w.Body.String())
	}
	if w := env.Do(http.MethodPost, "/authsec/discovery/agentkit/machine/credentials/revoke", map[string]any{"jti": tok2["jti"]}, a.act); w.Code != http.StatusOK {
		t.Fatalf("revoke own token: %d %s", w.Code, w.Body.String())
	}

	// ── Revoking the grant revokes its live tokens and stops new ones ───────
	w = env.Do(http.MethodDelete, "/authsec/discovery/agentkit/credential-grants/"+grantID, nil, a.admin)
	if w.Code != http.StatusOK {
		t.Fatalf("revoke grant: %d %s", w.Code, w.Body.String())
	}
	if got := intro(a.rs); got["active"] == true {
		t.Fatalf("a revoked grant's token is still active: %v", got)
	}
	if code, body := mint(a.act, "codex", 0); code != http.StatusNotFound {
		t.Fatalf("minted under a revoked grant: %d %v", code, body)
	}
}
