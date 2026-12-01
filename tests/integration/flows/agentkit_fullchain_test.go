//go:build integration

package flows

// The whole Agent Kit credential chain, with nothing stood in: this backend
// served on a loopback port, a real authsec-cli daemon that registers with an
// ingest token, an admin who turns enforcement on and grants the agent
// credentials in the console, and the agent run in a real OpenShell sandbox.
// The agent sees only OpenShell's placeholder; the resource server
// (httpbin.org, which echoes what it receives) gets the token AuthSec
// issued; the token is revoked when the agent exits.
//
//	go test -c -o /tmp/cli.test ./internal/cli            # in authsec-cli
//	AUTHSEC_FULLCHAIN_CLI_TEST=/tmp/cli.test AUTHSEC_FULLCHAIN_IMAGE=<image with curl> \
//	  XDG_CONFIG_HOME=<scratch> PATH=<openshell>:$PATH \
//	  go test ./tests/integration/flows -run Test_AgentKitFullChain -v
//
// needs an OpenShell gateway (openshell on PATH, its config under
// XDG_CONFIG_HOME) and network access to httpbin.org.

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/internal/testsupport"
	"github.com/authsec-ai/authsec/services"
)

func Test_AgentKitFullChain(t *testing.T) {
	cliTest, image := os.Getenv("AUTHSEC_FULLCHAIN_CLI_TEST"), os.Getenv("AUTHSEC_FULLCHAIN_IMAGE")
	if cliTest == "" || image == "" {
		t.Skip("set AUTHSEC_FULLCHAIN_CLI_TEST and AUTHSEC_FULLCHAIN_IMAGE to run the whole chain")
	}
	env := testsupport.Get(t)
	if config.AppConfig == nil || !config.AppConfig.XAANativeSealer {
		t.Skip("native tokens are off in this binary (XAA_NATIVE_SEALER)")
	}
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	a := akcSeedAt(t, env, "fc", func(n string) string { return "https://httpbin.org/anything/akc-" + n }, false)
	_, ingest, err := services.NewDiscoveryIngestTokens(config.DB).Mint(a.ws.WorkspaceID, nil, "full chain", a.ws.AdminUserID.String(), nil)
	if err != nil {
		t.Fatalf("ingest token: %v", err)
	}
	srv := httptest.NewServer(env.Router)
	defer srv.Close()

	// The machine.
	dir := t.TempDir()
	out := filepath.Join(dir, "token")
	cmd := exec.Command(cliTest, "-test.run", "^TestOpenShellFullChain$", "-test.v", "-test.timeout", "8m")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"AUTHSEC_FULLCHAIN_URL="+srv.URL, "AUTHSEC_FULLCHAIN_WORKSPACE="+a.ws.WorkspaceID.String(),
		"AUTHSEC_FULLCHAIN_INGEST="+ingest, "AUTHSEC_FULLCHAIN_IMAGE="+image,
		"AUTHSEC_FULLCHAIN_OUT="+out, "AUTHSEC_FULLCHAIN_RESOURCE="+a.rs.ResourceURI)
	var mu sync.Mutex
	var log strings.Builder
	cmd.Stdout, cmd.Stderr = lockedWriter{&mu, &log}, lockedWriter{&mu, &log}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start the machine: %v", err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
		}
		mu.Lock()
		t.Logf("machine:\n%s", log.String())
		mu.Unlock()
	}()

	// waitFor polls the database while the machine runs.
	waitFor := func(what string, q string, args ...any) string {
		deadline := time.Now().Add(2 * time.Minute)
		for time.Now().Before(deadline) {
			var v string
			if config.DB.Raw(q, args...).Scan(&v).Error == nil && v != "" {
				return v
			}
			select {
			case err := <-exited:
				t.Fatalf("the machine exited (%v) while waiting for %s", err, what)
			case <-time.After(time.Second):
			}
		}
		t.Fatalf("timed out waiting for %s", what)
		return ""
	}

	// The daemon registers; the admin turns enforcement on in the console.
	machine := waitFor("the machine to register", `SELECT id::text FROM discovery_sources
		WHERE workspace_id = ? AND kind = 'vm_sensor' LIMIT 1`, a.ws.WorkspaceID)
	if w := env.Do(http.MethodPost, "/authsec/governance/connectors/"+machine+"/actuation", map[string]any{"delivery": "agent"}, a.admin); w.Code != http.StatusOK {
		t.Fatalf("turn enforcement on: %d %s", w.Code, w.Body.String())
	}
	waitFor("the machine's credential", `SELECT id::text FROM discovery_sources
		WHERE id = ? AND actuation_token_hash IS NOT NULL`, machine)

	// The admin grants codex on this machine, run as this account, a token
	// for the resource server on the admin's behalf.
	w := env.Do(http.MethodPost, "/authsec/discovery/agentkit/credential-grants", map[string]any{
		"agent_id": "codex", "discovery_source_id": machine, "client_id": a.client, "resource_server_id": a.rs.RSID,
		"scopes": []string{a.rs.ScopeStrings[0]}, "on_behalf_of": a.ws.AdminUserID, "local_user": me.Username, "max_ttl_seconds": 600,
	}, a.admin)
	if w.Code != http.StatusCreated {
		t.Fatalf("grant: %d %s", w.Code, w.Body.String())
	}
	grantID := akcJSON(t, w, w.Body.Bytes())["grant"].(map[string]any)["id"].(string)

	select {
	case err := <-exited:
		if err != nil {
			t.Fatalf("the machine's run failed: %v", err)
		}
	case <-time.After(6 * time.Minute):
		t.Fatal("the machine's run did not finish")
	}

	// What the resource server received is the token AuthSec issued for the
	// grant, to this machine, for this resource server, on the admin's behalf.
	raw, err := os.ReadFile(out)
	if err != nil || len(raw) == 0 {
		t.Fatalf("no token from the machine: %v", err)
	}
	access := string(raw)
	parts := strings.Split(access, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT")
	}
	payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatalf("token claims: %v", err)
	}
	if claims["sub"] != a.ws.AdminUserID.String() {
		t.Errorf("sub = %v, want the admin it acts for", claims["sub"])
	}
	if aud := claims["aud"]; aud != a.rs.ResourceURI && !strings.Contains(strings.Join(anyStrings(aud), " "), a.rs.ResourceURI) {
		t.Errorf("aud = %v, want %s", aud, a.rs.ResourceURI)
	}
	var issued struct {
		Source  string
		Sandbox string
		N       int
	}
	config.DB.Raw(`SELECT discovery_source_id::text AS source, sandbox, count(*) OVER () AS n
		FROM agentkit_credential_issuances WHERE grant_id = ? AND jti::text = ?`, grantID, claims["jti"]).Scan(&issued)
	if issued.N != 1 || issued.Source != machine || !strings.HasPrefix(issued.Sandbox, "authsec-codex") {
		t.Errorf("issuance log: %+v (jti %v, machine %s)", issued, claims["jti"], machine)
	}
	var total int
	config.DB.Raw(`SELECT count(*) FROM agentkit_credential_issuances WHERE grant_id = ?`, grantID).Scan(&total)
	if total != 1 {
		t.Errorf("%d tokens issued for one run, want 1", total)
	}

	// The agent has exited: the token is revoked.
	w = env.DoBasicAuth(http.MethodPost, "/oauth/introspect", formBody("token", access), a.rs.RSID.String(), a.rs.IntrospectionSecret)
	if got := akcJSON(t, w, w.Body.Bytes()); got["active"] != false {
		t.Errorf("token still active after the agent exited: %v", got["active"])
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	b  *strings.Builder
}

func (l lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func anyStrings(v any) []string {
	var out []string
	if xs, ok := v.([]any); ok {
		for _, x := range xs {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}
