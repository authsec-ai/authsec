//go:build integration

package flows

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/controllers/platform"
	"github.com/authsec-ai/authsec/internal/connectoradapters"
	repositories "github.com/authsec-ai/authsec/repository"
	"github.com/authsec-ai/authsec/services"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// countingAdapter stands in for a provider and counts what reaches it.
type countingAdapter struct {
	calls atomic.Int32
	fail  atomic.Bool
}

func (*countingAdapter) Key() string { return "flowtest" }

func (a *countingAdapter) Execute(_ context.Context, cred connectoradapters.Credential, _ connectoradapters.Request) (*connectoradapters.Result, error) {
	n := a.calls.Add(1)
	if cred.AccessToken != "provider-token" {
		return nil, errors.New("wrong credential")
	}
	if a.fail.Load() {
		return nil, errors.New("connection reset")
	}
	body, _ := json.Marshal(map[string]int32{"message": n})
	return &connectoradapters.Result{StatusCode: 200, OK: true, Body: body}, nil
}

// Over HTTP, with a real token and the whole policy chain: a repeated write
// reaches the provider once per Idempotency-Key, a read every time, and an
// agent over its limit is told when to come back.
func Test_ConnectorBroker_RetryAndLimit(t *testing.T) {
	a, _ := TwoTenants(t)
	n := emailSafeNonce()
	vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"data":{"access_token":"provider-token"}}}`))
	}))
	t.Cleanup(vault.Close)
	t.Setenv("VAULT_ADDR", vault.URL)
	t.Setenv("VAULT_TOKEN", "test")
	provider := &countingAdapter{}
	connectoradapters.Register(provider)

	send, read := "send"+n, "read"+n
	mustExec(t, `INSERT INTO connector_actions (provider_key, action_key, adapter_key, http_method) VALUES ('slack', ?, 'flowtest', 'POST'), ('slack', ?, 'flowtest', 'GET')`, send, read)
	t.Cleanup(func() { config.DB.Exec(`DELETE FROM connector_actions WHERE adapter_key = 'flowtest'`) })
	broker, err := services.EnsureBrokerResourceServer(config.DB, a.WS.WorkspaceID)
	if err != nil {
		t.Fatal(err)
	}
	rs := &RSScenario{RSID: broker.ID, ResourceURI: broker.ResourceURI}
	other, err := AddResourceServer(config.DB, a.WS, "https://app-"+n+".example.com", n)
	if err != nil {
		t.Fatal(err)
	}
	sa, err := AddServiceAccountWithScopes(config.DB, a.WS, other, n)
	if err != nil {
		t.Fatal(err)
	}
	connector := uuid.New()
	mustExec(t, `INSERT INTO connectors (id, workspace_id, provider_key, name, enabled, agent_accessible, created_by) VALUES (?, ?, 'slack', ?, true, true, 'test')`,
		connector, a.WS.WorkspaceID, "retry-"+n)
	mustExec(t, `INSERT INTO connector_connections (workspace_id, connector_id, binding_type, status, auth_method, vault_path) VALUES (?, ?, 'workspace', 'active', 'api_key', 'kv/data/test')`,
		a.WS.WorkspaceID, connector)
	perm, err := uuid.Parse(columnValue(t, "permissions", "id", "resource = 'connector' AND action = 'execute' AND workspace_id IS NULL"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repositories.NewConnectorRepository(config.DB).GrantAssignmentTx(repositories.GrantAssignmentInput{
		WorkspaceID: a.WS.WorkspaceID, ConnectorID: connector, ClientID: sa.ClientIDString, CreatedBy: "test",
		BrokerRSID: broker.ID, ExecutePermID: perm, ExecuteRoleName: "connector-executor",
	}); err != nil {
		t.Fatal(err)
	}
	token := mintNativeToken(t, a.WS, sa, rs, services.BrokerExecuteScope)

	r := gin.New()
	r.POST("/broker/connectors/:id/actions/:key", platform.NewConnectorBrokerController(config.DB).ExecuteAction)
	call := func(action, key, input string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/broker/connectors/"+connector.String()+"/actions/"+action+":execute", strings.NewReader(`{"input":`+input+`}`))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		if key != "" {
			req.Header.Set("Idempotency-Key", key)
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}
	expect := func(what string, w *httptest.ResponseRecorder, status int, calls int32, contains string) {
		t.Helper()
		if w.Code != status || provider.calls.Load() != calls || !strings.Contains(w.Body.String(), contains) {
			t.Fatalf("%s: status %d, %d provider calls, %s", what, w.Code, provider.calls.Load(), w.Body)
		}
	}

	expect("first", call(send, "k1", `{"text":"a"}`), 200, 1, `"message":1`)
	w := call(send, "k1", `{"text":"a"}`)
	expect("retry", w, 200, 1, `"message":1`)
	if w.Header().Get("Idempotent-Replayed") != "true" {
		t.Fatal("the retry does not say it is one")
	}
	expect("other input", call(send, "k1", `{"text":"b"}`), 422, 1, "different input")
	expect("new key", call(send, "k2", `{"text":"a"}`), 200, 2, `"message":2`)
	expect("no key", call(send, "", `{"text":"a"}`), 200, 3, `"message":3`)
	expect("read", call(read, "k1", `{}`), 200, 4, `"message":4`)
	expect("read again", call(read, "k1", `{}`), 200, 5, `"message":5`)
	expect("bad key", call(send, "has space", `{}`), 400, 5, "Idempotency-Key")
	// Input the adapter refuses sends nothing, so it does not use up the key.
	expect("refused input", call("postMessage", "k4", `{"channel":"C1"}`), 400, 5, `"text\"`)
	expect("the key is free", call("postMessage", "k4", `{"text":"a"}`), 400, 5, `"channel\"`)

	provider.fail.Store(true)
	expect("connection lost", call(send, "k3", `{}`), 502, 6, "provider call failed")
	provider.fail.Store(false)
	expect("retry after a lost connection", call(send, "k3", `{}`), 502, 6, "provider call failed")

	t.Setenv("CONNECTOR_ACTIONS_PER_MINUTE", "1")
	call(read, "", `{}`) // also if a new minute has just begun, this one uses it up
	before := provider.calls.Load()
	if w = call(read, "", `{}`); w.Code == 200 { // the minute ended between the two
		before++
		w = call(read, "", `{}`)
	}
	expect("over the limit", w, 429, before, "too many actions")
	if w.Header().Get("Retry-After") == "" {
		t.Fatal("no Retry-After")
	}

	// A finished call is answered again although no new one could run now.
	expect("retry over the limit", call(send, "k1", `{"text":"a"}`), 200, before, `"message":1`)
	t.Setenv("CONNECTOR_ACTIONS_PER_MINUTE", "0")
	mustExec(t, `UPDATE connector_connections SET status = 'revoked' WHERE connector_id = ?`, connector)
	expect("new call without a connection", call(send, "k5", `{}`), 424, before, "connection unavailable")
	w = call(send, "k1", `{"text":"a"}`)
	expect("retry without a connection", w, 200, before, `"message":1`)
	if w.Header().Get("Idempotent-Replayed") != "true" {
		t.Fatal("the retry does not say it is one")
	}
	expect("other input without a connection", call(send, "k1", `{"text":"b"}`), 422, before, "different input")
	// But not to who may no longer run the action.
	mustExec(t, `DELETE FROM connector_assignments WHERE connector_id = ?`, connector)
	expect("retry without the assignment", call(send, "k1", `{"text":"a"}`), 403, before, "forbidden")
}
