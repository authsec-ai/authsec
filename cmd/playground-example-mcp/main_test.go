package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

const ws = "11111111-2222-3333-4444-555555555555"

// newTestServer is the sample server in front of a fake AuthSec whose
// introspection says token "read" has tasks:read, "write" has tasks:read and
// tasks:write, and anything else is inactive.
func newTestServer(t *testing.T) (*server, *httptest.Server) {
	t.Helper()
	authsec := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, secret, ok := r.BasicAuth()
		if !ok || id != "rs-1" || secret != "s3cret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = r.ParseForm()
		switch r.Form.Get("token") {
		case "read":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"active": true, "scope": "tasks:read", "sub": "sam"})
		case "notes-read":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"active": true, "scope": "notes:read", "sub": "sam"})
		case "write":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"active": true, "scope": "tasks:read tasks:write", "sub": "sam"})
		default:
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"active": false})
		}
	}))
	t.Cleanup(authsec.Close)
	s := &server{
		authsecURL: authsec.URL, publicURL: "http://sample.test", adminKey: "admin-key",
		dataFile: filepath.Join(t.TempDir(), "tenants.json"), http: authsec.Client(),
		tenants: map[string]Tenant{}, tasks: map[string][]task{}, notes: map[string][]note{},
	}
	h := httptest.NewServer(s)
	t.Cleanup(h.Close)
	return s, h
}

func do(t *testing.T, method, url, token, body string) (*http.Response, map[string]interface{}) {
	t.Helper()
	req, _ := http.NewRequest(method, url, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]interface{}
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res, out
}

func register(t *testing.T, h *httptest.Server) {
	t.Helper()
	res, _ := do(t, http.MethodPut, h.URL+"/admin/tenants/"+ws, "admin-key", `{"rs_id":"rs-1","secret":"s3cret","resource":"http://sample.test/w/`+ws+`/mcp"}`)
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("register: %d", res.StatusCode)
	}
}

func TestAdminNeedsTheKey(t *testing.T) {
	_, h := newTestServer(t)
	res, _ := do(t, http.MethodPut, h.URL+"/admin/tenants/"+ws, "wrong", `{"rs_id":"x","secret":"y","resource":"z"}`)
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong key: %d", res.StatusCode)
	}
	register(t, h)
	res, out := do(t, http.MethodGet, h.URL+"/admin/tenants/"+ws, "admin-key", "")
	if res.StatusCode != http.StatusOK || out["rs_id"] != "rs-1" || out["secret"] != nil {
		t.Fatalf("get tenant: %d %v (the secret must not come back)", res.StatusCode, out)
	}
}

func TestUnknownWorkspaceIs404(t *testing.T) {
	_, h := newTestServer(t)
	res, _ := do(t, http.MethodPost, h.URL+"/w/"+ws+"/mcp", "read", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("got %d", res.StatusCode)
	}
}

func TestTokensAndScopes(t *testing.T) {
	_, h := newTestServer(t)
	register(t, h)
	mcp := h.URL + "/w/" + ws + "/mcp"

	res, _ := do(t, http.MethodPost, mcp, "", `{"jsonrpc":"2.0","id":1,"method":"initialize"}`)
	if res.StatusCode != http.StatusUnauthorized || !strings.Contains(res.Header.Get("WWW-Authenticate"), `resource_metadata="http://sample.test/w/`+ws) {
		t.Fatalf("no token: %d %q", res.StatusCode, res.Header.Get("WWW-Authenticate"))
	}
	res, _ = do(t, http.MethodPost, mcp, "revoked", `{"jsonrpc":"2.0","id":1,"method":"initialize"}`)
	if res.StatusCode != http.StatusUnauthorized || !strings.Contains(res.Header.Get("WWW-Authenticate"), `error="invalid_token"`) {
		t.Fatalf("inactive token: %d", res.StatusCode)
	}

	res, out := do(t, http.MethodPost, mcp, "read", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	if res.StatusCode != http.StatusOK || res.Header.Get("Mcp-Session-Id") == "" || out["result"].(map[string]interface{})["protocolVersion"] != "2025-06-18" {
		t.Fatalf("initialize: %d %v", res.StatusCode, out)
	}
	_, out = do(t, http.MethodPost, mcp, "read", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if n := len(out["result"].(map[string]interface{})["tools"].([]interface{})); n != len(tasksTools) {
		t.Fatalf("tools/list: %d tools", n)
	}

	res, out = do(t, http.MethodPost, mcp, "read", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_tasks","arguments":{}}}`)
	if res.StatusCode != http.StatusOK || out["result"].(map[string]interface{})["isError"] != false {
		t.Fatalf("list_tasks: %d %v", res.StatusCode, out)
	}
	res, _ = do(t, http.MethodPost, mcp, "read", `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"add_task","arguments":{"title":"x"}}}`)
	if h := res.Header.Get("WWW-Authenticate"); res.StatusCode != http.StatusForbidden || !strings.Contains(h, `error="insufficient_scope"`) || !strings.Contains(h, `scope="tasks:write"`) {
		t.Fatalf("add_task without tasks:write: %d %q", res.StatusCode, h)
	}
	res, out = do(t, http.MethodPost, mcp, "write", `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"add_task","arguments":{"title":"Ship it"}}}`)
	if res.StatusCode != http.StatusOK || !strings.Contains(out["result"].(map[string]interface{})["content"].([]interface{})[0].(map[string]interface{})["text"].(string), "Ship it") {
		t.Fatalf("add_task with tasks:write: %d %v", res.StatusCode, out)
	}
	res, _ = do(t, http.MethodPost, mcp, "write", `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"delete_task","arguments":{"id":"t1"}}}`)
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("delete_task without tasks:delete: %d", res.StatusCode)
	}
}

func TestTenantsSurviveARestart(t *testing.T) {
	s, h := newTestServer(t)
	register(t, h)
	again := &server{dataFile: s.dataFile, tenants: map[string]Tenant{}}
	again.load()
	if again.tenants[ws].RSID != "rs-1" {
		t.Fatalf("after restart: %v", again.tenants)
	}
}

func TestNotesIsItsOwnApp(t *testing.T) {
	_, h := newTestServer(t)
	register(t, h) // Tasks only
	notes := h.URL + "/w/" + ws + "/notes/mcp"
	if res, _ := do(t, http.MethodPost, notes, "notes-read", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); res.StatusCode != http.StatusNotFound {
		t.Fatalf("notes before it is registered: %d", res.StatusCode)
	}
	res, _ := do(t, http.MethodPut, h.URL+"/admin/tenants/"+ws+"/notes", "admin-key", `{"rs_id":"rs-1","secret":"s3cret","resource":"http://sample.test/w/`+ws+`/notes/mcp"}`)
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("register notes: %d", res.StatusCode)
	}
	_, out := do(t, http.MethodPost, notes, "notes-read", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if n := len(out["result"].(map[string]interface{})["tools"].([]interface{})); n != len(notesTools) {
		t.Fatalf("notes tools/list: %d", n)
	}
	// notes:read only: reading works, writing is refused with the scope it needs.
	if res, _ := do(t, http.MethodPost, notes, "notes-read", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_notes","arguments":{}}}`); res.StatusCode != http.StatusOK {
		t.Fatalf("list_notes: %d", res.StatusCode)
	}
	res, _ = do(t, http.MethodPost, notes, "notes-read", `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"create_note","arguments":{"title":"x"}}}`)
	if res.StatusCode != http.StatusForbidden || !strings.Contains(res.Header.Get("WWW-Authenticate"), `scope="notes:write"`) {
		t.Fatalf("create_note without notes:write: %d %q", res.StatusCode, res.Header.Get("WWW-Authenticate"))
	}
	if !strings.Contains(res.Header.Get("WWW-Authenticate"), "/w/"+ws+"/notes/.well-known/oauth-protected-resource") {
		t.Fatalf("notes metadata address: %q", res.Header.Get("WWW-Authenticate"))
	}
}
