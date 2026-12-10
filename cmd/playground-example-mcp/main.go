// Command playground-example-mcp hosts the Playground's sample MCP servers,
// "Tasks" and "Notes", each protected by AuthSec the way a customer's MCP
// server is. It runs as its own service next to AuthSec, and every
// workspace's Playground registers both in Applications by itself, so a new
// workspace has real MCP servers to try without setting anything up.
//
// Each workspace has each app at its own address (an AuthSec app's address
// must be unique): Tasks at /w/<workspace id>/mcp, Notes at
// /w/<workspace id>/notes/mcp. AuthSec hands the server each
// tenant's app id and introspection secret over the admin API, the way a
// customer puts them in their server's config. Every MCP request needs an
// AuthSec access token, which the server checks with AuthSec's
// /oauth/introspect on every call (so revoked tokens and role changes apply
// at once). Each tool needs a scope; a token without it gets 403
// insufficient_scope, as the MCP spec says.
//
// Environment:
//
//	PORT                 listen port (default 7480)
//	AUTHSEC_URL          where to reach AuthSec's /oauth/introspect (default http://localhost:7468)
//	AUTHSEC_HOST         optional Host header for those calls, when AUTHSEC_URL is an internal address
//	PUBLIC_URL           this server's public address, for its metadata (default http://localhost:PORT)
//	ADMIN_KEY            shared key AuthSec uses for the admin API (required)
//	DATA_FILE            where tenants are kept across restarts (default playground-example-mcp.json)
package main

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

const protocolVersion = "2025-06-18"

type tool struct {
	Name        string          `json:"name"`
	Title       string          `json:"title"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
	scope       string
}

// app is one sample MCP server.
type app struct {
	path         string // "" (Tasks) or "/notes": after /w/<workspace id>
	name, title  string
	instructions string
	scopes       []string
	tools        []tool
	run          func(s *server, ws, name string, args map[string]interface{}) (string, bool)
}

var tasksApp = &app{
	path: "", name: "authsec-sample-tasks", title: "Sample MCP · Tasks",
	instructions: "The team's task list. Each tool needs a scope; AuthSec decides which the signed-in person's agent gets.",
	scopes:       []string{"tasks:read", "tasks:write", "tasks:delete"},
	tools:        tasksTools,
	run:          (*server).runTasks,
}

var notesApp = &app{
	path: "/notes", name: "authsec-sample-notes", title: "Sample MCP · Notes",
	instructions: "The person's notes. Each tool needs a scope; AuthSec decides which the signed-in person's agent gets.",
	scopes:       []string{"notes:read", "notes:write", "notes:delete"},
	tools:        notesTools,
	run:          (*server).runNotes,
}

var apps = []*app{tasksApp, notesApp}

func appAt(path string) *app {
	for _, a := range apps {
		if a.path == path {
			return a
		}
	}
	return nil
}

var notesTools = []tool{
	{Name: "list_notes", Title: "List notes", Description: "Lists every note, newest first, with its id.", scope: "notes:read",
		InputSchema: json.RawMessage(`{"type":"object","properties":{}}`)},
	{Name: "get_note", Title: "Read a note", Description: "Returns one note by its id.", scope: "notes:read",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string","description":"The note id"}},"required":["id"]}`)},
	{Name: "create_note", Title: "Write a note", Description: "Creates a note with a title and a body.", scope: "notes:write",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"title":{"type":"string"},"body":{"type":"string"}},"required":["title"]}`)},
	{Name: "delete_note", Title: "Delete a note", Description: "Deletes a note by its id. This can't be undone.", scope: "notes:delete",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string","description":"The note id"}},"required":["id"]}`)},
}

var tasksTools = []tool{
	{Name: "list_tasks", Title: "List tasks", Description: "Lists the team's tasks, with their ids and whether they are done.", scope: "tasks:read",
		InputSchema: json.RawMessage(`{"type":"object","properties":{}}`)},
	{Name: "add_task", Title: "Add a task", Description: "Adds a task to the team's list.", scope: "tasks:write",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"title":{"type":"string","description":"What needs doing"}},"required":["title"]}`)},
	{Name: "complete_task", Title: "Complete a task", Description: "Marks a task done. The id comes from list_tasks.", scope: "tasks:write",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string","description":"Task id from list_tasks"}},"required":["id"]}`)},
	{Name: "delete_task", Title: "Delete a task", Description: "Deletes a task. This can't be undone.", scope: "tasks:delete",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string","description":"Task id from list_tasks"}},"required":["id"]}`)},
}

// Tenant is one workspace's registration with this server.
type Tenant struct {
	RSID     string `json:"rs_id"`
	Secret   string `json:"secret"`
	Resource string `json:"resource"`
}

type task struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Done  bool   `json:"done"`
}

type note struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Body  string `json:"body"`
}

type server struct {
	authsecURL, authsecHost, publicURL, adminKey, dataFile string
	http                                                   *http.Client

	mu      sync.Mutex
	tenants map[string]Tenant // workspace id + app path -> tenant
	tasks   map[string][]task // workspace id -> tasks (in memory: a restart puts them back)
	notes   map[string][]note // workspace id -> notes (likewise)
}

var wsPath = regexp.MustCompile(`^/w/([0-9a-fA-F-]{36})(/notes)?(/mcp|/\.well-known/oauth-protected-resource)$`)
var adminPath = regexp.MustCompile(`^/admin/tenants/([0-9a-fA-F-]{36})(/notes)?$`)

func main() {
	port := env("PORT", "7480")
	s := &server{
		authsecURL:  strings.TrimRight(env("AUTHSEC_URL", "http://localhost:7468"), "/"),
		authsecHost: os.Getenv("AUTHSEC_HOST"),
		publicURL:   strings.TrimRight(env("PUBLIC_URL", "http://localhost:"+port), "/"),
		adminKey:    os.Getenv("ADMIN_KEY"),
		dataFile:    env("DATA_FILE", "playground-example-mcp.json"),
		http:        &http.Client{Timeout: 10 * time.Second},
		tenants:     map[string]Tenant{},
		tasks:       map[string][]task{},
		notes:       map[string][]note{},
	}
	if s.adminKey == "" {
		log.Fatal("ADMIN_KEY is required: AuthSec uses it to register workspaces with this server")
	}
	s.load()
	srv := &http.Server{Addr: ":" + port, Handler: s, ReadHeaderTimeout: 10 * time.Second}
	log.Printf("sample MCP servers (Tasks, Notes) on :%s, public %s, AuthSec %s, %d workspaces", port, s.publicURL, s.authsecURL, len(s.tenants))
	log.Fatal(srv.ListenAndServe())
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func (s *server) load() {
	raw, err := os.ReadFile(s.dataFile)
	if err != nil {
		return
	}
	if err := json.Unmarshal(raw, &s.tenants); err != nil {
		log.Printf("read %s: %v", s.dataFile, err)
	}
}

func (s *server) save() {
	raw, _ := json.MarshalIndent(s.tenants, "", "  ")
	tmp := s.dataFile + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		log.Printf("write %s: %v", tmp, err)
		return
	}
	if err := os.Rename(tmp, s.dataFile); err != nil {
		log.Printf("save %s: %v", s.dataFile, err)
	}
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		w.WriteHeader(http.StatusOK)
		return
	}
	if m := adminPath.FindStringSubmatch(r.URL.Path); m != nil {
		s.admin(w, r, strings.ToLower(m[1])+m[2])
		return
	}
	m := wsPath.FindStringSubmatch(r.URL.Path)
	if m == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		return
	}
	ws, a := strings.ToLower(m[1]), appAt(m[2])
	s.mu.Lock()
	t, ok := s.tenants[ws+a.path]
	s.mu.Unlock()
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found", "error_description": "This workspace isn't registered with " + a.title + "."})
		return
	}
	if m[3] != "/mcp" {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"resource":                 t.Resource,
			"authorization_servers":    []string{s.authsecURL},
			"scopes_supported":         a.scopes,
			"bearer_methods_supported": []string{"header"},
			"resource_name":            a.title,
		})
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	s.mcp(w, r, ws, t, a)
}

// ── admin API (AuthSec only) ────────────────────────────────────────────

// admin handles the admin API for one tenant: a workspace's Tasks app
// (key "<ws>") or Notes app (key "<ws>/notes").
func (s *server) admin(w http.ResponseWriter, r *http.Request, key string) {
	got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if subtle.ConstantTimeCompare([]byte(got), []byte(s.adminKey)) != 1 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.mu.Lock()
		t, ok := s.tenants[key]
		s.mu.Unlock()
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"rs_id": t.RSID, "resource": t.Resource})
	case http.MethodPut:
		var t Tenant
		if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&t); err != nil || t.RSID == "" || t.Secret == "" || t.Resource == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "rs_id, secret and resource are required"})
			return
		}
		s.mu.Lock()
		s.tenants[key] = t
		s.save()
		s.mu.Unlock()
		log.Printf("%s registered (app %s)", key, t.RSID)
		w.WriteHeader(http.StatusNoContent)
	case http.MethodDelete:
		s.mu.Lock()
		delete(s.tenants, key)
		s.save()
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// ── MCP ─────────────────────────────────────────────────────────────────

type rpcRequest struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

type introspection struct {
	Active   bool   `json:"active"`
	Scope    string `json:"scope"`
	Sub      string `json:"sub"`
	Username string `json:"username"`
}

func (s *server) mcp(w http.ResponseWriter, r *http.Request, ws string, t Tenant, a *app) {
	var req rpcRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, rpcError(nil, -32700, "Parse error"))
		return
	}
	meta := s.publicURL + "/w/" + ws + a.path + "/.well-known/oauth-protected-resource"
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if token == "" || token == r.Header.Get("Authorization") {
		challenge(w, http.StatusUnauthorized, meta, "", "Sign in with AuthSec to use "+a.title+".", "")
		return
	}
	info, err := s.introspect(t, token)
	if err != nil {
		log.Printf("[%s] %s: introspect: %v", ws, req.Method, err)
		writeJSON(w, http.StatusBadGateway, rpcError(req.ID, -32603, "AuthSec couldn't be reached to check the token."))
		return
	}
	if !info.Active {
		log.Printf("[%s] %s: token refused", ws, req.Method)
		challenge(w, http.StatusUnauthorized, meta, "invalid_token", "The access token isn't valid any more.", "")
		return
	}
	scopes := strings.Fields(info.Scope)
	log.Printf("[%s] %s for %s (%s)", ws, req.Method, firstNonEmpty(info.Username, info.Sub), info.Scope)

	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		version := protocolVersion
		if p.ProtocolVersion != "" {
			version = p.ProtocolVersion
		}
		w.Header().Set("Mcp-Session-Id", newID())
		writeJSON(w, http.StatusOK, rpcResult(req.ID, map[string]interface{}{
			"protocolVersion": version,
			"capabilities":    map[string]interface{}{"tools": map[string]bool{"listChanged": false}},
			"serverInfo":      map[string]string{"name": a.name, "title": a.title, "version": "1.0.0"},
			"instructions":    a.instructions,
		}))
	case "notifications/initialized", "notifications/cancelled":
		w.WriteHeader(http.StatusAccepted)
	case "ping":
		writeJSON(w, http.StatusOK, rpcResult(req.ID, map[string]interface{}{}))
	case "tools/list":
		writeJSON(w, http.StatusOK, rpcResult(req.ID, map[string]interface{}{"tools": a.tools}))
	case "tools/call":
		var p struct {
			Name      string                 `json:"name"`
			Arguments map[string]interface{} `json:"arguments"`
		}
		_ = json.Unmarshal(req.Params, &p)
		var tl *tool
		for i := range a.tools {
			if a.tools[i].Name == p.Name {
				tl = &a.tools[i]
			}
		}
		if tl == nil {
			writeJSON(w, http.StatusOK, rpcError(req.ID, -32602, "Unknown tool"))
			return
		}
		if !contains(scopes, tl.scope) {
			challenge(w, http.StatusForbidden, meta, "insufficient_scope", fmt.Sprintf("%s needs %s", tl.Name, tl.scope), tl.scope)
			return
		}
		text, isErr := a.run(s, ws, tl.Name, p.Arguments)
		writeJSON(w, http.StatusOK, rpcResult(req.ID, map[string]interface{}{
			"content": []map[string]string{{"type": "text", "text": text}},
			"isError": isErr,
		}))
	default:
		writeJSON(w, http.StatusOK, rpcError(req.ID, -32601, "Method not found"))
	}
}

func (s *server) runTasks(ws, name string, args map[string]interface{}) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list, ok := s.tasks[ws]
	if !ok {
		list = []task{{ID: "t1", Title: "Review the Q3 roadmap"}, {ID: "t2", Title: "Rotate the staging API keys", Done: true}}
	}
	str := func(k string) string { v, _ := args[k].(string); return strings.TrimSpace(v) }
	var out interface{}
	switch name {
	case "list_tasks":
		out = list
	case "add_task":
		title := str("title")
		if title == "" {
			return "A title is required.", true
		}
		if len(title) > 200 || len(list) >= 100 {
			return "That task is too long, or the list is full.", true
		}
		t := task{ID: "t" + newID()[:6], Title: title}
		list = append(list, t)
		out = t
	case "complete_task", "delete_task":
		id := str("id")
		i := -1
		for j := range list {
			if list[j].ID == id {
				i = j
			}
		}
		if i < 0 {
			return "No task with that id. Call list_tasks for the ids.", true
		}
		if name == "complete_task" {
			list[i].Done = true
			out = list[i]
		} else {
			out = map[string]string{"deleted": list[i].ID}
			list = append(list[:i], list[i+1:]...)
		}
	}
	s.tasks[ws] = list
	raw, _ := json.Marshal(out)
	return string(raw), false
}

func (s *server) runNotes(ws, name string, args map[string]interface{}) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list, ok := s.notes[ws]
	if !ok {
		list = []note{
			{ID: "n2", Title: "Team plan", Body: "Ship the Playground. Write the docs. Celebrate."},
			{ID: "n1", Title: "Welcome", Body: "This is the sample Notes server. AuthSec decides what each agent may do here."},
		}
	}
	str := func(k string) string { v, _ := args[k].(string); return strings.TrimSpace(v) }
	find := func(id string) int {
		for i := range list {
			if list[i].ID == id {
				return i
			}
		}
		return -1
	}
	var out interface{}
	switch name {
	case "list_notes":
		out = list
	case "get_note":
		i := find(str("id"))
		if i < 0 {
			return "No note with that id. Call list_notes for the ids.", true
		}
		out = list[i]
	case "create_note":
		title, body := str("title"), str("body")
		if title == "" {
			return "A title is required.", true
		}
		if len(title) > 200 || len(body) > 4000 || len(list) >= 100 {
			return "That note is too long, or there are too many notes.", true
		}
		n := note{ID: "n" + newID()[:6], Title: title, Body: body}
		list = append([]note{n}, list...)
		out = n
	case "delete_note":
		i := find(str("id"))
		if i < 0 {
			return "No note with that id. Call list_notes for the ids.", true
		}
		out = map[string]string{"deleted": list[i].ID}
		list = append(list[:i], list[i+1:]...)
	}
	s.notes[ws] = list
	raw, _ := json.Marshal(out)
	return string(raw), false
}

// introspect asks AuthSec about the token, as this workspace's app.
func (s *server) introspect(t Tenant, token string) (*introspection, error) {
	form := url.Values{"token": {token}, "token_type_hint": {"access_token"}}
	req, err := http.NewRequest(http.MethodPost, s.authsecURL+"/oauth/introspect", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	if s.authsecHost != "" {
		req.Host = s.authsecHost
	}
	req.SetBasicAuth(t.RSID, t.Secret)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	res, err := s.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 64*1024))
	if res.StatusCode == http.StatusUnauthorized {
		// Our secret is stale (AuthSec rotated it): every token looks
		// inactive until AuthSec registers us again.
		return &introspection{}, nil
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("introspect answered %d", res.StatusCode)
	}
	var out introspection
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, errors.New("introspect answer unreadable")
	}
	return &out, nil
}

// ── helpers ─────────────────────────────────────────────────────────────

func challenge(w http.ResponseWriter, status int, meta, code, desc, scope string) {
	var b bytes.Buffer
	fmt.Fprintf(&b, `Bearer resource_metadata="%s"`, meta)
	if code != "" {
		fmt.Fprintf(&b, `, error="%s"`, code)
	}
	if desc != "" {
		fmt.Fprintf(&b, `, error_description="%s"`, desc)
	}
	if scope != "" {
		fmt.Fprintf(&b, `, scope="%s"`, scope)
	}
	w.Header().Set("WWW-Authenticate", b.String())
	writeJSON(w, status, map[string]string{"error": firstNonEmpty(code, "unauthorized"), "error_description": desc})
}

func rpcResult(id json.RawMessage, result interface{}) map[string]interface{} {
	return map[string]interface{}{"jsonrpc": "2.0", "id": id, "result": result}
}

func rpcError(id json.RawMessage, code int, msg string) map[string]interface{} {
	return map[string]interface{}{"jsonrpc": "2.0", "id": id, "error": map[string]interface{}{"code": code, "message": msg}}
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func newID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func firstNonEmpty(v ...string) string {
	for _, x := range v {
		if x != "" {
			return x
		}
	}
	return ""
}
