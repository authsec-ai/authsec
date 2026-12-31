package services

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/internal/mcp"
	"github.com/authsec-ai/authsec/models"
	"github.com/authsec-ai/authsec/utils"
)

// The built-in agent as a real MCP client of several servers. After the one
// sign-in, it does for each server what any agent does:
//
//	register  registers with the server (a new registration waits for an
//	          admin's approval, like any agent's)
//	id_jag    token exchange: ID token -> ID-JAG for that server
//	token     jwt-bearer: ID-JAG -> access token for that server
//	discover  MCP initialize + tools/list, with that token
//	call      MCP tools/call, with that token
//	revoke    revokes that server's token
//	forget    the person stops letting the agent use that server: its token
//	          is revoked and the server and its tools leave the run
//
// Calls to the Notes server dial AuthSec's own listener; calls to a
// customer's MCP server go through the SSRF-safe dialer MCP discovery uses.

// Server step names.
const (
	ServerStepRegister = "register"
	ServerStepIDJAG    = "id_jag"
	ServerStepToken    = "token"
	ServerStepDiscover = "discover"
	ServerStepRevoke   = "revoke"
	ServerStepForget   = "forget"
)

const (
	playgroundMCPProtocol = "2025-06-18"
	playgroundMaxTools    = 64
	playgroundMaxSchema   = 16 * 1024
	playgroundMaxToolDesc = 1024
	playgroundMaxReply    = 1 << 20
)

// RunTool is a tool a server listed. Fn is the name the AI model knows it by:
// unique across the run's servers.
type RunTool struct {
	Fn          string          `json:"fn"`
	Name        string          `json:"name"`
	Title       string          `json:"title,omitempty"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"input_schema,omitempty"`
}

// runServer is a run's state for one server. Tokens are encrypted.
type runServer struct {
	Name        string             `json:"name"`
	IDJAG       string             `json:"id_jag,omitempty"`
	AccessToken string             `json:"access_token,omitempty"`
	Session     string             `json:"session,omitempty"`
	Protocol    string             `json:"protocol,omitempty"`
	Tools       []RunTool          `json:"tools,omitempty"`
	Steps       map[string]RunStep `json:"steps"`
}

// RunServerView is a run's state for one server, as the console sees it.
type RunServerView struct {
	Name     string             `json:"name"`
	Steps    map[string]RunStep `json:"steps"`
	HasToken bool               `json:"has_token"`
	Tools    []RunTool          `json:"tools"`
}

func runServers(run *models.PlaygroundRun) map[string]*runServer {
	out := map[string]*runServer{}
	if len(run.Servers) > 0 {
		_ = json.Unmarshal(run.Servers, &out)
	}
	for _, st := range out {
		if st.Steps == nil {
			st.Steps = map[string]RunStep{}
		}
	}
	return out
}

func serverViews(run *models.PlaygroundRun) map[string]RunServerView {
	out := map[string]RunServerView{}
	for id, st := range runServers(run) {
		tools := make([]RunTool, 0, len(st.Tools))
		for _, t := range st.Tools {
			t.InputSchema = nil
			tools = append(tools, t)
		}
		out[id] = RunServerView{Name: st.Name, Steps: st.Steps, HasToken: st.AccessToken != "", Tools: tools}
	}
	return out
}

// saveServer writes one server's state into the run. Only that key changes,
// so steps for different servers can run side by side.
func (s *PlaygroundRunService) saveServer(ctx context.Context, run *models.PlaygroundRun, rsID uuid.UUID, st *runServer) error {
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	key := rsID.String()
	if err := s.db.WithContext(ctx).Model(&models.PlaygroundRun{}).
		Where("workspace_id = ? AND id = ?", run.WorkspaceID, run.ID).
		Updates(map[string]interface{}{
			"servers":    gorm.Expr("jsonb_set(servers, ?::text[], ?::jsonb, true)", "{"+key+"}", string(raw)),
			"updated_at": time.Now().UTC(),
		}).Error; err != nil {
		return err
	}
	all := runServers(run)
	all[key] = st
	run.Servers, _ = json.Marshal(all)
	return nil
}

// setServerStep records a step; a new ID-JAG or token makes the later ones
// stale.
func setServerStep(st *runServer, name string, step RunStep) {
	st.Steps[name] = step
	switch name {
	case ServerStepIDJAG:
		delete(st.Steps, ServerStepToken)
		delete(st.Steps, ServerStepRevoke)
	case ServerStepToken:
		delete(st.Steps, ServerStepRevoke)
	}
}

// runServerFor loads the run, the server and the run's state for it.
func (s *PlaygroundRunService) runServerFor(ctx context.Context, ws, runID, rsID uuid.UUID) (*models.PlaygroundRun, *models.Playground, *models.ResourceServer, *runServer, error) {
	run, err := s.load(ctx, ws, runID)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	pg, err := s.pg.Get(ctx, ws)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	rs, err := s.pg.serverFor(ctx, pg, rsID)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	st := runServers(run)[rsID.String()]
	if st == nil {
		st = &runServer{Steps: map[string]RunStep{}}
	}
	st.Name = rs.Name
	if rs.ID == pg.NotesRSID {
		st.Name = "Notes"
	}
	return run, pg, rs, st, nil
}

// serverScopes is every scope a server offers: what the agent asks for.
func (s *PlaygroundRunService) serverScopes(ctx context.Context, rs *models.ResourceServer) []string {
	out := append([]string{}, rs.ScopesSupported...)
	var more []string
	s.db.WithContext(ctx).Model(&models.OAuthScope{}).
		Where("workspace_id = ? AND resource_server_id = ?", rs.WorkspaceID, rs.ID).Order("scope_string").
		Pluck("scope_string", &more)
	for _, sc := range more {
		if !containsString(out, sc) {
			out = append(out, sc)
		}
	}
	return out
}

// ServerStep runs one step for one server.
func (s *PlaygroundRunService) ServerStep(ctx context.Context, ws, runID, rsID uuid.UUID, step string) (*RunView, error) {
	switch step {
	case ServerStepRegister:
		return s.registerOn(ctx, ws, runID, rsID)
	case ServerStepIDJAG:
		return s.idJAGFor(ctx, ws, runID, rsID)
	case ServerStepToken:
		return s.tokenFor(ctx, ws, runID, rsID)
	case ServerStepDiscover:
		return s.discoverOn(ctx, ws, runID, rsID)
	case ServerStepRevoke:
		return s.revokeOn(ctx, ws, runID, rsID)
	case ServerStepForget:
		return s.forgetOn(ctx, ws, runID, rsID)
	}
	return nil, fmt.Errorf("unknown step %q", step)
}

func (s *PlaygroundRunService) serverDone(ctx context.Context, run *models.PlaygroundRun, rsID uuid.UUID, st *runServer, name string, step RunStep) (*RunView, error) {
	setServerStep(st, name, step)
	if err := s.saveServer(ctx, run, rsID, st); err != nil {
		return nil, err
	}
	v := s.View(run)
	return &v, nil
}

func (s *PlaygroundRunService) registerOn(ctx context.Context, ws, runID, rsID uuid.UUID) (*RunView, error) {
	run, _, rs, st, err := s.runServerFor(ctx, ws, runID, rsID)
	if err != nil {
		return nil, err
	}
	approval, err := s.pg.RegisterAgent(ctx, ws, rs.ID)
	step := RunStep{At: time.Now().UTC(), Approval: approval, Request: map[string]string{"resource": rs.ResourceURI}}
	if err != nil {
		step.Status, step.Error, step.ErrorMsg = "failed", "register_failed", err.Error()
	} else {
		step.Status = "done"
	}
	return s.serverDone(ctx, run, rs.ID, st, ServerStepRegister, step)
}

func (s *PlaygroundRunService) idJAGFor(ctx context.Context, ws, runID, rsID uuid.UUID) (*RunView, error) {
	run, _, rs, st, err := s.runServerFor(ctx, ws, runID, rsID)
	if err != nil {
		return nil, err
	}
	if run.IDToken == "" {
		return nil, ErrRunOutOfOrder
	}
	step, idJAG, err := s.exchangeIDJAG(ctx, run, rs.ResourceURI, s.serverScopes(ctx, rs))
	if err != nil {
		return nil, err
	}
	st.IDJAG, st.AccessToken = "", ""
	if idJAG != "" {
		if st.IDJAG, err = utils.Encrypt(idJAG); err != nil {
			return nil, err
		}
	}
	return s.serverDone(ctx, run, rs.ID, st, ServerStepIDJAG, step)
}

func (s *PlaygroundRunService) tokenFor(ctx context.Context, ws, runID, rsID uuid.UUID) (*RunView, error) {
	run, pg, rs, st, err := s.runServerFor(ctx, ws, runID, rsID)
	if err != nil {
		return nil, err
	}
	if st.IDJAG == "" {
		return nil, ErrRunOutOfOrder
	}
	idJAG, err := utils.Decrypt(st.IDJAG)
	if err != nil {
		return nil, err
	}
	step, at, err := s.redeemIDJAG(ctx, run, rs.ResourceURI, idJAG)
	if err != nil {
		return nil, err
	}
	// AuthSec answers access_pending both when the agent isn't approved for
	// the server and when the person holds no role there (no scopes to
	// grant). Say which.
	if step.Error == "access_pending" && s.pg.agentApproval(ctx, rs.ID, pg.AgentClientID) == models.ClientRegStatusApproved {
		person := strings.ToUpper(run.Person[:1]) + run.Person[1:]
		step.Error = "no_role"
		step.ErrorMsg = fmt.Sprintf("The agent is approved for %s, but %s has no role there that grants any of its scopes, so there is nothing to put in a token. AuthSec filed an access request for an admin.", st.Name, person)
	}
	// An ID-JAG can be redeemed once; a retry needs a new one.
	st.IDJAG, st.AccessToken = "", ""
	if at != "" {
		if st.AccessToken, err = utils.Encrypt(at); err != nil {
			return nil, err
		}
	}
	return s.serverDone(ctx, run, rs.ID, st, ServerStepToken, step)
}

func (s *PlaygroundRunService) revokeOn(ctx context.Context, ws, runID, rsID uuid.UUID) (*RunView, error) {
	run, _, rs, st, err := s.runServerFor(ctx, ws, runID, rsID)
	if err != nil {
		return nil, err
	}
	if st.AccessToken == "" {
		return nil, ErrRunOutOfOrder
	}
	at, err := utils.Decrypt(st.AccessToken)
	if err != nil {
		return nil, err
	}
	step, err := s.revokeToken(ctx, run.WorkspaceID, at)
	if err != nil {
		return nil, err
	}
	// The token stays, so the next call shows the server refusing it.
	return s.serverDone(ctx, run, rs.ID, st, ServerStepRevoke, step)
}

// forgetOn takes a server out of the run: the person no longer lets the
// agent use it. Its token is revoked first, so it can't be used elsewhere.
func (s *PlaygroundRunService) forgetOn(ctx context.Context, ws, runID, rsID uuid.UUID) (*RunView, error) {
	run, err := s.load(ctx, ws, runID)
	if err != nil {
		return nil, err
	}
	key := rsID.String()
	if st := runServers(run)[key]; st != nil && st.AccessToken != "" {
		if at, err := utils.Decrypt(st.AccessToken); err == nil {
			if _, err := s.revokeToken(ctx, ws, at); err != nil {
				return nil, err
			}
		}
	}
	if err := s.db.WithContext(ctx).Model(&models.PlaygroundRun{}).
		Where("workspace_id = ? AND id = ?", ws, runID).
		Updates(map[string]interface{}{"servers": gorm.Expr("servers - ?", key), "updated_at": time.Now().UTC()}).Error; err != nil {
		return nil, err
	}
	all := runServers(run)
	delete(all, key)
	run.Servers, _ = json.Marshal(all)
	v := s.View(run)
	return &v, nil
}

// ── MCP ─────────────────────────────────────────────────────────────────

// mcpReply is one answer from an MCP server.
type mcpReply struct {
	Status  int
	WWWAuth string
	Session string
	Message json.RawMessage // the JSON-RPC response, also when it came as SSE
}

type jsonRPCMessage struct {
	ID     *json.RawMessage `json:"id"`
	Method string           `json:"method"`
	Result json.RawMessage  `json:"result"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func (s *PlaygroundRunService) mcpHTTP() *http.Client {
	return &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{DialContext: mcp.SafeDialContext(), TLSHandshakeTimeout: 10 * time.Second},
		// The request carries a token: never follow a redirect with it.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// mcpPost sends one JSON-RPC message to a server. id 0 is a notification.
func (s *PlaygroundRunService) mcpPost(ctx context.Context, pg *models.Playground, rs *models.ResourceServer, token, session, protocol string, id int, method string, params interface{}) (*mcpReply, error) {
	msg := map[string]interface{}{"jsonrpc": "2.0", "method": method}
	if params != nil {
		msg["params"] = params
	}
	if id > 0 {
		msg["id"] = id
	}
	body, _ := json.Marshal(msg)

	var req *http.Request
	var err error
	client := s.http
	target := mcpURL(rs)
	base := strings.TrimRight(config.AppConfig.OAuthBaseURL(), "/")
	switch {
	case rs.ID == pg.NotesRSID:
		req, err = newSelfRequest(ctx, fmt.Sprintf("/playground/%s/notes/mcp", pg.WorkspaceID), bytes.NewReader(body))
	case isPlaygroundSampleURI(pg.WorkspaceID, rs.ResourceURI) && strings.HasPrefix(target, base+"/"):
		// The sample servers are served by AuthSec itself.
		req, err = newSelfRequest(ctx, strings.TrimPrefix(target, base), bytes.NewReader(body))
	default:
		u, perr := url.Parse(target)
		if perr != nil || u.Host == "" {
			return nil, fmt.Errorf("the server's MCP address %q isn't a web address", target)
		}
		// The token travels in the request: https only, except a local
		// server in development (MCP_ALLOW_LOOPBACK, as discovery allows).
		localDev := os.Getenv("MCP_ALLOW_LOOPBACK") == "true" && u.Scheme == "http" &&
			(u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || u.Hostname() == "::1")
		if u.Scheme != "https" && !localDev {
			return nil, fmt.Errorf("the server's MCP address %q must start with https://", target)
		}
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
		client = s.mcpHTTP()
	}
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("User-Agent", "playground-notes-agent/1.0")
	if method != "initialize" && protocol != "" {
		req.Header.Set("MCP-Protocol-Version", protocol)
	}
	if session != "" {
		req.Header.Set("Mcp-Session-Id", session)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("reach %s: %w", rs.Name, err)
	}
	defer res.Body.Close()
	out := &mcpReply{Status: res.StatusCode, WWWAuth: res.Header.Get("WWW-Authenticate"), Session: res.Header.Get("Mcp-Session-Id")}
	if id == 0 {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, playgroundMaxReply))
		return out, nil
	}
	if strings.HasPrefix(strings.ToLower(res.Header.Get("Content-Type")), "text/event-stream") {
		out.Message = readSSEReply(res.Body, id)
	} else {
		raw, _ := io.ReadAll(io.LimitReader(res.Body, playgroundMaxReply))
		if json.Valid(raw) {
			out.Message = raw
		}
	}
	return out, nil
}

// readSSEReply returns the JSON-RPC response with the given id from an SSE
// stream (Streamable HTTP may answer that way).
func readSSEReply(r io.Reader, id int) json.RawMessage {
	sc := bufio.NewScanner(io.LimitReader(r, playgroundMaxReply))
	sc.Buffer(make([]byte, 64*1024), playgroundMaxReply)
	var data []string
	want := fmt.Sprint(id)
	flush := func() json.RawMessage {
		if len(data) == 0 {
			return nil
		}
		payload := strings.Join(data, "\n")
		data = data[:0]
		var m jsonRPCMessage
		if json.Unmarshal([]byte(payload), &m) != nil || m.ID == nil || strings.TrimSpace(string(*m.ID)) != want || m.Method != "" {
			return nil
		}
		return json.RawMessage(payload)
	}
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			if m := flush(); m != nil {
				return m
			}
			continue
		}
		if strings.HasPrefix(line, "data:") {
			data = append(data, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
		}
	}
	return flush()
}

// challengeParam reads one parameter of a WWW-Authenticate Bearer challenge.
func challengeParam(header, name string) string {
	re := regexp.MustCompile(name + `="([^"]*)"`)
	if m := re.FindStringSubmatch(header); m != nil {
		return m[1]
	}
	return ""
}

var fnUnsafe = regexp.MustCompile(`[^a-zA-Z0-9_-]+`)

func fnPart(s string, max int) string {
	s = strings.Trim(fnUnsafe.ReplaceAllString(strings.ToLower(s), "_"), "_")
	if len(s) > max {
		s = s[:max]
	}
	if s == "" {
		s = "x"
	}
	return s
}

// toolSchema keeps a tool's input schema if it is a JSON object of sensible
// size; the model needs one either way.
func toolSchema(raw json.RawMessage) json.RawMessage {
	var obj map[string]interface{}
	if len(raw) == 0 || len(raw) > playgroundMaxSchema || json.Unmarshal(raw, &obj) != nil || obj == nil {
		return json.RawMessage(`{"type":"object","properties":{}}`)
	}
	if t, _ := obj["type"].(string); t != "object" {
		return json.RawMessage(`{"type":"object","properties":{}}`)
	}
	return raw
}

// mcpInitialize opens an MCP session: initialize, then the initialized
// notification. It returns the server's answer when it isn't a success.
func (s *PlaygroundRunService) mcpInitialize(ctx context.Context, pg *models.Playground, rs *models.ResourceServer, token string, st *runServer) (*mcpReply, string, error) {
	r, err := s.mcpPost(ctx, pg, rs, token, "", "", 1, "initialize", map[string]interface{}{
		"protocolVersion": playgroundMCPProtocol,
		"capabilities":    map[string]interface{}{},
		"clientInfo":      map[string]interface{}{"name": "authsec-playground-agent", "version": "1.0.0"},
	})
	if err != nil {
		return nil, "", err
	}
	var m jsonRPCMessage
	if r.Status != http.StatusOK || json.Unmarshal(r.Message, &m) != nil || m.Error != nil {
		return r, "", nil
	}
	var res struct {
		ProtocolVersion string `json:"protocolVersion"`
		ServerInfo      struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"serverInfo"`
	}
	_ = json.Unmarshal(m.Result, &res)
	st.Session, st.Protocol = r.Session, res.ProtocolVersion
	if st.Protocol == "" {
		st.Protocol = playgroundMCPProtocol
	}
	_, _ = s.mcpPost(ctx, pg, rs, token, st.Session, st.Protocol, 0, "notifications/initialized", nil)
	return nil, strings.TrimSpace(res.ServerInfo.Name + " " + res.ServerInfo.Version), nil
}

func (s *PlaygroundRunService) discoverOn(ctx context.Context, ws, runID, rsID uuid.UUID) (*RunView, error) {
	run, pg, rs, st, err := s.runServerFor(ctx, ws, runID, rsID)
	if err != nil {
		return nil, err
	}
	if st.AccessToken == "" {
		return nil, ErrRunOutOfOrder
	}
	token, err := utils.Decrypt(st.AccessToken)
	if err != nil {
		return nil, err
	}
	step := RunStep{At: time.Now().UTC(), Request: map[string]string{"server": mcpURL(rs), "methods": "initialize, notifications/initialized, tools/list"}}
	if rs.ID == pg.NotesRSID {
		step.Request["server"] = PlaygroundNotesResourceURI(ws)
	}
	fail := func(r *mcpReply, code, msg string) (*RunView, error) {
		step.Status, step.Error, step.ErrorMsg = "failed", code, msg
		if r != nil {
			step.HTTP = r.Status
			if d := challengeParam(r.WWWAuth, "error_description"); d != "" {
				step.ErrorMsg = d
			}
			if e := challengeParam(r.WWWAuth, "error"); e != "" {
				step.Error = e
			}
		}
		return s.serverDone(ctx, run, rs.ID, st, ServerStepDiscover, step)
	}

	refused, serverName, err := s.mcpInitialize(ctx, pg, rs, token, st)
	if err != nil {
		return fail(nil, "unreachable", err.Error())
	}
	if refused != nil {
		return fail(refused, fmt.Sprintf("http_%d", refused.Status), fmt.Sprintf("%s refused initialize.", st.Name))
	}

	// Names the model already knows from the run's other servers.
	taken := map[string]bool{}
	for id, other := range runServers(run) {
		if id == rs.ID.String() {
			continue
		}
		for _, t := range other.Tools {
			taken[t.Fn] = true
		}
	}
	prefix := fnPart(st.Name, 20)
	var tools []RunTool
	cursor := ""
	for page, id := 0, 2; page < 5 && len(tools) < playgroundMaxTools; page, id = page+1, id+1 {
		var params map[string]interface{}
		if cursor != "" {
			params = map[string]interface{}{"cursor": cursor}
		}
		r, err := s.mcpPost(ctx, pg, rs, token, st.Session, st.Protocol, id, "tools/list", params)
		if err != nil {
			return fail(nil, "unreachable", err.Error())
		}
		var m jsonRPCMessage
		if r.Status != http.StatusOK || json.Unmarshal(r.Message, &m) != nil {
			return fail(r, fmt.Sprintf("http_%d", r.Status), fmt.Sprintf("%s refused tools/list.", st.Name))
		}
		if m.Error != nil {
			return fail(r, "rpc_error", m.Error.Message)
		}
		var res struct {
			Tools []struct {
				Name        string          `json:"name"`
				Title       string          `json:"title"`
				Description string          `json:"description"`
				InputSchema json.RawMessage `json:"inputSchema"`
			} `json:"tools"`
			NextCursor string `json:"nextCursor"`
		}
		_ = json.Unmarshal(m.Result, &res)
		for _, t := range res.Tools {
			if t.Name == "" || len(tools) >= playgroundMaxTools {
				continue
			}
			fn := prefix + "__" + fnPart(t.Name, 40)
			for n := 2; taken[fn]; n++ {
				fn = fmt.Sprintf("%s__%s_%d", prefix, fnPart(t.Name, 37), n)
			}
			taken[fn] = true
			desc := t.Description
			if len(desc) > playgroundMaxToolDesc {
				desc = desc[:playgroundMaxToolDesc]
			}
			tools = append(tools, RunTool{Fn: fn, Name: t.Name, Title: t.Title, Description: desc, InputSchema: toolSchema(t.InputSchema)})
		}
		if res.NextCursor == "" {
			break
		}
		cursor = res.NextCursor
	}
	st.Tools = tools
	step.Status, step.HTTP = "done", http.StatusOK
	step.Request["server_info"] = serverName
	step.Request["protocol"] = st.Protocol
	for _, t := range tools {
		step.Tools = append(step.Tools, t.Name)
	}
	_, claims := decodeJWT(token)
	step.Scope, _ = claims["scope"].(string)
	return s.serverDone(ctx, run, rs.ID, st, ServerStepDiscover, step)
}

// CallServerTool has the agent call one tool of a server with that server's
// token, in the MCP session opened by discover.
func (s *PlaygroundRunService) CallServerTool(ctx context.Context, ws, runID, rsID uuid.UUID, tool string, args map[string]interface{}) (*ToolCallResult, error) {
	run, pg, rs, st, err := s.runServerFor(ctx, ws, runID, rsID)
	if err != nil {
		return nil, err
	}
	known := false
	for _, t := range st.Tools {
		if t.Name == tool {
			known = true
		}
	}
	if !known {
		return nil, fmt.Errorf("unknown tool %q", tool)
	}
	if args == nil {
		args = map[string]interface{}{}
	}
	token := ""
	if st.AccessToken != "" {
		if token, err = utils.Decrypt(st.AccessToken); err != nil {
			return nil, err
		}
	}
	params := map[string]interface{}{"name": tool, "arguments": args}
	sentAt := time.Now().UTC()
	r, err := s.mcpPost(ctx, pg, rs, token, st.Session, st.Protocol, 3, "tools/call", params)
	if err != nil {
		return nil, err
	}
	// The server dropped the session (it restarted, say): open a new one.
	if r.Status == http.StatusNotFound && st.Session != "" && token != "" {
		if refused, _, ierr := s.mcpInitialize(ctx, pg, rs, token, st); ierr == nil && refused == nil {
			_ = s.saveServer(ctx, run, rs.ID, st)
			if r, err = s.mcpPost(ctx, pg, rs, token, st.Session, st.Protocol, 3, "tools/call", params); err != nil {
				return nil, err
			}
		}
	}
	reqBody, _ := json.Marshal(map[string]interface{}{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": params})
	out := &ToolCallResult{Tool: tool, Server: st.Name, Request: reqBody, HTTPStatus: r.Status, WWWAuth: r.WWWAuth, Response: r.Message, CalledAt: time.Now().UTC(), TokenSent: token != ""}
	if token != "" {
		_, claims := decodeJWT(token)
		out.TokenScopes, _ = claims["scope"].(string)
	}
	if r.Status != http.StatusOK {
		if rs.ID == pg.NotesRSID {
			var call models.PlaygroundCall
			if s.db.WithContext(ctx).Where("workspace_id = ? AND tool = ? AND at >= ?", ws, tool, sentAt.Add(-time.Second)).
				Order("at DESC").First(&call).Error == nil {
				out.Reason = call.Reason
			}
		}
		if out.Reason == "" {
			out.Reason = challengeParam(r.WWWAuth, "error_description")
		}
	}
	return out, nil
}

// ── Shared token steps (the Notes-only run steps use them too) ─────────

func (s *PlaygroundRunService) exchangeIDJAG(ctx context.Context, run *models.PlaygroundRun, resourceURI string, scopes []string) (RunStep, string, error) {
	clientID, secret, err := s.agentCredentials(ctx, run.WorkspaceID)
	if err != nil {
		return RunStep{}, "", err
	}
	idToken, err := utils.Decrypt(run.IDToken)
	if err != nil {
		return RunStep{}, "", err
	}
	asked := strings.Join(scopes, " ")
	form := url.Values{}
	form.Set("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange")
	form.Set("requested_token_type", "urn:ietf:params:oauth:token-type:id-jag")
	form.Set("subject_token", idToken)
	form.Set("subject_token_type", "urn:ietf:params:oauth:token-type:id_token")
	form.Set("audience", config.AppConfig.OAuthBaseURL())
	form.Set("resource", resourceURI)
	if asked != "" {
		form.Set("scope", asked)
	}
	status, body, _, err := s.post(ctx, "/oauth/token", form, clientID, secret)
	step := RunStep{At: time.Now().UTC(), HTTP: status, Asked: asked, Request: map[string]string{
		"grant_type":           "urn:ietf:params:oauth:grant-type:token-exchange",
		"requested_token_type": "urn:ietf:params:oauth:token-type:id-jag",
		"subject_token":        maskToken(idToken) + " (the ID token)",
		"subject_token_type":   "urn:ietf:params:oauth:token-type:id_token",
		"audience":             config.AppConfig.OAuthBaseURL(),
		"resource":             resourceURI,
		"scope":                asked,
		"client_auth":          "client_secret_basic (the agent's secret stays on the server)",
	}}
	if err != nil {
		step.Status, step.Error, step.ErrorMsg = "failed", "unreachable", err.Error()
		return step, "", nil
	}
	var resp map[string]interface{}
	_ = json.Unmarshal(body, &resp)
	idJAG, _ := resp["access_token"].(string)
	if status != http.StatusOK || idJAG == "" {
		step.Status = "failed"
		step.Error, step.ErrorMsg = oauthErrorOf(resp, status)
		return step, "", nil
	}
	step.Status = "done"
	step.Token = maskToken(idJAG)
	step.Header, step.Claims = decodeJWT(idJAG)
	step.Scope, _ = step.Claims["scope"].(string)
	return step, idJAG, nil
}

func (s *PlaygroundRunService) redeemIDJAG(ctx context.Context, run *models.PlaygroundRun, resourceURI, idJAG string) (RunStep, string, error) {
	clientID, secret, err := s.agentCredentials(ctx, run.WorkspaceID)
	if err != nil {
		return RunStep{}, "", err
	}
	_, jagClaims := decodeJWT(idJAG)
	asked, _ := jagClaims["scope"].(string)
	form := url.Values{}
	form.Set("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
	form.Set("assertion", idJAG)
	form.Set("resource", resourceURI)
	status, body, _, err := s.post(ctx, "/oauth/token", form, clientID, secret)
	step := RunStep{At: time.Now().UTC(), HTTP: status, Asked: asked, Request: map[string]string{
		"grant_type":  "urn:ietf:params:oauth:grant-type:jwt-bearer",
		"assertion":   maskToken(idJAG) + " (the ID-JAG)",
		"resource":    resourceURI,
		"client_auth": "client_secret_basic",
	}}
	if err != nil {
		step.Status, step.Error, step.ErrorMsg = "failed", "unreachable", err.Error()
		return step, "", nil
	}
	var resp map[string]interface{}
	_ = json.Unmarshal(body, &resp)
	at, _ := resp["access_token"].(string)
	if status != http.StatusOK || at == "" {
		step.Status = "failed"
		step.Error, step.ErrorMsg = oauthErrorOf(resp, status)
		if step.ErrorMsg == "access_pending" {
			// The agent isn't approved for this server yet: AuthSec filed an
			// access request for an admin.
			step.Error = "access_pending"
			step.AccessRequest, _ = resp["request_id"].(string)
			step.ErrorMsg = "The agent isn't approved for this server yet. AuthSec filed an access request for an admin to approve."
		}
		return step, "", nil
	}
	step.Status = "done"
	step.Token = maskToken(at)
	step.Header, step.Claims = decodeJWT(at)
	step.Scope, _ = resp["scope"].(string)
	if step.Scope == "" {
		step.Scope, _ = step.Claims["scope"].(string)
	}
	granted := map[string]bool{}
	for _, sc := range strings.Fields(step.Scope) {
		granted[sc] = true
	}
	for _, sc := range strings.Fields(asked) {
		if !granted[sc] {
			step.Dropped = append(step.Dropped, sc)
		}
	}
	return step, at, nil
}

func (s *PlaygroundRunService) revokeToken(ctx context.Context, ws uuid.UUID, at string) (RunStep, error) {
	clientID, secret, err := s.agentCredentials(ctx, ws)
	if err != nil {
		return RunStep{}, err
	}
	form := url.Values{}
	form.Set("token", at)
	form.Set("token_type_hint", "access_token")
	form.Set("client_id", clientID)
	status, body, _, err := s.post(ctx, "/oauth/revoke", form, clientID, secret)
	step := RunStep{At: time.Now().UTC(), HTTP: status, Request: map[string]string{"token": maskToken(at) + " (the access token)", "token_type_hint": "access_token"}}
	if err != nil || status != http.StatusOK {
		var resp map[string]interface{}
		_ = json.Unmarshal(body, &resp)
		step.Status = "failed"
		step.Error, step.ErrorMsg = oauthErrorOf(resp, status)
		if err != nil {
			step.Error, step.ErrorMsg = "unreachable", err.Error()
		}
		return step, nil
	}
	step.Status = "done"
	return step, nil
}
