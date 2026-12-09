package services

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/models"
	"github.com/authsec-ai/authsec/utils"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

// The built-in Playground agent. It is a confidential OAuth client that runs
// inside AuthSec (the browser must never hold its secret) and walks the
// ID-JAG flow through AuthSec's own public OAuth endpoints over HTTP, exactly
// as an outside agent would:
//
//	sign_in  the person signs in to Notes Assistant in a popup (hosted login
//	         and consent); the callback trades the code for an ID token
//	id_jag   token exchange: ID token -> ID-JAG for the Notes server. The
//	         company rule (an issuance brokering policy) is checked here.
//	token    jwt-bearer: ID-JAG -> access token for the Notes server, holding
//	         only what the person's role allows
//	call     the agent calls a Notes tool with that token
//	revoke   the token is revoked; the next call is refused
//
// Raw tokens, the PKCE verifier and the client secret never leave the server:
// responses carry decoded claims and a masked preview only.

// Run step names, in order.
const (
	RunStepSignIn = "sign_in"
	RunStepIDJAG  = "id_jag"
	RunStepToken  = "token"
	RunStepRevoke = "revoke"
)

// PlaygroundRunTTL is how long a run lives.
const PlaygroundRunTTL = 30 * time.Minute

var (
	ErrRunNotFound   = errors.New("run not found")
	ErrRunExpired    = errors.New("run expired")
	ErrRunOutOfOrder = errors.New("step out of order")
)

// RunStep is one step's outcome, shown in the Playground.
type RunStep struct {
	Status   string                 `json:"status"` // done | failed
	At       time.Time              `json:"at"`
	Request  map[string]string      `json:"request,omitempty"`
	HTTP     int                    `json:"http_status,omitempty"`
	Error    string                 `json:"error,omitempty"`
	ErrorMsg string                 `json:"error_description,omitempty"`
	Token    string                 `json:"token_preview,omitempty"`
	Header   map[string]interface{} `json:"header,omitempty"`
	Claims   map[string]interface{} `json:"claims,omitempty"`
	Scope    string                 `json:"scope,omitempty"`
	Asked    string                 `json:"asked_scope,omitempty"`
	Dropped  []string               `json:"dropped_scopes,omitempty"`
}

// RunView is a run as the console sees it.
type RunView struct {
	ID        uuid.UUID          `json:"id"`
	Person    string             `json:"person"`
	Steps     map[string]RunStep `json:"steps"`
	HasToken  bool               `json:"has_token"`
	ExpiresAt time.Time          `json:"expires_at"`
	CreatedAt time.Time          `json:"created_at"`
}

// ToolCallResult is one agent call to the Notes server.
type ToolCallResult struct {
	Tool        string          `json:"tool"`
	Request     json.RawMessage `json:"request"`
	HTTPStatus  int             `json:"http_status"`
	WWWAuth     string          `json:"www_authenticate,omitempty"`
	Response    json.RawMessage `json:"response,omitempty"`
	CalledAt    time.Time       `json:"called_at"`
	TokenSent   bool            `json:"token_sent"`
	TokenScopes string          `json:"token_scope,omitempty"`
	// Reason is the Notes server's own explanation of a refusal, as the
	// activity list shows it. The server keeps it out of its 401/403 body.
	Reason string `json:"reason,omitempty"`
}

// PlaygroundRunService runs the built-in agent.
type PlaygroundRunService struct {
	db   *gorm.DB
	pg   *PlaygroundService
	http *http.Client
}

func NewPlaygroundRunService(db *gorm.DB) *PlaygroundRunService {
	return &PlaygroundRunService{db: db, pg: NewPlaygroundService(db), http: &http.Client{
		Timeout: 20 * time.Second,
		// The agent's requests carry its secret and tokens: never follow a
		// redirect with them.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// newSelfRequest builds a request to AuthSec's own listener. The OAuth
// endpoints only answer on the canonical host and redirect anything else, so
// the request names that host even though it dials the local port.
func newSelfRequest(ctx context.Context, path string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, selfURL(path), body)
	if err != nil {
		return nil, err
	}
	if config.AppConfig != nil {
		if u, perr := url.Parse(config.AppConfig.OAuthBaseURL()); perr == nil && u.Host != "" {
			req.Host = u.Host
		}
	}
	return req, nil
}

// selfURL is where the agent reaches AuthSec's own endpoints. It calls the
// local listener directly; the tokens still carry the public issuer.
func selfURL(path string) string {
	port := "7468"
	if config.AppConfig != nil && config.AppConfig.Port != "" {
		port = config.AppConfig.Port
	}
	return "http://127.0.0.1:" + port + path
}

func randomURLSafe(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func maskToken(t string) string {
	if len(t) < 16 {
		return "…"
	}
	return t[:6] + "…" + t[len(t)-4:]
}

// decodeJWT returns a JWT's header and claims without verifying it (for
// display: AuthSec itself verified it when it was issued or redeemed).
func decodeJWT(t string) (map[string]interface{}, map[string]interface{}) {
	parts := strings.Split(t, ".")
	if len(parts) < 2 {
		return nil, nil
	}
	var header map[string]interface{}
	if b, err := base64.RawURLEncoding.DecodeString(parts[0]); err == nil {
		_ = json.Unmarshal(b, &header)
	}
	claims := jwt.MapClaims{}
	_, _, _ = jwt.NewParser().ParseUnverified(t, claims)
	return header, claims
}

func (s *PlaygroundRunService) load(ctx context.Context, ws, runID uuid.UUID) (*models.PlaygroundRun, error) {
	var run models.PlaygroundRun
	err := s.db.WithContext(ctx).Where("workspace_id = ? AND id = ?", ws, runID).First(&run).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrRunNotFound
	}
	if err != nil {
		return nil, err
	}
	if time.Now().After(run.ExpiresAt) {
		return nil, ErrRunExpired
	}
	return &run, nil
}

func runSteps(run *models.PlaygroundRun) map[string]RunStep {
	steps := map[string]RunStep{}
	_ = json.Unmarshal(run.Steps, &steps)
	return steps
}

func (s *PlaygroundRunService) saveStep(ctx context.Context, run *models.PlaygroundRun, name string, step RunStep, fields map[string]interface{}) error {
	steps := runSteps(run)
	steps[name] = step
	// A new sign-in, ID-JAG or token makes the later steps stale.
	order := []string{RunStepSignIn, RunStepIDJAG, RunStepToken, RunStepRevoke}
	for i, n := range order {
		if n == name {
			for _, later := range order[i+1:] {
				delete(steps, later)
			}
			break
		}
	}
	raw, _ := json.Marshal(steps)
	run.Steps = raw
	if fields == nil {
		fields = map[string]interface{}{}
	}
	fields["steps"] = raw
	fields["updated_at"] = time.Now().UTC()
	return s.db.WithContext(ctx).Model(&models.PlaygroundRun{}).Where("workspace_id = ? AND id = ?", run.WorkspaceID, run.ID).Updates(fields).Error
}

// View returns the run as the console sees it.
func (s *PlaygroundRunService) View(run *models.PlaygroundRun) RunView {
	return RunView{ID: run.ID, Person: run.Person, Steps: runSteps(run), HasToken: run.AccessToken != "", ExpiresAt: run.ExpiresAt, CreatedAt: run.CreatedAt}
}

// Get returns a run of the workspace.
func (s *PlaygroundRunService) Get(ctx context.Context, ws, runID uuid.UUID) (*RunView, error) {
	run, err := s.load(ctx, ws, runID)
	if err != nil {
		return nil, err
	}
	v := s.View(run)
	return &v, nil
}

// Start opens a run for Sam or Alex and returns the URL to open in a popup.
func (s *PlaygroundRunService) Start(ctx context.Context, ws uuid.UUID, person string, admin *uuid.UUID) (*RunView, string, error) {
	if person != PlaygroundSam && person != PlaygroundAlex {
		return nil, "", fmt.Errorf("person must be sam or alex")
	}
	pg, err := s.pg.Get(ctx, ws)
	if err != nil {
		return nil, "", err
	}
	var agent models.MCPOAuthClient
	if err := s.db.WithContext(ctx).Where("id = ?", pg.AgentClientID).First(&agent).Error; err != nil {
		return nil, "", fmt.Errorf("load agent: %w", err)
	}
	verifier := randomURLSafe(32)
	encVerifier, err := utils.Encrypt(verifier)
	if err != nil {
		return nil, "", err
	}
	run := models.PlaygroundRun{
		ID:           uuid.New(),
		WorkspaceID:  ws,
		CreatedBy:    admin,
		Person:       person,
		OAuthState:   randomURLSafe(24),
		PKCEVerifier: encVerifier,
		Steps:        json.RawMessage(`{}`),
		ExpiresAt:    time.Now().UTC().Add(PlaygroundRunTTL),
		CreatedAt:    time.Now().UTC(),
		UpdatedAt:    time.Now().UTC(),
	}
	if err := s.db.WithContext(ctx).Create(&run).Error; err != nil {
		return nil, "", fmt.Errorf("create run: %w", err)
	}
	// Keep only the latest few runs.
	s.db.WithContext(ctx).Where("workspace_id = ? AND id NOT IN (SELECT id FROM playground_runs WHERE workspace_id = ? ORDER BY created_at DESC LIMIT 5)", ws, ws).Delete(&models.PlaygroundRun{}) // TENANT-EXEMPT: bound to workspace_id = ?

	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{}
	q.Set("client_id", agent.ClientID)
	q.Set("response_type", "code")
	q.Set("redirect_uri", PlaygroundCallbackURL())
	q.Set("scope", "openid profile "+PlaygroundAssistantScope)
	q.Set("resource", PlaygroundAssistantResourceURI(ws))
	q.Set("state", run.OAuthState)
	q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(sum[:]))
	q.Set("code_challenge_method", "S256")
	// Each run is for the person picked in the Playground, and the admin may
	// switch between Sam and Alex in one browser: always ask who is signing
	// in rather than reuse the last person's Hydra session.
	q.Set("prompt", "login")
	q.Set("nonce", randomURLSafe(12))
	authURL := config.AppConfig.OAuthBaseURL() + "/oauth/authorize?" + q.Encode()
	v := s.View(&run)
	return &v, authURL, nil
}

// Callback finishes the sign-in step: the popup lands here with a code (or an
// error). It is not session-authenticated: the state must name an open run
// that has not signed in yet, and the PKCE verifier binds the code to it.
func (s *PlaygroundRunService) Callback(ctx context.Context, state, code, oauthErr, oauthErrDesc string) (*models.PlaygroundRun, error) {
	if state == "" {
		return nil, ErrRunNotFound
	}
	var run models.PlaygroundRun
	if err := s.db.WithContext(ctx).Where("oauth_state = ?", state).First(&run).Error; err != nil {
		return nil, ErrRunNotFound
	}
	if time.Now().After(run.ExpiresAt) {
		return &run, ErrRunExpired
	}
	if _, done := runSteps(&run)[RunStepSignIn]; done {
		return &run, ErrRunOutOfOrder // a replayed callback
	}
	if oauthErr != "" {
		return &run, s.saveStep(ctx, &run, RunStepSignIn, RunStep{Status: "failed", At: time.Now().UTC(), Error: oauthErr, ErrorMsg: oauthErrDesc}, nil)
	}
	pg, err := s.pg.Get(ctx, run.WorkspaceID)
	if err != nil {
		return &run, err
	}
	var agent models.MCPOAuthClient
	if err := s.db.WithContext(ctx).Where("id = ?", pg.AgentClientID).First(&agent).Error; err != nil {
		return &run, err
	}
	verifier, err := utils.Decrypt(run.PKCEVerifier)
	if err != nil {
		return &run, err
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("client_id", agent.ClientID)
	form.Set("code", code)
	form.Set("redirect_uri", PlaygroundCallbackURL())
	form.Set("code_verifier", verifier)
	form.Set("resource", PlaygroundAssistantResourceURI(run.WorkspaceID))
	status, body, _, err := s.post(ctx, "/oauth/token", form, "", "")
	step := RunStep{At: time.Now().UTC(), HTTP: status, Request: map[string]string{
		"grant_type": "authorization_code", "code": maskToken(code), "code_verifier": "•••", "resource": PlaygroundAssistantResourceURI(run.WorkspaceID),
	}}
	if err != nil {
		step.Status, step.Error, step.ErrorMsg = "failed", "unreachable", err.Error()
		return &run, s.saveStep(ctx, &run, RunStepSignIn, step, map[string]interface{}{"pkce_verifier": ""})
	}
	var resp map[string]interface{}
	_ = json.Unmarshal(body, &resp)
	idToken, _ := resp["id_token"].(string)
	if status != http.StatusOK || idToken == "" {
		step.Status = "failed"
		step.Error, step.ErrorMsg = oauthErrorOf(resp, status)
		if status == http.StatusOK {
			step.Error, step.ErrorMsg = "no_id_token", "The sign-in worked but no ID token came back."
		}
		return &run, s.saveStep(ctx, &run, RunStepSignIn, step, map[string]interface{}{"pkce_verifier": ""})
	}
	step.Status = "done"
	step.Token = maskToken(idToken)
	step.Header, step.Claims = decodeJWT(idToken)
	step.Scope, _ = resp["scope"].(string)
	enc, err := utils.Encrypt(idToken)
	if err != nil {
		return &run, err
	}
	return &run, s.saveStep(ctx, &run, RunStepSignIn, step, map[string]interface{}{"pkce_verifier": "", "id_token": enc, "id_jag": "", "access_token": ""})
}

// IssueIDJAG trades the person's ID token for an ID-JAG aimed at the Notes
// server, asking for every Notes scope (the agent asks for more than the
// person may have; the next step shows AuthSec dropping what the role
// doesn't allow).
func (s *PlaygroundRunService) IssueIDJAG(ctx context.Context, ws, runID uuid.UUID) (*RunView, error) {
	run, err := s.load(ctx, ws, runID)
	if err != nil {
		return nil, err
	}
	if run.IDToken == "" {
		return nil, ErrRunOutOfOrder
	}
	clientID, secret, err := s.agentCredentials(ctx, ws)
	if err != nil {
		return nil, err
	}
	idToken, err := utils.Decrypt(run.IDToken)
	if err != nil {
		return nil, err
	}
	asked := strings.Join(scopeStrings(), " ")
	form := url.Values{}
	form.Set("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange")
	form.Set("requested_token_type", "urn:ietf:params:oauth:token-type:id-jag")
	form.Set("subject_token", idToken)
	form.Set("subject_token_type", "urn:ietf:params:oauth:token-type:id_token")
	form.Set("audience", config.AppConfig.OAuthBaseURL())
	form.Set("resource", PlaygroundNotesResourceURI(ws))
	form.Set("scope", asked)
	status, body, _, err := s.post(ctx, "/oauth/token", form, clientID, secret)
	step := RunStep{At: time.Now().UTC(), HTTP: status, Asked: asked, Request: map[string]string{
		"grant_type":           "urn:ietf:params:oauth:grant-type:token-exchange",
		"requested_token_type": "urn:ietf:params:oauth:token-type:id-jag",
		"subject_token":        maskToken(idToken) + " (the ID token)",
		"subject_token_type":   "urn:ietf:params:oauth:token-type:id_token",
		"audience":             config.AppConfig.OAuthBaseURL(),
		"resource":             PlaygroundNotesResourceURI(ws),
		"scope":                asked,
		"client_auth":          "client_secret_basic (the agent's secret stays on the server)",
	}}
	if err != nil {
		step.Status, step.Error, step.ErrorMsg = "failed", "unreachable", err.Error()
		return s.finish(ctx, run, RunStepIDJAG, step, nil)
	}
	var resp map[string]interface{}
	_ = json.Unmarshal(body, &resp)
	idJAG, _ := resp["access_token"].(string)
	if status != http.StatusOK || idJAG == "" {
		step.Status = "failed"
		step.Error, step.ErrorMsg = oauthErrorOf(resp, status)
		return s.finish(ctx, run, RunStepIDJAG, step, map[string]interface{}{"id_jag": "", "access_token": ""})
	}
	step.Status = "done"
	step.Token = maskToken(idJAG)
	step.Header, step.Claims = decodeJWT(idJAG)
	step.Scope, _ = step.Claims["scope"].(string)
	enc, err := utils.Encrypt(idJAG)
	if err != nil {
		return nil, err
	}
	return s.finish(ctx, run, RunStepIDJAG, step, map[string]interface{}{"id_jag": enc, "access_token": ""})
}

// RedeemToken trades the ID-JAG for an access token for the Notes server.
// AuthSec keeps only the scopes the person's role grants right now.
func (s *PlaygroundRunService) RedeemToken(ctx context.Context, ws, runID uuid.UUID) (*RunView, error) {
	run, err := s.load(ctx, ws, runID)
	if err != nil {
		return nil, err
	}
	if run.IDJAG == "" {
		return nil, ErrRunOutOfOrder
	}
	clientID, secret, err := s.agentCredentials(ctx, ws)
	if err != nil {
		return nil, err
	}
	idJAG, err := utils.Decrypt(run.IDJAG)
	if err != nil {
		return nil, err
	}
	_, jagClaims := decodeJWT(idJAG)
	asked, _ := jagClaims["scope"].(string)
	form := url.Values{}
	form.Set("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
	form.Set("assertion", idJAG)
	form.Set("resource", PlaygroundNotesResourceURI(ws))
	status, body, _, err := s.post(ctx, "/oauth/token", form, clientID, secret)
	step := RunStep{At: time.Now().UTC(), HTTP: status, Asked: asked, Request: map[string]string{
		"grant_type":  "urn:ietf:params:oauth:grant-type:jwt-bearer",
		"assertion":   maskToken(idJAG) + " (the ID-JAG)",
		"resource":    PlaygroundNotesResourceURI(ws),
		"client_auth": "client_secret_basic",
	}}
	// An ID-JAG can be redeemed once; a retry needs a new one.
	fields := map[string]interface{}{"id_jag": "", "access_token": ""}
	if err != nil {
		step.Status, step.Error, step.ErrorMsg = "failed", "unreachable", err.Error()
		return s.finish(ctx, run, RunStepToken, step, fields)
	}
	var resp map[string]interface{}
	_ = json.Unmarshal(body, &resp)
	at, _ := resp["access_token"].(string)
	if status != http.StatusOK || at == "" {
		step.Status = "failed"
		step.Error, step.ErrorMsg = oauthErrorOf(resp, status)
		return s.finish(ctx, run, RunStepToken, step, fields)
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
	enc, err := utils.Encrypt(at)
	if err != nil {
		return nil, err
	}
	fields["access_token"] = enc
	return s.finish(ctx, run, RunStepToken, step, fields)
}

// CallTool has the agent call one Notes tool with the run's access token.
// The Notes server records the call (allowed or blocked) itself.
func (s *PlaygroundRunService) CallTool(ctx context.Context, ws, runID uuid.UUID, tool string, args map[string]interface{}) (*ToolCallResult, error) {
	run, err := s.load(ctx, ws, runID)
	if err != nil {
		return nil, err
	}
	known := false
	for _, t := range PlaygroundTools {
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
	if run.AccessToken != "" {
		if token, err = utils.Decrypt(run.AccessToken); err != nil {
			return nil, err
		}
	}
	reqBody, _ := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]interface{}{"name": tool, "arguments": args},
	})
	req, err := newSelfRequest(ctx, fmt.Sprintf("/playground/%s/notes/mcp", ws), bytes.NewReader(reqBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("User-Agent", "playground-notes-agent/1.0")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	sentAt := time.Now().UTC()
	res, err := s.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("call the Notes server: %w", err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 256*1024))
	out := &ToolCallResult{Tool: tool, Request: reqBody, HTTPStatus: res.StatusCode, WWWAuth: res.Header.Get("WWW-Authenticate"), CalledAt: time.Now().UTC(), TokenSent: token != ""}
	if json.Valid(body) {
		out.Response = body
	}
	if token != "" {
		_, claims := decodeJWT(token)
		out.TokenScopes, _ = claims["scope"].(string)
	}
	if res.StatusCode != http.StatusOK {
		var call models.PlaygroundCall
		if s.db.WithContext(ctx).Where("workspace_id = ? AND tool = ? AND at >= ?", ws, tool, sentAt.Add(-time.Second)).
			Order("at DESC").First(&call).Error == nil {
			out.Reason = call.Reason
		}
	}
	return out, nil
}

// Revoke revokes the run's access token at /oauth/revoke. The token stays on
// the run so the next call shows the Notes server refusing it.
func (s *PlaygroundRunService) Revoke(ctx context.Context, ws, runID uuid.UUID) (*RunView, error) {
	run, err := s.load(ctx, ws, runID)
	if err != nil {
		return nil, err
	}
	if run.AccessToken == "" {
		return nil, ErrRunOutOfOrder
	}
	clientID, secret, err := s.agentCredentials(ctx, ws)
	if err != nil {
		return nil, err
	}
	at, err := utils.Decrypt(run.AccessToken)
	if err != nil {
		return nil, err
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
		return s.finish(ctx, run, RunStepRevoke, step, nil)
	}
	step.Status = "done"
	return s.finish(ctx, run, RunStepRevoke, step, nil)
}

func (s *PlaygroundRunService) finish(ctx context.Context, run *models.PlaygroundRun, name string, step RunStep, fields map[string]interface{}) (*RunView, error) {
	if err := s.saveStep(ctx, run, name, step, fields); err != nil {
		return nil, err
	}
	if v, ok := fields["access_token"].(string); ok {
		run.AccessToken = v
	}
	v := s.View(run)
	return &v, nil
}

func (s *PlaygroundRunService) agentCredentials(ctx context.Context, ws uuid.UUID) (string, string, error) {
	pg, err := s.pg.Get(ctx, ws)
	if err != nil {
		return "", "", err
	}
	var agent models.MCPOAuthClient
	if err := s.db.WithContext(ctx).Where("id = ?", pg.AgentClientID).First(&agent).Error; err != nil {
		return "", "", fmt.Errorf("load agent: %w", err)
	}
	secret, err := utils.Decrypt(pg.AgentSecret)
	if err != nil {
		return "", "", fmt.Errorf("agent secret: %w", err)
	}
	return agent.ClientID, secret, nil
}

func (s *PlaygroundRunService) post(ctx context.Context, path string, form url.Values, basicUser, basicPass string) (int, []byte, http.Header, error) {
	req, err := newSelfRequest(ctx, path, strings.NewReader(form.Encode()))
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "playground-notes-agent/1.0")
	if basicUser != "" {
		req.SetBasicAuth(basicUser, basicPass)
	}
	res, err := s.http.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 256*1024))
	return res.StatusCode, body, res.Header, nil
}

func oauthErrorOf(resp map[string]interface{}, status int) (string, string) {
	code, _ := resp["error"].(string)
	desc, _ := resp["error_description"].(string)
	if desc == "" {
		desc, _ = resp["message"].(string)
	}
	if code == "" {
		code = fmt.Sprintf("http_%d", status)
	}
	return code, desc
}
