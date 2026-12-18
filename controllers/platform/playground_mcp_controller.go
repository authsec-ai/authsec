package platform

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/internal/tokens"
	"github.com/authsec-ai/authsec/models"
	"github.com/authsec-ai/authsec/services"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

// PlaygroundMCPController is the Playground's Notes server: a real MCP server
// (Streamable HTTP, JSON responses) hosted inside AuthSec. It guards itself
// exactly like a customer's server protected by AuthSec:
//
//   - every request needs a bearer token; without one it answers 401 with a
//     WWW-Authenticate challenge naming its protected resource metadata
//     (RFC 9728), so any MCP client (Claude Desktop, Cursor, VS Code) can
//     discover AuthSec and sign in;
//   - the token must be a live AuthSec-native token minted for this server
//     (signature, revocation, expiry, audience, client approval and the
//     person's current role are all checked by VerifyProtectedResourceToken);
//   - each tool needs the scope it is mapped to right now (403
//     insufficient_scope otherwise).
//
// Every request is recorded in playground_calls for the Playground's
// activity list.
//
// Routes (no auth middleware: the server checks the token itself):
//
//	POST /playground/:workspace_id/notes/mcp
//	GET  /playground/:workspace_id/notes/.well-known/oauth-protected-resource
//	GET  /.well-known/oauth-protected-resource/playground/:workspace_id/notes/mcp
type PlaygroundMCPController struct {
	db            *gorm.DB
	svc           *services.PlaygroundService
	oauthSvc      *services.OAuthASService
	rsService     *services.ResourceServerService
	scopeResolver *services.ScopeResolver
	limiter       *playgroundLimiter // calls with a valid token, per workspace
	anonLimiter   *playgroundLimiter // calls refused at sign-in, per caller address
}

func NewPlaygroundMCPController(db *gorm.DB) *PlaygroundMCPController {
	return &PlaygroundMCPController{
		db:            db,
		svc:           services.NewPlaygroundService(db),
		oauthSvc:      services.NewOAuthASService(db),
		rsService:     services.NewResourceServerService(db),
		scopeResolver: services.NewScopeResolver(db),
		limiter:       newPlaygroundLimiter(120, time.Minute),
		anonLimiter:   newPlaygroundLimiter(60, time.Minute),
	}
}

const mcpProtocolVersion = "2025-06-18"

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// playgroundFromPath loads the Playground named by the URL, or writes 404.
func (ctl *PlaygroundMCPController) playgroundFromPath(c *gin.Context) (*models.Playground, bool) {
	if !services.PlaygroundEnabled() {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return nil, false
	}
	ws, err := uuid.Parse(c.Param("workspace_id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return nil, false
	}
	pg, err := ctl.svc.Get(c.Request.Context(), ws)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return nil, false
	}
	return pg, true
}

// Metadata serves the Notes server's protected resource metadata (RFC 9728).
func (ctl *PlaygroundMCPController) Metadata(c *gin.Context) {
	pg, ok := ctl.playgroundFromPath(c)
	if !ok {
		return
	}
	scopes := make([]string, 0, len(services.PlaygroundScopes))
	for _, s := range services.PlaygroundScopes {
		scopes = append(scopes, s.Scope)
	}
	c.JSON(http.StatusOK, gin.H{
		"resource":                 services.PlaygroundNotesResourceURI(pg.WorkspaceID),
		"authorization_servers":    []string{config.AppConfig.OAuthBaseURL()},
		"scopes_supported":         scopes,
		"bearer_methods_supported": []string{"header"},
		"resource_name":            "AuthSec Playground · Notes",
	})
}

// MethodNotAllowed answers GET/DELETE on the MCP endpoint: this server does
// not open server-sent event streams or keep sessions.
func (ctl *PlaygroundMCPController) MethodNotAllowed(c *gin.Context) {
	c.Header("Allow", "POST")
	c.Status(http.StatusMethodNotAllowed)
}

// challenge writes a 401/403 with the RFC 6750 / RFC 9728 challenge.
func challenge(c *gin.Context, ws uuid.UUID, status int, errCode, description, scope string) {
	parts := []string{
		fmt.Sprintf(`Bearer resource_metadata="%s"`, services.PlaygroundNotesMetadataURL(ws)),
	}
	if errCode != "" {
		parts = append(parts, fmt.Sprintf(`error="%s"`, errCode), fmt.Sprintf(`error_description="%s"`, strings.ReplaceAll(description, `"`, `'`)))
	}
	if scope != "" {
		parts = append(parts, fmt.Sprintf(`scope="%s"`, scope))
	}
	c.Header("WWW-Authenticate", strings.Join(parts, ", "))
	body := gin.H{"error": errCode, "error_description": description}
	if errCode == "" {
		body = gin.H{"error": "unauthorized", "error_description": description}
	}
	c.JSON(status, body)
}

// friendlyTokenReason turns a verifier failure into words for the activity
// list (only the workspace's admins see it; the caller only gets
// invalid_token).
func friendlyTokenReason(err error) string {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "revoked") && !strings.Contains(msg, "RBAC"):
		return "The token was revoked."
	case strings.Contains(msg, "expired"):
		return "The token has expired."
	case strings.Contains(msg, "audience"):
		return "The token was made for a different server."
	case strings.Contains(msg, "registration not approved"):
		return "This agent isn't approved for the Notes server."
	case strings.Contains(msg, "partial RS scope loss"), strings.Contains(msg, "RBAC revoked"):
		return "The person's role changed after this token was issued, so AuthSec turned the token off. The agent has to get a new one."
	case strings.Contains(msg, "unknown native kid"), strings.Contains(msg, "signature"):
		return "The token's signature isn't valid (AuthSec may have restarted)."
	}
	return "The token isn't valid any more."
}

// Serve handles POST /playground/:workspace_id/notes/mcp.
func (ctl *PlaygroundMCPController) Serve(c *gin.Context) {
	pg, ok := ctl.playgroundFromPath(c)
	if !ok {
		return
	}
	ws := pg.WorkspaceID
	ip := c.ClientIP()

	var req rpcRequest
	body, err := readMCPBody(c)
	if err != nil || len(body) > maxMCPBody || json.Unmarshal(body, &req) != nil || req.Method == "" {
		c.JSON(http.StatusBadRequest, gin.H{"jsonrpc": "2.0", "id": nil, "error": rpcError{Code: -32700, Message: "parse error"}})
		return
	}
	toolName := ""
	var callParams struct {
		Name      string                 `json:"name"`
		Arguments map[string]interface{} `json:"arguments"`
	}
	if req.Method == "tools/call" {
		_ = json.Unmarshal(req.Params, &callParams)
		toolName = callParams.Name
	}

	record := models.PlaygroundCall{ID: uuid.New(), WorkspaceID: ws, At: time.Now().UTC(), Method: req.Method, Tool: toolName}
	ctl.describeCaller(c, pg, &record)
	save := func() {
		if err := ctl.db.Create(&record).Error; err != nil {
			log.Printf("[PLAYGROUND] record call: %v", err)
			return
		}
		ctl.pruneCalls(ws)
	}
	// A refused sign-in counts against the caller's address, never the
	// workspace, so a stranger can't use up its real agents' calls. Past the
	// limit it gets 429 and isn't recorded. A valid token is never limited
	// by address: the agent's own calls all come from 127.0.0.1.
	refused := func() bool {
		if !ctl.anonLimiter.allow(ip) {
			tooMany(c, "Too many calls without a valid token. Try again in a minute.")
			return false
		}
		save()
		return true
	}

	// ── Token ────────────────────────────────────────────────────────────
	token := bearerToken(c)
	if token == "" {
		record.HTTPStatus, record.Reason = http.StatusUnauthorized, "No token: the caller hasn't signed in yet."
		if req.Method == "notifications/initialized" {
			// Counted, not recorded: it isn't a call anyone made on purpose.
			if !ctl.anonLimiter.allow(ip) {
				tooMany(c, "Too many calls without a valid token. Try again in a minute.")
				return
			}
		} else if !refused() {
			return
		}
		challenge(c, ws, http.StatusUnauthorized, "", "Sign in with AuthSec to use this server.", "")
		return
	}
	cls := tokens.Classify(token, tokens.NativeKeys().NativeKeyIDs())
	if cls.Family != tokens.FamilyNative {
		record.HTTPStatus, record.Reason = http.StatusUnauthorized, "The token isn't an AuthSec token."
		if !refused() {
			return
		}
		challenge(c, ws, http.StatusUnauthorized, "invalid_token", "The access token isn't valid.", "")
		return
	}
	notesRS, err := ctl.rsService.GetByID(pg.NotesRSID.String())
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	authCtx, err := services.VerifyProtectedResourceToken(c.Request.Context(), ctl.db, ctl.oauthSvc, ctl.scopeResolver, token, cls.Kid, notesRS)
	if err != nil {
		record.HTTPStatus, record.Reason = http.StatusUnauthorized, friendlyTokenReason(err)
		if !refused() {
			return
		}
		challenge(c, ws, http.StatusUnauthorized, "invalid_token", "The access token isn't valid.", "")
		return
	}
	if !ctl.limiter.allow(ws.String()) {
		tooMany(c, "Too many calls to the Playground Notes server. Try again in a minute.")
		return
	}
	record.Scopes = strings.Join(authCtx.Scopes, " ")

	switch req.Method {
	case "initialize":
		record.Allowed, record.HTTPStatus = true, http.StatusOK
		save()
		c.JSON(http.StatusOK, gin.H{"jsonrpc": "2.0", "id": req.ID, "result": gin.H{
			"protocolVersion": mcpProtocolVersion,
			"capabilities":    gin.H{"tools": gin.H{"listChanged": false}},
			"serverInfo":      gin.H{"name": "authsec-playground-notes", "title": "AuthSec Playground · Notes", "version": "1.0.0"},
			"instructions":    "A small notes server for trying AuthSec. Each tool needs a permission; AuthSec blocks the ones the signed-in person's role doesn't grant.",
		}})
		return
	case "notifications/initialized", "notifications/cancelled":
		c.Status(http.StatusAccepted)
		return
	case "ping":
		c.JSON(http.StatusOK, gin.H{"jsonrpc": "2.0", "id": req.ID, "result": gin.H{}})
		return
	case "tools/list":
		record.Allowed, record.HTTPStatus = true, http.StatusOK
		save()
		tools := make([]gin.H, 0, len(services.PlaygroundTools))
		for _, t := range services.PlaygroundTools {
			tools = append(tools, gin.H{"name": t.Name, "title": t.Title, "description": t.Description, "inputSchema": t.InputSchema})
		}
		c.JSON(http.StatusOK, gin.H{"jsonrpc": "2.0", "id": req.ID, "result": gin.H{"tools": tools}})
		return
	case "tools/call":
		ctl.callTool(c, pg, req, callParams.Name, callParams.Arguments, authCtx, &record, save)
		return
	}
	c.JSON(http.StatusOK, gin.H{"jsonrpc": "2.0", "id": req.ID, "error": rpcError{Code: -32601, Message: "method not found: " + req.Method}})
}

func (ctl *PlaygroundMCPController) callTool(c *gin.Context, pg *models.Playground, req rpcRequest, name string, args map[string]interface{}, authCtx *services.AuthContext, record *models.PlaygroundCall, save func()) {
	ws := pg.WorkspaceID
	required, err := ctl.svc.PlaygroundToolScopes(c.Request.Context(), ws, pg.NotesRSID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"jsonrpc": "2.0", "id": req.ID, "error": rpcError{Code: -32603, Message: "internal error"}})
		return
	}
	needs, known := required[name]
	if !known {
		record.HTTPStatus, record.Reason = http.StatusOK, "There's no tool called "+name+"."
		save()
		c.JSON(http.StatusOK, gin.H{"jsonrpc": "2.0", "id": req.ID, "error": rpcError{Code: -32602, Message: "unknown tool: " + name}})
		return
	}
	held := map[string]bool{}
	for _, s := range authCtx.Scopes {
		held[s] = true
	}
	allowed := false
	for _, s := range needs {
		if held[s] {
			allowed = true
			break
		}
	}
	if !allowed {
		person := record.Person
		if person == "" {
			person = "This person"
		} else {
			person = strings.ToUpper(person[:1]) + person[1:]
		}
		if len(needs) == 0 {
			record.Reason = name + " has no permission mapped, so nobody can use it."
		} else {
			record.Reason = fmt.Sprintf("%s needs %s, and %s's token doesn't carry it (their role doesn't grant it).", name, strings.Join(needs, " or "), person)
		}
		record.HTTPStatus = http.StatusForbidden
		save()
		challenge(c, ws, http.StatusForbidden, "insufficient_scope", fmt.Sprintf("%s needs %s", name, strings.Join(needs, " or ")), strings.Join(needs, " "))
		return
	}

	result, isErr := ctl.runTool(c, pg, name, args, record.Person)
	record.Allowed, record.HTTPStatus = true, http.StatusOK
	if isErr {
		record.Reason = result
	}
	save()
	c.JSON(http.StatusOK, gin.H{"jsonrpc": "2.0", "id": req.ID, "result": gin.H{
		"content": []gin.H{{"type": "text", "text": result}},
		"isError": isErr,
	}})
}

// runTool does the tool's work. It returns the text result and whether the
// tool failed (a tool failure is still an allowed call).
func (ctl *PlaygroundMCPController) runTool(c *gin.Context, pg *models.Playground, name string, args map[string]interface{}, person string) (string, bool) {
	db := ctl.db.WithContext(c.Request.Context())
	ws := pg.WorkspaceID
	str := func(k string) string {
		v, _ := args[k].(string)
		return strings.TrimSpace(v)
	}
	asJSON := func(v interface{}) string {
		b, _ := json.MarshalIndent(v, "", "  ")
		return string(b)
	}
	switch name {
	case "list_notes":
		var notes []models.PlaygroundNote
		db.Where("workspace_id = ?", ws).Order("created_at DESC").Limit(services.PlaygroundMaxNotes).Find(&notes)
		out := make([]gin.H, 0, len(notes))
		for _, n := range notes {
			out = append(out, gin.H{"id": n.ID, "title": n.Title})
		}
		return asJSON(out), false
	case "get_note":
		id, err := uuid.Parse(str("id"))
		if err != nil {
			return "Give the id of a note (list_notes shows them).", true
		}
		var n models.PlaygroundNote
		if err := db.Where("workspace_id = ? AND id = ?", ws, id).First(&n).Error; err != nil {
			return "There's no note with that id.", true
		}
		return asJSON(n), false
	case "create_note":
		title := str("title")
		if title == "" {
			return "A note needs a title.", true
		}
		if len(title) > 200 {
			title = title[:200]
		}
		body := str("body")
		if len(body) > 4000 {
			body = body[:4000]
		}
		var count int64
		db.Model(&models.PlaygroundNote{}).Where("workspace_id = ?", ws).Count(&count)
		if count >= services.PlaygroundMaxNotes {
			return fmt.Sprintf("The Playground holds at most %d notes. Delete one first.", services.PlaygroundMaxNotes), true
		}
		createdBy := person
		if createdBy == "" {
			createdBy = "someone"
		}
		n := models.PlaygroundNote{ID: uuid.New(), WorkspaceID: ws, Title: title, Body: body, CreatedBy: createdBy, CreatedAt: time.Now().UTC()}
		if err := db.Create(&n).Error; err != nil {
			return "The note couldn't be saved.", true
		}
		return asJSON(n), false
	case "delete_note":
		id, err := uuid.Parse(str("id"))
		if err != nil {
			return "Give the id of a note (list_notes shows them).", true
		}
		res := db.Where("workspace_id = ? AND id = ?", ws, id).Delete(&models.PlaygroundNote{})
		if res.RowsAffected == 0 {
			return "There's no note with that id.", true
		}
		return "Deleted the note.", false
	}
	return "Unknown tool.", true
}

// describeCaller fills in who is calling, for the activity list. It reads the
// token without trusting it: the verifier decides; this only labels the row.
func (ctl *PlaygroundMCPController) describeCaller(c *gin.Context, pg *models.Playground, rec *models.PlaygroundCall) {
	token := bearerToken(c)
	if token == "" {
		rec.ClientName = clientLabelFromUA(c.GetHeader("User-Agent"))
		return
	}
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(token, claims); err != nil {
		return
	}
	if sub, _ := claims["sub"].(string); sub != "" {
		rec.Person = services.People(pg).PersonName(sub)
	}
	clientID, _ := claims["client_id"].(string)
	if clientID == "" {
		clientID, _ = claims["azp"].(string)
	}
	rec.ClientID = clientID
	if clientID != "" {
		if cl, err := ctl.oauthSvc.GetMCPOAuthClientByClientID(clientID); err == nil {
			rec.ClientName = cl.ClientName
		}
	}
}

func clientLabelFromUA(ua string) string {
	if ua == "" {
		return ""
	}
	if i := strings.IndexAny(ua, " /("); i > 0 {
		return ua[:i]
	}
	return ua
}

// playgroundLimiter is a small fixed-window limiter per workspace.
type playgroundLimiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	hits   map[string]*limiterWindow
}

type limiterWindow struct {
	start time.Time
	count int
}

func newPlaygroundLimiter(max int, window time.Duration) *playgroundLimiter {
	return &playgroundLimiter{max: max, window: window, hits: map[string]*limiterWindow{}}
}

// maxMCPBody is the largest JSON-RPC request the Playground's MCP servers
// read; anything bigger is cut off while reading, not after.
const maxMCPBody = 64 << 10

func readMCPBody(c *gin.Context) ([]byte, error) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxMCPBody)
	return c.GetRawData()
}

func tooMany(c *gin.Context, description string) {
	c.Header("Retry-After", "60")
	c.JSON(http.StatusTooManyRequests, gin.H{"error": "rate_limited", "error_description": description})
}

// playgroundCallsKept is how many recorded calls a workspace keeps; older
// ones are dropped as new ones arrive.
const playgroundCallsKept = 500

func (ctl *PlaygroundMCPController) pruneCalls(ws uuid.UUID) {
	newest := ctl.db.Model(&models.PlaygroundCall{}).Select("id").Where("workspace_id = ?", ws).Order("at DESC").Offset(playgroundCallsKept)
	if err := ctl.db.Where("workspace_id = ? AND id IN (?)", ws, newest).Delete(&models.PlaygroundCall{}).Error; err != nil {
		log.Printf("[PLAYGROUND] prune calls: %v", err)
	}
}

func (l *playgroundLimiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	w, ok := l.hits[key]
	if !ok || now.Sub(w.start) >= l.window {
		if len(l.hits) > 10000 {
			l.hits = map[string]*limiterWindow{}
		}
		l.hits[key] = &limiterWindow{start: now, count: 1}
		return true
	}
	if w.count >= l.max {
		return false
	}
	w.count++
	return true
}

var errPlaygroundOff = errors.New("playground is not enabled")
