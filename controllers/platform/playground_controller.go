package platform

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"strings"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/controllers/shared"
	"github.com/authsec-ai/authsec/middlewares"
	"github.com/authsec-ai/authsec/models"
	"github.com/authsec-ai/authsec/services"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

// PlaygroundController serves the console's Playground page.
//
// Routes (workspace admin JWT unless noted):
//
//	GET    /authsec/playground                         state (created on first visit)
//	POST   /authsec/playground/reset                   back to how it started
//	PUT    /authsec/playground/people/:person/role     {role}
//	PUT    /authsec/playground/tools/:tool/scope       {scope}
//	PUT    /authsec/playground/agent-access            {allowed}
//	POST   /authsec/playground/agents/:client_id/approve
//	DELETE /authsec/playground/agents/:client_id
//	GET    /authsec/playground/activity
//	POST   /authsec/playground/runs                    {person}
//	GET    /authsec/playground/runs/:id
//	POST   /authsec/playground/runs/:id/id-jag
//	POST   /authsec/playground/runs/:id/token
//	POST   /authsec/playground/runs/:id/call           {tool, arguments}
//	POST   /authsec/playground/runs/:id/revoke
//	GET    /authsec/playground/callback                (public: the popup's redirect)
type PlaygroundController struct {
	db   *gorm.DB
	svc  *services.PlaygroundService
	runs *services.PlaygroundRunService
}

func NewPlaygroundController(db *gorm.DB) *PlaygroundController {
	return &PlaygroundController{db: db, svc: services.NewPlaygroundService(db), runs: services.NewPlaygroundRunService(db)}
}

// workspace resolves the caller's workspace, or writes the error. Every
// route 404s while the Playground is switched off.
func (ctl *PlaygroundController) workspace(c *gin.Context) (uuid.UUID, bool) {
	if !services.PlaygroundEnabled() {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found", "error_description": "The Playground is not enabled on this server."})
		return uuid.Nil, false
	}
	ws, err := shared.ResolveWorkspaceIDFromToken(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized", "error_description": "workspace_id required in JWT"})
		return uuid.Nil, false
	}
	return ws, true
}

func playgroundError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, services.ErrPlaygroundNotFound), errors.Is(err, services.ErrRunNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found", "error_description": err.Error()})
	case errors.Is(err, services.ErrRunExpired):
		c.JSON(http.StatusGone, gin.H{"error": "run_expired", "error_description": "This run has expired. Start a new one."})
	case errors.Is(err, services.ErrRunOutOfOrder):
		c.JSON(http.StatusConflict, gin.H{"error": "step_out_of_order", "error_description": "Do the earlier steps first."})
	case errors.Is(err, services.ErrPlaygroundDisabled):
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found", "error_description": err.Error()})
	default:
		log.Printf("[PLAYGROUND] %s %s: %v", c.Request.Method, c.FullPath(), err)
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "error_description": err.Error()})
	}
}

type playgroundToolView struct {
	Name         string   `json:"name"`
	Title        string   `json:"title"`
	Description  string   `json:"description"`
	DefaultScope string   `json:"default_scope"`
	Scopes       []string `json:"scopes"`
}

// State handles GET /authsec/playground.
func (ctl *PlaygroundController) State(c *gin.Context) {
	ws, ok := ctl.workspace(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	pg, err := ctl.svc.Ensure(ctx, ws)
	if err != nil {
		log.Printf("[PLAYGROUND] ensure workspace=%s: %v", ws, err)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "playground_unavailable", "error_description": "The Playground couldn't be set up: " + err.Error()})
		return
	}
	var agent models.MCPOAuthClient
	if err := ctl.db.WithContext(ctx).Where("id = ?", pg.AgentClientID).First(&agent).Error; err != nil {
		playgroundError(c, err)
		return
	}
	toolScopes, err := ctl.svc.PlaygroundToolScopes(ctx, ws, pg.NotesRSID)
	if err != nil {
		playgroundError(c, err)
		return
	}
	tools := make([]playgroundToolView, 0, len(services.PlaygroundTools))
	for _, t := range services.PlaygroundTools {
		tools = append(tools, playgroundToolView{Name: t.Name, Title: t.Title, Description: t.Description, DefaultScope: t.Scope, Scopes: toolScopes[t.Name]})
	}
	roles := []gin.H{}
	for _, r := range services.PlaygroundRoles {
		roles = append(roles, gin.H{"name": r, "scopes": services.PlaygroundRoleScopes(r)})
	}
	connected, _ := ctl.svc.ConnectedAgents(ctx, pg)
	notes, _ := ctl.svc.Notes(ctx, ws)
	cfg := config.AppConfig
	c.JSON(http.StatusOK, gin.H{
		"notes_server": gin.H{
			"id":           pg.NotesRSID,
			"name":         "Notes",
			"url":          services.PlaygroundNotesResourceURI(ws),
			"metadata_url": services.PlaygroundNotesMetadataURL(ws),
		},
		"assistant":        gin.H{"id": pg.AssistantRSID, "name": "Notes Assistant", "url": services.PlaygroundAssistantResourceURI(ws)},
		"agent":            gin.H{"client_id": agent.ClientID, "name": agent.ClientName, "allowed": ctl.svc.AgentAllowed(ctx, pg, agent.ClientID)},
		"issuer":           cfg.OAuthBaseURL(),
		"people":           ctl.svc.PeopleView(ctx, pg),
		"scopes":           services.PlaygroundScopes,
		"roles":            roles,
		"tools":            tools,
		"connected_agents": connected,
		"notes":            notes,
		"id_jag_ready":     cfg.XAANativeSealer && cfg.XAAIssuance && cfg.XAARedemption,
		"created_at":       pg.CreatedAt,
	})
}

// Reset handles POST /authsec/playground/reset.
func (ctl *PlaygroundController) Reset(c *gin.Context) {
	ws, ok := ctl.workspace(c)
	if !ok {
		return
	}
	if _, err := ctl.svc.Reset(c.Request.Context(), ws); err != nil {
		log.Printf("[PLAYGROUND] reset workspace=%s: %v", ws, err)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "playground_unavailable", "error_description": "The Playground couldn't be reset: " + err.Error()})
		return
	}
	ctl.State(c)
}

// SetRole handles PUT /authsec/playground/people/:person/role.
func (ctl *PlaygroundController) SetRole(c *gin.Context) {
	ws, ok := ctl.workspace(c)
	if !ok {
		return
	}
	var body struct {
		Role string `json:"role"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		playgroundError(c, err)
		return
	}
	if err := ctl.svc.SetPersonRole(c.Request.Context(), ws, c.Param("person"), strings.ToLower(body.Role)); err != nil {
		playgroundError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"person": c.Param("person"), "role": body.Role})
}

// SetToolScope handles PUT /authsec/playground/tools/:tool/scope.
func (ctl *PlaygroundController) SetToolScope(c *gin.Context) {
	ws, ok := ctl.workspace(c)
	if !ok {
		return
	}
	var body struct {
		Scope string `json:"scope"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		playgroundError(c, err)
		return
	}
	if err := ctl.svc.SetToolScope(c.Request.Context(), ws, c.Param("tool"), body.Scope); err != nil {
		playgroundError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"tool": c.Param("tool"), "scope": body.Scope})
}

// SetAgentAccess handles PUT /authsec/playground/agent-access.
func (ctl *PlaygroundController) SetAgentAccess(c *gin.Context) {
	ws, ok := ctl.workspace(c)
	if !ok {
		return
	}
	var body struct {
		Allowed *bool `json:"allowed"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Allowed == nil {
		playgroundError(c, fmt.Errorf("allowed (true or false) is required"))
		return
	}
	if err := ctl.svc.SetAgentAllowed(c.Request.Context(), ws, *body.Allowed); err != nil {
		playgroundError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"allowed": *body.Allowed})
}

// ApproveAgent handles POST /authsec/playground/agents/:client_id/approve.
func (ctl *PlaygroundController) ApproveAgent(c *gin.Context) {
	ws, ok := ctl.workspace(c)
	if !ok {
		return
	}
	if err := ctl.svc.SetConnectedAgent(c.Request.Context(), ws, c.Param("client_id"), true); err != nil {
		playgroundError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"client_id": c.Param("client_id"), "status": models.ClientRegStatusApproved})
}

// RemoveAgent handles DELETE /authsec/playground/agents/:client_id.
func (ctl *PlaygroundController) RemoveAgent(c *gin.Context) {
	ws, ok := ctl.workspace(c)
	if !ok {
		return
	}
	if err := ctl.svc.SetConnectedAgent(c.Request.Context(), ws, c.Param("client_id"), false); err != nil {
		playgroundError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

// Activity handles GET /authsec/playground/activity.
func (ctl *PlaygroundController) Activity(c *gin.Context) {
	ws, ok := ctl.workspace(c)
	if !ok {
		return
	}
	calls, err := ctl.svc.Activity(c.Request.Context(), ws, 50)
	if err != nil {
		playgroundError(c, err)
		return
	}
	notes, _ := ctl.svc.Notes(c.Request.Context(), ws)
	c.JSON(http.StatusOK, gin.H{"calls": calls, "notes": notes})
}

// StartRun handles POST /authsec/playground/runs.
func (ctl *PlaygroundController) StartRun(c *gin.Context) {
	ws, ok := ctl.workspace(c)
	if !ok {
		return
	}
	var body struct {
		Person string `json:"person"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		playgroundError(c, err)
		return
	}
	var admin *uuid.UUID
	if uid, err := middlewares.ResolveUserID(c); err == nil {
		if id, perr := uuid.Parse(uid); perr == nil {
			admin = &id
		}
	}
	run, authURL, err := ctl.runs.Start(c.Request.Context(), ws, strings.ToLower(body.Person), admin)
	if err != nil {
		playgroundError(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{"run": run, "authorize_url": authURL})
}

func (ctl *PlaygroundController) runID(c *gin.Context) (uuid.UUID, bool) {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return uuid.Nil, false
	}
	return id, true
}

// GetRun handles GET /authsec/playground/runs/:id.
func (ctl *PlaygroundController) GetRun(c *gin.Context) {
	ws, ok := ctl.workspace(c)
	if !ok {
		return
	}
	id, ok := ctl.runID(c)
	if !ok {
		return
	}
	run, err := ctl.runs.Get(c.Request.Context(), ws, id)
	if err != nil {
		playgroundError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"run": run})
}

// IDJAG handles POST /authsec/playground/runs/:id/id-jag.
func (ctl *PlaygroundController) IDJAG(c *gin.Context) {
	ctl.step(c, ctl.runs.IssueIDJAG)
}

// Token handles POST /authsec/playground/runs/:id/token.
func (ctl *PlaygroundController) Token(c *gin.Context) {
	ctl.step(c, ctl.runs.RedeemToken)
}

// RevokeRun handles POST /authsec/playground/runs/:id/revoke.
func (ctl *PlaygroundController) RevokeRun(c *gin.Context) {
	ctl.step(c, ctl.runs.Revoke)
}

func (ctl *PlaygroundController) step(c *gin.Context, fn func(ctx context.Context, ws, id uuid.UUID) (*services.RunView, error)) {
	ws, ok := ctl.workspace(c)
	if !ok {
		return
	}
	id, ok := ctl.runID(c)
	if !ok {
		return
	}
	run, err := fn(c.Request.Context(), ws, id)
	if err != nil {
		playgroundError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"run": run})
}

// CallTool handles POST /authsec/playground/runs/:id/call.
func (ctl *PlaygroundController) CallTool(c *gin.Context) {
	ws, ok := ctl.workspace(c)
	if !ok {
		return
	}
	id, ok := ctl.runID(c)
	if !ok {
		return
	}
	var body struct {
		Tool      string                 `json:"tool"`
		Arguments map[string]interface{} `json:"arguments"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		playgroundError(c, err)
		return
	}
	res, err := ctl.runs.CallTool(c.Request.Context(), ws, id, body.Tool, body.Arguments)
	if err != nil {
		playgroundError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"call": res})
}

var playgroundCallbackPage = template.Must(template.New("cb").Parse(`<!doctype html>
<html><head><meta charset="utf-8"><title>AuthSec Playground</title></head>
<body style="font-family:system-ui;max-width:480px;margin:80px auto;padding:0 16px;line-height:1.5;color:#222">
<h1 style="font-size:18px;margin:0 0 8px">{{if .OK}}Signed in{{else}}Sign-in didn't finish{{end}}</h1>
<p>{{.Message}}</p>
<p style="color:#777;font-size:13px">You can close this window.</p>
<script>
try { if (window.opener) { window.opener.postMessage({type: "authsec-playground-run", run_id: {{.RunID}}, ok: {{.OK}}}, "*"); } } catch (e) {}
setTimeout(function () { window.close(); }, {{if .OK}}600{{else}}4000{{end}});
</script>
</body></html>`))

// Callback handles GET /authsec/playground/callback (public).
func (ctl *PlaygroundController) Callback(c *gin.Context) {
	if !services.PlaygroundEnabled() {
		c.Status(http.StatusNotFound)
		return
	}
	run, err := ctl.runs.Callback(c.Request.Context(), c.Query("state"), c.Query("code"), c.Query("error"), c.Query("error_description"))
	data := struct {
		OK      bool
		RunID   string
		Message string
	}{OK: err == nil && c.Query("error") == "", Message: "The agent now holds the person's ID token. Go back to the Playground."}
	if run != nil {
		data.RunID = run.ID.String()
	}
	switch {
	case errors.Is(err, services.ErrRunNotFound):
		data.Message = "This sign-in doesn't match a Playground run."
	case errors.Is(err, services.ErrRunExpired):
		data.Message = "This run has expired. Start a new one from the Playground."
	case errors.Is(err, services.ErrRunOutOfOrder):
		data.Message = "This sign-in was already used."
	case err != nil:
		data.Message = "Something went wrong finishing the sign-in."
		log.Printf("[PLAYGROUND] callback: %v", err)
	case c.Query("error") != "":
		data.Message = "The sign-in was cancelled or refused (" + c.Query("error") + ")."
	}
	if run != nil && err == nil && c.Query("error") == "" {
		if v := ctl.runs.View(run); v.Steps[services.RunStepSignIn].Status == "failed" {
			data.OK = false
			data.Message = "The sign-in worked, but getting the ID token failed. See the Playground for why."
		}
	}
	c.Header("Content-Type", "text/html; charset=utf-8")
	c.Header("Cache-Control", "no-store")
	c.Status(http.StatusOK)
	_ = playgroundCallbackPage.Execute(c.Writer, data)
}
