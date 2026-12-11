package platform

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/internal/tokens"
	"github.com/authsec-ai/authsec/services"
)

// The Playground's sample MCP servers ("Sample MCP · Notes" and "Sample MCP
// · Tasks"), served by AuthSec itself. Each is a real application in the
// workspace's Applications; like any MCP server protected by AuthSec, it
// checks every token with the verifier (signature, audience = this app,
// approved registration, live role check) and needs a scope per tool.
//
// Routes (no auth middleware: the server checks the token itself):
//
//	POST /playground/:workspace_id/sample/:app/mcp
//	GET  /playground/:workspace_id/sample/:app/.well-known/oauth-protected-resource
//	GET  /.well-known/oauth-protected-resource/playground/:workspace_id/sample/:app/mcp

// sampleFromPath loads the Playground and the sample server the URL names, or
// writes 404.
func (ctl *PlaygroundMCPController) sampleFromPath(c *gin.Context) (uuid.UUID, *services.SampleApp, bool) {
	pg, ok := ctl.playgroundFromPath(c)
	if !ok {
		return uuid.Nil, nil, false
	}
	app, ok := services.SampleAppByKey(c.Param("app"))
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return uuid.Nil, nil, false
	}
	return pg.WorkspaceID, app, true
}

// SampleMetadata serves a sample server's protected resource metadata (RFC 9728).
func (ctl *PlaygroundMCPController) SampleMetadata(c *gin.Context) {
	ws, app, ok := ctl.sampleFromPath(c)
	if !ok {
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"resource":                 app.ResourceURI(ws),
		"authorization_servers":    []string{config.AppConfig.OAuthBaseURL()},
		"scopes_supported":         app.Scopes,
		"bearer_methods_supported": []string{"header"},
		"resource_name":            app.Name,
	})
}

// sampleChallenge writes a 401/403 naming the sample server's metadata.
func sampleChallenge(c *gin.Context, metadataURL string, status int, errCode, description, scope string) {
	parts := []string{fmt.Sprintf(`Bearer resource_metadata="%s"`, metadataURL)}
	if errCode != "" {
		parts = append(parts, fmt.Sprintf(`error="%s"`, errCode), fmt.Sprintf(`error_description="%s"`, strings.ReplaceAll(description, `"`, `'`)))
	}
	if scope != "" {
		parts = append(parts, fmt.Sprintf(`scope="%s"`, scope))
	}
	c.Header("WWW-Authenticate", strings.Join(parts, ", "))
	if errCode == "" {
		errCode = "unauthorized"
	}
	c.JSON(status, gin.H{"error": errCode, "error_description": description})
}

// SampleServe handles POST /playground/:workspace_id/sample/:app/mcp.
func (ctl *PlaygroundMCPController) SampleServe(c *gin.Context) {
	ws, app, ok := ctl.sampleFromPath(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	ip := c.ClientIP()
	// A refused sign-in counts against the caller's address, never the
	// workspace; a valid token is never limited by address.
	refused := func() bool {
		if !ctl.anonLimiter.allow(ip) {
			tooMany(c, "Too many calls without a valid token. Try again in a minute.")
			return false
		}
		return true
	}
	var req rpcRequest
	body, err := readMCPBody(c)
	if err != nil || len(body) > maxMCPBody || json.Unmarshal(body, &req) != nil || req.Method == "" {
		c.JSON(http.StatusBadRequest, gin.H{"jsonrpc": "2.0", "id": nil, "error": rpcError{Code: -32700, Message: "parse error"}})
		return
	}
	rs, err := ctl.svc.PlaygroundSample(ctx, ws, *app)
	if err != nil || rs == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found", "error_description": app.Name + " isn't set up for this workspace yet."})
		return
	}
	meta := app.MetadataURL(ws)

	// ── Token ────────────────────────────────────────────────────────────
	token := bearerToken(c)
	if token == "" {
		if !refused() {
			return
		}
		sampleChallenge(c, meta, http.StatusUnauthorized, "", "Sign in with AuthSec to use "+app.Name+".", "")
		return
	}
	cls := tokens.Classify(token, tokens.NativeKeys().NativeKeyIDs())
	if cls.Family != tokens.FamilyNative {
		if !refused() {
			return
		}
		sampleChallenge(c, meta, http.StatusUnauthorized, "invalid_token", "The access token isn't valid.", "")
		return
	}
	authCtx, err := services.VerifyProtectedResourceToken(ctx, ctl.db, ctl.oauthSvc, ctl.scopeResolver, token, cls.Kid, rs)
	if err != nil {
		if !refused() {
			return
		}
		sampleChallenge(c, meta, http.StatusUnauthorized, "invalid_token", friendlyTokenReason(err), "")
		return
	}
	// Only calls with a valid token count against the workspace.
	if !ctl.limiter.allow(ws.String() + "/" + app.Key) {
		tooMany(c, "Too many calls to "+app.Name+". Try again in a minute.")
		return
	}

	switch req.Method {
	case "initialize":
		c.Header("Mcp-Session-Id", uuid.NewString())
		c.JSON(http.StatusOK, gin.H{"jsonrpc": "2.0", "id": req.ID, "result": gin.H{
			"protocolVersion": mcpProtocolVersion,
			"capabilities":    gin.H{"tools": gin.H{"listChanged": false}},
			"serverInfo":      gin.H{"name": "authsec-sample-" + app.Key, "title": app.Name, "version": "1.0.0"},
			"instructions":    "Each tool needs a scope; AuthSec decides which the signed-in person's agent gets.",
		}})
	case "notifications/initialized", "notifications/cancelled":
		c.Status(http.StatusAccepted)
	case "ping":
		c.JSON(http.StatusOK, gin.H{"jsonrpc": "2.0", "id": req.ID, "result": gin.H{}})
	case "tools/list":
		tools := make([]gin.H, 0, len(app.Tools))
		for _, t := range app.Tools {
			tools = append(tools, gin.H{"name": t.Name, "title": t.Title, "description": t.Description, "inputSchema": t.InputSchema})
		}
		c.JSON(http.StatusOK, gin.H{"jsonrpc": "2.0", "id": req.ID, "result": gin.H{"tools": tools}})
	case "tools/call":
		var p struct {
			Name      string                 `json:"name"`
			Arguments map[string]interface{} `json:"arguments"`
		}
		_ = json.Unmarshal(req.Params, &p)
		var tool *services.SampleTool
		for i := range app.Tools {
			if app.Tools[i].Name == p.Name {
				tool = &app.Tools[i]
			}
		}
		if tool == nil {
			c.JSON(http.StatusOK, gin.H{"jsonrpc": "2.0", "id": req.ID, "error": rpcError{Code: -32602, Message: "unknown tool"}})
			return
		}
		has := false
		for _, sc := range authCtx.Scopes {
			if sc == tool.Scope {
				has = true
			}
		}
		if !has {
			sampleChallenge(c, meta, http.StatusForbidden, "insufficient_scope", fmt.Sprintf("%s needs %s", tool.Name, tool.Scope), tool.Scope)
			return
		}
		text, isErr, err := ctl.svc.RunSampleTool(ctx, ws, *app, tool.Name, p.Arguments)
		if err != nil {
			log.Printf("[PLAYGROUND] %s %s: %v", app.Name, tool.Name, err)
			c.JSON(http.StatusOK, gin.H{"jsonrpc": "2.0", "id": req.ID, "error": rpcError{Code: -32603, Message: "the tool failed"}})
			return
		}
		c.JSON(http.StatusOK, gin.H{"jsonrpc": "2.0", "id": req.ID, "result": gin.H{
			"content": []gin.H{{"type": "text", "text": text}},
			"isError": isErr,
		}})
	default:
		c.JSON(http.StatusOK, gin.H{"jsonrpc": "2.0", "id": req.ID, "error": rpcError{Code: -32601, Message: "method not found"}})
	}
}
