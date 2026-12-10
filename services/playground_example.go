package services

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/models"
)

// The Playground's sample MCP server: a real "Tasks" server that runs as its
// own service (cmd/playground-example-mcp). Every workspace gets it in
// Applications, set up the way a customer sets up theirs (scopes, tools
// mapped to scopes, roles, activated), so a new workspace has a real,
// protected MCP server to try with nothing to configure. AuthSec gives the
// server the app's introspection secret over its admin API, the way a
// customer puts it in their server's config; the server then checks every
// token with /oauth/introspect.
//
// It is an ordinary application (it shows in Applications, with its
// Connections, roles and tools), so the agent's approval and people's roles
// are handled on the real pages.

// PlaygroundExampleName is the sample server's name in Applications.
const PlaygroundExampleName = "Sample MCP · Tasks"

// playgroundExampleTools are the sample server's tools and the scope each
// needs. They match cmd/playground-example-mcp.
var playgroundExampleTools = []struct{ Name, Title, Description, Scope string }{
	{"list_tasks", "List tasks", "Lists the team's tasks, with their ids and whether they are done.", "tasks:read"},
	{"add_task", "Add a task", "Adds a task to the team's list.", "tasks:write"},
	{"complete_task", "Complete a task", "Marks a task done. The id comes from list_tasks.", "tasks:write"},
	{"delete_task", "Delete a task", "Deletes a task. This can't be undone.", "tasks:delete"},
}

var playgroundExampleScopes = []string{"tasks:read", "tasks:write", "tasks:delete"}

// PlaygroundExampleEnabled reports whether a sample MCP server is configured.
func PlaygroundExampleEnabled() bool {
	cfg := config.AppConfig
	return cfg != nil && cfg.PlaygroundExampleMCPURL != "" && cfg.PlaygroundExampleMCPAdminKey != ""
}

// PlaygroundExampleResourceURI is the sample server's address (and token
// audience) for a workspace.
func PlaygroundExampleResourceURI(ws uuid.UUID) string {
	return fmt.Sprintf("%s/w/%s/mcp", config.AppConfig.PlaygroundExampleMCPURL, ws)
}

// isPlaygroundExampleHost reports whether a URL points at the configured
// sample server. The operator configured that address, so the agent may
// reach it even on a private network (other MCP servers may not).
func isPlaygroundExampleHost(target string) bool {
	if !PlaygroundExampleEnabled() {
		return false
	}
	a, err1 := url.Parse(target)
	b, err2 := url.Parse(config.AppConfig.PlaygroundExampleMCPURL)
	return err1 == nil && err2 == nil && a.Scheme == b.Scheme && strings.EqualFold(a.Host, b.Host)
}

// One set-up at a time per workspace, and a check of the server at most
// every few minutes.
var (
	exampleLocks   sync.Map // ws -> *sync.Mutex
	exampleChecked sync.Map // ws -> time.Time
)

const exampleRecheck = 3 * time.Minute

// playgroundExample returns the workspace's sample server app, if set up.
func (s *PlaygroundService) playgroundExample(ctx context.Context, ws uuid.UUID) (*models.ResourceServer, error) {
	if !PlaygroundExampleEnabled() {
		return nil, nil
	}
	var rs models.ResourceServer
	err := s.db.WithContext(ctx).Where("workspace_id = ? AND resource_uri = ?", ws, PlaygroundExampleResourceURI(ws)).First(&rs).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &rs, nil
}

// EnsureExample sets the sample server up for the workspace if it isn't yet,
// and makes sure the server knows the workspace. admin is the person the
// set-up is recorded against (the app's "set up by"). It is safe to call
// often: after the first set-up it checks the server at most every few
// minutes.
func (s *PlaygroundService) EnsureExample(ctx context.Context, pg *models.Playground, admin uuid.UUID) (*models.ResourceServer, error) {
	if !PlaygroundExampleEnabled() {
		return nil, nil
	}
	ws := pg.WorkspaceID
	ctx = inWorkspace(ctx, ws)
	lock, _ := exampleLocks.LoadOrStore(ws, &sync.Mutex{})
	lock.(*sync.Mutex).Lock()
	defer lock.(*sync.Mutex).Unlock()

	rs, err := s.playgroundExample(ctx, ws)
	if err != nil {
		return nil, err
	}
	if rs == nil || rs.State != models.RSStateReady {
		if rs, err = s.setUpExample(ctx, pg, rs, admin); err != nil {
			return nil, err
		}
		exampleChecked.Store(ws, time.Now())
		return rs, nil
	}
	if last, ok := exampleChecked.Load(ws); ok && time.Since(last.(time.Time)) < exampleRecheck {
		return rs, nil
	}
	// The server may have lost the workspace (a new deploy without its data
	// file): give it a fresh secret.
	known, err := exampleKnows(ctx, ws, rs.ID)
	if err != nil {
		log.Printf("[PLAYGROUND] sample MCP server unreachable for workspace %s: %v", ws, err)
		return rs, nil
	}
	if !known {
		secret, err := NewResourceServerService(s.db.WithContext(ctx)).RotateIntrospectionSecret(rs.ID.String(), ws.String())
		if err != nil {
			return rs, fmt.Errorf("rotate sample server secret: %w", err)
		}
		if err := examplePush(ctx, ws, rs, secret); err != nil {
			return rs, err
		}
	}
	exampleChecked.Store(ws, time.Now())
	return rs, nil
}

// setUpExample registers the sample server as an application and sets it up
// the way an admin does in Applications: scopes, tools mapped to them, roles,
// then activate. Each step can run again, so a set-up cut short is finished
// next time.
func (s *PlaygroundService) setUpExample(ctx context.Context, pg *models.Playground, rs *models.ResourceServer, admin uuid.UUID) (*models.ResourceServer, error) {
	ws := pg.WorkspaceID
	db := s.db.WithContext(ctx)
	rsSvc := NewResourceServerService(db)
	secret := ""
	if rs == nil {
		base := strings.TrimSuffix(PlaygroundExampleResourceURI(ws), "/mcp")
		created, resp, err := rsSvc.Create(CreateResourceServerRequest{
			WorkspaceID:       ws,
			Name:              PlaygroundExampleName,
			PublicBaseURL:     base,
			ProtectedBasePath: "/mcp",
			ApplicationType:   models.ApplicationTypeMCPServer,
		}, config.AppConfig.OAuthBaseURL())
		if err != nil {
			return nil, fmt.Errorf("register sample MCP server: %w", err)
		}
		rs, secret = created, resp.IntrospectionSecret
	}

	// Scopes, as the app's "add scope" step makes them: each with the
	// permission roles grant it through.
	scopeID, permID := map[string]uuid.UUID{}, map[string]uuid.UUID{}
	for _, sc := range playgroundExampleScopes {
		scope := models.OAuthScope{WorkspaceID: ws, ResourceServerID: &rs.ID, ScopeString: sc, DisplayName: sc, RiskLevel: exampleRisk(sc), Source: "manual"}
		if err := db.Where("workspace_id = ? AND resource_server_id = ? AND scope_string = ?", ws, rs.ID, sc).FirstOrCreate(&scope).Error; err != nil {
			return nil, fmt.Errorf("add scope %s: %w", sc, err)
		}
		perm := models.RBACPermission{}
		if db.Where("workspace_id = ? AND resource = ? AND action = ?", ws, sc, "access").First(&perm).Error != nil {
			perm = models.RBACPermission{WorkspaceID: &ws, Resource: sc, Action: "access", Description: "OAuth scope: " + sc}
			if err := db.Create(&perm).Error; err != nil {
				return nil, fmt.Errorf("add permission %s: %w", sc, err)
			}
		}
		bridge := models.OAuthScopePermission{ScopeID: scope.ID, PermissionID: perm.ID}
		if err := db.Where("scope_id = ? AND permission_id = ?", scope.ID, perm.ID).FirstOrCreate(&bridge).Error; err != nil {
			return nil, err
		}
		scopeID[sc], permID[sc] = scope.ID, perm.ID
	}
	if _, err := syncSupportedScopesFromRegistry(db, ws, rs.ID); err != nil {
		return nil, err
	}

	err := db.Transaction(func(tx *gorm.DB) error {
		// Tools, each mapped to the scope it needs (the Tools tab).
		for _, t := range playgroundExampleTools {
			tool := models.MCPTool{
				ID: uuid.New(), WorkspaceID: ws, ResourceServerID: rs.ID,
				Name: t.Name, Title: t.Title, Description: t.Description,
				InputSchema: json.RawMessage(`{"type":"object"}`), Annotations: json.RawMessage(`{}`),
				InventorySource: models.InventorySourceManual, SuggestedScopes: pq.StringArray{},
			}
			if err := tx.Where("workspace_id = ? AND resource_server_id = ? AND name = ?", ws, rs.ID, t.Name).FirstOrCreate(&tool).Error; err != nil {
				return fmt.Errorf("add tool %s: %w", t.Name, err)
			}
			m := models.MCPToolScopeMap{ToolID: tool.ID, ScopeID: scopeID[t.Scope], Source: models.ScopeMapSourceAdminOverride}
			if err := tx.Where("tool_id = ? AND scope_id = ?", tool.ID, scopeID[t.Scope]).FirstOrCreate(&m).Error; err != nil {
				return fmt.Errorf("map tool %s: %w", t.Name, err)
			}
		}
		// The default viewer role reads; an editor role reads and writes.
		var viewer models.RBACRole
		if err := tx.Where("workspace_id = ? AND name = ?", ws, fmt.Sprintf("rs-%s:viewer", rs.ID)).First(&viewer).Error; err != nil {
			return fmt.Errorf("find sample server viewer role: %w", err)
		}
		if err := tx.Where("role_id = ? AND permission_id = ?", viewer.ID, permID["tasks:read"]).
			FirstOrCreate(&models.RolePermission{RoleID: viewer.ID, PermissionID: permID["tasks:read"]}).Error; err != nil {
			return err
		}
		editor := models.RBACRole{WorkspaceID: &ws, Name: fmt.Sprintf("rs-%s:editor", rs.ID), Description: "Reads and changes tasks (Playground sample)"}
		if err := tx.Where("workspace_id = ? AND name = ?", ws, editor.Name).FirstOrCreate(&editor).Error; err != nil {
			return fmt.Errorf("create sample server editor role: %w", err)
		}
		for _, sc := range []string{"tasks:read", "tasks:write"} {
			if err := tx.Where("role_id = ? AND permission_id = ?", editor.ID, permID[sc]).
				FirstOrCreate(&models.RolePermission{RoleID: editor.ID, PermissionID: permID[sc]}).Error; err != nil {
				return err
			}
		}
		// Sam starts as a viewer; Alex has no role there.
		var n int64
		tx.Model(&models.RoleBinding{}).Where("workspace_id = ? AND user_id = ? AND scope_type = 'resource_server' AND scope_id = ?", ws, pg.SamUserID, rs.ID).Count(&n)
		if n == 0 {
			return s.bindRole(tx, ws, pg.SamUserID, viewer.ID, viewer.Name, rs.ID)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := rsSvc.Activate(rs.ID, ws, admin); err != nil {
		return nil, fmt.Errorf("activate sample MCP server: %w", err)
	}
	if secret == "" {
		// Finishing an earlier set-up: the first secret is gone.
		if secret, err = rsSvc.RotateIntrospectionSecret(rs.ID.String(), ws.String()); err != nil {
			return nil, fmt.Errorf("rotate sample server secret: %w", err)
		}
	}
	if err := examplePush(ctx, ws, rs, secret); err != nil {
		// The app is ready; the next check gives the server a fresh secret.
		log.Printf("[PLAYGROUND] %v", err)
	}
	if err := db.Where("id = ?", rs.ID).First(rs).Error; err != nil {
		return nil, err
	}
	log.Printf("[PLAYGROUND] sample MCP server set up for workspace %s (app %s)", ws, rs.ID)
	return rs, nil
}

func exampleRisk(scope string) string {
	switch scope {
	case "tasks:read":
		return "low"
	case "tasks:write":
		return "medium"
	}
	return "high"
}

// exampleAdmin calls the sample server's admin API.
func exampleAdmin(ctx context.Context, method string, ws uuid.UUID, body interface{}) (int, error) {
	cfg := config.AppConfig
	var rd *bytes.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	} else {
		rd = bytes.NewReader(nil)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, fmt.Sprintf("%s/admin/tenants/%s", cfg.PlaygroundExampleMCPURL, ws), rd)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+cfg.PlaygroundExampleMCPAdminKey)
	req.Header.Set("Content-Type", "application/json")
	res, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return 0, err
	}
	res.Body.Close()
	return res.StatusCode, nil
}

// examplePush gives the sample server the workspace's app id and secret.
func examplePush(ctx context.Context, ws uuid.UUID, rs *models.ResourceServer, secret string) error {
	status, err := exampleAdmin(ctx, http.MethodPut, ws, map[string]string{"rs_id": rs.ID.String(), "secret": secret, "resource": rs.ResourceURI})
	if err != nil {
		return fmt.Errorf("register workspace with the sample MCP server: %w", err)
	}
	if status != http.StatusNoContent {
		return fmt.Errorf("register workspace with the sample MCP server: it answered %d", status)
	}
	return nil
}

// exampleKnows asks the sample server whether it has the workspace's app.
func exampleKnows(ctx context.Context, ws, rsID uuid.UUID) (bool, error) {
	cfg := config.AppConfig
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/admin/tenants/%s", cfg.PlaygroundExampleMCPURL, ws), nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+cfg.PlaygroundExampleMCPAdminKey)
	res, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return false, err
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusNotFound:
		return false, nil
	case http.StatusOK:
		var t struct {
			RSID string `json:"rs_id"`
		}
		_ = json.NewDecoder(res.Body).Decode(&t)
		return t.RSID == rsID.String(), nil
	}
	return false, fmt.Errorf("it answered %d", res.StatusCode)
}
