package services

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/models"
)

// The Playground's sample MCP server, "Sample MCP · Notes", served by AuthSec
// itself (controllers/platform/playground_sample_controller.go) at
// /playground/<ws>/sample/<app>/mcp. Every workspace gets it in Applications, set up the way a customer sets up
// theirs (scopes, tools mapped to scopes, roles, activated), so a new
// workspace has a real, protected MCP server to try with nothing to run or
// configure. They check every token with the same verifier an MCP server
// protected by AuthSec uses, against their own application.
//
// It is an ordinary application (it shows in Applications, with its
// Connections, roles and tools), so the agent's approval and people's roles
// are handled on the real pages.

// SampleTool is one tool of a sample server.
type SampleTool struct {
	Name, Title, Description, Scope string
	InputSchema                     json.RawMessage
}

// SampleApp is one of the Playground's sample MCP servers.
type SampleApp struct {
	Key    string // "notes": in the address
	Name   string
	Scopes []string
	Reader string   // the scope the default viewer role gets
	Editor []string // the scopes the editor role gets
	Tools  []SampleTool
	Seeds  []models.PlaygroundSampleItem
}

var (
	schemaNone = json.RawMessage(`{"type":"object","properties":{}}`)
	schemaID   = func(what string) json.RawMessage {
		return json.RawMessage(fmt.Sprintf(`{"type":"object","properties":{"id":{"type":"string","description":"The %s id, from the list"}},"required":["id"]}`, what))
	}
)

// PlaygroundSamples are the sample MCP servers every workspace gets, in the
// order the chat lists them.
var PlaygroundSamples = []SampleApp{
	{
		Key: "notes", Name: "Sample MCP · Notes",
		Scopes: []string{"notes:read", "notes:write", "notes:delete"},
		Reader: "notes:read", Editor: []string{"notes:read", "notes:write"},
		Tools: []SampleTool{
			{"list_notes", "List notes", "Lists every note, newest first, with its id.", "notes:read", schemaNone},
			{"get_note", "Read a note", "Returns one note by its id.", "notes:read", schemaID("note")},
			{"create_note", "Write a note", "Creates a note with a title and a body.", "notes:write",
				json.RawMessage(`{"type":"object","properties":{"title":{"type":"string"},"body":{"type":"string"}},"required":["title"]}`)},
			{"delete_note", "Delete a note", "Deletes a note by its id. This can't be undone.", "notes:delete", schemaID("note")},
		},
		Seeds: []models.PlaygroundSampleItem{
			{Title: "Welcome", Body: "This is the sample Notes server. AuthSec decides what each agent may do here."},
			{Title: "Team plan", Body: "Ship the Playground. Write the docs. Celebrate."},
		},
	},
}

// SampleAppByKey returns the sample server with that key.
func SampleAppByKey(key string) (*SampleApp, bool) {
	for i := range PlaygroundSamples {
		if PlaygroundSamples[i].Key == key {
			return &PlaygroundSamples[i], true
		}
	}
	return nil, false
}

// ResourceURI is the sample server's address (and token audience) for a
// workspace.
func (a SampleApp) ResourceURI(ws uuid.UUID) string {
	return fmt.Sprintf("%s/playground/%s/sample/%s/mcp", config.AppConfig.OAuthBaseURL(), ws, a.Key)
}

// MetadataURL is the sample server's protected resource metadata (RFC 9728).
func (a SampleApp) MetadataURL(ws uuid.UUID) string {
	return fmt.Sprintf("%s/playground/%s/sample/%s/.well-known/oauth-protected-resource", config.AppConfig.OAuthBaseURL(), ws, a.Key)
}

// isPlaygroundSampleURI reports whether a resource URI is one of the
// workspace's sample servers.
func isPlaygroundSampleURI(ws uuid.UUID, uri string) bool {
	for _, a := range PlaygroundSamples {
		if a.ResourceURI(ws) == uri {
			return true
		}
	}
	return false
}

// One set-up at a time per workspace.
var exampleLocks sync.Map // ws -> *sync.Mutex

// PlaygroundSample returns the workspace's app for one sample server, if set up.
func (s *PlaygroundService) PlaygroundSample(ctx context.Context, ws uuid.UUID, a SampleApp) (*models.ResourceServer, error) {
	var rs models.ResourceServer
	err := s.db.WithContext(ctx).Where("workspace_id = ? AND resource_uri = ?", ws, a.ResourceURI(ws)).First(&rs).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &rs, nil
}

// EnsureExamples sets the sample servers up for the workspace if they aren't
// yet. admin is the person the set-up is recorded against (each app's "set
// up by"). It is cheap once they are set up.
func (s *PlaygroundService) EnsureExamples(ctx context.Context, pg *models.Playground, admin uuid.UUID) error {
	if !PlaygroundEnabled() {
		return nil
	}
	ws := pg.WorkspaceID
	ctx = inWorkspace(ctx, ws)
	lock, _ := exampleLocks.LoadOrStore(ws, &sync.Mutex{})
	lock.(*sync.Mutex).Lock()
	defer lock.(*sync.Mutex).Unlock()

	var errs []error
	for _, a := range PlaygroundSamples {
		rs, err := s.PlaygroundSample(ctx, ws, a)
		if err == nil && rs == nil {
			rs, err = s.moveOldSample(ctx, ws, a)
		}
		if err == nil && (rs == nil || rs.State != models.RSStateReady) {
			_, err = s.setUpExample(ctx, pg, a, rs, admin)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", a.Name, err))
		}
	}
	return errors.Join(errs...)
}

// moveOldSample points a sample app made while the sample servers ran as a
// separate service (at <url>/w/<ws>[/notes]/mcp) at AuthSec, so the
// workspace keeps its app, roles and approvals instead of getting a second
// one.
func (s *PlaygroundService) moveOldSample(ctx context.Context, ws uuid.UUID, a SampleApp) (*models.ResourceServer, error) {
	db := s.db.WithContext(ctx)
	suffix := fmt.Sprintf("/w/%s/mcp", ws)
	if a.Key == "notes" {
		suffix = fmt.Sprintf("/w/%s/notes/mcp", ws)
	}
	var rs models.ResourceServer
	err := db.Where("workspace_id = ? AND name = ? AND resource_uri LIKE ?", ws, a.Name, "%"+suffix).First(&rs).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	uri := a.ResourceURI(ws)
	if err := db.Model(&rs).Updates(map[string]interface{}{
		"public_base_url":     strings.TrimSuffix(uri, "/mcp"),
		"protected_base_path": "/mcp",
		"resource_uri":        uri,
	}).Error; err != nil {
		return nil, fmt.Errorf("move %s into AuthSec: %w", a.Name, err)
	}
	// Its notes lived in the separate service: start them afresh.
	if err := s.SeedSampleItems(ctx, ws, a); err != nil {
		return nil, err
	}
	log.Printf("[PLAYGROUND] %s for workspace %s now served by AuthSec (app %s)", a.Name, ws, rs.ID)
	return &rs, db.Where("id = ?", rs.ID).First(&rs).Error
}

// setUpExample registers the sample server as an application and sets it up
// the way an admin does in Applications: scopes, tools mapped to them, roles,
// then activate. Each step can run again, so a set-up cut short is finished
// next time.
func (s *PlaygroundService) setUpExample(ctx context.Context, pg *models.Playground, a SampleApp, rs *models.ResourceServer, admin uuid.UUID) (*models.ResourceServer, error) {
	ws := pg.WorkspaceID
	db := s.db.WithContext(ctx)
	rsSvc := NewResourceServerService(db)
	created := false
	if rs == nil {
		uri := a.ResourceURI(ws)
		made, _, err := rsSvc.Create(CreateResourceServerRequest{
			WorkspaceID:       ws,
			Name:              a.Name,
			PublicBaseURL:     strings.TrimSuffix(uri, "/mcp"),
			ProtectedBasePath: "/mcp",
			ApplicationType:   models.ApplicationTypeMCPServer,
		}, config.AppConfig.OAuthBaseURL())
		if err != nil {
			return nil, fmt.Errorf("register sample MCP server: %w", err)
		}
		rs, created = made, true
	}

	// Scopes, as the app's "add scope" step makes them: each with the
	// permission roles grant it through.
	scopeID, permID := map[string]uuid.UUID{}, map[string]uuid.UUID{}
	for _, sc := range a.Scopes {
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
		for _, t := range a.Tools {
			tool := models.MCPTool{
				ID: uuid.New(), WorkspaceID: ws, ResourceServerID: rs.ID,
				Name: t.Name, Title: t.Title, Description: t.Description,
				InputSchema: t.InputSchema, Annotations: json.RawMessage(`{}`),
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
		if err := tx.Where("role_id = ? AND permission_id = ?", viewer.ID, permID[a.Reader]).
			FirstOrCreate(&models.RolePermission{RoleID: viewer.ID, PermissionID: permID[a.Reader]}).Error; err != nil {
			return err
		}
		editor := models.RBACRole{WorkspaceID: &ws, Name: fmt.Sprintf("rs-%s:editor", rs.ID), Description: "Reads and writes (Playground sample)"}
		if err := tx.Where("workspace_id = ? AND name = ?", ws, editor.Name).FirstOrCreate(&editor).Error; err != nil {
			return fmt.Errorf("create sample server editor role: %w", err)
		}
		for _, sc := range a.Editor {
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
	if created {
		if err := s.SeedSampleItems(ctx, ws, a); err != nil {
			return nil, err
		}
	}
	if err := db.Where("id = ?", rs.ID).First(rs).Error; err != nil {
		return nil, err
	}
	log.Printf("[PLAYGROUND] %s set up for workspace %s (app %s)", a.Name, ws, rs.ID)
	return rs, nil
}

func exampleRisk(scope string) string {
	switch {
	case strings.HasSuffix(scope, ":read"):
		return "low"
	case strings.HasSuffix(scope, ":write"):
		return "medium"
	}
	return "high"
}

// SeedSampleItems puts a sample server's notes back to how they
// start.
func (s *PlaygroundService) SeedSampleItems(ctx context.Context, ws uuid.UUID, a SampleApp) error {
	db := s.db.WithContext(inWorkspace(ctx, ws))
	return db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("workspace_id = ? AND app = ?", ws, a.Key).Delete(&models.PlaygroundSampleItem{}).Error; err != nil {
			return err
		}
		for _, seed := range a.Seeds {
			item := seed
			item.ID, item.WorkspaceID, item.App = uuid.New(), ws, a.Key
			if err := tx.Create(&item).Error; err != nil {
				return fmt.Errorf("seed %s: %w", a.Name, err)
			}
		}
		return nil
	})
}

// RunSampleTool runs one tool of a sample server for a workspace. The caller
// has checked the token and its scopes. It returns the text the MCP result
// carries, and whether it is an error the agent should see.
func (s *PlaygroundService) RunSampleTool(ctx context.Context, ws uuid.UUID, a SampleApp, tool string, args map[string]interface{}) (string, bool, error) {
	db := s.db.WithContext(inWorkspace(ctx, ws))
	str := func(k string) string { v, _ := args[k].(string); return strings.TrimSpace(v) }
	noun := strings.TrimSuffix(a.Key, "s")
	find := func() (*models.PlaygroundSampleItem, error) {
		id, err := uuid.Parse(str("id"))
		if err != nil {
			return nil, nil
		}
		var item models.PlaygroundSampleItem
		err = db.Where("workspace_id = ? AND app = ? AND id = ?", ws, a.Key, id).First(&item).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
		return &item, err
	}
	notFound := fmt.Sprintf("No %s with that id. Call list_%s for the ids.", noun, a.Key)
	asJSON := func(v interface{}) string { raw, _ := json.Marshal(v); return string(raw) }

	switch tool {
	case "list_notes":
		var items []models.PlaygroundSampleItem
		if err := db.Where("workspace_id = ? AND app = ?", ws, a.Key).Order("created_at DESC").Limit(100).Find(&items).Error; err != nil {
			return "", false, err
		}
		return asJSON(items), false, nil
	case "get_note":
		item, err := find()
		if err != nil || item == nil {
			return notFound, item == nil, err
		}
		return asJSON(item), false, nil
	case "create_note":
		title, body := str("title"), str("body")
		if title == "" {
			return "A title is required.", true, nil
		}
		if len(title) > 200 || len(body) > 4000 {
			return "That is too long: titles up to 200 characters, notes up to 4000.", true, nil
		}
		var n int64
		db.Model(&models.PlaygroundSampleItem{}).Where("workspace_id = ? AND app = ?", ws, a.Key).Count(&n)
		if n >= 100 {
			return fmt.Sprintf("There are too many %s: delete some first.", a.Key), true, nil
		}
		item := models.PlaygroundSampleItem{ID: uuid.New(), WorkspaceID: ws, App: a.Key, Title: title, Body: body}
		if err := db.Create(&item).Error; err != nil {
			return "", false, err
		}
		return asJSON(item), false, nil
	case "delete_note":
		item, err := find()
		if err != nil || item == nil {
			return notFound, item == nil, err
		}
		if err := db.Delete(item).Error; err != nil {
			return "", false, err
		}
		return asJSON(map[string]string{"deleted": item.ID.String()}), false, nil
	}
	return "Unknown tool", true, nil
}

// ── consent on the sample servers ─────────────────────────────────────────
//
// The agent reaches a sample server with an ID-JAG, which asks the person
// nothing: their consent was given once, at sign-in, to the Playground
// Assistant. So that the sample server's Consent grants page shows it (and an
// admin can revoke it there), the token step records it on the sample server
// as well; a revoked one refuses the next token until the person signs in and
// consents again.

// IsPlaygroundSampleResource reports whether a resource URI is one of the
// workspace's Playground sample servers (and the Playground is on).
func IsPlaygroundSampleResource(ws uuid.UUID, uri string) bool {
	return PlaygroundEnabled() && isPlaygroundSampleURI(ws, uri)
}

// PlaygroundSampleConsentTTL is how long the consent recorded on a sample
// server lasts: as long as the person's sign-in consent to the agent, and at
// least as long as the token it comes with.
func PlaygroundSampleConsentTTL(ctx context.Context, db *gorm.DB, ws, user, client uuid.UUID, tokenTTL time.Duration) time.Duration {
	db = db.WithContext(inWorkspace(ctx, ws))
	var pg models.Playground
	if err := db.Where("workspace_id = ?", ws).First(&pg).Error; err != nil {
		return tokenTTL
	}
	var signIn models.OAuthConsentGrant
	err := db.Where("workspace_id = ? AND user_id = ? AND oauth_client_id = ? AND resource_server_id = ? AND revoked_at IS NULL",
		ws, user, client, pg.AssistantRSID).First(&signIn).Error
	if err == nil {
		if left := time.Until(signIn.ExpiresAt); left > tokenTTL {
			return left
		}
	}
	return tokenTTL
}

// PlaygroundSampleServerIDs returns the ids of a workspace's sample server
// apps, when rsID is the workspace's Playground Assistant: the person's
// sign-in then covers the sample servers too. Otherwise it returns nothing.
func PlaygroundSampleServerIDs(ctx context.Context, db *gorm.DB, ws, rsID uuid.UUID) []uuid.UUID {
	if !PlaygroundEnabled() {
		return nil
	}
	db = db.WithContext(inWorkspace(ctx, ws))
	var pg models.Playground
	if err := db.Where("workspace_id = ?", ws).First(&pg).Error; err != nil || pg.AssistantRSID != rsID {
		return nil
	}
	uris := make([]string, 0, len(PlaygroundSamples))
	for _, a := range PlaygroundSamples {
		uris = append(uris, a.ResourceURI(ws))
	}
	var ids []uuid.UUID
	db.Model(&models.ResourceServer{}).Where("workspace_id = ? AND resource_uri IN ?", ws, uris).Pluck("id", &ids)
	return ids
}
