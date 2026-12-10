package services

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/big"
	"strings"
	"sync"
	"time"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/models"
	"github.com/authsec-ai/authsec/utils"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

// The Playground (PLAYGROUND_ENABLED) gives each workspace a sandbox to try
// AuthSec without building anything:
//
//   - Notes server: an MCP server hosted by AuthSec itself
//     (controllers/platform/playground_mcp_controller.go) with four tools,
//     three scopes and Viewer / Editor / Admin roles.
//   - Notes Assistant: the agent's own app. A test person signs in here once;
//     the agent then uses ID-JAG to reach the Notes server for them without a
//     second sign-in.
//   - Sam (Editor) and Alex (Viewer): test people with a password and no MFA,
//     on the reserved .invalid domain so no mail can reach anyone.
//   - The built-in agent: a confidential client that runs the ID-JAG flow
//     server-side (playground_run_service.go).
//
// Every row is marked is_sandbox (or lives in a playground_* table), so real
// lists and counts leave it out and Delete removes exactly what was created.

// Playground people.
const (
	PlaygroundSam  = "sam"
	PlaygroundAlex = "alex"
)

// Playground roles on the Notes server, weakest first.
var PlaygroundRoles = []string{"viewer", "editor", "admin"}

// PlaygroundScope is one Notes server scope.
type PlaygroundScope struct {
	Scope       string `json:"scope"`
	Label       string `json:"label"`
	Description string `json:"description"`
	Risk        string `json:"risk"`
}

// PlaygroundScopes are the Notes server's scopes.
var PlaygroundScopes = []PlaygroundScope{
	{Scope: "notes:read", Label: "Read notes", Description: "List notes and read them", Risk: "low"},
	{Scope: "notes:write", Label: "Write notes", Description: "Create notes", Risk: "medium"},
	{Scope: "notes:delete", Label: "Delete notes", Description: "Delete notes for good", Risk: "high"},
}

// playgroundRoleScopes is what each Notes role grants.
var playgroundRoleScopes = map[string][]string{
	"viewer": {"notes:read"},
	"editor": {"notes:read", "notes:write"},
	"admin":  {"notes:read", "notes:write", "notes:delete"},
}

// PlaygroundTool is one Notes server tool and the scope it needs by default.
type PlaygroundTool struct {
	Name        string          `json:"name"`
	Title       string          `json:"title"`
	Description string          `json:"description"`
	Scope       string          `json:"default_scope"`
	InputSchema json.RawMessage `json:"input_schema"`
}

// PlaygroundTools are the Notes server's tools.
var PlaygroundTools = []PlaygroundTool{
	{Name: "list_notes", Title: "List notes", Description: "Lists every note, newest first.", Scope: "notes:read",
		InputSchema: json.RawMessage(`{"type":"object","properties":{}}`)},
	{Name: "get_note", Title: "Read a note", Description: "Returns one note by its id.", Scope: "notes:read",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string","description":"The note id"}},"required":["id"]}`)},
	{Name: "create_note", Title: "Create a note", Description: "Creates a note with a title and a body.", Scope: "notes:write",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"title":{"type":"string"},"body":{"type":"string"}},"required":["title"]}`)},
	{Name: "delete_note", Title: "Delete a note", Description: "Deletes a note by its id. This can't be undone.", Scope: "notes:delete",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string","description":"The note id"}},"required":["id"]}`)},
}

// PlaygroundAssistantScope is what signing in to Notes Assistant grants.
const PlaygroundAssistantScope = "assistant:chat"

// PlaygroundMaxNotes caps the notes one workspace's Notes server holds.
const PlaygroundMaxNotes = 50

var (
	ErrPlaygroundDisabled = errors.New("playground is not enabled")
	ErrPlaygroundNotFound = errors.New("playground not found")
)

// PlaygroundNotesResourceURI is the Notes server's URL and token audience. It
// carries the workspace id because a resource URI must be unique.
func PlaygroundNotesResourceURI(ws uuid.UUID) string {
	return fmt.Sprintf("%s/playground/%s/notes/mcp", config.AppConfig.OAuthBaseURL(), ws)
}

// PlaygroundNotesMetadataURL is the Notes server's protected resource
// metadata (RFC 9728), named in every 401 challenge.
func PlaygroundNotesMetadataURL(ws uuid.UUID) string {
	return fmt.Sprintf("%s/playground/%s/notes/.well-known/oauth-protected-resource", config.AppConfig.OAuthBaseURL(), ws)
}

// PlaygroundAssistantResourceURI is the Notes Assistant app's resource URI.
func PlaygroundAssistantResourceURI(ws uuid.UUID) string {
	return fmt.Sprintf("%s/playground/%s/assistant", config.AppConfig.OAuthBaseURL(), ws)
}

// PlaygroundCallbackURL is the built-in agent's redirect URI.
func PlaygroundCallbackURL() string {
	return config.AppConfig.OAuthBaseURL() + "/authsec/playground/callback"
}

func playgroundEmail(person string) string { return person + "@playground.invalid" }

func playgroundRoleName(rsID uuid.UUID, role string) string {
	return fmt.Sprintf("rs-%s:%s", rsID, role)
}

// playgroundPermissionResource names the permission behind a Playground scope.
// It is unique to the Playground so Delete never touches a real app's rows.
func playgroundPermissionResource(scope string) string { return "playground-" + scope }

// PlaygroundService creates, reads and removes a workspace's Playground.
type PlaygroundService struct {
	db    *gorm.DB
	oauth *OAuthASService
	authz *AuthorizationContextService
}

func NewPlaygroundService(db *gorm.DB) *PlaygroundService {
	return &PlaygroundService{db: db, oauth: NewOAuthASService(db), authz: NewAuthorizationContextService(db)}
}

// PlaygroundEnabled reports whether the Playground is switched on.
func PlaygroundEnabled() bool {
	return config.AppConfig != nil && config.AppConfig.PlaygroundEnabled
}

// Get returns the workspace's Playground, or ErrPlaygroundNotFound.
func (s *PlaygroundService) Get(ctx context.Context, ws uuid.UUID) (*models.Playground, error) {
	var pg models.Playground
	err := s.db.WithContext(ctx).Where("workspace_id = ?", ws).First(&pg).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrPlaygroundNotFound
	}
	if err != nil {
		return nil, err
	}
	return &pg, nil
}

// PlaygroundAgentName is the sample agent's name in Agents and in apps'
// Connections tabs.
const PlaygroundAgentName = "Sample agent · Playground"

const playgroundAgentOldName = "Playground Notes Agent"

// Ensure returns the workspace's Playground, creating it first if needed.
func (s *PlaygroundService) Ensure(ctx context.Context, ws uuid.UUID) (*models.Playground, error) {
	if !PlaygroundEnabled() {
		return nil, ErrPlaygroundDisabled
	}
	pg, err := s.Get(ctx, ws)
	if err == nil {
		// Playgrounds made before the agent became a sample agent kept it
		// hidden, under its old name: show it, and name it as now.
		db := s.db.WithContext(ctx)
		db.Model(&models.MCPOAuthClient{}).Where("id = ? AND (is_sandbox OR client_name = ?)", pg.AgentClientID, playgroundAgentOldName).
			Updates(map[string]interface{}{"is_sandbox": false, "client_name": PlaygroundAgentName})
		db.Table("service_accounts").Where("workspace_id = ? AND oauth_client_id = ? AND name = ?", ws, pg.AgentClientID, playgroundAgentOldName).
			Update("name", PlaygroundAgentName)
		return pg, nil
	}
	if !errors.Is(err, ErrPlaygroundNotFound) {
		return nil, err
	}
	unlock, err := s.lock(ctx, ws)
	if err != nil {
		return nil, err
	}
	defer unlock()
	// Someone else may have made it while we waited for the lock.
	if pg, err := s.Get(ctx, ws); err == nil {
		return pg, nil
	}
	return s.Provision(ctx, ws)
}

// lock serialises Ensure and Reset for one workspace: sign-up provisions in
// the background while the console may already be asking for the
// Playground, and a failed Provision cleans up everything sandboxed in the
// workspace, so two at once would undo each other. A Postgres advisory lock
// (held on its own connection) covers every replica; elsewhere an in-process
// mutex does.
func (s *PlaygroundService) lock(ctx context.Context, ws uuid.UUID) (func(), error) {
	mu, _ := playgroundLocks.LoadOrStore(ws, &sync.Mutex{})
	mu.(*sync.Mutex).Lock()
	release := func() { mu.(*sync.Mutex).Unlock() }
	if s.db.Dialector.Name() != "postgres" {
		return release, nil
	}
	sqlDB, err := s.db.DB()
	if err != nil {
		release()
		return nil, err
	}
	conn, err := sqlDB.Conn(ctx)
	if err != nil {
		release()
		return nil, err
	}
	key := "playground:" + ws.String()
	if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_lock(hashtext($1))", key); err != nil { // TENANT-EXEMPT: lock key, no table
		conn.Close()
		release()
		return nil, err
	}
	return func() {
		_, _ = conn.ExecContext(context.Background(), "SELECT pg_advisory_unlock(hashtext($1))", key) // TENANT-EXEMPT: lock key, no table
		conn.Close()
		release()
	}, nil
}

var playgroundLocks sync.Map

// EnsurePlaygroundAfterSignup creates a new workspace's Playground in the
// background, with its sample MCP server and sample agent, so they are there
// from the start. Sign-up never waits for it or fails because of it; the
// Playground page calls Ensure again if this did not finish.
func EnsurePlaygroundAfterSignup(ws uuid.UUID) {
	if !PlaygroundEnabled() || config.DB == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		svc := NewPlaygroundService(config.DB)
		pg, err := svc.Ensure(ctx, ws)
		if err != nil {
			log.Printf("[PLAYGROUND] provisioning after sign-up failed workspace=%s: %v", ws, err)
			return
		}
		// The sample server's set-up is recorded against the workspace's
		// first admin; without one yet, the Playground page sets it up.
		var owner uuid.UUID
		// TENANT-EXEMPT: the workspace's own registry row (workspaces has no workspace_id).
		q := config.DB.WithContext(inWorkspace(ctx, ws)).Table("workspaces").Where("id = ?", ws)
		if err := q.Select("owner_user_id").Row().Scan(&owner); err != nil || owner == uuid.Nil {
			return
		}
		if err := svc.EnsureExamples(ctx, pg, owner); err != nil {
			log.Printf("[PLAYGROUND] sample MCP server after sign-up failed workspace=%s: %v", ws, err)
		}
	}()
}

// Reset puts the Playground back to how it started: everything is removed
// and created again (new passwords, notes, roles and agent).
func (s *PlaygroundService) Reset(ctx context.Context, ws uuid.UUID) (*models.Playground, error) {
	if !PlaygroundEnabled() {
		return nil, ErrPlaygroundDisabled
	}
	unlock, err := s.lock(ctx, ws)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := s.Delete(ctx, ws); err != nil {
		return nil, err
	}
	pg, err := s.Provision(ctx, ws)
	if err != nil {
		return nil, err
	}
	// The sample MCP servers stay (they are real apps); their notes and tasks
	// start over, the new Sam starts as their viewer again, and the new agent
	// has to be approved there again.
	for _, a := range PlaygroundSamples {
		rs, _ := s.PlaygroundSample(ctx, ws, a)
		if rs == nil {
			continue
		}
		if err := s.SeedSampleItems(ctx, ws, a); err != nil {
			log.Printf("[PLAYGROUND] reset %s: %v", a.Name, err)
		}
		var viewer models.RBACRole
		if s.db.WithContext(ctx).Where("workspace_id = ? AND name = ?", ws, fmt.Sprintf("rs-%s:viewer", rs.ID)).First(&viewer).Error == nil {
			if err := s.bindRole(s.db.WithContext(ctx), ws, pg.SamUserID, viewer.ID, viewer.Name, rs.ID); err != nil {
				log.Printf("[PLAYGROUND] %s role for Sam: %v", a.Name, err)
			}
		}
	}
	return pg, nil
}

// Provision creates the Playground. A failure part-way removes whatever was
// created, so a retry starts clean.
func (s *PlaygroundService) Provision(ctx context.Context, ws uuid.UUID) (pg *models.Playground, err error) {
	defer func() {
		if err != nil {
			if cleanupErr := s.Delete(context.Background(), ws); cleanupErr != nil {
				log.Printf("[PLAYGROUND] cleanup after failed provision workspace=%s: %v", ws, cleanupErr)
			}
		}
	}()
	db := s.db.WithContext(ctx)
	now := time.Now().UTC()

	notes, err := s.createRS(db, ws, "Playground · Notes", "mcp_server", PlaygroundNotesResourceURI(ws),
		fmt.Sprintf("%s/playground/%s/notes", config.AppConfig.OAuthBaseURL(), ws), "/mcp", scopeStrings(), now)
	if err != nil {
		return nil, err
	}
	assistant, err := s.createRS(db, ws, "Playground · Notes Assistant", "api_service", PlaygroundAssistantResourceURI(ws),
		PlaygroundAssistantResourceURI(ws), "/", []string{PlaygroundAssistantScope}, now)
	if err != nil {
		return nil, err
	}

	// Scopes, their permissions and the roles that bundle them.
	scopePerm := map[string]uuid.UUID{}
	for _, sc := range PlaygroundScopes {
		permID, err := s.createScope(db, ws, notes.ID, sc.Scope, sc.Label, sc.Description, sc.Risk)
		if err != nil {
			return nil, err
		}
		scopePerm[sc.Scope] = permID
	}
	assistantPerm, err := s.createScope(db, ws, assistant.ID, PlaygroundAssistantScope, "Use Notes Assistant", "Sign in to Notes Assistant and chat with it", "low")
	if err != nil {
		return nil, err
	}
	roleIDs := map[string]uuid.UUID{}
	for _, role := range PlaygroundRoles {
		var perms []uuid.UUID
		for _, sc := range playgroundRoleScopes[role] {
			perms = append(perms, scopePerm[sc])
		}
		id, err := s.createRole(db, ws, playgroundRoleName(notes.ID, role), "Playground Notes "+role, perms)
		if err != nil {
			return nil, err
		}
		roleIDs[role] = id
	}
	assistantRole, err := s.createRole(db, ws, playgroundRoleName(assistant.ID, "user"), "Playground Notes Assistant user", []uuid.UUID{assistantPerm})
	if err != nil {
		return nil, err
	}

	// Tools, each mapped to its default scope.
	if err := s.createTools(db, ws, notes.ID); err != nil {
		return nil, err
	}

	// Sam and Alex.
	samPassword, alexPassword := playgroundPassword(), playgroundPassword()
	samID, err := s.createPerson(db, ws, PlaygroundSam, "Sam (Playground)", samPassword, now)
	if err != nil {
		return nil, err
	}
	alexID, err := s.createPerson(db, ws, PlaygroundAlex, "Alex (Playground)", alexPassword, now)
	if err != nil {
		return nil, err
	}
	for _, b := range []struct {
		user, role, rs uuid.UUID
		roleName       string
	}{
		{samID, roleIDs["editor"], notes.ID, playgroundRoleName(notes.ID, "editor")},
		{alexID, roleIDs["viewer"], notes.ID, playgroundRoleName(notes.ID, "viewer")},
		{samID, assistantRole, assistant.ID, playgroundRoleName(assistant.ID, "user")},
		{alexID, assistantRole, assistant.ID, playgroundRoleName(assistant.ID, "user")},
	} {
		if err := s.bindRole(db, ws, b.user, b.role, b.roleName, b.rs); err != nil {
			return nil, err
		}
	}

	// The built-in agent: confidential, authorization_code for the sign-in
	// leg, token-exchange for ID-JAG, jwt-bearer to redeem it.
	clientIDStr, secret, err := s.oauth.RegisterAgentClient(ws, PlaygroundAgentName, []string{PlaygroundCallbackURL()})
	if err != nil {
		return nil, fmt.Errorf("register playground agent: %w", err)
	}
	var agent models.MCPOAuthClient
	if err := db.Where("client_id = ?", clientIDStr).First(&agent).Error; err != nil {
		return nil, fmt.Errorf("load playground agent: %w", err)
	}
	// The sample agent is a real agent: it shows in Agents, and apps list it
	// in their Connections tab like any other.
	if err := db.Model(&models.MCPOAuthClient{}).Where("id = ?", agent.ID).Updates(map[string]interface{}{
		"is_sandbox":  false,
		"grant_types": pq.StringArray{"authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:token-exchange", "urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"tags":        pq.StringArray{"agent", "playground"},
	}).Error; err != nil {
		return nil, fmt.Errorf("mark playground agent: %w", err)
	}
	for _, rsID := range []uuid.UUID{assistant.ID, notes.ID} {
		if _, err := s.authz.EnsureClientRegistration(rsID, agent.ID, ws, "dcr", models.ClientRegStatusApproved); err != nil {
			return nil, fmt.Errorf("approve playground agent: %w", err)
		}
	}

	if err := s.seedNotes(db, ws); err != nil {
		return nil, err
	}

	encSecret, err := utils.Encrypt(secret)
	if err != nil {
		return nil, fmt.Errorf("encrypt agent secret: %w", err)
	}
	encSam, err := utils.Encrypt(samPassword)
	if err != nil {
		return nil, err
	}
	encAlex, err := utils.Encrypt(alexPassword)
	if err != nil {
		return nil, err
	}
	pg = &models.Playground{
		WorkspaceID:   ws,
		NotesRSID:     notes.ID,
		AssistantRSID: assistant.ID,
		AgentClientID: agent.ID,
		AgentSecret:   encSecret,
		SamUserID:     samID,
		SamPassword:   encSam,
		AlexUserID:    alexID,
		AlexPassword:  encAlex,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if err := db.Create(pg).Error; err != nil {
		return nil, fmt.Errorf("store playground: %w", err)
	}
	log.Printf("[PLAYGROUND] provisioned workspace=%s notes=%s assistant=%s", ws, notes.ID, assistant.ID)
	return pg, nil
}

func scopeStrings() []string {
	out := make([]string, 0, len(PlaygroundScopes))
	for _, sc := range PlaygroundScopes {
		out = append(out, sc.Scope)
	}
	return out
}

func (s *PlaygroundService) createRS(db *gorm.DB, ws uuid.UUID, name, appType, resourceURI, baseURL, path string, scopes []string, now time.Time) (*models.ResourceServer, error) {
	rs := models.ResourceServer{
		WorkspaceID:       ws,
		Name:              name,
		ApplicationType:   appType,
		PublicBaseURL:     baseURL,
		ProtectedBasePath: path,
		ResourceURI:       resourceURI,
		ScopesSupported:   pq.StringArray(scopes),
		RegistrationModes: pq.StringArray{"dcr", "cimd", "prereg"},
		Active:            true,
		State:             models.RSStateReady,
		Status:            "ready",
		SetupCompletedAt:  &now,
		IsSandbox:         true,
		PRMSource:         "fetched",
	}
	if err := db.Create(&rs).Error; err != nil {
		return nil, fmt.Errorf("create %s: %w", name, err)
	}
	return &rs, nil
}

// createScope creates a scope and the permission behind it, and links them.
// It returns the permission id.
func (s *PlaygroundService) createScope(db *gorm.DB, ws, rsID uuid.UUID, scope, label, description, risk string) (uuid.UUID, error) {
	sc := models.OAuthScope{
		ID:               uuid.New(),
		WorkspaceID:      ws,
		ResourceServerID: &rsID,
		ScopeString:      scope,
		DisplayName:      label,
		Description:      description,
		RiskLevel:        risk,
		Source:           "manual",
	}
	if err := db.Create(&sc).Error; err != nil {
		return uuid.Nil, fmt.Errorf("create scope %s: %w", scope, err)
	}
	perm := models.RBACPermission{
		WorkspaceID: &ws,
		Resource:    playgroundPermissionResource(scope),
		Action:      "access",
		Description: "Playground scope: " + label,
	}
	if err := db.Where("workspace_id = ? AND resource = ? AND action = ?", ws, perm.Resource, perm.Action).
		FirstOrCreate(&perm).Error; err != nil {
		return uuid.Nil, fmt.Errorf("create permission %s: %w", scope, err)
	}
	if err := db.Create(&models.OAuthScopePermission{ScopeID: sc.ID, PermissionID: perm.ID}).Error; err != nil {
		return uuid.Nil, fmt.Errorf("link scope %s: %w", scope, err)
	}
	return perm.ID, nil
}

func (s *PlaygroundService) createRole(db *gorm.DB, ws uuid.UUID, name, description string, perms []uuid.UUID) (uuid.UUID, error) {
	role := models.RBACRole{WorkspaceID: &ws, Name: name, Description: description}
	if err := db.Create(&role).Error; err != nil {
		return uuid.Nil, fmt.Errorf("create role %s: %w", name, err)
	}
	for _, p := range perms {
		if err := db.Create(&models.RolePermission{RoleID: role.ID, PermissionID: p}).Error; err != nil {
			return uuid.Nil, fmt.Errorf("grant role %s: %w", name, err)
		}
	}
	return role.ID, nil
}

func (s *PlaygroundService) createTools(db *gorm.DB, ws, rsID uuid.UUID) error {
	var scopes []models.OAuthScope
	if err := db.Where("workspace_id = ? AND resource_server_id = ?", ws, rsID).Find(&scopes).Error; err != nil {
		return err
	}
	scopeID := map[string]uuid.UUID{}
	for _, sc := range scopes {
		scopeID[sc.ScopeString] = sc.ID
	}
	for _, t := range PlaygroundTools {
		tool := models.MCPTool{
			ID:               uuid.New(),
			WorkspaceID:      ws,
			ResourceServerID: rsID,
			Name:             t.Name,
			Title:            t.Title,
			Description:      t.Description,
			InputSchema:      t.InputSchema,
			Annotations:      json.RawMessage(`{}`),
			InventorySource:  models.InventorySourceManual,
			SuggestedScopes:  pq.StringArray{},
		}
		if err := db.Create(&tool).Error; err != nil {
			return fmt.Errorf("create tool %s: %w", t.Name, err)
		}
		if err := db.Create(&models.MCPToolScopeMap{ToolID: tool.ID, ScopeID: scopeID[t.Scope], AutoMatched: false, Source: models.ScopeMapSourceAdminOverride}).Error; err != nil {
			return fmt.Errorf("map tool %s: %w", t.Name, err)
		}
	}
	return nil
}

func (s *PlaygroundService) createPerson(db *gorm.DB, ws uuid.UUID, person, name, password string, now time.Time) (uuid.UUID, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return uuid.Nil, err
	}
	id := uuid.New()
	// last_login is set so the sign-in page does not treat the first sign-in
	// as a new account (no onboarding or MFA enrolment prompts).
	row := map[string]interface{}{
		"id":            id,
		"workspace_id":  ws,
		"email":         playgroundEmail(person),
		"username":      person + ".playground",
		"name":          name,
		"password_hash": string(hash),
		"provider":      "custom",
		"provider_id":   playgroundEmail(person),
		"active":        true,
		"mfa_enabled":   false,
		"last_login":    now,
		"is_sandbox":    true,
		"created_at":    now,
		"updated_at":    now,
	}
	if err := db.Table("users").Create(row).Error; err != nil {
		return uuid.Nil, fmt.Errorf("create %s: %w", person, err)
	}
	return id, nil
}

func (s *PlaygroundService) bindRole(db *gorm.DB, ws, userID, roleID uuid.UUID, roleName string, rsID uuid.UUID) error {
	scopeType := "resource_server"
	b := models.RoleBinding{
		ID:                 uuid.New(),
		WorkspaceID:        &ws,
		UserID:             &userID,
		RoleID:             roleID,
		RoleName:           roleName,
		ScopeType:          &scopeType,
		ScopeID:            &rsID,
		Conditions:         json.RawMessage(`{}`),
		AssignmentSource:   "manual",
		AssignmentMetadata: json.RawMessage(`{"playground":true}`),
	}
	if err := db.Create(&b).Error; err != nil {
		return fmt.Errorf("bind role %s: %w", roleName, err)
	}
	return nil
}

func (s *PlaygroundService) seedNotes(db *gorm.DB, ws uuid.UUID) error {
	if err := db.Where("workspace_id = ?", ws).Delete(&models.PlaygroundNote{}).Error; err != nil {
		return err
	}
	now := time.Now().UTC()
	seed := []models.PlaygroundNote{
		{ID: uuid.New(), WorkspaceID: ws, Title: "Welcome", Body: "This note lives on the Playground Notes server.", CreatedBy: playgroundEmail(PlaygroundSam), CreatedAt: now.Add(-time.Minute)},
		{ID: uuid.New(), WorkspaceID: ws, Title: "Team plan", Body: "Ship the Playground, then invite the team.", CreatedBy: playgroundEmail(PlaygroundAlex), CreatedAt: now},
	}
	return db.Create(&seed).Error
}

// Delete removes everything the Playground created in the workspace. It finds
// rows by their sandbox markers, so it also cleans up a half-finished
// provision that never wrote its playground row.
func (s *PlaygroundService) Delete(ctx context.Context, ws uuid.UUID) error {
	db := s.db.WithContext(ctx)

	var rsIDs []uuid.UUID
	if err := db.Model(&models.ResourceServer{}).Where("workspace_id = ? AND is_sandbox", ws).Pluck("id", &rsIDs).Error; err != nil {
		return fmt.Errorf("find playground apps: %w", err)
	}
	var userIDs []uuid.UUID
	if err := db.Table("users").Where("workspace_id = ? AND is_sandbox", ws).Pluck("id", &userIDs).Error; err != nil {
		return fmt.Errorf("find playground people: %w", err)
	}

	// Clients: the sample agent, and any agent connected only to the
	// Playground (an agent someone pointed at the Notes server).
	var clientIDs []uuid.UUID
	if err := db.Model(&models.MCPOAuthClient{}).Where("home_workspace_id = ? AND is_sandbox", ws).Pluck("id", &clientIDs).Error; err != nil {
		return fmt.Errorf("find playground agent: %w", err)
	}
	var pgRow models.Playground
	if db.Where("workspace_id = ?", ws).First(&pgRow).Error == nil {
		clientIDs = append(clientIDs, pgRow.AgentClientID)
	}
	if len(rsIDs) > 0 {
		var connected []uuid.UUID
		if err := db.Table("resource_server_client_registrations").
			Where("workspace_id = ? AND resource_server_id IN ?", ws, rsIDs).
			Where("oauth_client_id NOT IN (SELECT oauth_client_id FROM resource_server_client_registrations WHERE workspace_id = ? AND resource_server_id NOT IN ?)", ws, rsIDs). // TENANT-EXEMPT: bound to workspace_id = ?
			Pluck("oauth_client_id", &connected).Error; err != nil {
			return fmt.Errorf("find connected agents: %w", err)
		}
		clientIDs = append(clientIDs, connected...)
	}

	var roleIDs []uuid.UUID
	for _, rsID := range rsIDs {
		var ids []uuid.UUID
		if err := db.Model(&models.RBACRole{}).Where("workspace_id = ? AND name LIKE ?", ws, fmt.Sprintf("rs-%s:%%", rsID)).Pluck("id", &ids).Error; err != nil {
			return err
		}
		roleIDs = append(roleIDs, ids...)
	}

	err := db.Transaction(func(tx *gorm.DB) error {
		del := func(what string, q *gorm.DB, model interface{}) error {
			if err := q.Delete(model).Error; err != nil {
				return fmt.Errorf("delete %s: %w", what, err)
			}
			return nil
		}
		for _, t := range []interface{}{&models.PlaygroundRun{}, &models.PlaygroundCall{}, &models.PlaygroundNote{}, &models.Playground{}} {
			if err := del("playground rows", tx.Where("workspace_id = ?", ws), t); err != nil {
				return err
			}
		}
		if len(rsIDs) > 0 {
			var toolIDs, scopeIDs []uuid.UUID
			tx.Model(&models.MCPTool{}).Where("workspace_id = ? AND resource_server_id IN ?", ws, rsIDs).Pluck("id", &toolIDs)
			tx.Model(&models.OAuthScope{}).Where("workspace_id = ? AND resource_server_id IN ?", ws, rsIDs).Pluck("id", &scopeIDs)
			if len(toolIDs) > 0 {
				if err := del("tool scope map", tx.Where("tool_id IN ?", toolIDs), &models.MCPToolScopeMap{}); err != nil {
					return err
				}
			}
			if err := del("tools", tx.Where("workspace_id = ? AND resource_server_id IN ?", ws, rsIDs), &models.MCPTool{}); err != nil {
				return err
			}
			if len(scopeIDs) > 0 {
				if err := del("scope permissions", tx.Where("scope_id IN ?", scopeIDs), &models.OAuthScopePermission{}); err != nil {
					return err
				}
			}
			if err := del("scopes", tx.Where("workspace_id = ? AND resource_server_id IN ?", ws, rsIDs), &models.OAuthScope{}); err != nil {
				return err
			}
			for _, table := range []string{"a2a_brokering_policies", "oauth_consent_grants", "access_requests", "resource_server_access_policies", "resource_server_client_registrations"} {
				if err := tx.Table(table).Where("workspace_id = ? AND resource_server_id IN ?", ws, rsIDs).Delete(nil).Error; err != nil {
					return fmt.Errorf("delete %s: %w", table, err)
				}
			}
		}
		if len(roleIDs) > 0 {
			if err := del("role bindings", tx.Where("workspace_id = ? AND role_id IN ?", ws, roleIDs), &models.RoleBinding{}); err != nil {
				return err
			}
			if err := del("role permissions", tx.Where("role_id IN ?", roleIDs), &models.RolePermission{}); err != nil {
				return err
			}
			if err := del("roles", tx.Where("workspace_id = ? AND id IN ?", ws, roleIDs), &models.RBACRole{}); err != nil {
				return err
			}
		}
		if err := del("permissions", tx.Where("workspace_id = ? AND resource LIKE 'playground-%'", ws), &models.RBACPermission{}); err != nil {
			return err
		}
		// What the agent and the people left on the workspace's real MCP
		// servers: the company rules for the agent and the access requests
		// it filed for Sam and Alex.
		if len(clientIDs) > 0 {
			if err := tx.Table("a2a_brokering_policies").
				Where("workspace_id = ? AND client_id IN (SELECT client_id FROM mcp_oauth_clients WHERE id IN ?)", ws, clientIDs). // TENANT-EXEMPT: bound to workspace_id = ?
				Delete(nil).Error; err != nil {
				return fmt.Errorf("delete agent rules: %w", err)
			}
		}
		if len(userIDs) > 0 {
			if err := tx.Table("access_requests").Where("workspace_id = ? AND subject_type = 'user' AND subject_id IN ?", ws, userIDs).Delete(nil).Error; err != nil {
				return fmt.Errorf("delete access requests: %w", err)
			}
		}
		if len(userIDs) > 0 {
			if err := del("people's role bindings", tx.Where("workspace_id = ? AND user_id IN ?", ws, userIDs), &models.RoleBinding{}); err != nil {
				return err
			}
			if err := tx.Table("workspace_end_user_states").Where("workspace_id = ? AND user_id IN ?", ws, userIDs).Delete(nil).Error; err != nil {
				return fmt.Errorf("delete people's states: %w", err)
			}
			// Soft delete: other tables (sessions, audit) may still name them.
			// A soft-deleted user can never sign in, and the unique email
			// index ignores them, so a new Sam can be created.
			if err := tx.Table("users").Where("workspace_id = ? AND id IN ?", ws, userIDs).
				Updates(map[string]interface{}{"deleted_at": time.Now().UTC(), "active": false, "email": gorm.Expr("email || '.deleted.' || id::text"), "provider_id": nil}).Error; err != nil {
				return fmt.Errorf("delete people: %w", err)
			}
		}
		if len(rsIDs) > 0 {
			if err := del("apps", tx.Where("workspace_id = ? AND id IN ?", ws, rsIDs), &models.ResourceServer{}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}

	// Clients last: Hydra is outside the transaction.
	for _, id := range clientIDs {
		s.deleteClient(ctx, ws, id)
	}
	return nil
}

func (s *PlaygroundService) deleteClient(ctx context.Context, ws, id uuid.UUID) {
	db := s.db.WithContext(ctx)
	var client models.MCPOAuthClient
	if err := db.Where("id = ?", id).First(&client).Error; err != nil {
		return
	}
	if client.HomeWorkspaceID == nil || *client.HomeWorkspaceID != ws {
		return
	}
	if err := hydraAdminDeleteClient(client.HydraClientID); err != nil {
		log.Printf("[PLAYGROUND] delete hydra client %s: %v", client.ClientID, err)
	}
	db.Where("client_id = ?", id).Delete(&models.OAuthClientSecret{})
	db.Table("service_accounts").Where("workspace_id = ? AND oauth_client_id = ?", ws, id).Delete(nil)
	db.Table("resource_server_client_registrations").Where("workspace_id = ? AND oauth_client_id = ?", ws, id).Delete(nil)
	if err := db.Where("id = ?", id).Delete(&models.MCPOAuthClient{}).Error; err != nil {
		// Something else still names it; leave it out of lists instead.
		db.Model(&models.MCPOAuthClient{}).Where("id = ?", id).Update("is_sandbox", true)
		log.Printf("[PLAYGROUND] delete client %s: %v", client.ClientID, err)
	}
}

const playgroundPasswordAlphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// playgroundPassword returns a 16-character password that is easy to read
// back from the screen (no 0/O or 1/l/I).
func playgroundPassword() string {
	var b strings.Builder
	for i := 0; i < 16; i++ {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(playgroundPasswordAlphabet))))
		if err != nil {
			panic(err)
		}
		b.WriteByte(playgroundPasswordAlphabet[n.Int64()])
	}
	return b.String()
}

// PlaygroundToolScopes returns, for each Notes tool, the scopes it needs right
// now (the admin_override mappings; the console can change them).
func (s *PlaygroundService) PlaygroundToolScopes(ctx context.Context, ws, notesRSID uuid.UUID) (map[string][]string, error) {
	type row struct {
		Name  string
		Scope *string
	}
	var rows []row
	err := s.db.WithContext(ctx).
		Table("mcp_tools t").
		Select("t.name AS name, os.scope_string AS scope").
		Joins("LEFT JOIN mcp_tool_scope_map m ON m.tool_id = t.id AND m.source = ?", models.ScopeMapSourceAdminOverride).
		Joins("LEFT JOIN oauth_scopes os ON os.id = m.scope_id").
		Where("t.workspace_id = ? AND t.resource_server_id = ?", ws, notesRSID).
		Scan(&rows).Error
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, r := range rows {
		if _, ok := out[r.Name]; !ok {
			out[r.Name] = []string{}
		}
		if r.Scope != nil && *r.Scope != "" {
			out[r.Name] = append(out[r.Name], *r.Scope)
		}
	}
	return out, nil
}

// PersonName returns "sam" or "alex" for a Playground person's user id, or "".
func (pg *PlaygroundPeople) PersonName(userID string) string {
	switch userID {
	case pg.Sam.String():
		return PlaygroundSam
	case pg.Alex.String():
		return PlaygroundAlex
	}
	return ""
}

// PlaygroundPeople maps the two test people to their user ids.
type PlaygroundPeople struct{ Sam, Alex uuid.UUID }

// People returns the Playground's test people.
func People(pg *models.Playground) *PlaygroundPeople {
	return &PlaygroundPeople{Sam: pg.SamUserID, Alex: pg.AlexUserID}
}

// ── Free-play levers ─────────────────────────────────────────────────────

// SetPersonRole gives Sam or Alex a Notes role ("viewer", "editor", "admin"),
// or none. It takes effect on the next call: AuthSec re-checks the role every
// time a token is used.
func (s *PlaygroundService) SetPersonRole(ctx context.Context, ws uuid.UUID, person, role string) error {
	pg, err := s.Get(ctx, ws)
	if err != nil {
		return err
	}
	userID, err := playgroundPersonID(pg, person)
	if err != nil {
		return err
	}
	if role != "none" {
		if _, ok := playgroundRoleScopes[role]; !ok {
			return fmt.Errorf("role must be viewer, editor, admin or none")
		}
	}
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("workspace_id = ? AND user_id = ? AND scope_type = 'resource_server' AND scope_id = ?", ws, userID, pg.NotesRSID).
			Delete(&models.RoleBinding{}).Error; err != nil {
			return err
		}
		if role == "none" {
			return nil
		}
		var r models.RBACRole
		name := playgroundRoleName(pg.NotesRSID, role)
		if err := tx.Where("workspace_id = ? AND name = ?", ws, name).First(&r).Error; err != nil {
			return fmt.Errorf("find role %s: %w", role, err)
		}
		return s.bindRole(tx, ws, userID, r.ID, name, pg.NotesRSID)
	})
}

// PersonRole returns Sam's or Alex's Notes role, or "none".
func (s *PlaygroundService) PersonRole(ctx context.Context, pg *models.Playground, userID uuid.UUID) string {
	var names []string
	s.db.WithContext(ctx).Model(&models.RoleBinding{}).
		Where("workspace_id = ? AND user_id = ? AND scope_type = 'resource_server' AND scope_id = ?", pg.WorkspaceID, userID, pg.NotesRSID).
		Pluck("role_name", &names)
	best := "none"
	for _, n := range names {
		for i, r := range PlaygroundRoles {
			if n == playgroundRoleName(pg.NotesRSID, r) && (best == "none" || i > indexOf(PlaygroundRoles, best)) {
				best = r
			}
		}
	}
	return best
}

func playgroundPersonID(pg *models.Playground, person string) (uuid.UUID, error) {
	switch person {
	case PlaygroundSam:
		return pg.SamUserID, nil
	case PlaygroundAlex:
		return pg.AlexUserID, nil
	}
	return uuid.Nil, fmt.Errorf("person must be sam or alex")
}

// SetToolScope changes which scope a Notes tool needs ("" for none: then
// nobody can call it).
func (s *PlaygroundService) SetToolScope(ctx context.Context, ws uuid.UUID, tool, scope string) error {
	pg, err := s.Get(ctx, ws)
	if err != nil {
		return err
	}
	db := s.db.WithContext(ctx)
	var t models.MCPTool
	if err := db.Where("workspace_id = ? AND resource_server_id = ? AND name = ?", ws, pg.NotesRSID, tool).First(&t).Error; err != nil {
		return fmt.Errorf("unknown tool %q", tool)
	}
	var scopeID uuid.UUID
	if scope != "" {
		var sc models.OAuthScope
		if err := db.Where("workspace_id = ? AND resource_server_id = ? AND scope_string = ?", ws, pg.NotesRSID, scope).First(&sc).Error; err != nil {
			return fmt.Errorf("unknown scope %q", scope)
		}
		scopeID = sc.ID
	}
	return db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("tool_id = ?", t.ID).Delete(&models.MCPToolScopeMap{}).Error; err != nil {
			return err
		}
		if scopeID == uuid.Nil {
			return nil
		}
		return tx.Create(&models.MCPToolScopeMap{ToolID: t.ID, ScopeID: scopeID, AutoMatched: false, Source: models.ScopeMapSourceAdminOverride}).Error
	})
}

// AgentAllowed reports whether the company rule lets the built-in agent get
// ID-JAGs for the Notes server.
func (s *PlaygroundService) AgentAllowed(ctx context.Context, pg *models.Playground, agentClientID string) bool {
	var n int64
	s.db.WithContext(ctx).Model(&models.A2ABrokeringPolicy{}).
		Where("workspace_id = ? AND side = 'issuance' AND effect = 'deny' AND resource_server_id = ? AND client_id = ?", pg.WorkspaceID, pg.NotesRSID, agentClientID).
		Count(&n)
	return n == 0
}

// SetAgentAllowed sets the company rule: may the built-in agent get ID-JAGs
// for the Notes server? It is an issuance brokering policy, the same rule a
// company admin uses to say which agent may reach which app.
func (s *PlaygroundService) SetAgentAllowed(ctx context.Context, ws uuid.UUID, allowed bool) error {
	pg, err := s.Get(ctx, ws)
	if err != nil {
		return err
	}
	var agent models.MCPOAuthClient
	db := s.db.WithContext(ctx)
	if err := db.Where("id = ?", pg.AgentClientID).First(&agent).Error; err != nil {
		return err
	}
	if err := db.Where("workspace_id = ? AND side = 'issuance' AND resource_server_id = ? AND client_id = ?", ws, pg.NotesRSID, agent.ClientID).
		Delete(&models.A2ABrokeringPolicy{}).Error; err != nil {
		return err
	}
	if allowed {
		return nil
	}
	rsID, clientID := pg.NotesRSID, agent.ClientID
	return db.Create(&models.A2ABrokeringPolicy{ID: uuid.New(), WorkspaceID: ws, Side: "issuance", Effect: "deny", ClientID: &clientID, ResourceServerID: &rsID}).Error
}

// ConnectedAgent is an outside agent that connected to the Notes server.
type ConnectedAgent struct {
	ClientID     string    `json:"client_id"`
	Name         string    `json:"name"`
	Status       string    `json:"status"`
	RegisteredAt time.Time `json:"registered_at"`
}

// ConnectedAgents lists the outside agents that asked for the Notes server.
func (s *PlaygroundService) ConnectedAgents(ctx context.Context, pg *models.Playground) ([]ConnectedAgent, error) {
	var regs []models.ResourceServerClientRegistration
	if err := s.db.WithContext(ctx).Where("workspace_id = ? AND resource_server_id = ? AND oauth_client_id <> ?", pg.WorkspaceID, pg.NotesRSID, pg.AgentClientID).
		Order("created_at DESC").Find(&regs).Error; err != nil {
		return nil, err
	}
	out := make([]ConnectedAgent, 0, len(regs))
	for _, r := range regs {
		var cl models.MCPOAuthClient
		if err := s.db.WithContext(ctx).Where("id = ?", r.OAuthClientID).First(&cl).Error; err != nil {
			continue
		}
		name := cl.ClientName
		if name == "" {
			name = "Unnamed agent"
		}
		out = append(out, ConnectedAgent{ClientID: cl.ClientID, Name: name, Status: r.Status, RegisteredAt: r.CreatedAt})
	}
	return out, nil
}

// SetConnectedAgent approves an outside agent for the Notes server, or
// removes it (it can ask again).
func (s *PlaygroundService) SetConnectedAgent(ctx context.Context, ws uuid.UUID, clientID string, approve bool) error {
	pg, err := s.Get(ctx, ws)
	if err != nil {
		return err
	}
	db := s.db.WithContext(ctx)
	var cl models.MCPOAuthClient
	if err := db.Where("client_id = ?", clientID).First(&cl).Error; err != nil {
		return fmt.Errorf("unknown agent")
	}
	q := db.Model(&models.ResourceServerClientRegistration{}).Where("workspace_id = ? AND resource_server_id = ? AND oauth_client_id = ?", ws, pg.NotesRSID, cl.ID)
	if approve {
		res := q.Update("status", models.ClientRegStatusApproved)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return fmt.Errorf("unknown agent")
		}
		return nil
	}
	return db.Where("workspace_id = ? AND resource_server_id = ? AND oauth_client_id = ?", ws, pg.NotesRSID, cl.ID).
		Delete(&models.ResourceServerClientRegistration{}).Error
}

// Activity returns the latest calls to the Notes server.
func (s *PlaygroundService) Activity(ctx context.Context, ws uuid.UUID, limit int) ([]models.PlaygroundCall, error) {
	var calls []models.PlaygroundCall
	err := s.db.WithContext(ctx).Where("workspace_id = ?", ws).Order("at DESC").Limit(limit).Find(&calls).Error
	return calls, err
}

// Notes returns the Notes server's notes, newest first.
func (s *PlaygroundService) Notes(ctx context.Context, ws uuid.UUID) ([]models.PlaygroundNote, error) {
	var notes []models.PlaygroundNote
	err := s.db.WithContext(ctx).Where("workspace_id = ?", ws).Order("created_at DESC").Limit(PlaygroundMaxNotes).Find(&notes).Error
	return notes, err
}

// PlaygroundPerson is a test person as the console sees them.
type PlaygroundPerson struct {
	Person   string `json:"person"`
	Name     string `json:"name"`
	Email    string `json:"email"`
	Password string `json:"password"`
	Role     string `json:"role"`
}

// PeopleView returns Sam and Alex with their passwords and current roles.
func (s *PlaygroundService) PeopleView(ctx context.Context, pg *models.Playground) []PlaygroundPerson {
	out := []PlaygroundPerson{}
	for _, p := range []struct {
		person, name, enc string
		id                uuid.UUID
	}{
		{PlaygroundSam, "Sam", pg.SamPassword, pg.SamUserID},
		{PlaygroundAlex, "Alex", pg.AlexPassword, pg.AlexUserID},
	} {
		pw, _ := utils.Decrypt(p.enc)
		out = append(out, PlaygroundPerson{Person: p.person, Name: p.name, Email: playgroundEmail(p.person), Password: pw, Role: s.PersonRole(ctx, pg, p.id)})
	}
	return out
}

// PlaygroundRoleScopes returns the scopes a Notes role grants.
func PlaygroundRoleScopes(role string) []string { return playgroundRoleScopes[role] }

// NotPlaygroundRoleSQL is a condition on the roles table that leaves out the
// Playground's roles (named "rs-<sandbox app id>:<role>"), for the
// workspace's own role lists.
const NotPlaygroundRoleSQL = "NOT EXISTS (SELECT 1 FROM resource_servers sbx WHERE sbx.workspace_id = roles.workspace_id AND sbx.is_sandbox AND roles.name LIKE 'rs-' || CAST(sbx.id AS TEXT) || ':%')" // TENANT-EXEMPT: bound to roles.workspace_id
