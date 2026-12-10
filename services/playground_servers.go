package services

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/models"
)

// The MCP servers the Playground agent can work with: the built-in Notes
// server, and every MCP server in the workspace's Applications. For each one
// the Playground shows (and lets the admin change) the same things AuthSec
// checks for any agent: Sam's and Alex's role on it, the company rule for the
// agent, and whether the agent's registration with it is approved.
//
// Roles Sam and Alex get on a real app are ordinary role bindings marked
// {"playground":true}; Reset removes them with the people.

// ErrServerNotFound means the server isn't one the Playground agent may use.
var ErrServerNotFound = errors.New("MCP server not found")

// ServerRole is a role that grants scopes on a server.
type ServerRole struct {
	ID     string   `json:"id"`
	Name   string   `json:"name"`
	Scopes []string `json:"scopes"`
}

// PlaygroundServer is one MCP server as the Playground shows it.
type PlaygroundServer struct {
	ID      uuid.UUID `json:"id"`
	Name    string    `json:"name"`
	BuiltIn bool      `json:"built_in"`
	// Sample is the Playground's sample MCP server (a real app, in
	// Applications).
	Sample       bool              `json:"sample"`
	MCPURL       string            `json:"mcp_url"`
	ResourceURI  string            `json:"resource_uri"`
	Scopes       []string          `json:"scopes"`
	Roles        []ServerRole      `json:"roles"`
	People       map[string]string `json:"people"` // person -> role id, or "none"
	AgentAllowed bool              `json:"agent_allowed"`
	// Approval is the agent's registration with the server: approved,
	// pending_approval, revoked, or none (it hasn't connected yet).
	Approval string `json:"approval"`
	// Ready is false while the app is still being set up in Applications.
	Ready bool `json:"ready"`
}

// mcpURL is where a server's MCP endpoint answers.
func mcpURL(rs *models.ResourceServer) string {
	base := strings.TrimRight(rs.PublicBaseURL, "/")
	path := rs.ProtectedBasePath
	if path == "" {
		path = "/mcp"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	if strings.HasSuffix(base, path) {
		return base
	}
	return base + path
}

// serverFor loads a server the Playground agent may use: the Notes server or
// an MCP server of the workspace's Applications.
func (s *PlaygroundService) serverFor(ctx context.Context, pg *models.Playground, rsID uuid.UUID) (*models.ResourceServer, error) {
	var rs models.ResourceServer
	err := s.db.WithContext(ctx).Where("workspace_id = ? AND id = ?", pg.WorkspaceID, rsID).First(&rs).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrServerNotFound
	}
	if err != nil {
		return nil, err
	}
	if rs.ID == pg.NotesRSID {
		return &rs, nil
	}
	if rs.IsSandbox || rs.Managed || !rs.Active || rs.ApplicationType != "mcp_server" {
		return nil, ErrServerNotFound
	}
	return &rs, nil
}

// Servers lists the MCP servers the agent can use, Notes first.
func (s *PlaygroundService) Servers(ctx context.Context, pg *models.Playground) ([]PlaygroundServer, error) {
	db := s.db.WithContext(ctx)
	var notes models.ResourceServer
	if err := db.Where("workspace_id = ? AND id = ?", pg.WorkspaceID, pg.NotesRSID).First(&notes).Error; err != nil {
		return nil, fmt.Errorf("load Notes server: %w", err)
	}
	var others []models.ResourceServer
	if err := db.Where("workspace_id = ? AND application_type = 'mcp_server' AND active AND NOT is_sandbox AND NOT managed", pg.WorkspaceID).
		Order("name").Find(&others).Error; err != nil {
		return nil, fmt.Errorf("list MCP servers: %w", err)
	}
	// The sample servers first, in their own order.
	rank := func(rs models.ResourceServer) int {
		if PlaygroundExampleEnabled() {
			for i, a := range playgroundSamples {
				if a.resourceURI(pg.WorkspaceID) == rs.ResourceURI {
					return i
				}
			}
		}
		return len(playgroundSamples)
	}
	sort.SliceStable(others, func(i, j int) bool { return rank(others[i]) < rank(others[j]) })
	// The built-in Notes server only stands in while the real sample Notes
	// server isn't there (the guided tour still uses it either way).
	list := others
	if len(others) == 0 || rank(others[0]) != 0 {
		list = append([]models.ResourceServer{notes}, others...)
	}
	var agent models.MCPOAuthClient
	if err := db.Where("id = ?", pg.AgentClientID).First(&agent).Error; err != nil {
		return nil, fmt.Errorf("load agent: %w", err)
	}

	out := make([]PlaygroundServer, 0, len(list))
	for _, rs := range list {
		builtIn := rs.ID == pg.NotesRSID
		roles, err := s.serverRoles(ctx, pg.WorkspaceID, rs.ID)
		if err != nil {
			return nil, err
		}
		v := PlaygroundServer{
			ID:           rs.ID,
			Name:         rs.Name,
			BuiltIn:      builtIn,
			Sample:       isPlaygroundSampleURI(pg.WorkspaceID, rs.ResourceURI),
			MCPURL:       mcpURL(&rs),
			ResourceURI:  rs.ResourceURI,
			Scopes:       append([]string{}, rs.ScopesSupported...),
			Roles:        roles,
			People:       map[string]string{},
			AgentAllowed: s.agentAllowedOn(ctx, pg.WorkspaceID, rs.ID, agent.ClientID),
			Approval:     s.agentApproval(ctx, rs.ID, agent.ID),
			Ready:        builtIn || rs.State == "" || rs.State == "ready",
		}
		if v.BuiltIn {
			v.Name = "Notes"
		}
		for _, person := range []string{PlaygroundSam, PlaygroundAlex} {
			userID, _ := playgroundPersonID(pg, person)
			v.People[person] = s.personRoleOn(ctx, pg.WorkspaceID, userID, rs.ID, roles)
		}
		out = append(out, v)
	}
	return out, nil
}

// serverRoles lists the workspace roles that grant at least one of the
// server's scopes, with the scopes each grants there.
func (s *PlaygroundService) serverRoles(ctx context.Context, ws, rsID uuid.UUID) ([]ServerRole, error) {
	type row struct {
		ID    uuid.UUID
		Name  string
		Scope string
	}
	var rows []row
	err := s.db.WithContext(ctx).Table("roles ro").
		Select("ro.id AS id, ro.name AS name, os.scope_string AS scope").
		Joins("JOIN role_permissions rp ON rp.role_id = ro.id").
		Joins("JOIN oauth_scope_permissions osp ON osp.permission_id = rp.permission_id").
		Joins("JOIN oauth_scopes os ON os.id = osp.scope_id").
		Where("ro.workspace_id = ?", ws).
		// The app's own roles (its Roles tab): named rs-<app id>:<role>.
		Where("ro.name LIKE ?", fmt.Sprintf("rs-%s:%%", rsID)).
		Where("os.workspace_id = ? AND os.resource_server_id = ?", ws, rsID).
		Scan(&rows).Error
	if err != nil {
		return nil, fmt.Errorf("list roles: %w", err)
	}
	byID := map[uuid.UUID]*ServerRole{}
	var order []uuid.UUID
	for _, r := range rows {
		sr, ok := byID[r.ID]
		if !ok {
			sr = &ServerRole{ID: r.ID.String(), Name: playgroundRoleLabel(rsID, r.Name)}
			byID[r.ID] = sr
			order = append(order, r.ID)
		}
		if !containsString(sr.Scopes, r.Scope) {
			sr.Scopes = append(sr.Scopes, r.Scope)
		}
	}
	out := make([]ServerRole, 0, len(order))
	for _, id := range order {
		sort.Strings(byID[id].Scopes)
		out = append(out, *byID[id])
	}
	// Fewest scopes first: viewer before editor before admin.
	sort.SliceStable(out, func(i, j int) bool {
		if len(out[i].Scopes) != len(out[j].Scopes) {
			return len(out[i].Scopes) < len(out[j].Scopes)
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// playgroundRoleLabel shows the Notes roles by their short name ("viewer")
// rather than their stored one ("rs-<id>:viewer").
func playgroundRoleLabel(rsID uuid.UUID, name string) string {
	return strings.TrimPrefix(name, fmt.Sprintf("rs-%s:", rsID))
}

// personRoleOn returns the id of the role Sam or Alex holds on the server
// (the one granting the most there), or "none".
func (s *PlaygroundService) personRoleOn(ctx context.Context, ws, userID, rsID uuid.UUID, roles []ServerRole) string {
	var ids []uuid.UUID
	s.db.WithContext(ctx).Model(&models.RoleBinding{}).
		Where("workspace_id = ? AND user_id = ? AND scope_type = 'resource_server' AND scope_id = ?", ws, userID, rsID).
		Pluck("role_id", &ids)
	best, bestN := "none", -1
	for _, id := range ids {
		for _, r := range roles {
			if r.ID == id.String() && len(r.Scopes) > bestN {
				best, bestN = r.ID, len(r.Scopes)
			}
		}
	}
	return best
}

func (s *PlaygroundService) agentAllowedOn(ctx context.Context, ws, rsID uuid.UUID, agentClientID string) bool {
	var n int64
	s.db.WithContext(ctx).Model(&models.A2ABrokeringPolicy{}).
		Where("workspace_id = ? AND side = 'issuance' AND effect = 'deny' AND resource_server_id = ? AND client_id = ?", ws, rsID, agentClientID).
		Count(&n)
	return n == 0
}

func (s *PlaygroundService) agentApproval(ctx context.Context, rsID, agentID uuid.UUID) string {
	var statuses []string
	s.db.WithContext(ctx).Model(&models.ResourceServerClientRegistration{}).
		Where("resource_server_id = ? AND oauth_client_id = ?", rsID, agentID).
		Pluck("status", &statuses)
	if len(statuses) == 0 {
		return "none"
	}
	for _, st := range statuses {
		if st == models.ClientRegStatusApproved {
			return st
		}
	}
	return statuses[0]
}

// SetPersonServerRole gives Sam or Alex one of a server's roles, or none. It
// replaces whatever role they held on that server. Like every role change,
// AuthSec applies it on the next token check.
func (s *PlaygroundService) SetPersonServerRole(ctx context.Context, ws, rsID uuid.UUID, person, roleID string) error {
	pg, err := s.Get(ctx, ws)
	if err != nil {
		return err
	}
	rs, err := s.serverFor(ctx, pg, rsID)
	if err != nil {
		return err
	}
	userID, err := playgroundPersonID(pg, person)
	if err != nil {
		return err
	}
	var role *ServerRole
	if roleID != "none" {
		roles, err := s.serverRoles(ctx, ws, rs.ID)
		if err != nil {
			return err
		}
		for i := range roles {
			if roles[i].ID == roleID {
				role = &roles[i]
			}
		}
		if role == nil {
			return fmt.Errorf("that role doesn't grant anything on %s", rs.Name)
		}
	}
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("workspace_id = ? AND user_id = ? AND scope_type = 'resource_server' AND scope_id = ?", ws, userID, rs.ID).
			Delete(&models.RoleBinding{}).Error; err != nil {
			return err
		}
		if role == nil {
			return nil
		}
		var r models.RBACRole
		if err := tx.Where("id = ? AND (workspace_id = ? OR workspace_id IS NULL)", role.ID, ws).First(&r).Error; err != nil {
			return fmt.Errorf("find role: %w", err)
		}
		return s.bindRole(tx, ws, userID, r.ID, r.Name, rs.ID)
	})
}

// SetAgentAllowedOn sets the company rule for the built-in agent on one
// server: may it get ID-JAGs for it?
func (s *PlaygroundService) SetAgentAllowedOn(ctx context.Context, ws, rsID uuid.UUID, allowed bool) error {
	pg, err := s.Get(ctx, ws)
	if err != nil {
		return err
	}
	rs, err := s.serverFor(ctx, pg, rsID)
	if err != nil {
		return err
	}
	var agent models.MCPOAuthClient
	db := s.db.WithContext(ctx)
	if err := db.Where("id = ?", pg.AgentClientID).First(&agent).Error; err != nil {
		return err
	}
	if err := db.Where("workspace_id = ? AND side = 'issuance' AND resource_server_id = ? AND client_id = ?", ws, rs.ID, agent.ClientID).
		Delete(&models.A2ABrokeringPolicy{}).Error; err != nil {
		return err
	}
	if allowed {
		return nil
	}
	id, clientID := rs.ID, agent.ClientID
	return db.Create(&models.A2ABrokeringPolicy{ID: uuid.New(), WorkspaceID: ws, Side: "issuance", Effect: "deny", ClientID: &clientID, ResourceServerID: &id}).Error
}

// RegisterAgent registers the built-in agent with a server, as an agent does
// when it first connects. A new registration waits for an admin's approval.
func (s *PlaygroundService) RegisterAgent(ctx context.Context, ws, rsID uuid.UUID) (string, error) {
	pg, err := s.Get(ctx, ws)
	if err != nil {
		return "", err
	}
	rs, err := s.serverFor(ctx, pg, rsID)
	if err != nil {
		return "", err
	}
	if st := s.agentApproval(ctx, rs.ID, pg.AgentClientID); st != "none" {
		return st, nil
	}
	if _, err := s.authz.EnsureClientRegistration(rs.ID, pg.AgentClientID, ws, "prereg", models.ClientRegStatusPendingApproval); err != nil {
		return "", fmt.Errorf("register agent: %w", err)
	}
	return s.agentApproval(ctx, rs.ID, pg.AgentClientID), nil
}
