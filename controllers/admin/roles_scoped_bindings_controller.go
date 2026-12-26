package admin

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/controllers/shared"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/middlewares"
	"github.com/authsec-ai/authsec/models"
	"github.com/authsec-ai/authsec/services"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

// RolesScopedBindingsController manages roles, permissions linkage, and bindings for both admin (primary DB) and end-user (tenant DB) contexts.
type RolesScopedBindingsController struct{}

func NewRolesScopedBindingsController() *RolesScopedBindingsController {
	return &RolesScopedBindingsController{}
}

// CreateRoleRequest represents the payload for creating a role.
type CreateRoleRequest struct {
	Name              string   `json:"name" binding:"required"`
	Description       string   `json:"description"`
	PermissionIDs     []string `json:"permission_ids"`
	PermissionStrings []string `json:"permission_strings"`
}

// CreateRoleResponse represents the response for creating or updating a role.
type CreateRoleResponse struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	PermissionsCount int    `json:"permissions_count"`
}

// RoleDetail is the full role response including all permissions.
type RoleDetail struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Description   string   `json:"description"`
	Permissions   []string `json:"permissions"`
	GrantedScopes []string `json:"granted_scopes,omitempty"`
	UserIDs       []string `json:"user_ids,omitempty"`
	Usernames     []string `json:"usernames,omitempty"`
}

// RoleListItem enriches a listed role with counts and user details.
type RoleListItem struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	Description      string   `json:"description"`
	UsersAssigned    int64    `json:"users_assigned"`
	PermissionsCount int      `json:"permissions_count"`
	UserIDs          []string `json:"user_ids,omitempty"`
	Usernames        []string `json:"usernames,omitempty"`
}

// BindingRequest represents the payload for role assignment.
// Exactly one of UserID, GroupID, or ServiceAccountID must be non-empty.
type BindingRequest struct {
	UserID           string        `json:"user_id"`
	GroupID          string        `json:"group_id"`
	ServiceAccountID string        `json:"service_account_id"`
	RoleID           string        `json:"role_id" binding:"required"`
	Scope            *BindingScope `json:"scope,omitempty"`
	// Conditions can include metadata such as {"mfa_required": true}
	Conditions map[string]interface{} `json:"conditions"`
}

// BindingScope represents scope information for a role assignment.
// Use "*" for both type and id to indicate tenant-wide (no specific scope).
// The scope_id does NOT reference the scopes table - it's a pointer to any external resource.
type BindingScope struct {
	Type string `json:"type"` // e.g. "project", "organization", or "*" for tenant-wide
	ID   string `json:"id"`   // UUID of the resource or "*" for tenant-wide
}

// BindingResponse represents the response for a role binding creation.
type BindingResponse struct {
	ID               string `json:"id"`
	Status           string `json:"status"`
	ScopeDescription string `json:"scope_description"`
	RoleName         string `json:"role_name,omitempty"`
}

// RoleBindingListItem represents a single role binding in the list response.
type RoleBindingListItem struct {
	ID               string                 `json:"id"`
	UserID           string                 `json:"user_id,omitempty"`
	Username         string                 `json:"username,omitempty"`
	Email            string                 `json:"email,omitempty"`
	ServiceAccountID string                 `json:"service_account_id,omitempty"`
	RoleID           string                 `json:"role_id"`
	RoleName         string                 `json:"role_name"`
	ScopeType        string                 `json:"scope_type,omitempty"`
	ScopeID          string                 `json:"scope_id,omitempty"`
	User             map[string]string      `json:"user,omitempty"`
	Role             map[string]string      `json:"role,omitempty"`
	Application      map[string]string      `json:"application,omitempty"`
	Source           string                 `json:"source,omitempty"`
	Conditions       map[string]interface{} `json:"conditions,omitempty"`
	CreatedAt        string                 `json:"created_at"`
	ExpiresAt        string                 `json:"expires_at,omitempty"`
}

func applicationRoleLabelForAdmin(roleName string) string {
	if idx := strings.LastIndex(roleName, ":"); idx >= 0 && idx < len(roleName)-1 {
		raw := roleName[idx+1:]
		parts := strings.FieldsFunc(raw, func(r rune) bool {
			return r == '-' || r == '_' || r == ':'
		})
		for i, part := range parts {
			if part == "" {
				continue
			}
			parts[i] = strings.ToUpper(part[:1]) + part[1:]
		}
		label := strings.Join(parts, " ")
		if strings.TrimSpace(label) != "" {
			return label
		}
	}
	return roleName
}

// --- Admin endpoints (primary DB) ---

// CreateRoleCompositeAdmin godoc
// @Summary Create Role (Admin)
// @Description Uses the primary admin database. Transaction: 1) insert into roles, 2) insert into role_permissions with provided permission_ids/permission_strings.
// @Tags RBAC: Roles & Bindings
// @Accept json
// @Produce json
// @Security BearerAuth
// @Param input body CreateRoleRequest true "Role creation payload (name, description, permission_ids[] and/or permission_strings[] resource:action; mapped into role_permissions)"
// @Success 200 {object} CreateRoleResponse "Created role with ID and permissions count"
// @Failure 400 {object} map[string]string
// @Failure 401 {object} map[string]string
// @Failure 500 {object} map[string]string
// @Router /uflow/admin/roles [post]
func (rc *RolesScopedBindingsController) CreateRoleCompositeAdmin(c *gin.Context) {
	workspaceID, err := shared.ResolveWorkspaceIDFromTokenPtr(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	rc.createRole(c, config.DB, services.NewRBACService(config.DB), *workspaceID, true)
}

// ListRolesAdmin godoc
// @Summary List Roles (Admin)
// @Description Uses the primary admin database. Returns role summary (id, name, description, permissions_count, users_assigned, user_ids/usernames). Optional filters: resource, role_id, user_id. For full permission details, call GET /uflow/admin/roles/{role_id}. Optional grouping by role_id or user_id via query params.
// @Tags RBAC: Roles & Bindings
// @Produce json
// @Security BearerAuth
// @Param resource query string false "Filter by resource"
// @Param role_id query string false "Filter by role_id"
// @Param user_id query string false "Filter by user_id"
// @Param group_by query string false "Group results by 'role_id' or 'user_id'"
// @Success 200 {array} RoleListItem
// @Failure 401 {object} map[string]string
// @Failure 500 {object} map[string]string
// @Router /uflow/admin/roles [get]
func (rc *RolesScopedBindingsController) ListRolesAdmin(c *gin.Context) {
	workspaceID, err := shared.ResolveWorkspaceIDFromTokenPtr(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	rc.listRoles(c, config.DB, *workspaceID)
}

// GetRoleAdmin godoc
// @Summary Get Role (Admin)
// @Description Uses the primary admin database. Returns full role details including all permissions.
// @Tags RBAC: Roles & Bindings
// @Produce json
// @Security BearerAuth
// @Param role_id path string true "Role ID (UUID)"
// @Success 200 {object} RoleDetail
// @Failure 400 {object} map[string]string
// @Failure 401 {object} map[string]string
// @Failure 404 {object} map[string]string
// @Failure 500 {object} map[string]string
// @Router /uflow/admin/roles/{role_id} [get]
func (rc *RolesScopedBindingsController) GetRoleAdmin(c *gin.Context) {
	workspaceID, err := shared.ResolveWorkspaceIDFromTokenPtr(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	rc.getRole(c, config.DB, *workspaceID)
}

func (rc *RolesScopedBindingsController) getRole(c *gin.Context, db *gorm.DB, workspaceID uuid.UUID) {
	roleIDStr := c.Param("role_id")
	roleID, err := uuid.Parse(roleIDStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid Role ID format"})
		return
	}

	// Frontend may pass the tenant ID as the path param expecting a list of roles for that tenant.
	if roleID == workspaceID {
		rc.listRoles(c, db, workspaceID)
		return
	}

	freshDB := db.Session(&gorm.Session{NewDB: true})

	var role models.RBACRole
	if err := freshDB.Where("id = ? AND workspace_id = ?", roleID, workspaceID).First(&role).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Role not found"})
		return
	}

	type permRow struct {
		Resource string
		Action   string
	}
	var permRows []permRow
	freshDB.Table("role_permissions rp").
		Select("p.resource, p.action").
		Joins("JOIN permissions p ON rp.permission_id = p.id").
		Where("rp.role_id = ? AND p.workspace_id = ?", roleID, workspaceID).
		Find(&permRows)

	permissions := make([]string, 0, len(permRows))
	for _, p := range permRows {
		permissions = append(permissions, p.Resource+":"+p.Action)
	}

	type scopeRow struct {
		ScopeString string
	}
	var scopeRows []scopeRow
	freshDB.Table("role_permissions rp").
		Select("DISTINCT os.scope_string").
		Joins("JOIN oauth_scope_permissions osp ON rp.permission_id = osp.permission_id").
		Joins("JOIN oauth_scopes os ON osp.scope_id = os.id").
		Where("rp.role_id = ? AND os.workspace_id = ?", roleID, workspaceID).
		Order("os.scope_string ASC").
		Find(&scopeRows)

	grantedScopes := make([]string, 0, len(scopeRows))
	for _, s := range scopeRows {
		grantedScopes = append(grantedScopes, s.ScopeString)
	}

	type userRow struct {
		UserID   uuid.UUID
		Username string
	}
	var userRows []userRow
	freshDB.Table("role_bindings rb").
		Select("DISTINCT rb.user_id, COALESCE(u.username, '') AS username").
		Joins("LEFT JOIN users u ON rb.user_id = u.id").
		Where("rb.role_id = ? AND rb.workspace_id = ? AND rb.user_id IS NOT NULL", roleID, workspaceID).
		Scan(&userRows)

	userIDs := make([]string, 0, len(userRows))
	usernames := make([]string, 0, len(userRows))
	for _, u := range userRows {
		userIDs = append(userIDs, u.UserID.String())
		if u.Username != "" {
			usernames = append(usernames, u.Username)
		}
	}

	c.JSON(http.StatusOK, RoleDetail{
		ID:            role.ID.String(),
		Name:          role.Name,
		Description:   role.Description,
		Permissions:   permissions,
		GrantedScopes: grantedScopes,
		UserIDs:       userIDs,
		Usernames:     usernames,
	})
}

// UpdateRoleCompositeAdmin godoc
// @Summary Update Role (Admin)
// @Description Uses the primary admin database. Transaction: update role then replace role_permissions.
// @Tags RBAC: Roles & Bindings
// @Accept json
// @Produce json
// @Param role_id path string true "Role ID (UUID)"
// @Param input body CreateRoleRequest true "Role update payload"
// @Success 200 {object} CreateRoleResponse
// @Failure 400 {object} map[string]string
// @Failure 401 {object} map[string]string
// @Failure 404 {object} map[string]string
// @Failure 500 {object} map[string]string
// @Router /uflow/admin/roles/{role_id} [put]
func (rc *RolesScopedBindingsController) UpdateRoleCompositeAdmin(c *gin.Context) {
	workspaceID, err := shared.ResolveWorkspaceIDFromTokenPtr(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	rc.updateRole(c, config.DB, *workspaceID)
}

// DeleteRoleAdmin godoc
// @Summary Delete Role (Admin)
// @Description Uses the primary admin database. Deletes a role and all its permission mappings.
// @Tags RBAC: Roles & Bindings
// @Produce json
// @Param role_id path string true "Role ID (UUID)"
// @Success 200 {object} map[string]string "Role deleted successfully"
// @Failure 400 {object} map[string]string "Invalid role ID"
// @Failure 401 {object} map[string]string "Unauthorized"
// @Failure 404 {object} map[string]string "Role not found"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /uflow/admin/roles/{role_id} [delete]
func (rc *RolesScopedBindingsController) DeleteRoleAdmin(c *gin.Context) {
	workspaceID, err := shared.ResolveWorkspaceIDFromTokenPtr(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	rc.deleteRole(c, config.DB, *workspaceID)
}

// DeleteRoleBindingAdmin removes a single role binding by id. Phase H-6: this is
// the previously-missing handler that the UI's "Revoke" button on the Effective
// Access drawer was calling and 404-ing on. After the binding is gone, Phase H-5
// kicks in to invalidate any access tokens the affected user still holds.
//
// Self-lockout guard: refuses to delete a binding if (a) the binding belongs to
// the requesting operator AND (b) the binding's role is the admin role for this
// workspace. Without the guard, an operator can demote themselves into a state
// where no one (including them) can re-promote. The handler returns 409 with a
// clear message instructing them to transfer ownership first.
//
// @Summary Delete a role binding
// @Description Removes a single role binding by id. Refuses to remove the requester's own admin binding (self-lockout protection). Triggers token revocation for the affected user via Phase H-5.
// @Tags RBAC: Roles & Bindings
// @Produce json
// @Security BearerAuth
// @Param binding_id path string true "Role binding UUID"
// @Success 200 {object} map[string]interface{}
// @Failure 400 {object} map[string]string
// @Failure 401 {object} map[string]string
// @Failure 404 {object} map[string]string
// @Failure 409 {object} map[string]string "Refuses self-lockout"
// @Failure 500 {object} map[string]string
// @Router /uflow/admin/bindings/{binding_id} [delete]
func (rc *RolesScopedBindingsController) DeleteRoleBindingAdmin(c *gin.Context) {
	workspaceIDPtr, err := shared.ResolveWorkspaceIDFromTokenPtr(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	workspaceID := *workspaceIDPtr

	bindingID, err := uuid.Parse(c.Param("binding_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid binding_id"})
		return
	}

	// Read the binding before deletion: we need the user_id for revocation,
	// and we need (user_id, role.name, workspace_id) for the self-lockout check.
	type bindingRow struct {
		UserID      *uuid.UUID
		RoleID      uuid.UUID
		RoleName    string
		WorkspaceID uuid.UUID
	}
	var row bindingRow
	err = config.DB.Raw(`
		SELECT rb.user_id, rb.role_id, COALESCE(r.name, '') AS role_name, rb.workspace_id
		  FROM role_bindings rb
		  LEFT JOIN roles r ON r.id = rb.role_id
		 WHERE rb.id = ? AND rb.workspace_id = ?`,
		bindingID, workspaceID).Scan(&row).Error
	if err != nil || row.RoleID == uuid.Nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "binding not found"})
		return
	}

	// Self-lockout guard. The operator's user_id comes from the same auth
	// middleware that resolved the workspace; we use the existing helper.
	requesterID := getUserIDFromRequest(c)
	if requesterID != nil && row.UserID != nil && *requesterID == *row.UserID {
		// Operator is removing their own binding. Only blocked if it's the
		// admin role — losing a non-admin binding is harmless. Match by
		// lowercased name to tolerate "admin" / "Admin" / "ADMIN" variants.
		if strings.EqualFold(row.RoleName, "admin") {
			c.JSON(http.StatusConflict, gin.H{
				"error":   "self_lockout_refused",
				"message": "you cannot remove your own admin binding — transfer ownership to another operator first",
			})
			return
		}
	}

	// Delete. We don't wrap in a transaction since this is a single-row delete;
	// if it 0-affects, the binding was already gone (likely a double-click in the UI).
	res := config.DB.Where("id = ? AND workspace_id = ?", bindingID, workspaceID).Delete(&models.RoleBinding{})
	if res.Error != nil {
		log.Printf("ERROR: DeleteRoleBindingAdmin: delete failed binding=%s ws=%s: %v", bindingID, workspaceID, res.Error)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to delete binding"})
		return
	}
	if res.RowsAffected == 0 {
		// Lost-race: someone else deleted it between our SELECT and DELETE.
		// Treat as success — the desired end state (binding gone) is reached.
		c.JSON(http.StatusOK, gin.H{
			"message": "binding already removed",
			"id":      bindingID.String(),
		})
		return
	}

	// Phase H-5: invalidate the affected user's active tokens so the revocation
	// takes effect immediately on their next request (without waiting for the
	// access-token TTL to expire).
	if row.UserID != nil {
		oauthAS := services.NewOAuthASService(config.DB)
		go oauthAS.RevokeUserTokensForWorkspace(*row.UserID, workspaceID)
	}

	middlewares.Audit(c, "role_binding", bindingID.String(), "delete", &middlewares.AuditChanges{
		Before: map[string]interface{}{
			"user_id":      row.UserID,
			"role_id":      row.RoleID.String(),
			"role_name":    row.RoleName,
			"workspace_id": row.WorkspaceID.String(),
		},
		After: nil,
	})

	c.JSON(http.StatusOK, gin.H{
		"message": "binding deleted",
		"id":      bindingID.String(),
	})
}

// AssignRoleScopedAdmin godoc
// @Summary Assign Role (Admin)
// @Description Uses the primary admin database. Inserts into role_bindings; scope can be tenant-wide (null) or scoped (type/id). Conditions JSON stored on binding.
// @Tags RBAC: Roles & Bindings
// @Accept json
// @Produce json
// @Param input body BindingRequest true "Role assignment payload"
// @Success 200 {object} BindingResponse
// @Failure 400 {object} map[string]string
// @Failure 401 {object} map[string]string
// @Failure 500 {object} map[string]string
// @Router /uflow/admin/bindings [post]
func (rc *RolesScopedBindingsController) AssignRoleScopedAdmin(c *gin.Context) {
	workspaceID, err := shared.ResolveWorkspaceIDFromTokenPtr(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	rc.assignRoleScoped(c, config.DB, services.NewRBACService(config.DB), *workspaceID)
}

// ListRoleBindingsAdmin godoc
// @Summary List Role Bindings (Admin)
// @Description Uses the primary admin database. Returns all role bindings with user/role details. Optional filters: user_id, role_id, scope_type.
// @Tags RBAC: Roles & Bindings
// @Produce json
// @Security BearerAuth
// @Param user_id query string false "Filter by user_id"
// @Param role_id query string false "Filter by role_id"
// @Param scope_type query string false "Filter by scope_type"
// @Success 200 {array} RoleBindingListItem
// @Failure 401 {object} map[string]string
// @Failure 500 {object} map[string]string
// @Router /uflow/admin/bindings [get]
func (rc *RolesScopedBindingsController) ListRoleBindingsAdmin(c *gin.Context) {
	workspaceID, err := shared.ResolveWorkspaceIDFromTokenPtr(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	rc.listRoleBindings(c, config.DB, *workspaceID)
}

// --- End-user endpoints (tenant DB) ---

// CreateRoleCompositeEndUser godoc
// @Summary Create Role (End User)
// @Description Uses the tenant database. Transaction: insert into roles then role_permissions with provided permission_ids/permission_strings. Tenant context required from token.
// @Tags RBAC: Roles & Bindings
// @Accept json
// @Produce json
// @Security BearerAuth
// @Param input body CreateRoleRequest true "Role creation payload"
// @Success 200 {object} CreateRoleResponse "Created role with ID and permissions count"
// @Failure 400 {object} map[string]string
// @Failure 401 {object} map[string]string
// @Failure 500 {object} map[string]string
// @Router /uflow/user/rbac/roles [post]
func (rc *RolesScopedBindingsController) CreateRoleCompositeEndUser(c *gin.Context) {
	workspaceID := middlewares.WorkspaceIDString(c)
	if workspaceID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Tenant ID not found in token"})
		return
	}

	tenantDB := config.DB
	workspaceUUID, err := uuid.Parse(workspaceID)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid tenant ID format"})
		return
	}
	rc.createRole(c, tenantDB, services.NewRBACService(tenantDB), workspaceUUID, false)
}

// ListRolesEndUser godoc
// @Summary List Roles (End User)
// @Description Uses the tenant database. Returns role summary (id, name, description, permissions_count, users_assigned, user_ids/usernames). Optional filters: resource, role_id, user_id. For full permission details, call GET /uflow/user/rbac/roles/{role_id}.
// @Tags RBAC: Roles & Bindings
// @Produce json
// @Security BearerAuth
// @Success 200 {array} RoleListItem "List of roles with assignment counts"
// @Failure 401 {object} map[string]string
// @Router /uflow/user/rbac/roles [get]
func (rc *RolesScopedBindingsController) ListRolesEndUser(c *gin.Context) {
	workspaceID := middlewares.WorkspaceIDString(c)
	if workspaceID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Tenant ID not found in token"})
		return
	}

	tenantDB := config.DB
	workspaceUUID, err := uuid.Parse(workspaceID)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid tenant ID format"})
		return
	}
	rc.listRoles(c, tenantDB, workspaceUUID)
}

// UpdateRoleCompositeEndUser godoc
// @Summary Update Role (End User)
// @Description Uses the tenant database. Transaction: update role then replace role_permissions.
// @Tags RBAC: Roles & Bindings
// @Accept json
// @Produce json
// @Security BearerAuth
// @Param role_id path string true "Role ID (UUID)"
// @Param input body CreateRoleRequest true "Role update payload"
// @Success 200 {object} CreateRoleResponse "Updated role with permissions count"
// @Failure 400 {object} map[string]string
// @Failure 401 {object} map[string]string
// @Failure 404 {object} map[string]string
// @Failure 500 {object} map[string]string
// @Router /uflow/user/rbac/roles/{role_id} [put]
func (rc *RolesScopedBindingsController) UpdateRoleCompositeEndUser(c *gin.Context) {
	workspaceID := middlewares.WorkspaceIDString(c)
	if workspaceID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Tenant ID not found in token"})
		return
	}

	tenantDB := config.DB
	workspaceUUID, err := uuid.Parse(workspaceID)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid tenant ID format"})
		return
	}
	rc.updateRole(c, tenantDB, workspaceUUID)
}

// DeleteRoleEndUser godoc
// @Summary Delete Role (End User)
// @Description Uses the tenant database. Deletes a role and all its permission mappings.
// @Tags RBAC: Roles & Bindings
// @Produce json
// @Security BearerAuth
// @Param role_id path string true "Role ID (UUID)"
// @Success 200 {object} map[string]string "Role deleted successfully"
// @Failure 400 {object} map[string]string "Invalid role ID"
// @Failure 401 {object} map[string]string "Unauthorized"
// @Failure 404 {object} map[string]string "Role not found"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /uflow/user/rbac/roles/{role_id} [delete]
func (rc *RolesScopedBindingsController) DeleteRoleEndUser(c *gin.Context) {
	workspaceID := middlewares.WorkspaceIDString(c)
	if workspaceID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Tenant ID not found in token"})
		return
	}

	tenantDB := config.DB
	workspaceUUID, err := uuid.Parse(workspaceID)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid tenant ID format"})
		return
	}
	rc.deleteRole(c, tenantDB, workspaceUUID)
}

// AssignRoleScopedEndUser godoc
// @Summary Assign Role (End User)
// @Description Uses the tenant database. Inserts into role_bindings; scope can be tenant-wide (null) or scoped (type/id). Conditions JSON stored on binding.
// @Tags RBAC: Roles & Bindings
// @Accept json
// @Produce json
// @Security BearerAuth
// @Param input body BindingRequest true "Role assignment payload (user_id, role_id, optional scope{type,id}, conditions)"
// @Success 200 {object} BindingResponse "Binding ID, status, scope description, role name"
// @Failure 400 {object} map[string]string
// @Failure 401 {object} map[string]string
// @Router /uflow/user/rbac/bindings [post]
func (rc *RolesScopedBindingsController) AssignRoleScopedEndUser(c *gin.Context) {
	workspaceID := middlewares.WorkspaceIDString(c)
	if workspaceID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Tenant ID not found in token"})
		return
	}

	tenantDB := config.DB
	workspaceUUID, err := uuid.Parse(workspaceID)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid tenant ID format"})
		return
	}
	rc.assignRoleScoped(c, tenantDB, services.NewRBACService(tenantDB), workspaceUUID)
}

// ListRoleBindingsEndUser godoc
// @Summary List Role Bindings (End User)
// @Description Uses the tenant database. Returns all role bindings with user/role details. Optional filters: user_id, role_id, scope_type.
// @Tags RBAC: Roles & Bindings
// @Produce json
// @Security BearerAuth
// @Param user_id query string false "Filter by user_id"
// @Param role_id query string false "Filter by role_id"
// @Param scope_type query string false "Filter by scope_type"
// @Success 200 {array} RoleBindingListItem
// @Failure 401 {object} map[string]string
// @Failure 500 {object} map[string]string
// @Router /uflow/user/rbac/bindings [get]
func (rc *RolesScopedBindingsController) ListRoleBindingsEndUser(c *gin.Context) {
	workspaceID := middlewares.WorkspaceIDString(c)
	if workspaceID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Tenant ID not found in token"})
		return
	}

	tenantDB := config.DB
	workspaceUUID, err := uuid.Parse(workspaceID)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid tenant ID format"})
		return
	}
	rc.listRoleBindings(c, tenantDB, workspaceUUID)
}

// --- Shared helpers ---

func (rc *RolesScopedBindingsController) createRole(c *gin.Context, db *gorm.DB, rbac *services.RBACService, workspaceID uuid.UUID, isAdmin bool) {
	var req CreateRoleRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request payload: " + err.Error()})
		return
	}

	// Use a fresh session to avoid stale transaction states from connection pooling
	// This prevents "transaction is aborted" errors (SQLSTATE 25P02)
	freshDB := db.Session(&gorm.Session{NewDB: true})
	freshRBAC := services.NewRBACService(freshDB)

	permUUIDs := make([]uuid.UUID, 0)
	if len(req.PermissionIDs) > 0 || len(req.PermissionStrings) > 0 {
		resolvedPermUUIDs, err := shared.ResolvePermissionUUIDs(freshDB, workspaceID, req.PermissionIDs, req.PermissionStrings)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		permUUIDs = resolvedPermUUIDs
	}

	role := &models.RBACRole{
		ID:          uuid.New(), // Explicitly generate UUID to ensure it's available in response
		WorkspaceID: &workspaceID,
		Name:        req.Name,
		Description: req.Description,
	}

	// Debug: Log role creation details
	log.Printf("[CreateRole] Creating role '%s' with ID: %s, workspace_id: %s", req.Name, role.ID.String(), workspaceID.String())

	if err := freshRBAC.CreateRoleComposite(role, permUUIDs); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create role: " + err.Error()})
		return
	}

	// Debug: Verify role was created with correct workspace_id
	if role.WorkspaceID != nil {
		log.Printf("[CreateRole] Role created successfully with workspace_id: %s", role.WorkspaceID.String())
	} else {
		log.Printf("[CreateRole] WARNING: Role created but workspace_id is NULL!")
	}

	// Audit log: Role created
	middlewares.Audit(c, "rbac_role", role.ID.String(), "create", &middlewares.AuditChanges{
		After: map[string]interface{}{
			"name":              role.Name,
			"description":       role.Description,
			"permissions_count": len(permUUIDs),
		},
	})

	resp := CreateRoleResponse{
		ID:               role.ID.String(),
		Name:             role.Name,
		PermissionsCount: len(permUUIDs),
	}
	c.JSON(http.StatusOK, resp)
	_ = isAdmin
}

func (rc *RolesScopedBindingsController) listRoles(c *gin.Context, db *gorm.DB, workspaceID uuid.UUID) {
	resourceFilter := c.Query("resource")
	roleFilter := c.Query("role_id")
	userFilter := c.Query("user_id")
	_ = c.Query("group_by") // Reserved for future grouping functionality

	// Use a fresh session to avoid stale transaction states from connection pooling
	freshDB := db.Session(&gorm.Session{NewDB: true})

	var roles []models.RBACRole
	// Debug: Log the query parameters
	log.Printf("[ListRoles] Querying with workspace_id: %s", workspaceID.String())

	roleQuery := freshDB.Where("workspace_id = ?", workspaceID).
		// The Playground's roles show on the Playground only.
		Where(services.NotPlaygroundRoleSQL)
	if roleFilter != "" {
		if _, err := uuid.Parse(roleFilter); err == nil {
			roleQuery = roleQuery.Where("id = ?", roleFilter)
		}
	}
	if err := roleQuery.Find(&roles).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to list roles: " + err.Error()})
		return
	}

	// Debug: Log the number of roles found
	log.Printf("[ListRoles] Found %d roles for workspace_id: %s", len(roles), workspaceID.String())

	type permRow struct {
		RoleID     uuid.UUID
		Resource   string
		Action     string
		Permission string
	}
	var permRows []permRow
	permQuery := freshDB.Table("role_permissions rp").
		Select("rp.role_id, p.resource, p.action, concat(p.resource, ':', p.action) as permission").
		Joins("JOIN permissions p ON rp.permission_id = p.id").
		Where("p.workspace_id = ?", workspaceID)
	if resourceFilter != "" {
		permQuery = permQuery.Where("p.resource = ?", resourceFilter)
	}
	_ = permQuery.Find(&permRows)

	permsByRole := map[uuid.UUID][]string{}
	for _, row := range permRows {
		permsByRole[row.RoleID] = append(permsByRole[row.RoleID], row.Permission)
	}

	type countRow struct {
		RoleID   uuid.UUID
		Count    int64
		UserID   *uuid.UUID
		Username *string
	}
	var counts []countRow
	// Get UNIQUE users per role (not total bindings)
	// A user may have multiple bindings for the same role with different scopes
	bindingQuery := freshDB.Table("role_bindings").
		Select("role_bindings.role_id, COUNT(DISTINCT role_bindings.user_id) AS count, role_bindings.user_id, COALESCE(users.username, '') AS username").
		Joins("LEFT JOIN users ON role_bindings.user_id = users.id").
		Where("role_bindings.workspace_id = ? AND role_bindings.user_id IS NOT NULL", workspaceID)
	if roleFilter != "" {
		if _, err := uuid.Parse(roleFilter); err == nil {
			bindingQuery = bindingQuery.Where("role_bindings.role_id = ?", roleFilter)
		}
	}
	if userFilter != "" {
		if _, err := uuid.Parse(userFilter); err == nil {
			bindingQuery = bindingQuery.Where("role_bindings.user_id = ?", userFilter)
		}
	}
	// Group by role_id only to get unique user count, then get distinct users
	bindingQuery = bindingQuery.Group("role_bindings.role_id, role_bindings.user_id, users.username")
	_ = bindingQuery.Scan(&counts)

	countByRole := map[uuid.UUID]int64{}
	usersByRole := map[uuid.UUID][]string{}
	usernamesByRole := map[uuid.UUID][]string{}
	seenUsersByRole := map[uuid.UUID]map[string]bool{} // Track seen users to avoid duplicates
	for _, row := range counts {
		if row.UserID != nil {
			userIDStr := row.UserID.String()
			if seenUsersByRole[row.RoleID] == nil {
				seenUsersByRole[row.RoleID] = make(map[string]bool)
			}
			// Only add user if not already seen for this role
			if !seenUsersByRole[row.RoleID][userIDStr] {
				seenUsersByRole[row.RoleID][userIDStr] = true
				countByRole[row.RoleID]++
				usersByRole[row.RoleID] = append(usersByRole[row.RoleID], userIDStr)
				if row.Username != nil {
					usernamesByRole[row.RoleID] = append(usernamesByRole[row.RoleID], *row.Username)
				}
			}
		}
	}

	var resp []RoleListItem
	for _, role := range roles {
		resp = append(resp, RoleListItem{
			ID:               role.ID.String(),
			Name:             role.Name,
			Description:      role.Description,
			PermissionsCount: len(permsByRole[role.ID]),
			UsersAssigned:    countByRole[role.ID],
			UserIDs:          usersByRole[role.ID],
			Usernames:        usernamesByRole[role.ID],
		})
	}

	c.JSON(http.StatusOK, resp)
}

func (rc *RolesScopedBindingsController) updateRole(c *gin.Context, db *gorm.DB, workspaceID uuid.UUID) {
	roleIDStr := c.Param("role_id")
	roleID, err := uuid.Parse(roleIDStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid Role ID format"})
		return
	}

	var req CreateRoleRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request payload: " + err.Error()})
		return
	}

	// Use a fresh session to avoid stale transaction states from connection pooling
	freshDB := db.Session(&gorm.Session{NewDB: true})

	// Capture old values for audit log
	var oldRole models.RBACRole
	var oldPermCount int64
	freshDB.Where("id = ? AND workspace_id = ?", roleID, workspaceID).First(&oldRole)
	freshDB.Model(&models.RolePermission{}).Where("role_id = ?", roleID).Count(&oldPermCount)

	permUUIDs := make([]uuid.UUID, 0)
	if len(req.PermissionIDs) > 0 || len(req.PermissionStrings) > 0 {
		resolvedPermUUIDs, err := shared.ResolvePermissionUUIDs(freshDB, workspaceID, req.PermissionIDs, req.PermissionStrings)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		permUUIDs = resolvedPermUUIDs
	}

	if err := freshDB.Transaction(func(tx *gorm.DB) error {
		// Ensure role belongs to tenant
		res := tx.Where("id = ? AND workspace_id = ?", roleID, workspaceID).Model(&models.RBACRole{}).
			Updates(map[string]interface{}{
				"name":        req.Name,
				"description": req.Description,
			})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return fmt.Errorf("role not found")
		}

		// Replace role_permissions
		if err := tx.Where("role_id = ?", roleID).Delete(&models.RolePermission{}).Error; err != nil {
			return err
		}
		var rolePerms []models.RolePermission
		for _, pid := range permUUIDs {
			rolePerms = append(rolePerms, models.RolePermission{
				RoleID:       roleID,
				PermissionID: pid,
			})
		}
		if len(rolePerms) > 0 {
			if err := tx.Create(&rolePerms).Error; err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		if err.Error() == "role not found" {
			c.JSON(http.StatusNotFound, gin.H{"error": "Role not found"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update role: " + err.Error()})
		return
	}

	// Audit log: Role updated
	middlewares.Audit(c, "rbac_role", roleID.String(), "update", &middlewares.AuditChanges{
		Before: map[string]interface{}{
			"name":              oldRole.Name,
			"description":       oldRole.Description,
			"permissions_count": oldPermCount,
		},
		After: map[string]interface{}{
			"name":              req.Name,
			"description":       req.Description,
			"permissions_count": len(permUUIDs),
		},
	})

	resp := CreateRoleResponse{
		ID:               roleID.String(),
		Name:             req.Name,
		PermissionsCount: len(permUUIDs),
	}
	c.JSON(http.StatusOK, resp)
}

func (rc *RolesScopedBindingsController) assignRoleScoped(c *gin.Context, db *gorm.DB, rbac *services.RBACService, workspaceID uuid.UUID) {
	var req BindingRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request payload: " + err.Error()})
		return
	}

	// Exactly one principal field must be set.
	principalCount := 0
	if req.UserID != "" {
		principalCount++
	}
	if req.GroupID != "" {
		principalCount++
	}
	if req.ServiceAccountID != "" {
		principalCount++
	}
	if principalCount != 1 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "exactly one of user_id, group_id, or service_account_id must be set"})
		return
	}

	roleID, err := uuid.Parse(req.RoleID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid Role ID format"})
		return
	}

	freshDB := db.Session(&gorm.Session{NewDB: true})
	freshRBAC := services.NewRBACService(freshDB)
	// Every referent of the binding is looked up through the scoped layer:
	// another workspace's role, user, group, service account or resource
	// server does not exist here (AS-062).
	scoped, err := tenancy.DB(c, freshDB)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "workspace context required"})
		return
	}

	// Validate role exists for this workspace.
	var role models.RBACRole
	if err := scoped.Where("id = ?", roleID).First(&role).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Role not found for tenant"})
		return
	}

	// Resolve scope fields.
	var scopeType *string
	var scopeID *uuid.UUID
	scopeDesc := "Tenant-Wide"
	if req.Scope != nil {
		st := req.Scope.Type
		if st != "" && st != "*" {
			scopeType = &st
		}
		if req.Scope.ID != "" && req.Scope.ID != "*" {
			sid, err := uuid.Parse(req.Scope.ID)
			if err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid Scope ID format (must be UUID or '*' for tenant-wide)"})
				return
			}
			if err := requireBindingScopeInWorkspace(scoped, sid); err != nil {
				writeBindingLookupError(c, err, "Scope not found")
				return
			}
			scopeID = &sid
			scopeDesc = fmt.Sprintf("%s: %s", st, req.Scope.ID)
		} else {
			scopeDesc = "Tenant-Wide (wildcard)"
		}
	}

	conditionsJSON, _ := services.MapToJSON(req.Conditions)

	binding := &models.RoleBinding{
		ID:          uuid.New(),
		WorkspaceID: &workspaceID,
		RoleID:      roleID,
		RoleName:    role.Name,
		ScopeType:   scopeType,
		ScopeID:     scopeID,
		Conditions:  []byte(conditionsJSON),
	}

	auditExtra := map[string]interface{}{
		"role_id":          req.RoleID,
		"role_name":        role.Name,
		"scope":            scopeDesc,
		"scope_type":       scopeType,
		"scope_id":         scopeID,
		"conditions_count": len(req.Conditions),
	}

	switch {
	case req.UserID != "":
		userID, err := uuid.Parse(req.UserID)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid User ID format"})
			return
		}
		// Scope to the binding's workspace and exclude soft-deleted users so a
		// role binding can't be created for a user outside this workspace.
		var user models.User
		if err := scoped.Where("id = ? AND deleted_at IS NULL", userID).First(&user).Error; err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "User not found"})
			return
		}
		binding.UserID = &userID
		binding.Username = shared.DerefString(user.Username)
		auditExtra["user_id"] = req.UserID
		auditExtra["username"] = user.Username

	case req.GroupID != "":
		groupID, err := uuid.Parse(req.GroupID)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid Group ID format"})
			return
		}
		if err := requireInWorkspace(scoped, "groups", groupID); err != nil {
			writeBindingLookupError(c, err, "Group not found")
			return
		}
		binding.GroupID = &groupID
		auditExtra["group_id"] = req.GroupID

	case req.ServiceAccountID != "":
		saID, err := uuid.Parse(req.ServiceAccountID)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid ServiceAccount ID format"})
			return
		}
		// Verify SA exists in this workspace.
		var sa models.ServiceAccount
		if err := scoped.Where("id = ?", saID).First(&sa).Error; err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "Service account not found"})
			return
		}
		binding.ServiceAccountID = &saID
		auditExtra["service_account_id"] = req.ServiceAccountID
		auditExtra["service_account_name"] = sa.Name
	}

	if err := freshRBAC.AssignRoleScoped(binding); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to assign role: " + err.Error()})
		return
	}

	middlewares.Audit(c, "role_binding", binding.ID.String(), "assign", &middlewares.AuditChanges{
		After: auditExtra,
	})

	c.JSON(http.StatusOK, BindingResponse{
		ID:               binding.ID.String(),
		Status:           "active",
		ScopeDescription: scopeDesc,
		RoleName:         role.Name,
	})
}

// listRoleBindings retrieves role bindings with optional filters
func (rc *RolesScopedBindingsController) listRoleBindings(c *gin.Context, db *gorm.DB, workspaceID uuid.UUID) {
	userIDFilter := c.Query("user_id")
	roleIDFilter := c.Query("role_id")
	scopeTypeFilter := c.Query("scope_type")

	// Use a fresh session to avoid stale transaction states from connection pooling
	freshDB := db.Session(&gorm.Session{NewDB: true})

	query := freshDB.Table("role_bindings").
		Select(`
			role_bindings.id,
			role_bindings.user_id,
			COALESCE(users.username, '') AS username,
			role_bindings.service_account_id,
			role_bindings.role_id,
			COALESCE(role_bindings.role_name, roles.name, '') AS role_name,
			role_bindings.scope_type,
			role_bindings.scope_id,
			role_bindings.assignment_source,
			role_bindings.conditions,
			role_bindings.created_at,
			role_bindings.expires_at,
			COALESCE(users.email, '') AS email,
			COALESCE(NULLIF(users.name, ''), users.email, users.username, '') AS user_name,
			rs.id AS application_id,
			COALESCE(rs.name, '') AS application_name,
			COALESCE(rs.resource_uri, '') AS application_resource_uri
		`).
		Joins("LEFT JOIN users ON role_bindings.user_id = users.id").
		Joins("LEFT JOIN roles ON role_bindings.role_id = roles.id").
		Joins(`LEFT JOIN resource_servers rs ON rs.workspace_id = role_bindings.workspace_id AND (
			(role_bindings.scope_type = 'resource_server' AND role_bindings.scope_id = rs.id)
			OR COALESCE(roles.name, role_bindings.role_name, '') LIKE ('rs-' || rs.id::text || ':%')
		)`).
		Where("role_bindings.workspace_id = ?", workspaceID).
		// The Playground's people and apps show on the Playground only.
		Where("users.is_sandbox IS NOT TRUE AND rs.is_sandbox IS NOT TRUE")

	if userIDFilter != "" {
		if uid, err := uuid.Parse(userIDFilter); err == nil {
			query = query.Where("role_bindings.user_id = ?", uid)
		}
	}
	if roleIDFilter != "" {
		if rid, err := uuid.Parse(roleIDFilter); err == nil {
			query = query.Where("role_bindings.role_id = ?", rid)
		}
	}
	if scopeTypeFilter != "" {
		query = query.Where("role_bindings.scope_type = ?", scopeTypeFilter)
	}

	type bindingRow struct {
		ID               uuid.UUID       `gorm:"column:id"`
		UserID           *uuid.UUID      `gorm:"column:user_id"`
		Username         string          `gorm:"column:username"`
		ServiceAccountID *uuid.UUID      `gorm:"column:service_account_id"`
		RoleID           uuid.UUID       `gorm:"column:role_id"`
		RoleName         string          `gorm:"column:role_name"`
		ScopeType        *string         `gorm:"column:scope_type"`
		ScopeID          *uuid.UUID      `gorm:"column:scope_id"`
		AssignmentSource string          `gorm:"column:assignment_source"`
		Conditions       json.RawMessage `gorm:"column:conditions"`
		CreatedAt        time.Time       `gorm:"column:created_at"`
		ExpiresAt        *time.Time      `gorm:"column:expires_at"`
		Email            string          `gorm:"column:email"`
		UserName         string          `gorm:"column:user_name"`
		ApplicationID    *uuid.UUID      `gorm:"column:application_id"`
		ApplicationName  string          `gorm:"column:application_name"`
		ApplicationURI   string          `gorm:"column:application_resource_uri"`
	}

	var rows []bindingRow
	if err := query.Order("role_bindings.created_at DESC").Find(&rows).Error; err != nil {
		// Fallback for tenants without denormalized columns (e.g., role_bindings.username)
		if strings.Contains(err.Error(), "role_bindings.username") || strings.Contains(err.Error(), "role_bindings.role_name") {
			legacyQuery := freshDB.Table("role_bindings").
				Select(`
					role_bindings.id,
					role_bindings.user_id,
					role_bindings.service_account_id,
					role_bindings.role_id,
					COALESCE(roles.name, '') AS role_name,
					role_bindings.scope_type,
					role_bindings.scope_id,
					role_bindings.assignment_source,
					role_bindings.conditions,
					role_bindings.created_at,
					role_bindings.expires_at,
					COALESCE(users.username, '') AS username,
					COALESCE(users.email, '') AS email,
					COALESCE(NULLIF(users.name, ''), users.email, users.username, '') AS user_name,
					rs.id AS application_id,
					COALESCE(rs.name, '') AS application_name,
					COALESCE(rs.resource_uri, '') AS application_resource_uri
				`).
				Joins("LEFT JOIN users ON role_bindings.user_id = users.id").
				Joins("LEFT JOIN roles ON role_bindings.role_id = roles.id").
				Joins(`LEFT JOIN resource_servers rs ON rs.workspace_id = role_bindings.workspace_id AND (
					(role_bindings.scope_type = 'resource_server' AND role_bindings.scope_id = rs.id)
					OR COALESCE(roles.name, role_bindings.role_name, '') LIKE ('rs-' || rs.id::text || ':%')
				)`).
				Where("role_bindings.workspace_id = ?", workspaceID)

			if userIDFilter != "" {
				if uid, parseErr := uuid.Parse(userIDFilter); parseErr == nil {
					legacyQuery = legacyQuery.Where("role_bindings.user_id = ?", uid)
				}
			}
			if roleIDFilter != "" {
				if rid, parseErr := uuid.Parse(roleIDFilter); parseErr == nil {
					legacyQuery = legacyQuery.Where("role_bindings.role_id = ?", rid)
				}
			}
			if scopeTypeFilter != "" {
				legacyQuery = legacyQuery.Where("role_bindings.scope_type = ?", scopeTypeFilter)
			}

			if legacyErr := legacyQuery.Order("role_bindings.created_at DESC").Find(&rows).Error; legacyErr != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to list role bindings: " + legacyErr.Error()})
				return
			}
		} else {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to list role bindings: " + err.Error()})
			return
		}
	}

	result := make([]RoleBindingListItem, 0, len(rows))
	for _, r := range rows {
		item := RoleBindingListItem{
			ID:        r.ID.String(),
			Username:  r.Username,
			Email:     r.Email,
			RoleID:    r.RoleID.String(),
			RoleName:  r.RoleName,
			Source:    r.AssignmentSource,
			CreatedAt: r.CreatedAt.Format(time.RFC3339),
		}
		if r.UserID != nil {
			item.UserID = r.UserID.String()
			item.User = map[string]string{
				"id":    r.UserID.String(),
				"email": r.Email,
				"name":  r.UserName,
			}
		}
		if r.ServiceAccountID != nil {
			item.ServiceAccountID = r.ServiceAccountID.String()
		}
		item.Role = map[string]string{
			"id":    r.RoleID.String(),
			"name":  r.RoleName,
			"label": applicationRoleLabelForAdmin(r.RoleName),
		}
		if r.ScopeType != nil {
			item.ScopeType = *r.ScopeType
		}
		if r.ScopeID != nil {
			item.ScopeID = r.ScopeID.String()
		}
		if r.ApplicationID != nil {
			item.Application = map[string]string{
				"id":           r.ApplicationID.String(),
				"name":         r.ApplicationName,
				"resource_uri": r.ApplicationURI,
			}
		}
		if r.ExpiresAt != nil {
			item.ExpiresAt = r.ExpiresAt.Format(time.RFC3339)
		}
		if len(r.Conditions) > 0 && string(r.Conditions) != "{}" && string(r.Conditions) != "null" {
			var cond map[string]interface{}
			if json.Unmarshal(r.Conditions, &cond) == nil {
				item.Conditions = cond
			}
		}
		result = append(result, item)
	}

	c.JSON(http.StatusOK, result)
}
func (rc *RolesScopedBindingsController) deleteRole(c *gin.Context, db *gorm.DB, workspaceID uuid.UUID) {
	roleIDStr := c.Param("role_id")
	roleID, err := uuid.Parse(roleIDStr)
	if err != nil {
		log.Printf("ERROR: Delete role - Invalid role ID format: %s", roleIDStr)
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid role ID format"})
		return
	}

	log.Printf("INFO: Deleting role %s for tenant %s", roleID, workspaceID)

	// Use a fresh session to avoid stale transaction states from connection pooling
	freshDB := db.Session(&gorm.Session{NewDB: true})

	// Verify role exists and belongs to tenant
	var role models.RBACRole
	if err := freshDB.Where("id = ? AND workspace_id = ?", roleID, workspaceID).First(&role).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			log.Printf("WARN: Role %s not found for tenant %s", roleID, workspaceID)
			c.JSON(http.StatusNotFound, gin.H{"error": "Role not found"})
			return
		}
		log.Printf("ERROR: Failed to fetch role %s: %v", roleID, err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to fetch role: " + err.Error()})
		return
	}

	log.Printf("INFO: Found role %s (name: %s), proceeding to delete with role_permissions and role_bindings", roleID, role.Name)

	// The built-in roles carry operator access (workspace_memberships points at
	// them with ON DELETE RESTRICT); a role that members hold cannot go either.
	// Say so instead of surfacing the foreign-key error.
	if msg := roleDeleteBlocked(freshDB, role, workspaceID); msg != "" {
		c.JSON(http.StatusConflict, gin.H{"error": msg})
		return
	}

	// Phase H-5 setup: snapshot the users currently bound to this role BEFORE
	// the cascade. After tx commit, we revoke each user's active OAuth tokens
	// so the role removal takes effect on the next request — not at access-token
	// expiry. Snapshot has to be pre-delete because role_bindings is one of the
	// things the transaction drops.
	var affectedUserIDs []uuid.UUID
	freshDB.Model(&models.RoleBinding{}).
		Where("role_id = ? AND workspace_id = ? AND user_id IS NOT NULL", roleID, workspaceID).
		Distinct().
		Pluck("user_id", &affectedUserIDs)

	// Delete role (cascades to role_permissions due to FK constraint)
	if err := freshDB.Transaction(func(tx *gorm.DB) error {
		// Delete role permissions first (in case cascade doesn't work)
		result := tx.Where("role_id = ?", roleID).Delete(&models.RolePermission{})
		if result.Error != nil {
			log.Printf("ERROR: Failed to delete role_permissions for role %s: %v", roleID, result.Error)
			return result.Error
		}
		log.Printf("INFO: Deleted %d role_permissions for role %s", result.RowsAffected, roleID)

		// Delete role bindings for this role
		result = tx.Where("role_id = ?", roleID).Delete(&models.RoleBinding{})
		if result.Error != nil {
			log.Printf("ERROR: Failed to delete role_bindings for role %s: %v", roleID, result.Error)
			return result.Error
		}
		log.Printf("INFO: Deleted %d role_bindings for role %s", result.RowsAffected, roleID)

		// An application whose default role this was keeps its access policy,
		// without a default. The composite FK's ON DELETE SET NULL would null
		// workspace_id as well, which is NOT NULL, and fail the delete.
		if err := tx.Model(&models.ResourceServerAccessPolicy{}).
			Where("default_role_id = ? AND workspace_id = ?", roleID, workspaceID).
			Update("default_role_id", nil).Error; err != nil {
			log.Printf("ERROR: Failed to clear default_role_id for role %s: %v", roleID, err)
			return err
		}

		// Delete the role
		if err := tx.Delete(&role).Error; err != nil {
			log.Printf("ERROR: Failed to delete role %s: %v", roleID, err)
			return err
		}
		log.Printf("INFO: Successfully deleted role %s", roleID)
		return nil
	}); err != nil {
		log.Printf("ERROR: Transaction failed for deleting role %s: %v", roleID, err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to delete role"})
		return
	}

	// Phase H-5: invalidate active OAuth tokens for every user who had this
	// role. Fire-and-forget — the API response returns immediately; revocation
	// failures land in the log, not in the operator's response.
	if len(affectedUserIDs) > 0 {
		oauthAS := services.NewOAuthASService(config.DB)
		for _, uid := range affectedUserIDs {
			go oauthAS.RevokeUserTokensForWorkspace(uid, workspaceID)
		}
		log.Printf("INFO: H-5 revoke queued for %d users after role %s deletion", len(affectedUserIDs), roleID)
	}

	// Audit log: Role deleted
	middlewares.Audit(c, "rbac_role", roleID.String(), "delete", &middlewares.AuditChanges{
		Before: map[string]interface{}{
			"name":        role.Name,
			"description": role.Description,
		},
		After: nil,
	})

	c.JSON(http.StatusOK, gin.H{
		"message": "Role deleted successfully",
		"id":      roleID.String(),
	})
}

// roleDeleteBlocked says why role may not be deleted, or "" when it may.
func roleDeleteBlocked(db *gorm.DB, role models.RBACRole, workspaceID uuid.UUID) string {
	switch strings.ToLower(role.Name) {
	case "owner", "admin":
		return fmt.Sprintf("The %s role is built in and can't be deleted", role.Name)
	}
	if role.IsSystem {
		return fmt.Sprintf("The %s role is a system role and can't be deleted", role.Name)
	}
	var members int64
	if err := db.Model(&models.WorkspaceMembership{}).
		Where("role_id = ? AND workspace_id = ?", role.ID, workspaceID).
		Count(&members).Error; err != nil {
		log.Printf("ERROR: count members of role %s: %v", role.ID, err)
		return "Could not check who holds this role; try again"
	}
	if members > 0 {
		return fmt.Sprintf("%d workspace member(s) hold the %s role; give them another role first", members, role.Name)
	}
	return ""
}
