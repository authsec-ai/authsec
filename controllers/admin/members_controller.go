package admin

import (
	"errors"
	"log"
	"net/http"
	"strings"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/database"
	"github.com/authsec-ai/authsec/internal/operatorauth"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/middlewares"
	"github.com/authsec-ai/authsec/services"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// MembersController serves the console's Settings -> Members (AS-252) and
// invitations (AS-253): wt/CONTRACT-members.md. The workspace is always the
// session's (tenancy context); a member or invitation of another workspace
// is 404. The public invitation endpoints take the workspace from the
// invitation row the token names.
type MembersController struct {
	svc      *services.WorkspaceMembers
	userRepo *database.UserRepository
	otpRepo  *database.OTPRepository
}

// NewMembersController returns the controller on the global database.
func NewMembersController() *MembersController {
	db := config.GetDatabase()
	return &MembersController{
		svc:      services.NewWorkspaceMembers(db.DB),
		userRepo: database.NewUserRepository(db),
		otpRepo:  database.NewOTPRepository(db),
	}
}

// session returns the request's workspace and the signed-in person.
func (mc *MembersController) session(c *gin.Context) (uuid.UUID, uuid.UUID, bool) {
	tc, err := tenancy.From(c)
	if err != nil || tc.WorkspaceID == uuid.Nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "workspace context required"})
		return uuid.Nil, uuid.Nil, false
	}
	me := tc.PrincipalID
	if me == uuid.Nil {
		if id, err := uuid.Parse(c.GetString("user_id")); err == nil {
			me = id
		}
	}
	return tc.WorkspaceID, me, true
}

// respondMemberError answers err from the members service.
func respondMemberError(c *gin.Context, err error) {
	if e, ok := services.AsMemberError(err); ok {
		c.JSON(e.Status, e.Body())
		return
	}
	if r, ok := operatorauth.AsRefusal(err); ok {
		c.JSON(r.Status, r.Body())
		return
	}
	if errors.Is(err, tenancy.ErrNotFound) {
		c.JSON(http.StatusNotFound, services.ErrMemberNotFound.Body())
		return
	}
	log.Printf("members: %v", err)
	c.JSON(http.StatusInternalServerError, gin.H{"error": "The request failed; try again."})
}

func pathUUID(c *gin.Context, name string) (uuid.UUID, bool) {
	id, err := uuid.Parse(c.Param(name))
	if err != nil {
		c.JSON(http.StatusNotFound, services.ErrMemberNotFound.Body())
		return uuid.Nil, false
	}
	return id, true
}

// ListMembers GET /authsec/uflow/admin/members?status=current|active|suspended|removed|all
func (mc *MembersController) ListMembers(c *gin.Context) {
	ws, me, ok := mc.session(c)
	if !ok {
		return
	}
	filter := strings.ToLower(strings.TrimSpace(c.Query("status")))
	switch filter {
	case "", "current", "active", "suspended", "removed", "all":
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "status must be current, active, suspended, removed or all", "code": "invalid_status"})
		return
	}
	items, err := mc.svc.ListMembers(c.Request.Context(), ws, me, filter)
	if err != nil {
		respondMemberError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "count": len(items)})
}

func (mc *MembersController) memberAction(c *gin.Context, action string,
	run func(svc *services.WorkspaceMembers, c *gin.Context, ws, me, target uuid.UUID) (*services.ConsoleMember, error)) {
	ws, me, ok := mc.session(c)
	if !ok {
		return
	}
	target, ok := pathUUID(c, "user_id")
	if !ok {
		return
	}
	m, err := run(mc.svc, c, ws, me, target)
	if err != nil {
		respondMemberError(c, err)
		return
	}
	middlewares.Audit(c, "workspace_member", target.String(), action, &middlewares.AuditChanges{
		After: map[string]interface{}{"status": m.Status, "email": m.Email, "role": m.Role},
	})
	c.JSON(http.StatusOK, gin.H{"member": m})
}

// SuspendMember POST /authsec/uflow/admin/members/:user_id/suspend
func (mc *MembersController) SuspendMember(c *gin.Context) {
	mc.memberAction(c, "suspend", func(svc *services.WorkspaceMembers, c *gin.Context, ws, me, t uuid.UUID) (*services.ConsoleMember, error) {
		return svc.SuspendMember(c.Request.Context(), ws, me, t)
	})
}

// ReactivateMember POST /authsec/uflow/admin/members/:user_id/reactivate
func (mc *MembersController) ReactivateMember(c *gin.Context) {
	mc.memberAction(c, "reactivate", func(svc *services.WorkspaceMembers, c *gin.Context, ws, me, t uuid.UUID) (*services.ConsoleMember, error) {
		return svc.ReactivateMember(c.Request.Context(), ws, me, t)
	})
}

// RemoveMember DELETE /authsec/uflow/admin/members/:user_id
func (mc *MembersController) RemoveMember(c *gin.Context) {
	mc.memberAction(c, "remove", func(svc *services.WorkspaceMembers, c *gin.Context, ws, me, t uuid.UUID) (*services.ConsoleMember, error) {
		return svc.RemoveMember(c.Request.Context(), ws, me, t)
	})
}

// ListInvitations GET /authsec/uflow/admin/invitations?status=open|all
func (mc *MembersController) ListInvitations(c *gin.Context) {
	ws, _, ok := mc.session(c)
	if !ok {
		return
	}
	filter := strings.ToLower(strings.TrimSpace(c.Query("status")))
	if filter != "" && filter != "open" && filter != "all" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "status must be open or all", "code": "invalid_status"})
		return
	}
	items, err := mc.svc.ListInvitations(c.Request.Context(), ws, filter)
	if err != nil {
		respondMemberError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "count": len(items)})
}

// createInvitationRequest is POST /admin/invitations (and the legacy /invite).
type createInvitationRequest struct {
	Email     string   `json:"email"`
	Name      string   `json:"name"`
	FirstName string   `json:"first_name"`
	LastName  string   `json:"last_name"`
	Role      string   `json:"role"`
	Roles     []string `json:"roles"`
}

// invite validates the request and creates the invitation.
func (mc *MembersController) invite(c *gin.Context, req createInvitationRequest) (*services.WorkspaceInvitation, bool) {
	ws, me, ok := mc.session(c)
	if !ok {
		return nil, false
	}
	adminRoleID, err := mc.svc.WorkspaceAdminRoleID(c.Request.Context(), ws)
	if err != nil {
		respondMemberError(c, err)
		return nil, false
	}
	// Administrators only for now (AS-253): every role named must be admin.
	role := services.InvitationRoleAdmin
	for _, r := range append([]string{req.Role}, req.Roles...) {
		if _, err := services.NormalizeInvitationRole(r, adminRoleID); err != nil {
			respondMemberError(c, err)
			return nil, false
		}
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = strings.TrimSpace(strings.TrimSpace(req.FirstName) + " " + strings.TrimSpace(req.LastName))
	}
	inv, err := mc.svc.CreateInvitation(c.Request.Context(), ws, me, req.Email, name, role)
	if err != nil {
		respondMemberError(c, err)
		return nil, false
	}
	middlewares.Audit(c, "workspace_invitation", inv.ID.String(), "create", &middlewares.AuditChanges{
		After: map[string]interface{}{"email": inv.Email, "role": inv.Role, "delivery": inv.Delivery.Status},
	})
	return inv, true
}

// CreateInvitation POST /authsec/uflow/admin/invitations
func (mc *MembersController) CreateInvitation(c *gin.Context) {
	var req createInvitationRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body", "code": "invalid_body"})
		return
	}
	inv, ok := mc.invite(c, req)
	if !ok {
		return
	}
	c.JSON(http.StatusCreated, gin.H{"invitation": inv})
}

// ResendInvitation POST /authsec/uflow/admin/invitations/:id/resend
func (mc *MembersController) ResendInvitation(c *gin.Context) {
	ws, _, ok := mc.session(c)
	if !ok {
		return
	}
	id, ok := pathUUID(c, "id")
	if !ok {
		return
	}
	inv, err := mc.svc.ResendInvitation(c.Request.Context(), ws, id)
	if err != nil {
		respondMemberError(c, err)
		return
	}
	middlewares.Audit(c, "workspace_invitation", id.String(), "resend", &middlewares.AuditChanges{
		After: map[string]interface{}{"email": inv.Email, "delivery": inv.Delivery.Status},
	})
	c.JSON(http.StatusOK, gin.H{"invitation": inv})
}

// CancelInvitation POST /authsec/uflow/admin/invitations/:id/cancel
func (mc *MembersController) CancelInvitation(c *gin.Context) {
	ws, me, ok := mc.session(c)
	if !ok {
		return
	}
	id, ok := pathUUID(c, "id")
	if !ok {
		return
	}
	inv, err := mc.svc.CancelInvitation(c.Request.Context(), ws, me, id)
	if err != nil {
		respondMemberError(c, err)
		return
	}
	middlewares.Audit(c, "workspace_invitation", id.String(), "cancel", &middlewares.AuditChanges{
		After: map[string]interface{}{"email": inv.Email, "status": inv.Status},
	})
	c.JSON(http.StatusOK, gin.H{"invitation": inv})
}

type invitationTokenRequest struct {
	Token    string `json:"token"`
	Password string `json:"password"`
	Name     string `json:"name"`
}

// invitationPasswordPolicy describes utils.ValidatePassword for the console.
var invitationPasswordPolicy = gin.H{"min_length": 10, "max_length": 128, "requires": []string{"upper", "lower", "number", "symbol"}}

// ValidateInvitation POST /authsec/uflow/auth/admin/invitations/validate (public)
func (mc *MembersController) ValidateInvitation(c *gin.Context) {
	var req invitationTokenRequest
	if err := c.ShouldBindJSON(&req); err != nil || strings.TrimSpace(req.Token) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "token is required", "code": "invalid_body"})
		return
	}
	p, err := mc.svc.ValidateInvitation(c.Request.Context(), req.Token)
	if err != nil {
		respondMemberError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"invitation": p, "password_policy": invitationPasswordPolicy})
}

// AcceptInvitation POST /authsec/uflow/auth/admin/invitations/accept (public).
// The answer is the password step's (a login ticket for the new person),
// so the console continues into the normal MFA enrolment.
func (mc *MembersController) AcceptInvitation(c *gin.Context) {
	var req invitationTokenRequest
	if err := c.ShouldBindJSON(&req); err != nil || strings.TrimSpace(req.Token) == "" || req.Password == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "token and password are required", "code": "invalid_body"})
		return
	}
	acc, err := mc.svc.AcceptInvitation(c.Request.Context(), req.Token, req.Password, req.Name)
	if err != nil {
		respondMemberError(c, err)
		return
	}
	auditSignIn(c, acc.WorkspaceID, acc.UserID, "invitation_accept", true, "")
	user, err := mc.userRepo.GetUserByEmailAndTenant(database.WithWorkspace(c.Request.Context(), acc.WorkspaceID), acc.Email)
	if err != nil || user.ID != acc.UserID {
		log.Printf("invitation accept: cannot load the new member %s: %v", acc.UserID, err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Invitation accepted; sign in to continue."})
		return
	}
	resp, status, msg := consoleSecondFactor(c.Request.Context(), mc.otpRepo, acc.WorkspaceID, acc.WorkspaceDomain, user, "invitation")
	if status != http.StatusOK {
		c.JSON(status, gin.H{"error": msg})
		return
	}
	resp.MembershipID = acc.MembershipID.String()
	c.JSON(http.StatusOK, resp)
}
