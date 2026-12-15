package admin

import (
	"net/http"
	"strings"
	"time"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/services"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// AdminInviteController serves the older console's invite routes
// (/authsec/uflow/admin/invite*). They now create and manage the same
// single-use invitations as /admin/invitations (AS-253): no temporary
// password is created, emailed or returned any more, and an invitee is
// provisioned atomically only when they accept.
type AdminInviteController struct {
	members *MembersController
}

// NewAdminInviteController creates the controller.
func NewAdminInviteController() (*AdminInviteController, error) {
	if config.GetDatabase() == nil {
		return nil, nil
	}
	return &AdminInviteController{members: NewMembersController()}, nil
}

// InviteAdminRequest is the older console's invite body. username and the
// workspace/client/project fields are ignored: the workspace is the session's.
type InviteAdminRequest struct {
	Email     string   `json:"email" binding:"required"`
	FirstName string   `json:"first_name"`
	LastName  string   `json:"last_name"`
	Username  string   `json:"username"`
	Role      string   `json:"role"`
	Roles     []string `json:"roles"`
}

// InviteAdmin invites an administrator.
// @Summary Invite an administrator
// @Description Creates a single-use invitation for an administrator and emails its link.
// @Tags Admin - Invitations
// @Accept json
// @Produce json
// @Param request body InviteAdminRequest true "Invitation"
// @Success 201 {object} map[string]interface{}
// @Failure 400 {object} map[string]interface{}
// @Failure 409 {object} map[string]interface{}
// @Failure 422 {object} map[string]interface{}
// @Router /authsec/uflow/admin/invite [post]
func (aic *AdminInviteController) InviteAdmin(c *gin.Context) {
	var req InviteAdminRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error(), "code": "invalid_body"})
		return
	}
	inv, ok := aic.members.invite(c, createInvitationRequest{
		Email: req.Email, FirstName: req.FirstName, LastName: req.LastName, Role: req.Role, Roles: req.Roles,
	})
	if !ok {
		return
	}
	sent := inv.Delivery.Status == "sent"
	msg := "Invitation created. The email could not be sent; resend it once email is working."
	if sent {
		msg = "Invitation sent."
	}
	c.JSON(http.StatusCreated, gin.H{
		"message":       msg,
		"invitation_id": inv.ID.String(),
		"email":         inv.Email,
		"expires_at":    inv.ExpiresAt.Format(time.RFC3339),
		"email_sent":    sent,
		"invitation":    inv,
	})
}

// invitationRef is the older console's cancel/resend body.
type invitationRef struct {
	InvitationID string `json:"invitation_id"`
	UserID       string `json:"user_id"`
}

func (aic *AdminInviteController) refID(c *gin.Context) (uuid.UUID, bool) {
	var req invitationRef
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error(), "code": "invalid_body"})
		return uuid.Nil, false
	}
	raw := strings.TrimSpace(req.InvitationID)
	if raw == "" {
		if strings.TrimSpace(req.UserID) != "" {
			// Temporary-password invitations are gone: a user id names no
			// invitation here.
			c.JSON(http.StatusNotFound, services.ErrMemberNotFound.Body())
			return uuid.Nil, false
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "invitation_id is required", "code": "invalid_body"})
		return uuid.Nil, false
	}
	id, err := uuid.Parse(raw)
	if err != nil {
		c.JSON(http.StatusNotFound, services.ErrMemberNotFound.Body())
		return uuid.Nil, false
	}
	return id, true
}

// CancelInvite cancels an invitation.
// @Router /authsec/uflow/admin/invite/cancel [post]
func (aic *AdminInviteController) CancelInvite(c *gin.Context) {
	id, ok := aic.refID(c)
	if !ok {
		return
	}
	c.Params = append(c.Params, gin.Param{Key: "id", Value: id.String()})
	aic.members.CancelInvitation(c)
}

// ResendInvite sends an invitation again with a new link.
// @Router /authsec/uflow/admin/invite/resend [post]
func (aic *AdminInviteController) ResendInvite(c *gin.Context) {
	id, ok := aic.refID(c)
	if !ok {
		return
	}
	c.Params = append(c.Params, gin.Param{Key: "id", Value: id.String()})
	aic.members.ResendInvitation(c)
}

// ListPendingInvites lists the open invitations.
// @Router /authsec/uflow/admin/invite/pending [get]
func (aic *AdminInviteController) ListPendingInvites(c *gin.Context) {
	ws, _, ok := aic.members.session(c)
	if !ok {
		return
	}
	items, err := aic.members.svc.ListInvitations(c.Request.Context(), ws, "open")
	if err != nil {
		respondMemberError(c, err)
		return
	}
	now := time.Now()
	invites := make([]gin.H, 0, len(items))
	for _, inv := range items {
		exp := inv.ExpiresAt.Format(time.RFC3339)
		invites = append(invites, gin.H{
			"invitation_id": inv.ID.String(),
			"email":         inv.Email,
			"name":          inv.Name,
			"role":          inv.Role,
			"expires_at":    exp,
			"is_expired":    inv.ExpiresAt.Before(now),
			"created_at":    inv.CreatedAt.Format(time.RFC3339),
			"delivery":      inv.Delivery,
		})
	}
	c.JSON(http.StatusOK, gin.H{"invites": invites, "total": len(invites)})
}
