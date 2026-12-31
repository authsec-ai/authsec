package platform

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/services"
)

// Access-key workflows (SPEC-authsec-iga-backend §7.1-§7.3; SecOps review
// fix F1; services/agent_leaked_key.go, agent_remediation_old_key.go).
//
// Compromise recovery, on /api/iga/v1/agent-runtime:
//
//	GET  /leaked-keys?state=&limit=          governance:read
//	POST /leaked-keys                        governance:enforce  tier 1  {from:{kind,id}, access_key_id?, identity_id?, reason, stop?, revoke_sessions?}
//	GET  /leaked-keys/:id                    governance:read     every step's state and evidence ids
//	POST /leaked-keys/:id/stop               governance:enforce  tier 1  C7 key stop {reason?}
//	POST /leaked-keys/:id/sessions-stop      governance:enforce  tier 1  sessions_before {identity_id?, reason?}
//	POST /leaked-keys/:id/rotate             governance:author   tier 1  plan rotate_iam_key {handover_secret_arn, reason?}
//	POST /leaked-keys/:id/rotate/apply       governance:read + governance:remediate (tier 4), a second person
//	POST /leaked-keys/:id/delete-old-key     governance:read + governance:remediate (tier 4), a second person (no break-glass)
//
// Planned rotation, on /api/iga/v1 (the remediation surface):
//
//	GET  /remediations/:id/old-key                 governance:read
//	POST /remediations/:id/old-key/deactivate      tier 4 {reason?}   offered once the switch is confirmed
//	POST /remediations/:id/old-key/delete          tier 4, a second person {reason?}
//
// The workspace is the token's only; another workspace's id is 404. Every
// write's actor is the verified human and is audited.

// LeakedKeyController serves the compromise-recovery routes.
type LeakedKeyController struct{ db func() *gorm.DB }

// NewLeakedKeyControllerFor uses the graph controller's database.
func NewLeakedKeyControllerFor(g *IGAGraphReadController) *LeakedKeyController {
	return &LeakedKeyController{db: g.db}
}

// NewLeakedKeyControllerWith builds the controller over db (tests).
func NewLeakedKeyControllerWith(db *gorm.DB) *LeakedKeyController {
	return &LeakedKeyController{db: func() *gorm.DB { return db }}
}

// NewLeakedKeyController reads the process database on every request.
func NewLeakedKeyController() *LeakedKeyController {
	// TENANT-EXEMPT: not a statement: the handle every service below opens its workspace transaction on.
	return &LeakedKeyController{db: func() *gorm.DB { return config.DB }}
}

// MountLeakedKeyRoutes mounts the routes behind auth and the tier guard.
func MountLeakedKeyRoutes(r gin.IRouter, ctl *LeakedKeyController, auth gin.HandlerFunc, require func(resource, action string) gin.HandlerFunc) {
	g := r.Group("/api/iga/v1/agent-runtime")
	g.Use(GraphEnvelope(auth), TierGuard())
	RegisterLeakedKeyRoutes(g, ctl, GraphRequire(require))
}

// RegisterLeakedKeyRoutes is the route table (tests mount the same one).
func RegisterLeakedKeyRoutes(g gin.IRoutes, ctl *LeakedKeyController, require func(resource, action string) gin.HandlerFunc) {
	read, enforce, author := require("governance", "read"), require("governance", "enforce"), require("governance", "author")
	g.GET("/leaked-keys", read, ctl.List)
	g.POST("/leaked-keys", enforce, ctl.Start)
	g.GET("/leaked-keys/:id", read, ctl.Get)
	g.POST("/leaked-keys/:id/stop", enforce, ctl.Stop)
	g.POST("/leaked-keys/:id/sessions-stop", enforce, ctl.SessionsStop)
	g.POST("/leaked-keys/:id/rotate", author, ctl.Rotate)
	g.POST("/leaked-keys/:id/rotate/apply", read, ctl.RotateApply)
	g.POST("/leaked-keys/:id/delete-old-key", read, ctl.DeleteOldKey)
}

func (ctl *LeakedKeyController) svc() *services.LeakedKeyService {
	// TENANT-EXEMPT: not a statement: the service runs every statement in a transaction under row-level security for the token's workspace.
	return services.NewLeakedKeyService(ctl.db())
}

func (ctl *LeakedKeyController) actor(c *gin.Context, ws uuid.UUID) (uuid.UUID, error) {
	// TENANT-EXEMPT: humanActor runs its one statement through tenancy.QueryRowContext.
	uid, err := humanActor(c, ctl.db(), ws)
	if err != nil {
		if errors.Is(err, errNotWorkspaceHuman) {
			return uuid.Nil, services.GovForbidden("A leaked-key decision requires a verified workspace member session.")
		}
		return uuid.Nil, err
	}
	return uuid.Parse(uid)
}

// write runs one write: the actor, the body, the service call, the audit row.
func (ctl *LeakedKeyController) write(c *gin.Context, action string, body any, allowed []string,
	fn func(ws, actor uuid.UUID) (any, string, error)) {
	arCall(c, func(ws uuid.UUID) (any, any, error) {
		actor, err := ctl.actor(c, ws)
		if err != nil {
			return nil, nil, err
		}
		if body != nil && c.Request.ContentLength != 0 {
			if err := decodeARBody(c, body, allowed...); err != nil {
				return nil, nil, err
			}
		}
		out, resID, err := fn(ws, actor)
		if err != nil {
			return nil, nil, err
		}
		auditAdminMutation(c, ws.String(), action, "agent_leaked_key", resID, http.StatusOK, nil, gin.H{"route": c.FullPath(), "id": resID})
		return out, nil, nil
	})
}

func leakedID(c *gin.Context) (uuid.UUID, error) { return aidPathID(c, "id") }

// List handles GET /leaked-keys.
func (ctl *LeakedKeyController) List(c *gin.Context) {
	arCall(c, func(ws uuid.UUID) (any, any, error) {
		if err := arOnlyParams(c, "state", "limit"); err != nil {
			return nil, nil, err
		}
		limit := 0
		if v := c.Query("limit"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil {
				return nil, nil, services.GovBadParam("limit", "limit must be a number.")
			}
			limit = n
		}
		rows, err := ctl.svc().List(c.Request.Context(), ws, c.Query("state"), limit)
		return rows, nil, err
	})
}

// Get handles GET /leaked-keys/:id.
func (ctl *LeakedKeyController) Get(c *gin.Context) {
	arCall(c, func(ws uuid.UUID) (any, any, error) {
		id, err := leakedID(c)
		if err != nil {
			return nil, nil, err
		}
		v, err := ctl.svc().Get(c.Request.Context(), ws, id)
		return v, nil, err
	})
}

// Start handles POST /leaked-keys.
func (ctl *LeakedKeyController) Start(c *gin.Context) {
	var b services.LeakedKeyStartRequest
	ctl.write(c, "leaked_key.start", &b, []string{"from", "access_key_id", "identity_id", "reason", "stop", "revoke_sessions"},
		func(ws, actor uuid.UUID) (any, string, error) {
			out, err := ctl.svc().Start(c.Request.Context(), ws, actor, b)
			if err != nil {
				return nil, "", err
			}
			return out, out.LeakedKey.ID.String(), nil
		})
}

type leakedReasonBody struct {
	Reason     string `json:"reason"`
	IdentityID string `json:"identity_id"`
}

// Stop handles POST /leaked-keys/:id/stop.
func (ctl *LeakedKeyController) Stop(c *gin.Context) {
	var b leakedReasonBody
	ctl.write(c, "leaked_key.stop", &b, []string{"reason"}, func(ws, actor uuid.UUID) (any, string, error) {
		id, err := leakedID(c)
		if err != nil {
			return nil, "", err
		}
		v, err := ctl.svc().Stop(c.Request.Context(), ws, actor, id, b.Reason)
		return v, id.String(), err
	})
}

// SessionsStop handles POST /leaked-keys/:id/sessions-stop.
func (ctl *LeakedKeyController) SessionsStop(c *gin.Context) {
	var b leakedReasonBody
	ctl.write(c, "leaked_key.sessions_stop", &b, []string{"reason", "identity_id"}, func(ws, actor uuid.UUID) (any, string, error) {
		id, err := leakedID(c)
		if err != nil {
			return nil, "", err
		}
		v, err := ctl.svc().SessionsStop(c.Request.Context(), ws, actor, id, b.IdentityID, b.Reason)
		return v, id.String(), err
	})
}

// Rotate handles POST /leaked-keys/:id/rotate.
func (ctl *LeakedKeyController) Rotate(c *gin.Context) {
	var b services.LeakedKeyRotateRequest
	ctl.write(c, "leaked_key.rotate", &b, []string{"handover_secret_arn", "reason"}, func(ws, actor uuid.UUID) (any, string, error) {
		id, err := leakedID(c)
		if err != nil {
			return nil, "", err
		}
		v, err := ctl.svc().Rotate(c.Request.Context(), ws, actor, id, b)
		return v, id.String(), err
	})
}

// RotateApply handles POST /leaked-keys/:id/rotate/apply.
func (ctl *LeakedKeyController) RotateApply(c *gin.Context) {
	var b remediationApplyBody
	ctl.write(c, "leaked_key.rotate_apply", &b, []string{"reason", "preview_revision"}, func(ws, actor uuid.UUID) (any, string, error) {
		id, err := leakedID(c)
		if err != nil {
			return nil, "", err
		}
		note, rev := "", ""
		if b.Reason != nil {
			note = *b.Reason
		}
		if b.PreviewRevision != nil {
			rev = *b.PreviewRevision
		}
		v, err := ctl.svc().RotateApply(c.Request.Context(), ws, actor, id, note, rev)
		return v, id.String(), err
	})
}

// DeleteOldKey handles POST /leaked-keys/:id/delete-old-key.
func (ctl *LeakedKeyController) DeleteOldKey(c *gin.Context) {
	var b leakedReasonBody
	ctl.write(c, "leaked_key.delete_old_key", &b, []string{"reason"}, func(ws, actor uuid.UUID) (any, string, error) {
		id, err := leakedID(c)
		if err != nil {
			return nil, "", err
		}
		v, err := ctl.svc().DeleteOldKey(c.Request.Context(), ws, actor, id, b.Reason)
		return v, id.String(), err
	})
}

/* ------------------------- planned rotation (W8) --------------------------- */

// OldKey handles GET /remediations/:id/old-key.
func (ctl *RemediationController) OldKey(c *gin.Context) {
	arCall(c, func(ws uuid.UUID) (any, any, error) {
		id, err := aidPathID(c, "id")
		if err != nil {
			return nil, nil, err
		}
		v, err := ctl.svc().OldKey(c.Request.Context(), ws, id)
		return v, nil, err
	})
}

// DeactivateOldKey handles POST /remediations/:id/old-key/deactivate.
func (ctl *RemediationController) DeactivateOldKey(c *gin.Context) {
	arCall(c, func(ws uuid.UUID) (any, any, error) {
		id, err := aidPathID(c, "id")
		if err != nil {
			return nil, nil, err
		}
		actor, err := ctl.actor(c, ws)
		if err != nil {
			return nil, nil, err
		}
		reason, err := ctl.reasonBody(c)
		if err != nil {
			return nil, nil, err
		}
		v, err := ctl.svc().DeactivateOldKey(c.Request.Context(), ws, id, actor, reason)
		if err != nil {
			return nil, nil, err
		}
		auditAdminMutation(c, ws.String(), "remediation.old_key.deactivate", "agent_remediation", id.String(), http.StatusOK, nil,
			gin.H{"old_key_id": v.OldKeyID, "old_key_state": v.OldKey.State})
		return v, nil, nil
	})
}

// DeleteOldKey handles POST /remediations/:id/old-key/delete.
func (ctl *RemediationController) DeleteOldKey(c *gin.Context) {
	arCall(c, func(ws uuid.UUID) (any, any, error) {
		id, err := aidPathID(c, "id")
		if err != nil {
			return nil, nil, err
		}
		actor, err := ctl.actor(c, ws)
		if err != nil {
			return nil, nil, err
		}
		reason, err := ctl.reasonBody(c)
		if err != nil {
			return nil, nil, err
		}
		v, err := ctl.svc().RequestOldKeyDelete(c.Request.Context(), ws, id, actor, reason)
		if err != nil {
			return nil, nil, err
		}
		auditAdminMutation(c, ws.String(), "remediation.old_key.delete_requested", "agent_remediation", id.String(), http.StatusOK, nil,
			gin.H{"old_key_id": v.OldKey.OldKeyID, "pending_change_id": v.PendingChange.ID})
		return v, nil, nil
	})
}
