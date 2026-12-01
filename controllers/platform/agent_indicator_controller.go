package platform

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/services"
)

// Workspace R-INDICATOR entries (SecOps N1, PR #114 review §2;
// services/agent_indicator_entries.go), under /api/iga/v1/agent-runtime,
// behind the tier guard:
//
//	GET  /indicators?all=true      governance:read or discovery:read  the platform feed and this workspace's entries
//	POST /indicators               governance:enforce (tier 1)  {kind: ip|user_agent, value, source, days?}
//	POST /indicators/:id/expire    governance:enforce (tier 3)  {reason}: 202 waiting for a second person,
//	                                                            200 applied (break-glass)
//
// Approval of an early expiry is the pending-change route
// (POST /pending-changes/:id/approve, a second person with governance:approve).
// The platform feed is not writable here (DECISION N1-8). The workspace is the
// token's; another workspace's entry is 404.

// RegisterAgentIndicatorWriteRoutes adds the write routes to the evidence
// route table's agent-runtime group.
func RegisterAgentIndicatorWriteRoutes(ar gin.IRoutes, ctl *AgentEvidenceController, enforce gin.HandlerFunc) {
	ar.POST("/indicators", enforce, ctl.requireSchema, ctl.requireAlerts, ctl.AddIndicator)
	ar.POST("/indicators/:id/expire", enforce, ctl.requireSchema, ctl.requireAlerts, ctl.ExpireIndicator)
}

// TENANT-EXEMPT: not a statement here: the service runs every statement in a transaction under row-level security for the token's workspace.
func (ctl *AgentEvidenceController) indicators() *services.AgentIndicatorService {
	return services.NewAgentIndicatorService(ctl.db())
}

// indicatorActor is the verified workspace member making the change.
func (ctl *AgentEvidenceController) indicatorActor(c *gin.Context, ws uuid.UUID) (uuid.UUID, bool) {
	// TENANT-EXEMPT: not a statement here: humanActor checks the membership under the token's workspace (tenancy.QueryRowContext).
	uid, err := humanActor(c, ctl.db(), ws)
	if err != nil {
		if errors.Is(err, errNotWorkspaceHuman) {
			policyErr(c, http.StatusForbidden, "forbidden", "Indicator changes require a verified workspace member session.", nil)
			return uuid.Nil, false
		}
		policyInternal(c, err)
		return uuid.Nil, false
	}
	id, err := uuid.Parse(uid)
	if err != nil {
		policyErr(c, http.StatusForbidden, "forbidden", "Indicator changes require a verified workspace member session.", nil)
		return uuid.Nil, false
	}
	return id, true
}

// AddIndicator handles POST /agent-runtime/indicators.
func (ctl *AgentEvidenceController) AddIndicator(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	actor, ok := ctl.indicatorActor(c, ws)
	if !ok {
		return
	}
	var req services.AgentIndicatorEntryRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		govErrorOut(c, services.GovBadParam("body", "The body must be JSON: {kind, value, source, days?}."))
		return
	}
	e, err := ctl.indicators().Add(c.Request.Context(), ws, actor, req)
	if err != nil {
		govErrorOut(c, err)
		return
	}
	auditAdminMutation(c, ws.String(), "agent_indicator.add", "agent_indicator_entry", e.ID.String(), http.StatusCreated, nil, e)
	c.JSON(http.StatusCreated, gin.H{"data": e})
}

// ExpireIndicator handles POST /agent-runtime/indicators/:id/expire.
func (ctl *AgentEvidenceController) ExpireIndicator(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		policyNotFound(c)
		return
	}
	actor, ok := ctl.indicatorActor(c, ws)
	if !ok {
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		govErrorOut(c, services.GovBadParam("body", "The body must be JSON: {reason}."))
		return
	}
	r, err := ctl.indicators().Expire(c.Request.Context(), ws, id, actor, body.Reason)
	if err != nil {
		govErrorOut(c, err)
		return
	}
	status := http.StatusOK
	if r.Pending {
		status = http.StatusAccepted
	}
	auditAdminMutation(c, ws.String(), "agent_indicator.expire", "agent_indicator_entry", id.String(), status, nil, r)
	c.JSON(status, withPending(c, gin.H{"data": r}, r))
}
