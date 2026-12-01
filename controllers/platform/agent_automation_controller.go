package platform

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/authsec-ai/authsec/services"
)

// Declared automation identities (L2, services/agent_automation_identity.go):
//
//	GET  /agent-runtime/automation-identities          (read)
//	POST /agent-runtime/automation-identities          tier 3: a pending change a
//	                                                    second person approves at
//	                                                    POST /pending-changes/:id/approve
//	POST /agent-runtime/automation-identities/:id/end  tier 1 (tightens)

// ListAutomationIdentities handles GET /automation-identities (?state=).
func (ctl *AgentRuntimeAlertsController) ListAutomationIdentities(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	// TENANT-EXEMPT: not a statement here: the service reads under row-level security for the token's workspace.
	rows, err := services.ListAgentAutomations(c.Request.Context(), ctl.db(), ws, c.Query("state"))
	if err != nil {
		govErrorOut(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": rows})
}

// CreateAutomationIdentity handles POST /automation-identities (tier 3): 202
// with the pending change a second person approves.
func (ctl *AgentRuntimeAlertsController) CreateAutomationIdentity(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	actor, ok := ctl.actor(c, ws)
	if !ok {
		return
	}
	var req services.AgentAutomationRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		govErrorOut(c, services.GovBadParam("body",
			"The body must be JSON: {kind, principal_pattern, user_agent_product?, oidc_provider?, d3_effect?, reason}."))
		return
	}
	// TENANT-EXEMPT: not a statement here: the service writes under row-level security for the token's workspace.
	r, err := services.RequestAgentAutomation(c.Request.Context(), ctl.db(), ws, actor, req)
	if err != nil {
		govErrorOut(c, err)
		return
	}
	auditAdminMutation(c, ws.String(), "agent_automation.request", "pending_change", r.PendingChange.ID.String(), http.StatusAccepted, nil, r)
	c.JSON(http.StatusAccepted, withPending(c, gin.H{"data": r}, r))
}

// EndAutomationIdentity handles POST /automation-identities/:id/end.
func (ctl *AgentRuntimeAlertsController) EndAutomationIdentity(c *gin.Context) {
	ws, id, actor, body, ok := ctl.decision(c)
	if !ok {
		return
	}
	// TENANT-EXEMPT: not a statement here: the service writes under row-level security for the token's workspace.
	v, err := services.EndAgentAutomation(c.Request.Context(), ctl.db(), ws, id, actor, body.Reason)
	if err != nil {
		govErrorOut(c, err)
		return
	}
	auditAdminMutation(c, ws.String(), "agent_automation.end", "agent_automation_identity", id.String(), http.StatusOK, nil, v)
	c.JSON(http.StatusOK, gin.H{"data": v})
}
