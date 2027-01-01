package platform

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/services"
)

// Declared policies (services/agent_declared_policy.go); :id is the identity's:
//
//	GET  /agent-runtime/declared-policies          (read) ?state=&identity_id=
//	PUT  /agent-runtime/declared-policies/:id      {allow, reason}: at once, or a
//	                                               pending change when it allows more
//	POST /agent-runtime/declared-policies/:id/end  {reason}: a pending change

// ListDeclaredPolicies handles GET /declared-policies.
func (ctl *AgentRuntimeAlertsController) ListDeclaredPolicies(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	var identity *uuid.UUID
	if q := c.Query("identity_id"); q != "" {
		id, err := uuid.Parse(q)
		if err != nil {
			govErrorOut(c, services.GovBadParam("identity_id", "identity_id must be a UUID."))
			return
		}
		identity = &id
	}
	// TENANT-EXEMPT: not a statement here: the service reads under row-level security for the token's workspace.
	rows, err := services.ListAgentDeclaredPolicies(c.Request.Context(), ctl.db(), ws, c.Query("state"), identity)
	if err != nil {
		govErrorOut(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": rows})
}

// SetDeclaredPolicy handles PUT /declared-policies/:id.
func (ctl *AgentRuntimeAlertsController) SetDeclaredPolicy(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	id, ok := agentAlertPathID(c)
	if !ok {
		return
	}
	actor, ok := ctl.actor(c, ws)
	if !ok {
		return
	}
	var b struct {
		Allow  []string `json:"allow"`
		Reason string   `json:"reason"`
	}
	if err := c.ShouldBindJSON(&b); err != nil {
		govErrorOut(c, services.GovBadParam("body", "The body must be JSON: {allow: [operation, ...], reason}."))
		return
	}
	// TENANT-EXEMPT: not a statement here: the service writes under row-level security for the token's workspace.
	r, err := services.SetAgentDeclaredPolicy(c.Request.Context(), ctl.db(), ws, id, actor, b.Allow, b.Reason)
	ctl.declaredPolicyOut(c, ws, id, "agent_declared_policy.set", r, err)
}

// EndDeclaredPolicy handles POST /declared-policies/:id/end.
func (ctl *AgentRuntimeAlertsController) EndDeclaredPolicy(c *gin.Context) {
	ws, id, actor, body, ok := ctl.decision(c)
	if !ok {
		return
	}
	// TENANT-EXEMPT: not a statement here: the service writes under row-level security for the token's workspace.
	r, err := services.EndAgentDeclaredPolicy(c.Request.Context(), ctl.db(), ws, id, actor, body.Reason)
	ctl.declaredPolicyOut(c, ws, id, "agent_declared_policy.end", r, err)
}

func (ctl *AgentRuntimeAlertsController) declaredPolicyOut(c *gin.Context, ws, id uuid.UUID, action string, r *services.AgentDeclaredPolicyResult, err error) {
	if err != nil {
		govErrorOut(c, err)
		return
	}
	auditAdminMutation(c, ws.String(), action, "cloud_identity", id.String(), http.StatusOK, nil, r)
	answerPending(c, http.StatusOK, gin.H{"data": r}, r)
}
