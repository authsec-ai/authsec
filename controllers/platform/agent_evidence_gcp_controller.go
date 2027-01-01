package platform

import (
	"errors"
	"log"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	repositories "github.com/authsec-ai/authsec/repository"
	"github.com/authsec-ai/authsec/services"
)

func gcpIngestErr(c *gin.Context, err error) {
	switch {
	case errors.Is(err, repositories.ErrCloudConnectorNotFound), errors.Is(err, services.ErrGCPIngestNotFound):
		policyNotFound(c)
	case errors.Is(err, services.ErrGCPConnectorRevoked):
		policyErr(c, http.StatusConflict, "connector_revoked", err.Error(), nil)
	case errors.Is(err, services.ErrGCPPushAccount):
		policyErr(c, http.StatusBadRequest, "invalid_service_account", err.Error(), nil)
	default:
		govErrorOut(c, err)
	}
}

// GetGCPIngest handles GET /agent-runtime/gcp/connectors/:id/ingest.
func (ctl *AgentEvidenceController) GetGCPIngest(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	id, ok := pathUUID(c)
	if !ok {
		return
	}
	v, err := ctl.collectors.GetGCP(c.Request.Context(), ws, id)
	if err != nil {
		gcpIngestErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": v})
}

// EnableGCPIngest handles POST /agent-runtime/gcp/connectors/:id/ingest: the
// service account whose pushes the connector accepts, set or changed.
func (ctl *AgentEvidenceController) EnableGCPIngest(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	id, ok := pathUUID(c)
	if !ok {
		return
	}
	actor, ok := ctl.actor(c, ws)
	if !ok {
		return
	}
	var in struct {
		ServiceAccount string `json:"service_account"`
	}
	if err := c.ShouldBindJSON(&in); err != nil {
		gcpIngestErr(c, services.ErrGCPPushAccount)
		return
	}
	v, err := ctl.collectors.EnableGCP(c.Request.Context(), ws, id, in.ServiceAccount, actor.String())
	if err != nil {
		gcpIngestErr(c, err)
		return
	}
	auditAdminMutation(c, ws.String(), "agent_evidence.gcp_ingest", "agent_ingest_secret", id.String(), http.StatusOK, nil,
		map[string]any{"service_account": v.ServiceAccount})
	c.JSON(http.StatusOK, gin.H{"data": v,
		"note": "Create a Pub/Sub push subscription to endpoint_path on this server, authenticated as service_account, with this audience."})
}

// RevokeGCPIngest handles DELETE /agent-runtime/gcp/connectors/:id/ingest.
func (ctl *AgentEvidenceController) RevokeGCPIngest(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	id, ok := pathUUID(c)
	if !ok {
		return
	}
	if _, ok := ctl.actor(c, ws); !ok {
		return
	}
	v, err := ctl.collectors.RevokeGCP(c.Request.Context(), ws, id)
	if err != nil {
		gcpIngestErr(c, err)
		return
	}
	auditAdminMutation(c, ws.String(), "agent_evidence.gcp_ingest_revoke", "agent_ingest_secret", id.String(), http.StatusOK, nil, nil)
	c.JSON(http.StatusOK, gin.H{"data": v})
}

// IngestGCPEvents handles POST /authsec/ingest/gcp/events/:connector.
func (ctl *AgentEvidenceController) IngestGCPEvents(c *gin.Context) {
	ctx := c.Request.Context()
	// TENANT-EXEMPT: the 170 schema check reads the Postgres catalog only.
	if ok, _ := services.AgentEvidenceStatus(ctl.db()); !ok {
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "evidence ingest is not available on this server"})
		return
	}
	token, bearer := strings.CutPrefix(c.GetHeader("Authorization"), "Bearer ")
	id, err := uuid.Parse(c.Param("connector"))
	if !bearer || err != nil {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "missing or unaccepted token"})
		return
	}
	p, err := ctl.collectors.AuthenticateGCP(ctx, id, token)
	if err != nil {
		log.Printf("[collector] kind=gcp stage=auth outcome=error err=%v", err)
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "could not verify the token; retry"})
		return
	}
	if p == nil {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "missing or unaccepted token"})
		return
	}
	if !ctl.collectors.Allow(p.ConnectorID) {
		c.Header("Retry-After", "1")
		c.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": "rate limit exceeded for this connector"})
		return
	}
	body, ok := readCollectorBody(c)
	if !ok {
		return
	}
	res, err := ctl.collectors.IngestGCP(ctx, *p, body)
	if err == nil {
		// Also for a refused message: any other answer makes Pub/Sub send it
		// again for days.
		c.JSON(http.StatusAccepted, gin.H{"success": res.Rejected == 0, "data": res})
		return
	}
	collectorOut(c, "gcp", p, res, err)
}
