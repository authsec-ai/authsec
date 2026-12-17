package platform

import (
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// AWS integration health and Test connection (P3 health,
// wt/CONTRACT-aws-health.md Part H). Workspace from the token only; another
// workspace's connector or test is 404 like an absent one:
//
//	GET  /authsec/discovery/aws/connectors/:id/health             discovery:read
//	POST /authsec/discovery/aws/connectors/:id/health/test        discovery:admin
//	GET  /authsec/discovery/aws/connectors/:id/health/test        discovery:read
//	GET  /authsec/discovery/aws/connectors/:id/health/test/:tid   discovery:read
//
// The handlers live on AgentRuntimeIngestController: the one instance that
// answers the ingest also knows each connector's last ingest answer.

// GetAWSHealth handles GET .../health (?refresh=true re-reads AWS, at most
// once a minute).
func (ctl *AgentRuntimeIngestController) GetAWSHealth(c *gin.Context) {
	ws, id, _, ok := ctl.eventStreamTarget(c)
	if !ok {
		return
	}
	h, err := ctl.svc.Health(c.Request.Context(), ws, id, queryTrue(c, "refresh"))
	if err != nil {
		eventStreamError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true, "data": h, "meta": gin.H{"as_of": time.Now().UTC()}})
}

// StartAWSConnectionTest handles POST .../health/test.
func (ctl *AgentRuntimeIngestController) StartAWSConnectionTest(c *gin.Context) {
	ws, id, actor, ok := ctl.eventStreamTarget(c)
	if !ok {
		return
	}
	v, err := ctl.svc.StartConnectionTest(c.Request.Context(), ws, id, actor)
	if err != nil {
		eventStreamError(c, err)
		return
	}
	c.JSON(http.StatusAccepted, gin.H{"success": true, "data": v, "meta": gin.H{"as_of": time.Now().UTC(),
		"poll": "/authsec/discovery/aws/connectors/" + id.String() + "/health/test/" + v.ID.String()}})
}

// ListAWSConnectionTests handles GET .../health/test.
func (ctl *AgentRuntimeIngestController) ListAWSConnectionTests(c *gin.Context) {
	ws, id, _, ok := ctl.eventStreamTarget(c)
	if !ok {
		return
	}
	out, err := ctl.svc.ConnectionTests(c.Request.Context(), ws, id)
	if err != nil {
		eventStreamError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true, "data": out, "meta": gin.H{"as_of": time.Now().UTC()}})
}

// GetAWSConnectionTest handles GET .../health/test/:tid.
func (ctl *AgentRuntimeIngestController) GetAWSConnectionTest(c *gin.Context) {
	ws, id, _, ok := ctl.eventStreamTarget(c)
	if !ok {
		return
	}
	tid, err := uuid.Parse(c.Param("tid"))
	if err != nil {
		awsP2Error(c, http.StatusNotFound, "not_found", "test not found", nil)
		return
	}
	v, err := ctl.svc.ConnectionTest(c.Request.Context(), ws, id, tid)
	if err != nil {
		eventStreamError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true, "data": v, "meta": gin.H{"as_of": time.Now().UTC()}})
}
