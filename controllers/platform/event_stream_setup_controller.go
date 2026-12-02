package platform

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/middlewares"
	"github.com/authsec-ai/authsec/services"
)

// Stream setup that never rotates by accident (SPEC-authsec-iga-backend.md
// §5.4 item 5; services/agent_event_stream_setup.go, DECISION A4-6):
//
//	POST /authsec/discovery/aws/connectors/:id/event-stream/enable  discovery:admin, tier 1
//	  {silent_after_minutes?}  ?launch_region=
//	  200 {success, data: {stream, secret: "aev_..."|null, enabled: bool,
//	       rotated: false, cloudformation}, meta}
//	  enabled true: this call turned the stream on and data.secret is its
//	  secret (shown once). enabled false: the stream was already on; nothing
//	  changed but silent_after_minutes, and data.secret is null.
//	POST /authsec/discovery/aws/connectors/:id/event-stream/rotate  discovery:admin, tier 1
//	  200 {success, data: {stream, secret: "aev_...", enabled: false, rotated: true,
//	       cloudformation}, meta}
//	  409 event_stream_not_enabled without an active stream.
//
// Both are tiered writes (governance_tiers.go), so they take Idempotency-Key;
// their answers carry a secret and are never kept (DECISION A4-7): a lost
// rotate answer is recovered by rotating again under a new key.
//
// GET .../event-stream gains "setup" (stages and regions, additive).

// EventStreamSetupController serves enable and rotate.
type EventStreamSetupController struct {
	db func() *gorm.DB
}

// NewEventStreamSetupControllerFor builds the controller over the graph
// controller's database.
func NewEventStreamSetupControllerFor(g *IGAGraphReadController) *EventStreamSetupController {
	return &EventStreamSetupController{db: g.db}
}

// MountEventStreamSetupRoutes mounts enable and rotate behind auth and the
// tier guard.
func MountEventStreamSetupRoutes(r gin.IRouter, ctl *EventStreamSetupController, auth gin.HandlerFunc) {
	g := r.Group("/authsec/discovery/aws/connectors/:id/event-stream", auth, TierGuard())
	admin := middlewares.Require("discovery", "admin")
	g.POST("/enable", admin, ctl.Enable)
	g.POST("/rotate", admin, ctl.Rotate)
}

func (ctl *EventStreamSetupController) inner() *AgentRuntimeIngestController {
	var db *gorm.DB
	if ctl.db != nil {
		db = ctl.db()
	}
	return NewAgentRuntimeIngestController(db)
}

// Enable handles POST .../event-stream/enable.
func (ctl *EventStreamSetupController) Enable(c *gin.Context) {
	in := ctl.inner()
	ws, id, actor, ok := in.eventStreamTarget(c)
	if !ok {
		return
	}
	silentAfter, ok := eventStreamSilentAfter(c)
	if !ok {
		return
	}
	launch, lerr := services.NormalizeLaunchRegion(c.Query("launch_region"))
	if lerr != nil {
		awsP2Error(c, http.StatusUnprocessableEntity, "invalid_parameter", lerr.Error(), gin.H{"parameter": "launch_region"})
		return
	}
	view, secret, enabled, err := in.svc.Enable(c.Request.Context(), ws, id, actor, silentAfter)
	if err != nil {
		eventStreamSetupError(c, err)
		return
	}
	if enabled {
		auditAdminMutation(c, ws.String(), "enable_agent_event_stream", "cloud_connector", id.String(), http.StatusOK, nil, view)
	}
	c.Header("Cache-Control", "no-store")
	resp := eventStreamSetupBody(view, secret, enabled, false, id, launch)
	c.JSON(http.StatusOK, resp)
}

// Rotate handles POST .../event-stream/rotate.
func (ctl *EventStreamSetupController) Rotate(c *gin.Context) {
	in := ctl.inner()
	ws, id, _, ok := in.eventStreamTarget(c)
	if !ok {
		return
	}
	if !emptyOrJSONObject(c) {
		return
	}
	launch, lerr := services.NormalizeLaunchRegion(c.Query("launch_region"))
	if lerr != nil {
		awsP2Error(c, http.StatusUnprocessableEntity, "invalid_parameter", lerr.Error(), gin.H{"parameter": "launch_region"})
		return
	}
	view, secret, err := in.svc.Rotate(c.Request.Context(), ws, id)
	if err != nil {
		eventStreamSetupError(c, err)
		return
	}
	auditAdminMutation(c, ws.String(), "rotate_agent_event_stream", "cloud_connector", id.String(), http.StatusOK, nil, view)
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, eventStreamSetupBody(view, secret, false, true, id, launch))
}

// eventStreamSetupBody is the old POST's body plus "enabled"; the secret is
// null when none was set.
func eventStreamSetupBody(view services.AgentEventStreamView, secret string, enabled, rotated bool, id uuid.UUID, launch string) gin.H {
	resp := eventStreamCreatedBody(view, secret, rotated, id, time.Now().UTC())
	data := resp["data"].(gin.H)
	data["enabled"] = enabled
	if secret == "" {
		data["secret"] = nil
		resp["meta"].(gin.H)["note"] = "the event stream was already enabled; no secret was set (rotate it with POST .../event-stream/rotate)"
	}
	data["cloudformation"].(gin.H)["deploy"] = services.BuildEventStreamDeploy(id, launch, services.EventStreamSecretInResponse)
	return resp
}

func eventStreamSetupError(c *gin.Context, err error) {
	if errors.Is(err, services.ErrAgentEventStreamNotEnabled) {
		awsP2Error(c, http.StatusConflict, "event_stream_not_enabled", err.Error(), nil)
		return
	}
	eventStreamError(c, err)
}

// eventStreamSilentAfter reads the optional {silent_after_minutes} body.
func eventStreamSilentAfter(c *gin.Context) (*time.Duration, bool) {
	raw, err := io.ReadAll(io.LimitReader(c.Request.Body, 16<<10))
	if err != nil {
		awsP2Error(c, http.StatusBadRequest, "invalid_parameter", "could not read the request body", gin.H{"parameter": "body"})
		return nil, false
	}
	var body postEventStreamBody
	if len(bytes.TrimSpace(raw)) > 0 {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&body); err != nil {
			awsP2Error(c, http.StatusBadRequest, "invalid_parameter", "invalid request body: "+err.Error(), gin.H{"parameter": "body"})
			return nil, false
		}
	}
	if body.SilentAfterMinutes == nil {
		return nil, true
	}
	d := time.Duration(*body.SilentAfterMinutes) * time.Minute
	return &d, true
}

// emptyOrJSONObject accepts no body or {} (rotate takes no parameters).
func emptyOrJSONObject(c *gin.Context) bool {
	raw, err := io.ReadAll(io.LimitReader(c.Request.Body, 16<<10))
	if err == nil {
		t := bytes.TrimSpace(raw)
		if len(t) == 0 || bytes.Equal(t, []byte("{}")) {
			return true
		}
	}
	awsP2Error(c, http.StatusBadRequest, "invalid_parameter", "rotate takes no body", gin.H{"parameter": "body"})
	return false
}
