package platform

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/igaread"
	repositories "github.com/authsec-ai/authsec/repository"
	"github.com/authsec-ai/authsec/services"
)

// Agent runtime event stream and templates (SPEC-agent-runtime-visibility.md
// §5.4 as amended in §10, §5.6).
//
// Ingest, no AuthMiddleware -- the credential is the connector's event secret:
//
//	POST /authsec/ingest/aws/events      X-AuthSec-Event-Secret
//	  202 accepted (counts) | 400 bad body | 401 unknown secret |
//	  403 every event for another account | 413 too large | 429 rate limited |
//	  503 sinks failed (the events stay unseen; EventBridge retries)
//
// Admin, workspace from the token only (AuthMiddleware), errors in the §5.2
// envelope the Phase 2 connector routes use:
//
//	POST   /authsec/discovery/aws/connectors/:id/event-stream           discovery:admin
//	GET    /authsec/discovery/aws/connectors/:id/event-stream           discovery:read
//	DELETE /authsec/discovery/aws/connectors/:id/event-stream           discovery:admin
//	GET    /authsec/discovery/aws/connectors/:id/event-stream/template  discovery:read
//
// SecOps C1 extends these (no parallel API): GET and POST .../event-stream
// carry a deploy block (Quick Create links for the StackSet launcher and the
// single-region stack, ?launch_region=, default us-east-1) and GET carries
// the per-region delivery state; .../template takes ?variant=region|stackset.
//	GET    /authsec/discovery/aws/templates/model-access?mode=&form=    discovery:read
//
// Another workspace's connector is 404, like an absent one.

// AgentRuntimeIngestController serves the routes above. One instance serves
// every request: its service holds the per-connector rate limits.
type AgentRuntimeIngestController struct {
	svc *services.AgentRuntimeIngestService
}

// NewAgentRuntimeIngestController constructs the controller.
func NewAgentRuntimeIngestController(db *gorm.DB) *AgentRuntimeIngestController {
	return &AgentRuntimeIngestController{svc: services.NewAgentRuntimeIngestService(db)}
}

// WithService replaces the service (tests).
func (ctl *AgentRuntimeIngestController) WithService(svc *services.AgentRuntimeIngestService) *AgentRuntimeIngestController {
	ctl.svc = svc
	return ctl
}

/* ---------------------------------- ingest -------------------------------- */

// IngestAWSEvents handles POST /authsec/ingest/aws/events. The workspace and
// connector come from the secret only; the body is never logged.
//
// AS-271: everything before the answer shares one budget under EventBridge's
// 5 seconds (services.AgentEventRequestBudget); the rate limit is per
// connector and region (the envelope's region, read after the body); every
// answer is counted per connector (status and time).
func (ctl *AgentRuntimeIngestController) IngestAWSEvents(c *gin.Context) {
	start := time.Now()
	connector := ""
	defer func() { ctl.svc.RecordIngest(connector, c.Writer.Status(), time.Since(start)) }()
	ctx, cancel := context.WithTimeout(c.Request.Context(), services.AgentEventRequestBudget)
	defer cancel()
	secret := strings.TrimSpace(c.GetHeader(services.AgentEventSecretHeader))
	if secret == "" {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "missing " + services.AgentEventSecretHeader})
		return
	}
	p, err := ctl.svc.Authenticate(ctx, secret)
	if err != nil {
		log.Printf("[agent-event-ingest] stage=auth outcome=error err=%v", err)
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "could not verify the event secret; retry"})
		return
	}
	if p == nil {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unknown or revoked event secret"})
		return
	}
	connector = p.ConnectorID.String()
	if c.Request.ContentLength > services.AgentEventMaxRequestBytes {
		c.AbortWithStatusJSON(http.StatusRequestEntityTooLarge, gin.H{"error": "request larger than 1 MB"})
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(c.Writer, c.Request.Body, services.AgentEventMaxRequestBytes))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			c.AbortWithStatusJSON(http.StatusRequestEntityTooLarge, gin.H{"error": "request larger than 1 MB"})
			return
		}
		c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "could not read the request body"})
		return
	}
	if !ctl.svc.AllowRegion(p.ConnectorID, services.AgentEventRegionOf(body)) {
		c.Header("Retry-After", "1")
		c.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": "rate limit exceeded for this connector and region"})
		return
	}

	res, err := ctl.svc.Ingest(ctx, *p, body)
	switch {
	case errors.Is(err, services.ErrAgentEventBadBody):
		c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	case errors.Is(err, services.ErrAgentEventTooLarge):
		c.AbortWithStatusJSON(http.StatusRequestEntityTooLarge, gin.H{"error": err.Error()})
		return
	case errors.Is(err, services.ErrAgentEventUnauthenticated):
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	case errors.Is(err, services.ErrAgentEventDispatch):
		c.Header("Retry-After", "5")
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": err.Error(), "result": res})
		return
	case err != nil:
		log.Printf("[agent-event-ingest] stage=ingest workspace=%s connector=%s outcome=error err=%v",
			p.WorkspaceID, p.ConnectorID, err)
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "the events could not be recorded; retry"})
		return
	}
	if res.Rejected > 0 {
		log.Printf("[agent-event-ingest] workspace=%s connector=%s received=%d rejected_account=%d rejected_invalid=%d",
			p.WorkspaceID, p.ConnectorID, res.Received, res.RejectedAccount, res.RejectedInvalid)
	}
	if res.Received > 0 && res.Rejected == res.Received {
		// Nothing was for this connector's account (403), or nothing was a
		// CloudTrail event at all (400). Neither is worth a retry.
		status := http.StatusBadRequest
		if res.RejectedAccount > 0 {
			status = http.StatusForbidden
		}
		c.AbortWithStatusJSON(status, gin.H{"error": "every event was refused", "result": res})
		return
	}
	c.JSON(http.StatusAccepted, gin.H{"success": true, "data": res})
}

/* --------------------------------- admin ---------------------------------- */

// eventStreamTarget resolves the token's workspace and the route's connector,
// after the stream's schema verified (503 with the reason until then).
func (ctl *AgentRuntimeIngestController) eventStreamTarget(c *gin.Context) (uuid.UUID, uuid.UUID, string, bool) {
	if ok, reason := ctl.svc.Available(); !ok {
		awsP2Error(c, http.StatusServiceUnavailable, services.GovCodeAgentRuntimeUnavailable,
			"Agent runtime visibility is not available on this server.", gin.H{"reason": reason})
		return uuid.Nil, uuid.Nil, "", false
	}
	ws, actor, err := workspaceAndActorFrom(c)
	if err != nil {
		awsP2Error(c, http.StatusUnauthorized, "unauthenticated", err.Error(), nil)
		return uuid.Nil, uuid.Nil, "", false
	}
	id, rerr := igaread.RouteID(igaread.RefConnector, c.Param("id"))
	if rerr != nil {
		awsP2Error(c, http.StatusNotFound, "not_found", "connector not found", nil)
		return uuid.Nil, uuid.Nil, "", false
	}
	return ws, id, actor, true
}

func eventStreamError(c *gin.Context, err error) {
	var ge *services.GovError
	switch {
	case errors.As(err, &ge):
		// The integration lifecycle's refusal (wt/CONTRACT-lifecycle.md §5).
		awsP2Error(c, ge.Status, ge.Code, ge.Message, gin.H(ge.Detail))
	case errors.Is(err, repositories.ErrCloudConnectorNotFound):
		awsP2Error(c, http.StatusNotFound, "not_found", "connector not found", nil)
	case errors.Is(err, services.ErrAgentEventStreamNotFound):
		awsP2Error(c, http.StatusNotFound, "not_found", err.Error(), nil)
	case errors.Is(err, services.ErrAWSConnectorRevoked):
		awsP2Error(c, http.StatusConflict, "connector_revoked", err.Error(), nil)
	case errors.Is(err, services.ErrAgentEventSilentAfter):
		awsP2Error(c, http.StatusUnprocessableEntity, "invalid_parameter", err.Error(),
			gin.H{"parameter": "silent_after_minutes"})
	default:
		log.Printf("[agent-event-stream] outcome=error err=%v", err)
		awsP2Error(c, http.StatusInternalServerError, "internal_error",
			"the event stream could not be read or changed", nil)
	}
}

type postEventStreamBody struct {
	// SilentAfterMinutes: how long without events before the stream reads as
	// silent (15 .. 10080). Omitted keeps the current value (360 for a new one).
	SilentAfterMinutes *int `json:"silent_after_minutes"`
}

// CreateEventStream handles POST .../aws/connectors/:id/event-stream: turns
// the stream on. The secret is in this response and nowhere else, ever.
//
// DECISION F4-11 (SecOps review fix F4; SPEC §5.4 item 5 "stream setup never
// rotates by accident"): this route no longer rotates. On a stream that is
// already on it answers like POST .../event-stream/enable: 200, the stream,
// data.secret null, data.rotated false, data.enabled false, and a meta note
// naming POST .../event-stream/rotate. Today's console keeps working for
// turning the stream on (its first call returns the secret as before); a
// second call -- a retry, a double click, a page that "ensures" the stream --
// no longer replaces the secret every deployed stack holds. Rotating is only
// POST .../rotate.
func (ctl *AgentRuntimeIngestController) CreateEventStream(c *gin.Context) {
	ws, id, actor, ok := ctl.eventStreamTarget(c)
	if !ok {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(c.Request.Body, 16<<10))
	if err != nil {
		awsP2Error(c, http.StatusBadRequest, "invalid_parameter", "could not read the request body",
			gin.H{"parameter": "body"})
		return
	}
	var body postEventStreamBody
	if len(bytes.TrimSpace(raw)) > 0 {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&body); err != nil {
			awsP2Error(c, http.StatusBadRequest, "invalid_parameter",
				"invalid request body: "+err.Error(), gin.H{"parameter": "body"})
			return
		}
	}
	var silentAfter *time.Duration
	if body.SilentAfterMinutes != nil {
		d := time.Duration(*body.SilentAfterMinutes) * time.Minute
		silentAfter = &d
	}
	launch, lerr := services.NormalizeLaunchRegion(c.Query("launch_region"))
	if lerr != nil {
		awsP2Error(c, http.StatusUnprocessableEntity, "invalid_parameter", lerr.Error(), gin.H{"parameter": "launch_region"})
		return
	}
	view, secret, enabled, err := ctl.svc.Enable(c.Request.Context(), ws, id, actor, silentAfter)
	if err != nil {
		eventStreamError(c, err)
		return
	}
	// The audit record carries the view: the secret prefix, never the secret.
	if enabled {
		auditAdminMutation(c, ws.String(), "enable_agent_event_stream", "cloud_connector", id.String(), http.StatusOK, nil, view)
	}

	c.Header("Cache-Control", "no-store")
	// DECISION A4-6: unchanged for today's console, deprecated for the new
	// one (enable and rotate are separate routes; event_stream_setup_controller.go).
	c.Header("Deprecation", "true")
	c.Header("Link", `</authsec/discovery/aws/connectors/`+id.String()+`/event-stream/enable>; rel="successor-version"`)
	// enable's body (the deploy links carry no secret: their parameter list
	// names it by the same placeholder as the rest of this response).
	resp := eventStreamSetupBody(view, secret, enabled, false, id, launch)
	resp["meta"].(gin.H)["deprecated"] = gin.H{
		"successors": []string{"POST .../event-stream/enable", "POST .../event-stream/rotate"},
		"note":       "this route enables a stream that is not on and changes nothing else; rotate with POST .../event-stream/rotate",
	}
	c.JSON(http.StatusOK, resp)
}

// eventStreamCreatedBody is the create/rotate response. The secret is in
// data.secret and in NO other field: the stack parameters carry a
// placeholder for EventSecret.
func eventStreamCreatedBody(view services.AgentEventStreamView, secret string, rotated bool, id uuid.UUID, now time.Time) gin.H {
	return gin.H{
		"success": true,
		"data": gin.H{
			"stream":  view,
			"secret":  secret,
			"rotated": rotated,
			"cloudformation": gin.H{
				"template_url": "/authsec/discovery/aws/connectors/" + id.String() + "/event-stream/template",
				"parameters":   services.EventStreamStackParameters(view.EndpointURL, services.EventStreamSecretInResponse, id),
				"notes":        services.EventStreamNotes(),
			},
		},
		"meta": gin.H{
			"as_of": now,
			"note":  "the secret is shown only in this response, in data.secret; store it in the stack's EventSecret parameter",
		},
	}
}

// eventStreamRead is GET .../event-stream: the stream's view (its fields
// unchanged at the top level), the per-region delivery state and the deploy
// links (SecOps C1).
type eventStreamRead struct {
	services.AgentEventStreamView
	Delivery services.StreamDelivery    `json:"delivery"`
	Deploy   services.EventStreamDeploy `json:"deploy"`
	// Setup: each connect stage's state, per region where a stage is
	// regional (SPEC-authsec-iga-backend §5.4 item 5; additive).
	Setup services.EventStreamSetup `json:"setup"`
	// Readiness: what AWS says about trails, the rule, its destination,
	// delivery and GuardDuty (AWS unified onboarding P1; additive).
	Readiness services.MonitoringReadiness `json:"readiness"`
}

// GetEventStream handles GET .../aws/connectors/:id/event-stream: the
// stream's state, counters and whether it is silent (and since when), each
// region's delivery state, and how to deploy it (?launch_region=).
func (ctl *AgentRuntimeIngestController) GetEventStream(c *gin.Context) {
	ws, id, _, ok := ctl.eventStreamTarget(c)
	if !ok {
		return
	}
	launch, lerr := services.NormalizeLaunchRegion(c.Query("launch_region"))
	if lerr != nil {
		awsP2Error(c, http.StatusUnprocessableEntity, "invalid_parameter", lerr.Error(), gin.H{"parameter": "launch_region"})
		return
	}
	view, err := ctl.svc.Get(c.Request.Context(), ws, id)
	if err != nil {
		eventStreamError(c, err)
		return
	}
	delivery, err := ctl.svc.Delivery(c.Request.Context(), ws, id)
	if err != nil {
		eventStreamError(c, err)
		return
	}
	delivery.LastAttempt = ctl.svc.LastIngestAttempt(id.String())
	choices := services.EventStreamDeployChoices{CreateTrail: queryTrue(c, "create_trail"), ForwardGuardDuty: queryTrue(c, "forward_guardduty")}
	setup, readiness, stacks, err := ctl.svc.SetupAndReadiness(c.Request.Context(), ws, id, view, delivery, queryTrue(c, "refresh"))
	if err != nil {
		eventStreamError(c, err)
		return
	}
	// No duplicate trails (spec §6): a link that creates one is refused while
	// a compatible trail is verified in every expected region.
	if choices.CreateTrail && services.TrailNotNeeded(readiness) {
		awsP2Error(c, http.StatusUnprocessableEntity, "trail_not_needed", services.ErrTrailNotNeeded.Error(),
			gin.H{"parameter": "create_trail"})
		return
	}
	deploy := services.WithDeployOffers(services.BuildEventStreamDeployWith(id, launch, "", choices), readiness, stacks)
	c.JSON(http.StatusOK, gin.H{"success": true, "data": eventStreamRead{
		AgentEventStreamView: view, Delivery: delivery, Deploy: deploy,
		Setup: setup, Readiness: readiness,
	}, "meta": gin.H{"as_of": time.Now().UTC()}})
}

// queryTrue reads a boolean query parameter ("true" or "1").
func queryTrue(c *gin.Context, name string) bool {
	v := strings.ToLower(strings.TrimSpace(c.Query(name)))
	return v == "true" || v == "1"
}

// RevokeEventStream handles DELETE .../aws/connectors/:id/event-stream: the
// secret is refused from now on. The row and its counters stay.
func (ctl *AgentRuntimeIngestController) RevokeEventStream(c *gin.Context) {
	ws, id, _, ok := ctl.eventStreamTarget(c)
	if !ok {
		return
	}
	before, after, err := ctl.svc.Revoke(c.Request.Context(), ws, id)
	if err != nil {
		eventStreamError(c, err)
		return
	}
	auditAdminMutation(c, ws.String(), "revoke_agent_event_stream", "cloud_connector", id.String(),
		http.StatusOK, before, after)
	c.JSON(http.StatusOK, gin.H{"success": true, "data": after, "meta": gin.H{"as_of": time.Now().UTC()}})
}

// GetEventStreamTemplate handles GET .../event-stream/template: the stack and
// the connector's parameters, with the secret as a placeholder.
// ?format=yaml returns the template file itself.
func (ctl *AgentRuntimeIngestController) GetEventStreamTemplate(c *gin.Context) {
	ws, id, _, ok := ctl.eventStreamTarget(c)
	if !ok {
		return
	}
	// The connector must be this workspace's AWS connector (404 otherwise).
	if _, err := ctl.svc.Get(c.Request.Context(), ws, id); err != nil {
		eventStreamError(c, err)
		return
	}
	doc, verr := services.EventStreamTemplateVariant(id, c.Query("variant"))
	if verr != nil {
		awsP2Error(c, http.StatusUnprocessableEntity, "invalid_parameter", verr.Error(), gin.H{"parameter": "variant"})
		return
	}
	if strings.EqualFold(c.Query("format"), "yaml") {
		c.Header("Content-Disposition", `attachment; filename="`+doc.FileName+`"`)
		c.Data(http.StatusOK, "application/x-yaml; charset=utf-8", []byte(doc.Template))
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true, "data": doc})
}

// GetModelAccessTemplate handles GET /authsec/discovery/aws/templates/model-access
// ?mode=audit|deny&form=scp|policy|rcp (default audit, scp). Deny mode returns a
// CloudFormation template (?format=yaml: the file); audit mode returns the
// audit document and denies nothing.
func (ctl *AgentRuntimeIngestController) GetModelAccessTemplate(c *gin.Context) {
	if _, _, err := workspaceAndActorFrom(c); err != nil {
		awsP2Error(c, http.StatusUnauthorized, "unauthenticated", err.Error(), nil)
		return
	}
	doc, err := services.ModelAccessTemplate(c.Query("mode"), c.Query("form"))
	if err != nil {
		param := "mode"
		if m := strings.ToLower(c.Query("mode")); m == "" || m == services.ModelAccessModeAudit || m == services.ModelAccessModeDeny {
			param = "form"
		}
		awsP2Error(c, http.StatusBadRequest, "invalid_parameter", err.Error(), gin.H{"parameter": param})
		return
	}
	if strings.EqualFold(c.Query("format"), "yaml") && doc.Template != "" {
		c.Header("Content-Disposition", `attachment; filename="`+doc.FileName+`"`)
		c.Data(http.StatusOK, "application/x-yaml; charset=utf-8", []byte(doc.Template))
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true, "data": doc})
}
