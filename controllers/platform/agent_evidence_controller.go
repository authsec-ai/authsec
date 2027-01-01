package platform

import (
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/authz"
	"github.com/authsec-ai/authsec/middlewares"
	repositories "github.com/authsec-ai/authsec/repository"
	"github.com/authsec-ai/authsec/services"
)

// Evidence and coverage (SPEC-secops-backend-upgrade W1), under /api/iga/v1:
//
//	GET  /agent-runtime/evidence?principal=&source=&from=&to=&cursor=&limit=   read
//	GET  /agent-runtime/evidence/retention                                     read
//	PUT  /agent-runtime/evidence/retention   {retention_days: {class: days}}   governance:enforce
//	POST /agent-runtime/backfill             {connector_id, from, to}          governance:enforce (tier 1)
//	GET  /agent-runtime/backfill?connector_id=                                 read (progress per connector in meta.by_connector)
//	GET  /agent-runtime/azure/connectors/:id/ingest                            read
//	POST /agent-runtime/azure/connectors/:id/ingest   (secret shown once)      discovery:admin
//	DELETE /agent-runtime/azure/connectors/:id/ingest                          discovery:admin
//	GET  /coverage/capabilities?scope=&capability=&state=                      read
//	GET  /coverage/sources   (data: heartbeats; aws: per connection/region/source; rules)  read
//	PUT  /coverage/capabilities/:id/declare  {reason}                          governance:enforce (tier 3 request)
//	POST /coverage/declarations/:id/approve  {reason}                          governance:approve (second person)
//	POST /coverage/declarations/:id/reject   {reason}                          governance:approve (second person)
//	POST /coverage/declarations/:id/review                                     governance:approve (break-glass review)
//
// read = governance:read or discovery:read. The workspace is the token's;
// another workspace's row is 404 like an unknown one. Writes need a verified
// workspace member session and write an audit_events row.
//
// And, with no AuthMiddleware (the credential alone decides the workspace):
//
//	POST /authsec/ingest/azure/events   X-AuthSec-Event-Secret: azev_...
//	POST /authsec/ingest/k8s/audit      Authorization: Bearer <actuation credential | ingest token>

// AgentEvidenceController serves the routes above.
type AgentEvidenceController struct {
	db         func() *gorm.DB
	collectors *services.CollectorService
}

// NewAgentEvidenceControllerFor builds the controller over the graph
// controller's database.
func NewAgentEvidenceControllerFor(g *IGAGraphReadController) *AgentEvidenceController {
	return &AgentEvidenceController{db: g.db, collectors: services.NewCollectorService(g.db())}
}

// NewAgentEvidenceControllerWith builds a controller over db (tests).
func NewAgentEvidenceControllerWith(db *gorm.DB) *AgentEvidenceController {
	return &AgentEvidenceController{db: func() *gorm.DB { return db }, collectors: services.NewCollectorService(db)}
}

// NewAgentCollectorIngestController is the production ingest controller
// (config.DB); one instance holds the per-connector rate limits.
func NewAgentCollectorIngestController() *AgentEvidenceController {
	return &AgentEvidenceController{db: func() *gorm.DB { return config.DB }, collectors: services.NewCollectorService(config.DB)}
}

// WithCollectors replaces the collector service (tests).
func (ctl *AgentEvidenceController) WithCollectors(s *services.CollectorService) *AgentEvidenceController {
	ctl.collectors = s
	return ctl
}

// MountAgentEvidenceRoutes mounts the routes on g (the authenticated
// /api/iga/v1 group) with their permissions.
func MountAgentEvidenceRoutes(g *gin.RouterGroup, ctl *AgentEvidenceController) {
	read := middlewares.RequireAny(authz.Need{Resource: "governance", Action: "read"}, authz.Need{Resource: "discovery", Action: "read"})
	RegisterAgentEvidenceRoutes(g.Group("", TierGuard()), ctl, read, middlewares.Require("governance", "enforce"),
		middlewares.Require("governance", "approve"), middlewares.Require("discovery", "admin"))
}

// RegisterAgentEvidenceRoutes is the route table (tests mount the same one).
func RegisterAgentEvidenceRoutes(g gin.IRouter, ctl *AgentEvidenceController, read, enforce, approve, discoveryAdmin gin.HandlerFunc) {
	ar := g.Group("/agent-runtime")
	ar.GET("/evidence", read, ctl.requireSchema, ctl.ListEvidence)
	ar.GET("/evidence/retention", read, ctl.requireSchema, ctl.GetRetention)
	// tracking/1: every event with target, sensitivity and a shadow candidate.
	ar.GET("/tracking/events", read, ctl.requireSchema, ctl.ListTracking)
	// Read-only replay of one identity, session or case (AS-316).
	ar.GET("/tracking/replay", read, ctl.requireSchema, ctl.Replay)
	// Incident explanation of one event (AS-346): observed / inferred /
	// unavailable statements with evidence refs. Read only.
	ar.GET("/tracking/events/:event_ref/explain", read, ctl.requireSchema, ctl.ExplainTracking)
	// Tracking shadow: AuthSec's own traffic in the stored evidence (AS-310).
	ar.GET("/tracking/self-traffic", middlewares.Require("discovery", "read"), ctl.requireSchema, ctl.GetSelfTraffic)
	// Stored evidence against stored decisions: a dry run, nothing is applied.
	ar.GET("/tracking/gaps", read, ctl.requireSchema, ctl.GetTrackingGaps)
	// Training export (tracking_features/1, AS-331): NDJSON, no raw ids.
	ar.GET("/tracking/export", discoveryAdmin, ctl.requireSchema, ctl.ExportTracking)
	// The export's keyed references of provider event ids (Q10, AS-347).
	ar.GET("/tracking/export/refs", discoveryAdmin, ctl.requireSchema, ctl.ExportTrackingRefs)
	ar.PUT("/evidence/retention", enforce, ctl.requireSchema, ctl.PutRetention)
	ar.POST("/backfill", enforce, ctl.requireSchema, ctl.RequestBackfill)
	ar.GET("/backfill", read, ctl.requireSchema, ctl.ListBackfills)
	ar.GET("/azure/connectors/:id/ingest", read, ctl.requireSchema, ctl.GetAzureIngest)
	ar.POST("/azure/connectors/:id/ingest", discoveryAdmin, ctl.requireSchema, ctl.CreateAzureIngest)
	ar.DELETE("/azure/connectors/:id/ingest", discoveryAdmin, ctl.requireSchema, ctl.RevokeAzureIngest)
	ar.GET("/gcp/connectors/:id/ingest", read, ctl.requireSchema, ctl.GetGCPIngest)
	ar.POST("/gcp/connectors/:id/ingest", discoveryAdmin, ctl.requireSchema, ctl.EnableGCPIngest)
	ar.DELETE("/gcp/connectors/:id/ingest", discoveryAdmin, ctl.requireSchema, ctl.RevokeGCPIngest)
	cov := g.Group("/coverage")
	cov.GET("/capabilities", read, ctl.requireSchema, ctl.ListCapabilities)
	cov.GET("/sources", read, ctl.requireSchema, ctl.ListSources)
	cov.PUT("/capabilities/:id/declare", enforce, ctl.requireSchema, ctl.Declare)
	cov.POST("/declarations/:id/approve", approve, ctl.requireSchema, ctl.Approve)
	cov.POST("/declarations/:id/reject", approve, ctl.requireSchema, ctl.Reject)
	cov.POST("/declarations/:id/review", approve, ctl.requireSchema, ctl.Review)
	// SecOps C4 reads (agent_detect_controller.go).
	RegisterAgentDetectRoutes(ar, cov, ctl, read)
	RegisterAgentIndicatorWriteRoutes(ar, ctl, enforce)
}

// MountAgentCollectorIngestRoutes mounts the collectors on the
// unauthenticated /authsec group.
func MountAgentCollectorIngestRoutes(g gin.IRouter, ctl *AgentEvidenceController) {
	g.POST("/ingest/azure/events", ctl.IngestAzureEvents)
	g.POST("/ingest/gcp/events/:connector", ctl.IngestGCPEvents)
	g.POST("/ingest/k8s/audit", ctl.IngestK8sAudit)
}

func (ctl *AgentEvidenceController) requireSchema(c *gin.Context) {
	// TENANT-EXEMPT: the 170 schema check reads the Postgres catalog only.
	if err := services.RequireAgentEvidence(ctl.db()); err != nil {
		govErrorOut(c, err)
	}
}

// actor is the verified member making a write, or a 403/500 written.
func (ctl *AgentEvidenceController) actor(c *gin.Context, ws uuid.UUID) (uuid.UUID, bool) {
	// TENANT-EXEMPT: not a statement here: humanActor checks the membership under the token's workspace.
	uid, err := humanActor(c, ctl.db(), ws)
	if err != nil {
		if errors.Is(err, errNotWorkspaceHuman) {
			policyErr(c, http.StatusForbidden, "forbidden", "This change requires a verified workspace member session.", nil)
			return uuid.Nil, false
		}
		policyInternal(c, err)
		return uuid.Nil, false
	}
	id, err := uuid.Parse(uid)
	if err != nil {
		policyErr(c, http.StatusForbidden, "forbidden", "This change requires a verified workspace member session.", nil)
		return uuid.Nil, false
	}
	return id, true
}

func pathUUID(c *gin.Context) (uuid.UUID, bool) {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		policyNotFound(c)
		return uuid.Nil, false
	}
	return id, true
}

func optionalTime(c *gin.Context, name string) (*time.Time, bool) {
	v := c.Query(name)
	if v == "" {
		return nil, true
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		govErrorOut(c, services.GovBadParam(name, name+" must be an RFC 3339 time."))
		return nil, false
	}
	return &t, true
}

/* --------------------------------- evidence -------------------------------- */

// ListEvidence handles GET /agent-runtime/evidence.
func (ctl *AgentEvidenceController) ListEvidence(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	f, limit, ok := evidenceFilterOf(c)
	if !ok {
		return
	}
	rows, next, err := services.NewAgentEvidenceService(ctl.db()).List(c.Request.Context(), ws, f, c.Query("cursor"), limit)
	if err != nil {
		govErrorOut(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": rows, "meta": gin.H{"next_cursor": next}})
}

// ListTracking handles GET /agent-runtime/tracking/events (tracking/1): the
// evidence list with target, sensitivity at the event's time, the alerts
// citing each event and a shadow candidate decision. queue=true lists only
// queued candidates; exclude_self=true leaves out AuthSec's routine calls,
// except those an alert cites, and meta says it did; undecided=true lists
// only events that should have a stored decision and have none; resource=<ARN>
// lists only calls whose record names that S3 bucket or object; alert=<id>
// lists only the calls that alert's rule matched. Read only.
func (ctl *AgentEvidenceController) ListTracking(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	f, limit, ok := evidenceFilterOf(c)
	if !ok {
		return
	}
	tf := services.TrackingFilter{AgentEvidenceFilter: f}
	switch c.Query("queue") {
	case "", "false":
	case "true":
		tf.Queue = true
	default:
		govErrorOut(c, services.GovBadParam("queue", "queue must be true or false."))
		return
	}
	if tf.WouldHaveAlerted, ok = boolQuery(c, "would_have_alerted"); !ok {
		return
	}
	if tf.HasExistingFinding, ok = boolQuery(c, "has_existing_finding"); !ok {
		return
	}
	if tf.ExcludeSelf, ok = boolQuery(c, "exclude_self"); !ok {
		return
	}
	if tf.Undecided, ok = boolQuery(c, "undecided"); !ok {
		return
	}
	tf.View, tf.Resource = c.Query("view"), c.Query("resource")
	if v := c.Query("alert"); v != "" {
		id, err := uuid.Parse(v)
		if err != nil {
			govErrorOut(c, services.GovBadParam("alert", "alert must be an alert's id."))
			return
		}
		tf.Alert = &id
	}
	rows, next, err := services.NewAgentEvidenceService(ctl.db()).Tracking(c.Request.Context(), ws, tf, c.Query("cursor"), limit)
	if err != nil {
		govErrorOut(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": rows, "meta": gin.H{"next_cursor": next,
		"policy_version": services.TrackingPolicyVersion, "mode": "shadow", "windows": services.TrackingWindows(),
		"exclude_self": tf.ExcludeSelf, "resource": tf.Resource, "alert": tf.Alert}})
}

// ExportTracking handles GET /agent-runtime/tracking/export?from=&to= (UTC,
// at most 31 days)&features=: the training export, streamed as NDJSON in
// pages. features is tracking_features/1 (the default) or aws_event/1 (the
// stored live vectors, AS-362): every event of the window with a vector
// (meta sampling "all"); kept_because is the first of attention, finding,
// denied, ai_subject, sample (the real fnv32a 2% hit), else full_inclusion
// (the row is there only because every event is, never "sample"). References
// are the full 64-hex HMAC-SHA256 (one key version per export, read before
// streaming); run_ref is always null. Read only; the workspace is the token's.
func (ctl *AgentEvidenceController) ExportTracking(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	from, ok := optionalTime(c, "from")
	if !ok {
		return
	}
	to, ok := optionalTime(c, "to")
	if !ok {
		return
	}
	if err := services.ValidateTrackingExportRange(from, to); err != nil {
		govErrorOut(c, err)
		return
	}
	features := c.DefaultQuery("features", services.TrackingFeaturesVersion)
	if features != services.TrackingFeaturesVersion && features != services.AWSEventFeaturesVersion {
		govErrorOut(c, services.GovBadParam("features", "features must be "+strings.Join(services.TrackingExportFeatureVersions, " or ")+"."))
		return
	}
	svc := services.NewAgentEvidenceService(ctl.db())
	ready := svc.TrackingExportReady
	if features == services.AWSEventFeaturesVersion {
		ready = svc.TrackingAWSEventExportReady
	}
	if err := ready(); err != nil {
		govErrorOut(c, err)
		return
	}
	// Q10: the keyed references' secret, read before anything is written; no
	// key, no export (never an unkeyed fallback).
	key, err := svc.TrackingExportRefKey(ws)
	if err != nil {
		log.Printf("[tracking] export for %s refused: reference key unavailable", ws)
		govErrorOut(c, err)
		return
	}
	c.Header("Content-Type", "application/x-ndjson; charset=utf-8")
	c.Header("Content-Disposition", `attachment; filename="authsec-tracking-export-`+from.UTC().Format("20060102")+`.ndjson"`)
	c.Header("Cache-Control", "no-store")
	c.Status(http.StatusOK)
	export := svc.TrackingExport
	if features == services.AWSEventFeaturesVersion {
		export = svc.TrackingExportAWSEvent
	}
	n, err := export(c.Request.Context(), ws, key, *from, *to, c.Writer, c.Writer.Flush)
	if err != nil {
		// The status is already sent: the export ends with an error line, and
		// the log says why (a class, never the text).
		_, _ = c.Writer.Write([]byte(`{"error":{"code":"export_incomplete","rows":` + strconv.Itoa(n) + "}}\n"))
		c.Writer.Flush()
		log.Printf("[tracking] export for %s stopped after %d rows: %s", ws, n, services.TrackingErrClass(err))
	}
}

// ExportTrackingRefs handles GET /agent-runtime/tracking/export/refs?event_id=
// &principal= (0..100 each, at least one): the caller's workspace's export
// references of those provider event ids and of the identities those
// principals (an ARN or an identity name) name, and the key version (Q10,
// AS-363). The workspace is the token's; a principal the workspace does not
// know answers [].
func (ctl *AgentEvidenceController) ExportTrackingRefs(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	out, err := services.NewAgentEvidenceService(ctl.db()).TrackingExportRefsOf(c.Request.Context(), ws, c.QueryArray("event_id"), c.QueryArray("principal"))
	if err != nil {
		govErrorOut(c, err)
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"data": out})
}

// ExplainTracking handles GET /agent-runtime/tracking/events/:event_ref/explain
// (event_ref: the tracking item's event_ref). Read only; another workspace's
// event, or a ref that is not a UUID, is 404.
func (ctl *AgentEvidenceController) ExplainTracking(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	ref, err := uuid.Parse(c.Param("event_ref"))
	if err != nil {
		policyNotFound(c)
		return
	}
	q := services.TrackingExplainQuery{EventRef: ref}
	if v := c.Query("window_minutes"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 360 {
			govErrorOut(c, services.GovBadParam("window_minutes", "window_minutes must be between 1 and 360."))
			return
		}
		q.Window = time.Duration(n) * time.Minute
	}
	out, err := services.NewAgentEvidenceService(ctl.db()).Explain(c.Request.Context(), ws, q)
	if err != nil {
		govErrorOut(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": out})
}

// GetTrackingGaps handles GET /agent-runtime/tracking/gaps?from=&to= (RFC
// 3339, by receipt; default the last 30 days, at most 90): stored events
// against stored decisions, by integration and state, and what a repair would
// do with each. A dry run: it writes nothing, and nothing applies it.
func (ctl *AgentEvidenceController) GetTrackingGaps(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	from, ok := optionalTime(c, "from")
	if !ok {
		return
	}
	to, ok := optionalTime(c, "to")
	if !ok {
		return
	}
	now := time.Now().UTC()
	end := now
	if to != nil {
		end = to.UTC()
	}
	start := end.Add(-30 * 24 * time.Hour)
	if from != nil {
		start = from.UTC()
	}
	if !end.After(start) || end.Sub(start) > services.TrackingGapsMaxRange {
		govErrorOut(c, services.GovBadParam("from", "from must be before to, at most 90 days apart."))
		return
	}
	rep, err := services.NewAgentEvidenceService(ctl.db()).TrackingGaps(c.Request.Context(), ws, start, end, now)
	if err != nil {
		govErrorOut(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": rep, "meta": gin.H{"mode": "dry_run", "read_only": true}})
}

// boolQuery reads an optional true/false query parameter; false when it
// already answered 400.
func boolQuery(c *gin.Context, name string) (bool, bool) {
	switch c.Query(name) {
	case "", "false":
		return false, true
	case "true":
		return true, true
	}
	govErrorOut(c, services.GovBadParam(name, name+" must be true or false."))
	return false, false
}

// Replay handles GET /agent-runtime/tracking/replay: exactly one of
// identity_id, session ("sess:<issuer>/<name>@<issue time>" or
// "key:<access key id>"), the session as three parameters (session_issuer =
// the role ARN, session_name, session_created_at = RFC 3339; all three) and
// case_id; from, to (RFC 3339), cursor, limit (1..1000, default 500). Read
// only: it writes nothing and notifies no one.
func (ctl *AgentEvidenceController) Replay(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	q := services.TrackingReplayQuery{Session: c.Query("session"), Cursor: c.Query("cursor")}
	for _, p := range []struct {
		name string
		dst  **uuid.UUID
	}{{"identity_id", &q.IdentityID}, {"case_id", &q.CaseID}} {
		if v := c.Query(p.name); v != "" {
			id, err := uuid.Parse(v)
			if err != nil {
				govErrorOut(c, services.GovBadParam(p.name, p.name+" must be a UUID."))
				return
			}
			*p.dst = &id
		}
	}
	if len(q.Session) > 2048 {
		govErrorOut(c, services.GovBadParam("session", "session is too long."))
		return
	}
	if key, given, err := services.TrackingSessionSelector(c.Query("session_issuer"), c.Query("session_name"),
		c.Query("session_created_at")); err != nil {
		govErrorOut(c, err)
		return
	} else if given {
		if q.Session != "" {
			govErrorOut(c, services.GovBadParam("session", "Name the session either as session or as session_issuer, session_name and session_created_at, not both."))
			return
		}
		q.Session = key
	}
	if q.From, ok = optionalTime(c, "from"); !ok {
		return
	}
	if q.To, ok = optionalTime(c, "to"); !ok {
		return
	}
	if q.WouldHaveAlerted, ok = boolQuery(c, "would_have_alerted"); !ok {
		return
	}
	if q.HasExistingFinding, ok = boolQuery(c, "has_existing_finding"); !ok {
		return
	}
	q.View = c.Query("view")
	if err := services.TrackingView(q.View, q.WouldHaveAlerted, q.HasExistingFinding); err != nil {
		govErrorOut(c, err)
		return
	}
	if v := c.Query("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1000 {
			govErrorOut(c, services.GovBadParam("limit", "limit must be between 1 and 1000."))
			return
		}
		q.Limit = n
	}
	out, err := services.NewAgentEvidenceService(ctl.db()).Replay(c.Request.Context(), ws, q)
	if err != nil {
		govErrorOut(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": out})
}

// evidenceFilterOf reads the evidence and tracking list filters and limit
// (1..500); false when it already answered 400.
func evidenceFilterOf(c *gin.Context) (services.AgentEvidenceFilter, int, bool) {
	f := services.AgentEvidenceFilter{Principal: c.Query("principal"), Source: c.Query("source"),
		Outcome: c.Query("outcome"), EventSource: c.Query("event_source"), EventName: c.Query("event_name")}
	var ok bool
	if f.From, ok = optionalTime(c, "from"); !ok {
		return f, 0, false
	}
	if f.To, ok = optionalTime(c, "to"); !ok {
		return f, 0, false
	}
	limit := 0
	if v := c.Query("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 500 {
			govErrorOut(c, services.GovBadParam("limit", "limit must be between 1 and 500."))
			return f, 0, false
		}
		limit = n
	}
	return f, limit, true
}

// GetRetention handles GET /agent-runtime/evidence/retention.
func (ctl *AgentEvidenceController) GetRetention(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	r, err := services.NewAgentEvidenceService(ctl.db()).Retention(c.Request.Context(), ws)
	if err != nil {
		govErrorOut(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": r})
}

// PutRetention handles PUT /agent-runtime/evidence/retention.
func (ctl *AgentEvidenceController) PutRetention(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	actor, ok := ctl.actor(c, ws)
	if !ok {
		return
	}
	var body struct {
		RetentionDays map[string]int `json:"retention_days"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || len(body.RetentionDays) == 0 {
		govErrorOut(c, services.GovBadParam("body", `The body must be JSON: {"retention_days": {"default": 90, ...}}.`))
		return
	}
	r, err := services.NewAgentEvidenceService(ctl.db()).SetRetention(c.Request.Context(), ws, actor, body.RetentionDays)
	if err != nil {
		govErrorOut(c, err)
		return
	}
	auditAdminMutation(c, ws.String(), "agent_evidence.retention_update", "agent_evidence_retention", ws.String(), http.StatusOK, nil, r)
	c.JSON(http.StatusOK, gin.H{"data": r})
}

/* --------------------------------- backfill -------------------------------- */

// RequestBackfill handles POST /agent-runtime/backfill (tier 1): the
// backfill is queued and run by the backfill worker.
func (ctl *AgentEvidenceController) RequestBackfill(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	actor, ok := ctl.actor(c, ws)
	if !ok {
		return
	}
	var body struct {
		ConnectorID string `json:"connector_id"`
		From        string `json:"from"`
		To          string `json:"to"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		govErrorOut(c, services.GovBadParam("body", `The body must be JSON: {"connector_id", "from", "to"}.`))
		return
	}
	conn, err := uuid.Parse(body.ConnectorID)
	if err != nil {
		govErrorOut(c, services.GovBadParam("connector_id", "connector_id must be a UUID."))
		return
	}
	from, err1 := time.Parse(time.RFC3339, body.From)
	to, err2 := time.Parse(time.RFC3339, body.To)
	if err1 != nil || err2 != nil {
		govErrorOut(c, services.GovBadParam("from", "from and to must be RFC 3339 times."))
		return
	}
	b, err := services.NewTrailBackfillService(ctl.db(), nil).Request(c.Request.Context(), ws, conn, actor, from, to)
	if err != nil {
		govErrorOut(c, err)
		return
	}
	auditAdminMutation(c, ws.String(), "agent_evidence.backfill_request", "agent_trail_backfill", b.ID.String(), http.StatusAccepted, nil, b)
	c.JSON(http.StatusAccepted, gin.H{"data": b})
}

// ListBackfills handles GET /agent-runtime/backfill.
func (ctl *AgentEvidenceController) ListBackfills(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	var conn *uuid.UUID
	if raw := strings.TrimSpace(c.Query("connector_id")); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			govErrorOut(c, services.GovBadParam("connector_id", "connector_id must be a UUID."))
			return
		}
		conn = &id
	}
	rows, err := services.NewTrailBackfillService(ctl.db(), nil).ListFor(c.Request.Context(), ws, conn)
	if err != nil {
		govErrorOut(c, err)
		return
	}
	// SecOps C1: progress per connector (newest backfill, completion, how
	// many are queued or running).
	c.JSON(http.StatusOK, gin.H{"data": rows, "meta": gin.H{"by_connector": services.BackfillProgressByConnector(rows)}})
}

/* ------------------------------- Azure ingest ------------------------------ */

func (ctl *AgentEvidenceController) azureErr(c *gin.Context, err error) {
	switch {
	case errors.Is(err, repositories.ErrCloudConnectorNotFound), errors.Is(err, services.ErrAzureIngestNotFound):
		policyNotFound(c)
	case errors.Is(err, services.ErrAzureConnectorRevoked):
		policyErr(c, http.StatusConflict, "connector_revoked", err.Error(), nil)
	default:
		govErrorOut(c, err)
	}
}

// GetAzureIngest handles GET /agent-runtime/azure/connectors/:id/ingest.
func (ctl *AgentEvidenceController) GetAzureIngest(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	id, ok := pathUUID(c)
	if !ok {
		return
	}
	v, err := ctl.collectors.GetAzure(c.Request.Context(), ws, id)
	if err != nil {
		ctl.azureErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": v})
}

// CreateAzureIngest handles POST /agent-runtime/azure/connectors/:id/ingest:
// a new secret (shown once) or a rotation.
func (ctl *AgentEvidenceController) CreateAzureIngest(c *gin.Context) {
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
	v, secret, err := ctl.collectors.EnableOrRotateAzure(c.Request.Context(), ws, id, actor.String())
	if err != nil {
		ctl.azureErr(c, err)
		return
	}
	auditAdminMutation(c, ws.String(), "agent_evidence.azure_ingest_secret", "agent_ingest_secret", id.String(), http.StatusOK, nil,
		map[string]any{"secret_prefix": v.SecretPrefix})
	c.JSON(http.StatusOK, gin.H{"data": v, "secret": secret,
		"note": "The secret is shown once. Configure your Event Hub forwarder to send it as " + services.AgentEventSecretHeader + "."})
}

// RevokeAzureIngest handles DELETE /agent-runtime/azure/connectors/:id/ingest.
func (ctl *AgentEvidenceController) RevokeAzureIngest(c *gin.Context) {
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
	v, err := ctl.collectors.RevokeAzure(c.Request.Context(), ws, id)
	if err != nil {
		ctl.azureErr(c, err)
		return
	}
	auditAdminMutation(c, ws.String(), "agent_evidence.azure_ingest_revoke", "agent_ingest_secret", id.String(), http.StatusOK, nil, nil)
	c.JSON(http.StatusOK, gin.H{"data": v})
}

/* --------------------------------- coverage -------------------------------- */

// ListCapabilities handles GET /coverage/capabilities.
func (ctl *AgentEvidenceController) ListCapabilities(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	rows, err := services.NewAgentCoverageService(ctl.db()).Capabilities(c.Request.Context(), ws, services.CoverageCapabilitiesFilter{
		Scope: c.Query("scope"), Capability: c.Query("capability"), State: c.Query("state")})
	if err != nil {
		govErrorOut(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": rows})
}

// ListSources handles GET /coverage/sources: the unified coverage read
// (SecOps A2, DECISION A2-1). data is W1's heartbeat list, unchanged; aws is
// every AWS connection's sources per region (state and measured skew) and
// rules every detection rule's state with the reason, each with its own
// available/reason. One workspace transaction.
func (ctl *AgentEvidenceController) ListSources(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	// TENANT-EXEMPT: not a statement: the report runs every statement in the token workspace's RLS transaction.
	rep, err := services.SourceCoverageReport(c.Request.Context(), ctl.db(), ws, time.Now().UTC())
	if err != nil {
		govErrorOut(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": rep.Heartbeats, "aws": rep.AWS, "rules": rep.Rules})
}

type coverageReasonBody struct {
	Reason string `json:"reason"`
}

func bindReason(c *gin.Context) (string, bool) {
	var body coverageReasonBody
	if c.Request.ContentLength != 0 {
		if err := c.ShouldBindJSON(&body); err != nil {
			govErrorOut(c, services.GovBadParam("body", `The body must be JSON: {"reason": "..."}.`))
			return "", false
		}
	}
	return body.Reason, true
}

// Declare handles PUT /coverage/capabilities/:id/declare (tier 3).
func (ctl *AgentEvidenceController) Declare(c *gin.Context) {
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
	reason, ok := bindReason(c)
	if !ok {
		return
	}
	res, err := services.NewAgentCoverageService(ctl.db()).Declare(c.Request.Context(), ws, id, actor, reason)
	if err != nil {
		govErrorOut(c, err)
		return
	}
	status := http.StatusAccepted // waiting for a second person
	if res.Declaration.State == "applied" {
		status = http.StatusOK // break-glass
	}
	auditAdminMutation(c, ws.String(), "coverage.declare", "agent_capability_state", id.String(), status, nil, res.Declaration)
	answerPending(c, status, gin.H{"data": res}, res)
}

func (ctl *AgentEvidenceController) decide(c *gin.Context, approve bool) {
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
	reason, ok := bindReason(c)
	if !ok {
		return
	}
	res, err := services.NewAgentCoverageService(ctl.db()).Decide(c.Request.Context(), ws, id, actor, approve, reason)
	if err != nil {
		govErrorOut(c, err)
		return
	}
	action := "coverage.declaration_reject"
	if approve {
		action = "coverage.declaration_approve"
	}
	auditAdminMutation(c, ws.String(), action, "agent_capability_declaration", id.String(), http.StatusOK, nil, res.Declaration)
	c.JSON(http.StatusOK, gin.H{"data": res})
}

// Approve handles POST /coverage/declarations/:id/approve.
func (ctl *AgentEvidenceController) Approve(c *gin.Context) { ctl.decide(c, true) }

// Reject handles POST /coverage/declarations/:id/reject.
func (ctl *AgentEvidenceController) Reject(c *gin.Context) { ctl.decide(c, false) }

// Review handles POST /coverage/declarations/:id/review.
func (ctl *AgentEvidenceController) Review(c *gin.Context) {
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
	d, err := services.NewAgentCoverageService(ctl.db()).Review(c.Request.Context(), ws, id, actor)
	if err != nil {
		govErrorOut(c, err)
		return
	}
	auditAdminMutation(c, ws.String(), "coverage.break_glass_review", "agent_capability_declaration", id.String(), http.StatusOK, nil, d)
	c.JSON(http.StatusOK, gin.H{"data": d})
}

/* -------------------------------- collectors ------------------------------- */

func readCollectorBody(c *gin.Context) ([]byte, bool) {
	if c.Request.ContentLength > services.CollectorMaxRequestBytes {
		c.AbortWithStatusJSON(http.StatusRequestEntityTooLarge, gin.H{"error": "request larger than 4 MB"})
		return nil, false
	}
	body, err := io.ReadAll(http.MaxBytesReader(c.Writer, c.Request.Body, services.CollectorMaxRequestBytes))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			c.AbortWithStatusJSON(http.StatusRequestEntityTooLarge, gin.H{"error": "request larger than 4 MB"})
			return nil, false
		}
		c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "could not read the request body"})
		return nil, false
	}
	return body, true
}

func collectorOut(c *gin.Context, kind string, p *services.CollectorPrincipal, res services.CollectorResult, err error) {
	switch {
	case errors.Is(err, agentruntime.ErrCollectorBody):
		c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "unsupported body"})
	case errors.Is(err, services.ErrCollectorTooLarge):
		c.AbortWithStatusJSON(http.StatusRequestEntityTooLarge, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrAgentEventUnauthenticated):
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrAgentEventDispatch):
		c.Header("Retry-After", "5")
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": err.Error(), "result": res})
	case err != nil:
		log.Printf("[collector] kind=%s workspace=%s connector=%s outcome=error err=%v", kind, p.WorkspaceID, p.ConnectorID, err)
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "the events could not be recorded; retry"})
	case res.Received > 0 && res.Rejected == res.Received:
		status := http.StatusBadRequest
		if res.RejectedTenant > 0 {
			status = http.StatusForbidden
		}
		c.AbortWithStatusJSON(status, gin.H{"error": "every record was refused", "result": res})
	default:
		c.JSON(http.StatusAccepted, gin.H{"success": true, "data": res})
	}
}

// IngestAzureEvents handles POST /authsec/ingest/azure/events.
func (ctl *AgentEvidenceController) IngestAzureEvents(c *gin.Context) {
	ctx := c.Request.Context()
	// TENANT-EXEMPT: the 170 schema check reads the Postgres catalog only.
	if ok, _ := services.AgentEvidenceStatus(ctl.db()); !ok {
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "evidence ingest is not available on this server"})
		return
	}
	secret := strings.TrimSpace(c.GetHeader(services.AgentEventSecretHeader))
	if secret == "" {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "missing " + services.AgentEventSecretHeader})
		return
	}
	p, err := ctl.collectors.AuthenticateAzure(ctx, secret)
	if err != nil {
		log.Printf("[collector] kind=azure stage=auth outcome=error err=%v", err)
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "could not verify the secret; retry"})
		return
	}
	if p == nil {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unknown or revoked secret"})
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
	res, err := ctl.collectors.IngestAzure(ctx, *p, body)
	collectorOut(c, "azure", p, res, err)
}

// IngestK8sAudit handles POST /authsec/ingest/k8s/audit.
func (ctl *AgentEvidenceController) IngestK8sAudit(c *gin.Context) {
	ctx := c.Request.Context()
	// TENANT-EXEMPT: the 170 schema check reads the Postgres catalog only.
	if ok, _ := services.AgentEvidenceStatus(ctl.db()); !ok {
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "evidence ingest is not available on this server"})
		return
	}
	auth := c.GetHeader("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		c.Header("WWW-Authenticate", `Bearer realm="authsec-discovery"`)
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "missing bearer credential"})
		return
	}
	p, err := ctl.collectors.AuthenticateK8s(ctx, strings.TrimPrefix(auth, "Bearer "), c.GetHeader(services.K8sAuditSourceHeader))
	switch {
	case errors.Is(err, services.ErrK8sAuditUnauthenticated), errors.Is(err, services.ErrK8sAuditNeedsConnectorCredential):
		c.Header("WWW-Authenticate", `Bearer realm="authsec-discovery"`)
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	case errors.Is(err, services.ErrK8sAuditSourceUnknown):
		c.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	case err != nil:
		log.Printf("[collector] kind=k8s stage=auth outcome=error err=%v", err)
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "could not verify the credential; retry"})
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
	res, err := ctl.collectors.IngestK8sAudit(ctx, *p, body)
	collectorOut(c, "k8s", p, res, err)
}
