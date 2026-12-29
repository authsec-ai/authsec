package platform

import (
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/internal/authz"
	"github.com/authsec-ai/authsec/middlewares"
	"github.com/authsec-ai/authsec/services"
)

// Agent runtime cases (SPEC-secops-backend-upgrade.md W3 / P2), under
// /api/iga/v1/agent-runtime, with the alert routes' rights:
//
//	GET  /cases                     governance:read or discovery:read
//	     ?state=&severity=&assignee=<uuid>|none&agent=<identity or workload id>&cursor=&limit=
//	GET  /cases/:id                 governance:read or discovery:read
//	GET  /cases/:id/timeline        governance:read or discovery:read  ?cursor=&limit=&scope=evidence (C5; tracking block, AS-317; the case's own calls only, AS-419)
//	GET  /cases/:id/reach           governance:read or discovery:read  (C5, configured path)
//	GET  /cases/:id/setup-comparison governance:read or discovery:read (the case's refused setup calls against the setup role's template policy)
//	GET  /cases/:id/suggestions     governance:read or discovery:read  ?state= (C5, suggested links)
//	POST /cases/:id/suggestions/:sid/accept  governance:enforce  {reason?}      tier 1
//	POST /cases/:id/suggestions/:sid/reject  governance:enforce  {reason?}      tier 1
//	POST /cases                     governance:enforce  {alert_ids, title?, exercise_id?} or
//	                                                   {event_ref, title?, severity?, note?, exercise_id?}  tier 1
//	POST /cases/:id/assign          governance:enforce  {assignee_user_id|null}                tier 1
//	POST /cases/:id/notes           governance:enforce  {body}                                 tier 1
//	POST /cases/:id/split           governance:enforce  {alert_ids, title?}                    tier 1
//	POST /cases/:id/alerts          governance:enforce  {alert_ids}                            tier 1
//	POST /cases/:id/severity        governance:enforce  {severity} (raise only)                tier 0
//	POST /cases/:id/close           governance:enforce  {outcome, reason?, duplicate_of?, revision?}  tier 0
//	POST /cases/:id/reopen          governance:enforce  {reason?}                              tier 1
//	POST /cases/:id/export          governance:enforce                                         tier 0
//
// Case revisions (PR #114 review fix L4): GET /cases/:id returns the case's
// revision (data.revision, and ETag: "<revision>"); every case write above
// (not create, not export) may name the revision it was based on, as
// If-Match: "<revision>" or "revision" in the body, and answers 409
// case_changed {revision, expected} when the case moved on. Without one the
// write is unconditional (today's console). Close follows the close rule
// (services/agent_case_close.go): 409 case_has_pending {pending} while
// approvals or fixes of the case are pending; otherwise it resolves the
// case's alerts, withdraws its asks and answers
// {data: case, changed: {alert_ids, alert_outcome, ask_ids}, impact}.
//
// The workspace is the token's; another workspace's case or alert is 404,
// exactly like an unknown one. Writes need a verified workspace member
// session (humanActor) and write an audit_events row; the service logs
// every change in iga_gov_event. Tier 0 writes still need
// governance:enforce until W5's tier map replaces the per-route right.

// AgentRuntimeCasesController serves the routes above.
type AgentRuntimeCasesController struct {
	db func() *gorm.DB
}

// NewAgentRuntimeCasesControllerFor builds the controller over the graph
// controller's database.
func NewAgentRuntimeCasesControllerFor(g *IGAGraphReadController) *AgentRuntimeCasesController {
	return &AgentRuntimeCasesController{db: g.db}
}

// NewAgentRuntimeCasesController is the production controller (config.DB).
func NewAgentRuntimeCasesController() *AgentRuntimeCasesController {
	return &AgentRuntimeCasesController{db: func() *gorm.DB { return config.DB }}
}

// MountAgentRuntimeCaseRoutes mounts the routes on g (the authenticated
// /api/iga/v1 group).
func MountAgentRuntimeCaseRoutes(g *gin.RouterGroup, ctl *AgentRuntimeCasesController) {
	read := middlewares.RequireAny(authz.Need{Resource: "governance", Action: "read"}, authz.Need{Resource: "discovery", Action: "read"})
	write := middlewares.Require("governance", "enforce")
	RegisterAgentRuntimeCaseRoutes(g.Group("/agent-runtime", TierGuard()), ctl, read, write)
}

// RegisterAgentRuntimeCaseRoutes is the route table.
func RegisterAgentRuntimeCaseRoutes(g gin.IRoutes, ctl *AgentRuntimeCasesController, read, write gin.HandlerFunc) {
	g.GET("/cases", read, ctl.requireSchema, ctl.ListCases)
	g.GET("/cases/:id", read, ctl.requireSchema, ctl.GetCase)
	g.GET("/cases/:id/timeline", read, ctl.requireSchema, ctl.CaseTimeline)
	g.GET("/cases/:id/reach", read, ctl.requireSchema, ctl.CaseReach)
	g.GET("/cases/:id/setup-comparison", read, ctl.requireSchema, ctl.CaseSetupComparison)
	g.GET("/cases/:id/suggestions", read, ctl.requireSchema, ctl.ListSuggestions)
	g.POST("/cases/:id/suggestions/:sid/accept", write, ctl.requireSchema, ctl.AcceptSuggestion)
	g.POST("/cases/:id/suggestions/:sid/reject", write, ctl.requireSchema, ctl.RejectSuggestion)
	g.POST("/cases", write, ctl.requireSchema, ctl.CreateCase)
	g.POST("/cases/:id/assign", write, ctl.requireSchema, ctl.AssignCase)
	g.POST("/cases/:id/notes", write, ctl.requireSchema, ctl.AddNote)
	g.POST("/cases/:id/split", write, ctl.requireSchema, ctl.SplitCase)
	g.POST("/cases/:id/alerts", write, ctl.requireSchema, ctl.MoveAlerts)
	g.POST("/cases/:id/severity", write, ctl.requireSchema, ctl.RaiseSeverity)
	g.POST("/cases/:id/close", write, ctl.requireSchema, ctl.CloseCase)
	g.POST("/cases/:id/reopen", write, ctl.requireSchema, ctl.ReopenCase)
	g.POST("/cases/:id/export", write, ctl.requireSchema, ctl.ExportCase)
}

// requireSchema answers 503 with the reason until migrations 150 and 186 verify.
func (ctl *AgentRuntimeCasesController) requireSchema(c *gin.Context) {
	// TENANT-EXEMPT: the 186 schema check reads the Postgres catalog only.
	if err := services.RequireAgentCases(ctl.db()); err != nil {
		govErrorOut(c, err)
	}
}

// TENANT-EXEMPT: not a statement here: the service runs every statement in a
// transaction under row-level security for the token's workspace.
func (ctl *AgentRuntimeCasesController) svc() *services.AgentCaseService {
	return services.NewAgentCaseService(ctl.db())
}

// actor is the verified member making a write, or a 403/500 written.
func (ctl *AgentRuntimeCasesController) actor(c *gin.Context, ws uuid.UUID) (uuid.UUID, bool) {
	// TENANT-EXEMPT: not a statement here: humanActor checks the membership under the token's workspace (tenancy.QueryRowContext).
	uid, err := humanActor(c, ctl.db(), ws)
	if err != nil {
		if errors.Is(err, errNotWorkspaceHuman) {
			policyErr(c, http.StatusForbidden, "forbidden", "Case changes require a verified workspace member session.", nil)
			return uuid.Nil, false
		}
		policyInternal(c, err)
		return uuid.Nil, false
	}
	id, err := uuid.Parse(uid)
	if err != nil {
		policyErr(c, http.StatusForbidden, "forbidden", "Case changes require a verified workspace member session.", nil)
		return uuid.Nil, false
	}
	return id, true
}

// begin resolves the workspace, :id (when withID) and the actor; ok false
// means the response is written.
func (ctl *AgentRuntimeCasesController) begin(c *gin.Context, withID bool) (ws, id, actor uuid.UUID, ok bool) {
	if ws, ok = policyWorkspace(c); !ok {
		return
	}
	if withID {
		if id, ok = agentAlertPathID(c); !ok {
			return
		}
	}
	actor, ok = ctl.actor(c, ws)
	return
}

// agentCaseRevision is the revision a case write is based on: If-Match
// ("<n>", W/"<n>" or <n>; "*" names none) or the body's revision. A
// malformed one, or two that disagree, is 400 and written.
func agentCaseRevision(c *gin.Context, body *int64) (*int64, bool) {
	bad := func(msg string) (*int64, bool) {
		govErrorOut(c, services.GovBadParam("revision", msg))
		return nil, false
	}
	if err := services.ValidAgentCaseRevision(body); err != nil {
		govErrorOut(c, err)
		return nil, false
	}
	raw := strings.TrimSpace(c.GetHeader("If-Match"))
	if raw == "" || raw == "*" {
		return body, true
	}
	raw = strings.Trim(strings.TrimPrefix(raw, "W/"), `"`)
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 1 {
		return bad(`If-Match must name a case revision, as "<revision>".`)
	}
	if body != nil && *body != n {
		return bad("If-Match and the body's revision disagree.")
	}
	return &n, true
}

// agentCaseETag sets ETag to the case's revision.
func agentCaseETag(c *gin.Context, cs *services.AgentCase) {
	if cs != nil {
		c.Header("ETag", `"`+strconv.FormatInt(cs.Revision, 10)+`"`)
	}
}

// bind decodes an optional JSON body into dst.
func agentCaseBind(c *gin.Context, dst any, shape string) bool {
	if c.Request.ContentLength == 0 {
		return true
	}
	if err := c.ShouldBindJSON(dst); err != nil {
		govErrorOut(c, services.GovBadParam("body", "The body must be JSON: "+shape+"."))
		return false
	}
	return true
}

// ListCases handles GET /cases. q finds a case by number, title, an alert's
// title or a call its alerts cite; meta.searched says so when q was applied.
// order=priority puts the worst of every case found first (open, severity,
// last alert); order=consequence compares, within a severity, what each
// case's evidence shows before its last alert. meta.order says which applied.
// activity_class keeps one class or several, separated by commas. On a first
// page and on a filtered one, meta.total counts the cases found and
// meta.activity_counts each class among the cases the other filters match.
func (ctl *AgentRuntimeCasesController) ListCases(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	f := services.AgentCaseFilter{State: c.Query("state"), Severity: c.Query("severity"), Q: strings.TrimSpace(c.Query("q")),
		Activity: c.Query("activity_class"), Order: c.Query("order")}
	switch v := c.Query("assignee"); v {
	case "":
	case "none":
		f.Unassigned = true
	default:
		id, err := uuid.Parse(v)
		if err != nil {
			govErrorOut(c, services.GovBadParam("assignee", "assignee must be a user id or none."))
			return
		}
		f.Assignee = &id
	}
	if v := c.Query("agent"); v != "" {
		id, err := uuid.Parse(v)
		if err != nil {
			govErrorOut(c, services.GovBadParam("agent", "agent must be an identity or workload id."))
			return
		}
		f.Agent = &id
	}
	limit := 0
	if v := c.Query("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > services.MaxGovPage {
			govErrorOut(c, services.GovBadParam("limit", "limit must be between 1 and 200."))
			return
		}
		limit = n
	}
	page, err := ctl.svc().Page(c.Request.Context(), ws, f, c.Query("cursor"), limit)
	if err != nil {
		govErrorOut(c, err)
		return
	}
	meta := gin.H{"next_cursor": page.Next}
	if page.Total != nil {
		meta["total"], meta["activity_counts"] = *page.Total, page.Activity
	}
	if f.Order != "" {
		meta["order"] = f.Order
	}
	if f.Q != "" {
		meta["searched"] = []string{"number", "title", "alert_titles", "cited_calls"}
	}
	c.JSON(http.StatusOK, gin.H{"data": page.Rows, "meta": meta})
}

// GetCase handles GET /cases/:id.
func (ctl *AgentRuntimeCasesController) GetCase(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	id, ok := agentAlertPathID(c)
	if !ok {
		return
	}
	v, err := ctl.svc().Get(c.Request.Context(), ws, id)
	if err != nil {
		govErrorOut(c, err)
		return
	}
	agentCaseETag(c, &v.AgentCase)
	c.JSON(http.StatusOK, gin.H{"data": v})
}

// CaseTimeline handles GET /cases/:id/timeline (C5): the case's §5.1
// records, oldest first, with each call's result and the rules citing it.
// ?scope=evidence leaves out what the case's keys did besides its own calls.
func (ctl *AgentRuntimeCasesController) CaseTimeline(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	id, ok := agentAlertPathID(c)
	if !ok {
		return
	}
	limit := 0
	if v := c.Query("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 500 {
			govErrorOut(c, services.GovBadParam("limit", "limit must be between 1 and 500."))
			return
		}
		limit = n
	}
	read := ctl.svc().Timeline
	switch c.Query("scope") {
	case "":
	case "evidence":
		read = ctl.svc().Evidence
	default:
		govErrorOut(c, services.GovBadParam("scope", "scope must be evidence, or left out for every call by the incident's keys and sessions."))
		return
	}
	rows, scope, next, err := read(c.Request.Context(), ws, id, c.Query("cursor"), limit)
	if err != nil {
		govErrorOut(c, err)
		return
	}
	// Tracking (additive): each record's tracked view and access kind, the
	// case's notes, handoffs and window coverage. Read only; a failure
	// leaves the timeline as it was.
	tracked, block, terr := ctl.svc().TimelineTracking(c.Request.Context(), ws, id, rows, scope)
	if terr != nil {
		log.Printf("[tracking] workspace %s: case %s timeline tracking: %v", ws, id, terr)
		reason := "tracking_unavailable"
		c.JSON(http.StatusOK, gin.H{"data": rows, "meta": gin.H{"next_cursor": next, "scope": scope},
			"tracking": gin.H{"available": false, "reason": reason}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": tracked, "meta": gin.H{"next_cursor": next, "scope": scope}, "tracking": block})
}

// CaseReach handles GET /cases/:id/reach (C5): what the case's identities
// and keys can still reach by configured path, and the stops still active.
func (ctl *AgentRuntimeCasesController) CaseReach(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	id, ok := agentAlertPathID(c)
	if !ok {
		return
	}
	v, err := ctl.svc().Reach(c.Request.Context(), ws, id)
	if err != nil {
		govErrorOut(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": v})
}

// CaseSetupComparison handles GET /cases/:id/setup-comparison: what AWS refused
// AuthSec's setup role in this incident, operation by operation, against the
// policy AuthSec's template gives that role.
func (ctl *AgentRuntimeCasesController) CaseSetupComparison(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	id, ok := agentAlertPathID(c)
	if !ok {
		return
	}
	v, err := ctl.svc().SetupComparison(c.Request.Context(), ws, id)
	if err != nil {
		govErrorOut(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": v})
}

// ListSuggestions handles GET /cases/:id/suggestions (C5).
func (ctl *AgentRuntimeCasesController) ListSuggestions(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	id, ok := agentAlertPathID(c)
	if !ok {
		return
	}
	rows, err := ctl.svc().Suggestions(c.Request.Context(), ws, id, c.Query("state"))
	if err != nil {
		govErrorOut(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": rows})
}

// agentCaseSuggestionID parses :sid (an unparsable id is 404, like an
// unknown one).
func agentCaseSuggestionID(c *gin.Context) (uuid.UUID, bool) {
	sid, err := uuid.Parse(c.Param("sid"))
	if err != nil {
		govErrorOut(c, services.GovNotFound())
		return uuid.Nil, false
	}
	return sid, true
}

// AcceptSuggestion handles POST /cases/:id/suggestions/:sid/accept (C5).
func (ctl *AgentRuntimeCasesController) AcceptSuggestion(c *gin.Context) {
	ctl.decideSuggestion(c, true)
}

// RejectSuggestion handles POST /cases/:id/suggestions/:sid/reject (C5).
func (ctl *AgentRuntimeCasesController) RejectSuggestion(c *gin.Context) {
	ctl.decideSuggestion(c, false)
}

func (ctl *AgentRuntimeCasesController) decideSuggestion(c *gin.Context, accept bool) {
	ws, id, actor, ok := ctl.begin(c, true)
	if !ok {
		return
	}
	sid, ok := agentCaseSuggestionID(c)
	if !ok {
		return
	}
	var body agentCaseReasonBody
	if !agentCaseBind(c, &body, `{"reason": "..."}`) {
		return
	}
	rev, ok := agentCaseRevision(c, body.Revision)
	if !ok {
		return
	}
	var sg *services.AgentCaseSuggestion
	var err error
	action := "agent_case.suggestion.reject"
	if accept {
		action = "agent_case.suggestion.accept"
		sg, err = ctl.svc().ExpectRevision(rev).AcceptSuggestion(c.Request.Context(), ws, id, sid, actor, body.Reason)
	} else {
		sg, err = ctl.svc().ExpectRevision(rev).RejectSuggestion(c.Request.Context(), ws, id, sid, actor, body.Reason)
	}
	audit := map[string]any{"suggestion_id": sid, "reason": body.Reason}
	if sg != nil {
		audit["alert_id"] = sg.AlertID // which alert was decided on: the record names nothing else
	}
	ctl.done(c, ws, action, id.String(), http.StatusOK, sg, audit, err)
}

func (ctl *AgentRuntimeCasesController) done(c *gin.Context, ws uuid.UUID, action, id string, status int, data, audit any, err error) {
	if err != nil {
		govErrorOut(c, err)
		return
	}
	auditAdminMutation(c, ws.String(), action, "agent_case", id, status, nil, audit)
	c.JSON(status, gin.H{"data": data})
}

// CreateCase handles POST /cases.
func (ctl *AgentRuntimeCasesController) CreateCase(c *gin.Context) {
	ws, _, actor, ok := ctl.begin(c, false)
	if !ok {
		return
	}
	var body services.AgentCaseCreate
	if err := c.ShouldBindJSON(&body); err != nil {
		govErrorOut(c, services.GovBadParam("body", "The body must be JSON: {\"alert_ids\": [...], \"title\": \"...\"} or {\"event_ref\": \"<uuid>\"}."))
		return
	}
	cs, err := ctl.svc().Create(c.Request.Context(), ws, actor, body)
	id := ""
	if cs != nil {
		id = cs.ID.String()
	}
	ctl.done(c, ws, "agent_case.create", id, http.StatusCreated, cs, map[string]any{"alert_ids": body.AlertIDs, "event_ref": body.EventRef}, err)
}

type agentCaseAssignBody struct {
	AssigneeUserID *uuid.UUID `json:"assignee_user_id"`
	Revision       *int64     `json:"revision"`
}

// AssignCase handles POST /cases/:id/assign.
func (ctl *AgentRuntimeCasesController) AssignCase(c *gin.Context) {
	ws, id, actor, ok := ctl.begin(c, true)
	if !ok {
		return
	}
	var body agentCaseAssignBody
	if !agentCaseBind(c, &body, `{"assignee_user_id": "<uuid>" | null}`) {
		return
	}
	rev, ok := agentCaseRevision(c, body.Revision)
	if !ok {
		return
	}
	cs, err := ctl.svc().ExpectRevision(rev).Assign(c.Request.Context(), ws, id, actor, body.AssigneeUserID)
	ctl.done(c, ws, "agent_case.assign", id.String(), http.StatusOK, cs, map[string]any{"assignee_user_id": body.AssigneeUserID}, err)
}

type agentCaseNoteBody struct {
	Body     string `json:"body"`
	Revision *int64 `json:"revision"`
}

// AddNote handles POST /cases/:id/notes.
func (ctl *AgentRuntimeCasesController) AddNote(c *gin.Context) {
	ws, id, actor, ok := ctl.begin(c, true)
	if !ok {
		return
	}
	var body agentCaseNoteBody
	if !agentCaseBind(c, &body, `{"body": "..."}`) {
		return
	}
	rev, ok := agentCaseRevision(c, body.Revision)
	if !ok {
		return
	}
	n, err := ctl.svc().ExpectRevision(rev).AddNote(c.Request.Context(), ws, id, actor, body.Body)
	audit := map[string]any{}
	if n != nil {
		audit["note_id"] = n.ID
	}
	ctl.done(c, ws, "agent_case.note", id.String(), http.StatusCreated, n, audit, err)
}

type agentCaseAlertsBody struct {
	AlertIDs []uuid.UUID `json:"alert_ids"`
	Title    string      `json:"title"`
	Revision *int64      `json:"revision"`
}

// SplitCase handles POST /cases/:id/split; it answers the new case.
func (ctl *AgentRuntimeCasesController) SplitCase(c *gin.Context) {
	ws, id, actor, ok := ctl.begin(c, true)
	if !ok {
		return
	}
	var body agentCaseAlertsBody
	if !agentCaseBind(c, &body, `{"alert_ids": [...], "title": "..."}`) {
		return
	}
	rev, ok := agentCaseRevision(c, body.Revision)
	if !ok {
		return
	}
	cs, err := ctl.svc().ExpectRevision(rev).Split(c.Request.Context(), ws, id, actor, body.AlertIDs, body.Title)
	audit := map[string]any{"alert_ids": body.AlertIDs}
	if cs != nil {
		audit["new_case_id"] = cs.ID
	}
	ctl.done(c, ws, "agent_case.split", id.String(), http.StatusCreated, cs, audit, err)
}

// MoveAlerts handles POST /cases/:id/alerts.
func (ctl *AgentRuntimeCasesController) MoveAlerts(c *gin.Context) {
	ws, id, actor, ok := ctl.begin(c, true)
	if !ok {
		return
	}
	var body agentCaseAlertsBody
	if !agentCaseBind(c, &body, `{"alert_ids": [...]}`) {
		return
	}
	rev, ok := agentCaseRevision(c, body.Revision)
	if !ok {
		return
	}
	cs, err := ctl.svc().ExpectRevision(rev).MoveAlerts(c.Request.Context(), ws, id, actor, body.AlertIDs)
	ctl.done(c, ws, "agent_case.move_alerts", id.String(), http.StatusOK, cs, map[string]any{"alert_ids": body.AlertIDs}, err)
}

type agentCaseSeverityBody struct {
	Severity string `json:"severity"`
	Revision *int64 `json:"revision"`
}

// RaiseSeverity handles POST /cases/:id/severity.
func (ctl *AgentRuntimeCasesController) RaiseSeverity(c *gin.Context) {
	ws, id, actor, ok := ctl.begin(c, true)
	if !ok {
		return
	}
	var body agentCaseSeverityBody
	if !agentCaseBind(c, &body, `{"severity": "high"}`) {
		return
	}
	rev, ok := agentCaseRevision(c, body.Revision)
	if !ok {
		return
	}
	cs, err := ctl.svc().ExpectRevision(rev).RaiseSeverity(c.Request.Context(), ws, id, actor, body.Severity)
	ctl.done(c, ws, "agent_case.raise_severity", id.String(), http.StatusOK, cs, map[string]any{"severity": body.Severity}, err)
}

// CloseCase handles POST /cases/:id/close.
func (ctl *AgentRuntimeCasesController) CloseCase(c *gin.Context) {
	ws, id, actor, ok := ctl.begin(c, true)
	if !ok {
		return
	}
	var body services.AgentCaseClose
	if !agentCaseBind(c, &body, `{"outcome": "true_positive", "reason": "...", "revision": 3}`) {
		return
	}
	rev, ok := agentCaseRevision(c, body.Revision)
	if !ok {
		return
	}
	body.Revision = rev
	res, err := ctl.svc().ExpectRevision(rev).Close(c.Request.Context(), ws, id, actor, body)
	if err != nil {
		govErrorOut(c, err)
		return
	}
	// The audit row names every alert and ask the close changed.
	auditAdminMutation(c, ws.String(), "agent_case.close", "agent_case", id.String(), http.StatusOK, nil,
		map[string]any{"outcome": body.Outcome, "reason": body.Reason, "duplicate_of": body.DuplicateOf,
			"revision": res.Case.Revision, "expected_revision": rev, "alert_ids": res.Changed.AlertIDs,
			"alert_outcome": res.Changed.AlertOutcome, "ask_ids": res.Changed.AskIDs})
	agentCaseETag(c, res.Case)
	c.JSON(http.StatusOK, gin.H{"data": res.Case, "changed": res.Changed, "impact": res.Impact, "held_stops": res.HeldStops})
}

type agentCaseReasonBody struct {
	Reason   string `json:"reason"`
	Revision *int64 `json:"revision"`
}

// ReopenCase handles POST /cases/:id/reopen.
func (ctl *AgentRuntimeCasesController) ReopenCase(c *gin.Context) {
	ws, id, actor, ok := ctl.begin(c, true)
	if !ok {
		return
	}
	var body agentCaseReasonBody
	if !agentCaseBind(c, &body, `{"reason": "..."}`) {
		return
	}
	rev, ok := agentCaseRevision(c, body.Revision)
	if !ok {
		return
	}
	cs, err := ctl.svc().ExpectRevision(rev).Reopen(c.Request.Context(), ws, id, actor, body.Reason)
	ctl.done(c, ws, "agent_case.reopen", id.String(), http.StatusOK, cs, map[string]any{"reason": body.Reason}, err)
}

// ExportCase handles POST /cases/:id/export.
func (ctl *AgentRuntimeCasesController) ExportCase(c *gin.Context) {
	ws, id, actor, ok := ctl.begin(c, true)
	if !ok {
		return
	}
	ex, err := ctl.svc().Export(c.Request.Context(), ws, id, actor)
	audit := map[string]any{}
	if ex != nil {
		audit["sha256"] = ex.SHA256
	}
	ctl.done(c, ws, "agent_case.export", id.String(), http.StatusOK, ex, audit, err)
}
