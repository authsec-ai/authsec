package platform

import (
	"crypto/rand"
	"fmt"
	"log"
	"net/http"
	"os"
	"sync"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/internal/igaread"
	"github.com/authsec-ai/authsec/internal/tenancy"
	repositories "github.com/authsec-ai/authsec/repository"
	"github.com/authsec-ai/authsec/services"
)

// IGAGraphReadController serves the Phase 2 graph reads under /api/iga/v1
// (SPEC-iga-phase2-graph.md §5.3). Every read goes through internal/igaread,
// which owns the §5.1 consistency contract; the handlers here only resolve the
// workspace from the token, apply the 503 gate, and render.
//
// The route groups live in iga_graph_read_*.go beside this file.
type IGAGraphReadController struct {
	gate func() *services.GraphProjectionGate
	db   func() *gorm.DB
	key  []byte
	// policyGate is the policy gate a test installed (WithPolicyGate);
	// nil reads the process-wide one (iga_gov_policy_controller.go).
	policyGate func() *services.PolicyGate

	readerOnce sync.Once
	reader     *igaread.Reader

	// classifier is the classification decision service a test installed
	// (WithClassificationService); nil builds one over db() per request.
	classifier *services.ClassificationService

	// govLive is the policy compiler's live reader a test installed
	// (WithGovLiveReader); nil reads the process-wide one
	// (services.DefaultGovLiveReader, T3.10's at merge).
	govLive services.LiveReader
}

// NewIGAGraphReadController reads the process-wide projection gate on every
// request, so a gate verified after startup is reported as soon as it is.
func NewIGAGraphReadController() *IGAGraphReadController {
	return &IGAGraphReadController{
		gate: services.GraphProjection,
		db:   func() *gorm.DB { return config.DB },
		key:  cursorKeyFromEnv(),
	}
}

// NewIGAGraphReadControllerWith builds a controller over an explicit database,
// gate and cursor key. Tests use it; production uses NewIGAGraphReadController.
func NewIGAGraphReadControllerWith(db *gorm.DB, gate *services.GraphProjectionGate, cursorKey []byte) *IGAGraphReadController {
	return &IGAGraphReadController{
		gate: func() *services.GraphProjectionGate { return gate },
		db:   func() *gorm.DB { return db },
		key:  cursorKey,
	}
}

// IGACursorSecretEnv signs list cursors (§5.1). It must be the same on every
// replica, or a cursor issued by one is cursor_invalid on another.
const IGACursorSecretEnv = "IGA_CURSOR_SECRET"

var warnCursorOnce sync.Once

// cursorKeyFromEnv reads IGA_CURSOR_SECRET. Unset, a random per-process key is
// used and a warning logged: cursors then stop verifying across a restart or
// between replicas (400 cursor_invalid, and the console restarts the list) --
// safe, never a forged position, but a deployment must set the secret.
func cursorKeyFromEnv() []byte {
	if s := os.Getenv(IGACursorSecretEnv); s != "" {
		return []byte(s)
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic(fmt.Sprintf("igaread: no randomness for the cursor key: %v", err))
	}
	warnCursorOnce.Do(func() {
		log.Printf("[graph] %s is not set; list cursors are signed with a per-process key and will not survive a restart or cross replicas", IGACursorSecretEnv)
	})
	return k
}

// DBFunc is the controller's database provider (the write-recovery store
// shares it: MountIGAOperationRoutes).
func (ctl *IGAGraphReadController) DBFunc() func() *gorm.DB { return ctl.db }

// Reader returns the process's graph reader, built on first use.
func (ctl *IGAGraphReadController) Reader() *igaread.Reader {
	ctl.readerOnce.Do(func() { ctl.reader = igaread.NewReader(ctl.db(), ctl.key) })
	return ctl.reader
}

// graphFeatures is what THIS build serves NOW (§5.3 /capabilities). A feature
// is true only when its routes are implemented AND graph_projection is on
// (D-11): while the graph schema is not verified every graph route answers 503,
// so nothing is usable. The console hides a feature it is told is
// unavailable, and a feature reported available with no route behind it would
// render as empty rather than as unavailable -- which §2.14.7 forbids. And only
// when the switch is on (D-11): off or misconfigured, every graph route
// answers 503, so nothing is usable.
func graphFeatures(on bool) gin.H {
	// A feature is true only when every route it names is implemented AND the
	// switch is on (D-11).
	return gin.H{
		"workloads":      on,
		"identities":     on,
		"resources":      on,
		"graph":          on,
		"evidence":       on,
		"changes":        on,
		"classification": on,
		"coverage":       on,
		// B1 (AS-485): GET /resources/:id/policies.
		"resource_policies": on,
		// AS-486: GET /identities/:id/permission-check.
		"permission_check": on,
	}
}

// GetCapabilities handles GET /api/iga/v1/capabilities (§5.3): what this
// deployment supports. Any authenticated caller; no permission beyond a token.
//
// graph_projection is on | off | misconfigured, with the reason when it is
// not on. "misconfigured" is every unverified state (§2.8): the graph schema is
// absent (AWS scans run without the graph), partial or unreadable (the scan
// worker claims nothing); in each, no projector writes. The reason says which.
func (ctl *IGAGraphReadController) GetCapabilities(c *gin.Context) {
	// D-82: live state, never pinned -- a rev (or any parameter: the route
	// takes none) is 400, as on /pipeline, rather than silently ignored.
	if perr := onlyParams(c.Request.URL.Query()); perr != nil {
		writeGraphError(c, perr)
		return
	}
	mode, reason, head := ctl.gate().Status()
	if db := ctl.db(); head == "" && db != nil {
		// Off, or never verified: report the migration head we can see, so an
		// operator can tell "off" from "on against an old schema".
		if h, err := repositories.MigrationHead(db); err == nil && h > 0 {
			head = fmt.Sprintf("%03d", h)
		}
	}
	// Coverage (SPEC-secops W1, P8), additive: the workspace's delivering
	// sources (heartbeats) and, per estate scope, capabilities C1..C13.
	// Empty until migration 170 verified.
	var sources any = []any{}
	var scopes any = []any{}
	var rules = map[string]any{"available": false, "reason": "no workspace", "rules": []any{}}
	if ws, ok := tokenWorkspace(c); ok {
		hb, caps := services.CoverageCapabilitiesBlock(c.Request.Context(), ctl.db(), ws)
		sources, scopes = hb, caps
		// SecOps C4 (SPEC-authsec-iga-backend §5.2): each detection rule's
		// telemetry contract and its state for this workspace.
		rules = services.DetectionRulesCapabilities(c.Request.Context(), ctl.db(), ws)
	}
	c.JSON(http.StatusOK, gin.H{"data": gin.H{
		"sources":        sources,
		"capabilities":   scopes,
		"agent_evidence": services.AgentEvidenceCapabilities(ctl.db()),
		"remediation":    services.RemediationCapabilities(ctl.db()),
		// SecOps F1: the access-key workflows (planned rotation and
		// compromise recovery, migration 310).
		"leaked_keys": services.LeakedKeyCapabilities(ctl.db()),
		// Exposures (track c6, migrations 265-267).
		"exposures":        services.ExposureCapabilities(ctl.db()),
		"graph_projection": mode,
		"reason":           nullIfEmpty(reason),
		"features":         graphFeatures(mode == services.GraphProjectionOn),
		"schema_head":      nullIfEmpty(head),
		// Phase 3 (SPEC-iga-phase3-policy.md §4.3, T3.02): the policy
		// gate and what the policy product serves. Its reason is the one
		// every /policy route's 503 carries.
		"policy": withAccessPolicies(policyCapabilities(ctl.policyGateFn()()), ctl.db()),
		// Agent runtime visibility P3: containment levels per AWS account.
		"agent_containment": agentContainCapabilities(c, ctl.db()),
		// Schema gates ({"available", "reason"}): alerts need 150, the rest
		// of the agent runtime 147-149.
		"agent_alerts":    services.AgentAlertsCapabilities(ctl.db()),
		"agent_cases":     services.AgentCasesCapabilities(ctl.db()),
		"agent_asks":      services.AgentAsksCapabilities(ctl.db()),
		"agent_runtime":   services.AgentRuntimeCapabilities(ctl.db()),
		"detection_rules": rules,
		// C3: reach by configured path, the action classifier and the
		// crown-jewel tag (migration 260). Reach is a graph read (its route
		// answers 503 graph_unavailable while the graph is not on), so it is
		// available exactly when the graph is (SecOps A2).
		"reach": reachCapabilities(ctl.db(), mode, reason),
		// C5: case correlation with confidence, timeline, reach, export.
		"case_correlation": services.AgentCaseCorrelationCapabilities(ctl.db()),
		// SecOps C1 (Connect): per-region stream delivery, GuardDuty
		// findings and backfill progress (170, 250, 251), and whether the
		// event stream's Quick Create links can be built here.
		"aws_connect": services.AWSConnectCapabilities(ctl.db()),
		// AWS unified onboarding (P2): available once migrations 450/452 verify
		// and automatic onboarding is configured; no feature switch.
		"aws_unified_onboarding": services.AWSUnifiedOnboardingCapabilities(),
		"aws_health":             services.AWSHealthCapabilities(ctl.db()),
		// SecOps C2: the AWS agent list (/agent-identities?provider=aws).
		"agent_inventory": services.AgentInventoryCapabilities(ctl.db()),
		// SecOps A2: the unified coverage read (GET /coverage/sources) and
		// the overview (GET /overview), each part with its own state.
		"coverage": services.CoverageReportCapabilities(ctl.db()),
		"overview": services.OverviewCapabilities(ctl.db()),
		// The approvals inbox (W5, A1's containment_release kind).
		"approvals": services.ApprovalsCapabilities(ctl.db()),
		// SecOps a4-console (SPEC-authsec-iga-backend §5.4): the contracts
		// the IGA console relies on (write recovery, 300).
		"console": consoleCapabilities(ctl.db()),
	}})
}

// reachCapabilities is C3's reach block with available/reason following the
// graph gate that serves the reach route (SecOps A2: before, it read
// available whatever the graph's state).
func reachCapabilities(db *gorm.DB, mode, reason string) map[string]any {
	out := services.ReachCapabilities(db)
	if mode != services.GraphProjectionOn {
		why := "reach reads the access graph, which is " + mode
		if reason != "" {
			why += ": " + reason
		}
		out["available"], out["reason"] = false, why
	}
	return out
}

// graphCall is one graph read: the workspace from the token and the reader.
type graphCall struct {
	C      *gin.Context
	WS     uuid.UUID
	Reader *igaread.Reader
}

// serve runs one graph read under the contract every route shares:
//
//   - 503 graph_unavailable unless the graph pipeline is available AND verified
//     (§2.8, T6.9): the console shows Unavailable, never an empty graph;
//   - the workspace ONLY from the token, never a parameter (§5);
//   - errors rendered as {"error": {...}} with the §5.2 status, nothing partial.
//
// fn returns the full response body (an igaread.Envelope, normally).
func (ctl *IGAGraphReadController) serve(c *gin.Context, fn func(g graphCall) (any, error)) {
	if mode, reason, _ := ctl.gate().Status(); mode != services.GraphProjectionOn {
		writeGraphError(c, igaread.GraphUnavailable(mode, reason))
		return
	}
	ws, ok := tokenWorkspace(c)
	if !ok {
		writeGraphError(c, igaread.Unauthenticated())
		return
	}
	body, err := fn(graphCall{C: c, WS: ws, Reader: ctl.Reader()})
	if err != nil {
		writeGraphError(c, igaread.AsError(err))
		return
	}
	c.JSON(http.StatusOK, body)
}

// tokenWorkspace is the workspace AuthMiddleware established in the tenant
// context (internal/tenancy). Never a parameter, never a fallback to another
// claim.
func tokenWorkspace(c *gin.Context) (uuid.UUID, bool) {
	id, err := tenancy.Workspace(c)
	if err != nil {
		return uuid.Nil, false
	}
	return id, true
}

func writeGraphError(c *gin.Context, e *igaread.Error) {
	if e.Status >= 500 && e.Status != http.StatusServiceUnavailable {
		log.Printf("[graph] %s %s: %v", c.Request.Method, c.FullPath(), e)
	}
	c.AbortWithStatusJSON(e.Status, e.Body())
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// notYet answers a route whose task has not landed: 501, after the same gate
// and token checks every real route applies.
func (ctl *IGAGraphReadController) notYet(c *gin.Context) {
	ctl.serve(c, func(graphCall) (any, error) {
		return nil, &igaread.Error{Status: http.StatusNotImplemented, Code: "not_implemented", Message: "Not implemented yet."}
	})
}
