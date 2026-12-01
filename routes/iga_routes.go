package routes

import (
	platformCtrl "github.com/authsec-ai/authsec/controllers/platform"
	"github.com/authsec-ai/authsec/middlewares"
	"github.com/gin-gonic/gin"
)

// SetupIGARoutes mounts the Agentic IGA surface, /api/iga/v1, on r: the
// GitHub provider ingress, the Phase 1 routes behind the shared
// AuthMiddleware and permission middleware, and the Phase 2 graph catalogue
// (SPEC-iga-phase2-graph.md §5.3) on its own group.
//
// It is its own function, and exported, for one reason: SetupRoutes cannot be
// built in a test without the whole platform (every controller it constructs
// needs the platform database, and several log.Fatalf without it), so the
// wiring D-9 depends on -- which middlewares guard the graph routes, and how
// their denials are rendered -- would otherwise be tested only through a
// copy. SetupRoutes calls this, and the frozen-contract test
// (tests/integration/p2_contract_errors_test.go) mounts THIS, with the
// production middlewares, so a graph route's 401 and 403 are proven where
// production defines them (D-100). That test also checks that SetupRoutes
// calls SetupIGARoutes and that the graph catalogue is mounted nowhere else.
//
// The authenticated workspace is established by AuthMiddleware and is never
// read from a body, query parameter or provider identifier. Different prefix,
// different tables (iga_*), different permissions (iga:*) from the
// /authsec/discovery/* surface, so nothing in the working discovery path can
// be affected.
func SetupIGARoutes(r gin.IRouter, igaController *platformCtrl.IGAController, igaGraphRead *platformCtrl.IGAGraphReadController) {
	// Provider ingress. Unauthenticated at the TOKEN layer only — GitHub
	// holds no AuthSec token — but authenticated by HMAC signature over the
	// raw body, with the workspace resolved server-side from the verified
	// binding. Registered outside the authenticated group so it cannot
	// inherit AuthMiddleware.
	r.POST("/api/iga/v1/webhooks/github/:app_registration_id", igaController.ReceiveWebhook)

	iga := r.Group("/api/iga/v1")
	iga.Use(middlewares.AuthMiddleware())
	{
		// Connect and authorize.
		iga.POST("/integrations", middlewares.Require("iga", "admin"), igaController.CreateIntegration)
		iga.GET("/integrations", middlewares.Require("iga", "read"), igaController.ListIntegrations)
		iga.GET("/integrations/:integration_id", middlewares.Require("iga", "read"), igaController.GetIntegration)
		// Verification turns an untrusted installation id into a trusted
		// binding; it is an admin action and it is audited.
		iga.POST("/integrations/:integration_id/verify", middlewares.Require("iga", "admin"), igaController.VerifyIntegration)
		iga.POST("/integrations/:integration_id/disconnect", middlewares.Require("iga", "admin"), igaController.DisconnectIntegration)

		// Enumerate.
		iga.POST("/integrations/:integration_id/scans", middlewares.Require("iga", "admin"), igaController.CreateScan)
		iga.GET("/scan-runs/:scan_id", middlewares.Require("iga", "read"), igaController.GetScanRun)

		// Coverage and source health are separate surfaces on purpose: a
		// scan failure is an operational issue, not an agent-risk finding.
		iga.GET("/integrations/:integration_id/coverage", middlewares.Require("iga", "read"), igaController.GetCoverage)
		iga.GET("/integrations/:integration_id/source-health", middlewares.Require("iga", "read"), igaController.GetSourceHealth)

		// Inventory. Confirmed agents, candidates and identities are
		// DIFFERENT routes with different counts.
		iga.GET("/agents", middlewares.Require("iga", "read"), igaController.ListAgents)
		iga.GET("/agents/:agent_id", middlewares.Require("iga", "read"), igaController.GetAgent)
		iga.GET("/agents/:agent_id/evidence", middlewares.Require("iga", "read"), igaController.GetAgentEvidence)
		iga.GET("/agents/:agent_id/access-paths", middlewares.Require("iga", "read"), igaController.GetAgentAccessPaths)
		iga.GET("/identity-accounts", middlewares.Require("iga", "read"), igaController.ListIdentityAccounts)

		// Phase 2 graph reads (SPEC §5.3) live in iga_graph_read_controller.go.
		// The graph branch's GET /workloads/:id/access-path and
		// POST /estate/:id/classification were removed (§6.1): §5.3 replaces
		// both, with revisions, typed refs and operation ids.
		// The whole §5.3 graph catalogue, with its permissions, is one table
		// in iga_graph_read_routes.go so tests assert the same one.
		//
		// D-9: a graph route's 401 and 403 are the §5.2 envelope, like
		// every other error on it. So the catalogue is mounted on its own
		// group, behind the SAME AuthMiddleware and the SAME permission
		// middleware, each wrapped by GraphEnvelope, which rewrites only
		// the body of a denial -- never the decision. The Phase 1 routes
		// on this group keep the shared middlewares' bodies.
		platformCtrl.MountIGAGraphReadRoutes(r, igaGraphRead, middlewares.AuthMiddleware(), middlewares.Require)
		// The unified inventory (AWS, Kubernetes, GitHub): the same graph
		// controller, gate and envelope, on its own group beside the §5.3
		// catalogue (iga_inventory_controller.go).
		platformCtrl.MountIGAInventoryRoutes(r, igaGraphRead, middlewares.AuthMiddleware(), middlewares.Require)
		// Phase 3 policy (SPEC-iga-phase3-policy.md §7, T3.02): the
		// /api/iga/v1/policy subgroup of the graph group -- the same auth and
		// envelope -- behind the policy gate, which answers 503
		// policy_unavailable on every route while it is off or unverified.
		// The gate is the graph controller's, so /capabilities and the routes
		// can never disagree about it.
		platformCtrl.MountIGAPolicyRoutes(r, igaGraphRead.Policy(), middlewares.AuthMiddleware(), middlewares.Require)
		platformCtrl.MountAgentRuntimeRoutes(r, platformCtrl.NewAgentRuntimeControllerFor(igaGraphRead), middlewares.AuthMiddleware(), middlewares.Require) // agent runtime (SPEC-agent-runtime-visibility.md)
		// Agent runtime visibility P3: agent containment, the same auth,
		// envelope and policy gate (agent_runtime_contain_controller.go).
		platformCtrl.MountAgentRuntimeContainRoutes(r, igaGraphRead.Policy(), middlewares.AuthMiddleware(), middlewares.Require)
		// One agent id, lifecycle, classification, directory, responder
		// groups and hygiene (SPEC-secops-backend-upgrade.md W7):
		// /api/iga/v1/{agent-identities,agent-changes,resources/:id/classification,
		// directory,agent-hygiene,responder-groups} (agent_identity_controller.go).
		platformCtrl.MountAgentIdentityRoutes(r, platformCtrl.NewAgentIdentityControllerFor(igaGraphRead), middlewares.AuthMiddleware(), middlewares.Require)
		// Remediation (SPEC-secops-backend-upgrade.md W8): /api/iga/v1/remediations
		// (plan, apply at tier 4 with a second person, proof, cancel) and the
		// remediation role bindings (agent_remediation_controller.go).
		platformCtrl.MountRemediationRoutes(r, platformCtrl.NewRemediationControllerFor(igaGraphRead), middlewares.AuthMiddleware(), middlewares.Require)
		// SecOps F1: compromise recovery of a leaked access key.
		platformCtrl.MountLeakedKeyRoutes(r, platformCtrl.NewLeakedKeyControllerFor(igaGraphRead), middlewares.AuthMiddleware(), middlewares.Require)
		// Exposures (SPEC-authsec-iga-backend.md §6.3, track c6): /api/iga/v1/exposures
		// (open doors with what they reach and the fix; accept is tier 3)
		// (exposure_controller.go).
		platformCtrl.MountExposureRoutes(r, platformCtrl.NewExposureControllerFor(igaGraphRead), middlewares.AuthMiddleware(), middlewares.Require)
		// Write recovery (SPEC-authsec-iga-backend.md §5.4 item 1, track a4):
		// GET /api/iga/v1/operations/:key, and the store TierGuard keeps
		// Idempotency-Key answers in (iga_operations_controller.go).
		platformCtrl.MountIGAOperationRoutes(r, igaGraphRead.DBFunc(), middlewares.AuthMiddleware())
		iga.GET("/classification-candidates", middlewares.Require("iga", "review"), igaController.ListCandidates)

		// Governance decisions. Both require an expected version, so a
		// stale decision is rejected rather than last-write-wins.
		iga.POST("/classification-candidates/:candidate_id/decisions", middlewares.Require("iga", "review"), igaController.DecideCandidate)
		iga.POST("/ownership-candidates/:candidate_id/decisions", middlewares.Require("iga", "review"), igaController.DecideOwnership)

		// Agent runtime alerts (SPEC-agent-runtime-visibility.md §5.7):
		// /api/iga/v1/agent-runtime/{alerts,alert-settings,siem-endpoints}
		// (agent_runtime_alerts_controller.go).
		platformCtrl.MountAgentRuntimeAlertRoutes(iga, platformCtrl.NewAgentRuntimeAlertsControllerFor(igaGraphRead))

		// Agent runtime cases (SPEC-secops-backend-upgrade.md W3):
		// /api/iga/v1/agent-runtime/cases (agent_runtime_cases_controller.go).
		platformCtrl.MountAgentRuntimeCaseRoutes(iga, platformCtrl.NewAgentRuntimeCasesControllerFor(igaGraphRead))

		// Asks and their delivery (SPEC-secops-backend-upgrade.md W4):
		// /api/iga/v1/agent-runtime/asks[/policy|/:id/...], case tickets and
		// /api/iga/v1/integrations/{ticketing,paging} (agent_asks_controller.go).
		platformCtrl.MountAgentAskRoutes(iga, platformCtrl.NewAgentAsksControllerFor(igaGraphRead))

		// Model provider usage (SPEC-agent-runtime-provider-usage.md, opt-in):
		// /api/iga/v1/agent-runtime/model-providers
		// (agent_runtime_provider_controller.go).
		platformCtrl.MountAgentRuntimeProviderRoutes(iga, platformCtrl.NewAgentRuntimeProviderControllerFor(igaGraphRead))

		// Agent runtime activity timeline (SPEC-agent-runtime-activity.md §7):
		// /api/iga/v1/agent-runtime/{activity,otlp-tokens} (agent_runtime_activity_controller.go).
		platformCtrl.MountAgentRuntimeActivityRoutes(iga, platformCtrl.NewAgentRuntimeActivityControllerFor(igaGraphRead))

		// Agent runtime gateway (SPEC-agent-runtime-gateway.md §8): gateways,
		// tool policies, settings and the decision log under
		// /api/iga/v1/agent-runtime (agent_gateway_controller.go). The PDP
		// itself is /authsec/pdp/* (routes.go), authenticated by the gateway.
		platformCtrl.MountAgentGatewayRoutes(iga, platformCtrl.NewAgentGatewayControllerFor(igaGraphRead))

		// Pending changes (tier 3, a second person approves; migration 171):
		// /api/iga/v1/pending-changes (pending_change_controller.go).
		platformCtrl.MountPendingChangeRoutes(iga, platformCtrl.NewPendingChangeControllerFor(igaGraphRead))
		// Evidence store and coverage (SPEC-secops W1): evidence, retention,
		// trail backfill, Azure diagnostic ingest secrets, capability states
		// and gap declarations (agent_evidence_controller.go).
		platformCtrl.MountAgentEvidenceRoutes(iga, platformCtrl.NewAgentEvidenceControllerFor(igaGraphRead))
		// History and metrics (SPEC-secops-backend-upgrade.md W9): daily
		// snapshots and as-of reads, legal holds, redaction, SOC and posture
		// metrics, CISO and population reports, bulk exports, and the
		// second-person requests of tier-3 changes (iga_history_controller.go).
		platformCtrl.MountIGAHistoryRoutes(iga, platformCtrl.NewIGAHistoryControllerFor(igaGraphRead))
		// One approvals inbox over every second-person mechanism, and the
		// review of break-glass changes (SPEC-secops-backend-upgrade.md W5):
		// /api/iga/v1/approvals (governance_tier_guard.go).
		platformCtrl.MountApprovalsRoutes(iga, platformCtrl.NewApprovalsControllerFor(igaGraphRead))
		// Overview (SecOps A2, SPEC-authsec-iga-backend.md §7.4): open cases,
		// inconclusive stops, pending approvals, new exposures, silent
		// sources and unavailable rules, each part failing closed on its own
		// (secops_overview_controller.go). Read-only.
		platformCtrl.MountOverviewRoutes(iga, platformCtrl.NewOverviewControllerFor(igaGraphRead))
	}

	// Audit governance (SPEC-secops-backend-upgrade.md F7 / P18):
	// /api/iga/v1/audit/* and the operator suspension routes under
	// /authsec/admin/operators, behind the same AuthMiddleware
	// (audit_governance_controller.go). Mounted here so the tests that mount
	// SetupIGARoutes reach them through the production chain.
	platformCtrl.MountAuditGovernanceRoutes(r, platformCtrl.NewAuditGovernanceControllerFor(igaGraphRead), middlewares.AuthMiddleware())

	// AWS event stream setup that never rotates by accident
	// (SPEC-authsec-iga-backend.md §5.4 item 5, track a4-console): enable
	// (idempotent) and rotate (explicit), tiered, beside the routes.go
	// event-stream routes (event_stream_setup_controller.go).
	platformCtrl.MountEventStreamSetupRoutes(r, platformCtrl.NewEventStreamSetupControllerFor(igaGraphRead), middlewares.AuthMiddleware())
}
