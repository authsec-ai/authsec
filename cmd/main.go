// AuthSec – merged monolith combining user-flow and webauthn-service.
//
// Previously these were two separate microservices:
//
//   - user-flow      (port 7468) – admin/enduser auth, RBAC, OIDC, SCIM, TOTP, CIBA
//   - webauthn-service (port 8080) – WebAuthn passkeys, TOTP setup, SMS MFA
//
// They are now a single process. The only architectural change is that the HTTP
// call webauthn-service previously made to user-flow's /uflow/webauthn/register
// is now an in-process call via the bridge package.
package main

import (
	"context"
	"crypto/subtle"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/authsec-ai/authsec/clients"
	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/handlers"
	"github.com/authsec-ai/authsec/internal/azure"
	"github.com/authsec-ai/authsec/internal/clients/icp"
	"github.com/authsec-ai/authsec/internal/migration"
	session "github.com/authsec-ai/authsec/internal/session"
	"github.com/authsec-ai/authsec/internal/spire"
	spirevault "github.com/authsec-ai/authsec/internal/spire/infrastructure/vault"
	"github.com/authsec-ai/authsec/internal/tokens"
	"github.com/authsec-ai/authsec/internal/vault"
	"github.com/authsec-ai/authsec/middlewares"
	"github.com/authsec-ai/authsec/models"
	"github.com/authsec-ai/authsec/monitoring"
	"github.com/authsec-ai/authsec/routes"
	"github.com/authsec-ai/authsec/services"
	"github.com/gin-contrib/gzip"
	"github.com/gin-gonic/gin"
	"github.com/joho/godotenv"
	_ "github.com/lib/pq"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/sirupsen/logrus"
)

// @title           AuthSec API
// @version         5.0.0
// @description     Unified authentication and MFA service (user-flow + webauthn merged monolith)
// @contact.name   AuthSec AI
// @contact.url    https://authsec.ai
// @contact.email  support@authsec.ai
// @license.name  Apache 2.0
// @BasePath  /uflow
func main() {
	// Load .env file if present (optional, for development)
	godotenv.Load()
	// Local-only overlay, git-ignored (.git/info/exclude): secrets and
	// Docker-vs-host overrides that must never land in the tracked .env. It
	// overrides the environment, so it is never read in production, where a
	// stray copy in the working directory would replace the deployment's own
	// settings and secrets.
	if _, err := os.Stat(".env.azure.local"); err == nil {
		if strings.EqualFold(os.Getenv("ENVIRONMENT"), "production") {
			log.Printf("[config] ignoring .env.azure.local: ENVIRONMENT is production")
		} else {
			godotenv.Overload(".env.azure.local")
		}
	}

	// ─────────────────────────────────────────────────────────
	// Phase 1: user-flow initialisation
	// ─────────────────────────────────────────────────────────

	cfg := config.LoadConfig()

	monitoring.InitMetrics()

	// Initialise primary database
	config.InitDatabaseWithoutGORM(cfg)

	// Initialise billing client (no-op when BILLING_SERVICE_URL is unset)
	config.BillingClient = clients.NewBillingClient(cfg.BillingServiceURL, cfg.JWTSdkSecret)

	// Schema ownership boundary:
	//
	//   - `migration_logs` is the ONLY table GORM AutoMigrate is allowed to
	//     create. It's a chicken-and-egg: the SQL migration runner needs the
	//     table to exist so it can record migration outcomes, but the table
	//     itself can't be created by a recorded migration. AutoMigrate handles it.
	//
	//   - Every other table — including all spire_*, application tables,
	//     workspaces/IDPs, MCP, RBAC, etc. — is owned by SQL files under
	//     migrations/master/. The migration runner applies them in version order.
	//
	//   - If you ever regenerate 001_bootstrap.sql via pg_dump, you MUST strip
	//     the migration_logs CREATE TABLE / PK / index statements — otherwise
	//     the bootstrap collides with AutoMigrateMigrationLogs and aborts on a
	//     fresh DB. See the header of 001_bootstrap.sql for the exact list.
	if err := migration.AutoMigrateMigrationLogs(config.DB); err != nil {
		log.Printf("Warning: failed to create migration_logs table: %v", err)
	}
	if os.Getenv("SKIP_MIGRATIONS") != "true" {
		masterRunner := migration.NewMasterMigrationRunner(
			migration.MigrationsDir("master"),
			config.Database.DB,
			config.DB,
		)
		if err := masterRunner.RunMigrations(); err != nil {
			log.Fatalf("FATAL: master migrations failed — refusing to start: %v", err)
		} else {
			log.Println("Master migrations completed successfully")
		}

	}

	// MFA secrets were encrypted with a hardcoded key until the key's env var
	// name was fixed (AS-020); move them to the configured key. Decryption
	// still falls back to the legacy key, so a failure here locks no one out.
	if _, err := services.RotateLegacyMFACiphertexts(config.Database.DB); err != nil {
		log.Printf("WARN: MFA key rotation incomplete: %v", err)
	}

	// Phase 6: tenants table dropped — workspace is the only identity table.
	{
		var workspaces int64
		// TENANT-EXEMPT: startup log line counting the tenant registry
		_ = config.Database.DB.QueryRow("SELECT count(*) FROM workspaces").Scan(&workspaces)
		log.Printf("[migration:phase6] workspaces=%d", workspaces)
	}

	// The IGA console's address (IGA_UI_ORIGIN, SecOps review fix F4): one
	// setting for links, CORS, passkeys and the redirect allowlists. Invalid
	// in production stops the process; the effective setting is logged.
	if err := config.CheckConsoleAddressAtStartup(); err != nil {
		log.Fatalf("[console] refusing to start: %v", err)
	}
	// Console sign-in with Google / Microsoft (AS-514): the platform provider
	// rows follow CONSOLE_SSO_*_CLIENT_ID (+ the provider's client secret).
	// Unset leaves the table as it is.
	if names, err := services.EnsureConsoleSSOProviders(context.Background(), config.Database.DB, nil); err != nil {
		log.Printf("[console-sso] WARNING: could not configure console sign-in providers: %v", err)
	} else if len(names) > 0 {
		log.Printf("[console-sso] console sign-in providers configured from the environment: %v", names)
	}
	// Existing workspaces whose name is now reserved keep working; they are
	// reported (AS-211).
	if ws, err := services.ReservedWorkspaces(config.Database.DB); err != nil {
		log.Printf("[console] reserved workspace names: could not check existing workspaces: %v", err)
	} else if len(ws) > 0 {
		log.Printf("[console] WARNING %d existing workspace(s) use a reserved name; they keep working, new ones cannot take it (AS-211):", len(ws))
		for i, w := range ws {
			if i == 50 {
				log.Printf("[console]   ... and %d more", len(ws)-50)
				break
			}
			log.Printf("[console]   workspace %s domain=%q slug=%q reserved=%q", w.ID, w.Domain, w.Slug, w.Reserved)
		}
	}

	// Hydra reconciler: walks mcp_oauth_clients rows whose Hydra sync failed
	// previously and converges them. Disabled when AUTHSEC_DISABLE_HYDRA_RECONCILER=true
	// (e.g. unit-test boots without a Hydra). Interval defaults to 5 minutes
	// and can be overridden with AUTHSEC_HYDRA_RECONCILER_INTERVAL=2m.
	if os.Getenv("AUTHSEC_DISABLE_HYDRA_RECONCILER") != "true" {
		interval := 5 * time.Minute
		if v := os.Getenv("AUTHSEC_HYDRA_RECONCILER_INTERVAL"); v != "" {
			if d, err := time.ParseDuration(v); err == nil && d > 0 {
				interval = d
			}
		}
		reconciler := services.NewHydraReconciler(config.DB, interval)
		go reconciler.Run(context.Background())
	}

	// GitHub discovery scan worker: drains discovery_scan_runs.
	//
	// POST .../sources/:id/scan only ENQUEUES; without this loop running
	// somewhere, a queued scan would sit forever and the console would poll a
	// run that never starts. Safe to run on every replica — runs are claimed
	// FOR UPDATE SKIP LOCKED under a lease, so two replicas cannot execute the
	// same scan, and a replica that dies mid-scan has its run picked up by
	// another once the lease expires.
	//
	// Disabled with AUTHSEC_DISABLE_DISCOVERY_SCAN_WORKER=true for unit-test
	// boots and for replicas deliberately kept API-only.
	if os.Getenv("AUTHSEC_DISABLE_DISCOVERY_SCAN_WORKER") != "true" {
		go services.NewDiscoveryScanWorker(config.DB).Run(context.Background())
	}

	// AWS discovery scan worker: drains cloud_scan_run.
	//
	// Same contract as the GitHub worker above, and for the same reason: POST
	// .../aws/connectors/:id/scan only ENQUEUES. It used to run the scan in a
	// goroutine off the request, which lost the work on restart, let two
	// requests walk one account, and let a superseded worker publish stale
	// results over fresher ones.
	//
	// Safe on every replica: runs are claimed FOR UPDATE SKIP LOCKED under a
	// lease, and publication is fenced on the lease version, so a replica that
	// stalls past its lease is refused rather than trusted.
	//
	// Needs Vault, because a scan assumes the customer's role with the
	// ExternalId stored there. Without it the worker would claim runs it cannot
	// execute and fail them, which is worse than not starting: say so once and
	// leave the runs queued for a replica that is configured.
	// the graph pipeline (SPEC-iga-phase2-graph.md §2.8): ONE switch, read
	// ONCE, default off. Off is Phase 1 exactly -- no barrier, no projection
	// job, no Phase 2 SQL -- and supported at any schema, which is what makes
	// rolling back to 0e75ad7 and turning the graph on later safe.
	//
	// On: the schema is verified (the relations and columns 027-036 add),
	// retried on error and never cached as an answer. Until it passes, the scan
	// worker claims nothing (fail closed) and /capabilities says
	// "misconfigured" with the reason. Only a SUCCESSFUL check starts the
	// projector, which also runs RecoverStalled on its ticker -- without it the
	// first scan in every workspace queued a job nobody would claim, and no
	// scan could run there again.
	graphGate := services.DefaultGraphProjectionGate()
	services.SetGraphProjection(graphGate)
	services.InstallAgentRuntimeResolver(config.DB) // agentruntime.SubjectResolver for detections and containment
	services.InstallAgentRuntimeGraph()             // agent_runtime on the graph's AWS identity and workload nodes
	go graphGate.VerifyUntilReady(context.Background(), config.DB, 30*time.Second, func() {
		go services.NewDefaultProjectionService(config.DB).Run(context.Background(), 10*time.Second)
	})

	// Phase 3 policy (SPEC-iga-phase3-policy.md §4.3, T3.02) and its R1b, R2
	// and R3 parts are always on. Each serves once the graph gate is verified
	// (read live) and its own schema verifies -- 047-059 for policy, 060 for
	// R1b, 061 for R2, 062 for R3 -- retried on error and never cached as an
	// answer. FAIL CLOSED: until then its routes answer 503 and /capabilities
	// says why, and a database missing a later migration never takes an
	// earlier part down. The R3 sweeper (hold expiry, reservation release and
	// settlement, argument retention) starts once 062 verifies.
	policyGate := services.DefaultPolicyGate(services.GraphProjection)
	services.SetPolicyGate(policyGate)
	r1bGate := services.DefaultPolicyR1BGate()
	services.SetPolicyR1BGate(r1bGate)
	go r1bGate.VerifyUntilReady(context.Background(), config.DB, 30*time.Second)
	r2Gate := services.DefaultPolicyR2Gate()
	services.SetPolicyR2Gate(r2Gate)
	go r2Gate.VerifyUntilReady(context.Background(), config.DB, 30*time.Second)
	r3Gate := services.DefaultPolicyR3Gate()
	services.SetPolicyR3Gate(r3Gate)
	go r3Gate.VerifyUntilReady(context.Background(), config.DB, 30*time.Second, func() {
		go services.RunR3Sweeper(context.Background(), config.DB, time.Minute)
		// Broker role trust revalidation and drift detection (decision Q8):
		// AUTHSEC_DISABLE_BROKER_TRUST_CHECK=true stops it on a replica.
		if os.Getenv("AUTHSEC_DISABLE_BROKER_TRUST_CHECK") != "true" {
			go services.RunBrokerTrustWorker(context.Background(), config.DB, 5*time.Minute)
		} else {
			log.Printf("[runtime] broker trust check not started: AUTHSEC_DISABLE_BROKER_TRUST_CHECK=true")
		}
	})
	// The policy job worker (§8.1, T3.08) starts once the Phase 3 schema has
	// verified: it is started from VerifyUntilReady's ready hook, never
	// before. It also claims nothing while the gate reads unavailable (graph
	// gate not verified, read live). Stopped gracefully on shutdown.
	policyWorkerCtx, stopPolicyWorker := context.WithCancel(context.Background())
	defer stopPolicyWorker()
	policyWorkerDone := make(chan (<-chan struct{}), 1)
	{
		if state, reason, _ := policyGate.Status(); state != services.PolicyOn {
			log.Printf("[policy] not yet available: %s", reason)
		}
		go policyGate.VerifyUntilReady(context.Background(), config.DB, 30*time.Second, func() {
			// Owner review hooks, notification channels (055 + Vault) and the
			// compiler's discovery-role live reader: installed only once the
			// Phase 3 schema has verified, before the worker that uses them.
			var policyVault vault.VaultClient
			if addr, tok := os.Getenv("VAULT_ADDR"), os.Getenv("VAULT_TOKEN"); addr != "" && tok != "" {
				if vc, verr := vault.NewClient(addr, tok); verr != nil {
					log.Printf("[policy] vault client: %v", verr)
				} else {
					policyVault = vc
				}
			}
			// The AuthSec Slack app (Phase 3 §7.11, T3.14): installed when the
			// signing secret, Vault and the app credentials are configured.
			// InstallGovPolicyStartup installs the policy runtime (owner gate
			// and the other authoring hooks) and THEN chains the Slack app's
			// approval-request notices onto those hooks atomically, before the
			// worker can deliver anything; /capabilities reports policy.slack
			// from the same registration. fix/p3-appr (P1-4): the policy gate
			// reports verified -- and serves any policy or Slack route -- only
			// after this whole ready hook has returned, so nothing is served
			// before the hooks are in place.
			var slackApp *services.SlackIntegrationService
			if app := services.SlackFromEnv(config.DB); app != nil {
				if ok, reason := app.Configured(); ok {
					slackApp = app
				} else {
					log.Printf("[slack] Slack app not enabled: %s", reason)
				}
			}
			// Ownership (decision 2026-10-13): the workspace admin owns
			// everything -- no owner reviews, owner notices or missing_owner findings.
			services.SetGovOwnershipMode(services.GovOwnershipAdmin)
			services.InstallGovPolicyStartup(config.DB, policyVault, os.Getenv("AUTHSEC_AWS_DISCOVERY_PRINCIPAL_ARN"), slackApp)
			// R3 brokered sessions (DECISION R3-12): the connector ExternalId
			// comes from Vault and STS is called with AuthSec's ambient AWS
			// identity. Installed when Vault is configured; otherwise
			// policy.brokered_sessions is false and the route answers 503
			// broker_unavailable. UNVERIFIED against AWS.
			if policyVault != nil {
				services.SetRuntimeBrokerDeps(services.LiveRuntimeBrokerDeps(services.NewAWSOnboardingService(config.DB, policyVault)))
			}
			// T3.17: IaC (PR) and export delivery adapters, when Vault holds
			// the GitHub App key and connector credentials. Installed in EVERY
			// process that serves the policy routes, before the worker check:
			// proposals decide the IaC form at compile time in the API
			// process, so a process started with AUTHSEC_DISABLE_POLICY_WORKER
			// must still read the mapped source -- without an adapter an iac_pr
			// target answers 503 iac_unavailable, never a silent export
			// (review P2).
			if addr, tok := os.Getenv("VAULT_ADDR"), os.Getenv("VAULT_TOKEN"); addr != "" && tok != "" {
				if vc, verr := vault.NewClient(addr, tok); verr == nil {
					services.ConfigureGovIaCDelivery(config.DB, vc)
				} else {
					log.Printf("[policy] IaC delivery adapters not configured: %v", verr)
				}
			}
			if os.Getenv("AUTHSEC_DISABLE_POLICY_WORKER") == "true" {
				log.Printf("[policy] policy job worker not started: AUTHSEC_DISABLE_POLICY_WORKER=true")
				return
			}
			log.Printf("[policy] Phase 3 schema verified: starting the policy job worker")
			// T3.16: deployments need AWS access (discovery + enforcement
			// roles) and the binding gate; without Vault the deploy jobs wait.
			if va, vt := os.Getenv("VAULT_ADDR"), os.Getenv("VAULT_TOKEN"); va != "" && vt != "" {
				if vc, verr := vault.NewClient(va, vt); verr == nil {
					services.SetGovDeployEnv(services.NewProductionGovDeployEnv(config.DB, vc))
				} else {
					log.Printf("[policy] deployments not enabled: %v", verr)
				}
			} else {
				log.Printf("[policy] deployments not enabled: VAULT_ADDR/VAULT_TOKEN not configured")
			}
			policyWorkerDone <- services.StartDefaultPolicyJobWorker(policyWorkerCtx, config.DB)
		})
	}

	services.RegisterAgentEvidenceSink(config.DB)      // SecOps W1: every event of a connected account, first
	services.RegisterAgentLiveSink(config.DB)          // agent runtime: live AI-workload evidence; before the alert and verify sinks
	services.RegisterAgentContainVerifySink(config.DB) // agent runtime P3: behavioural verification of containments
	if os.Getenv("AUTHSEC_DISABLE_AWS_SCAN_WORKER") != "true" {
		vaultAddr, vaultToken := os.Getenv("VAULT_ADDR"), os.Getenv("VAULT_TOKEN")
		if vaultAddr == "" || vaultToken == "" {
			log.Printf("AWS scan worker not started: VAULT_ADDR/VAULT_TOKEN not configured")
		} else if vc, verr := vault.NewClient(vaultAddr, vaultToken); verr != nil {
			log.Printf("AWS scan worker not started: %v", verr)
		} else {
			awsSvc := services.NewAWSOnboardingService(config.DB, vc)
			go services.NewAWSScanWorker(config.DB, awsSvc).WithGraphProjection(graphGate).
				Run(context.Background())

			// Automatic rescans: queues scheduled scans for connectors whose
			// administrator turned Auto-scan on (stored in the database; every
			// connection starts off). It only queues work, the worker above runs
			// it, and it needs no environment switch.
			go services.NewAWSScanScheduler(config.DB).Run(context.Background())
			// A successful CloudTrail change on the live stream to what a scan
			// inventories queues a debounced scan of its connector.
			services.InstallEventRescan(config.DB)

			// SecOps W1: trail-bucket backfills (asked for, and the windows a
			// silent event stream missed), read with the connector's role.
			go services.RunAgentTrailBackfillWorker(context.Background(), config.DB, services.AWSTrailLocator(awsSvc))
		}
	}

	// Agent runtime alerts (SPEC-agent-runtime-visibility.md §5.7): the
	// "agent_alerts" event sink (detections D1-D8 and SecOps C4's R-* rules,
	// for every principal, on events the poller and the stream dispatch), and
	// the SIEM delivery / retention worker.
	services.InstallAgentRuntimeAlerts(config.DB)
	services.InstallAgentRuntimeActivity(config.DB) // agent runtime P4: the "agent_activity" sink and activity retention
	go services.RunAgentRuntimeAlertWorker(context.Background(), config.DB)
	go services.RunTrackingDecisionRetention(context.Background(), config.DB) // shadow tracking decisions (475): kept as long as their evidence
	go services.RunTrackingDecisionRecovery(context.Background(), config.DB)  // the ones a crash or a failed write left out (556)
	// SecOps C4: AWS's published IP ranges for R-OFF-AWS-ROLE-CREDS, loaded
	// daily (AUTHSEC_DISABLE_AWS_RANGES_REFRESH=true turns it off).
	go services.RunAWSRangesWorker(context.Background())
	// SecOps W1: source heartbeats and COV-01, capability states, evidence
	// retention (AUTHSEC_DISABLE_AGENT_COVERAGE_WORKER=true turns it off).
	go services.RunAgentCoverageWorker(context.Background(), config.DB)
	// Agent runtime cases (W3): places alerts the sink left out of a case and
	// backfills alerts raised before migration 186.
	go services.RunAgentCaseClusterWorker(context.Background(), config.DB)
	// Asks (W4): escalation of due asks every minute
	// (AUTHSEC_DISABLE_ASK_ESCALATION=true turns it off) and the ticketing /
	// paging sync (AUTHSEC_DISABLE_ASK_EXTERNAL_SYNC=true), leader-locked;
	// integration secrets in Vault.
	services.InstallAgentAsks()
	go services.RunAgentAskEscalationWorker(context.Background(), config.DB)
	go services.RunAgentAskExternalWorker(context.Background(), config.DB)
	// History snapshots (SPEC-secops-backend-upgrade.md W9): daily snapshots
	// and snapshot retention, leader-locked (AUTHSEC_DISABLE_SNAPSHOTS=true
	// turns it off on a replica).
	go services.RunHistorySnapshotWorker(context.Background(), config.DB)

	// Model provider usage (SPEC-agent-runtime-provider-usage.md): opt-in per
	// workspace; the Vault client for admin keys, and the hourly sync worker
	// (AUTHSEC_DISABLE_MODEL_PROVIDER_SYNC=true turns it off).
	services.InstallModelProviders()
	go services.RunModelProviderSyncWorker(context.Background(), config.DB)
	// W6: per-minute provider usage and the usage reconciliation every 5
	// minutes (USAGE-02 outside use, USAGE-03 bypass;
	// AUTHSEC_DISABLE_USAGE_RECONCILE=true turns it off), and the expiry of
	// held gateway calls (AUTHSEC_DISABLE_GATEWAY_HOLD_SWEEP=true).
	go services.RunUsageReconcileWorker(context.Background(), config.DB)
	go services.RunGatewayHoldSweeper(context.Background(), config.DB)
	// One agent id (W7): link sweep, deleted-at-source, stale agents and
	// overdue keys, every 15 minutes per workspace
	// (AUTHSEC_DISABLE_AGENT_IDENTITY_SWEEP=true turns it off).
	go services.RunAgentIdentityWorker(context.Background(), config.DB)
	// Remediation (W8): the Vault client for remediation ExternalIds, the
	// live AWS access, and the worker (deferred key deactivations, pull
	// request sync, proof refresh; AUTHSEC_DISABLE_REMEDIATION_WORKER=true
	// turns it off).
	services.InstallRemediation(config.DB)
	go services.RunRemediationWorker(context.Background(), config.DB)
	// Integration removal (migration 420): finishes removals whose archive
	// did not commit (and, once, what older removals left open) and retries
	// owed Vault deletions, every 15 minutes
	// (AUTHSEC_DISABLE_INTEGRATION_REMOVAL_WORKER=true turns it off).
	{
		var removalSecrets services.SecretDeleter
		if va, vt := os.Getenv("VAULT_ADDR"), os.Getenv("VAULT_TOKEN"); va != "" && vt != "" {
			if vc, verr := vault.NewClient(va, vt); verr == nil {
				removalSecrets = vc
			} else {
				log.Printf("[integration] removal worker without Vault (deletions stay owed): %v", verr)
			}
		}
		go services.RunIntegrationRemovalWorker(context.Background(), config.DB, removalSecrets)
	}
	// Write recovery reservations (N4, DECISION N4-5): expired reservations
	// to abandoned, writes in flight past their deadline to
	// needs_reconciliation, and their reconcile (AUTHSEC_DISABLE_OPERATION_WORKER).
	go services.RunOperationReservationWorker(context.Background(), config.DB)
	// Exposures (track c6): Cognito and public-S3 reads through each
	// connector's discovery role every 6 h (or on request), and the
	// evaluation of every exposure kind
	// (AUTHSEC_DISABLE_EXPOSURE_WORKER=true stops the worker on a replica).
	services.InstallExposures(config.DB)
	services.InstallEventStreamStackProbe(config.DB) // F4: stack_launched from cloudformation:DescribeStacks
	services.InstallMonitoringProbe(config.DB)       // P1: trails, rule, destination, delivery and GuardDuty read from AWS
	services.InstallConnectionTestProber(config.DB)  // P3: Test connection's end-to-end read (discovery role)
	go services.RunExposureWorker(context.Background(), config.DB)
	// SecOps cross-workstream hooks (secops_wiring.go): remediation and gateway
	// hold asks (W4), gateway rule removal on retire (W6), case evidence pins (W1).
	services.InstallSecOpsWiring(config.DB)
	// Second-person rule (W5): every 15 minutes, one governance.review_overdue
	// event and operator alert per break-glass change whose review is overdue
	// (AUTHSEC_DISABLE_BREAKGLASS_REVIEW_WORKER=true turns it off).
	go services.RunBreakGlassReviewWorker(context.Background(), config.DB)

	// Azure scheduled discovery: re-verifies and rediscovers every connected
	// Entra tenant whose last pass is older than AZURE_DISCOVERY_INTERVAL
	// (default 12h; "0" turns it off). Safe on every replica: each pass is a
	// cloud_scan_run, and the live-run index admits one per connector.
	var azureVault vault.VaultClient
	if va, vt := os.Getenv("VAULT_ADDR"), os.Getenv("VAULT_TOKEN"); va != "" && vt != "" {
		azureVault, _ = vault.NewClient(va, vt)
	}
	azureSvc := services.NewAzureOnboardingService(config.DB, config.GetRedisClient(), azure.AppConfigFromEnv(), azureVault)
	// Access policies on Azure resources write role assignments with the same
	// app (144).
	services.SetAzureAccessDeps(azureSvc.AccessDeps())
	go azureSvc.RunScheduler(context.Background(), services.AzureDiscoveryIntervalFromEnv())

	// Salesforce scheduled discovery: lists the Agentforce agents of every
	// connected org again after SALESFORCE_DISCOVERY_INTERVAL (default 12h;
	// "0" turns it off), on one replica at a time.
	go services.NewSalesforceDiscovery(config.DB, azureVault).
		RunScheduler(context.Background(), services.SalesforceDiscoveryIntervalFromEnv())

	// AWS Quick Create callback worker: drains the SQS queue that every
	// regional callback topic delivers to, and connects the account a stack
	// launched from AuthSec reports back.
	//
	// Starts only when automatic onboarding is configured. Once any customer
	// stack points at AuthSec's topics this worker must keep running: it is
	// also what answers the Delete a stack sends when the customer removes it,
	// and an unanswered Delete fails their stack deletion after 10 minutes.
	// AWS unified onboarding (P2, wt/CONTRACT-aws-unified.md): the request
	// service the routes, the callback worker and the reconcile job share.
	// The reconcile job settles requests from the database and AWS
	// (AUTHSEC_DISABLE_AWS_ONBOARDING_RECONCILE=true turns it off on a replica).
	awsRequests := services.InstallAWSOnboardingRequests(config.DB)
	go services.RunAWSOnboardingReconcileWorker(context.Background(), awsRequests)

	if os.Getenv("AUTHSEC_DISABLE_AWS_CFN_CALLBACK_WORKER") != "true" {
		cbCfg, cbErr := services.LoadAWSCallbackConfig()
		vaultAddr, vaultToken := os.Getenv("VAULT_ADDR"), os.Getenv("VAULT_TOKEN")
		switch {
		case cbErr != nil:
			log.Printf("[aws-onb] ALERT AWS callback worker not started: %v", cbErr)
		case !cbCfg.Enabled():
			log.Printf("AWS callback worker not started: automatic AWS onboarding is not configured")
		case vaultAddr == "" || vaultToken == "":
			log.Printf("[aws-onb] ALERT AWS callback worker not started: VAULT_ADDR/VAULT_TOKEN not configured")
		default:
			if vc, verr := vault.NewClient(vaultAddr, vaultToken); verr != nil {
				log.Printf("[aws-onb] ALERT AWS callback worker not started: %v", verr)
			} else {
				qc := services.NewAWSQuickCreateService(
					services.NewAWSOnboardingService(config.DB, vc), config.GetRedisClient(), cbCfg,
					os.Getenv("AUTHSEC_AWS_DISCOVERY_PRINCIPAL_ARN"))
				// The enforcement stack's Custom::AuthSecEnforcementRegistration
				// (Phase 3, T3.09) reports through the same topics and queue.
				// The unified onboarding's registrations (discovery bound to a
				// request, event stream, remediation) and the enforcement
				// binding matched by request.
				qc.WithRequests(awsRequests)
				qc.WithEnforcementHandler(services.NewEnforcementBindingService(config.DB, vc, cbCfg,
					os.Getenv("AUTHSEC_AWS_DISCOVERY_PRINCIPAL_ARN")).WithRequestBinding(awsRequests.EnforcementBindingForRequest))
				// Built inside the goroutine: it reads the queue's settings from
				// SQS, and a slow or unreachable SQS must never delay boot.
				go func() {
					w, werr := services.NewAWSCallbackWorker(context.Background(), qc)
					if werr != nil {
						log.Printf("[aws-onb] ALERT AWS callback worker not started: %v", werr)
						return
					}
					w.Run(context.Background())
				}()
			}
		}
	}

	// Initialise Vault (optional; logs warning if not configured)
	config.InitVault(cfg)

	// Centralised token service (used by controllers and the bridge)
	tokenService, err := services.NewAuthManagerTokenService()
	if err != nil {
		monitoring.GetLogger().WithError(err).Fatal("Failed to initialize auth-manager token service")
	}
	config.TokenService = tokenService
	monitoring.GetLogger().Info("Auth-manager token service initialized")

	// Redis cache (optional)
	var cacheManager *monitoring.CacheManager
	if cfg.RedisURL != "" {
		cacheManager, err = monitoring.NewCacheManager(cfg.RedisURL)
		if err != nil {
			monitoring.GetLogger().WithError(err).Warn("Failed to initialize Redis cache, continuing without cache")
		} else {
			monitoring.GetLogger().Info("Redis cache initialized")
		}
	}

	// Audit logger. The audit_events table is owned by 001_bootstrap.sql — do NOT
	// AutoMigrate it (violates the GORM/SQL ownership rule and races with the
	// bootstrap CREATE TABLE on first boot, causing "already exists" failures).
	auditLogger := monitoring.NewAuditLogger(config.DB)

	config.CacheManager = cacheManager
	config.AuditLogger = auditLogger

	// ─────────────────────────────────────────────────────────
	// Phase 2: webauthn-service initialisation
	// ─────────────────────────────────────────────────────────

	// Validate WebAuthn-specific environment variables
	if err := validateWebAuthnEnvVars(); err != nil {
		log.Fatal("WebAuthn environment validation failed:", err)
	}

	rpName := getEnv("WEBAUTHN_RP_NAME", "AuthSec")
	rpIDRaw := getEnv("WEBAUTHN_RP_ID", "localhost")
	rpID := config.NormalizeRPID(rpIDRaw)
	origin := getEnv("WEBAUTHN_ORIGIN", "http://localhost:3000")

	webAuthn := config.SetupWebAuthn(rpName, rpID, origin)

	// PostgreSQL session manager for WebAuthn challenges (uses the same global DB)
	pgSessionManager := session.NewPostgreSQLSessionManager(config.DB, "")
	if err := pgSessionManager.CleanupExpiredSessions(); err != nil {
		log.Printf("Warning: failed to cleanup expired WebAuthn sessions: %v", err)
	}

	sessionAdapter := handlers.NewSessionManagerAdapter(pgSessionManager)

	webAuthnHandler := &handlers.WebAuthnHandler{
		WebAuthn:       webAuthn,
		SessionManager: sessionAdapter,
	}

	adminWebAuthnHandler := &handlers.AdminWebAuthnHandler{
		WebAuthn:       webAuthn,
		SessionManager: sessionAdapter,
		RPDisplayName:  rpName,
		RPID:           rpID,
		RPOrigins:      []string{origin},
	}

	endUserWebAuthnHandler := &handlers.EndUserWebAuthnHandler{
		WebAuthn:       webAuthn,
		SessionManager: sessionAdapter,
		RPDisplayName:  rpName,
		RPID:           rpID,
		RPOrigins:      []string{origin},
	}

	log.Printf("WebAuthn handlers initialized (RP Name: %s, RP ID: %s, Origin: %s)", rpName, rpID, origin)

	// ─────────────────────────────────────────────────────────
	// Phase 3: HTTP router
	// ─────────────────────────────────────────────────────────

	r := gin.New()
	// Client addresses come from forwarding headers only via TRUSTED_PROXIES
	// (AS-034); by default the TCP peer is the client.
	if err := middlewares.ConfigureTrustedProxies(r); err != nil {
		log.Fatalf("invalid TRUSTED_PROXIES: %v", err)
	}
	// CIMD-registered OAuth clients carry their metadata URL as the public
	// client_id (services/oauth_as_service.go:850). URL-encoded slashes in
	// path params must survive routing, otherwise DELETE
	// /authsec/applications/:id/connections/:client_id 404s for these rows.
	r.UseRawPath = true
	r.UnescapePathValues = true

	// Metrics (must be first)
	r.Use(monitoring.Middleware())

	// CORS (validates against CORS_ALLOW_ORIGIN config)
	r.Use(middlewares.CORSMiddleware())

	// Core middleware
	r.Use(middlewares.RequestIDMiddleware())
	r.Use(middlewares.AuthLoggingMiddleware("authsec"))
	r.Use(middlewares.SecurityHeadersMiddleware())
	r.Use(middlewares.RecoveryMiddleware())
	r.Use(middlewares.TimeoutMiddleware(120 * time.Second))
	r.Use(middlewares.MennovRateLimitMiddleware())
	// exclude /authsec/metrics from compression so Prometheus can scrape it
	r.Use(gzip.Gzip(gzip.DefaultCompression, gzip.WithExcludedPaths([]string{"/authsec/metrics"})))

	// Prometheus metrics (AS-075): never public. METRICS_ADDR serves them on a
	// separate listener (e.g. 127.0.0.1:9100, or a cluster-internal port);
	// METRICS_TOKEN mounts /authsec/metrics on the main port behind a bearer
	// token. With neither, the metrics are not exposed.
	metricsSrv := mountMetrics(r)

	// favicon.ico — browsers automatically request this for every HTML page,
	// including backend-served pages like /authsec/hmgr/consent. Return 204
	// No Content so it stops appearing as a console 404. Keep it tiny — no
	// asset bytes shipped, just a quiet "nothing here".
	r.GET("/favicon.ico", func(c *gin.Context) { c.Status(http.StatusNoContent) })

	// ── Bootstrap SPIRE identity service (merged from authsec-spire) ──
	var spireDeps *spire.Dependencies
	if config.Database != nil && config.Database.DB != nil {
		spireCfg := &spire.BootstrapConfig{
			MasterDB: config.Database.DB,
		}
		if config.VaultClient != nil {
			spireCfg.VaultClient = config.VaultClient
		}
		deps, bootstrapErr := spire.Bootstrap(spireCfg)
		if bootstrapErr != nil {
			log.Printf("Warning: SPIRE identity service bootstrap failed (continuing without it): %v", bootstrapErr)
		} else {
			spireDeps = deps
		}
	} else {
		log.Printf("Warning: Master database not available for SPIRE bootstrap")
	}

	// ── NativeSealer signing keys (Agent Identity) ──
	// Vault-backed when available so the global native keyset persists and is
	// shared across pods (required once native issuance ships in Phase 2);
	// ephemeral per-process otherwise. Safe even when XAA_NATIVE_SEALER is off —
	// nothing reads the keys until the flag turns the native paths on.
	if config.VaultClient != nil {
		nativeVault := spirevault.NewClientFromExisting(
			config.VaultClient, logrus.WithField("component", "native_keys"), "", "",
		)
		tokens.InitNativeKeys(nativeVault)
		log.Printf("[NATIVE_KEYS] initialized Vault-backed native signing keyset")
	} else {
		tokens.InitNativeKeys(nil)
		log.Printf("[NATIVE_KEYS] Vault not configured — using ephemeral native signing keyset")
	}
	// Production never runs on keys that die with the process (AS-036).
	if err := tokens.NativeKeys().CheckDurable(os.Getenv("ENVIRONMENT")); err != nil {
		log.Fatalf("[NATIVE_KEYS] refusing to start: %v", err)
	}

	// All routes (user-flow + webauthn + spire identity)
	routes.SetupRoutes(r, webAuthnHandler, adminWebAuthnHandler, endUserWebAuthnHandler, spireDeps)

	// ─────────────────────────────────────────────────────────
	// Phase 4: background workers
	// ─────────────────────────────────────────────────────────

	// Audit governance (F7 / P18, AS-177): daily chain anchors and the
	// retention purge per workspace and record class (sparing legal holds),
	// the hourly operator baseline, and the replay of audit write failures.
	// Replaces the daily DELETE of every workspace's events older than 90 days.
	services.InstallAuditGovernance(config.DB)

	// Auth request context + PKCE verifier cleanup (expired entries, runs every 10 minutes)
	go func() {
		authzCtxSvc := services.NewAuthorizationContextService(config.DB)
		ticker := time.NewTicker(10 * time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			if err := authzCtxSvc.CleanupExpired(); err != nil {
				log.Printf("Warning: auth request context cleanup failed: %v", err)
			}
			// Clean expired PKCE verifiers
			config.DB.Where("expires_at < ?", time.Now()).Delete(&models.PKCEVerifier{})
		}
	}()

	// System metrics update (every 30 seconds)
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			monitoring.UpdateSystemMetrics()
		}
	}()

	// PKI retry worker — uses in-process PKI service when available, falls back to HTTP
	{
		var icpService *services.ICPProvisioningService
		if spireDeps != nil && spireDeps.PKIProvisioningSvc != nil {
			icpService = services.NewICPProvisioningServiceInProcess(spireDeps.PKIProvisioningSvc)
			log.Printf("PKI retry worker using in-process PKI service")
		} else {
			icpToken, tokenErr := services.GenerateOIDCServiceToken()
			if tokenErr != nil {
				log.Printf("Warning: failed to generate ICP service token for PKI retry worker: %v", tokenErr)
			} else {
				icpClient := icp.NewClient(cfg.ICPServiceURL, icpToken)
				icpService = services.NewICPProvisioningService(icpClient)
				log.Printf("PKI retry worker using HTTP ICP client (fallback)")
			}
		}
		if icpService != nil {
			pkiWorker := services.NewPKIRetryWorker(config.GetDatabase(), icpService, 5*time.Minute)
			pkiWorker.Start()
			log.Printf("PKI retry worker started")
		}
	}

	// Governance expiry sweep.
	//
	// Expiry is already honoured at READ time — the ScopeResolver filters
	// `expires_at IS NULL OR expires_at > NOW()` — so a lapsed binding grants no new
	// scope without this. What this closes is the window where a token ALREADY minted
	// under a now-lapsed grant keeps working for its remaining lifetime (up to an hour
	// for native M2M tokens), plus recording the lapse and cleaning up the row.
	//
	// One minute, because the point of a short JIT grant is defeated if it takes
	// longer than that to actually stop working. It only ever removes access, so a
	// failure fails toward less access, never more.
	if config.DB != nil {
		expiryWorker := services.NewExpiryWorker(config.DB, time.Minute, 200)
		expiryWorker.Start()
		log.Printf("governance expiry worker started (interval=1m)")

		// Detective SoD. Hours, not minutes: the preventive check inside the
		// provisioning transaction already covers anything new, so this is catching up
		// on history — conflicts that predate a rule, or arrived through a path that
		// does not call the check yet. It only ever reports; remediation is a human
		// decision, because auto-revoking on an SoD hit would let a mistyped rule take
		// down production access.
		sodWorker := services.NewSoDScanWorker(config.DB, 6*time.Hour)
		sodWorker.Start()
		log.Printf("governance SoD scan worker started (interval=6h)")

		// Actuation lease reaper. An agent evicted mid-apply would otherwise leave its
		// instruction 'leased' forever, so a quarantine would never be enforced while the
		// console showed it as merely pending — silence looking identical to progress.
		reaper := services.NewLeaseReaper(config.DB, time.Minute)
		reaper.Start()
		log.Printf("actuation lease reaper started (interval=1m)")

		// Human joiner/mover/leaver. Reconciled rather than event-driven, because
		// scim_events is an HTTP audit log with no semantic payload — see
		// LifecycleManager. Five minutes because the leaver half is a security control:
		// a deactivated user keeping access is the failure it exists to prevent.
		jmlWorker := services.NewJMLWorker(config.DB, 5*time.Minute)
		jmlWorker.Start()
		log.Printf("governance JML reconcile worker started (interval=5m)")

	}

	// ─────────────────────────────────────────────────────────
	// Phase 5: start server
	// ─────────────────────────────────────────────────────────

	port := cfg.Port
	if port == "" {
		port = getEnv("PORT", "7468")
	}

	monitoring.GetLogger().
		WithField("port", port).
		WithField("webauthn_rp_id", rpID).
		Info("Starting AuthSec monolith")

	srv := &http.Server{
		Addr:    ":" + port,
		Handler: r,
	}

	// Start server in goroutine
	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Failed to start server: %v", err)
		}
	}()

	// Wait for interrupt signal for graceful shutdown
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit
	log.Println("Shutting down server (30s grace period)...")

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// The policy job worker stops claiming, gives running jobs their grace,
	// and hands back what did not finish (§8.1).
	stopPolicyWorker()
	select {
	case done := <-policyWorkerDone:
		select {
		case <-done:
		case <-ctx.Done():
			log.Println("Policy job worker did not stop within the grace period")
		}
	default:
	}

	if metricsSrv != nil {
		_ = metricsSrv.Shutdown(ctx)
	}
	if err := srv.Shutdown(ctx); err != nil {
		log.Fatalf("Server forced shutdown: %v", err)
	}
	log.Println("Server exited cleanly")
}

// mountMetrics exposes the Prometheus handler without making it public: on
// its own listener when METRICS_ADDR is set (returned for shutdown), and/or
// on the main router behind "Authorization: Bearer $METRICS_TOKEN".
func mountMetrics(r *gin.Engine) *http.Server {
	if token := os.Getenv("METRICS_TOKEN"); token != "" {
		want := []byte("Bearer " + token)
		h := promhttp.Handler()
		r.GET("/authsec/metrics", func(c *gin.Context) {
			if subtle.ConstantTimeCompare([]byte(c.GetHeader("Authorization")), want) != 1 {
				c.AbortWithStatus(http.StatusUnauthorized)
				return
			}
			h.ServeHTTP(c.Writer, c.Request)
		})
	}
	addr := os.Getenv("METRICS_ADDR")
	if addr == "" {
		return nil
	}
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.Handler())
	mux.Handle("/authsec/metrics", promhttp.Handler())
	ms := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		if err := ms.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("metrics listener on %s stopped: %v", addr, err)
		}
	}()
	log.Printf("Prometheus metrics served on %s/metrics", addr)
	return ms
}

// ─────────────────────────────────────────────────────────────────────────────
// Helpers (previously in webauthn-service cmd/main.go)
// ─────────────────────────────────────────────────────────────────────────────

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

func validateWebAuthnEnvVars() error {
	required := []string{"WEBAUTHN_RP_NAME", "WEBAUTHN_RP_ID", "WEBAUTHN_ORIGIN"}
	for _, env := range required {
		if os.Getenv(env) == "" {
			return fmt.Errorf("required environment variable %s is not set", env)
		}
	}
	return nil
}
