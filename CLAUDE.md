# CLAUDE.md — AuthSec Platform

This file is the persistent context for Claude Code. Read it at the start of every session. Keep it current: when a decision is made or a fact about the codebase is learned, update the relevant section in the same change.

---

## 1. What AuthSec is

AuthSec (https://authsec.ai) is a **security and authorization layer for AI agents**.

Example: a user tells an AI assistant (a ChatGPT/Gemini-style chatbot) to "book me a flight." To do that, the agent needs scoped, time-bound access to check availability, fill in passenger details, and complete payment. AuthSec decides and enforces:

- **Which** agent gets access
- **To what** (resources, tools, APIs, scopes)
- **When** (time windows, expiry, one-time vs. standing grants)
- **Where / in what context** (environment, origin, conditions)
- **On whose behalf** (the human principal who delegated authority)

All of this is managed from the AuthSec Platform (admin dashboard and APIs), and every decision is auditable.

### Core domain concepts
Names confirmed against the code on 2026-10-06. **In the code the tenant is called a "workspace"** (`workspace_id`); "tenant" survives only in legacy route and function names.

| Concept | Meaning | Name in code (main tables) |
|---|---|---|
| Tenant / Organization | A customer of AuthSec. The top-level isolation boundary. | **Workspace** (`workspaces`, `workspace_domains`, `workspace_memberships`) |
| User / Principal | A human in a tenant who owns agents and delegates authority. | Admin user / end user, both in `users`, plus memberships |
| Agent | An AI agent identity registered within a tenant. | Agent client (`mcp_oauth_clients`, `/authsec/agents`), **service account** (`service_accounts`), workload / SPIFFE identity, discovered agent (IGA) |
| Resource / Integration | An external system or tool an agent may act on (e.g. airline API). | **Resource server** (shown as "Application" in the UI; MCP servers) (`resource_servers`), **connector** (`connectors`), external service (`services`) |
| Scope / Permission | A specific capability on a resource. | OAuth scope (`oauth_scopes`), `resource:action` permission (`permissions`), role (`roles`) |
| Policy | Rules that decide whether an agent may perform an action (who / what / when / where). | `agent_policies*`, `delegation_policies`, `a2a_brokering_policies`, `resource_server_access_policies`; PDP behind `POLICY_ENGINE_MODE` |
| Grant / Delegation | A concrete, possibly time-bound authorization from a principal to an agent. | `role_bindings`, `oauth_consent_grants`, `resource_server_client_registrations`, `delegation_tokens`, `connector_assignments`, `access_requests` |
| Token / Credential | What the agent presents at runtime; must carry tenant + agent + scope claims. | Platform session JWT (HS256, `workspace_id` claim); native token (RS256 via `NativeIssuer`, workspace in the `native_tokens` row); Hydra token; ID-JAG; JWT-SVID |
| Audit Event | An immutable record of every authorization decision and admin change. | `audit_events`, `authorization_decision_logs`, `auth_issuance_audit`, `agent_action_audit_log`, `connector_action_audit` |

---

## 2. Current mission

AuthSec was originally designed as a **multi-tenant SaaS platform**. Over time that design was not followed and the platform **lost its multi-tenancy**. Many features are also broken.

The mission, in priority order:
1. **Make the platform stable**: it builds, starts, and the core flows work end to end.
2. **Restore true multi-tenancy** across backend and frontend with strict tenant isolation.
3. **Fix all existing bugs and broken features**, tracked in `docs/ISSUES.md`.

Tenant isolation is a **security property**, not a feature. A cross-tenant data leak is the worst possible bug in this product.

---

## 3. Repositories

| Repo | Path | Stack |
|---|---|---|
| Backend | `/home/sauron/k1/authsec/merger/authsec` (deployed branch `authsec-staging`; current work on `fix/p0-containment`) | Go 1.25, Gin; raw `database/sql` + `lib/pq` and GORM (no AutoMigrate); PostgreSQL 15+ (CI uses 16); Ory Hydra; Vault; optional SPIRE/Redis |
| Frontend | `/home/sauron/k1/authsec/Authsec-ui` (deployed branch `authsec-staging`; current work on `feat/ui-voice-perf`) | React 19 + Vite + TypeScript; Redux Toolkit + RTK Query; react-router 6; Radix/shadcn + Tailwind; Vitest |

Sibling repos: `../mt-plugin` (the extracted DB-per-tenant service, no longer used) and `../sharedmodels` (legacy structs).

⚠️ `deploy.yml` in both repos deploys to production **on push to `authsec-staging`**. Work on feature branches and never push without explicit approval.

### How to run
Verified on 2026-10-06. Details and error output are in `docs/AUDIT.md` §3.
- **Backend:**
  - `make build` · `make vet` · `make test` (DB-backed unit tests skip without Postgres)
  - `make test-integration`: flows, onboarding and flags-off via testcontainers. Docker required; `-p 1`.
  - `make tenant-exempt`: the scoping ratchet. Raw SQL outside `internal/tenancy` needs `// TENANT-EXEMPT: <reason>`, and the count may only go down.
  - `make dev-up` then `make run`: local Postgres, Hydra and Vault (`deploy/dev`).
  - Older form: `go build ./...` · `go vet ./...` · `go test ./...`
  - Three packages fail without Postgres on `127.0.0.1:5432`. DB-gated suites need `TEST_DATABASE_URL` / `IGA_TEST_DSN`.
  - Run with `go run ./cmd`, giving env vars as below. It listens on `PORT` (default 7468).
  - If `~/go/pkg/mod` has root-owned dirs, use `GOMODCACHE=<scratch> GOFLAGS=-modcacherw GOPROXY=file://$HOME/go/pkg/mod/cache/download,https://proxy.golang.org,direct`.
- **Frontend:**
  - `npm ci` · `npm run dev` (Vite) · `npm run build` ✅ · `npx vitest run` ✅
  - `npm run type-check` ✅ (0 errors) · `npm run lint` ✅ (0 errors, ~570 warnings) — as of 2026-10-08 on `feat/ui-voice-perf`
- **Database (local) and migrations:**
  - Start Postgres: `docker run -d --name authsec-pg -e POSTGRES_USER=postgres -e POSTGRES_PASSWORD=postgres -e POSTGRES_DB=authsec -p 127.0.0.1:55432:5432 postgres:16`
  - Migrations in `migrations/master/NNN_*.sql` apply automatically at boot (`SKIP_MIGRATIONS=true` skips them) and are recorded in `migration_logs`. `migrations/deltas/` and `migrations/contract/` are not applied by the runner.
  - Hydra (`HYDRA_ADMIN_URL`, `HYDRA_PUBLIC_URL`) is needed for login and OAuth flows. Without Vault, signing keys are ephemeral (tokens die on restart).
  - Admin-auth endpoints are rate-limited to 5/min per IP.
- **Required env vars (names only, never values):**
  - Backend, fatal if missing: `DB_USER DB_PASSWORD JWT_SDK_SECRET JWT_DEF_SECRET WEBAUTHN_RP_NAME WEBAUTHN_RP_ID WEBAUTHN_ORIGIN`
  - Backend, usual: `PORT ENVIRONMENT DB_HOST DB_PORT DB_NAME DB_SSL_MODE JWT_SECRET TOTP_ENCRYPTION_KEY SYNC_CONFIG_ENCRYPTION_KEY HYDRA_ADMIN_URL HYDRA_PUBLIC_URL VAULT_ADDR VAULT_TOKEN REDIS_URL TENANT_DOMAIN_SUFFIX CORS_ALLOW_ORIGIN`
  - Backend, flags (default off): `XAA_NATIVE_SEALER XAA_M2M XAA_REDEMPTION XAA_DPOP XAA_CIBA XAA_ISSUANCE ENABLE_EMBEDDED_SPIRE POLICY_ENGINE_MODE`
  - Frontend: `VITE_API_URL VITE_OAUTH_BASE_URL VITE_APP_NAME`

---

## 4. Multi-tenancy architecture (target state)

Decided in [`docs/adr/0001-tenancy-model.md`](docs/adr/0001-tenancy-model.md) (accepted 2026-10-06). In code the tenant is the **workspace** and the column is `workspace_id`; read "tenant_id" below as `workspace_id`.

**Isolation model:** shared database, `tenant_id` column on every tenant-owned table. *Decided (ADR-0001):* shared Postgres DB, tenant column **`workspace_id`**, enforced by edge resolution in `AuthMiddleware`, a scoped data layer (`internal/tenancy`), and Postgres RLS (`app.workspace_id`, `FORCE`) as defense in depth.

**Non-negotiable rules:**
1. Every tenant-owned table has a non-null `tenant_id` with a foreign key and an index (usually composite, e.g. `(tenant_id, id)`).
2. Tenant context is resolved **once**, at the edge (auth middleware), from a verified token or session. It is **never** taken from a request body, query param, or client-controlled header.
3. Tenant context flows through a single request-scoped mechanism (context object / async-local storage / DI scope). No function looks up the tenant by itself.
4. All data access goes through a tenant-scoped repository or query layer that applies the tenant filter automatically. Raw unscoped queries need a `// TENANT-EXEMPT: <reason>` comment and a review.
5. Use database-level enforcement (e.g. Postgres Row-Level Security) as defense in depth where the DB supports it. *Confirmed:* PostgreSQL 15+ (CI uses 16), which supports RLS. *Since 2026-10-07:* RLS is on for every workspace table (migration 054; see §7).
6. Lookups by ID must also match the tenant. A record from another tenant returns **404**, not 403, so callers can't confirm it exists.
7. Agent tokens and credentials carry a `tenant_id` claim. The runtime authorization check verifies that the agent, the grant, the policy, and the resource all belong to the **same tenant**.
8. Unique constraints are scoped per tenant (e.g. `UNIQUE(tenant_id, slug)`), not global, unless the value is truly global.
9. Secrets, signing keys, webhook secrets, and integration credentials are per tenant and never shared.
10. Cache keys, queue messages, background jobs, scheduled tasks, webhooks, file storage paths, logs, and metrics all carry the tenant ID.
11. Audit events are written per tenant and are append-only.
12. Platform-level super-admin access, if it exists, is explicit, separately authorized, and audited. It is never the default code path.

**Frontend rules:**
- The active tenant comes from the authenticated session, not from local state the user can edit.
- Switching tenants clears all cached data (query cache, stores) before loading the new tenant's data.
- The UI is never the security boundary. Hiding a button is UX; the backend must enforce.
- Routes and API calls must handle tenant-scoped 404s gracefully.

---

## 5. Working rules for Claude Code

- **Plan before editing.** For any non-trivial change, state the plan and the files affected first.
- **Small, reviewable changes.** One concern per commit or PR. Don't mix refactors with bug fixes.
- **Never** run destructive operations (drop tables, delete data, force-push, rewrite migrations that already ran) without explicit approval.
- **Migrations** must be forward-only and reversible where possible. Adding `tenant_id` follows this order: add a nullable column, backfill it, add NOT NULL and the FK, then add indexes and constraints. Each step is its own migration.
- **Tests come with every fix.** For every bug fixed, add a test that would have caught it. For every tenant-scoped endpoint, add a cross-tenant isolation test (tenant A cannot read, list, update, or delete tenant B's data).
- **Don't guess.** If behavior is ambiguous, check the code, the tests, and git history, then ask.
- **Never commit secrets.** Never print secret values in output.
- **Keep docs in sync:** this file, `docs/ISSUES.md`, `docs/PROGRESS.md`, and the ADRs.

### Definition of done (per change)
- [ ] Builds and lints cleanly (backend and frontend)
- [ ] Existing tests pass, and new tests cover the change
- [ ] Cross-tenant isolation tests added or updated if data access changed
- [ ] No unscoped queries introduced
- [ ] Docs updated (`ISSUES.md` status, `PROGRESS.md`, this file if context changed)

---

## 6. Project docs

| File | Purpose |
|---|---|
| `docs/AUDIT.md` | Phase 0 findings: architecture map, tenancy gaps, broken features |
| `docs/ISSUES.md` | Every known bug or gap, with an ID, severity, status, and owner repo |
| `docs/PROGRESS.md` | Running log: what was done each session and what's next |
| `docs/adr/` | Architecture Decision Records (tenancy model, auth, etc.) |

**Severity scale:** `P0` security or tenant leak · `P1` core flow broken · `P2` feature broken · `P3` minor or cosmetic

---

## 7. Known facts and decisions log
<!-- Append dated entries. Example:
- 2026-10-06: Confirmed backend uses Postgres 15; RLS will be used as defense in depth (ADR-0001).
-->
- 2026-10-06: The tenant is the **workspace** (`workspace_id`), in one shared Postgres DB. History: DB-per-tenant → `mt-plugin` extraction (`764a654`, 2026-04-29) → single-tenant substrate (`69c82a3`) → tenant model deleted (`05e289d`, 2026-06-23).
- 2026-10-06: Platform JWTs carry a `workspace_id` claim and are set into gin context by `middlewares/auth.go`. `ValidateWorkspaceFromToken` checks only the `:workspace_id` path param, so body and query values are not validated. That is the root cause of most cross-tenant findings.
- 2026-10-06: `AdminRegister` has an unconditional single-tenant guard (409 on the second workspace).
- 2026-10-06: The admin UI login relies on the unauthenticated `/uflow/login/webauthn-callback` (AS-001), so the backend and UI must be fixed together.
- 2026-10-06: `../AGENTS.md` and `../.claude/DEFINITION-OF-DONE.md` (referenced by AGENTS.md) do not exist in `merger/`. Use §5 of this file as the definition of done.
- 2026-10-06: Phase 0 audit complete. See `docs/AUDIT.md`, `docs/ISSUES.md`, `docs/PROGRESS.md`.
- 2026-10-06: ADR-0001 accepted: shared DB + `workspace_id`; users belong to one workspace, operators may hold memberships; same-workspace check on every token issuance; separate platform realm; RLS rolled out per domain in Phase 3.
- 2026-10-06: The owner asked to run all phases back to back, committing locally (never pushing). Work happens on local branches only; `authsec-staging` auto-deploys.
- 2026-10-06: Tenant isolation is enforced in four layers: (1) `AuthMiddleware` rejects any path/query/body workspace other than the token's (404) and re-checks membership per request; (2) `internal/tenancy` is the scoped data layer; (3) per-endpoint isolation tests use `TwoTenants` in `tests/integration/flows`; (4) the TENANT-EXEMPT ratchet runs in CI. RLS was enabled on 2026-10-07 (054).
- 2026-10-06: Interactive sign-in uses single-use login tickets (`internal/logintickets`, migration 043). The MFA endpoints and webauthn callbacks never trust client-asserted identity.
- 2026-10-08: Migration numbers. `authsec-staging` (deployed) owns 002–046 and continues upward from 047. This program's migrations are 101–119, in this order: login tickets, trusted-issuer workspace, tenancy expand, backfill, contract, indexes/uniques, session revocations, append-only audit, users:delete, voice sessions, **RLS (111)**, platform rows, lockouts, CIBA RS binding, OTP scope, index backfill, entra_tenant_id, resource URI per workspace, issuer per workspace. Older notes and commits call them by their former numbers 043–072; the map is in docs/PROGRESS.md (2026-10-08). New migrations of this program take 120+.
- 2026-10-07: Postgres RLS is on (111, formerly 054). Every new workspace table's migration must `SELECT public.tenancy_enable_rls('public.<table>')`; `tests/integration/flows/rls_test.go` fails otherwise. RLS restricts only transactions opened through `internal/tenancy` (they set `app.workspace_id` and run as `authsec_tenant`).
- 2026-10-07: Outbound requests to tenant-chosen URLs must use `internal/safehttp`.
- 2026-10-07: `scripts/schema-parity.sh <binary>` checks that a fresh bootstrap and an upgraded copy of the scratch DB end with the same schema. Run it after any migration. The tenant ratchet skips statements handed to the scoped layer and the RLS-only packages (`internal/igaread`, `internal/k8sread`).
- 2026-10-07: The tenant ratchet is at 0. New raw SQL must go through `tenancy.ExecContext`, `QueryContext`, `QueryRowContext` or `InsertContext` (database/sql), or `tenancy.GormExec`/`GormRaw` (GORM), all bound to `workspace_id = $1`. Otherwise it needs a specific `// TENANT-EXEMPT:` reason (`-- ` inside SQL strings).
- 2026-10-08: Discovery ingress is authenticated by staging's ingest tokens (`IGA_DISCOVERY_INGEST_AUTH` off|warn|enforce), plus a connector's actuation token, which decides workspace and source. A connector holding an actuation token cannot be spoken for without it. *Since 2026-10-13:* unset means `enforce` when `ENVIRONMENT=production` (`warn` elsewhere); in production `warn` is only an explicit setting and logs a PRODUCTION banner, so mint ingest tokens for every collector before deploying. An unauthenticated report naming an unknown workspace gets enforce's 401, never "unknown workspace_id".
- 2026-10-08: Embedded SPIRE (AS-081) is multi-tenant and may run in production (`ENABLE_EMBEDDED_SPIRE`, default off). Its control-plane tables are `spire_*`, one per workspace, under RLS (migration 120). Node attestation needs an admin-minted single-use join token. Agent and mTLS routes take the workspace from the verified client certificate. Behind an ingress, set `SPIRE_TRUST_CLIENT_CERT_HEADER=true` only if the ingress overwrites the client-cert header. `SPIRE_RECONCILE` (default true) syncs the shared SPIRE server. The ratchet now counts `internal/spire`.
- 2026-10-08: Phase 6 done. The legacy `workspace_id`/`tenant_id` gin keys are retired: read the workspace with `tenancy.Workspace(c)` / `middlewares.GetWorkspaceIDFromToken`. RLS fails closed for `authsec_tenant` (130). The `authsec_platform` BYPASSRLS role (ADR §4.4) is a superuser deploy step that has not been taken.
- 2026-10-12: authsec-staging merged again (IGA governance, migrations 047-059). Its 295 unscoped statements are quarantined in `scripts/tenant-exempt-quarantine.txt` with their own baseline (AS-108); never add a file there. The main ratchet stays 0. A staging-built DB upgrades to this branch with schema parity (`scripts/schema-parity.sh`).
- 2026-10-13: Phase 3 R3 (agent runtime controls) serves once the policy gate is available and migration 062 is verified by `VerifyPolicyR3Schema`; until then its routes answer 503 and fail closed. Runtime routes `/authsec/runtime/*` accept only a delegated agent JWT-SVID: workspace from the verifying trust bundle, human from the active delegation token. No R3 spec exists; decisions are DECISION R3-n in `internal/igagov/r3.go`. Everything AgentCore and STS is unverified against AWS.
- 2026-10-13: The governance quarantine is gone (AS-108). Governance/IGA files listed in `scripts/tenant-rls-files.txt` run every statement under RLS for one workspace: `tenancy.InWorkspace`/`InWorkspaceRead` (explicit workspace, for jobs and verified callbacks), `RLSTransaction` (request), or a policy job's `InTx`. In those files a base handle may only open such a transaction or carry a `TENANT-EXEMPT` reason (the ratchet checks). The ratchet also counts SQL split across lines of a raw string (AS-112; main baseline 72). Migration 131: RLS on every workspace table, and a workspace reads the users it has memberships for. Hard deletes of users referred to by another workspace are refused (409 `user_in_another_workspace`, AS-111).
- 2026-10-14: Decision (Aditya, 2026-10-13): no ownership, and Policy is now "access policies". cmd/main.go sets admin ownership mode: no owner reviews, owner notices, owner rules or `missing_owner` (the owner gate passes; owner tables stay). Access policies (`/api/iga/v1/policy/access-policies`, run on R2, migrations 137-138) block or allow roles on an S3 bucket/prefix for a window: one AuthSec-owned `/authsec/AuthSecAccess-<RoleId>-<policy>-v<no>` managed policy per role, run by the R2 `temp_grant` job, re-applied when detached or deleted outside AuthSec. R1a never lists or acts on family `time_bound`.
- 2026-10-21: Decision (Aditya): no feature switches for IGA. `IGA_GRAPH_PROJECTION`, `IGA_POLICY`, `IGA_POLICY_R1B`, `IGA_POLICY_R2`, `IGA_POLICY_R3`, `IGA_POLICY_OWNERSHIP` and `IGA_LEGACY_AGENT_POLICY` are gone; setting them does nothing. Each part is always on and serves once its own schema verifies (graph `036`, policy `047`-`059`, R1b `060`, R2 `061`, R3 `062`, access policies `137`-`138`), failing closed with the reason in `/api/iga/v1/capabilities` until then. Do not add a new on/off switch for an IGA feature; schema verification is a safety check, not a switch. *Since 2026-10-23:* with the graph schema absent (no `iga_pipeline_lease`) AWS scans run without the graph, as switch-off did; partial or unreadable fails closed; the Azure, Kubernetes and GitHub projectors and Azure's `projection_enabled` follow the verified schema, never `Enabled()` (SPEC-iga-phase2-graph.md §2.8). Security modes (`IGA_DISCOVERY_INGEST_AUTH`), secrets, tuning values and the `AUTHSEC_DISABLE_*` worker kill switches are unchanged.
- 2026-10-22: Azure access policies match AWS in the console (branch `feat/policy-azure-backend`, D-114). `/graph`, `/graph/expand`, `/graph/path` read Azure (`internal/igaread/traverse_azure.go`): identity -> role assignment (`role_assignment:<iga_access_edges id>`, never the shared role row) -> resource or leaf `scope:` node. Policy views carry `resource.provider/name/kind`, `roles[].kind`, `deployments[].target_ref`; the list takes `?provider=aws|azure`; readiness adds `azure_subscriptions` (live role-assignment write/delete check, cached a minute). A policy reads `ending` (not `ended`) until every deployment has left the cloud. Migration 144 is verified on its own (`VerifyAzureAccessSchema`): without it Azure preview/create return 503 and AWS keeps working.
- 2026-10-23: Bootstrap parity restored. `001_bootstrap.sql` alone now equals a database the runner migrates from empty (bar `migration_logs`, which boot creates): it carries 138's `iga_gov_policy.deleted_at` and partial index, and 145 (`idx_cloud_scan_schedule_tenancy_ws`, which 048 gives a fresh install but not a database that reached 139 after 048). Rehearsed on scratch databases: fresh install 97 applied / 0 failed, upgrade of an older schema applies 145 only, fresh == upgraded. The gates' switch-era bad-value parameter is gone (`NewGraphProjectionGate(enabled)`, `NewPolicyGate(enabled, graph)`, `NewPolicyR1BGate/R2/R3(enabled)`); "off" stays as the pre-main default and the tests' scan-without-graph path.
- 2026-10-23: Azure access blocks (AS-119..121): a block that ends hands the assignments it removed to another live block of the principal that still needs them gone, instead of restoring them; a block and an allow on the same principal and overlapping scopes are refused (`azure_policy_conflict`), and a block never takes AuthSec's own allow assignments. Outside storage, only "all" removes data-plane roles (any role with data actions in the provider); read/write/delete with such a role is refused (`azure_data_access_unclassified`) until that service's data actions are mapped. New AWS enforcement bindings get template v2 only while R2 is available (`PolicyR2On`), else v1 (AS-127). Work on enforcement for more services and Kubernetes is on `feat/iga-enforcement`.
- 2026-10-24: AWS access-policy resource types are a registry: `igagov.AccessKinds()`; each type is an `AWSAccessTarget` (parse, statements, preview notes, sentence) and `BuildAccessDocument` is shared. A new service is one target file, hand-written expected documents and a property test over every access combination; S3's documents are pinned byte for byte (`TestAccessGolden`). DynamoDB tables are the second type: an ARN that names its account (a table) is placed by it, not by which scans saw it; a cross-account block is allowed, a cross-account allow is not. Views carry `resource.resource_type` and `region`; capabilities list `access_policies.resource_types`.
- 2026-10-24: Azure access policies map data planes per type (`azureDataPlanes` in `services/iga_gov_access_azure_planes.go`): Key Vault secrets, AI Search documents and (step 4) Azure OpenAI on Cognitive Services accounts. A mapped type's read/write/delete are its data and key actions (not the management read); an allow assigns its data role; a live ARM read of the resource refuses what role assignments cannot control (vault access policies, keys-only search). Unmapped data in a mapped namespace (Key Vault keys, certificates) is still refused unless the block is "all".
- 2026-10-24: Kubernetes access policies (migration 146, block only, all access): the resource is a Role/ClusterRole graph id, the roles are ServiceAccounts; the `k8s_access` job drives the in-cluster agent through `remove_binding_subject`/`restore_binding_subject` instructions it inserts in its own workspace transaction. The agent (iga-agent 0.5.0) acts only with `enforcement.bindings` on, in listed namespaces, on bindings of listed roles (chart grants `bind` with resourceNames, never escalate). Replayed or late RBAC snapshots are refused (`sweep_stale`, K-1).
- 2026-10-24: Lambda functions, KMS keys (block only), SQS queues and SNS topics are AWS access types; a type may limit which levels an allow names (an `AccessFieldError` on `access`). Azure planes now cover storage queues, tables, file shares, Service Bus and Event Hubs; a plane's `dataNS` decides which roles reach it, and auth modes are read on the top-level resource.
- 2026-10-24: Bedrock models, Bedrock agents and AgentCore runtimes are block-only AWS access types. An access policy's `resource_id` may be a discovered workload's id (Bedrock agent, AgentCore runtime; `accessWorkloadRows`), not only an `iga_resources` id. AWS action tables are checked against the service reference JSON (`servicereference.us-east-1.amazonaws.com/v1/<svc>/<svc>.json`).
- 2026-10-24: SSM parameters are the fourth AWS access type (block only). A read block also denies GetParametersByPath on the root and every path above the parameter: AWS authorizes a path listing on the path only.
- 2026-10-24: Secrets Manager secrets are the third AWS access type and the first block-only one (`AccessKind.BlockOnly`, capabilities `access_policies.block_only`; an allow is refused). A block covers every secret of the name in the account in every region; the name must be listed by the last complete ListSecrets scan of its account and region, else `resource_not_current` (no complete scan: warning `existence_not_verified`).
- 2026-10-29: Kubernetes enforcement turns on from the console alone (UI-060). `POST /authsec/governance/connectors/:id/actuation` with `{"delivery":"agent"}` makes the connector pending (`actuation_state`, derived: hash set = on, enabled without hash = pending); the iga-agent (0.6.0, actuation role, no hand-given token) generates its credential, keeps it in `<release>-actuation` and offers it as `actuation_token` on registration, taken once and only under a valid ingest token. Discovery uses the ingest token until then and again after turning off. An empty body still mints a token shown once. Helm is needed only to grant namespaces.
- 2026-11-02: Azure's Subscription and Resource group filter is one page-level filter in the console (Resources, Workloads, Identities, All agents; Entra Agent ID stays tenant-wide). A managed identity is placed where its resource is NOW (`azuregraph.PlaceManagedIdentities`, after every pass): Entra keeps the ARM id from when the identity was made, and a moved resource keeps its old id there, so the resource is matched by the id below its resource group among confirmed resources and workloads. Other Entra objects belong to no subscription. `GET /authsec/discovery/agents` takes `subscription` and `resource_group` (from the agent's `subscription_id` and its resource's or Foundry project's ARM id).
- 2026-11-05: Agent runtime visibility on AWS (`SPEC-agent-runtime-visibility.md` rev 2 + §10, branch `feat/agent-runtime-aws`, migrations 147-151). Shared contracts in `internal/agentruntime` (normalised CloudTrail `Event`, `EventSink` registry, `SubjectResolver`). CloudTrail is read from a per-region cursor back to the last scan (≤90 d) plus a Bedrock-only pass; model calls aggregate into `cloud_usage` (`source=cloudtrail`, `service=bedrock`). Labels: AI workload (calls a model), suggested agent (`agent_suggestion`, keyed to `iga_workload`; confirm runs the classify transaction; never on a shared role), agent (provider-native or classified). Stream ingest `POST /authsec/ingest/aws/events` authenticates by a per-connector secret (workspace from the secret, never the body) and has its own per-IP budget. Detections D1-D8 alert to Slack and a signed SIEM webhook (`agent_alert`); containment (`agent_containment`, job `agent_contain`) previews blast radius and side effects, needs the enforcement stack's `EnableWorkloadContainment` for workload level and IAM users, and is verified only by CloudTrail evidence received after it (else "unverifiable"). No human approval (Q6). Every sink must be idempotent by eventID: poll and stream deliver the same events. CloudTrail reads overlap the previous mark by an hour and dedupe by eventID (`cloud_trail_seen_event`, 160); one live containment per target (159). Capabilities carry `agent_alerts` and `agent_runtime`.
- 2026-11-05: Model provider usage (`SPEC-agent-runtime-provider-usage.md`, migration 154), opt-in per workspace. A workspace connects an OpenAI or Anthropic organisation with an admin key: stored in Vault under `kv/data/secret/workspaces/<ws>/agent-runtime/model-provider-*`, never returned or logged, destroyed on revoke and rotate; the row keeps only `secret_ref` and a fingerprint. Clients (`internal/modelprovider`) are GET-only on fixed hosts and refuse redirects. Hourly sync (`RunModelProviderSyncWorker`, off with `AUTHSEC_DISABLE_MODEL_PROVIDER_SYNC=true`). A key used in the last 7 days that no AWS secret or Lambda env-var NAME ties to (weak) is `unaccounted_model_usage`; `agent_finding.connector_id` is NULL for it.
- 2026-11-05: Agent runtime gateway (`SPEC-agent-runtime-gateway.md`, migration 156). The gateway (`cmd/agent-gateway`) runs in the customer's environment and holds their provider keys and MCP credentials; AuthSec is only the PDP (AuthZEN Authorization API 1.0 at `/authsec/pdp/access/v1/evaluation(s)`) and the decision-log sink. The PDP takes the workspace and gateway from the `agw_` credential only; decision logs are metadata only (never prompts, completions or argument values), append-only, 30-day default retention.
- 2026-11-24: Containment (W0, AS-172..176). A stopped access key is never reactivated by release (DECISION P3-4a): the step records `KeyLeft{status, rotate_required}` and `containment.access_key_rotation_required`; a new key must be issued. How a containment is verified is the 2026-11-27 SecOps C7 rule below (`agentcontain.ScopedProof`; a key stop by read-back, never by a refusal); silence never verifies (unverifiable after 24h; workload level never verifies). Drift on a live containment is re-applied through `Engine.Apply`, paused after 3 re-applies in an hour (`containment.reapply_paused`). Agent Action Guard decisions: the principal or a `governance:approve` holder, interactive user sessions only; client `biometric_verified` is ignored.
- 2026-11-25: SecOps batch 1 (`secops/batch1`, migrations 163-201, decisions in the SecOps backend-upgrade spec §2): an ask goes to a responder group per estate scope (W7 `responder_group*`; owners stay off); remediation writes need a separate remediation role, else a prepared change or IaC PR; AuthSec holds no collection write role. Every tier-3 action (loosening) needs a second person holding `governance:approve` (re-read from the DB, never the requester); break-glass only when the requester is the workspace's only approver, with a review due in 24 h. `pending_change` (163) is the generic store (`registerPendingChangeKind`). Gateway stops: identity, model, entra and kubernetes containments refuse the identity and its workloads; a gateway-level stop refuses its named caller; key, sessions_before, chain, source_identity and platform stops refuse nothing at the gateway. `audit_events` is hash-chained per workspace by trigger and plain DELETE is refused (retention runs through the audit governance job). Agent identities are at `/api/iga/v1/agent-identities`.
- 2026-11-26: SecOps batch 2 (`secops/batch1`, migrations 195, 210-212, 220, 230, 240-243). Every write route of the governance surfaces has a tier in `services/governance_tiers.go`; a new write route under a tiered prefix must be added there or `TierGuard` answers 403 `tier_unmapped` (`routes/governance_tiers_test.go` fails). Tier 2+ refuses automation identities (`middlewares.IsAutomationIdentity`); tier 4 needs `governance:remediate`. Second-person rules live once in `services/second_person.go`. Asks are W4's `agent_ask` (`CreateAsk`); cross-workstream hooks are installed by `services.InstallSecOpsWiring`. Remediation writes only through the separate remediation role (`internal/awsdiscovery/authsec-aws-remediation-role.yaml`), else a prepared change or an IaC PR. Gateway agent keys are AuthSec-issued and accepted only with their bound workload identity; provider keys live in Vault (`provider_keys: authsec`).
- 2026-11-27: SecOps C4 (`secops/c4-detect`, migrations 270-272, SPEC-authsec-iga-backend §5.1, §5.2, §6.4, §6.5). Evidence: `agent_evidence_event.body` is the one allowlisted, redacted record (`agentruntime.EvidenceRecord`, `record_version` 2) and `raw_hash` is sha256 over it; typed indexed columns access key, session issuer/name, IP, user agent, error code. Detections run for EVERY principal (labels are context; D1/D6/D8 stay AI-only); unresolved principals alert under a stable derived id (`subject_label` `unresolved`); alerts carry `access_key_ids` (GIN) for grouping by key. Every rule has a telemetry contract row and a per-workspace coverage state (`/capabilities` `detection_rules`, `GET /coverage/rules`). GuardDuty findings come pushed on the stream ingest (separate `aws.guardduty` rule), never pulled. `agent_indicator_feed` is platform data (no workspace_id, no RLS; read with a TENANT-EXEMPT reason).
- 2026-11-27: SecOps C1 Connect (`secops/c1-connect`, migrations 250-251). The event stream API (`/discovery/aws/connectors/:id/event-stream`) is extended, not duplicated: GET/POST carry `deploy` (Quick Create links for the StackSet launcher `authsec-agent-event-stream-stackset.yaml` and the single-region stack, published at `<AUTHSEC_AWS_TEMPLATE_BASE_URL>/aws/agent-runtime/<ver>/`; the NoEcho `aev_` secret is never in a link) and GET carries `delivery` per region (receiving / silent / never_seen, measured p50/p95 skew, step pending/partial/complete; expected regions = scan regions + us-east-1). The launcher deploys every enabled region through a self-managed StackSet with CreateTrail=false and creates the one trail itself. Per-region heartbeats are `source_heartbeat` rows `connector/<id>/region/<r>` (kinds `aws_stream`, `aws_guardduty`) with no silence threshold (no COV-01 per region). GuardDuty findings (separate rule, same endpoint) are pinned to the connector's account and handed to `services.SetGuardDutyFindingSink` (the consumer is the detection track's). New AWS connectors get a daily schedule in `Onboard` (created only); existing ones keep theirs. Backfill progress columns (251) and `GET /agent-runtime/backfill?connector_id=` with `meta.by_connector`. Gate: `/capabilities` `aws_connect` (170, 250, 251). No delivery time is promised anywhere.
- 2026-11-27: Release compatibility with today's console (SPEC-authsec-iga-backend.md §5.0, A1, migration 280): a resolve without an outcome records `not_recorded` (never inferred, never accepted from a client, excluded from metrics; drop the fallback in a later contract release); `PUT /alert-settings` loosening answers 202 with `data` = the still-active settings and `pending_version` beside it; `POST /containments/:id/release` answers `data` = the containment with `release_request` and `applied` beside it. Containment release requests follow the one second-person rule (break-glass only for the sole approver, never automation; `CheckApprover`/`CheckRejecter`) and are approvals-inbox kind `containment_release`. Gateway holds and case holds are not inbox kinds. Alerts, cases and containments have no responder routing (only asks).
- 2026-11-27: SecOps C7 (`secops/c7-stops-proof`, migration 290, SPEC-authsec-iga-backend §7.1, §7.3). A refusal proves a stop ONLY when all hold (`agentcontain.ScopedProof`): it comes from the stopped scope (same key; same session for sessions_before, issued before T; a session carrying the agent's SourceIdentity for source_identity; the identity's model calls for model; the role's old sessions or a denied assumer's AssumeRole on the role for chain); it is after the cutoff (contained_at + the connector's measured evidence skew, p95, at least 5 min, at most 1 h, fixed at containment); that principal last did the action successfully before the stop; and the error message NAMES THE STOP'S OWN policy (the PR head's rule, AS-175, kept on review). A refusal from the scope that reports an unnamed explicit deny or no reason is recorded on the stop (`verification.refused_policy_not_named`, cited in `proof_evidence_ids`) and leaves it inconclusive (unproven). A key stop is never proven by a refusal: a holding ListAccessKeys read-back that CloudTrail is received up to, with no success signed by the key after the cutoff. Proofs cite `proof_evidence_ids` and `proof_basis`; an identity release is verified by a permitted call (`rollback_state`). Stops from an alert or a case: `/agent-runtime/{alerts,cases}/:id/stops` with `scope` required.
- 2026-11-13: AuthSec Agent Kit (authsec-cli) control plane on `feat/agent-kit-control-plane`, migration 162 (`agentkit_events`, `agentkit_policies`, RLS). A machine is a `vm_sensor` discovery source; its agents are sightings with `source: vm_sensor` and metadata `machine.agent_id`; quarantine queues `target: machine` instructions. `/authsec/discovery/agentkit/machine/*` always requires a credential (actuation token, else an ingest token), never following `IGA_DISCOVERY_INGEST_AUTH` off/warn. Console: `/authsec/discovery/agentkit/*` (events, access, policies, versions, block). *Since 2026-11-18:* a machine is a connection: `GET /authsec/discovery/connections` lists it as provider `machine` (scope kind `machine`, revoke = remove the source), and the console shows it under Connections at `/iga/connections/:id` (no separate Machines page).
- 2026-11-27: SecOps C5 (`secops/c5-attacker-cases-b3`, migration 285, SPEC-authsec-iga-backend §6.6). An alert joins a case automatically only on a STRONG indicator (same access key id, or same complete session `sess:<issuer>/<name>@<issue time>`); MEDIUM (same identity and same source IP or user-agent family, only when the two alerts do not name different credentials) joins with `agent_case_alert.join_strength = 'medium'`; WEAK (same role or workload only) never joins and links the new case `related` with `agent_case_link.reason = 'weak_indicator'`. The success-after-attempts split stays. An alert is one credential's: `upsertAgentAlert` extends an open alert only with events of the same strong session. Memberships record `matched` indicators; the case shows `confidence` and each alert's `why`. Never claim one case per attacker. `GET /agent-runtime/cases/:id/timeline` (§5.1 records of the case's keys and sessions over its window ±1 h) and `/cases/:id/reach` (C3 configured path + active stops); export format `authsec.agent_case.v2` carries the records, attribution, stops with proof state and fixes. `/capabilities` `case_correlation`.
- 2026-11-27: Exposures (track c6, 265-267, `SPEC-authsec-iga-backend.md` §6.3/§7.2). Discovery template 2026-11-27 reads Cognito with exactly five actions and S3 public posture; `DescribeUserPoolClient` is hard-denied; no AuthSec role reads log content (a log group is only ever "searched for secrets", from `R-LOG-SECRET-SEARCH` alerts). `/api/iga/v1/exposures`: accept is tier 3 (pending change `exposure.accept`). Fixes are W8 kinds on remediation template 2026-11-27 (older bindings get prepared changes); `iam_delete_user` is always prepared and approved by a second person; Cognito sign-up off is verified only by a refused SignUp, else inconclusive. Reach uses a policy-document fallback until C3's source is installed (`SetExposureReachSource`).
