# AuthSec – Identity & Access Management Platform

![Go Version](https://img.shields.io/badge/Go-1.25-blue)
![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)

AuthSec is a unified Go service for the complete identity lifecycle: authentication, MFA, OIDC federation, RBAC, SCIM provisioning, client management, external-service credentials, and SPIFFE/SPIRE workload identity — all served from a single binary.

## Table of Contents

- [What This Service Delivers](#what-this-service-delivers)
- [Documentation](#documentation)
- [Architecture Overview](#architecture-overview)
- [Modules](#modules)
- [Quick Start](#quick-start)
- [Environment Variables](#environment-variables)
- [API Route Map](#api-route-map)
  - [OAuth Authorization Server (`/.well-known/*`, `/oauth/*`)](#oauth-authorization-server-well-known-oauth)
  - [Resource Servers (`/authsec/resource-servers`)](#resource-servers-authsecresource-servers)
  - [Core Auth & User Flow (`/authsec/uflow`)](#core-auth--user-flow-authsecuflow)
  - [WebAuthn / Passkeys (`/authsec/webauthn`)](#webauthn--passkeys-authsecwebauthn)
  - [Hydra Manager (`/authsec/hmgr`)](#hydra-manager-authsechmgr)
  - [OIDC Config Manager (`/authsec/oocmgr`)](#oidc-config-manager-authsecoocmgr)
  - [Authorization (`/authsec/authz`, `/authsec/auth/token`)](#authorization-authsecauthz-authsecauthtoken)
  - [External Services (`/authsec/exsvc`)](#external-services-authsecexsvc)
  - [SPIRE Headless (`/authsec/spire`)](#spire-headless-authsecspire)
  - [Migration Management (`/authsec/migration`)](#migration-management-authsecmigration)
  - [Well-Known Endpoints](#well-known-endpoints)
  - [Metrics](#metrics)
- [Authentication & Middleware](#authentication--middleware)
- [Database Configuration](#database-configuration)
- [Internal Package Layout](#internal-package-layout)
- [Background Workers](#background-workers)
- [Building & Running](#building--running)
- [Contributing](#contributing)

---

## What This Service Delivers

One Go process and one PostgreSQL database serve three products:

- **Authorization for AI agents and MCP servers:** OAuth/OIDC on Ory Hydra, applications and scopes, machine-to-machine, cross-app (XAA/ID-JAG), CIBA and SPIFFE flows, SSO and SCIM, Action Connectors and audit. Routes: `/oauth/*`, `/authsec/*`.
- **Agentic IGA:** discovery of agents, identities and resources in AWS, Azure, Kubernetes, GCP and GitHub; the identity graph; access policies; and detection, stops and fixes for agents at runtime. Routes: `/authsec/discovery/*`, `/api/iga/v1/*`. Each part answers with its reason in `GET /api/iga/v1/capabilities` until its schema verifies.
- **Agent Kit:** events and policies for machine agents built with the kit. Routes: `/authsec/discovery/agentkit/*`.

## Documentation

This is the map of every document in the repository. **The code is the evidence**; a document is a claim checked on its date. Each design in `.claude/specs/` opens with a status block that uses four words:

- **Built:** wired in code, from route to handler to table.
- **Not built** or **proposed:** design only.
- **Demonstrated:** run for real, with the date.
- **Not demonstrated:** in the code, with no recorded real run.

### Working in this repository

| Document | What it covers |
| --- | --- |
| [CLAUDE.md](CLAUDE.md) | Domain concepts, tenancy rules, working rules and the decisions log |
| [CONTRIBUTING.md](CONTRIBUTING.md), [coding practices](docs/coding-practices.md) | How to propose a change, run the checks, and structure Go code here |
| [docs/ISSUES.md](docs/ISSUES.md) | Every known bug and gap, with severity and status |
| [docs/PROGRESS.md](docs/PROGRESS.md) | Session log, newest first |
| [docs/subsystems.md](docs/subsystems.md) | Which file does what |
| [ADR 0001: tenancy model](docs/adr/0001-tenancy-model.md) | The accepted decision on workspace isolation |
| [Deployment](.claude/specs/SPEC-deployment-k3s.md) | How production is deployed, checked and rolled back |
| [Spec template](.claude/specs/SPEC-TEMPLATE.md) | Start here for a new design |

### Authorization product

| Document | What it covers |
| --- | --- |
| [API_DOCS.md](API_DOCS.md) | Endpoint reference for the authentication and administration routes |
| Flows: [OIDC login](docs/flows/oidc-login.md), [M2M](docs/flows/m2m.md), [XAA/ID-JAG](docs/flows/xaa-idjag.md), [XAA end to end](docs/flows/xaa-end-to-end.md), [CIBA](docs/flows/ciba.md), [device and voice](docs/flows/device-voice-auth.md), [federation](docs/flows/federation.md), [SCIM](docs/flows/scim-provisioning.md), [SPIFFE workload](docs/flows/spiffe-workload.md), [MCP discovery](docs/flows/mcp-discovery.md) | One flow each, step by step, with the code that runs it |
| Building blocks: [OAuth server](docs/primitives/oauth-as.md), [token engine](docs/primitives/token-engine.md), [Hydra](docs/primitives/hydra.md), [principals](docs/primitives/identity-principals.md), [RBAC and scopes](docs/primitives/rbac-scopes.md), [SPIRE](docs/primitives/spire.md), [schema](docs/primitives/schema.md), [logs and audit](docs/primitives/logs-audit.md) | The parts the flows share |
| Action Connectors: [flow](docs/flows/connectors.md), [spec](.claude/specs/SPEC-connectors.md), [design rationale](docs/connectors-design-review.md) | Agents calling third-party APIs through a broker |
| [Federated SPIFFE onboarding](.claude/specs/SPEC-federated-spiffe-workload.md) | Bring-your-own SPIFFE trust domains |
| [Identity provider secrets](docs/identity-provider-secrets.md) | Where SSO and directory credentials live |

### IGA: discovery, graph and policy

| Document | What it covers | State |
| --- | --- | --- |
| [Product direction](.claude/specs/SPEC-agentic-access-management.md), [roadmap](.claude/specs/SPEC-iga-roadmap.md) | What Agentic IGA is for, and its phases | Phases 1 and 2 built; phase 3 built except Kubernetes right-sizing (R1k) |
| [Phase 1: collect](.claude/specs/SPEC-iga-phase1-collect.md) | Connecting a source and recording what was read | Built |
| [Phase 2: graph](.claude/specs/SPEC-iga-phase2-graph.md), [its decisions](.claude/specs/P2-DECISIONS.md) | The identity graph and its read API | Built; end-to-end gate not demonstrated |
| [Phase 3: policy](.claude/specs/SPEC-iga-phase3-policy.md), [requirements](.claude/specs/SPEC-iga-phase3-policy-requirements.md), [removal of the old agent policy](.claude/specs/PLAN-existing-policy-code-disposition.md) | Right-sizing roles with verified AWS changes | Backend built; no console screens |
| [Access policies](.claude/specs/SPEC-access-policies.md) | Block or allow identities on one resource for a window | Built for AWS and Azure; Kubernetes blocks only |
| AWS: [domain reference](.claude/specs/SPEC-aws-discovery.md), [onboarding flow](docs/flows/aws-cloud-discovery-onboarding.md), [Quick Create](.claude/specs/SPEC-aws-quick-create-onboarding.md), [scheduled scans](.claude/specs/SPEC-aws-scheduled-scans.md) | Connecting and scanning AWS accounts | Built |
| [Azure](docs/flows/azure-onboarding.md), [GCP](docs/flows/gcp-cloud-discovery-onboarding.md) | Connecting and scanning Azure and GCP | See each page |
| [GitHub discovery](.claude/specs/SPEC-github-discovery.md), [detection rules](docs/IGA_RULE_CATALOGUE.md) | Finding agents in repositories | Built; live scans need `IGA_GITHUB_LIVE=1` |
| [Discovery ingest authentication](controllers/platform/DISCOVERY_INGEST_AUTH.md) | How collectors prove who they are | Built |

### Agent runtime: detect, stop and fix

| Document | What it covers | State |
| --- | --- | --- |
| [Visibility](.claude/specs/SPEC-agent-runtime-visibility.md) | AI workloads, alerts and containment on AWS | Built; acceptance runs not recorded |
| [Activity](.claude/specs/SPEC-agent-runtime-activity.md), [provider usage](.claude/specs/SPEC-agent-runtime-provider-usage.md) | What agents did, and OpenAI and Anthropic usage | Built; no live run recorded |
| [Gateway](.claude/specs/SPEC-agent-runtime-gateway.md), [running it](deploy/agent-gateway/README.md) | Decisions on agent tool and model calls | Built; no customer deployment recorded |
| [IGA backend plan](.claude/specs/SPEC-authsec-iga-backend.md), [SecOps backend plan](.claude/specs/SPEC-secops-backend-upgrade.md) | The plans behind cases, stops, fixes and approvals; code cites their sections | Historical plans, largely built |
| [Remediation role](docs/remediation-role.md), [enforcement self-test](docs/flows/aws-enforcement-stage-a-selftest.md) | What AuthSec may change in an AWS account, and how to test it by hand | Built |
| [Tracking features](docs/tracking-features-v1.md), [comparison with `aws_event/1`](docs/tracking-features-reconciliation.md) | The feature manifest of the tracking export | Built; the second contract is proposed |
| [Execution attribution](docs/design/execution-attribution.md) | Tying a call to one agent execution | Proposed |

### Labs, tests and records

| Document | What it covers |
| --- | --- |
| [AWS lab](labs/aws-iga/README.md), [tracking export](labs/tracking-export/README.md), [local development](deploy/dev/README.md) | Test estates and local setup |
| [IGA testing](tests/integration/IGA_TESTING.md), [load results of 2026-09-24](tests/load/RESULTS.md) | How to exercise the IGA flow, and one dated measurement |
| [Audit of 2026-10-06](docs/AUDIT.md) and [its inventories](docs/audit/) | A dated snapshot, kept as evidence for early issues; not the current state |
| [`clients` table removal](docs/RESIDUAL_AGENTS_WORK.md) | A resolved item that a migration refers to |

## Architecture Overview

```text
┌────────────────────────────────────────────────────────────────────┐
│                          authsec  (port 7468)                      │
│                                                                    │
│  /authsec/uflow/*        – Auth, RBAC, OIDC federation, SCIM      │
│  /authsec/webauthn/*     – Passkeys, TOTP, SMS MFA                │
│  /authsec/hmgr/*         – Ory Hydra login/consent, SAML SSO      │
│  /authsec/oocmgr/*       – Hydra client sync                      │
│  /oauth/*                – OAuth AS, OIDC, JWKS, userinfo         │
│  /authsec/resource-servers/* – MCP resource server admin surface  │
│  /authsec/authz/*        – JWT verification, RBAC checks          │
│  /authsec/auth/token/*   – token helper endpoints                 │
│  /authsec/exsvc/*        – External service registry              │
│  /authsec/spire/*        – SPIFFE workload identity (opt-in)      │
│  /authsec/migration/*    – Master migration status                │
│                                                                    │
│  /.well-known/*          – OAuth AS / OIDC discovery              │
│  /authsec/metrics        – Prometheus metrics (opt-in)            │
└────────────────────────────────────────────────────────────────────┘
         │
         ├── PostgreSQL (master DB — single database for all operations)
         ├── HashiCorp Vault (optional — secrets, OIDC provider credentials)
         └── Redis (optional — permission cache, session cache)
```

All HTTP routes are served from a single `gin.Engine`. Each module's routes live under its own sub-prefix so paths are globally unique.

authsec serves many workspaces from one master PostgreSQL database. Workspace rows are scoped by `workspace_id`; there are no per-workspace databases.

### Tenant to workspace migration contract

AuthSec is currently in Phase 5 of the tenant to workspace migration. Backend
JSON uses `workspace_id` as the canonical scope identifier. `tenant_id` may
still appear in responses as a deprecated compatibility mirror with the same
value until Phase 8.

New backend integrations should read `workspace_id`. Existing UI and SDK
clients do not need an immediate Phase 5 change, but must migrate before Phase
8 removes the `tenant_id` JSON mirror. The workspace MFA URL families are
`/authsec/uflow/auth/workspace/totp/*` and `/authsec/uflow/auth/workspace/ciba/*`.

---

## Modules

| Module | Sub-prefix | Description |
| --- | --- | --- |
| Core Auth & User Flow | `/authsec/uflow` | Admin/enduser login, RBAC, OIDC federation, SCIM, TOTP, CIBA, voice auth |
| WebAuthn / Passkeys | `/authsec/webauthn` | WebAuthn/FIDO2 passkeys, TOTP setup, SMS MFA |
| Hydra Manager | `/authsec/hmgr` | Ory Hydra login/consent, SAML SSO, token exchange |
| OIDC Config Manager | `/authsec/oocmgr` | Hydra client sync (identity providers are managed at `/authsec/identity-providers`) |
| OAuth Authorization Server | `/.well-known/*`, `/oauth/*` | RFC 8414 / OIDC discovery, authorize, token, introspect, JWKS, userinfo |
| Resource Servers | `/authsec/resource-servers` | MCP resource server registration, introspection secrets, nested OAuth clients, scope matrix |
| Authorization | `/authsec/authz`, `/authsec/auth/token` | JWT verify/issue, RBAC permission checks, group management |
| External Services | `/authsec/exsvc` | External service registry with Vault-backed credentials |
| SPIRE Headless | `/authsec/spire` | SPIFFE/SPIRE workload identity, OIDC token exchange, cloud federation (AWS/Azure/GCP), RBAC/ABAC policy engine; mounted only with `ENABLE_EMBEDDED_SPIRE=true` |
| Migration Management | `/authsec/migration` | Master DB migration status (migrations run at startup) |

---

## Quick Start

### Prerequisites

- Go 1.25+
- PostgreSQL 15+ (master DB)
- HashiCorp Vault (optional — recommended for OIDC secrets)
- Redis (optional — caching)

### Run locally

```bash
# Copy and edit environment variables
cp .env.example .env

# Build
go build -o authsec ./cmd/

# Run
./authsec
```

Or with `go run`:

```bash
go run ./cmd/
```

The server starts on port **7468** by default.

---

## Environment Variables

### Required

| Variable | Description | Example |
| --- | --- | --- |
| `DB_NAME` | PostgreSQL database name | `authsec_db` |
| `DB_USER` | Database username | `authsec` |
| `DB_PASSWORD` | Database password | `changeme` |
| `DB_HOST` | Database host | `localhost` |
| `DB_PORT` | Database port | `5432` |
| `WEBAUTHN_RP_NAME` | WebAuthn relying party display name | `AuthSec` |
| `WEBAUTHN_RP_ID` | WebAuthn relying party ID (must match origin's hostname) | `app.authsec.dev` |
| `WEBAUTHN_ORIGIN` | Allowed WebAuthn origin | `https://app.authsec.dev` |
| `JWT_DEF_SECRET` | Default JWT signing secret (admin / platform tokens); the auth middleware panics without it | — |
| `JWT_SDK_SECRET` | SDK JWT signing secret; the auth middleware panics without it | — |

### Optional – Core Service

| Variable | Default | Description |
| --- | --- | --- |
| `PORT` | `7468` | HTTP listen port |
| `GIN_MODE` | `debug` | Gin run mode (`debug` / `release` / `test`) |
| `ENVIRONMENT` | `development` | Runtime label used by tenant domain checks (`development` / `production`) |
| `DB_SCHEMA` | `public` | PostgreSQL schema |
| `JWT_SECRET` | `""` | Primary JWT signing secret (ext-service routes, SPIFFE delegate) |
| `BASE_URL` | `https://app.authsec.dev` | Base URL for OIDC callbacks and email links |
| `OAUTH_ISSUER_URL` | `BASE_URL` | Public OAuth/OIDC issuer and API base advertised in discovery and resource server metadata |
| `TENANT_DOMAIN_SUFFIX` | `app.authsec.ai` | Suffix for auto-generated tenant sub-domains |
| `REDIS_URL` | `""` | Redis connection URL (e.g. `redis://localhost:6379`) |
| `ICP_SERVICE_URL` | `http://localhost:7001` | ICP/PKI provisioning service |
| `REQUIRE_SERVER_AUTH` | `true` | Enforce inter-service auth check (`false` to disable in dev) |
| `SKIP_MIGRATIONS` | `false` | Set to `true` to skip master DB migrations at startup |
| `ENABLE_EMBEDDED_SPIRE` | `false` | Mount the embedded SPIRE routes (`/authsec/spire`, `/authsec/spiresvc`) |
| `METRICS_ADDR` | `""` | Serve Prometheus metrics on a separate listener (e.g. `127.0.0.1:9100`) |
| `METRICS_TOKEN` | `""` | Mount `/authsec/metrics` on the main port behind `Authorization: Bearer <token>` |

### Optional – CORS

| Variable | Default | Description |
| --- | --- | --- |
| `CORS_ALLOW_ORIGIN` | built-in list of `authsec.dev` / `authsec.ai` origins | Comma-separated allowed origins; `*` allows all; `https://*.example.com` wildcards are accepted. Methods and headers are fixed in `middlewares/cors.go` |

### Optional – Encryption Keys

| Variable | Description |
| --- | --- |
| `TOTP_ENCRYPTION_KEY` | 64-hex-char AES-256 key for encrypting TOTP secrets at rest (required in production) |
| `SYNC_CONFIG_ENCRYPTION_KEY` | 64-hex-char AES-256 key for encrypting AD/Entra sync configurations at rest |

### Optional – Twilio (SMS MFA / Voice)

| Variable | Description |
| --- | --- |
| `TWILIO_ACCOUNT_SID` | Twilio account SID (e.g. `ACxxxxxxxx`) |
| `TWILIO_AUTH_TOKEN` | Twilio auth token |
| `TWILIO_FROM_NUMBER` | Sender phone number for SMS OTPs (e.g. `+10000000000`) |

### Optional – External Integrations

| Variable | Description |
| --- | --- |
| `VAULT_ADDR` | HashiCorp Vault address (default: `http://localhost:8200`) |
| `VAULT_TOKEN` | Vault root/service token |
| `HYDRA_ADMIN_URL` | Ory Hydra admin API (default: `http://localhost:4445`) |
| `HYDRA_PUBLIC_URL` | Ory Hydra public API (default: `http://localhost:4444`) |
| `REACT_APP_URL` | Frontend app URL for redirects |
| `IDENTITY_PROVIDER_URL` | Identity provider base URL |
| `SMTP_HOST` / `SMTP_PORT` / `SMTP_USER` / `SMTP_PASSWORD` | SMTP for email notifications |
| `CONSOLE_SSO_GOOGLE_CLIENT_ID` | Console "Sign in with Google": the platform Google app's client id; with `GOOGLE_CLIENT_SECRET`, creates or updates the platform provider at boot (unset: unchanged) |
| `CONSOLE_SSO_MICROSOFT_CLIENT_ID` | Console "Sign in with Microsoft": the platform multi-tenant Entra app's client id; with `MICROSOFT_CLIENT_SECRET` (app needs the ID-token optional claims `email` and `xms_edov`) |
| `GOOGLE_CLIENT_SECRET` | Google OIDC client secret (fallback if Vault unavailable) |
| `GITHUB_CLIENT_SECRET` | GitHub OIDC client secret |
| `MICROSOFT_CLIENT_SECRET` | Microsoft OIDC client secret |
| `HUBSPOT_ACCESS_TOKEN` | HubSpot CRM integration token |

### Optional – OIDC Token Validation

| Variable | Description |
| --- | --- |
| `AUTH_EXPECT_ISS` | Extra accepted `iss` claim for platform JWTs (default `authsec-ai/auth-manager`; `authsec-ai/user-flow` is also always accepted) |
| `AUTH_EXPECT_AUD` | Expected `aud` claim for platform JWTs that carry no `typ` (default `authsec-api`) |

### Optional – SPIFFE / SVID OIDC

Required only when SPIFFE workload identity / delegate endpoints are used.

| Variable | Description |
| --- | --- |
| `SPIFFE_OIDC_ISSUER` | Issuer URL embedded in SPIFFE OIDC tokens |
| `SPIFFE_JWKS_KEY_ID` | Key ID used in the JWKS endpoint |
| `SPIFFE_RSA_PRIVATE_KEY_B64` | Base64-encoded PEM RSA private key for signing SPIFFE JWTs |
| `SPIFFE_TRUST_DOMAIN` | SPIFFE trust domain (e.g. `spiffe://example.org`) |

### Optional – Okta CIBA

Required only when Okta is used as a CIBA provider.

| Variable | Description |
| --- | --- |
| `OKTA_DOMAIN` | Okta domain (e.g. `dev-12345678.okta.com`) |
| `OKTA_CLIENT_ID` | Okta application client ID |
| `OKTA_CLIENT_SECRET` | Okta application client secret |
| `OKTA_ISSUER` | Okta issuer URL |
| `OKTA_API_TOKEN` | Okta API token for admin operations |

---

## API Route Map

All application routes are under the `/authsec` prefix except the root OAuth Authorization Server surface and `/api/iga/v1`. This map is not complete: it leaves out, among others, `/authsec/applications`, `/authsec/discovery`, `/authsec/connectors`, `/authsec/governance` and `/api/iga/v1`.

### OAuth Authorization Server (`/.well-known/*`, `/oauth/*`)

These root-level endpoints are the public OAuth/OIDC contract and are the source of truth for MCP integrations.

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/.well-known/oauth-authorization-server` | RFC 8414 authorization server metadata |
| `GET` | `/.well-known/openid-configuration` | OIDC discovery document |
| `GET` | `/oauth/authorize` | Authorization endpoint |
| `POST` | `/oauth/token` | Token endpoint |
| `POST` | `/oauth/introspect` | RFC 7662 token introspection |
| `GET` | `/oauth/jwks` | JWKS endpoint for AuthSec-issued tokens |
| `POST` | `/oauth/register` | Dynamic client registration |
| `GET/POST` | `/oauth/userinfo` | OIDC userinfo |
| `GET` | `/oauth/logout` | RP-initiated logout |
| `POST` | `/oauth/revoke` | OAuth revocation |

### Resource Servers (`/authsec/resource-servers`)

This is the canonical MCP protected-resource admin API.

| Method | Path | Description |
| --- | --- | --- |
| `POST` | `/authsec/resource-servers` | Register a resource server and issue its one-time introspection secret |
| `GET` | `/authsec/resource-servers` | List resource servers for the tenant |
| `GET` | `/authsec/resource-servers/:id` | Get resource server details |
| `PUT` | `/authsec/resource-servers/:id` | Update resource server details |
| `DELETE` | `/authsec/resource-servers/:id` | Delete a resource server |
| `POST` | `/authsec/resource-servers/:id/rotate-introspection-secret` | Rotate the introspection secret |
| `POST` | `/authsec/resource-servers/:id/clients` | Pre-register an OAuth client for the resource server |
| `GET` | `/authsec/resource-servers/:id/clients` | List nested OAuth clients |
| `DELETE` | `/authsec/resource-servers/:id/clients/:client_id` | Revoke a nested OAuth client |
| `GET` | `/authsec/resource-servers/:id/scope-matrix` | View tool-to-scope mappings |
| `GET` | `/authsec/resource-servers/:id/sdk-policy` | Fetch SDK tool policy derived from the scope matrix |

### Core Auth & User Flow (`/authsec/uflow`)

#### Health

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/authsec/uflow/health` | Comprehensive health check |
| `GET` | `/authsec/uflow/health/tenant/:workspace_id` | Returns `"status": "delegated"`; no per-workspace database is checked |
| `GET` | `/authsec/uflow/health/tenants` | Returns `"status": "delegated"`; no per-workspace database is checked |

#### Admin Authentication (`/authsec/uflow/auth/admin`)

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/authsec/uflow/auth/admin/challenge` | Get auth challenge |
| `POST` | `/authsec/uflow/auth/admin/login/precheck` | Pre-login check |
| `POST` | `/authsec/uflow/auth/admin/login/bootstrap` | Bootstrap first admin |
| `POST` | `/authsec/uflow/auth/admin/login` | Admin login |
| `POST` | `/authsec/uflow/auth/admin/register` | Register admin |
| `POST` | `/authsec/uflow/auth/admin/complete-registration` | Complete registration |
| `POST` | `/authsec/uflow/auth/admin/forgot-password` | Initiate password reset |
| `POST` | `/authsec/uflow/auth/admin/forgot-password/verify-otp` | Verify OTP |
| `POST` | `/authsec/uflow/auth/admin/forgot-password/reset` | Reset password |
| `POST` | `/authsec/uflow/auth/admin/forgot-password/complete` | Reset password with the emailed code, in one step |

#### End-User Authentication (`/authsec/uflow/auth/enduser`)

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/authsec/uflow/auth/enduser/challenge` | Get challenge |
| `POST` | `/authsec/uflow/auth/enduser/webauthn-callback` | WebAuthn assertion callback |
| `POST` | `/authsec/uflow/auth/enduser/delegate-svid` | Delegate SPIFFE SVID (deprecated; `Sunset` header 2026-12-31, successor `/oauth/token`) |

#### Device Authorization Grant – RFC 8628 (`/authsec/uflow/auth/device`)

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `POST` | `/authsec/uflow/auth/device/code` | Public | Device requests code |
| `POST` | `/authsec/uflow/auth/device/token` | Public | Device polls for token |
| `GET` | `/authsec/uflow/auth/device/activate/info` | Public | Get device info for UI |
| `POST` | `/authsec/uflow/auth/device/verify` | Public | Check the user code before login |
| `POST` | `/authsec/uflow/auth/device/authorize` | JWT | User authorises device |
| `GET` | `/authsec/uflow/activate` | Public | Activation UI page |

#### Voice Authentication (`/authsec/uflow/auth/voice`)

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `POST` | `/authsec/uflow/auth/voice/initiate` | Public | Initiate voice auth |
| `POST` | `/authsec/uflow/auth/voice/verify` | Public | Verify voice OTP |
| `POST` | `/authsec/uflow/auth/voice/token` | Public | Get token with credentials |
| `POST` | `/authsec/uflow/auth/voice/link` | JWT | Link voice assistant |
| `POST` | `/authsec/uflow/auth/voice/unlink` | JWT | Unlink voice assistant |
| `GET` | `/authsec/uflow/auth/voice/links` | JWT | List linked assistants |
| `GET` | `/authsec/uflow/auth/voice/device-pending` | JWT | Get pending device codes |
| `POST` | `/authsec/uflow/auth/voice/device-approve` | JWT | Approve/deny device code |

#### TOTP – Platform (`/authsec/uflow/auth/totp`)

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `POST` | `/authsec/uflow/auth/totp/login` | Public | Login with TOTP |
| `POST` | `/authsec/uflow/auth/totp/device-approve` | Public | Approve device with TOTP |
| `POST` | `/authsec/uflow/auth/totp/register` | JWT | Register TOTP device |
| `POST` | `/authsec/uflow/auth/totp/confirm` | JWT | Confirm TOTP registration |
| `POST` | `/authsec/uflow/auth/totp/verify` | JWT | Verify TOTP code |
| `GET` | `/authsec/uflow/auth/totp/devices` | JWT | List registered devices |
| `POST` | `/authsec/uflow/auth/totp/device/delete` | JWT | Delete TOTP device |
| `POST` | `/authsec/uflow/auth/totp/device/primary` | JWT | Set primary device |
| `POST` | `/authsec/uflow/auth/totp/backup/regenerate` | JWT | Regenerate backup codes |

#### CIBA – Platform (`/authsec/uflow/auth/ciba`)

Deprecated: responses carry `Deprecation` and a `Sunset` date of 2026-12-31; the successor is `/authsec/uflow/auth/workspace/ciba`.

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `POST` | `/authsec/uflow/auth/ciba/initiate` | Public | Initiate CIBA flow |
| `POST` | `/authsec/uflow/auth/ciba/token` | Public | Poll for CIBA token |
| `POST` | `/authsec/uflow/auth/ciba/respond` | JWT | Respond to CIBA request |
| `POST` | `/authsec/uflow/auth/ciba/register-device` | JWT | Register push device |
| `GET` | `/authsec/uflow/auth/ciba/devices` | JWT | List push devices |
| `DELETE` | `/authsec/uflow/auth/ciba/devices/:device_id` | JWT | Delete push device |

#### Workspace TOTP / CIBA (`/authsec/uflow/auth/workspace`)

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `POST` | `/authsec/uflow/auth/workspace/totp/login` | Public | Tenant TOTP login |
| `POST` | `/authsec/uflow/auth/workspace/totp/register` | JWT+Tenant | Register tenant TOTP device |
| `POST` | `/authsec/uflow/auth/workspace/totp/confirm` | JWT+Tenant | Confirm device |
| `GET` | `/authsec/uflow/auth/workspace/totp/devices` | JWT+Tenant | List devices |
| `POST` | `/authsec/uflow/auth/workspace/totp/devices/delete` | JWT+Tenant | Delete device |
| `POST` | `/authsec/uflow/auth/workspace/totp/devices/primary` | JWT+Tenant | Set primary |
| `POST` | `/authsec/uflow/auth/workspace/ciba/initiate` | Public | Initiate tenant CIBA |
| `POST` | `/authsec/uflow/auth/workspace/ciba/token` | Public | Poll tenant CIBA token |
| `POST` | `/authsec/uflow/auth/workspace/ciba/respond` | JWT+Tenant | Respond |
| `POST` | `/authsec/uflow/auth/workspace/ciba/register-device` | JWT+Tenant | Register device |
| `GET` | `/authsec/uflow/auth/workspace/ciba/requests` | JWT+Tenant | List pending requests |
| `GET` | `/authsec/uflow/auth/workspace/ciba/devices` | JWT+Tenant | List devices |
| `DELETE` | `/authsec/uflow/auth/workspace/ciba/devices/:device_id` | JWT+Tenant | Delete device |

#### OIDC Federation (`/authsec/uflow/oidc`)

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/authsec/uflow/oidc/providers` | Public | List OIDC providers |
| `POST` | `/authsec/uflow/oidc/initiate` | Public | Initiate OIDC flow |
| `POST` | `/authsec/uflow/oidc/register/initiate` | Public | Initiate OIDC registration |
| `POST` | `/authsec/uflow/oidc/login/initiate` | Public | Initiate OIDC login |
| `GET` | `/authsec/uflow/oidc/callback` | Public | OIDC callback |
| `POST` | `/authsec/uflow/oidc/exchange-code` | Public | Exchange auth code |
| `POST` | `/authsec/uflow/oidc/complete-registration` | Public | Complete OIDC registration |
| `GET` | `/authsec/uflow/oidc/check-tenant` | Public | Check tenant exists |
| `POST` | `/authsec/uflow/oidc/auth-url` | Public | Get auth URL |
| `POST` | `/authsec/uflow/oidc/link` | JWT+Tenant | Link OIDC identity |
| `GET` | `/authsec/uflow/oidc/identities` | JWT+Tenant | List linked identities |
| `DELETE` | `/authsec/uflow/oidc/unlink/:provider` | JWT+Tenant | Unlink identity |

#### End-User Self-Service (`/authsec/uflow/user`)

Public endpoints (no auth required):

| Method | Path | Description |
| --- | --- | --- |
| `POST` | `/authsec/uflow/user/login` | Custom login |
| `POST` | `/authsec/uflow/user/login/status` | Login status |
| `POST` | `/authsec/uflow/user/saml/login` | SAML login |
| `POST` | `/authsec/uflow/user/register/initiate` | Initiate registration |
| `POST` | `/authsec/uflow/user/register/complete` | Complete registration |
| `POST` | `/authsec/uflow/user/register` | Direct registration |
| `POST` | `/authsec/uflow/user/forgot-password` | Request password reset |
| `POST` | `/authsec/uflow/user/forgot-password/verify-otp` | Verify reset OTP |
| `POST` | `/authsec/uflow/user/forgot-password/reset` | Reset password |
| `POST` | `/authsec/uflow/user/oidc/login` | OIDC login |

Authenticated endpoints (JWT + tenant required; the `enduser` and `groups/users/add|remove` routes also require the workspace `owner` or `admin` role):

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/authsec/uflow/user/enduser/:workspace_id/:user_id` | Get end-user |
| `PUT` | `/authsec/uflow/user/enduser/:workspace_id/:user_id` | Update end-user |
| `DELETE` | `/authsec/uflow/user/enduser/:workspace_id/:user_id` | Delete end-user (also needs `users:delete`) |
| `GET` | `/authsec/uflow/user/permissions` | My permissions |
| `GET` | `/authsec/uflow/user/permissions/effective` | My effective permissions |
| `GET` | `/authsec/uflow/user/permissions/check` | Check permission |
| `POST` | `/authsec/uflow/user/rbac/roles` | Refused with 403 (use `/authsec/uflow/admin/roles`) |
| `GET` | `/authsec/uflow/user/rbac/roles` | List roles |
| `PUT` | `/authsec/uflow/user/rbac/roles/:role_id` | Refused with 403 |
| `DELETE` | `/authsec/uflow/user/rbac/roles/:role_id` | Refused with 403 |
| `POST` | `/authsec/uflow/user/rbac/bindings` | Refused with 403 (use `/authsec/uflow/admin/bindings`) |
| `GET` | `/authsec/uflow/user/rbac/bindings` | List bindings |
| `POST` | `/authsec/uflow/user/rbac/policy/check` | Policy decision check |
| `POST` | `/authsec/uflow/user/groups/users/add` | Add user to group |
| `POST` | `/authsec/uflow/user/groups/users/remove` | Remove user from group |
| `GET` | `/authsec/uflow/user/groups/users` | My groups |

#### Admin Management (`/authsec/uflow/admin`)

All admin endpoints require JWT, the workspace `owner` or `admin` role, and tenant validation.

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/authsec/uflow/admin/tenants` | List tenants |
| `PUT` | `/authsec/uflow/admin/tenants/:workspace_id` | Update tenant |
| `DELETE` | `/authsec/uflow/admin/tenants/:workspace_id` | Delete tenant (also needs `tenants:delete`) |
| `GET` | `/authsec/uflow/admin/tenants/:workspace_id/users` | Answers 503; per-workspace user listing is not implemented |
| `GET/POST` | `/authsec/uflow/admin/users/list` | List admin users |
| `DELETE` | `/authsec/uflow/admin/users/:user_id` | Delete admin user |
| `POST` | `/authsec/uflow/admin/enduser/list` | List end-users by tenant |
| `POST` | `/authsec/uflow/admin/invite` | Invite admin |
| `POST` | `/authsec/uflow/admin/invite/cancel` | Cancel invite |
| `POST` | `/authsec/uflow/admin/invite/resend` | Resend invite |
| `GET` | `/authsec/uflow/admin/invite/pending` | List pending invites |
| `POST` | `/authsec/uflow/admin/tenants/:workspace_id/domains` | Create domain |
| `GET` | `/authsec/uflow/admin/tenants/:workspace_id/domains` | List domains |
| `POST` | `/authsec/uflow/admin/tenants/:workspace_id/domains/:domain_id/verify` | Verify domain |
| `GET` | `/authsec/uflow/admin/oidc/providers` | Get all OIDC providers |
| `PUT` | `/authsec/uflow/admin/oidc/providers/:provider` | Update provider |
| `POST` | `/authsec/uflow/admin/groups` | Add user-defined groups |
| `POST` | `/authsec/uflow/admin/ad/sync` | Sync Active Directory users |
| `POST` | `/authsec/uflow/admin/entra/sync` | Sync Entra ID users |
| `POST` | `/authsec/uflow/admin/sync-configs/create` | Create sync config |
| `POST` | `/authsec/uflow/admin/scim/generate-token` | Generate SCIM token |

#### Admin RBAC (`/authsec/uflow/admin` – scoped bindings)

| Method | Path | Description |
| --- | --- | --- |
| `POST` | `/authsec/uflow/admin/roles` | Create role |
| `GET` | `/authsec/uflow/admin/roles` | List roles |
| `GET` | `/authsec/uflow/admin/roles/:role_id` | Get role by ID |
| `PUT` | `/authsec/uflow/admin/roles/:role_id` | Update role |
| `DELETE` | `/authsec/uflow/admin/roles/:role_id` | Delete role |
| `POST` | `/authsec/uflow/admin/bindings` | Assign role (scoped) |
| `GET` | `/authsec/uflow/admin/bindings` | List bindings |
| `POST` | `/authsec/uflow/admin/permissions` | Register permission |
| `GET` | `/authsec/uflow/admin/permissions` | List permissions |
| `DELETE` | `/authsec/uflow/admin/permissions/:id` | Delete permission |
| `GET` | `/authsec/uflow/admin/permissions/resources` | List resources |
| `POST` | `/authsec/uflow/admin/policy/check` | Admin PDP check |

#### SCIM 2.0 (`/authsec/uflow/scim/v2`)

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/authsec/uflow/scim/v2/ServiceProviderConfig` | Public | Service provider config |
| `GET` | `/authsec/uflow/scim/v2/Schemas` | Public | SCIM schemas |
| `GET` | `/authsec/uflow/scim/v2/ResourceTypes` | Public | Resource types |
| `GET/POST/PUT/PATCH/DELETE` | `/authsec/uflow/scim/v2/c/:scim_connection_id/Users` | SCIM connection token | User provisioning |
| `GET/POST/PUT/PATCH/DELETE` | `/authsec/uflow/scim/v2/c/:scim_connection_id/Groups` | SCIM connection token | Group provisioning |
| `GET/POST/PUT/PATCH/DELETE` | `/authsec/uflow/scim/v2/admin/Users` | JWT+Admin | Admin user provisioning |

---

### WebAuthn / Passkeys (`/authsec/webauthn`)

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/authsec/webauthn/health` | Health check |
| `POST` | `/authsec/webauthn/admin/mfa/status` | Admin MFA status |
| `POST` | `/authsec/webauthn/admin/mfa/loginStatus` | Admin MFA login status |
| `GET` | `/authsec/webauthn/admin/mfa/loginStatus` | Admin MFA login status (GET) |
| `POST` | `/authsec/webauthn/admin/beginRegistration` | Begin admin WebAuthn registration |
| `POST` | `/authsec/webauthn/admin/finishRegistration` | Finish admin registration |
| `POST` | `/authsec/webauthn/admin/beginAuthentication` | Begin admin authentication |
| `POST` | `/authsec/webauthn/admin/finishAuthentication` | Finish admin authentication |
| `POST` | `/authsec/webauthn/enduser/mfa/status` | End-user MFA status |
| `POST` | `/authsec/webauthn/enduser/mfa/loginStatus` | End-user MFA login status |
| `GET` | `/authsec/webauthn/enduser/mfa/loginStatus` | End-user MFA login status (GET) |
| `POST` | `/authsec/webauthn/enduser/beginRegistration` | Begin end-user registration |
| `POST` | `/authsec/webauthn/enduser/finishRegistration` | Finish end-user registration |
| `POST` | `/authsec/webauthn/enduser/beginAuthentication` | Begin end-user authentication |
| `POST` | `/authsec/webauthn/enduser/finishAuthentication` | Finish end-user authentication |
| `POST` | `/authsec/webauthn/beginRegistration` | Registration (flat) |
| `POST` | `/authsec/webauthn/beginAuthentication` | Authentication (flat) |
| `POST` | `/authsec/webauthn/finishRegistration` | Finish registration (flat) |
| `POST` | `/authsec/webauthn/finishAuthentication` | Finish authentication (flat) |
| `POST` | `/authsec/webauthn/biometric/verifyBegin` | Begin biometric verify |
| `POST` | `/authsec/webauthn/biometric/verifyFinish` | Finish biometric verify |
| `POST` | `/authsec/webauthn/biometric/beginSetup` | Begin biometric setup |
| `POST` | `/authsec/webauthn/biometric/confirmSetup` | Confirm biometric setup |
| `POST` | `/authsec/webauthn/biometric/beginLoginSetup` | Begin login biometric setup |
| `POST` | `/authsec/webauthn/biometric/confirmLoginSetup` | Confirm login biometric setup |
| `POST` | `/authsec/webauthn/biometric/verifyLoginBegin` | Begin login biometric verify |
| `POST` | `/authsec/webauthn/biometric/verifyLoginFinish` | Finish login biometric verify |
| `POST` | `/authsec/webauthn/totp/beginLoginSetup` | Begin TOTP login setup |
| `POST` | `/authsec/webauthn/totp/beginSetup` | Begin TOTP setup |
| `POST` | `/authsec/webauthn/totp/confirmLoginSetup` | Confirm TOTP login setup |
| `POST` | `/authsec/webauthn/totp/confirmSetup` | Confirm TOTP setup |
| `POST` | `/authsec/webauthn/totp/verifyLogin` | Verify TOTP (login flow) |
| `POST` | `/authsec/webauthn/totp/verify` | Verify TOTP |
| `POST` | `/authsec/webauthn/sms/beginSetup` | Begin SMS setup |
| `POST` | `/authsec/webauthn/sms/confirmSetup` | Confirm SMS setup |
| `POST` | `/authsec/webauthn/sms/requestCode` | Request SMS code |
| `POST` | `/authsec/webauthn/sms/verify` | Verify SMS code |

---

### Hydra Manager (`/authsec/hmgr`)

#### Public Endpoints

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/authsec/hmgr/health` | Health check |
| `GET` | `/authsec/hmgr/login` | Login redirect |
| `GET/POST` | `/authsec/hmgr/consent` | Hydra consent handler |
| `GET` | `/authsec/hmgr/challenge` | Login challenge |
| `GET` | `/authsec/hmgr/login/page-data` | Login page data |
| `POST` | `/authsec/hmgr/auth/initiate/:provider` | Initiate OIDC auth (callback is `/authsec/uflow/oidc/callback`) |
| `POST` | `/authsec/hmgr/auth/exchange-token` | Exchange token |
| `POST` | `/authsec/hmgr/saml/initiate/:provider` | Initiate SAML |
| `POST` | `/authsec/hmgr/saml/acs` | SAML ACS (shared) |
| `POST` | `/authsec/hmgr/saml/acs/:workspace_id` | SAML ACS (workspace-specific) |
| `GET` | `/authsec/hmgr/saml/metadata/:workspace_id` | SAML metadata |

#### Admin Endpoints (JWT required; all but `profile` also need `admin:manage`)

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/authsec/hmgr/admin/profile` | Get profile |
| `PUT` | `/authsec/hmgr/admin/profile` | Update profile |
| `GET/POST/PUT/DELETE` | `/authsec/hmgr/admin/users` | User management |
| `GET/POST/PUT/DELETE` | `/authsec/hmgr/admin/tenants` | Tenant management |
| `GET/POST/PUT/DELETE` | `/authsec/hmgr/admin/roles` | Role management |
| `GET/POST` | `/authsec/hmgr/admin/permissions` | Permission management |
| `POST` | `/authsec/hmgr/admin/users/:id/roles` | Assign role |
| `DELETE` | `/authsec/hmgr/admin/users/:id/roles/:role_id` | Remove role |

---

### OIDC Config Manager (`/authsec/oocmgr`)

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/authsec/oocmgr/health` | Health check |
| `POST` | `/authsec/oocmgr/hydra-clients/sync` | Sync Hydra clients (JWT + workspace `owner` or `admin`) |

Identity provider configuration is at `/authsec/identity-providers`.

---

### Authorization (`/authsec/authz`, `/authsec/auth/token`)

Provides JWT verification, RBAC permission checks, and group management.

#### Token Endpoints

| Method | Path | Description |
| --- | --- | --- |
| `POST` | `/authsec/auth/token/verify` | Verify JWT token (public) |
| `POST` | `/authsec/auth/token/generate` | Generate JWT token (JWT required) |

#### Authenticated Endpoints (`/authsec/authz`, JWT required; group writes need the workspace `owner` or `admin` role)

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/authsec/authz/profile` | Get profile |
| `GET` | `/authsec/authz/auth-status` | Auth status |
| `GET` | `/authsec/authz/validate/token` | Validate token |
| `GET` | `/authsec/authz/validate/scope` | Validate scope |
| `GET` | `/authsec/authz/validate/resource` | Validate resource |
| `POST` | `/authsec/authz/validate/permissions` | Validate permissions |
| `GET` | `/authsec/authz/check/permission` | Check permission |
| `GET` | `/authsec/authz/check/role` | Check role |
| `GET` | `/authsec/authz/check/role-resource` | Check role resource |
| `GET` | `/authsec/authz/check/permission-scoped` | Check scoped permission |
| `GET` | `/authsec/authz/check/oauth-scope` | Check OAuth scope |
| `GET` | `/authsec/authz/permissions` | List user permissions |
| `POST` | `/authsec/authz/groups` | Create group |
| `GET` | `/authsec/authz/groups` | List groups |
| `GET` | `/authsec/authz/groups/:id` | Get group |
| `PUT` | `/authsec/authz/groups/:id` | Update group |
| `DELETE` | `/authsec/authz/groups/:id` | Delete group |
| `POST` | `/authsec/authz/groups/:id/users` | Add users to group |
| `DELETE` | `/authsec/authz/groups/:id/users` | Remove users from group |
| `GET` | `/authsec/authz/groups/:id/users` | List group users |

---

### External Services (`/authsec/exsvc`)

Manages registered external service integrations with Vault-backed credentials.

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/authsec/exsvc/health` | Public | Health check |
| `POST` | `/authsec/exsvc/services` | JWT + `external-service:create` | Register external service |
| `GET` | `/authsec/exsvc/services` | JWT + `external-service:read` | List external services |
| `GET` | `/authsec/exsvc/services/:id` | JWT + `external-service:read` | Get external service |
| `PUT` | `/authsec/exsvc/services/:id` | JWT + `external-service:update` | Update external service |
| `DELETE` | `/authsec/exsvc/services/:id` | JWT + `external-service:delete` | Delete external service |
| `GET` | `/authsec/exsvc/services/:id/credentials` | JWT + `external-service:credentials` | Get service credentials |

---

### SPIRE Headless (`/authsec/spire`)

Provides SPIFFE workload identity, OIDC token issuance with cloud federation (AWS/Azure/GCP), and a built-in RBAC/ABAC policy engine. Connects to a SPIRE server via the SPIFFE Workload API socket when available; degrades gracefully if the socket is absent. These routes are mounted only when `ENABLE_EMBEDDED_SPIRE=true`.

#### Health & Discovery

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/authsec/spire/health` | Public | Health check |
| `GET` | `/authsec/spire/.well-known/openid-configuration` | Public | OIDC discovery document |
| `GET` | `/authsec/spire/.well-known/jwks.json` | Public | JWK Set (SPIRE signing keys) |

#### Registry

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `POST` | `/authsec/spire/registry/workloads` | JWT+Admin | Register a SPIFFE workload |
| `PUT` | `/authsec/spire/registry/workloads/:id` | JWT+Admin | Update a registered workload |
| `DELETE` | `/authsec/spire/registry/workloads/:id` | JWT+Admin | Delete a workload registration |
| `GET` | `/authsec/spire/registry/workloads` | JWT | List all registered workloads |

#### OIDC Token Operations

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `POST` | `/authsec/spire/oidc/token` | JWT | Exchange credentials for an OIDC token |
| `POST` | `/authsec/spire/oidc/introspect` | JWT | Introspect a token |
| `POST` | `/authsec/spire/oidc/revoke` | JWT | Revoke a token |
| `POST` | `/authsec/spire/oidc/exchange/spiffe` | JWT | Exchange a SPIFFE SVID for an OIDC token |
| `POST` | `/authsec/spire/oidc/issue/jwt-svid` | JWT+Admin | Issue a JWT-SVID |
| `POST` | `/authsec/spire/oidc/exchange/cloud` | JWT | Generic cloud token exchange |
| `POST` | `/authsec/spire/oidc/exchange/aws` | JWT | Exchange for AWS STS credentials |
| `POST` | `/authsec/spire/oidc/exchange/azure` | JWT | Exchange for Azure AD token |
| `POST` | `/authsec/spire/oidc/exchange/gcp` | JWT | Exchange for GCP access token |

#### Policy Engine

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `POST` | `/authsec/spire/policy` | JWT+Admin | Create a policy |
| `GET` | `/authsec/spire/policy` | JWT | List policies |
| `GET` | `/authsec/spire/policy/:id` | JWT | Get a policy |
| `PUT` | `/authsec/spire/policy/:id` | JWT+Admin | Update a policy |
| `DELETE` | `/authsec/spire/policy/:id` | JWT+Admin | Delete a policy |
| `POST` | `/authsec/spire/policy/evaluate` | JWT | Evaluate a policy (single) |
| `POST` | `/authsec/spire/policy/batch-evaluate` | JWT | Evaluate multiple policies in batch |
| `POST` | `/authsec/spire/policy/test` | JWT | Dry-run a policy without persisting |

#### Role Bindings

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `POST` | `/authsec/spire/roles/bind` | JWT+Admin | Bind a role to a subject |
| `POST` | `/authsec/spire/roles/unbind` | JWT+Admin | Remove a role binding |
| `GET` | `/authsec/spire/roles/bindings` | JWT | List role bindings |

#### Audit

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/authsec/spire/audit/logs` | JWT+Admin | Query audit log entries |
| `GET` | `/authsec/spire/audit/logs/export` | JWT+Admin | Export audit logs |

---

### Migration Management (`/authsec/migration`)

Reports master database migration status. Requires JWT and the workspace `owner` or `admin` role. Migrations run at startup; there is no route that runs them.

Per-workspace databases do not exist.

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/authsec/migration/migrations/master/status` | Get master DB migration status |

---

### Well-Known Endpoints

Required at the root path by RFC 8414 / OIDC discovery. These cannot be moved.

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/.well-known/oauth-authorization-server` | OAuth authorization server metadata |
| `GET` | `/.well-known/openid-configuration` | OIDC discovery document |

OAuth signing keys are exposed at `/oauth/jwks`.

### Metrics

Prometheus metrics are not public. With neither variable below set, they are not exposed.

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/authsec/metrics` | On the main port when `METRICS_TOKEN` is set; needs `Authorization: Bearer <METRICS_TOKEN>` |
| `GET` | `/metrics`, `/authsec/metrics` | On a separate listener at `METRICS_ADDR` when it is set |

---

## Authentication & Middleware

All routes with **JWT** authentication use `AuthMiddleware` from `middlewares/auth.go`. The middleware:

1. Extracts the `Authorization: Bearer <token>` header.
2. Validates the JWT signature against the configured `JWT_DEF_SECRET` / `JWT_SDK_SECRET`.
3. Accepts tokens with issuer `authsec-ai/auth-manager`, `authsec-ai/user-flow` or `AUTH_EXPECT_ISS`.
4. Sets claims into the gin context (`user_id`, `workspace_id`, deprecated mirror `tenant_id`, `project_id`, `client_id`, `email`, `roles`, `scopes`).

Routes marked **JWT+Tenant** additionally pass through `ValidateWorkspaceFromToken()`. During Phase 5, `workspace_id` is canonical and `tenant_id` is a deprecated mirror kept for existing callers until Phase 8.

Routes marked **JWT+Admin** also require the workspace `owner` or `admin` role (`RequireWorkspaceRole("owner", "admin")`).

Permission-gated routes (e.g. `external-service:create`) use `Require(resource, action)` which performs a live RBAC check against the master database.

---

## Database Configuration

AuthSec uses a single **master PostgreSQL database** for all operations.

Configured via `DB_*` environment variables. Holds:

- Admin users, workspaces
- Platform RBAC tables (`roles`, `permissions`, `role_bindings`, …)
- WebAuthn sessions
- Audit log
- All end-user records, OIDC identities, client registrations, MFA state

There are no per-tenant databases. authsec never creates or connects to a `tenant_<uuid>` database.

### Migrations

Master DB migrations run automatically at startup (unless `SKIP_MIGRATIONS=true`). SQL files live under:

```text
migrations/
├── master/          – master DB schema (applied at boot, in number order)
│   ├── 001_bootstrap.sql
│   ├── 002_agent_discovery.sql
│   └── ...          – NNN_*.sql
├── deltas/          – not applied by the runner
└── contract/        – not applied by the runner
```

The runner (`internal/migration/runner.go`) tracks applied migrations in `migration_logs` (master DB), supports retry logic (3 attempts per file), and handles dollar-quoted PostgreSQL functions safely.

The `/authsec/migration` API only reports status — see [Migration Management](#migration-management-authsecmigration).

---

## Internal Package Layout

```text
authsec/
├── cmd/main.go               – entry point, initialises all components
├── config/                   – configuration, DB connections, Vault, WebAuthn setup
├── controllers/              – HTTP handlers organised by concern
│   ├── admin/                – admin-facing handlers (auth, tenants, RBAC, migration, …)
│   │   ├── admin_auth_controller.go
│   │   ├── admin_user_controller.go
│   │   ├── migration_controller.go
│   │   ├── permission_controller.go
│   │   ├── roles_scoped_bindings_controller.go
│   │   └── ...
│   ├── enduser/              – end-user self-service handlers
│   │   ├── enduser_auth_controller.go
│   │   ├── enduser_controller.go
│   │   ├── totp_controller.go
│   │   └── ...
│   ├── platform/             – cross-cutting / platform handlers
│   │   ├── authmgr_controller.go
│   │   ├── extsvc_controller.go
│   │   ├── hmgr_controller.go
│   │   ├── oocmgr_controller.go
│   │   └── ...
│   └── shared/               – shared helpers, health, AD/Entra sync
│       ├── health_controller.go
│       ├── ad_controller.go
│       └── entra_controller.go
├── handlers/                 – WebAuthn/FIDO2 handlers
│   ├── webauthn_handler.go
│   ├── admin_webauthn_handler.go
│   ├── enduser_webauthn_handler.go
│   ├── totp_handler.go
│   └── sms_handler.go
├── internal/
│   ├── authmgr/
│   │   ├── models/rbac.go    – GORM models for RBAC tables
│   │   └── repo/rbac_repository.go
│   ├── hydra/models/         – Hydra client / SAML models
│   ├── migration/            – migration runner, models, DB utilities
│   │   ├── runner.go         – versioned SQL runner with retry + migration_logs
│   │   ├── models.go
│   │   └── db_utils.go       – AutoMigrateMigrationLogs
│   ├── oocmgr/               – OIDC config manager repository + services
│   ├── session/              – WebAuthn PostgreSQL session store
│   ├── vault/                – HashiCorp Vault client interface + implementation
│   └── clients/icp/          – ICP PKI client
├── migrations/               – SQL migration files (master; deltas and contract are not applied)
├── middlewares/              – CORS, JWT auth, rate limiting
├── models/                   – shared GORM models
├── monitoring/               – Prometheus metrics, audit log, structured logging
├── repository/               – shared repositories (MFA, clients RBAC, extsvc)
├── routes/routes.go          – central route registration (IGA routes in routes/iga_routes.go)
├── scripts/                  – utility scripts (endpoint tests, agent demos)
├── services/                 – business logic services
└── tests/
    ├── unit/                 – unit tests (no DB required)
    └── integration/          – integration tests (need IGA_TEST_DSN, or the `integration` build tag)
```

---

## Background Workers

Goroutines started at boot include:

| Worker | Interval | Purpose |
| --- | --- | --- |
| Audit governance | Daily / hourly | Chain anchors, retention purge per workspace and record class (sparing legal holds), operator baseline, replay of audit write failures |
| System metrics | 30 seconds | Updates Prometheus system gauges (goroutines, memory, …) |
| PKI retry worker | 5 minutes | Retries failed ICP/PKI provisioning operations |
| WebAuthn session GC | At startup | Cleans expired WebAuthn challenge sessions |

---

## Building & Running

### Build

```bash
go build -o authsec ./cmd/
```

### Docker

Images are built from the repository's `Dockerfile`. A minimal equivalent:

```dockerfile
FROM golang:1.25-alpine AS builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go build -o authsec ./cmd/

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata
WORKDIR /app
COPY --from=builder /app/authsec .
EXPOSE 7468
CMD ["./authsec"]
```

### Health check

```bash
curl http://localhost:7468/authsec/uflow/health
```

Expected response (trimmed; it answers 503 when a check fails):

```json
{"status": "healthy", "timestamp": "...", "version": "...", "checks": {"database": {...}, "redis_cache": {...}, "vault": {...}, "system": {...}, "metrics": {...}}}
```

`/authsec/healthz` (liveness) and `/authsec/readyz` (database ping) are lighter probes.

---

## Contributing

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for the full guide.

Quick checklist before opening a PR:

1. `go vet ./...` passes
2. `go test -short ./tests/unit/` passes
3. Add the `run-integration` label on the PR if your change touches DB logic or auth flows
4. Keep PRs focused — one feature or fix per PR

For significant changes, open an issue first to discuss the approach.

---

## License

Apache License 2.0 — see [LICENSE](LICENSE) for the full text.
Version 3.0.0
