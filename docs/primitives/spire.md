# SPIFFE / SPIRE — Workload Identity

> Read this before touching anything related to SPIFFE SVIDs, workload entries,
> SPIRE policies, JWT-SVID federation, or the SPIRE OIDC discovery endpoint.
> Files: `controllers/platform/spire_controller.go`,
> `controllers/platform/{spiffe_delegate,delegation_policy}_controller.go`,
> `services/spiffe_key_service.go`, `internal/spire/`.

## What SPIRE provides

| Credential type | How issued | How validated |
|---|---|---|
| **X.509-SVID** | SPIRE agent attests the workload, issues a short-lived X.509 cert with SPIFFE URI SAN | mTLS: peer verifies certificate chain against SPIRE trust bundle |
| **JWT-SVID** | SPIRE agent mints a JWT signed by the SPIRE server's OIDC key | RS256 via the issuer's JWKS (provider `jwks_uri` or OIDC discovery) |

A workload presents its **JWT-SVID** at `POST /oauth/token` as a `client_assertion`
to exchange it for a scoped native access token.

## Models (in `spire_controller.go`)

```go
type SpireWorkload struct {
    ID       uint   `gorm:"primaryKey"`
    SpiffeID string `gorm:"uniqueIndex"` // spiffe://trust-domain/workload-id
    Owner    string
}
// TableName: "spire_workloads"

type WorkloadEntry struct {
    ID          uuid.UUID
    WorkspaceID uuid.UUID        // workspace this entry belongs to
    SpiffeID    string           // spiffe://... URI
    ParentID    string           // SPIRE agent node entry
    Selectors   json.RawMessage  // k8s/unix/docker attestation selectors
    TTL         int              // default 3600
    Admin       bool
    Downstream  bool
    SpireEntryID *string         // SPIRE-side entry ID after SPIRE registration
}
// TableName: "spire_workload_entries" (workspace-owned, migration 120)

type SpireOIDCToken struct {
    JWTID     string `gorm:"uniqueIndex"` // jti
    Subject   string                      // spiffe:// URI
    SPIFFEID  string
    TokenType string
    Audience  string
    Scope     string
    ExpiresAt time.Time
    Revoked   bool
}
// TableName: "spire_oidc_tokens"
```

## `services/spiffe_key_service.go` — `SpiffeKeyService`

Singleton RSA key pair used to sign the RS256 JWT-SVIDs issued by the deprecated
delegate-SVID endpoint (below). Loaded via `GetSpiffeKeyService()`.

Key environment variables:
- `SPIFFE_OIDC_ISSUER` — must match `OIDCIssuer` in the SPIRE server config (defaults to
  `https://user-flow.authsec.dev`).
- `SPIFFE_JWKS_KEY_ID` — stable `kid` so SPIRE JWKS cache works correctly (defaults to
  `"authsec-spiffe-key-1"`).
- `SPIFFE_RSA_PRIVATE_KEY_B64` — base64 PEM private key; if set, loaded at boot instead of
  generating a new key.

The SPIFFE key is **not** in `/oauth/jwks`, which serves Hydra's keys plus the native keys
(`OAuthASService.FetchJWKS`). The delegate controller's own JWKS handler is not routed.

## SPIRE policy tables

The SPIRE policy engine (`spire_policies`, `spire_policy_rules`, `spire_policy_actions`,
`spire_policy_conditions`, `spire_policy_resources`, `spire_policy_subjects`) supports
fine-grained access control on SVID issuance. Managed via
`controllers/platform/spire_controller.go`.

SPIRE role bindings (`spire_role_bindings`) bind SPIFFE identities to roles within a
workspace for RBAC integration.

## Delegation policies

`controllers/platform/delegation_policy_controller.go` + `delegation_policies` table
(`/authsec/uflow/delegation-policies`): which roles may delegate trust to which AI agent
types within one workspace (`role_name`, `agent_type`, `allowed_permissions`,
`max_ttl_seconds`). The token-issuance PDP reads them as allow rules
(`internal/policy/simple_pdp.go`).

## SPIFFE delegate controller

`controllers/platform/spiffe_delegate_controller.go`: the deprecated
`POST /authsec/uflow/auth/enduser/delegate-svid` (Deprecation and `Sunset: 2026-12-31`
headers). It validates the caller's user JWT and issues an RS256 JWT-SVID
(`spiffe://<trust_domain>/user/<user_id>/agent/<agent_type>`) signed by `SpiffeKeyService`.
It mints no native access token.

## Production federation contract

As recorded in this doc (not verifiable from the repository), the production K3s cluster
does not run an AuthSec-managed SPIRE Server or Agent workload. Federated workload identity uses an external SPIFFE/SPIRE
issuer configured through AuthSec's workload identity provider and trusted issuer
records.

- The provider issuer and JWKS URL are the source of truth for validating external
  JWT-SVIDs.
- `SPIFFE_OIDC_ISSUER` must match the issuer used for AuthSec-signed SPIFFE tokens.
- `/oauth/jwks` publishes AuthSec's native and Hydra verification keys, not the SPIFFE
  key; an external provider's JWKS is validated through its provider configuration.
- If AuthSec later operates SPIRE inside production, add it explicitly to the K3s
  deployment contract and validate its trust bundle, persistence, and rollout.

## When you're building

- **Registering a new workload?** Only with `ENABLE_EMBEDDED_SPIRE=true`:
  `POST /authsec/spire/registry/workloads` creates a `spire_workloads` row and, when a SPIRE
  entry client is configured, the SPIRE entry (see `flows/spiffe-workload.md`).
- **JWT-SVID → access token exchange?** Entry point is `/oauth/token` with the SVID as
  `client_assertion`; see `flows/spiffe-workload.md` for the full path.
- **Adding a SPIRE OIDC field?** Edit `SpiffeKeyService` (key management). `/oauth/jwks`
  (`OAuthASService.FetchJWKS`) does not carry the SPIFFE key.
- **SPIRE audit logs** are in `spire_audit_logs` (separate from `audit_events`); served
  by `SpireController`, not `LogsController`.
- **Never** use the SPIFFE key to sign native access tokens — it's a distinct key with
  its own `kid` (`authsec-spiffe-key-1`). Native tokens use `NativeKeyManager`.

## Related

`primitives/token-engine.md` (native key vs SPIFFE key, JWKS union), `flows/spiffe-workload.md`
(full SVID → access token flow), `primitives/identity-principals.md` (workload as a principal).
