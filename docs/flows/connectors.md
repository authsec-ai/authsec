# Flow: Connectors — identity-aware outbound action broker

> **Status (checked 2026-12-22 against authsec-staging 87e3ee00):** both planes are served (`routes/routes.go:1438`, `:2161`); typed actions have adapters for Slack, GitHub, Google, HubSpot, Notion and Jira (the last four are not yet tried against a live account) (`internal/connectoradapters/`; GitHub via OAuth or GitHub App installation tokens).

> AuthSec is an outbound **action broker** for AI agents. A caller authenticates,
> names a connector + a typed action, and AuthSec — after authorizing on
> Principal + Actor + assignments — injects the credential server-side, performs
> the allowlisted provider call, and returns only the redacted result. **The
> caller never receives the credential.**
> Read `primitives/token-engine.md` and `flows/xaa-idjag.md` first.

## The model

| Noun | What it is | Table |
|---|---|---|
| **Provider** | catalog entry (Google, HubSpot, Mixpanel) | `connector_providers` |
| **Connector** | a workspace's configured instance of a Provider | `connectors` |
| **Connection** | a credential binding (workspace- or user-scoped) + lifecycle | `connector_connections` |
| **Action** | the only invocable unit; a typed provider call | `connector_actions` |
| **Assignment** | which client may use which connector + action | `connector_assignments` |

## Two planes

- **Control plane** `/authsec/connectors/*` — interactive admin session
  (`AuthMiddleware` + `Require("connector", …)`). CRUD, non-secret `/config`,
  connection management, assignments. **No credential-vending route.**
- **Data plane** `/broker/connectors/*` (and `/broker/mcp/*`, the same actions as MCP tools) — runtime. The caller presents a native
  AuthSec access token whose audience is the **workspace Connector Broker RS**.
  The broker controller verifies the token itself (no standard auth middleware)
  via the shared `services.VerifyProtectedResourceToken` and runs the policy
  chain.

## Actions

| Provider | Actions |
|---|---|
| Slack | `postMessage` |
| GitHub | `createIssue`, `listCommits` |
| Google | `sendEmail` (one recipient), `createEvent`, `listEvents` |
| HubSpot | `getContact`, `createContact` |
| Notion | `search`, `createPage` |
| Jira | `listSites`, `searchIssues`, `createIssue` (both take a `cloud_id` from `listSites`) |

An assignment without an action key covers every action of the provider, those
added later too. Name the action, and bound its input with `input_constraints`
(for example `{"to": {"glob": "*@example.com"}}` on `sendEmail`).

## Retries and limits

- **`Idempotency-Key`** (optional, 1 to 255 visible ASCII characters) on an action
  that writes: the action runs once per key. A repeat within 24 hours gets the
  first answer with `Idempotent-Replayed: true`, and the provider is not called.
  The key belongs to the client, the subject, the connector and the action.
  A read, and that includes a search, takes no notice of it and runs again.
  - `422`: the key was used with another input.
  - `409`: an earlier call with the key has no recorded outcome. It is still
    running, or its process died. Check at the provider before using a new key.
  - A refusal releases the key: a provider 4xx other than 408, a Slack `ok: false` whose error
    means nothing was posted, or input the adapter refuses before sending
    (`400`). A 5xx, a lost connection or any other error does not, because the
    provider may have acted: the repeat gets the same answer.
  - A repeat of a finished call is answered also when the connection has been
    revoked since or the limit is used up. It still needs a valid token and the
    assignment.
- **Limit**: 120 actions a minute per client and connector, over all replicas
  (`CONNECTOR_ACTIONS_PER_MINUTE`, `0` for none). Above it: `429` with `Retry-After`.
- A provider's own `Retry-After` is passed on as `result.retry_after`.
- `services/connector_call_guard.go`; tables `connector_call_result` (holds the
  provider's answers, up to 256 KiB each) and `connector_call_window`.

## The Connector Broker Resource Server

One AuthSec-managed RS **per workspace** (`EnsureBrokerResourceServer`):
`application_type='connector_broker'`, `managed=true`, resource_uri
`authsec://broker/connectors/{workspace_id}`. It is the **audience** for every
runtime token (RFC 8707). Connectors are resources *beneath* the broker — they
are not individual `resource_servers`.

## Runtime authorization chain (data plane)

```
native AuthSec token (aud = workspace Connector Broker RS)
  → tokens.Classify → native kid (HMAC authsec-api / Hydra-opaque rejected)
  → load candidate RS by token aud; require managed + connector_broker type
  → services.VerifyProtectedResourceToken(token, kid, rs) → AuthContext
        signature → native_tokens row → revocation → AUDIENCE (re-checked)
        → client→RS registration approved → live RBAC scope re-resolution
  → connector enabled AND agent_accessible            (else 404, obscured)
  → connector_assignments allows (ClientID, connector, action)   (else 403)
  → matching Connection (user-bound by token.sub when delegated; else workspace)
  → refresh-under-lock → typed adapter injects credential → provider call
  → redacted result + action-audit
```

Authorization is on **Principal + Actor + assignments + resource binding** —
never on token provenance (`tf`) and never on a single auth method. `tf`/`act`
only tell the audit log how the caller arrived.

## Threat model

| Threat | Control |
|---|---|
| Credential exfiltration | No vending endpoint/SDK. `vault_path` is `json:"-"` — never serialized. Secrets live only in Vault + broker-side. |
| Confused deputy / token redirect | Runtime tokens must be `aud`-bound to the broker RS (RFC 8707); the verifier re-checks `native_tokens.aud == rs.resource_uri`. A token minted for another resource is rejected. |
| SSRF / arbitrary egress | Typed actions only — adapter-fixed endpoint + method; no caller-supplied URL. There is no separate network egress allowlist. |
| Over-privilege | Per-(client, connector, action) assignments + action-required scopes + RBAC. |
| Replay | Existing ID-JAG one-shot replay cache preserved; the broker is a consumer, not an issuer. |
| Disabled/revoked still works | Policy chain checks `enabled` + Connection status; disabled connector / revoked connection → fail closed. `/config` 404s when disabled. |
| Vault path / secret leakage | `vault_path` stripped from all JSON; no `Credentials()` method on the manager. |
| Audit gaps | Every action execution (allow + deny) writes an audit event and a `connector_action_audit` row (best-effort). |

## When you're building

- **New consumer of a native token?** Call `services.VerifyProtectedResourceToken`
  — never re-implement the chain, never route a native kid to Hydra.
- **New connector runtime path?** It must accept only broker-audience tokens and
  run the full policy chain; fail closed (404/403, obscured) on any gap.
- **Never** add an endpoint or SDK method that returns a provider credential.

## Related

`primitives/token-engine.md` (native families, kid, the one rule),
`flows/xaa-idjag.md` (P4: agent-on-behalf-of-user token to the broker),
`internal/tokens/principal.go` (Principal + Actor), RFC 8707 (resource
indicators / audience binding).
