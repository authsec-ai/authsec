# Flow: SCIM Provisioning

> SCIM 2.0 user and group provisioning from an enterprise IdP (Okta, Azure AD, etc.)
> into an AuthSec workspace. Users and groups are pushed by the IdP; AuthSec syncs them.
>
> **Status (checked 2026-12-22 against authsec-staging 87e3ee00):** served per connection at
> `/authsec/uflow/scim/v2/c/:scim_connection_id/*` (`routes/routes.go:1229`).

## What SCIM does here

SCIM is **not** used for authentication — it's the provisioning channel. An enterprise
IdP uses SCIM to keep AuthSec's `users` and `groups` tables in sync with the corporate
directory. This means:
- New employees are auto-provisioned as workspace members.
- Departing employees are deprovisioned (user row deleted, workspace membership marked `left`).
- Group memberships stay in sync (for group-based RBAC role bindings).

## Tables

| Table | Purpose |
|---|---|
| `scim_connections` | One per IdP connection (a workspace may have several): `token_hash`, the previous token during rotation, `status`, default client/project |
| `scim_events` | Log of every SCIM operation (create/update/delete user/group), written by `middlewares.SCIMEventLogger` |

`sync_configurations` and `sync_runs` belong to AD/Entra directory sync
(`controllers/admin/admin_sync_controller.go`), not to SCIM.

## Endpoints (`controllers/platform/scim_controller.go`)

AuthSec exposes the SCIM 2.0 server-side endpoints per connection at
`/authsec/uflow/scim/v2/c/:scim_connection_id/`; the table abbreviates that prefix to `/scim/v2/`:

| Endpoint | Operation |
|---|---|
| `GET /scim/v2/Users` | List users |
| `POST /scim/v2/Users` | Provision user |
| `GET /scim/v2/Users/:id` | Get user |
| `PUT /scim/v2/Users/:id` | Replace user |
| `PATCH /scim/v2/Users/:id` | Update user |
| `DELETE /scim/v2/Users/:id` | Deprovision user |
| `GET /scim/v2/Groups` | List groups |
| `POST /scim/v2/Groups` | Create group |
| `GET /scim/v2/Groups/:id` | Get group |
| `PUT /scim/v2/Groups/:id` | Replace group |
| `PATCH /scim/v2/Groups/:id` | Update group (members) |
| `DELETE /scim/v2/Groups/:id` | Delete group |

Authentication: the IdP presents a `Bearer <token>` — `middlewares.SCIMConnectionAuth` loads the
connection named in the path and checks the token against `scim_connections.token_hash`.
Connections are minted, rotated and revoked at `/authsec/scim-connections`.

## User provisioning lifecycle

1. IdP `POST /scim/v2/Users` → AuthSec creates `users` row + `workspace_memberships` row.
2. `externalId` is stored on the user (`external_id`).
3. IdP `DELETE /scim/v2/Users/:id` → `users` row deleted (no soft-delete column), `workspace_memberships` marked
   `left`. The handler does not revoke sessions or tokens.

## Group → RBAC integration

SCIM groups sync into `groups` and `user_groups`. These groups can then be used in
`role_bindings` (`subject_type='group'`). When a user's group memberships change via
SCIM, their effective RBAC scopes change automatically on next scope resolution.

## When you're building

- **New SCIM attribute mapping?** Edit the `SCIMController` attribute parser.
- **New IdP integration?** SCIM is IdP-agnostic; test with the standard SCIM 2.0 test suite.
- **Debugging a missed sync?** Check `scim_events` (per-operation log). SCIM operations are
  logged even when AuthSec side-effects fail.

## Related

`primitives/rbac-scopes.md` (groups in role_bindings), `primitives/identity-principals.md`
(user identity lifecycle), `primitives/schema.md` (scim_* tables).
