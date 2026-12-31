# Identity Provider Secret Storage

> **Status (checked 2026-12-22 against authsec-staging 87e3ee00):** the dual-track model below is what the code does.
> Built: pointers on `identity_providers` (`migrations/master/001_bootstrap.sql`), resolvers in `services/identity_provider_service.go:843-877`, AES-encrypted sync secrets (`controllers/admin/sync_config_controller.go:100-120`), OIDC secrets in Vault, hashed SCIM tokens.
> Not built: the unified secret backend (`secret_ref`) under "Future direction".

The workspace-owned `identity_providers` row holds no secrets, only pointers
(`oidc_provider_id`, `saml_provider_id`, `config_ref`). Everything else — SAML
certificates, OIDC client secrets, AD service-account passwords — lives outside
that row. This file documents what those pointers reference and the contract
callers must follow when reading or writing provider configuration.

## Resolution rules per `provider_type`

| `provider_type` | Pointer | Resolved by |
|---|---|---|
| `saml` | `saml_provider_id` → `saml_providers.id` | `services.IdentityProviderService.ResolveSAMLConfig` |
| `ad`, `entra` | `config_ref` = `sync_configurations.id` (UUID stringified) | `services.IdentityProviderService.ResolveSyncConfig` |
| `oidc` | `oidc_provider_id` → `oidc_providers.id` | `services.IdentityProviderService.ResolveOIDCConfig` |
| `scim` | `config_ref` = `scim_connections.id` (UUID stringified) | direct lookup |

`provider_type` is limited to these five values (`identity_providers_type_chk`).

The IDP row is the **product handle** — what the operator sees in the UI,
what controls whether the provider is enabled or disabled. The legacy
provider-specific tables stay as the **secret stores** for the lifetime of
the transition.

## Secrets

Each downstream table follows its own secret-handling convention:

### `saml_providers`

- `certificate` (text) — IdP signing certificate, PEM-encoded, public. Safe
  to store plaintext.
- No client secret field. SAML uses X.509 cert validation, not bearer
  secrets.

### `sync_configurations`

- `ad_password` (text) — service-account password for LDAP bind.
- `entra_client_secret` (text) — Microsoft Graph API secret.

Both are encrypted with `utils.Encrypt` / decrypted with `utils.Decrypt`
(AES-256-GCM; the key is `SYNC_CONFIG_ENCRYPTION_KEY`, padded or cut to 32 bytes,
with a built-in default when it is unset — `utils/encryption.go`). The columns are in
`001_bootstrap.sql`; the encryption is application-layer.

### `oidc_providers`

- `client_secret_vault_path` (text) — Vault KV2 path; workspace providers use
  `kv/data/idp/workspace/<workspace_id>/oidc/<provider>` (`config.WorkspaceIDPSecretPath`).
- Resolved at runtime via `GetSecretFromVault(path)` (`services/oidc_service.go`). Requires
  Vault to be configured (`config.InitVault`).

### `scim_connections`

- `token_hash` (text) — SHA-256 hex digest of the bearer token. The
  plaintext token is shown exactly once at mint time
  (`POST /authsec/scim-connections`). There is no recovery path — if the
  token is lost, mint a new connection and revoke the old one.

## Decision: AES-encrypted column + Vault dual-track

After auditing, no migration to a unified secret backend is being scheduled.
The reasoning:

1. **SAML** has no secrets — keep certs in `saml_providers.certificate`.
2. **AD / Entra** sync secrets stay AES-encrypted in `sync_configurations`.
   The encryption key (`SYNC_CONFIG_ENCRYPTION_KEY`) is the existing operational
   contract; changing it would force a re-encryption pass across the fleet
   for no security gain.
3. **OIDC** secrets stay in Vault under the existing `client_secret_vault_path`.
   Vault is already in the local-k8s stack and is the right tool for shared
   client secrets that need rotation.
4. **SCIM** tokens stay hashed — there is no recovery scenario where the
   plaintext is needed after mint, so the hash is sufficient.

This is the same model the codebase already implements. The IDP table just
adds the workspace boundary and on/off status on top — it deliberately does
**not** introduce a new secret-handling pattern.

## Future direction

If we move to a unified secret backend later, the migration path is:

1. Add a `secret_ref` column to `identity_providers` (in addition to
   `config_ref`).
2. Write a one-shot tool that walks each IDP row, reads the secret from its
   current home, writes it to the new backend, and populates `secret_ref`.
3. Switch reads to consult `secret_ref` when set, falling back to the legacy
   path.

For now these pointers are all there is, and the legacy tables remain the
source of truth for both secrets and non-secret config.

## Implementation checklist for new IDP types

When adding a new `provider_type`:

1. Decide where the config (including secrets) lives — Vault, a new table,
   or an extension of `sync_configurations`.
2. Add a `Resolve<Type>Config(idp, dest)` method on
   `IdentityProviderService` mirroring the SAML/sync helpers.
3. Update the type-constant block at the top of
   [models/identity_provider.go](../models/identity_provider.go).
4. Add the constant to the `identity_providers_type_chk` CHECK constraint in
   `001_bootstrap.sql` and in a numbered migration for existing databases.
5. Add a row to the table above.
