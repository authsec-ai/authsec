# Flow: M2M (client_credentials)

> Machine-to-machine. A Service Account calls `/oauth/token` with its credentials
> and gets a native access token scoped to a Resource Server.
> Read `primitives/token-engine.md` and `primitives/identity-principals.md` first.

## The path

```
POST /oauth/token
  grant_type=client_credentials
  client_id=<sa_client_id>   (or Basic auth header)
  client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer   (private_key_jwt)
  client_assertion=<signed JWT>
  resource=<resource_server_uri>
  scope=<requested scopes>
```

**Nothing touches Hydra.** The entire grant runs natively inside AuthSec. It needs
`XAA_M2M=true`; otherwise it answers `unsupported_grant_type`.

## Step-by-step (`tokenClientCredentialsGrant`)

`controllers/platform/oauth_as_controller.go` → `tokenClientCredentialsGrant`

1. **Authenticate client** — `services.AuthenticateClient(ctx, db, r, tokenEndpoint)`:
   - `private_key_jwt` (`client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer`):
     extract `client_id` from assertion, look up `oauth_client_jwks`, verify RS256/ES256 sig,
     check `aud=tokenEndpoint`, `exp`, replay via `client_assertion_replay_cache`.
   - `client_secret_basic`: Basic auth header → `oauth_client_secrets` row → bcrypt compare.
   - SPIFFE JWT-SVID assertion (`urn:authsec:params:oauth:client-assertion-type:spiffe-svid`):
     verify SVID against SPIRE JWKS, map `sub` (SPIFFE ID) → `service_accounts.spiffe_id`
     → client.

2. **Resolve service account** — the `service_accounts` row linked to the authenticated
   client; it must exist and be `active`.

3. **Resolve RS** — look up `resource_servers` by `resource_uri` (`resource` param; when
   omitted, inferred if the client has exactly one resource server).

4. **Registration gate** — the client's registration for the RS must be `approved`,
   else `access_denied`.

5. **Resolve scopes** — `ScopeResolver.ResolvePrincipalEffectiveScopes`:
   `requested ∩ RS.scopes_supported ∩ SA_effective_scopes`. Fail-closed; no access-bearing
   scope → `access_denied`.

6. **PDP** — `evalPDP` in shadow or enforce mode (`POLICY_ENGINE_MODE`, default `enforce`).

7. **Mint** — `NativeIssuer.Issue(ctx, NativeClaims{Family:"m2m", ...})`, TTL 1 h:
   - `sub` = service_account.id, `SubjectType="service_account"`
   - `aud` = RS.resource_uri
   - `tf` = `"m2m"` (token family claim)
   - No `act` claim (no delegation)
   - Inserted into `native_tokens` atomically.

8. **Response**: standard OAuth2 JSON (`access_token`, `token_type`, `expires_in`, `scope`).
   No `refresh_token` (native tokens are non-refreshable).

## Token claims

```json
{
  "iss": "<OAuthBaseURL>",
  "sub": "<service_account_uuid>",
  "aud": ["<resource_server_uri>"],
  "scope": "tool:invoke list:resources",
  "client_id": "<sa_client_id>",
  "jti": "<uuid>",
  "iat": 1234567890,
  "exp": 1234567890,
  "tf": "m2m"
}
```

## Preconditions for success

1. An active service account in `service_accounts` is linked to the client.
2. The client's registration for the RS is `approved`.
3. Client has at least one auth method in `oauth_client_secrets` (or `oauth_client_jwks`).
4. RS has `scopes_supported` populated.
5. SA has a `role_bindings` row → role → permission → scope mapping.

The client's registered `grant_types` are not checked for this grant.

## Validation / introspect

Later, when the RS receives the access token: `POST /oauth/introspect`.
Classifier sees `kid` starts with `native:` → `FamilyNative` → local verify (RS256, `NativeKeyManager.PublicJWKS()`) → check `revoked_tokens` → return active introspect response.

## When you're building

- **New auth method for M2M?** Add to `AuthenticateClient` in `services/client_auth.go` + a
  new `allowed_token_endpoint_auth_methods` value.
- **New token claim for M2M?** Add to `NativeClaims` struct + `NativeIssuer.Issue`.
- **New workspace-specific SA constraint?** Add the check in `tokenClientCredentialsGrant`
  before `Issue`. Don't add it in the issuer — policy logic belongs in the grant handler.

## Related

`primitives/token-engine.md`, `primitives/rbac-scopes.md`, `primitives/identity-principals.md`.
