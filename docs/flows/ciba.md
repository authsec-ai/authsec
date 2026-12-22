# Flow: CIBA (Client-Initiated Backchannel Authentication)

> Headless / server-to-server initiated login. The client initiates authentication
> on behalf of a user (by `login_hint` / email); the user approves via push notification
> or TOTP out-of-band; the client polls for the token.
> `POST /oauth/bc-authorize` and the ciba grant need `XAA_CIBA=true` (`config/config.go:419`);
> without it they answer `unsupported_grant_type`.

## When to use

CIBA is for scenarios where the client cannot redirect a browser — voice assistants,
CLI tools, server processes that need to authenticate a user without a browser redirect.

## Two implementations

AuthSec has two CIBA implementations:

| | `TenantCIBAAuthService` (workspace-plane) | `CIBAAuthService` (legacy) |
|---|---|---|
| Table | `workspace_ciba_auth_requests` | `ciba_auth_requests` |
| Token issued | Native (`NativeIssuer.Issue`, 1 h) when `XAA_CIBA=true`; otherwise HMAC (24 h) | HMAC (`TokenService.GenerateCIBAToken`) |
| Activated by | always at `/authsec/uflow/auth/workspace/ciba/*`; `/oauth/bc-authorize` needs `XAA_CIBA=true` | deprecated; responses carry `Sunset: 2026-12-31` |
| BC-authorize endpoint | `POST /oauth/bc-authorize` (also `POST /authsec/uflow/auth/workspace/ciba/initiate`) | `POST /authsec/uflow/auth/ciba/initiate` |

The workspace-plane (`TenantCIBAAuthService`) is the current, native path.

## Step 1: Backchannel authorization request

```
POST /oauth/bc-authorize
  client_id=<client_id>   + credentials
  login_hint=<user_email>
  scope=<requested scopes>
  binding_message=<human-readable context>    (optional)
  resource=<resource_server_uri>
```

Handler: `OAuthASController.BackchannelAuthorize` (`controllers/platform/oauth_as_controller.go`).

Processing:
1. Authenticate client (`AuthenticateClient`).
2. Validate `login_hint` → look up user by email.
3. Validate RS + client registration.
4. Generate `auth_req_id` (random 32-byte base64 URL).
5. Insert `workspace_ciba_auth_requests` row (`status='pending'`, `expires_at = now+5m`), bound to the
   client and the resource server (`resource_server_id`, migration 114).
6. Send push notification to user's device (via `PushNotificationService`).
7. Return:
   ```json
   { "auth_req_id": "<token>", "expires_in": 300, "interval": 5 }
   ```

## Step 2: User approves

User receives push notification, opens the AuthSec mobile/web app, approves the request
(`POST /authsec/uflow/auth/workspace/ciba/respond`, authenticated as the user).
This updates `workspace_ciba_auth_requests.status = 'approved'` (or `'denied'`).

## Step 3: Client polls for token

```
POST /oauth/token
  grant_type=urn:openid:params:grant-type:ciba
  client_id=<client_id>   + credentials
  auth_req_id=<auth_req_id>
```

Handler: `tokenCIBAGrant`.

1. Authenticate client.
2. Look up `workspace_ciba_auth_requests` by `auth_req_id`:
   - started by another client or for another resource server → return `invalid_grant`.
   - past `expires_at` → return `expired_token`.
   - `status='pending'` → return `authorization_pending` (poll again after `interval` seconds).
   - `status='denied'` → return `access_denied`.
   - `status='approved'` → continue.
3. Resolve user + workspace from the request row.
4. Resolve RS + scopes (RBAC re-checked at issuance).
5. Mark request `consumed` (atomic `approved → consumed`, so only one poll mints).
6. Mint native token: `NativeIssuer.Issue(ctx, NativeClaims{Family:"ciba", SubjectType:"user", ...})`:
   - `sub` = user UUID
   - `client_id` = the polling client (no `act` claim is set)
   - `tf` = `"ciba"`
7. Return token response.

## Token claims (CIBA access token)

```json
{
  "iss": "<OAuthBaseURL>",
  "sub": "<user_uuid>",
  "aud": ["<resource_server_uri>"],
  "scope": "tool:invoke",
  "client_id": "<client_id>",
  "jti": "<uuid>",
  "iat": 1234567890,
  "exp": 1234567890,
  "tf": "ciba"
}
```

## When you're building

- **Enabling CIBA?** Set `XAA_CIBA=true` in the environment. `NewOAuthASController`
  wires `TenantCIBAAuthService` and `PushNotificationService` automatically.
- **Push notification integration?** `services/push_notification_service.go` sends through
  the Expo push service (`exp.host`); it reads no configuration.
- **Polling interval?** `pollingInterval` is 5 seconds (`services/workspace_ciba_service.go:46`).
  Faster polling is not rejected: no `slow_down` is returned.
- **RAR (Rich Authorization)?** Not wired for CIBA. `native_tokens.rar_id` exists
  (`migrations/master/001_bootstrap.sql:1854`), but the CIBA request table has no `rar_id`
  and CIBA issuance does not set it.

## Related

`primitives/token-engine.md` (native CIBA token issuance), `primitives/identity-principals.md`
(actor + subject model), `flows/xaa-idjag.md` (XAA is the cross-app extension of CIBA).
