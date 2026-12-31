# Flow: Device Auth & Voice Auth

> Device flow: for devices without a browser (OAuth 2.0 Device Authorization Grant,
> RFC 8628). Voice auth: a voice assistant signs a user in with a spoken one-time code.
>
> **Status (checked 2026-12-22 against authsec-staging 87e3ee00):** both are served under
> `/authsec/uflow/auth/device/*` and `/authsec/uflow/auth/voice/*` (`routes/routes.go:894`, `:911`);
> both mint 24 h HMAC tokens. `/oauth/token` has no device-code grant.

## Device Flow (RFC 8628)

### Step 1: Device authorization request

```
POST /authsec/uflow/auth/device/code      (JSON body)
  client_id=<client_id>
  workspace_domain=<workspace domain>
  scopes=[<requested scopes>]
```

Returns:
```json
{
  "device_code": "<opaque>",
  "user_code": "XKCD-4321",
  "verification_uri": "https://app.authsec.ai/activate",
  "verification_uri_complete": "https://app.authsec.ai/activate?user_code=XKCD-4321",
  "expires_in": 300,
  "interval": 5
}
```

State stored in `device_codes` table.

### Step 2: User activation

User opens `verification_uri` in a browser (`DEVICE_VERIFICATION_URI`, default
`https://app.authsec.ai/activate`), enters the `user_code` (or scans QR), and signs in.
Approval arrives on `POST /authsec/uflow/auth/device/authorize` (signed-in session) or
`/authorize-oidc` (OIDC code); voice and TOTP approval routes also exist
(`/auth/voice/device-approve`, `/auth/totp/device-approve`). The device code is marked
`status='authorized'` (or `'denied'`).

Tables: `device_codes` (device authorization state), `workspace_device_tokens`
(workspace-plane scoped tokens), `device_tokens` (legacy).

### Step 3: Client polls

```
POST /authsec/uflow/auth/device/token      (JSON body)
  grant_type=urn:ietf:params:oauth:grant-type:device_code
  client_id=<client_id>
  device_code=<device_code>
```

Polling responses:
- `authorization_pending` — user hasn't completed yet; retry after `interval`.
- `slow_down` — client is polling faster than `interval` (5 s).
- `access_denied` — user denied.
- `expired_token` — device code expired (5-min default).
- 200 + token — user approved (HMAC token, 24 h, `TokenService.GenerateDeviceAuthToken`).

Handler: `services/device_auth_service.go` → `DeviceAuthService`.

## Voice Authentication

Voice auth (`services/voice_auth_service.go`) signs a user in to a voice assistant
(Alexa, Google, any platform string). There is no biometric voice matching.

1. **Initiate**: the assistant's backend, authenticated as an OAuth client, calls
   `POST /authsec/uflow/auth/voice/initiate`. A `voice_sessions` row is created with a
   4-digit OTP (3-minute expiry) that the assistant reads out.
2. **Verify**: `POST /auth/voice/verify` with the session token and OTP (at most 5 attempts).
   If the voice user is already linked (`voice_identity_links`), a 24 h token is issued and
   the session is marked `verified`. Otherwise a device code is started and the user
   finishes in a browser (device flow above).
3. **Linking**: a signed-in user links or unlinks a voice-platform user id with
   `POST /auth/voice/link` and `/unlink`.

Tables: `voice_sessions` (OTP sessions), `voice_identity_links` (user ↔ voice-platform user id).

## Related

`flows/oidc-login.md` (device flow user activation uses the standard OIDC login),
`primitives/oauth-as.md` (POST /oauth/token dispatch).
