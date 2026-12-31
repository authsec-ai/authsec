-- ============================================================================
-- 573: console sign-in with Google and Microsoft (AS-514..AS-518).
--
-- 1. oidc_states.redirect_uri: the exact redirect_uri a flow sent to the
--    provider at authorization. The token exchange sends the same value: a
--    flow started on the IGA console returns to <IGA_UI_ORIGIN>/sign-in/callback,
--    every other flow to the provider row's redirect_uri or the BASE_URL
--    default, decided once per request (the service no longer keeps the
--    request's host on a shared object).
--
-- 2. login_tickets.pending_identity: a provider identity (provider, subject,
--    email) a console sign-in verified that is not yet linked to the account.
--    The link (oidc_user_identities) is written only when the session is
--    issued after the second factor, never at the first factor.
--
-- Expand only. Idempotent. 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

ALTER TABLE public.oidc_states ADD COLUMN IF NOT EXISTS redirect_uri text;
COMMENT ON COLUMN public.oidc_states.redirect_uri IS
    'The redirect_uri sent to the provider at authorization; the token exchange sends the same value.';

ALTER TABLE public.login_tickets ADD COLUMN IF NOT EXISTS pending_identity jsonb;
COMMENT ON COLUMN public.login_tickets.pending_identity IS
    'A provider identity the first factor verified, linked to the account only when the session is issued after MFA.';
