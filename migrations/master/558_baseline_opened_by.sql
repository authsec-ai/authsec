-- ============================================================================
-- 558: agent_alert_baseline kind 'opened_by' -- who opened an administrator
-- role by signing in through an identity provider (AS-458,
-- services/agent_alert_federated_admin.go).
--
-- A caller that signs in with SAML or web identity has no AWS identity, and
-- the name AWS records for it can change on every sign-in. What AuthSec knows
-- of it is therefore kept on the role it opened: identity_id is the role's
-- cloud_identity, key the provider and the person, repository, service account
-- or identity pool.
--
-- Expand only: one more admitted value. Idempotent. 001_bootstrap.sql carries
-- the same block at its end.
-- ============================================================================

ALTER TABLE public.agent_alert_baseline DROP CONSTRAINT IF EXISTS agent_alert_baseline_kind_chk;
ALTER TABLE public.agent_alert_baseline ADD CONSTRAINT agent_alert_baseline_kind_chk
    CHECK (kind IN ('model', 'role', 'ip', 'region', 'hourly', 'denied', 'observed',
                    'action', 'resource', 'dest', 'ip_any', 'net', 'ua', 'key_net', 'key_ua', 'key_observed',
                    'xacct', 'passrole', 'opened_by'));
