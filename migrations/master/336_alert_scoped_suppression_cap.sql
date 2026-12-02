-- ============================================================================
-- 336: scoped alert suppressions and the cap for every rule (PR #114 review
-- §1.3, L2, AS-214).
--
-- agent_alert_suppression (166) named one identity. A suppression may now
-- instead name a SCOPE (identity_id NULL): a principal pattern (glob over the
-- role or user ARN), optionally narrowed by a session-name pattern, a
-- user-agent product and an OIDC provider. The two forms are exclusive: an
-- identity suppression has no scope fields, a scoped one has no identity.
-- That keeps a previous backend (rollback window) from widening a scoped
-- row: it matches suppressions by identity_id only, so it never matches a
-- scoped one.
--
-- Every detection may be suppressed with a scope, including the ones that
-- record a harmful outcome that succeeded (D1-D4, D7, R-SECRET-SWEEP,
-- R-XACCOUNT, R-MODEL-THEN-ACT, R-COGNITO-CHAIN); for those the service
-- requires a literal-account principal pattern plus one narrowing, a second
-- person (never break-glass) and at most 30 days. hit_count / last_hit_at
-- count the hits a suppression kept from delivery; the alerts are still
-- stored with suppressed_by set.
--
-- agent_alert gains:
--   over_cap_count  findings past the daily cap counted on this alert (the
--                   cap now applies to every rule: "N more")
--   automation      the automation the first cited record names (context)
--   automation_id   the automation declaration that lowered this alert
--
-- Expand only (a NOT NULL dropped, columns and indexes added, CHECKs that
-- hold for every existing row). Idempotent: safe to run again.
-- 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

ALTER TABLE public.agent_alert_suppression ALTER COLUMN identity_id DROP NOT NULL;
ALTER TABLE public.agent_alert_suppression
    ADD COLUMN IF NOT EXISTS principal_pattern    text        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS session_name_pattern text        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS user_agent_product   text        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS oidc_provider        text        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS hit_count            bigint      NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS last_hit_at          timestamptz;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.agent_alert_suppression'::regclass
                      AND conname = 'agent_alert_suppression_scope_chk') THEN
        ALTER TABLE public.agent_alert_suppression ADD CONSTRAINT agent_alert_suppression_scope_chk CHECK (
            (identity_id IS NOT NULL AND principal_pattern = '' AND session_name_pattern = ''
                 AND user_agent_product = '' AND oidc_provider = '')
            OR (identity_id IS NULL AND principal_pattern LIKE 'arn:%' AND instance_digest = ''));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.agent_alert_suppression'::regclass
                      AND conname = 'agent_alert_suppression_scope_len_chk') THEN
        ALTER TABLE public.agent_alert_suppression ADD CONSTRAINT agent_alert_suppression_scope_len_chk CHECK (
            length(principal_pattern) <= 512 AND length(session_name_pattern) <= 256
            AND length(user_agent_product) <= 64 AND length(oidc_provider) <= 256 AND hit_count >= 0);
    END IF;
END $$;

-- One request waiting and one suppression in force per scope.
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_alert_suppression_scope_proposed
    ON public.agent_alert_suppression (workspace_id, detection, principal_pattern, session_name_pattern, user_agent_product, oidc_provider)
    WHERE state = 'proposed' AND identity_id IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_alert_suppression_scope_active
    ON public.agent_alert_suppression (workspace_id, detection, principal_pattern, session_name_pattern, user_agent_product, oidc_provider)
    WHERE state = 'active' AND identity_id IS NULL;
-- The sink's lookup: the workspace's suppressions in force.
CREATE INDEX IF NOT EXISTS idx_agent_alert_suppression_active_ws
    ON public.agent_alert_suppression (workspace_id, ends_at) WHERE state = 'active';

ALTER TABLE public.agent_alert
    ADD COLUMN IF NOT EXISTS over_cap_count integer NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS automation     text    NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS automation_id  uuid;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.agent_alert'::regclass
                      AND conname = 'agent_alert_noise_chk') THEN
        ALTER TABLE public.agent_alert ADD CONSTRAINT agent_alert_noise_chk
            CHECK (over_cap_count >= 0 AND length(automation) <= 64);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.agent_alert'::regclass
                      AND conname = 'agent_alert_automation_id_fkey') THEN
        ALTER TABLE public.agent_alert ADD CONSTRAINT agent_alert_automation_id_fkey
            FOREIGN KEY (workspace_id, automation_id) REFERENCES public.agent_automation_identity (workspace_id, id);
    END IF;
END $$;
CREATE INDEX IF NOT EXISTS idx_agent_alert_automation_id
    ON public.agent_alert (workspace_id, automation_id) WHERE automation_id IS NOT NULL;
