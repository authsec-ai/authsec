-- ============================================================================
-- 335: declared automation identities (PR #114 review §1.3, L2, AS-214).
--
-- A workspace declares, as data, that a principal pattern is its IaC,
-- secrets-sync or CI (GitHub Actions OIDC) identity. Detections then treat
-- that principal's normal automation as such (internal/agentruntime/detect/
-- automation.go):
--
--   iac           D3 lowered to low (d3_effect 'low') or quiet -- no alert,
--                 the hit counted here (d3_effect 'quiet')
--   secrets_sync  R-SECRET-SWEEP at its normal cadence is quiet
--   ci_oidc       R-FAST-PIVOT for its GitHub Actions OIDC sessions ignores
--                 network changes (hosted runners)
--
-- Declaring loosens detection: it is requested through pending_change
-- (kind 'agent_automation.declare') and a second person holding
-- governance:approve applies it (tier 3, never break-glass); the row exists
-- only once applied. Ending one tightens (tier 1). hit_count / last_hit_at
-- count the quiet hits, so what a declaration silenced stays visible.
--
-- principal_pattern is a glob ("*" = any run) over the role or user ARN that
-- must name a literal account: arn:aws:iam::<12 digits>:...
--
-- Also: agent_detect_state admits kind 'cognito_id' (R-COGNITO-CHAIN's
-- identity first sightings, L2-6).
--
-- Expand only. Idempotent: safe to run again.
-- 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.agent_automation_identity (
    id                 uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id       uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    kind               text        NOT NULL CHECK (kind IN ('iac', 'secrets_sync', 'ci_oidc')),
    principal_pattern  text        NOT NULL CHECK (principal_pattern ~ '^arn:aws[a-z-]*:iam::[0-9]{12}:' AND length(principal_pattern) <= 512),
    user_agent_product text        NOT NULL DEFAULT '' CHECK (length(user_agent_product) <= 64),
    oidc_provider      text        NOT NULL DEFAULT '' CHECK (length(oidc_provider) <= 256),
    d3_effect          text        NOT NULL DEFAULT '' CHECK (d3_effect IN ('', 'low', 'quiet')),
    reason             text        NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
    state              text        NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'ended')),
    pending_change_id  uuid,
    requested_by       uuid        NOT NULL,
    approved_by        uuid        NOT NULL,
    created_at         timestamptz NOT NULL DEFAULT now(),
    ended_by           uuid,
    ended_at           timestamptz,
    end_reason         text        NOT NULL DEFAULT '' CHECK (length(end_reason) <= 1000),
    hit_count          bigint      NOT NULL DEFAULT 0 CHECK (hit_count >= 0),
    last_hit_at        timestamptz,
    CONSTRAINT agent_automation_identity_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT agent_automation_identity_sod_chk CHECK (approved_by <> requested_by),
    CONSTRAINT agent_automation_identity_effect_chk CHECK ((kind = 'iac') = (d3_effect <> '')),
    CONSTRAINT agent_automation_identity_ended_chk CHECK ((state = 'ended') = (ended_at IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS idx_agent_automation_identity_ws
    ON public.agent_automation_identity (workspace_id, created_at DESC, id DESC);
-- One declaration in force per scope.
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_automation_identity_active
    ON public.agent_automation_identity (workspace_id, kind, principal_pattern, user_agent_product, oidc_provider)
    WHERE state = 'active';

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agent_automation_identity');
    END IF;
END $$;

ALTER TABLE public.agent_detect_state DROP CONSTRAINT IF EXISTS agent_detect_state_kind_check;
ALTER TABLE public.agent_detect_state ADD CONSTRAINT agent_detect_state_kind_check
    CHECK (kind IN ('window', 'issued', 'signup', 'cognito_id'));
