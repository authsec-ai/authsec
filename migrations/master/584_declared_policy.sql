-- ============================================================================
-- 584: the operations a workspace declares an identity may perform
-- (services/agent_declared_policy.go), and the rule that reports any other,
-- R-OUTSIDE-POLICY.
--
-- Expand only: a new table, and one more admitted value in two CHECKs; no row
-- changes, and a previous backend never writes it. Idempotent.
-- 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.agent_declared_policy (
    id                uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id      uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    identity_id       uuid        NOT NULL,
    allow             jsonb       NOT NULL CHECK (jsonb_typeof(allow) = 'array'),
    reason            text        NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
    state             text        NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'ended')),
    pending_change_id uuid,
    requested_by      uuid        NOT NULL,
    approved_by       uuid,
    created_at        timestamptz NOT NULL DEFAULT now(),
    ended_by          uuid,
    ended_at          timestamptz,
    end_reason        text        NOT NULL DEFAULT '',
    CONSTRAINT agent_declared_policy_sod_chk CHECK (approved_by IS NULL OR approved_by <> requested_by),
    CONSTRAINT agent_declared_policy_ended_chk CHECK ((state = 'ended') = (ended_at IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS idx_agent_declared_policy_ws
    ON public.agent_declared_policy (workspace_id, created_at DESC, id DESC);
-- One policy in force per identity.
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_declared_policy_active
    ON public.agent_declared_policy (workspace_id, identity_id) WHERE state = 'active';

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agent_declared_policy');
    END IF;
END $$;

ALTER TABLE public.agent_alert DROP CONSTRAINT IF EXISTS agent_alert_detection_chk;
ALTER TABLE public.agent_alert ADD CONSTRAINT agent_alert_detection_chk
    CHECK (detection IN ('D1','D2','D3','D4','D5','D6','D7','D8','COV-01','USAGE-02','USAGE-03',
                         'R-REFUSED-SWEEP','R-LOG-SECRET-SEARCH','R-SECRET-SWEEP','R-COGNITO-CHAIN','R-ANON-S3',
                         'R-WRITE-DELETE','R-RHYTHM','R-FAST-PIVOT','R-KEY-NEW-PLACE','R-OFF-AWS-ROLE-CREDS',
                         'R-XACCOUNT','R-MODEL-THEN-ACT','R-UNUSUAL-ACTION','R-DORMANT-KEY','R-SESSION-TWO-PLACES','R-SLOW-SPREAD','R-OUTSIDE-POLICY','R-INDICATOR','R-GUARDDUTY'));
ALTER TABLE public.agent_alert_suppression DROP CONSTRAINT IF EXISTS agent_alert_suppression_detection_check;
ALTER TABLE public.agent_alert_suppression ADD CONSTRAINT agent_alert_suppression_detection_check
    CHECK (detection IN ('D1','D2','D3','D4','D5','D6','D7','D8',
                         'R-REFUSED-SWEEP','R-LOG-SECRET-SEARCH','R-SECRET-SWEEP','R-COGNITO-CHAIN','R-ANON-S3',
                         'R-WRITE-DELETE','R-RHYTHM','R-FAST-PIVOT','R-KEY-NEW-PLACE','R-OFF-AWS-ROLE-CREDS',
                         'R-XACCOUNT','R-MODEL-THEN-ACT','R-UNUSUAL-ACTION','R-DORMANT-KEY','R-SESSION-TWO-PLACES','R-SLOW-SPREAD','R-OUTSIDE-POLICY','R-INDICATOR','R-GUARDDUTY'));
