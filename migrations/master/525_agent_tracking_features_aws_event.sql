-- ============================================================================
-- 525: aws_event/1 feature vectors on the shadow tracking decisions
-- (wt/BRIEF-tracking-round5.md Agent M; AS-360, AS-361).
--
-- features_aws_event holds the 65 aws_event/1 features of the event
-- (internal/agentruntime/awsevent, names in docs/aws-event-1-availability.md),
-- computed LIVE by the alert sink: 0-49 before detection teaches the
-- identity's baseline, 50-64 after it. An unknown feature (NaN) is stored as
-- a NULL element, never 0. features_version names the contract
-- ('aws_event/1'); features_bucket the event's bucket (§6.1: authsec_system,
-- aws_service, automation, denied, change, activity), computed live with
-- facts that are not features (AuthSec's own expected calls). All three are
-- NULL on decisions written before this migration and on GuardDuty findings
-- (not API events): a vector is never recomputed afterwards, because the
-- baseline features cannot be. Events with no principal (an AWS service's own
-- events) get a vector over an empty baseline: AuthSec keeps none for them.
--
-- Shadow only: nothing live reads these columns; the training export
-- (GET /agent-runtime/tracking/export?features=aws_event/1) does. Values are
-- numbers only: no name, ARN, account, key, text or identifier.
--
-- Expand only. Idempotent. 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

ALTER TABLE public.agent_tracking_decision
    ADD COLUMN IF NOT EXISTS features_aws_event real[],
    ADD COLUMN IF NOT EXISTS features_version   text,
    ADD COLUMN IF NOT EXISTS features_bucket    text;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'agent_tracking_decision_features_chk'
                   AND conrelid = 'public.agent_tracking_decision'::regclass) THEN
        ALTER TABLE public.agent_tracking_decision ADD CONSTRAINT agent_tracking_decision_features_chk CHECK (
            (features_aws_event IS NULL) = (features_version IS NULL)
            AND (features_aws_event IS NULL) = (features_bucket IS NULL)
            AND (features_bucket IS NULL OR features_bucket IN
                 ('authsec_system', 'aws_service', 'automation', 'denied', 'change', 'activity'))
            AND (features_version IS NULL OR features_version IN ('aws_event/1'))
            AND (features_aws_event IS NULL OR (array_ndims(features_aws_event) = 1 AND cardinality(features_aws_event) = 65)));
    END IF;
END $$;

COMMENT ON COLUMN public.agent_tracking_decision.features_aws_event IS
    'aws_event/1 features (65, contract order; NULL element = unknown), computed live by the alert sink; NULL when not evaluated or decided before 525. Shadow: read only by the training export.';
COMMENT ON COLUMN public.agent_tracking_decision.features_version IS
    'The feature contract of features_aws_event (aws_event/1); NULL with it.';
COMMENT ON COLUMN public.agent_tracking_decision.features_bucket IS
    'The event''s aws_event/1 bucket (spec 6.1), computed live; NULL with features_aws_event.';
