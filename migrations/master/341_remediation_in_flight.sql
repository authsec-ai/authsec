-- 341_remediation_in_flight.sql
--
-- PR #114 review fixes, L3 (review §1.5; SPEC-authsec-iga-backend.md §5.4.1,
-- §7.2): a fix never repeats an AWS write whose outcome is unknown.
--
-- agent_remediation_step:
--   state 'in_flight'        the write's intent is recorded and the call may
--                            have been sent; a later run never sends it again
--                            blindly: it reconciles by reading AWS first
--   state 'needs_attention'  the reconcile could not decide (or found a new
--                            access key nobody received); nothing is written
--                            again until a person applies the fix again
--   intent       jsonb       what the write is about to do: op, target,
--                            expected end state, attempt, start time, the
--                            idempotency token sent with it (rotate_secret's
--                            ClientRequestToken, the handover's), the keys
--                            before a rotation and the new key's id once
--                            created (never a secret)
--   in_flight_at timestamptz when the step went in_flight
--   attempts     integer     how many writes were sent for the step
--   reconcile    jsonb       the last reconcile: result, observed, at
-- agent_remediation: state 'needs_attention' (an open remediation).
--
-- Expand only (CHECKs widened, defaulted columns added, the open-remediation
-- unique index rebuilt over one more state, which no row has yet);
-- idempotent. 001_bootstrap.sql carries the same block at its end.

ALTER TABLE public.agent_remediation_step ADD COLUMN IF NOT EXISTS intent jsonb NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE public.agent_remediation_step ADD COLUMN IF NOT EXISTS in_flight_at timestamptz;
ALTER TABLE public.agent_remediation_step ADD COLUMN IF NOT EXISTS attempts integer NOT NULL DEFAULT 0;
ALTER TABLE public.agent_remediation_step ADD COLUMN IF NOT EXISTS reconcile jsonb NOT NULL DEFAULT '{}'::jsonb;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.agent_remediation_step'::regclass
                      AND conname = 'agent_remediation_step_intent_chk') THEN
        ALTER TABLE public.agent_remediation_step ADD CONSTRAINT agent_remediation_step_intent_chk
            CHECK (jsonb_typeof(intent) = 'object' AND jsonb_typeof(reconcile) = 'object' AND attempts >= 0);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.agent_remediation_step'::regclass
                      AND conname = 'agent_remediation_step_in_flight_chk') THEN
        ALTER TABLE public.agent_remediation_step ADD CONSTRAINT agent_remediation_step_in_flight_chk
            CHECK (state <> 'in_flight' OR in_flight_at IS NOT NULL);
    END IF;
END $$;

ALTER TABLE public.agent_remediation_step DROP CONSTRAINT IF EXISTS agent_remediation_step_state_check;
ALTER TABLE public.agent_remediation_step ADD CONSTRAINT agent_remediation_step_state_check
    CHECK (state IN ('pending', 'waiting', 'applied', 'skipped', 'failed', 'asked', 'in_flight', 'needs_attention'));

ALTER TABLE public.agent_remediation DROP CONSTRAINT IF EXISTS agent_remediation_state_check;
ALTER TABLE public.agent_remediation ADD CONSTRAINT agent_remediation_state_check
    CHECK (state IN ('draft', 'prepared', 'awaiting_approval', 'applying', 'applied', 'proven',
                     'failed', 'pr_open', 'pr_merged', 'pr_closed', 'cancelled', 'needs_attention'));

-- A remediation that needs attention is still open: no second one of its kind
-- for the target.
DROP INDEX IF EXISTS public.uq_agent_remediation_open;
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_remediation_open
    ON public.agent_remediation (workspace_id, kind, target_ref)
    WHERE state IN ('draft', 'prepared', 'awaiting_approval', 'applying', 'pr_open', 'pr_closed', 'needs_attention');

-- The worker's resume: a step left in_flight is reconciled by the sweep.
CREATE INDEX IF NOT EXISTS idx_agent_remediation_step_in_flight
    ON public.agent_remediation_step (workspace_id, remediation_id) WHERE state = 'in_flight';
