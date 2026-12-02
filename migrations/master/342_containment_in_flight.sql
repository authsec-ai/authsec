-- 342_containment_in_flight.sql
--
-- PR #114 review fixes, L3 (review §1.5 and §5 "the containment job's own
-- re-apply after a crash"): a containment step's AWS write is never sent again
-- blindly after an unknown outcome.
--
-- agent_containment_step:
--   in_flight_at timestamptz  set (with intent) BEFORE the step's write is
--                             sent; cleared when the write's answer is
--                             recorded. A step found with it set is
--                             reconciled by reading AWS before anything else.
--   intent       jsonb        kind, target, expected end state, attempt
--   attempts     integer      how many writes were sent for the step
--   reconcile    jsonb        the last reconcile: result, detail, at
-- agent_containment:
--   needs_attention_at timestamptz  a step's outcome could not be decided:
--                                   the job writes nothing more; a person
--                                   releases it (or contains again)
--   attention          jsonb        which step, what was read, the ask
--
-- Expand only (defaulted and nullable columns); idempotent. 001_bootstrap.sql
-- carries the same block at its end.

ALTER TABLE public.agent_containment_step ADD COLUMN IF NOT EXISTS in_flight_at timestamptz;
ALTER TABLE public.agent_containment_step ADD COLUMN IF NOT EXISTS intent jsonb NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE public.agent_containment_step ADD COLUMN IF NOT EXISTS attempts integer NOT NULL DEFAULT 0;
ALTER TABLE public.agent_containment_step ADD COLUMN IF NOT EXISTS reconcile jsonb NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE public.agent_containment ADD COLUMN IF NOT EXISTS needs_attention_at timestamptz;
ALTER TABLE public.agent_containment ADD COLUMN IF NOT EXISTS attention jsonb NOT NULL DEFAULT '{}'::jsonb;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.agent_containment_step'::regclass
                      AND conname = 'agent_containment_step_intent_chk') THEN
        ALTER TABLE public.agent_containment_step ADD CONSTRAINT agent_containment_step_intent_chk
            CHECK (jsonb_typeof(intent) = 'object' AND jsonb_typeof(reconcile) = 'object' AND attempts >= 0);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.agent_containment'::regclass
                      AND conname = 'agent_containment_attention_chk') THEN
        ALTER TABLE public.agent_containment ADD CONSTRAINT agent_containment_attention_chk
            CHECK (jsonb_typeof(attention) = 'object');
    END IF;
END $$;
