-- 340_operation_outcome_unknown.sql
--
-- PR #114 review fixes, L3 (SPEC-authsec-iga-backend.md §5.4 item 1; review
-- §1.5): write recovery never runs a request again when its outcome is
-- unknown. iga_operation gains the state 'outcome_unknown' (a 5xx, a panic,
-- 408 or the server's deadline, a refusal after an external write started, an
-- operation found in_progress past its window, or an answer that could not be
-- recorded) and outcome_reason, why. A repeat under the key answers 409
-- operation_outcome_unknown (services/iga_operations.go, DECISION L3-1).
--
-- Expand only (the state CHECK is widened, a defaulted column is added);
-- idempotent. 001_bootstrap.sql carries the same block at its end.

ALTER TABLE public.iga_operation ADD COLUMN IF NOT EXISTS outcome_reason text NOT NULL DEFAULT '';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = 'public.iga_operation'::regclass
                      AND conname = 'iga_operation_outcome_reason_check') THEN
        ALTER TABLE public.iga_operation ADD CONSTRAINT iga_operation_outcome_reason_check
            CHECK (outcome_reason IN ('', 'server_error', 'panic', 'timeout', 'abandoned', 'finish_failed',
                                      'refused_after_external_write'));
    END IF;
END $$;

ALTER TABLE public.iga_operation DROP CONSTRAINT IF EXISTS iga_operation_state_check;
ALTER TABLE public.iga_operation ADD CONSTRAINT iga_operation_state_check
    CHECK (state IN ('in_progress', 'completed', 'failed', 'outcome_unknown'));
