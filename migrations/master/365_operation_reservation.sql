-- 365_operation_reservation.sql
--
-- PR #114 review §2 "Write recovery and console contracts", N4
-- (SPEC-authsec-iga-backend.md §5.4 item 1): the reservation model of write
-- recovery. POST /api/iga/v1/operations reserves an Idempotency-Key for its
-- caller with a deadline and the intended request (method, path, body hash);
-- the write then runs under the reservation (services/iga_operations.go,
-- DECISIONS N4-1..N4-6).
--
-- iga_operation gains:
--   reserved_at         timestamptz  when the key was reserved (NULL: a
--                                    header-only operation, as before)
--   deadline_at         timestamptz  the write must start before it; a
--                                    reserved key past it is 'abandoned', an
--                                    operation still in flight past it (and
--                                    its stale window) 'needs_reconciliation'
--   reconcile_outcome   text         '', applied, not_applied
--   reconcile_error     text         the last reconcile failure
--   reconcile_attempts  integer      reconciles tried
--   reconciled_at       timestamptz  when the outcome was decided
-- and the states reserved, abandoned, needs_reconciliation and
-- reconcile_failed (every earlier state, L3's outcome_unknown included, is
-- kept), the outcome reasons deadline_passed, in_flight_past_deadline and
-- reconciled_not_applied (every earlier reason kept), and result_withheld
-- 'reconciled' (the outcome was read from the record, the answer is not
-- known; '', too_large and secret kept).
--
-- Expand only (nullable or defaulted columns, CHECKs widened keeping every
-- value); idempotent. 001_bootstrap.sql carries the same block at its end.

ALTER TABLE public.iga_operation ADD COLUMN IF NOT EXISTS reserved_at timestamptz;
ALTER TABLE public.iga_operation ADD COLUMN IF NOT EXISTS deadline_at timestamptz;
ALTER TABLE public.iga_operation ADD COLUMN IF NOT EXISTS reconcile_outcome text NOT NULL DEFAULT '';
ALTER TABLE public.iga_operation ADD COLUMN IF NOT EXISTS reconcile_error text NOT NULL DEFAULT '';
ALTER TABLE public.iga_operation ADD COLUMN IF NOT EXISTS reconcile_attempts integer NOT NULL DEFAULT 0;
ALTER TABLE public.iga_operation ADD COLUMN IF NOT EXISTS reconciled_at timestamptz;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.iga_operation'::regclass
                      AND conname = 'iga_operation_reservation_chk') THEN
        ALTER TABLE public.iga_operation ADD CONSTRAINT iga_operation_reservation_chk
            CHECK (reconcile_outcome IN ('', 'applied', 'not_applied')
               AND length(reconcile_error) <= 2000
               AND reconcile_attempts >= 0
               AND (deadline_at IS NULL OR reserved_at IS NOT NULL));
    END IF;
END $$;

ALTER TABLE public.iga_operation DROP CONSTRAINT IF EXISTS iga_operation_state_check;
ALTER TABLE public.iga_operation ADD CONSTRAINT iga_operation_state_check
    CHECK (state IN ('in_progress', 'completed', 'failed', 'outcome_unknown',
                     'reserved', 'abandoned', 'needs_reconciliation', 'reconcile_failed'));

ALTER TABLE public.iga_operation DROP CONSTRAINT IF EXISTS iga_operation_outcome_reason_check;
ALTER TABLE public.iga_operation ADD CONSTRAINT iga_operation_outcome_reason_check
    CHECK (outcome_reason IN ('', 'server_error', 'panic', 'timeout', 'abandoned', 'finish_failed',
                              'refused_after_external_write',
                              'deadline_passed', 'in_flight_past_deadline', 'reconciled_not_applied'));

ALTER TABLE public.iga_operation DROP CONSTRAINT IF EXISTS iga_operation_result_withheld_check;
ALTER TABLE public.iga_operation ADD CONSTRAINT iga_operation_result_withheld_check
    CHECK (result_withheld IN ('', 'too_large', 'secret', 'reconciled'));

-- ?mine=1: the caller's operations, newest first.
CREATE INDEX IF NOT EXISTS idx_iga_operation_actor_created
    ON public.iga_operation (workspace_id, actor, created_at DESC, idempotency_key);
-- The reservation worker: reserved and in-flight keys with a deadline, and
-- those waiting for a reconcile.
CREATE INDEX IF NOT EXISTS idx_iga_operation_deadline
    ON public.iga_operation (workspace_id, deadline_at)
    WHERE deadline_at IS NOT NULL AND state IN ('reserved', 'in_progress', 'needs_reconciliation');
-- 403 operation_not_yours: a key held by another actor of the workspace.
CREATE INDEX IF NOT EXISTS idx_iga_operation_ws_key
    ON public.iga_operation (workspace_id, idempotency_key);
