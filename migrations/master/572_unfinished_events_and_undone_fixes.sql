-- ============================================================================
-- 572: events a poll or backfill could not finish (AS-482), and a verified
-- fix that no longer holds (AS-207).
--
-- 1. agent_poll_pending_event: the CloudTrail poll's own ledger, as
--    agent_event_seen.dispatched_at is the stream's. A scan writes the ids it
--    read in the transaction that moves its cursor past them, and deletes each
--    once every consumer (evidence, alerts, activity, stop proof) has taken it.
--    What is left -- a consumer failed, or the process died -- is read from
--    CloudTrail again by the next scan, whatever its age.
--      attempts  how many times it was offered and not finished; from 10 on it
--                is offered once a day
--    Ids, times and the last error only: never a record's content.
--
-- 2. agent_trail_backfill.attempts, retry_at: a trail backfill whose events a
--    consumer could not take is queued again for retry_at instead of ending
--    failed. The log files are read again: they hold data events and events
--    older than the 90 days the CloudTrail API keeps.
--
-- 3. agent_remediation.state 'proof_failed': a fix that was verified and whose
--    settings a later check found changed, or whose old key or open sign-up was
--    used again. proof and proven_at keep the first verification, so both
--    states have proven_at.
--
-- Expand only. Idempotent. 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.agent_poll_pending_event (
    workspace_id    uuid        NOT NULL,
    connector_id    uuid        NOT NULL,
    region          text        NOT NULL,
    event_id        text        NOT NULL,
    event_time      timestamptz NOT NULL,
    attempts        integer     NOT NULL DEFAULT 0,
    last_error      text        NOT NULL DEFAULT '',
    created_at      timestamptz NOT NULL DEFAULT now(),
    last_attempt_at timestamptz,
    CONSTRAINT agent_poll_pending_event_pkey PRIMARY KEY (workspace_id, connector_id, event_id),
    CONSTRAINT agent_poll_pending_event_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT agent_poll_pending_event_connector_fkey FOREIGN KEY (workspace_id, connector_id)
        REFERENCES public.cloud_connector (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT agent_poll_pending_event_id_chk CHECK (length(event_id) BETWEEN 1 AND 256),
    CONSTRAINT agent_poll_pending_event_region_chk CHECK (length(region) BETWEEN 1 AND 64),
    CONSTRAINT agent_poll_pending_event_attempts_chk CHECK (attempts >= 0 AND (attempts = 0 OR last_attempt_at IS NOT NULL)),
    CONSTRAINT agent_poll_pending_event_error_chk CHECK (length(last_error) <= 500)
);
-- The next scan's read of one region: least tried first, then newest.
CREATE INDEX IF NOT EXISTS idx_agent_poll_pending_event_region
    ON public.agent_poll_pending_event (workspace_id, connector_id, region, attempts, event_time DESC);
-- Whether a stored event is still owed (the difference report).
CREATE INDEX IF NOT EXISTS idx_agent_poll_pending_event_event
    ON public.agent_poll_pending_event (workspace_id, event_id);

COMMENT ON TABLE public.agent_poll_pending_event IS
    'CloudTrail events a scan read that not every consumer has taken yet: the next scan offers them again. Ids, times and the last error only.';

ALTER TABLE public.agent_trail_backfill
    ADD COLUMN IF NOT EXISTS attempts integer NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS retry_at timestamptz;
ALTER TABLE public.agent_trail_backfill DROP CONSTRAINT IF EXISTS agent_trail_backfill_attempts_chk;
ALTER TABLE public.agent_trail_backfill ADD CONSTRAINT agent_trail_backfill_attempts_chk CHECK (attempts >= 0);
COMMENT ON COLUMN public.agent_trail_backfill.retry_at IS
    'When a queued backfill runs again because its events could not all be processed.';

ALTER TABLE public.agent_remediation DROP CONSTRAINT IF EXISTS agent_remediation_state_check;
ALTER TABLE public.agent_remediation ADD CONSTRAINT agent_remediation_state_check
    CHECK (state IN ('draft', 'prepared', 'awaiting_approval', 'applying', 'applied', 'proven', 'proof_failed',
                     'failed', 'pr_open', 'pr_merged', 'pr_closed', 'cancelled', 'needs_attention'));
ALTER TABLE public.agent_remediation DROP CONSTRAINT IF EXISTS agent_remediation_proven_chk;
ALTER TABLE public.agent_remediation ADD CONSTRAINT agent_remediation_proven_chk
    CHECK ((state IN ('proven', 'proof_failed')) = (proven_at IS NOT NULL));

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agent_poll_pending_event');
    END IF;
END $$;
