-- ============================================================================
-- 470: agent_evidence_event.delivery_paths -- every path that delivered an
-- event (tracking/1, S10).
--
-- One row per (workspace, provider, event id) stays: the event stream, the
-- CloudTrail poll and a trail backfill delivering the same CloudTrail event
-- still make one logical observation, and source keeps the path that
-- delivered it first (received_at is that first receipt). delivery_paths
-- adds each later path once, so a retry or an overlap is visible without a
-- second row. Rows written before 470 have an empty array: their only known
-- path is source.
--
-- A partial index serves the tracking reads of refused and failed calls.
--
-- Expand only. Idempotent. 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

ALTER TABLE public.agent_evidence_event
    ADD COLUMN IF NOT EXISTS delivery_paths text[] NOT NULL DEFAULT '{}'::text[];

CREATE INDEX IF NOT EXISTS idx_agent_evidence_event_not_success
    ON public.agent_evidence_event (workspace_id, outcome, event_time DESC, id DESC)
    WHERE outcome <> 'success';
