-- ============================================================================
-- 555: one alert per workload pattern (AS-390, end-to-end lab 2026-12-24).
--
-- A scheduled Lambda (or ECS task) gets a NEW credential on every run, so a
-- run that fires the same detection on the same target used to open a new
-- alert (C5-1: an alert is one credential's) and, through it, a new case.
-- Since 555 the repeated runs of ONE recognised workload (the identity's only
-- workload, not a shared role; a Lambda execution session named after the
-- function, or an ECS task session) firing the same detection on the same
-- target extend one open alert inside the dedupe window
-- (services/agent_alert_workload_grouping.go):
--
--   grouped_by           '' (per credential, as before) or 'workload_pattern'
--   grouped_workload_id  the cloud_workload the runs belong to (no key: the
--                        inventory row may be replaced by a later scan; the
--                        alert's workload_ids is unkeyed for the same reason)
--   group_key            the pattern's fingerprint (detection, workload, call,
--                        target facts), '' when not grouped
--   grouped_runs         how many credentials (runs) the alert gathers
--
-- Every credential of a run is still added to access_key_ids (the newest 50
-- on a grouped alert), so containment and case correlation see them.
--
-- Expand only. Idempotent. 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

ALTER TABLE public.agent_alert
    ADD COLUMN IF NOT EXISTS grouped_by          text    NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS grouped_workload_id uuid,
    ADD COLUMN IF NOT EXISTS group_key           text    NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS grouped_runs        integer NOT NULL DEFAULT 0;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'agent_alert_grouped_chk'
                   AND conrelid = 'public.agent_alert'::regclass) THEN
        ALTER TABLE public.agent_alert ADD CONSTRAINT agent_alert_grouped_chk CHECK (
            grouped_by IN ('', 'workload_pattern')
            AND (grouped_by = '') = (group_key = '')
            AND (grouped_by = '') = (grouped_workload_id IS NULL)
            AND grouped_runs >= 0
            AND length(group_key) <= 128);
    END IF;
END $$;

-- The open grouped alert of a pattern (upsertAgentAlert's workload lookup).
CREATE INDEX IF NOT EXISTS idx_agent_alert_group_key_open
    ON public.agent_alert (workspace_id, group_key, last_seen DESC)
    WHERE group_key <> '' AND state <> 'resolved';

COMMENT ON COLUMN public.agent_alert.grouped_by IS
    'Why runs share this alert: workload_pattern (a recognised workload''s repeated runs of the same detection on the same target, AS-390), or empty (one credential''s alert, C5-1).';
COMMENT ON COLUMN public.agent_alert.grouped_runs IS
    'Credentials (runs) a workload_pattern alert gathers; 0 when not grouped.';
