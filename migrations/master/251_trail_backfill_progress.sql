-- 251_trail_backfill_progress.sql
--
-- SecOps C1 (Connect, SPEC-authsec-iga-backend.md §6.1 "batch history"): a
-- trail-bucket backfill reports its progress while it runs, so the console
-- can show it per connector.
--
--   units_total   (region, day) prefixes the run will read; 0 until known
--   units_done    prefixes read so far
--   progress_ref  the prefix being read ("<region>/YYYY/MM/DD"), '' when none
--   progress_at   when the progress was last written
--
-- objects_read and events_read (170) are now also written while the run is
-- in progress, not only at its end. How a backfill writes evidence is
-- unchanged.
--
-- Expand only. Idempotent. 001_bootstrap.sql carries the same statements at
-- its end.

ALTER TABLE public.agent_trail_backfill ADD COLUMN IF NOT EXISTS units_total  integer NOT NULL DEFAULT 0;
ALTER TABLE public.agent_trail_backfill ADD COLUMN IF NOT EXISTS units_done   integer NOT NULL DEFAULT 0;
ALTER TABLE public.agent_trail_backfill ADD COLUMN IF NOT EXISTS progress_ref text    NOT NULL DEFAULT '';
ALTER TABLE public.agent_trail_backfill ADD COLUMN IF NOT EXISTS progress_at  timestamptz;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'agent_trail_backfill_progress_chk') THEN
        ALTER TABLE public.agent_trail_backfill ADD CONSTRAINT agent_trail_backfill_progress_chk
            CHECK (units_total >= 0 AND units_done >= 0 AND length(progress_ref) <= 200);
    END IF;
END $$;

-- The per-connector progress read: a connector's newest backfills.
CREATE INDEX IF NOT EXISTS idx_agent_trail_backfill_ws_connector
    ON public.agent_trail_backfill (workspace_id, connector_id, created_at DESC);
