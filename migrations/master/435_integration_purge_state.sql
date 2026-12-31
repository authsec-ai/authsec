-- 435_integration_purge_state.sql
--
-- A durable "purging" state for a removed AWS integration (review of PR #124,
-- P0 #6; services/integration_purge.go; contract wt/CONTRACT-lifecycle.md).
--
--   cloud_connector.purge_started_at       when a purge of the removed
--                                          integration started, committed in
--                                          its own transaction BEFORE any
--                                          Vault secret is deleted. From then
--                                          on the connector reads "purging":
--                                          connect, setup, scans and
--                                          credential changes are refused
--                                          until the purge deletes the row; a
--                                          purge that stopped is resumed by a
--                                          retry or the removal worker.
--   cloud_connector.purge_last_error       why the last attempt stopped ('' none)
--   cloud_connector.purge_last_error_code  its stable code ('' none)
--
-- Expand only (a nullable column, two defaulted columns, a partial index);
-- idempotent. 001_bootstrap.sql carries the same block at its end.

ALTER TABLE public.cloud_connector ADD COLUMN IF NOT EXISTS purge_started_at timestamptz;
ALTER TABLE public.cloud_connector ADD COLUMN IF NOT EXISTS purge_last_error text NOT NULL DEFAULT '';
ALTER TABLE public.cloud_connector ADD COLUMN IF NOT EXISTS purge_last_error_code text NOT NULL DEFAULT '';

-- The removal worker resumes purges that stopped.
CREATE INDEX IF NOT EXISTS idx_cloud_connector_purging
    ON public.cloud_connector (workspace_id, id) WHERE purge_started_at IS NOT NULL OR purged_at IS NOT NULL;
