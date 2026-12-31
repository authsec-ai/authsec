-- ============================================================================
-- 430: purge-views -- a resource deleted in AWS leaves the current state.
--
-- cloud_resource is not an existence inventory: a row stays while any
-- policy statement names the ARN, so a deleted S3 bucket, secret, table,
-- function, key, queue, topic or parameter stayed listed. A successful
-- Delete* management event for the ARN (stream ingest) now marks the row:
--
--   deleted_at        when AWS recorded the deletion (the event's time)
--   deleted_by_event  the CloudTrail event id (the evidence record keeps it)
--
-- Current-state reads leave marked rows out; a later successful Create*
-- event for the same ARN clears the mark. The deletion stays as history in
-- the evidence record and the governance log (resource.deleted_in_aws).
--
-- Expand only: two columns with defaults and a partial index. No row
-- changes. Idempotent. 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

ALTER TABLE public.cloud_resource ADD COLUMN IF NOT EXISTS deleted_at timestamptz;
ALTER TABLE public.cloud_resource ADD COLUMN IF NOT EXISTS deleted_by_event text NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_cloud_resource_ws_deleted
    ON public.cloud_resource (workspace_id, native_id) WHERE deleted_at IS NOT NULL;
