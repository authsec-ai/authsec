-- ============================================================================
-- 496: cloud_resource inventory metadata -- what a listing read of the
-- resource itself said (AS-306, tracking Q9: SSM parameter inventory;
-- wt/DECISIONS-tracking-aditya-2026-12-21.md).
--
-- Until now every cloud_resource row came from an ARN a policy statement or
-- a tag listing named; nothing recorded what the resource's own service said
-- about it. The SSM parameter inventory (ssm:DescribeParameters, one listing
-- per selected region) is the first reader that does:
--
--   inventory_region    the region the listing read it in ('' = not read by
--                       a regional listing);
--   inventory_modified_at the service's own last-modification time
--                       (DescribeParameters' LastModifiedDate);
--   inventory_attrs     the listing's metadata, redacted: for an SSM
--                       parameter {"parameter_type", "tier", "data_type",
--                       "tags"}. NEVER a parameter value, description or
--                       policy: no reader of this table calls GetParameter*,
--                       and the discovery role denies it.
--
-- Discovery time is first_seen_at; the account is resource_account; the name
-- and native_id are redacted the way the evidence record redacts parameter
-- names (DECISION L1-3), so the tracking read joins them.
--
-- Rows written by other readers keep the defaults. No new table, no new key.
--
-- Expand only. Idempotent. 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

ALTER TABLE public.cloud_resource
    ADD COLUMN IF NOT EXISTS inventory_region      text        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS inventory_modified_at timestamptz,
    ADD COLUMN IF NOT EXISTS inventory_attrs       jsonb       NOT NULL DEFAULT '{}'::jsonb;

DO $$
BEGIN
    ALTER TABLE public.cloud_resource DROP CONSTRAINT IF EXISTS cloud_resource_inventory_attrs_chk;
    ALTER TABLE public.cloud_resource ADD CONSTRAINT cloud_resource_inventory_attrs_chk
        CHECK (jsonb_typeof(inventory_attrs) = 'object' AND pg_column_size(inventory_attrs) <= 16384);
    ALTER TABLE public.cloud_resource DROP CONSTRAINT IF EXISTS cloud_resource_inventory_region_chk;
    ALTER TABLE public.cloud_resource ADD CONSTRAINT cloud_resource_inventory_region_chk
        CHECK (length(inventory_region) <= 64);
END $$;

-- The inventory's per-region keep and reconcile: this connector's rows of a
-- kind in a region.
CREATE INDEX IF NOT EXISTS idx_cloud_resource_connector_kind_region
    ON public.cloud_resource (workspace_id, connector_id, kind, inventory_region)
    WHERE inventory_region <> '';
