-- ============================================================================
-- 260: crown jewels from AWS tags (SPEC-authsec-iga-backend.md §6.3, C3).
--
-- 1. cloud_resource.sensitivity_source admits 'aws_tag': the AWS scan reads
--    each selected region's tagged resources (Resource Groups Tagging API,
--    tag:GetResources) and a resource carrying the workspace's crown-jewel
--    tag becomes crown_jewel = true, sensitivity high, with this source. A
--    customer classification (customer_classification) is never stamped
--    over; a tag removed is followed only after a complete tag read.
-- 2. crown_jewel_tag_setting: the tag, per workspace. No row means the
--    default authsec:crown-jewel = true. Changing it is tier 3 (resources
--    carrying the old tag lose crown_jewel at the next scan): it waits in
--    agent_pending_change as kind crown_jewel_tag_change for a second person.
-- 3. agent_pending_change.kind admits crown_jewel_tag_change.
--
-- Expand only. Idempotent: safe to run again.
-- 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

ALTER TABLE public.cloud_resource DROP CONSTRAINT IF EXISTS cloud_resource_sensitivity_source_chk;
ALTER TABLE public.cloud_resource ADD CONSTRAINT cloud_resource_sensitivity_source_chk
    CHECK (sensitivity_source IN
        ('heuristic_service', 'provider_metadata', 'customer_classification', 'unknown', 'aws_tag'));

CREATE TABLE IF NOT EXISTS public.crown_jewel_tag_setting (
    workspace_id uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    -- An AWS tag key and value: keys 1..128, values 0..256 characters
    -- (AWS's own limits). Matched exactly, as the Tagging API matches them.
    tag_key      text        NOT NULL CHECK (length(tag_key) BETWEEN 1 AND 128),
    tag_value    text        NOT NULL CHECK (length(tag_value) <= 256),
    updated_by   uuid        NOT NULL,
    updated_at   timestamptz NOT NULL DEFAULT now(),
    -- The pending change that applied it (NULL: the first setting equal to
    -- the default needed none).
    pending_change_id uuid,
    CONSTRAINT crown_jewel_tag_setting_pkey PRIMARY KEY (workspace_id)
);

ALTER TABLE public.agent_pending_change DROP CONSTRAINT IF EXISTS agent_pending_change_kind_chk;
ALTER TABLE public.agent_pending_change ADD CONSTRAINT agent_pending_change_kind_chk CHECK (kind IN
    ('agent_risk_class_lower', 'resource_classification_lower', 'crown_jewel_tag_change'));

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.crown_jewel_tag_setting');
    END IF;
END $$;
