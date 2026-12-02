-- 245_secops_workspace_keys.sql
--
-- AS-199: the two references PR #110's tables left without a key, now
-- workspace-qualified so a row cannot name another workspace's parent
-- (SPEC-iga-phase2-graph.md §2.9; tests/igagraph TestB9ForeignKeyCatalogGuard).
--
-- 1. iga_agent_instances.cloud_identity_id (178) names the cloud identity an
--    instance acts as. A cloud_identity row is a collection fact, keyed per
--    integration since 035 (cloud_identity_scope_key), so the reference is
--    (workspace_id, connector_id, cloud_identity_id) (B20). connector_id is a
--    new column, filled from the identity; an instance whose identity is gone
--    keeps no dangling id. ON DELETE SET NULL (cloud_identity_id): a rescan
--    that drops the identity leaves the instance, as cloud_workload does.
-- 2. iga_snapshot_hold.release_approval_id (200) names the history approval
--    (201) that released the hold. NO ACTION: approvals are evidence and are
--    deleted only with their workspace, whose cascade takes both rows.
--
-- A new migration, not an edit of 178/200/201: those ran on the SecOps lab and
-- scratch databases, which would otherwise never get the keys. The tables'
-- rows exist only there (none in production), so the keys are added VALID.
-- Idempotent. 001_bootstrap.sql carries the same block at its end.

ALTER TABLE public.iga_agent_instances ADD COLUMN IF NOT EXISTS connector_id uuid;

UPDATE public.iga_agent_instances i
   SET connector_id = ci.connector_id
  FROM public.cloud_identity ci
 WHERE i.cloud_identity_id IS NOT NULL AND i.connector_id IS NULL
   AND ci.workspace_id = i.workspace_id AND ci.id = i.cloud_identity_id;
UPDATE public.iga_agent_instances
   SET cloud_identity_id = NULL
 WHERE cloud_identity_id IS NOT NULL AND connector_id IS NULL;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = 'public.iga_agent_instances'::regclass
                      AND conname = 'iga_agent_instances_cloud_identity_fkey') THEN
        ALTER TABLE public.iga_agent_instances ADD CONSTRAINT iga_agent_instances_cloud_identity_fkey
            FOREIGN KEY (workspace_id, connector_id, cloud_identity_id)
            REFERENCES public.cloud_identity (workspace_id, connector_id, id) ON DELETE SET NULL (cloud_identity_id);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = 'public.iga_snapshot_hold'::regclass
                      AND conname = 'iga_snapshot_hold_release_approval_fkey') THEN
        ALTER TABLE public.iga_snapshot_hold ADD CONSTRAINT iga_snapshot_hold_release_approval_fkey
            FOREIGN KEY (workspace_id, release_approval_id)
            REFERENCES public.iga_history_approval (workspace_id, id);
    END IF;
END $$;
