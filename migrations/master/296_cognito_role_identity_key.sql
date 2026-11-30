-- 296_cognito_role_identity_key.sql
--
-- cloud_cognito_identity_pool_role.identity_id (265) names the cloud identity
-- of the role an identity pool hands out, with no key: a row could name
-- another workspace's identity (SPEC-iga-phase2-graph.md §2.9;
-- tests/igagraph TestB9ForeignKeyCatalogGuard). A cloud_identity row is a
-- collection fact keyed per integration (035, cloud_identity_scope_key), so
-- the reference is (workspace_id, connector_id, identity_id) (B20), on the
-- connector that read the pool. The exposure scan links only an identity of
-- that connector; the readers already re-resolve a NULL link by role ARN
-- (services/exposure.go), so a role held by another integration still shows.
-- ON DELETE SET NULL (identity_id): a rescan that drops the identity leaves
-- the pool's role row, as 245 does for agent instances.
--
-- Rows exist only on SecOps lab and scratch databases (none in production):
-- a link to another integration's identity is cleared, then the key is added
-- VALID. Idempotent. 001_bootstrap.sql carries the same block at its end.

UPDATE public.cloud_cognito_identity_pool_role r
   SET identity_id = NULL
 WHERE r.identity_id IS NOT NULL
   AND NOT EXISTS (SELECT 1 FROM public.cloud_identity ci
                    WHERE ci.workspace_id = r.workspace_id AND ci.connector_id = r.connector_id
                      AND ci.id = r.identity_id);

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = 'public.cloud_cognito_identity_pool_role'::regclass
                      AND conname = 'cloud_cognito_identity_pool_role_identity_fkey') THEN
        ALTER TABLE public.cloud_cognito_identity_pool_role ADD CONSTRAINT cloud_cognito_identity_pool_role_identity_fkey
            FOREIGN KEY (workspace_id, connector_id, identity_id)
            REFERENCES public.cloud_identity (workspace_id, connector_id, id) ON DELETE SET NULL (identity_id);
    END IF;
END $$;
