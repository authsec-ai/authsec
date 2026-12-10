-- ============================================================================
-- 400_playground_samples.sql
--
-- The Playground's sample MCP servers ("Sample MCP · Notes" and "Sample MCP ·
-- Tasks") are served by AuthSec itself, at /playground/<ws>/sample/<app>/mcp.
-- Each is a real application in Applications; their notes and tasks live here.
--
--   playground_sample_items   one note (app 'notes') or task (app 'tasks')
--
-- Expand only. Idempotent: safe to run again. 001_bootstrap.sql carries the
-- same block at its end.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.playground_sample_items (
    id           uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id uuid        NOT NULL,
    app          text        NOT NULL CHECK (app IN ('notes', 'tasks')),
    title        text        NOT NULL CHECK (length(title) BETWEEN 1 AND 200),
    body         text        NOT NULL DEFAULT '' CHECK (length(body) <= 4000),
    done         boolean     NOT NULL DEFAULT false,
    created_at   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT playground_sample_items_pkey PRIMARY KEY (id),
    CONSTRAINT playground_sample_items_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_playground_sample_items_ws ON public.playground_sample_items (workspace_id, app, created_at DESC);

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.playground_sample_items');
    END IF;
END $$;
