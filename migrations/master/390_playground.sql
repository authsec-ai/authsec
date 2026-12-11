-- ============================================================================
-- 390_playground.sql
--
-- The Playground (services/playground_service.go, PLAYGROUND_ENABLED): every
-- workspace gets a sandbox to try AuthSec in -- a hosted Notes MCP server, a
-- "Notes Assistant" app the test people sign in to, two test people (Sam and
-- Alex) and a built-in agent that walks the ID-JAG flow.
--
--   resource_servers.is_sandbox   the two Playground apps; left out of every
--                                 Applications list and count
--   users.is_sandbox              Sam and Alex; left out of End users and
--                                 counts, and never given access to a real app
--   mcp_oauth_clients.is_sandbox  the built-in agent; left out of Clients
--   playground                    one row per workspace: what was created and
--                                 the secrets the Playground needs (encrypted)
--   playground_notes              the Notes server's notes
--   playground_calls              every call to the Notes server, allowed or
--                                 blocked, with the reason (the activity list)
--   playground_runs               one built-in agent run: its OAuth state and
--                                 the tokens it holds (encrypted), 30 minutes
--
-- Expand only. Idempotent: safe to run again. 001_bootstrap.sql carries the
-- same block at its end.
-- ============================================================================

ALTER TABLE public.resource_servers ADD COLUMN IF NOT EXISTS is_sandbox boolean NOT NULL DEFAULT false;
ALTER TABLE public.users ADD COLUMN IF NOT EXISTS is_sandbox boolean NOT NULL DEFAULT false;
ALTER TABLE public.mcp_oauth_clients ADD COLUMN IF NOT EXISTS is_sandbox boolean NOT NULL DEFAULT false;

CREATE TABLE IF NOT EXISTS public.playground (
    workspace_id     uuid        NOT NULL,
    notes_rs_id      uuid        NOT NULL,
    assistant_rs_id  uuid        NOT NULL,
    agent_client_id  uuid        NOT NULL,
    agent_secret     text        NOT NULL,
    sam_user_id      uuid        NOT NULL,
    sam_password     text        NOT NULL,
    alex_user_id     uuid        NOT NULL,
    alex_password    text        NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT playground_pkey PRIMARY KEY (workspace_id),
    CONSTRAINT playground_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS public.playground_notes (
    id           uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id uuid        NOT NULL,
    title        text        NOT NULL CHECK (length(title) BETWEEN 1 AND 200),
    body         text        NOT NULL DEFAULT '' CHECK (length(body) <= 4000),
    created_by   text        NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT playground_notes_pkey PRIMARY KEY (id),
    CONSTRAINT playground_notes_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_playground_notes_ws ON public.playground_notes (workspace_id, created_at DESC);

CREATE TABLE IF NOT EXISTS public.playground_calls (
    id           uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id uuid        NOT NULL,
    at           timestamptz NOT NULL DEFAULT now(),
    client_id    text        NOT NULL DEFAULT '',
    client_name  text        NOT NULL DEFAULT '',
    person       text        NOT NULL DEFAULT '',
    method       text        NOT NULL DEFAULT '',
    tool         text        NOT NULL DEFAULT '',
    allowed      boolean     NOT NULL,
    http_status  integer     NOT NULL,
    reason       text        NOT NULL DEFAULT '',
    scopes       text        NOT NULL DEFAULT '',
    CONSTRAINT playground_calls_pkey PRIMARY KEY (id),
    CONSTRAINT playground_calls_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_playground_calls_ws ON public.playground_calls (workspace_id, at DESC);

CREATE TABLE IF NOT EXISTS public.playground_runs (
    id            uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id  uuid        NOT NULL,
    created_by    uuid,
    person        text        NOT NULL CHECK (person IN ('sam', 'alex')),
    oauth_state   text        NOT NULL,
    pkce_verifier text        NOT NULL DEFAULT '',
    id_token      text        NOT NULL DEFAULT '',
    id_jag        text        NOT NULL DEFAULT '',
    access_token  text        NOT NULL DEFAULT '',
    steps         jsonb       NOT NULL DEFAULT '{}'::jsonb,
    expires_at    timestamptz NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT playground_runs_pkey PRIMARY KEY (id),
    CONSTRAINT playground_runs_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_playground_runs_state ON public.playground_runs (oauth_state);
CREATE INDEX IF NOT EXISTS idx_playground_runs_ws ON public.playground_runs (workspace_id, created_at DESC);

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.playground');
        PERFORM public.tenancy_enable_rls('public.playground_notes');
        PERFORM public.tenancy_enable_rls('public.playground_calls');
        PERFORM public.tenancy_enable_rls('public.playground_runs');
    END IF;
END $$;
