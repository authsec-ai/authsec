-- ============================================================================
-- 575: connector actions that are safe to retry, and a limit per agent.
--
-- 1. connector_call_result: one row per Idempotency-Key a caller sent with an
--    action that writes. The row is taken before the provider is called, so a
--    second call with the key never reaches the provider:
--      finished_at NULL  the first call is running, or its process died and
--                        nobody knows what the provider did
--      finished_at set   http_status and response are what the caller got
--    subject_id is part of the key: an agent acting for two people never gets
--    one's answer for the other. Rows are deleted after expires_at.
--
-- 2. connector_call_window: how many actions a client ran on a connector in
--    the current minute. One row per client and connector.
--
-- Expand only. Idempotent. 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.connector_call_result (
    workspace_id    uuid        NOT NULL,
    connector_id    uuid        NOT NULL,
    client_id       text        NOT NULL,
    subject_id      uuid        NOT NULL,
    action_key      text        NOT NULL,
    idempotency_key text        NOT NULL,
    request_hash    text        NOT NULL,
    http_status     integer,
    response        bytea,
    created_at      timestamptz NOT NULL DEFAULT now(),
    finished_at     timestamptz,
    expires_at      timestamptz NOT NULL,
    CONSTRAINT connector_call_result_pkey PRIMARY KEY
        (workspace_id, connector_id, client_id, subject_id, action_key, idempotency_key),
    CONSTRAINT connector_call_result_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT connector_call_result_connector_fkey FOREIGN KEY (workspace_id, connector_id)
        REFERENCES public.connectors (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT connector_call_result_key_chk CHECK (length(idempotency_key) BETWEEN 1 AND 255),
    CONSTRAINT connector_call_result_done_chk CHECK ((finished_at IS NULL) = (http_status IS NULL))
);
CREATE INDEX IF NOT EXISTS idx_connector_call_result_expires
    ON public.connector_call_result (expires_at);

COMMENT ON TABLE public.connector_call_result IS
    'The answer to a connector action sent with an Idempotency-Key, so a retry gets it instead of running the action again. Kept 24 hours.';

CREATE TABLE IF NOT EXISTS public.connector_call_window (
    workspace_id uuid        NOT NULL,
    connector_id uuid        NOT NULL,
    client_id    text        NOT NULL,
    window_start timestamptz NOT NULL,
    calls        integer     NOT NULL,
    CONSTRAINT connector_call_window_pkey PRIMARY KEY (workspace_id, connector_id, client_id),
    CONSTRAINT connector_call_window_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT connector_call_window_connector_fkey FOREIGN KEY (workspace_id, connector_id)
        REFERENCES public.connectors (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT connector_call_window_calls_chk CHECK (calls >= 1)
);

COMMENT ON TABLE public.connector_call_window IS
    'Connector actions a client ran in the current minute, counted across replicas.';

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.connector_call_result');
        PERFORM public.tenancy_enable_rls('public.connector_call_window');
    END IF;
END $$;
