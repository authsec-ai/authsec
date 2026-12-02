-- 300_iga_operations.sql
--
-- SecOps batch 3, a4-console (SPEC-authsec-iga-backend.md §5.4 item 1):
-- write recovery for the IGA console. One row per Idempotency-Key a client
-- sent on a write under /api/iga/v1, per workspace and actor: the request it
-- stood for (method, route, path, request hash), its state (in_progress,
-- completed, failed), how many times it ran, and the kept answer (status,
-- content type, body; result_kept false when the operation is not completed
-- or the answer was withheld: result_withheld 'too_large', or 'secret' for an
-- answer that carries a credential shown once -- never stored here). A repeat with the same key and request
-- replays the answer; another request under the key is 409
-- idempotency_conflict; GET /api/iga/v1/operations/:key reads it.
-- Retention: expires_at (24 h after the last change); expired rows are
-- purged by the workspace's next operation (services/iga_operations.go,
-- DECISIONS A4-1..A4-5).
--
-- actor is text: a user id, or the subject of an automation identity.
-- Expand only; idempotent. 001_bootstrap.sql carries the same objects.

CREATE TABLE IF NOT EXISTS public.iga_operation (
    workspace_id          uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    actor                 text        NOT NULL CHECK (length(actor) BETWEEN 1 AND 256),
    idempotency_key       text        NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 255),
    method                text        NOT NULL CHECK (method IN ('POST', 'PUT', 'PATCH', 'DELETE')),
    route                 text        NOT NULL CHECK (length(route) BETWEEN 1 AND 512),
    path                  text        NOT NULL CHECK (length(path) BETWEEN 1 AND 2048),
    action                text        NOT NULL DEFAULT '' CHECK (length(action) <= 128),
    request_hash          text        NOT NULL CHECK (request_hash LIKE 'sha256:%'),
    state                 text        NOT NULL CHECK (state IN ('in_progress', 'completed', 'failed')),
    attempts              integer     NOT NULL DEFAULT 1 CHECK (attempts >= 1),
    response_status       integer     CHECK (response_status IS NULL OR response_status BETWEEN 100 AND 599),
    response_content_type text        NOT NULL DEFAULT '' CHECK (length(response_content_type) <= 128),
    response_body         bytea       CHECK (response_body IS NULL OR octet_length(response_body) <= 1048576),
    result_kept           boolean     NOT NULL DEFAULT false,
    result_withheld       text        NOT NULL DEFAULT '' CHECK (result_withheld IN ('', 'too_large', 'secret')),
    created_at            timestamptz NOT NULL DEFAULT now(),
    started_at            timestamptz NOT NULL DEFAULT now(),
    completed_at          timestamptz,
    expires_at            timestamptz NOT NULL,
    CONSTRAINT iga_operation_pkey PRIMARY KEY (workspace_id, actor, idempotency_key),
    CONSTRAINT iga_operation_result_chk CHECK (NOT result_kept OR (state = 'completed' AND response_body IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS idx_iga_operation_expiry
    ON public.iga_operation (workspace_id, expires_at);

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.iga_operation');
    END IF;
END $$;
