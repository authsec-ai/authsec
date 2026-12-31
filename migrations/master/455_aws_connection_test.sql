-- ============================================================================
-- 455: aws_connection_test -- an AWS integration's "Test connection" runs
-- (P3 health, AS-291; wt/CONTRACT-aws-health.md §H.5).
--
-- One row per test: AuthSec assumes the connector's discovery role with the
-- session name authsec-test-<8 hex>, makes one harmless read
-- (iam:GetAccountSummary), and the stream ingest marks the row received and
-- processed when that event arrives through the connector's EventBridge
-- delivery. destination_check is the synthetic configuration check (rule,
-- target, API destination and connection states; never a secret). At most
-- one running test per connector (partial unique index). Nothing here is a
-- credential or an event payload: the AWS request id and the CloudTrail event
-- id are identifiers only.
--
-- Expand only. Idempotent. 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.aws_connection_test (
    id                 uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id       uuid        NOT NULL,
    connector_id       uuid        NOT NULL,
    created_by         text        NOT NULL DEFAULT '',
    status             text        NOT NULL DEFAULT 'running',
    session_name       text        NOT NULL,
    role_arn           text        NOT NULL DEFAULT '',
    event_name         text        NOT NULL DEFAULT 'GetAccountSummary',
    aws_request_id     text        NOT NULL DEFAULT '',
    generated_at       timestamptz,
    recorded_at        timestamptz,
    recorded_event_id  text        NOT NULL DEFAULT '',
    lookup_checked_at  timestamptz,
    received_at        timestamptz,
    received_event_id  text        NOT NULL DEFAULT '',
    received_region    text        NOT NULL DEFAULT '',
    processed_at       timestamptz,
    destination_check  jsonb       NOT NULL DEFAULT '{}'::jsonb,
    error_code         text        NOT NULL DEFAULT '',
    error_message      text        NOT NULL DEFAULT '',
    deadline_at        timestamptz NOT NULL,
    finished_at        timestamptz,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT aws_connection_test_pkey PRIMARY KEY (id),
    CONSTRAINT aws_connection_test_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT aws_connection_test_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT aws_connection_test_connector_fkey FOREIGN KEY (workspace_id, connector_id)
        REFERENCES public.cloud_connector (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT aws_connection_test_status_chk CHECK (status IN ('running', 'passed', 'failed', 'timed_out')),
    CONSTRAINT aws_connection_test_session_chk CHECK (session_name ~ '^authsec-test-[0-9a-f]{8}$'),
    CONSTRAINT aws_connection_test_text_chk CHECK (length(role_arn) <= 2048 AND length(aws_request_id) <= 128
        AND length(recorded_event_id) <= 256 AND length(received_event_id) <= 256 AND length(received_region) <= 64
        AND length(error_code) <= 100 AND length(error_message) <= 2000 AND length(created_by) <= 256
        AND length(event_name) <= 128),
    CONSTRAINT aws_connection_test_check_chk CHECK (jsonb_typeof(destination_check) = 'object'
        AND pg_column_size(destination_check) <= 32768)
);
-- One running test per connector.
CREATE UNIQUE INDEX IF NOT EXISTS uq_aws_connection_test_running
    ON public.aws_connection_test (workspace_id, connector_id)
    WHERE status = 'running';
-- The connector's recent tests, and the ingest's match by session name.
CREATE INDEX IF NOT EXISTS idx_aws_connection_test_connector
    ON public.aws_connection_test (workspace_id, connector_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_aws_connection_test_session
    ON public.aws_connection_test (workspace_id, connector_id, session_name);

COMMENT ON TABLE public.aws_connection_test IS
    'AWS integration test-connection runs: a synthetic destination check and an end-to-end CloudTrail delivery test; identifiers only, never secrets or payloads.';

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.aws_connection_test');
    END IF;
END $$;
