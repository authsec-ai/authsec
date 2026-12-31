-- ============================================================================
-- 535: what the scheduled CloudTrail poll left out, per connector and region
-- (AS-370).
--
-- The poll leaves out exactly one event: EventBridge's own successful
-- sts:AssumeRole of the connector's recorded event stream invoke role
-- (services/agent_poll_exclusion.go ownEventBridgeInvocation). Those events
-- are not stored or evaluated, so this row keeps collection health visible:
-- how many were left out in all (total_count; events newer than the last one
-- counted, so the poll's one-hour overlap never counts an event twice), in
-- the last read (last_run_seen, overlap included), when a read last left one
-- out and the newest such event's time. Counts and times only: never an
-- event id, an ARN or a payload.
--
-- Expand only. Idempotent. 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.agent_poll_exclusion (
    workspace_id     uuid        NOT NULL,
    connector_id     uuid        NOT NULL,
    source_ref       text        NOT NULL,
    reason           text        NOT NULL,
    total_count      bigint      NOT NULL DEFAULT 0,
    last_run_seen    integer     NOT NULL DEFAULT 0,
    last_run_at      timestamptz NOT NULL,
    last_excluded_at timestamptz,
    last_event_at    timestamptz,
    created_at       timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT agent_poll_exclusion_pkey PRIMARY KEY (workspace_id, connector_id, source_ref, reason),
    CONSTRAINT agent_poll_exclusion_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT agent_poll_exclusion_reason_chk CHECK (reason IN ('own_eventbridge_invocation')),
    CONSTRAINT agent_poll_exclusion_ref_chk CHECK (length(source_ref) BETWEEN 1 AND 300),
    CONSTRAINT agent_poll_exclusion_counts_chk CHECK (total_count >= 0 AND last_run_seen >= 0)
);

COMMENT ON TABLE public.agent_poll_exclusion IS
    'Events the scheduled CloudTrail poll left out (only EventBridge''s own AssumeRole of the connector''s recorded invoke role), per connector, region and reason: counts and times only.';

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agent_poll_exclusion');
    END IF;
END $$;
