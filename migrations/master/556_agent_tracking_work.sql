-- ============================================================================
-- 556: agent_tracking_work -- what a tracking decision still needs.
--
-- The alert pipeline commits an event's alerts and its "seen" marker, then
-- writes the event's shadow decision (agent_tracking_decision, 475) in a
-- transaction of its own. A crash or a failed write between the two lost the
-- decision for good: the marker keeps the event from being evaluated again.
--
-- One row per event is now written WITH the marker and the alerts (inside a
-- savepoint, so it can never fail or roll back alerting) and removed in the
-- transaction that writes the decision. What is left is decided by
-- RunTrackingDecisionRecovery from the inputs captured here: never by raising
-- an alert again.
--
-- capture holds the redacted evidence record and what the live pipeline had
-- already worked out in memory (the baseline before the event, its findings,
-- the provenance checks). Never a secret, a request body, an error message,
-- a policy document or a token.
--
-- state: pending (waiting for its decision), failed (kept failing; still
-- retried once a day). Rows whose evidence is gone are purged with it, and a
-- removed integration's purge deletes its rows (IntegrationPurgeRules).
--
-- Also an index on agent_tracking_decision for an identity's proven runs.
--
-- Expand only. Idempotent. 001_bootstrap.sql carries the same block at its end.
-- Rollback: the older build never reads the table; dropping it loses only the
-- decisions still waiting.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.agent_tracking_work (
    workspace_id    uuid        NOT NULL,
    provider        text        NOT NULL,
    event_id        text        NOT NULL,
    connector_id    uuid,
    identity_id     uuid,
    event_time      timestamptz NOT NULL,
    policy_version  text        NOT NULL,
    capture         jsonb       NOT NULL,
    state           text        NOT NULL DEFAULT 'pending',
    attempts        integer     NOT NULL DEFAULT 0,
    last_error      text        NOT NULL DEFAULT '',
    captured_at     timestamptz NOT NULL DEFAULT now(),
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT agent_tracking_work_pkey PRIMARY KEY (workspace_id, provider, event_id),
    CONSTRAINT agent_tracking_work_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT agent_tracking_work_provider_chk CHECK (provider IN ('aws', 'azure', 'k8s', 'gateway')),
    CONSTRAINT agent_tracking_work_event_chk CHECK (length(event_id) BETWEEN 1 AND 256),
    CONSTRAINT agent_tracking_work_policy_chk CHECK (length(policy_version) BETWEEN 1 AND 64),
    CONSTRAINT agent_tracking_work_state_chk CHECK (state IN ('pending', 'failed')),
    CONSTRAINT agent_tracking_work_attempts_chk CHECK (attempts >= 0),
    CONSTRAINT agent_tracking_work_error_chk CHECK (length(last_error) <= 64),
    CONSTRAINT agent_tracking_work_capture_chk CHECK (jsonb_typeof(capture) = 'object' AND pg_column_size(capture) <= 32768)
);
-- The recovery worker: what is due.
CREATE INDEX IF NOT EXISTS idx_agent_tracking_work_due
    ON public.agent_tracking_work (workspace_id, next_attempt_at);
-- The purge of a removed integration.
CREATE INDEX IF NOT EXISTS idx_agent_tracking_work_connector
    ON public.agent_tracking_work (workspace_id, connector_id);
-- An identity's page counts the runs its decisions prove.
CREATE INDEX IF NOT EXISTS idx_agent_tracking_decision_identity
    ON public.agent_tracking_decision (workspace_id, identity_id, event_time DESC);

COMMENT ON TABLE public.agent_tracking_work IS
    'Events whose shadow tracking decision is not written yet: written with the alert, removed with the decision. Read by nothing live.';

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agent_tracking_work');
    END IF;
END $$;
