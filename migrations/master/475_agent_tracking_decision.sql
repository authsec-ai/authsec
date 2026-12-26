-- ============================================================================
-- 475: agent_tracking_decision -- persisted SHADOW decisions of the tracking
-- policy (tracking/1; wt/BRIEF-tracking-parallel.md §2, §3 Agent A).
--
-- One row per (workspace, provider, event id, policy version, revision):
-- what policy tracking/1 would have decided for one received event, written
-- by the alert pipeline AFTER its own transaction commits, in a separate
-- workspace transaction. A revision is written only when the interpretation
-- changes; the first one (revision 1) and every earlier one stay. Nothing
-- live reads this table: no alert, case, severity, suppression, quiet rule,
-- notification or containment depends on it (mode is always 'shadow').
--
-- observed is the live decision at that moment (detections, severities,
-- suppressed or quiet, alert ids); context what the decision read (target,
-- sensitivity, actor class, explained-by). Neither ever holds a secret, a
-- request body, an error message or a token.
--
-- Retention: 180 days by decided_at (RunTrackingDecisionRetention,
-- AUTHSEC_DISABLE_TRACKING_DECISION_RETENTION=true stops it on a replica).
-- A removed integration's purge deletes its rows (IntegrationPurgeRules).
--
-- Expand only. Idempotent. 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.agent_tracking_decision (
    id               uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id     uuid        NOT NULL,
    provider         text        NOT NULL,
    event_id         text        NOT NULL,
    evidence_id      uuid,
    connector_id     uuid,
    identity_id      uuid,
    event_time       timestamptz NOT NULL,
    decided_at       timestamptz NOT NULL DEFAULT now(),
    policy_version   text        NOT NULL,
    revision         integer     NOT NULL DEFAULT 1,
    mode             text        NOT NULL DEFAULT 'shadow',
    disposition      text        NOT NULL,
    severity         text,
    impact           text        NOT NULL DEFAULT 'unknown',
    suspicion        text        NOT NULL DEFAULT 'unknown',
    evidence_quality text        NOT NULL DEFAULT 'unknown',
    reasons          text[]      NOT NULL DEFAULT '{}'::text[],
    evidence_refs    text[]      NOT NULL DEFAULT '{}'::text[],
    observed         jsonb       NOT NULL DEFAULT '{}'::jsonb,
    context          jsonb       NOT NULL DEFAULT '{}'::jsonb,
    historical       boolean     NOT NULL DEFAULT false,
    test             boolean     NOT NULL DEFAULT false,
    CONSTRAINT agent_tracking_decision_pkey PRIMARY KEY (id),
    CONSTRAINT agent_tracking_decision_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT agent_tracking_decision_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT agent_tracking_decision_revision_key
        UNIQUE (workspace_id, provider, event_id, policy_version, revision),
    CONSTRAINT agent_tracking_decision_provider_chk CHECK (provider IN ('aws', 'azure', 'k8s', 'gateway')),
    CONSTRAINT agent_tracking_decision_event_chk CHECK (length(event_id) BETWEEN 1 AND 256),
    CONSTRAINT agent_tracking_decision_policy_chk CHECK (length(policy_version) BETWEEN 1 AND 64),
    CONSTRAINT agent_tracking_decision_revision_chk CHECK (revision >= 1),
    CONSTRAINT agent_tracking_decision_mode_chk CHECK (mode IN ('shadow')),
    CONSTRAINT agent_tracking_decision_disposition_chk CHECK (disposition IN
        ('timeline', 'queue', 'urgent', 'immediate', 'unmapped', 'test', 'quiet_explained')),
    CONSTRAINT agent_tracking_decision_severity_chk CHECK (severity IS NULL OR severity IN ('low', 'medium', 'high', 'critical')),
    CONSTRAINT agent_tracking_decision_levels_chk CHECK (
        impact IN ('none', 'low', 'medium', 'high', 'unknown')
        AND suspicion IN ('none', 'low', 'medium', 'high', 'unknown')
        AND evidence_quality IN ('none', 'low', 'medium', 'high', 'unknown')),
    CONSTRAINT agent_tracking_decision_json_chk CHECK (jsonb_typeof(observed) = 'object' AND jsonb_typeof(context) = 'object'
        AND pg_column_size(observed) <= 16384 AND pg_column_size(context) <= 16384),
    CONSTRAINT agent_tracking_decision_arrays_chk CHECK (cardinality(reasons) <= 32 AND cardinality(evidence_refs) <= 64)
);
-- The tracking read: an event's decisions, newest revision first.
CREATE INDEX IF NOT EXISTS idx_agent_tracking_decision_event
    ON public.agent_tracking_decision (workspace_id, provider, event_id, revision DESC);
-- Timeline and replay reads by event time.
CREATE INDEX IF NOT EXISTS idx_agent_tracking_decision_time
    ON public.agent_tracking_decision (workspace_id, event_time DESC, id DESC);
-- The purge of a removed integration, and retention by decision time.
CREATE INDEX IF NOT EXISTS idx_agent_tracking_decision_connector
    ON public.agent_tracking_decision (workspace_id, connector_id);
CREATE INDEX IF NOT EXISTS idx_agent_tracking_decision_retention
    ON public.agent_tracking_decision (workspace_id, decided_at);

COMMENT ON TABLE public.agent_tracking_decision IS
    'Shadow tracking decisions (tracking/1): one row per event, policy version and revision; observed = the live decision at that moment. Read by nothing live.';

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agent_tracking_decision');
    END IF;
END $$;
