-- ============================================================================
-- 390_ai_label_override_alert_history.sql
--
-- Lab review 2026-12-11 (AI workload labelling, replayed history, noise).
--
-- 1. agent_label_override: an analyst's correction of an identity's AI label.
--    The label itself is still computed on read (services/
--    agent_runtime_inference.go); this row only overrides it:
--      label 'not_ai_workload'  the identity is not an AI workload (a person
--                               trying the Bedrock playground, a one-off
--                               test): it loses the AI label everywhere
--                               (alerts, inventory, activity)
--      label 'ai_workload'      the identity is an AI workload whatever the
--                               time window or the human signals say
--    Keyed by the connector and the identity's ARN, with the incarnation
--    (identity_unique_id, the RoleId / UserId; '' when not collected): a role
--    recreated under the same ARN is another principal and is not covered.
--    Not keyed by cloud_identity.id, so a purge and reconnect (which rebuild
--    the inventory under new ids) keep the analyst's decision. An override
--    may expire (expires_at); a NULL expiry stands until removed.
--    'not_ai_workload' hides the AI-only detections, so it is applied only
--    by a second person (pending_change kind agent_label_override):
--    approved_by and pending_change_id record who and which request; both
--    NULL for a change that applied at once (it tightened).
--
-- 2. agent_alert.historical: the alert's activity happened before AuthSec
--    started monitoring the account (the connector's attrs.monitoring_since,
--    set by each onboard that starts monitoring; the operator chooses how
--    much past activity to import, attrs.history_days / history_from). Such
--    an alert is recorded for context only: it joins no case (the cluster
--    worker skips it) and is sent to no Slack or SIEM endpoint. Existing
--    rows: false.
--
-- 3. agent_alert.recurrence_count / recurrence_key: later runs of the same
--    recurring pattern (same identity, rule, call, object, user agent and
--    place; recurrence_key is its fingerprint, '' for rules that never fold)
--    counted on the open alert instead of opening a new alert (and case)
--    every day.
--
-- Numbered 390: GitHub authsec-staging holds 385 (385_case_subject_deleted).
--
-- Expand only: a new table, three columns with defaults. No row changes.
-- Idempotent. 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.agent_label_override (
    id                 uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id       uuid        NOT NULL,
    connector_id       uuid        NOT NULL,
    identity_arn       text        NOT NULL CHECK (length(identity_arn) BETWEEN 1 AND 2048),
    identity_unique_id text        NOT NULL DEFAULT '' CHECK (length(identity_unique_id) <= 128),
    label              text        NOT NULL,
    reason             text        NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
    decided_by         uuid        NOT NULL,
    decided_at         timestamptz NOT NULL DEFAULT now(),
    expires_at         timestamptz,
    CONSTRAINT agent_label_override_pkey PRIMARY KEY (id),
    CONSTRAINT agent_label_override_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT agent_label_override_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT agent_label_override_connector_fkey FOREIGN KEY (workspace_id, connector_id)
        REFERENCES public.cloud_connector (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT agent_label_override_subject_key UNIQUE (workspace_id, connector_id, identity_arn, identity_unique_id),
    CONSTRAINT agent_label_override_label_chk CHECK (label IN ('ai_workload', 'not_ai_workload')),
    CONSTRAINT agent_label_override_expiry_chk CHECK (expires_at IS NULL OR expires_at > decided_at)
);
CREATE INDEX IF NOT EXISTS idx_agent_label_override_ws_connector
    ON public.agent_label_override (workspace_id, connector_id);
ALTER TABLE public.agent_label_override ADD COLUMN IF NOT EXISTS approved_by uuid;
ALTER TABLE public.agent_label_override ADD COLUMN IF NOT EXISTS pending_change_id uuid;

COMMENT ON TABLE public.agent_label_override IS
    'An analyst''s correction of an AWS identity''s computed AI label (ai_workload / not_ai_workload), per connector, ARN and incarnation.';

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agent_label_override');
    END IF;
END $$;

ALTER TABLE public.agent_alert ADD COLUMN IF NOT EXISTS historical boolean NOT NULL DEFAULT false;
ALTER TABLE public.agent_alert ADD COLUMN IF NOT EXISTS recurrence_count integer NOT NULL DEFAULT 0;
ALTER TABLE public.agent_alert ADD COLUMN IF NOT EXISTS recurrence_key text NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_agent_alert_ws_historical_created
    ON public.agent_alert (workspace_id, historical, created_at DESC);
