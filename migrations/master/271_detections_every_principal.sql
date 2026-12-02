-- ============================================================================
-- 271: detections for every principal (SPEC-authsec-iga-backend §6.4, §6.5;
-- SecOps C4).
--
-- 1. agent_alert admits the C4 rules (R-*) and two subject labels: 'identity'
--    (an inventory identity with no AI label) and 'unresolved' (a principal
--    the inventory does not hold: an unknown access key, a principal of
--    another account, an anonymous caller, the root user). For 'unresolved'
--    identity_id is a stable id derived from the principal or key (no row
--    behind it; identity_id never had a foreign key, 150). The list keeps
--    every label an earlier migration admitted, 'possible_ai_workload'
--    (152) included: the CHECK is replaced whole (batch 3 integration).
-- 2. agent_alert carries the §6.5.4 payload as queryable columns: who (the
--    principal's type and ARN, the access key of the first cited event and
--    every key cited, the session, the source IP(s), the user agent), whether
--    the subject is AI-labelled, whether the cited evidence succeeded or was
--    attempted ('reported' for a GuardDuty finding), and the rule's coverage
--    state when the alert opened. access_key_ids is what grouping by
--    attacker key reads (GIN index).
-- 3. agent_alert_baseline admits the §6.4 kinds (first-seen action, resource,
--    destination, IP, network, user-agent family; per long-term key network,
--    family and first observation; other accounts reached; roles passed).
-- 4. agent_detect_state: the R-* rules' state per identity and key or
--    session (kind 'window'), and the workspace-wide chain (scope_id = the
--    nil uuid): credentials issued ('issued', key = the key id) and Cognito
--    sign-ups ('signup', key = the account). Rows expire (expires_at).
--
-- Expand only. Idempotent: safe to run again.
-- 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

ALTER TABLE public.agent_alert DROP CONSTRAINT IF EXISTS agent_alert_detection_check;
ALTER TABLE public.agent_alert DROP CONSTRAINT IF EXISTS agent_alert_detection_chk;
ALTER TABLE public.agent_alert ADD CONSTRAINT agent_alert_detection_chk
    CHECK (detection IN ('D1','D2','D3','D4','D5','D6','D7','D8','COV-01','USAGE-02','USAGE-03',
                         'R-REFUSED-SWEEP','R-LOG-SECRET-SEARCH','R-SECRET-SWEEP','R-COGNITO-CHAIN','R-ANON-S3',
                         'R-WRITE-DELETE','R-RHYTHM','R-FAST-PIVOT','R-KEY-NEW-PLACE','R-OFF-AWS-ROLE-CREDS',
                         'R-XACCOUNT','R-MODEL-THEN-ACT','R-INDICATOR','R-GUARDDUTY'));
ALTER TABLE public.agent_alert DROP CONSTRAINT IF EXISTS agent_alert_subject_label_check;
ALTER TABLE public.agent_alert DROP CONSTRAINT IF EXISTS agent_alert_subject_label_chk;
ALTER TABLE public.agent_alert ADD CONSTRAINT agent_alert_subject_label_chk
    CHECK (subject_label IN ('ai_workload', 'suggested_agent', 'agent', 'source', 'provider_key', 'identity', 'unresolved',
                             'possible_ai_workload'));

ALTER TABLE public.agent_alert
    ADD COLUMN IF NOT EXISTS subject_ai      boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS principal_type  text    NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS principal_arn   text    NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS access_key_id   text    NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS access_key_ids  text[]  NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS session_key     text    NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS source_ip       text    NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS source_ips      text[]  NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS user_agent      text    NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS evidence_result text    NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS coverage_state  text    NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS coverage_reason text    NOT NULL DEFAULT '';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'agent_alert_c4_payload_chk'
                      AND conrelid = 'public.agent_alert'::regclass) THEN
        ALTER TABLE public.agent_alert ADD CONSTRAINT agent_alert_c4_payload_chk CHECK (
            evidence_result IN ('', 'succeeded', 'attempted', 'reported')
            AND coverage_state IN ('', 'available', 'degraded', 'unavailable')
            AND length(principal_arn) <= 2048 AND length(access_key_id) <= 128 AND length(session_key) <= 2600
            AND length(source_ip) <= 512 AND length(user_agent) <= 512 AND length(coverage_reason) <= 1000
            AND cardinality(access_key_ids) <= 50 AND cardinality(source_ips) <= 50);
    END IF;
END $$;

-- Alerts opened before: AI-labelled subjects are the ones detections ran for.
UPDATE public.agent_alert SET subject_ai = true
 WHERE NOT subject_ai AND subject_label IN ('ai_workload', 'suggested_agent', 'agent');

CREATE INDEX IF NOT EXISTS idx_agent_alert_ws_access_key
    ON public.agent_alert (workspace_id, access_key_id) WHERE access_key_id <> '';
CREATE INDEX IF NOT EXISTS idx_agent_alert_access_key_ids
    ON public.agent_alert USING gin (access_key_ids);
CREATE INDEX IF NOT EXISTS idx_agent_alert_ws_session
    ON public.agent_alert (workspace_id, session_key) WHERE session_key <> '';

ALTER TABLE public.agent_alert_baseline DROP CONSTRAINT IF EXISTS agent_alert_baseline_kind_check;
ALTER TABLE public.agent_alert_baseline DROP CONSTRAINT IF EXISTS agent_alert_baseline_kind_chk;
ALTER TABLE public.agent_alert_baseline ADD CONSTRAINT agent_alert_baseline_kind_chk
    CHECK (kind IN ('model', 'role', 'ip', 'region', 'hourly', 'denied', 'observed',
                    'action', 'resource', 'dest', 'ip_any', 'net', 'ua', 'key_net', 'key_ua', 'key_observed',
                    'xacct', 'passrole'));

CREATE TABLE IF NOT EXISTS public.agent_detect_state (
    workspace_id uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    -- The identity (or the unresolved principal's derived id); the nil uuid
    -- for the workspace-wide chain.
    scope_id     uuid        NOT NULL,
    kind         text        NOT NULL CHECK (kind IN ('window', 'issued', 'signup')),
    key          text        NOT NULL CHECK (length(key) BETWEEN 1 AND 2600),
    state        jsonb       NOT NULL DEFAULT '{}'::jsonb CHECK (pg_column_size(state) <= 16384),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    PRIMARY KEY (workspace_id, scope_id, kind, key)
);
CREATE INDEX IF NOT EXISTS idx_agent_detect_state_expiry
    ON public.agent_detect_state (workspace_id, expires_at);

COMMENT ON TABLE public.agent_detect_state IS
    'Detection rule state: per identity and key or session (windows), and the workspace chain (credentials issued, Cognito sign-ups).';

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agent_detect_state');
    END IF;
END $$;
