-- ============================================================================
-- 272: GuardDuty findings and the indicator feed (SPEC-authsec-iga-backend
-- §6.5 R-GUARDDUTY, R-INDICATOR; SecOps C4).
--
-- 1. agent_guardduty_finding: one row per workspace and GuardDuty finding id,
--    from the event stream (EventBridge "GuardDuty Finding", source
--    aws.guardduty, through a separate rule). Typed fields only: id, type,
--    severity, the AWS-written title (redacted), the resource's access key,
--    principal, user name and type, the instance and its profile, the API
--    call, caller IP and ASN organisation. A later update of the finding
--    (GuardDuty re-sends it as it changes) updates the row. identity_id and
--    alert_id link it to the identity and the R-GUARDDUTY alert it raised.
-- 2. agent_indicator_feed: the R-INDICATOR list. Platform data, not a
--    workspace's (no workspace_id, no RLS): published attacker indicators
--    (user-agent substrings, IPs or CIDRs) with their source, publication date
--    and the age after which the list is stale (the rule then reads as
--    degraded). An operator adds or retires rows without a deploy. Seeded
--    with the ARTEX address the spec cites (§3, Datadog Security Labs
--    2026-11-09, Unit 42 2026-11-11).
--
-- Expand only. Idempotent: safe to run again.
-- 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.agent_guardduty_finding (
    id                   uuid          PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id         uuid          NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    connector_id         uuid,
    finding_id           text          NOT NULL CHECK (length(finding_id) BETWEEN 1 AND 128),
    finding_arn          text          NOT NULL DEFAULT '' CHECK (length(finding_arn) <= 512),
    finding_type         text          NOT NULL CHECK (length(finding_type) BETWEEN 1 AND 256),
    severity             numeric(4, 1) NOT NULL DEFAULT 0,
    severity_label       text          NOT NULL CHECK (severity_label IN ('high', 'medium', 'low')),
    title                text          NOT NULL DEFAULT '' CHECK (length(title) <= 300),
    account_id           text          NOT NULL DEFAULT '' CHECK (length(account_id) <= 32),
    region               text          NOT NULL DEFAULT '' CHECK (length(region) <= 64),
    resource_type        text          NOT NULL DEFAULT '' CHECK (length(resource_type) <= 64),
    access_key_id        text          NOT NULL DEFAULT '' CHECK (length(access_key_id) <= 128),
    principal_id         text          NOT NULL DEFAULT '' CHECK (length(principal_id) <= 256),
    user_name            text          NOT NULL DEFAULT '' CHECK (length(user_name) <= 256),
    user_type            text          NOT NULL DEFAULT '' CHECK (length(user_type) <= 64),
    instance_id          text          NOT NULL DEFAULT '' CHECK (length(instance_id) <= 64),
    instance_profile_arn text          NOT NULL DEFAULT '' CHECK (length(instance_profile_arn) <= 512),
    api                  text          NOT NULL DEFAULT '' CHECK (length(api) <= 128),
    api_service          text          NOT NULL DEFAULT '' CHECK (length(api_service) <= 128),
    remote_ip            text          NOT NULL DEFAULT '' CHECK (length(remote_ip) <= 64),
    remote_org           text          NOT NULL DEFAULT '' CHECK (length(remote_org) <= 200),
    finding_count        integer       NOT NULL DEFAULT 1,
    archived             boolean       NOT NULL DEFAULT false,
    aws_created_at       timestamptz,
    aws_updated_at       timestamptz   NOT NULL,
    first_seen           timestamptz,
    last_seen            timestamptz,
    identity_id          uuid,
    alert_id             uuid,
    received_at          timestamptz   NOT NULL DEFAULT now(),
    UNIQUE (workspace_id, id),
    UNIQUE (workspace_id, finding_id)
);
CREATE INDEX IF NOT EXISTS idx_agent_guardduty_finding_ws_updated
    ON public.agent_guardduty_finding (workspace_id, aws_updated_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_agent_guardduty_finding_ws_key
    ON public.agent_guardduty_finding (workspace_id, access_key_id) WHERE access_key_id <> '';

COMMENT ON TABLE public.agent_guardduty_finding IS
    'GuardDuty findings delivered by the event stream (typed fields only), linked to the identity and the R-GUARDDUTY alert.';

CREATE TABLE IF NOT EXISTS public.agent_indicator_feed (
    id           uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    kind         text        NOT NULL CHECK (kind IN ('user_agent', 'ip')),
    value        text        NOT NULL CHECK (length(value) BETWEEN 1 AND 256),
    source       text        NOT NULL DEFAULT '' CHECK (length(source) <= 300),
    published_at timestamptz NOT NULL,
    max_age_days integer     NOT NULL DEFAULT 30 CHECK (max_age_days BETWEEN 1 AND 3650),
    added_at     timestamptz NOT NULL DEFAULT now(),
    retired_at   timestamptz,
    UNIQUE (kind, value)
);

COMMENT ON TABLE public.agent_indicator_feed IS
    'Platform-wide R-INDICATOR feed (published attacker user agents and IPs); not workspace data.';

INSERT INTO public.agent_indicator_feed (kind, value, source, published_at, max_age_days)
VALUES ('ip', '103.54.154.40', 'ARTEX (Datadog Security Labs 2026-11-09; Unit 42 2026-11-11)', '2026-11-11T00:00:00Z', 90)
ON CONFLICT (kind, value) DO NOTHING;

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agent_guardduty_finding');
    END IF;
END $$;
