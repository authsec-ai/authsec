-- ============================================================================
-- 350_agent_indicator_entry.sql
--
-- SecOps next-detection N1 (PR #114 review §2 "R-INDICATOR has no write
-- route"; SPEC-authsec-iga-backend §6.5.3: "stored as data and updated without
-- a deploy").
--
-- agent_indicator_feed (272) is PLATFORM data (no workspace_id, no RLS) and
-- AuthSec has no platform realm yet (ADR-0001 §4.4: platform operations are
-- unavailable to tenants until it exists), so no workspace token may write it.
-- This table is each workspace's own R-INDICATOR entries, added to the
-- platform feed when its detections run (never replacing or silencing a
-- platform entry: quieting is a suppression's job):
--   kind        'ip' (an address or CIDR) or 'user_agent' (a substring)
--   source      where the indicator comes from (a report, a case), required
--   expires_at  every entry ends (at most 365 days after it was added)
--   retired_at  set when it was expired early, by a second person
--               (pending_change kind 'agent_indicator.expire', tier 3)
-- At most one live (not retired) entry per workspace, kind and value.
--
-- Expand only. Idempotent: safe to run again. 001_bootstrap.sql carries the
-- same block at its end.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.agent_indicator_entry (
    id           uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id uuid        NOT NULL,
    kind         text        NOT NULL CHECK (kind IN ('user_agent', 'ip')),
    value        text        NOT NULL CHECK (length(value) BETWEEN 1 AND 256),
    source       text        NOT NULL CHECK (length(source) BETWEEN 1 AND 300),
    added_by     uuid        NOT NULL,
    added_at     timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    retired_at   timestamptz,
    retired_by   uuid,
    retire_reason text       NOT NULL DEFAULT '' CHECK (length(retire_reason) <= 2000),
    CONSTRAINT agent_indicator_entry_pkey PRIMARY KEY (id),
    CONSTRAINT agent_indicator_entry_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT agent_indicator_entry_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT agent_indicator_entry_expiry_chk CHECK (expires_at > added_at AND expires_at <= added_at + interval '366 days')
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_indicator_entry_live
    ON public.agent_indicator_entry (workspace_id, kind, lower(value)) WHERE retired_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_agent_indicator_entry_ws_expiry
    ON public.agent_indicator_entry (workspace_id, expires_at);

COMMENT ON TABLE public.agent_indicator_entry IS
    'A workspace''s own R-INDICATOR entries (IPs/CIDRs, user-agent substrings) with source and expiry; added to the platform feed (agent_indicator_feed) for that workspace only.';

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agent_indicator_entry');
    END IF;
END $$;
