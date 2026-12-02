-- ============================================================================
-- 310: access-key workflows (SPEC-authsec-iga-backend §7.1 key row, §7.2,
-- §7.3; SecOps review fix F1).
--
-- 1. A remediation step can be HELD for an explicit action: a rotation's
--    old-key deactivation and deletion are never run by time (DECISION F1-1;
--    the 24-hour automatic deactivation is gone). 'in_flight' is admitted
--    beside it: a held step's write is recorded as in flight before AWS is
--    called, so an unknown outcome is reconciled by a read, never written
--    again (the write-safety fix records the same state for the other steps).
--    The CHECK is a union of 230's states, these two and L3's
--    'needs_attention' (341), so it applies over a database that already
--    has 341 (343 restores the union after 341 on a fresh install).
-- 2. agent_leaked_key: the compromise-recovery workflow of one long-term
--    access key (AKIA...), the key flagged "suspected compromised": started
--    from an alert, a case or the key id, with its owner, its origin, the
--    rotation that replaces it and its state. One open workflow per key.
-- 3. agent_leaked_key_stop: the stops (C7 containments) the workflow started
--    or took over: the key stop, and sessions_before stops for sessions
--    already issued from the key.
--
-- Every reference is (workspace_id, x_id) against a UNIQUE (workspace_id,
-- id); the owner is a collection fact of the key's account (workspace,
-- connector, identity). A purged alert, case, remediation or identity is
-- cleared, never cascaded. Both tables are under forced row-level security.
-- Expand only. Idempotent. 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

ALTER TABLE public.agent_remediation_step DROP CONSTRAINT IF EXISTS agent_remediation_step_state_check;
ALTER TABLE public.agent_remediation_step ADD CONSTRAINT agent_remediation_step_state_check
    CHECK (state IN ('pending', 'waiting', 'applied', 'skipped', 'failed', 'asked', 'held', 'in_flight', 'needs_attention'));

CREATE TABLE IF NOT EXISTS public.agent_leaked_key (
    id                    uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id          uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    connector_id          uuid        NOT NULL,
    access_key_id         text        NOT NULL CHECK (access_key_id ~ '^AKIA[A-Z0-9]{16}$'),
    identity_id           uuid,
    owner_arn             text        NOT NULL CHECK (owner_arn ~ '^arn:aws[a-z-]*:iam::[0-9]{12}:user/' AND length(owner_arn) <= 2048),
    origin_kind           text        NOT NULL CHECK (origin_kind IN ('alert', 'case', 'key')),
    origin_alert_id       uuid,
    origin_case_id        uuid,
    suspected_compromised boolean     NOT NULL DEFAULT true,
    state                 text        NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'closed')),
    remediation_id        uuid,
    reason                text        NOT NULL CHECK (btrim(reason) <> '' AND length(reason) <= 2000),
    created_by            uuid        NOT NULL,
    created_at            timestamptz NOT NULL DEFAULT now(),
    updated_at            timestamptz NOT NULL DEFAULT now(),
    closed_at             timestamptz,
    closed_reason         text        NOT NULL DEFAULT '' CHECK (length(closed_reason) <= 2000),
    CONSTRAINT agent_leaked_key_pkey PRIMARY KEY (id),
    CONSTRAINT agent_leaked_key_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT agent_leaked_key_connector_fkey FOREIGN KEY (workspace_id, connector_id)
        REFERENCES public.cloud_connector (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT agent_leaked_key_identity_fkey FOREIGN KEY (workspace_id, connector_id, identity_id)
        REFERENCES public.cloud_identity (workspace_id, connector_id, id) ON DELETE SET NULL (identity_id),
    CONSTRAINT agent_leaked_key_alert_fkey FOREIGN KEY (workspace_id, origin_alert_id)
        REFERENCES public.agent_alert (workspace_id, id) ON DELETE SET NULL (origin_alert_id),
    CONSTRAINT agent_leaked_key_case_fkey FOREIGN KEY (workspace_id, origin_case_id)
        REFERENCES public.agent_case (workspace_id, id) ON DELETE SET NULL (origin_case_id),
    CONSTRAINT agent_leaked_key_remediation_fkey FOREIGN KEY (workspace_id, remediation_id)
        REFERENCES public.agent_remediation (workspace_id, id) ON DELETE SET NULL (remediation_id),
    CONSTRAINT agent_leaked_key_origin_chk CHECK (origin_kind <> 'key' OR (origin_alert_id IS NULL AND origin_case_id IS NULL)),
    CONSTRAINT agent_leaked_key_closed_chk CHECK ((state = 'closed') = (closed_at IS NOT NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_leaked_key_open
    ON public.agent_leaked_key (workspace_id, access_key_id) WHERE state = 'open';
CREATE INDEX IF NOT EXISTS idx_agent_leaked_key_list
    ON public.agent_leaked_key (workspace_id, created_at DESC, id);
CREATE INDEX IF NOT EXISTS idx_agent_leaked_key_remediation
    ON public.agent_leaked_key (workspace_id, remediation_id) WHERE remediation_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS public.agent_leaked_key_stop (
    workspace_id   uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    leaked_key_id  uuid        NOT NULL,
    containment_id uuid        NOT NULL,
    kind           text        NOT NULL CHECK (kind IN ('key', 'sessions_before')),
    linked_by      uuid        NOT NULL,
    linked_at      timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT agent_leaked_key_stop_pkey PRIMARY KEY (workspace_id, leaked_key_id, containment_id),
    CONSTRAINT agent_leaked_key_stop_key_fkey FOREIGN KEY (workspace_id, leaked_key_id)
        REFERENCES public.agent_leaked_key (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT agent_leaked_key_stop_containment_fkey FOREIGN KEY (workspace_id, containment_id)
        REFERENCES public.agent_containment (workspace_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_agent_leaked_key_stop_containment
    ON public.agent_leaked_key_stop (workspace_id, containment_id);

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agent_leaked_key');
        PERFORM public.tenancy_enable_rls('public.agent_leaked_key_stop');
    END IF;
END $$;

COMMENT ON TABLE public.agent_leaked_key IS
    'Compromise recovery of one long-term access key (SecOps F1): scope, stops, blast radius, rotation, close. One open per key.';
COMMENT ON TABLE public.agent_leaked_key_stop IS
    'The C7 stops (key, sessions_before) a leaked-key workflow started or took over.';
