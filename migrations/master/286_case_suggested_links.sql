-- 286_case_suggested_links.sql
--
-- SecOps C5 (SPEC-authsec-iga-backend.md §6.6, as revised): a MEDIUM
-- indicator (the same identity with the same source IP or user-agent family)
-- never joins an alert to a case automatically. It is recorded as a
-- suggested link between the case and the alert, with its reason (the
-- matched indicators), and an operator accepts it (the alert joins the case,
-- join_strength 'medium', added_by the operator) or rejects it (the alert
-- stays out; the pair is never suggested again: UNIQUE (workspace, case,
-- alert)).
--
-- agent_case_suggestion: one row per (case, alert) pair, pending until
-- decided; decided_by/decided_at name the operator and the time. Both ends in
-- the same workspace (composite foreign keys). RLS like every workspace
-- table.
--
-- Expand only; idempotent. 001_bootstrap.sql carries the same statements at
-- its end.

CREATE TABLE IF NOT EXISTS public.agent_case_suggestion (
    id              uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id    uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    case_id         uuid        NOT NULL,
    alert_id        uuid        NOT NULL,
    strength        text        NOT NULL DEFAULT 'medium' CHECK (strength IN ('medium')),
    indicators      text[]      NOT NULL DEFAULT '{}',
    reason          text        NOT NULL CHECK (btrim(reason) <> '' AND char_length(reason) <= 2000),
    state           text        NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'accepted', 'rejected')),
    created_at      timestamptz NOT NULL DEFAULT now(),
    decided_by      uuid,
    decided_at      timestamptz,
    decision_reason text        NOT NULL DEFAULT '' CHECK (char_length(decision_reason) <= 1000),
    UNIQUE (workspace_id, id),
    -- A pair is suggested once: a rejected pair is never suggested again.
    UNIQUE (workspace_id, case_id, alert_id),
    CONSTRAINT agent_case_suggestion_decided_chk
        CHECK ((state = 'pending') = (decided_at IS NULL) AND (decided_at IS NULL) = (decided_by IS NULL)),
    FOREIGN KEY (workspace_id, case_id) REFERENCES public.agent_case (workspace_id, id) ON DELETE CASCADE,
    FOREIGN KEY (workspace_id, alert_id) REFERENCES public.agent_alert (workspace_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_agent_case_suggestion_case
    ON public.agent_case_suggestion (workspace_id, case_id, state);
CREATE INDEX IF NOT EXISTS idx_agent_case_suggestion_alert
    ON public.agent_case_suggestion (workspace_id, alert_id);

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agent_case_suggestion');
    END IF;
END $$;
