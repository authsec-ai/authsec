-- ============================================================================
-- 571: what happens to a finding after its fix (AS-508..512).
--
-- 1. exposure_reassessment: one row per question "is this finding's resource
--    still exposed?". trigger says who asked:
--      fix_applied   AWS shows a fix's settings in place for the first time
--      fix_verified  the fix was verified while the finding was still open
--      fix_changed   a verified fix was checked and its settings differ now
--      person        someone asked (requested_by)
--    The exposure worker reads just that resource, stores the reading in the
--    inventory and re-evaluates. A row without finished_at is the queue: it
--    survives a restart, and there is at most one per finding.
--      outcome  present    the reading still shows the exposure
--               clear      it no longer does
--               incomplete it could not be read; reason says what failed
--
-- 2. agent_remediation_check: what each check of a fix found. The record made
--    when a fix was verified (agent_remediation.proof) is never overwritten by
--    a later check, and until now the later answer was kept nowhere.
--    Consecutive automatic checks with the same answer are one row (count).
--      settings  holds       AWS (or AuthSec's own record) shows the fix's end state
--                differs     it shows something else
--                unreadable  it could not be read
--                not_applied a step hasn't run yet
--
-- 3. cloud_s3_public_access.public_statements: the bucket policy statements
--    open to everyone: id, actions, resources and whether a condition limits
--    them. Never the document, nor a condition's values.
--
-- Expand only. Idempotent. 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.exposure_reassessment (
    id             uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id   uuid        NOT NULL,
    exposure_id    uuid        NOT NULL,
    remediation_id uuid,
    trigger        text        NOT NULL,
    requested_by   uuid,
    requested_at   timestamptz NOT NULL DEFAULT now(),
    started_at     timestamptz,
    finished_at    timestamptz,
    outcome        text        NOT NULL DEFAULT '',
    reason         text        NOT NULL DEFAULT '',
    CONSTRAINT exposure_reassessment_pkey PRIMARY KEY (id),
    CONSTRAINT exposure_reassessment_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT exposure_reassessment_workspace_id_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT exposure_reassessment_exposure_fkey FOREIGN KEY (workspace_id, exposure_id)
        REFERENCES public.exposure (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT exposure_reassessment_trigger_chk CHECK (trigger IN ('fix_applied', 'fix_verified', 'fix_changed', 'person')),
    CONSTRAINT exposure_reassessment_person_chk CHECK ((trigger = 'person') = (requested_by IS NOT NULL)),
    CONSTRAINT exposure_reassessment_outcome_chk CHECK (outcome IN ('', 'present', 'clear', 'incomplete')),
    CONSTRAINT exposure_reassessment_done_chk CHECK ((finished_at IS NULL) = (outcome = '')),
    CONSTRAINT exposure_reassessment_reason_chk CHECK (length(reason) <= 2000 AND (outcome <> 'incomplete' OR reason <> ''))
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_exposure_reassessment_open
    ON public.exposure_reassessment (workspace_id, exposure_id) WHERE finished_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_exposure_reassessment_exposure
    ON public.exposure_reassessment (workspace_id, exposure_id, requested_at DESC);

COMMENT ON TABLE public.exposure_reassessment IS
    'One reading of one finding''s resource after a fix or on request: why it was asked, when it ran, and whether the exposure is still there.';

CREATE TABLE IF NOT EXISTS public.agent_remediation_check (
    id               uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id     uuid        NOT NULL,
    remediation_id   uuid        NOT NULL,
    checked_by       uuid,
    proven           boolean     NOT NULL,
    settings         text        NOT NULL,
    missing          jsonb       NOT NULL DEFAULT '[]'::jsonb,
    cannot_verify    jsonb       NOT NULL DEFAULT '[]'::jsonb,
    observed         jsonb       NOT NULL DEFAULT '[]'::jsonb,
    first_checked_at timestamptz NOT NULL,
    checked_at       timestamptz NOT NULL,
    count            integer     NOT NULL DEFAULT 1,
    CONSTRAINT agent_remediation_check_pkey PRIMARY KEY (id),
    CONSTRAINT agent_remediation_check_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT agent_remediation_check_workspace_id_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT agent_remediation_check_remediation_fkey FOREIGN KEY (workspace_id, remediation_id)
        REFERENCES public.agent_remediation (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT agent_remediation_check_settings_chk CHECK (settings IN ('holds', 'differs', 'unreadable', 'not_applied')),
    CONSTRAINT agent_remediation_check_proven_chk CHECK (NOT proven OR settings = 'holds'),
    CONSTRAINT agent_remediation_check_json_chk CHECK (jsonb_typeof(missing) = 'array'
        AND jsonb_typeof(cannot_verify) = 'array' AND jsonb_typeof(observed) = 'array'),
    CONSTRAINT agent_remediation_check_count_chk CHECK (count >= 1 AND checked_at >= first_checked_at)
);
CREATE INDEX IF NOT EXISTS idx_agent_remediation_check_fix
    ON public.agent_remediation_check (workspace_id, remediation_id, checked_at DESC);

COMMENT ON TABLE public.agent_remediation_check IS
    'What each check of a fix found: whether its settings still hold, and what was missing. Consecutive equal automatic checks are one row.';

ALTER TABLE public.cloud_s3_public_access
    ADD COLUMN IF NOT EXISTS public_statements jsonb NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE public.cloud_s3_public_access DROP CONSTRAINT IF EXISTS cloud_s3_public_access_statements_chk;
ALTER TABLE public.cloud_s3_public_access ADD CONSTRAINT cloud_s3_public_access_statements_chk
    CHECK (jsonb_typeof(public_statements) = 'array');
COMMENT ON COLUMN public.cloud_s3_public_access.public_statements IS
    'The bucket policy statements open to everyone: sid, actions, resources, conditional. Never the document or a condition''s values.';

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.exposure_reassessment');
        PERFORM public.tenancy_enable_rls('public.agent_remediation_check');
    END IF;
END $$;
