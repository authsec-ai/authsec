-- ============================================================================
-- 515: dedicated broker role suspension and legacy conversion (decisions Q2
-- and Q3 of 2026-12-21 round 2; wt/BRIEF-tracking-round4.md Agent J;
-- AS-342, AS-343).
--
-- Q2: a CONFIRMED trust drift on a DEDICATED binding (a successful read of
-- the role's trust policy that no longer classifies exclusive) suspends NEW
-- brokered sessions until the trust is read exclusive again. suspended_at /
-- suspended_reason / suspended_detail record why and when; the detail keeps
-- the verdict's state and reason codes and the binding's sessions still live
-- at that moment (ids and expiry only; they are listed, never revoked).
-- restored_at is the last restore. Shared and legacy bindings are never
-- suspended (CHECK).
--
-- Q3: a legacy (or shared) binding becomes dedicated through the existing
-- POST /runtime/broker-roles with dedicated: true and an explicit
-- confirmation: the old row is disabled (kept, with its sessions) and points
-- to the dedicated row that replaced it (superseded_by). History is never
-- rewritten: sessions issued under the old row stay on the old row.
--
-- Never stored: the trust document, a principal ARN, a condition value, the
-- ExternalId or error text.
--
-- Expand only. Idempotent. 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

ALTER TABLE public.iga_gov_runtime_broker_role
    ADD COLUMN IF NOT EXISTS suspended_at     timestamptz,
    ADD COLUMN IF NOT EXISTS suspended_reason text,
    ADD COLUMN IF NOT EXISTS suspended_detail jsonb       NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS restored_at      timestamptz,
    ADD COLUMN IF NOT EXISTS superseded_by    uuid;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'iga_gov_rtbr_suspend_chk'
                   AND conrelid = 'public.iga_gov_runtime_broker_role'::regclass) THEN
        ALTER TABLE public.iga_gov_runtime_broker_role ADD CONSTRAINT iga_gov_rtbr_suspend_chk CHECK (
            (suspended_at IS NULL) = (suspended_reason IS NULL)
            AND (suspended_reason IS NULL OR suspended_reason IN ('trust_drift'))
            AND (suspended_at IS NULL OR binding_kind = 'dedicated')
            AND jsonb_typeof(suspended_detail) = 'object' AND pg_column_size(suspended_detail) <= 4096
            AND (superseded_by IS NULL OR (state = 'disabled' AND binding_kind <> 'dedicated')));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'iga_gov_rtbr_superseded_fk'
                   AND conrelid = 'public.iga_gov_runtime_broker_role'::regclass) THEN
        ALTER TABLE public.iga_gov_runtime_broker_role ADD CONSTRAINT iga_gov_rtbr_superseded_fk
            FOREIGN KEY (workspace_id, superseded_by) REFERENCES public.iga_gov_runtime_broker_role (workspace_id, id);
    END IF;
END $$;

-- A binding's sessions (the suspension's live-session list, GET
-- /runtime/broker-roles/:id/sessions).
CREATE INDEX IF NOT EXISTS idx_iga_gov_runtime_broker_session_role
    ON public.iga_gov_runtime_broker_session (workspace_id, broker_role_id, created_at DESC);

-- The superseded_by key (FK lookups on delete).
CREATE INDEX IF NOT EXISTS idx_iga_gov_runtime_broker_role_superseded
    ON public.iga_gov_runtime_broker_role (workspace_id, superseded_by) WHERE superseded_by IS NOT NULL;

COMMENT ON COLUMN public.iga_gov_runtime_broker_role.suspended_at IS
    'Dedicated bindings only: new brokered sessions are refused (broker_role_trust_suspended) since a confirmed trust drift, until the trust reads exclusive again.';
