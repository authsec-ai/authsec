-- ============================================================================
-- 500: iga_gov_runtime_broker_role trust verification (decision Q8,
-- 2026-12-21; wt/BRIEF-tracking-round2.md Agent F; AS-327).
--
-- A broker role's trust policy is read (iam:GetRole through the connector's
-- discovery role) and classified (internal/awsdiscovery ClassifyBrokerTrust):
-- exclusive, non_exclusive, requirements_unmet or unverified. The row keeps
-- the state, when it was checked, a hash of the document and a detail of
-- reason codes and counts. NEVER the document, a principal ARN, a condition
-- value or the ExternalId.
--
-- binding_kind: 'dedicated' bindings (new, asked for) are created only with
-- an exclusive trust; 'shared' bindings (new, not dedicated) and 'legacy'
-- bindings (every row bound before this migration) are only flagged: their
-- activation and behaviour never depend on the check.
--
-- trust_exclusive_from / trust_exclusive_to: the last interval over which
-- the trust was seen exclusive at both ends (same document hash). The run
-- link (services/agent_tracking_link.go) treats a brokered session as under
-- verified exclusive trust only when it was created inside that interval.
--
-- trust_drift_at: when the last state or document change was detected
-- (RunBrokerTrustWorker; broker_role.trust_drift governance event).
--
-- Expand only. Idempotent. 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

ALTER TABLE public.iga_gov_runtime_broker_role
    ADD COLUMN IF NOT EXISTS binding_kind         text        NOT NULL DEFAULT 'legacy',
    ADD COLUMN IF NOT EXISTS trust_state          text        NOT NULL DEFAULT 'unverified',
    ADD COLUMN IF NOT EXISTS trust_checked_at     timestamptz,
    ADD COLUMN IF NOT EXISTS trust_hash           text,
    ADD COLUMN IF NOT EXISTS trust_detail         jsonb       NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS trust_exclusive_from timestamptz,
    ADD COLUMN IF NOT EXISTS trust_exclusive_to   timestamptz,
    ADD COLUMN IF NOT EXISTS trust_drift_at       timestamptz;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'iga_gov_rtbr_trust_chk'
                   AND conrelid = 'public.iga_gov_runtime_broker_role'::regclass) THEN
        ALTER TABLE public.iga_gov_runtime_broker_role ADD CONSTRAINT iga_gov_rtbr_trust_chk CHECK (
            binding_kind IN ('legacy', 'shared', 'dedicated')
            AND trust_state IN ('exclusive', 'non_exclusive', 'requirements_unmet', 'unverified')
            AND (trust_hash IS NULL OR trust_hash ~ '^sha256:[0-9a-f]{64}$')
            AND jsonb_typeof(trust_detail) = 'object' AND pg_column_size(trust_detail) <= 4096
            AND (trust_exclusive_from IS NULL) = (trust_exclusive_to IS NULL)
            AND (trust_exclusive_from IS NULL OR trust_exclusive_from <= trust_exclusive_to));
    END IF;
END $$;

-- The revalidation worker: active roles by when they were last checked.
CREATE INDEX IF NOT EXISTS idx_iga_gov_runtime_broker_role_trust_due
    ON public.iga_gov_runtime_broker_role (workspace_id, trust_checked_at NULLS FIRST) WHERE state = 'active';

COMMENT ON COLUMN public.iga_gov_runtime_broker_role.trust_state IS
    'Trust policy classification (broker-trust/1): exclusive, non_exclusive, requirements_unmet, unverified. Never the document.';
