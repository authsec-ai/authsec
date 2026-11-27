-- ============================================================================
-- 290: stops with a scope and a proof per operation (SPEC-authsec-iga-backend
-- §7.1, §7.3; SecOps C7).
--
-- 1. agent_containment carries the proof of its scope:
--    - proof_cutoff_at / proof_skew_ms: the time after which an event counts
--      for or against the stop (contained_at plus the connector's measured
--      evidence skew, at least the propagation grace), fixed when the stop is
--      contained (DECISION C7-1). NULL for stops contained before 290: they
--      keep contained_at plus the grace.
--    - proof_window_from: a key stop's read-back window start (the cutoff,
--      moved past a re-application after the key was found Active again).
--    - proof_window_ends_at: when a stop no evidence has proven is declared
--      inconclusive (token_expiry_at for sessions_before, a day otherwise).
--    - proof_basis: how it was proven (a refusal naming the stop's policy, an
--      unnamed explicit deny, a refusal whose reason AWS does not report --
--      each with the action's earlier success -- a key read-back with no
--      success signed by the key, or an active probe).
--    - proof_evidence_ids: the evidence the proof cites (CloudTrail event ids
--      of agent_evidence_event; readback:/coverage:/probe: references).
-- 2. Rollback of an identity stop is verified by a permitted call that
--    succeeds after release: rollback_state ('' when not applicable,
--    pending, verified, inconclusive, failed), its evidence and when it was
--    decided.
-- 3. A stop started from an alert or a case records it (origin_alert_id,
--    origin_case_id): a same-workspace reference that is cleared, never
--    cascaded, when the alert or case is purged.
--
-- Expand only. Idempotent: safe to run again. No new table (agent_containment
-- is already under row-level security).
-- 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

ALTER TABLE public.agent_containment
    ADD COLUMN IF NOT EXISTS proof_cutoff_at       timestamptz,
    ADD COLUMN IF NOT EXISTS proof_skew_ms         bigint,
    ADD COLUMN IF NOT EXISTS proof_window_from     timestamptz,
    ADD COLUMN IF NOT EXISTS proof_window_ends_at  timestamptz,
    ADD COLUMN IF NOT EXISTS proof_basis           text   NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS proof_evidence_ids    text[] NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS rollback_state        text   NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS rollback_evidence_ids text[] NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS rollback_decided_at   timestamptz,
    ADD COLUMN IF NOT EXISTS origin_alert_id       uuid,
    ADD COLUMN IF NOT EXISTS origin_case_id        uuid;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'agent_containment_scoped_proof_chk'
                      AND conrelid = 'public.agent_containment'::regclass) THEN
        ALTER TABLE public.agent_containment ADD CONSTRAINT agent_containment_scoped_proof_chk CHECK (
            proof_basis IN ('', 'refusal_named_policy', 'refusal_explicit_deny', 'refusal_reason_not_reported',
                            'readback_no_success', 'probe')
            AND rollback_state IN ('', 'pending', 'verified', 'inconclusive', 'failed')
            AND cardinality(proof_evidence_ids) <= 20 AND cardinality(rollback_evidence_ids) <= 20
            AND (proof_skew_ms IS NULL OR proof_skew_ms >= 0));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'agent_containment_origin_alert_fk'
                      AND conrelid = 'public.agent_containment'::regclass) THEN
        ALTER TABLE public.agent_containment ADD CONSTRAINT agent_containment_origin_alert_fk
            FOREIGN KEY (workspace_id, origin_alert_id) REFERENCES public.agent_alert (workspace_id, id)
            ON DELETE SET NULL (origin_alert_id);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'agent_containment_origin_case_fk'
                      AND conrelid = 'public.agent_containment'::regclass) THEN
        ALTER TABLE public.agent_containment ADD CONSTRAINT agent_containment_origin_case_fk
            FOREIGN KEY (workspace_id, origin_case_id) REFERENCES public.agent_case (workspace_id, id)
            ON DELETE SET NULL (origin_case_id);
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_agent_containment_origin_alert
    ON public.agent_containment (workspace_id, origin_alert_id) WHERE origin_alert_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_agent_containment_origin_case
    ON public.agent_containment (workspace_id, origin_case_id) WHERE origin_case_id IS NOT NULL;
-- The verify sink reads released identity stops whose rollback is pending.
CREATE INDEX IF NOT EXISTS idx_agent_containment_rollback_pending
    ON public.agent_containment (workspace_id, connector_id) WHERE rollback_state = 'pending';

COMMENT ON COLUMN public.agent_containment.proof_cutoff_at IS
    'contained_at plus the measured evidence skew (at least the propagation grace): events after it count for or against the stop (C7-1).';
COMMENT ON COLUMN public.agent_containment.proof_evidence_ids IS
    'The evidence the proof cites: CloudTrail event ids (agent_evidence_event.event_id), readback:/coverage:/probe: references.';
