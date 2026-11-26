-- ============================================================================
-- 270: the evidence contract (SPEC-authsec-iga-backend §5.1; SecOps C4).
--
-- agent_evidence_event (170) gets the typed, indexed columns every grouping
-- reads -- the access key, the session issuer and name, the source IP, the
-- user agent and the error code -- and record_version: 2 for rows whose body
-- is the allowlisted evidence record (agentruntime.EvidenceRecord) and whose
-- raw_hash is sha256 over that REDACTED record; 1 for rows written before
-- (body = the older normalised shape, raw_hash over the raw record).
--
-- The table has no production rows (PR #110 is unmerged); the backfill below
-- fills the typed columns of older rows from their body for development
-- databases. Expand only. Idempotent: safe to run again.
-- 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

ALTER TABLE public.agent_evidence_event
    ADD COLUMN IF NOT EXISTS record_version smallint NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS access_key_id  text     NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS session_issuer text     NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS session_name   text     NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS source_ip      text     NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS user_agent     text     NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS error_code     text     NOT NULL DEFAULT '';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'agent_evidence_event_typed_len_chk'
                      AND conrelid = 'public.agent_evidence_event'::regclass) THEN
        ALTER TABLE public.agent_evidence_event ADD CONSTRAINT agent_evidence_event_typed_len_chk CHECK (
            record_version IN (1, 2)
            AND length(access_key_id) <= 128 AND length(session_issuer) <= 2048 AND length(session_name) <= 512
            AND length(source_ip) <= 512 AND length(user_agent) <= 512 AND length(error_code) <= 256);
    END IF;
END $$;

-- Older rows: the typed columns from the body they already carry.
UPDATE public.agent_evidence_event
   SET source_ip      = left(COALESCE(body->>'source_ip', ''), 512),
       user_agent     = left(COALESCE(body->>'user_agent', ''), 512),
       error_code     = left(COALESCE(body->>'error_code', ''), 256),
       session_issuer = left(COALESCE(body->>'session_issuer_arn', ''), 2048),
       session_name   = left(COALESCE(body->>'session_name', ''), 512)
 WHERE record_version = 1 AND source_ip = '' AND user_agent = '' AND error_code = ''
   AND session_issuer = '' AND session_name = '';

-- Evidence by key and by address (§5.1.4), and by session (§6.4).
CREATE INDEX IF NOT EXISTS idx_agent_evidence_event_ws_key
    ON public.agent_evidence_event (workspace_id, access_key_id, event_time) WHERE access_key_id <> '';
CREATE INDEX IF NOT EXISTS idx_agent_evidence_event_ws_ip
    ON public.agent_evidence_event (workspace_id, source_ip, event_time) WHERE source_ip <> '';
CREATE INDEX IF NOT EXISTS idx_agent_evidence_event_ws_session
    ON public.agent_evidence_event (workspace_id, session_issuer, session_name, event_time) WHERE session_issuer <> '';

COMMENT ON COLUMN public.agent_evidence_event.record_version IS
    '2: body is the allowlisted evidence record and raw_hash is sha256 over it after redaction; 1: written before the contract.';
