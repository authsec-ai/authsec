-- ============================================================================
-- 355: evidence records hashed over canonical JSON (SecOps N2, PR #114 review
-- §2; SPEC-authsec-iga-backend §5.1, §8 "Redacted export").
--
-- record_version 3: body is the allowlisted evidence record in canonical JSON
-- (agentruntime.CanonicalJSON: keys sorted, compact, defined escaping) and
-- raw_hash is sha256 over exactly those bytes, so a body read back from jsonb
-- (which reorders keys) or exported re-hashes to raw_hash after
-- canonicalisation. Version 2 rows keep their hash over Go's encoding of the
-- record and stay verifiable; version 1 rows are unchanged.
--
-- Expand only: the typed-columns check (270) is replaced by the same check
-- admitting version 3. No row changes.
-- ============================================================================

ALTER TABLE public.agent_evidence_event DROP CONSTRAINT IF EXISTS agent_evidence_event_typed_len_chk;
ALTER TABLE public.agent_evidence_event ADD CONSTRAINT agent_evidence_event_typed_len_chk CHECK (
    record_version IN (1, 2, 3)
    AND length(access_key_id) <= 128 AND length(session_issuer) <= 2048 AND length(session_name) <= 512
    AND length(source_ip) <= 512 AND length(user_agent) <= 512 AND length(error_code) <= 256);

COMMENT ON COLUMN public.agent_evidence_event.record_version IS
    '3: body is the allowlisted evidence record in canonical JSON and raw_hash is sha256 over it after redaction; 2: the same record hashed over its Go encoding; 1: written before the contract.';
