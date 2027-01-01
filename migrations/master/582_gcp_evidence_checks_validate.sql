-- ============================================================================
-- 582: validates the two checks 581 widened on agent_evidence_event. Every row
-- already met the narrower ones. Validating reads the table under a lock that
-- lets reads and writes go on. Idempotent. 001_bootstrap.sql adds the checks
-- valid.
-- ============================================================================

ALTER TABLE public.agent_evidence_event VALIDATE CONSTRAINT agent_evidence_event_provider_check;
ALTER TABLE public.agent_evidence_event VALIDATE CONSTRAINT agent_evidence_event_source_check;
