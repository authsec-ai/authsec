-- 343_remediation_step_state_union.sql
--
-- The next-PR merge of SecOps F1 (310) with L3 (341): agent_remediation_step
-- states are the union of both. 310 admits 'held' (a rotation's old-key
-- deactivation and deletion wait for an explicit action, DECISION F1-1) and
-- 'in_flight'; 341 rebuilt the CHECK without 'held' (it was written beside
-- 310, not on top of it). On a fresh install 341 runs after 310, so this
-- re-establishes the union after 341: pending, waiting, applied, skipped,
-- failed, asked (230), held (310), in_flight (310, 341), needs_attention
-- (341). A database upgraded from staging (341 already applied) gets 310
-- (which admits needs_attention too) and then this file; the end state is
-- the same.
--
-- Expand only (the CHECK widened); idempotent. 001_bootstrap.sql carries the
-- same block after 342's.

ALTER TABLE public.agent_remediation_step DROP CONSTRAINT IF EXISTS agent_remediation_step_state_check;
ALTER TABLE public.agent_remediation_step ADD CONSTRAINT agent_remediation_step_state_check
    CHECK (state IN ('pending', 'waiting', 'applied', 'skipped', 'failed', 'asked', 'held', 'in_flight', 'needs_attention'));
