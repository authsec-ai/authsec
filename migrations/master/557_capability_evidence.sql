-- ============================================================================
-- 557: agent_capability_state.evidence -- how a capability's state is known
-- (services/agent_coverage_evidence.go).
--
-- state says what AuthSec gets from a source (on, partial, off). It can't say
-- why AuthSec believes it: a trail that is read and records nothing, a trail
-- AWS refused to show and a trail nobody has read yet were all "off". evidence
-- keeps them apart:
--
--   current      read or received recently, nothing known to be missing
--   partial      recent, and part is known to be missing or unanswered
--   stale        the newest evidence is old
--   unreadable   the last read failed or was refused
--   off          known to be off
--   unsupported  AuthSec has no support for it here
--   unknown      nothing has been read yet
--   ''           written before this column
--
-- Expand only. Idempotent. 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

ALTER TABLE public.agent_capability_state
    ADD COLUMN IF NOT EXISTS evidence text NOT NULL DEFAULT '';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conname = 'agent_capability_state_evidence_chk'
                      AND conrelid = 'public.agent_capability_state'::regclass) THEN
        ALTER TABLE public.agent_capability_state ADD CONSTRAINT agent_capability_state_evidence_chk
            CHECK (evidence IN ('', 'current', 'partial', 'stale', 'unreadable', 'off', 'unsupported', 'unknown'));
    END IF;
END $$;

COMMENT ON COLUMN public.agent_capability_state.evidence IS
    'How the state is known: current, partial, stale, unreadable, off, unsupported or unknown; empty for a row written before the column.';
