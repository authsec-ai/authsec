-- 345_case_revision.sql
--
-- PR #114 review fix L4 (the case close rule; SPEC-authsec-iga-backend.md
-- §5.4): agent_case.revision, a number that rises on every change to the
-- case row. Every case change touches the row (alert added or removed, note,
-- assignment, link, suggestion, severity, close, reopen), so the revision
-- names one state of the case. GET /cases/:id returns it; a case write
-- carrying the revision it was based on (If-Match, or "revision" in the
-- body) is refused with 409 case_changed when the case moved on.
--
-- The trigger bumps it on every UPDATE of the row, whatever code runs: the
-- backend of the rollback window, which does not know the column, keeps it
-- moving too.
--
-- Expand only; idempotent. Existing rows start at 1 (the column default
-- fills them). 001_bootstrap.sql carries the same statements at its end.

ALTER TABLE public.agent_case ADD COLUMN IF NOT EXISTS revision bigint NOT NULL DEFAULT 1;
ALTER TABLE public.agent_case DROP CONSTRAINT IF EXISTS agent_case_revision_chk;
ALTER TABLE public.agent_case ADD CONSTRAINT agent_case_revision_chk CHECK (revision >= 1);

CREATE OR REPLACE FUNCTION public.agent_case_bump_revision() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  NEW.revision := OLD.revision + 1;
  RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS agent_case_revision_bump ON public.agent_case;
CREATE TRIGGER agent_case_revision_bump BEFORE UPDATE ON public.agent_case
  FOR EACH ROW EXECUTE FUNCTION public.agent_case_bump_revision();
