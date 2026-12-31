-- 360_case_alert_outcome_at_join.sql
--
-- PR #114 review §2, N3 (DECISION N3-2): the success-after-attempts split
-- reads OUTCOMES, not rules. agent_case_alert.outcome_class records the
-- alert's outcome when it joined its case (success: a cited call succeeded;
-- attempt: every cited call was refused or failed; signal: no recorded
-- result, by its rule). A case is "attempts only" by what its alerts were
-- when they joined: an alert that grows later (an indicator alert raised on
-- the refusals is extended by the very success that opens the next case)
-- does not turn the refusals' case into a success case.
-- NULL: placed before 360; read from the alert's evidence_result, then its
-- rule.
--
-- Expand only; idempotent. agent_case_alert is already under row-level
-- security (186). 001_bootstrap.sql carries the same statements at its end.

ALTER TABLE public.agent_case_alert ADD COLUMN IF NOT EXISTS outcome_class text;
ALTER TABLE public.agent_case_alert DROP CONSTRAINT IF EXISTS agent_case_alert_outcome_class_chk;
ALTER TABLE public.agent_case_alert ADD CONSTRAINT agent_case_alert_outcome_class_chk
    CHECK (outcome_class IS NULL OR outcome_class IN ('success', 'attempt', 'signal'));
