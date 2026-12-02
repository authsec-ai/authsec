-- 280_alert_outcome_not_recorded.sql
--
-- Release compatibility (SPEC-authsec-iga-backend.md §5.0, DECISION A1-1).
-- Today's console resolves an alert with {reason} only. The backend accepts
-- that and records the outcome as 'not_recorded': an explicit value meaning
-- "the person resolving did not say", never inferred from anything, and
-- excluded from every outcome metric. The new console always sends one of
-- the four codes. The fallback (and with it new 'not_recorded' rows) goes in
-- a later contract release, once no console in the rollback window resolves
-- without an outcome; the value stays allowed for the rows already written.
--
-- Expand only: both CHECKs accept one more value; no row changes. A
-- previous backend reads the value as an opaque string. Idempotent.
-- 001_bootstrap.sql carries the same statements at its end.

ALTER TABLE public.agent_alert DROP CONSTRAINT IF EXISTS agent_alert_outcome_check;
ALTER TABLE public.agent_alert ADD CONSTRAINT agent_alert_outcome_check
    CHECK (outcome IS NULL OR outcome IN ('true_positive', 'benign', 'false_positive', 'duplicate', 'not_recorded'));

ALTER TABLE public.agent_alert_transition DROP CONSTRAINT IF EXISTS agent_alert_transition_outcome_check;
ALTER TABLE public.agent_alert_transition ADD CONSTRAINT agent_alert_transition_outcome_check
    CHECK (outcome IS NULL OR outcome IN ('true_positive', 'benign', 'false_positive', 'duplicate', 'not_recorded'));
