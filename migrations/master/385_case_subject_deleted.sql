-- 385_case_subject_deleted.sql
--
-- A case closes itself when everything in it is gone (decision 2026-12-10;
-- services/agent_case_auto_close.go). After a complete AWS scan, an open case
-- whose every attributed identity a complete scan retired as deleted, that no
-- alert joined since, and that has nothing in flight, is closed by the system
-- with outcome 'subject_deleted'; its open alerts resolve by the system too.
--
--   agent_case.outcome          + 'subject_deleted'
--   agent_case_closed_chk       a case closed with outcome 'subject_deleted'
--                               is closed by the system (closed_by NULL), as
--                               'integration_removed' is (370); every other
--                               closed case still names the person
--   agent_alert_transition      actor_id may be NULL for one transition only:
--                               a resolution by the system, outcome
--                               'not_recorded' (no one classified the alert);
--                               every acknowledgement, reopen and classified
--                               resolution still names the person
--
-- Numbered 385: GitHub authsec-staging already holds 380
-- (380_discovery_source_k8s_node.sql).
--
-- Expand only (CHECKs widened keeping every value, a NOT NULL relaxed under a
-- CHECK); no row changes; idempotent. A previous backend reads a NULL
-- actor_id as the zero uuid. 001_bootstrap.sql carries the same block at its
-- end.

ALTER TABLE public.agent_case DROP CONSTRAINT IF EXISTS agent_case_outcome_check;
ALTER TABLE public.agent_case ADD CONSTRAINT agent_case_outcome_check
    CHECK (outcome IN ('true_positive', 'benign', 'false_positive', 'duplicate', 'integration_removed', 'subject_deleted'));

ALTER TABLE public.agent_case DROP CONSTRAINT IF EXISTS agent_case_closed_chk;
ALTER TABLE public.agent_case ADD CONSTRAINT agent_case_closed_chk
    CHECK ((state = 'closed') = (outcome IS NOT NULL AND closed_at IS NOT NULL
                                 AND (closed_by IS NOT NULL OR outcome IN ('integration_removed', 'subject_deleted'))));

ALTER TABLE public.agent_alert_transition ALTER COLUMN actor_id DROP NOT NULL;
ALTER TABLE public.agent_alert_transition DROP CONSTRAINT IF EXISTS agent_alert_transition_actor_chk;
ALTER TABLE public.agent_alert_transition ADD CONSTRAINT agent_alert_transition_actor_chk
    CHECK (actor_id IS NOT NULL OR (to_state = 'resolved' AND outcome = 'not_recorded'));
