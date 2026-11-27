-- 244_agent_alert_possible_ai_workload.sql
--
-- agent_alert.subject_label admits 'possible_ai_workload' again.
--
-- Production (152_agent_live_event_seen.sql) admits it, and the backend still
-- raises alerts on possible AI workloads (services/agent_runtime_alerts.go).
-- 170 and 243 rebuilt the CHECK from an older list that lacked it, so on a
-- database holding such an alert they failed ("violated by some row") and the
-- backend refused to start, and on any other the next such alert would have
-- been refused. 170 and 243 are fixed in place (neither has run in
-- production); this migration repairs a lab or staging database that already
-- applied the narrow versions. Widening only; idempotent.

ALTER TABLE public.agent_alert DROP CONSTRAINT IF EXISTS agent_alert_subject_label_check;
ALTER TABLE public.agent_alert DROP CONSTRAINT IF EXISTS agent_alert_subject_label_chk;
ALTER TABLE public.agent_alert ADD CONSTRAINT agent_alert_subject_label_chk
    CHECK (subject_label IN ('ai_workload', 'suggested_agent', 'agent', 'possible_ai_workload', 'source', 'provider_key'));
