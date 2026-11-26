-- 250_aws_connect_guardduty_source.sql
--
-- SecOps C1 (Connect, SPEC-authsec-iga-backend.md §6.1): GuardDuty findings
-- forwarded by the event stream's separate EventBridge rule are their own
-- delivering source. source_heartbeat admits the kind 'aws_guardduty' (one
-- row per connector and region, ref "connector/<id>/region/<region>").
--
-- The event stream's per-region rows use the existing kind 'aws_stream'
-- (ref "connector/<id>/region/<region>"); they need no schema change.
--
-- Expand only (the CHECK admits one more value). Idempotent.
-- 001_bootstrap.sql carries the same statements at its end.

ALTER TABLE public.source_heartbeat DROP CONSTRAINT IF EXISTS source_heartbeat_source_kind_check;
ALTER TABLE public.source_heartbeat ADD CONSTRAINT source_heartbeat_source_kind_check
    CHECK (source_kind IN ('aws_stream', 'cloudtrail_poll', 'trail_backfill', 'azure_diag', 'k8s_audit',
                           'gateway', 'other', 'aws_guardduty'));
