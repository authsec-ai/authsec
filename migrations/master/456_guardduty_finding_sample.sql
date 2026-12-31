-- ============================================================================
-- 456: agent_guardduty_finding.sample -- GuardDuty sample findings are kept
-- and labelled TEST (P3 health, AS-292; wt/CONTRACT-aws-health.md §H.6).
--
-- A finding whose service.additionalInfo says sample=true (GuardDuty's
-- "Generate sample findings") is stored with sample = true and raises no
-- alert: no case, no Slack or SIEM delivery, no containment, no remediation.
-- It still proves delivery (heartbeats), so readiness reaches
-- findings_received, labelled as a test.
--
-- Expand only. Idempotent. 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

ALTER TABLE public.agent_guardduty_finding ADD COLUMN IF NOT EXISTS sample boolean NOT NULL DEFAULT false;
