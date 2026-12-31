-- ============================================================================
-- 579: R-DORMANT-KEY and R-SESSION-TWO-PLACES, abuse of AWS credentials
-- (internal/agentruntime/detect/rules.go). Alerts and suppressions admit the
-- two new rule ids.
--
-- Expand only: two more admitted values in two CHECKs; no row changes, and a
-- previous backend never writes them. Idempotent. 001_bootstrap.sql carries the
-- same block at its end.
-- ============================================================================

ALTER TABLE public.agent_alert DROP CONSTRAINT IF EXISTS agent_alert_detection_chk;
ALTER TABLE public.agent_alert ADD CONSTRAINT agent_alert_detection_chk
    CHECK (detection IN ('D1','D2','D3','D4','D5','D6','D7','D8','COV-01','USAGE-02','USAGE-03',
                         'R-REFUSED-SWEEP','R-LOG-SECRET-SEARCH','R-SECRET-SWEEP','R-COGNITO-CHAIN','R-ANON-S3',
                         'R-WRITE-DELETE','R-RHYTHM','R-FAST-PIVOT','R-KEY-NEW-PLACE','R-OFF-AWS-ROLE-CREDS',
                         'R-XACCOUNT','R-MODEL-THEN-ACT','R-UNUSUAL-ACTION','R-DORMANT-KEY','R-SESSION-TWO-PLACES','R-INDICATOR','R-GUARDDUTY'));
ALTER TABLE public.agent_alert_suppression DROP CONSTRAINT IF EXISTS agent_alert_suppression_detection_check;
ALTER TABLE public.agent_alert_suppression ADD CONSTRAINT agent_alert_suppression_detection_check
    CHECK (detection IN ('D1','D2','D3','D4','D5','D6','D7','D8',
                         'R-REFUSED-SWEEP','R-LOG-SECRET-SEARCH','R-SECRET-SWEEP','R-COGNITO-CHAIN','R-ANON-S3',
                         'R-WRITE-DELETE','R-RHYTHM','R-FAST-PIVOT','R-KEY-NEW-PLACE','R-OFF-AWS-ROLE-CREDS',
                         'R-XACCOUNT','R-MODEL-THEN-ACT','R-UNUSUAL-ACTION','R-DORMANT-KEY','R-SESSION-TWO-PLACES','R-INDICATOR','R-GUARDDUTY'));
