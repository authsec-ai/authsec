-- 295_alert_suppression_detections.sql
--
-- agent_alert_suppression.detection (166) admitted D1-D8 only, while the
-- suppression route validates against every detection the code raises
-- (detect.All: D1-D8 and C4's R-* rules, 271). A suppression naming an R-*
-- rule passed validation and then failed the INSERT. The CHECK now admits
-- exactly detect.All (the same detection ids as agent_alert's own CHECK, 271,
-- without the coverage and usage alerts, which are not detections). Whether a
-- detection may be suppressed at all (never one that records a succeeded
-- harmful outcome) stays the route's rule (detect.HarmfulOnSuccess).
--
-- Expand only: the CHECK accepts more values; no row changes. A previous
-- backend never writes the new values. The constraint keeps 166's name.
-- Idempotent. 001_bootstrap.sql carries the same statements at its end.

ALTER TABLE public.agent_alert_suppression DROP CONSTRAINT IF EXISTS agent_alert_suppression_detection_check;
ALTER TABLE public.agent_alert_suppression ADD CONSTRAINT agent_alert_suppression_detection_check
    CHECK (detection IN ('D1','D2','D3','D4','D5','D6','D7','D8',
                         'R-REFUSED-SWEEP','R-LOG-SECRET-SEARCH','R-SECRET-SWEEP','R-COGNITO-CHAIN','R-ANON-S3',
                         'R-WRITE-DELETE','R-RHYTHM','R-FAST-PIVOT','R-KEY-NEW-PLACE','R-OFF-AWS-ROLE-CREDS',
                         'R-XACCOUNT','R-MODEL-THEN-ACT','R-INDICATOR','R-GUARDDUTY'));
