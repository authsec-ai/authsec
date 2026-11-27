-- 285_case_correlation.sql
--
-- SecOps C5 (SPEC-authsec-iga-backend.md §6.6): case correlation with
-- confidence. An alert joins a case automatically only on a STRONG indicator
-- (the same access key id, or the same session: issuer, name and issue time);
-- a MEDIUM one (the same identity with the same source IP or user-agent
-- family, when the two alerts do not name different credentials) joins with
-- the confidence recorded; a WEAK one (the same role or workload only) never
-- joins and links the new case "related" to the other.
--
-- 1. agent_case_alert.join_strength: how the alert came into its case:
--    opened (it opened the case), strong, medium (clustering), manual (a
--    person created, split or moved). NULL: placed before 285 (identity or
--    workload clustering, W3).
--    agent_case_alert.matched: the indicators that matched (why the alert is
--    in the case): "access_key:<id>", "session:<issuer>/<name>@<time>",
--    "identity:<id>", "ip:<address>", "ua:<family>".
-- 2. agent_case_link.reason: why the system linked two cases:
--    success_after_attempts (the split rule) or weak_indicator (the same role
--    or workload only). NULL: a person's link, or a link made before 285.
--    agent_case_link.indicators: the indicators the link rests on.
--
-- Expand only; idempotent. Existing rows keep working (the new columns are
-- NULL or empty). 001_bootstrap.sql carries the same statements at its end.

ALTER TABLE public.agent_case_alert ADD COLUMN IF NOT EXISTS join_strength text;
ALTER TABLE public.agent_case_alert ADD COLUMN IF NOT EXISTS matched text[] NOT NULL DEFAULT '{}';
ALTER TABLE public.agent_case_alert DROP CONSTRAINT IF EXISTS agent_case_alert_join_strength_chk;
ALTER TABLE public.agent_case_alert ADD CONSTRAINT agent_case_alert_join_strength_chk
    CHECK (join_strength IS NULL OR join_strength IN ('opened', 'strong', 'medium', 'manual'));

ALTER TABLE public.agent_case_link ADD COLUMN IF NOT EXISTS reason text;
ALTER TABLE public.agent_case_link ADD COLUMN IF NOT EXISTS indicators text[] NOT NULL DEFAULT '{}';
ALTER TABLE public.agent_case_link DROP CONSTRAINT IF EXISTS agent_case_link_reason_chk;
ALTER TABLE public.agent_case_link ADD CONSTRAINT agent_case_link_reason_chk
    CHECK (reason IS NULL OR reason IN ('success_after_attempts', 'weak_indicator'));
