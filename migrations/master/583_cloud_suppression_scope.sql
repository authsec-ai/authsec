-- ============================================================================
-- 583: alert suppressions scoped to an Azure or Google Cloud caller.
--
-- A scope (336) was a pattern over an ARN, which those callers don't have. It
-- may now be "azure:<object id>" or "gcp:<address>", narrowed by operation.
--
-- Expand only: a column with a default, and a CHECK and two unique indexes that
-- hold for every existing row. A previous backend matches such a row with
-- nothing. Idempotent. 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

ALTER TABLE public.agent_alert_suppression ADD COLUMN IF NOT EXISTS operation text NOT NULL DEFAULT '' CHECK (length(operation) <= 256);
ALTER TABLE public.agent_alert_suppression DROP CONSTRAINT IF EXISTS agent_alert_suppression_scope_chk;
ALTER TABLE public.agent_alert_suppression ADD CONSTRAINT agent_alert_suppression_scope_chk CHECK (
    (identity_id IS NOT NULL AND principal_pattern = '' AND session_name_pattern = ''
         AND user_agent_product = '' AND oidc_provider = '' AND operation = '')
    OR (identity_id IS NULL AND principal_pattern LIKE 'arn:%' AND instance_digest = '' AND operation = '')
    OR (identity_id IS NULL AND (principal_pattern LIKE 'azure:%' OR principal_pattern LIKE 'gcp:%') AND instance_digest = ''
         AND session_name_pattern = '' AND user_agent_product = '' AND oidc_provider = ''));
-- One request waiting and one suppression in force per scope: the operation is part of it.
DROP INDEX IF EXISTS public.uq_agent_alert_suppression_scope_proposed;
CREATE UNIQUE INDEX uq_agent_alert_suppression_scope_proposed
    ON public.agent_alert_suppression (workspace_id, detection, principal_pattern, session_name_pattern, user_agent_product, oidc_provider, operation)
    WHERE state = 'proposed' AND identity_id IS NULL;
DROP INDEX IF EXISTS public.uq_agent_alert_suppression_scope_active;
CREATE UNIQUE INDEX uq_agent_alert_suppression_scope_active
    ON public.agent_alert_suppression (workspace_id, detection, principal_pattern, session_name_pattern, user_agent_product, oidc_provider, operation)
    WHERE state = 'active' AND identity_id IS NULL;
