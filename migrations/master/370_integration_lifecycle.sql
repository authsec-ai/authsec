-- 370_integration_lifecycle.sql
--
-- Removing an AWS integration archives what it collected; purging it deletes
-- that data (services/integration_lifecycle.go, P2-DECISIONS D-89 as
-- revised 2026-12-08).
--
--   cloud_connector.revoked_at   timestamptz  when the integration was removed
--                                             (NULL: active, or removed before
--                                             this migration; never guessed)
--   cloud_connector.purged_at    timestamptz  when its collected data was
--                                             purged (NULL: not purged)
--   agent_finding.resolved_reason text        why an agent finding was resolved
--                                             (NULL: not recorded; the
--                                             removal writes
--                                             'integration_removed')
--   exposure.status              + 'closed'   left the open list without being
--                                             fixed ('fixed' keeps meaning
--                                             fixed); status_reason says why
--   agent_case.outcome           + 'integration_removed'
--   agent_case_closed_chk        a case closed with outcome
--                                'integration_removed' is closed by the system
--                                (closed_by NULL); every other closed case
--                                still names the person who closed it
--
-- Expand only (nullable columns, CHECKs widened keeping every value);
-- idempotent. 001_bootstrap.sql carries the same block at its end.

ALTER TABLE public.cloud_connector ADD COLUMN IF NOT EXISTS revoked_at timestamptz;
ALTER TABLE public.cloud_connector ADD COLUMN IF NOT EXISTS purged_at timestamptz;

ALTER TABLE public.agent_finding ADD COLUMN IF NOT EXISTS resolved_reason text;

ALTER TABLE public.exposure DROP CONSTRAINT IF EXISTS exposure_status_check;
ALTER TABLE public.exposure ADD CONSTRAINT exposure_status_check
    CHECK (status IN ('open', 'fixed', 'accepted', 'closed'));

ALTER TABLE public.agent_case DROP CONSTRAINT IF EXISTS agent_case_outcome_check;
ALTER TABLE public.agent_case ADD CONSTRAINT agent_case_outcome_check
    CHECK (outcome IN ('true_positive', 'benign', 'false_positive', 'duplicate', 'integration_removed'));

ALTER TABLE public.agent_case DROP CONSTRAINT IF EXISTS agent_case_closed_chk;
ALTER TABLE public.agent_case ADD CONSTRAINT agent_case_closed_chk
    CHECK ((state = 'closed') = (outcome IS NOT NULL AND closed_at IS NOT NULL
                                 AND (closed_by IS NOT NULL OR outcome = 'integration_removed')));
