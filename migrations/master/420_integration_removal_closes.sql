-- 420_integration_removal_closes.sql
--
-- Removing an AWS integration closes everything pending about it, and
-- nothing keeps acting on the removed account (finishing f717864d / 370;
-- services/integration_removal.go).
--
--   cloud_connector.archived_at      when the removal's archive committed.
--                                    A revoked connector with NULL here is
--                                    "removing": a repeat DELETE or the
--                                    removal worker finishes it. Existing
--                                    revoked rows start NULL, so the worker
--                                    closes what an older removal left open.
--   agent.gone_kept_at               a person answered "keep: it will come
--                                    back" on a deleted-at-source ask; the
--                                    sweep does not ask again until a source
--                                    changes (NULL: not kept)
--   agent_alert.outcome              + 'integration_removed' (and on
--   agent_alert_transition.outcome     its transitions, which the system
--                                    makes alone): resolved by the
--                                    system because the integration was
--                                    removed; never a client's code and
--                                    excluded from every outcome metric
--   agent_containment.state          + 'ended': a stop AuthSec can no longer
--                                    act on (its integration was removed);
--                                    state_reason says why. Terminal.
--   iga_operation.outcome_reason     + 'integration_removed'
--   integration_secret_deletion      Vault secrets of a removed integration
--                                    still to delete (a failed delete is
--                                    retried, never forgotten)
--
-- Expand only (nullable columns, CHECKs widened keeping every value, a new
-- table); idempotent. 001_bootstrap.sql carries the same block at its end.

ALTER TABLE public.cloud_connector ADD COLUMN IF NOT EXISTS archived_at timestamptz;
ALTER TABLE public.agent ADD COLUMN IF NOT EXISTS gone_kept_at timestamptz;

ALTER TABLE public.agent_alert DROP CONSTRAINT IF EXISTS agent_alert_outcome_check;
ALTER TABLE public.agent_alert ADD CONSTRAINT agent_alert_outcome_check
    CHECK (outcome IS NULL OR outcome IN ('true_positive', 'benign', 'false_positive', 'duplicate', 'not_recorded',
                                          'integration_removed'));

ALTER TABLE public.agent_alert_transition DROP CONSTRAINT IF EXISTS agent_alert_transition_outcome_check;
ALTER TABLE public.agent_alert_transition ADD CONSTRAINT agent_alert_transition_outcome_check
    CHECK (outcome IS NULL OR outcome IN ('true_positive', 'benign', 'false_positive', 'duplicate', 'not_recorded',
                                          'integration_removed'));

-- The system resolves on its own (no person) with integration_removed too.
ALTER TABLE public.agent_alert_transition DROP CONSTRAINT IF EXISTS agent_alert_transition_actor_chk;
ALTER TABLE public.agent_alert_transition ADD CONSTRAINT agent_alert_transition_actor_chk
    CHECK (actor_id IS NOT NULL OR (to_state = 'resolved' AND outcome IN ('not_recorded', 'integration_removed')));

ALTER TABLE public.agent_containment DROP CONSTRAINT IF EXISTS agent_containment_state_check;
ALTER TABLE public.agent_containment ADD CONSTRAINT agent_containment_state_check
    CHECK (state IN ('previewed', 'requested', 'containing', 'contained', 'partially_contained', 'failed',
                     'releasing', 'released', 'ended'));

ALTER TABLE public.iga_operation DROP CONSTRAINT IF EXISTS iga_operation_outcome_reason_check;
ALTER TABLE public.iga_operation ADD CONSTRAINT iga_operation_outcome_reason_check
    CHECK (outcome_reason IN ('', 'server_error', 'panic', 'timeout', 'abandoned', 'finish_failed',
                              'refused_after_external_write',
                              'deadline_passed', 'in_flight_past_deadline', 'reconciled_not_applied',
                              'integration_removed'));

CREATE TABLE IF NOT EXISTS public.integration_secret_deletion (
    id              uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id    uuid        NOT NULL,
    -- The removed connector (NULL once its row is purged: the deletion is
    -- still owed).
    connector_id    uuid,
    kind            text        NOT NULL,
    -- The Vault path (a handle, never the secret).
    secret_path     text        NOT NULL,
    attempts        integer     NOT NULL DEFAULT 0,
    last_error      text        NOT NULL DEFAULT '',
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    created_at      timestamptz NOT NULL DEFAULT now(),
    -- done_at: deleted, or found in use again (done_reason says which).
    done_at         timestamptz,
    done_reason     text        NOT NULL DEFAULT '',
    CONSTRAINT integration_secret_deletion_pkey PRIMARY KEY (id),
    CONSTRAINT integration_secret_deletion_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT integration_secret_deletion_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT integration_secret_deletion_connector_fkey FOREIGN KEY (workspace_id, connector_id)
        REFERENCES public.cloud_connector (workspace_id, id) ON DELETE SET NULL (connector_id),
    CONSTRAINT integration_secret_deletion_kind_chk CHECK (kind IN
        ('discovery_external_id', 'enforcement_external_id', 'remediation_external_id')),
    CONSTRAINT integration_secret_deletion_path_chk CHECK (btrim(secret_path) <> '' AND length(secret_path) <= 512),
    CONSTRAINT integration_secret_deletion_attempts_chk CHECK (attempts >= 0),
    CONSTRAINT integration_secret_deletion_error_chk CHECK (length(last_error) <= 1000),
    CONSTRAINT integration_secret_deletion_done_chk CHECK ((done_at IS NULL) = (done_reason = '')
        AND done_reason IN ('', 'deleted', 'in_use'))
);
-- One owed deletion per path.
CREATE UNIQUE INDEX IF NOT EXISTS uq_integration_secret_deletion_open
    ON public.integration_secret_deletion (workspace_id, secret_path) WHERE done_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_integration_secret_deletion_due
    ON public.integration_secret_deletion (workspace_id, next_attempt_at) WHERE done_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_integration_secret_deletion_connector
    ON public.integration_secret_deletion (workspace_id, connector_id);

COMMENT ON TABLE public.integration_secret_deletion IS
    'Vault secrets (by path) of a removed integration still to delete; retried until deleted or found in use again.';

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.integration_secret_deletion');
    END IF;
END $$;
