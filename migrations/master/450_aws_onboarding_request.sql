-- ============================================================================
-- 450: aws_onboarding_request -- the AWS unified onboarding request (P2 core,
-- AS-275..AS-284; wt/DESIGN-aws-unified-onboarding.md §5, wt/CONTRACT-aws-unified.md).
--
-- One row per "Connect AWS" request: the capabilities chosen (and consents),
-- the reserved connector id the connector will be created with, the reserved
-- enforcement and remediation binding ids, the state machine, the stored
-- CloudFormation answers (replayed on a duplicate delivery) and the pending
-- event secret, as a hash and prefix only (never the secret).
--
-- ExternalIds (discovery, enforcement, remediation) are in Vault under
-- external_id_ref (.../aws-onboarding/<request>/<kind>); the row keeps only
-- that ref and a keyed hash of each value, for the callback lookup.
--
-- pending_secret_hash is NEVER read by the ingest (which reads only
-- agent_event_stream): a pending secret authenticates nothing until the
-- discovery callback promotes it into agent_event_stream, in the transaction
-- that inserts the connector.
--
-- Expand only. Idempotent. 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.aws_onboarding_request (
    id                           uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id                 uuid        NOT NULL,
    created_by                   text        NOT NULL DEFAULT '',
    creator_user_id              uuid,
    idempotency_key              text,
    request_hash                 text,
    status                       text        NOT NULL DEFAULT 'draft',
    capabilities                 jsonb       NOT NULL DEFAULT '{}'::jsonb,
    capability_state             jsonb       NOT NULL DEFAULT '{}'::jsonb,
    regions                      text[]      NOT NULL,
    deployment_region            text        NOT NULL,
    history_days                 integer     NOT NULL DEFAULT 90,
    display_name                 text        NOT NULL DEFAULT '',
    suffix                       text        NOT NULL,
    stack_name                   text        NOT NULL,
    template_version             text        NOT NULL DEFAULT '',
    reserved_connector_id        uuid        NOT NULL,
    enforcement_binding_id       uuid,
    remediation_binding_id       uuid,
    account_id                   text,
    connector_id                 uuid,
    root_stack_id                text,
    discovery_stack_id           text,
    external_id_ref              text        NOT NULL,
    discovery_external_id_hash   text        NOT NULL,
    enforcement_external_id_hash text,
    remediation_external_id_hash text,
    pending_secret_hash          text,
    pending_secret_prefix        text,
    pending_secret_issued_at     timestamptz,
    secret_promoted_at           timestamptz,
    callback_results             jsonb       NOT NULL DEFAULT '{}'::jsonb,
    callback_attempts            integer     NOT NULL DEFAULT 0,
    discovery_data               jsonb       NOT NULL DEFAULT '{}'::jsonb,
    last_error_code              text        NOT NULL DEFAULT '',
    last_error                   text        NOT NULL DEFAULT '',
    -- What the console needs to act on the error (account_already_connected:
    -- the workspace's own connector id); never a secret.
    last_error_detail            jsonb       NOT NULL DEFAULT '{}'::jsonb,
    expires_at                   timestamptz,
    terminal_at                  timestamptz,
    stack_completed_at           timestamptz,
    last_reconciled_at           timestamptz,
    next_reconcile_at            timestamptz,
    secrets_destroyed_at         timestamptz,
    version                      integer     NOT NULL DEFAULT 1,
    created_at                   timestamptz NOT NULL DEFAULT now(),
    updated_at                   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT aws_onboarding_request_pkey PRIMARY KEY (id),
    CONSTRAINT aws_onboarding_request_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT aws_onboarding_request_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT aws_onboarding_request_reserved_connector_key UNIQUE (reserved_connector_id),
    CONSTRAINT aws_onboarding_request_connector_fkey FOREIGN KEY (workspace_id, connector_id)
        REFERENCES public.cloud_connector (workspace_id, id) ON DELETE SET NULL (connector_id),
    CONSTRAINT aws_onboarding_request_status_chk CHECK (status IN ('draft', 'awaiting_aws_deployment', 'deploying',
        'verifying_account', 'provisioning', 'verifying_capabilities', 'ready', 'partially_ready', 'action_required',
        'failed', 'expired', 'cancelled')),
    CONSTRAINT aws_onboarding_request_history_chk CHECK (history_days IN (0, 1, 7, 30, 90)),
    CONSTRAINT aws_onboarding_request_regions_chk CHECK (cardinality(regions) BETWEEN 1 AND 40),
    CONSTRAINT aws_onboarding_request_suffix_chk CHECK (suffix ~ '^[a-z0-9]{8}$'),
    CONSTRAINT aws_onboarding_request_account_chk CHECK (account_id IS NULL OR account_id ~ '^[0-9]{12}$'),
    CONSTRAINT aws_onboarding_request_hash_chk CHECK (discovery_external_id_hash ~ '^[0-9a-f]{64}$'
        AND (enforcement_external_id_hash IS NULL OR enforcement_external_id_hash ~ '^[0-9a-f]{64}$')
        AND (remediation_external_id_hash IS NULL OR remediation_external_id_hash ~ '^[0-9a-f]{64}$')),
    CONSTRAINT aws_onboarding_request_secret_chk CHECK (pending_secret_hash IS NULL
        OR (pending_secret_hash ~ '^[0-9a-f]{64}$' AND pending_secret_prefix IS NOT NULL)),
    CONSTRAINT aws_onboarding_request_idem_chk CHECK (idempotency_key IS NULL
        OR (length(idempotency_key) BETWEEN 1 AND 255 AND request_hash IS NOT NULL)),
    CONSTRAINT aws_onboarding_request_json_chk CHECK (jsonb_typeof(capabilities) = 'object'
        AND jsonb_typeof(capability_state) = 'object' AND jsonb_typeof(callback_results) = 'object'
        AND jsonb_typeof(discovery_data) = 'object' AND pg_column_size(callback_results) <= 65536),
    CONSTRAINT aws_onboarding_request_error_chk CHECK (length(last_error) <= 2000 AND length(last_error_code) <= 100)
);

-- An Idempotency-Key belongs to (workspace, actor).
CREATE UNIQUE INDEX IF NOT EXISTS uq_aws_onboarding_request_idempotency
    ON public.aws_onboarding_request (workspace_id, created_by, idempotency_key)
    WHERE idempotency_key IS NOT NULL;
-- Open requests of a workspace (refresh recovery) and the reconcile queue.
CREATE INDEX IF NOT EXISTS idx_aws_onboarding_request_open
    ON public.aws_onboarding_request (workspace_id, status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_aws_onboarding_request_reconcile
    ON public.aws_onboarding_request (next_reconcile_at)
    WHERE next_reconcile_at IS NOT NULL;
-- The callback lookups by ExternalId hash (a callback carries no workspace).
CREATE INDEX IF NOT EXISTS idx_aws_onboarding_request_discovery_ext
    ON public.aws_onboarding_request (discovery_external_id_hash);
CREATE INDEX IF NOT EXISTS idx_aws_onboarding_request_enforcement_ext
    ON public.aws_onboarding_request (enforcement_external_id_hash)
    WHERE enforcement_external_id_hash IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_aws_onboarding_request_remediation_ext
    ON public.aws_onboarding_request (remediation_external_id_hash)
    WHERE remediation_external_id_hash IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_aws_onboarding_request_connector
    ON public.aws_onboarding_request (workspace_id, connector_id)
    WHERE connector_id IS NOT NULL;

COMMENT ON TABLE public.aws_onboarding_request IS
    'AWS unified onboarding requests: capabilities, reserved ids, state, CloudFormation answers; secrets only as hashes and Vault refs.';

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.aws_onboarding_request');
    END IF;
END $$;
