-- ============================================================================
-- 570: cloud_resource_policy_read -- why a bucket or key policy is or is not
-- known (B2, AS-481; docs/b2-coverage-gap-inventory.md).
--
-- The graph scan reads the policy of every S3 bucket and KMS key a scanned
-- statement names. Until now it kept a present policy (cloud_observation) and,
-- per run, the resource_policies surface: how many reads failed and the first
-- failing call. It kept nothing for an absent policy or a missing resource,
-- nor which object a refusal was about. One row per scan run and object now
-- says what was attempted and what came of it:
--
--   outcome     read (AWS answered) | failed (the call failed) | skipped (not
--               called by design: another account's bucket or key, no client)
--   cause       '' (a policy read and parsed) or one of B2's causes
--   api         the call; error_code AWS's code ('' when it gave none)
--   denied_by   the policy type AWS's documented denial phrase names
--               (awsdiscovery.ClassifyDenial), '' when it names none
--   remedy      retry | grant_permission | setup_change | none
--
-- Never AWS's message, a document or a credential. grant_permission only with
-- an AccessDenied-family code for the named call (cloud_rpr_grant_chk).
-- Runs before this migration have no rows: their outcome stays unknown.
--
-- Expand only. Idempotent. 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.cloud_resource_policy_read (
    workspace_id       uuid        NOT NULL,
    connector_id       uuid        NOT NULL,
    scan_run_id        uuid        NOT NULL,
    resource_native_id text        NOT NULL,
    resource_kind      text        NOT NULL,
    api                text        NOT NULL DEFAULT '',
    outcome            text        NOT NULL,
    cause              text        NOT NULL DEFAULT '',
    error_code         text        NOT NULL DEFAULT '',
    denied_by          text        NOT NULL DEFAULT '',
    remedy             text        NOT NULL,
    read_at            timestamptz NOT NULL,
    CONSTRAINT cloud_resource_policy_read_pkey PRIMARY KEY (workspace_id, scan_run_id, resource_native_id),
    CONSTRAINT cloud_resource_policy_read_workspace_id_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT cloud_resource_policy_read_connector_fkey FOREIGN KEY (workspace_id, connector_id)
        REFERENCES public.cloud_connector (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT cloud_resource_policy_read_run_fkey FOREIGN KEY (workspace_id, scan_run_id)
        REFERENCES public.cloud_scan_run (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT cloud_rpr_arn_chk CHECK (resource_native_id LIKE 'arn:%' AND length(resource_native_id) <= 2048),
    CONSTRAINT cloud_rpr_kind_chk CHECK (resource_kind IN ('s3_bucket', 'kms_key')),
    CONSTRAINT cloud_rpr_outcome_chk CHECK (outcome IN ('read', 'failed', 'skipped')),
    CONSTRAINT cloud_rpr_cause_chk CHECK (cause IN ('', 'unsupported', 'excluded_by_view', 'disabled',
        'outside_selected_region', 'collector_permission_denied', 'missing_resource', 'confirmed_no_policy',
        'incomplete_scan', 'unreadable_document', 'processing_error', 'unknown')),
    CONSTRAINT cloud_rpr_remedy_chk CHECK (remedy IN ('retry', 'grant_permission', 'setup_change', 'none')),
    CONSTRAINT cloud_rpr_short_chk CHECK (length(api) <= 128 AND length(error_code) <= 128 AND length(denied_by) <= 64),
    CONSTRAINT cloud_rpr_grant_chk CHECK (remedy <> 'grant_permission'
        OR (cause = 'collector_permission_denied' AND api <> '' AND error_code <> ''))
);
-- The resource page: one reference's reads, newest first.
CREATE INDEX IF NOT EXISTS idx_cloud_rpr_subject
    ON public.cloud_resource_policy_read (workspace_id, resource_native_id, read_at DESC);
-- The purge of a removed integration.
CREATE INDEX IF NOT EXISTS idx_cloud_rpr_connector
    ON public.cloud_resource_policy_read (workspace_id, connector_id);

COMMENT ON TABLE public.cloud_resource_policy_read IS
    'One graph-scan read of an S3 bucket or KMS key policy per scan run and object: outcome, cause, call, AWS code, denying policy type, remedy. No message, document or credential.';

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.cloud_resource_policy_read');
    END IF;
END $$;
