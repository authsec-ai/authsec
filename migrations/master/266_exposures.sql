-- 266_exposures.sql
--
-- Exposures: the open doors of an AWS estate before any attack
-- (SPEC-authsec-iga-backend.md §6.3; SecOps batch 3, track c6).
--
-- 1. cloud_s3_public_access: one S3 bucket's public posture, read through
--    the DISCOVERY role (s3:GetAccountPublicAccessBlock,
--    s3:GetBucketPublicAccessBlock, s3:GetBucketPolicyStatus,
--    s3:GetBucketAcl, s3:GetBucketPolicy, s3:GetBucketLocation): the
--    account's and the bucket's Block Public Access settings, whether S3
--    itself reports the policy public, whether the ACL grants AllUsers or
--    AuthenticatedUsers, and the effective verdict. Never an object.
-- 2. exposure_scan_state: one row per AWS connector: the exposure scan's
--    lease (one replica at a time), when it last ran and what it could read
--    (coverage per surface and region).
-- 3. exposure: one open door, of one kind, on one resource:
--      cognito_self_signup            a user pool anyone may sign up to,
--                                     linked to an identity pool whose
--                                     role reaches resources;
--      cognito_unauthenticated_role   an identity pool handing a role to
--                                     anonymous (guest) identities;
--      public_s3_bucket               Block Public Access off and a public
--                                     policy or ACL;
--      old_access_key                 a key unrotated or unused for 90 days
--                                     on an identity that reaches a crown
--                                     jewel (from the W7 overdue_key finding
--                                     and the key's last use);
--      log_group_searched_for_secrets a log group an identity searched for
--                                     credential-like strings (alert rule
--                                     R-LOG-SECRET-SEARCH): observed
--                                     attacker interest, never a claim that
--                                     the log group holds a secret.
--    Each carries why, its evidence, what it reaches (configured path,
--    never proven access), the fix that closes it, and its status: open,
--    fixed (no longer observed) or accepted (a second person agreed,
--    pending change exposure.accept). fingerprint is the kind's stable key
--    of the resource (an ARN, an access key id).
--
-- connector_id and remediation_id carry no foreign key on exposure on
-- purpose (as agent_alert, 150): an exposure is a record that outlives the
-- connector row and is closed by evaluation, not by a cascade.
--
-- Expand only; idempotent. 001_bootstrap.sql carries the same objects.

CREATE TABLE IF NOT EXISTS public.cloud_s3_public_access (
    id                    uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id          uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    connector_id          uuid        NOT NULL,
    account_id            text        NOT NULL CHECK (account_id ~ '^[0-9]{12}$'),
    region                text        NOT NULL DEFAULT '' CHECK (length(region) <= 32),
    bucket_name           text        NOT NULL CHECK (length(bucket_name) BETWEEN 1 AND 255),
    bucket_arn            text        NOT NULL CHECK (bucket_arn LIKE 'arn:%' AND length(bucket_arn) <= 2048),
    -- {configured, block_public_acls, ignore_public_acls, block_public_policy, restrict_public_buckets, known}
    account_block         jsonb       NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(account_block) = 'object'),
    bucket_block          jsonb       NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(bucket_block) = 'object'),
    -- NULL: GetBucketPolicyStatus could not be read (unknown, never "not public").
    policy_public         boolean,
    acl_public_read       boolean     NOT NULL DEFAULT false,
    acl_public_write      boolean     NOT NULL DEFAULT false,
    -- Allow actions of the bucket policy's statements whose principal is "*".
    public_policy_actions jsonb       NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(public_policy_actions) = 'array'),
    effective_public      boolean     NOT NULL DEFAULT false,
    -- ["policy", "acl"]: which door is open after Block Public Access.
    public_via            jsonb       NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(public_via) = 'array'),
    access                text        NOT NULL DEFAULT '' CHECK (access IN ('', 'read', 'write')),
    -- ["s3:GetBucketAcl AccessDenied", ...]
    read_errors           jsonb       NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(read_errors) = 'array'),
    first_seen_at         timestamptz NOT NULL DEFAULT now(),
    last_seen_at          timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT cloud_s3_public_access_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT cloud_s3_public_access_arn_key UNIQUE (workspace_id, bucket_arn),
    CONSTRAINT cloud_s3_public_access_connector_fkey FOREIGN KEY (workspace_id, connector_id)
        REFERENCES public.cloud_connector (workspace_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_cloud_s3_public_access_conn
    ON public.cloud_s3_public_access (workspace_id, connector_id);
CREATE INDEX IF NOT EXISTS idx_cloud_s3_public_access_public
    ON public.cloud_s3_public_access (workspace_id) WHERE effective_public;

CREATE TABLE IF NOT EXISTS public.exposure_scan_state (
    workspace_id     uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    connector_id     uuid        NOT NULL,
    lease_until      timestamptz,
    lease_holder     text        NOT NULL DEFAULT '' CHECK (length(lease_holder) <= 128),
    requested_at     timestamptz,
    last_started_at  timestamptz,
    last_finished_at timestamptz,
    -- {cognito: [{region, state, call, code, ...}], s3_public: {...}}
    coverage         jsonb       NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(coverage) = 'object'),
    error            text        NOT NULL DEFAULT '' CHECK (length(error) <= 2000),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT exposure_scan_state_pkey PRIMARY KEY (workspace_id, connector_id),
    CONSTRAINT exposure_scan_state_connector_fkey FOREIGN KEY (workspace_id, connector_id)
        REFERENCES public.cloud_connector (workspace_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_exposure_scan_state_due
    ON public.exposure_scan_state (last_finished_at);

CREATE TABLE IF NOT EXISTS public.exposure (
    id                uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id      uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    connector_id      uuid,
    kind              text        NOT NULL CHECK (kind IN ('cognito_self_signup', 'cognito_unauthenticated_role',
                                                           'public_s3_bucket', 'old_access_key',
                                                           'log_group_searched_for_secrets')),
    fingerprint       text        NOT NULL CHECK (btrim(fingerprint) <> '' AND length(fingerprint) <= 2048),
    severity          text        NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low')),
    account_id        text        NOT NULL DEFAULT '' CHECK (length(account_id) <= 64),
    region            text        NOT NULL DEFAULT '' CHECK (length(region) <= 32),
    resource_type     text        NOT NULL CHECK (resource_type ~ '^[a-z0-9_]{1,64}$'),
    resource_ref      text        NOT NULL CHECK (btrim(resource_ref) <> '' AND length(resource_ref) <= 2048),
    resource_name     text        NOT NULL DEFAULT '' CHECK (length(resource_name) <= 512),
    title             text        NOT NULL CHECK (btrim(title) <> '' AND length(title) <= 500),
    why               text        NOT NULL CHECK (btrim(why) <> '' AND length(why) <= 4000),
    evidence          jsonb       NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(evidence) = 'object'),
    reaches           jsonb       NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(reaches) = 'object'),
    fix               jsonb       NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(fix) = 'object'),
    status            text        NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'fixed', 'accepted')),
    status_reason     text        NOT NULL DEFAULT '' CHECK (length(status_reason) <= 2000),
    accepted_by       uuid,
    accepted_at       timestamptz,
    accepted_until    timestamptz,
    pending_change_id uuid,
    fixed_at          timestamptz,
    remediation_id    uuid,
    first_seen_at     timestamptz NOT NULL DEFAULT now(),
    last_seen_at      timestamptz NOT NULL DEFAULT now(),
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT exposure_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT exposure_fingerprint_key UNIQUE (workspace_id, kind, fingerprint),
    CONSTRAINT exposure_fixed_chk CHECK ((status = 'fixed') = (fixed_at IS NOT NULL)),
    CONSTRAINT exposure_accepted_chk CHECK ((status = 'accepted') = (accepted_at IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS idx_exposure_ws_status
    ON public.exposure (workspace_id, status, severity, last_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_exposure_ws_kind
    ON public.exposure (workspace_id, kind, status);
CREATE INDEX IF NOT EXISTS idx_exposure_ws_account
    ON public.exposure (workspace_id, account_id);

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.cloud_s3_public_access');
        PERFORM public.tenancy_enable_rls('public.exposure_scan_state');
        PERFORM public.tenancy_enable_rls('public.exposure');
    END IF;
END $$;
