-- 265_cognito_inventory.sql
--
-- Cognito inventory (SPEC-authsec-iga-backend.md §6.3 "Open doors"; SecOps
-- batch 3, track c6). Read through the DISCOVERY role only, with exactly
-- cognito-idp:ListUserPools, cognito-idp:DescribeUserPool,
-- cognito-identity:ListIdentityPools, cognito-identity:DescribeIdentityPool
-- and cognito-identity:GetIdentityPoolRoles (discovery template 2026-11-27).
-- No app client, user or credential is ever read.
--
-- 1. cloud_cognito_user_pool: one user pool, with whether anyone may sign
--    themselves up (NOT AdminCreateUserConfig.AllowAdminCreateUserOnly) and
--    its MFA setting.
-- 2. cloud_cognito_identity_pool: one identity pool, with whether it hands
--    out credentials to unauthenticated (guest) identities, its classic
--    flow, its linked providers (user pools, OIDC, SAML, social, developer)
--    and its role mappings, as DescribeIdentityPool and GetIdentityPoolRoles
--    return them.
-- 3. cloud_cognito_identity_pool_role: the IAM roles an identity pool hands
--    out, and to whom (audience): anonymous_internet (the unauthenticated
--    role of a pool that allows guests), self_signup_users (the
--    authenticated or a rule-mapped role of a pool linked to a user pool
--    anyone may sign up to) or authenticated_users. identity_id is the
--    cloud_identity row of the role when discovery has it (resolved by ARN
--    at write time; the graph decoration and the exposures re-resolve by
--    ARN, so a role discovered later is still linked).
--
-- Rows of a connector are replaced by each exposure scan of that connector
-- (inventory, not history). Every table is under row-level security.
--
-- Expand only; idempotent. 001_bootstrap.sql carries the same objects.

CREATE TABLE IF NOT EXISTS public.cloud_cognito_user_pool (
    id                  uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id        uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    connector_id        uuid        NOT NULL,
    account_id          text        NOT NULL CHECK (account_id ~ '^[0-9]{12}$'),
    region              text        NOT NULL CHECK (region ~ '^[a-z0-9-]{1,32}$'),
    pool_id             text        NOT NULL CHECK (length(pool_id) BETWEEN 1 AND 128),
    arn                 text        NOT NULL CHECK (arn LIKE 'arn:%' AND length(arn) <= 2048),
    name                text        NOT NULL DEFAULT '' CHECK (length(name) <= 256),
    -- true: AdminCreateUserConfig.AllowAdminCreateUserOnly is false, so
    -- anyone holding an app client id can call SignUp.
    self_sign_up        boolean     NOT NULL,
    mfa_configuration   text        NOT NULL DEFAULT '' CHECK (mfa_configuration IN ('', 'OFF', 'ON', 'OPTIONAL')),
    estimated_users     integer     CHECK (estimated_users IS NULL OR estimated_users >= 0),
    deletion_protection text        NOT NULL DEFAULT '' CHECK (length(deletion_protection) <= 32),
    -- Non-secret settings worth showing (auto-verified attributes, username
    -- attributes, whether a pre sign-up trigger is configured, status).
    attrs               jsonb       NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(attrs) = 'object'),
    first_seen_at       timestamptz NOT NULL DEFAULT now(),
    last_seen_at        timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT cloud_cognito_user_pool_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT cloud_cognito_user_pool_arn_key UNIQUE (workspace_id, arn),
    CONSTRAINT cloud_cognito_user_pool_connector_fkey FOREIGN KEY (workspace_id, connector_id)
        REFERENCES public.cloud_connector (workspace_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_cloud_cognito_user_pool_conn
    ON public.cloud_cognito_user_pool (workspace_id, connector_id);
CREATE INDEX IF NOT EXISTS idx_cloud_cognito_user_pool_pool
    ON public.cloud_cognito_user_pool (workspace_id, pool_id);

CREATE TABLE IF NOT EXISTS public.cloud_cognito_identity_pool (
    id                       uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id             uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    connector_id             uuid        NOT NULL,
    account_id               text        NOT NULL CHECK (account_id ~ '^[0-9]{12}$'),
    region                   text        NOT NULL CHECK (region ~ '^[a-z0-9-]{1,32}$'),
    pool_id                  text        NOT NULL CHECK (length(pool_id) BETWEEN 1 AND 128),
    arn                      text        NOT NULL CHECK (arn LIKE 'arn:%' AND length(arn) <= 2048),
    name                     text        NOT NULL DEFAULT '' CHECK (length(name) <= 256),
    allow_unauthenticated    boolean     NOT NULL,
    allow_classic_flow       boolean     NOT NULL DEFAULT false,
    authenticated_role_arn   text        NOT NULL DEFAULT '' CHECK (length(authenticated_role_arn) <= 2048),
    unauthenticated_role_arn text        NOT NULL DEFAULT '' CHECK (length(unauthenticated_role_arn) <= 2048),
    -- [{kind: user_pool|oidc|saml|login|developer, name, client_id?, user_pool_id?, user_pool_arn?}]
    providers                jsonb       NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(providers) = 'array'),
    -- [{provider, type: Token|Rules, ambiguous_role_resolution, role_arns: [...]}]
    role_mappings            jsonb       NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(role_mappings) = 'array'),
    -- GetIdentityPoolRoles could not be read (the role fields are then
    -- unknown, never "no role").
    roles_error              text        NOT NULL DEFAULT '' CHECK (length(roles_error) <= 512),
    first_seen_at            timestamptz NOT NULL DEFAULT now(),
    last_seen_at             timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT cloud_cognito_identity_pool_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT cloud_cognito_identity_pool_arn_key UNIQUE (workspace_id, arn),
    CONSTRAINT cloud_cognito_identity_pool_connector_fkey FOREIGN KEY (workspace_id, connector_id)
        REFERENCES public.cloud_connector (workspace_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_cloud_cognito_identity_pool_conn
    ON public.cloud_cognito_identity_pool (workspace_id, connector_id);

CREATE TABLE IF NOT EXISTS public.cloud_cognito_identity_pool_role (
    id                   uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id         uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    connector_id         uuid        NOT NULL,
    identity_pool_row_id uuid        NOT NULL,
    role_kind            text        NOT NULL CHECK (role_kind IN ('authenticated', 'unauthenticated', 'rule')),
    role_arn             text        NOT NULL CHECK (role_arn LIKE 'arn:%' AND length(role_arn) <= 2048),
    audience             text        NOT NULL CHECK (audience IN ('anonymous_internet', 'self_signup_users', 'authenticated_users')),
    -- The user pools whose self sign-up makes the audience self_signup_users.
    via_user_pools       jsonb       NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(via_user_pools) = 'array'),
    identity_id          uuid,
    first_seen_at        timestamptz NOT NULL DEFAULT now(),
    last_seen_at         timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT cloud_cognito_identity_pool_role_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT cloud_cognito_identity_pool_role_key UNIQUE (workspace_id, identity_pool_row_id, role_kind, role_arn),
    CONSTRAINT cloud_cognito_identity_pool_role_pool_fkey FOREIGN KEY (workspace_id, identity_pool_row_id)
        REFERENCES public.cloud_cognito_identity_pool (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT cloud_cognito_identity_pool_role_connector_fkey FOREIGN KEY (workspace_id, connector_id)
        REFERENCES public.cloud_connector (workspace_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_cloud_cognito_identity_pool_role_arn
    ON public.cloud_cognito_identity_pool_role (workspace_id, role_arn);

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.cloud_cognito_user_pool');
        PERFORM public.tenancy_enable_rls('public.cloud_cognito_identity_pool');
        PERFORM public.tenancy_enable_rls('public.cloud_cognito_identity_pool_role');
    END IF;
END $$;
