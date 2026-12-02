-- ============================================================================
-- AuthSec v4 — Master DB Bootstrap
-- ============================================================================
-- A single, self-contained schema definition for a fresh AuthSec database.
-- Brings up the entire v4 schema in one transaction: tables (80), constraints,
-- indexes, triggers, the 7 trigger functions that fire on UPDATE, and seeds
-- the system workspace + base permissions. After this file runs, the DB is ready
-- to accept the first admin signup.
--
-- This is NOT a pg_dump output — it's a hand-curated single-state schema.
-- Every column lives in its CREATE TABLE statement (no ALTER TABLE ADD COLUMN
-- anywhere in this file). Future schema evolution lands as 002_*.sql,
-- 003_*.sql files alongside this one; the migration runner applies them
-- incrementally on top of an already-bootstrapped database.
--
-- Parity: this file alone produces the end state of the whole numbered chain
-- (currently through 056), and on a fresh database the runner still applies
-- every later file after it, so those files must change nothing here. Columns
-- added by a later migration are marked "-- from NNN_..." inside their CREATE
-- TABLE; objects created later are in the "018-056 end state" sections at the
-- end of the file. scripts/bootstrap-parity-check.sh proves both properties;
-- run it with every new migration.
--
-- GORM/SQL schema ownership:
--   The Go migration runner (internal/migration/runner.go) needs the
--   `migration_logs` table to exist before it can record migration outcomes,
--   so cmd/main.go calls `migration.AutoMigrateMigrationLogs(config.DB)` via
--   GORM BEFORE running this file. That is the ONLY table GORM is allowed to
--   manage. Everything else — including the spire_* family — is owned here.
-- ============================================================================

-- Only set what's actually needed:
--   * check_function_bodies = off lets us CREATE FUNCTION before its
--     referenced tables exist (some trigger fns reference late tables)
SET check_function_bodies = false;

-- *not* creating schema, since initdb creates it

CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public;

CREATE EXTENSION IF NOT EXISTS "uuid-ossp" WITH SCHEMA public;

CREATE FUNCTION public.set_updated_at() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
  NEW.updated_at = NOW();
  RETURN NEW;
END;
$$;

CREATE FUNCTION public.update_device_codes_updated_at() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    NEW.updated_at = EXTRACT(EPOCH FROM NOW())::BIGINT;
    RETURN NEW;
END;
$$;

CREATE FUNCTION public.update_oidc_providers_updated_at() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    NEW.updated_at = CURRENT_TIMESTAMP;
    RETURN NEW;
END;
$$;

CREATE FUNCTION public.update_oidc_user_identities_updated_at() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    NEW.updated_at = CURRENT_TIMESTAMP;
    RETURN NEW;
END;
$$;

CREATE FUNCTION public.update_updated_at_column() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    NEW.updated_at = now();
    RETURN NEW;
END;
$$;

CREATE FUNCTION public.update_voice_identity_links_updated_at() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    NEW.updated_at = EXTRACT(EPOCH FROM NOW())::BIGINT;
    RETURN NEW;
END;
$$;

CREATE FUNCTION public.update_voice_sessions_updated_at() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    NEW.updated_at = EXTRACT(EPOCH FROM NOW())::BIGINT;
    RETURN NEW;
END;
$$;

SET default_tablespace = '';

SET default_table_access_method = heap;

CREATE TABLE public.agent_action_audit_log (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    action_request_id uuid,
    agent_id character varying(255) NOT NULL,
    agent_name character varying(255),
    user_id uuid NOT NULL,
    user_email character varying(255) NOT NULL,
    action character varying(255) NOT NULL,
    resource character varying(255) NOT NULL,
    detail text,
    metadata jsonb DEFAULT '{}'::jsonb,
    risk_score integer NOT NULL,
    risk_level character varying(20) NOT NULL,
    final_status character varying(50) NOT NULL,
    decided_by jsonb DEFAULT '[]'::jsonb,
    requested_at bigint NOT NULL,
    decided_at bigint,
    execution_duration_ms bigint,
    created_at bigint NOT NULL,
    CONSTRAINT agent_action_audit_log_pkey PRIMARY KEY (id)
);

CREATE TABLE public.agent_action_decisions (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    action_request_id uuid NOT NULL,
    approver_user_id uuid NOT NULL,
    approver_email character varying(255) NOT NULL,
    decision character varying(20) NOT NULL,
    reason text,
    biometric_verified boolean DEFAULT false,
    created_at bigint NOT NULL,
    CONSTRAINT agent_action_decisions_pkey PRIMARY KEY (id),
    CONSTRAINT uq_agent_action_decision_per_user UNIQUE (action_request_id, approver_user_id)
);

CREATE TABLE public.agent_action_requests (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    action_req_id character varying(255) NOT NULL,
    workspace_id uuid NOT NULL,
    user_id uuid NOT NULL,
    user_email character varying(255) NOT NULL,
    agent_id character varying(255) NOT NULL,
    agent_name character varying(255),
    agent_framework character varying(100),
    session_id character varying(255),
    action character varying(255) NOT NULL,
    resource character varying(255) NOT NULL,
    detail text,
    metadata jsonb DEFAULT '{}'::jsonb,
    risk_score integer NOT NULL,
    risk_level character varying(20) NOT NULL,
    risk_factors jsonb DEFAULT '[]'::jsonb,
    matched_policy_id uuid,
    status character varying(50) DEFAULT 'pending'::character varying NOT NULL,
    approval_type character varying(20),
    required_approvals integer DEFAULT 1,
    received_approvals integer DEFAULT 0,
    ciba_auth_req_id character varying(255),
    device_token_id uuid,
    expires_at bigint NOT NULL,
    created_at bigint NOT NULL,
    decided_at bigint,
    last_polled_at bigint,
    CONSTRAINT agent_action_requests_action_req_id_key UNIQUE (action_req_id),
    CONSTRAINT agent_action_requests_pkey PRIMARY KEY (id)
);

CREATE TABLE public.agent_guard_settings (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    auto_approve_below integer DEFAULT 30,
    require_approval_above integer DEFAULT 31,
    require_multi_approval_above integer DEFAULT 81,
    approval_timeout_seconds integer DEFAULT 300,
    polling_interval_seconds integer DEFAULT 5,
    business_hours_start integer DEFAULT 9,
    business_hours_end integer DEFAULT 17,
    business_hours_timezone character varying(50) DEFAULT 'UTC'::character varying,
    default_approver_user_id uuid,
    require_biometric boolean DEFAULT true,
    created_at bigint NOT NULL,
    updated_at bigint NOT NULL,
    CONSTRAINT agent_guard_settings_pkey PRIMARY KEY (id),
    CONSTRAINT agent_guard_settings_workspace_id_key UNIQUE (workspace_id)
);

CREATE TABLE public.audit_events (
    id bigint NOT NULL,
    request_id text,
    workspace_id text,
    -- actor_realm separates "which login surface" (admin / enduser / service /
    -- system) from workspace identity. Previously workspace_id was overloaded
    -- with the literals "admin"/"enduser"; that pollution is gone — workspace_id
    -- now holds a real workspace UUID or is empty for pre-auth events.
    actor_realm text,
    user_id text,
    action text,
    resource text,
    resource_id text,
    method text,
    path text,
    user_agent text,
    client_ip text,
    status_code bigint,
    duration bigint,
    old_values jsonb,
    new_values jsonb,
    error text,
    "timestamp" timestamp with time zone,
    created_at timestamp with time zone,
    updated_at timestamp with time zone,
    CONSTRAINT audit_events_pkey PRIMARY KEY (id)
);

CREATE SEQUENCE public.audit_events_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.audit_events_id_seq OWNED BY public.audit_events.id;

-- Authorization decision logs — dedicated table for PDP audit trail.
-- Records every allow/deny decision made by the ScopeResolver at consent time.
-- Enterprise buyers expect this for compliance and incident investigation.
CREATE TABLE public.authorization_decision_logs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id uuid NOT NULL,
    request_id text,
    user_id uuid,
    oauth_client_id uuid,
    resource_server_id uuid,
    action text,
    requested_scopes text[],
    granted_scopes text[],
    blocked_scopes text[],
    decision text NOT NULL,
    reason text,
    policy_snapshot jsonb,
    ip_address text,
    user_agent text,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT authorization_decision_logs_decision_chk CHECK (decision IN ('allow', 'deny', 'partial'))
);

CREATE INDEX idx_authz_decision_workspace ON public.authorization_decision_logs(workspace_id);
CREATE INDEX idx_authz_decision_user ON public.authorization_decision_logs(user_id);
CREATE INDEX idx_authz_decision_rs ON public.authorization_decision_logs(resource_server_id);
CREATE INDEX idx_authz_decision_created ON public.authorization_decision_logs(created_at DESC);

CREATE TABLE public.auth_request_contexts (
    state character varying(255) NOT NULL,
    hydra_client_id character varying(255) NOT NULL,
    resource_server_id uuid NOT NULL,
    resource_uri text NOT NULL,
    redirect_uri text,
    requested_scopes text,
    login_challenge text,
    expires_at timestamp with time zone NOT NULL,
    consumed boolean DEFAULT false,
    created_at timestamp with time zone DEFAULT now(),
    context_id character varying(255),
    consent_completed boolean DEFAULT false,
    hydra_request_uri character varying(512),
    nonce text,
    prompt character varying(64),
    max_age integer,
    auth_time timestamp without time zone,
    workspace_id uuid NOT NULL,
    CONSTRAINT auth_request_contexts_pkey PRIMARY KEY (state)
);

CREATE TABLE public.ciba_auth_requests (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    auth_req_id character varying(255) NOT NULL,
    user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    user_email character varying(255) NOT NULL,
    client_id uuid,
    device_token_id uuid NOT NULL,
    binding_message character varying(255),
    scopes jsonb DEFAULT '[]'::jsonb,
    status character varying(50) DEFAULT 'pending'::character varying NOT NULL,
    biometric_verified boolean DEFAULT false,
    expires_at bigint NOT NULL,
    created_at bigint NOT NULL,
    responded_at bigint,
    last_polled_at bigint,
    CONSTRAINT ciba_auth_requests_auth_req_id_key UNIQUE (auth_req_id),
    CONSTRAINT ciba_auth_requests_pkey PRIMARY KEY (id)
);

-- Phase B: public.clients table removed. Legacy v3 concept that conflated
-- "MCP server" (now resource_servers) with "OAuth client" (now mcp_oauth_clients).
-- Agent + delegation + client-management flows that still query it are documented
-- in RESIDUAL_AGENTS_WORK.md as known-broken pending migration.

CREATE TABLE public.credentials (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    client_id uuid NOT NULL,
    credential_id bytea NOT NULL,
    public_key bytea NOT NULL,
    attestation_type character varying(255),
    aaguid uuid,
    sign_count bigint DEFAULT 0,
    transports text[],
    backup_eligible boolean DEFAULT false,
    backup_state boolean DEFAULT false,
    rp_id character varying(255),
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    CONSTRAINT credentials_credential_id_key UNIQUE (credential_id),
    CONSTRAINT credentials_pkey PRIMARY KEY (id)
);

CREATE TABLE public.delegation_policies (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    role_name text NOT NULL,
    agent_type text NOT NULL,
    allowed_permissions jsonb DEFAULT '[]'::jsonb,
    max_ttl_seconds integer DEFAULT 3600 NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    created_by uuid,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    client_id uuid,
    workspace_id uuid,
    CONSTRAINT delegation_policies_pkey PRIMARY KEY (id),
    CONSTRAINT uq_deleg_policy_workspace_role_agent UNIQUE (workspace_id, role_name, agent_type)
);

CREATE TABLE public.delegation_tokens (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    client_id uuid NOT NULL,
    policy_id uuid,
    token text NOT NULL,
    spiffe_id text NOT NULL,
    permissions jsonb DEFAULT '[]'::jsonb NOT NULL,
    audience jsonb DEFAULT '[]'::jsonb NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    delegated_by uuid NOT NULL,
    ttl_seconds integer NOT NULL,
    status text DEFAULT 'active'::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT chk_deleg_token_status CHECK ((status = ANY (ARRAY['active'::text, 'expired'::text, 'revoked'::text]))),
    workspace_id uuid,
    CONSTRAINT delegation_tokens_pkey PRIMARY KEY (id),
    CONSTRAINT uq_delegation_token_client UNIQUE (workspace_id, client_id)
);

CREATE TABLE public.device_codes (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid,
    client_id uuid,
    device_code character varying(128) NOT NULL,
    user_code character varying(16) NOT NULL,
    verification_uri text NOT NULL,
    verification_uri_complete text,
    user_id uuid,
    user_email text,
    status character varying(20) DEFAULT 'pending'::character varying NOT NULL,
    scopes jsonb DEFAULT '[]'::jsonb,
    device_info jsonb,
    expires_at bigint NOT NULL,
    last_polled_at bigint,
    authorized_at bigint,
    created_at bigint DEFAULT (EXTRACT(epoch FROM now()))::bigint,
    updated_at bigint DEFAULT (EXTRACT(epoch FROM now()))::bigint,
    workspace_domain text,
    access_token text,
    CONSTRAINT chk_device_codes_status CHECK (((status)::text = ANY ((ARRAY['pending'::character varying, 'authorized'::character varying, 'denied'::character varying, 'expired'::character varying, 'consumed'::character varying])::text[]))),
    CONSTRAINT device_codes_device_code_key UNIQUE (device_code),
    CONSTRAINT device_codes_pkey PRIMARY KEY (id),
    CONSTRAINT device_codes_user_code_key UNIQUE (user_code)
);

CREATE TABLE public.device_tokens (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    device_token character varying(500) NOT NULL,
    platform character varying(20) NOT NULL,
    device_name character varying(100),
    device_model character varying(100),
    app_version character varying(20),
    os_version character varying(20),
    is_active boolean DEFAULT true NOT NULL,
    last_used bigint,
    created_at bigint NOT NULL,
    updated_at bigint NOT NULL,
    CONSTRAINT device_tokens_device_token_key UNIQUE (device_token),
    CONSTRAINT device_tokens_pkey PRIMARY KEY (id)
);

CREATE TABLE public.groups (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    name character varying(255) NOT NULL,
    description text,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    -- Every group is owned by exactly one workspace. There are no platform/global
    -- groups: group creation always sets workspace_id and the user_groups FK is
    -- composite on (group_id, workspace_id).
    workspace_id uuid NOT NULL,
    CONSTRAINT groups_pkey PRIMARY KEY (id),
    CONSTRAINT groups_workspace_id_id_key UNIQUE (workspace_id, id),
    CONSTRAINT uni_groups_workspace_name UNIQUE (workspace_id, name)
);

CREATE TABLE public.mcp_oauth_clients (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    client_id character varying(512) NOT NULL,
    hydra_client_id character varying(255) NOT NULL,
    client_name character varying(255),
    redirect_uris text[] DEFAULT '{}'::text[] NOT NULL,
    grant_types text[] DEFAULT '{authorization_code}'::text[] NOT NULL,
    response_types text[] DEFAULT '{code}'::text[] NOT NULL,
    token_endpoint_auth_method character varying(50) DEFAULT 'none'::character varying,
    scope text,
    registration_type character varying(20) DEFAULT 'dcr'::character varying NOT NULL,
    cimd_url text,
    cimd_cached_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    pending_redirect_uris text[] DEFAULT '{}'::text[],
    redirect_review_pending boolean DEFAULT false,
    post_logout_redirect_uris text[] DEFAULT '{}'::text[],
    supports_refresh_token boolean DEFAULT false,
    is_confidential boolean DEFAULT false,
    sync_status text DEFAULT 'active'::text NOT NULL,
    sync_last_error text,
    sync_last_error_at timestamp with time zone,
    client_kind            VARCHAR(32) NOT NULL DEFAULT 'human_app'
                           CHECK (client_kind IN ('human_app','agent','m2m','cli')),
    software_id            VARCHAR(255),
    software_version       VARCHAR(64),
    last_token_issued_at   TIMESTAMPTZ,
    tags                   TEXT[] NOT NULL DEFAULT '{}'::text[],
    registration_access_token_hash VARCHAR(64),
    -- Home workspace: stamped at registration when the workspace is known
    -- (DCR with resource / prereg) or adopted on first lazy bind at /authorize.
    -- NULL = unbound (fresh DCR-without-resource or CIMD client). Lazy binds to
    -- an RS in a DIFFERENT workspace create the registration as
    -- pending_approval instead of approved. FK added in the constraints
    -- section below (workspaces is created later in this file).
    home_workspace_id      UUID,
    -- Authoritative confidential-client state (specifics (g)). Runtime auth, metadata,
    -- and the promotion endpoint read ONLY this array. Legacy token_endpoint_auth_method
    -- + is_confidential become derived mirrors; nothing writes them directly.
    allowed_token_endpoint_auth_methods text[] NOT NULL DEFAULT ARRAY['none'::text],
    CONSTRAINT mcp_oauth_clients_sync_status_chk CHECK (sync_status IN ('active', 'sync_error', 'pending_delete')),
    CONSTRAINT mcp_oauth_clients_client_id_key UNIQUE (client_id),
    CONSTRAINT mcp_oauth_clients_hydra_client_id_key UNIQUE (hydra_client_id),
    -- The accountable human for this agent, and its governance state.
    -- governance_status is what a HUMAN decided about the agent's authority; it is
    -- orthogonal to discovered_agents.runtime_status, which is what we OBSERVED
    -- about its workload. An agent can be governance-active and runtime-gone.
    owner_user_id uuid,
    governance_status text NOT NULL DEFAULT 'ungoverned'
        CONSTRAINT mcp_oauth_clients_governance_status_chk
        CHECK (governance_status IN ('ungoverned', 'active', 'suspended', 'deprovisioned')),
    CONSTRAINT mcp_oauth_clients_pkey PRIMARY KEY (id)
);

-- Pre-seeded demo OAuth client (registration_type='prereg') — used by the hosted
-- login UI to self-initiate OAuth flows in dev/test. NOT used by direct login flows.
INSERT INTO public.mcp_oauth_clients (
    id,
    client_id,
    hydra_client_id,
    client_name,
    redirect_uris,
    grant_types,
    response_types,
    token_endpoint_auth_method,
    scope,
    registration_type,
    sync_status,
    sync_last_error,
    created_at,
    updated_at
) VALUES (
    'a1b2c3d4-e5f6-7890-abcd-ef1234567890',
    'authsec-login-ui',
    'authsec-login-ui',
    'AuthSec Login UI',
    ARRAY['http://localhost:3000/oidc/auth/callback'],
    ARRAY['authorization_code', 'refresh_token'],
    ARRAY['code'],
    'none',
    'openid profile email offline_access',
    'prereg',
    -- Seed as 'sync_error' (NOT 'active') so the Hydra reconciler picks this row up
    -- on its next tick and creates the matching Hydra client. tick() only scans
    -- sync_status IN ('sync_error','pending_delete'); an 'active' seed would be
    -- skipped forever and the Hydra client would never be created.
    'sync_error',
    'awaiting initial hydra client creation by reconciler',
    NOW(),
    NOW()
) ON CONFLICT (client_id) DO NOTHING;

-- ─────────────────────────────────────────────────────────────────────────────
-- Agent Identity Phase 2: confidential-client credential stores
-- These tables back the allowed_token_endpoint_auth_methods array on
-- mcp_oauth_clients. The promotion endpoint writes here; authenticateClient
-- reads here. RFC 7592 PUT remains immutable (cannot change auth methods).
-- ─────────────────────────────────────────────────────────────────────────────

-- Client secrets for client_secret_basic / client_secret_post.
-- secret_hash is bcrypt. At most one active (revoked_at IS NULL) secret per client.
CREATE TABLE public.oauth_client_secrets (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    client_id uuid NOT NULL,
    secret_hash text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz,
    revoked_at timestamptz,
    CONSTRAINT oauth_client_secrets_pkey PRIMARY KEY (id),
    CONSTRAINT oauth_client_secrets_client_fkey
        FOREIGN KEY (client_id) REFERENCES public.mcp_oauth_clients(id) ON DELETE CASCADE
);
CREATE INDEX idx_oauth_client_secrets_active ON public.oauth_client_secrets(client_id)
    WHERE revoked_at IS NULL;

-- Client JWKS for private_key_jwt. One row per client (uq).
-- jwks_uri takes precedence; jwks is the last-fetched copy (refresh cache).
CREATE TABLE public.oauth_client_jwks (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    client_id uuid NOT NULL,
    jwks_uri text,
    jwks jsonb,
    last_fetched_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT oauth_client_jwks_pkey PRIMARY KEY (id),
    CONSTRAINT oauth_client_jwks_client_uq UNIQUE (client_id),
    CONSTRAINT oauth_client_jwks_client_fkey
        FOREIGN KEY (client_id) REFERENCES public.mcp_oauth_clients(id) ON DELETE CASCADE
);

-- Replay cache for private_key_jwt client assertions (jti uniqueness).
-- Rows expire naturally; a periodic cleaner can prune expires_at < NOW().
CREATE TABLE public.client_assertion_replay_cache (
    client_id text NOT NULL,
    jti text NOT NULL,
    expires_at timestamptz NOT NULL,
    CONSTRAINT client_assertion_replay_cache_pkey PRIMARY KEY (client_id, jti)
);
CREATE INDEX idx_client_assertion_replay_exp ON public.client_assertion_replay_cache(expires_at);

CREATE TABLE public.mcp_tool_scope_map (
    tool_id uuid NOT NULL,
    scope_id uuid NOT NULL,
    auto_matched boolean DEFAULT true NOT NULL,
    source text DEFAULT 'admin_override'::text NOT NULL,
    CONSTRAINT mcp_tool_scope_map_source_check CHECK ((source = ANY (ARRAY['sdk_suggested'::text, 'admin_override'::text]))),
    CONSTRAINT mcp_tool_scope_map_pkey PRIMARY KEY (tool_id, scope_id)
);

CREATE TABLE public.mcp_tools (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    resource_server_id uuid NOT NULL,
    name text NOT NULL,
    title text,
    description text,
    input_schema jsonb,
    annotations jsonb,
    discovered_at timestamp with time zone DEFAULT now() NOT NULL,
    last_scan_generation integer DEFAULT 0 NOT NULL,
    inventory_source text DEFAULT 'mcp_scan'::text NOT NULL,
    suggested_scopes text[] DEFAULT '{}'::text[] NOT NULL,
    is_public boolean DEFAULT false NOT NULL,
    is_public_acknowledged_by uuid,
    CONSTRAINT mcp_tools_inventory_source_check CHECK ((inventory_source = ANY (ARRAY['mcp_scan'::text, 'sdk_manifest'::text, 'manual'::text]))),
    CONSTRAINT mcp_tools_pkey PRIMARY KEY (id),
    CONSTRAINT mcp_tools_id_workspace_uq UNIQUE (id, workspace_id),
    CONSTRAINT mcp_tools_resource_server_id_name_key UNIQUE (resource_server_id, name)
);

CREATE TABLE public.mfa_methods (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    client_id uuid NOT NULL,
    user_id uuid,
    method_type character varying(50) NOT NULL,
    display_name character varying(255),
    description character varying(255),
    recommended boolean DEFAULT false,
    method_data jsonb,
    enabled boolean DEFAULT false,
    method_subtype character varying(255),
    is_primary boolean DEFAULT false,
    verified boolean DEFAULT false,
    backup_codes text,
    enrolled_at timestamp with time zone DEFAULT now(),
    expires_at timestamp with time zone,
    last_used_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    CONSTRAINT mfa_methods_client_id_method_type_key UNIQUE (client_id, method_type),
    CONSTRAINT mfa_methods_pkey PRIMARY KEY (id)
);

-- migration_logs table is created by the Go migration runner via GORM AutoMigrate
-- BEFORE this bootstrap runs (internal/migration/db_utils.go:AutoMigrateMigrationLogs).
-- DO NOT add a CREATE TABLE for it here — it would collide and abort the bootstrap.

CREATE TABLE public.oauth_consent_grants (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    user_id uuid NOT NULL,
    oauth_client_id uuid NOT NULL,
    resource_server_id uuid NOT NULL,
    granted_scopes text[] NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    time_limited boolean DEFAULT false NOT NULL,
    revoked_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT oauth_consent_grants_pkey PRIMARY KEY (id),
    CONSTRAINT oauth_consent_grants_workspace_user_client_rs_uq UNIQUE (workspace_id, user_id, oauth_client_id, resource_server_id)
);

CREATE TABLE public.oauth_scope_permissions (
    scope_id uuid NOT NULL,
    permission_id uuid NOT NULL,
    CONSTRAINT oauth_scope_permissions_pkey PRIMARY KEY (scope_id, permission_id)
);

CREATE TABLE public.oauth_scopes (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    resource_server_id uuid,
    scope_string text NOT NULL,
    display_name text NOT NULL,
    description text,
    icon text,
    risk_level text DEFAULT 'low'::text NOT NULL,
    parent_scope_id uuid,
    is_auto_discovered boolean DEFAULT false NOT NULL,
    source text DEFAULT 'discovered'::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT oauth_scopes_risk_level_check CHECK ((risk_level = ANY (ARRAY['low'::text, 'medium'::text, 'high'::text, 'critical'::text]))),
    CONSTRAINT oauth_scopes_source_check CHECK ((source = ANY (ARRAY['discovered'::text, 'preset'::text, 'manifest'::text, 'manual'::text]))),
    CONSTRAINT oauth_scopes_pkey PRIMARY KEY (id),
    CONSTRAINT oauth_scopes_id_workspace_uq UNIQUE (id, workspace_id),
    CONSTRAINT oauth_scopes_workspace_id_resource_server_id_scope_string_key UNIQUE (workspace_id, resource_server_id, scope_string)
);

CREATE TABLE public.oidc_providers (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    provider_name character varying(50) NOT NULL,
    display_name character varying(100) NOT NULL,
    client_id character varying(255) NOT NULL,
    client_secret_vault_path character varying(255) NOT NULL,
    authorization_url character varying(500) NOT NULL,
    token_url character varying(500) NOT NULL,
    userinfo_url character varying(500) NOT NULL,
    scopes text DEFAULT 'openid email profile'::text,
    icon_url character varying(500),
    is_active boolean DEFAULT true,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    workspace_id uuid,  -- NULL = platform-level provider available to all workspaces
    display_name_override text,
    redirect_uri text,
    CONSTRAINT oidc_providers_pkey PRIMARY KEY (id)
);

-- Platform OIDC providers: none seeded by default.
-- Workspace admins can configure providers via the Authentication page.

CREATE TABLE public.oidc_states (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    state_token character varying(255) NOT NULL,
    workspace_id uuid,              -- NULL for platform-level login (before workspace exists)
    workspace_domain character varying(255),
    provider_name character varying(50) NOT NULL,
    action character varying(20) NOT NULL,
    code_verifier character varying(128),
    redirect_after character varying(500),
    expires_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    request_host character varying(255),
    application_id uuid,
    signed_state text,
    login_challenge text,
    CONSTRAINT oidc_states_pkey PRIMARY KEY (id),
    CONSTRAINT oidc_states_state_token_key UNIQUE (state_token)
);

CREATE TABLE public.oidc_user_identities (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    user_id uuid NOT NULL,
    provider_name character varying(50) NOT NULL,
    provider_user_id character varying(255) NOT NULL,
    email character varying(255),
    profile_data jsonb DEFAULT '{}'::jsonb,
    last_login_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT oidc_user_identities_pkey PRIMARY KEY (id),
    CONSTRAINT oidc_user_identities_workspace_provider_unique UNIQUE (workspace_id, provider_name, provider_user_id),
    CONSTRAINT oidc_user_identities_workspace_user_provider_unique UNIQUE (workspace_id, user_id, provider_name)
);

CREATE TABLE public.otp_entries (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    email character varying(255) NOT NULL,
    otp character varying(10) NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    verified boolean DEFAULT false,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    CONSTRAINT otp_entries_pkey PRIMARY KEY (id)
);

CREATE TABLE public.pending_registrations (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    email character varying(255) NOT NULL,
    password_hash text NOT NULL,
    first_name character varying(100) DEFAULT ''::character varying,
    last_name character varying(100) DEFAULT ''::character varying,
    workspace_id uuid NOT NULL,
    -- project_id is legacy (projects table is Phase E to delete); nullable so
    -- registrations without a project still succeed.
    project_id uuid,
    -- client_id removed (Phase A): OAuth client is global, not workspace-owned.
    expires_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    workspace_domain character varying(255) NOT NULL,
    CONSTRAINT pending_registrations_pkey PRIMARY KEY (id)
);

CREATE TABLE public.permissions (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    resource text NOT NULL,
    action text NOT NULL,
    description text,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    full_permission_string text,
    workspace_id uuid,
    CONSTRAINT permissions_pkey PRIMARY KEY (id),
    CONSTRAINT permissions_id_workspace_uq UNIQUE (id, workspace_id),
    CONSTRAINT permissions_workspace_resource_action_key UNIQUE (workspace_id, resource, action)
);

CREATE TABLE public.pkce_verifiers (
    key character varying(512) NOT NULL,
    verifier text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone DEFAULT now(),
    CONSTRAINT pkce_verifiers_pkey PRIMARY KEY (key)
);

CREATE TABLE public.resource_server_access_policies (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    resource_server_id uuid NOT NULL,
    enabled boolean DEFAULT false NOT NULL,
    default_role_id uuid,
    assignment_trigger text DEFAULT 'first_successful_login'::text NOT NULL,
    assignment_source text DEFAULT 'default_policy'::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT resource_server_access_policies_pkey PRIMARY KEY (id),
    CONSTRAINT resource_server_access_policies_resource_server_id_key UNIQUE (resource_server_id)
);

CREATE TABLE public.resource_server_client_registrations (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    resource_server_id uuid NOT NULL,
    oauth_client_id uuid NOT NULL,
    status character varying(20) DEFAULT 'approved'::character varying NOT NULL,
    registration_type character varying(20) NOT NULL,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    workspace_id uuid NOT NULL,
    CONSTRAINT resource_server_client_regist_resource_server_id_oauth_clie_key UNIQUE (resource_server_id, oauth_client_id),
    CONSTRAINT resource_server_client_registrations_pkey PRIMARY KEY (id)
);

CREATE TABLE public.resource_server_drift_event_dismissals (
    event_id uuid NOT NULL,
    admin_user_id uuid NOT NULL,
    dismissed_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT resource_server_drift_event_dismissals_pkey PRIMARY KEY (event_id, admin_user_id)
);

CREATE TABLE public.resource_server_drift_events (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    rs_id uuid NOT NULL,
    event_type text NOT NULL,
    event_payload jsonb,
    occurred_at timestamp with time zone DEFAULT now() NOT NULL,
    occurred_by uuid,
    CONSTRAINT resource_server_drift_events_event_type_check CHECK ((event_type = ANY (ARRAY['scope_deleted'::text, 'tool_unmapped'::text, 'default_role_disabled'::text, 'secret_rotated'::text]))),
    CONSTRAINT resource_server_drift_events_pkey PRIMARY KEY (id)
);

CREATE TABLE public.resource_server_manifest_attempts (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    rs_id uuid NOT NULL,
    attempted_at timestamp with time zone DEFAULT now() NOT NULL,
    status text NOT NULL,
    reason text,
    tool_count integer,
    manifest_version text,
    sdk_build_id text,
    CONSTRAINT resource_server_manifest_attempts_status_check CHECK ((status = ANY (ARRAY['success'::text, 'auth_failed'::text, 'invalid_payload'::text, 'empty_tool_list'::text, 'server_error'::text]))),
    CONSTRAINT resource_server_manifest_attempts_pkey PRIMARY KEY (id)
);

CREATE TABLE public.resource_servers (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    name character varying(255) NOT NULL,
    public_base_url text NOT NULL,
    protected_base_path text DEFAULT '/mcp'::text NOT NULL,
    resource_uri text NOT NULL,
    scopes_supported text[] DEFAULT '{}'::text[],
    registration_modes text[] DEFAULT '{dcr,cimd,prereg}'::text[],
    introspection_secret text DEFAULT ''::text,
    active boolean DEFAULT true,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    introspection_secret_hash text,
    status text DEFAULT 'pending_scan'::text NOT NULL,
    scan_generation integer DEFAULT 0 NOT NULL,
    last_successful_generation integer DEFAULT 0 NOT NULL,
    scan_in_progress boolean DEFAULT false NOT NULL,
    last_scan_status text,
    last_scan_error text,
    last_scan_started_at timestamp with time zone,
    last_scan_completed_at timestamp with time zone,
    last_validated_at timestamp with time zone,
    last_validation_status text,
    last_validation_error text,
    state text DEFAULT 'pending_scan'::text NOT NULL,
    setup_completed_at timestamp with time zone,
    setup_completed_by uuid,
    CONSTRAINT resource_servers_last_scan_status_check CHECK (((last_scan_status IS NULL) OR (last_scan_status = ANY (ARRAY['success'::text, 'failure'::text, 'partial'::text])))),
    CONSTRAINT resource_servers_state_check CHECK ((state = ANY (ARRAY['pending_scan'::text, 'needs_setup'::text, 'ready'::text, 'scan_failed'::text]))),
    CONSTRAINT resource_servers_status_check CHECK ((status = ANY (ARRAY['pending_scan'::text, 'ready'::text, 'degraded'::text]))),
    application_type text DEFAULT 'mcp_server'::text NOT NULL,
    legacy_client_id uuid,
    -- ai_agent state (RESIDUAL #40): an "agent" is a resource_servers row with
    -- application_type='ai_agent'. These columns hold its SPIRE identity + type.
    spiffe_id text,
    agent_type text,
    -- PRM (RFC 9728) manual-override escape hatch (plan §7): when a resource
    -- server can't serve /.well-known/oauth-protected-resource cleanly (un-patchable
    -- server / awkward proxy), an operator supplies scopes_supported manually.
    -- prm_source flips to 'manual_override' with prm_override_expires_at; a
    -- reconciler re-attempts the real fetch and auto-clears on success, or sets
    -- metadata_stale=true on expiry (existing tokens keep working; new scope
    -- changes are blocked until metadata refreshes).
    prm_source text DEFAULT 'fetched'::text NOT NULL,
    prm_override_expires_at timestamp with time zone,
    metadata_stale boolean DEFAULT false NOT NULL,
    -- managed: system-owned RS not created by an admin (e.g. the per-workspace
    -- Connector Broker). The Applications UI lists only managed=false rows.
    managed boolean DEFAULT false NOT NULL,
    CONSTRAINT resource_servers_prm_source_chk CHECK (prm_source IN ('fetched', 'manual_override')),
    CONSTRAINT resource_servers_application_type_chk CHECK (application_type IN ('mcp_server', 'ai_agent', 'clawbot', 'api_service', 'connector_broker')),
    -- governance ownership: certification routes a review to the owner of the thing
    -- the entitlement grants access to, so without this there is nobody to review.
    owner_user_id uuid,
    -- risk_tier drives certification frequency and review ordering.
    risk_tier text NOT NULL DEFAULT 'medium'
        CONSTRAINT resource_servers_risk_tier_chk
        CHECK (risk_tier IN ('low', 'medium', 'high', 'critical')),
    CONSTRAINT resource_servers_pkey PRIMARY KEY (id),
    CONSTRAINT resource_servers_id_workspace_uq UNIQUE (id, workspace_id),
    CONSTRAINT resource_servers_workspace_resource_uri_uq UNIQUE (workspace_id, resource_uri)
);

CREATE TABLE public.risk_policies (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    name character varying(100) NOT NULL,
    description character varying(500),
    action_pattern character varying(255) NOT NULL,
    resource_pattern character varying(255) DEFAULT '*'::character varying,
    environment_pattern character varying(100) DEFAULT '*'::character varying,
    base_score integer DEFAULT 50 NOT NULL,
    scope_bulk_threshold integer DEFAULT 100,
    scope_bulk_modifier integer DEFAULT 30,
    pii_modifier integer DEFAULT 20,
    financial_modifier integer DEFAULT 40,
    off_hours_modifier integer DEFAULT 10,
    first_time_modifier integer DEFAULT 10,
    auto_approve_below integer,
    require_approval_above integer,
    require_multi_approval_above integer,
    is_active boolean DEFAULT true NOT NULL,
    priority integer DEFAULT 0 NOT NULL,
    created_at bigint NOT NULL,
    updated_at bigint NOT NULL,
    CONSTRAINT risk_policies_pkey PRIMARY KEY (id)
);

CREATE TABLE public.role_assignment_requests (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    user_id uuid NOT NULL,
    role_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    status character varying(20) DEFAULT 'pending'::character varying NOT NULL,
    requested_at timestamp with time zone DEFAULT now() NOT NULL,
    reviewed_at timestamp with time zone,
    reviewed_by uuid,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    CONSTRAINT role_assignment_requests_status_check CHECK (((status)::text = ANY ((ARRAY['pending'::character varying, 'approved'::character varying, 'rejected'::character varying])::text[]))),
    CONSTRAINT role_assignment_requests_pkey PRIMARY KEY (id)
);

-- ─────────────────────────────────────────────────────────────────────────────
-- Agent Identity Phase 1: service_accounts
-- Non-human machine principals. PK is (workspace_id, id) so the SA is always
-- workspace-scoped. Two global partial-unique indexes enforce the one-credential-
-- one-principal rule: a confidential client or SPIFFE ID can back at most one SA
-- across all workspaces.
-- ─────────────────────────────────────────────────────────────────────────────
CREATE TABLE public.service_accounts (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    name text NOT NULL,
    description text,
    status text NOT NULL DEFAULT 'disabled'
        CONSTRAINT service_accounts_status_chk CHECK (status IN ('active', 'disabled', 'suspended')),
    oauth_client_id uuid,
    spiffe_id text,
    -- spiffe_match_type: how the validator matches an incoming SVID `sub` to this
    -- workload. 'exact' (default) = sub must equal spiffe_id; 'prefix' = sub must
    -- start with spiffe_id (reserved for federated fleets — exact is shipped today).
    spiffe_match_type text NOT NULL DEFAULT 'exact'
        CONSTRAINT service_accounts_spiffe_match_chk CHECK (spiffe_match_type IN ('exact', 'prefix')),
    -- workload_provider_id: for a FEDERATED (bring-your-own SPIRE) workload, the
    -- workload_identity_providers row whose trust domain issued this spiffe_id.
    -- NULL for AuthSec-managed (locally minted) workloads.
    workload_provider_id uuid,
    -- external_subject: for OIDC-federated workloads (e.g. GitHub Actions), the
    -- token `sub` (or provider.subject_claim) that maps to this workload.
    external_subject text,
    -- owner/contact for triage (plan Journey 3); informational only.
    owner_email text,
    owner_team text,
    -- last time this workload successfully authenticated (any method).
    last_seen_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT service_accounts_pkey PRIMARY KEY (workspace_id, id)
);

CREATE UNIQUE INDEX uq_sa_client ON public.service_accounts (oauth_client_id) WHERE oauth_client_id IS NOT NULL;
CREATE UNIQUE INDEX uq_sa_spiffe ON public.service_accounts (spiffe_id)       WHERE spiffe_id IS NOT NULL;
CREATE INDEX idx_sa_workspace_id ON public.service_accounts (workspace_id);
CREATE INDEX idx_sa_external_subject ON public.service_accounts (external_subject) WHERE external_subject IS NOT NULL;

-- ─────────────────────────────────────────────────────────────────────────────
-- workload_identity_providers — registered external token issuers a workload may
-- authenticate with, replacing the single global SPIFFE_OIDC_ISSUER env:
--   kind='spiffe' → a SPIRE trust domain (multi-cluster / "already have SPIRE")
--   kind='oidc'   → a generic OIDC issuer (GitHub Actions / CI federation)
-- The token validator resolves the provider by the presented token's `iss`,
-- verifies the signature against its JWKS (discovered or jwks_uri), checks the
-- audience, then maps the subject to a service_account (spiffe_id for spiffe,
-- external_subject for oidc). Issuer is unique instance-wide.
-- ─────────────────────────────────────────────────────────────────────────────
CREATE TABLE public.workload_identity_providers (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    name text NOT NULL,
    kind text NOT NULL DEFAULT 'spiffe'
        CONSTRAINT wip_kind_chk CHECK (kind IN ('spiffe', 'oidc')),
    issuer text NOT NULL,
    jwks_uri text,
    trust_domain text,
    allowed_audiences text[] NOT NULL DEFAULT '{}',
    subject_claim text NOT NULL DEFAULT 'sub',
    status text NOT NULL DEFAULT 'active'
        CONSTRAINT wip_status_chk CHECK (status IN ('active', 'disabled')),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT workload_identity_providers_pkey PRIMARY KEY (id)
);
CREATE UNIQUE INDEX uq_wip_issuer ON public.workload_identity_providers (issuer);
CREATE INDEX idx_wip_workspace ON public.workload_identity_providers (workspace_id);

CREATE TABLE public.role_bindings (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    user_id uuid,
    service_account_id uuid,
    role_id uuid NOT NULL,
    scope_type text DEFAULT '*'::text,
    scope_id uuid,
    conditions jsonb DEFAULT '{}'::jsonb,
    expires_at timestamp with time zone,
    created_by uuid,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    role_name text,
    username text,
    assignment_source text DEFAULT 'manual'::text NOT NULL,
    assignment_metadata jsonb DEFAULT '{}'::jsonb NOT NULL,
    group_id uuid,
    CONSTRAINT check_principal CHECK ((((((user_id IS NOT NULL))::integer + ((group_id IS NOT NULL))::integer) + ((service_account_id IS NOT NULL))::integer) = 1)),
    workspace_id uuid NOT NULL,
    CONSTRAINT chk_rb_sa_workspace CHECK (service_account_id IS NULL OR workspace_id IS NOT NULL),
    CONSTRAINT fk_rb_service_account FOREIGN KEY (workspace_id, service_account_id)
        REFERENCES public.service_accounts(workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT role_bindings_pkey PRIMARY KEY (id)
);

CREATE TABLE public.role_permissions (
    role_id uuid NOT NULL,
    permission_id uuid NOT NULL,
    CONSTRAINT role_permissions_pkey PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE public.roles (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    name character varying(100) NOT NULL,
    description text,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    is_system boolean DEFAULT false,
    workspace_id uuid,
    CONSTRAINT roles_pkey PRIMARY KEY (id),
    CONSTRAINT roles_workspace_id_id_key UNIQUE (workspace_id, id),
    CONSTRAINT roles_workspace_id_name_key UNIQUE (workspace_id, name)
);

CREATE TABLE public.saml_callback_states (
    id text NOT NULL,
    redirect_to text NOT NULL,
    user_email character varying(255),
    user_name character varying(255),
    provider_name character varying(255),
    workspace_id uuid NOT NULL,
    client_id uuid,
    login_challenge text,
    created_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP,
    expires_at timestamp without time zone NOT NULL,
    CONSTRAINT saml_callback_states_pkey PRIMARY KEY (id)
);

CREATE TABLE public.saml_requests (
    id text NOT NULL,
    login_challenge text NOT NULL,
    workspace_id uuid NOT NULL,
    client_id uuid,
    provider_name text NOT NULL,
    relay_state text,
    created_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP,
    expires_at timestamp without time zone NOT NULL,
    CONSTRAINT saml_requests_pkey PRIMARY KEY (id)
);

CREATE TABLE public.saml_sp_certificates (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    certificate text NOT NULL,
    private_key text NOT NULL,
    created_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP,
    expires_at timestamp without time zone NOT NULL,
    CONSTRAINT saml_sp_certificates_pkey PRIMARY KEY (id),
    CONSTRAINT saml_sp_certificates_workspace_id_key UNIQUE (workspace_id)
);

CREATE TABLE public.services (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    name text NOT NULL,
    type text NOT NULL,
    url text,
    description text,
    tags text[] DEFAULT '{}'::text[],
    resource_id uuid,
    auth_type text,
    auth_config text,
    vault_path text,
    created_by text NOT NULL,
    agent_accessible boolean DEFAULT false,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    CONSTRAINT services_pkey PRIMARY KEY (id)
);

CREATE TABLE public.spire_audit_logs (
    id bigint NOT NULL,
    request_id text,
    workspace_id text,
    subject text,
    resource text,
    action text,
    decision text,
    reason text,
    policy_id bigint,
    rule_id bigint,
    context text,
    ip_address text,
    user_agent text,
    "timestamp" timestamp with time zone,
    CONSTRAINT spire_audit_logs_pkey PRIMARY KEY (id)
);

CREATE SEQUENCE public.spire_audit_logs_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.spire_audit_logs_id_seq OWNED BY public.spire_audit_logs.id;

CREATE INDEX idx_spire_audit_logs_workspace ON public.spire_audit_logs(workspace_id);

CREATE TABLE public.spire_oidc_tokens (
    id bigint NOT NULL,
    jwt_id text,
    subject text,
    spiffe_id text,
    token_type text,
    audience text,
    scope text,
    expires_at timestamp with time zone,
    created_at timestamp with time zone,
    revoked boolean,
    CONSTRAINT spire_oidc_tokens_pkey PRIMARY KEY (id)
);

CREATE SEQUENCE public.spire_oidc_tokens_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.spire_oidc_tokens_id_seq OWNED BY public.spire_oidc_tokens.id;

CREATE TABLE public.spire_policies (
    id bigint NOT NULL,
    name text,
    description text,
    version text,
    engine text,
    author text,
    tags text,
    labels text,
    annotations text,
    created_at timestamp with time zone,
    updated_at timestamp with time zone,
    active boolean,
    CONSTRAINT spire_policies_pkey PRIMARY KEY (id)
);

CREATE SEQUENCE public.spire_policies_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.spire_policies_id_seq OWNED BY public.spire_policies.id;

CREATE TABLE public.spire_policy_actions (
    id bigint NOT NULL,
    rule_id bigint,
    type text,
    value text,
    CONSTRAINT spire_policy_actions_pkey PRIMARY KEY (id)
);

CREATE SEQUENCE public.spire_policy_actions_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.spire_policy_actions_id_seq OWNED BY public.spire_policy_actions.id;

CREATE TABLE public.spire_policy_conditions (
    id bigint NOT NULL,
    rule_id bigint,
    type text,
    operator text,
    key text,
    value text,
    metadata text,
    CONSTRAINT spire_policy_conditions_pkey PRIMARY KEY (id)
);

CREATE SEQUENCE public.spire_policy_conditions_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.spire_policy_conditions_id_seq OWNED BY public.spire_policy_conditions.id;

CREATE TABLE public.spire_policy_resources (
    id bigint NOT NULL,
    rule_id bigint,
    type text,
    value text,
    pattern text,
    CONSTRAINT spire_policy_resources_pkey PRIMARY KEY (id)
);

CREATE SEQUENCE public.spire_policy_resources_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.spire_policy_resources_id_seq OWNED BY public.spire_policy_resources.id;

CREATE TABLE public.spire_policy_rules (
    id bigint NOT NULL,
    policy_id bigint,
    name text,
    effect text,
    priority bigint,
    attributes text,
    created_at timestamp with time zone,
    updated_at timestamp with time zone,
    CONSTRAINT spire_policy_rules_pkey PRIMARY KEY (id)
);

CREATE SEQUENCE public.spire_policy_rules_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.spire_policy_rules_id_seq OWNED BY public.spire_policy_rules.id;

CREATE TABLE public.spire_policy_subjects (
    id bigint NOT NULL,
    rule_id bigint,
    type text,
    value text,
    pattern text,
    CONSTRAINT spire_policy_subjects_pkey PRIMARY KEY (id)
);

CREATE SEQUENCE public.spire_policy_subjects_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.spire_policy_subjects_id_seq OWNED BY public.spire_policy_subjects.id;

CREATE TABLE public.spire_role_bindings (
    id bigint NOT NULL,
    subject text,
    role text,
    resource text,
    created_at timestamp with time zone,
    updated_at timestamp with time zone,
    CONSTRAINT spire_role_bindings_pkey PRIMARY KEY (id)
);

CREATE SEQUENCE public.spire_role_bindings_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.spire_role_bindings_id_seq OWNED BY public.spire_role_bindings.id;

CREATE TABLE public.spire_workloads (
    id bigint NOT NULL,
    spiffe_id text,
    owner text,
    CONSTRAINT spire_workloads_pkey PRIMARY KEY (id)
);

CREATE SEQUENCE public.spire_workloads_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.spire_workloads_id_seq OWNED BY public.spire_workloads.id;

CREATE TABLE public.sync_configurations (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    client_id uuid NOT NULL,
    project_id uuid,
    sync_type character varying(50) NOT NULL,
    config_name character varying(255) NOT NULL,
    description text,
    is_active boolean DEFAULT true NOT NULL,
    ad_server character varying(500),
    ad_username character varying(500),
    ad_password text,
    ad_base_dn character varying(500),
    ad_filter text,
    ad_use_ssl boolean DEFAULT true,
    ad_skip_verify boolean DEFAULT false,
    entra_workspace_id character varying(500),
    entra_client_id character varying(500),
    entra_client_secret text,
    entra_scopes text,
    entra_skip_verify boolean DEFAULT false,
    last_sync_at timestamp with time zone,
    last_sync_status character varying(50),
    last_sync_error text,
    last_sync_users_count integer DEFAULT 0,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    created_by uuid,
    CONSTRAINT sync_configurations_sync_type_check CHECK (((sync_type)::text = ANY ((ARRAY['active_directory'::character varying, 'entra_id'::character varying])::text[]))),
    CONSTRAINT sync_configurations_pkey PRIMARY KEY (id),
    CONSTRAINT sync_configurations_workspace_id_config_name_key UNIQUE (workspace_id, config_name)
);

-- sync_runs — one row per directory sync attempt (manual or scheduled).
CREATE TABLE public.sync_runs (
    id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id         UUID NOT NULL,
    sync_config_id       UUID NOT NULL REFERENCES public.sync_configurations(id) ON DELETE CASCADE,
    started_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at          TIMESTAMPTZ,
    status               VARCHAR(32) NOT NULL CHECK (status IN ('running','success','failed','dry_run')),
    dry_run              BOOLEAN NOT NULL DEFAULT FALSE,
    users_created        INT NOT NULL DEFAULT 0,
    users_updated        INT NOT NULL DEFAULT 0,
    users_failed         INT NOT NULL DEFAULT 0,
    users_skipped        INT NOT NULL DEFAULT 0,
    error_text           TEXT,
    triggered_by_user_id UUID,
    triggered_by_kind    VARCHAR(32) NOT NULL DEFAULT 'manual'
);
CREATE INDEX idx_sync_runs_config ON public.sync_runs(sync_config_id, started_at DESC);
CREATE INDEX idx_sync_runs_workspace ON public.sync_runs(workspace_id, started_at DESC);

CREATE TABLE public.workspace_ciba_auth_requests (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    auth_req_id character varying(255) NOT NULL,
    user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    user_email character varying(255) NOT NULL,
    client_id uuid,
    device_token_id uuid NOT NULL,
    binding_message character varying(255),
    scopes jsonb DEFAULT '[]'::jsonb,
    status character varying(50) DEFAULT 'pending'::character varying NOT NULL,
    biometric_verified boolean DEFAULT false,
    expires_at bigint NOT NULL,
    created_at bigint NOT NULL,
    responded_at bigint,
    last_polled_at bigint,
    CONSTRAINT workspace_ciba_auth_requests_auth_req_id_key UNIQUE (auth_req_id),
    CONSTRAINT workspace_ciba_auth_requests_pkey PRIMARY KEY (id)
);

CREATE TABLE public.workspace_device_tokens (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    device_token character varying(500) NOT NULL,
    platform character varying(20) NOT NULL,
    device_name character varying(100),
    device_model character varying(100),
    app_version character varying(20),
    os_version character varying(20),
    is_active boolean DEFAULT true NOT NULL,
    last_used bigint,
    created_at bigint NOT NULL,
    updated_at bigint NOT NULL,
    CONSTRAINT fk_workspace_device_token UNIQUE (device_token, workspace_id),
    CONSTRAINT workspace_device_tokens_device_token_key UNIQUE (device_token),
    CONSTRAINT workspace_device_tokens_pkey PRIMARY KEY (id),
    CONSTRAINT uq_workspace_device_id UNIQUE (id, workspace_id)
);

CREATE TABLE public.workspace_domains (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    domain character varying(255) NOT NULL,
    kind character varying(32) DEFAULT 'custom'::character varying NOT NULL,
    is_primary boolean DEFAULT false NOT NULL,
    is_verified boolean DEFAULT false NOT NULL,
    verification_method character varying(32) DEFAULT 'dns_txt'::character varying NOT NULL,
    verification_token character varying(255) NOT NULL,
    verification_txt_name character varying(255),
    verification_txt_value character varying(255),
    verified_at timestamp with time zone,
    last_checked_at timestamp with time zone,
    failure_reason text,
    ingress_created boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    created_by uuid,
    updated_by uuid,
    CONSTRAINT workspace_domains_pkey PRIMARY KEY (id)
);

CREATE TABLE public.workspace_end_user_states (
    workspace_id uuid NOT NULL,
    user_id uuid NOT NULL,
    status text DEFAULT 'active'::text NOT NULL,
    plan_tier text,
    rate_limit_override jsonb,
    first_consent_at timestamp with time zone DEFAULT now() NOT NULL,
    last_seen_at timestamp with time zone,
    suspended_at timestamp with time zone,
    suspended_by uuid,
    suspended_reason text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT chk_teus_status CHECK ((status = ANY (ARRAY['active'::text, 'suspended'::text]))),
    CONSTRAINT workspace_end_user_states_pkey PRIMARY KEY (workspace_id, user_id)
);

-- Phase C: dropped CREATE TABLE public.tenant_hydra_clients

-- Phase 6: dropped CREATE TABLE public.tenant_mappings


-- workspace_user_memberships: REMOVED. Replaced by workspace_memberships (role-based).
-- The role_id FK on workspace_memberships provides the same expressiveness via roles table.

CREATE TABLE public.workspace_totp_backup_codes (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    code character varying(64) NOT NULL,
    is_used boolean DEFAULT false NOT NULL,
    created_at bigint NOT NULL,
    used_at bigint,
    CONSTRAINT workspace_totp_backup_codes_code_key UNIQUE (code),
    CONSTRAINT workspace_totp_backup_codes_pkey PRIMARY KEY (id)
);

CREATE TABLE public.workspace_totp_secrets (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    secret character varying(64) NOT NULL,
    device_name character varying(100),
    device_type character varying(50) DEFAULT 'generic'::character varying,
    last_used bigint,
    is_active boolean DEFAULT true NOT NULL,
    is_primary boolean DEFAULT false,
    created_at bigint NOT NULL,
    updated_at bigint NOT NULL,
    CONSTRAINT workspace_totp_secrets_pkey PRIMARY KEY (id),
    CONSTRAINT workspace_totp_secrets_user_id_workspace_id_is_primary_key UNIQUE (user_id, workspace_id, is_primary)
);

-- Phase 6: dropped CREATE TABLE public.tenants


CREATE TABLE public.totp_backup_codes (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    code character varying(64) NOT NULL,
    is_used boolean DEFAULT false NOT NULL,
    created_at bigint NOT NULL,
    used_at bigint,
    CONSTRAINT totp_backup_codes_code_key UNIQUE (code),
    CONSTRAINT totp_backup_codes_pkey PRIMARY KEY (id)
);

CREATE TABLE public.totp_secrets (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    user_id uuid NOT NULL,
    workspace_id uuid NOT NULL,
    secret character varying(64) NOT NULL,
    device_name character varying(100) NOT NULL,
    device_type character varying(50) DEFAULT 'generic'::character varying,
    last_used bigint,
    is_active boolean DEFAULT true NOT NULL,
    is_primary boolean DEFAULT false NOT NULL,
    created_at bigint NOT NULL,
    updated_at bigint NOT NULL,
    CONSTRAINT totp_secrets_pkey PRIMARY KEY (id)
);

CREATE TABLE public.user_groups (
    workspace_id uuid NOT NULL,
    user_id uuid NOT NULL,
    group_id uuid NOT NULL,
    added_at timestamp with time zone DEFAULT now() NOT NULL,
    added_by uuid,
    CONSTRAINT user_groups_pkey PRIMARY KEY (workspace_id, user_id, group_id)
);

CREATE TABLE public.users (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    -- client_id: legacy field, nullable. User identity is (workspace_id, email).
    -- Full removal tracked in Phase G (final sweep) after all repo references cleared.
    client_id uuid,
    workspace_id uuid,
    project_id uuid,
    email character varying(255) NOT NULL,
    name character varying(255) DEFAULT 'Not Provided'::character varying,
    username character varying(255) DEFAULT 'Not Provided'::character varying,
    password_hash text DEFAULT ''::text,
    workspace_domain character varying(255) DEFAULT ''::character varying,
    provider character varying(100) DEFAULT 'local'::character varying,
    provider_id character varying(255),
    provider_data jsonb DEFAULT '{}'::jsonb,
    avatar_url text,
    active boolean DEFAULT true,
    -- Leaver bookkeeping. The JML reconcile is idempotent and needs no cursor; these
    -- exist so an operator can SEE that a leaver was processed, and when, without
    -- reading the audit log.
    access_revoked_at timestamptz,
    access_revoked_summary text NOT NULL DEFAULT '',
    mfa_enabled boolean DEFAULT false,
    mfa_method text[],
    mfa_default_method character varying(50),
    mfa_enrolled_at timestamp with time zone,
    mfa_verified boolean DEFAULT false,
    external_id character varying(255),
    sync_source character varying(100),
    last_sync_at timestamp with time zone,
    is_synced_user boolean DEFAULT false,
    last_login timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    deleted_at timestamp with time zone,
    role_name character varying(255),
    temporary_password boolean DEFAULT false,
    temporary_password_expires_at timestamp with time zone,
    password_change_required boolean DEFAULT false,
    invited_by uuid,
    invited_at timestamp with time zone,
    is_primary_admin boolean DEFAULT false,
    failed_login_attempts integer DEFAULT 0,
    account_locked_at timestamp with time zone,
    password_reset_required boolean DEFAULT false,
    is_active boolean DEFAULT true,
    CONSTRAINT users_pkey PRIMARY KEY (id),
    CONSTRAINT users_workspace_id_id_key UNIQUE (workspace_id, id)
);

CREATE TABLE public.voice_identity_links (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    voice_platform character varying(50) NOT NULL,
    voice_user_id text NOT NULL,
    voice_user_name text,
    user_id uuid NOT NULL,
    user_email text NOT NULL,
    is_active boolean DEFAULT true,
    link_method character varying(50),
    last_used_at bigint,
    linked_at bigint DEFAULT (EXTRACT(epoch FROM now()))::bigint,
    created_at bigint DEFAULT (EXTRACT(epoch FROM now()))::bigint,
    updated_at bigint DEFAULT (EXTRACT(epoch FROM now()))::bigint,
    CONSTRAINT uq_voice_identity_workspace_platform_user UNIQUE (workspace_id, voice_platform, voice_user_id),
    CONSTRAINT voice_identity_links_pkey PRIMARY KEY (id)
);

CREATE TABLE public.voice_sessions (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    client_id uuid,
    session_token character varying(128) NOT NULL,
    voice_otp character varying(10) NOT NULL,
    otp_attempts integer DEFAULT 0,
    voice_platform character varying(50),
    voice_user_id text,
    device_info jsonb,
    user_id uuid,
    user_email text,
    status character varying(20) DEFAULT 'initiated'::character varying NOT NULL,
    linked_device_code character varying(128),
    scopes jsonb DEFAULT '[]'::jsonb,
    expires_at bigint NOT NULL,
    verified_at bigint,
    created_at bigint DEFAULT (EXTRACT(epoch FROM now()))::bigint,
    updated_at bigint DEFAULT (EXTRACT(epoch FROM now()))::bigint,
    CONSTRAINT chk_voice_otp_attempts CHECK (((otp_attempts >= 0) AND (otp_attempts <= 5))),
    CONSTRAINT chk_voice_sessions_status CHECK (((status)::text = ANY ((ARRAY['initiated'::character varying, 'verified'::character varying, 'expired'::character varying, 'failed'::character varying])::text[]))),
    CONSTRAINT voice_sessions_pkey PRIMARY KEY (id),
    CONSTRAINT voice_sessions_session_token_key UNIQUE (session_token)
);

CREATE TABLE public.webauthn_sessions (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    session_key character varying(255) NOT NULL,
    challenge text NOT NULL,
    user_id bytea NOT NULL,
    user_verification character varying(50),
    extensions bytea,
    cred_params bytea,
    allowed_credential_ids bytea,
    created_at timestamp with time zone DEFAULT now(),
    expires_at timestamp with time zone NOT NULL,
    CONSTRAINT webauthn_sessions_pkey PRIMARY KEY (id),
    CONSTRAINT webauthn_sessions_session_key_key UNIQUE (session_key)
);
--
-- =====================================================================
-- v4 IDP + Workspace plane
-- =====================================================================
-- The pg_dump snapshot above was taken before the v4 IDP migrations were
-- applied to the source database. The tables below ARE part of v4 and the
-- backend will 500 on any IDP/SAML/SCIM/workspace endpoint without them.
-- Consolidated from migrations 115, 117, 124, 125, 126, plus the saml_providers
-- shape used by internal/hydra/models/saml_methods.go.
--

CREATE TABLE public.workspaces (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name text NOT NULL,
    slug text UNIQUE,
    owner_user_id uuid,
    workspace_type text NOT NULL DEFAULT 'personal',
    workspace_domain text,
    email text,
    password_hash text,
    provider text DEFAULT 'local',
    source text,
    status text DEFAULT 'active',
    vault_mount text,
    ca_cert text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT workspaces_type_chk CHECK (workspace_type IN ('personal', 'team')),
    CONSTRAINT workspaces_slug_reserved_chk CHECK (
        slug IS NULL OR lower(slug) NOT IN (
            'admin', 'api', 'auth', 'oauth', 'scim', 'login', 'support', 'www', 'root', 'system'
        )
    )
);

CREATE INDEX idx_workspaces_owner_user_id ON public.workspaces(owner_user_id);

-- Phase A: workspace_domain is the canonical Host-header lookup key.
-- Must be unique so WorkspaceFromHost returns exactly one workspace per hostname.
CREATE UNIQUE INDEX idx_workspaces_workspace_domain ON public.workspaces (LOWER(workspace_domain)) WHERE workspace_domain IS NOT NULL;

CREATE TABLE public.workspace_memberships (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    user_id uuid NOT NULL,
    role_id uuid NOT NULL,
    status text NOT NULL DEFAULT 'active',
    source text NOT NULL DEFAULT 'manual',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT workspace_memberships_status_chk CHECK (status IN ('active', 'invited', 'suspended', 'left')),
    CONSTRAINT workspace_memberships_source_chk CHECK (source IN ('signup', 'invite', 'scim', 'oidc_jit', 'saml_jit', 'api', 'manual')),
    CONSTRAINT workspace_memberships_workspace_user_uq UNIQUE (workspace_id, user_id)
);

CREATE INDEX idx_workspace_memberships_user_id ON public.workspace_memberships(user_id);
CREATE INDEX idx_workspace_memberships_role_id ON public.workspace_memberships(role_id);

-- identity_providers — canonical v4 IDP table. Each row is workspace-owned
-- and points to a concrete config row (oidc_providers, saml_providers, etc.)
-- via config_ref.
CREATE TABLE public.identity_providers (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    provider_type text NOT NULL,
    display_name text NOT NULL,
    oidc_provider_id uuid,
    saml_provider_id uuid,
    config_ref text,
    status text NOT NULL DEFAULT 'configured',
    created_by_user_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT identity_providers_type_chk
        CHECK (provider_type IN ('oidc', 'saml', 'ad', 'entra', 'scim')),
    CONSTRAINT identity_providers_config_ref_chk CHECK (
        (provider_type = 'oidc' AND oidc_provider_id IS NOT NULL AND saml_provider_id IS NULL) OR
        (provider_type = 'saml' AND saml_provider_id IS NOT NULL AND oidc_provider_id IS NULL) OR
        (provider_type IN ('ad', 'entra', 'scim'))
    ),
    CONSTRAINT identity_providers_id_workspace_uq UNIQUE (id, workspace_id),
    CONSTRAINT identity_providers_oidc_fkey FOREIGN KEY (oidc_provider_id) REFERENCES public.oidc_providers(id) ON DELETE SET NULL
);

CREATE INDEX idx_identity_providers_workspace ON public.identity_providers(workspace_id);
CREATE INDEX idx_identity_providers_type      ON public.identity_providers(provider_type);

-- application_identity_provider_policies — opt-in restriction of which IDPs
-- a given application (resource_servers row) accepts.
CREATE TABLE public.application_identity_provider_policies (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id uuid NOT NULL,
    application_id uuid NOT NULL,
    identity_provider_id uuid NOT NULL,
    enabled boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT application_identity_provider_policies_uq UNIQUE (application_id, identity_provider_id),
    CONSTRAINT app_idp_policies_rs_workspace_fkey FOREIGN KEY (application_id, workspace_id) REFERENCES public.resource_servers(id, workspace_id) ON DELETE CASCADE,
    CONSTRAINT app_idp_policies_idp_workspace_fkey FOREIGN KEY (identity_provider_id, workspace_id) REFERENCES public.identity_providers(id, workspace_id) ON DELETE CASCADE
);

CREATE INDEX idx_app_idp_policies_workspace ON public.application_identity_provider_policies(workspace_id);

-- scim_connections — workspace-scoped SCIM 2.0 connection tokens. Optional
-- back-reference to identity_providers if the SCIM source is itself an IDP.
CREATE TABLE public.scim_connections (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    identity_provider_id uuid REFERENCES public.identity_providers(id) ON DELETE SET NULL,
    token_hash text NOT NULL,
    -- Rotation: previous token stays valid for 5 min after rotate so the IdP
    -- can swap without downtime. previous_token_expires_at is the cutoff.
    previous_token_hash       text,
    previous_token_expires_at timestamptz,
    status text NOT NULL DEFAULT 'active',
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz,
    CONSTRAINT scim_connections_status_chk CHECK (status IN ('active', 'revoked', 'disabled')),
    default_client_id uuid,
    default_project_id uuid
);

CREATE INDEX idx_scim_connections_workspace          ON public.scim_connections(workspace_id);
CREATE INDEX idx_scim_connections_identity_provider  ON public.scim_connections(identity_provider_id);

-- scim_events — per-request audit log for SCIM 2.0 operations. Written by the
-- SCIMEventLogger middleware after every request on the /scim/v2/c/:id/... path.
CREATE TABLE public.scim_events (
    id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id       UUID NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    scim_connection_id UUID NOT NULL REFERENCES public.scim_connections(id) ON DELETE CASCADE,
    ts                 TIMESTAMPTZ NOT NULL DEFAULT now(),
    method             VARCHAR(8)  NOT NULL,
    path               TEXT        NOT NULL,
    resource_type      VARCHAR(16) NOT NULL DEFAULT '',
    resource_id        TEXT,
    status_code        INT         NOT NULL,
    error_text         TEXT,
    ip_address         VARCHAR(64),
    user_agent         TEXT
);
CREATE INDEX idx_scim_events_conn ON public.scim_events(scim_connection_id, ts DESC);
CREATE INDEX idx_scim_events_workspace ON public.scim_events(workspace_id, ts DESC);

-- application_spiffe_identities — workspace-scoped SPIFFE ID ↔ Application
-- binding. Used by the agent-guard plane.
CREATE TABLE public.application_spiffe_identities (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    -- Composite FK: the application this SPIFFE identity binds to must live in the
    -- SAME workspace. Matches resource_servers' UNIQUE (id, workspace_id).
    application_id uuid NOT NULL,
    CONSTRAINT fk_app_spiffe_application FOREIGN KEY (application_id, workspace_id)
        REFERENCES public.resource_servers(id, workspace_id) ON DELETE CASCADE,
    spiffe_id text NOT NULL UNIQUE,
    trust_domain text NOT NULL,
    selectors jsonb NOT NULL DEFAULT '{}'::jsonb,
    status text NOT NULL DEFAULT 'attestation_pending',
    last_attested_at timestamptz,
    last_token_issued_at timestamptz,
    last_error text,
    last_error_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz,
    CONSTRAINT application_spiffe_identities_status_chk CHECK (status IN ('active', 'revoked', 'disabled', 'attestation_pending', 'attested', 'token_issued', 'failed'))
);

CREATE INDEX idx_app_spiffe_workspace   ON public.application_spiffe_identities(workspace_id);
CREATE INDEX idx_app_spiffe_application ON public.application_spiffe_identities(application_id);

-- saml_providers — referenced by identity_providers.config_ref for SAML IDPs.
-- v4 shape: workspace-scoped via workspace_id (no client_id; per-Application
-- restriction lives in application_identity_provider_policies).
CREATE TABLE public.saml_providers (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id uuid NOT NULL,
    provider_name varchar(255) NOT NULL,
    display_name varchar(255) NOT NULL,
    entity_id varchar(500) NOT NULL,
    sso_url varchar(500) NOT NULL,
    slo_url varchar(500),
    certificate text NOT NULL,
    metadata_url varchar(500),
    name_id_format varchar(255) DEFAULT 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
    attribute_mapping jsonb,
    is_active boolean DEFAULT true,
    sort_order int DEFAULT 0,
    sp_entity_id text,                  -- our SP entity ID (audience restriction check)
    sp_acs_url text,                    -- our assertion consumer service URL (destination check)
    want_assertions_signed boolean DEFAULT true,
    created_at timestamptz DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamptz DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT idx_saml_provider_unique UNIQUE (workspace_id, provider_name),
    CONSTRAINT saml_providers_id_workspace_uq UNIQUE (id, workspace_id)
);

CREATE INDEX idx_saml_providers_workspace_id ON public.saml_providers(workspace_id);

-- ---------------------------------------------------------------------------
-- Agent Identity (Phase 0) — NativeSealer token families (M2M + XAA/ID-JAG + CIBA).
-- AuthSec mints these RS256 `at+jwt` tokens itself (iss = OAUTH_ISSUER_URL),
-- separate from the Hydra-sealed interactive flows. These tables are the
-- authoritative metadata + replay/revocation stores for native tokens.
--   * native_tokens        — metadata-only registry (no raw tokens); authoritative
--                            for introspection (workspace/subject/rs/family/scope).
--   * id_jag_replay_cache  — one-shot redemption guard for ID-JAGs, keyed per issuer.
--   * revoked_tokens       — revocation source of truth (native_tokens.revoked_at is
--                            display-only; if they disagree, revoked_tokens wins).
-- No FKs on native_tokens.workspace_id/resource_server_id by design: the row is
-- append-only audit metadata whose lifecycle is independent of those entities.
-- ---------------------------------------------------------------------------
CREATE TABLE public.native_tokens (
    jti uuid PRIMARY KEY,
    iss text NOT NULL,                       -- = OAUTH_ISSUER_URL; keeps table honest with revoked_tokens(iss,…)
    workspace_id uuid NOT NULL,
    token_family text NOT NULL CHECK (token_family IN ('xaa', 'm2m', 'ciba', 'auth_code')),
    subject_type text NOT NULL,              -- 'user' | 'service_account'
    subject_id uuid NOT NULL,
    actor_client_id text,                    -- XAA/CIBA: the acting agent client
    actor_spiffe_id text,
    client_id text NOT NULL,                 -- authenticating client_id (claim)
    resource_server_id uuid NOT NULL,
    aud text NOT NULL,                       -- = resource_servers.resource_uri
    scope text NOT NULL,
    source_grant_jti text,                   -- XAA: the redeemed ID-JAG jti; auth_code: SHA-256 of the Hydra refresh token
    source_grant_iss text,                   -- XAA: iss of the redeemed ID-JAG (for issuer bulk-revoke); auth_code: 'urn:authsec:hydra-refresh-token'
    rar_id uuid,                             -- CIBA: server-side RAR reference (RFC 9396)
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz                   -- display/audit only; revoked_tokens is authoritative
);

CREATE INDEX idx_native_tokens_expires_at    ON public.native_tokens(expires_at);
CREATE INDEX idx_native_tokens_workspace_id  ON public.native_tokens(workspace_id);
CREATE INDEX idx_native_tokens_source_grant      ON public.native_tokens(source_grant_jti) WHERE source_grant_jti IS NOT NULL;
CREATE INDEX idx_native_tokens_source_grant_iss  ON public.native_tokens(source_grant_iss) WHERE source_grant_iss IS NOT NULL;
CREATE INDEX idx_native_tokens_client_id         ON public.native_tokens(client_id);

-- jti is unique only PER ISSUER → key on (iss, jti). A redeemed ID-JAG is recorded
-- here as *seen* (replay guard), never as *revoked*.
CREATE TABLE public.id_jag_replay_cache (
    iss text NOT NULL,
    jti text NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (iss, jti)
);

CREATE INDEX idx_id_jag_replay_expires_at ON public.id_jag_replay_cache(expires_at);

-- Revocation meaning differs by kind → key on (iss, kind, jti). For AuthSec-minted
-- access tokens iss = OAUTH_ISSUER_URL; for external ID-JAGs iss is the trusted issuer.
CREATE TABLE public.revoked_tokens (
    iss text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('id_jag', 'access_token')),
    jti text NOT NULL,
    revoked_at timestamptz NOT NULL DEFAULT now(),
    reason text,
    expires_at timestamptz NOT NULL,         -- prune after the underlying token would have expired
    PRIMARY KEY (iss, kind, jti)
);

CREATE INDEX idx_revoked_tokens_expires_at ON public.revoked_tokens(expires_at);

-- ---------------------------------------------------------------------------
-- Indexes for v4 columns that were inlined into their CREATE TABLE statements
-- above. Placed here (after the v4 IDP block) so that every referenced table
-- already exists at index-creation time.
-- ---------------------------------------------------------------------------
CREATE INDEX idx_resource_servers_workspace_id          ON public.resource_servers(workspace_id);
CREATE INDEX idx_resource_servers_application_type      ON public.resource_servers(application_type);
CREATE INDEX idx_resource_servers_legacy_client_id      ON public.resource_servers(legacy_client_id);
CREATE INDEX idx_rs_access_policies_workspace_id        ON public.resource_server_access_policies(workspace_id);
CREATE INDEX idx_mcp_oauth_clients_sync_status          ON public.mcp_oauth_clients(sync_status) WHERE sync_status <> 'active';
CREATE INDEX idx_scim_connections_default_client        ON public.scim_connections(default_client_id) WHERE default_client_id IS NOT NULL;
CREATE INDEX idx_oidc_providers_workspace               ON public.oidc_providers(workspace_id);
CREATE UNIQUE INDEX oidc_providers_provider_name_workspace_uq ON public.oidc_providers (workspace_id, provider_name) WHERE workspace_id IS NOT NULL;
CREATE UNIQUE INDEX oidc_providers_provider_name_platform_uq ON public.oidc_providers (provider_name) WHERE workspace_id IS NULL;
CREATE INDEX idx_delegation_tokens_workspace_id         ON public.delegation_tokens(workspace_id);
CREATE INDEX idx_delegation_policies_workspace_id       ON public.delegation_policies(workspace_id);
CREATE INDEX idx_oauth_scopes_workspace_id              ON public.oauth_scopes(workspace_id);
CREATE INDEX idx_roles_workspace_id                     ON public.roles(workspace_id);
CREATE INDEX idx_permissions_workspace_id               ON public.permissions(workspace_id);
CREATE INDEX idx_role_bindings_workspace_id             ON public.role_bindings(workspace_id);
CREATE INDEX idx_rs_client_reg_workspace_id             ON public.resource_server_client_registrations(workspace_id);
CREATE INDEX idx_mcp_tools_workspace_id                 ON public.mcp_tools(workspace_id);
CREATE INDEX idx_auth_request_contexts_workspace_id     ON public.auth_request_contexts(workspace_id);

-- Reusable scope vocabulary templates (workspace-scoped). Catalog entries do
-- not grant runtime access on their own — they are templates that can be
-- attached to an application, which materialises an oauth_scopes row.
--

CREATE TABLE public.scope_catalog_entries (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    key text NOT NULL,
    display_name text NOT NULL,
    description text,
    risk_level text DEFAULT 'low'::text NOT NULL,
    source text DEFAULT 'manual'::text NOT NULL,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    CONSTRAINT scope_catalog_entries_pkey PRIMARY KEY (id)
);

-- OWNER intentionally not set here; pg_dump used `OWNER TO -` (anonymous)
-- everywhere else in this file, so the table inherits the role that ran the
-- bootstrap (authdev on dev, authsec on prod). Hard-coding either name breaks
-- the opposite environment.

CREATE UNIQUE INDEX idx_scope_catalog_workspace_key
    ON public.scope_catalog_entries USING btree (workspace_id, key);

CREATE INDEX idx_scope_catalog_workspace_id
    ON public.scope_catalog_entries USING btree (workspace_id);

ALTER TABLE ONLY public.audit_events ALTER COLUMN id SET DEFAULT nextval('public.audit_events_id_seq'::regclass);

ALTER TABLE ONLY public.spire_audit_logs ALTER COLUMN id SET DEFAULT nextval('public.spire_audit_logs_id_seq'::regclass);

ALTER TABLE ONLY public.spire_oidc_tokens ALTER COLUMN id SET DEFAULT nextval('public.spire_oidc_tokens_id_seq'::regclass);

ALTER TABLE ONLY public.spire_policies ALTER COLUMN id SET DEFAULT nextval('public.spire_policies_id_seq'::regclass);

ALTER TABLE ONLY public.spire_policy_actions ALTER COLUMN id SET DEFAULT nextval('public.spire_policy_actions_id_seq'::regclass);

ALTER TABLE ONLY public.spire_policy_conditions ALTER COLUMN id SET DEFAULT nextval('public.spire_policy_conditions_id_seq'::regclass);

ALTER TABLE ONLY public.spire_policy_resources ALTER COLUMN id SET DEFAULT nextval('public.spire_policy_resources_id_seq'::regclass);

ALTER TABLE ONLY public.spire_policy_rules ALTER COLUMN id SET DEFAULT nextval('public.spire_policy_rules_id_seq'::regclass);

ALTER TABLE ONLY public.spire_policy_subjects ALTER COLUMN id SET DEFAULT nextval('public.spire_policy_subjects_id_seq'::regclass);

ALTER TABLE ONLY public.spire_role_bindings ALTER COLUMN id SET DEFAULT nextval('public.spire_role_bindings_id_seq'::regclass);

ALTER TABLE ONLY public.spire_workloads ALTER COLUMN id SET DEFAULT nextval('public.spire_workloads_id_seq'::regclass);

-- migration_logs primary key is managed by GORM AutoMigrate (see comment above).

CREATE UNIQUE INDEX groups_name_workspace_unique ON public.groups USING btree (name, workspace_id);

CREATE INDEX idx_agent_action_agent ON public.agent_action_requests USING btree (agent_id);

CREATE INDEX idx_agent_action_expires ON public.agent_action_requests USING btree (expires_at);

CREATE INDEX idx_agent_action_req_id ON public.agent_action_requests USING btree (action_req_id);

CREATE INDEX idx_agent_action_session ON public.agent_action_requests USING btree (session_id);

CREATE INDEX idx_agent_action_status ON public.agent_action_requests USING btree (status);

CREATE INDEX idx_agent_action_workspace ON public.agent_action_requests USING btree (workspace_id);

CREATE INDEX idx_agent_action_user ON public.agent_action_requests USING btree (user_id);

CREATE INDEX idx_agent_action_user_status ON public.agent_action_requests USING btree (user_id, status);

CREATE INDEX idx_agent_audit_action ON public.agent_action_audit_log USING btree (action);

CREATE INDEX idx_agent_audit_agent ON public.agent_action_audit_log USING btree (agent_id);

CREATE INDEX idx_agent_audit_created ON public.agent_action_audit_log USING btree (created_at);

CREATE INDEX idx_agent_audit_risk ON public.agent_action_audit_log USING btree (risk_level);

CREATE INDEX idx_agent_audit_status ON public.agent_action_audit_log USING btree (final_status);

CREATE INDEX idx_agent_audit_workspace ON public.agent_action_audit_log USING btree (workspace_id);

CREATE INDEX idx_agent_audit_user ON public.agent_action_audit_log USING btree (user_id);

CREATE INDEX idx_agent_decision_approver ON public.agent_action_decisions USING btree (approver_user_id);

CREATE INDEX idx_agent_decision_request ON public.agent_action_decisions USING btree (action_request_id);

CREATE UNIQUE INDEX idx_arc_context_id ON public.auth_request_contexts USING btree (context_id) WHERE (context_id IS NOT NULL);

CREATE INDEX idx_arc_expires_at ON public.auth_request_contexts USING btree (expires_at);

CREATE INDEX idx_arc_hydra_client_id ON public.auth_request_contexts USING btree (hydra_client_id);

CREATE UNIQUE INDEX idx_arc_hydra_request_uri ON public.auth_request_contexts USING btree (hydra_request_uri) WHERE ((hydra_request_uri IS NOT NULL) AND ((hydra_request_uri)::text <> ''::text));

CREATE UNIQUE INDEX idx_arc_login_challenge ON public.auth_request_contexts USING btree (login_challenge) WHERE (login_challenge IS NOT NULL);

CREATE INDEX idx_audit_events_action ON public.audit_events USING btree (action);

CREATE INDEX idx_audit_events_request_id ON public.audit_events USING btree (request_id);

CREATE INDEX idx_audit_events_resource ON public.audit_events USING btree (resource);

CREATE INDEX idx_audit_events_workspace_id ON public.audit_events USING btree (workspace_id);

CREATE INDEX idx_audit_events_timestamp ON public.audit_events USING btree ("timestamp");

CREATE INDEX idx_audit_events_user_id ON public.audit_events USING btree (user_id);

CREATE INDEX idx_backup_workspace ON public.totp_backup_codes USING btree (workspace_id);

CREATE INDEX idx_backup_used ON public.totp_backup_codes USING btree (is_used);

CREATE INDEX idx_backup_user ON public.totp_backup_codes USING btree (user_id);

CREATE INDEX idx_ciba_auth_expires ON public.ciba_auth_requests USING btree (expires_at);

CREATE INDEX idx_ciba_auth_status ON public.ciba_auth_requests USING btree (status);

CREATE INDEX idx_ciba_auth_workspace ON public.ciba_auth_requests USING btree (workspace_id);

CREATE INDEX idx_ciba_auth_user ON public.ciba_auth_requests USING btree (user_id);

-- Phase B: idx_clients_* indexes removed with the public.clients table.

CREATE INDEX idx_consent_grants_workspace ON public.oauth_consent_grants USING btree (workspace_id) WHERE (revoked_at IS NULL);

CREATE INDEX idx_consent_grants_user_client ON public.oauth_consent_grants USING btree (user_id, oauth_client_id, resource_server_id) WHERE (revoked_at IS NULL);

CREATE INDEX idx_credentials_created_at ON public.credentials USING btree (created_at);

CREATE INDEX idx_credentials_updated_at ON public.credentials USING btree (updated_at);

CREATE INDEX idx_deleg_policy_client_id ON public.delegation_policies USING btree (client_id);

CREATE INDEX idx_deleg_policy_lookup ON public.delegation_policies USING btree (workspace_id, role_name, agent_type, enabled);

CREATE INDEX idx_deleg_policy_workspace_id ON public.delegation_policies USING btree (workspace_id);

CREATE INDEX idx_deleg_token_expires ON public.delegation_tokens USING btree (expires_at) WHERE (status = 'active'::text);

CREATE INDEX idx_deleg_token_lookup ON public.delegation_tokens USING btree (workspace_id, client_id, status);

CREATE INDEX idx_deleg_token_policy ON public.delegation_tokens USING btree (policy_id);

CREATE INDEX idx_device_codes_device_code ON public.device_codes USING btree (device_code);

CREATE INDEX idx_device_codes_expires_at ON public.device_codes USING btree (expires_at);

CREATE INDEX idx_device_codes_status ON public.device_codes USING btree (status);

CREATE INDEX idx_device_codes_workspace_id ON public.device_codes USING btree (workspace_id);

CREATE INDEX idx_device_codes_user_code ON public.device_codes USING btree (user_code);

CREATE INDEX idx_device_codes_user_id ON public.device_codes USING btree (user_id);

CREATE INDEX idx_device_tokens_active ON public.device_tokens USING btree (is_active);

CREATE INDEX idx_device_tokens_workspace ON public.device_tokens USING btree (workspace_id);

CREATE INDEX idx_device_tokens_token ON public.device_tokens USING btree (device_token);

CREATE INDEX idx_device_tokens_user ON public.device_tokens USING btree (user_id);

CREATE INDEX idx_groups_created_at ON public.groups USING btree (created_at);

CREATE INDEX idx_groups_name ON public.groups USING btree (name);

CREATE INDEX idx_groups_workspace_id ON public.groups USING btree (workspace_id);

CREATE INDEX idx_groups_workspace_name ON public.groups USING btree (workspace_id, name);

CREATE INDEX idx_groups_updated_at ON public.groups USING btree (updated_at);

CREATE INDEX idx_mcp_oauth_clients_client_id ON public.mcp_oauth_clients USING btree (client_id);

CREATE INDEX idx_mcp_oauth_clients_hydra_client_id ON public.mcp_oauth_clients USING btree (hydra_client_id);

CREATE INDEX idx_mcp_oauth_clients_software_id ON public.mcp_oauth_clients(software_id) WHERE software_id IS NOT NULL;

CREATE INDEX idx_mcp_oauth_clients_home_ws ON public.mcp_oauth_clients(home_workspace_id) WHERE home_workspace_id IS NOT NULL;

CREATE INDEX idx_mcp_tools_rs ON public.mcp_tools USING btree (resource_server_id);

CREATE INDEX idx_mcp_tools_rs_generation ON public.mcp_tools USING btree (resource_server_id, last_scan_generation);

CREATE INDEX idx_mcp_tools_workspace ON public.mcp_tools USING btree (workspace_id);

CREATE INDEX idx_mfa_methods_client_id ON public.mfa_methods USING btree (client_id);

CREATE INDEX idx_mfa_methods_enabled ON public.mfa_methods USING btree (enabled);

CREATE INDEX idx_mfa_methods_type ON public.mfa_methods USING btree (method_type);

CREATE INDEX idx_mfa_methods_user_id ON public.mfa_methods USING btree (user_id);

-- migration_logs indexes — created defensively only if the table exists.
-- migration_logs is created by GORM AutoMigrate before this SQL runs.
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'migration_logs') THEN
    EXECUTE 'CREATE INDEX IF NOT EXISTS idx_migration_logs_workspace_id ON public.migration_logs USING btree (workspace_id)';
    EXECUTE 'CREATE INDEX IF NOT EXISTS idx_migration_logs_version ON public.migration_logs USING btree (version)';
  END IF;
END $$;

CREATE INDEX idx_oauth_scope_perms_permission ON public.oauth_scope_permissions USING btree (permission_id);

CREATE INDEX idx_oauth_scopes_parent ON public.oauth_scopes USING btree (parent_scope_id);

CREATE INDEX idx_oauth_scopes_rs ON public.oauth_scopes USING btree (resource_server_id);

CREATE INDEX idx_oauth_scopes_workspace ON public.oauth_scopes USING btree (workspace_id);

CREATE UNIQUE INDEX idx_oauth_scopes_workspace_global_scope ON public.oauth_scopes USING btree (workspace_id, scope_string) WHERE (resource_server_id IS NULL);

CREATE INDEX idx_oidc_identities_provider_user ON public.oidc_user_identities USING btree (provider_name, provider_user_id);

CREATE INDEX idx_oidc_identities_workspace ON public.oidc_user_identities USING btree (workspace_id);

CREATE INDEX idx_oidc_identities_user ON public.oidc_user_identities USING btree (workspace_id, user_id);

CREATE INDEX idx_oidc_providers_active ON public.oidc_providers USING btree (is_active);

CREATE INDEX idx_oidc_states_expires ON public.oidc_states USING btree (expires_at);

CREATE INDEX idx_oidc_states_token ON public.oidc_states USING btree (state_token);

CREATE INDEX idx_otp_entries_email ON public.otp_entries USING btree (email);

CREATE INDEX idx_otp_entries_expires_at ON public.otp_entries USING btree (expires_at);

CREATE INDEX idx_otp_entries_verified ON public.otp_entries USING btree (verified);

CREATE INDEX idx_pending_registrations_email ON public.pending_registrations USING btree (email);

CREATE INDEX idx_pending_registrations_expires_at ON public.pending_registrations USING btree (expires_at);

CREATE INDEX idx_pending_registrations_workspace_id ON public.pending_registrations USING btree (workspace_id);

CREATE UNIQUE INDEX idx_permissions_global_id ON public.permissions USING btree (id) WHERE (workspace_id IS NULL);

CREATE UNIQUE INDEX idx_permissions_global_resource_action ON public.permissions USING btree (resource, action) WHERE (workspace_id IS NULL);

CREATE UNIQUE INDEX idx_permissions_workspace_resource_action_unique ON public.permissions USING btree (workspace_id, resource, action);

CREATE INDEX idx_pkce_verifiers_expires_at ON public.pkce_verifiers USING btree (expires_at);

CREATE INDEX idx_rb_workspace_group ON public.role_bindings USING btree (workspace_id, group_id) WHERE (group_id IS NOT NULL);

-- Atomic approve-with-role (plan §1) creates RS-scoped bindings
-- (scope_type='resource_server', scope_id=rs.id). These partial unique indexes
-- make the grant idempotent and race-proof: two admins approving the identical
-- connection+role+subject can no longer create duplicate bindings (the insert
-- uses ON CONFLICT DO NOTHING). Scoped to scope_type='resource_server' so
-- tenant-wide / wildcard bindings are unaffected.
CREATE UNIQUE INDEX uq_rb_user_rs
    ON public.role_bindings (workspace_id, role_id, scope_id, user_id)
    WHERE scope_type = 'resource_server' AND user_id IS NOT NULL;
CREATE UNIQUE INDEX uq_rb_sa_rs
    ON public.role_bindings (workspace_id, role_id, scope_id, service_account_id)
    WHERE scope_type = 'resource_server' AND service_account_id IS NOT NULL;

CREATE INDEX idx_resource_servers_resource_uri ON public.resource_servers USING btree (resource_uri);

CREATE UNIQUE INDEX idx_resource_servers_resource_uri_active
    ON public.resource_servers (resource_uri);

-- Composite unique for (id, workspace_id) — enables composite FK references

CREATE INDEX idx_resource_servers_state ON public.resource_servers USING btree (state);

-- idx_resource_servers_workspace_id already created at line 1544 (v4 block)

CREATE INDEX idx_risk_policies_action ON public.risk_policies USING btree (action_pattern);

CREATE INDEX idx_risk_policies_active ON public.risk_policies USING btree (is_active);

CREATE UNIQUE INDEX idx_risk_policies_name_workspace ON public.risk_policies USING btree (workspace_id, name);

CREATE INDEX idx_risk_policies_workspace ON public.risk_policies USING btree (workspace_id);

CREATE INDEX idx_role_assignment_requests_role_id ON public.role_assignment_requests USING btree (role_id);

CREATE INDEX idx_role_assignment_requests_status ON public.role_assignment_requests USING btree (status);

CREATE INDEX idx_role_assignment_requests_workspace_id ON public.role_assignment_requests USING btree (workspace_id);

CREATE INDEX idx_role_assignment_requests_user_id ON public.role_assignment_requests USING btree (user_id);

CREATE INDEX idx_role_bindings_user_workspace ON public.role_bindings USING btree (user_id, workspace_id);

CREATE INDEX idx_role_permissions_permission_id ON public.role_permissions USING btree (permission_id);

CREATE INDEX idx_role_permissions_role_id ON public.role_permissions USING btree (role_id);

CREATE INDEX idx_roles_created_at ON public.roles USING btree (created_at);

CREATE UNIQUE INDEX idx_roles_global_id ON public.roles USING btree (id) WHERE (workspace_id IS NULL);

CREATE UNIQUE INDEX idx_roles_global_name ON public.roles USING btree (name) WHERE (workspace_id IS NULL);

CREATE INDEX idx_roles_name ON public.roles USING btree (name);

-- idx_roles_workspace_id already created in v4 block (line ~1555)

CREATE INDEX idx_roles_workspace_name ON public.roles USING btree (workspace_id, name);

CREATE INDEX idx_roles_updated_at ON public.roles USING btree (updated_at);

-- idx_rs_access_policies_workspace_id already created in v4 block (line ~1547)

CREATE INDEX idx_rs_drift_events_rs_occurred ON public.resource_server_drift_events USING btree (rs_id, occurred_at DESC);

CREATE INDEX idx_rs_manifest_attempts_rs_at ON public.resource_server_manifest_attempts USING btree (rs_id, attempted_at DESC);

CREATE INDEX idx_rs_status ON public.resource_servers USING btree (status) WHERE (active = true);

CREATE INDEX idx_rscr_client_id ON public.resource_server_client_registrations USING btree (oauth_client_id);

CREATE INDEX idx_rscr_rs_id ON public.resource_server_client_registrations USING btree (resource_server_id);

CREATE INDEX idx_saml_callback_states_expires_at ON public.saml_callback_states USING btree (expires_at);

CREATE INDEX idx_saml_callback_states_login_challenge ON public.saml_callback_states USING btree (login_challenge);

CREATE INDEX idx_saml_callback_states_workspace_id ON public.saml_callback_states USING btree (workspace_id);

CREATE INDEX idx_saml_requests_client_id ON public.saml_requests USING btree (client_id);

CREATE INDEX idx_saml_requests_expires_at ON public.saml_requests USING btree (expires_at);

CREATE INDEX idx_saml_requests_login_challenge ON public.saml_requests USING btree (login_challenge);

CREATE INDEX idx_saml_requests_workspace_id ON public.saml_requests USING btree (workspace_id);

CREATE INDEX idx_saml_sp_certificates_expires_at ON public.saml_sp_certificates USING btree (expires_at);

CREATE INDEX idx_saml_sp_certificates_workspace_id ON public.saml_sp_certificates USING btree (workspace_id);

CREATE INDEX idx_services_agent_accessible ON public.services USING btree (agent_accessible);

CREATE INDEX idx_services_created_by ON public.services USING btree (created_by);

CREATE INDEX idx_services_resource_id ON public.services USING btree (resource_id);

CREATE INDEX idx_services_type ON public.services USING btree (type);

CREATE UNIQUE INDEX idx_spire_oidc_tokens_jwt_id ON public.spire_oidc_tokens USING btree (jwt_id);

CREATE UNIQUE INDEX idx_spire_policies_name ON public.spire_policies USING btree (name);

CREATE UNIQUE INDEX idx_spire_workloads_spiffe_id ON public.spire_workloads USING btree (spiffe_id);

CREATE INDEX idx_sync_configs_active ON public.sync_configurations USING btree (is_active);

CREATE INDEX idx_sync_configs_client_id ON public.sync_configurations USING btree (client_id);

CREATE INDEX idx_sync_configs_sync_type ON public.sync_configurations USING btree (sync_type);

CREATE INDEX idx_sync_configs_workspace_id ON public.sync_configurations USING btree (workspace_id);

CREATE INDEX idx_sync_configs_workspace_type ON public.sync_configurations USING btree (workspace_id, sync_type);

CREATE INDEX idx_workspace_backup_code ON public.workspace_totp_backup_codes USING btree (code);

CREATE INDEX idx_workspace_backup_created_at ON public.workspace_totp_backup_codes USING btree (created_at);

CREATE INDEX idx_workspace_backup_workspace ON public.workspace_totp_backup_codes USING btree (workspace_id);

CREATE INDEX idx_workspace_backup_used ON public.workspace_totp_backup_codes USING btree (is_used);

CREATE INDEX idx_workspace_backup_user ON public.workspace_totp_backup_codes USING btree (user_id);

CREATE INDEX idx_workspace_backup_user_unused ON public.workspace_totp_backup_codes USING btree (user_id, is_used);

CREATE INDEX idx_workspace_ciba_auth_req_id ON public.workspace_ciba_auth_requests USING btree (auth_req_id);

CREATE INDEX idx_workspace_ciba_created_at ON public.workspace_ciba_auth_requests USING btree (created_at);

CREATE INDEX idx_workspace_ciba_expires_at ON public.workspace_ciba_auth_requests USING btree (expires_at);

CREATE INDEX idx_workspace_ciba_status ON public.workspace_ciba_auth_requests USING btree (status);

CREATE INDEX idx_workspace_ciba_workspace ON public.workspace_ciba_auth_requests USING btree (workspace_id);

CREATE INDEX idx_workspace_ciba_user ON public.workspace_ciba_auth_requests USING btree (user_id);

CREATE INDEX idx_workspace_ciba_user_status ON public.workspace_ciba_auth_requests USING btree (user_id, status);

CREATE INDEX idx_workspace_device_token_active ON public.workspace_device_tokens USING btree (is_active);

CREATE INDEX idx_workspace_device_token_device_token ON public.workspace_device_tokens USING btree (device_token);

CREATE INDEX idx_workspace_device_token_workspace ON public.workspace_device_tokens USING btree (workspace_id);

CREATE INDEX idx_workspace_device_token_user ON public.workspace_device_tokens USING btree (user_id);

CREATE UNIQUE INDEX idx_workspace_domains_domain_unique ON public.workspace_domains USING btree (domain);

CREATE INDEX idx_workspace_domains_domain_verified ON public.workspace_domains USING btree (domain, is_verified);

CREATE UNIQUE INDEX idx_workspace_domains_primary_per_workspace ON public.workspace_domains USING btree (workspace_id) WHERE (is_primary = true);

CREATE INDEX idx_workspace_domains_status ON public.workspace_domains USING btree (is_verified, kind);

CREATE INDEX idx_workspace_domains_workspace_id_primary ON public.workspace_domains USING btree (workspace_id, is_primary);

CREATE INDEX idx_workspace_domains_workspace_id_verified ON public.workspace_domains USING btree (workspace_id, is_verified);

-- Phase C: idx_workspace_hydra_clients_* removed (tenant_hydra_clients table dropped).

-- Phase 6: idx_workspace_mappings_* removed (tenant_mappings table dropped).

CREATE INDEX idx_workspace_totp_active ON public.workspace_totp_secrets USING btree (is_active);

CREATE INDEX idx_workspace_totp_created_at ON public.workspace_totp_secrets USING btree (created_at);

CREATE INDEX idx_workspace_totp_primary ON public.workspace_totp_secrets USING btree (is_primary);

CREATE INDEX idx_workspace_totp_workspace ON public.workspace_totp_secrets USING btree (workspace_id);

CREATE INDEX idx_workspace_totp_user ON public.workspace_totp_secrets USING btree (user_id);

CREATE INDEX idx_workspace_totp_user_active ON public.workspace_totp_secrets USING btree (user_id, is_active);







CREATE INDEX idx_teus_last_seen ON public.workspace_end_user_states USING btree (workspace_id, last_seen_at DESC);

CREATE INDEX idx_teus_workspace_plan ON public.workspace_end_user_states USING btree (workspace_id, plan_tier) WHERE (plan_tier IS NOT NULL);

CREATE INDEX idx_teus_workspace_status ON public.workspace_end_user_states USING btree (workspace_id, status);

-- workspace_user_memberships indexes removed (table dropped)

CREATE INDEX idx_totp_active ON public.totp_secrets USING btree (is_active, is_primary);

CREATE UNIQUE INDEX idx_totp_primary_device ON public.totp_secrets USING btree (user_id, workspace_id) WHERE (is_primary = true);

CREATE INDEX idx_totp_workspace ON public.totp_secrets USING btree (workspace_id);

CREATE INDEX idx_totp_user ON public.totp_secrets USING btree (user_id);

CREATE INDEX idx_ug_workspace_group ON public.user_groups USING btree (workspace_id, group_id);

CREATE INDEX idx_ug_workspace_user ON public.user_groups USING btree (workspace_id, user_id);

CREATE INDEX idx_users_account_locked ON public.users USING btree (account_locked_at) WHERE (account_locked_at IS NOT NULL);

CREATE INDEX idx_users_active ON public.users USING btree (active);

CREATE INDEX idx_users_client_email ON public.users USING btree (client_id, email);

CREATE INDEX idx_users_client_email_lower ON public.users USING btree (client_id, lower((email)::text));

CREATE INDEX idx_users_client_id ON public.users USING btree (client_id);

CREATE INDEX idx_users_created_at ON public.users USING btree (created_at);

CREATE INDEX idx_users_created_at_desc ON public.users USING btree (created_at DESC);

CREATE INDEX idx_users_deleted_at ON public.users USING btree (deleted_at);

CREATE INDEX idx_users_email ON public.users USING btree (email);

CREATE INDEX idx_users_email_client ON public.users USING btree (email, client_id);

CREATE INDEX idx_users_email_workspace ON public.users USING btree (email, workspace_id);

CREATE INDEX idx_users_external_id ON public.users USING btree (external_id);

CREATE INDEX idx_users_is_primary_admin ON public.users USING btree (is_primary_admin) WHERE (is_primary_admin = true);

CREATE INDEX idx_users_last_login ON public.users USING btree (last_login DESC) WHERE (last_login IS NOT NULL);

CREATE INDEX idx_users_mfa ON public.users USING btree (mfa_enabled, mfa_verified);

CREATE INDEX idx_users_mfa_method ON public.users USING gin (mfa_method);

CREATE INDEX idx_users_password_change_required ON public.users USING btree (password_change_required) WHERE (password_change_required = true);

CREATE INDEX idx_users_project_id ON public.users USING btree (project_id);

CREATE INDEX idx_users_provider ON public.users USING btree (workspace_id, provider, provider_id);

CREATE INDEX idx_users_provider_data ON public.users USING gin (provider_data);

CREATE UNIQUE INDEX idx_users_workspace_provider_provider_id ON public.users USING btree (workspace_id, provider, provider_id) WHERE (provider_id IS NOT NULL AND deleted_at IS NULL);

CREATE INDEX idx_users_provider_status ON public.users USING btree (provider, active);

CREATE INDEX idx_users_sync_info ON public.users USING btree (sync_source, is_synced_user);

CREATE INDEX idx_users_sync_source ON public.users USING btree (sync_source);

CREATE INDEX idx_users_temp_password_expires_at ON public.users USING btree (temporary_password_expires_at) WHERE (temporary_password_expires_at IS NOT NULL);

CREATE INDEX idx_users_temporary_password ON public.users USING btree (temporary_password) WHERE (temporary_password = true);

CREATE INDEX idx_users_workspace_domain ON public.users USING btree (workspace_domain);

-- idx_users_workspace_email: the UNIQUE partial index (line ~2064) supersedes this plain index

CREATE INDEX idx_users_workspace_id ON public.users USING btree (workspace_id);

CREATE INDEX idx_users_workspace_id_active ON public.users USING btree (workspace_id, active) WHERE (active = true);

-- Phase A: canonical multi-workspace identity constraint.
-- One user row per (workspace, email). Enforces "same email in two workspaces
-- = two distinct users" — the Slack/GitHub user model.
CREATE UNIQUE INDEX idx_users_workspace_email ON public.users (workspace_id, LOWER(email)) WHERE deleted_at IS NULL;

CREATE INDEX idx_users_workspace_project ON public.users USING btree (workspace_id, project_id);

CREATE INDEX idx_users_timestamps ON public.users USING btree (created_at, updated_at);

CREATE INDEX idx_users_updated_at ON public.users USING btree (updated_at);

CREATE INDEX idx_voice_identity_links_is_active ON public.voice_identity_links USING btree (is_active);

CREATE INDEX idx_voice_identity_links_workspace_id ON public.voice_identity_links USING btree (workspace_id);

CREATE INDEX idx_voice_identity_links_user_id ON public.voice_identity_links USING btree (user_id);

CREATE INDEX idx_voice_identity_links_voice_platform_user ON public.voice_identity_links USING btree (voice_platform, voice_user_id);

CREATE INDEX idx_voice_sessions_expires_at ON public.voice_sessions USING btree (expires_at);

CREATE INDEX idx_voice_sessions_session_token ON public.voice_sessions USING btree (session_token);

CREATE INDEX idx_voice_sessions_status ON public.voice_sessions USING btree (status);

CREATE INDEX idx_voice_sessions_workspace_id ON public.voice_sessions USING btree (workspace_id);

CREATE INDEX idx_voice_sessions_voice_user_id ON public.voice_sessions USING btree (voice_user_id);

CREATE INDEX idx_webauthn_sessions_created_at ON public.webauthn_sessions USING btree (created_at);

CREATE INDEX idx_webauthn_sessions_expires_at ON public.webauthn_sessions USING btree (expires_at);

CREATE INDEX idx_webauthn_sessions_user_id ON public.webauthn_sessions USING btree (user_id);

CREATE UNIQUE INDEX roles_name_workspace_unique ON public.roles USING btree (name, workspace_id);

CREATE TRIGGER oidc_providers_updated_at BEFORE UPDATE ON public.oidc_providers FOR EACH ROW EXECUTE FUNCTION public.update_oidc_providers_updated_at();

CREATE TRIGGER oidc_user_identities_updated_at BEFORE UPDATE ON public.oidc_user_identities FOR EACH ROW EXECUTE FUNCTION public.update_oidc_user_identities_updated_at();

CREATE TRIGGER trigger_device_codes_updated_at BEFORE UPDATE ON public.device_codes FOR EACH ROW EXECUTE FUNCTION public.update_device_codes_updated_at();

CREATE TRIGGER trigger_voice_identity_links_updated_at BEFORE UPDATE ON public.voice_identity_links FOR EACH ROW EXECUTE FUNCTION public.update_voice_identity_links_updated_at();

CREATE TRIGGER trigger_voice_sessions_updated_at BEFORE UPDATE ON public.voice_sessions FOR EACH ROW EXECUTE FUNCTION public.update_voice_sessions_updated_at();

CREATE TRIGGER update_services_updated_at BEFORE UPDATE ON public.services FOR EACH ROW EXECUTE FUNCTION public.update_updated_at_column();

-- Phase C: update_workspace_hydra_clients_updated_at trigger removed (table dropped).

CREATE TRIGGER users_set_updated_at BEFORE UPDATE ON public.users FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

ALTER TABLE ONLY public.delegation_tokens
    ADD CONSTRAINT delegation_tokens_policy_id_fkey FOREIGN KEY (policy_id) REFERENCES public.delegation_policies(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.agent_action_requests
    ADD CONSTRAINT fk_agent_action_workspace FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.agent_action_requests
    ADD CONSTRAINT fk_agent_action_user FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.agent_guard_settings
    ADD CONSTRAINT fk_agent_guard_settings_workspace FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.totp_backup_codes
    ADD CONSTRAINT fk_backup_workspace FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.totp_backup_codes
    ADD CONSTRAINT fk_backup_user FOREIGN KEY (user_id, workspace_id) REFERENCES public.users(id, workspace_id) ON DELETE CASCADE;

ALTER TABLE ONLY public.ciba_auth_requests
    ADD CONSTRAINT fk_ciba_auth_device FOREIGN KEY (device_token_id) REFERENCES public.device_tokens(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.ciba_auth_requests
    ADD CONSTRAINT fk_ciba_auth_workspace FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.ciba_auth_requests
    ADD CONSTRAINT fk_ciba_auth_user FOREIGN KEY (user_id, workspace_id) REFERENCES public.users(id, workspace_id) ON DELETE CASCADE;

ALTER TABLE ONLY public.agent_action_decisions
    ADD CONSTRAINT fk_decision_action FOREIGN KEY (action_request_id) REFERENCES public.agent_action_requests(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.device_tokens
    ADD CONSTRAINT fk_device_token_workspace FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.device_tokens
    ADD CONSTRAINT fk_device_token_user FOREIGN KEY (user_id, workspace_id) REFERENCES public.users(id, workspace_id) ON DELETE CASCADE;

ALTER TABLE ONLY public.role_bindings
    ADD CONSTRAINT fk_rb_creator FOREIGN KEY (workspace_id, created_by) REFERENCES public.users(workspace_id, id) ON DELETE SET NULL;

ALTER TABLE ONLY public.role_bindings
    ADD CONSTRAINT fk_rb_group FOREIGN KEY (workspace_id, group_id) REFERENCES public.groups(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.role_bindings
    ADD CONSTRAINT fk_rb_role FOREIGN KEY (workspace_id, role_id) REFERENCES public.roles(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.role_bindings
    ADD CONSTRAINT fk_rb_user FOREIGN KEY (workspace_id, user_id) REFERENCES public.users(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.risk_policies
    ADD CONSTRAINT fk_risk_policy_workspace FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.saml_sp_certificates
    ADD CONSTRAINT fk_saml_sp_cert_workspace FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.spire_policy_rules
    ADD CONSTRAINT fk_spire_policies_rules FOREIGN KEY (policy_id) REFERENCES public.spire_policies(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.spire_policy_actions
    ADD CONSTRAINT fk_spire_policy_rules_actions FOREIGN KEY (rule_id) REFERENCES public.spire_policy_rules(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.spire_policy_conditions
    ADD CONSTRAINT fk_spire_policy_rules_conditions FOREIGN KEY (rule_id) REFERENCES public.spire_policy_rules(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.spire_policy_resources
    ADD CONSTRAINT fk_spire_policy_rules_resources FOREIGN KEY (rule_id) REFERENCES public.spire_policy_rules(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.spire_policy_subjects
    ADD CONSTRAINT fk_spire_policy_rules_subjects FOREIGN KEY (rule_id) REFERENCES public.spire_policy_rules(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.sync_runs
    ADD CONSTRAINT sync_runs_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.sync_runs
    ADD CONSTRAINT sync_runs_triggered_by_user_id_fkey FOREIGN KEY (triggered_by_user_id) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.workspace_totp_backup_codes
    ADD CONSTRAINT fk_workspace_backup FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.workspace_totp_backup_codes
    ADD CONSTRAINT fk_workspace_backup_user FOREIGN KEY (user_id, workspace_id) REFERENCES public.users(id, workspace_id) ON DELETE CASCADE;

ALTER TABLE ONLY public.workspace_ciba_auth_requests
    ADD CONSTRAINT fk_workspace_ciba_device FOREIGN KEY (device_token_id, workspace_id) REFERENCES public.workspace_device_tokens(id, workspace_id) ON DELETE CASCADE;

ALTER TABLE ONLY public.workspace_ciba_auth_requests
    ADD CONSTRAINT fk_workspace_ciba FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.workspace_ciba_auth_requests
    ADD CONSTRAINT fk_workspace_ciba_user FOREIGN KEY (user_id, workspace_id) REFERENCES public.users(id, workspace_id) ON DELETE CASCADE;

ALTER TABLE ONLY public.workspace_device_tokens
    ADD CONSTRAINT fk_workspace_device FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.workspace_device_tokens
    ADD CONSTRAINT fk_workspace_device_user FOREIGN KEY (user_id, workspace_id) REFERENCES public.users(id, workspace_id) ON DELETE CASCADE;

ALTER TABLE ONLY public.workspace_domains
    ADD CONSTRAINT fk_workspace_domains_workspace_id FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.workspace_totp_secrets
    ADD CONSTRAINT fk_workspace_totp FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.workspace_totp_secrets
    ADD CONSTRAINT fk_workspace_totp_user FOREIGN KEY (user_id, workspace_id) REFERENCES public.users(id, workspace_id) ON DELETE CASCADE;

ALTER TABLE ONLY public.workspace_end_user_states
    ADD CONSTRAINT fk_teus_suspended_by FOREIGN KEY (suspended_by) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.workspace_end_user_states
    ADD CONSTRAINT fk_teus_user FOREIGN KEY (workspace_id, user_id) REFERENCES public.users(workspace_id, id) ON DELETE CASCADE;

-- workspace_user_memberships FKs removed (table dropped)

ALTER TABLE ONLY public.totp_secrets
    ADD CONSTRAINT fk_totp_workspace FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.totp_secrets
    ADD CONSTRAINT fk_totp_user FOREIGN KEY (user_id, workspace_id) REFERENCES public.users(id, workspace_id) ON DELETE CASCADE;

ALTER TABLE ONLY public.user_groups
    ADD CONSTRAINT fk_ug_added_by FOREIGN KEY (added_by) REFERENCES public.users(id) ON DELETE SET NULL;

-- Composite FK so a user can only be added to a group in the SAME workspace.
-- Matches groups' UNIQUE (workspace_id, id).
ALTER TABLE ONLY public.user_groups
    ADD CONSTRAINT fk_ug_group FOREIGN KEY (group_id, workspace_id) REFERENCES public.groups(id, workspace_id) ON DELETE CASCADE;

ALTER TABLE ONLY public.user_groups
    ADD CONSTRAINT fk_ug_user FOREIGN KEY (workspace_id, user_id) REFERENCES public.users(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.mcp_tool_scope_map
    ADD CONSTRAINT mcp_tool_scope_map_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.oauth_scopes(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.mcp_tool_scope_map
    ADD CONSTRAINT mcp_tool_scope_map_tool_id_fkey FOREIGN KEY (tool_id) REFERENCES public.mcp_tools(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.mcp_tools
    ADD CONSTRAINT mcp_tools_is_public_acknowledged_by_fkey FOREIGN KEY (is_public_acknowledged_by) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.mcp_tools
    ADD CONSTRAINT mcp_tools_rs_workspace_fkey FOREIGN KEY (resource_server_id, workspace_id) REFERENCES public.resource_servers(id, workspace_id) ON DELETE CASCADE;

ALTER TABLE ONLY public.identity_providers
    ADD CONSTRAINT identity_providers_saml_fkey FOREIGN KEY (saml_provider_id, workspace_id) REFERENCES public.saml_providers(id, workspace_id) ON DELETE SET NULL;

-- Workspace-ownership FKs (schema-enforced, not just app convention).
-- saml_providers.workspace_id is NOT NULL (always workspace-owned).
ALTER TABLE ONLY public.saml_providers
    ADD CONSTRAINT saml_providers_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

-- oidc_providers.workspace_id is nullable (NULL = platform provider shared across
-- workspaces); MATCH SIMPLE skips the FK when NULL, enforces it otherwise.
ALTER TABLE ONLY public.oidc_providers
    ADD CONSTRAINT oidc_providers_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

-- scope_catalog_entries.workspace_id is NOT NULL (always workspace-owned).
ALTER TABLE ONLY public.scope_catalog_entries
    ADD CONSTRAINT scope_catalog_entries_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.mcp_oauth_clients
    ADD CONSTRAINT mcp_oauth_clients_home_workspace_fkey FOREIGN KEY (home_workspace_id) REFERENCES public.workspaces(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.oauth_consent_grants
    ADD CONSTRAINT oauth_consent_grants_oauth_client_id_fkey FOREIGN KEY (oauth_client_id) REFERENCES public.mcp_oauth_clients(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.oauth_consent_grants
    ADD CONSTRAINT oauth_consent_grants_rs_workspace_fkey FOREIGN KEY (resource_server_id, workspace_id) REFERENCES public.resource_servers(id, workspace_id) ON DELETE CASCADE;

ALTER TABLE ONLY public.oauth_scope_permissions
    ADD CONSTRAINT oauth_scope_permissions_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.oauth_scopes(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.oauth_scopes
    ADD CONSTRAINT oauth_scopes_parent_scope_id_fkey FOREIGN KEY (parent_scope_id) REFERENCES public.oauth_scopes(id) ON DELETE SET NULL;

-- Composite FK so a scope's owning resource server is in the SAME workspace as
-- the scope. resource_server_id is nullable (workspace-level scopes with no RS);
-- MATCH SIMPLE skips the check when it is NULL. Matches resource_servers'
-- UNIQUE (id, workspace_id).
ALTER TABLE ONLY public.oauth_scopes
    ADD CONSTRAINT oauth_scopes_resource_server_id_fkey FOREIGN KEY (resource_server_id, workspace_id) REFERENCES public.resource_servers(id, workspace_id) ON DELETE CASCADE;

ALTER TABLE ONLY public.oauth_scopes
    ADD CONSTRAINT oauth_scopes_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id);

ALTER TABLE ONLY public.oidc_user_identities
    ADD CONSTRAINT oidc_user_identities_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

-- Composite workspace-safe FKs: guarantee referenced role/RS is in the same workspace.
ALTER TABLE ONLY public.resource_server_access_policies
    ADD CONSTRAINT resource_server_access_policies_default_role_id_fkey FOREIGN KEY (default_role_id, workspace_id) REFERENCES public.roles(id, workspace_id) ON DELETE SET NULL;

ALTER TABLE ONLY public.resource_server_access_policies
    ADD CONSTRAINT resource_server_access_policies_resource_server_id_fkey FOREIGN KEY (resource_server_id, workspace_id) REFERENCES public.resource_servers(id, workspace_id) ON DELETE CASCADE;

ALTER TABLE ONLY public.resource_server_client_registrations
    ADD CONSTRAINT resource_server_client_registrations_oauth_client_id_fkey FOREIGN KEY (oauth_client_id) REFERENCES public.mcp_oauth_clients(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.resource_server_client_registrations
    ADD CONSTRAINT resource_server_client_registrations_rs_workspace_fkey FOREIGN KEY (resource_server_id, workspace_id) REFERENCES public.resource_servers(id, workspace_id) ON DELETE CASCADE;

ALTER TABLE ONLY public.resource_server_drift_event_dismissals
    ADD CONSTRAINT resource_server_drift_event_dismissals_admin_user_id_fkey FOREIGN KEY (admin_user_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.resource_server_drift_event_dismissals
    ADD CONSTRAINT resource_server_drift_event_dismissals_event_id_fkey FOREIGN KEY (event_id) REFERENCES public.resource_server_drift_events(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.resource_server_drift_events
    ADD CONSTRAINT resource_server_drift_events_occurred_by_fkey FOREIGN KEY (occurred_by) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.resource_server_drift_events
    ADD CONSTRAINT resource_server_drift_events_rs_id_fkey FOREIGN KEY (rs_id) REFERENCES public.resource_servers(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.resource_server_manifest_attempts
    ADD CONSTRAINT resource_server_manifest_attempts_rs_id_fkey FOREIGN KEY (rs_id) REFERENCES public.resource_servers(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.auth_request_contexts
    ADD CONSTRAINT auth_request_contexts_rs_fkey FOREIGN KEY (resource_server_id) REFERENCES public.resource_servers(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.resource_servers
    ADD CONSTRAINT resource_servers_setup_completed_by_fkey FOREIGN KEY (setup_completed_by) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.role_assignment_requests
    ADD CONSTRAINT role_assignment_requests_reviewed_by_fkey FOREIGN KEY (reviewed_by) REFERENCES public.users(id);

ALTER TABLE ONLY public.role_assignment_requests
    ADD CONSTRAINT role_assignment_requests_role_id_fkey FOREIGN KEY (role_id, workspace_id) REFERENCES public.roles(id, workspace_id) ON DELETE CASCADE;

ALTER TABLE ONLY public.role_assignment_requests
    ADD CONSTRAINT role_assignment_requests_user_id_fkey FOREIGN KEY (user_id, workspace_id) REFERENCES public.users(id, workspace_id) ON DELETE CASCADE;

-- role_bindings: composite FKs guarantee role and user are in the same workspace.
-- Simple (single-column) FKs removed — the composite ones are strictly stronger.
ALTER TABLE ONLY public.role_bindings
    ADD CONSTRAINT role_bindings_workspace_role_fk FOREIGN KEY (workspace_id, role_id) REFERENCES public.roles(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.role_bindings
    ADD CONSTRAINT role_bindings_workspace_user_fk FOREIGN KEY (workspace_id, user_id) REFERENCES public.users(workspace_id, id) ON DELETE CASCADE;

-- role_permissions: simple FK kept because this table has no workspace_id column.
-- Cross-workspace safety is enforced by the application layer (ScopeRegistryService
-- validates workspace ownership before writing rows).
ALTER TABLE ONLY public.role_permissions
    ADD CONSTRAINT role_permissions_role_id_fkey FOREIGN KEY (role_id) REFERENCES public.roles(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.role_permissions
    ADD CONSTRAINT role_permissions_permission_id_fkey FOREIGN KEY (permission_id) REFERENCES public.permissions(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.workspace_end_user_states
    ADD CONSTRAINT workspace_end_user_states_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

-- workspace_memberships: composite FK guarantees role is in the same workspace.
ALTER TABLE ONLY public.workspace_memberships
    ADD CONSTRAINT workspace_memberships_role_workspace_fk FOREIGN KEY (role_id, workspace_id) REFERENCES public.roles(id, workspace_id) ON DELETE RESTRICT;

ALTER TABLE ONLY public.user_groups
    ADD CONSTRAINT user_groups_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.voice_identity_links
    ADD CONSTRAINT voice_identity_links_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.voice_sessions
    ADD CONSTRAINT voice_sessions_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

-- ============================================================================
-- Phase 3: XAA / ID-JAG redemption (Agent Identity)
-- ============================================================================

-- trusted_issuers: known external AS principals that may issue ID-JAGs
-- redeemable at this AuthSec instance. provider_name links to
-- oidc_user_identities for subject materialization (spec (a)).
CREATE TABLE public.trusted_issuers (
    id              uuid    DEFAULT gen_random_uuid() NOT NULL,
    iss             text    NOT NULL,
    jwks_uri        text    NOT NULL,
    allowed_algs    text[]  NOT NULL DEFAULT ARRAY['RS256'::text],
    allowed_auds    text[]  NOT NULL DEFAULT ARRAY[]::text[],
    clock_skew_secs int     NOT NULL DEFAULT 30,
    workspace_claim_mapping text,
    subject_mapping text,
    provider_name   text    NOT NULL,
    jit_provisioning bool   NOT NULL DEFAULT false,
    status          text    NOT NULL DEFAULT 'active',
    revoked_at      timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    -- Owning workspace; NULL = platform-owned (see 044).
    workspace_id    uuid    REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT trusted_issuers_pkey PRIMARY KEY (id),
    CONSTRAINT trusted_issuers_status_chk CHECK (status IN ('active', 'revoked'))
);
CREATE UNIQUE INDEX uq_trusted_issuers_iss ON public.trusted_issuers (iss);
CREATE INDEX idx_trusted_issuers_provider_name ON public.trusted_issuers (provider_name);
CREATE INDEX idx_trusted_issuers_workspace ON public.trusted_issuers (workspace_id);

-- a2a_brokering_policies: permit/deny rules for XAA requester→RS pairings.
-- side='redemption' gates incoming ID-JAG redemption; side='issuance' gates
-- outbound ID-JAG issuance (Phase 5).
CREATE TABLE public.a2a_brokering_policies (
    id              uuid    DEFAULT gen_random_uuid() NOT NULL,
    workspace_id    uuid    NOT NULL,
    side            text    NOT NULL CONSTRAINT a2a_brokering_policies_side_chk
                        CHECK (side IN ('redemption','issuance')),
    client_id       text,
    resource_server_id uuid,
    effect          text    NOT NULL DEFAULT 'permit'
                        CONSTRAINT a2a_brokering_policies_effect_chk
                        CHECK (effect IN ('permit','deny')),
    conditions      jsonb,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT a2a_brokering_policies_pkey PRIMARY KEY (id)
);
CREATE INDEX idx_a2a_brokering_ws ON public.a2a_brokering_policies (workspace_id);
CREATE INDEX idx_a2a_brokering_side_rs ON public.a2a_brokering_policies (side, resource_server_id);

-- access_requests: coordination table for "identity wants access but has no
-- grant yet". Drives the admin queue, requester status, and notifications.
-- NOT an authority for token issuance — that remains registration + live RBAC.
CREATE TABLE public.access_requests (
    id                  uuid    DEFAULT gen_random_uuid() NOT NULL,
    workspace_id        uuid    NOT NULL,
    resource_server_id  uuid    NOT NULL,
    subject_type        text    NOT NULL
                            CONSTRAINT access_requests_subject_type_chk
                            CHECK (subject_type IN ('user','service_account')),
    subject_id          uuid    NOT NULL,
    requested_by_client text    NOT NULL,
    requested_scopes    text    NOT NULL DEFAULT '',
    requested_rar_id    uuid,
    authorization_details jsonb,
    status              text    NOT NULL DEFAULT 'pending'
                            CONSTRAINT access_requests_status_chk
                            CHECK (status IN ('pending','approved','denied','expired','revoked')),
    reason              text,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    expires_at          timestamptz,
    decided_by          uuid,
    decided_at          timestamptz,
    -- Governance intent on the LIVE request pipeline. Deliberately here and not on
    -- role_assignment_requests: that table is vestigial (no service or controller
    -- reads it) and lacks expires_at, requested_scopes, and a usable status enum.
    justification       text    NOT NULL DEFAULT '',
    -- What the access is FOR, in the requester's words. Certification compares
    -- stated purpose against observed usage, which needs it captured up front.
    purpose             text    NOT NULL DEFAULT '',
    request_origin      text    NOT NULL DEFAULT 'admin'
                            CONSTRAINT access_requests_origin_chk
                            CHECK (request_origin IN ('discovery_claim','self_service',
                                                      'birthright','admin','escalation')),
    -- What was ASKED for, as distinct from expires_at, which is what was GRANTED.
    -- Keeping both makes "we always cut requests down" visible instead of folklore.
    requested_duration  interval,
    discovered_agent_id uuid,
    CONSTRAINT access_requests_pkey PRIMARY KEY (id)
);
-- §2: at most one open pending row per (subject, rs, client). ON CONFLICT
-- refreshes updated_at so the requester sees a live record.
CREATE UNIQUE INDEX uq_access_req_open ON public.access_requests
    (workspace_id, resource_server_id, subject_type, subject_id, requested_by_client)
    WHERE status = 'pending';
CREATE INDEX idx_access_requests_workspace ON public.access_requests (workspace_id);
CREATE INDEX idx_access_requests_status ON public.access_requests (status);
CREATE INDEX idx_access_requests_resource_server ON public.access_requests (resource_server_id);
CREATE INDEX idx_access_requests_expires_at ON public.access_requests (expires_at)
    WHERE status = 'pending';

ALTER TABLE ONLY public.access_requests
    ADD CONSTRAINT fk_access_requests_workspace
    FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.access_requests
    ADD CONSTRAINT fk_access_requests_resource_server
    FOREIGN KEY (resource_server_id) REFERENCES public.resource_servers(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.a2a_brokering_policies
    ADD CONSTRAINT fk_a2a_brokering_workspace
    FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

-- ============================================================================
-- Seed data: system workspace + base permissions + role bindings
-- ============================================================================
-- IMPORTANT: pg_dump set `search_path = ''` at the top of this file (line 42)
-- so every schema object reference above is `public.<name>`. The seed blocks
-- below were authored against the default search_path and use unqualified
-- names like `INSERT INTO workspaces`. Restore the public schema on the path
-- so those resolve; otherwise the bootstrap fails with
-- `ERROR: relation does not exist (legacy comment)`.
SET search_path TO public;

-- Migration 103: Add permissions for User Flow Service
-- Fixed to use production schema (no resources table, permissions uses workspace_id/resource/action)
-- Fixed: uses check-before-insert instead of ON CONFLICT ON CONSTRAINT (constraint may not exist yet)
-- Fixed: removed full_permission_string column (added by migration 109, not available yet)

DO $$
DECLARE
    sys_workspace CONSTANT uuid := '00000000-0000-0000-0000-000000000000';
BEGIN
    -- Phase 6: system workspace seed (replaces the legacy tenants seed).
    -- Workspaces table is defined further down; this DO block runs in the same
    -- transaction once the whole file has been loaded, so the table reference
    -- resolves correctly.
    -- (The actual INSERT into workspaces lives in a later DO block, below the
    -- workspaces CREATE TABLE.)

    -- Ensure users:delete permission exists
    IF NOT EXISTS (
        SELECT 1 FROM permissions
        WHERE workspace_id = sys_workspace AND resource = 'users' AND action = 'delete'
    ) THEN
        INSERT INTO permissions (id, workspace_id, resource, action, description, created_at)
        VALUES (gen_random_uuid(), sys_workspace, 'users', 'delete', 'Delete a user', NOW());
    END IF;

    -- Ensure users:read permission exists
    IF NOT EXISTS (
        SELECT 1 FROM permissions
        WHERE workspace_id = sys_workspace AND resource = 'users' AND action = 'read'
    ) THEN
        INSERT INTO permissions (id, workspace_id, resource, action, description, created_at)
        VALUES (gen_random_uuid(), sys_workspace, 'users', 'read', 'Read user information', NOW());
    END IF;

    -- Ensure users:write permission exists
    IF NOT EXISTS (
        SELECT 1 FROM permissions
        WHERE workspace_id = sys_workspace AND resource = 'users' AND action = 'write'
    ) THEN
        INSERT INTO permissions (id, workspace_id, resource, action, description, created_at)
        VALUES (gen_random_uuid(), sys_workspace, 'users', 'write', 'Create and update users', NOW());
    END IF;

    -- Assign permissions to admin role
    INSERT INTO role_permissions (role_id, permission_id)
    SELECT r.id, p.id
    FROM roles r, permissions p
    WHERE r.name = 'admin' AND r.workspace_id = sys_workspace
      AND p.workspace_id = sys_workspace
      AND p.resource = 'users'
      AND p.action IN ('delete', 'read', 'write')
    ON CONFLICT DO NOTHING;
END $$;


-- Phase 2 (tenant → workspace migration): seed the system workspace mirroring
-- the system workspace. Both rows share UUID 00000000-...000. Future phases drop
-- the workspaces table; the system workspace stays as the anchor for
-- platform-level permissions/role bindings.
-- Placed AFTER the workspaces CREATE TABLE — earlier Migration 103 seeds
-- run before this table exists.
DO $$
DECLARE
    sys_workspace CONSTANT uuid := '00000000-0000-0000-0000-000000000000';
BEGIN
    INSERT INTO workspaces (id, name, slug, owner_user_id, workspace_type, created_at, updated_at)
    VALUES (sys_workspace, 'System', NULL, sys_workspace, 'team', NOW(), NOW())
    ON CONFLICT (id) DO NOTHING;
END $$;

-- Migration 200: RBAC permissions for authsec-migration service
-- Fixed to use production permissions schema (workspace_id, resource, action) instead of old (resource_id, action)

DO $$
DECLARE
    sys_workspace CONSTANT uuid := '00000000-0000-0000-0000-000000000000';
BEGIN
    -- Phase 6: ensure system workspace exists (replaces legacy tenants seed).
    INSERT INTO workspaces (id, name, slug, owner_user_id, workspace_type, workspace_domain, email, status, created_at, updated_at)
    VALUES (sys_workspace, 'System', NULL, sys_workspace, 'team', 'system.authsec.dev', 'system@authsec.local', 'active', NOW(), NOW())
    ON CONFLICT (id) DO NOTHING;

    -- Create migrations permissions
    INSERT INTO permissions (id, workspace_id, resource, action, description, full_permission_string, created_at)
    VALUES
        (gen_random_uuid(), sys_workspace, 'migrations', 'admin', 'Full admin access to migration operations', 'migrations:admin', NOW()),
        (gen_random_uuid(), sys_workspace, 'migrations', 'run', 'Execute database migrations', 'migrations:run', NOW()),
        (gen_random_uuid(), sys_workspace, 'migrations', 'view', 'View migration status and history', 'migrations:view', NOW()),
        (gen_random_uuid(), sys_workspace, 'migrations', 'create_workspace_db', 'Create new workspace databases', 'migrations:create_workspace_db', NOW())
    ON CONFLICT ON CONSTRAINT permissions_workspace_resource_action_key DO NOTHING;

    -- Assign migration admin permissions to super_admin role
    INSERT INTO role_permissions (role_id, permission_id)
    SELECT ro.id, p.id
    FROM roles ro
    CROSS JOIN permissions p
    WHERE ro.name = 'super_admin' AND ro.workspace_id = sys_workspace
      AND p.workspace_id = sys_workspace AND p.resource = 'migrations'
    ON CONFLICT DO NOTHING;

    -- Assign migration permissions to admin role
    INSERT INTO role_permissions (role_id, permission_id)
    SELECT ro.id, p.id
    FROM roles ro
    CROSS JOIN permissions p
    WHERE ro.name = 'admin' AND ro.workspace_id = sys_workspace
      AND p.workspace_id = sys_workspace AND p.resource = 'migrations'
      AND p.action IN ('admin', 'run', 'create_workspace_db')
    ON CONFLICT DO NOTHING;
END $$;
-- Phase 4a: PDP policies + issuance audit ---------------------------------

-- policies — permit/deny rules evaluated by the token-issuance PDP.
-- explicit-deny-wins: a deny rule at any priority beats any permit.
-- subject_id / client_id / resource_server_id NULL means "wildcard".
CREATE TABLE public.policies (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    name text NOT NULL,
    description text,
    subject_type text CHECK (subject_type IN ('user', 'service_account', '*')),
    subject_id uuid,
    client_id text,
    resource_server_id uuid,
    token_family text NOT NULL DEFAULT '*'
        CHECK (token_family IN ('m2m', 'xaa', 'ciba', '*')),
    effect text NOT NULL DEFAULT 'permit'
        CHECK (effect IN ('permit', 'deny')),
    priority int NOT NULL DEFAULT 0,
    conditions jsonb,
    is_active bool NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT policies_pkey PRIMARY KEY (id),
    CONSTRAINT fk_policies_workspace FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE
);

CREATE INDEX idx_policies_workspace ON public.policies(workspace_id);
CREATE INDEX idx_policies_active ON public.policies(workspace_id, is_active, priority DESC);

-- auth_issuance_audit — shadow-mode comparison log.
-- pdp_effect: what the PDP decided ('permit'/'deny'/'no_policy').
-- gate_effect: what the thin gate (P2/P3 RBAC+registration checks) decided.
-- pdp_agrees: true when they agree (or pdp has no opinion).
CREATE TABLE public.auth_issuance_audit (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    token_family text NOT NULL,
    client_id text NOT NULL,
    subject_type text NOT NULL,
    subject_id uuid,
    resource_server_id uuid NOT NULL,
    pdp_effect text NOT NULL CHECK (pdp_effect IN ('permit', 'deny', 'no_policy')),
    gate_effect text NOT NULL CHECK (gate_effect IN ('permit', 'deny')),
    pdp_agrees bool NOT NULL,
    scopes_requested text NOT NULL DEFAULT '',
    scopes_granted text NOT NULL DEFAULT '',
    pdp_reason text,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT auth_issuance_audit_pkey PRIMARY KEY (id)
);

CREATE INDEX idx_auth_issuance_audit_ws ON public.auth_issuance_audit(workspace_id);
CREATE INDEX idx_auth_issuance_audit_created ON public.auth_issuance_audit(created_at);

-- Migration 201: RBAC permission for template-based workspace DB creation
-- Requires JWT + admin role (not service token)

DO $$
DECLARE
    sys_workspace CONSTANT uuid := '00000000-0000-0000-0000-000000000000';
BEGIN
    -- Phase 6: ensure system workspace exists (replaces legacy tenants seed).
    INSERT INTO workspaces (id, name, slug, owner_user_id, workspace_type, workspace_domain, email, status, created_at, updated_at)
    VALUES (sys_workspace, 'System', NULL, sys_workspace, 'team', 'system.authsec.dev', 'system@authsec.local', 'active', NOW(), NOW())
    ON CONFLICT (id) DO NOTHING;

    -- Create template cloning permission
    INSERT INTO permissions (id, workspace_id, resource, action, description, full_permission_string, created_at)
    VALUES
        (gen_random_uuid(), sys_workspace, 'migrations', 'create_workspace_from_template', 'Create workspace databases by cloning golden template', 'migrations:create_workspace_from_template', NOW())
    ON CONFLICT ON CONSTRAINT permissions_workspace_resource_action_key DO NOTHING;

    -- Assign to super_admin role
    INSERT INTO role_permissions (role_id, permission_id)
    SELECT ro.id, p.id
    FROM roles ro
    CROSS JOIN permissions p
    WHERE ro.name = 'super_admin' AND ro.workspace_id = sys_workspace
      AND p.workspace_id = sys_workspace AND p.resource = 'migrations'
      AND p.action = 'create_workspace_from_template'
    ON CONFLICT DO NOTHING;

    -- Assign to admin role
    INSERT INTO role_permissions (role_id, permission_id)
    SELECT ro.id, p.id
    FROM roles ro
    CROSS JOIN permissions p
    WHERE ro.name = 'admin' AND ro.workspace_id = sys_workspace
      AND p.workspace_id = sys_workspace AND p.resource = 'migrations'
      AND p.action = 'create_workspace_from_template'
    ON CONFLICT DO NOTHING;
END $$;

-- Connectors -------------------------------------------------------------
-- A workspace-scoped registry of integration connectors (HubSpot, Mixpanel,
-- Segment, …) modelled on the Descope/Segment shape: provider + non-secret
-- config + event subscriptions/field-mappings. Secrets (apiKey/writeKey/…)
-- live in Vault, not here. Runtime consumer is agents over SPIFFE JWT-SVID.

-- connector_providers — fixed catalog of supported integration types.
-- Seeded below; not created by tenants. config_schema/secret_keys describe
-- which config fields are allowed and which route to Vault.
CREATE TABLE public.connector_providers (
    key                    text NOT NULL,
    display_name           text NOT NULL,
    component_type         text NOT NULL DEFAULT '',
    config_schema          jsonb NOT NULL DEFAULT '{}'::jsonb,
    secret_keys            text[] NOT NULL DEFAULT '{}'::text[],
    -- Which credential methods this provider supports. A provider can support
    -- more than one (e.g. api_key AND oauth2); the connect flow picks per use.
    supported_auth_methods text[] NOT NULL DEFAULT '{oauth2}'::text[],
    -- OAuth 2.0 endpoints + scope catalog (for the connect-once flow, P/B).
    oauth_authorize_url    text NOT NULL DEFAULT '',
    oauth_token_url        text NOT NULL DEFAULT '',
    oauth_scopes_supported text[] NOT NULL DEFAULT '{}'::text[],
    oauth_default_scopes   text[] NOT NULL DEFAULT '{}'::text[],
    created_at             timestamptz NOT NULL DEFAULT now(),
    updated_at             timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT connector_providers_pkey PRIMARY KEY (key)
);

-- connectors — per-workspace configured instances of a catalog provider.
-- config: non-secret settings (portalId, sampleRate, …).
-- subscriptions: the [{partnerAction, subscribe, mapping}] array, stored
--   verbatim as a declarative contract the agent reads (no event engine here).
-- vault_path: kv/data/secret/workspaces/{ws}/connectors/{id} holding the secrets.
CREATE TABLE public.connectors (
    id               uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id     uuid NOT NULL,
    provider_key     text NOT NULL,
    name             text NOT NULL,
    enabled          boolean NOT NULL DEFAULT true,
    config           jsonb NOT NULL DEFAULT '{}'::jsonb,
    subscriptions    jsonb NOT NULL DEFAULT '[]'::jsonb,
    vault_path       text,
    agent_accessible boolean NOT NULL DEFAULT false,
    -- allowed_subject_groups (F5): if non-empty, a DELEGATED (XAA) action is only
    -- permitted when the on-behalf-of user is a member of one of these groups
    -- (group ids in this workspace). Empty = no subject-group restriction. Gates
    -- WHO an agent may act for at the broker; does not apply to non-delegated M2M
    -- calls (which have no human subject).
    allowed_subject_groups uuid[] NOT NULL DEFAULT '{}'::uuid[],
    created_by       text NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT connectors_pkey PRIMARY KEY (id),
    CONSTRAINT connectors_provider_fkey FOREIGN KEY (provider_key)
        REFERENCES public.connector_providers(key),
    CONSTRAINT connectors_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT connectors_workspace_name_key UNIQUE (workspace_id, name),
    -- Composite key so child tables (connections, assignments) reference a
    -- (workspace_id, connector_id) pair and cannot point across workspaces.
    CONSTRAINT connectors_workspace_id_key UNIQUE (workspace_id, id)
);

CREATE INDEX idx_connectors_workspace ON public.connectors(workspace_id);
CREATE INDEX idx_connectors_provider ON public.connectors(provider_key);

-- connector_connections — a credential binding + its lifecycle state (P1,
-- hardened). One connector holds a single workspace-scope connection and N
-- user-scope connections, each with independent lifecycle. Secret material
-- (api key / oauth token) lives in Vault at vault_path; PG holds only metadata.
--   binding_type='workspace' → subject_user_id NULL
--   binding_type='user'      → keyed by subject_user_id (a local user UUID)
-- Hardening: workspace_id + composite FK (no cross-workspace binding); CHECKs
-- pin binding_type/subject/status/auth_method consistency; NULL-safe PARTIAL
-- unique indexes (a plain UNIQUE lets duplicate workspace rows through because
-- Postgres treats NULLs as distinct); version column for optimistic-CAS on
-- refresh; external-account + lifecycle columns.
CREATE TABLE public.connector_connections (
    id                     uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id           uuid NOT NULL,
    connector_id           uuid NOT NULL,
    binding_type           text NOT NULL,                  -- 'workspace' | 'user'
    subject_user_id        uuid,                           -- NULL iff workspace-scope
    status                 text NOT NULL DEFAULT 'active',  -- active|expired|error|revoked|disconnected
    auth_method            text NOT NULL,                  -- 'api_key' | 'oauth2'
    vault_path             text NOT NULL,
    scopes_granted         text[] NOT NULL DEFAULT '{}'::text[],
    -- Non-secret external-account metadata (populated at OAuth callback) so the
    -- console can show which provider account/org a connection represents and
    -- warn on reconnect-with-different-account (F2).
    external_account_id    text,
    external_account_name  text,
    external_org_id        text,
    external_org_name      text,
    connected_by           text,
    -- OAuth lifecycle.
    access_expires_at      timestamptz,
    refresh_expires_at     timestamptz,
    refresh_token_present  boolean NOT NULL DEFAULT false,
    last_refresh_at        timestamptz,
    last_refresh_error     text,
    last_used_at           timestamptz,
    revoked_at             timestamptz,
    version                integer NOT NULL DEFAULT 1,      -- optimistic concurrency (refresh CAS)
    created_at             timestamptz NOT NULL DEFAULT now(),
    updated_at             timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT connector_connections_pkey PRIMARY KEY (id),
    CONSTRAINT connector_connections_connector_fkey FOREIGN KEY (workspace_id, connector_id)
        REFERENCES public.connectors(workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT connector_connections_binding_chk CHECK (
        (binding_type = 'workspace' AND subject_user_id IS NULL)
        OR (binding_type = 'user' AND subject_user_id IS NOT NULL)),
    CONSTRAINT connector_connections_status_chk CHECK (
        status IN ('active', 'expired', 'error', 'revoked', 'disconnected')),
    CONSTRAINT connector_connections_auth_chk CHECK (
        auth_method IN ('api_key', 'oauth2', 'github_app'))
);

-- NULL-safe uniqueness: exactly one workspace connection per connector, and one
-- per (connector, user). Plain UNIQUE(connector_id, binding_type, subject_user_id)
-- would NOT prevent two workspace rows (subject_user_id NULL is distinct).
CREATE UNIQUE INDEX uq_conn_workspace ON public.connector_connections (connector_id)
    WHERE binding_type = 'workspace';
CREATE UNIQUE INDEX uq_conn_user ON public.connector_connections (connector_id, subject_user_id)
    WHERE binding_type = 'user';
CREATE INDEX idx_connector_connections_connector ON public.connector_connections(connector_id);
CREATE INDEX idx_connector_connections_subject ON public.connector_connections(subject_user_id);

-- connector_assignments — fine-grained authorization (P0). Controls which OAuth
-- client (agent) may use which connector + action on the broker data plane.
-- action_key NULL => all actions on the connector. The composite FK to
-- (workspace_id, connector_id) prevents cross-workspace assignment.
CREATE TABLE public.connector_assignments (
    id           uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id uuid NOT NULL,
    connector_id uuid NOT NULL,
    client_id    text NOT NULL,        -- OAuth client / agent permitted
    action_key   text,                 -- NULL => all actions on this connector
    -- input_constraints (F3): optional per-assignment predicate over action
    -- inputs, e.g. {"owner":{"equals":"acme-eng"},"repo":{"glob":"release-*"}}.
    -- Enforced after input-schema validation, before the provider call. NULL/
    -- empty = no input restriction. Bounds WHERE an action runs.
    input_constraints jsonb,
    created_by   text,
    created_at   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT connector_assignments_pkey PRIMARY KEY (id),
    CONSTRAINT connector_assignments_connector_fkey FOREIGN KEY (workspace_id, connector_id)
        REFERENCES public.connectors(workspace_id, id) ON DELETE CASCADE
);

-- Partial unique indexes: Postgres treats NULLs as distinct, so a plain UNIQUE
-- over (connector_id, client_id, action_key) would allow duplicate all-action
-- rows. Split the NULL and non-NULL cases.
CREATE UNIQUE INDEX uq_assign_all    ON public.connector_assignments (connector_id, client_id)             WHERE action_key IS NULL;
CREATE UNIQUE INDEX uq_assign_action ON public.connector_assignments (connector_id, client_id, action_key) WHERE action_key IS NOT NULL;
CREATE INDEX idx_connector_assignments_client ON public.connector_assignments(client_id);

-- connector_actions — the typed, invocable units, defined at the PROVIDER level
-- (every Slack connector exposes the same slack.postMessage). Keyed by
-- provider_key, not connector_id: with a curated catalog the actions are
-- intrinsic to the provider and identical across instances, so we avoid
-- duplicating rows per connector. Each action maps to a provider adapter that
-- fixes the HTTP method + base path (no caller-supplied URL — SSRF guard).
CREATE TABLE public.connector_actions (
    id              uuid NOT NULL DEFAULT gen_random_uuid(),
    provider_key    text NOT NULL,
    action_key      text NOT NULL,                    -- 'postMessage', 'createIssue'
    display_name    text NOT NULL DEFAULT '',
    adapter_key     text NOT NULL,                    -- adapter that implements it
    http_method     text NOT NULL,                    -- adapter-fixed; NOT caller-supplied
    input_schema    jsonb NOT NULL DEFAULT '{}'::jsonb,
    output_schema   jsonb NOT NULL DEFAULT '{}'::jsonb,
    required_scopes text[] NOT NULL DEFAULT '{}'::text[],
    created_at      timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT connector_actions_pkey PRIMARY KEY (id),
    CONSTRAINT connector_actions_provider_fkey FOREIGN KEY (provider_key)
        REFERENCES public.connector_providers(key) ON DELETE CASCADE,
    CONSTRAINT connector_actions_provider_action_key UNIQUE (provider_key, action_key)
);

CREATE INDEX idx_connector_actions_provider ON public.connector_actions(provider_key);

-- connector_oauth_states — short-lived CSRF/PKCE state for the connect-once
-- OAuth flow (P3). Created at oauth/start, consumed once at oauth/callback,
-- expires quickly. Binds the returning code to the workspace + connector +
-- binding scope so the callback can't be replayed against another connector.
CREATE TABLE public.connector_oauth_states (
    state           text NOT NULL,
    workspace_id    uuid NOT NULL,
    connector_id    uuid NOT NULL,
    provider_key    text NOT NULL,
    binding_type    text NOT NULL DEFAULT 'workspace',  -- 'workspace' | 'user'
    subject_user_id text,                                -- for user-scope connect (P4)
    code_verifier   text NOT NULL,                       -- PKCE
    redirect_after  text,                                -- UI return URL
    created_by      text,
    expires_at      timestamptz NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT connector_oauth_states_pkey PRIMARY KEY (state)
);

CREATE INDEX idx_connector_oauth_states_expires ON public.connector_oauth_states(expires_at);

-- connector_action_audit — the durable "who did what, on whose behalf, with
-- which token" record for every broker action (allow AND deny). This is the
-- action-outcome accountability a token vault cannot produce: principal (sub),
-- actor (the agent/on-behalf-of client), token family+jti, connector+action,
-- outcome, and latency. Never stores secrets or the token itself.
CREATE TABLE public.connector_action_audit (
    id              uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id    uuid NOT NULL,
    connector_id    uuid,
    action_key      text NOT NULL,
    -- F8 — four orthogonal outcome fields (was one overloaded outcome+status):
    --  authz_outcome:   did the broker permit the attempt.       allow | deny
    --  broker_status:   broker-side HTTP (200, or 403/404/424 on deny-before-call).
    --  provider_status: real upstream HTTP; NULL when the broker denied first.
    --  action_outcome:  success | provider_error | policy_deny.
    authz_outcome   text NOT NULL,               -- allow | deny
    broker_status   int,
    provider_status int,
    action_outcome  text,                        -- success | provider_error | policy_deny
    deny_reason     text,
    subject_type    text,                        -- 'user' | 'service_account'
    subject_id      uuid,                        -- the principal (sub) — who
    actor_client_id text,                        -- the acting agent (act) — on behalf of
    actor_spiffe_id text,
    owner_email     text,                        -- accountable human (D1: owner always)
    owner_team      text,
    token_family    text,                        -- m2m | xaa | ciba — which token
    token_jti       text,
    latency_ms      bigint,
    created_at      timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT connector_action_audit_pkey PRIMARY KEY (id)
);

CREATE INDEX idx_connector_action_audit_ws ON public.connector_action_audit(workspace_id);
CREATE INDEX idx_connector_action_audit_connector ON public.connector_action_audit(connector_id, created_at DESC);

-- connector_provider_apps — per-workspace OAuth application credentials for a
-- provider (AuthSec's registered app AT the provider, e.g. a workspace's own
-- GitHub OAuth app). client_id + redirect_uri are non-secret and live here; the
-- client_secret lives in Vault at vault_path. Resolution order in the connect
-- flow: this row for (workspace, provider) first, else the global env vars
-- (CONNECTOR_OAUTH_<P>_CLIENT_ID/_SECRET/_REDIRECT_URI). Lets each workspace
-- bring its own OAuth app instead of a single deployment-wide one.
CREATE TABLE public.connector_provider_apps (
    id            uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id  uuid NOT NULL,
    provider_key  text NOT NULL,
    -- app_kind distinguishes an OAuth app (code-exchange, has redirect_uri +
    -- client secret) from a GitHub-App-style bot install (JWT-signed
    -- installation tokens, has github_app_id + private key, no redirect).
    app_kind      text NOT NULL DEFAULT 'oauth2',   -- 'oauth2' | 'github_app'
    client_id     text NOT NULL DEFAULT '',         -- OAuth client_id (oauth2)
    redirect_uri  text NOT NULL DEFAULT '',         -- OAuth redirect (oauth2)
    github_app_id text NOT NULL DEFAULT '',         -- numeric App ID (github_app)
    vault_path    text NOT NULL,                    -- Vault: client_secret (oauth2) OR private key PEM (github_app)
    created_by    text,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT connector_provider_apps_pkey PRIMARY KEY (id),
    CONSTRAINT connector_provider_apps_ws_provider_key UNIQUE (workspace_id, provider_key)
);

-- Seed the curated OAuth provider catalog. All connect via OAuth 2.0. Slack and
-- GitHub carry the first typed actions (vertical slice); the rest are catalog
-- rows their adapters/actions clone the pattern onto.
INSERT INTO public.connector_providers
    (key, display_name, supported_auth_methods, oauth_authorize_url, oauth_token_url, oauth_scopes_supported, oauth_default_scopes)
VALUES
    ('slack',   'Slack',   '{oauth2}'::text[],
        'https://slack.com/oauth/v2/authorize', 'https://slack.com/api/oauth.v2.access',
        '{chat:write,channels:read,channels:history}'::text[], '{chat:write}'::text[]),
    ('github',  'GitHub',  '{oauth2}'::text[],
        'https://github.com/login/oauth/authorize', 'https://github.com/login/oauth/access_token',
        '{repo,read:org}'::text[], '{repo}'::text[]),
    ('google',  'Google',  '{oauth2}'::text[],
        'https://accounts.google.com/o/oauth2/v2/auth', 'https://oauth2.googleapis.com/token',
        '{https://www.googleapis.com/auth/gmail.send,https://www.googleapis.com/auth/calendar,https://www.googleapis.com/auth/drive,https://www.googleapis.com/auth/analytics.readonly}'::text[],
        '{}'::text[]),
    ('hubspot', 'HubSpot', '{oauth2}'::text[],
        'https://app.hubspot.com/oauth/authorize', 'https://api.hubapi.com/oauth/v1/token',
        '{crm.objects.contacts.read,crm.objects.contacts.write,crm.objects.deals.write}'::text[], '{}'::text[]),
    ('notion',  'Notion',  '{oauth2}'::text[],
        'https://api.notion.com/v1/oauth/authorize', 'https://api.notion.com/v1/oauth/token',
        '{}'::text[], '{}'::text[]),
    ('jira',    'Jira',    '{oauth2}'::text[],
        'https://auth.atlassian.com/authorize', 'https://auth.atlassian.com/oauth/token',
        '{read:jira-work,write:jira-work,offline_access}'::text[], '{read:jira-work,write:jira-work}'::text[])
ON CONFLICT (key) DO NOTHING;

-- Seed the first typed actions (vertical slice: Slack + GitHub). Each maps to a
-- provider adapter with a fixed HTTP method; input_schema is the typed contract
-- the agent fills. Other providers' actions clone this pattern.
INSERT INTO public.connector_actions
    (provider_key, action_key, display_name, adapter_key, http_method, input_schema, required_scopes)
VALUES
    ('slack', 'postMessage', 'Post a Slack message', 'slack', 'POST',
        '{"type":"object","required":["channel","text"],"properties":{"channel":{"type":"string"},"text":{"type":"string"}}}'::jsonb,
        '{chat:write}'::text[]),
    ('github', 'createIssue', 'Create a GitHub issue', 'github', 'POST',
        '{"type":"object","required":["owner","repo","title"],"properties":{"owner":{"type":"string"},"repo":{"type":"string"},"title":{"type":"string"},"body":{"type":"string"}}}'::jsonb,
        '{repo}'::text[]),
    ('github', 'listCommits', 'List recent commits', 'github', 'GET',
        '{"type":"object","required":["owner","repo"],"properties":{"owner":{"type":"string"},"repo":{"type":"string"},"per_page":{"type":"integer","minimum":1,"maximum":50,"description":"defaults to 10"}}}'::jsonb,
        '{repo}'::text[])
ON CONFLICT (provider_key, action_key) DO NOTHING;

-- Connector RBAC permissions — GLOBAL (workspace_id IS NULL) so they apply in
-- every workspace. hasDBPermission / the scope resolver match a permission when
-- p.workspace_id = caller_workspace OR p.workspace_id IS NULL, so a global
-- permission is the correct model for a platform-wide capability. Admins grant
-- the matching role to users per workspace via normal RBAC; a user holding a
-- role bound to these permissions can use connectors.
-- ON CONFLICT targets the partial unique index for NULL-workspace rows.
INSERT INTO public.permissions (id, workspace_id, resource, action, description, full_permission_string, created_at)
VALUES
    (gen_random_uuid(), NULL, 'connector', 'create',  'Create a connector',                  'connector:create',  NOW()),
    (gen_random_uuid(), NULL, 'connector', 'read',    'Read connectors',                     'connector:read',    NOW()),
    (gen_random_uuid(), NULL, 'connector', 'update',  'Update a connector',                  'connector:update',  NOW()),
    (gen_random_uuid(), NULL, 'connector', 'delete',  'Delete a connector',                  'connector:delete',  NOW()),
    (gen_random_uuid(), NULL, 'connector', 'config',  'Read connector config (non-secret)',  'connector:config',  NOW()),
    (gen_random_uuid(), NULL, 'connector', 'assign',  'Manage connector assignments',        'connector:assign',  NOW()),
    (gen_random_uuid(), NULL, 'connector', 'execute', 'Execute a connector action (broker)', 'connector:execute', NOW())
ON CONFLICT (resource, action) WHERE workspace_id IS NULL DO NOTHING;

-- Agent Discovery (IGA) ---------------------------------------------------
-- A quarantine-first inventory of every AI agent running in a workspace's
-- estate, including ones nobody registered. A sighting NEVER grants access: it
-- only makes an agent visible, which is what makes it safe to run discovery
-- against production before anything is provisioned or enforced. An agent
-- becomes a governed principal only when a human claims it (linking it to an
-- mcp_oauth_clients identity and an accountable owner) -- otherwise an admin
-- quarantines it.

-- discovery_sources -- a connector that produces sightings, whether an admin
-- configured it in the console or an agent registered itself.
--
-- kind: k8s_webhook and repo_scan are the active channels; aws/azure/gcp/
--   vm_sensor are designed but deferred and need no schema change to enable.
-- config: non-secret connector settings. Secrets belong in Vault, not here.
--
-- SELF-REGISTRATION. One control plane serves discovery agents in many clusters,
-- so it needs a first-class record of each one -- otherwise cluster identity
-- lives only inside sighting metadata and there is no way to list connected
-- clusters, see their agent versions, or tell a live agent from one that stopped
-- reporting last week. A self-registering agent upserts its own row here on
-- startup, heartbeats into last_heartbeat_at, and receives this row's id back so
-- every sighting it reports carries a real discovery_source_id.
--
-- instance_id is the stable key the agent asserts. For the Kubernetes connector
-- it derives from cluster.name, which is ALREADY part of every agent
-- fingerprint -- so renaming a cluster re-mints the connector row at exactly the
-- moment it re-mints the agent rows. Keying on display_name would instead break
-- the first time an admin renamed the connector in the console.
CREATE TABLE public.discovery_sources (
    id           uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id uuid NOT NULL,
    kind         text NOT NULL,
    display_name text NOT NULL,
    config       jsonb NOT NULL DEFAULT '{}'::jsonb,
    enabled      boolean NOT NULL DEFAULT true,
    last_sync_at timestamptz,
    last_status  text NOT NULL DEFAULT '',
    last_error   text NOT NULL DEFAULT '',
    -- self-registration / liveness ('' for admin-configured connectors)
    instance_id       text NOT NULL DEFAULT '',
    cluster_name      text NOT NULL DEFAULT '',
    -- Corroborating fact, never a key: the kube-system namespace UID, immutable
    -- per cluster. Lets the control plane spot two DIFFERENT clusters installed
    -- with the same cluster.name (same instance_id, but the uid changed). Empty
    -- when the agent lacks RBAC to read it, which is the default.
    cluster_uid       text NOT NULL DEFAULT '',
    agent_version     text NOT NULL DEFAULT '',
    last_heartbeat_at timestamptz,
    -- Separates a machine-owned row (runtime fields overwritten by every
    -- heartbeat) from an admin-configured one.
    self_registered   boolean NOT NULL DEFAULT false,
    -- Last reported runtime snapshot: pod/node identity, resolved config,
    -- counters. Observability only -- no decision reads it, so it stays
    -- schemaless on purpose.
    runtime           jsonb NOT NULL DEFAULT '{}'::jsonb,
    -- Actuation credential. Only a HASH is stored: a leaked backup must not yield a
    -- working credential. The token identifies WHICH connector is calling, so an agent
    -- never asserts its own cluster.
    actuation_token_hash text NOT NULL DEFAULT '',
    actuation_enabled_at timestamptz,
    -- What this cluster reports it is ENFORCING. Observations, not configuration:
    -- the control plane cannot push a mode (EN-0, it never calls in), so these are
    -- what the agent said on its last plan poll. '' means it has never reported --
    -- distinct from 'observe', which is a live agent deliberately enforcing nothing.
    enforcement_mode          text NOT NULL DEFAULT '',
    -- The plan version actually in force in the cluster. The gap between this and
    -- the latest row in enforcement_plans IS the enforcement gap.
    enforced_plan_version     bigint,
    enforced_plan_at          timestamptz,
    -- Cumulative since the agent PROCESS started, so it resets on restart. A rate
    -- and a liveness signal, never an all-time total.
    enforcement_denials_total bigint NOT NULL DEFAULT 0,
    -- Whether this cluster's agent says it can EVICT. A separate switch from the
    -- mode above (EN-5): deny without evict leaves the agent running, evict without
    -- deny recreates it in seconds, and they carry different risk, so an operator
    -- can run eviction for a week before anything sits in the request path.
    --
    -- Reported, never pushed. The control plane only queues an eviction for a
    -- connector that said it can carry one out, so an install without the switch
    -- never accumulates instructions nobody will execute.
    enforcement_evict boolean NOT NULL DEFAULT false,
    -- And whether it can DELETE a workload outright. Separate from evict for the
    -- same reason evict is separate from deny: destroying what a customer created
    -- is categorically larger than stopping it, and no switch should imply another.
    enforcement_delete boolean NOT NULL DEFAULT false,
    -- And whether it may OVERRIDE a PodDisruptionBudget. Separate from delete on
    -- purpose: an operator may well permit deleting a workload while never
    -- permitting a budget the cluster owner declared to be overruled.
    enforcement_force_evict boolean NOT NULL DEFAULT false,
    created_by   text NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT discovery_sources_pkey PRIMARY KEY (id),
    CONSTRAINT discovery_sources_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT discovery_sources_kind_chk CHECK (
        kind IN ('k8s_webhook', 'aws', 'azure', 'gcp', 'vm_sensor', 'repo_scan')),
    CONSTRAINT discovery_sources_enf_mode_chk CHECK (
        enforcement_mode IN ('', 'observe', 'evict', 'deny')),
    CONSTRAINT discovery_sources_workspace_kind_name_key UNIQUE (workspace_id, kind, display_name)
);

CREATE INDEX idx_discovery_sources_workspace ON public.discovery_sources(workspace_id);

-- The self-registration upsert target. PARTIAL so it constrains only
-- self-registered rows: admin-created connectors keep instance_id='' and any
-- number of them may coexist, which a plain UNIQUE would forbid.
CREATE UNIQUE INDEX discovery_sources_instance_key
    ON public.discovery_sources(workspace_id, kind, instance_id)
    WHERE instance_id <> '';

-- The console's "which clusters are behind?" query. Partial: a connector that has
-- never reported is a different problem with a different answer, and does not
-- belong in the same scan as one that is enforcing a stale plan.
CREATE INDEX idx_discovery_sources_enforcing
    ON public.discovery_sources(workspace_id, enforced_plan_at DESC)
    WHERE enforcement_mode <> '';

-- Answers "which clusters are reporting right now?" without a full scan.
CREATE INDEX idx_discovery_sources_heartbeat
    ON public.discovery_sources(workspace_id, last_heartbeat_at DESC);

-- discovered_agents -- one row per distinct agent sighting, keyed by a stable
-- fingerprint. UNIQUE(workspace_id, source, fingerprint) is what makes a
-- repeated sighting an upsert (a last_seen_at / sighting_count bump) instead of
-- a duplicate row -- the connector can re-report freely and idempotently.
--
-- status moves forward only (unregistered -> registered | quarantined |
--   ignored); it never returns to unregistered. 'ignored' is the "keep the row
--   but stop surfacing it" state, so there is no soft-delete column here.
-- runtime_status is a SEPARATE, orthogonal axis and must stay that way. `status`
--   is what a human DECIDED; runtime_status is what we OBSERVED (running |
--   stopped | gone | unknown), it is machine-written, and it moves both ways. An
--   agent that was claimed and later deleted must stay `registered` -- the audit
--   trail is the entire point -- while its runtime_status becomes `gone`.
--   Collapsing the two would force a choice between losing the governance
--   decision and lying about whether the workload is running.
-- deployment_origin: a manually run agent (a developer's script with no
--   pipeline behind it) is the higher-risk, harder-to-attribute case, since its
--   permissions are typically whatever the developer's own credentials allow --
--   so the Unregistered Agents report surfaces manual first. It is a heuristic;
--   an admin correction is audited like any other decision.
-- archetype: '' until known. Autonomous agents hold their own authority;
--   user-delegated agents borrow a scoped slice of a user's.
CREATE TABLE public.discovered_agents (
    id                  uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id        uuid NOT NULL,
    source              text NOT NULL,
    discovery_source_id uuid,
    fingerprint         text NOT NULL,
    display_name        text NOT NULL DEFAULT '',
    metadata            jsonb NOT NULL DEFAULT '{}'::jsonb,
    deployment_origin   text NOT NULL DEFAULT 'unknown',
    archetype           text NOT NULL DEFAULT '',
    -- the governed identity this sighting was claimed into
    matched_client_id   uuid,
    -- the accountable human; mandatory to register (see registered_chk)
    owner_user_id       uuid,
    status              text NOT NULL DEFAULT 'unregistered',
    claimed_by          uuid,
    claimed_at          timestamptz,
    quarantined_by      uuid,
    quarantined_at      timestamptz,
    quarantine_reason   text NOT NULL DEFAULT '',
    first_seen_at       timestamptz NOT NULL DEFAULT now(),
    last_seen_at        timestamptz NOT NULL DEFAULT now(),
    sighting_count      integer NOT NULL DEFAULT 1,
    -- observed runtime lifecycle (see the runtime_status note in the header)
    runtime_status      text NOT NULL DEFAULT 'unknown',
    -- Why runtime_status holds its value, in the agent's words ("deleted by
    -- alice@corp via Deployment DELETE"). Shown verbatim; a reviewer should never
    -- have to guess how we concluded an agent was gone.
    runtime_reason      text NOT NULL DEFAULT '',
    -- Observation time of the event that last set runtime_status -- NOT receive
    -- time. This is the monotonic guard: a sighting delayed in a retry queue must
    -- not resurrect an agent deleted after it was enqueued, so a transition
    -- applies only when its observed_at is at least as recent as this value.
    runtime_observed_at timestamptz,
    terminated_at       timestamptz,
    -- The principal the API SERVER attributed the DELETE to. The answer to "who
    -- destroyed this agent", and available only from admission: a resync can
    -- prove absence but can never attribute it.
    terminated_by       text NOT NULL DEFAULT '',
    -- Whether the quarantine DECISION has actually been enforced in the cluster. The
    -- same decision-versus-observation split as status vs runtime_status: an admin needs
    -- to know "I quarantined it" from "it is actually blocked".
    quarantine_enforced_at       timestamptz,
    quarantine_enforcement_error text NOT NULL DEFAULT '',
    -- When the quarantine was LIFTED. quarantined_at/by/reason deliberately survive a
    -- release as the record that it happened, so this is what separates a live
    -- quarantine from a historical one.
    quarantine_released_at timestamptz,
    quarantine_released_by uuid,
    -- The workload identity actually observed running. When it disagrees with the
    -- provisioned anchor, the entitlement is bound to an identity the workload lacks.
    observed_service_account text NOT NULL DEFAULT '',
    identity_verified_at     timestamptz,
    created_by          text NOT NULL DEFAULT '',
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    evidence_mode            text NOT NULL DEFAULT 'observed',
    last_observed_running_at timestamptz,

    CONSTRAINT discovered_agents_pkey PRIMARY KEY (id),
    CONSTRAINT discovered_agents_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    -- A single-column FK (not the composite (workspace_id, id) pattern used by
    -- connector children) because an agent must OUTLIVE its source: deleting a
    -- connector nulls the pointer and keeps the inventory row. A composite FK
    -- cannot ON DELETE SET NULL without nulling the NOT NULL workspace_id. The
    -- service only ever resolves a source inside the caller's workspace.
    CONSTRAINT discovered_agents_source_id_fkey FOREIGN KEY (discovery_source_id)
        REFERENCES public.discovery_sources(id) ON DELETE SET NULL,
    CONSTRAINT discovered_agents_matched_client_fkey FOREIGN KEY (matched_client_id)
        REFERENCES public.mcp_oauth_clients(id) ON DELETE SET NULL,
    CONSTRAINT discovered_agents_owner_fkey FOREIGN KEY (owner_user_id)
        REFERENCES public.users(id) ON DELETE SET NULL,
    CONSTRAINT discovered_agents_source_chk CHECK (
        source IN ('k8s_webhook', 'aws', 'azure', 'gcp', 'vm_sensor', 'repo_scan')),
    CONSTRAINT discovered_agents_origin_chk CHECK (
        deployment_origin IN ('manual', 'automated', 'unknown')),
    CONSTRAINT discovered_agents_status_chk CHECK (
        status IN ('unregistered', 'registered', 'quarantined', 'ignored')),
    CONSTRAINT discovered_agents_archetype_chk CHECK (
        archetype IN ('', 'autonomous', 'user_delegated', 'hybrid')),
    CONSTRAINT discovered_agents_runtime_status_chk CHECK (
        runtime_status IN ('running', 'stopped', 'gone', 'unknown')),
    -- Registered means claimed: a governed principal always has both an identity
    -- to trace tokens to and an accountable human owner. Enforced in the DB so
    -- no code path can produce an unowned registered agent.
    CONSTRAINT discovered_agents_registered_chk CHECK (
        status <> 'registered'
        OR (matched_client_id IS NOT NULL AND owner_user_id IS NOT NULL)),
    -- Evidence semantics (mirrors 014_discovery_evidence_semantics.sql).
    --
    -- HOW we know an agent exists, kept separate from WHETHER we saw it run. A
    -- GitHub workflow file is a DECLARATION: it might run tonight, or be dead code
    -- from eighteen months ago. Writing it into a table that means "running",
    -- stamped with a last_seen of two minutes ago, makes the product assert
    -- something it cannot support.
    --
    -- last_observed_running_at is NULL for a declared row, and that NULL is the
    -- correct permanent answer rather than missing data. Any UI implying liveness
    -- must read it and never last_seen_at.
    CONSTRAINT discovered_agents_evidence_mode_check CHECK (
        evidence_mode IN ('observed', 'declared', 'inferred')),
    CONSTRAINT discovered_agents_declared_never_running_check CHECK (
        evidence_mode <> 'declared' OR last_observed_running_at IS NULL),
    CONSTRAINT discovered_agents_declared_never_automated_check CHECK (
        evidence_mode <> 'declared' OR deployment_origin <> 'automated'),
    CONSTRAINT discovered_agents_fingerprint_key UNIQUE (workspace_id, source, fingerprint)
);

CREATE INDEX idx_discovered_agents_workspace_status_origin
    ON public.discovered_agents(workspace_id, status, deployment_origin);
CREATE INDEX idx_discovered_agents_last_seen ON public.discovered_agents(last_seen_at);
-- The "show me agents that vanished" / "show me live agents" reports.
CREATE INDEX idx_discovered_agents_runtime
    ON public.discovered_agents(workspace_id, runtime_status);

-- discovered_agent_events -- the lifecycle trail behind runtime_status.
--
-- Append-only. The inventory row carries only the CURRENT runtime state; this is
-- the history, which is what makes "when and how was this agent destroyed"
-- answerable after the fact rather than merely "it is gone now".
--
-- Kept separate from audit_events deliberately: these are MACHINE observations of
-- third-party workloads, not administrator actions on AuthSec objects. They carry
-- no acting AuthSec user, they are far higher volume, and they are safe to prune
-- on a shorter retention -- all of which would be wrong for the admin audit log.
--
-- discovered_agent_id is nullable because an event can legitimately arrive for a
-- fingerprint we hold no sighting for: an agent created and destroyed between two
-- resyncs, or deleted while the reporting queue was backed up. Dropping such an
-- event would discard the only evidence that agent ever existed.
CREATE TABLE public.discovered_agent_events (
    id                  uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id        uuid NOT NULL,
    discovered_agent_id uuid,
    discovery_source_id uuid,
    source              text NOT NULL,
    fingerprint         text NOT NULL,
    event               text NOT NULL,
    -- The runtime_status this event asserted, or '' for a purely informational
    -- event such as a controller-owned pod being rescheduled.
    runtime_status      text NOT NULL DEFAULT '',
    reason              text NOT NULL DEFAULT '',
    actor               text NOT NULL DEFAULT '',
    -- 'admission' | 'resync' | 'control_plane'. An admission event carries a
    -- trustworthy actor; a resync event never can.
    channel             text NOT NULL DEFAULT '',
    cluster_name        text NOT NULL DEFAULT '',
    metadata            jsonb NOT NULL DEFAULT '{}'::jsonb,
    observed_at         timestamptz NOT NULL DEFAULT now(),
    created_at          timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT discovered_agent_events_pkey PRIMARY KEY (id),
    CONSTRAINT discovered_agent_events_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT discovered_agent_events_agent_fkey FOREIGN KEY (discovered_agent_id)
        REFERENCES public.discovered_agents(id) ON DELETE SET NULL,
    CONSTRAINT discovered_agent_events_source_id_fkey FOREIGN KEY (discovery_source_id)
        REFERENCES public.discovery_sources(id) ON DELETE SET NULL,
    CONSTRAINT discovered_agent_events_event_chk CHECK (
        event IN ('observed', 'deleted', 'pod_terminated', 'absent', 'reappeared')),
    CONSTRAINT discovered_agent_events_runtime_chk CHECK (
        runtime_status IN ('', 'running', 'stopped', 'gone', 'unknown'))
);

CREATE INDEX idx_discovered_agent_events_agent
    ON public.discovered_agent_events(discovered_agent_id, observed_at DESC);
CREATE INDEX idx_discovered_agent_events_ws_fp
    ON public.discovered_agent_events(workspace_id, source, fingerprint, observed_at DESC);

-- Discovery RBAC permissions -- GLOBAL (workspace_id IS NULL) so they apply in
-- every workspace, exactly like the connector:* permissions above. Admins grant
-- the matching role per workspace via normal RBAC. discovery:report is split out
-- from the rest so a connector's service account can report sightings without
-- holding any authority to claim or quarantine.
INSERT INTO public.permissions (id, workspace_id, resource, action, description, full_permission_string, created_at)
VALUES
    (gen_random_uuid(), NULL, 'discovery', 'report',     'Report an agent sighting',            'discovery:report',     NOW()),
    (gen_random_uuid(), NULL, 'discovery', 'read',       'Read the discovered-agent inventory', 'discovery:read',       NOW()),
    (gen_random_uuid(), NULL, 'discovery', 'claim',      'Claim an agent into an identity',     'discovery:claim',      NOW()),
    (gen_random_uuid(), NULL, 'discovery', 'quarantine', 'Quarantine a discovered agent',       'discovery:quarantine', NOW()),
    (gen_random_uuid(), NULL, 'discovery', 'admin',      'Manage discovery sources',            'discovery:admin',      NOW())
ON CONFLICT (resource, action) WHERE workspace_id IS NULL DO NOTHING;

-- =========================================================================
-- Agentic IGA — canonical model and evidence layer
-- =========================================================================
-- Implements the persistence contract in the GitHub Discovery Integration
-- specification (section 11.4). The GitHub Integration is the first consumer,
-- but nothing below is GitHub-specific: provider payloads live only in
-- iga_source_objects / iga_observations, never in a canonical table.
--
-- NAMING. The specification assumes an isolated IGA database, where these
-- tables would simply be called integrations, agents, observations and so on.
-- This deployment shares the AuthSec database, where `credentials` already
-- exists (WebAuthn) and `agents` / `resources` / `observations` are generic
-- enough to collide later. Every table is therefore prefixed `iga_`. Semantics
-- are unchanged; only the physical names differ.
--
-- THE CENTRAL IDEA. Evidence is preserved before it is interpreted:
--
--   source object  ->  observation  ->  candidate  ->  canonical object
--   (what GitHub     (a versioned     (a proposal    (agent, identity,
--    showed us)       fact + its       a human or     resource, edge)
--                     provenance)      rule makes)
--
-- Canonical rows never replace observations; iga_observation_links records
-- which observations support, contradict or previously supported each value.
-- That is what lets every displayed fact be drilled back to its evidence, and
-- what keeps "we did not look" distinct from "there is nothing there."
--
-- INVARIANTS ENFORCED IN THE DATABASE (spec 11.4.1):
--   * every tenant-owned row carries workspace_id NOT NULL
--   * every foreign key between tenant-owned tables is COMPOSITE and carries
--     workspace_id, so an object id from workspace A cannot bind to a row in
--     workspace B even if the id is valid
--   * a verified provider installation has exactly one active owner, enforced
--     by a uniqueness constraint that deliberately EXCLUDES workspace_id
--   * no secret material: only secret_ref plus non-secret key metadata
--   * coverage is stored per scope and object class and is never averaged
-- =========================================================================

-- ------------------------------------------------------------------ --
-- 1. Integration control plane                                        --
-- ------------------------------------------------------------------ --

-- iga_integrations — one verified binding between an AuthSec workspace and a
-- provider installation. requested_permissions and granted_permissions are
-- stored separately and never merged: the difference between what we asked for
-- and what we actually got is the honest basis for every coverage claim.
CREATE TABLE public.iga_integrations (
    id                    uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id          uuid NOT NULL,
    provider              text NOT NULL,
    -- provider_host distinguishes github.com from a GHES hostname; it is part
    -- of the installation's global identity.
    provider_host         text NOT NULL,
    -- The AuthSec-side App registration this installation belongs to.
    app_registration_id   text NOT NULL,
    installation_id       text,
    account_native_id     text,
    capability_profile    jsonb NOT NULL DEFAULT '{}'::jsonb,
    requested_permissions jsonb NOT NULL DEFAULT '{}'::jsonb,
    granted_permissions   jsonb NOT NULL DEFAULT '{}'::jsonb,
    status                text NOT NULL DEFAULT 'pending',
    -- Pointer into the approved secrets store. The App private key and any
    -- token material never touch this database.
    secret_ref            text NOT NULL DEFAULT '',
    -- NULL until the installation has been proven to belong to the
    -- authenticated provider administrator. A setup-URL installation_id is
    -- attacker-controllable, so it is untrusted until this is set.
    verified_at           timestamptz,
    -- One-time state for the install/authorize round trip. It is what ties the
    -- provider's callback back to the request WE started, so a callback that
    -- did not originate here cannot activate an integration.
    authorization_state      text,
    authorization_expires_at timestamptz,
    version               bigint NOT NULL DEFAULT 1,
    created_by            text NOT NULL DEFAULT '',
    created_at            timestamptz NOT NULL DEFAULT now(),
    updated_at            timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT iga_integrations_pkey PRIMARY KEY (id),
    CONSTRAINT iga_integrations_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT iga_integrations_status_chk CHECK (
        status IN ('pending', 'active', 'degraded', 'disconnected', 'revoked')),
    -- Composite-FK target: children reference (workspace_id, id) as a pair.
    CONSTRAINT iga_integrations_workspace_id_key UNIQUE (workspace_id, id)
);

-- The cross-workspace rebinding guard. workspace_id is deliberately ABSENT
-- from this index: that is the entire point. Two workspaces cannot both hold a
-- verified binding to the same provider installation, so an installation
-- cannot be silently moved or duplicated into another tenant. Partial on
-- verified_at so abandoned half-finished authorizations do not block a retry.
CREATE UNIQUE INDEX uq_iga_integrations_verified_installation
    ON public.iga_integrations (provider_host, app_registration_id, installation_id)
    WHERE verified_at IS NOT NULL AND installation_id IS NOT NULL;

CREATE INDEX idx_iga_integrations_workspace_status
    ON public.iga_integrations (workspace_id, status);

-- The state must be globally unique and single-use: the callback arrives
-- unauthenticated, so the state is the only thing proving provenance.
CREATE UNIQUE INDEX uq_iga_integrations_auth_state
    ON public.iga_integrations (authorization_state)
    WHERE authorization_state IS NOT NULL;

-- iga_integration_scopes — the estate the customer actually selected. A scope
-- stays on the books even when excluded or denied, because "you did not select
-- this" and "we could not read this" are different answers and neither is zero.
CREATE TABLE public.iga_integration_scopes (
    id                    uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id          uuid NOT NULL,
    integration_id        uuid NOT NULL,
    estate_scope_id       uuid,
    native_scope_kind     text NOT NULL,
    native_scope_id       text NOT NULL,
    selection_state       text NOT NULL DEFAULT 'selected',
    filters               jsonb NOT NULL DEFAULT '{}'::jsonb,
    effective_permissions jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at            timestamptz NOT NULL DEFAULT now(),
    updated_at            timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT iga_integration_scopes_pkey PRIMARY KEY (id),
    CONSTRAINT iga_integration_scopes_integration_fkey
        FOREIGN KEY (workspace_id, integration_id)
        REFERENCES public.iga_integrations (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT iga_integration_scopes_selection_chk CHECK (
        selection_state IN ('selected', 'excluded', 'denied', 'unknown')),
    CONSTRAINT iga_integration_scopes_native_key
        UNIQUE (workspace_id, integration_id, native_scope_kind, native_scope_id),
    CONSTRAINT iga_integration_scopes_workspace_id_key UNIQUE (workspace_id, id)
);

-- ------------------------------------------------------------------ --
-- 2. Scans, coverage and durable ingress                              --
-- ------------------------------------------------------------------ --

-- iga_scan_runs — one enumeration attempt. A generation becomes authoritative
-- ONLY on successful completion (see the CHECK): an interrupted scan must
-- never be allowed to prove that something was deleted.
CREATE TABLE public.iga_scan_runs (
    id                  uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id        uuid NOT NULL,
    integration_id      uuid NOT NULL,
    mode                text NOT NULL,
    generation          bigint NOT NULL,
    status              text NOT NULL DEFAULT 'pending',
    requested_by        text NOT NULL DEFAULT '',
    normalizer_version  text NOT NULL DEFAULT '',
    rule_catalog_version text NOT NULL DEFAULT '',
    started_at          timestamptz,
    completed_at        timestamptz,
    counters            jsonb NOT NULL DEFAULT '{}'::jsonb,
    failure_code        text NOT NULL DEFAULT '',
    -- Set in the same transaction that publishes coverage; see 11.4.4.
    is_authoritative    boolean NOT NULL DEFAULT false,
    created_at          timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT iga_scan_runs_pkey PRIMARY KEY (id),
    CONSTRAINT iga_scan_runs_integration_fkey
        FOREIGN KEY (workspace_id, integration_id)
        REFERENCES public.iga_integrations (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT iga_scan_runs_mode_chk CHECK (mode IN ('full', 'incremental', 'targeted')),
    CONSTRAINT iga_scan_runs_status_chk CHECK (
        status IN ('pending', 'running', 'succeeded', 'failed', 'cancelled')),
    -- The deletion-safety rule, expressed as a constraint rather than a
    -- convention: only a succeeded run may be authoritative.
    CONSTRAINT iga_scan_runs_authoritative_chk CHECK (
        is_authoritative = false OR status = 'succeeded'),
    CONSTRAINT iga_scan_runs_workspace_id_key UNIQUE (workspace_id, id)
);

CREATE INDEX idx_iga_scan_runs_workspace_integration
    ON public.iga_scan_runs (workspace_id, integration_id, created_at DESC);

-- iga_scan_checkpoints — resumable cursors. A worker that dies mid-scan leaves
-- a reclaimable lease and a cursor to resume from, so a restart never rescans
-- from zero and never silently skips a partition.
CREATE TABLE public.iga_scan_checkpoints (
    workspace_id  uuid NOT NULL,
    scan_run_id   uuid NOT NULL,
    object_class  text NOT NULL,
    partition_key text NOT NULL,
    cursor        text NOT NULL DEFAULT '',
    watermark     timestamptz,
    lease_owner   text,
    leased_until  timestamptz,
    attempt_count integer NOT NULL DEFAULT 0,
    updated_at    timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT iga_scan_checkpoints_pkey
        PRIMARY KEY (workspace_id, scan_run_id, object_class, partition_key),
    CONSTRAINT iga_scan_checkpoints_run_fkey
        FOREIGN KEY (workspace_id, scan_run_id)
        REFERENCES public.iga_scan_runs (workspace_id, id) ON DELETE CASCADE
);

-- iga_coverage_states — what could actually be inspected, per scope and per
-- object class. Deliberately has NO percentage column: averaging these states
-- into one reassuring number is the exact failure this table exists to prevent.
-- 'unknown' must never render as zero.
CREATE TABLE public.iga_coverage_states (
    id                    uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id          uuid NOT NULL,
    integration_id        uuid NOT NULL,
    integration_scope_id  uuid NOT NULL,
    object_class          text NOT NULL,
    state                 text NOT NULL DEFAULT 'unknown',
    reason_code           text NOT NULL DEFAULT '',
    last_success_at       timestamptz,
    last_attempt_at       timestamptz,
    watermark             timestamptz,
    inspected_count       bigint NOT NULL DEFAULT 0,
    denied_count          bigint NOT NULL DEFAULT 0,
    updated_at            timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT iga_coverage_states_pkey PRIMARY KEY (id),
    CONSTRAINT iga_coverage_states_scope_fkey
        FOREIGN KEY (workspace_id, integration_scope_id)
        REFERENCES public.iga_integration_scopes (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT iga_coverage_states_integration_fkey
        FOREIGN KEY (workspace_id, integration_id)
        REFERENCES public.iga_integrations (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT iga_coverage_states_state_chk CHECK (state IN (
        'complete_for_selected_scope',
        'partial',
        'unknown',
        'not_configured',
        'unsupported',
        'failed',
        'stale')),
    CONSTRAINT iga_coverage_states_key
        UNIQUE (workspace_id, integration_id, integration_scope_id, object_class)
);

CREATE INDEX idx_iga_coverage_states_workspace_class
    ON public.iga_coverage_states (workspace_id, object_class, state);

-- iga_webhook_deliveries — the provider ingress ledger.
--
-- workspace_id is NULLABLE here, unlike every other IGA table, and the reason
-- matters: a delivery is recorded at the moment it arrives, BEFORE the
-- App/installation binding has been resolved server-side. The payload's own
-- installation_id is never sufficient to establish a workspace, so there is
-- genuinely nothing trustworthy to write until resolution succeeds. It is
-- backfilled once the binding is known.
--
-- Uniqueness is (app_registration_id, delivery_id): redelivery of the same
-- event returns the previously committed acceptance and produces no second
-- canonical effect.
CREATE TABLE public.iga_webhook_deliveries (
    id                    uuid NOT NULL DEFAULT gen_random_uuid(),
    app_registration_id   text NOT NULL,
    delivery_id           text NOT NULL,
    workspace_id          uuid,
    integration_id        uuid,
    event_type            text NOT NULL DEFAULT '',
    action                text NOT NULL DEFAULT '',
    body_hash             text NOT NULL DEFAULT '',
    received_at           timestamptz NOT NULL DEFAULT now(),
    -- NULL means the signature was not verified. No parsed work may derive
    -- from such a row.
    signature_validated_at timestamptz,
    state                 text NOT NULL DEFAULT 'received',
    CONSTRAINT iga_webhook_deliveries_pkey PRIMARY KEY (id),
    CONSTRAINT iga_webhook_deliveries_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT iga_webhook_deliveries_state_chk CHECK (
        state IN ('received', 'rejected_signature', 'rejected_binding', 'accepted', 'processed')),
    -- Accepted implies both a verified signature and a resolved workspace.
    CONSTRAINT iga_webhook_deliveries_accepted_chk CHECK (
        state NOT IN ('accepted', 'processed')
        OR (signature_validated_at IS NOT NULL AND workspace_id IS NOT NULL)),
    CONSTRAINT iga_webhook_deliveries_key UNIQUE (app_registration_id, delivery_id)
);

-- iga_durable_jobs — work accepted but not yet done. The webhook route commits
-- a delivery row and a job row in ONE transaction and only then returns 2xx;
-- acknowledging first would lose the event if the process died in between.
CREATE TABLE public.iga_durable_jobs (
    id             uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id   uuid NOT NULL,
    integration_id uuid NOT NULL,
    job_kind       text NOT NULL,
    dedupe_key     text NOT NULL,
    payload_ref    text NOT NULL DEFAULT '',
    state          text NOT NULL DEFAULT 'ready',
    available_at   timestamptz NOT NULL DEFAULT now(),
    lease_owner    text,
    leased_until   timestamptz,
    attempt_count  integer NOT NULL DEFAULT 0,
    last_error     text NOT NULL DEFAULT '',
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT iga_durable_jobs_pkey PRIMARY KEY (id),
    CONSTRAINT iga_durable_jobs_integration_fkey
        FOREIGN KEY (workspace_id, integration_id)
        REFERENCES public.iga_integrations (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT iga_durable_jobs_state_chk CHECK (
        state IN ('ready', 'leased', 'done', 'failed', 'dead')),
    CONSTRAINT iga_durable_jobs_dedupe_key UNIQUE (workspace_id, integration_id, dedupe_key)
);

-- Worker claim path: find ready work whose time has come, oldest first.
CREATE INDEX idx_iga_durable_jobs_claimable
    ON public.iga_durable_jobs (workspace_id, state, available_at);

-- ------------------------------------------------------------------ --
-- 3. Append-preserving source evidence                                --
-- ------------------------------------------------------------------ --

-- iga_source_objects — what the provider showed us, keyed by a recognition key
-- built from immutable provider identifiers. The locator (owner/name/path) is
-- descriptive only: a repository rename or a file move changes the locator and
-- must NOT create a new object or silently merge two.
--
-- lifecycle is 'tombstoned' only after an authoritative enumeration of the
-- parent scope proved absence. A single 404 means nothing: it could be a
-- deletion, a permission loss, a transfer, or transient inconsistency.
CREATE TABLE public.iga_source_objects (
    id                 uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id       uuid NOT NULL,
    integration_id     uuid NOT NULL,
    object_type        text NOT NULL,
    recognition_key    text NOT NULL,
    native_id          text NOT NULL DEFAULT '',
    locator            jsonb NOT NULL DEFAULT '{}'::jsonb,
    normalized_payload jsonb NOT NULL DEFAULT '{}'::jsonb,
    -- Hash of the raw body we parsed. The body itself is deliberately not kept.
    raw_hash           text NOT NULL DEFAULT '',
    source_version     text NOT NULL DEFAULT '',
    -- Deletion of provider payload is scoped by (workspace, integration,
    -- source_subject_key) while governed history survives.
    source_subject_key text NOT NULL DEFAULT '',
    scan_generation    bigint,
    lifecycle          text NOT NULL DEFAULT 'active',
    first_seen_at      timestamptz NOT NULL DEFAULT now(),
    last_seen_at       timestamptz NOT NULL DEFAULT now(),
    tombstoned_at      timestamptz,
    CONSTRAINT iga_source_objects_pkey PRIMARY KEY (id),
    CONSTRAINT iga_source_objects_integration_fkey
        FOREIGN KEY (workspace_id, integration_id)
        REFERENCES public.iga_integrations (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT iga_source_objects_lifecycle_chk CHECK (
        lifecycle IN ('active', 'tombstoned', 'redacted')),
    CONSTRAINT iga_source_objects_tombstone_chk CHECK (
        lifecycle <> 'tombstoned' OR tombstoned_at IS NOT NULL),
    CONSTRAINT iga_source_objects_recognition_key
        UNIQUE (workspace_id, integration_id, object_type, recognition_key),
    CONSTRAINT iga_source_objects_workspace_id_key UNIQUE (workspace_id, id),
    -- from 018_source_object_scope.sql
    integration_scope_id uuid
);

CREATE INDEX idx_iga_source_objects_workspace_type
    ON public.iga_source_objects (workspace_id, object_type, lifecycle);
CREATE INDEX idx_iga_source_objects_subject
    ON public.iga_source_objects (workspace_id, integration_id, source_subject_key);

-- iga_observations — versioned facts with provenance. APPEND-PRESERVING: a
-- later scan adds a new row, it does not rewrite an earlier one. That is what
-- makes contradiction visible instead of silently overwritten, and what lets a
-- canonical value name the exact evidence behind it.
--
-- Idempotent by dedupe_key, so a redelivered webhook or a re-run scan segment
-- cannot double-count.
CREATE TABLE public.iga_observations (
    id                 uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id       uuid NOT NULL,
    source_object_id   uuid NOT NULL,
    -- Exactly one provenance anchor: a scan or a webhook delivery.
    scan_run_id        uuid,
    delivery_id        uuid,
    -- Evidence mode, in descending semantic strength. This is the ceiling on
    -- what a rule may conclude: a dependency or a secret name can never on its
    -- own produce a confirmed agent.
    mode               text NOT NULL,
    fact_payload       jsonb NOT NULL DEFAULT '{}'::jsonb,
    evidence_ref       text NOT NULL DEFAULT '',
    observed_at        timestamptz NOT NULL,
    ingested_at        timestamptz NOT NULL DEFAULT now(),
    normalizer_version text NOT NULL DEFAULT '',
    rule_id            text NOT NULL DEFAULT '',
    rule_version       text NOT NULL DEFAULT '',
    dedupe_key         text NOT NULL,
    CONSTRAINT iga_observations_pkey PRIMARY KEY (id),
    CONSTRAINT iga_observations_source_object_fkey
        FOREIGN KEY (workspace_id, source_object_id)
        REFERENCES public.iga_source_objects (workspace_id, id) ON DELETE CASCADE,
    -- CASCADE, not SET NULL. An observation is the OUTPUT of the scan or
    -- delivery that produced it, and iga_observations_provenance_chk below
    -- requires one of them to be present. Nulling the anchor would leave a fact
    -- that cannot be explained -- and would break the check on the very delete
    -- that caused it. Pruning a scan therefore prunes its observations; the
    -- source object and the curated governance history both survive separately.
    CONSTRAINT iga_observations_scan_fkey
        FOREIGN KEY (workspace_id, scan_run_id)
        REFERENCES public.iga_scan_runs (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT iga_observations_delivery_fkey FOREIGN KEY (delivery_id)
        REFERENCES public.iga_webhook_deliveries (id) ON DELETE CASCADE,
    CONSTRAINT iga_observations_mode_chk CHECK (mode IN (
        'platform_declared',
        'deployment_declared',
        'invocation_declared',
        'framework_dependency',
        'tool_configuration',
        'secret_reference',
        'identity_grant',
        'audit_event')),
    -- An observation with no provenance anchor is not evidence.
    CONSTRAINT iga_observations_provenance_chk CHECK (
        scan_run_id IS NOT NULL OR delivery_id IS NOT NULL),
    CONSTRAINT iga_observations_dedupe_key UNIQUE (workspace_id, dedupe_key),
    CONSTRAINT iga_observations_workspace_id_key UNIQUE (workspace_id, id)
);

CREATE INDEX idx_iga_observations_source_time
    ON public.iga_observations (workspace_id, source_object_id, observed_at DESC);

-- iga_classification_candidates — a proposal that some source object is an
-- agent (or another canonical kind). Nothing is promoted silently: a candidate
-- carries the rule that produced it and waits for a decision. The partial
-- unique index allows exactly one PENDING proposal per signature while keeping
-- the full history of decided ones.
CREATE TABLE public.iga_classification_candidates (
    id                  uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id        uuid NOT NULL,
    source_object_id    uuid NOT NULL,
    proposed_object_kind text NOT NULL,
    proposal_signature  text NOT NULL,
    rule_id             text NOT NULL DEFAULT '',
    rule_version        text NOT NULL DEFAULT '',
    evidence_mode       text NOT NULL DEFAULT '',
    state               text NOT NULL DEFAULT 'pending',
    decided_by          text,
    decided_at          timestamptz,
    reason              text NOT NULL DEFAULT '',
    version             bigint NOT NULL DEFAULT 1,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT iga_classification_candidates_pkey PRIMARY KEY (id),
    CONSTRAINT iga_classification_candidates_source_fkey
        FOREIGN KEY (workspace_id, source_object_id)
        REFERENCES public.iga_source_objects (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT iga_classification_candidates_state_chk CHECK (
        state IN ('pending', 'confirmed', 'rejected', 'insufficient_evidence', 'superseded')),
    CONSTRAINT iga_classification_candidates_decided_chk CHECK (
        state = 'pending' OR decided_at IS NOT NULL),
    CONSTRAINT iga_classification_candidates_workspace_id_key UNIQUE (workspace_id, id)
);

CREATE UNIQUE INDEX uq_iga_classification_candidates_active
    ON public.iga_classification_candidates (workspace_id, proposal_signature)
    WHERE state = 'pending';

CREATE INDEX idx_iga_classification_candidates_state
    ON public.iga_classification_candidates (workspace_id, state);

-- iga_correlations — the reversible mapping from a source object to a canonical
-- object. Weak joins (name, path, label similarity) stay proposals forever
-- unless a human accepts them. A split flips state; it never deletes the
-- observations that justified the original join.
CREATE TABLE public.iga_correlations (
    id               uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id     uuid NOT NULL,
    source_object_id uuid NOT NULL,
    canonical_kind   text NOT NULL,
    canonical_id     uuid NOT NULL,
    join_key         text NOT NULL DEFAULT '',
    strength         text NOT NULL DEFAULT 'weak',
    state            text NOT NULL DEFAULT 'proposed',
    decided_by       text,
    decided_at       timestamptz,
    version          bigint NOT NULL DEFAULT 1,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT iga_correlations_pkey PRIMARY KEY (id),
    CONSTRAINT iga_correlations_source_fkey
        FOREIGN KEY (workspace_id, source_object_id)
        REFERENCES public.iga_source_objects (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT iga_correlations_strength_chk CHECK (strength IN ('strong', 'weak')),
    CONSTRAINT iga_correlations_state_chk CHECK (
        state IN ('proposed', 'accepted', 'rejected', 'split')),
    -- Only a provider-exposed relationship may auto-link; a weak join that
    -- claims accepted status without a decision is a bug.
    CONSTRAINT iga_correlations_weak_chk CHECK (
        state <> 'accepted' OR strength = 'strong' OR decided_by IS NOT NULL)
);

CREATE INDEX idx_iga_correlations_canonical
    ON public.iga_correlations (workspace_id, canonical_kind, canonical_id);

-- ------------------------------------------------------------------ --
-- 4. Canonical graph — provider-neutral                               --
-- ------------------------------------------------------------------ --
-- No column below may hold a provider-specific field. GitHub specifics belong
-- in iga_source_objects.normalized_payload or iga_observations.fact_payload.

-- iga_estate_scopes — containment only (organization, project, cluster).
-- Containment confers NO access inheritance; an access path must be evidenced.
CREATE TABLE public.iga_estate_scopes (
    id              uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id    uuid NOT NULL,
    scope_kind      text NOT NULL,
    display_name    text NOT NULL DEFAULT '',
    parent_scope_id uuid,
    stage           text NOT NULL DEFAULT 'unknown',
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT iga_estate_scopes_pkey PRIMARY KEY (id),
    CONSTRAINT iga_estate_scopes_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT iga_estate_scopes_parent_fkey
        FOREIGN KEY (workspace_id, parent_scope_id)
        REFERENCES public.iga_estate_scopes (workspace_id, id) ON DELETE SET NULL (parent_scope_id),
    CONSTRAINT iga_estate_scopes_stage_chk CHECK (
        stage IN ('production', 'non_production', 'unknown')),
    CONSTRAINT iga_estate_scopes_workspace_id_key UNIQUE (workspace_id, id),
    -- from 028_iga_recognition_keys.sql
    source_key text DEFAULT ''::text NOT NULL
);

-- iga_agents — the LOGICAL agent only. A candidate is not an agent: proposals
-- live in iga_classification_candidates until confirmed. rollup_state carries
-- the honesty of the record (confirmed / contested / unknown / stale) and is
-- separate from any displayed value.
CREATE TABLE public.iga_agents (
    id           uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id uuid NOT NULL,
    estate_scope_id uuid,
    display_name text NOT NULL DEFAULT '',
    classification text NOT NULL DEFAULT 'unknown',
    status       text NOT NULL DEFAULT 'active',
    rollup_state text NOT NULL DEFAULT 'unknown',
    lifecycle    text NOT NULL DEFAULT 'active',
    version      bigint NOT NULL DEFAULT 1,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT iga_agents_pkey PRIMARY KEY (id),
    CONSTRAINT iga_agents_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT iga_agents_scope_fkey FOREIGN KEY (workspace_id, estate_scope_id)
        REFERENCES public.iga_estate_scopes (workspace_id, id) ON DELETE SET NULL (estate_scope_id),
    CONSTRAINT iga_agents_rollup_chk CHECK (
        rollup_state IN ('confirmed', 'contested', 'unknown', 'stale')),
    CONSTRAINT iga_agents_lifecycle_chk CHECK (
        lifecycle IN ('active', 'retired', 'tombstoned')),
    CONSTRAINT iga_agents_workspace_id_key UNIQUE (workspace_id, id)
);

CREATE INDEX idx_iga_agents_workspace_rollup
    ON public.iga_agents (workspace_id, rollup_state, lifecycle);

-- iga_agent_instances — a REALIZATION proven by a source that can prove
-- deployment (a Kubernetes workload, a hosted agent, an endpoint install).
-- A repository declaration alone never produces a row here: declared is not
-- running.
CREATE TABLE public.iga_agent_instances (
    id                uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id      uuid NOT NULL,
    agent_id          uuid NOT NULL,
    estate_scope_id   uuid,
    native_workload_id text NOT NULL DEFAULT '',
    runtime_kind      text NOT NULL DEFAULT '',
    stage             text NOT NULL DEFAULT 'unknown',
    lifecycle         text NOT NULL DEFAULT 'active',
    first_seen_at     timestamptz NOT NULL DEFAULT now(),
    last_seen_at      timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT iga_agent_instances_pkey PRIMARY KEY (id),
    CONSTRAINT iga_agent_instances_agent_fkey
        FOREIGN KEY (workspace_id, agent_id)
        REFERENCES public.iga_agents (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT iga_agent_instances_scope_fkey
        FOREIGN KEY (workspace_id, estate_scope_id)
        REFERENCES public.iga_estate_scopes (workspace_id, id) ON DELETE SET NULL (estate_scope_id),
    CONSTRAINT iga_agent_instances_stage_chk CHECK (
        stage IN ('production', 'non_production', 'unknown')),
    CONSTRAINT iga_agent_instances_workspace_id_key UNIQUE (workspace_id, id)
);

-- iga_identity_accounts — a programmatic principal. Never a credential, and
-- never automatically an agent: an App installation or a PAT owner is an
-- identity until evidence links it to an agent.
CREATE TABLE public.iga_identity_accounts (
    id               uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id     uuid NOT NULL,
    estate_scope_id  uuid,
    display_name     text NOT NULL DEFAULT '',
    account_kind     text NOT NULL,
    identity_backing text NOT NULL DEFAULT 'unknown',
    lifecycle        text NOT NULL DEFAULT 'active',
    rollup_state     text NOT NULL DEFAULT 'unknown',
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT iga_identity_accounts_pkey PRIMARY KEY (id),
    CONSTRAINT iga_identity_accounts_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT iga_identity_accounts_scope_fkey
        FOREIGN KEY (workspace_id, estate_scope_id)
        REFERENCES public.iga_estate_scopes (workspace_id, id) ON DELETE SET NULL (estate_scope_id),
    CONSTRAINT iga_identity_accounts_rollup_chk CHECK (
        rollup_state IN ('confirmed', 'contested', 'unknown', 'stale')),
    CONSTRAINT iga_identity_accounts_workspace_id_key UNIQUE (workspace_id, id),
    -- from 028_iga_recognition_keys.sql
    provider text DEFAULT ''::text NOT NULL,
    source_key text DEFAULT ''::text NOT NULL,
    continuity text DEFAULT 'recognition_only'::text NOT NULL,
    immutable_key text DEFAULT ''::text NOT NULL,
    first_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    last_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    retired_reason text DEFAULT ''::text NOT NULL,
    provider_attrs jsonb DEFAULT '{}'::jsonb NOT NULL,
    CONSTRAINT iga_identity_accounts_continuity_chk CHECK ((continuity = ANY (ARRAY['immutable'::text, 'recognition_only'::text]))),
    CONSTRAINT iga_identity_accounts_immutable_chk CHECK (((continuity <> 'immutable'::text) OR (immutable_key <> ''::text)))
);

-- iga_credentials — NON-SECRET metadata about how an identity authenticates.
-- No value, no token, no private key, ever. Rotation appends a lifecycle event
-- under the SAME identity account; it does not create an identity or an agent.
CREATE TABLE public.iga_credentials (
    id                  uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id        uuid NOT NULL,
    identity_account_id uuid NOT NULL,
    credential_type     text NOT NULL,
    issuer              text NOT NULL DEFAULT '',
    key_identifier      text NOT NULL DEFAULT '',
    -- Pointer into the secrets store, never the material itself.
    secret_ref          text NOT NULL DEFAULT '',
    issued_at           timestamptz,
    expires_at          timestamptz,
    last_used_at        timestamptz,
    rotation_posture    text NOT NULL DEFAULT 'unknown',
    lifecycle           text NOT NULL DEFAULT 'active',
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT iga_credentials_pkey PRIMARY KEY (id),
    CONSTRAINT iga_credentials_identity_fkey
        FOREIGN KEY (workspace_id, identity_account_id)
        REFERENCES public.iga_identity_accounts (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT iga_credentials_lifecycle_chk CHECK (
        lifecycle IN ('active', 'expired', 'revoked', 'rotated')),
    CONSTRAINT iga_credentials_workspace_id_key UNIQUE (workspace_id, id),
    -- from 028_iga_recognition_keys.sql
    provider text DEFAULT ''::text NOT NULL,
    source_key text DEFAULT ''::text NOT NULL,
    continuity text DEFAULT 'recognition_only'::text NOT NULL,
    immutable_key text DEFAULT ''::text NOT NULL,
    first_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    last_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    retired_reason text DEFAULT ''::text NOT NULL,
    CONSTRAINT iga_credentials_continuity_chk CHECK ((continuity = ANY (ARRAY['immutable'::text, 'recognition_only'::text]))),
    CONSTRAINT iga_credentials_immutable_chk CHECK (((continuity <> 'immutable'::text) OR (immutable_key <> ''::text)))
);

CREATE INDEX idx_iga_credentials_identity
    ON public.iga_credentials (workspace_id, identity_account_id);

-- iga_resources — the protected thing: a repository, API, tool, model or
-- application. Provider-neutral by contract.
CREATE TABLE public.iga_resources (
    id              uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id    uuid NOT NULL,
    estate_scope_id uuid,
    resource_kind   text NOT NULL,
    display_name    text NOT NULL DEFAULT '',
    stage           text NOT NULL DEFAULT 'unknown',
    lifecycle       text NOT NULL DEFAULT 'active',
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT iga_resources_pkey PRIMARY KEY (id),
    CONSTRAINT iga_resources_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT iga_resources_scope_fkey FOREIGN KEY (workspace_id, estate_scope_id)
        REFERENCES public.iga_estate_scopes (workspace_id, id) ON DELETE SET NULL (estate_scope_id),
    CONSTRAINT iga_resources_stage_chk CHECK (
        stage IN ('production', 'non_production', 'unknown')),
    CONSTRAINT iga_resources_workspace_id_key UNIQUE (workspace_id, id),
    -- from 028_iga_recognition_keys.sql
    provider text DEFAULT ''::text NOT NULL,
    source_key text DEFAULT ''::text NOT NULL,
    continuity text DEFAULT 'recognition_only'::text NOT NULL,
    immutable_key text DEFAULT ''::text NOT NULL,
    first_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    last_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    retired_reason text DEFAULT ''::text NOT NULL,
    provider_attrs jsonb DEFAULT '{}'::jsonb NOT NULL,
    CONSTRAINT iga_resources_continuity_chk CHECK ((continuity = ANY (ARRAY['immutable'::text, 'recognition_only'::text]))),
    CONSTRAINT iga_resources_immutable_chk CHECK (((continuity <> 'immutable'::text) OR (immutable_key <> ''::text)))
);

-- iga_entitlements — one native access unit. native_rights preserves the
-- provider's own wording; normalized_rights is our derived reading. Both are
-- kept so a reviewer can always see what the provider actually said.
CREATE TABLE public.iga_entitlements (
    id                uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id      uuid NOT NULL,
    resource_id       uuid,
    native_grant_kind text NOT NULL,
    native_rights     jsonb NOT NULL DEFAULT '{}'::jsonb,
    normalized_rights jsonb NOT NULL DEFAULT '{}'::jsonb,
    native_scope      text NOT NULL DEFAULT '',
    -- Whether this grant can actually be revoked through a supported path.
    remediable        boolean NOT NULL DEFAULT false,
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT iga_entitlements_pkey PRIMARY KEY (id),
    CONSTRAINT iga_entitlements_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT iga_entitlements_resource_fkey
        FOREIGN KEY (workspace_id, resource_id)
        REFERENCES public.iga_resources (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT iga_entitlements_workspace_id_key UNIQUE (workspace_id, id),
    -- from 028_iga_recognition_keys.sql
    lifecycle text DEFAULT 'active'::text NOT NULL,
    provider text DEFAULT ''::text NOT NULL,
    source_key text DEFAULT ''::text NOT NULL,
    continuity text DEFAULT 'recognition_only'::text NOT NULL,
    immutable_key text DEFAULT ''::text NOT NULL,
    first_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    last_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    retired_reason text DEFAULT ''::text NOT NULL,
    CONSTRAINT iga_entitlements_continuity_chk CHECK ((continuity = ANY (ARRAY['immutable'::text, 'recognition_only'::text]))),
    CONSTRAINT iga_entitlements_immutable_chk CHECK (((continuity <> 'immutable'::text) OR (immutable_key <> ''::text))),
    CONSTRAINT iga_entitlements_lifecycle_chk CHECK ((lifecycle = ANY (ARRAY['active'::text, 'retired'::text, 'tombstoned'::text]))),
    -- from 036_iga_permission_model.sql
    policy_id uuid,
    statement_key text DEFAULT ''::text NOT NULL,
    sid text DEFAULT ''::text NOT NULL,
    statement_index integer,
    effect text DEFAULT ''::text NOT NULL,
    content_hash text DEFAULT ''::text NOT NULL,
    negated boolean DEFAULT false NOT NULL,
    conditional boolean DEFAULT false NOT NULL,
    CONSTRAINT iga_entitlements_aws_statement_chk CHECK (((provider <> 'aws'::text) OR ((policy_id IS NOT NULL) AND (statement_key <> ''::text) AND (effect = ANY (ARRAY['allow'::text, 'deny'::text])) AND (content_hash <> ''::text))))
);

-- iga_access_edges — subject -> entitlement -> resource.
--
-- calculation_state is the load-bearing column. A source grant is NOT
-- automatically effective access: unsupported conditional controls, policy
-- layers or missing membership evidence leave the effective conclusion
-- unknown, and the UI must say so rather than implying access was proven.
CREATE TABLE public.iga_access_edges (
    id             uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id   uuid NOT NULL,
    subject_kind   text NOT NULL,
    subject_id     uuid NOT NULL,
    entitlement_id uuid,
    resource_id    uuid,
    direction      text NOT NULL,
    path_kind      text NOT NULL DEFAULT '',
    calculation_state text NOT NULL DEFAULT 'unknown',
    effective_conclusion text NOT NULL DEFAULT 'unknown',
    native_scope   text NOT NULL DEFAULT '',
    observed_at    timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT iga_access_edges_pkey PRIMARY KEY (id),
    CONSTRAINT iga_access_edges_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT iga_access_edges_entitlement_fkey
        FOREIGN KEY (workspace_id, entitlement_id)
        REFERENCES public.iga_entitlements (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT iga_access_edges_resource_fkey
        FOREIGN KEY (workspace_id, resource_id)
        REFERENCES public.iga_resources (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT iga_access_edges_subject_chk CHECK (
        subject_kind IN ('agent', 'agent_instance', 'identity_account', 'user', 'team')),
    CONSTRAINT iga_access_edges_direction_chk CHECK (direction IN ('inbound', 'outbound')),
    CONSTRAINT iga_access_edges_calculation_chk CHECK (
        calculation_state IN ('complete', 'partial', 'unknown')),
    CONSTRAINT iga_access_edges_conclusion_chk CHECK (
        effective_conclusion IN ('effective', 'not_effective', 'unknown')),
    -- An edge may only claim a decided conclusion when the calculation is
    -- complete. Partial or unknown evidence yields an unknown conclusion.
    CONSTRAINT iga_access_edges_honesty_chk CHECK (
        effective_conclusion = 'unknown' OR calculation_state = 'complete'),
    CONSTRAINT iga_access_edges_workspace_id_key UNIQUE (workspace_id, id),
    -- from 030_iga_access_edges_typed.sql
    subject_identity_account_id uuid,
    provider text DEFAULT ''::text NOT NULL,
    basis text DEFAULT 'declared'::text NOT NULL,
    derivation_rule text DEFAULT ''::text NOT NULL,
    state text DEFAULT 'current'::text NOT NULL,
    valid_from timestamp with time zone DEFAULT now() NOT NULL,
    valid_to timestamp with time zone,
    last_confirmed_at timestamp with time zone DEFAULT now() NOT NULL,
    last_confirmed_by uuid,
    ended_reason text DEFAULT ''::text NOT NULL,
    source_key text DEFAULT ''::text NOT NULL,
    partition_key text DEFAULT ''::text NOT NULL,
    connector_id uuid,
    CONSTRAINT iga_access_edges_basis_chk CHECK ((basis = ANY (ARRAY['declared'::text, 'observed'::text, 'derived'::text, 'asserted'::text]))),
    CONSTRAINT iga_access_edges_derivation_chk CHECK (((basis <> 'derived'::text) OR (derivation_rule <> ''::text))),
    CONSTRAINT iga_access_edges_ended_chk CHECK (((state = 'ended'::text) = (valid_to IS NOT NULL))),
    CONSTRAINT iga_access_edges_ended_reason_chk CHECK (((state = 'ended'::text) = (ended_reason <> ''::text))),
    CONSTRAINT iga_access_edges_state_chk CHECK ((state = ANY (ARRAY['current'::text, 'stale'::text, 'ended'::text]))),
    CONSTRAINT iga_access_edges_subject_agree_chk CHECK (((subject_identity_account_id IS NULL) OR ((subject_kind = 'identity_account'::text) AND (subject_id = subject_identity_account_id)))),
    -- from 036_iga_permission_model.sql
    assignment_id uuid,
    CONSTRAINT iga_access_edges_aws_grant_chk CHECK (((provider <> 'aws'::text) OR ((assignment_id IS NOT NULL) AND (entitlement_id IS NOT NULL) AND (subject_identity_account_id IS NOT NULL) AND (resource_id IS NULL)))),
    -- from 040_k8s_grant_shape.sql
    CONSTRAINT iga_access_edges_k8s_grant_chk CHECK (((provider <> 'k8s'::text) OR ((subject_identity_account_id IS NOT NULL) AND (resource_id IS NULL)))),
    -- from 041_k8s_graph_support.sql
    discovery_source_id uuid,
    last_confirmed_sweep_id uuid,
    CONSTRAINT iga_access_edges_confirm_provider_chk CHECK (((provider <> 'k8s'::text) OR (last_confirmed_by IS NULL))),
    -- from 042_unified_inventory.sql
    integration_id uuid,
    last_confirmed_scan_run_id uuid,
    CONSTRAINT iga_access_edges_github_confirm_chk CHECK (((provider <> 'github'::text) OR (last_confirmed_by IS NULL))),
    CONSTRAINT iga_access_edges_scan_run_source_chk CHECK (((last_confirmed_scan_run_id IS NULL) OR (integration_id IS NOT NULL)))
);

CREATE INDEX idx_iga_access_edges_subject
    ON public.iga_access_edges (workspace_id, subject_kind, subject_id, direction);
CREATE INDEX idx_iga_access_edges_resource
    ON public.iga_access_edges (workspace_id, resource_id, direction);

-- iga_canonical_attribute_values — survivorship. When two sources disagree
-- about the same attribute, both values are kept with their authority rank and
-- the observation that supplied each; the winner is a decision, not a
-- last-write-wins accident.
CREATE TABLE public.iga_canonical_attribute_values (
    id             uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id   uuid NOT NULL,
    entity_kind    text NOT NULL,
    entity_id      uuid NOT NULL,
    attribute      text NOT NULL,
    value          jsonb,
    observation_id uuid,
    authority_rank integer NOT NULL DEFAULT 0,
    state          text NOT NULL DEFAULT 'surviving',
    valid_from     timestamptz,
    valid_to       timestamptz,
    fallback_reason text NOT NULL DEFAULT '',
    created_at     timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT iga_canonical_attribute_values_pkey PRIMARY KEY (id),
    CONSTRAINT iga_canonical_attribute_values_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT iga_canonical_attribute_values_observation_fkey
        FOREIGN KEY (workspace_id, observation_id)
        REFERENCES public.iga_observations (workspace_id, id) ON DELETE SET NULL (observation_id),
    CONSTRAINT iga_canonical_attribute_values_state_chk CHECK (
        state IN ('surviving', 'superseded', 'contested', 'rejected'))
);

-- Exactly one surviving value per (entity, attribute).
CREATE UNIQUE INDEX uq_iga_canonical_attribute_surviving
    ON public.iga_canonical_attribute_values (workspace_id, entity_kind, entity_id, attribute)
    WHERE state = 'surviving';

-- iga_attribute_authority_policies — which source wins for which attribute, and
-- whether an authoritative source is allowed to assert null.
CREATE TABLE public.iga_attribute_authority_policies (
    id             uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id   uuid NOT NULL,
    entity_kind    text NOT NULL,
    attribute      text NOT NULL,
    provider       text NOT NULL DEFAULT '',
    authority_rank integer NOT NULL DEFAULT 0,
    allow_authoritative_null boolean NOT NULL DEFAULT false,
    version        bigint NOT NULL DEFAULT 1,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT iga_attribute_authority_policies_pkey PRIMARY KEY (id),
    CONSTRAINT iga_attribute_authority_policies_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT iga_attribute_authority_policies_key
        UNIQUE (workspace_id, entity_kind, attribute, provider)
);

-- iga_observation_links — the drill-down path. Every canonical value and edge
-- must resolve to the observations that support it, and crucially to those
-- that CONTRADICT it, which is how a contested rollup state is justified.
CREATE TABLE public.iga_observation_links (
    id             uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id   uuid NOT NULL,
    observation_id uuid NOT NULL,
    target_kind    text NOT NULL,
    target_id      uuid NOT NULL,
    relation       text NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT iga_observation_links_pkey PRIMARY KEY (id),
    CONSTRAINT iga_observation_links_observation_fkey
        FOREIGN KEY (workspace_id, observation_id)
        REFERENCES public.iga_observations (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT iga_observation_links_relation_chk CHECK (
        relation IN ('supports', 'contradicts', 'supersedes', 'previously_supported')),
    CONSTRAINT iga_observation_links_key
        UNIQUE (workspace_id, observation_id, target_kind, target_id, relation)
);

CREATE INDEX idx_iga_observation_links_target
    ON public.iga_observation_links (workspace_id, target_kind, target_id);

-- iga_ownership_candidates — proposed TECHNICAL owners with the evidence that
-- proposed them. A code-review owner is not a business sponsor: no row here
-- may silently populate sponsorship, which is a separate governance action
-- that must resolve to a person.
CREATE TABLE public.iga_ownership_candidates (
    id             uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id   uuid NOT NULL,
    subject_kind   text NOT NULL,
    subject_id     uuid NOT NULL,
    candidate_kind text NOT NULL,
    candidate_ref  text NOT NULL,
    evidence_source text NOT NULL DEFAULT '',
    rank           integer NOT NULL DEFAULT 0,
    state          text NOT NULL DEFAULT 'proposed',
    decided_by     text,
    decided_at     timestamptz,
    version        bigint NOT NULL DEFAULT 1,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT iga_ownership_candidates_pkey PRIMARY KEY (id),
    CONSTRAINT iga_ownership_candidates_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT iga_ownership_candidates_kind_chk CHECK (
        candidate_kind IN ('user', 'team', 'unknown')),
    CONSTRAINT iga_ownership_candidates_state_chk CHECK (
        state IN ('proposed', 'confirmed', 'rejected')),
    CONSTRAINT iga_ownership_candidates_decided_chk CHECK (
        state = 'proposed' OR decided_at IS NOT NULL)
);

CREATE INDEX idx_iga_ownership_candidates_subject
    ON public.iga_ownership_candidates (workspace_id, subject_kind, subject_id, state);

-- iga_operational_issues — permission loss, staleness, truncation, API failure.
-- Kept strictly SEPARATE from agent-risk findings: "we could not read this" is
-- an operational problem for the administrator, not a security finding about
-- an agent, and mixing the two makes both untrustworthy.
CREATE TABLE public.iga_operational_issues (
    id             uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id   uuid NOT NULL,
    integration_id uuid,
    issue_kind     text NOT NULL,
    severity       text NOT NULL DEFAULT 'info',
    object_class   text NOT NULL DEFAULT '',
    scope_ref      text NOT NULL DEFAULT '',
    detail         jsonb NOT NULL DEFAULT '{}'::jsonb,
    state          text NOT NULL DEFAULT 'open',
    first_seen_at  timestamptz NOT NULL DEFAULT now(),
    last_seen_at   timestamptz NOT NULL DEFAULT now(),
    resolved_at    timestamptz,
    CONSTRAINT iga_operational_issues_pkey PRIMARY KEY (id),
    CONSTRAINT iga_operational_issues_integration_fkey
        FOREIGN KEY (workspace_id, integration_id)
        REFERENCES public.iga_integrations (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT iga_operational_issues_kind_chk CHECK (issue_kind IN (
        'permission_denied', 'stale_scan', 'tree_truncated', 'api_failure',
        'rate_limited', 'unsupported_capability', 'binding_failure')),
    CONSTRAINT iga_operational_issues_state_chk CHECK (
        state IN ('open', 'acknowledged', 'resolved'))
);

CREATE INDEX idx_iga_operational_issues_state
    ON public.iga_operational_issues (workspace_id, state, issue_kind);

-- iga_integration_scopes.estate_scope_id is wired up here rather than inline:
-- iga_estate_scopes is declared further down, so the reference cannot exist at
-- CREATE TABLE time. Column-list SET NULL for the same reason as above.
ALTER TABLE ONLY public.iga_integration_scopes
    ADD CONSTRAINT iga_integration_scopes_estate_scope_fkey
    FOREIGN KEY (workspace_id, estate_scope_id)
    REFERENCES public.iga_estate_scopes (workspace_id, id) ON DELETE SET NULL (estate_scope_id);

-- Agentic IGA RBAC permissions -- GLOBAL (workspace_id IS NULL), same model as
-- connector:* and discovery:*. Three, matching the authorization tiers in the
-- API contract: viewer reads, admin connects/verifies/scans, reviewer decides.
-- 'review' is separate from 'admin' so a reviewer can confirm or reject a
-- candidate without also being able to rebind an installation.
INSERT INTO public.permissions (id, workspace_id, resource, action, description, full_permission_string, created_at)
VALUES
    (gen_random_uuid(), NULL, 'iga', 'read',   'Read IGA inventory, coverage and evidence', 'iga:read',   NOW()),
    (gen_random_uuid(), NULL, 'iga', 'admin',  'Manage IGA integrations and run scans',     'iga:admin',  NOW()),
    (gen_random_uuid(), NULL, 'iga', 'review', 'Decide classification and ownership candidates', 'iga:review', NOW())
ON CONFLICT (resource, action) WHERE workspace_id IS NULL DO NOTHING;

-- iga_idempotency_keys -- replay protection for POST scan and decision routes.
-- Reuse of a key with the SAME request returns the original result; reuse with
-- a different request is a conflict. request_hash is what tells them apart.
CREATE TABLE public.iga_idempotency_keys (
    workspace_id    uuid NOT NULL,
    idempotency_key text NOT NULL,
    route           text NOT NULL,
    request_hash    text NOT NULL,
    response_status integer NOT NULL,
    response_body   jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at      timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT iga_idempotency_keys_pkey PRIMARY KEY (workspace_id, idempotency_key),
    CONSTRAINT iga_idempotency_keys_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE
);

-- ============================================================================
-- GOVERNANCE: entitlement provenance (PROVISIONING-GOVERNANCE-ARCHITECTURE.md §5)
--
-- The platform can already answer "what does this subject have?" precisely: the
-- ScopeResolver walks role_bindings -> roles -> permissions -> oauth_scopes and
-- honours expires_at at read time. What it cannot answer is "WHY does this subject
-- have it?" -- who asked, who approved, on what justification, for what purpose,
-- and whether it was meant to be temporary.
--
-- That is the prerequisite for certification. A reviewer asked "should this agent
-- still have this?" has nothing to review without it, and every answer is a guess.
-- It is also what keeps a revocation auditable once the grant row itself is gone.
--
-- Placed at the end of the file because it references users, workspaces,
-- role_bindings, access_requests, connector_assignments,
-- resource_server_client_registrations, and discovered_agents -- all created above.
-- ============================================================================

-- Deferred FKs for the ownership columns added inline to earlier tables, whose
-- targets (users, discovered_agents) are created further down the file.
ALTER TABLE ONLY public.resource_servers
    ADD CONSTRAINT resource_servers_owner_fkey FOREIGN KEY (owner_user_id)
    REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.mcp_oauth_clients
    ADD CONSTRAINT mcp_oauth_clients_owner_fkey FOREIGN KEY (owner_user_id)
    REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.access_requests
    ADD CONSTRAINT access_requests_discovered_agent_fkey FOREIGN KEY (discovered_agent_id)
    REFERENCES public.discovered_agents(id) ON DELETE SET NULL;

CREATE INDEX idx_resource_servers_owner
    ON public.resource_servers(owner_user_id) WHERE owner_user_id IS NOT NULL;
CREATE INDEX idx_mcp_oauth_clients_owner
    ON public.mcp_oauth_clients(owner_user_id) WHERE owner_user_id IS NOT NULL;

-- entitlement_provenance -- one row per grant DECISION.
--
-- Rows are OPENED when a grant is made and CLOSED when it is revoked. Nothing is
-- ever deleted from this table, because it is evidence.
--
-- WHY BOTH A POINTER AND A SNAPSHOT
-- The live pointers (role_binding_id etc.) are ON DELETE SET NULL, because
-- provenance must OUTLIVE the grant it describes -- an expired binding is deleted,
-- and that is precisely when the record of it becomes important. entitlement_snapshot
-- carries a denormalised copy of the essentials and stays readable after the pointer
-- is nulled. A pointer alone would lose the evidence; a snapshot alone could not be
-- joined while the grant is live.
CREATE TABLE public.entitlement_provenance (
    id                       uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id             uuid NOT NULL,

    -- WHAT was granted
    entitlement_type         text NOT NULL,
    role_binding_id          uuid,
    client_registration_id   uuid,
    connector_assignment_id  uuid,
    entitlement_snapshot     jsonb NOT NULL DEFAULT '{}'::jsonb,
    -- Human-readable one-liner for a review queue, so a reviewer never has to read
    -- jsonb to know what they are deciding on.
    entitlement_label        text NOT NULL DEFAULT '',

    -- WHO holds it. Deliberately not an FK: the subject may be a user, a service
    -- account, an oauth client, or a group, and one polymorphic FK cannot express
    -- that. The service resolves and validates the subject before writing.
    subject_type             text NOT NULL,
    subject_id               uuid NOT NULL,
    subject_label            text NOT NULL DEFAULT '',

    -- WHY it was granted
    origin                   text NOT NULL,
    justification            text NOT NULL DEFAULT '',
    purpose                  text NOT NULL DEFAULT '',
    access_request_id        uuid,
    discovered_agent_id      uuid,

    -- BY WHOM. granted_by_label is denormalised on purpose: a deactivated user's row
    -- can be removed, and "granted by <null>" is useless in an audit six months on.
    granted_by               uuid,
    granted_by_label         text NOT NULL DEFAULT '',
    granted_at               timestamptz NOT NULL DEFAULT now(),

    -- FOR HOW LONG. is_standing marks a deliberate permanent grant; those require a
    -- justification (see the check below) and sort first in every campaign.
    expires_at               timestamptz,
    is_standing              boolean NOT NULL DEFAULT false,

    -- CLOSING. revoked_via records which of the five callers invoked the single
    -- de-provision path.
    revoked_at               timestamptz,
    revoked_by               uuid,
    revoked_reason           text NOT NULL DEFAULT '',
    revoked_via              text NOT NULL DEFAULT '',

    created_at               timestamptz NOT NULL DEFAULT now(),
    updated_at               timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT entitlement_provenance_pkey PRIMARY KEY (id),
    CONSTRAINT entitlement_provenance_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT entitlement_provenance_role_binding_fkey FOREIGN KEY (role_binding_id)
        REFERENCES public.role_bindings(id) ON DELETE SET NULL,
    CONSTRAINT entitlement_provenance_client_reg_fkey FOREIGN KEY (client_registration_id)
        REFERENCES public.resource_server_client_registrations(id) ON DELETE SET NULL,
    CONSTRAINT entitlement_provenance_connector_assignment_fkey FOREIGN KEY (connector_assignment_id)
        REFERENCES public.connector_assignments(id) ON DELETE SET NULL,
    CONSTRAINT entitlement_provenance_access_request_fkey FOREIGN KEY (access_request_id)
        REFERENCES public.access_requests(id) ON DELETE SET NULL,
    CONSTRAINT entitlement_provenance_discovered_agent_fkey FOREIGN KEY (discovered_agent_id)
        REFERENCES public.discovered_agents(id) ON DELETE SET NULL,
    CONSTRAINT entitlement_provenance_granted_by_fkey FOREIGN KEY (granted_by)
        REFERENCES public.users(id) ON DELETE SET NULL,

    CONSTRAINT entitlement_provenance_type_chk CHECK (
        entitlement_type IN ('role_binding', 'client_registration', 'secret_access')),
    CONSTRAINT entitlement_provenance_subject_chk CHECK (
        subject_type IN ('user', 'service_account', 'oauth_client', 'group')),
    CONSTRAINT entitlement_provenance_origin_chk CHECK (
        origin IN ('discovery_claim', 'self_service', 'birthright', 'admin',
                   'escalation', 'connection_approval', 'migration')),
    CONSTRAINT entitlement_provenance_revoked_via_chk CHECK (
        revoked_via IN ('', 'expiry', 'certification', 'leaver', 'quarantine',
                        'admin', 'sod_remediation')),
    -- A standing grant must say why it is standing. This is the mechanism behind
    -- "ephemeral is the default, permanent is the audited exception" -- without it,
    -- is_standing is just a boolean nobody has to defend.
    CONSTRAINT entitlement_provenance_standing_needs_justification_chk CHECK (
        NOT is_standing OR justification <> ''),
    -- A closed row must say when and how.
    CONSTRAINT entitlement_provenance_revocation_complete_chk CHECK (
        (revoked_at IS NULL AND revoked_via = '')
        OR (revoked_at IS NOT NULL AND revoked_via <> '')),
    -- Exactly one live pointer, matching entitlement_type. Stops a row that claims
    -- to describe a role binding while pointing at a client registration.
    CONSTRAINT entitlement_provenance_pointer_chk CHECK (
        (entitlement_type = 'role_binding'
            AND client_registration_id IS NULL AND connector_assignment_id IS NULL)
     OR (entitlement_type = 'client_registration'
            AND role_binding_id IS NULL AND connector_assignment_id IS NULL)
     OR (entitlement_type = 'secret_access'
            AND role_binding_id IS NULL AND client_registration_id IS NULL))
);

-- At most ONE OPEN provenance row per live entitlement. Partial, so the closed
-- history of a recreated entitlement is unconstrained. Without this a retried
-- provision would silently double-record, and every "why" query would return two
-- conflicting answers.
CREATE UNIQUE INDEX entitlement_provenance_open_role_binding_key
    ON public.entitlement_provenance(role_binding_id)
    WHERE role_binding_id IS NOT NULL AND revoked_at IS NULL;
CREATE UNIQUE INDEX entitlement_provenance_open_client_reg_key
    ON public.entitlement_provenance(client_registration_id)
    WHERE client_registration_id IS NOT NULL AND revoked_at IS NULL;
CREATE UNIQUE INDEX entitlement_provenance_open_connector_key
    ON public.entitlement_provenance(connector_assignment_id)
    WHERE connector_assignment_id IS NOT NULL AND revoked_at IS NULL;

-- "What does this subject have, and why?" -- the certification and console query.
CREATE INDEX idx_entitlement_provenance_subject
    ON public.entitlement_provenance(workspace_id, subject_type, subject_id)
    WHERE revoked_at IS NULL;
-- The expiry worker's sweep.
CREATE INDEX idx_entitlement_provenance_expiring
    ON public.entitlement_provenance(expires_at)
    WHERE revoked_at IS NULL AND expires_at IS NOT NULL;
-- "Show me every standing grant" -- the first page of any campaign.
CREATE INDEX idx_entitlement_provenance_standing
    ON public.entitlement_provenance(workspace_id)
    WHERE revoked_at IS NULL AND is_standing;
CREATE INDEX idx_entitlement_provenance_agent
    ON public.entitlement_provenance(discovered_agent_id)
    WHERE discovered_agent_id IS NOT NULL;

-- Governance RBAC permissions -- GLOBAL (workspace_id IS NULL), like discovery's
-- above. governance:read is split from governance:admin so a reviewer can work a
-- campaign without gaining the ability to grant anything.
INSERT INTO public.permissions (id, workspace_id, resource, action, description, full_permission_string, created_at)
VALUES
    (gen_random_uuid(), NULL, 'governance', 'read',    'Read entitlement provenance and governance reports', 'governance:read',    NOW()),
    (gen_random_uuid(), NULL, 'governance', 'certify', 'Decide certification items',                         'governance:certify', NOW()),
    (gen_random_uuid(), NULL, 'governance', 'revoke',  'Revoke an entitlement',                              'governance:revoke',  NOW()),
    (gen_random_uuid(), NULL, 'governance', 'admin',   'Manage governance policy and campaigns',             'governance:admin',   NOW())
ON CONFLICT (resource, action) WHERE workspace_id IS NULL DO NOTHING;

-- ============================================================================
-- GOVERNANCE: separation of duties (PROVISIONING-GOVERNANCE-ARCHITECTURE.md §6.4)
--
-- TWO RULE SHAPES, because the agentic cases are not all classic SoD:
--   'conflict'    -- holding capabilities from BOTH sides is the violation.
--   'prohibition' -- one side only; holding ANY of these is the violation for the
--                    subjects the rule applies to. This is what expresses "no agent
--                    principal may hold role-management authority", which is not a
--                    conflict between two duties but a capability an agent must never
--                    have. Forcing it into the two-set shape would mean inventing a
--                    fake second side.
--
-- Capabilities are named in the platform's OWN vocabulary (role ids, `resource:action`
-- permission strings), so a rule means exactly what enforcement means. A parallel
-- vocabulary is how an SoD engine drifts from the thing it polices, and a drifted
-- engine gives false assurance -- worse than none.
-- ============================================================================
-- sod_rules ----------------------------------------------------------------
--
-- Capabilities are named in the platform's OWN vocabulary — role ids and
-- `resource:action` permission strings — so a rule means exactly what enforcement
-- means. Expressing rules in a parallel vocabulary is how an SoD engine drifts from
-- the thing it is supposed to police, and a drifted engine gives false assurance,
-- which is worse than none.
--
-- workspace_id NULL marks a GLOBAL rule, the same convention permissions use. Global
-- + is_system rules are the seeded controls; the API refuses to edit or delete them.
CREATE TABLE public.sod_rules (
    id            uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id  uuid,
    name          text NOT NULL,
    description   text NOT NULL DEFAULT '',
    kind          text NOT NULL DEFAULT 'conflict',
    severity      text NOT NULL DEFAULT 'high',
    enabled       boolean NOT NULL DEFAULT true,
    -- A system rule is immutable through the API. The self-modification control has to
    -- be un-editable, or an attacker who reaches the governance API simply turns it off
    -- before escalating.
    is_system     boolean NOT NULL DEFAULT false,
    -- Which subjects the rule applies to. 'agents' means a service account that is an
    -- agent's entitlement anchor (service_accounts.oauth_client_id IS NOT NULL) —
    -- which is precisely the population the self-modification control targets.
    subject_scope text NOT NULL DEFAULT 'any',

    -- Side A. Always meaningful.
    left_label       text NOT NULL DEFAULT '',
    left_roles       text[] NOT NULL DEFAULT '{}',
    left_permissions text[] NOT NULL DEFAULT '{}',

    -- Side B. Empty for a prohibition.
    right_label       text NOT NULL DEFAULT '',
    right_roles       text[] NOT NULL DEFAULT '{}',
    right_permissions text[] NOT NULL DEFAULT '{}',

    -- 'block' refuses the grant in the preventive check; 'warn' records the violation
    -- and allows it. Warn exists so a rule can be rolled out in observation mode
    -- before it starts refusing real requests.
    enforcement text NOT NULL DEFAULT 'block',

    created_by text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT sod_rules_pkey PRIMARY KEY (id),
    CONSTRAINT sod_rules_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT sod_rules_kind_chk CHECK (kind IN ('conflict', 'prohibition')),
    CONSTRAINT sod_rules_severity_chk CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    CONSTRAINT sod_rules_subject_scope_chk CHECK (subject_scope IN ('any', 'agents', 'humans')),
    CONSTRAINT sod_rules_enforcement_chk CHECK (enforcement IN ('block', 'warn')),
    -- Side A must name something, or the rule matches everything.
    CONSTRAINT sod_rules_left_nonempty_chk CHECK (
        cardinality(left_roles) > 0 OR cardinality(left_permissions) > 0),
    -- A conflict needs a second side; a prohibition must not have one, or it is
    -- silently a conflict wearing the wrong label.
    CONSTRAINT sod_rules_shape_chk CHECK (
        (kind = 'conflict'
            AND (cardinality(right_roles) > 0 OR cardinality(right_permissions) > 0))
     OR (kind = 'prohibition'
            AND cardinality(right_roles) = 0 AND cardinality(right_permissions) = 0))
);

-- One rule name per workspace. Partial-by-coalesce so global rules (workspace_id
-- NULL) share one namespace rather than every NULL being distinct.
CREATE UNIQUE INDEX sod_rules_name_key
    ON public.sod_rules(COALESCE(workspace_id, '00000000-0000-0000-0000-000000000000'::uuid), name);
CREATE INDEX idx_sod_rules_enabled
    ON public.sod_rules(workspace_id) WHERE enabled;

-- sod_violations -----------------------------------------------------------
--
-- Records the CONFLICTING PATHS, not just a flag. A reviewer told "this subject
-- violates rule X" cannot act; one told "it holds governance:admin via role
-- platform-admin, bound by binding <id>" can.
CREATE TABLE public.sod_violations (
    id           uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id uuid NOT NULL,
    rule_id      uuid NOT NULL,
    rule_name    text NOT NULL DEFAULT '',

    subject_type  text NOT NULL,
    subject_id    uuid NOT NULL,
    subject_label text NOT NULL DEFAULT '',

    -- Which capabilities matched each side, and through which bindings.
    left_evidence  jsonb NOT NULL DEFAULT '[]'::jsonb,
    right_evidence jsonb NOT NULL DEFAULT '[]'::jsonb,

    status text NOT NULL DEFAULT 'open',
    -- 'accepted' is a documented risk acceptance, not a fix. It needs a note and an
    -- owner, because an unexplained acceptance is indistinguishable from neglect.
    resolution_note text NOT NULL DEFAULT '',
    resolved_by     uuid,
    resolved_at     timestamptz,

    detected_at timestamptz NOT NULL DEFAULT now(),
    -- Refreshed by each scan that still sees it, so an open violation's age is real.
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    -- 'preventive' means a grant was refused; 'detective' means a scan found an
    -- existing one. Preventive rows are evidence of an attempt, which is worth
    -- keeping distinct.
    detected_via text NOT NULL DEFAULT 'detective',

    CONSTRAINT sod_violations_pkey PRIMARY KEY (id),
    CONSTRAINT sod_violations_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT sod_violations_rule_fkey FOREIGN KEY (rule_id)
        REFERENCES public.sod_rules(id) ON DELETE CASCADE,
    CONSTRAINT sod_violations_resolved_by_fkey FOREIGN KEY (resolved_by)
        REFERENCES public.users(id) ON DELETE SET NULL,
    CONSTRAINT sod_violations_status_chk CHECK (status IN ('open', 'accepted', 'remediated')),
    CONSTRAINT sod_violations_detected_via_chk CHECK (detected_via IN ('preventive', 'detective')),
    CONSTRAINT sod_violations_resolution_chk CHECK (
        status = 'open' OR (resolved_at IS NOT NULL AND resolution_note <> ''))
);

-- One OPEN violation per (rule, subject). Re-detecting refreshes last_seen_at rather
-- than piling up duplicates, so the count means "how many problems" and not "how many
-- times the scan ran".
CREATE UNIQUE INDEX sod_violations_open_key
    ON public.sod_violations(workspace_id, rule_id, subject_type, subject_id)
    WHERE status = 'open';
CREATE INDEX idx_sod_violations_open
    ON public.sod_violations(workspace_id, status, detected_at DESC);

-- The seeded self-modification control -------------------------------------
--
-- An agent that can grant itself permissions is not governed, whatever the inventory
-- says. This is the preventive half of that control; the other half is that the PDP
-- resolves no scope for a binding an agent does not hold.
--
-- GLOBAL and is_system, so it applies in every workspace and cannot be edited or
-- disabled through the API. 'prohibition' rather than 'conflict' because these are
-- capabilities an agent must never hold at all, not two duties that must stay apart.
INSERT INTO public.sod_rules
    (workspace_id, name, description, kind, severity, is_system, subject_scope,
     left_label, left_permissions, enforcement, created_by)
VALUES (
    NULL,
    'agent-self-modification',
    'An agent principal may not hold governance, role-management, or binding-write '
        || 'authority. An agent that can widen its own access is ungoverned however '
        || 'complete its inventory record looks.',
    'prohibition',
    'critical',
    true,
    'agents',
    'governance and role-management authority',
    ARRAY[
        'governance:admin',
        'governance:revoke',
        'governance:certify',
        'roles:create', 'roles:update', 'roles:delete',
        'role_bindings:create', 'role_bindings:update', 'role_bindings:delete',
        'permissions:create', 'permissions:update', 'permissions:delete',
        'discovery:claim', 'discovery:admin'
    ]::text[],
    'block',
    'system'
)
ON CONFLICT (COALESCE(workspace_id, '00000000-0000-0000-0000-000000000000'::uuid), name)
DO NOTHING;

-- verify -------------------------------------------------------------------
SELECT to_regclass('public.sod_rules')      AS rules_table,
       to_regclass('public.sod_violations')  AS violations_table,
       (SELECT count(*) FROM public.sod_rules WHERE is_system) AS system_rules;

-- ============================================================================
-- GOVERNANCE: access certification (PROVISIONING-GOVERNANCE-ARCHITECTURE.md §6.3)
--
-- Periodically the accountable human for each entitlement confirms it is still needed
-- or revokes it. It exists because access accumulates -- people request, nobody
-- removes -- and because an auditor wants evidence a NAMED person reviewed.
--
-- The queue here is deliberately small. Traditional certification exists because all
-- access is standing; PG-4 inverted that, so most grants expire rather than needing
-- review. What genuinely needs certifying is the STANDING grants, which is why
-- standing_only is the default scope.
--
-- ITEMS ARE SNAPSHOTS. Certifying against live data means the thing you approved can
-- change under you mid-review, and the frozen export would not match what the reviewer
-- actually saw.
-- ============================================================================
-- certification_campaigns --------------------------------------------------
CREATE TABLE public.certification_campaigns (
    id           uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id uuid NOT NULL,
    name         text NOT NULL,
    description  text NOT NULL DEFAULT '',

    -- What to review. Typed in Go (services.CampaignScope) but stored as jsonb, so a
    -- new filter dimension does not need a migration. Empty means the default:
    -- standing grants only.
    scope jsonb NOT NULL DEFAULT '{}'::jsonb,

    status text NOT NULL DEFAULT 'draft',
    -- Reviewers get until this date; past it, items are overdue and escalate to the
    -- workspace owner. A campaign with no deadline is one nobody finishes.
    due_at timestamptz,

    -- The frozen export, written at close. This is the artifact an auditor reads, so
    -- it is stored rather than recomputed: recomputing it later would reflect the
    -- world as it is now, not as the reviewer found it.
    export      jsonb,
    generated_at timestamptz,
    closed_at    timestamptz,
    closed_by    uuid,

    -- Denormalised counters, maintained as decisions land, so a campaign list does not
    -- need an aggregate over every item.
    items_total    integer NOT NULL DEFAULT 0,
    items_decided  integer NOT NULL DEFAULT 0,
    items_kept     integer NOT NULL DEFAULT 0,
    items_revoked  integer NOT NULL DEFAULT 0,

    created_by text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT certification_campaigns_pkey PRIMARY KEY (id),
    CONSTRAINT certification_campaigns_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT certification_campaigns_closed_by_fkey FOREIGN KEY (closed_by)
        REFERENCES public.users(id) ON DELETE SET NULL,
    CONSTRAINT certification_campaigns_status_chk CHECK (
        status IN ('draft', 'active', 'closed')),
    -- A closed campaign must have its export. Without this, "closed" could mean
    -- "abandoned" and the audit artifact would be silently absent.
    CONSTRAINT certification_campaigns_closed_chk CHECK (
        status <> 'closed' OR (closed_at IS NOT NULL AND export IS NOT NULL)),
    -- An active campaign must have been generated: an active campaign with no items is
    -- a review nobody can perform.
    CONSTRAINT certification_campaigns_active_chk CHECK (
        status <> 'active' OR generated_at IS NOT NULL)
);

CREATE UNIQUE INDEX certification_campaigns_name_key
    ON public.certification_campaigns(workspace_id, name);
CREATE INDEX idx_certification_campaigns_status
    ON public.certification_campaigns(workspace_id, status, due_at);

-- certification_items ------------------------------------------------------
--
-- One entitlement under review. entitlement_provenance_id is the anchor: provenance is
-- already the append-only record of WHY a grant exists, so an item points at it rather
-- than re-deriving the justification.
CREATE TABLE public.certification_items (
    id          uuid NOT NULL DEFAULT gen_random_uuid(),
    campaign_id uuid NOT NULL,
    workspace_id uuid NOT NULL,

    -- ON DELETE SET NULL, not CASCADE: an item must survive its provenance row being
    -- removed, or closing a campaign could lose the very record it certified.
    entitlement_provenance_id uuid,

    -- The SNAPSHOT. Everything the reviewer saw, frozen at generation.
    subject_type  text NOT NULL,
    subject_id    uuid NOT NULL,
    subject_label text NOT NULL DEFAULT '',
    entitlement_label text NOT NULL DEFAULT '',
    entitlement_type  text NOT NULL DEFAULT '',
    snapshot jsonb NOT NULL DEFAULT '{}'::jsonb,
    -- Assembled evidence: why it was granted, whether it has ever been used, whether
    -- the workload is still running, and any open SoD violation. This is the
    -- difference between a real review and a rubber stamp.
    evidence jsonb NOT NULL DEFAULT '{}'::jsonb,

    -- Who has to decide, resolved at generation: resource-server owner -> the human who
    -- granted it -> workspace owner. Frozen, so a later ownership change cannot
    -- silently move an in-flight review.
    reviewer_user_id uuid,
    reviewer_label   text NOT NULL DEFAULT '',
    reviewer_source  text NOT NULL DEFAULT '',

    decision      text NOT NULL DEFAULT 'pending',
    decision_note text NOT NULL DEFAULT '',
    decided_by    uuid,
    decided_at    timestamptz,
    -- Set when a 'revoke' decision was actually carried out, so a decision that failed
    -- to execute is visibly distinct from one that succeeded.
    revocation_executed_at timestamptz,

    created_at timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT certification_items_pkey PRIMARY KEY (id),
    CONSTRAINT certification_items_campaign_fkey FOREIGN KEY (campaign_id)
        REFERENCES public.certification_campaigns(id) ON DELETE CASCADE,
    CONSTRAINT certification_items_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT certification_items_provenance_fkey FOREIGN KEY (entitlement_provenance_id)
        REFERENCES public.entitlement_provenance(id) ON DELETE SET NULL,
    CONSTRAINT certification_items_reviewer_fkey FOREIGN KEY (reviewer_user_id)
        REFERENCES public.users(id) ON DELETE SET NULL,
    CONSTRAINT certification_items_decided_by_fkey FOREIGN KEY (decided_by)
        REFERENCES public.users(id) ON DELETE SET NULL,
    CONSTRAINT certification_items_decision_chk CHECK (
        decision IN ('pending', 'keep', 'revoke', 'delegate')),
    -- A decision must record who made it and when. An undated decision is not evidence.
    CONSTRAINT certification_items_decided_chk CHECK (
        decision = 'pending' OR (decided_at IS NOT NULL)),
    -- Keeping an entitlement needs a reason as much as revoking one does: "keep"
    -- without justification is exactly the rubber stamp certification exists to stop.
    CONSTRAINT certification_items_keep_note_chk CHECK (
        decision <> 'keep' OR decision_note <> '')
);

-- One item per entitlement per campaign. Without this, re-running generation would
-- duplicate the reviewer's work and double-count the campaign totals.
CREATE UNIQUE INDEX certification_items_unique_key
    ON public.certification_items(campaign_id, entitlement_provenance_id)
    WHERE entitlement_provenance_id IS NOT NULL;

-- The reviewer's queue.
CREATE INDEX idx_certification_items_reviewer
    ON public.certification_items(workspace_id, reviewer_user_id, decision);
CREATE INDEX idx_certification_items_campaign
    ON public.certification_items(campaign_id, decision);

-- verify -------------------------------------------------------------------
SELECT to_regclass('public.certification_campaigns') AS campaigns_table,
       to_regclass('public.certification_items')     AS items_table;

-- ============================================================================
-- GOVERNANCE: in-cluster actuation (PROVISIONING-GOVERNANCE-ARCHITECTURE.md §6.6)
--
-- NOT credential delivery. AuthSec's workload identity model is SECRETLESS: a workload
-- authenticates with a `spiffe-svid` client assertion using an SVID it already holds,
-- so governance grants access to an identity the workload has rather than shipping one
-- to it. What genuinely needs in-cluster action is quarantine ENFORCEMENT (a
-- NetworkPolicy -- `status='quarantined'` was advisory, enforced by nothing) and
-- verifying that a workload really runs as the ServiceAccount its entitlements are
-- anchored to.
--
-- Pull-based: the control plane cannot reach into a customer's cluster and should not
-- want to. An inbound connection is a hole in their network; an outbound poll is not.
-- Leases rather than locks, so a crashed agent's work returns to the queue -- which is
-- why every instruction kind must be idempotent.
-- ============================================================================
-- provisioning_instructions -------------------------------------------------
--
-- A pull-based work queue, one row per cluster-side action. Pull rather than push
-- because the control plane cannot reach into a customer's cluster, and should not want
-- to: an inbound connection is a hole in their network, an outbound poll is not.
--
-- LEASES, NOT LOCKS. An agent claims work with a time-bounded lease. If it crashes
-- mid-apply the lease expires and the instruction returns to pending, so work is never
-- silently lost -- at the cost of a possible re-apply, which is why every instruction
-- kind must be idempotent.
CREATE TABLE public.provisioning_instructions (
    id           uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id uuid NOT NULL,
    -- Which cluster is responsible. NOT NULL: an instruction nobody owns is one nobody
    -- applies, and silently queuing work for a cluster that has no agent is worse than
    -- refusing to queue it.
    discovery_source_id uuid NOT NULL,

    kind    text NOT NULL,
    payload jsonb NOT NULL DEFAULT '{}'::jsonb,
    -- What this instruction is about, for the console and for dedupe.
    discovered_agent_id uuid,
    fingerprint         text NOT NULL DEFAULT '',

    -- Collapses a re-issued instruction onto the existing row rather than queuing the
    -- same action twice. Quarantining an already-quarantined agent should be a no-op,
    -- not a second NetworkPolicy write.
    idempotency_key text NOT NULL,

    status   text NOT NULL DEFAULT 'pending',
    attempts integer NOT NULL DEFAULT 0,

    lease_expires_at timestamptz,
    leased_by        text NOT NULL DEFAULT '',
    applied_at       timestamptz,
    -- What the agent reported. For verify_uptake this is the ANSWER, not just an
    -- acknowledgement, which is why it is structured rather than a status flag.
    result jsonb,
    error  text NOT NULL DEFAULT '',

    created_by text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT provisioning_instructions_pkey PRIMARY KEY (id),
    CONSTRAINT provisioning_instructions_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT provisioning_instructions_source_fkey FOREIGN KEY (discovery_source_id)
        REFERENCES public.discovery_sources(id) ON DELETE CASCADE,
    CONSTRAINT provisioning_instructions_agent_fkey FOREIGN KEY (discovered_agent_id)
        REFERENCES public.discovered_agents(id) ON DELETE SET NULL,
    -- evict_pods stops a contained agent RUNNING, through the Eviction API so that
    -- PodDisruptionBudgets are honoured (EN-6). Quarantine cuts the network and
    -- leaves the process alive; this is the half that stops it.
    -- delete_workload removes the owning controller. Categorically larger than
    -- containing an agent (EN-9), with its own agent switch, namespace list and
    -- RBAC — and it does not survive a GitOps reconciler, which the outcome says
    -- plainly rather than implying a permanence that is not there.
    -- force_delete_pods overrides a PodDisruptionBudget. Never automatic: no
    -- reconciler, policy expiry or retry path can reach it, and the CHECK below
    -- makes its attribution structural rather than conventional.
    CONSTRAINT provisioning_instructions_kind_chk CHECK (
        kind IN ('quarantine', 'unquarantine', 'verify_uptake',
                 'evict_pods', 'delete_workload', 'force_delete_pods')),
    -- Overriding a disruption budget is a decision a person answers for, so an
    -- unattributed or unjustified one is rejected by the DATABASE rather than by
    -- whichever code path happened to remember to check.
    CONSTRAINT provisioning_instructions_force_chk CHECK (
        kind <> 'force_delete_pods'
        OR (created_by <> '' AND coalesce(payload->>'reason', '') <> '')),
    -- 'superseded' is an instruction overtaken by a newer, contradicting decision
    -- before it was applied — a quarantine released before the cluster agent polled.
    -- Kept rather than deleted so an operator can see the decision was overtaken
    -- rather than find a gap where a row used to be. Not "open", so it never blocks a
    -- later enqueue for the same key.
    CONSTRAINT provisioning_instructions_status_chk CHECK (
        status IN ('pending', 'leased', 'applied', 'failed', 'superseded')),
    -- A terminal instruction must say when it finished. An applied row with no
    -- timestamp cannot be reasoned about later.
    CONSTRAINT provisioning_instructions_terminal_chk CHECK (
        status NOT IN ('applied', 'failed') OR applied_at IS NOT NULL),
    -- A failure must say why, or the console can only report that something went wrong.
    CONSTRAINT provisioning_instructions_failure_chk CHECK (
        status <> 'failed' OR error <> '')
);

-- One OPEN instruction per idempotency key. Partial, so the history of completed
-- instructions is unconstrained and an agent can be quarantined, released, and
-- quarantined again.
CREATE UNIQUE INDEX provisioning_instructions_open_key
    ON public.provisioning_instructions(discovery_source_id, idempotency_key)
    WHERE status IN ('pending', 'leased');

-- The agent's poll: pending work for my cluster, oldest first.
CREATE INDEX idx_provisioning_instructions_queue
    ON public.provisioning_instructions(discovery_source_id, status, created_at);
-- The lease reaper.
CREATE INDEX idx_provisioning_instructions_leases
    ON public.provisioning_instructions(lease_expires_at)
    WHERE status = 'leased';
CREATE INDEX idx_provisioning_instructions_agent
    ON public.provisioning_instructions(discovered_agent_id)
    WHERE discovered_agent_id IS NOT NULL;


-- ============================================================================
-- GOVERNANCE: human lifecycle (joiner / mover / leaver)
--
-- RECONCILED, not event-driven. ARCHITECTURE.md §4.5 proposed consuming scim_events;
-- that table is an HTTP AUDIT LOG (method, path, status_code) with no semantic payload,
-- so `PATCH /Users/123` could be a rename, a deactivation, or a group edit and the
-- before/after state is recorded nowhere. JML cannot be derived from it.
--
-- Reconciling is strictly better anyway: it catches changes made through ANY path (SCIM,
-- console, direct SQL), it is idempotent and self-healing, and it needs no cursor --
-- desired state is computable from birthright policies and actual state is already in
-- entitlement_provenance (origin='birthright').
--
-- NOTE: the authoritative deactivation flag on `users` is `active` (models.User.Active,
-- and what the SCIM controller writes). `is_active` is a vestigial duplicate with no
-- model field and no writer -- reading it would make a leaver invisible.
-- ============================================================================
-- birthright_policies -------------------------------------------------------
--
-- "Everyone in this group gets this role on this Application." The joiner half of JML,
-- and the thing a mover diff is computed against.
--
-- Matching is GROUP-based (or workspace-wide). Deliberately not department- or
-- title-based: `users` has no such column, and inventing one would mean matching on a
-- field nothing populates.
CREATE TABLE public.birthright_policies (
    id           uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id uuid NOT NULL,
    name         text NOT NULL,
    description  text NOT NULL DEFAULT '',

    -- WHO it applies to.
    match_kind     text NOT NULL DEFAULT 'group',
    match_group_id uuid,

    -- WHAT they get.
    resource_server_id uuid NOT NULL,
    role_id            uuid NOT NULL,

    -- FOR HOW LONG. NULL duration means a STANDING grant, which the provenance layer
    -- requires a justification for -- so the same "ephemeral by default, permanent is
    -- the audited exception" rule applies to birthrights as to everything else.
    duration      interval,
    justification text NOT NULL DEFAULT '',

    -- What to do when a user STOPS matching (the mover case). Default 'flag', because
    -- auto-revoking on a group change would let a mistyped group membership take
    -- someone's access away with no human in the loop. Revoking is opt-in per policy.
    on_unmatch text NOT NULL DEFAULT 'flag',

    enabled    boolean NOT NULL DEFAULT true,
    created_by text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT birthright_policies_pkey PRIMARY KEY (id),
    CONSTRAINT birthright_policies_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT birthright_policies_group_fkey FOREIGN KEY (match_group_id)
        REFERENCES public.groups(id) ON DELETE CASCADE,
    CONSTRAINT birthright_policies_rs_fkey FOREIGN KEY (resource_server_id)
        REFERENCES public.resource_servers(id) ON DELETE CASCADE,
    CONSTRAINT birthright_policies_role_fkey FOREIGN KEY (role_id)
        REFERENCES public.roles(id) ON DELETE CASCADE,
    CONSTRAINT birthright_policies_match_kind_chk CHECK (match_kind IN ('group', 'all')),
    CONSTRAINT birthright_policies_on_unmatch_chk CHECK (on_unmatch IN ('flag', 'revoke')),
    -- A group policy must name a group; an 'all' policy must not, or it would look
    -- scoped while applying to everyone.
    CONSTRAINT birthright_policies_match_chk CHECK (
        (match_kind = 'group' AND match_group_id IS NOT NULL)
     OR (match_kind = 'all'   AND match_group_id IS NULL)),
    -- A standing birthright must say why it is permanent, mirroring the provenance
    -- rule. Without this, "no duration" would quietly become the easy default for
    -- policies that apply to entire groups -- the widest blast radius there is.
    CONSTRAINT birthright_policies_standing_chk CHECK (
        duration IS NOT NULL OR justification <> ''),
    CONSTRAINT birthright_policies_name_key UNIQUE (workspace_id, name)
);

-- One policy per (match, grant) target. Stops two identically-scoped policies both
-- granting the same role, which would make the reconcile's "does this grant still have
-- a matching policy?" question ambiguous.
CREATE UNIQUE INDEX birthright_policies_target_key
    ON public.birthright_policies(
        workspace_id, match_kind,
        COALESCE(match_group_id, '00000000-0000-0000-0000-000000000000'::uuid),
        resource_server_id, role_id);

CREATE INDEX idx_birthright_policies_enabled
    ON public.birthright_policies(workspace_id) WHERE enabled;
CREATE INDEX idx_birthright_policies_group
    ON public.birthright_policies(match_group_id) WHERE match_group_id IS NOT NULL;

-- ============================================================================
-- Bridge: the k8s runtime inventory <-> the correlated IGA estate.
-- Two agent models coexist and neither subsumes the other: discovered_agents is
-- what is actually running in a cluster, iga_agents is the logical agent across
-- every channel. This is the join, and it only ever PROPOSES -- the models share
-- no identifier, so a weak link needs a recorded human decision (the CHECK below
-- mirrors iga_correlations_weak_chk).
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.discovered_agent_iga_links (
    id                  uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id        uuid NOT NULL,
    discovered_agent_id uuid NOT NULL,
    iga_agent_id        uuid NOT NULL,

    -- The evidence. Recorded so a reviewer can see WHY this was proposed rather
    -- than being asked to trust it: an unexplained proposal is one a reviewer can
    -- only rubber-stamp.
    join_key text NOT NULL DEFAULT '',
    strength text NOT NULL DEFAULT 'weak',

    state      text NOT NULL DEFAULT 'proposed',
    decided_by uuid,
    decided_at timestamptz,

    -- Optimistic concurrency, matching the iga_* decision routes: a decision
    -- carrying a stale version is rejected rather than silently winning.
    version bigint NOT NULL DEFAULT 1,

    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT discovered_agent_iga_links_pkey PRIMARY KEY (id),
    CONSTRAINT discovered_agent_iga_links_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    -- CASCADE on both sides: if either entity goes, the claim that they are the
    -- same thing is meaningless. This is what makes an invalid state
    -- unrepresentable rather than merely unlikely.
    CONSTRAINT discovered_agent_iga_links_agent_fkey FOREIGN KEY (discovered_agent_id)
        REFERENCES public.discovered_agents(id) ON DELETE CASCADE,
    CONSTRAINT discovered_agent_iga_links_iga_fkey FOREIGN KEY (workspace_id, iga_agent_id)
        REFERENCES public.iga_agents (workspace_id, id) ON DELETE CASCADE,

    CONSTRAINT discovered_agent_iga_links_strength_chk CHECK (strength IN ('strong', 'weak')),
    CONSTRAINT discovered_agent_iga_links_state_chk CHECK (
        state IN ('proposed', 'accepted', 'rejected')),
    -- Mirrors iga_correlations_weak_chk. A weak join that claims accepted status
    -- without a decision is a bug, not a shortcut.
    CONSTRAINT discovered_agent_iga_links_weak_chk CHECK (
        state <> 'accepted' OR strength = 'strong' OR decided_by IS NOT NULL),
    -- A decision must say when it happened, or it cannot be reasoned about later.
    CONSTRAINT discovered_agent_iga_links_decided_chk CHECK (
        state = 'proposed' OR decided_at IS NOT NULL),

    -- One link per discovered agent: a k8s workload is one logical agent, or none.
    -- Re-proposing therefore updates in place rather than accumulating rows, and
    -- the repository refuses to overwrite a link that has already been DECIDED --
    -- so a rejected link stays rejected instead of being re-proposed on every
    -- sighting.
    CONSTRAINT discovered_agent_iga_links_agent_key UNIQUE (workspace_id, discovered_agent_id)
);

-- The reverse join: "which running workloads are believed to be this agent?"
-- Staleness branches on evidence mode -- a workflow file untouched for six months
-- is STABLE, a pod unseen for six months is GONE -- so every staleness query
-- filters on mode before it filters on time.
CREATE INDEX IF NOT EXISTS idx_discovered_agents_evidence_mode
    ON public.discovered_agents(workspace_id, evidence_mode, last_seen_at);

-- Partial: declared rows are permanently NULL here, so indexing them is waste.
CREATE INDEX IF NOT EXISTS idx_discovered_agents_observed_running
    ON public.discovered_agents(workspace_id, last_observed_running_at)
 WHERE last_observed_running_at IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_discovered_agent_iga_links_iga
    ON public.discovered_agent_iga_links(workspace_id, iga_agent_id);

-- A reviewer's queue: proposals still awaiting a decision.
CREATE INDEX IF NOT EXISTS idx_discovered_agent_iga_links_proposed
    ON public.discovered_agent_iga_links(workspace_id) WHERE state = 'proposed';


-- ===========================================================================
-- discovery_scan_runs — durable record + work queue for a GitHub scan.
-- Mirrors 007_discovery_scan_runs.sql so a FRESH bootstrap and an UPGRADED
-- database end at the same schema. Keep the two in step: the rationale for
-- every column lives in 007, not here.
-- ===========================================================================

CREATE TABLE IF NOT EXISTS public.discovery_scan_runs (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id uuid NOT NULL,
    -- ON DELETE CASCADE: a scan report for a source that no longer exists has
    -- no reader. The FINDINGS outlive the source (discovered_agents keeps them);
    -- the report of how they were gathered does not.
    source_id    uuid NOT NULL
        REFERENCES public.discovery_sources(id) ON DELETE CASCADE,

    -- queued -> running -> succeeded | failed | cancelled
    status text NOT NULL DEFAULT 'queued',

    -- The PLAN, snapshotted at enqueue time. A scan must report the plan it
    -- actually ran under: if an admin widens the selection while a scan is in
    -- flight, the finished report still describes what was really inspected.
    selection_mode text NOT NULL DEFAULT '',
    branch_mode    text NOT NULL DEFAULT 'default',
    max_branches   integer NOT NULL DEFAULT 0,

    -- Counters. repos_failed and repos_excluded stay separate for the reason
    -- that runs through this whole feature: "we could not look" and "we chose
    -- not to look" are different answers and neither one means "clean".
    repos_selected   integer NOT NULL DEFAULT 0,
    repos_scanned    integer NOT NULL DEFAULT 0,
    repos_failed     integer NOT NULL DEFAULT 0,
    repos_excluded   integer NOT NULL DEFAULT 0,
    repos_truncated  integer NOT NULL DEFAULT 0,
    branches_scanned integer NOT NULL DEFAULT 0,
    -- Branches beyond max_branches. Non-zero must force complete=false: we know
    -- there were more refs and we did not read them.
    branches_skipped integer NOT NULL DEFAULT 0,
    files_fetched    integer NOT NULL DEFAULT 0,
    -- Files the scan could not read. Distinct from repos_failed: a readable
    -- repository can still hold a file we failed to fetch, and reporting only
    -- the repository count shows "0 failed" beside a page of file errors.
    files_failed     integer NOT NULL DEFAULT 0,
    sightings_new    integer NOT NULL DEFAULT 0,
    sightings_bumped integer NOT NULL DEFAULT 0,

    -- complete_for_selected_scope. Only true when every selected unit was fully
    -- read. Never averaged, never inferred from "no errors logged".
    complete boolean NOT NULL DEFAULT false,

    -- Monotonic "we know we missed something": set the first time any unit is
    -- unreadable, any tree is truncated, or the branch cap bites, and never
    -- cleared.
    --
    -- It exists because `complete` cannot be written while a run is in flight —
    -- the CHECK below reserves it for a finished run, so that a queued or failed
    -- row can never read as an authoritative all-clear. Without a separate flag,
    -- a scan interrupted and resumed would have no way to carry "attempt one hit
    -- a 403" across the restart, and would finish claiming complete coverage it
    -- never had. Completeness is therefore DERIVED at the end: succeeded AND NOT
    -- degraded.
    degraded boolean NOT NULL DEFAULT false,

    excluded_repositories jsonb NOT NULL DEFAULT '[]'::jsonb,
    warnings              jsonb NOT NULL DEFAULT '[]'::jsonb,
    error                 text  NOT NULL DEFAULT '',

    -- Resume cursor: {"done": ["acme/payments@main", ...]}. A unit already in
    -- here is skipped on a retry, so an interrupted scan continues rather than
    -- re-paying for the repositories it already read.
    cursor jsonb NOT NULL DEFAULT '{}'::jsonb,

    -- Lease. leased_until in the past means the worker holding it died; another
    -- worker may take the run over. attempts bounds that so a run that crashes
    -- the worker every time is marked failed instead of looping forever.
    attempts     integer NOT NULL DEFAULT 0,
    max_attempts integer NOT NULL DEFAULT 3,
    leased_by    text NOT NULL DEFAULT '',
    leased_until timestamptz,
    heartbeat_at timestamptz,

    requested_by text NOT NULL DEFAULT '',
    queued_at    timestamptz NOT NULL DEFAULT now(),
    started_at   timestamptz,
    finished_at  timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT discovery_scan_runs_status_chk CHECK (
        status IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')
    ),
    CONSTRAINT discovery_scan_runs_branch_mode_chk CHECK (
        branch_mode IN ('default', 'all')
    ),
    -- A finished run must say when it finished, and an unfinished one must not
    -- claim to have. Without this a crashed worker can leave a row that reads
    -- as succeeded-but-still-running.
    CONSTRAINT discovery_scan_runs_finished_chk CHECK (
        (status IN ('succeeded', 'failed', 'cancelled')) = (finished_at IS NOT NULL)
    ),
    -- Completeness is only meaningful for a run that finished successfully.
    -- A queued or failed run asserting complete=true would be read by the
    -- console as an authoritative all-clear it never earned.
    CONSTRAINT discovery_scan_runs_complete_chk CHECK (
        NOT complete OR status = 'succeeded'
    )
);

-- One active scan per source. An admin double-clicking Scan, or a webhook
-- firing while a manual scan runs, must not put two workers on the same
-- repositories: they would race on the same fingerprints and bill twice for
-- identical work. The partial predicate lets history accumulate freely.
CREATE UNIQUE INDEX IF NOT EXISTS uq_discovery_scan_runs_active
    ON public.discovery_scan_runs (source_id)
    WHERE status IN ('queued', 'running');

-- The worker's claim query: oldest queued (or expired-lease) run first.
CREATE INDEX IF NOT EXISTS idx_discovery_scan_runs_claim
    ON public.discovery_scan_runs (status, leased_until, queued_at);

-- The console's history query: newest first for one source.
CREATE INDEX IF NOT EXISTS idx_discovery_scan_runs_source
    ON public.discovery_scan_runs (workspace_id, source_id, queued_at DESC);

-- ===========================================================================
-- enforcement_plans -- the document the in-cluster agent polls.
--
-- The control plane originates no connection into a customer cluster (EN-0), so a
-- quarantine decision reaches the cluster exactly one way: the agent asks on its
-- actuation interval and is handed a WHOLE plan. Whole, not a delta -- a missed
-- delta silently un-enforces, whereas a whole plan is self-correcting on the next
-- poll. The list is an explicit set of fingerprints (EN-3), never a predicate, so a
-- detection bug can lengthen the list but can never widen what the agent evaluates.
--
-- Persisted rather than computed and discarded because the question asked after a
-- workload was blocked is "what were we enforcing at the time", which today's state
-- cannot answer.
-- ===========================================================================

CREATE TABLE IF NOT EXISTS public.enforcement_plans (
    id           uuid NOT NULL DEFAULT gen_random_uuid(),
    workspace_id uuid NOT NULL,

    -- WHICH CLUSTER. Per-connector, so one cluster's plan can never contain
    -- another's fingerprints -- what bounds a leaked actuation token to the cluster
    -- it was minted for.
    discovery_source_id uuid NOT NULL,

    -- Monotonic per connector. The agent reports the version it is enforcing; the
    -- difference between that and this IS the enforcement gap.
    version bigint NOT NULL,

    -- The document that was served. jsonb rather than json so it stays QUERYABLE
    -- -- "which clusters were ever told to contain this fingerprint" is one scan
    -- -- at the cost of normalised key order, which no reader depends on.
    plan jsonb NOT NULL DEFAULT '{}'::jsonb,

    -- Content hash over the deny list. A poll that finds the plan unchanged mints
    -- NO row: version is bumped by content, not by traffic, or a 30-second poll
    -- would write 2,880 identical rows a day and the version number would stop
    -- meaning "something changed".
    content_hash text NOT NULL DEFAULT '',

    generated_at timestamptz NOT NULL DEFAULT now(),
    created_at   timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT enforcement_plans_pkey PRIMARY KEY (id),
    CONSTRAINT enforcement_plans_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT enforcement_plans_source_fkey FOREIGN KEY (discovery_source_id)
        REFERENCES public.discovery_sources(id) ON DELETE CASCADE,
    -- Monotonicity is enforced HERE, not in application code. Two agent replicas
    -- polling in the same instant both compute version N+1; one insert wins and the
    -- loser re-reads. Without this the two would publish divergent plans under one
    -- version number, and the version would stop identifying a document.
    CONSTRAINT enforcement_plans_version_key UNIQUE (discovery_source_id, version),
    CONSTRAINT enforcement_plans_version_chk CHECK (version > 0)
);

CREATE INDEX IF NOT EXISTS idx_enforcement_plans_latest
    ON public.enforcement_plans(discovery_source_id, version DESC);
CREATE INDEX IF NOT EXISTS idx_enforcement_plans_workspace
    ON public.enforcement_plans(workspace_id, generated_at DESC);


-- ===========================================================================
-- discovery_rule_catalogs — per-workspace detection-pattern overlay.
-- Mirrors 009_discovery_rule_catalogs.sql so a FRESH bootstrap and an
-- UPGRADED database end at the same schema. Rationale lives in 009.
-- ===========================================================================

CREATE TABLE IF NOT EXISTS public.discovery_rule_catalogs (
    -- One overlay per workspace. The workspace IS the key: a second row would
    -- mean two answers to "what does this workspace search for".
    workspace_id uuid PRIMARY KEY,

    -- The overlay: {"vocabularies":{...},"rules":{...},"custom_rules":[...]}.
    -- Shape and limits are enforced in Go before write; see
    -- services/iga_rule_catalog_config.go.
    overlay jsonb NOT NULL DEFAULT '{}'::jsonb,

    -- Version of the built-in catalogue this overlay was authored against.
    -- Kept so that a later built-in change that conflicts with an overlay can be
    -- reported to the customer instead of quietly resolved.
    based_on text NOT NULL DEFAULT '',

    -- Content hash of the overlay, recomputed on write. Combined with the
    -- built-in version it forms the effective catalogue version stamped onto
    -- every finding.
    overlay_hash text NOT NULL DEFAULT '',

    updated_by text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);


-- ===========================================================================
-- cloud_connector — one onboarded cloud account, project or subscription.
-- Mirrors 010_cloud_discovery_connector.sql so a FRESH bootstrap and an
-- UPGRADED database end at the same schema. Rationale, and the recorded
-- deviations from the shared cross-cloud schema note, live in 010.
-- ===========================================================================

CREATE TABLE IF NOT EXISTS public.cloud_connector (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id uuid NOT NULL,

    -- aws | gcp | azure.
    provider text NOT NULL,

    -- account | project | folder | org | subscription.
    scope_kind text NOT NULL,

    -- The provider's own identifier for the scope, verbatim. A join key, never
    -- a display name.
    scope_id text NOT NULL,

    -- Azure tenant, GCP org. NULL, not '', when there is no parent.
    parent_scope_id text,

    -- A HANDLE, never key material: for AWS, the secrets-store path holding the
    -- ExternalId.
    auth_ref text NOT NULL DEFAULT '',

    -- active | revoked | error.
    status text NOT NULL DEFAULT 'active',

    -- Bumped once per scan; drives reconciliation against last_seen_generation.
    scan_generation integer NOT NULL DEFAULT 0,

    -- Per surface (per region x surface for AWS): reached | denied |
    -- not_configured | throttled. Keeps "could not read" distinguishable from
    -- "found nothing".
    coverage jsonb NOT NULL DEFAULT '{}'::jsonb,

    -- Provider extras. For AWS: role_arn, regions, caller_arn.
    attrs jsonb NOT NULL DEFAULT '{}'::jsonb,

    -- When the connection was last PROVEN by assuming the role and reading the
    -- identity back. NULL means never proven, not broken.
    verified_at timestamptz,
    last_error  text NOT NULL DEFAULT '',

    created_by text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT cloud_connector_provider_chk CHECK (
        provider IN ('aws', 'gcp', 'azure')
    ),
    -- 'tenant' (141): an Entra tenant's Microsoft Graph connection, with its
    -- subscriptions as 'subscription' rows naming it in parent_scope_id.
    CONSTRAINT cloud_connector_scope_kind_chk CHECK (
        scope_kind IN ('account', 'project', 'folder', 'org', 'subscription', 'tenant')
    ),
    CONSTRAINT cloud_connector_status_chk CHECK (
        status IN ('active', 'revoked', 'error')
    ),
    CONSTRAINT cloud_connector_scope_id_chk CHECK (scope_id <> ''),
    CONSTRAINT cloud_connector_error_chk CHECK (
        status <> 'error' OR last_error <> ''
    ),
    CONSTRAINT cloud_connector_auth_ref_chk CHECK (
        status <> 'active' OR auth_ref <> ''
    ),
    CONSTRAINT cloud_connector_scan_generation_chk CHECK (scan_generation >= 0),
    -- from 039_cloud_connector_error_code.sql
    last_error_code text DEFAULT ''::text NOT NULL
);

-- One row per onboarded scope; the conflict target for the onboarding upsert.
CREATE UNIQUE INDEX IF NOT EXISTS uq_cloud_connector_scope
    ON public.cloud_connector (workspace_id, provider, scope_id);

CREATE INDEX IF NOT EXISTS idx_cloud_connector_workspace
    ON public.cloud_connector (workspace_id, provider, status);


-- ===========================================================================
-- cloud_identity / cloud_secret — the identity foundation of cloud discovery.
-- Mirrors 011_cloud_identity_and_secret.sql so a FRESH bootstrap and an
-- UPGRADED database end at the same schema. Rationale lives in 011, including
-- why created_at holds the PROVIDER's creation time rather than the row's.
-- ===========================================================================

-- ===========================================================================
-- cloud_identity — what code runs as.
-- ===========================================================================

CREATE TABLE IF NOT EXISTS public.cloud_identity (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id uuid NOT NULL,

    -- The connector that most recently saw this identity. ON DELETE CASCADE:
    -- disconnecting an account removes what that account's connector found.
    -- There is no orphan state worth keeping — an identity with no way to reach
    -- it can never be refreshed, re-verified or acted on.
    connector_id uuid NOT NULL
        REFERENCES public.cloud_connector(id) ON DELETE CASCADE,

    -- The real provider object name, never an AuthSec abstraction.
    --   AWS   iam_role | iam_user   (agentcore_workload_identity to follow)
    --   GCP   service_account
    --   AZURE service_principal | managed_identity
    kind text NOT NULL,

    -- The provider's own id, verbatim. For AWS the role or user ARN. This is
    -- the cross-connector join key, which is why it is unique per workspace
    -- rather than per connector: the shared note's rule is "one identity, one
    -- row — two connectors seeing the same principal update the same row,
    -- matched on native_id". An ARN already encodes its account, so this cannot
    -- collide across two legitimately different principals.
    native_id text NOT NULL,

    name text NOT NULL DEFAULT '',

    -- PROVIDER creation time. See the header. Nullable because a provider may
    -- not report one.
    created_at timestamptz,

    -- NULL means UNKNOWN, never "never used". The distinction is load-bearing:
    -- an unused over-privileged role is a finding, and an unknown one is a gap
    -- in our coverage. Reporting the second as the first would manufacture
    -- findings out of our own blind spots.
    last_used_at timestamptz,

    -- AWS has no disable switch for a role or user, so this is always true
    -- there. It exists for the providers that do.
    enabled boolean NOT NULL DEFAULT true,

    -- Small provider extras. For AWS: the unique id (AROA.../AIDA...), path,
    -- description, tags, max session duration.
    --
    -- The unique id lives here rather than replacing native_id as the key: the
    -- ARN is what every other connector and every policy document refers to, so
    -- it has to stay the join key. But a role deleted and recreated with the
    -- same name has the SAME ARN and a DIFFERENT unique id, so keeping the id
    -- is the only way to notice that the principal is not the one we saw last
    -- week.
    attrs jsonb NOT NULL DEFAULT '{}'::jsonb,

    -- Reconciliation. Stamped with cloud_connector.scan_generation on every
    -- scan that sees this row. A row whose generation has fallen behind was not
    -- seen last time — which is only meaningful if that surface was actually
    -- reached, hence cloud_connector.coverage.
    last_seen_generation integer NOT NULL DEFAULT 0,

    -- OUR bookkeeping, deliberately named apart from created_at.
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at  timestamptz NOT NULL DEFAULT now(),
    row_updated_at timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT cloud_identity_kind_chk CHECK (kind <> ''),
    CONSTRAINT cloud_identity_native_id_chk CHECK (native_id <> ''),
    CONSTRAINT cloud_identity_generation_chk CHECK (last_seen_generation >= 0),
    -- from 035_aws_collection_model.sql
    trust_document jsonb,
    trust_document_hash text DEFAULT ''::text NOT NULL,
    trust_parse_error text DEFAULT ''::text NOT NULL
);

-- One identity, one row. The conflict target for the scan's upsert, and what
-- makes a repeat scan an update rather than a duplicate.
CREATE UNIQUE INDEX IF NOT EXISTS uq_cloud_identity_native
    ON public.cloud_identity (workspace_id, native_id);

-- The scan's own reconciliation query: everything this connector saw, by
-- generation.
CREATE INDEX IF NOT EXISTS idx_cloud_identity_connector_generation
    ON public.cloud_identity (connector_id, last_seen_generation);

-- The console's list query.
CREATE INDEX IF NOT EXISTS idx_cloud_identity_workspace_kind
    ON public.cloud_identity (workspace_id, kind);

-- ===========================================================================
-- cloud_secret — the long-lived secret that proves an identity.
-- ===========================================================================
--
-- METADATA ONLY. There is no column here that accepts a secret value, and that
-- is a deliberate structural guarantee rather than a convention: a schema with
-- nowhere to put a value cannot leak one through a careless INSERT, a debug
-- log of a row, or a database backup. native_id holds a key IDENTIFIER — an
-- AWS access key id (AKIA...), which is public in the sense that it appears in
-- CloudTrail and in the credential report.

CREATE TABLE IF NOT EXISTS public.cloud_secret (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id uuid NOT NULL,
    connector_id uuid NOT NULL
        REFERENCES public.cloud_connector(id) ON DELETE CASCADE,

    -- The identity this secret proves. NOT NULL: an access key without its user
    -- is not a finding, it is a fragment.
    --
    -- NOTE for the schema owner: AgentCore OAuth2 and API-key credential
    -- providers are account-scoped rather than owned by one identity, so
    -- writing them here (planned for ticket [3]) will need this relaxed to
    -- nullable. Raised in the AWS plan's section 6 and not yet decided; left
    -- NOT NULL until it is, because loosening a constraint later is an
    -- expand-only change while tightening one is not.
    identity_id uuid NOT NULL
        REFERENCES public.cloud_identity(id) ON DELETE CASCADE,

    -- AWS access_key. GCP sa_json_key. AZURE client_secret | certificate.
    kind text NOT NULL,

    -- The key IDENTIFIER only. Never material.
    native_id text NOT NULL,

    -- PROVIDER creation time. "Age is the finding" — this is the column the
    -- stale-credential report reads.
    created_at timestamptz,

    -- NULL where the provider has no expiry, which is the case for every AWS
    -- access key. Not "no expiry recorded" — AWS access keys genuinely do not
    -- expire, which is itself why their age matters.
    expires_at timestamptz,

    -- NULL means unknown, never "never used". AWS reports a key that has never
    -- been used by omitting the date, so the scanner must not turn that into a
    -- zero timestamp.
    last_used_at timestamptz,

    -- active | inactive, the provider's own words.
    status text NOT NULL DEFAULT 'active',

    attrs jsonb NOT NULL DEFAULT '{}'::jsonb,

    last_seen_generation integer NOT NULL DEFAULT 0,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at  timestamptz NOT NULL DEFAULT now(),
    row_updated_at timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT cloud_secret_kind_chk CHECK (kind <> ''),
    CONSTRAINT cloud_secret_native_id_chk CHECK (native_id <> ''),
    CONSTRAINT cloud_secret_status_chk CHECK (status IN ('active', 'inactive')),
    CONSTRAINT cloud_secret_generation_chk CHECK (last_seen_generation >= 0)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_cloud_secret_native
    ON public.cloud_secret (workspace_id, native_id);

CREATE INDEX IF NOT EXISTS idx_cloud_secret_identity
    ON public.cloud_secret (identity_id);

CREATE INDEX IF NOT EXISTS idx_cloud_secret_connector_generation
    ON public.cloud_secret (connector_id, last_seen_generation);

-- Stale-credential reporting: oldest active keys first, which is the whole
-- point of holding created_at.
CREATE INDEX IF NOT EXISTS idx_cloud_secret_age
    ON public.cloud_secret (workspace_id, status, created_at);

-- ===========================================================================
-- cloud_assume_edge — who may become an identity. Mirrors
-- 012_cloud_assume_edge.sql so a fresh bootstrap and an existing database that
-- ran the migration reach the same end state.
-- ===========================================================================

CREATE TABLE IF NOT EXISTS public.cloud_assume_edge (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id uuid NOT NULL,
    connector_id uuid NOT NULL
        REFERENCES public.cloud_connector(id) ON DELETE CASCADE,
    identity_id uuid NOT NULL
        REFERENCES public.cloud_identity(id) ON DELETE CASCADE,

    subject_kind text NOT NULL,
    subject text NOT NULL,
    issuer text,
    mechanism text NOT NULL,
    k8s_ref text,

    attrs jsonb NOT NULL DEFAULT '{}'::jsonb,

    last_seen_generation integer NOT NULL DEFAULT 0,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at  timestamptz NOT NULL DEFAULT now(),
    row_updated_at timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT cloud_assume_edge_subject_kind_chk CHECK (subject_kind <> ''),
    CONSTRAINT cloud_assume_edge_mechanism_chk CHECK (mechanism <> ''),
    CONSTRAINT cloud_assume_edge_subject_chk CHECK (subject <> ''),
    CONSTRAINT cloud_assume_edge_k8s_ref_chk CHECK (
        subject_kind <> 'k8s_service_account' OR k8s_ref IS NOT NULL
    ),
    CONSTRAINT cloud_assume_edge_generation_chk CHECK (last_seen_generation >= 0)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_cloud_assume_edge_subject
    ON public.cloud_assume_edge (identity_id, subject_kind, subject);

CREATE INDEX IF NOT EXISTS idx_cloud_assume_edge_connector_generation
    ON public.cloud_assume_edge (connector_id, last_seen_generation);

CREATE INDEX IF NOT EXISTS idx_cloud_assume_edge_k8s_ref
    ON public.cloud_assume_edge (k8s_ref, issuer) WHERE k8s_ref IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_cloud_assume_edge_identity
    ON public.cloud_assume_edge (identity_id);

-- ===========================================================================
-- cloud_resource / cloud_permission — what an identity may reach, and what it
-- is granted to do there. Mirrors 013_cloud_permission_and_resource.sql so a
-- fresh bootstrap and an existing database that ran the migration reach the
-- same end state.
-- ===========================================================================

CREATE TABLE IF NOT EXISTS public.cloud_resource (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id uuid NOT NULL,
    connector_id uuid NOT NULL
        REFERENCES public.cloud_connector(id) ON DELETE CASCADE,

    kind text NOT NULL,
    native_id text NOT NULL,
    name text NOT NULL DEFAULT '',

    -- The account from the resource's OWN arn, not the connector that observed
    -- it. A policy may name a resource in another account; reporting the
    -- scanned account for every row made that look local. See 021.
    resource_account text NOT NULL DEFAULT '',
    is_external boolean NOT NULL DEFAULT false,
    -- An S3 object's key. A bucket and an object inside it are different grant
    -- targets with different blast radius.
    object_key text NOT NULL DEFAULT '',

    sensitivity text NOT NULL DEFAULT 'low',
    -- Where the rating came from, so "High" is inspectable rather than taken
    -- on trust. Today AuthSec only writes heuristic_service.
    sensitivity_source text NOT NULL DEFAULT 'heuristic_service',
    sensitivity_reason text NOT NULL DEFAULT '',

    last_seen_generation integer NOT NULL DEFAULT 0,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at  timestamptz NOT NULL DEFAULT now(),
    row_updated_at timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT cloud_resource_sensitivity_source_chk CHECK (
        sensitivity_source IN ('heuristic_service', 'provider_metadata',
                               'customer_classification', 'unknown')
    ),
    CONSTRAINT cloud_resource_external_chk CHECK (
        NOT is_external OR resource_account <> ''
    ),
    CONSTRAINT cloud_resource_object_key_chk CHECK (
        object_key = '' OR kind = 's3_object'
    ),
    CONSTRAINT cloud_resource_kind_chk CHECK (kind <> ''),
    CONSTRAINT cloud_resource_native_id_chk CHECK (native_id <> ''),
    CONSTRAINT cloud_resource_sensitivity_chk CHECK (
        sensitivity IN ('low', 'med', 'high')
    ),
    CONSTRAINT cloud_resource_generation_chk CHECK (last_seen_generation >= 0)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_cloud_resource_native
    ON public.cloud_resource (workspace_id, native_id);

CREATE INDEX IF NOT EXISTS idx_cloud_resource_connector_generation
    ON public.cloud_resource (connector_id, last_seen_generation);

CREATE TABLE IF NOT EXISTS public.cloud_permission (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id uuid NOT NULL,
    connector_id uuid NOT NULL
        REFERENCES public.cloud_connector(id) ON DELETE CASCADE,
    identity_id uuid NOT NULL
        REFERENCES public.cloud_identity(id) ON DELETE CASCADE,
    resource_id uuid
        REFERENCES public.cloud_resource(id) ON DELETE CASCADE,

    plane text NOT NULL DEFAULT 'cloud',
    effect text NOT NULL,
    role_name text,
    actions text[] NOT NULL,
    -- NotAction / NotResource: the negated halves of a statement. Kept because
    -- a statement stripped of them reads as broader than it is; see 019.
    not_actions text[],
    not_resources text[],
    -- The Condition block verbatim. Stored, never evaluated.
    condition jsonb,
    -- unknown | unconstrained | conditional | negated | bounded. Only
    -- 'unconstrained' may be rendered as plain access; 'unknown' means nobody
    -- has looked yet, which is why it is the default.
    constraint_state text NOT NULL DEFAULT 'unknown',
    scope_kind text NOT NULL,
    derivation text NOT NULL DEFAULT 'granted',
    sensitivity text NOT NULL DEFAULT 'low',
    last_exercised_at timestamptz,
    native_id text NOT NULL,

    last_seen_generation integer NOT NULL DEFAULT 0,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at  timestamptz NOT NULL DEFAULT now(),
    row_updated_at timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT cloud_permission_plane_chk CHECK (plane IN ('cloud', 'api')),
    CONSTRAINT cloud_permission_effect_chk CHECK (effect IN ('allow', 'deny')),
    CONSTRAINT cloud_permission_scope_kind_chk CHECK (
        scope_kind IN ('resource', 'prefix', 'account_wide')
    ),
    CONSTRAINT cloud_permission_scope_resource_chk CHECK (
        (scope_kind = 'resource') = (resource_id IS NOT NULL)
    ),
    CONSTRAINT cloud_permission_derivation_v2_chk CHECK (
        derivation IN ('granted', 'effective', 'boundary')
    ),
    CONSTRAINT cloud_permission_constraint_state_chk CHECK (
        constraint_state IN ('unknown', 'unconstrained', 'conditional', 'negated', 'bounded')
    ),
    CONSTRAINT cloud_permission_condition_state_chk CHECK (
        condition IS NULL OR constraint_state <> 'unconstrained'
    ),
    CONSTRAINT cloud_permission_negation_state_chk CHECK (
        (COALESCE(array_length(not_actions, 1), 0) = 0
         AND COALESCE(array_length(not_resources, 1), 0) = 0)
        OR constraint_state <> 'unconstrained'
    ),
    CONSTRAINT cloud_permission_sensitivity_chk CHECK (
        sensitivity IN ('low', 'med', 'high')
    ),
    CONSTRAINT cloud_permission_actions_present_chk CHECK (
        COALESCE(array_length(actions, 1), 0) > 0
        OR COALESCE(array_length(not_actions, 1), 0) > 0
    ),
    CONSTRAINT cloud_permission_native_id_chk CHECK (native_id <> ''),
    CONSTRAINT cloud_permission_generation_chk CHECK (last_seen_generation >= 0)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_cloud_permission_grant
    ON public.cloud_permission (identity_id, native_id, resource_id)
    NULLS NOT DISTINCT;

CREATE INDEX IF NOT EXISTS idx_cloud_permission_connector_generation
    ON public.cloud_permission (connector_id, last_seen_generation);

CREATE INDEX IF NOT EXISTS idx_cloud_permission_identity
    ON public.cloud_permission (identity_id);

CREATE INDEX IF NOT EXISTS idx_cloud_permission_resource
    ON public.cloud_permission (resource_id) WHERE resource_id IS NOT NULL;

-- ===========================================================================
-- cloud_workload / cloud_usage / cloud_scan_checkpoint — mirrors migrations
-- 015, 016 and 017. A fresh database built from this file was missing all
-- three, so bootstrap and migrated schemas disagreed: scans failed on a new
-- install with "relation cloud_scan_checkpoint does not exist" while an
-- upgraded database worked. Keep these in step with those migrations.
-- ===========================================================================

-- ---- from 015_cloud_workload.sql ----
-- 015_cloud_workload.sql
--
-- The compute that RUNS as a cloud identity: a Lambda function, an ECS task
-- definition, an EC2 instance, a Bedrock agent, a Bedrock AgentCore runtime.
--
-- WHY A NEW TABLE AND NOT iga_agent_instances. iga_agent_instances is the
-- canonical home for a workload once something has decided it belongs to an
-- agent: its agent_id is NOT NULL with a foreign key to iga_agents, so a row
-- cannot exist before that decision is made. Discovery does not make that
-- decision. A scan of an AWS account finds hundreds of Lambda functions, most
-- of which are not agents, and inserting an iga_agents row for each one to
-- satisfy the foreign key would assert agent-ness the scan never established --
-- and would duplicate the agents the Kubernetes connector already writes for
-- the same workloads.
--
-- So this table records the OBSERVATION ("this compute exists and runs as this
-- role") and stops there. Whether a given workload is an agent, and which
-- agent, is a separate judgement a later ticket makes -- at which point this
-- table is the input to it, not a thing to be migrated away. correlated_agent_id
-- is deliberately absent for the same reason: adding it would invite this table
-- to answer a question it cannot.
--
-- WHY IT IS NOT cloud_identity. A workload is not an identity. It HAS one: the
-- role it runs as, which cloud_identity already holds because ticket [1]
-- discovered it independently from IAM. identity_id is that role, and it is
-- nullable because the link is the thing most likely to be missing -- a Lambda
-- with no execution role attached, a task definition naming a role in another
-- account, or an IAM read that was denied while the Lambda read succeeded.
-- A workload with a NULL identity_id is a real finding (compute nobody can
-- attribute), not a broken row.
--
-- WHY runtime_kind IS TEXT. Same argument as cloud_resource.kind: AWS ships new
-- compute services, and an enum would need a migration for each. The values AWS
-- discovery writes today are lambda_function, ecs_task_definition, ec2_instance,
-- bedrock_agent and bedrock_agentcore_runtime; GCP and Azure will add their own
-- without touching this file.
--
-- WHY THE ECS ROLE DISTINCTION IS RECORDED IN attrs, NOT A COLUMN. An ECS task
-- definition names two roles: taskRoleArn, which the application acts as, and
-- executionRoleArn, which ECS itself uses to pull images and write logs.
-- identity_id is always the TASK role -- attributing a container's permissions
-- to the execution role would report the wrong permissions entirely. The
-- execution role is kept in attrs for the reader who needs it, because it is an
-- ECS-only concept and does not belong in a cross-cloud column.
--
-- NO SECRET VALUES. Lambda returns environment variable VALUES with the
-- function, and there is no IAM action that returns the names alone. Only names
-- are recorded here, in attrs; values are discarded at parse time. That is a
-- code obligation (see internal/awsdiscovery/workloads.go) because IAM cannot
-- enforce it, and this table has no column a value could be written to.
--
-- Applied at boot by internal/migration/runner.go, which wraps each file in its
-- own transaction. This file must not open one of its own.

CREATE TABLE IF NOT EXISTS public.cloud_workload (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id uuid NOT NULL,
    connector_id uuid NOT NULL
        REFERENCES public.cloud_connector(id) ON DELETE CASCADE,

    -- The role this compute runs as. NULL means unattributed, which is a
    -- finding, not a defect -- see the header. ON DELETE SET NULL rather than
    -- CASCADE: if the role is deleted the workload still exists and still
    -- matters; losing the row would hide compute that just became
    -- unattributable.
    identity_id uuid
        REFERENCES public.cloud_identity(id) ON DELETE SET NULL,

    -- lambda_function | ecs_task_definition | ec2_instance | bedrock_agent |
    -- bedrock_agentcore_runtime. Text, not an enum -- see the header.
    runtime_kind text NOT NULL,

    -- The provider's own identifier, verbatim: a function ARN, a task
    -- definition ARN, an instance id, an agent id. The cross-scan join key.
    native_id text NOT NULL,

    name text NOT NULL DEFAULT '',

    -- The region the workload was found in. Unlike IAM, every service in this
    -- table is regional, and the same name can exist in two regions as two
    -- different workloads.
    region text NOT NULL DEFAULT '',

    -- Provider-specific detail: the ECS execution role, a Lambda's environment
    -- variable NAMES (never values), an EC2 instance profile ARN, a Bedrock
    -- foundation model. Never a secret value.
    attrs jsonb NOT NULL DEFAULT '{}'::jsonb,

    -- Reconciliation, identical in shape to cloud_identity, cloud_secret and
    -- cloud_assume_edge, and driven by the same connector generation.
    last_seen_generation integer NOT NULL DEFAULT 0,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at  timestamptz NOT NULL DEFAULT now(),
    row_updated_at timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT cloud_workload_runtime_kind_chk CHECK (runtime_kind <> ''),
    CONSTRAINT cloud_workload_native_id_chk CHECK (native_id <> ''),
    CONSTRAINT cloud_workload_generation_chk CHECK (last_seen_generation >= 0)
);

-- One row per workload per workspace. native_id is an ARN or an instance id,
-- already unique per account and region, so a re-scan updates rather than
-- duplicating. Scoped by workspace, not connector: re-onboarding an account
-- produces the same connector row, and two workspaces may legitimately watch
-- the same account.
CREATE UNIQUE INDEX IF NOT EXISTS uq_cloud_workload_native
    ON public.cloud_workload (workspace_id, native_id);

-- The scan's own reconciliation query.
CREATE INDEX IF NOT EXISTS idx_cloud_workload_connector_generation
    ON public.cloud_workload (connector_id, last_seen_generation);

-- "What runs as this role" -- the question this table exists to answer, and the
-- join a later classification ticket walks to decide whether a role's compute
-- makes it an agent.
CREATE INDEX IF NOT EXISTS idx_cloud_workload_identity
    ON public.cloud_workload (identity_id)
    WHERE identity_id IS NOT NULL;

-- "Show me every unattributed workload" -- compute nobody can tie to a role.
CREATE INDEX IF NOT EXISTS idx_cloud_workload_unattributed
    ON public.cloud_workload (workspace_id, runtime_kind)
    WHERE identity_id IS NULL;

-- ---- from 016_cloud_usage.sql ----
-- 016_cloud_usage.sql
--
-- Whether a permission was ever actually EXERCISED, as opposed to merely
-- granted. The difference between "this role can read every bucket" and "this
-- role has not touched S3 in 400 days" is the whole basis of a least-privilege
-- recommendation, and nothing in tickets [1] or [2] could tell them apart.
--
-- WHY THE GRAIN IS (identity, service) AND NOT (identity, action). Because that
-- is the grain AWS gives us. iam:GetServiceLastAccessedDetails reports per
-- SERVICE -- "s3, last accessed 400 days ago" -- and not per action, so it can
-- support "never touched S3" but never "used GetObject and never PutObject".
-- Recording a finer grain than the source supports would invent precision:
-- every action row would carry the same date, and a reader would reasonably
-- conclude we had per-action evidence. CloudTrail does give per-call detail and
-- would justify a finer grain, but it is rate-capped at roughly two requests a
-- second, so it is an opt-in upgrade rather than the default path -- which is
-- why source is a column and not an assumption.
--
-- WHY last_used_at IS NULLABLE AND WHAT NULL MEANS. NULL is "AWS reports this
-- service was never accessed in the tracking window", which is a positive
-- finding and the most actionable row in the table. It is NOT missing data: a
-- service AuthSec could not read produces no row at all, not a row with a NULL
-- date. The same rule the rest of this schema follows -- unreached is not
-- missing -- applies here, and keeping the two distinguishable is why an absent
-- row and a NULL date have to mean different things.
--
-- WHY THIS TABLE DOES NOT POINT AT cloud_permission. It would be the obvious
-- join, and it is wrong: service-last-accessed data is reported against a
-- PRINCIPAL, not against a policy statement. One identity's S3 access may come
-- from four statements across three policies, and AWS gives no signal about
-- which of them was the one exercised. Attaching a date to a specific statement
-- would be a guess. Aggregating from here up to cloud_permission.
-- last_exercised_at is a decision for the ticket that computes it, with its own
-- documented rule for how a service-level date maps onto statement-level rows.
--
-- WHY THE READ IS ASYNCHRONOUS, AND WHY THAT SHOWS UP IN THE SCHEMA.
-- iam:GenerateServiceLastAccessedDetails returns a JobId; the caller then polls
-- iam:GetServiceLastAccessedDetails until the job reports COMPLETED. Every
-- other AWS read in this schema is a synchronous request inside a loop. That is
-- why generated_at is recorded separately from last_seen_at: the report AWS
-- produced has its own as-of time, which can be meaningfully older than the
-- scan that stored it, and treating the two as one would date the evidence to
-- when we happened to write it down.
--
-- Applied at boot by internal/migration/runner.go, which wraps each file in its
-- own transaction. This file must not open one of its own.

CREATE TABLE IF NOT EXISTS public.cloud_usage (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id uuid NOT NULL,
    connector_id uuid NOT NULL
        REFERENCES public.cloud_connector(id) ON DELETE CASCADE,

    -- The principal the report is about. CASCADE rather than SET NULL: a usage
    -- row describes one identity's behaviour and means nothing detached from
    -- it, unlike a workload, which still exists once its role is gone.
    identity_id uuid NOT NULL
        REFERENCES public.cloud_identity(id) ON DELETE CASCADE,

    -- The AWS service namespace as AWS reports it: "s3", "dynamodb",
    -- "secretsmanager". Not an action, and not an ARN -- see the header on why
    -- the grain stops here.
    service text NOT NULL,

    -- NULL means AWS reports the service was never accessed in the tracking
    -- window. That is a finding, not missing data -- see the header.
    last_used_at timestamptz,

    -- Where the evidence came from, because the two sources support different
    -- claims and a reader must be able to tell which one produced a row.
    -- service_last_accessed | cloudtrail
    source text NOT NULL DEFAULT 'service_last_accessed',

    -- When AWS generated the report, as distinct from when this scan stored it.
    -- The report can be materially older than the scan that read it.
    generated_at timestamptz,

    attrs jsonb NOT NULL DEFAULT '{}'::jsonb,

    last_seen_generation integer NOT NULL DEFAULT 0,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at  timestamptz NOT NULL DEFAULT now(),
    row_updated_at timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT cloud_usage_service_chk CHECK (service <> ''),
    -- 'entra_sign_in' from 142: Azure service principal / managed identity
    -- sign-ins, aggregated per identity per resource. 'activity_log' from 143:
    -- Azure management operations, aggregated per identity per provider.
    CONSTRAINT cloud_usage_source_chk CHECK (
        source IN ('service_last_accessed', 'cloudtrail', 'entra_sign_in', 'activity_log')
    ),
    CONSTRAINT cloud_usage_generation_chk CHECK (last_seen_generation >= 0)
);

-- One row per identity per service per source. Keeping source in the key means
-- a later CloudTrail-backed row can sit alongside the service-last-accessed one
-- for the same pair rather than silently overwriting evidence gathered a
-- different way.
CREATE UNIQUE INDEX IF NOT EXISTS uq_cloud_usage_identity_service
    ON public.cloud_usage (identity_id, service, source);

-- The scan's own reconciliation query.
CREATE INDEX IF NOT EXISTS idx_cloud_usage_connector_generation
    ON public.cloud_usage (connector_id, last_seen_generation);

-- "Which of this identity's services are dormant" -- the least-privilege
-- question this table exists to answer. Partial, because a never-accessed
-- service is the row worth finding and it is the minority.
CREATE INDEX IF NOT EXISTS idx_cloud_usage_never_accessed
    ON public.cloud_usage (workspace_id, identity_id)
    WHERE last_used_at IS NULL;

-- ---- from 017_cloud_scan_checkpoint.sql ----
-- 017_cloud_scan_checkpoint.sql
--
-- How far a scan got, so a scan that dies part-way resumes instead of starting
-- over.
--
-- WHY THIS IS NEEDED NOW AND WAS NOT BEFORE. Identity discovery alone is two
-- calls per role. Adding per-identity policies makes it roughly seven, and
-- adding activity makes it a submit-plus-poll report job per identity on top.
-- On five hundred roles that is thousands of calls, and the probability that
-- nothing interrupts a run that long is not one. Without a checkpoint every
-- interruption throws away the whole run's work and the next attempt is exactly
-- as likely to be interrupted, so a large account can fail to ever complete a
-- scan.
--
-- WHY NOT iga_scan_checkpoints. That table is the same idea for the GitHub
-- pipeline, and it has a NOT NULL foreign key to iga_scan_runs. The AWS
-- connector does not create iga_scan_runs rows -- it tracks a scan in
-- cloud_connector.scan_generation and .coverage -- so reusing it would mean
-- making AWS write into the canonical iga_* pipeline, which is an open
-- architecture question and not something a resume feature should decide.
--
-- WHY THE KEY INCLUDES generation. A checkpoint belongs to one scan attempt.
-- The generation is that attempt's identity, and it is already how every other
-- cloud_* table decides what is current, so a stale checkpoint from an older
-- generation is inert rather than actively wrong -- it simply never matches.
--
-- WHY A CURSOR AND NOT A SET OF COMPLETED ITEMS. Storing which of five hundred
-- identities were finished would mean five hundred rows or one enormous array.
-- Instead each resumable phase walks its items in a deterministic order --
-- sorted by ARN, not the order AWS happened to return -- and records the last
-- one it finished. Resuming skips everything at or before that value. Sorting
-- is what makes this sound: AWS makes no promise that two calls return items in
-- the same order, and a cursor over an unstable order would silently skip work.
--
-- WHAT MAKES SKIPPING SAFE. Every skipped item's rows were already written and
-- stamped with THIS generation by the interrupted attempt, so reconciliation --
-- which only removes rows older than the current generation, and only when the
-- scan completed -- cannot mistake them for gone. That property is why resume
-- can be a cursor rather than a re-verification.
--
-- Applied at boot by internal/migration/runner.go, which wraps each file in its
-- own transaction. This file must not open one of its own.

CREATE TABLE IF NOT EXISTS public.cloud_scan_checkpoint (
    workspace_id uuid NOT NULL,
    connector_id uuid NOT NULL
        REFERENCES public.cloud_connector(id) ON DELETE CASCADE,

    -- The scan attempt this checkpoint belongs to.
    generation integer NOT NULL,

    -- Which resumable phase. Free text because the phase list grows with the
    -- surfaces: 'identity_policies', 'activity', 'workloads:<region>'. A phase
    -- nobody recognises is ignored, which is the right failure mode for a
    -- resume hint.
    phase text NOT NULL,

    -- The last item this phase finished, in the phase's own sort order. An
    -- identity ARN for the per-identity phases, a region for the regional ones.
    -- Empty means the phase started and finished nothing.
    cursor text NOT NULL DEFAULT '',

    -- How many items the phase has finished, for the scan report. Advisory:
    -- the cursor is what resume actually uses.
    done_count integer NOT NULL DEFAULT 0,

    updated_at timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT cloud_scan_checkpoint_pkey
        PRIMARY KEY (workspace_id, connector_id, generation, phase),
    CONSTRAINT cloud_scan_checkpoint_phase_chk CHECK (phase <> ''),
    CONSTRAINT cloud_scan_checkpoint_generation_chk CHECK (generation >= 0),
    CONSTRAINT cloud_scan_checkpoint_done_count_chk CHECK (done_count >= 0)
);

-- "Is there an unfinished scan for this connector, and at which generation" --
-- the question asked once at the start of every scan.
CREATE INDEX IF NOT EXISTS idx_cloud_scan_checkpoint_connector
    ON public.cloud_scan_checkpoint (connector_id, generation);

-- ===========================================================================
-- cloud_scan_run / cloud_observation — mirrors migrations 020 and 022.
--
-- A scan's durable identity and the evidence it produced. Kept in bootstrap so
-- a fresh install and a migrated database agree; the three cloud tables that
-- were missing before (015-017) failed a new install at scan time, which is the
-- failure this section exists to avoid repeating.
-- ===========================================================================

CREATE TABLE IF NOT EXISTS public.cloud_scan_run (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id uuid NOT NULL,
    -- Workspace-qualified FK to cloud_connector: see "from 027" at the end of
    -- this file (027 replaced the single-column FK declared here).
    connector_id uuid NOT NULL,

    -- The generation this run stamps its rows with. Assigned when the run is
    -- claimed, not when it is queued: a run that never starts must not burn a
    -- generation, because reconciliation reads generations as evidence of a
    -- completed pass.
    generation integer NOT NULL DEFAULT 0,

    -- queued    -- waiting for a worker
    -- running   -- a worker holds the lease
    -- published -- finished and reconciled; the only authoritative end state
    -- failed    -- finished without publishing, reason in last_error
    -- abandoned -- lease expired and another run superseded it
    status text NOT NULL DEFAULT 'queued',

    trigger text NOT NULL DEFAULT 'manual',

    -- Lease. Empty owner means nobody holds it.
    lease_owner text NOT NULL DEFAULT '',
    lease_expires_at timestamptz,
    -- Bumped on every claim. This is the fence token; see the header.
    lease_version bigint NOT NULL DEFAULT 0,

    attempts integer NOT NULL DEFAULT 0,
    last_error text NOT NULL DEFAULT '',

    requested_at timestamptz NOT NULL DEFAULT now(),
    started_at timestamptz,
    published_at timestamptz,
    updated_at timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT cloud_scan_run_status_chk CHECK (
        status IN ('queued', 'running', 'published', 'failed', 'abandoned')),

    -- A published run must say when, and only a published run may.
    -- Reconciliation reads published_at as proof the pass finished.
    CONSTRAINT cloud_scan_run_published_chk CHECK (
        (status = 'published') = (published_at IS NOT NULL)),

    -- A running run must name its holder and its expiry, or it cannot be
    -- fenced and cannot be reclaimed.
    CONSTRAINT cloud_scan_run_lease_chk CHECK (
        status <> 'running'
        OR (lease_owner <> '' AND lease_expires_at IS NOT NULL)),

    -- A run that reached a worker has a generation; a queued one does not yet.
    CONSTRAINT cloud_scan_run_generation_chk CHECK (
        status IN ('queued', 'abandoned') OR generation > 0),

    CONSTRAINT cloud_scan_run_attempts_chk CHECK (attempts >= 0),
    -- from 024_scan_evidence_durability.sql
    coverage jsonb DEFAULT '{}'::jsonb NOT NULL
);

-- AT MOST ONE LIVE RUN PER CONNECTOR.
--
-- This is the overlapping-scan protection, and it is a database constraint
-- rather than a check in the handler because the handler runs in more than one
-- process. Two concurrent POSTs both see "no run in flight" and both insert;
-- only a unique index can refuse the second.
--
-- Partial, so finished runs accumulate as history without blocking the next.
CREATE UNIQUE INDEX IF NOT EXISTS uq_cloud_scan_run_live
    ON public.cloud_scan_run (connector_id)
    WHERE status IN ('queued', 'running');

-- The worker's claim query: the oldest queued run, or a running one whose lease
-- has expired.
CREATE INDEX IF NOT EXISTS idx_cloud_scan_run_claimable
    ON public.cloud_scan_run (status, lease_expires_at, requested_at)
    WHERE status IN ('queued', 'running');

-- "What happened to this connector's scans?" -- newest first.
CREATE INDEX IF NOT EXISTS idx_cloud_scan_run_history
    ON public.cloud_scan_run (workspace_id, connector_id, requested_at DESC);

COMMENT ON TABLE public.cloud_scan_run IS
    'One AWS scan attempt, with the lease that makes it resumable and fenced. '
    'Publication requires the holder to still own the lease version it claimed.';
COMMENT ON COLUMN public.cloud_scan_run.lease_version IS
    'Fence token. A worker records this at claim time and publication demands '
    'the row still carries it, so a worker that paused past its expiry is '
    'refused without relying on clock agreement.';
COMMENT ON COLUMN public.cloud_scan_run.generation IS
    'Assigned at claim, not at enqueue: a run that never starts must not burn a '
    'generation, because reconciliation reads generations as evidence of a pass.';

CREATE TABLE IF NOT EXISTS public.cloud_observation (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id uuid NOT NULL,
    -- connector_id and scan_run_id carry workspace-qualified FKs (to
    -- cloud_connector, and RESTRICT to cloud_scan_run): see "from 027" at the
    -- end of this file, which replaced the single-column FKs declared here.
    connector_id uuid NOT NULL,

    -- The run that produced this fact. RESTRICT, not CASCADE: evidence must not
    -- disappear because someone pruned a scan. Retention is a deliberate policy
    -- with an auditable outcome, never a side effect of housekeeping.
    scan_run_id uuid NOT NULL,
    generation integer NOT NULL,

    -- At most one subject (024; 035 added policy_id). See the header on why
    -- these are typed columns. SET NULL, not CASCADE (024): reconciliation
    -- deleting a subject must not delete the evidence about it --
    -- subject_native_id keeps the row legible.
    identity_id uuid REFERENCES public.cloud_identity(id) ON DELETE SET NULL,
    permission_id uuid REFERENCES public.cloud_permission(id) ON DELETE SET NULL,
    resource_id uuid REFERENCES public.cloud_resource(id) ON DELETE SET NULL,
    workload_id uuid REFERENCES public.cloud_workload(id) ON DELETE SET NULL,

    -- The AWS call this came from, e.g. "iam:GetRole", "lambda:ListFunctions".
    -- Named as the API, not as our surface, so a reader can go and make the
    -- same call.
    source_api text NOT NULL,

    -- The surface this read belonged to and what its coverage said AT THE TIME.
    -- A fact collected during a partial scan stays readable as such a year
    -- later; without it, yesterday's degraded read is indistinguishable from
    -- today's clean one.
    surface text NOT NULL DEFAULT '',
    surface_state text NOT NULL DEFAULT '',

    -- When the PROVIDER's data was true, versus when we stored it. Conflating
    -- them makes a delayed scan look like a change in the account.
    observed_at timestamptz NOT NULL,
    ingested_at timestamptz NOT NULL DEFAULT now(),

    -- What AWS said, after redaction. Never a raw response.
    sanitized_facts jsonb NOT NULL DEFAULT '{}'::jsonb,
    -- Hash of sanitized_facts, so an unchanged re-read writes nothing.
    content_hash text NOT NULL,

    -- At most one subject: "= 1" until 024 made it "<= 1" (a subject SET NULL
    -- by reconciliation leaves a subjectless row); 035 added policy_id.
    CONSTRAINT cloud_observation_subject_chk CHECK (
        (identity_id IS NOT NULL)::int
      + (permission_id IS NOT NULL)::int
      + (resource_id IS NOT NULL)::int
      + (workload_id IS NOT NULL)::int
      + (policy_id IS NOT NULL)::int <= 1
    ),
    CONSTRAINT cloud_observation_source_api_chk CHECK (source_api <> ''),
    CONSTRAINT cloud_observation_hash_chk CHECK (content_hash <> ''),
    CONSTRAINT cloud_observation_generation_chk CHECK (generation > 0),
    -- from 024_scan_evidence_durability.sql
    subject_native_id text NOT NULL,
    last_confirmed_run_id uuid,
    last_confirmed_at timestamp with time zone,
    confirmation_count integer DEFAULT 1 NOT NULL,
    -- from 035_aws_collection_model.sql
    policy_id uuid
);

-- Re-reading unchanged data must not grow the table.
--
-- Keyed on the subject columns rather than a single subject id because that is
-- what exists; COALESCE gives one comparable value without reintroducing a
-- polymorphic column. policy_id joined the COALESCE in 035.
CREATE UNIQUE INDEX IF NOT EXISTS uq_cloud_observation_dedupe
    ON public.cloud_observation (
        workspace_id,
        COALESCE(identity_id, permission_id, resource_id, workload_id, policy_id),
        source_api,
        content_hash
    );

-- "Why do you believe this?" -- newest evidence for one row, which is the
-- question the evidence drawer asks.
CREATE INDEX IF NOT EXISTS idx_cloud_observation_identity
    ON public.cloud_observation (workspace_id, identity_id, observed_at DESC)
    WHERE identity_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_cloud_observation_permission
    ON public.cloud_observation (workspace_id, permission_id, observed_at DESC)
    WHERE permission_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_cloud_observation_workload
    ON public.cloud_observation (workspace_id, workload_id, observed_at DESC)
    WHERE workload_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_cloud_observation_resource
    ON public.cloud_observation (workspace_id, resource_id, observed_at DESC)
    WHERE resource_id IS NOT NULL;

-- "What did this run see?" -- for a scan report.
CREATE INDEX IF NOT EXISTS idx_cloud_observation_run
    ON public.cloud_observation (workspace_id, scan_run_id);

COMMENT ON TABLE public.cloud_observation IS
    'Why a cloud_* row exists: which AWS call returned it, when the provider '
    'considered it true, and what coverage the read had. Anchored on '
    'cloud_scan_run, not iga_scan_runs -- the AWS path has its own run table.';
COMMENT ON COLUMN public.cloud_observation.content_hash IS
    'Hash of sanitized_facts, computed AFTER redaction. Hashing the raw '
    'response would retain a deterministic derivative of material we refused '
    'to store.';
COMMENT ON COLUMN public.cloud_observation.surface_state IS
    'The surface coverage state when this was collected, so a fact read during '
    'a partial scan stays readable as such later.';

-- ===========================================================================
-- 018-056 end state — bootstrap parity (T3.00, T3.01; SPEC-iga-phase3-policy.md §6.1)
--
-- Everything below, plus the columns and constraints marked "-- from NNN_..."
-- inside earlier CREATE TABLEs, brings this file to the end state of the
-- numbered chain 001-056, so a fresh database built from this file alone has
-- the same schema as one that ran every migration -- and 002-056, which the
-- runner still applies after this file on a fresh database, change nothing.
--
-- GENERATED, not hand-copied: each object below is pg_dump's rendering of the
-- object as it stands after 056, placed in the section of the migration that
-- created it (constraints, indexes and triggers: the migration that last
-- changed them). The migration files keep the rationale; read them for WHY.
-- Proven by scripts/bootstrap-parity-check.sh, which compares this file alone,
-- this file followed by 002-056, and the numbered chain. Re-run it whenever a
-- migration lands, and add that migration's end state here.
--
-- migrations/contract/037_iga_access_edges_contract.sql is NOT reflected
-- here: the runner does not apply migrations/contract, so the deployed end
-- state still has iga_access_edges.subject_kind / subject_id. It moves into
-- this file when it moves into migrations/master.
-- ===========================================================================

-- ---- from 018_source_object_scope.sql ----
-- Records WHICH SCOPE each source object was discovered in, so a scope that
-- was never read cannot be emptied by a different scope's success.
-- 1 index, 1 comment

CREATE INDEX idx_iga_source_objects_scope_sweep ON public.iga_source_objects USING btree (workspace_id, integration_id, integration_scope_id, object_type, lifecycle, scan_generation);

COMMENT ON COLUMN public.iga_source_objects.integration_scope_id IS 'Scope this object was observed in. NULL means the scope was not recorded (pre-018 rows) and the object is therefore never eligible for tombstoning.';

-- ---- from 019_permission_constraints.sql ----
-- record what constrains a permission, not just what it grants.
-- 1 index, 4 comments

CREATE INDEX idx_cloud_permission_constrained ON public.cloud_permission USING btree (workspace_id, identity_id) WHERE (constraint_state <> 'unconstrained'::text);

COMMENT ON COLUMN public.cloud_permission.condition IS 'Condition block as AWS returned it. Stored, never evaluated.';

COMMENT ON COLUMN public.cloud_permission.constraint_state IS 'unknown | unconstrained | conditional | negated | bounded. Only ''unconstrained'' may be rendered as plain access; ''unknown'' means the row predates constraint collection and has not been rescanned.';

COMMENT ON COLUMN public.cloud_permission.not_actions IS 'NotAction element: every action EXCEPT these. Never empty-means-none - a row with not_actions and no actions is a very broad statement.';

COMMENT ON COLUMN public.cloud_permission.not_resources IS 'NotResource element, verbatim. Must never be widened to ''*''.';

-- ---- from 021_resource_identity.sql ----
-- say WHICH account a resource belongs to, and WHAT it actually is.
-- 1 index, 3 comments

CREATE INDEX idx_cloud_resource_external ON public.cloud_resource USING btree (workspace_id, connector_id) WHERE is_external;

COMMENT ON COLUMN public.cloud_resource.is_external IS 'The resource belongs to an account other than the one scanned. Its existence is unverified: a policy naming an ARN is not proof it is there.';

COMMENT ON COLUMN public.cloud_resource.resource_account IS 'Account from the resource''s OWN ARN, not the connector that observed it.';

COMMENT ON COLUMN public.cloud_resource.sensitivity_source IS 'heuristic_service | provider_metadata | customer_classification | unknown. Today everything is heuristic_service -- an AuthSec rule on the ARN''s service segment.';

-- ---- from 023_discovery_enforcement_columns.sql ----
-- give EXISTING databases the enforcement columns that only new ones have.
-- 1 comment

COMMENT ON COLUMN public.discovery_sources.enforcement_mode IS '"" | observe | evict | deny. Empty means enforcement was never configured for this source, which is not the same as configured-and-off.';

-- ---- from 024_scan_evidence_durability.sql ----
-- four defects in how a scan's coverage and evidence survive past the scan
-- that produced them. Nothing built on cloud_observation or on "was this scan
-- complete" is trustworthy until these are fixed.
-- 1 index, 4 comments

CREATE INDEX idx_cloud_observation_last_confirmed_run ON public.cloud_observation USING btree (last_confirmed_run_id);

COMMENT ON COLUMN public.cloud_observation.confirmation_count IS 'How many runs, including the one that first wrote this row, have seen this exact fact. A floor on how long it has been true, not a full history -- the history is scan_run_id plus every later confirming run, which this table does not enumerate.';

COMMENT ON COLUMN public.cloud_observation.last_confirmed_run_id IS 'The most recent run that re-read this exact fact (same subject, api and content hash). Updated on the dedupe path instead of leaving it silent, so reconciliation can ask "did this run confirm this" without the table growing on an unchanged account.';

COMMENT ON COLUMN public.cloud_observation.subject_native_id IS 'The AWS-native id (ARN, role name, ...) of the subject, captured when the observation was written. Exists so a row still says what it was evidence for after its subject_id is SET NULL by reconciliation deleting the row it pointed at -- otherwise SET NULL preserves a row with nothing legible left on it.';

COMMENT ON COLUMN public.cloud_scan_run.coverage IS 'This run''s own final ScanCoverage report, stamped once at publish time. Authoritative for THIS run regardless of what a later run writes to cloud_connector.coverage -- read this column, not the connector''s, when the question is "was this specific run complete".';

-- ---- from 027_workspace_qualified_provenance.sql ----
-- every provenance reference is workspace-qualified.
-- 1 table, 4 constraints, 5 fk constraints, 3 comments

CREATE TABLE public.iga_pipeline_lease (
    workspace_id uuid NOT NULL,
    state text DEFAULT 'idle'::text NOT NULL,
    holder text DEFAULT ''::text NOT NULL,
    scan_run_id uuid,
    expires_at timestamp with time zone,
    version bigint DEFAULT 0 NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT iga_pipeline_lease_busy_chk CHECK (((state = 'idle'::text) = ((holder = ''::text) AND (scan_run_id IS NULL)))),
    CONSTRAINT iga_pipeline_lease_state_chk CHECK ((state = ANY (ARRAY['idle'::text, 'collecting'::text, 'projecting'::text])))
);

ALTER TABLE ONLY public.cloud_connector
    ADD CONSTRAINT cloud_connector_workspace_id_key UNIQUE (workspace_id, id);

ALTER TABLE ONLY public.cloud_observation
    ADD CONSTRAINT cloud_observation_workspace_id_key UNIQUE (workspace_id, id);

ALTER TABLE ONLY public.cloud_scan_run
    ADD CONSTRAINT cloud_scan_run_workspace_id_key UNIQUE (workspace_id, id);

ALTER TABLE ONLY public.iga_pipeline_lease
    ADD CONSTRAINT iga_pipeline_lease_pkey PRIMARY KEY (workspace_id);

ALTER TABLE ONLY public.cloud_observation
    ADD CONSTRAINT cloud_observation_connector_fkey FOREIGN KEY (workspace_id, connector_id) REFERENCES public.cloud_connector(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.cloud_observation
    ADD CONSTRAINT cloud_observation_last_confirmed_fkey FOREIGN KEY (workspace_id, last_confirmed_run_id) REFERENCES public.cloud_scan_run(workspace_id, id) ON DELETE SET NULL (last_confirmed_run_id);

ALTER TABLE ONLY public.cloud_observation
    ADD CONSTRAINT cloud_observation_run_fkey FOREIGN KEY (workspace_id, scan_run_id) REFERENCES public.cloud_scan_run(workspace_id, id) ON DELETE RESTRICT;

ALTER TABLE ONLY public.cloud_scan_run
    ADD CONSTRAINT cloud_scan_run_connector_fkey FOREIGN KEY (workspace_id, connector_id) REFERENCES public.cloud_connector(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_pipeline_lease
    ADD CONSTRAINT iga_pipeline_lease_workspace_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

COMMENT ON CONSTRAINT cloud_observation_last_confirmed_fkey ON public.cloud_observation IS 'Workspace-qualified (§2.9). SET NULL names its column so a deleted scan run clears the confirmation without clearing the row''s workspace.';

COMMENT ON CONSTRAINT cloud_observation_run_fkey ON public.cloud_observation IS 'Workspace-qualified (§2.9). The single-column form this replaced admitted another workspace''s scan run as the provenance of this observation.';

COMMENT ON TABLE public.iga_pipeline_lease IS 'One row per WORKSPACE. state=projecting is what a later scan claim collides with, and because it is a committed row rather than a session lock it survives the gap between the publish transaction and the projection transaction. Recovery is an expiry sweep, so a dead worker cannot wedge a workspace permanently.';

-- ---- from 028_iga_recognition_keys.sql ----
-- recognition keys, continuity, provider
-- 7 indexes

CREATE INDEX idx_iga_identity_accounts_provider ON public.iga_identity_accounts USING btree (workspace_id, provider, lifecycle);

CREATE INDEX idx_iga_resources_provider ON public.iga_resources USING btree (workspace_id, provider, lifecycle);

CREATE UNIQUE INDEX uq_iga_credentials_source_key ON public.iga_credentials USING btree (workspace_id, source_key) WHERE ((source_key <> ''::text) AND (lifecycle <> ALL (ARRAY['revoked'::text, 'expired'::text])));

CREATE UNIQUE INDEX uq_iga_entitlements_source_key ON public.iga_entitlements USING btree (workspace_id, source_key) WHERE ((source_key <> ''::text) AND (lifecycle <> 'retired'::text));

CREATE UNIQUE INDEX uq_iga_estate_scopes_source_key ON public.iga_estate_scopes USING btree (workspace_id, source_key) WHERE (source_key <> ''::text);

CREATE UNIQUE INDEX uq_iga_identity_accounts_source_key ON public.iga_identity_accounts USING btree (workspace_id, source_key) WHERE ((source_key <> ''::text) AND (lifecycle <> 'retired'::text));

CREATE UNIQUE INDEX uq_iga_resources_source_key ON public.iga_resources USING btree (workspace_id, source_key) WHERE ((source_key <> ''::text) AND (lifecycle <> 'retired'::text));

-- ---- from 029_iga_workload.sql ----
-- iga_workload, execution-role state, classification
-- 3 tables, 6 constraints, 4 indexes, 5 fk constraints

CREATE TABLE public.iga_classification_clock (
    workspace_id uuid NOT NULL,
    seq bigint DEFAULT 0 NOT NULL
);

CREATE TABLE public.iga_workload (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    estate_scope_id uuid,
    provider text DEFAULT 'aws'::text NOT NULL,
    runtime_kind text NOT NULL,
    display_name text DEFAULT ''::text NOT NULL,
    region text DEFAULT ''::text NOT NULL,
    stage text DEFAULT 'unknown'::text NOT NULL,
    lifecycle text DEFAULT 'active'::text NOT NULL,
    retired_reason text DEFAULT ''::text NOT NULL,
    source_key text NOT NULL,
    continuity text DEFAULT 'recognition_only'::text NOT NULL,
    immutable_key text DEFAULT ''::text NOT NULL,
    provider_attrs jsonb DEFAULT '{}'::jsonb NOT NULL,
    first_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    last_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    execution_role_state text DEFAULT 'none'::text NOT NULL,
    execution_role_arn text DEFAULT ''::text NOT NULL,
    classification text DEFAULT 'unclassified'::text NOT NULL,
    classification_version bigint DEFAULT 0 NOT NULL,
    CONSTRAINT iga_workload_classification_chk CHECK ((classification = ANY (ARRAY['unclassified'::text, 'provider_native_agent'::text, 'classified_agent'::text]))),
    CONSTRAINT iga_workload_continuity_chk CHECK ((continuity = ANY (ARRAY['immutable'::text, 'recognition_only'::text]))),
    CONSTRAINT iga_workload_exec_role_arn_chk CHECK (((execution_role_state = ANY (ARRAY['not_in_scan'::text, 'not_in_inventory'::text])) = (execution_role_arn <> ''::text))),
    CONSTRAINT iga_workload_exec_role_state_chk CHECK ((execution_role_state = ANY (ARRAY['resolved'::text, 'not_in_scan'::text, 'not_in_inventory'::text, 'none'::text]))),
    CONSTRAINT iga_workload_immutable_chk CHECK (((continuity <> 'immutable'::text) OR (immutable_key <> ''::text))),
    CONSTRAINT iga_workload_lifecycle_chk CHECK ((lifecycle = ANY (ARRAY['active'::text, 'retired'::text, 'tombstoned'::text]))),
    CONSTRAINT iga_workload_retired_chk CHECK (((lifecycle = 'retired'::text) = (retired_reason <> ''::text))),
    CONSTRAINT iga_workload_source_key_chk CHECK ((source_key <> ''::text)),
    CONSTRAINT iga_workload_stage_chk CHECK ((stage = ANY (ARRAY['production'::text, 'non_production'::text, 'unknown'::text])))
);

CREATE TABLE public.iga_workload_classification (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    workload_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    decision text NOT NULL,
    previous text NOT NULL,
    purpose text DEFAULT ''::text NOT NULL,
    reason text NOT NULL,
    decided_by_user_id uuid NOT NULL,
    against_version bigint NOT NULL,
    request_hash text NOT NULL,
    result_version bigint NOT NULL,
    undoes_decision_id uuid,
    decided_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT iga_wc_decision_chk CHECK ((decision = ANY (ARRAY['classified_agent'::text, 'unclassified'::text]))),
    CONSTRAINT iga_wc_reason_chk CHECK ((reason <> ''::text))
);

ALTER TABLE ONLY public.iga_classification_clock
    ADD CONSTRAINT iga_classification_clock_pkey PRIMARY KEY (workspace_id);

ALTER TABLE ONLY public.iga_workload
    ADD CONSTRAINT iga_workload_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_workload
    ADD CONSTRAINT iga_workload_workspace_id_key UNIQUE (workspace_id, id);

ALTER TABLE ONLY public.iga_workload_classification
    ADD CONSTRAINT iga_wc_operation_key UNIQUE (workspace_id, operation_id);

ALTER TABLE ONLY public.iga_workload_classification
    ADD CONSTRAINT iga_wc_workspace_id_key UNIQUE (workspace_id, id);

ALTER TABLE ONLY public.iga_workload_classification
    ADD CONSTRAINT iga_workload_classification_pkey PRIMARY KEY (id);

CREATE INDEX idx_iga_wc_workload ON public.iga_workload_classification USING btree (workspace_id, workload_id, decided_at DESC);

CREATE INDEX idx_iga_workload_classification ON public.iga_workload USING btree (workspace_id, classification, lower(display_name), id);

CREATE INDEX idx_iga_workload_list ON public.iga_workload USING btree (workspace_id, lifecycle, lower(display_name), id);

CREATE UNIQUE INDEX uq_iga_workload_source_key ON public.iga_workload USING btree (workspace_id, source_key) WHERE (lifecycle <> 'retired'::text);

ALTER TABLE ONLY public.iga_classification_clock
    ADD CONSTRAINT iga_classification_clock_workspace_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_workload
    ADD CONSTRAINT iga_workload_scope_fkey FOREIGN KEY (workspace_id, estate_scope_id) REFERENCES public.iga_estate_scopes(workspace_id, id) ON DELETE SET NULL (estate_scope_id);

ALTER TABLE ONLY public.iga_workload
    ADD CONSTRAINT iga_workload_workspace_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_workload_classification
    ADD CONSTRAINT iga_wc_undoes_fkey FOREIGN KEY (workspace_id, undoes_decision_id) REFERENCES public.iga_workload_classification(workspace_id, id);

ALTER TABLE ONLY public.iga_workload_classification
    ADD CONSTRAINT iga_wc_workload_fkey FOREIGN KEY (workspace_id, workload_id) REFERENCES public.iga_workload(workspace_id, id) ON DELETE CASCADE;

-- ---- from 030_iga_access_edges_typed.sql ----
-- iga_access_edges: typed subject, lifecycle — expand only
-- 3 indexes, 3 fk constraints

CREATE INDEX idx_iga_access_edges_partition ON public.iga_access_edges USING btree (workspace_id, connector_id, partition_key) WHERE (state <> 'ended'::text);

CREATE INDEX idx_iga_access_edges_subject_identity ON public.iga_access_edges USING btree (workspace_id, subject_identity_account_id) WHERE (subject_identity_account_id IS NOT NULL);

CREATE UNIQUE INDEX uq_iga_access_edges_live ON public.iga_access_edges USING btree (workspace_id, source_key) WHERE ((source_key <> ''::text) AND (state <> 'ended'::text));

ALTER TABLE ONLY public.iga_access_edges
    ADD CONSTRAINT iga_access_edges_connector_fkey FOREIGN KEY (workspace_id, connector_id) REFERENCES public.cloud_connector(workspace_id, id) ON DELETE SET NULL (connector_id);

ALTER TABLE ONLY public.iga_access_edges
    ADD CONSTRAINT iga_access_edges_run_fkey FOREIGN KEY (workspace_id, last_confirmed_by) REFERENCES public.cloud_scan_run(workspace_id, id) ON DELETE SET NULL (last_confirmed_by);

ALTER TABLE ONLY public.iga_access_edges
    ADD CONSTRAINT iga_access_edges_subject_identity_fkey FOREIGN KEY (workspace_id, subject_identity_account_id) REFERENCES public.iga_identity_accounts(workspace_id, id) ON DELETE CASCADE;

-- ---- from 031_iga_relationship.sql ----
-- iga_relationship
-- 1 table, 2 constraints, 4 indexes, 6 fk constraints

CREATE TABLE public.iga_relationship (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    relationship_type text NOT NULL,
    source_identity_account_id uuid,
    source_workload_id uuid,
    target_identity_account_id uuid,
    basis text DEFAULT 'declared'::text NOT NULL,
    derivation_rule text DEFAULT ''::text NOT NULL,
    state text DEFAULT 'current'::text NOT NULL,
    valid_from timestamp with time zone DEFAULT now() NOT NULL,
    valid_to timestamp with time zone,
    last_confirmed_at timestamp with time zone DEFAULT now() NOT NULL,
    last_confirmed_by uuid,
    ended_reason text DEFAULT ''::text NOT NULL,
    source_key text NOT NULL,
    partition_key text DEFAULT ''::text NOT NULL,
    connector_id uuid,
    statement_key text DEFAULT ''::text NOT NULL,
    conditions jsonb,
    mechanism text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    source_external_principal_id uuid,
    CONSTRAINT iga_relationship_basis_chk CHECK ((basis = ANY (ARRAY['declared'::text, 'observed'::text, 'derived'::text, 'asserted'::text]))),
    CONSTRAINT iga_relationship_derivation_chk CHECK (((basis <> 'derived'::text) OR (derivation_rule <> ''::text))),
    CONSTRAINT iga_relationship_ended_chk CHECK (((state = 'ended'::text) = (valid_to IS NOT NULL))),
    CONSTRAINT iga_relationship_ended_reason_chk CHECK (((state = 'ended'::text) = (ended_reason <> ''::text))),
    CONSTRAINT iga_relationship_pair_chk CHECK (
CASE relationship_type
    WHEN 'executes_as'::text THEN (source_workload_id IS NOT NULL)
    WHEN 'task_execution_role'::text THEN (source_workload_id IS NOT NULL)
    WHEN 'member_of'::text THEN (source_identity_account_id IS NOT NULL)
    WHEN 'can_assume'::text THEN ((source_identity_account_id IS NOT NULL) OR (source_external_principal_id IS NOT NULL))
    ELSE false
END),
    CONSTRAINT iga_relationship_source_chk CHECK ((((((source_identity_account_id IS NOT NULL))::integer + ((source_workload_id IS NOT NULL))::integer) + ((source_external_principal_id IS NOT NULL))::integer) = 1)),
    CONSTRAINT iga_relationship_source_key_chk CHECK ((source_key <> ''::text)),
    CONSTRAINT iga_relationship_state_chk CHECK ((state = ANY (ARRAY['current'::text, 'stale'::text, 'ended'::text]))),
    CONSTRAINT iga_relationship_target_chk CHECK ((target_identity_account_id IS NOT NULL)),
    CONSTRAINT iga_relationship_trust_chk CHECK (((relationship_type = 'can_assume'::text) = (mechanism <> ''::text)))
);

ALTER TABLE ONLY public.iga_relationship
    ADD CONSTRAINT iga_relationship_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_relationship
    ADD CONSTRAINT iga_relationship_workspace_id_key UNIQUE (workspace_id, id);

CREATE INDEX idx_iga_relationship_partition ON public.iga_relationship USING btree (workspace_id, connector_id, partition_key) WHERE (state <> 'ended'::text);

CREATE INDEX idx_iga_relationship_source ON public.iga_relationship USING btree (workspace_id, relationship_type, COALESCE(source_identity_account_id, source_workload_id));

CREATE INDEX idx_iga_relationship_target ON public.iga_relationship USING btree (workspace_id, relationship_type, target_identity_account_id);

CREATE UNIQUE INDEX uq_iga_relationship_live ON public.iga_relationship USING btree (workspace_id, source_key) WHERE (state <> 'ended'::text);

ALTER TABLE ONLY public.iga_relationship
    ADD CONSTRAINT iga_rel_src_identity_fkey FOREIGN KEY (workspace_id, source_identity_account_id) REFERENCES public.iga_identity_accounts(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_relationship
    ADD CONSTRAINT iga_rel_src_workload_fkey FOREIGN KEY (workspace_id, source_workload_id) REFERENCES public.iga_workload(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_relationship
    ADD CONSTRAINT iga_rel_tgt_identity_fkey FOREIGN KEY (workspace_id, target_identity_account_id) REFERENCES public.iga_identity_accounts(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_relationship
    ADD CONSTRAINT iga_relationship_connector_fkey FOREIGN KEY (workspace_id, connector_id) REFERENCES public.cloud_connector(workspace_id, id) ON DELETE SET NULL (connector_id);

ALTER TABLE ONLY public.iga_relationship
    ADD CONSTRAINT iga_relationship_run_fkey FOREIGN KEY (workspace_id, last_confirmed_by) REFERENCES public.cloud_scan_run(workspace_id, id) ON DELETE SET NULL (last_confirmed_by);

ALTER TABLE ONLY public.iga_relationship
    ADD CONSTRAINT iga_relationship_workspace_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

-- ---- from 032_iga_evidence_and_support.sql ----
-- evidence junctions, and per-source support for shared nodes.
-- 3 tables, 5 constraints, 3 indexes, 11 fk constraints, 1 comment

CREATE TABLE public.iga_access_edge_evidence (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    access_edge_id uuid NOT NULL,
    observation_id uuid NOT NULL,
    relation text DEFAULT 'supports'::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT iga_access_edge_evidence_relation_chk CHECK ((relation = ANY (ARRAY['supports'::text, 'contradicts'::text, 'supersedes'::text, 'previously_supported'::text])))
);

CREATE TABLE public.iga_object_support (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    identity_account_id uuid,
    workload_id uuid,
    resource_id uuid,
    entitlement_id uuid,
    connector_id uuid,
    partition_key text NOT NULL,
    state text DEFAULT 'current'::text NOT NULL,
    first_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    last_confirmed_run_id uuid,
    last_confirmed_at timestamp with time zone,
    ended_reason text DEFAULT ''::text NOT NULL,
    policy_id uuid,
    discovery_source_id uuid,
    last_confirmed_sweep_id uuid,
    integration_id uuid,
    last_confirmed_scan_run_id uuid,
    source_ref uuid GENERATED ALWAYS AS (COALESCE(connector_id, discovery_source_id, integration_id)) STORED,
    CONSTRAINT iga_object_support_confirm_chk CHECK ((((last_confirmed_run_id IS NULL) OR (connector_id IS NOT NULL)) AND ((last_confirmed_sweep_id IS NULL) OR (discovery_source_id IS NOT NULL)) AND ((last_confirmed_scan_run_id IS NULL) OR (integration_id IS NOT NULL)))),
    CONSTRAINT iga_object_support_ended_chk CHECK (((state = 'ended'::text) = (ended_reason <> ''::text))),
    CONSTRAINT iga_object_support_one_chk CHECK ((((((((identity_account_id IS NOT NULL))::integer + ((workload_id IS NOT NULL))::integer) + ((resource_id IS NOT NULL))::integer) + ((entitlement_id IS NOT NULL))::integer) + ((policy_id IS NOT NULL))::integer) = 1)),
    CONSTRAINT iga_object_support_source_chk CHECK ((((((connector_id IS NOT NULL))::integer + ((discovery_source_id IS NOT NULL))::integer) + ((integration_id IS NOT NULL))::integer) = 1)),
    CONSTRAINT iga_object_support_state_chk CHECK ((state = ANY (ARRAY['current'::text, 'stale'::text, 'ended'::text])))
);

CREATE TABLE public.iga_relationship_evidence (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    relationship_id uuid NOT NULL,
    observation_id uuid NOT NULL,
    relation text DEFAULT 'supports'::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT iga_relationship_evidence_relation_chk CHECK ((relation = ANY (ARRAY['supports'::text, 'contradicts'::text, 'supersedes'::text, 'previously_supported'::text])))
);

ALTER TABLE ONLY public.iga_access_edge_evidence
    ADD CONSTRAINT iga_access_edge_evidence_key UNIQUE (workspace_id, access_edge_id, observation_id, relation);

ALTER TABLE ONLY public.iga_access_edge_evidence
    ADD CONSTRAINT iga_access_edge_evidence_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_object_support
    ADD CONSTRAINT iga_object_support_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_relationship_evidence
    ADD CONSTRAINT iga_relationship_evidence_key UNIQUE (workspace_id, relationship_id, observation_id, relation);

ALTER TABLE ONLY public.iga_relationship_evidence
    ADD CONSTRAINT iga_relationship_evidence_pkey PRIMARY KEY (id);

CREATE INDEX idx_iga_access_edge_evidence_edge ON public.iga_access_edge_evidence USING btree (workspace_id, access_edge_id);

CREATE INDEX idx_iga_object_support_partition ON public.iga_object_support USING btree (workspace_id, connector_id, partition_key) WHERE (state <> 'ended'::text);

CREATE INDEX idx_iga_relationship_evidence_rel ON public.iga_relationship_evidence USING btree (workspace_id, relationship_id);

ALTER TABLE ONLY public.iga_access_edge_evidence
    ADD CONSTRAINT iga_access_edge_evidence_edge_fkey FOREIGN KEY (workspace_id, access_edge_id) REFERENCES public.iga_access_edges(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_access_edge_evidence
    ADD CONSTRAINT iga_access_edge_evidence_obs_fkey FOREIGN KEY (workspace_id, observation_id) REFERENCES public.cloud_observation(workspace_id, id) ON DELETE RESTRICT;

ALTER TABLE ONLY public.iga_object_support
    ADD CONSTRAINT iga_object_support_connector_fkey FOREIGN KEY (workspace_id, connector_id) REFERENCES public.cloud_connector(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_object_support
    ADD CONSTRAINT iga_object_support_workspace_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_object_support
    ADD CONSTRAINT iga_os_entitlement_fkey FOREIGN KEY (workspace_id, entitlement_id) REFERENCES public.iga_entitlements(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_object_support
    ADD CONSTRAINT iga_os_identity_fkey FOREIGN KEY (workspace_id, identity_account_id) REFERENCES public.iga_identity_accounts(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_object_support
    ADD CONSTRAINT iga_os_resource_fkey FOREIGN KEY (workspace_id, resource_id) REFERENCES public.iga_resources(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_object_support
    ADD CONSTRAINT iga_os_run_fkey FOREIGN KEY (workspace_id, last_confirmed_run_id) REFERENCES public.cloud_scan_run(workspace_id, id) ON DELETE SET NULL (last_confirmed_run_id);

ALTER TABLE ONLY public.iga_object_support
    ADD CONSTRAINT iga_os_workload_fkey FOREIGN KEY (workspace_id, workload_id) REFERENCES public.iga_workload(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_relationship_evidence
    ADD CONSTRAINT iga_relationship_evidence_obs_fkey FOREIGN KEY (workspace_id, observation_id) REFERENCES public.cloud_observation(workspace_id, id) ON DELETE RESTRICT;

ALTER TABLE ONLY public.iga_relationship_evidence
    ADD CONSTRAINT iga_relationship_evidence_rel_fkey FOREIGN KEY (workspace_id, relationship_id) REFERENCES public.iga_relationship(workspace_id, id) ON DELETE CASCADE;

COMMENT ON TABLE public.iga_object_support IS 'One row per (object, connector, partition). Reconciliation ends SUPPORT; a node retires only when every support of it has ended. The node-side analogue of a partition membership column, and the reason nodes cannot simply carry one.';

-- ---- from 033_iga_projection_job_state.sql ----
-- the projection job, the per-partition watermark, and publication.
-- 3 tables, 6 constraints, 2 indexes, 9 fk constraints, 3 comments

CREATE TABLE public.iga_projection_job (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    scan_run_id uuid NOT NULL,
    connector_id uuid NOT NULL,
    generation integer NOT NULL,
    status text DEFAULT 'queued'::text NOT NULL,
    lease_owner text DEFAULT ''::text NOT NULL,
    lease_expires_at timestamp with time zone,
    lease_version bigint DEFAULT 0 NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    last_error text DEFAULT ''::text NOT NULL,
    requested_at timestamp with time zone DEFAULT now() NOT NULL,
    completed_at timestamp with time zone,
    CONSTRAINT iga_projection_job_generation_chk CHECK ((generation > 0)),
    CONSTRAINT iga_projection_job_status_chk CHECK ((status = ANY (ARRAY['queued'::text, 'running'::text, 'complete'::text, 'failed'::text, 'abandoned'::text])))
);

CREATE TABLE public.iga_projection_state (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    estate_scope_id uuid NOT NULL,
    connector_id uuid NOT NULL,
    object_class text DEFAULT ''::text NOT NULL,
    relationship_type text DEFAULT ''::text NOT NULL,
    partition_key text NOT NULL,
    last_run_id uuid NOT NULL,
    last_generation bigint NOT NULL,
    coverage_state text NOT NULL,
    reconciled boolean DEFAULT false NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT iga_projection_state_generation_chk CHECK ((last_generation >= 0))
);

CREATE TABLE public.iga_publication (
    workspace_id uuid NOT NULL,
    rev bigint NOT NULL,
    published_at timestamp with time zone NOT NULL,
    scan_run_id uuid NOT NULL,
    manifest jsonb NOT NULL,
    CONSTRAINT iga_publication_rev_chk CHECK ((rev > 0))
);

ALTER TABLE ONLY public.iga_projection_job
    ADD CONSTRAINT iga_projection_job_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_projection_job
    ADD CONSTRAINT iga_projection_job_run_key UNIQUE (scan_run_id);

ALTER TABLE ONLY public.iga_projection_state
    ADD CONSTRAINT iga_projection_state_key UNIQUE (workspace_id, connector_id, partition_key);

ALTER TABLE ONLY public.iga_projection_state
    ADD CONSTRAINT iga_projection_state_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_publication
    ADD CONSTRAINT iga_publication_pkey PRIMARY KEY (workspace_id, rev);

ALTER TABLE ONLY public.iga_publication
    ADD CONSTRAINT iga_publication_run_key UNIQUE (workspace_id, scan_run_id);

CREATE INDEX idx_iga_projection_job_claimable ON public.iga_projection_job USING btree (status, lease_expires_at, requested_at) WHERE (status = ANY (ARRAY['queued'::text, 'running'::text]));

CREATE INDEX idx_iga_publication_current ON public.iga_publication USING btree (workspace_id, rev DESC);

ALTER TABLE ONLY public.iga_projection_job
    ADD CONSTRAINT iga_projection_job_connector_fkey FOREIGN KEY (workspace_id, connector_id) REFERENCES public.cloud_connector(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_projection_job
    ADD CONSTRAINT iga_projection_job_run_fkey FOREIGN KEY (workspace_id, scan_run_id) REFERENCES public.cloud_scan_run(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_projection_job
    ADD CONSTRAINT iga_projection_job_workspace_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_projection_state
    ADD CONSTRAINT iga_projection_state_connector_fkey FOREIGN KEY (workspace_id, connector_id) REFERENCES public.cloud_connector(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_projection_state
    ADD CONSTRAINT iga_projection_state_run_fkey FOREIGN KEY (workspace_id, last_run_id) REFERENCES public.cloud_scan_run(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_projection_state
    ADD CONSTRAINT iga_projection_state_scope_fkey FOREIGN KEY (workspace_id, estate_scope_id) REFERENCES public.iga_estate_scopes(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_projection_state
    ADD CONSTRAINT iga_projection_state_workspace_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_publication
    ADD CONSTRAINT iga_publication_run_fkey FOREIGN KEY (workspace_id, scan_run_id) REFERENCES public.cloud_scan_run(workspace_id, id) ON DELETE RESTRICT;

ALTER TABLE ONLY public.iga_publication
    ADD CONSTRAINT iga_publication_workspace_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

COMMENT ON COLUMN public.iga_projection_state.partition_key IS 'The SAME value stamped on iga_relationship.partition_key and iga_access_edges.partition_key, so "what this run reconciles" and "what this run recorded a watermark for" are the same set by construction.';

COMMENT ON TABLE public.iga_projection_job IS 'A wedged projection BLOCKS SCANNING for its connector, by design -- cloud_scan_run.Claim gains a NOT EXISTS predicate on queued/running jobs. That is why attempts has a ceiling and failed/abandoned are terminal: a job must always reach a terminal state, or it becomes an outage. Alert on queued/running jobs older than one lease.';

COMMENT ON TABLE public.iga_publication IS 'One row per committed projection. Written in the same transaction as the graph writes, so a replayed job can tell "I already committed" from "someone newer published over me" -- which a generation comparison alone cannot do.';

-- ---- from 034_iga_external_principal.sql ----
-- external principals, and cross-provider can_assume.
-- 1 table, 2 constraints, 2 indexes, 4 fk constraints, 1 comment

CREATE TABLE public.iga_external_principal (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    issuer text NOT NULL,
    subject_claim text NOT NULL,
    mechanism text NOT NULL,
    source_key text NOT NULL,
    resolved_identity_account_id uuid,
    resolved_workload_id uuid,
    resolution_basis text DEFAULT ''::text NOT NULL,
    resolution_rule text DEFAULT ''::text NOT NULL,
    resolved_by text DEFAULT ''::text NOT NULL,
    resolution_state text DEFAULT 'active'::text NOT NULL,
    first_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    last_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT iga_external_principal_asserted_chk CHECK (((resolution_basis <> 'asserted'::text) OR (resolved_by <> ''::text))),
    CONSTRAINT iga_external_principal_basis_chk CHECK ((resolution_basis = ANY (ARRAY[''::text, 'derived'::text, 'asserted'::text]))),
    CONSTRAINT iga_external_principal_derived_chk CHECK (((resolution_basis <> 'derived'::text) OR (resolution_rule <> ''::text))),
    CONSTRAINT iga_external_principal_resolution_chk CHECK ((((((resolved_identity_account_id IS NOT NULL))::integer + ((resolved_workload_id IS NOT NULL))::integer) <= 1) AND (((resolved_identity_account_id IS NULL) AND (resolved_workload_id IS NULL)) = (resolution_basis = ''::text)))),
    CONSTRAINT iga_external_principal_source_key_chk CHECK ((source_key <> ''::text)),
    CONSTRAINT iga_external_principal_state_chk CHECK ((resolution_state = ANY (ARRAY['active'::text, 'suspended'::text, 'pending_reconfirmation'::text])))
);

ALTER TABLE ONLY public.iga_external_principal
    ADD CONSTRAINT iga_external_principal_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_external_principal
    ADD CONSTRAINT iga_external_principal_workspace_id_key UNIQUE (workspace_id, id);

CREATE INDEX idx_iga_relationship_source_external ON public.iga_relationship USING btree (workspace_id, source_external_principal_id) WHERE (source_external_principal_id IS NOT NULL);

CREATE UNIQUE INDEX uq_iga_external_principal_key ON public.iga_external_principal USING btree (workspace_id, source_key);

ALTER TABLE ONLY public.iga_external_principal
    ADD CONSTRAINT iga_ep_resolved_identity_fkey FOREIGN KEY (workspace_id, resolved_identity_account_id) REFERENCES public.iga_identity_accounts(workspace_id, id) ON DELETE SET NULL (resolved_identity_account_id);

ALTER TABLE ONLY public.iga_external_principal
    ADD CONSTRAINT iga_ep_resolved_workload_fkey FOREIGN KEY (workspace_id, resolved_workload_id) REFERENCES public.iga_workload(workspace_id, id) ON DELETE SET NULL (resolved_workload_id);

ALTER TABLE ONLY public.iga_external_principal
    ADD CONSTRAINT iga_external_principal_workspace_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_relationship
    ADD CONSTRAINT iga_rel_src_external_fkey FOREIGN KEY (workspace_id, source_external_principal_id) REFERENCES public.iga_external_principal(workspace_id, id) ON DELETE CASCADE;

COMMENT ON TABLE public.iga_external_principal IS 'The far end of a cross-provider trust, recorded by the side that declares it. Unresolved is a legitimate permanent state: we record what the trust policy said, never that the named principal exists.';

-- ---- from 035_aws_collection_model.sql ----
-- AWS collection model
-- 3 tables, 9 constraints, 1 index, 9 fk constraints

CREATE TABLE public.cloud_group_membership (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    connector_id uuid NOT NULL,
    user_identity_id uuid NOT NULL,
    group_identity_id uuid NOT NULL,
    last_seen_generation integer NOT NULL,
    first_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    last_seen_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.cloud_policy (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    connector_id uuid NOT NULL,
    policy_kind text NOT NULL,
    native_id text NOT NULL,
    holder_identity_id uuid,
    name text NOT NULL,
    policy_id text DEFAULT ''::text NOT NULL,
    aws_managed boolean DEFAULT false NOT NULL,
    version_id text DEFAULT ''::text NOT NULL,
    document jsonb,
    document_hash text DEFAULT ''::text NOT NULL,
    document_error text DEFAULT ''::text NOT NULL,
    last_seen_generation integer NOT NULL,
    first_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    last_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT cloud_policy_inline_chk CHECK (((policy_kind = 'inline'::text) = (holder_identity_id IS NOT NULL))),
    CONSTRAINT cloud_policy_kind_chk CHECK ((policy_kind = ANY (ARRAY['managed'::text, 'inline'::text]))),
    CONSTRAINT cloud_policy_readable_chk CHECK (((document IS NOT NULL) OR (document_error <> ''::text)))
);

CREATE TABLE public.cloud_policy_attachment (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    connector_id uuid NOT NULL,
    policy_row_id uuid NOT NULL,
    principal_identity_id uuid NOT NULL,
    attachment_kind text NOT NULL,
    last_seen_generation integer NOT NULL,
    first_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    last_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT cloud_pa_kind_chk CHECK ((attachment_kind = ANY (ARRAY['attached'::text, 'inline'::text, 'boundary'::text])))
);

ALTER TABLE ONLY public.cloud_group_membership
    ADD CONSTRAINT cloud_gm_key UNIQUE (user_identity_id, group_identity_id);

ALTER TABLE ONLY public.cloud_group_membership
    ADD CONSTRAINT cloud_group_membership_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.cloud_identity
    ADD CONSTRAINT cloud_identity_scope_key UNIQUE (workspace_id, connector_id, id);

ALTER TABLE ONLY public.cloud_policy
    ADD CONSTRAINT cloud_policy_key UNIQUE (connector_id, native_id);

ALTER TABLE ONLY public.cloud_policy
    ADD CONSTRAINT cloud_policy_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.cloud_policy
    ADD CONSTRAINT cloud_policy_scope_key UNIQUE (workspace_id, connector_id, id);

ALTER TABLE ONLY public.cloud_policy
    ADD CONSTRAINT cloud_policy_workspace_id_key UNIQUE (workspace_id, id);

ALTER TABLE ONLY public.cloud_policy_attachment
    ADD CONSTRAINT cloud_pa_key UNIQUE (policy_row_id, principal_identity_id, attachment_kind);

ALTER TABLE ONLY public.cloud_policy_attachment
    ADD CONSTRAINT cloud_policy_attachment_pkey PRIMARY KEY (id);

CREATE UNIQUE INDEX uq_cloud_observation_dedupe_no_subject ON public.cloud_observation USING btree (workspace_id, source_api, content_hash) WHERE ((identity_id IS NULL) AND (permission_id IS NULL) AND (resource_id IS NULL) AND (workload_id IS NULL) AND (policy_id IS NULL));

ALTER TABLE ONLY public.cloud_group_membership
    ADD CONSTRAINT cloud_gm_connector_fkey FOREIGN KEY (workspace_id, connector_id) REFERENCES public.cloud_connector(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.cloud_group_membership
    ADD CONSTRAINT cloud_gm_group_fkey FOREIGN KEY (workspace_id, connector_id, group_identity_id) REFERENCES public.cloud_identity(workspace_id, connector_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.cloud_group_membership
    ADD CONSTRAINT cloud_gm_user_fkey FOREIGN KEY (workspace_id, connector_id, user_identity_id) REFERENCES public.cloud_identity(workspace_id, connector_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.cloud_observation
    ADD CONSTRAINT cloud_observation_policy_fkey FOREIGN KEY (workspace_id, connector_id, policy_id) REFERENCES public.cloud_policy(workspace_id, connector_id, id) ON DELETE SET NULL (policy_id);

ALTER TABLE ONLY public.cloud_policy
    ADD CONSTRAINT cloud_policy_connector_fkey FOREIGN KEY (workspace_id, connector_id) REFERENCES public.cloud_connector(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.cloud_policy
    ADD CONSTRAINT cloud_policy_holder_fkey FOREIGN KEY (workspace_id, connector_id, holder_identity_id) REFERENCES public.cloud_identity(workspace_id, connector_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.cloud_policy_attachment
    ADD CONSTRAINT cloud_pa_connector_fkey FOREIGN KEY (workspace_id, connector_id) REFERENCES public.cloud_connector(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.cloud_policy_attachment
    ADD CONSTRAINT cloud_pa_policy_fkey FOREIGN KEY (workspace_id, connector_id, policy_row_id) REFERENCES public.cloud_policy(workspace_id, connector_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.cloud_policy_attachment
    ADD CONSTRAINT cloud_pa_principal_fkey FOREIGN KEY (workspace_id, connector_id, principal_identity_id) REFERENCES public.cloud_identity(workspace_id, connector_id, id) ON DELETE CASCADE;

-- ---- from 036_iga_permission_model.sql ----
-- the IGA permission model
-- 6 tables, 10 constraints, 12 indexes, 21 fk constraints

CREATE TABLE public.iga_assignment_evidence (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    assignment_id uuid NOT NULL,
    observation_id uuid NOT NULL,
    relation text DEFAULT 'supports'::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT iga_ae_relation_chk CHECK ((relation = ANY (ARRAY['supports'::text, 'contradicts'::text, 'supersedes'::text, 'previously_supported'::text])))
);

CREATE TABLE public.iga_entitlement_target (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    entitlement_id uuid NOT NULL,
    resource_id uuid NOT NULL,
    target_mode text NOT NULL,
    ordinal integer NOT NULL,
    CONSTRAINT iga_et_mode_chk CHECK ((target_mode = ANY (ARRAY['resource'::text, 'not_resource'::text])))
);

CREATE TABLE public.iga_lifecycle_event (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    rev bigint NOT NULL,
    scan_run_id uuid NOT NULL,
    occurred_at timestamp with time zone NOT NULL,
    event text NOT NULL,
    reason text DEFAULT ''::text NOT NULL,
    identity_account_id uuid,
    workload_id uuid,
    resource_id uuid,
    entitlement_id uuid,
    policy_id uuid,
    CONSTRAINT iga_le_event_chk CHECK ((event = ANY (ARRAY['first_seen'::text, 'retired'::text, 'restored'::text]))),
    CONSTRAINT iga_le_one_chk CHECK ((((((((identity_account_id IS NOT NULL))::integer + ((workload_id IS NOT NULL))::integer) + ((resource_id IS NOT NULL))::integer) + ((entitlement_id IS NOT NULL))::integer) + ((policy_id IS NOT NULL))::integer) = 1)),
    CONSTRAINT iga_le_reason_chk CHECK (((event = 'retired'::text) = (reason <> ''::text)))
);

CREATE TABLE public.iga_policy (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    provider text NOT NULL,
    policy_kind text NOT NULL,
    display_name text NOT NULL,
    native_ref text DEFAULT ''::text NOT NULL,
    source_key text NOT NULL,
    continuity text NOT NULL,
    immutable_key text DEFAULT ''::text NOT NULL,
    version_id text DEFAULT ''::text NOT NULL,
    document_hash text DEFAULT ''::text NOT NULL,
    lifecycle text DEFAULT 'active'::text NOT NULL,
    retired_reason text DEFAULT ''::text NOT NULL,
    first_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    last_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT iga_policy_continuity_chk CHECK ((continuity = ANY (ARRAY['immutable'::text, 'recognition_only'::text]))),
    CONSTRAINT iga_policy_immutable_chk CHECK (((continuity <> 'immutable'::text) OR (immutable_key <> ''::text))),
    CONSTRAINT iga_policy_kind_chk CHECK ((policy_kind = ANY (ARRAY['aws_managed'::text, 'customer_managed'::text, 'inline'::text, 'k8s_role'::text, 'k8s_cluster_role'::text]))),
    CONSTRAINT iga_policy_lifecycle_chk CHECK ((lifecycle = ANY (ARRAY['active'::text, 'retired'::text]))),
    CONSTRAINT iga_policy_retired_chk CHECK (((lifecycle = 'retired'::text) = (retired_reason <> ''::text)))
);

CREATE TABLE public.iga_policy_assignment (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    policy_id uuid NOT NULL,
    holder_identity_account_id uuid NOT NULL,
    assignment_kind text NOT NULL,
    basis text DEFAULT 'declared'::text NOT NULL,
    state text DEFAULT 'current'::text NOT NULL,
    valid_from timestamp with time zone DEFAULT now() NOT NULL,
    valid_to timestamp with time zone,
    last_confirmed_at timestamp with time zone DEFAULT now() NOT NULL,
    last_confirmed_by uuid,
    ended_reason text DEFAULT ''::text NOT NULL,
    source_key text NOT NULL,
    partition_key text NOT NULL,
    connector_id uuid,
    discovery_source_id uuid,
    last_confirmed_sweep_id uuid,
    CONSTRAINT iga_pa_basis_chk CHECK ((basis = ANY (ARRAY['declared'::text, 'asserted'::text]))),
    CONSTRAINT iga_pa_confirm_provider_chk CHECK (((assignment_kind <> ALL (ARRAY['k8s_role_binding'::text, 'k8s_cluster_role_binding'::text])) OR (last_confirmed_by IS NULL))),
    CONSTRAINT iga_pa_ended_chk CHECK (((state = 'ended'::text) = (valid_to IS NOT NULL))),
    CONSTRAINT iga_pa_ended_reason_chk CHECK (((state = 'ended'::text) = (ended_reason <> ''::text))),
    CONSTRAINT iga_pa_kind_chk CHECK ((assignment_kind = ANY (ARRAY['attached'::text, 'inline'::text, 'boundary'::text, 'k8s_role_binding'::text, 'k8s_cluster_role_binding'::text]))),
    CONSTRAINT iga_pa_source_key_chk CHECK ((source_key <> ''::text)),
    CONSTRAINT iga_pa_state_chk CHECK ((state = ANY (ARRAY['current'::text, 'stale'::text, 'ended'::text])))
);

CREATE TABLE public.iga_statement_revision (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    entitlement_id uuid NOT NULL,
    content_hash text NOT NULL,
    statement jsonb NOT NULL,
    policy_version_id text DEFAULT ''::text NOT NULL,
    valid_from timestamp with time zone NOT NULL,
    valid_to timestamp with time zone,
    first_seen_run_id uuid NOT NULL
);

ALTER TABLE ONLY public.iga_assignment_evidence
    ADD CONSTRAINT iga_ae_key UNIQUE (workspace_id, assignment_id, observation_id, relation);

ALTER TABLE ONLY public.iga_assignment_evidence
    ADD CONSTRAINT iga_assignment_evidence_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_entitlement_target
    ADD CONSTRAINT iga_entitlement_target_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_entitlement_target
    ADD CONSTRAINT iga_et_key UNIQUE (workspace_id, entitlement_id, resource_id, target_mode);

ALTER TABLE ONLY public.iga_lifecycle_event
    ADD CONSTRAINT iga_lifecycle_event_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_policy
    ADD CONSTRAINT iga_policy_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_policy
    ADD CONSTRAINT iga_policy_workspace_id_key UNIQUE (workspace_id, id);

ALTER TABLE ONLY public.iga_policy_assignment
    ADD CONSTRAINT iga_pa_workspace_id_key UNIQUE (workspace_id, id);

ALTER TABLE ONLY public.iga_policy_assignment
    ADD CONSTRAINT iga_policy_assignment_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_statement_revision
    ADD CONSTRAINT iga_statement_revision_pkey PRIMARY KEY (id);

CREATE INDEX idx_iga_access_edges_entitlement ON public.iga_access_edges USING btree (workspace_id, entitlement_id) WHERE (state <> 'ended'::text);

CREATE INDEX idx_iga_entitlements_policy ON public.iga_entitlements USING btree (workspace_id, policy_id) WHERE (policy_id IS NOT NULL);

CREATE INDEX idx_iga_et_resource ON public.iga_entitlement_target USING btree (workspace_id, resource_id);

CREATE INDEX idx_iga_le_identity ON public.iga_lifecycle_event USING btree (workspace_id, identity_account_id, occurred_at DESC) WHERE (identity_account_id IS NOT NULL);

CREATE INDEX idx_iga_le_policy ON public.iga_lifecycle_event USING btree (workspace_id, policy_id, occurred_at DESC) WHERE (policy_id IS NOT NULL);

CREATE INDEX idx_iga_le_resource ON public.iga_lifecycle_event USING btree (workspace_id, resource_id, occurred_at DESC) WHERE (resource_id IS NOT NULL);

CREATE INDEX idx_iga_le_workload ON public.iga_lifecycle_event USING btree (workspace_id, workload_id, occurred_at DESC) WHERE (workload_id IS NOT NULL);

CREATE INDEX idx_iga_pa_holder ON public.iga_policy_assignment USING btree (workspace_id, holder_identity_account_id, state);

CREATE INDEX idx_iga_pa_partition ON public.iga_policy_assignment USING btree (workspace_id, connector_id, partition_key) WHERE (state <> 'ended'::text);

CREATE UNIQUE INDEX uq_iga_policy_assignment_live ON public.iga_policy_assignment USING btree (workspace_id, source_key) WHERE (state <> 'ended'::text);

CREATE UNIQUE INDEX uq_iga_policy_source_key ON public.iga_policy USING btree (workspace_id, source_key) WHERE (lifecycle <> 'retired'::text);

CREATE UNIQUE INDEX uq_iga_statement_revision_live ON public.iga_statement_revision USING btree (workspace_id, entitlement_id) WHERE (valid_to IS NULL);

ALTER TABLE ONLY public.iga_access_edges
    ADD CONSTRAINT iga_access_edges_assignment_fkey FOREIGN KEY (workspace_id, assignment_id) REFERENCES public.iga_policy_assignment(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_assignment_evidence
    ADD CONSTRAINT iga_ae_assignment_fkey FOREIGN KEY (workspace_id, assignment_id) REFERENCES public.iga_policy_assignment(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_assignment_evidence
    ADD CONSTRAINT iga_ae_obs_fkey FOREIGN KEY (workspace_id, observation_id) REFERENCES public.cloud_observation(workspace_id, id) ON DELETE RESTRICT;

ALTER TABLE ONLY public.iga_entitlement_target
    ADD CONSTRAINT iga_et_entitlement_fkey FOREIGN KEY (workspace_id, entitlement_id) REFERENCES public.iga_entitlements(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_entitlement_target
    ADD CONSTRAINT iga_et_resource_fkey FOREIGN KEY (workspace_id, resource_id) REFERENCES public.iga_resources(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_entitlements
    ADD CONSTRAINT iga_entitlements_policy_fkey FOREIGN KEY (workspace_id, policy_id) REFERENCES public.iga_policy(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_lifecycle_event
    ADD CONSTRAINT iga_le_entitlement_fkey FOREIGN KEY (workspace_id, entitlement_id) REFERENCES public.iga_entitlements(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_lifecycle_event
    ADD CONSTRAINT iga_le_identity_fkey FOREIGN KEY (workspace_id, identity_account_id) REFERENCES public.iga_identity_accounts(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_lifecycle_event
    ADD CONSTRAINT iga_le_policy_fkey FOREIGN KEY (workspace_id, policy_id) REFERENCES public.iga_policy(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_lifecycle_event
    ADD CONSTRAINT iga_le_publication_fkey FOREIGN KEY (workspace_id, rev) REFERENCES public.iga_publication(workspace_id, rev) ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED;

ALTER TABLE ONLY public.iga_lifecycle_event
    ADD CONSTRAINT iga_le_resource_fkey FOREIGN KEY (workspace_id, resource_id) REFERENCES public.iga_resources(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_lifecycle_event
    ADD CONSTRAINT iga_le_run_fkey FOREIGN KEY (workspace_id, scan_run_id) REFERENCES public.cloud_scan_run(workspace_id, id) ON DELETE RESTRICT;

ALTER TABLE ONLY public.iga_lifecycle_event
    ADD CONSTRAINT iga_le_workload_fkey FOREIGN KEY (workspace_id, workload_id) REFERENCES public.iga_workload(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_object_support
    ADD CONSTRAINT iga_os_policy_fkey FOREIGN KEY (workspace_id, policy_id) REFERENCES public.iga_policy(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_policy
    ADD CONSTRAINT iga_policy_workspace_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_policy_assignment
    ADD CONSTRAINT iga_pa_connector_fkey FOREIGN KEY (workspace_id, connector_id) REFERENCES public.cloud_connector(workspace_id, id) ON DELETE SET NULL (connector_id);

ALTER TABLE ONLY public.iga_policy_assignment
    ADD CONSTRAINT iga_pa_holder_fkey FOREIGN KEY (workspace_id, holder_identity_account_id) REFERENCES public.iga_identity_accounts(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_policy_assignment
    ADD CONSTRAINT iga_pa_policy_fkey FOREIGN KEY (workspace_id, policy_id) REFERENCES public.iga_policy(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_policy_assignment
    ADD CONSTRAINT iga_pa_run_fkey FOREIGN KEY (workspace_id, last_confirmed_by) REFERENCES public.cloud_scan_run(workspace_id, id) ON DELETE SET NULL (last_confirmed_by);

ALTER TABLE ONLY public.iga_statement_revision
    ADD CONSTRAINT iga_sr_entitlement_fkey FOREIGN KEY (workspace_id, entitlement_id) REFERENCES public.iga_entitlements(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_statement_revision
    ADD CONSTRAINT iga_sr_run_fkey FOREIGN KEY (workspace_id, first_seen_run_id) REFERENCES public.cloud_scan_run(workspace_id, id) ON DELETE RESTRICT;

-- ---- from 039_cloud_connector_error_code.sql ----
-- a stable classification alongside cloud_connector.last_error
-- 1 comment

COMMENT ON COLUMN public.cloud_connector.last_error_code IS 'Stable class of the failure in last_error (e.g. assume_denied, throttled). Empty when the error was not classified. The prose stays in last_error.';

-- ---- from 041_k8s_graph_support.sql ----
-- Kubernetes joins the evidence and reconciliation pipeline.
-- 1 table, 4 constraints, 6 indexes, 8 fk constraints

CREATE TABLE public.iga_k8s_sweep (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    discovery_source_id uuid NOT NULL,
    cluster text NOT NULL,
    generation bigint NOT NULL,
    scan_kind text DEFAULT 'rbac'::text NOT NULL,
    complete boolean DEFAULT false NOT NULL,
    cluster_scoped boolean DEFAULT false NOT NULL,
    namespaces text[] DEFAULT '{}'::text[] NOT NULL,
    sweep_started_at timestamp with time zone NOT NULL,
    observed_at timestamp with time zone NOT NULL,
    received_at timestamp with time zone DEFAULT now() NOT NULL,
    status text DEFAULT 'received'::text NOT NULL,
    projected_at timestamp with time zone,
    error text DEFAULT ''::text NOT NULL,
    cluster_uid text DEFAULT ''::text NOT NULL,
    oidc_issuer text DEFAULT ''::text NOT NULL,
    CONSTRAINT iga_k8s_sweep_cluster_chk CHECK ((cluster <> ''::text)),
    CONSTRAINT iga_k8s_sweep_error_chk CHECK (((status = 'failed'::text) = (error <> ''::text))),
    CONSTRAINT iga_k8s_sweep_projected_chk CHECK (((status = 'projected'::text) = (projected_at IS NOT NULL))),
    CONSTRAINT iga_k8s_sweep_status_chk CHECK ((status = ANY (ARRAY['received'::text, 'projected'::text, 'failed'::text])))
);

ALTER TABLE ONLY public.discovery_sources
    ADD CONSTRAINT discovery_sources_workspace_id_key UNIQUE (workspace_id, id);

ALTER TABLE ONLY public.iga_k8s_sweep
    ADD CONSTRAINT iga_k8s_sweep_generation_key UNIQUE (workspace_id, discovery_source_id, cluster, generation);

ALTER TABLE ONLY public.iga_k8s_sweep
    ADD CONSTRAINT iga_k8s_sweep_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_k8s_sweep
    ADD CONSTRAINT iga_k8s_sweep_workspace_id_key UNIQUE (workspace_id, id);

CREATE INDEX idx_iga_k8s_sweep_latest ON public.iga_k8s_sweep USING btree (workspace_id, discovery_source_id, cluster, generation DESC);

CREATE UNIQUE INDEX uq_iga_os_entitlement ON public.iga_object_support USING btree (workspace_id, entitlement_id, source_ref, partition_key) WHERE (entitlement_id IS NOT NULL);

CREATE UNIQUE INDEX uq_iga_os_identity ON public.iga_object_support USING btree (workspace_id, identity_account_id, source_ref, partition_key) WHERE (identity_account_id IS NOT NULL);

CREATE UNIQUE INDEX uq_iga_os_policy ON public.iga_object_support USING btree (workspace_id, policy_id, source_ref, partition_key) WHERE (policy_id IS NOT NULL);

CREATE UNIQUE INDEX uq_iga_os_resource ON public.iga_object_support USING btree (workspace_id, resource_id, source_ref, partition_key) WHERE (resource_id IS NOT NULL);

CREATE UNIQUE INDEX uq_iga_os_workload ON public.iga_object_support USING btree (workspace_id, workload_id, source_ref, partition_key) WHERE (workload_id IS NOT NULL);

ALTER TABLE ONLY public.iga_access_edges
    ADD CONSTRAINT iga_access_edges_discovery_source_fkey FOREIGN KEY (workspace_id, discovery_source_id) REFERENCES public.discovery_sources(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_access_edges
    ADD CONSTRAINT iga_access_edges_sweep_fkey FOREIGN KEY (workspace_id, last_confirmed_sweep_id) REFERENCES public.iga_k8s_sweep(workspace_id, id) ON DELETE SET NULL (last_confirmed_sweep_id);

ALTER TABLE ONLY public.iga_k8s_sweep
    ADD CONSTRAINT iga_k8s_sweep_source_fkey FOREIGN KEY (workspace_id, discovery_source_id) REFERENCES public.discovery_sources(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_k8s_sweep
    ADD CONSTRAINT iga_k8s_sweep_workspace_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_object_support
    ADD CONSTRAINT iga_os_discovery_source_fkey FOREIGN KEY (workspace_id, discovery_source_id) REFERENCES public.discovery_sources(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_object_support
    ADD CONSTRAINT iga_os_sweep_fkey FOREIGN KEY (workspace_id, last_confirmed_sweep_id) REFERENCES public.iga_k8s_sweep(workspace_id, id) ON DELETE SET NULL (last_confirmed_sweep_id);

ALTER TABLE ONLY public.iga_policy_assignment
    ADD CONSTRAINT iga_pa_discovery_source_fkey FOREIGN KEY (workspace_id, discovery_source_id) REFERENCES public.discovery_sources(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_policy_assignment
    ADD CONSTRAINT iga_pa_sweep_fkey FOREIGN KEY (workspace_id, last_confirmed_sweep_id) REFERENCES public.iga_k8s_sweep(workspace_id, id) ON DELETE SET NULL (last_confirmed_sweep_id);

-- ---- from 042_unified_inventory.sql ----
-- GitHub joins the shared graph's provenance, and the inventory reads every
-- provider.
-- 2 indexes, 4 fk constraints

CREATE INDEX idx_iga_object_support_integration ON public.iga_object_support USING btree (workspace_id, integration_id, partition_key) WHERE ((state <> 'ended'::text) AND (integration_id IS NOT NULL));

CREATE INDEX idx_iga_workload_provider ON public.iga_workload USING btree (workspace_id, provider, lifecycle);

ALTER TABLE ONLY public.iga_access_edges
    ADD CONSTRAINT iga_access_edges_integration_fkey FOREIGN KEY (workspace_id, integration_id) REFERENCES public.iga_integrations(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_access_edges
    ADD CONSTRAINT iga_access_edges_scan_run_fkey FOREIGN KEY (workspace_id, last_confirmed_scan_run_id) REFERENCES public.iga_scan_runs(workspace_id, id) ON DELETE SET NULL (last_confirmed_scan_run_id);

ALTER TABLE ONLY public.iga_object_support
    ADD CONSTRAINT iga_os_integration_fkey FOREIGN KEY (workspace_id, integration_id) REFERENCES public.iga_integrations(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_object_support
    ADD CONSTRAINT iga_os_scan_run_fkey FOREIGN KEY (workspace_id, last_confirmed_scan_run_id) REFERENCES public.iga_scan_runs(workspace_id, id) ON DELETE SET NULL (last_confirmed_scan_run_id);

-- ---- from 043_discovery_ingest_auth.sql ----
-- authenticate the discovery ingress, and record which cluster (and which
-- OIDC issuer) a Kubernetes sweep came from.
-- 1 table, 3 constraints, 1 index, 1 fk constraint

CREATE TABLE public.discovery_ingest_tokens (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    discovery_source_id uuid,
    token_hash text NOT NULL,
    token_prefix text DEFAULT ''::text NOT NULL,
    label text DEFAULT ''::text NOT NULL,
    created_by text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    last_used_at timestamp with time zone,
    revoked_at timestamp with time zone,
    expires_at timestamp with time zone,
    source_bound boolean DEFAULT false NOT NULL,
    CONSTRAINT discovery_ingest_tokens_bound_chk CHECK (((NOT source_bound) OR (discovery_source_id IS NOT NULL) OR (revoked_at IS NOT NULL))),
    CONSTRAINT discovery_ingest_tokens_hash_chk CHECK ((token_hash ~ '^[0-9a-f]{64}$'::text))
);

ALTER TABLE ONLY public.discovery_ingest_tokens
    ADD CONSTRAINT discovery_ingest_tokens_hash_key UNIQUE (token_hash);

ALTER TABLE ONLY public.discovery_ingest_tokens
    ADD CONSTRAINT discovery_ingest_tokens_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.discovery_ingest_tokens
    ADD CONSTRAINT discovery_ingest_tokens_workspace_id_key UNIQUE (workspace_id, id);

CREATE INDEX idx_discovery_ingest_tokens_workspace ON public.discovery_ingest_tokens USING btree (workspace_id) WHERE (revoked_at IS NULL);

ALTER TABLE ONLY public.discovery_ingest_tokens
    ADD CONSTRAINT discovery_ingest_tokens_workspace_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

-- ---- from 044_ingest_token_lifecycle.sql ----
-- ingest tokens outlive their source, and can expire.
-- 1 fk constraint

ALTER TABLE ONLY public.discovery_ingest_tokens
    ADD CONSTRAINT discovery_ingest_tokens_source_fkey FOREIGN KEY (workspace_id, discovery_source_id) REFERENCES public.discovery_sources(workspace_id, id) ON DELETE SET NULL (discovery_source_id);

-- ---- from 045_k8s_sweep_reference_indexes.sql ----
-- index the references to a Kubernetes sweep, so pruning sweep history does
-- not scan the workspace.
-- 3 indexes

CREATE INDEX idx_iga_ae_last_sweep ON public.iga_access_edges USING btree (workspace_id, last_confirmed_sweep_id) WHERE (last_confirmed_sweep_id IS NOT NULL);

CREATE INDEX idx_iga_os_last_sweep ON public.iga_object_support USING btree (workspace_id, last_confirmed_sweep_id) WHERE (last_confirmed_sweep_id IS NOT NULL);

CREATE INDEX idx_iga_pa_last_sweep ON public.iga_policy_assignment USING btree (workspace_id, last_confirmed_sweep_id) WHERE (last_confirmed_sweep_id IS NOT NULL);

-- ---- from 046_ingest_token_triggers.sql ----
-- the database itself keeps a source-bound ingest token bound, and revokes it
-- when its source is deleted.
-- 2 functions, 2 triggers

CREATE FUNCTION public.discovery_ingest_tokens_mark_bound() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF NEW.discovery_source_id IS NOT NULL THEN
        NEW.source_bound := true;
    ELSIF TG_OP = 'UPDATE' AND OLD.source_bound THEN
        NEW.source_bound := true;
    END IF;
    RETURN NEW;
END
$$;

CREATE FUNCTION public.discovery_sources_revoke_ingest_tokens() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    UPDATE public.discovery_ingest_tokens
       SET revoked_at   = COALESCE(revoked_at, now()),
           source_bound = true
     WHERE workspace_id = OLD.workspace_id
       AND discovery_source_id = OLD.id
       AND (revoked_at IS NULL OR NOT source_bound);
    RETURN OLD;
END
$$;

CREATE TRIGGER discovery_ingest_tokens_mark_bound BEFORE INSERT OR UPDATE ON public.discovery_ingest_tokens FOR EACH ROW EXECUTE FUNCTION public.discovery_ingest_tokens_mark_bound();

CREATE TRIGGER discovery_sources_revoke_ingest_tokens BEFORE DELETE ON public.discovery_sources FOR EACH ROW EXECUTE FUNCTION public.discovery_sources_revoke_ingest_tokens();

-- ---- from 047_iga_gov_ownership.sql ----
-- Phase 3 owners and owner tag rules.
-- 2 tables, 5 constraints, 1 index, 8 fk constraints

CREATE TABLE public.iga_gov_owner (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    object_kind text NOT NULL,
    workload_id uuid,
    identity_account_id uuid,
    user_id uuid NOT NULL,
    role text DEFAULT 'accountable'::text NOT NULL,
    source text NOT NULL,
    rule_id uuid,
    review_due_at timestamp with time zone,
    created_by uuid,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT iga_gov_owner_object_kind_check CHECK ((object_kind = ANY (ARRAY['workload'::text, 'identity_account'::text]))),
    CONSTRAINT iga_gov_owner_one_chk CHECK ((((object_kind = 'workload'::text) AND (workload_id IS NOT NULL) AND (identity_account_id IS NULL)) OR ((object_kind = 'identity_account'::text) AND (identity_account_id IS NOT NULL) AND (workload_id IS NULL)))),
    CONSTRAINT iga_gov_owner_role_check CHECK ((role = ANY (ARRAY['accountable'::text, 'technical'::text]))),
    CONSTRAINT iga_gov_owner_rule_chk CHECK (((source = 'tag_rule'::text) = (rule_id IS NOT NULL))),
    CONSTRAINT iga_gov_owner_source_check CHECK ((source = ANY (ARRAY['manual'::text, 'tag_rule'::text])))
);

CREATE TABLE public.iga_gov_owner_rule (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    tag_key text NOT NULL,
    applies_to text DEFAULT 'both'::text NOT NULL,
    role text DEFAULT 'accountable'::text NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    created_by uuid NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT iga_gov_owner_rule_applies_to_check CHECK ((applies_to = ANY (ARRAY['workload'::text, 'identity_account'::text, 'both'::text]))),
    CONSTRAINT iga_gov_owner_rule_role_check CHECK ((role = ANY (ARRAY['accountable'::text, 'technical'::text]))),
    CONSTRAINT iga_gov_owner_rule_tag_key_check CHECK ((tag_key <> ''::text))
);

ALTER TABLE ONLY public.iga_gov_owner
    ADD CONSTRAINT iga_gov_owner_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_gov_owner_rule
    ADD CONSTRAINT iga_gov_owner_rule_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_gov_owner_rule
    ADD CONSTRAINT iga_gov_owner_rule_workspace_id_id_key UNIQUE (workspace_id, id);

ALTER TABLE ONLY public.iga_gov_owner_rule
    ADD CONSTRAINT iga_gov_owner_rule_workspace_id_tag_key_applies_to_role_key UNIQUE (workspace_id, tag_key, applies_to, role);

ALTER TABLE ONLY public.iga_gov_owner
    ADD CONSTRAINT iga_gov_owner_workspace_id_id_key UNIQUE (workspace_id, id);

CREATE UNIQUE INDEX uq_iga_gov_owner ON public.iga_gov_owner USING btree (workspace_id, object_kind, COALESCE(workload_id, identity_account_id), user_id, role);

ALTER TABLE ONLY public.iga_gov_owner
    ADD CONSTRAINT iga_gov_owner_created_by_fkey FOREIGN KEY (created_by) REFERENCES public.users(id);

ALTER TABLE ONLY public.iga_gov_owner_rule
    ADD CONSTRAINT iga_gov_owner_rule_created_by_fkey FOREIGN KEY (created_by) REFERENCES public.users(id);

ALTER TABLE ONLY public.iga_gov_owner_rule
    ADD CONSTRAINT iga_gov_owner_rule_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_owner
    ADD CONSTRAINT iga_gov_owner_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_owner
    ADD CONSTRAINT iga_gov_owner_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_owner
    ADD CONSTRAINT iga_gov_owner_workspace_id_identity_account_id_fkey FOREIGN KEY (workspace_id, identity_account_id) REFERENCES public.iga_identity_accounts(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_owner
    ADD CONSTRAINT iga_gov_owner_workspace_id_rule_id_fkey FOREIGN KEY (workspace_id, rule_id) REFERENCES public.iga_gov_owner_rule(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_owner
    ADD CONSTRAINT iga_gov_owner_workspace_id_workload_id_fkey FOREIGN KEY (workspace_id, workload_id) REFERENCES public.iga_workload(workspace_id, id) ON DELETE CASCADE;

-- ---- from 048_iga_gov_findings.sql ----
-- Phase 3 evaluations, activity evidence, findings and their per-revision results.
-- 3 functions, 5 tables, 8 constraints, 2 indexes, 4 triggers, 16 fk constraints

CREATE FUNCTION public.iga_gov_evaluation_rows_frozen() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM iga_gov_evaluation e
                 WHERE e.workspace_id = NEW.workspace_id AND e.rev = NEW.rev AND e.status = 'running') THEN
    RAISE EXCEPTION '% rows for rev % are frozen: evaluation is not running', TG_TABLE_NAME, NEW.rev;
  END IF;
  RETURN NEW;
END $$;

CREATE FUNCTION public.iga_gov_evaluation_transition() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
  IF NEW.status = OLD.status AND NEW.attempts = OLD.attempts THEN
    RETURN NEW;
  END IF;
  IF NOT ((OLD.status = 'running' AND NEW.status IN ('complete','failed','superseded') AND NEW.attempts = OLD.attempts)
       OR (OLD.status = 'failed'  AND NEW.status = 'running' AND NEW.attempts = OLD.attempts + 1)
       OR (OLD.status = 'failed'  AND NEW.status = 'superseded' AND NEW.attempts = OLD.attempts)) THEN
    RAISE EXCEPTION 'iga_gov_evaluation rev %: % (attempt %) -> % (attempt %) is not allowed',
      OLD.rev, OLD.status, OLD.attempts, NEW.status, NEW.attempts;
  END IF;
  RETURN NEW;
END $$;

CREATE FUNCTION public.iga_gov_finding_monotonic() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
  IF NEW.last_evaluated_rev < OLD.last_evaluated_rev THEN
    RAISE EXCEPTION 'iga_gov_finding % evaluated at rev % cannot be overwritten by rev %',
      OLD.id, OLD.last_evaluated_rev, NEW.last_evaluated_rev;
  END IF;
  RETURN NEW;
END $$;

CREATE TABLE public.iga_gov_activity_evidence (
    workspace_id uuid NOT NULL,
    rev bigint NOT NULL,
    identity_account_id uuid NOT NULL,
    role_id text NOT NULL,
    service text NOT NULL,
    state text NOT NULL,
    reason text DEFAULT ''::text NOT NULL,
    last_authenticated_at timestamp with time zone,
    report_generated_at timestamp with time zone,
    grant_observed_since timestamp with time zone,
    grant_age_basis text NOT NULL,
    tracking_from timestamp with time zone,
    scan_run_id uuid,
    route_usage text DEFAULT 'confirm_required'::text NOT NULL,
    CONSTRAINT iga_gov_activity_evidence_grant_age_basis_check CHECK ((grant_age_basis = ANY (ARRAY['observed_since_change'::text, 'predates_observation'::text, 'unknown'::text]))),
    CONSTRAINT iga_gov_activity_evidence_route_usage_check CHECK ((route_usage = ANY (ARRAY['none_observed'::text, 'confirm_required'::text]))),
    CONSTRAINT iga_gov_activity_evidence_state_check CHECK ((state = ANY (ARRAY['collected'::text, 'not_collected'::text]))),
    CONSTRAINT iga_gov_ae_collected_chk CHECK (((state = 'not_collected'::text) OR (report_generated_at IS NOT NULL))),
    CONSTRAINT iga_gov_ae_route_chk CHECK (((route_usage = 'confirm_required'::text) OR (scan_run_id IS NOT NULL))),
    CONSTRAINT iga_gov_ae_scan_chk CHECK (((state = 'not_collected'::text) OR (scan_run_id IS NOT NULL)))
);

CREATE TABLE public.iga_gov_evaluation (
    workspace_id uuid NOT NULL,
    rev bigint NOT NULL,
    status text NOT NULL,
    attempts integer DEFAULT 1 NOT NULL,
    started_at timestamp with time zone DEFAULT now() NOT NULL,
    finished_at timestamp with time zone,
    error text DEFAULT ''::text NOT NULL,
    CONSTRAINT iga_gov_evaluation_attempts_check CHECK ((attempts > 0)),
    CONSTRAINT iga_gov_evaluation_status_check CHECK ((status = ANY (ARRAY['running'::text, 'complete'::text, 'failed'::text, 'superseded'::text])))
);

CREATE TABLE public.iga_gov_finding (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    fingerprint text NOT NULL,
    kind text NOT NULL,
    family text NOT NULL,
    severity text NOT NULL,
    confidence text DEFAULT 'not_applicable'::text NOT NULL,
    identity_account_id uuid,
    workload_id uuid,
    role_id text,
    connector_id uuid,
    detail_key text DEFAULT ''::text NOT NULL,
    detail jsonb DEFAULT '{}'::jsonb NOT NULL,
    status text DEFAULT 'open'::text NOT NULL,
    excepted_until timestamp with time zone,
    exception_reason text DEFAULT ''::text NOT NULL,
    first_seen_rev bigint NOT NULL,
    last_evaluated_rev bigint NOT NULL,
    resolved_by_deployment_id uuid,
    first_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    last_evaluated_at timestamp with time zone DEFAULT now() NOT NULL,
    status_changed_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT iga_gov_finding_confidence_check CHECK ((confidence = ANY (ARRAY['qualified'::text, 'age_unverified'::text, 'not_applicable'::text]))),
    CONSTRAINT iga_gov_finding_exception_chk CHECK (((status = 'excepted'::text) = (excepted_until IS NOT NULL))),
    CONSTRAINT iga_gov_finding_family_check CHECK ((family = ANY (ARRAY['governance'::text, 'cloud_access'::text]))),
    CONSTRAINT iga_gov_finding_kind_check CHECK ((kind = ANY (ARRAY['unused_service'::text, 'broad_grant'::text, 'shared_role'::text, 'missing_owner'::text, 'missing_review_date'::text, 'activity_not_read'::text, 'unused_action'::text]))),
    CONSTRAINT iga_gov_finding_rev_order_chk CHECK ((first_seen_rev <= last_evaluated_rev)),
    CONSTRAINT iga_gov_finding_severity_check CHECK ((severity = ANY (ARRAY['high'::text, 'medium'::text, 'low'::text, 'info'::text]))),
    CONSTRAINT iga_gov_finding_status_check CHECK ((status = ANY (ARRAY['open'::text, 'under_review'::text, 'excepted'::text, 'mitigated'::text, 'resolved'::text, 'cleared'::text, 'superseded'::text, 'reopened'::text])))
);

CREATE TABLE public.iga_gov_finding_result (
    workspace_id uuid NOT NULL,
    rev bigint NOT NULL,
    finding_id uuid NOT NULL,
    severity text NOT NULL,
    confidence text NOT NULL,
    detail jsonb DEFAULT '{}'::jsonb NOT NULL,
    evidence_scan_run_id uuid,
    CONSTRAINT iga_gov_finding_result_confidence_check CHECK ((confidence = ANY (ARRAY['qualified'::text, 'age_unverified'::text, 'not_applicable'::text]))),
    CONSTRAINT iga_gov_finding_result_severity_check CHECK ((severity = ANY (ARRAY['high'::text, 'medium'::text, 'low'::text, 'info'::text])))
);

CREATE TABLE public.iga_gov_finding_rule (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    kind text NOT NULL,
    scope jsonb DEFAULT '{}'::jsonb NOT NULL,
    params jsonb DEFAULT '{}'::jsonb NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    created_by uuid NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT iga_gov_finding_rule_kind_check CHECK ((kind = ANY (ARRAY['require_review_date'::text, 'unused_window'::text])))
);

ALTER TABLE ONLY public.iga_gov_activity_evidence
    ADD CONSTRAINT iga_gov_activity_evidence_pkey PRIMARY KEY (workspace_id, rev, identity_account_id, service);

ALTER TABLE ONLY public.iga_gov_evaluation
    ADD CONSTRAINT iga_gov_evaluation_pkey PRIMARY KEY (workspace_id, rev);

ALTER TABLE ONLY public.iga_gov_finding
    ADD CONSTRAINT iga_gov_finding_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_gov_finding_result
    ADD CONSTRAINT iga_gov_finding_result_pkey PRIMARY KEY (workspace_id, rev, finding_id);

ALTER TABLE ONLY public.iga_gov_finding_rule
    ADD CONSTRAINT iga_gov_finding_rule_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_gov_finding_rule
    ADD CONSTRAINT iga_gov_finding_rule_workspace_id_id_key UNIQUE (workspace_id, id);

ALTER TABLE ONLY public.iga_gov_finding
    ADD CONSTRAINT iga_gov_finding_workspace_id_fingerprint_key UNIQUE (workspace_id, fingerprint);

ALTER TABLE ONLY public.iga_gov_finding
    ADD CONSTRAINT iga_gov_finding_workspace_id_id_key UNIQUE (workspace_id, id);

CREATE INDEX idx_iga_gov_finding_identity ON public.iga_gov_finding USING btree (workspace_id, identity_account_id);

CREATE INDEX idx_iga_gov_finding_open ON public.iga_gov_finding USING btree (workspace_id, status, severity) WHERE (status = ANY (ARRAY['open'::text, 'reopened'::text, 'under_review'::text]));

CREATE TRIGGER iga_gov_activity_evidence_frozen BEFORE INSERT OR UPDATE ON public.iga_gov_activity_evidence FOR EACH ROW EXECUTE FUNCTION public.iga_gov_evaluation_rows_frozen();

CREATE TRIGGER iga_gov_evaluation_transition BEFORE UPDATE ON public.iga_gov_evaluation FOR EACH ROW EXECUTE FUNCTION public.iga_gov_evaluation_transition();

CREATE TRIGGER iga_gov_finding_monotonic BEFORE UPDATE OF last_evaluated_rev ON public.iga_gov_finding FOR EACH ROW EXECUTE FUNCTION public.iga_gov_finding_monotonic();

CREATE TRIGGER iga_gov_finding_result_frozen BEFORE INSERT OR UPDATE ON public.iga_gov_finding_result FOR EACH ROW EXECUTE FUNCTION public.iga_gov_evaluation_rows_frozen();

ALTER TABLE ONLY public.iga_gov_activity_evidence
    ADD CONSTRAINT iga_gov_activity_evidence_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_activity_evidence
    ADD CONSTRAINT iga_gov_activity_evidence_workspace_id_identity_account_id_fkey FOREIGN KEY (workspace_id, identity_account_id) REFERENCES public.iga_identity_accounts(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_activity_evidence
    ADD CONSTRAINT iga_gov_activity_evidence_workspace_id_rev_fkey FOREIGN KEY (workspace_id, rev) REFERENCES public.iga_gov_evaluation(workspace_id, rev) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_activity_evidence
    ADD CONSTRAINT iga_gov_activity_evidence_workspace_id_scan_run_id_fkey FOREIGN KEY (workspace_id, scan_run_id) REFERENCES public.cloud_scan_run(workspace_id, id);

ALTER TABLE ONLY public.iga_gov_evaluation
    ADD CONSTRAINT iga_gov_evaluation_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_evaluation
    ADD CONSTRAINT iga_gov_evaluation_workspace_id_rev_fkey FOREIGN KEY (workspace_id, rev) REFERENCES public.iga_publication(workspace_id, rev);

ALTER TABLE ONLY public.iga_gov_finding_result
    ADD CONSTRAINT iga_gov_finding_result_workspace_id_evidence_scan_run_id_fkey FOREIGN KEY (workspace_id, evidence_scan_run_id) REFERENCES public.cloud_scan_run(workspace_id, id);

ALTER TABLE ONLY public.iga_gov_finding_result
    ADD CONSTRAINT iga_gov_finding_result_workspace_id_finding_id_fkey FOREIGN KEY (workspace_id, finding_id) REFERENCES public.iga_gov_finding(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_finding_result
    ADD CONSTRAINT iga_gov_finding_result_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_finding_result
    ADD CONSTRAINT iga_gov_finding_result_workspace_id_rev_fkey FOREIGN KEY (workspace_id, rev) REFERENCES public.iga_gov_evaluation(workspace_id, rev) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_finding_rule
    ADD CONSTRAINT iga_gov_finding_rule_created_by_fkey FOREIGN KEY (created_by) REFERENCES public.users(id);

ALTER TABLE ONLY public.iga_gov_finding_rule
    ADD CONSTRAINT iga_gov_finding_rule_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_finding
    ADD CONSTRAINT iga_gov_finding_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_finding
    ADD CONSTRAINT iga_gov_finding_workspace_id_identity_account_id_fkey FOREIGN KEY (workspace_id, identity_account_id) REFERENCES public.iga_identity_accounts(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_finding
    ADD CONSTRAINT iga_gov_finding_workspace_id_last_evaluated_rev_fkey FOREIGN KEY (workspace_id, last_evaluated_rev) REFERENCES public.iga_publication(workspace_id, rev);

ALTER TABLE ONLY public.iga_gov_finding
    ADD CONSTRAINT iga_gov_finding_workspace_id_workload_id_fkey FOREIGN KEY (workspace_id, workload_id) REFERENCES public.iga_workload(workspace_id, id) ON DELETE CASCADE;

-- ---- from 049_iga_gov_policy.sql ----
-- Phase 3 policies, immutable versions, the boundary-document archive, role
-- controls and version targets.
-- 4 functions, 5 tables, 16 constraints, 3 indexes, 4 triggers, 17 fk constraints

CREATE FUNCTION public.authsec_document_insert_check() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
  IF NEW.document_hash <> 'sha256:' || encode(sha256(convert_to(NEW.canonical, 'UTF8')), 'hex') THEN
    RAISE EXCEPTION '%: document_hash does not match the canonical content', TG_TABLE_NAME;
  END IF;
  IF NEW.document IS DISTINCT FROM NEW.canonical::jsonb THEN
    RAISE EXCEPTION '%: document does not equal its canonical text', TG_TABLE_NAME;
  END IF;
  RETURN NEW;
END $$;

CREATE FUNCTION public.authsec_row_immutable() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
  RAISE EXCEPTION '% rows are immutable', TG_TABLE_NAME;
END $$;

CREATE FUNCTION public.iga_gov_control_fence() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
  IF OLD.state = 'removed' AND NEW.enforcement_seq <> OLD.enforcement_seq THEN
    RAISE EXCEPTION 'control % is retired; its enforcement sequence cannot advance', OLD.id;
  END IF;
  IF OLD.state = 'removed' AND NEW.state <> 'removed' THEN
    RAISE EXCEPTION 'control % is retired and cannot be reactivated; create a new control', OLD.id;
  END IF;
  RETURN NEW;
END $$;

CREATE FUNCTION public.iga_gov_policy_version_immutable() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
  IF NEW.intent IS DISTINCT FROM OLD.intent OR NEW.intent_hash IS DISTINCT FROM OLD.intent_hash
     OR NEW.catalog_version IS DISTINCT FROM OLD.catalog_version OR NEW.evidence_rev IS DISTINCT FROM OLD.evidence_rev
     OR NEW.created_by IS DISTINCT FROM OLD.created_by OR NEW.policy_id IS DISTINCT FROM OLD.policy_id
     OR NEW.version_no IS DISTINCT FROM OLD.version_no THEN
    RAISE EXCEPTION 'iga_gov_policy_version % is immutable; create a new version', OLD.id;
  END IF;
  RETURN NEW;
END $$;

CREATE TABLE public.iga_gov_control (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    connector_id uuid NOT NULL,
    account_id text NOT NULL,
    role_id text NOT NULL,
    role_arn text NOT NULL,
    identity_account_id uuid NOT NULL,
    policy_id uuid NOT NULL,
    boundary_policy_arn text NOT NULL,
    baseline_captured_at timestamp with time zone,
    baseline_boundary_arn text,
    baseline_document_hash text,
    enforcement_seq bigint DEFAULT 0 NOT NULL,
    state text DEFAULT 'planned'::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT iga_gov_control_account_id_check CHECK ((account_id ~ '^[0-9]{12}$'::text)),
    CONSTRAINT iga_gov_control_enforcement_seq_check CHECK ((enforcement_seq >= 0)),
    CONSTRAINT iga_gov_control_role_id_check CHECK ((role_id <> ''::text)),
    CONSTRAINT iga_gov_control_state_check CHECK ((state = ANY (ARRAY['planned'::text, 'active'::text, 'removing'::text, 'removed'::text]))),
    CONSTRAINT iga_gov_rc_baseline_chk CHECK ((((baseline_boundary_arn IS NULL) = (baseline_document_hash IS NULL)) AND ((baseline_captured_at IS NOT NULL) OR (baseline_boundary_arn IS NULL)) AND ((state = ANY (ARRAY['planned'::text, 'removed'::text])) OR (baseline_captured_at IS NOT NULL))))
);

CREATE TABLE public.iga_gov_document (
    workspace_id uuid NOT NULL,
    document_hash text NOT NULL,
    canonical text NOT NULL,
    document jsonb NOT NULL,
    first_seen_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.iga_gov_policy (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    name text NOT NULL,
    purpose text DEFAULT ''::text NOT NULL,
    family text NOT NULL,
    provider text NOT NULL,
    lifecycle text DEFAULT 'active'::text NOT NULL,
    owner_user_id uuid,
    current_version_id uuid,
    created_by uuid NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT iga_gov_policy_family_check CHECK ((family = ANY (ARRAY['governance'::text, 'cloud_access'::text, 'time_bound'::text, 'runtime'::text]))),
    CONSTRAINT iga_gov_policy_lifecycle_check CHECK ((lifecycle = ANY (ARRAY['active'::text, 'paused'::text, 'archived'::text]))),
    CONSTRAINT iga_gov_policy_name_check CHECK ((name <> ''::text)),
    CONSTRAINT iga_gov_policy_provider_check CHECK ((provider = 'aws'::text))
);

CREATE TABLE public.iga_gov_policy_version (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    policy_id uuid NOT NULL,
    version_no integer NOT NULL,
    intent jsonb NOT NULL,
    intent_hash text NOT NULL,
    catalog_version integer NOT NULL,
    evidence_rev bigint NOT NULL,
    status text DEFAULT 'draft'::text NOT NULL,
    created_by uuid NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    status_changed_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT iga_gov_policy_version_status_check CHECK ((status = ANY (ARRAY['draft'::text, 'in_review'::text, 'approved'::text, 'superseded'::text, 'withdrawn'::text, 'rejected'::text]))),
    CONSTRAINT iga_gov_policy_version_version_no_check CHECK ((version_no > 0))
);

CREATE TABLE public.iga_gov_target (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    version_id uuid NOT NULL,
    policy_id uuid NOT NULL,
    control_id uuid NOT NULL,
    provider text DEFAULT 'aws'::text NOT NULL,
    is_canary boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT iga_gov_target_provider_check CHECK ((provider = 'aws'::text))
);

ALTER TABLE ONLY public.iga_gov_control
    ADD CONSTRAINT iga_gov_control_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_gov_control
    ADD CONSTRAINT iga_gov_control_workspace_id_id_key UNIQUE (workspace_id, id);

ALTER TABLE ONLY public.iga_gov_control
    ADD CONSTRAINT iga_gov_control_workspace_id_id_policy_id_key UNIQUE (workspace_id, id, policy_id);

ALTER TABLE ONLY public.iga_gov_document
    ADD CONSTRAINT iga_gov_document_pkey PRIMARY KEY (workspace_id, document_hash);

ALTER TABLE ONLY public.iga_gov_policy
    ADD CONSTRAINT iga_gov_policy_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_gov_policy_version
    ADD CONSTRAINT iga_gov_policy_version_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_gov_policy_version
    ADD CONSTRAINT iga_gov_policy_version_policy_id_version_no_key UNIQUE (policy_id, version_no);

ALTER TABLE ONLY public.iga_gov_policy_version
    ADD CONSTRAINT iga_gov_policy_version_workspace_id_id_key UNIQUE (workspace_id, id);

ALTER TABLE ONLY public.iga_gov_policy_version
    ADD CONSTRAINT iga_gov_policy_version_workspace_id_id_policy_id_key UNIQUE (workspace_id, id, policy_id);

ALTER TABLE ONLY public.iga_gov_policy
    ADD CONSTRAINT iga_gov_policy_workspace_id_id_key UNIQUE (workspace_id, id);

ALTER TABLE ONLY public.iga_gov_policy
    ADD CONSTRAINT iga_gov_policy_workspace_id_name_key UNIQUE (workspace_id, name);

ALTER TABLE ONLY public.iga_gov_target
    ADD CONSTRAINT iga_gov_target_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_gov_target
    ADD CONSTRAINT iga_gov_target_version_id_control_id_key UNIQUE (version_id, control_id);

ALTER TABLE ONLY public.iga_gov_target
    ADD CONSTRAINT iga_gov_target_workspace_id_id_key UNIQUE (workspace_id, id);

ALTER TABLE ONLY public.iga_gov_target
    ADD CONSTRAINT iga_gov_target_workspace_id_id_version_id_control_id_key UNIQUE (workspace_id, id, version_id, control_id);

ALTER TABLE ONLY public.iga_gov_target
    ADD CONSTRAINT iga_gov_target_workspace_id_id_version_id_key UNIQUE (workspace_id, id, version_id);

CREATE UNIQUE INDEX uq_iga_gov_control_live ON public.iga_gov_control USING btree (workspace_id, account_id, role_id) WHERE (state <> 'removed'::text);

CREATE UNIQUE INDEX uq_iga_gov_policy_version_one_approved ON public.iga_gov_policy_version USING btree (policy_id) WHERE (status = 'approved'::text);

CREATE UNIQUE INDEX uq_iga_gov_target_one_canary ON public.iga_gov_target USING btree (version_id) WHERE is_canary;

CREATE TRIGGER iga_gov_control_fence BEFORE UPDATE ON public.iga_gov_control FOR EACH ROW EXECUTE FUNCTION public.iga_gov_control_fence();

CREATE TRIGGER iga_gov_document_immutable BEFORE UPDATE ON public.iga_gov_document FOR EACH ROW EXECUTE FUNCTION public.authsec_row_immutable();

CREATE TRIGGER iga_gov_document_insert BEFORE INSERT ON public.iga_gov_document FOR EACH ROW EXECUTE FUNCTION public.authsec_document_insert_check();

CREATE TRIGGER iga_gov_policy_version_immutable BEFORE UPDATE ON public.iga_gov_policy_version FOR EACH ROW EXECUTE FUNCTION public.iga_gov_policy_version_immutable();

ALTER TABLE ONLY public.iga_gov_control
    ADD CONSTRAINT iga_gov_control_workspace_id_baseline_document_hash_fkey FOREIGN KEY (workspace_id, baseline_document_hash) REFERENCES public.iga_gov_document(workspace_id, document_hash);

ALTER TABLE ONLY public.iga_gov_control
    ADD CONSTRAINT iga_gov_control_workspace_id_connector_id_fkey FOREIGN KEY (workspace_id, connector_id) REFERENCES public.cloud_connector(workspace_id, id);

ALTER TABLE ONLY public.iga_gov_control
    ADD CONSTRAINT iga_gov_control_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_control
    ADD CONSTRAINT iga_gov_control_workspace_id_identity_account_id_fkey FOREIGN KEY (workspace_id, identity_account_id) REFERENCES public.iga_identity_accounts(workspace_id, id);

ALTER TABLE ONLY public.iga_gov_control
    ADD CONSTRAINT iga_gov_control_workspace_id_policy_id_fkey FOREIGN KEY (workspace_id, policy_id) REFERENCES public.iga_gov_policy(workspace_id, id);

ALTER TABLE ONLY public.iga_gov_document
    ADD CONSTRAINT iga_gov_document_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_policy
    ADD CONSTRAINT iga_gov_policy_created_by_fkey FOREIGN KEY (created_by) REFERENCES public.users(id);

ALTER TABLE ONLY public.iga_gov_policy
    ADD CONSTRAINT iga_gov_policy_current_version_fk FOREIGN KEY (workspace_id, current_version_id, id) REFERENCES public.iga_gov_policy_version(workspace_id, id, policy_id) DEFERRABLE INITIALLY DEFERRED;

ALTER TABLE ONLY public.iga_gov_policy
    ADD CONSTRAINT iga_gov_policy_owner_user_id_fkey FOREIGN KEY (owner_user_id) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.iga_gov_policy_version
    ADD CONSTRAINT iga_gov_policy_version_created_by_fkey FOREIGN KEY (created_by) REFERENCES public.users(id);

ALTER TABLE ONLY public.iga_gov_policy_version
    ADD CONSTRAINT iga_gov_policy_version_workspace_id_evidence_rev_fkey FOREIGN KEY (workspace_id, evidence_rev) REFERENCES public.iga_publication(workspace_id, rev);

ALTER TABLE ONLY public.iga_gov_policy_version
    ADD CONSTRAINT iga_gov_policy_version_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_policy_version
    ADD CONSTRAINT iga_gov_policy_version_workspace_id_policy_id_fkey FOREIGN KEY (workspace_id, policy_id) REFERENCES public.iga_gov_policy(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_policy
    ADD CONSTRAINT iga_gov_policy_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_target
    ADD CONSTRAINT iga_gov_target_workspace_id_control_id_policy_id_fkey FOREIGN KEY (workspace_id, control_id, policy_id) REFERENCES public.iga_gov_control(workspace_id, id, policy_id);

ALTER TABLE ONLY public.iga_gov_target
    ADD CONSTRAINT iga_gov_target_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_target
    ADD CONSTRAINT iga_gov_target_workspace_id_version_id_policy_id_fkey FOREIGN KEY (workspace_id, version_id, policy_id) REFERENCES public.iga_gov_policy_version(workspace_id, id, policy_id) ON DELETE CASCADE;

-- ---- from 050_iga_gov_plans_reviews.sql ----
-- Phase 3 evidence bundles, plans, owner review, approvals and revalidations.
-- 1 function, 6 tables, 20 constraints, 2 indexes, 3 triggers, 22 fk constraints

CREATE FUNCTION public.iga_gov_bundle_insert_check() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
  IF NEW.bundle_hash <> 'sha256:' || encode(sha256(convert_to(NEW.canonical, 'UTF8')), 'hex') THEN
    RAISE EXCEPTION 'evidence bundle hash does not match its canonical facts';
  END IF;
  IF NEW.facts IS DISTINCT FROM NEW.canonical::jsonb THEN
    RAISE EXCEPTION 'evidence bundle facts do not equal their canonical text';
  END IF;
  IF jsonb_typeof(NEW.facts -> 'sources') IS DISTINCT FROM 'array' OR jsonb_array_length(NEW.facts -> 'sources') = 0 THEN
    RAISE EXCEPTION 'evidence bundle must name at least one source';
  END IF;
  RETURN NEW;
END $$;

CREATE TABLE public.iga_gov_approval (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    version_id uuid NOT NULL,
    decision text NOT NULL,
    decided_by uuid NOT NULL,
    channel text NOT NULL,
    intent_hash text NOT NULL,
    impact_hashes text[] NOT NULL,
    plan_hashes text[] NOT NULL,
    material_hashes text[] NOT NULL,
    evidence_rev bigint NOT NULL,
    reason text DEFAULT ''::text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    revoked_at timestamp with time zone,
    revoked_reason text DEFAULT ''::text NOT NULL,
    decided_at timestamp with time zone DEFAULT now() NOT NULL,
    scope text DEFAULT 'version'::text NOT NULL,
    recovery_plan_id uuid,
    CONSTRAINT iga_gov_approval_channel_check CHECK ((channel = ANY (ARRAY['ui'::text, 'slack'::text]))),
    CONSTRAINT iga_gov_approval_decision_check CHECK ((decision = ANY (ARRAY['approve'::text, 'reject'::text]))),
    CONSTRAINT iga_gov_approval_reject_reason_chk CHECK (((decision = 'approve'::text) OR (reason <> ''::text))),
    CONSTRAINT iga_gov_approval_scope_chk CHECK (((scope = ANY (ARRAY['version'::text, 'recovery'::text])) AND ((scope = 'recovery'::text) = (recovery_plan_id IS NOT NULL)) AND ((scope = 'version'::text) OR (decision = 'approve'::text))))
);

CREATE TABLE public.iga_gov_evidence_bundle (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    provider text NOT NULL,
    trust text NOT NULL,
    bundle_hash text NOT NULL,
    canonical text NOT NULL,
    facts jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT iga_gov_evidence_bundle_provider_check CHECK ((provider = 'aws'::text)),
    CONSTRAINT iga_gov_evidence_bundle_trust_check CHECK ((trust = ANY (ARRAY['trusted'::text, 'partial'::text, 'untrusted'::text])))
);

CREATE TABLE public.iga_gov_owner_response (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    review_id uuid NOT NULL,
    user_id uuid NOT NULL,
    owner_of jsonb NOT NULL,
    delivery text DEFAULT 'pending'::text NOT NULL,
    delivery_channels text[] DEFAULT '{}'::text[] NOT NULL,
    response text,
    retain_items jsonb DEFAULT '[]'::jsonb NOT NULL,
    age_confirmations jsonb DEFAULT '[]'::jsonb NOT NULL,
    route_confirmations jsonb DEFAULT '[]'::jsonb NOT NULL,
    comment text DEFAULT ''::text NOT NULL,
    responded_at timestamp with time zone,
    responded_via text,
    CONSTRAINT iga_gov_orr_response_chk CHECK (((response IS NULL) = (responded_at IS NULL))),
    CONSTRAINT iga_gov_owner_response_delivery_check CHECK ((delivery = ANY (ARRAY['pending'::text, 'delivered'::text, 'failed'::text]))),
    CONSTRAINT iga_gov_owner_response_responded_via_check CHECK ((responded_via = ANY (ARRAY['ui'::text, 'slack'::text, 'email_link'::text]))),
    CONSTRAINT iga_gov_owner_response_response_check CHECK ((response = ANY (ARRAY['acknowledge'::text, 'retain'::text, 'object'::text])))
);

CREATE TABLE public.iga_gov_owner_review (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    version_id uuid NOT NULL,
    impact_hashes text[] NOT NULL,
    status text DEFAULT 'open'::text NOT NULL,
    deadline_at timestamp with time zone NOT NULL,
    exception_by uuid,
    exception_reason text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    closed_at timestamp with time zone,
    CONSTRAINT iga_gov_owner_review_exception_chk CHECK (((status = 'excepted'::text) = ((exception_by IS NOT NULL) AND (exception_reason <> ''::text)))),
    CONSTRAINT iga_gov_owner_review_status_check CHECK ((status = ANY (ARRAY['open'::text, 'complete'::text, 'excepted'::text, 'cancelled'::text, 'reopened'::text])))
);

CREATE TABLE public.iga_gov_plan (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    version_id uuid NOT NULL,
    target_id uuid NOT NULL,
    control_id uuid NOT NULL,
    kind text NOT NULL,
    delivery text NOT NULL,
    eligibility text NOT NULL,
    ineligible_reason text DEFAULT ''::text NOT NULL,
    basis text NOT NULL,
    basis_read_at timestamp with time zone NOT NULL,
    precondition jsonb NOT NULL,
    precondition_hash text NOT NULL,
    before_document_hash text,
    desired_attachment text NOT NULL,
    desired_boundary_arn text,
    desired_document_hash text,
    replaced_boundary_arn text,
    artifact_disposition text DEFAULT 'keep'::text NOT NULL,
    evidence_bundle_id uuid NOT NULL,
    evidence_rev bigint NOT NULL,
    resource_policy_scan_run_id uuid,
    first_attachment boolean DEFAULT false NOT NULL,
    unanalysed jsonb DEFAULT '[]'::jsonb NOT NULL,
    impact jsonb NOT NULL,
    impact_hash text NOT NULL,
    operations jsonb NOT NULL,
    diff jsonb NOT NULL,
    plan_hash text NOT NULL,
    material_hash text NOT NULL,
    superseded_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT iga_gov_plan_artifact_disposition_check CHECK ((artifact_disposition = ANY (ARRAY['keep'::text, 'delete'::text, 'retain_shared'::text]))),
    CONSTRAINT iga_gov_plan_attachment_chk CHECK (((eligibility = 'ineligible'::text) OR
CASE desired_attachment
    WHEN 'present'::text THEN ((desired_boundary_arn IS NOT NULL) AND (desired_document_hash IS NOT NULL))
    ELSE ((desired_boundary_arn IS NULL) AND (desired_document_hash IS NULL))
END)),
    CONSTRAINT iga_gov_plan_basis_check CHECK ((basis = ANY (ARRAY['live_read'::text, 'graph_rev'::text]))),
    CONSTRAINT iga_gov_plan_delivery_check CHECK ((delivery = ANY (ARRAY['direct'::text, 'iac_pr'::text, 'export'::text]))),
    CONSTRAINT iga_gov_plan_desired_attachment_check CHECK ((desired_attachment = ANY (ARRAY['present'::text, 'absent'::text, 'unchanged'::text]))),
    CONSTRAINT iga_gov_plan_disposition_chk CHECK ((((desired_attachment <> 'absent'::text) OR (artifact_disposition = ANY (ARRAY['delete'::text, 'retain_shared'::text]))) AND ((kind = ANY (ARRAY['undo'::text, 'remove_control'::text])) OR (artifact_disposition = 'keep'::text)) AND ((artifact_disposition = 'keep'::text) OR ((replaced_boundary_arn IS NOT NULL) AND (replaced_boundary_arn IS DISTINCT FROM desired_boundary_arn))))),
    CONSTRAINT iga_gov_plan_eligibility_check CHECK ((eligibility = ANY (ARRAY['eligible'::text, 'iac_only'::text, 'ineligible'::text]))),
    CONSTRAINT iga_gov_plan_first_attachment_chk CHECK (((NOT first_attachment) OR ((desired_attachment = 'present'::text) AND (resource_policy_scan_run_id IS NOT NULL)))),
    CONSTRAINT iga_gov_plan_ineligible_chk CHECK (((eligibility = 'ineligible'::text) = (ineligible_reason <> ''::text))),
    CONSTRAINT iga_gov_plan_kind_check CHECK ((kind = ANY (ARRAY['apply'::text, 'undo'::text, 'remove_control'::text, 'split'::text, 'split_revert'::text]))),
    CONSTRAINT iga_gov_plan_kind_chk CHECK (
    (kind IN ('split','split_revert')) = (desired_attachment = 'unchanged')
    AND (kind <> 'apply' OR desired_attachment = 'present')
    AND (kind NOT IN ('split','split_revert') OR delivery IN ('iac_pr','export')
         OR (delivery = 'direct' AND (eligibility = 'ineligible'
             OR (eligibility = 'eligible' AND (diff -> 'split' ->> 'subject_kind') = 'lambda_function')))))
);

CREATE TABLE public.iga_gov_revalidation (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    plan_id uuid NOT NULL,
    approved_material_hash text NOT NULL,
    evidence_bundle_id uuid NOT NULL,
    evidence_rev bigint NOT NULL,
    resource_policy_scan_run_id uuid,
    basis_read_at timestamp with time zone NOT NULL,
    material_hash text,
    result text NOT NULL,
    changes jsonb DEFAULT '[]'::jsonb NOT NULL,
    blocked_reason text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT iga_gov_revalidation_result_check CHECK ((result = ANY (ARRAY['unchanged'::text, 'material_change'::text, 'blocked'::text]))),
    CONSTRAINT iga_gov_rv_result_chk CHECK ((
CASE result
    WHEN 'unchanged'::text THEN ((material_hash IS NOT NULL) AND (material_hash = approved_material_hash) AND (changes = '[]'::jsonb) AND (blocked_reason = ''::text))
    WHEN 'material_change'::text THEN ((material_hash IS NOT NULL) AND (material_hash <> approved_material_hash) AND (jsonb_array_length(changes) > 0) AND (blocked_reason = ''::text))
    ELSE ((material_hash IS NULL) AND (blocked_reason <> ''::text))
END IS TRUE))
);

ALTER TABLE ONLY public.iga_gov_approval
    ADD CONSTRAINT iga_gov_approval_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_gov_approval
    ADD CONSTRAINT iga_gov_approval_workspace_id_id_key UNIQUE (workspace_id, id);

ALTER TABLE ONLY public.iga_gov_approval
    ADD CONSTRAINT iga_gov_approval_workspace_id_id_version_id_key UNIQUE (workspace_id, id, version_id);

ALTER TABLE ONLY public.iga_gov_evidence_bundle
    ADD CONSTRAINT iga_gov_evidence_bundle_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_gov_evidence_bundle
    ADD CONSTRAINT iga_gov_evidence_bundle_workspace_id_bundle_hash_key UNIQUE (workspace_id, bundle_hash);

ALTER TABLE ONLY public.iga_gov_evidence_bundle
    ADD CONSTRAINT iga_gov_evidence_bundle_workspace_id_id_key UNIQUE (workspace_id, id);

ALTER TABLE ONLY public.iga_gov_owner_response
    ADD CONSTRAINT iga_gov_owner_response_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_gov_owner_response
    ADD CONSTRAINT iga_gov_owner_response_review_id_user_id_key UNIQUE (review_id, user_id);

ALTER TABLE ONLY public.iga_gov_owner_response
    ADD CONSTRAINT iga_gov_owner_response_workspace_id_id_key UNIQUE (workspace_id, id);

ALTER TABLE ONLY public.iga_gov_owner_review
    ADD CONSTRAINT iga_gov_owner_review_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_gov_owner_review
    ADD CONSTRAINT iga_gov_owner_review_version_id_key UNIQUE (version_id);

ALTER TABLE ONLY public.iga_gov_owner_review
    ADD CONSTRAINT iga_gov_owner_review_workspace_id_id_key UNIQUE (workspace_id, id);

ALTER TABLE ONLY public.iga_gov_plan
    ADD CONSTRAINT iga_gov_plan_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_gov_plan
    ADD CONSTRAINT iga_gov_plan_workspace_id_id_key UNIQUE (workspace_id, id);

ALTER TABLE ONLY public.iga_gov_plan
    ADD CONSTRAINT iga_gov_plan_workspace_id_id_material_hash_key UNIQUE (workspace_id, id, material_hash);

ALTER TABLE ONLY public.iga_gov_plan
    ADD CONSTRAINT iga_gov_plan_workspace_id_id_version_id_control_id_kind_del_key UNIQUE (workspace_id, id, version_id, control_id, kind, delivery);

ALTER TABLE ONLY public.iga_gov_plan
    ADD CONSTRAINT iga_gov_plan_workspace_id_id_version_id_key UNIQUE (workspace_id, id, version_id);

ALTER TABLE ONLY public.iga_gov_revalidation
    ADD CONSTRAINT iga_gov_revalidation_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_gov_revalidation
    ADD CONSTRAINT iga_gov_revalidation_workspace_id_id_key UNIQUE (workspace_id, id);

ALTER TABLE ONLY public.iga_gov_revalidation
    ADD CONSTRAINT iga_gov_revalidation_workspace_id_id_plan_id_result_key UNIQUE (workspace_id, id, plan_id, result);

CREATE UNIQUE INDEX uq_iga_gov_approval_live ON public.iga_gov_approval USING btree (version_id) WHERE ((decision = 'approve'::text) AND (revoked_at IS NULL) AND (scope = 'version'::text));

CREATE UNIQUE INDEX uq_iga_gov_approval_recovery ON public.iga_gov_approval USING btree (recovery_plan_id) WHERE ((scope = 'recovery'::text) AND (decision = 'approve'::text) AND (revoked_at IS NULL));

CREATE UNIQUE INDEX uq_iga_gov_plan_current ON public.iga_gov_plan USING btree (target_id, kind) WHERE (superseded_at IS NULL);

CREATE TRIGGER iga_gov_bundle_immutable BEFORE UPDATE ON public.iga_gov_evidence_bundle FOR EACH ROW EXECUTE FUNCTION public.authsec_row_immutable();

CREATE TRIGGER iga_gov_bundle_insert BEFORE INSERT ON public.iga_gov_evidence_bundle FOR EACH ROW EXECUTE FUNCTION public.iga_gov_bundle_insert_check();

CREATE TRIGGER iga_gov_revalidation_immutable BEFORE UPDATE ON public.iga_gov_revalidation FOR EACH ROW EXECUTE FUNCTION public.authsec_row_immutable();

ALTER TABLE ONLY public.iga_gov_approval
    ADD CONSTRAINT iga_gov_approval_decided_by_fkey FOREIGN KEY (decided_by) REFERENCES public.users(id);

ALTER TABLE ONLY public.iga_gov_approval
    ADD CONSTRAINT iga_gov_approval_recovery_plan_fkey FOREIGN KEY (workspace_id, recovery_plan_id, version_id) REFERENCES public.iga_gov_plan(workspace_id, id, version_id);

ALTER TABLE ONLY public.iga_gov_approval
    ADD CONSTRAINT iga_gov_approval_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_approval
    ADD CONSTRAINT iga_gov_approval_workspace_id_version_id_fkey FOREIGN KEY (workspace_id, version_id) REFERENCES public.iga_gov_policy_version(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_evidence_bundle
    ADD CONSTRAINT iga_gov_evidence_bundle_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_owner_response
    ADD CONSTRAINT iga_gov_owner_response_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id);

ALTER TABLE ONLY public.iga_gov_owner_response
    ADD CONSTRAINT iga_gov_owner_response_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_owner_response
    ADD CONSTRAINT iga_gov_owner_response_workspace_id_review_id_fkey FOREIGN KEY (workspace_id, review_id) REFERENCES public.iga_gov_owner_review(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_owner_review
    ADD CONSTRAINT iga_gov_owner_review_exception_by_fkey FOREIGN KEY (exception_by) REFERENCES public.users(id);

ALTER TABLE ONLY public.iga_gov_owner_review
    ADD CONSTRAINT iga_gov_owner_review_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_owner_review
    ADD CONSTRAINT iga_gov_owner_review_workspace_id_version_id_fkey FOREIGN KEY (workspace_id, version_id) REFERENCES public.iga_gov_policy_version(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_plan
    ADD CONSTRAINT iga_gov_plan_workspace_id_before_document_hash_fkey FOREIGN KEY (workspace_id, before_document_hash) REFERENCES public.iga_gov_document(workspace_id, document_hash);

ALTER TABLE ONLY public.iga_gov_plan
    ADD CONSTRAINT iga_gov_plan_workspace_id_desired_document_hash_fkey FOREIGN KEY (workspace_id, desired_document_hash) REFERENCES public.iga_gov_document(workspace_id, document_hash);

ALTER TABLE ONLY public.iga_gov_plan
    ADD CONSTRAINT iga_gov_plan_workspace_id_evidence_bundle_id_fkey FOREIGN KEY (workspace_id, evidence_bundle_id) REFERENCES public.iga_gov_evidence_bundle(workspace_id, id);

ALTER TABLE ONLY public.iga_gov_plan
    ADD CONSTRAINT iga_gov_plan_workspace_id_evidence_rev_fkey FOREIGN KEY (workspace_id, evidence_rev) REFERENCES public.iga_publication(workspace_id, rev);

ALTER TABLE ONLY public.iga_gov_plan
    ADD CONSTRAINT iga_gov_plan_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_plan
    ADD CONSTRAINT iga_gov_plan_workspace_id_resource_policy_scan_run_id_fkey FOREIGN KEY (workspace_id, resource_policy_scan_run_id) REFERENCES public.cloud_scan_run(workspace_id, id);

ALTER TABLE ONLY public.iga_gov_plan
    ADD CONSTRAINT iga_gov_plan_workspace_id_target_id_version_id_control_id_fkey FOREIGN KEY (workspace_id, target_id, version_id, control_id) REFERENCES public.iga_gov_target(workspace_id, id, version_id, control_id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_revalidation
    ADD CONSTRAINT iga_gov_revalidation_workspace_id_evidence_bundle_id_fkey FOREIGN KEY (workspace_id, evidence_bundle_id) REFERENCES public.iga_gov_evidence_bundle(workspace_id, id);

ALTER TABLE ONLY public.iga_gov_revalidation
    ADD CONSTRAINT iga_gov_revalidation_workspace_id_evidence_rev_fkey FOREIGN KEY (workspace_id, evidence_rev) REFERENCES public.iga_publication(workspace_id, rev);

ALTER TABLE ONLY public.iga_gov_revalidation
    ADD CONSTRAINT iga_gov_revalidation_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_revalidation
    ADD CONSTRAINT iga_gov_revalidation_workspace_id_plan_id_approved_materia_fkey FOREIGN KEY (workspace_id, plan_id, approved_material_hash) REFERENCES public.iga_gov_plan(workspace_id, id, material_hash);

ALTER TABLE ONLY public.iga_gov_revalidation
    ADD CONSTRAINT iga_gov_revalidation_workspace_id_resource_policy_scan_run_fkey FOREIGN KEY (workspace_id, resource_policy_scan_run_id) REFERENCES public.cloud_scan_run(workspace_id, id);

-- ---- from 051_iga_gov_rollout.sql ----
-- Phase 3 rollout, acceptances, deployments, attempts, verification, service
-- history and posture, the artifact ledger, workload migrations, health reports
-- and validations.
-- 2 functions, 12 tables, 26 constraints, 5 indexes, 3 triggers, 45 fk constraints

CREATE FUNCTION public.iga_gov_attempt_transition() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.status <> 'prepared' THEN
      RAISE EXCEPTION 'an attempt is recorded as prepared before it is dispatched';
    END IF;
    RETURN NEW;
  END IF;
  IF (NEW.deployment_id, NEW.op_seq, NEW.attempt_no, NEW.lease_version, NEW.operation, NEW.request_hash, NEW.document_hash)
     IS DISTINCT FROM
     (OLD.deployment_id, OLD.op_seq, OLD.attempt_no, OLD.lease_version, OLD.operation, OLD.request_hash, OLD.document_hash) THEN
    RAISE EXCEPTION 'the prepared request of an attempt is immutable';
  END IF;
  IF NEW.status IS DISTINCT FROM OLD.status AND NOT (
       (OLD.status = 'prepared'   AND NEW.status IN ('dispatched','abandoned'))
    OR (OLD.status = 'dispatched' AND NEW.status IN ('completed','unknown'))) THEN
    RAISE EXCEPTION 'attempt % -> % is not allowed', OLD.status, NEW.status;
  END IF;
  IF OLD.resolved_as IS NOT NULL AND NEW.resolved_as IS DISTINCT FROM OLD.resolved_as THEN
    RAISE EXCEPTION 'a resolved attempt stays resolved';
  END IF;
  RETURN NEW;
END $$;

CREATE FUNCTION public.iga_gov_service_posture_order() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
DECLARE c iga_gov_control%ROWTYPE; old_state text;
BEGIN
  SELECT * INTO c FROM iga_gov_control
   WHERE workspace_id = NEW.workspace_id AND id = NEW.control_id;
  IF c.role_id <> NEW.role_id OR c.account_id <> NEW.account_id THEN
    RAISE EXCEPTION 'posture %/% cannot belong to control % of role %', NEW.role_id, NEW.service, c.id, c.role_id;
  END IF;
  IF TG_OP = 'INSERT' THEN
    IF NEW.enforcement_seq <> c.enforcement_seq THEN
      RAISE EXCEPTION 'posture %/% inserted with enforcement_seq % but the control is at %',
        NEW.role_id, NEW.service, NEW.enforcement_seq, c.enforcement_seq;
    END IF;
    RETURN NEW;
  END IF;
  IF NEW.evidence_rev < OLD.evidence_rev THEN
    RAISE EXCEPTION 'route facts for %/% at rev % cannot be replaced by rev %',
      OLD.role_id, OLD.service, OLD.evidence_rev, NEW.evidence_rev;
  END IF;
  IF NEW.control_id IS DISTINCT FROM OLD.control_id THEN
    SELECT state INTO old_state FROM iga_gov_control WHERE workspace_id = OLD.workspace_id AND id = OLD.control_id;
    IF old_state <> 'removed' THEN
      RAISE EXCEPTION 'posture %/% can be handed to a new control only from a retired one (control % is %)',
        OLD.role_id, OLD.service, OLD.control_id, old_state;
    END IF;
    IF NEW.enforcement_seq <> c.enforcement_seq THEN
      RAISE EXCEPTION 'handoff of %/% must carry the new control''s current sequence %', OLD.role_id, OLD.service, c.enforcement_seq;
    END IF;
    RETURN NEW;
  END IF;
  IF (NEW.exclusion, NEW.current_deployment_id, NEW.boundary_document_hash, NEW.restriction, NEW.enforcement_seq)
     IS DISTINCT FROM
     (OLD.exclusion, OLD.current_deployment_id, OLD.boundary_document_hash, OLD.restriction, OLD.enforcement_seq) THEN
    IF NEW.enforcement_seq <= OLD.enforcement_seq OR NEW.enforcement_seq <> c.enforcement_seq THEN
      RAISE EXCEPTION 'enforcement facts for %/% need a newer observation that won the control''s compare-and-swap (row %, new %, control %)',
        OLD.role_id, OLD.service, OLD.enforcement_seq, NEW.enforcement_seq, c.enforcement_seq;
    END IF;
  END IF;
  RETURN NEW;
END $$;

CREATE TABLE public.iga_gov_acceptance (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    kind text NOT NULL,
    item_key text NOT NULL,
    item_hash text NOT NULL,
    version_id uuid NOT NULL,
    approval_id uuid,
    plan_id uuid,
    evidence_bundle_id uuid,
    rollout_id uuid,
    stage text,
    window_start timestamp with time zone,
    window_end timestamp with time zone,
    reason text NOT NULL,
    accepted_by uuid NOT NULL,
    accepted_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT iga_gov_acc_subject_chk CHECK ((
CASE kind
    WHEN 'gate_not_available'::text THEN ((rollout_id IS NOT NULL) AND (stage IS NOT NULL) AND (stage = ANY (ARRAY['canary'::text, 'expand'::text])) AND (window_start IS NOT NULL) AND (window_end IS NOT NULL) AND (window_end > window_start) AND (approval_id IS NULL) AND (plan_id IS NULL))
    ELSE ((approval_id IS NOT NULL) AND (plan_id IS NOT NULL) AND (evidence_bundle_id IS NOT NULL) AND (rollout_id IS NULL) AND (stage IS NULL) AND (window_start IS NULL) AND (window_end IS NULL))
END IS TRUE)),
    CONSTRAINT iga_gov_acceptance_item_key_check CHECK ((item_key <> ''::text)),
    CONSTRAINT iga_gov_acceptance_kind_check CHECK ((kind = ANY (ARRAY['evidence_gap'::text, 'unanalysed_form'::text, 'gate_not_available'::text]))),
    CONSTRAINT iga_gov_acceptance_reason_check CHECK ((reason <> ''::text))
);

CREATE TABLE public.iga_gov_artifact (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    control_id uuid NOT NULL,
    kind text NOT NULL,
    native_arn text NOT NULL,
    owned_by text NOT NULL,
    state text NOT NULL,
    document_hash text,
    aws_version_id text DEFAULT ''::text NOT NULL,
    last_readback_at timestamp with time zone,
    last_readback_hash text DEFAULT ''::text NOT NULL,
    last_deployment_id uuid NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT iga_gov_artifact_kind_check CHECK ((kind = ANY (ARRAY['boundary_policy'::text, 'boundary_attachment'::text, 'dedicated_role'::text, 'workload_binding'::text]))),
    CONSTRAINT iga_gov_artifact_owned_by_check CHECK ((owned_by = ANY (ARRAY['authsec_direct'::text, 'customer_iac'::text]))),
    CONSTRAINT iga_gov_artifact_state_check CHECK ((state = ANY (ARRAY['intended'::text, 'present'::text, 'removed'::text, 'released'::text, 'drifted'::text, 'lost'::text])))
);

CREATE TABLE public.iga_gov_attempt (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    deployment_id uuid NOT NULL,
    op_seq integer NOT NULL,
    attempt_no integer NOT NULL,
    lease_version bigint NOT NULL,
    operation text NOT NULL,
    request_hash text NOT NULL,
    document_hash text,
    status text NOT NULL,
    prepared_at timestamp with time zone DEFAULT now() NOT NULL,
    signed_at timestamp with time zone,
    dispatched_at timestamp with time zone,
    completed_at timestamp with time zone,
    request_id text DEFAULT ''::text NOT NULL,
    outcome text,
    error_code text DEFAULT ''::text NOT NULL,
    error_message text DEFAULT ''::text NOT NULL,
    resolved_as text,
    resolved_at timestamp with time zone,
    CONSTRAINT iga_gov_at_resolved_chk CHECK ((((resolved_as IS NULL) OR (status = 'unknown'::text)) AND ((resolved_as IS NULL) = (resolved_at IS NULL)))),
    CONSTRAINT iga_gov_at_status_chk CHECK ((
CASE status
    WHEN 'prepared'::text THEN ((signed_at IS NULL) AND (dispatched_at IS NULL) AND (completed_at IS NULL) AND (outcome IS NULL))
    WHEN 'abandoned'::text THEN ((dispatched_at IS NULL) AND (completed_at IS NOT NULL) AND (outcome IS NULL))
    WHEN 'dispatched'::text THEN ((signed_at IS NOT NULL) AND (dispatched_at IS NOT NULL) AND (completed_at IS NULL) AND (outcome IS NULL))
    WHEN 'completed'::text THEN ((signed_at IS NOT NULL) AND (dispatched_at IS NOT NULL) AND (completed_at IS NOT NULL) AND (outcome IS NOT NULL))
    WHEN 'unknown'::text THEN ((signed_at IS NOT NULL) AND (dispatched_at IS NOT NULL) AND (outcome IS NULL))
    ELSE NULL::boolean
END IS TRUE)),
    CONSTRAINT iga_gov_attempt_attempt_no_check CHECK ((attempt_no >= 1)),
    CONSTRAINT iga_gov_attempt_op_seq_check CHECK ((op_seq >= 0)),
    CONSTRAINT iga_gov_attempt_outcome_check CHECK ((outcome = ANY (ARRAY['ok'::text, 'retryable'::text, 'terminal'::text, 'recognised_done'::text, 'not_needed'::text]))),
    CONSTRAINT iga_gov_attempt_resolved_as_check CHECK ((resolved_as = ANY (ARRAY['applied'::text, 'not_applied'::text]))),
    CONSTRAINT iga_gov_attempt_status_check CHECK ((status = ANY (ARRAY['prepared'::text, 'dispatched'::text, 'completed'::text, 'unknown'::text, 'abandoned'::text])))
);

CREATE TABLE public.iga_gov_deployment (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    version_id uuid NOT NULL,
    plan_id uuid NOT NULL,
    control_id uuid NOT NULL,
    approval_id uuid,
    emergency_by uuid,
    emergency_reason text DEFAULT ''::text NOT NULL,
    kind text NOT NULL,
    delivery text NOT NULL,
    state text DEFAULT 'queued'::text NOT NULL,
    state_reason text DEFAULT ''::text NOT NULL,
    completed_ops jsonb DEFAULT '[]'::jsonb NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    applied_at timestamp with time zone,
    verified_at timestamp with time zone,
    verify_deadline_at timestamp with time zone,
    apply_deadline_at timestamp with time zone,
    outcome_unknown_op text DEFAULT ''::text NOT NULL,
    settle_after timestamp with time zone,
    recovered_by_deployment_id uuid,
    recovers_deployment_id uuid,
    revalidation_id uuid,
    revalidation_result text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    drift_accepted_at timestamp with time zone,
    drift_accepted_by uuid,
    drift_accepted_reason text DEFAULT ''::text NOT NULL,
    CONSTRAINT iga_gov_deployment_delivery_check CHECK ((delivery = ANY (ARRAY['direct'::text, 'iac_pr'::text, 'export'::text]))),
    CONSTRAINT iga_gov_deployment_kind_check CHECK ((kind = ANY (ARRAY['apply'::text, 'undo'::text, 'remove_control'::text, 'split'::text, 'split_revert'::text]))),
    CONSTRAINT iga_gov_deployment_revalidation_result_check CHECK ((revalidation_result = 'unchanged'::text)),
    CONSTRAINT iga_gov_deployment_state_check CHECK ((state = ANY (ARRAY['queued'::text, 'blocked'::text, 'applying'::text, 'outcome_unknown'::text, 'outcome_unresolved'::text, 'recovered'::text, 'awaiting_merge'::text, 'awaiting_apply'::text, 'applied_unverified'::text, 'verified'::text, 'failed'::text, 'drifted'::text, 'superseded'::text, 'undone'::text]))),
    CONSTRAINT iga_gov_pd_authority_chk CHECK (((approval_id IS NOT NULL) OR ((kind = ANY (ARRAY['undo'::text, 'remove_control'::text, 'split_revert'::text])) AND (emergency_by IS NOT NULL) AND (emergency_reason <> ''::text)))),
    CONSTRAINT iga_gov_pd_delivery_state_chk CHECK ((((state <> ALL (ARRAY['applying'::text, 'outcome_unknown'::text, 'outcome_unresolved'::text, 'recovered'::text])) OR (delivery = 'direct'::text)) AND ((state <> 'awaiting_merge'::text) OR (delivery = 'iac_pr'::text)) AND ((state <> 'awaiting_apply'::text) OR (delivery = ANY (ARRAY['iac_pr'::text, 'export'::text]))))),
    CONSTRAINT iga_gov_pd_recovered_chk CHECK (((state = 'recovered'::text) = (recovered_by_deployment_id IS NOT NULL))),
    CONSTRAINT iga_gov_pd_revalidation_chk CHECK (((revalidation_id IS NULL) = (revalidation_result IS NULL))),
    CONSTRAINT iga_gov_pd_unknown_chk CHECK (((state <> ALL (ARRAY['outcome_unknown'::text, 'outcome_unresolved'::text, 'recovered'::text])) OR ((settle_after IS NOT NULL) AND (outcome_unknown_op <> ''::text))))
);

CREATE TABLE public.iga_gov_health_report (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    deployment_id uuid NOT NULL,
    reported_by uuid NOT NULL,
    kind text NOT NULL,
    service text DEFAULT ''::text NOT NULL,
    detail text DEFAULT ''::text NOT NULL,
    channel text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT iga_gov_health_report_channel_check CHECK ((channel = ANY (ARRAY['ui'::text, 'slack'::text]))),
    CONSTRAINT iga_gov_health_report_kind_check CHECK ((kind = ANY (ARRAY['problem'::text, 'working'::text]))),
    CONSTRAINT iga_gov_hr_problem_detail_chk CHECK (((kind = 'working'::text) OR (detail <> ''::text)))
);

CREATE TABLE public.iga_gov_rollout (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    version_id uuid NOT NULL,
    stage text NOT NULL,
    observe_until timestamp with time zone,
    observe_evidence_required_after timestamp with time zone,
    canary_started_at timestamp with time zone,
    canary_min_until timestamp with time zone,
    gate_results jsonb DEFAULT '{}'::jsonb NOT NULL,
    paused_reason text DEFAULT ''::text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT iga_gov_rollout_stage_check CHECK ((stage = ANY (ARRAY['observe'::text, 'awaiting_approval'::text, 'canary'::text, 'expand'::text, 'complete'::text, 'partial'::text, 'paused'::text, 'undone'::text])))
);

CREATE TABLE public.iga_gov_service_outcome (
    workspace_id uuid NOT NULL,
    deployment_id uuid NOT NULL,
    service text NOT NULL,
    change text NOT NULL,
    exclusion text DEFAULT 'pending'::text NOT NULL,
    route_state text NOT NULL,
    routes jsonb DEFAULT '[]'::jsonb NOT NULL,
    restriction text DEFAULT 'not_observed'::text NOT NULL,
    outcome text DEFAULT 'pending'::text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT iga_gov_service_outcome_change_check CHECK ((change = ANY (ARRAY['newly_excluded'::text, 'already_excluded'::text, 'newly_unexcluded'::text]))),
    CONSTRAINT iga_gov_service_outcome_exclusion_check CHECK ((exclusion = ANY (ARRAY['pending'::text, 'applied'::text, 'failed'::text, 'reverted'::text]))),
    CONSTRAINT iga_gov_service_outcome_outcome_check CHECK ((outcome = ANY (ARRAY['pending'::text, 'removed'::text, 'excluded_routes_remain'::text, 'excluded_routes_unknown'::text, 'not_removed'::text]))),
    CONSTRAINT iga_gov_service_outcome_restriction_check CHECK ((restriction = ANY (ARRAY['not_observed'::text, 'observed'::text, 'contradicted'::text]))),
    CONSTRAINT iga_gov_service_outcome_route_state_check CHECK ((route_state = ANY (ARRAY['none_observed'::text, 'bypass_known'::text, 'effect_unknown'::text, 'not_analysed'::text]))),
    CONSTRAINT iga_gov_service_outcome_service_check CHECK ((service ~ '^[a-z0-9-]+$'::text)),
    CONSTRAINT iga_gov_so_outcome_chk CHECK (
CASE outcome
    WHEN 'removed'::text THEN ((exclusion = 'applied'::text) AND (route_state = 'none_observed'::text) AND (restriction <> 'contradicted'::text))
    WHEN 'excluded_routes_remain'::text THEN ((exclusion = 'applied'::text) AND (route_state = 'bypass_known'::text) AND (restriction <> 'contradicted'::text))
    WHEN 'excluded_routes_unknown'::text THEN ((exclusion = 'applied'::text) AND (route_state = ANY (ARRAY['effect_unknown'::text, 'not_analysed'::text])) AND (restriction <> 'contradicted'::text))
    WHEN 'not_removed'::text THEN ((exclusion = ANY (ARRAY['failed'::text, 'reverted'::text])) OR (restriction = 'contradicted'::text))
    ELSE (exclusion = 'pending'::text)
END),
    CONSTRAINT iga_gov_so_routes_chk CHECK (((route_state = 'none_observed'::text) = (jsonb_array_length(routes) = 0)))
);

CREATE TABLE public.iga_gov_service_posture (
    workspace_id uuid NOT NULL,
    account_id text NOT NULL,
    role_id text NOT NULL,
    service text NOT NULL,
    control_id uuid NOT NULL,
    current_deployment_id uuid,
    boundary_document_hash text,
    exclusion text NOT NULL,
    restriction text DEFAULT 'not_observed'::text NOT NULL,
    enforcement_seq bigint NOT NULL,
    enforcement_observed_at timestamp with time zone NOT NULL,
    route_state text NOT NULL,
    routes jsonb DEFAULT '[]'::jsonb NOT NULL,
    evidence_rev bigint NOT NULL,
    evidence_scan_run_id uuid,
    outcome text GENERATED ALWAYS AS (
CASE
    WHEN (exclusion = 'pending'::text) THEN 'pending'::text
    WHEN ((exclusion = 'not_applied'::text) OR (restriction = 'contradicted'::text)) THEN 'not_removed'::text
    WHEN (route_state = 'none_observed'::text) THEN 'removed'::text
    WHEN (route_state = 'bypass_known'::text) THEN 'excluded_routes_remain'::text
    ELSE 'excluded_routes_unknown'::text
END) STORED,
    assessed_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT iga_gov_service_posture_account_id_check CHECK ((account_id ~ '^[0-9]{12}$'::text)),
    CONSTRAINT iga_gov_service_posture_exclusion_check CHECK ((exclusion = ANY (ARRAY['pending'::text, 'applied'::text, 'not_applied'::text]))),
    CONSTRAINT iga_gov_service_posture_restriction_check CHECK ((restriction = ANY (ARRAY['not_observed'::text, 'observed'::text, 'contradicted'::text]))),
    CONSTRAINT iga_gov_service_posture_role_id_check CHECK ((role_id <> ''::text)),
    CONSTRAINT iga_gov_service_posture_route_state_check CHECK ((route_state = ANY (ARRAY['none_observed'::text, 'bypass_known'::text, 'effect_unknown'::text, 'not_analysed'::text]))),
    CONSTRAINT iga_gov_service_posture_service_check CHECK ((service ~ '^[a-z0-9-]+$'::text)),
    CONSTRAINT iga_gov_sp_evidence_chk CHECK (((route_state = 'not_analysed'::text) OR (evidence_scan_run_id IS NOT NULL))),
    CONSTRAINT iga_gov_sp_in_force_chk CHECK (((exclusion <> 'applied'::text) OR ((current_deployment_id IS NOT NULL) AND (boundary_document_hash IS NOT NULL)))),
    CONSTRAINT iga_gov_sp_routes_chk CHECK (((route_state = 'none_observed'::text) = (jsonb_array_length(routes) = 0)))
);

CREATE TABLE public.iga_gov_validation (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    deployment_id uuid NOT NULL,
    created_by uuid NOT NULL,
    role_id text NOT NULL,
    correlation text NOT NULL,
    session_name text NOT NULL,
    dedicated_workload_id uuid,
    window_start timestamp with time zone NOT NULL,
    window_end timestamp with time zone NOT NULL,
    note text DEFAULT ''::text NOT NULL,
    result text DEFAULT 'pending'::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT iga_gov_validation_correlation_check CHECK ((correlation = ANY (ARRAY['assumed_session'::text, 'dedicated_workload'::text]))),
    CONSTRAINT iga_gov_validation_result_check CHECK ((result = ANY (ARRAY['pending'::text, 'matched'::text, 'partial'::text, 'not_seen'::text, 'contradicted'::text]))),
    CONSTRAINT iga_gov_validation_role_id_check CHECK ((role_id <> ''::text)),
    CONSTRAINT iga_gov_validation_session_name_check CHECK ((session_name ~ '^[A-Za-z0-9+=,.@_-]{2,64}$'::text)),
    CONSTRAINT iga_gov_vr_correlation_chk CHECK ((((correlation = 'dedicated_workload'::text) = (dedicated_workload_id IS NOT NULL)) AND ((correlation <> 'assumed_session'::text) OR (session_name ~~ 'authsec-validate-%'::text)))),
    CONSTRAINT iga_gov_vr_window_chk CHECK ((window_end > window_start))
);

CREATE TABLE public.iga_gov_validation_item (
    workspace_id uuid NOT NULL,
    validation_id uuid NOT NULL,
    action text NOT NULL,
    expected text NOT NULL,
    result text DEFAULT 'pending'::text NOT NULL,
    matched_events integer DEFAULT 0 NOT NULL,
    opposite_events integer DEFAULT 0 NOT NULL,
    evidence jsonb DEFAULT '{}'::jsonb NOT NULL,
    CONSTRAINT iga_gov_validation_item_action_check CHECK ((action ~ '^[a-z0-9-]+:[A-Za-z0-9]+$'::text)),
    CONSTRAINT iga_gov_validation_item_expected_check CHECK ((expected = ANY (ARRAY['denied'::text, 'allowed'::text]))),
    CONSTRAINT iga_gov_validation_item_matched_events_check CHECK ((matched_events >= 0)),
    CONSTRAINT iga_gov_validation_item_opposite_events_check CHECK ((opposite_events >= 0)),
    CONSTRAINT iga_gov_validation_item_result_check CHECK ((result = ANY (ARRAY['pending'::text, 'matched'::text, 'not_seen'::text, 'contradicted'::text]))),
    CONSTRAINT iga_gov_vi_result_chk CHECK (((result = 'pending'::text) OR ((result = 'contradicted'::text) AND (opposite_events > 0)) OR ((result = 'matched'::text) AND (matched_events > 0) AND (opposite_events = 0)) OR ((result = 'not_seen'::text) AND (matched_events = 0) AND (opposite_events = 0))))
);

CREATE TABLE public.iga_gov_verification (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    deployment_id uuid NOT NULL,
    dimension text NOT NULL,
    outcome text NOT NULL,
    attribution text DEFAULT 'not_applicable'::text NOT NULL,
    evidence jsonb DEFAULT '{}'::jsonb NOT NULL,
    checked_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT iga_gov_verification_attribution_check CHECK ((attribution = ANY (ARRAY['not_applicable'::text, 'boundary_attributed'::text, 'cause_unknown'::text, 'validation_request'::text]))),
    CONSTRAINT iga_gov_verification_dimension_check CHECK ((dimension = ANY (ARRAY['artifact'::text, 'graph'::text, 'application_health'::text, 'restriction'::text]))),
    CONSTRAINT iga_gov_verification_outcome_check CHECK ((outcome = ANY (ARRAY['passed'::text, 'failed'::text, 'awaiting_evidence'::text, 'overdue'::text, 'not_available'::text, 'not_applicable'::text])))
);

CREATE TABLE public.iga_gov_workload_migration (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    plan_id uuid NOT NULL,
    control_id uuid NOT NULL,
    subject_kind text NOT NULL,
    subject_arn text NOT NULL,
    from_role_arn text NOT NULL,
    to_role_arn text NOT NULL,
    from_workload_keys text[] NOT NULL,
    to_workload_keys text[] DEFAULT '{}'::text[] NOT NULL,
    state text DEFAULT 'pending'::text NOT NULL,
    evidence jsonb DEFAULT '{}'::jsonb NOT NULL,
    evidence_complete boolean DEFAULT false NOT NULL,
    remaining_old_refs integer,
    checked_at timestamp with time zone,
    CONSTRAINT iga_gov_wm_moved_chk CHECK (((state <> 'moved'::text) OR ((evidence_complete AND (remaining_old_refs = 0) AND (checked_at IS NOT NULL) AND (cardinality(to_workload_keys) > 0)) IS TRUE))),
    CONSTRAINT iga_gov_wm_roles_chk CHECK ((from_role_arn <> to_role_arn)),
    CONSTRAINT iga_gov_workload_migration_remaining_old_refs_check CHECK ((remaining_old_refs >= 0)),
    CONSTRAINT iga_gov_workload_migration_state_check CHECK ((state = ANY (ARRAY['pending'::text, 'moving'::text, 'moved'::text, 'incomplete'::text, 'reverted'::text]))),
    CONSTRAINT iga_gov_workload_migration_subject_arn_check CHECK ((subject_arn <> ''::text)),
    CONSTRAINT iga_gov_workload_migration_subject_kind_check CHECK ((subject_kind = ANY (ARRAY['ecs_service'::text, 'lambda_function'::text, 'ec2_auto_scaling_group'::text, 'ec2_instance'::text])))
);

ALTER TABLE ONLY public.iga_gov_acceptance
    ADD CONSTRAINT iga_gov_acceptance_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_gov_acceptance
    ADD CONSTRAINT iga_gov_acceptance_workspace_id_id_key UNIQUE (workspace_id, id);

ALTER TABLE ONLY public.iga_gov_artifact
    ADD CONSTRAINT iga_gov_artifact_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_gov_artifact
    ADD CONSTRAINT iga_gov_artifact_workspace_id_id_key UNIQUE (workspace_id, id);

ALTER TABLE ONLY public.iga_gov_attempt
    ADD CONSTRAINT iga_gov_attempt_deployment_id_op_seq_attempt_no_key UNIQUE (deployment_id, op_seq, attempt_no);

ALTER TABLE ONLY public.iga_gov_attempt
    ADD CONSTRAINT iga_gov_attempt_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_gov_attempt
    ADD CONSTRAINT iga_gov_attempt_workspace_id_id_key UNIQUE (workspace_id, id);

ALTER TABLE ONLY public.iga_gov_deployment
    ADD CONSTRAINT iga_gov_deployment_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_gov_deployment
    ADD CONSTRAINT iga_gov_deployment_workspace_id_id_control_id_recovers_depl_key UNIQUE (workspace_id, id, control_id, recovers_deployment_id);

ALTER TABLE ONLY public.iga_gov_deployment
    ADD CONSTRAINT iga_gov_deployment_workspace_id_id_key UNIQUE (workspace_id, id);

ALTER TABLE ONLY public.iga_gov_health_report
    ADD CONSTRAINT iga_gov_health_report_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_gov_health_report
    ADD CONSTRAINT iga_gov_health_report_workspace_id_id_key UNIQUE (workspace_id, id);

ALTER TABLE ONLY public.iga_gov_rollout
    ADD CONSTRAINT iga_gov_rollout_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_gov_rollout
    ADD CONSTRAINT iga_gov_rollout_version_id_key UNIQUE (version_id);

ALTER TABLE ONLY public.iga_gov_rollout
    ADD CONSTRAINT iga_gov_rollout_workspace_id_id_key UNIQUE (workspace_id, id);

-- 058_roll_gate_acceptance.sql: the key an acceptance's rollout-and-version FK needs.
ALTER TABLE ONLY public.iga_gov_rollout
    ADD CONSTRAINT iga_gov_rollout_workspace_id_id_version_id_key UNIQUE (workspace_id, id, version_id);

ALTER TABLE ONLY public.iga_gov_service_outcome
    ADD CONSTRAINT iga_gov_service_outcome_pkey PRIMARY KEY (workspace_id, deployment_id, service);

ALTER TABLE ONLY public.iga_gov_service_posture
    ADD CONSTRAINT iga_gov_service_posture_pkey PRIMARY KEY (workspace_id, account_id, role_id, service);

ALTER TABLE ONLY public.iga_gov_validation_item
    ADD CONSTRAINT iga_gov_validation_item_pkey PRIMARY KEY (workspace_id, validation_id, action);

ALTER TABLE ONLY public.iga_gov_validation
    ADD CONSTRAINT iga_gov_validation_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_gov_validation
    ADD CONSTRAINT iga_gov_validation_workspace_id_id_key UNIQUE (workspace_id, id);

ALTER TABLE ONLY public.iga_gov_verification
    ADD CONSTRAINT iga_gov_verification_deployment_id_dimension_key UNIQUE (deployment_id, dimension);

ALTER TABLE ONLY public.iga_gov_verification
    ADD CONSTRAINT iga_gov_verification_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_gov_verification
    ADD CONSTRAINT iga_gov_verification_workspace_id_id_key UNIQUE (workspace_id, id);

ALTER TABLE ONLY public.iga_gov_workload_migration
    ADD CONSTRAINT iga_gov_workload_migration_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_gov_workload_migration
    ADD CONSTRAINT iga_gov_workload_migration_plan_id_subject_kind_subject_arn_key UNIQUE (plan_id, subject_kind, subject_arn);

ALTER TABLE ONLY public.iga_gov_workload_migration
    ADD CONSTRAINT iga_gov_workload_migration_workspace_id_id_key UNIQUE (workspace_id, id);

CREATE UNIQUE INDEX uq_iga_gov_acceptance_item ON public.iga_gov_acceptance USING btree (approval_id, plan_id, kind, item_key) WHERE (approval_id IS NOT NULL);

-- 058_roll_gate_acceptance.sql: one gate_not_available acceptance per (rollout, gate, window).
CREATE UNIQUE INDEX uq_iga_gov_acceptance_gate ON public.iga_gov_acceptance USING btree (rollout_id, item_key, window_start, window_end) WHERE (kind = 'gate_not_available'::text);

CREATE UNIQUE INDEX uq_iga_gov_artifact_live ON public.iga_gov_artifact USING btree (control_id, kind) WHERE (state = ANY (ARRAY['intended'::text, 'present'::text, 'drifted'::text]));

CREATE UNIQUE INDEX uq_iga_gov_attempt_open ON public.iga_gov_attempt USING btree (deployment_id) WHERE ((status = ANY (ARRAY['prepared'::text, 'dispatched'::text])) OR ((status = 'unknown'::text) AND (resolved_as IS NULL)));

CREATE UNIQUE INDEX uq_iga_gov_deployment_inflight ON public.iga_gov_deployment USING btree (control_id) WHERE (state = ANY (ARRAY['queued'::text, 'applying'::text, 'outcome_unknown'::text, 'outcome_unresolved'::text, 'awaiting_merge'::text, 'awaiting_apply'::text]));

CREATE UNIQUE INDEX uq_iga_gov_validation_session ON public.iga_gov_validation USING btree (deployment_id, session_name, window_start);

CREATE TRIGGER iga_gov_acceptance_immutable BEFORE UPDATE ON public.iga_gov_acceptance FOR EACH ROW EXECUTE FUNCTION public.authsec_row_immutable();

CREATE TRIGGER iga_gov_attempt_transition BEFORE INSERT OR UPDATE ON public.iga_gov_attempt FOR EACH ROW EXECUTE FUNCTION public.iga_gov_attempt_transition();

CREATE TRIGGER iga_gov_service_posture_order BEFORE INSERT OR UPDATE ON public.iga_gov_service_posture FOR EACH ROW EXECUTE FUNCTION public.iga_gov_service_posture_order();

ALTER TABLE ONLY public.iga_gov_acceptance
    ADD CONSTRAINT iga_gov_acceptance_accepted_by_fkey FOREIGN KEY (accepted_by) REFERENCES public.users(id);

ALTER TABLE ONLY public.iga_gov_acceptance
    ADD CONSTRAINT iga_gov_acceptance_workspace_id_approval_id_version_id_fkey FOREIGN KEY (workspace_id, approval_id, version_id) REFERENCES public.iga_gov_approval(workspace_id, id, version_id);

ALTER TABLE ONLY public.iga_gov_acceptance
    ADD CONSTRAINT iga_gov_acceptance_workspace_id_evidence_bundle_id_fkey FOREIGN KEY (workspace_id, evidence_bundle_id) REFERENCES public.iga_gov_evidence_bundle(workspace_id, id);

ALTER TABLE ONLY public.iga_gov_acceptance
    ADD CONSTRAINT iga_gov_acceptance_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_acceptance
    ADD CONSTRAINT iga_gov_acceptance_workspace_id_plan_id_version_id_fkey FOREIGN KEY (workspace_id, plan_id, version_id) REFERENCES public.iga_gov_plan(workspace_id, id, version_id);

ALTER TABLE ONLY public.iga_gov_acceptance
    ADD CONSTRAINT iga_gov_acceptance_workspace_id_rollout_id_fkey FOREIGN KEY (workspace_id, rollout_id) REFERENCES public.iga_gov_rollout(workspace_id, id);

-- 058_roll_gate_acceptance.sql: an acceptance of a rollout's gate names that rollout's version.
ALTER TABLE ONLY public.iga_gov_acceptance
    ADD CONSTRAINT iga_gov_acceptance_rollout_version_fkey FOREIGN KEY (workspace_id, rollout_id, version_id) REFERENCES public.iga_gov_rollout(workspace_id, id, version_id);

ALTER TABLE ONLY public.iga_gov_artifact
    ADD CONSTRAINT iga_gov_artifact_workspace_id_control_id_fkey FOREIGN KEY (workspace_id, control_id) REFERENCES public.iga_gov_control(workspace_id, id);

ALTER TABLE ONLY public.iga_gov_artifact
    ADD CONSTRAINT iga_gov_artifact_workspace_id_document_hash_fkey FOREIGN KEY (workspace_id, document_hash) REFERENCES public.iga_gov_document(workspace_id, document_hash);

ALTER TABLE ONLY public.iga_gov_artifact
    ADD CONSTRAINT iga_gov_artifact_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_artifact
    ADD CONSTRAINT iga_gov_artifact_workspace_id_last_deployment_id_fkey FOREIGN KEY (workspace_id, last_deployment_id) REFERENCES public.iga_gov_deployment(workspace_id, id);

ALTER TABLE ONLY public.iga_gov_attempt
    ADD CONSTRAINT iga_gov_attempt_workspace_id_deployment_id_fkey FOREIGN KEY (workspace_id, deployment_id) REFERENCES public.iga_gov_deployment(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_attempt
    ADD CONSTRAINT iga_gov_attempt_workspace_id_document_hash_fkey FOREIGN KEY (workspace_id, document_hash) REFERENCES public.iga_gov_document(workspace_id, document_hash);

ALTER TABLE ONLY public.iga_gov_attempt
    ADD CONSTRAINT iga_gov_attempt_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_deployment
    ADD CONSTRAINT iga_gov_deployment_drift_accepted_by_fkey FOREIGN KEY (drift_accepted_by) REFERENCES public.users(id);

ALTER TABLE ONLY public.iga_gov_deployment
    ADD CONSTRAINT iga_gov_deployment_emergency_by_fkey FOREIGN KEY (emergency_by) REFERENCES public.users(id);

ALTER TABLE ONLY public.iga_gov_deployment
    ADD CONSTRAINT iga_gov_deployment_workspace_id_approval_id_version_id_fkey FOREIGN KEY (workspace_id, approval_id, version_id) REFERENCES public.iga_gov_approval(workspace_id, id, version_id);

ALTER TABLE ONLY public.iga_gov_deployment
    ADD CONSTRAINT iga_gov_deployment_workspace_id_control_id_fkey FOREIGN KEY (workspace_id, control_id) REFERENCES public.iga_gov_control(workspace_id, id);

ALTER TABLE ONLY public.iga_gov_deployment
    ADD CONSTRAINT iga_gov_deployment_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_deployment
    ADD CONSTRAINT iga_gov_deployment_workspace_id_plan_id_version_id_control_fkey FOREIGN KEY (workspace_id, plan_id, version_id, control_id, kind, delivery) REFERENCES public.iga_gov_plan(workspace_id, id, version_id, control_id, kind, delivery);

ALTER TABLE ONLY public.iga_gov_deployment
    ADD CONSTRAINT iga_gov_deployment_workspace_id_revalidation_id_plan_id_re_fkey FOREIGN KEY (workspace_id, revalidation_id, plan_id, revalidation_result) REFERENCES public.iga_gov_revalidation(workspace_id, id, plan_id, result);

ALTER TABLE ONLY public.iga_gov_health_report
    ADD CONSTRAINT iga_gov_health_report_reported_by_fkey FOREIGN KEY (reported_by) REFERENCES public.users(id);

ALTER TABLE ONLY public.iga_gov_health_report
    ADD CONSTRAINT iga_gov_health_report_workspace_id_deployment_id_fkey FOREIGN KEY (workspace_id, deployment_id) REFERENCES public.iga_gov_deployment(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_health_report
    ADD CONSTRAINT iga_gov_health_report_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_deployment
    ADD CONSTRAINT iga_gov_pd_recovered_by_fk FOREIGN KEY (workspace_id, recovered_by_deployment_id, control_id, id) REFERENCES public.iga_gov_deployment(workspace_id, id, control_id, recovers_deployment_id) DEFERRABLE INITIALLY DEFERRED;

ALTER TABLE ONLY public.iga_gov_deployment
    ADD CONSTRAINT iga_gov_pd_recovers_fk FOREIGN KEY (workspace_id, recovers_deployment_id) REFERENCES public.iga_gov_deployment(workspace_id, id) DEFERRABLE INITIALLY DEFERRED;

ALTER TABLE ONLY public.iga_gov_rollout
    ADD CONSTRAINT iga_gov_rollout_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_rollout
    ADD CONSTRAINT iga_gov_rollout_workspace_id_version_id_fkey FOREIGN KEY (workspace_id, version_id) REFERENCES public.iga_gov_policy_version(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_service_outcome
    ADD CONSTRAINT iga_gov_service_outcome_workspace_id_deployment_id_fkey FOREIGN KEY (workspace_id, deployment_id) REFERENCES public.iga_gov_deployment(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_service_outcome
    ADD CONSTRAINT iga_gov_service_outcome_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_service_posture
    ADD CONSTRAINT iga_gov_service_posture_workspace_id_boundary_document_has_fkey FOREIGN KEY (workspace_id, boundary_document_hash) REFERENCES public.iga_gov_document(workspace_id, document_hash);

ALTER TABLE ONLY public.iga_gov_service_posture
    ADD CONSTRAINT iga_gov_service_posture_workspace_id_control_id_fkey FOREIGN KEY (workspace_id, control_id) REFERENCES public.iga_gov_control(workspace_id, id);

ALTER TABLE ONLY public.iga_gov_service_posture
    ADD CONSTRAINT iga_gov_service_posture_workspace_id_current_deployment_id_fkey FOREIGN KEY (workspace_id, current_deployment_id) REFERENCES public.iga_gov_deployment(workspace_id, id);

ALTER TABLE ONLY public.iga_gov_service_posture
    ADD CONSTRAINT iga_gov_service_posture_workspace_id_evidence_rev_fkey FOREIGN KEY (workspace_id, evidence_rev) REFERENCES public.iga_publication(workspace_id, rev);

ALTER TABLE ONLY public.iga_gov_service_posture
    ADD CONSTRAINT iga_gov_service_posture_workspace_id_evidence_scan_run_id_fkey FOREIGN KEY (workspace_id, evidence_scan_run_id) REFERENCES public.cloud_scan_run(workspace_id, id);

ALTER TABLE ONLY public.iga_gov_service_posture
    ADD CONSTRAINT iga_gov_service_posture_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_validation
    ADD CONSTRAINT iga_gov_validation_created_by_fkey FOREIGN KEY (created_by) REFERENCES public.users(id);

ALTER TABLE ONLY public.iga_gov_validation_item
    ADD CONSTRAINT iga_gov_validation_item_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_validation_item
    ADD CONSTRAINT iga_gov_validation_item_workspace_id_validation_id_fkey FOREIGN KEY (workspace_id, validation_id) REFERENCES public.iga_gov_validation(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_validation
    ADD CONSTRAINT iga_gov_validation_workspace_id_dedicated_workload_id_fkey FOREIGN KEY (workspace_id, dedicated_workload_id) REFERENCES public.iga_workload(workspace_id, id);

ALTER TABLE ONLY public.iga_gov_validation
    ADD CONSTRAINT iga_gov_validation_workspace_id_deployment_id_fkey FOREIGN KEY (workspace_id, deployment_id) REFERENCES public.iga_gov_deployment(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_validation
    ADD CONSTRAINT iga_gov_validation_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_verification
    ADD CONSTRAINT iga_gov_verification_workspace_id_deployment_id_fkey FOREIGN KEY (workspace_id, deployment_id) REFERENCES public.iga_gov_deployment(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_verification
    ADD CONSTRAINT iga_gov_verification_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_workload_migration
    ADD CONSTRAINT iga_gov_workload_migration_workspace_id_control_id_fkey FOREIGN KEY (workspace_id, control_id) REFERENCES public.iga_gov_control(workspace_id, id);

ALTER TABLE ONLY public.iga_gov_workload_migration
    ADD CONSTRAINT iga_gov_workload_migration_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_workload_migration
    ADD CONSTRAINT iga_gov_workload_migration_workspace_id_plan_id_fkey FOREIGN KEY (workspace_id, plan_id) REFERENCES public.iga_gov_plan(workspace_id, id);

-- ---- from 052_iga_gov_jobs_events.sql ----
-- Phase 3 jobs, the append-only event log and hourly metrics.
-- 1 function, 3 tables, 1 sequence, 4 constraints, 3 indexes, 1 trigger, 3 fk constraints

CREATE FUNCTION public.iga_gov_event_immutable() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
  IF TG_OP = 'DELETE' AND current_setting('authsec.workspace_purge', true) = 'on' THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'iga_gov_event is append-only';
END $$;

CREATE TABLE public.iga_gov_event (
    id bigint NOT NULL,
    workspace_id uuid NOT NULL,
    occurred_at timestamp with time zone DEFAULT now() NOT NULL,
    event text NOT NULL,
    actor_kind text NOT NULL,
    actor_id text DEFAULT ''::text NOT NULL,
    policy_id uuid,
    version_id uuid,
    deployment_id uuid,
    finding_id uuid,
    payload jsonb DEFAULT '{}'::jsonb NOT NULL,
    CONSTRAINT iga_gov_event_actor_kind_check CHECK ((actor_kind = ANY (ARRAY['user'::text, 'system'::text, 'slack_user'::text, 'aws'::text])))
);

ALTER TABLE public.iga_gov_event ALTER COLUMN id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME public.iga_gov_event_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);

CREATE TABLE public.iga_gov_job (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    kind text NOT NULL,
    subject_id uuid,
    rev bigint,
    dedupe_key text NOT NULL,
    status text DEFAULT 'queued'::text NOT NULL,
    run_after timestamp with time zone DEFAULT now() NOT NULL,
    lease_owner text DEFAULT ''::text NOT NULL,
    lease_expires_at timestamp with time zone,
    lease_version bigint DEFAULT 0 NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    max_attempts integer DEFAULT 5 NOT NULL,
    last_error text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    completed_at timestamp with time zone,
    CONSTRAINT iga_gov_job_kind_check CHECK ((kind = ANY (ARRAY['evaluate_owner_rules'::text, 'compile_plans'::text, 'notify'::text, 'refresh_activity'::text, 'observe_tick'::text, 'deploy'::text, 'verify'::text, 'drift_check'::text, 'verify_binding'::text, 'iac_sync'::text, 'prune_evidence'::text, 'metrics_rollup'::text, 'resolve_unknown'::text, 'temp_grant'::text, 'session_revoke'::text, 'time_bound'::text]))),
    CONSTRAINT iga_gov_job_status_check CHECK ((status = ANY (ARRAY['queued'::text, 'running'::text, 'complete'::text, 'failed'::text, 'abandoned'::text])))
);

CREATE TABLE public.iga_gov_metrics_hourly (
    workspace_id uuid NOT NULL,
    hour timestamp with time zone NOT NULL,
    posture_removed integer DEFAULT 0 NOT NULL,
    posture_excluded_routes_remain integer DEFAULT 0 NOT NULL,
    posture_excluded_routes_unknown integer DEFAULT 0 NOT NULL,
    posture_pending integer DEFAULT 0 NOT NULL,
    changes_newly_excluded integer DEFAULT 0 NOT NULL,
    changes_newly_unexcluded integer DEFAULT 0 NOT NULL,
    roles_right_sized integer DEFAULT 0 NOT NULL,
    roles_eligible integer DEFAULT 0 NOT NULL,
    approval_p50_seconds integer,
    approval_p95_seconds integer,
    approvals_pending integer DEFAULT 0 NOT NULL,
    apply_to_verified_p95_seconds integer,
    unexpected_failures integer DEFAULT 0 NOT NULL,
    undos integer DEFAULT 0 NOT NULL,
    computed_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT iga_gov_metrics_hourly_hour_check CHECK ((date_trunc('hour'::text, hour) = hour))
);

ALTER TABLE ONLY public.iga_gov_event
    ADD CONSTRAINT iga_gov_event_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_gov_job
    ADD CONSTRAINT iga_gov_job_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_gov_job
    ADD CONSTRAINT iga_gov_job_workspace_id_id_key UNIQUE (workspace_id, id);

ALTER TABLE ONLY public.iga_gov_metrics_hourly
    ADD CONSTRAINT iga_gov_metrics_hourly_pkey PRIMARY KEY (workspace_id, hour);

CREATE INDEX idx_iga_gov_event_policy ON public.iga_gov_event USING btree (workspace_id, policy_id, occurred_at);

CREATE INDEX idx_iga_gov_job_claim ON public.iga_gov_job USING btree (status, run_after) WHERE (status = 'queued'::text);

CREATE UNIQUE INDEX uq_iga_gov_job_open ON public.iga_gov_job USING btree (workspace_id, kind, dedupe_key) WHERE (status = ANY (ARRAY['queued'::text, 'running'::text]));

CREATE TRIGGER iga_gov_event_no_update BEFORE DELETE OR UPDATE ON public.iga_gov_event FOR EACH ROW EXECUTE FUNCTION public.iga_gov_event_immutable();

ALTER TABLE ONLY public.iga_gov_event
    ADD CONSTRAINT iga_gov_event_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_job
    ADD CONSTRAINT iga_gov_job_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_metrics_hourly
    ADD CONSTRAINT iga_gov_metrics_hourly_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

-- ---- from 053_cloud_enforcement_binding.sql ----
-- Phase 3 enforcement bindings, IaC sources and IaC changes.
-- 3 tables, 7 constraints, 1 index, 10 fk constraints

CREATE TABLE public.cloud_enforcement_binding (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    connector_id uuid NOT NULL,
    account_id text NOT NULL,
    role_arn text DEFAULT ''::text NOT NULL,
    selftest_role_arn text DEFAULT ''::text NOT NULL,
    auth_ref text DEFAULT ''::text NOT NULL,
    template_version text DEFAULT ''::text NOT NULL,
    state text DEFAULT 'pending'::text NOT NULL,
    capabilities jsonb DEFAULT '{}'::jsonb NOT NULL,
    last_error text DEFAULT ''::text NOT NULL,
    last_error_code text DEFAULT ''::text NOT NULL,
    consented_by uuid NOT NULL,
    verified_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT cloud_enforcement_binding_account_id_check CHECK ((account_id ~ '^[0-9]{12}$'::text)),
    CONSTRAINT cloud_enforcement_binding_state_check CHECK ((state = ANY (ARRAY['pending'::text, 'verifying'::text, 'verified'::text, 'partial'::text, 'error'::text, 'revoked'::text])))
);

CREATE TABLE public.iga_gov_iac_change (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    deployment_id uuid NOT NULL,
    source_id uuid NOT NULL,
    branch text NOT NULL,
    pr_number integer,
    pr_url text DEFAULT ''::text NOT NULL,
    proposed_sha text DEFAULT ''::text NOT NULL,
    reviewed_sha text DEFAULT ''::text NOT NULL,
    merged_sha text DEFAULT ''::text NOT NULL,
    merged_at timestamp with time zone,
    apply_run_ref text DEFAULT ''::text NOT NULL,
    state text DEFAULT 'opening'::text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT iga_gov_iac_change_state_check CHECK ((state = ANY (ARRAY['opening'::text, 'open'::text, 'changed_after_review'::text, 'merged'::text, 'applied'::text, 'closed'::text, 'failed'::text]))),
    CONSTRAINT iga_gov_ic_merged_chk CHECK (((state = ANY (ARRAY['merged'::text, 'applied'::text])) = ((merged_at IS NOT NULL) AND (merged_sha <> ''::text))))
);

CREATE TABLE public.iga_gov_iac_source (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    connector_id uuid NOT NULL,
    format text NOT NULL,
    discovery_source_id uuid NOT NULL,
    repository text NOT NULL,
    base_branch text DEFAULT 'main'::text NOT NULL,
    directory text NOT NULL,
    role_match jsonb DEFAULT '{}'::jsonb NOT NULL,
    created_by uuid NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT iga_gov_iac_source_format_check CHECK ((format = ANY (ARRAY['terraform'::text, 'cloudformation'::text]))),
    CONSTRAINT iga_gov_iac_source_repository_check CHECK ((repository ~ '^[^/]+/[^/]+$'::text))
);

ALTER TABLE ONLY public.cloud_enforcement_binding
    ADD CONSTRAINT cloud_enforcement_binding_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.cloud_enforcement_binding
    ADD CONSTRAINT cloud_enforcement_binding_workspace_id_id_key UNIQUE (workspace_id, id);

ALTER TABLE ONLY public.iga_gov_iac_change
    ADD CONSTRAINT iga_gov_iac_change_deployment_id_key UNIQUE (deployment_id);

ALTER TABLE ONLY public.iga_gov_iac_change
    ADD CONSTRAINT iga_gov_iac_change_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_gov_iac_change
    ADD CONSTRAINT iga_gov_iac_change_workspace_id_id_key UNIQUE (workspace_id, id);

ALTER TABLE ONLY public.iga_gov_iac_source
    ADD CONSTRAINT iga_gov_iac_source_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_gov_iac_source
    ADD CONSTRAINT iga_gov_iac_source_workspace_id_id_key UNIQUE (workspace_id, id);

CREATE UNIQUE INDEX uq_cloud_enforcement_binding_live ON public.cloud_enforcement_binding USING btree (workspace_id, connector_id) WHERE (state <> 'revoked'::text);

ALTER TABLE ONLY public.cloud_enforcement_binding
    ADD CONSTRAINT cloud_enforcement_binding_consented_by_fkey FOREIGN KEY (consented_by) REFERENCES public.users(id);

ALTER TABLE ONLY public.cloud_enforcement_binding
    ADD CONSTRAINT cloud_enforcement_binding_workspace_id_connector_id_fkey FOREIGN KEY (workspace_id, connector_id) REFERENCES public.cloud_connector(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.cloud_enforcement_binding
    ADD CONSTRAINT cloud_enforcement_binding_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_iac_change
    ADD CONSTRAINT iga_gov_iac_change_workspace_id_deployment_id_fkey FOREIGN KEY (workspace_id, deployment_id) REFERENCES public.iga_gov_deployment(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_iac_change
    ADD CONSTRAINT iga_gov_iac_change_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_iac_change
    ADD CONSTRAINT iga_gov_iac_change_workspace_id_source_id_fkey FOREIGN KEY (workspace_id, source_id) REFERENCES public.iga_gov_iac_source(workspace_id, id);

ALTER TABLE ONLY public.iga_gov_iac_source
    ADD CONSTRAINT iga_gov_iac_source_created_by_fkey FOREIGN KEY (created_by) REFERENCES public.users(id);

ALTER TABLE ONLY public.iga_gov_iac_source
    ADD CONSTRAINT iga_gov_iac_source_workspace_id_connector_id_fkey FOREIGN KEY (workspace_id, connector_id) REFERENCES public.cloud_connector(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_iac_source
    ADD CONSTRAINT iga_gov_iac_source_workspace_id_discovery_source_id_fkey FOREIGN KEY (workspace_id, discovery_source_id) REFERENCES public.discovery_sources(workspace_id, id);

ALTER TABLE ONLY public.iga_gov_iac_source
    ADD CONSTRAINT iga_gov_iac_source_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

-- ---- from 054_slack_and_notifications.sql ----
-- Phase 3 Slack installation, Slack user links and the notification outbox.
-- 3 tables, 5 constraints, 1 index, 5 fk constraints

CREATE TABLE public.iga_gov_notification (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id uuid NOT NULL,
    subject_kind text NOT NULL,
    subject_id uuid NOT NULL,
    channel text NOT NULL,
    recipient text NOT NULL,
    state text DEFAULT 'pending'::text NOT NULL,
    attempt_count integer DEFAULT 0 NOT NULL,
    last_error text DEFAULT ''::text NOT NULL,
    slack_ts text DEFAULT ''::text NOT NULL,
    last_action_ts text DEFAULT ''::text NOT NULL,
    available_at timestamp with time zone DEFAULT now() NOT NULL,
    sent_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT iga_gov_notification_channel_check CHECK ((channel = ANY (ARRAY['email'::text, 'webhook'::text, 'slack'::text]))),
    CONSTRAINT iga_gov_notification_state_check CHECK ((state = ANY (ARRAY['pending'::text, 'sent'::text, 'failed'::text, 'dead'::text]))),
    CONSTRAINT iga_gov_notification_subject_kind_check CHECK ((subject_kind = ANY (ARRAY['owner_review'::text, 'approval_request'::text, 'deployment'::text, 'drift'::text, 'canary_gate'::text, 'finding_digest'::text, 'temporary_grant'::text, 'session_revocation'::text, 'time_bound'::text, 'review_response'::text]))),
    CONSTRAINT iga_gov_pn_sent_chk CHECK (((state = 'sent'::text) = (sent_at IS NOT NULL)))
);

CREATE TABLE public.slack_user_link (
    workspace_id uuid NOT NULL,
    slack_user_id text NOT NULL,
    user_id uuid NOT NULL,
    linked_via text NOT NULL,
    linked_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT slack_user_link_linked_via_check CHECK ((linked_via = ANY (ARRAY['verified_email'::text, 'console_confirmation'::text])))
);

CREATE TABLE public.workspace_slack_integration (
    workspace_id uuid NOT NULL,
    slack_team_id text NOT NULL,
    slack_team_name text DEFAULT ''::text NOT NULL,
    bot_token_ref text NOT NULL,
    approvals_channel_id text DEFAULT ''::text NOT NULL,
    installed_by uuid NOT NULL,
    installed_at timestamp with time zone DEFAULT now() NOT NULL,
    revoked_at timestamp with time zone
);

ALTER TABLE ONLY public.iga_gov_notification
    ADD CONSTRAINT iga_gov_notification_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.iga_gov_notification
    ADD CONSTRAINT iga_gov_notification_subject_kind_subject_id_channel_recipi_key UNIQUE (subject_kind, subject_id, channel, recipient);

ALTER TABLE ONLY public.iga_gov_notification
    ADD CONSTRAINT iga_gov_notification_workspace_id_id_key UNIQUE (workspace_id, id);

ALTER TABLE ONLY public.slack_user_link
    ADD CONSTRAINT slack_user_link_pkey PRIMARY KEY (workspace_id, slack_user_id);

ALTER TABLE ONLY public.workspace_slack_integration
    ADD CONSTRAINT workspace_slack_integration_pkey PRIMARY KEY (workspace_id);

CREATE UNIQUE INDEX uq_workspace_slack_team ON public.workspace_slack_integration USING btree (slack_team_id) WHERE (revoked_at IS NULL);

-- 057: one Slack link per member per workspace (= per Slack team).
CREATE UNIQUE INDEX uq_slack_user_link_member ON public.slack_user_link USING btree (workspace_id, user_id);

ALTER TABLE ONLY public.iga_gov_notification
    ADD CONSTRAINT iga_gov_notification_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.slack_user_link
    ADD CONSTRAINT slack_user_link_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.slack_user_link
    ADD CONSTRAINT slack_user_link_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.workspace_slack_integration
    ADD CONSTRAINT workspace_slack_integration_installed_by_fkey FOREIGN KEY (installed_by) REFERENCES public.users(id);

ALTER TABLE ONLY public.workspace_slack_integration
    ADD CONSTRAINT workspace_slack_integration_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

-- ---- from 055_iga_gov_settings_permissions.sql ----
-- Phase 3 settings, and the four governance:* permissions bound to every
-- workspace admin role (the two INSERTs are the migration's own, verbatim).
-- 1 table (with the notification channel columns), 1 constraint, 2 fk constraints

CREATE TABLE public.iga_gov_settings (
    workspace_id uuid NOT NULL,
    enforcement_mode text DEFAULT 'findings_only'::text NOT NULL,
    default_window_days integer DEFAULT 90 NOT NULL,
    default_observation_days integer DEFAULT 7 NOT NULL,
    owner_review_days integer DEFAULT 3 NOT NULL,
    approval_valid_days integer DEFAULT 7 NOT NULL,
    canary_hours integer DEFAULT 48 NOT NULL,
    iac_apply_hours integer DEFAULT 24 NOT NULL,
    evidence_retention_revs integer DEFAULT 30 NOT NULL,
    notify_email_enabled boolean DEFAULT true NOT NULL,
    notify_webhook_url text DEFAULT ''::text NOT NULL,
    notify_webhook_secret_ref text DEFAULT ''::text NOT NULL,
    notify_channels_source text DEFAULT 'default'::text NOT NULL,
    updated_by uuid,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT iga_gov_settings_approval_valid_days_check CHECK (((approval_valid_days >= 1) AND (approval_valid_days <= 30))),
    CONSTRAINT iga_gov_settings_canary_hours_check CHECK (((canary_hours >= 1) AND (canary_hours <= 336))),
    CONSTRAINT iga_gov_settings_default_observation_days_check CHECK (((default_observation_days >= 1) AND (default_observation_days <= 90))),
    CONSTRAINT iga_gov_settings_default_window_days_check CHECK (((default_window_days >= 30) AND (default_window_days <= 400))),
    CONSTRAINT iga_gov_settings_enforcement_mode_check CHECK ((enforcement_mode = ANY (ARRAY['findings_only'::text, 'enforce'::text]))),
    CONSTRAINT iga_gov_settings_evidence_retention_revs_check CHECK (((evidence_retention_revs >= 5) AND (evidence_retention_revs <= 365))),
    CONSTRAINT iga_gov_settings_iac_apply_hours_check CHECK (((iac_apply_hours >= 1) AND (iac_apply_hours <= 336))),
    CONSTRAINT iga_gov_settings_notify_channels_source_check CHECK ((notify_channels_source = ANY (ARRAY['default'::text, 'phase3'::text]))),
    CONSTRAINT iga_gov_settings_notify_webhook_url_check CHECK (((notify_webhook_url = ''::text) OR (notify_webhook_url ~~ 'https://%'::text))),
    CONSTRAINT iga_gov_settings_owner_review_days_check CHECK (((owner_review_days >= 1) AND (owner_review_days <= 30)))
);

ALTER TABLE ONLY public.iga_gov_settings
    ADD CONSTRAINT iga_gov_settings_pkey PRIMARY KEY (workspace_id);

ALTER TABLE ONLY public.iga_gov_settings
    ADD CONSTRAINT iga_gov_settings_updated_by_fkey FOREIGN KEY (updated_by) REFERENCES public.users(id);

ALTER TABLE ONLY public.iga_gov_settings
    ADD CONSTRAINT iga_gov_settings_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

INSERT INTO public.permissions (id, workspace_id, resource, action, description, full_permission_string, created_at)
VALUES
  (gen_random_uuid(), NULL, 'governance', 'author',    'Create policies, versions and proposals',                 'governance:author',    NOW()),
  (gen_random_uuid(), NULL, 'governance', 'approve',   'Approve or reject policy versions',                       'governance:approve',   NOW()),
  (gen_random_uuid(), NULL, 'governance', 'enforce',   'Enable enforcement; start, pause, undo deployments',      'governance:enforce',   NOW()),
  (gen_random_uuid(), NULL, 'governance', 'emergency', 'Break-glass undo or control removal without new approval', 'governance:emergency', NOW())
ON CONFLICT (resource, action) WHERE workspace_id IS NULL DO NOTHING;

INSERT INTO public.role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM public.roles r CROSS JOIN public.permissions p
WHERE r.name = 'admin' AND r.workspace_id IS NOT NULL AND p.workspace_id IS NULL
  AND p.resource = 'governance' AND p.action IN ('author','approve','enforce','emergency')
ON CONFLICT (role_id, permission_id) DO NOTHING;

-- 061_r2_time_bound_access: governance:grant (approve temporary grants).
INSERT INTO public.permissions (id, workspace_id, resource, action, description, full_permission_string, created_at)
VALUES
  (gen_random_uuid(), NULL, 'governance', 'grant', 'Approve temporary access grants (privilege expansion)', 'governance:grant', NOW())
ON CONFLICT (resource, action) WHERE workspace_id IS NULL DO NOTHING;

INSERT INTO public.role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM public.roles r CROSS JOIN public.permissions p
WHERE r.name = 'admin' AND r.workspace_id IS NOT NULL AND p.workspace_id IS NULL
  AND p.resource = 'governance' AND p.action = 'grant'
ON CONFLICT (role_id, permission_id) DO NOTHING;

-- ---- from 056_cloud_resource_policy.sql ----
-- Phase 3 immutable resource-policy observations, coverage and policy documents.
-- 3 tables, 3 constraints, 1 index, 4 triggers, 7 fk constraints

CREATE TABLE public.cloud_policy_document (
    workspace_id uuid NOT NULL,
    document_hash text NOT NULL,
    canonical text NOT NULL,
    document jsonb NOT NULL,
    first_seen_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.cloud_resource_policy_coverage (
    workspace_id uuid NOT NULL,
    connector_id uuid NOT NULL,
    scan_run_id uuid NOT NULL,
    resource_form text NOT NULL,
    region text NOT NULL,
    state text NOT NULL,
    enumerated integer DEFAULT 0 NOT NULL,
    read_ok integer DEFAULT 0 NOT NULL,
    read_failed integer DEFAULT 0 NOT NULL,
    reason text DEFAULT ''::text NOT NULL,
    collected_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT cloud_resource_policy_coverage_enumerated_check CHECK ((enumerated >= 0)),
    CONSTRAINT cloud_resource_policy_coverage_read_failed_check CHECK ((read_failed >= 0)),
    CONSTRAINT cloud_resource_policy_coverage_read_ok_check CHECK ((read_ok >= 0)),
    CONSTRAINT cloud_resource_policy_coverage_resource_form_check CHECK ((resource_form = ANY (ARRAY['s3_bucket'::text, 's3_directory_bucket'::text, 's3_access_point'::text, 's3_multi_region_access_point'::text, 's3_object_lambda_access_point'::text, 'kms_key'::text, 'sqs_queue'::text, 'sns_topic'::text, 'lambda_function'::text, 'lambda_function_version'::text, 'lambda_alias'::text, 'lambda_layer_version'::text, 'secretsmanager_secret'::text]))),
    CONSTRAINT cloud_resource_policy_coverage_state_check CHECK ((state = ANY (ARRAY['complete'::text, 'partial'::text, 'denied'::text, 'not_collected'::text]))),
    CONSTRAINT cloud_rpc_complete_chk CHECK (((state <> 'complete'::text) OR ((read_failed = 0) AND (read_ok = enumerated)))),
    CONSTRAINT cloud_rpc_reason_chk CHECK (((state = 'complete'::text) OR (reason <> ''::text)))
);

CREATE TABLE public.cloud_resource_policy_observation (
    workspace_id uuid NOT NULL,
    scan_run_id uuid NOT NULL,
    resource_form text NOT NULL,
    region text NOT NULL,
    resource_arn text NOT NULL,
    policy_present boolean NOT NULL,
    document_hash text,
    parse_state text DEFAULT 'parsed'::text NOT NULL,
    read_at timestamp with time zone NOT NULL,
    CONSTRAINT cloud_resource_policy_observation_parse_state_check CHECK ((parse_state = ANY (ARRAY['parsed'::text, 'unparseable'::text]))),
    CONSTRAINT cloud_resource_policy_observation_resource_arn_check CHECK ((resource_arn ~~ 'arn:%'::text)),
    CONSTRAINT cloud_rpo_document_chk CHECK ((policy_present = (document_hash IS NOT NULL)))
);

ALTER TABLE ONLY public.cloud_policy_document
    ADD CONSTRAINT cloud_policy_document_pkey PRIMARY KEY (workspace_id, document_hash);

ALTER TABLE ONLY public.cloud_resource_policy_coverage
    ADD CONSTRAINT cloud_resource_policy_coverage_pkey PRIMARY KEY (workspace_id, scan_run_id, resource_form, region);

ALTER TABLE ONLY public.cloud_resource_policy_observation
    ADD CONSTRAINT cloud_resource_policy_observation_pkey PRIMARY KEY (workspace_id, scan_run_id, resource_arn);

CREATE INDEX idx_cloud_rpo_scan_form ON public.cloud_resource_policy_observation USING btree (workspace_id, scan_run_id, resource_form);

CREATE TRIGGER cloud_policy_document_immutable BEFORE UPDATE ON public.cloud_policy_document FOR EACH ROW EXECUTE FUNCTION public.authsec_row_immutable();

CREATE TRIGGER cloud_policy_document_insert BEFORE INSERT ON public.cloud_policy_document FOR EACH ROW EXECUTE FUNCTION public.authsec_document_insert_check();

CREATE TRIGGER cloud_rpc_immutable BEFORE UPDATE ON public.cloud_resource_policy_coverage FOR EACH ROW EXECUTE FUNCTION public.authsec_row_immutable();

CREATE TRIGGER cloud_rpo_immutable BEFORE UPDATE ON public.cloud_resource_policy_observation FOR EACH ROW EXECUTE FUNCTION public.authsec_row_immutable();

ALTER TABLE ONLY public.cloud_policy_document
    ADD CONSTRAINT cloud_policy_document_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.cloud_resource_policy_coverage
    ADD CONSTRAINT cloud_resource_policy_coverage_workspace_id_connector_id_fkey FOREIGN KEY (workspace_id, connector_id) REFERENCES public.cloud_connector(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.cloud_resource_policy_coverage
    ADD CONSTRAINT cloud_resource_policy_coverage_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.cloud_resource_policy_coverage
    ADD CONSTRAINT cloud_resource_policy_coverage_workspace_id_scan_run_id_fkey FOREIGN KEY (workspace_id, scan_run_id) REFERENCES public.cloud_scan_run(workspace_id, id) ON DELETE CASCADE;

ALTER TABLE ONLY public.cloud_resource_policy_observation
    ADD CONSTRAINT cloud_resource_policy_observa_workspace_id_scan_run_id_res_fkey FOREIGN KEY (workspace_id, scan_run_id, resource_form, region) REFERENCES public.cloud_resource_policy_coverage(workspace_id, scan_run_id, resource_form, region) ON DELETE CASCADE;

ALTER TABLE ONLY public.cloud_resource_policy_observation
    ADD CONSTRAINT cloud_resource_policy_observati_workspace_id_document_hash_fkey FOREIGN KEY (workspace_id, document_hash) REFERENCES public.cloud_policy_document(workspace_id, document_hash);

ALTER TABLE ONLY public.cloud_resource_policy_observation
    ADD CONSTRAINT cloud_resource_policy_observation_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

-- 059_tidy_eval_pruned: which revisions' findings were pruned (§2.5).
CREATE TABLE public.iga_gov_evaluation_pruned (
    workspace_id uuid NOT NULL,
    rev bigint NOT NULL,
    pruned_at timestamp with time zone DEFAULT now() NOT NULL
);

ALTER TABLE ONLY public.iga_gov_evaluation_pruned
    ADD CONSTRAINT iga_gov_evaluation_pruned_pkey PRIMARY KEY (workspace_id, rev);

ALTER TABLE ONLY public.iga_gov_evaluation_pruned
    ADD CONSTRAINT iga_gov_evaluation_pruned_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.iga_gov_evaluation_pruned
    ADD CONSTRAINT iga_gov_evaluation_pruned_workspace_id_rev_fkey FOREIGN KEY (workspace_id, rev) REFERENCES public.iga_gov_evaluation(workspace_id, rev) ON DELETE CASCADE;

-- 060_r1b_action_evidence: R1b action-level evidence (§12.1); the
-- unused_action finding kind is in iga_gov_finding_kind_check above.
CREATE TABLE IF NOT EXISTS public.iga_gov_action_evidence (
  workspace_id         uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  rev                  bigint NOT NULL,
  identity_account_id  uuid NOT NULL,
  role_id              text NOT NULL,
  service              text NOT NULL,
  action               text NOT NULL,
  action_key           text NOT NULL,
  state                text NOT NULL CHECK (state IN ('collected','not_collected')),
  outcome              text NOT NULL CHECK (outcome IN ('observed','no_event','not_enough_history',
                         'not_observable','unreviewed','not_collected')),
  reason               text NOT NULL DEFAULT '',
  last_event_at        timestamptz,
  event_count          integer NOT NULL DEFAULT 0 CHECK (event_count >= 0),
  coverage_start       timestamptz,
  covered_until        timestamptz,
  window_start         timestamptz,
  qualified_days       integer NOT NULL DEFAULT 0 CHECK (qualified_days >= 0),
  grant_observed_since timestamptz,
  grant_age_basis      text NOT NULL CHECK (grant_age_basis IN ('observed_since_change','predates_observation','unknown')),
  data_event           boolean NOT NULL DEFAULT false,
  scan_run_id          uuid,
  catalog              text NOT NULL,
  PRIMARY KEY (workspace_id, rev, identity_account_id, action_key),
  CONSTRAINT iga_gov_xe_key_chk CHECK (action_key = lower(action)),
  CONSTRAINT iga_gov_xe_state_chk CHECK ((state = 'not_collected') = (outcome = 'not_collected')),
  CONSTRAINT iga_gov_xe_collected_chk CHECK (state = 'not_collected' OR (covered_until IS NOT NULL AND window_start IS NOT NULL)),
  FOREIGN KEY (workspace_id, scan_run_id) REFERENCES public.cloud_scan_run (workspace_id, id),
  FOREIGN KEY (workspace_id, rev) REFERENCES public.iga_gov_evaluation (workspace_id, rev) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id, identity_account_id) REFERENCES public.iga_identity_accounts (workspace_id, id) ON DELETE CASCADE
);

DROP TRIGGER IF EXISTS iga_gov_action_evidence_frozen ON public.iga_gov_action_evidence;
CREATE TRIGGER iga_gov_action_evidence_frozen BEFORE INSERT OR UPDATE ON public.iga_gov_action_evidence
  FOR EACH ROW EXECUTE FUNCTION public.iga_gov_evaluation_rows_frozen();

-- 061_r2_time_bound_access: R2 temporary grants and session revocations
-- (§12.3); the R2 job kinds, the direct Lambda split in iga_gov_plan_kind_chk
-- and the R2 notification subjects are in the CHECKs above, and the
-- governance:grant permission is seeded after 055's governance:* rows.
CREATE TABLE IF NOT EXISTS public.iga_gov_temp_grant (
  id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id          uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  -- The role's AWS connector and identity incarnation (§2.2). No FK to
  -- iga_identity_accounts: a grant is an audit record that outlives the row.
  connector_id          uuid NOT NULL,
  identity_account_id   uuid NOT NULL,
  account_id            text NOT NULL CHECK (account_id ~ '^[0-9]{12}$'),
  role_id               text NOT NULL,
  role_arn              text NOT NULL,
  -- Exactly what the request names (DECISION R2-9): literal actions,
  -- resources as ARNs or "*"; the escalation-catalog patterns they reach and
  -- the requester's acknowledgement of them.
  actions               jsonb NOT NULL CHECK (jsonb_typeof(actions) = 'array' AND jsonb_array_length(actions) BETWEEN 1 AND 50),
  resources             jsonb NOT NULL CHECK (jsonb_typeof(resources) = 'array' AND jsonb_array_length(resources) BETWEEN 1 AND 20),
  escalations           jsonb NOT NULL DEFAULT '[]'::jsonb,
  escalation_ack        text NOT NULL DEFAULT '',
  reason                text NOT NULL CHECK (reason <> ''),
  expires_at            timestamptz NOT NULL,
  policy_name           text NOT NULL,
  policy_arn            text NOT NULL,
  document_hash         text NOT NULL,
  -- request_hash binds the approval (role, actions, resources, expiry,
  -- document); request_key is "the same request for the same role" for the
  -- one-live-grant index.
  request_hash          text NOT NULL,
  request_key           text NOT NULL,
  state                 text NOT NULL DEFAULT 'requested' CHECK (state IN ('requested','rejected','cancelled','approved',
                          'deploying','active','expiring','expired','revoked','failed','outcome_unknown')),
  state_reason          text NOT NULL DEFAULT '',
  requested_by          uuid NOT NULL REFERENCES public.users(id),
  decided_by            uuid REFERENCES public.users(id),
  decided_at            timestamptz,
  decision_reason       text NOT NULL DEFAULT '',
  approved_request_hash text,
  ended_by              uuid REFERENCES public.users(id),
  end_reason            text NOT NULL DEFAULT '',
  deployed_at           timestamptz,
  verified_at           timestamptz,
  ended_at              timestamptz,
  last_readback_at      timestamptz,
  drift                 text NOT NULL DEFAULT '',
  -- Write-ahead marker of the one AWS write in flight (§8.1's idea for R2):
  -- set, fenced, immediately before the call; cleared with its answer. A
  -- marker found by a later run means "may have been sent": the run waits
  -- until settle_after and recognises the op from a fresh read.
  pending_op            text NOT NULL DEFAULT '',
  pending_op_at         timestamptz,
  settle_after          timestamptz,
  ops                   jsonb NOT NULL DEFAULT '[]'::jsonb,
  created_at            timestamptz NOT NULL DEFAULT now(),
  updated_at            timestamptz NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, id),
  -- Separation of duties (§2.10): the approver is never the requester.
  CONSTRAINT iga_gov_tg_sod_chk CHECK (decided_by IS NULL OR decided_by <> requested_by),
  -- Undecided exactly while requested or cancelled; everything past approval
  -- carries the approved request hash, equal to the request's.
  CONSTRAINT iga_gov_tg_decided_chk CHECK (
    ((state IN ('requested','cancelled')) = (decided_by IS NULL))
    AND (state IN ('requested','cancelled','rejected') OR approved_request_hash = request_hash)),
  -- DECISION R2-10: 15 minutes .. 30 days (plus slack for the request's own clock).
  CONSTRAINT iga_gov_tg_window_chk CHECK (expires_at > created_at AND expires_at <= created_at + interval '31 days'),
  FOREIGN KEY (workspace_id, document_hash) REFERENCES public.iga_gov_document (workspace_id, document_hash)
);
-- One live temporary grant per (role, request) (§12.3).
CREATE UNIQUE INDEX IF NOT EXISTS uq_iga_gov_temp_grant_live
  ON public.iga_gov_temp_grant (workspace_id, account_id, role_id, request_key)
  WHERE state IN ('requested','approved','deploying','active','expiring','outcome_unknown');
CREATE INDEX IF NOT EXISTS idx_iga_gov_temp_grant_due ON public.iga_gov_temp_grant (state, expires_at);

CREATE TABLE IF NOT EXISTS public.iga_gov_session_revocation (
  id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id          uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  connector_id          uuid NOT NULL,
  identity_account_id   uuid NOT NULL,
  account_id            text NOT NULL CHECK (account_id ~ '^[0-9]{12}$'),
  role_id               text NOT NULL,
  role_arn              text NOT NULL,
  reason                text NOT NULL CHECK (reason <> ''),
  -- governance:emergency: decided by the requester at request time,
  -- always notified (DECISION R2-12).
  emergency             boolean NOT NULL DEFAULT false,
  -- The cutoff is fixed at approval (DECISION R2-12); the deny is removed
  -- automatically at remove_after.
  keep_hours            integer NOT NULL DEFAULT 13 CHECK (keep_hours BETWEEN 13 AND 168),
  issued_before         timestamptz,
  remove_after          timestamptz,
  policy_name           text NOT NULL,
  policy_arn            text NOT NULL,
  document_hash         text,
  request_hash          text NOT NULL,
  state                 text NOT NULL DEFAULT 'requested' CHECK (state IN ('requested','rejected','cancelled','approved',
                          'deploying','active','removing','removed','failed','outcome_unknown')),
  state_reason          text NOT NULL DEFAULT '',
  requested_by          uuid NOT NULL REFERENCES public.users(id),
  decided_by            uuid REFERENCES public.users(id),
  decided_at            timestamptz,
  decision_reason       text NOT NULL DEFAULT '',
  approved_request_hash text,
  ended_by              uuid REFERENCES public.users(id),
  end_reason            text NOT NULL DEFAULT '',
  deployed_at           timestamptz,
  verified_at           timestamptz,
  ended_at              timestamptz,
  last_readback_at      timestamptz,
  drift                 text NOT NULL DEFAULT '',
  pending_op            text NOT NULL DEFAULT '',
  pending_op_at         timestamptz,
  settle_after          timestamptz,
  ops                   jsonb NOT NULL DEFAULT '[]'::jsonb,
  created_at            timestamptz NOT NULL DEFAULT now(),
  updated_at            timestamptz NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, id),
  -- Separation of duties, except the audited emergency path.
  CONSTRAINT iga_gov_sr_sod_chk CHECK (emergency OR decided_by IS NULL OR decided_by <> requested_by),
  CONSTRAINT iga_gov_sr_decided_chk CHECK (
    ((state IN ('requested','cancelled')) = (decided_by IS NULL))
    AND (state IN ('requested','cancelled','rejected')
         OR (approved_request_hash = request_hash AND issued_before IS NOT NULL
             AND document_hash IS NOT NULL AND remove_after IS NOT NULL))),
  -- The deny stays at least the longest session lifetime (12 h) + 1 h.
  CONSTRAINT iga_gov_sr_window_chk CHECK (remove_after IS NULL
    OR (issued_before IS NOT NULL AND remove_after >= issued_before + interval '13 hours')),
  FOREIGN KEY (workspace_id, document_hash) REFERENCES public.iga_gov_document (workspace_id, document_hash)
);
-- One live session revocation per role.
CREATE UNIQUE INDEX IF NOT EXISTS uq_iga_gov_session_revocation_live
  ON public.iga_gov_session_revocation (workspace_id, account_id, role_id)
  WHERE state IN ('requested','approved','deploying','active','removing','outcome_unknown');
CREATE INDEX IF NOT EXISTS idx_iga_gov_session_revocation_due ON public.iga_gov_session_revocation (state, remove_after);

-- 062_r3_runtime_controls: R3 agent runtime controls (§12.4): runtime policy
-- versions, settings, decisions, holds, session budgets, routing proofs,
-- AgentCore pushes and brokered sessions. Row-level security comes from the
-- loop below (every workspace_id table).
CREATE TABLE IF NOT EXISTS iga_gov_runtime_version (
  id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id         uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  policy_id            uuid NOT NULL,
  version_no           int  NOT NULL CHECK (version_no > 0),
  intent               jsonb NOT NULL,
  intent_hash          text NOT NULL CHECK (intent_hash ~ '^sha256:[0-9a-f]{64}$'),
  status               text NOT NULL DEFAULT 'in_review' CHECK (status IN ('in_review','approved','superseded','withdrawn','rejected')),
  created_by           uuid NOT NULL REFERENCES public.users(id),
  created_at           timestamptz NOT NULL DEFAULT now(),
  decided_by           uuid REFERENCES public.users(id),
  decided_at           timestamptz,
  decision_reason      text NOT NULL DEFAULT '',
  approved_intent_hash text,
  status_changed_at    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, id),
  UNIQUE (workspace_id, id, policy_id),
  UNIQUE (policy_id, version_no),
  FOREIGN KEY (workspace_id, policy_id) REFERENCES iga_gov_policy (workspace_id, id) ON DELETE CASCADE,
  -- Separation of duties (§2.10): the approver is never the author.
  CONSTRAINT iga_gov_rtv_sod_chk CHECK (decided_by IS NULL OR decided_by <> created_by),
  -- Undecided exactly while in review or withdrawn; an approved (or later
  -- superseded) version carries the approved hash, equal to its own.
  CONSTRAINT iga_gov_rtv_decided_chk CHECK (
    ((status IN ('in_review','withdrawn')) = (decided_by IS NULL))
    AND (status NOT IN ('approved','superseded') OR approved_intent_hash = intent_hash))
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_iga_gov_runtime_version_one_approved
  ON iga_gov_runtime_version (policy_id) WHERE status = 'approved';
CREATE UNIQUE INDEX IF NOT EXISTS uq_iga_gov_runtime_version_one_review
  ON iga_gov_runtime_version (policy_id) WHERE status = 'in_review';

CREATE OR REPLACE FUNCTION iga_gov_runtime_version_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.intent IS DISTINCT FROM OLD.intent OR NEW.intent_hash IS DISTINCT FROM OLD.intent_hash
     OR NEW.policy_id IS DISTINCT FROM OLD.policy_id OR NEW.version_no IS DISTINCT FROM OLD.version_no
     OR NEW.created_by IS DISTINCT FROM OLD.created_by OR NEW.workspace_id IS DISTINCT FROM OLD.workspace_id THEN
    RAISE EXCEPTION 'iga_gov_runtime_version % is immutable; create a new version', OLD.id;
  END IF;
  RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS iga_gov_runtime_version_immutable ON iga_gov_runtime_version;
CREATE TRIGGER iga_gov_runtime_version_immutable BEFORE UPDATE ON iga_gov_runtime_version
  FOR EACH ROW EXECUTE FUNCTION iga_gov_runtime_version_immutable();

CREATE TABLE IF NOT EXISTS iga_gov_runtime_settings (
  workspace_id           uuid PRIMARY KEY REFERENCES public.workspaces(id) ON DELETE CASCADE,
  -- R-11: digest_only keeps no argument values at all; redacted keeps them
  -- with the workspace's redact_keys replaced and long strings truncated.
  argument_retention     text NOT NULL DEFAULT 'digest_only' CHECK (argument_retention IN ('digest_only','redacted')),
  redact_keys            jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(redact_keys) = 'array' AND jsonb_array_length(redact_keys) <= 100),
  retention_days         int NOT NULL DEFAULT 30 CHECK (retention_days BETWEEN 1 AND 400),
  -- R-05: how long a PEP may rely on an allow (it is single-use regardless).
  decision_ttl_seconds   int NOT NULL DEFAULT 60 CHECK (decision_ttl_seconds BETWEEN 5 AND 300),
  hold_timeout_minutes   int NOT NULL DEFAULT 60 CHECK (hold_timeout_minutes BETWEEN 1 AND 10080),
  approval_valid_minutes int NOT NULL DEFAULT 15 CHECK (approval_valid_minutes BETWEEN 1 AND 1440),
  updated_by             uuid REFERENCES public.users(id),
  updated_at             timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS iga_gov_runtime_decision (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id        uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  -- The runtime policy version that decided; NULL only for a default deny
  -- (no approved policy governs the agent).
  policy_id           uuid,
  version_id          uuid,
  intent_hash         text,
  -- R-02: the authenticated workload (from the verified credential only)
  -- and the initiating human. No FK on the human: a decision is an audit
  -- record that outlives the user row.
  agent_ref           text NOT NULL CHECK (agent_ref <> ''),
  agent_client_id     text NOT NULL DEFAULT '',
  human_user_id       uuid,
  credential_kind     text NOT NULL CHECK (credential_kind IN ('delegated_jwt_svid')),
  tool                text NOT NULL CHECK (tool <> ''),
  action              text NOT NULL DEFAULT '',
  target              text NOT NULL DEFAULT '',
  args_digest         text NOT NULL CHECK (args_digest ~ '^sha256:[0-9a-f]{64}$'),
  context_digest      text NOT NULL,
  -- Only the allow-listed context keys (R-11); never a prompt.
  context             jsonb NOT NULL DEFAULT '{}'::jsonb,
  -- Present only while the workspace retains redacted arguments, and pruned
  -- after retention_days.
  args_redacted       jsonb,
  session_key         text NOT NULL DEFAULT '',
  idempotency_key     text NOT NULL CHECK (idempotency_key <> '' AND length(idempotency_key) <= 200),
  decision            text NOT NULL CHECK (decision IN ('allow','deny','hold')),
  reason_code         text NOT NULL CHECK (reason_code <> ''),
  reasons             jsonb NOT NULL DEFAULT '[]'::jsonb,
  -- The hold whose approval this allow carries (a resume).
  approval_ref        uuid,
  binding_hash        text NOT NULL,
  -- sha256 of the single-use decision token; allow only.
  token_hash          text,
  expires_at          timestamptz NOT NULL,
  consumed_at         timestamptz,
  consumed_by         text CHECK (consumed_by IN ('redeem','broker')),
  -- R-07: what the agent reports happened, apart from what AuthSec decided.
  tool_outcome        text CHECK (tool_outcome IN ('succeeded','failed','not_executed','unknown')),
  aws_outcome         jsonb,
  actual_cost         bigint CHECK (actual_cost >= 0),
  outcome_source      text CHECK (outcome_source IN ('agent_reported')),
  outcome_reported_at timestamptz,
  created_at          timestamptz NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, id),
  CONSTRAINT iga_gov_rtd_allow_chk CHECK ((decision = 'allow') = (token_hash IS NOT NULL)),
  CONSTRAINT iga_gov_rtd_consume_chk CHECK ((consumed_at IS NULL) = (consumed_by IS NULL) AND (consumed_at IS NULL OR decision = 'allow')),
  CONSTRAINT iga_gov_rtd_outcome_chk CHECK ((tool_outcome IS NULL) = (outcome_reported_at IS NULL) AND (tool_outcome IS NULL OR decision = 'allow')),
  CONSTRAINT iga_gov_rtd_policy_chk CHECK ((policy_id IS NULL) = (version_id IS NULL) AND (decision = 'deny' OR version_id IS NOT NULL))
);
-- Idempotency: one first decision per (agent, key); one resume per approval
-- (an approved operation executes at most once, R-06).
CREATE UNIQUE INDEX IF NOT EXISTS uq_iga_gov_runtime_decision_idem
  ON iga_gov_runtime_decision (workspace_id, agent_ref, idempotency_key) WHERE approval_ref IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_iga_gov_runtime_decision_resume
  ON iga_gov_runtime_decision (workspace_id, approval_ref) WHERE approval_ref IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_iga_gov_runtime_decision_ws_created
  ON iga_gov_runtime_decision (workspace_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_iga_gov_runtime_decision_due
  ON iga_gov_runtime_decision (expires_at) WHERE decision = 'allow' AND tool_outcome IS NULL;

-- The binding (R-03) never changes after insert; consumption happens once;
-- an outcome is reported once (an 'unknown' may be settled once more);
-- retained arguments may only be pruned.
CREATE OR REPLACE FUNCTION iga_gov_runtime_decision_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.workspace_id IS DISTINCT FROM OLD.workspace_id OR NEW.policy_id IS DISTINCT FROM OLD.policy_id
     OR NEW.version_id IS DISTINCT FROM OLD.version_id OR NEW.intent_hash IS DISTINCT FROM OLD.intent_hash
     OR NEW.agent_ref IS DISTINCT FROM OLD.agent_ref OR NEW.agent_client_id IS DISTINCT FROM OLD.agent_client_id
     OR NEW.human_user_id IS DISTINCT FROM OLD.human_user_id OR NEW.tool IS DISTINCT FROM OLD.tool
     OR NEW.action IS DISTINCT FROM OLD.action OR NEW.target IS DISTINCT FROM OLD.target
     OR NEW.args_digest IS DISTINCT FROM OLD.args_digest OR NEW.context_digest IS DISTINCT FROM OLD.context_digest
     OR NEW.session_key IS DISTINCT FROM OLD.session_key OR NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key
     OR NEW.decision IS DISTINCT FROM OLD.decision OR NEW.reason_code IS DISTINCT FROM OLD.reason_code
     OR NEW.approval_ref IS DISTINCT FROM OLD.approval_ref OR NEW.binding_hash IS DISTINCT FROM OLD.binding_hash
     OR NEW.token_hash IS DISTINCT FROM OLD.token_hash OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
     OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
    RAISE EXCEPTION 'iga_gov_runtime_decision % binds its arguments, policy version, approval and expiry; it cannot change', OLD.id;
  END IF;
  IF OLD.consumed_at IS NOT NULL AND (NEW.consumed_at IS DISTINCT FROM OLD.consumed_at OR NEW.consumed_by IS DISTINCT FROM OLD.consumed_by) THEN
    RAISE EXCEPTION 'iga_gov_runtime_decision % was already consumed', OLD.id;
  END IF;
  IF OLD.tool_outcome IS NOT NULL AND OLD.tool_outcome <> 'unknown'
     AND (NEW.tool_outcome IS DISTINCT FROM OLD.tool_outcome OR NEW.aws_outcome IS DISTINCT FROM OLD.aws_outcome
          OR NEW.actual_cost IS DISTINCT FROM OLD.actual_cost) THEN
    RAISE EXCEPTION 'iga_gov_runtime_decision % already has its outcome', OLD.id;
  END IF;
  IF NEW.args_redacted IS NOT NULL AND NEW.args_redacted IS DISTINCT FROM OLD.args_redacted THEN
    RAISE EXCEPTION 'iga_gov_runtime_decision % retained arguments can only be pruned', OLD.id;
  END IF;
  RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS iga_gov_runtime_decision_guard ON iga_gov_runtime_decision;
CREATE TRIGGER iga_gov_runtime_decision_guard BEFORE UPDATE ON iga_gov_runtime_decision
  FOR EACH ROW EXECUTE FUNCTION iga_gov_runtime_decision_guard();

CREATE TABLE IF NOT EXISTS iga_gov_runtime_hold (
  id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id         uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  -- The 'hold' decision this row keeps durable.
  decision_id          uuid NOT NULL,
  policy_id            uuid NOT NULL,
  version_id           uuid NOT NULL,
  agent_ref            text NOT NULL,
  human_user_id        uuid NOT NULL,
  tool                 text NOT NULL,
  action               text NOT NULL DEFAULT '',
  target               text NOT NULL DEFAULT '',
  args_digest          text NOT NULL CHECK (args_digest ~ '^sha256:[0-9a-f]{64}$'),
  idempotency_key      text NOT NULL,
  reason               text NOT NULL DEFAULT '',
  state                text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','approved','rejected','expired','cancelled','resumed')),
  expires_at           timestamptz NOT NULL,
  decided_by           uuid REFERENCES public.users(id),
  decided_at           timestamptz,
  decision_reason      text NOT NULL DEFAULT '',
  approval_valid_until timestamptz,
  resumed_decision_id  uuid,
  resumed_at           timestamptz,
  created_at           timestamptz NOT NULL DEFAULT now(),
  updated_at           timestamptz NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, id),
  FOREIGN KEY (workspace_id, decision_id) REFERENCES iga_gov_runtime_decision (workspace_id, id),
  -- Separation of duties: the human who initiated the operation never
  -- approves it.
  CONSTRAINT iga_gov_rth_sod_chk CHECK (decided_by IS NULL OR decided_by <> human_user_id),
  CONSTRAINT iga_gov_rth_decided_chk CHECK (
    (state NOT IN ('pending','cancelled') OR decided_by IS NULL)
    AND (state NOT IN ('approved','rejected','resumed') OR decided_by IS NOT NULL)
    AND (state NOT IN ('approved','resumed') OR approval_valid_until IS NOT NULL)),
  CONSTRAINT iga_gov_rth_resumed_chk CHECK ((state = 'resumed') = (resumed_decision_id IS NOT NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_iga_gov_runtime_hold_decision ON iga_gov_runtime_hold (workspace_id, decision_id);
CREATE INDEX IF NOT EXISTS idx_iga_gov_runtime_hold_due ON iga_gov_runtime_hold (state, expires_at);

CREATE TABLE IF NOT EXISTS iga_gov_runtime_budget (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id   uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  policy_id      uuid NOT NULL,
  -- The version whose limit opened this ledger (a later version applies to
  -- new sessions only, DECISION R3-14).
  version_id     uuid NOT NULL,
  agent_ref      text NOT NULL,
  session_key    text NOT NULL CHECK (session_key <> ''),
  budget_key     text NOT NULL CHECK (budget_key <> ''),
  unit           text NOT NULL CHECK (unit IN ('calls','cost')),
  limit_amount   bigint NOT NULL CHECK (limit_amount > 0),
  reserved       bigint NOT NULL DEFAULT 0 CHECK (reserved >= 0),
  spent          bigint NOT NULL DEFAULT 0 CHECK (spent >= 0),
  window_ends_at timestamptz NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, id),
  UNIQUE (workspace_id, policy_id, agent_ref, session_key, budget_key),
  FOREIGN KEY (workspace_id, policy_id) REFERENCES iga_gov_policy (workspace_id, id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS iga_gov_runtime_budget_entry (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id    uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  budget_id       uuid NOT NULL,
  decision_id     uuid NOT NULL,
  reserved_amount bigint NOT NULL CHECK (reserved_amount > 0),
  settled_amount  bigint CHECK (settled_amount >= 0),
  overrun         bigint NOT NULL DEFAULT 0 CHECK (overrun >= 0),
  state           text NOT NULL DEFAULT 'reserved' CHECK (state IN ('reserved','settled','released')),
  created_at      timestamptz NOT NULL DEFAULT now(),
  settled_at      timestamptz,
  UNIQUE (workspace_id, id),
  UNIQUE (budget_id, decision_id),
  FOREIGN KEY (workspace_id, budget_id) REFERENCES iga_gov_runtime_budget (workspace_id, id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id, decision_id) REFERENCES iga_gov_runtime_decision (workspace_id, id),
  CONSTRAINT iga_gov_rtbe_state_chk CHECK ((state = 'reserved') = (settled_at IS NULL)
    AND (state <> 'settled' OR settled_amount IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS idx_iga_gov_runtime_budget_entry_open ON iga_gov_runtime_budget_entry (state, created_at) WHERE state = 'reserved';

CREATE TABLE IF NOT EXISTS iga_gov_runtime_routing_proof (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id  uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  gateway_arn   text NOT NULL CHECK (gateway_arn ~ '^arn:aws[a-z-]*:bedrock-agentcore:[a-z0-9-]+:[0-9]{12}:gateway/.+'),
  account_id    text NOT NULL CHECK (account_id ~ '^[0-9]{12}$'),
  method        text NOT NULL CHECK (method IN ('lab_probe','network_isolation','customer_attestation')),
  statement     text NOT NULL CHECK (statement <> ''),
  evidence      jsonb NOT NULL CHECK (jsonb_typeof(evidence) = 'object'),
  evidence_hash text NOT NULL,
  recorded_by   uuid NOT NULL REFERENCES public.users(id),
  recorded_at   timestamptz NOT NULL DEFAULT now(),
  valid_until   timestamptz NOT NULL,
  revoked_at    timestamptz,
  revoked_by    uuid REFERENCES public.users(id),
  revoke_reason text NOT NULL DEFAULT '',
  UNIQUE (workspace_id, id),
  CONSTRAINT iga_gov_rtrp_window_chk CHECK (valid_until > recorded_at AND valid_until <= recorded_at + interval '91 days'),
  CONSTRAINT iga_gov_rtrp_revoked_chk CHECK ((revoked_at IS NULL) = (revoked_by IS NULL))
);
CREATE INDEX IF NOT EXISTS idx_iga_gov_runtime_routing_proof_gw ON iga_gov_runtime_routing_proof (workspace_id, gateway_arn);

CREATE TABLE IF NOT EXISTS iga_gov_runtime_agentcore_push (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id     uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  policy_id        uuid NOT NULL,
  version_id       uuid NOT NULL,
  gateway_arn      text NOT NULL,
  policy_engine_id text NOT NULL CHECK (policy_engine_id <> ''),
  cedar            jsonb NOT NULL CHECK (jsonb_typeof(cedar) = 'array'),
  cedar_hash       text NOT NULL,
  state            text NOT NULL CHECK (state IN ('pushed','failed','readback_match','readback_mismatch')),
  remote           jsonb NOT NULL DEFAULT '[]'::jsonb,
  gateway_mode     text NOT NULL DEFAULT '',
  error            text NOT NULL DEFAULT '',
  pushed_by        uuid NOT NULL REFERENCES public.users(id),
  created_at       timestamptz NOT NULL DEFAULT now(),
  readback_at      timestamptz,
  UNIQUE (workspace_id, id),
  FOREIGN KEY (workspace_id, version_id, policy_id) REFERENCES iga_gov_runtime_version (workspace_id, id, policy_id)
);
CREATE INDEX IF NOT EXISTS idx_iga_gov_runtime_agentcore_push_gw ON iga_gov_runtime_agentcore_push (workspace_id, gateway_arn, created_at DESC);

CREATE TABLE IF NOT EXISTS iga_gov_runtime_broker_role (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id        uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  connector_id        uuid NOT NULL,
  account_id          text NOT NULL CHECK (account_id ~ '^[0-9]{12}$'),
  role_arn            text NOT NULL CHECK (role_arn ~ '^arn:aws[a-z-]*:iam::[0-9]{12}:role/.+'),
  max_session_seconds int NOT NULL DEFAULT 900 CHECK (max_session_seconds BETWEEN 900 AND 3600),
  state               text NOT NULL DEFAULT 'active' CHECK (state IN ('active','disabled')),
  created_by          uuid NOT NULL REFERENCES public.users(id),
  created_at          timestamptz NOT NULL DEFAULT now(),
  disabled_by         uuid REFERENCES public.users(id),
  disabled_at         timestamptz,
  updated_at          timestamptz NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, id),
  FOREIGN KEY (workspace_id, connector_id) REFERENCES cloud_connector (workspace_id, id),
  CONSTRAINT iga_gov_rtbr_disabled_chk CHECK ((state = 'disabled') = (disabled_at IS NOT NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_iga_gov_runtime_broker_role_live
  ON iga_gov_runtime_broker_role (workspace_id, role_arn) WHERE state = 'active';

CREATE TABLE IF NOT EXISTS iga_gov_runtime_broker_session (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id        uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  broker_role_id      uuid NOT NULL,
  decision_id         uuid NOT NULL,
  agent_ref           text NOT NULL,
  human_user_id       uuid NOT NULL,
  role_arn            text NOT NULL,
  session_name        text NOT NULL,
  source_identity     text NOT NULL,
  session_policy_hash text NOT NULL,
  session_tags        jsonb NOT NULL,
  duration_seconds    int NOT NULL CHECK (duration_seconds BETWEEN 900 AND 3600),
  -- Written ahead of the STS call ('requested'), then 'issued' or 'failed'.
  -- Credentials are returned once and never stored.
  state               text NOT NULL DEFAULT 'requested' CHECK (state IN ('requested','issued','failed')),
  assumed_role_arn    text NOT NULL DEFAULT '',
  expires_at          timestamptz,
  error               text NOT NULL DEFAULT '',
  created_at          timestamptz NOT NULL DEFAULT now(),
  updated_at          timestamptz NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, id),
  -- One brokered session per allow decision.
  UNIQUE (workspace_id, decision_id),
  FOREIGN KEY (workspace_id, broker_role_id) REFERENCES iga_gov_runtime_broker_role (workspace_id, id),
  FOREIGN KEY (workspace_id, decision_id) REFERENCES iga_gov_runtime_decision (workspace_id, id)
);


-- 137_access_policies: access policies (decision 2026-10-13): immutable
-- access-policy versions, and iga_gov_temp_grant's effect / policy / version /
-- starts_at with its CHECKs widened for access-policy rows. Row-level
-- security comes from the loop below (every workspace_id table).
CREATE TABLE IF NOT EXISTS iga_gov_access_policy_version (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  policy_id    uuid NOT NULL,
  version_no   int  NOT NULL CHECK (version_no > 0),
  intent       jsonb NOT NULL,
  intent_hash  text NOT NULL CHECK (intent_hash ~ '^sha256:[0-9a-f]{64}$'),
  status       text NOT NULL DEFAULT 'applied' CHECK (status IN ('applied','superseded')),
  created_by   uuid NOT NULL REFERENCES users(id),
  created_at   timestamptz NOT NULL DEFAULT now(),
  status_changed_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, id),
  UNIQUE (workspace_id, id, policy_id),
  UNIQUE (policy_id, version_no),
  FOREIGN KEY (workspace_id, policy_id) REFERENCES iga_gov_policy (workspace_id, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_iga_gov_access_policy_version_applied
  ON iga_gov_access_policy_version (policy_id) WHERE status = 'applied';

-- A version never changes, except applied -> superseded.
CREATE OR REPLACE FUNCTION iga_gov_access_policy_version_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.id = OLD.id AND NEW.workspace_id = OLD.workspace_id AND NEW.policy_id = OLD.policy_id
     AND NEW.version_no = OLD.version_no AND NEW.intent = OLD.intent AND NEW.intent_hash = OLD.intent_hash
     AND NEW.created_by = OLD.created_by AND NEW.created_at = OLD.created_at
     AND (NEW.status = OLD.status OR (OLD.status = 'applied' AND NEW.status = 'superseded')) THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'iga_gov_access_policy_version % is immutable; create a new version', OLD.id;
END $$;
DROP TRIGGER IF EXISTS iga_gov_access_policy_version_immutable ON iga_gov_access_policy_version;
CREATE TRIGGER iga_gov_access_policy_version_immutable BEFORE UPDATE ON iga_gov_access_policy_version
  FOR EACH ROW EXECUTE FUNCTION iga_gov_access_policy_version_immutable();

ALTER TABLE iga_gov_temp_grant ADD COLUMN IF NOT EXISTS effect     text NOT NULL DEFAULT 'allow';
ALTER TABLE iga_gov_temp_grant ADD COLUMN IF NOT EXISTS policy_id  uuid;
ALTER TABLE iga_gov_temp_grant ADD COLUMN IF NOT EXISTS version_id uuid;
ALTER TABLE iga_gov_temp_grant ADD COLUMN IF NOT EXISTS starts_at  timestamptz;

ALTER TABLE iga_gov_temp_grant DROP CONSTRAINT IF EXISTS iga_gov_tg_effect_chk;
ALTER TABLE iga_gov_temp_grant ADD CONSTRAINT iga_gov_tg_effect_chk CHECK (effect IN ('allow','deny'));
-- An access-policy row names both its policy and version; a deny, a start
-- time or a decided-by-requester row is an access-policy row.
ALTER TABLE iga_gov_temp_grant DROP CONSTRAINT IF EXISTS iga_gov_tg_access_chk;
ALTER TABLE iga_gov_temp_grant ADD CONSTRAINT iga_gov_tg_access_chk CHECK (
  ((policy_id IS NULL) = (version_id IS NULL))
  AND (policy_id IS NOT NULL OR (effect = 'allow' AND starts_at IS NULL))
  AND (starts_at IS NULL OR starts_at < expires_at));
ALTER TABLE iga_gov_temp_grant DROP CONSTRAINT IF EXISTS iga_gov_tg_version_fk;
ALTER TABLE iga_gov_temp_grant ADD CONSTRAINT iga_gov_tg_version_fk
  FOREIGN KEY (workspace_id, version_id, policy_id) REFERENCES iga_gov_access_policy_version (workspace_id, id, policy_id);

ALTER TABLE iga_gov_temp_grant DROP CONSTRAINT IF EXISTS iga_gov_tg_sod_chk;
ALTER TABLE iga_gov_temp_grant ADD CONSTRAINT iga_gov_tg_sod_chk
  CHECK (decided_by IS NULL OR decided_by <> requested_by OR policy_id IS NOT NULL);
ALTER TABLE iga_gov_temp_grant DROP CONSTRAINT IF EXISTS iga_gov_tg_window_chk;
ALTER TABLE iga_gov_temp_grant ADD CONSTRAINT iga_gov_tg_window_chk CHECK (
  expires_at > created_at
  AND (policy_id IS NOT NULL OR expires_at <= created_at + interval '31 days'));

CREATE INDEX IF NOT EXISTS idx_iga_gov_temp_grant_policy
  ON iga_gov_temp_grant (workspace_id, policy_id, version_id) WHERE policy_id IS NOT NULL;


-- ---------------------------------------------------------------------------
-- login_tickets (043): first-factor proof for the MFA step and the session
-- callbacks. Kept identical to migrations/master/101_login_tickets.sql.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.login_tickets (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    ticket_hash     text NOT NULL UNIQUE,
    realm           text NOT NULL CHECK (realm IN ('admin', 'enduser')),
    workspace_id    uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    user_id         uuid NOT NULL,
    email           text NOT NULL,
    first_factor    text NOT NULL,
    mfa_verified_at timestamptz,
    consumed_at     timestamptz,
    expires_at      timestamptz NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_login_tickets_workspace ON public.login_tickets (workspace_id);
CREATE INDEX IF NOT EXISTS idx_login_tickets_expires ON public.login_tickets (expires_at);

COMMENT ON TABLE public.login_tickets IS
    'Short-lived, single-use proof that an interactive sign-in passed its first '
    'factor; gates the anonymous MFA endpoints and the session-token callbacks. '
    'Stores only a SHA-256 hash of the ticket.';

-- >>> tenancy hardening (045-048)
-- ---------------------------------------------------------------------------
-- Kept identical to migrations/master/045-048, so a fresh bootstrap reaches the
-- same end state as an upgraded database (those migrations then re-run as
-- no-ops). On a fresh database every table is empty: the backfill finds
-- nothing to attribute and the contract adds CHECKs, never trigger guards.
-- ---------------------------------------------------------------------------

-- ============================================================================
-- 045: tenancy expand -- workspace_id on tenant data that had none
--
-- ADR-0001 §6 step 2 (AS-051). Adds a NULLABLE workspace_id to tenant data
-- that carried no workspace at all:
--   services, credentials (WebAuthn), mfa_methods,
--   role_permissions, oauth_scope_permissions, mcp_tool_scope_map,
--   spire_oidc_tokens, spire_policies, spire_policy_rules,
--   spire_policy_subjects, spire_policy_resources, spire_policy_actions,
--   spire_policy_conditions, spire_role_bindings, spire_workloads.
-- spire_audit_logs already has a (text) workspace_id and is not touched.
--
-- mcp_oauth_clients gets NO owner_workspace_id. Its home_workspace_id already
-- records the owning workspace: it is set at creation for workspace-created
-- clients (service accounts, machine access, discovery claims) and stamped
-- once, guarded by "WHERE home_workspace_id IS NULL", on first bind for
-- DCR/CIMD clients (services/oauth_as_service.go BindClientToRS). NULL means
-- a platform client (e.g. the hosted login UI) or a DCR/CIMD client that is
-- not adopted yet; those serve several workspaces by design, and
-- authorization comes from the approved resource_server_client_registrations
-- row in the resource server's workspace. A second column with the same
-- meaning would only drift.
--
-- Also adds:
--   * tenancy_backfill_orphans -- rows 046 cannot attribute are reported
--     here, never guessed and never assigned to a customer workspace;
--   * tenancy_workspace_for_user_ref(uuid) -- the single attribution rule for
--     rows keyed by a legacy user/client id (credentials, mfa_methods,
--     services.created_by);
--   * fill triggers, so rows written by existing code from now on are
--     attributed with the same rule the backfill uses. The join tables take
--     the workspace of their parent; credentials and mfa_methods take the
--     workspace of their user. A supplied workspace_id is never overwritten:
--     if it disagrees with the parent, the composite FKs added in 047 reject
--     the row.
--
-- Additive and idempotent: nullable columns, a new table, functions and
-- triggers. Tables missing on a drifted database are skipped, not failed.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.tenancy_backfill_orphans (
    table_name  text        NOT NULL,
    row_id      text        NOT NULL,
    reason      text        NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (table_name, row_id)
);

COMMENT ON TABLE public.tenancy_backfill_orphans IS
    'Rows the tenancy backfill (046) could not attribute to a workspace. '
    'Resolve each (fix the row or delete it), then re-run '
    'SELECT * FROM public.tenancy_backfill_workspace_ids(); and '
    'scripts/tenancy-validate.sql.';

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'services', 'credentials', 'mfa_methods',
        'role_permissions', 'oauth_scope_permissions', 'mcp_tool_scope_map',
        'spire_oidc_tokens', 'spire_policies', 'spire_policy_rules',
        'spire_policy_subjects', 'spire_policy_resources', 'spire_policy_actions',
        'spire_policy_conditions', 'spire_role_bindings', 'spire_workloads'
    ] LOOP
        IF to_regclass('public.' || t) IS NULL THEN
            RAISE NOTICE 'tenancy expand: table % does not exist, skipped', t;
            CONTINUE;
        END IF;
        EXECUTE format('ALTER TABLE public.%I ADD COLUMN IF NOT EXISTS workspace_id uuid', t);
    END LOOP;
END $$;

-- The workspace of the user a legacy reference points at.
--   1. ref is a users.id: that user's workspace;
--   2. otherwise ref is a users.client_id: the workspace shared by every user
--      with that client_id, only when there is exactly one and none is NULL.
-- The workspace must exist. Anything else returns NULL (unattributable).
CREATE OR REPLACE FUNCTION public.tenancy_workspace_for_user_ref(ref uuid)
RETURNS uuid
LANGUAGE sql
STABLE
AS $fn$
    SELECT CASE
        WHEN ref IS NULL THEN NULL
        WHEN EXISTS (SELECT 1 FROM public.users u WHERE u.id = ref) THEN (
            SELECT u.workspace_id
              FROM public.users u
              JOIN public.workspaces w ON w.id = u.workspace_id
             WHERE u.id = ref)
        ELSE (
            SELECT CASE
                       WHEN count(*) > 0
                        AND count(*) = count(w.id)
                        AND count(DISTINCT u.workspace_id) = 1
                       THEN min(u.workspace_id::text)::uuid
                   END
              FROM public.users u
              LEFT JOIN public.workspaces w ON w.id = u.workspace_id
             WHERE u.client_id = ref)
    END
$fn$;

-- credentials: keyed by client_id, which the write paths fill with users.id
-- (controllers/admin/workspace_admin_controller.go, repository/repository.go).
CREATE OR REPLACE FUNCTION public.tenancy_fill_ws_credentials()
RETURNS trigger
LANGUAGE plpgsql
AS $fn$
BEGIN
    IF NEW.workspace_id IS NULL
       AND (TG_OP = 'INSERT' OR NEW.client_id IS DISTINCT FROM OLD.client_id) THEN
        NEW.workspace_id := public.tenancy_workspace_for_user_ref(NEW.client_id);
    END IF;
    RETURN NEW;
END
$fn$;

-- mfa_methods: user_id when set, else client_id. If both resolve and
-- disagree the row stays unattributed.
CREATE OR REPLACE FUNCTION public.tenancy_fill_ws_mfa_methods()
RETURNS trigger
LANGUAGE plpgsql
AS $fn$
DECLARE
    wu uuid;
    wc uuid;
BEGIN
    IF NEW.workspace_id IS NULL
       AND (TG_OP = 'INSERT'
            OR NEW.client_id IS DISTINCT FROM OLD.client_id
            OR NEW.user_id IS DISTINCT FROM OLD.user_id) THEN
        wu := public.tenancy_workspace_for_user_ref(NEW.user_id);
        wc := public.tenancy_workspace_for_user_ref(NEW.client_id);
        IF wu IS NULL OR wc IS NULL OR wu = wc THEN
            NEW.workspace_id := COALESCE(wu, wc);
        END IF;
    END IF;
    RETURN NEW;
END
$fn$;

-- role_permissions: the role's workspace. NULL for a platform (global) role.
-- The permission must be platform-owned (NULL or the system workspace) or
-- belong to the same workspace as the role.
CREATE OR REPLACE FUNCTION public.tenancy_fill_ws_role_permissions()
RETURNS trigger
LANGUAGE plpgsql
AS $fn$
DECLARE
    pws uuid;
BEGIN
    IF NEW.workspace_id IS NULL
       AND (TG_OP = 'INSERT' OR NEW.role_id IS DISTINCT FROM OLD.role_id) THEN
        SELECT r.workspace_id INTO NEW.workspace_id FROM public.roles r WHERE r.id = NEW.role_id;
    END IF;
    IF TG_OP = 'INSERT' OR NEW.permission_id IS DISTINCT FROM OLD.permission_id
       OR NEW.workspace_id IS DISTINCT FROM OLD.workspace_id THEN
        SELECT p.workspace_id INTO pws FROM public.permissions p WHERE p.id = NEW.permission_id;
        IF pws IS NOT NULL
           AND pws <> '00000000-0000-0000-0000-000000000000'::uuid
           AND pws IS DISTINCT FROM NEW.workspace_id THEN
            RAISE EXCEPTION 'tenancy: permission % belongs to another workspace than role %',
                NEW.permission_id, NEW.role_id
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;
    RETURN NEW;
END
$fn$;

-- oauth_scope_permissions: the scope's workspace, same permission rule.
CREATE OR REPLACE FUNCTION public.tenancy_fill_ws_oauth_scope_permissions()
RETURNS trigger
LANGUAGE plpgsql
AS $fn$
DECLARE
    pws uuid;
BEGIN
    IF NEW.workspace_id IS NULL
       AND (TG_OP = 'INSERT' OR NEW.scope_id IS DISTINCT FROM OLD.scope_id) THEN
        SELECT s.workspace_id INTO NEW.workspace_id FROM public.oauth_scopes s WHERE s.id = NEW.scope_id;
    END IF;
    IF TG_OP = 'INSERT' OR NEW.permission_id IS DISTINCT FROM OLD.permission_id
       OR NEW.workspace_id IS DISTINCT FROM OLD.workspace_id THEN
        SELECT p.workspace_id INTO pws FROM public.permissions p WHERE p.id = NEW.permission_id;
        IF pws IS NOT NULL
           AND pws <> '00000000-0000-0000-0000-000000000000'::uuid
           AND pws IS DISTINCT FROM NEW.workspace_id THEN
            RAISE EXCEPTION 'tenancy: permission % belongs to another workspace than scope %',
                NEW.permission_id, NEW.scope_id
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;
    RETURN NEW;
END
$fn$;

-- mcp_tool_scope_map: the tool's workspace. The composite FKs in 047 then
-- require the scope to be in that same workspace.
CREATE OR REPLACE FUNCTION public.tenancy_fill_ws_mcp_tool_scope_map()
RETURNS trigger
LANGUAGE plpgsql
AS $fn$
BEGIN
    IF NEW.workspace_id IS NULL
       AND (TG_OP = 'INSERT' OR NEW.tool_id IS DISTINCT FROM OLD.tool_id) THEN
        SELECT t.workspace_id INTO NEW.workspace_id FROM public.mcp_tools t WHERE t.id = NEW.tool_id;
    END IF;
    RETURN NEW;
END
$fn$;

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'credentials', 'mfa_methods',
        'role_permissions', 'oauth_scope_permissions', 'mcp_tool_scope_map'
    ] LOOP
        IF to_regclass('public.' || t) IS NULL THEN
            CONTINUE;
        END IF;
        EXECUTE format(
            'CREATE OR REPLACE TRIGGER trg_tenancy_fill_ws BEFORE INSERT OR UPDATE ON public.%I '
            'FOR EACH ROW EXECUTE FUNCTION public.%I()',
            t, 'tenancy_fill_ws_' || t);
    END LOOP;
END $$;

-- ============================================================================
-- 046: tenancy backfill -- attribute the columns added in 045
--
-- ADR-0001 §6 step 3 (AS-051). Fills workspace_id deterministically from the
-- parent row only. Rows that cannot be attributed stay NULL and are reported
-- in tenancy_backfill_orphans with a reason. Nothing is guessed and nothing is
-- assigned to a customer workspace or to the system workspace.
--
-- Rules (an attributed workspace must exist in workspaces):
--   credentials              client_id -> tenancy_workspace_for_user_ref
--                            (users.id, else a users.client_id shared by users
--                            of exactly one workspace)
--   mfa_methods              user_id and client_id through the same rule; if
--                            both resolve they must agree
--   services                 created_by (the creator's client id, text) through
--                            the same rule; non-uuid created_by is an orphan
--   role_permissions         roles.workspace_id. A NULL role workspace is a
--                            platform role: the row stays NULL by design and is
--                            NOT an orphan
--   oauth_scope_permissions  oauth_scopes.workspace_id
--   mcp_tool_scope_map       mcp_tools.workspace_id, only when the scope is in
--                            the same workspace (else: cross-workspace link)
--   spire_workloads          one distinct workspace among: the SPIFFE path
--                            /workspaces/<ws>/... or /tenants/<ws>/...,
--                            service_accounts.spiffe_id and
--                            application_spiffe_identities.spiffe_id
--   spire_oidc_tokens        one distinct workspace among spire_workloads,
--                            service_accounts and application_spiffe_identities
--                            with the same SPIFFE ID
--   spire_policies,          no ownership source exists (the policy engine was
--   spire_role_bindings      never workspace-scoped): reported as orphans
--   spire_policy_rules       the parent policy's workspace
--   spire_policy_subjects,   the parent rule's workspace
--   _resources, _actions,
--   _conditions
--
-- The work lives in tenancy_backfill_workspace_ids() so an operator can re-run
-- it after resolving orphans; each run only touches NULL rows, refreshes the
-- orphan list, and returns per table the rows it filled and the rows still
-- unattributed. Idempotent.
-- ============================================================================

CREATE OR REPLACE FUNCTION public.tenancy_backfill_workspace_ids()
RETURNS TABLE (table_name text, filled bigint, orphans bigint)
LANGUAGE plpgsql
AS $fn$
#variable_conflict use_column
DECLARE
    n bigint;
    before jsonb := '{}'::jsonb;
    cnt bigint;
    uuid_re CONSTANT text := '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$';
BEGIN
    -- ---------------------------------------------------------------- credentials
    IF to_regclass('public.credentials') IS NOT NULL THEN
        WITH r AS (
            SELECT c.id, public.tenancy_workspace_for_user_ref(c.client_id) AS ws
              FROM public.credentials c
             WHERE c.workspace_id IS NULL)
        UPDATE public.credentials c SET workspace_id = r.ws
          FROM r WHERE c.id = r.id AND r.ws IS NOT NULL;
        GET DIAGNOSTICS n = ROW_COUNT;

        DELETE FROM public.tenancy_backfill_orphans o
         WHERE o.table_name = 'credentials'
           AND NOT EXISTS (SELECT 1 FROM public.credentials c
                            WHERE c.id::text = o.row_id AND c.workspace_id IS NULL);
        INSERT INTO public.tenancy_backfill_orphans (table_name, row_id, reason)
        SELECT 'credentials', c.id::text,
               CASE
                   WHEN EXISTS (SELECT 1 FROM public.users u WHERE u.id = c.client_id)
                       THEN 'user has no existing workspace'
                   WHEN EXISTS (SELECT 1 FROM public.users u WHERE u.client_id = c.client_id)
                       THEN 'client_id is shared by users of several workspaces or users without one'
                   ELSE 'client_id matches no user'
               END
          FROM public.credentials c
         WHERE c.workspace_id IS NULL
        ON CONFLICT ON CONSTRAINT tenancy_backfill_orphans_pkey
        DO UPDATE SET reason = EXCLUDED.reason, recorded_at = now();

        table_name := 'credentials'; filled := n;
        SELECT count(*) INTO orphans FROM public.credentials c WHERE c.workspace_id IS NULL;
        RETURN NEXT;
    END IF;

    -- ---------------------------------------------------------------- mfa_methods
    IF to_regclass('public.mfa_methods') IS NOT NULL THEN
        WITH r AS (
            SELECT m.id,
                   public.tenancy_workspace_for_user_ref(m.user_id)   AS wu,
                   public.tenancy_workspace_for_user_ref(m.client_id) AS wc
              FROM public.mfa_methods m
             WHERE m.workspace_id IS NULL)
        UPDATE public.mfa_methods m SET workspace_id = COALESCE(r.wu, r.wc)
          FROM r
         WHERE m.id = r.id
           AND COALESCE(r.wu, r.wc) IS NOT NULL
           AND (r.wu IS NULL OR r.wc IS NULL OR r.wu = r.wc);
        GET DIAGNOSTICS n = ROW_COUNT;

        DELETE FROM public.tenancy_backfill_orphans o
         WHERE o.table_name = 'mfa_methods'
           AND NOT EXISTS (SELECT 1 FROM public.mfa_methods m
                            WHERE m.id::text = o.row_id AND m.workspace_id IS NULL);
        INSERT INTO public.tenancy_backfill_orphans (table_name, row_id, reason)
        SELECT 'mfa_methods', m.id::text,
               CASE
                   WHEN public.tenancy_workspace_for_user_ref(m.user_id) IS NOT NULL
                    AND public.tenancy_workspace_for_user_ref(m.client_id) IS NOT NULL
                       THEN 'user_id and client_id resolve to different workspaces'
                   WHEN EXISTS (SELECT 1 FROM public.users u WHERE u.id IN (m.user_id, m.client_id))
                       THEN 'user has no existing workspace'
                   ELSE 'user_id/client_id match no user'
               END
          FROM public.mfa_methods m
         WHERE m.workspace_id IS NULL
        ON CONFLICT ON CONSTRAINT tenancy_backfill_orphans_pkey
        DO UPDATE SET reason = EXCLUDED.reason, recorded_at = now();

        table_name := 'mfa_methods'; filled := n;
        SELECT count(*) INTO orphans FROM public.mfa_methods m WHERE m.workspace_id IS NULL;
        RETURN NEXT;
    END IF;

    -- ---------------------------------------------------------------- services
    IF to_regclass('public.services') IS NOT NULL THEN
        WITH r AS (
            SELECT s.id,
                   CASE WHEN s.created_by ~ uuid_re
                        THEN public.tenancy_workspace_for_user_ref(s.created_by::uuid)
                   END AS ws
              FROM public.services s
             WHERE s.workspace_id IS NULL)
        UPDATE public.services s SET workspace_id = r.ws
          FROM r WHERE s.id = r.id AND r.ws IS NOT NULL;
        GET DIAGNOSTICS n = ROW_COUNT;

        DELETE FROM public.tenancy_backfill_orphans o
         WHERE o.table_name = 'services'
           AND NOT EXISTS (SELECT 1 FROM public.services s
                            WHERE s.id::text = o.row_id AND s.workspace_id IS NULL);
        INSERT INTO public.tenancy_backfill_orphans (table_name, row_id, reason)
        SELECT 'services', s.id::text,
               CASE
                   WHEN NOT (s.created_by ~ uuid_re) THEN 'created_by is not a user or client id'
                   ELSE 'created_by matches no user with an existing workspace'
               END
          FROM public.services s
         WHERE s.workspace_id IS NULL
        ON CONFLICT ON CONSTRAINT tenancy_backfill_orphans_pkey
        DO UPDATE SET reason = EXCLUDED.reason, recorded_at = now();

        table_name := 'services'; filled := n;
        SELECT count(*) INTO orphans FROM public.services s WHERE s.workspace_id IS NULL;
        RETURN NEXT;
    END IF;

    -- ---------------------------------------------------------------- role_permissions
    IF to_regclass('public.role_permissions') IS NOT NULL THEN
        UPDATE public.role_permissions rp SET workspace_id = r.workspace_id
          FROM public.roles r
          JOIN public.workspaces w ON w.id = r.workspace_id
         WHERE rp.workspace_id IS NULL AND r.id = rp.role_id;
        GET DIAGNOSTICS n = ROW_COUNT;

        -- A NULL row whose role is a platform role (roles.workspace_id IS NULL)
        -- is platform-owned, not an orphan.
        DELETE FROM public.tenancy_backfill_orphans o
         WHERE o.table_name = 'role_permissions'
           AND NOT EXISTS (SELECT 1 FROM public.role_permissions rp
                             JOIN public.roles r ON r.id = rp.role_id
                            WHERE rp.role_id::text || ':' || rp.permission_id::text = o.row_id
                              AND rp.workspace_id IS NULL AND r.workspace_id IS NOT NULL);
        INSERT INTO public.tenancy_backfill_orphans (table_name, row_id, reason)
        SELECT 'role_permissions', rp.role_id::text || ':' || rp.permission_id::text,
               'role workspace does not exist'
          FROM public.role_permissions rp
          JOIN public.roles r ON r.id = rp.role_id
         WHERE rp.workspace_id IS NULL AND r.workspace_id IS NOT NULL
        ON CONFLICT ON CONSTRAINT tenancy_backfill_orphans_pkey
        DO UPDATE SET reason = EXCLUDED.reason, recorded_at = now();

        table_name := 'role_permissions'; filled := n;
        SELECT count(*) INTO orphans
          FROM public.role_permissions rp JOIN public.roles r ON r.id = rp.role_id
         WHERE rp.workspace_id IS NULL AND r.workspace_id IS NOT NULL;
        RETURN NEXT;
    END IF;

    -- ---------------------------------------------------------------- oauth_scope_permissions
    IF to_regclass('public.oauth_scope_permissions') IS NOT NULL THEN
        UPDATE public.oauth_scope_permissions sp SET workspace_id = s.workspace_id
          FROM public.oauth_scopes s
          JOIN public.workspaces w ON w.id = s.workspace_id
         WHERE sp.workspace_id IS NULL AND s.id = sp.scope_id;
        GET DIAGNOSTICS n = ROW_COUNT;

        DELETE FROM public.tenancy_backfill_orphans o
         WHERE o.table_name = 'oauth_scope_permissions'
           AND NOT EXISTS (SELECT 1 FROM public.oauth_scope_permissions sp
                            WHERE sp.scope_id::text || ':' || sp.permission_id::text = o.row_id
                              AND sp.workspace_id IS NULL);
        INSERT INTO public.tenancy_backfill_orphans (table_name, row_id, reason)
        SELECT 'oauth_scope_permissions', sp.scope_id::text || ':' || sp.permission_id::text,
               'scope workspace does not exist'
          FROM public.oauth_scope_permissions sp
         WHERE sp.workspace_id IS NULL
        ON CONFLICT ON CONSTRAINT tenancy_backfill_orphans_pkey
        DO UPDATE SET reason = EXCLUDED.reason, recorded_at = now();

        table_name := 'oauth_scope_permissions'; filled := n;
        SELECT count(*) INTO orphans FROM public.oauth_scope_permissions sp WHERE sp.workspace_id IS NULL;
        RETURN NEXT;
    END IF;

    -- ---------------------------------------------------------------- mcp_tool_scope_map
    IF to_regclass('public.mcp_tool_scope_map') IS NOT NULL THEN
        UPDATE public.mcp_tool_scope_map m SET workspace_id = t.workspace_id
          FROM public.mcp_tools t
          JOIN public.workspaces w ON w.id = t.workspace_id,
               public.oauth_scopes s
         WHERE m.workspace_id IS NULL
           AND t.id = m.tool_id
           AND s.id = m.scope_id
           AND s.workspace_id = t.workspace_id;
        GET DIAGNOSTICS n = ROW_COUNT;

        DELETE FROM public.tenancy_backfill_orphans o
         WHERE o.table_name = 'mcp_tool_scope_map'
           AND NOT EXISTS (SELECT 1 FROM public.mcp_tool_scope_map m
                            WHERE m.tool_id::text || ':' || m.scope_id::text = o.row_id
                              AND m.workspace_id IS NULL);
        INSERT INTO public.tenancy_backfill_orphans (table_name, row_id, reason)
        SELECT 'mcp_tool_scope_map', m.tool_id::text || ':' || m.scope_id::text,
               CASE
                   WHEN t.workspace_id IS DISTINCT FROM s.workspace_id
                       THEN 'tool and scope belong to different workspaces'
                   ELSE 'tool workspace does not exist'
               END
          FROM public.mcp_tool_scope_map m
          LEFT JOIN public.mcp_tools t ON t.id = m.tool_id
          LEFT JOIN public.oauth_scopes s ON s.id = m.scope_id
         WHERE m.workspace_id IS NULL
        ON CONFLICT ON CONSTRAINT tenancy_backfill_orphans_pkey
        DO UPDATE SET reason = EXCLUDED.reason, recorded_at = now();

        table_name := 'mcp_tool_scope_map'; filled := n;
        SELECT count(*) INTO orphans FROM public.mcp_tool_scope_map m WHERE m.workspace_id IS NULL;
        RETURN NEXT;
    END IF;

    -- ---------------------------------------------------------------- spire_workloads
    IF to_regclass('public.spire_workloads') IS NOT NULL THEN
        WITH wl AS (
            SELECT w.id,
                   regexp_replace(COALESCE(w.spiffe_id, ''), '^spiffe://[^/]+', '') AS path
              FROM public.spire_workloads w
             WHERE w.workspace_id IS NULL),
        cand AS (
            SELECT wl.id, substring(wl.path FROM '^/(?:workspaces|tenants)/([0-9a-fA-F-]{36})(?:/|$)')::uuid AS ws
              FROM wl
             WHERE wl.path ~ '^/(?:workspaces|tenants)/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?:/|$)'
            UNION
            SELECT wl.id, sa.workspace_id
              FROM wl JOIN public.service_accounts sa
                ON wl.path <> ''
               AND regexp_replace(sa.spiffe_id, '^spiffe://[^/]+', '') = wl.path
            UNION
            SELECT wl.id, a.workspace_id
              FROM wl JOIN public.application_spiffe_identities a
                ON wl.path <> ''
               AND regexp_replace(a.spiffe_id, '^spiffe://[^/]+', '') = wl.path),
        one AS (
            SELECT c.id, min(c.ws::text)::uuid AS ws
              FROM cand c LEFT JOIN public.workspaces w ON w.id = c.ws
             GROUP BY c.id
            HAVING count(DISTINCT c.ws) = 1 AND count(w.id) = count(*))
        UPDATE public.spire_workloads w SET workspace_id = one.ws
          FROM one WHERE w.id = one.id;
        GET DIAGNOSTICS n = ROW_COUNT;

        DELETE FROM public.tenancy_backfill_orphans o
         WHERE o.table_name = 'spire_workloads'
           AND NOT EXISTS (SELECT 1 FROM public.spire_workloads w
                            WHERE w.id::text = o.row_id AND w.workspace_id IS NULL);
        INSERT INTO public.tenancy_backfill_orphans (table_name, row_id, reason)
        SELECT 'spire_workloads', w.id::text,
               'no single workspace from the SPIFFE path, service accounts or application identities'
          FROM public.spire_workloads w
         WHERE w.workspace_id IS NULL
        ON CONFLICT ON CONSTRAINT tenancy_backfill_orphans_pkey
        DO UPDATE SET reason = EXCLUDED.reason, recorded_at = now();

        table_name := 'spire_workloads'; filled := n;
        SELECT count(*) INTO orphans FROM public.spire_workloads w WHERE w.workspace_id IS NULL;
        RETURN NEXT;
    END IF;

    -- ---------------------------------------------------------------- spire_oidc_tokens
    IF to_regclass('public.spire_oidc_tokens') IS NOT NULL THEN
        WITH tk AS (
            SELECT t.id,
                   regexp_replace(COALESCE(t.spiffe_id, ''), '^spiffe://[^/]+', '') AS path
              FROM public.spire_oidc_tokens t
             WHERE t.workspace_id IS NULL),
        cand AS (
            SELECT tk.id, w.workspace_id AS ws
              FROM tk JOIN public.spire_workloads w
                ON tk.path <> ''
               AND regexp_replace(w.spiffe_id, '^spiffe://[^/]+', '') = tk.path
             WHERE w.workspace_id IS NOT NULL
            UNION
            SELECT tk.id, sa.workspace_id
              FROM tk JOIN public.service_accounts sa
                ON tk.path <> ''
               AND regexp_replace(sa.spiffe_id, '^spiffe://[^/]+', '') = tk.path
            UNION
            SELECT tk.id, a.workspace_id
              FROM tk JOIN public.application_spiffe_identities a
                ON tk.path <> ''
               AND regexp_replace(a.spiffe_id, '^spiffe://[^/]+', '') = tk.path),
        one AS (
            SELECT c.id, min(c.ws::text)::uuid AS ws
              FROM cand c LEFT JOIN public.workspaces w ON w.id = c.ws
             GROUP BY c.id
            HAVING count(DISTINCT c.ws) = 1 AND count(w.id) = count(*))
        UPDATE public.spire_oidc_tokens t SET workspace_id = one.ws
          FROM one WHERE t.id = one.id;
        GET DIAGNOSTICS n = ROW_COUNT;

        DELETE FROM public.tenancy_backfill_orphans o
         WHERE o.table_name = 'spire_oidc_tokens'
           AND NOT EXISTS (SELECT 1 FROM public.spire_oidc_tokens t
                            WHERE t.id::text = o.row_id AND t.workspace_id IS NULL);
        INSERT INTO public.tenancy_backfill_orphans (table_name, row_id, reason)
        SELECT 'spire_oidc_tokens', t.id::text,
               'no single workspace owns the token SPIFFE ID'
          FROM public.spire_oidc_tokens t
         WHERE t.workspace_id IS NULL
        ON CONFLICT ON CONSTRAINT tenancy_backfill_orphans_pkey
        DO UPDATE SET reason = EXCLUDED.reason, recorded_at = now();

        table_name := 'spire_oidc_tokens'; filled := n;
        SELECT count(*) INTO orphans FROM public.spire_oidc_tokens t WHERE t.workspace_id IS NULL;
        RETURN NEXT;
    END IF;

    -- ---------------------------------------------------------------- spire policy engine
    -- spire_policies and spire_role_bindings have no ownership source; their
    -- children inherit from the parent (so they stay NULL while it does).
    DECLARE
        t text;
    BEGIN
        FOREACH t IN ARRAY ARRAY[
            'spire_policies', 'spire_role_bindings', 'spire_policy_rules',
            'spire_policy_subjects', 'spire_policy_resources', 'spire_policy_actions',
            'spire_policy_conditions'
        ] LOOP
            IF to_regclass('public.' || t) IS NOT NULL THEN
                EXECUTE format('SELECT count(*) FROM public.%I x WHERE x.workspace_id IS NULL', t) INTO cnt;
                before := before || jsonb_build_object(t, cnt);
            END IF;
        END LOOP;
    END;
    IF to_regclass('public.spire_policy_rules') IS NOT NULL
       AND to_regclass('public.spire_policies') IS NOT NULL THEN
        UPDATE public.spire_policy_rules r SET workspace_id = p.workspace_id
          FROM public.spire_policies p
         WHERE r.workspace_id IS NULL AND p.id = r.policy_id AND p.workspace_id IS NOT NULL;
    END IF;
    IF to_regclass('public.spire_policy_rules') IS NOT NULL THEN
        IF to_regclass('public.spire_policy_subjects') IS NOT NULL THEN
            UPDATE public.spire_policy_subjects x SET workspace_id = r.workspace_id
              FROM public.spire_policy_rules r
             WHERE x.workspace_id IS NULL AND r.id = x.rule_id AND r.workspace_id IS NOT NULL;
        END IF;
        IF to_regclass('public.spire_policy_resources') IS NOT NULL THEN
            UPDATE public.spire_policy_resources x SET workspace_id = r.workspace_id
              FROM public.spire_policy_rules r
             WHERE x.workspace_id IS NULL AND r.id = x.rule_id AND r.workspace_id IS NOT NULL;
        END IF;
        IF to_regclass('public.spire_policy_actions') IS NOT NULL THEN
            UPDATE public.spire_policy_actions x SET workspace_id = r.workspace_id
              FROM public.spire_policy_rules r
             WHERE x.workspace_id IS NULL AND r.id = x.rule_id AND r.workspace_id IS NOT NULL;
        END IF;
        IF to_regclass('public.spire_policy_conditions') IS NOT NULL THEN
            UPDATE public.spire_policy_conditions x SET workspace_id = r.workspace_id
              FROM public.spire_policy_rules r
             WHERE x.workspace_id IS NULL AND r.id = x.rule_id AND r.workspace_id IS NOT NULL;
        END IF;
    END IF;

    DECLARE
        t text;
        reason text;
    BEGIN
        FOREACH t IN ARRAY ARRAY[
            'spire_policies', 'spire_role_bindings', 'spire_policy_rules',
            'spire_policy_subjects', 'spire_policy_resources', 'spire_policy_actions',
            'spire_policy_conditions'
        ] LOOP
            IF to_regclass('public.' || t) IS NULL THEN
                CONTINUE;
            END IF;
            reason := CASE
                WHEN t IN ('spire_policies', 'spire_role_bindings')
                    THEN 'no ownership source: the SPIRE policy engine was never workspace-scoped'
                ELSE 'parent policy is not attributed'
            END;
            EXECUTE format(
                'DELETE FROM public.tenancy_backfill_orphans o
                  WHERE o.table_name = %L
                    AND NOT EXISTS (SELECT 1 FROM public.%I x
                                     WHERE x.id::text = o.row_id AND x.workspace_id IS NULL)',
                t, t);
            EXECUTE format(
                'INSERT INTO public.tenancy_backfill_orphans (table_name, row_id, reason)
                 SELECT %L, x.id::text, %L FROM public.%I x WHERE x.workspace_id IS NULL
                 ON CONFLICT ON CONSTRAINT tenancy_backfill_orphans_pkey
                 DO UPDATE SET reason = EXCLUDED.reason, recorded_at = now()',
                t, reason, t);
            table_name := t;
            EXECUTE format('SELECT count(*) FROM public.%I x WHERE x.workspace_id IS NULL', t) INTO orphans;
            filled := COALESCE((before ->> t)::bigint, 0) - orphans;
            RETURN NEXT;
        END LOOP;
    END;
END
$fn$;

COMMENT ON FUNCTION public.tenancy_backfill_workspace_ids() IS
    'Fills NULL workspace_id on the tables expanded in 045 from their parents '
    'and refreshes tenancy_backfill_orphans. Safe to re-run.';

SELECT * FROM public.tenancy_backfill_workspace_ids();

-- ============================================================================
-- 047: tenancy contract (safe form) -- workspace FKs and NOT NULL for new writes
--
-- ADR-0001 §6 step 4 (AS-051, AS-052). Every constraint here is added
-- NOT VALID: Postgres enforces it for rows written from now on and does not
-- scan existing rows, so legacy data cannot fail this migration. The operator
-- validates them later with scripts/tenancy-validate.sql once its violation
-- counts are zero.
--
-- 1. FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
--    NOT VALID, on the tenant tables that had a workspace_id but no FK of
--    either kind (schema-inventory §0) and on the columns added in 045.
--    CASCADE matches the neighbouring tables and WorkspaceRepository.DeleteTenant
--    (database/workspace_repository.go), which deletes a handful of tables and
--    relies on cascades for the rest. An UPDATE that leaves workspace_id unchanged is not
--    re-checked, so legacy rows that point at a deleted workspace stay
--    writable until they are cleaned up.
--    Not added:
--      audit_events, spire_audit_logs -- workspace_id is text (a type change
--        is a separate expand/contract);
--      pending_registrations -- during admin signup workspace_id holds the id
--        the workspace will get once the OTP is verified, so no workspaces row
--        exists yet (database/otp_repository.go); the row is consumed when
--        the workspace is created.
--
-- 2. Composite FKs that pin a join row to its parent's workspace:
--      role_permissions        (workspace_id, role_id)  -> roles(workspace_id, id)
--      oauth_scope_permissions (scope_id, workspace_id) -> oauth_scopes(id, workspace_id)
--      mcp_tool_scope_map      (tool_id, workspace_id)  -> mcp_tools(id, workspace_id)
--      mcp_tool_scope_map      (scope_id, workspace_id) -> oauth_scopes(id, workspace_id)
--    plus the missing oauth_scope_permissions.permission_id -> permissions(id).
--    The 045 triggers fill workspace_id from the parent, so a row whose
--    supplied workspace disagrees with its parent is rejected here.
--
-- 3. workspace_id must be set on new writes, for the tenant tables where NULL
--    has no meaning: users, delegation_policies, delegation_tokens, services,
--    credentials, mfa_methods, oauth_scope_permissions, mcp_tool_scope_map,
--    spire_workloads.
--      * Table has no NULL row (after 046): CHECK (workspace_id IS NOT NULL)
--        NOT VALID, named ck_<table>_tenancy_ws_nn.
--      * Table still has NULL rows (orphans): a CHECK would also reject any
--        UPDATE of those legacy rows (Postgres re-checks a CHECK on every
--        updated row, NOT VALID or not), which could break sign-in for an
--        unattributed user or credential. Such a table gets trigger
--        trg_tenancy_require_ws instead: it rejects INSERTs with a NULL
--        workspace_id and UPDATEs that clear one, and leaves legacy NULL rows
--        writable. tenancy-validate.sql prints the CHECK to add, and the
--        trigger to drop, once the orphans are resolved.
--
-- Exceptions -- NULL deliberately means platform-owned or not-yet-known, so no
-- NOT NULL rule (each still gets the FK where the column is uuid):
--   roles                   NULL = platform/global role (idx_roles_global_*)
--   permissions             NULL = global permission catalog (003/005)
--   role_permissions        NULL = grant on a platform role
--   oidc_providers          NULL = platform provider offered to every workspace
--   sod_rules               NULL = global seeded rule
--   trusted_issuers         NULL = platform issuer (044)
--   audit_events            NULL = pre-auth event (also text, no FK)
--   spire_audit_logs        written by unauthenticated SPIRE routes (text, no FK)
--   oidc_states             NULL = platform-level login
--   device_codes            NULL until the user approves at /authorize (RFC 8628)
--   iga_webhook_deliveries  NULL until the installation is resolved (by design)
--   spire_policies, spire_policy_rules/_subjects/_resources/_actions/
--   _conditions, spire_role_bindings, spire_oidc_tokens
--                           the embedded SPIRE engine (off by default,
--                           ENABLE_EMBEDDED_SPIRE) writes these from
--                           unauthenticated routes and seeds platform default
--                           policies; it has to be scoped before NULL can be
--                           refused
--   mcp_oauth_clients       home_workspace_id NULL = platform or not-yet-adopted
--                           DCR/CIMD client (see 045)
--
-- Idempotent: every constraint and trigger is looked up by name first, and a
-- table or column missing on a drifted database is skipped with a NOTICE.
-- ============================================================================

-- Rejects a NULL workspace_id on INSERT, and an UPDATE that clears it.
CREATE OR REPLACE FUNCTION public.tenancy_require_workspace_id()
RETURNS trigger
LANGUAGE plpgsql
AS $fn$
BEGIN
    IF NEW.workspace_id IS NULL
       AND (TG_OP = 'INSERT' OR OLD.workspace_id IS NOT NULL) THEN
        RAISE EXCEPTION 'tenancy: %.workspace_id is required', TG_TABLE_NAME
            USING ERRCODE = 'not_null_violation';
    END IF;
    RETURN NEW;
END
$fn$;

-- 1. Direct FKs to workspaces.
DO $$
DECLARE
    t text;
    att smallint;
    cname text;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        -- had workspace_id, no FK of either kind (schema-inventory §0)
        'users', 'roles', 'permissions', 'groups', 'service_accounts',
        'resource_servers', 'workload_identity_providers',
        'cloud_connector', 'cloud_identity', 'cloud_secret', 'cloud_resource',
        'cloud_permission', 'cloud_workload', 'cloud_usage', 'cloud_assume_edge',
        'cloud_scan_checkpoint', 'discovery_scan_runs', 'discovery_rule_catalogs',
        'connector_oauth_states', 'connector_provider_apps', 'sync_configurations',
        'native_tokens', 'auth_request_contexts',
        'saml_requests', 'saml_callback_states', 'oidc_states', 'device_codes',
        'delegation_policies', 'delegation_tokens', 'agent_action_audit_log',
        'auth_issuance_audit', 'authorization_decision_logs', 'connector_action_audit',
        -- added in 045
        'services', 'credentials', 'mfa_methods',
        'role_permissions', 'oauth_scope_permissions', 'mcp_tool_scope_map',
        'spire_oidc_tokens', 'spire_policies', 'spire_policy_rules',
        'spire_policy_subjects', 'spire_policy_resources', 'spire_policy_actions',
        'spire_policy_conditions', 'spire_role_bindings', 'spire_workloads'
    ] LOOP
        IF to_regclass('public.' || t) IS NULL THEN
            RAISE NOTICE 'tenancy contract: table % does not exist, skipped', t;
            CONTINUE;
        END IF;
        SELECT a.attnum INTO att
          FROM pg_attribute a
         WHERE a.attrelid = ('public.' || t)::regclass
           AND a.attname = 'workspace_id' AND NOT a.attisdropped
           AND a.atttypid = 'uuid'::regtype;
        IF att IS NULL THEN
            RAISE NOTICE 'tenancy contract: %.workspace_id missing or not uuid, skipped', t;
            CONTINUE;
        END IF;
        cname := 'fk_' || t || '_tenancy_ws';
        -- Skip when this FK, or any FK from workspace_id to workspaces, exists.
        IF EXISTS (SELECT 1 FROM pg_constraint k
                    WHERE k.conrelid = ('public.' || t)::regclass
                      AND (k.conname = cname
                           OR (k.contype = 'f'
                               AND k.confrelid = 'public.workspaces'::regclass
                               AND k.conkey = ARRAY[att]))) THEN
            CONTINUE;
        END IF;
        EXECUTE format(
            'ALTER TABLE public.%I ADD CONSTRAINT %I FOREIGN KEY (workspace_id) '
            'REFERENCES public.workspaces(id) ON DELETE CASCADE NOT VALID',
            t, cname);
    END LOOP;
END $$;

-- 2. Composite FKs for the join tables.
DO $$
DECLARE
    spec text[];
BEGIN
    FOREACH spec SLICE 1 IN ARRAY ARRAY[
        -- table, constraint, local columns, parent, parent columns
        ARRAY['role_permissions', 'fk_role_permissions_tenancy_role',
              'workspace_id, role_id', 'roles', 'workspace_id, id'],
        ARRAY['oauth_scope_permissions', 'fk_oauth_scope_permissions_tenancy_scope',
              'scope_id, workspace_id', 'oauth_scopes', 'id, workspace_id'],
        ARRAY['mcp_tool_scope_map', 'fk_mcp_tool_scope_map_tenancy_tool',
              'tool_id, workspace_id', 'mcp_tools', 'id, workspace_id'],
        ARRAY['mcp_tool_scope_map', 'fk_mcp_tool_scope_map_tenancy_scope',
              'scope_id, workspace_id', 'oauth_scopes', 'id, workspace_id'],
        ARRAY['oauth_scope_permissions', 'fk_oauth_scope_permissions_tenancy_perm',
              'permission_id', 'permissions', 'id']
    ] LOOP
        IF to_regclass('public.' || spec[1]) IS NULL OR to_regclass('public.' || spec[4]) IS NULL THEN
            RAISE NOTICE 'tenancy contract: % or % missing, % skipped', spec[1], spec[4], spec[2];
            CONTINUE;
        END IF;
        IF NOT EXISTS (SELECT 1 FROM pg_attribute a
                        WHERE a.attrelid = ('public.' || spec[1])::regclass
                          AND a.attname = 'workspace_id' AND NOT a.attisdropped) THEN
            CONTINUE;
        END IF;
        IF EXISTS (SELECT 1 FROM pg_constraint k
                    WHERE k.conrelid = ('public.' || spec[1])::regclass AND k.conname = spec[2]) THEN
            CONTINUE;
        END IF;
        EXECUTE format(
            'ALTER TABLE public.%I ADD CONSTRAINT %I FOREIGN KEY (%s) '
            'REFERENCES public.%I (%s) ON DELETE CASCADE NOT VALID',
            spec[1], spec[2], spec[3], spec[4], spec[5]);
    END LOOP;
END $$;

-- 3. workspace_id required on new writes.
DO $$
DECLARE
    t text;
    cname text;
    has_null boolean;
    has_trigger boolean;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'users', 'delegation_policies', 'delegation_tokens',
        'services', 'credentials', 'mfa_methods',
        'oauth_scope_permissions', 'mcp_tool_scope_map', 'spire_workloads'
    ] LOOP
        IF to_regclass('public.' || t) IS NULL THEN
            RAISE NOTICE 'tenancy contract: table % does not exist, skipped', t;
            CONTINUE;
        END IF;
        IF NOT EXISTS (SELECT 1 FROM pg_attribute a
                        WHERE a.attrelid = ('public.' || t)::regclass
                          AND a.attname = 'workspace_id' AND NOT a.attisdropped) THEN
            CONTINUE;
        END IF;
        cname := 'ck_' || t || '_tenancy_ws_nn';
        has_trigger := EXISTS (SELECT 1 FROM pg_trigger g
                                WHERE g.tgrelid = ('public.' || t)::regclass
                                  AND g.tgname = 'trg_tenancy_require_ws');
        IF EXISTS (SELECT 1 FROM pg_constraint k
                    WHERE k.conrelid = ('public.' || t)::regclass AND k.conname = cname) THEN
            IF has_trigger THEN
                EXECUTE format('DROP TRIGGER trg_tenancy_require_ws ON public.%I', t);
            END IF;
            CONTINUE;
        END IF;
        EXECUTE format('SELECT EXISTS (SELECT 1 FROM public.%I WHERE workspace_id IS NULL)', t)
           INTO has_null;
        IF has_null THEN
            RAISE NOTICE 'tenancy contract: % has rows without workspace_id; guarding new writes with a trigger', t;
            EXECUTE format(
                'CREATE OR REPLACE TRIGGER trg_tenancy_require_ws BEFORE INSERT OR UPDATE ON public.%I '
                'FOR EACH ROW EXECUTE FUNCTION public.tenancy_require_workspace_id()', t);
        ELSE
            EXECUTE format(
                'ALTER TABLE public.%I ADD CONSTRAINT %I CHECK (workspace_id IS NOT NULL) NOT VALID',
                t, cname);
            IF has_trigger THEN
                EXECUTE format('DROP TRIGGER trg_tenancy_require_ws ON public.%I', t);
            END IF;
        END IF;
    END LOOP;
END $$;

-- ============================================================================
-- 048: tenancy indexes and per-workspace uniques
--
-- ADR-0001 §6 steps 4-5 (AS-052, AS-060).
--
-- 1. A workspace_id-leading index on every table with a uuid workspace_id that
--    has none (idx_<table>_tenancy_ws). Found from the catalog, so tables that
--    exist only through 027-042, or that drifted, are covered too. Plain
--    CREATE INDEX: the runner wraps each migration in a transaction, where
--    CONCURRENTLY is not allowed.
--
-- 2. Global uniques replaced by per-workspace ones. The new unique is created
--    first; it is strictly weaker than the global one it replaces, so existing
--    data satisfies it. Each step checks for duplicates anyway and skips with
--    a NOTICE (leaving the global unique in place) if it finds any.
--      totp_backup_codes            UNIQUE (code)
--        -> UNIQUE (workspace_id, user_id, code)
--      workspace_totp_backup_codes  UNIQUE (code)
--        -> UNIQUE (workspace_id, user_id, code)
--         Backup codes are per-user secrets; every lookup is by
--         (code, user_id, workspace_id). A global unique made two users'
--         codes collide across workspaces and the violation an oracle.
--      workspace_device_tokens      UNIQUE (device_token) dropped; the
--         existing UNIQUE (device_token, workspace_id) (fk_workspace_device_token)
--         stays. Lookups are by (device_token, workspace_id); nothing uses
--         ON CONFLICT (device_token) on this table (the ON CONFLICT in
--         database/ciba_auth_repository.go is on device_tokens, unchanged).
--
--    Kept global, on purpose -- code resolves these before a workspace is known,
--    so a per-workspace unique would make the lookup ambiguous across tenants:
--      resource_servers.resource_uri (idx_resource_servers_resource_uri_active)
--         The OAuth AS resolves the RFC 8707 resource / token audience by URI
--         alone: ResourceServerService.GetByResourceURI, called from
--         oauth_as_controller.go (authorize, token, introspection, discovery)
--         and connector_broker_controller.go; CreateResourceServer pre-checks
--         the URI globally. Per-workspace URIs need those to resolve through
--         the client's registration first.
--      workload_identity_providers.issuer (uq_wip_issuer)
--         services/client_auth.go authenticateSPIFFESVID picks the provider by
--         the SVID's iss alone, then binds to that provider's workspace.
--      service_accounts.spiffe_id (uq_sa_spiffe),
--      application_spiffe_identities.spiffe_id
--         The legacy global SPIFFE_OIDC_ISSUER path maps an SVID sub to a
--         service account across workspaces; spire_controller upserts
--         application identities by spiffe_id. AuthSec-minted IDs embed the
--         workspace, so collisions need federated IDs.
--      trusted_issuers.iss -- ID-JAG validation looks the issuer up first.
--      spire_workloads.spiffe_id, spire_policies.name -- the SPIRE engine
--         looks them up globally.
--
-- Idempotent.
-- ============================================================================

-- 1. workspace_id-leading index where missing.
DO $$
DECLARE
    r record;
BEGIN
    FOR r IN
        SELECT c.relname, a.attnum
          FROM pg_class c
          JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'public'
          JOIN pg_attribute a ON a.attrelid = c.oid
                             AND a.attname = 'workspace_id'
                             AND NOT a.attisdropped
                             AND a.atttypid = 'uuid'::regtype
         WHERE c.relkind = 'r'
           AND NOT EXISTS (SELECT 1 FROM pg_index i
                            WHERE i.indrelid = c.oid AND i.indkey[0] = a.attnum)
         ORDER BY c.relname
    LOOP
        EXECUTE format('CREATE INDEX IF NOT EXISTS %I ON public.%I (workspace_id)',
                       'idx_' || r.relname || '_tenancy_ws', r.relname);
    END LOOP;
END $$;

-- 2a. TOTP backup codes: per user within a workspace.
DO $$
DECLARE
    t text;
    uq text;
    old text;
    dup boolean;
BEGIN
    FOREACH t IN ARRAY ARRAY['totp_backup_codes', 'workspace_totp_backup_codes'] LOOP
        IF to_regclass('public.' || t) IS NULL THEN
            RAISE NOTICE 'tenancy uniques: table % does not exist, skipped', t;
            CONTINUE;
        END IF;
        uq := 'uq_' || t || '_ws_user_code';
        old := t || '_code_key';
        IF NOT EXISTS (SELECT 1 FROM pg_constraint k
                        WHERE k.conrelid = ('public.' || t)::regclass AND k.conname = uq) THEN
            EXECUTE format(
                'SELECT EXISTS (SELECT 1 FROM public.%I GROUP BY workspace_id, user_id, code HAVING count(*) > 1)',
                t) INTO dup;
            IF dup THEN
                RAISE NOTICE 'tenancy uniques: % has duplicate (workspace_id, user_id, code); global unique kept', t;
                CONTINUE;
            END IF;
            EXECUTE format('ALTER TABLE public.%I ADD CONSTRAINT %I UNIQUE (workspace_id, user_id, code)', t, uq);
        END IF;
        IF EXISTS (SELECT 1 FROM pg_constraint k
                    WHERE k.conrelid = ('public.' || t)::regclass AND k.conname = old) THEN
            EXECUTE format('ALTER TABLE public.%I DROP CONSTRAINT %I', t, old);
        END IF;
    END LOOP;
END $$;

-- 2b. workspace_device_tokens: drop the redundant global unique.
DO $$
DECLARE
    dup boolean;
BEGIN
    IF to_regclass('public.workspace_device_tokens') IS NULL THEN
        RETURN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint k
                    WHERE k.conrelid = 'public.workspace_device_tokens'::regclass
                      AND k.conname = 'fk_workspace_device_token') THEN
        SELECT EXISTS (SELECT 1 FROM public.workspace_device_tokens
                        GROUP BY device_token, workspace_id HAVING count(*) > 1) INTO dup;
        IF dup THEN
            RAISE NOTICE 'tenancy uniques: workspace_device_tokens has duplicate (device_token, workspace_id); global unique kept';
            RETURN;
        END IF;
        ALTER TABLE public.workspace_device_tokens
            ADD CONSTRAINT fk_workspace_device_token UNIQUE (device_token, workspace_id);
    END IF;
    IF EXISTS (SELECT 1 FROM pg_constraint k
                WHERE k.conrelid = 'public.workspace_device_tokens'::regclass
                  AND k.conname = 'workspace_device_tokens_device_token_key') THEN
        ALTER TABLE public.workspace_device_tokens
            DROP CONSTRAINT workspace_device_tokens_device_token_key;
    END IF;
END $$;

-- <<< tenancy hardening (045-048)



-- ---------------------------------------------------------------------------
-- revoked_session_tokens (050). Kept identical to migrations/master/107_session_token_revocations.sql.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.revoked_session_tokens (
    jti          text PRIMARY KEY,
    workspace_id uuid,
    user_id      uuid,
    expires_at   timestamptz NOT NULL,
    revoked_at   timestamptz NOT NULL DEFAULT now(),
    reason       text NOT NULL DEFAULT 'logout'
);

CREATE INDEX IF NOT EXISTS idx_revoked_session_tokens_expires ON public.revoked_session_tokens (expires_at);
CREATE INDEX IF NOT EXISTS idx_revoked_session_tokens_workspace ON public.revoked_session_tokens (workspace_id);

-- ---------------------------------------------------------------------------
-- audit_events append-only (051). Kept identical to migrations/master/108_audit_events_append_only.sql.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.audit_events_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_events rows are append-only';
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_events_immutable ON public.audit_events;
CREATE TRIGGER trg_audit_events_immutable
    BEFORE UPDATE ON public.audit_events
    FOR EACH ROW EXECUTE FUNCTION public.audit_events_immutable();

-- ---------------------------------------------------------------------------
-- users:delete in the global permission catalog (052). Kept identical to
-- migrations/master/109_users_delete_permission.sql.
-- ---------------------------------------------------------------------------
INSERT INTO public.permissions (id, workspace_id, resource, action, description, full_permission_string, created_at)
VALUES (gen_random_uuid(), NULL, 'users', 'delete', 'Delete a user of the workspace', 'users:delete', NOW())
ON CONFLICT (resource, action) WHERE workspace_id IS NULL DO NOTHING;

INSERT INTO public.role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM public.roles r
CROSS JOIN public.permissions p
WHERE r.name = 'admin'
  AND r.workspace_id IS NOT NULL
  AND p.workspace_id IS NULL
  AND p.resource = 'users'
  AND p.action = 'delete'
ON CONFLICT (role_id, permission_id) DO NOTHING;

-- ---------------------------------------------------------------------------
-- voice_active_sessions (053). Kept identical to migrations/master/110_voice_active_sessions.sql.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.voice_active_sessions (
    id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id       uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    client_id          uuid,
    user_id            uuid NOT NULL,
    user_email         text NOT NULL,
    session_id         varchar(128) NOT NULL,
    voice_platform     varchar(50),
    voice_user_id      text,
    device_info        jsonb NOT NULL DEFAULT '{}'::jsonb,
    device_name        text,
    access_token_hash  varchar(64),
    refresh_token_hash varchar(64),
    login_at           bigint NOT NULL DEFAULT 0,
    last_activity_at   bigint NOT NULL DEFAULT 0,
    expires_at         bigint NOT NULL,
    is_active          boolean NOT NULL DEFAULT true,
    revoked_at         bigint,
    revoked_reason     varchar(100),
    created_at         bigint NOT NULL DEFAULT 0,
    updated_at         bigint NOT NULL DEFAULT 0,
    CONSTRAINT uq_voice_active_sessions_session_id UNIQUE (session_id)
);

CREATE INDEX IF NOT EXISTS idx_voice_active_sessions_workspace_user
    ON public.voice_active_sessions (workspace_id, user_id);
CREATE INDEX IF NOT EXISTS idx_voice_active_sessions_platform_user
    ON public.voice_active_sessions (workspace_id, voice_platform, voice_user_id);
CREATE INDEX IF NOT EXISTS idx_voice_active_sessions_expires
    ON public.voice_active_sessions (expires_at);
CREATE INDEX IF NOT EXISTS idx_voice_active_sessions_active
    ON public.voice_active_sessions (is_active);

-- ---------------------------------------------------------------------------
-- row-level security (054). Kept identical to migrations/master/111_row_level_security.sql.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.tenancy_current_workspace() RETURNS uuid
LANGUAGE sql STABLE AS $$
    SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid
$$;

CREATE OR REPLACE FUNCTION public.tenancy_enable_rls(tbl regclass) RETURNS void
LANGUAGE plpgsql AS $$
DECLARE
    col_type text;
    ws       text;
    null_ok  boolean;
BEGIN
    SELECT format_type(a.atttypid, a.atttypmod) INTO col_type
      FROM pg_attribute a
     WHERE a.attrelid = tbl AND a.attname = 'workspace_id' AND NOT a.attisdropped;
    IF col_type IS NULL THEN
        RAISE EXCEPTION 'tenancy_enable_rls: % has no workspace_id column', tbl;
    END IF;

    -- Compare as the column's type (two legacy tables store text).
    IF col_type = 'uuid' THEN
        ws := 'public.tenancy_current_workspace()';
    ELSE
        ws := 'public.tenancy_current_workspace()::text';
    END IF;

    -- Platform catalog tables keep their shared (workspace_id IS NULL) rows
    -- readable; everywhere else NULL rows are not a tenant's to see.
    null_ok := tbl::text IN ('permissions', 'roles', 'role_permissions',
                             'trusted_issuers', 'oidc_providers', 'sod_rules');

    EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', tbl);
    EXECUTE format('ALTER TABLE %s FORCE ROW LEVEL SECURITY', tbl);
    EXECUTE format('DROP POLICY IF EXISTS tenancy_isolation ON %s', tbl);
    EXECUTE format(
        'CREATE POLICY tenancy_isolation ON %s
           USING (public.tenancy_current_workspace() IS NULL%s OR workspace_id = %s)
           WITH CHECK (public.tenancy_current_workspace() IS NULL OR workspace_id = %s)',
        tbl, CASE WHEN null_ok THEN ' OR workspace_id IS NULL' ELSE '' END, ws, ws);
END;
$$;

DO $$
DECLARE
    t regclass;
BEGIN
    FOR t IN
        SELECT c.oid::regclass
          FROM pg_class c
          JOIN pg_namespace n ON n.oid = c.relnamespace
          JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'workspace_id' AND NOT a.attisdropped
         WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
         ORDER BY 1
    LOOP
        PERFORM public.tenancy_enable_rls(t);
    END LOOP;
END $$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authsec_tenant') THEN
        BEGIN
            CREATE ROLE authsec_tenant NOLOGIN NOBYPASSRLS;
        EXCEPTION WHEN insufficient_privilege THEN
            RAISE NOTICE 'authsec_tenant not created (no CREATEROLE); run scripts/create-tenant-role.sql';
            RETURN;
        END;
    END IF;
    GRANT USAGE ON SCHEMA public TO authsec_tenant;
    GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO authsec_tenant;
    GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO authsec_tenant;
    ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO authsec_tenant;
    ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO authsec_tenant;
    BEGIN
        EXECUTE format('GRANT authsec_tenant TO %I', current_user);
    EXCEPTION WHEN others THEN
        RAISE NOTICE 'could not grant authsec_tenant to %: %', current_user, SQLERRM;
    END;
END $$;

-- auth_lockouts (065). Kept identical to migrations/master/113_auth_lockouts.sql.
-- ============================================================================
-- 065: auth_lockouts, totp_used_steps
--
-- auth_lockouts counts failed sign-in and second-factor attempts per account
-- (workspace, kind, subject) and records a lock (AS-034, AS-004). Updated with
-- one atomic INSERT ... ON CONFLICT ... RETURNING (internal/lockout); no Redis.
--
-- totp_used_steps records each accepted TOTP time step per user, so a code is
-- accepted once per step (replay protection, AS-004). Rows older than a few
-- minutes are pruned by the writer.
--
-- Both are workspace-owned (ADR-0001): workspace_id NOT NULL with FK, and
-- row-level security through tenancy_enable_rls (054).
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.auth_lockouts (
    workspace_id      uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    kind              text NOT NULL,
    subject           text NOT NULL,
    failures          integer NOT NULL DEFAULT 0,
    window_started_at timestamptz NOT NULL DEFAULT now(),
    locked_until      timestamptz,
    updated_at        timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, kind, subject)
);

CREATE INDEX IF NOT EXISTS idx_auth_lockouts_locked_until
    ON public.auth_lockouts (locked_until) WHERE locked_until IS NOT NULL;

CREATE TABLE IF NOT EXISTS public.totp_used_steps (
    workspace_id uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    user_id      uuid NOT NULL,
    step         bigint NOT NULL,
    used_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, user_id, step)
);

SELECT public.tenancy_enable_rls('public.auth_lockouts');
SELECT public.tenancy_enable_rls('public.totp_used_steps');

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authsec_tenant') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON public.auth_lockouts, public.totp_used_steps TO authsec_tenant;
    END IF;
END $$;

-- workspace_ciba_auth_requests.resource_server_id (066). Kept identical to migrations/master/114_ciba_request_resource_binding.sql.
-- ============================================================================
-- 066: workspace_ciba_auth_requests.resource_server_id
--
-- A CIBA request is bound to the client that started it and to the resource
-- server the user was asked to approve (AS-044). The poll must come from the
-- same client for the same resource server; the token audience is taken from
-- this row, never from the poll.
--
-- Nullable: requests live five minutes, and rows written before this column
-- existed are refused at poll time (no binding to compare against).
-- ============================================================================

ALTER TABLE public.workspace_ciba_auth_requests
    ADD COLUMN IF NOT EXISTS resource_server_id uuid;

-- otp_entries.workspace_id, purpose (068). Kept identical to migrations/master/115_otp_entries_scope.sql.
-- ============================================================================
-- 068: otp_entries.workspace_id, otp_entries.purpose
--
-- An emailed one-time code was keyed by email alone, so a code issued for one
-- flow or workspace (end-user sign-up in workspace A) could be verified or
-- deleted by another (password reset in workspace B, admin sign-up), and a
-- "verified" row from one flow unlocked another (AS-038). Each row now names
-- the flow it was issued for (purpose) and, where the workspace is known at
-- issue time, the workspace. Readers match both.
--
-- workspace_id stays nullable: workspace sign-up and admin password reset
-- run before a workspace is known. Rows written before this migration have
-- purpose '' and match no reader; they are short-lived (10-30 minutes), so
-- in-flight codes at upgrade time must be requested again.
-- ============================================================================

ALTER TABLE public.otp_entries
    ADD COLUMN IF NOT EXISTS workspace_id uuid;
ALTER TABLE public.otp_entries
    ADD COLUMN IF NOT EXISTS purpose text NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_otp_entries_email_purpose
    ON public.otp_entries (email, purpose);

SELECT public.tenancy_enable_rls('public.otp_entries');

-- platform rows are workspace_id IS NULL (055). Kept identical to migrations/master/112_platform_rows_null.sql.
-- ============================================================================
-- 055: one convention for platform rows -- workspace_id IS NULL (AS-079)
--
-- ADR-0001 §6.6. Platform-owned rows live only on the tables that hold
-- platform data (permissions, roles, role_permissions, trusted_issuers,
-- oidc_providers, sod_rules: the tables 054 lets read workspace_id IS NULL
-- rows) and carry workspace_id IS NULL. The system workspace
-- 00000000-0000-0000-0000-000000000000 stays only as the registry row that
-- orphan backfills may fall back to (ADR §6.3); it owns no catalog rows.
--
-- 001_bootstrap.sql seeded permissions into the system workspace:
--   users:delete              -> already in the catalog (052); references are
--                                moved to the catalog row, the copy is removed.
--   users:read, users:write   -> moved into the catalog (workspace_id NULL) and,
--                                as 003/052 do for the rest of the catalog,
--                                granted to every workspace admin role.
--   migrations:*              -> removed. They guarded the per-workspace
--                                database service, which no longer exists;
--                                nothing checks them, and in the catalog they
--                                would be granted to every workspace admin.
-- Roles of the system workspace (none are seeded today) become platform roles
-- (workspace_id NULL) with their grants. Rows of the system workspace on any
-- other table are reported with a NOTICE, not guessed (ADR §6.3).
--
-- Finally a CHECK on permissions, roles and role_permissions refuses new
-- system-workspace rows, so the convention cannot drift back.
--
-- Idempotent. 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

DO $$
DECLARE
    sys CONSTANT uuid := '00000000-0000-0000-0000-000000000000';
    r   record;
    n   bigint;
BEGIN
    -- 1. System-workspace permissions that have a catalog twin: move every
    --    reference to the twin, then drop the copy.
    FOR r IN
        SELECT s.id AS sys_id, c.id AS cat_id
          FROM public.permissions s
          JOIN public.permissions c
            ON c.workspace_id IS NULL AND c.resource = s.resource AND c.action = s.action
         WHERE s.workspace_id = sys
    LOOP
        INSERT INTO public.role_permissions (role_id, permission_id)
        SELECT role_id, r.cat_id FROM public.role_permissions WHERE permission_id = r.sys_id
        ON CONFLICT (role_id, permission_id) DO NOTHING;
        IF to_regclass('public.oauth_scope_permissions') IS NOT NULL THEN
            EXECUTE 'INSERT INTO public.oauth_scope_permissions (scope_id, permission_id)
                     SELECT scope_id, $1 FROM public.oauth_scope_permissions WHERE permission_id = $2
                     ON CONFLICT DO NOTHING' USING r.cat_id, r.sys_id;
        END IF;
        DELETE FROM public.permissions WHERE id = r.sys_id;
    END LOOP;

    -- 2. The legacy migration-service permissions are removed with their grants.
    DELETE FROM public.permissions WHERE workspace_id = sys AND resource = 'migrations';

    -- 3. users:read / users:write join the catalog.
    UPDATE public.permissions SET workspace_id = NULL
     WHERE workspace_id = sys AND resource = 'users' AND action IN ('read', 'write');
    INSERT INTO public.permissions (id, workspace_id, resource, action, description, full_permission_string, created_at)
    VALUES (gen_random_uuid(), NULL, 'users', 'read', 'Read user information', 'users:read', NOW()),
           (gen_random_uuid(), NULL, 'users', 'write', 'Create and update users', 'users:write', NOW())
    ON CONFLICT (resource, action) WHERE workspace_id IS NULL DO NOTHING;
    UPDATE public.permissions SET full_permission_string = resource || ':' || action
     WHERE workspace_id IS NULL AND resource = 'users' AND full_permission_string IS NULL;

    INSERT INTO public.role_permissions (role_id, permission_id)
    SELECT ro.id, p.id
      FROM public.roles ro
      JOIN public.permissions p
        ON p.workspace_id IS NULL AND p.resource = 'users' AND p.action IN ('read', 'write')
     WHERE ro.name = 'admin' AND ro.workspace_id IS NOT NULL AND ro.workspace_id <> sys
    ON CONFLICT (role_id, permission_id) DO NOTHING;

    -- 4. Any remaining system-workspace permission (none are known) joins the
    --    catalog unless the catalog already has it, in which case 1 handled it.
    UPDATE public.permissions SET workspace_id = NULL WHERE workspace_id = sys;

    -- 5. System-workspace roles become platform roles, with their grants.
    UPDATE public.role_permissions SET workspace_id = NULL
     WHERE role_id IN (SELECT id FROM public.roles WHERE workspace_id = sys);
    UPDATE public.roles SET workspace_id = NULL WHERE workspace_id = sys;
    UPDATE public.role_permissions SET workspace_id = NULL WHERE workspace_id = sys;

    -- 6. Report, do not guess: system-workspace rows left anywhere else.
    FOR r IN
        SELECT c.relname
          FROM pg_class c
          JOIN pg_namespace s ON s.oid = c.relnamespace AND s.nspname = 'public'
          JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'workspace_id' AND NOT a.attisdropped
         WHERE c.relkind = 'r'
         ORDER BY 1
    LOOP
        EXECUTE format('SELECT count(*) FROM public.%I WHERE workspace_id::text = %L', r.relname, sys::text) INTO n;
        IF n > 0 THEN
            RAISE NOTICE 'platform rows: % has % row(s) in the system workspace; left in place', r.relname, n;
        END IF;
    END LOOP;
END $$;

-- 7. Keep the convention: no catalog row in the system workspace.
DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['permissions', 'roles', 'role_permissions'] LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_constraint
                        WHERE conrelid = ('public.' || t)::regclass
                          AND conname = 'ck_' || t || '_platform_is_null') THEN
            EXECUTE format(
                'ALTER TABLE public.%I ADD CONSTRAINT %I CHECK (workspace_id IS DISTINCT FROM %L::uuid)',
                t, 'ck_' || t || '_platform_is_null', '00000000-0000-0000-0000-000000000000');
        END IF;
    END LOOP;
END $$;

-- workspace_id index backfill (069). Kept identical to migrations/master/116_tenancy_ws_index_backfill.sql.
-- ============================================================================
-- 069: a full workspace_id-leading index on every workspace table (AS-080)
--
-- 048 created idx_<table>_tenancy_ws where a table had no index leading with
-- workspace_id. It counted partial indexes, which cannot serve an arbitrary
-- workspace-scoped query (cloud_permission had only
-- idx_cloud_permission_constrained ... WHERE constraint_state <> ...), and it
-- ran before 068 gave otp_entries a workspace_id. A fresh bootstrap re-runs
-- the step at its end, so fresh and upgraded databases differed by these
-- indexes (scripts/schema-parity.sh). This repeats the step, counting only
-- non-partial indexes.
--
-- Idempotent. 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

DO $$
DECLARE
    r record;
BEGIN
    FOR r IN
        SELECT c.relname
          FROM pg_class c
          JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'public'
          JOIN pg_attribute a ON a.attrelid = c.oid
                             AND a.attname = 'workspace_id'
                             AND NOT a.attisdropped
                             AND a.atttypid = 'uuid'::regtype
         WHERE c.relkind = 'r'
           AND NOT EXISTS (SELECT 1 FROM pg_index i
                            WHERE i.indrelid = c.oid AND i.indkey[0] = a.attnum
                              AND i.indpred IS NULL)
         ORDER BY c.relname
    LOOP
        EXECUTE format('CREATE INDEX IF NOT EXISTS %I ON public.%I (workspace_id)',
                       'idx_' || r.relname || '_tenancy_ws', r.relname);
    END LOOP;
END $$;

-- sync_configurations.entra_tenant_id (070). Kept identical to migrations/master/117_entra_tenant_id_expand.sql.
-- ============================================================================
-- 070: sync_configurations.entra_tenant_id (AS-097), expand step
--
-- The column that holds the Microsoft Entra *tenant* id was renamed to
-- entra_workspace_id by an over-eager tenant -> workspace rename. It is an
-- Entra directory id, not an AuthSec workspace. Expand -> backfill ->
-- contract:
--   expand (this file): add entra_tenant_id, copy existing values, and keep
--     the two columns equal with a trigger while binaries that still write
--     entra_workspace_id may be running.
--   contract (a later migration, after every running binary uses
--     entra_tenant_id): drop the trigger, its function and entra_workspace_id.
--
-- Idempotent. 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

ALTER TABLE public.sync_configurations
    ADD COLUMN IF NOT EXISTS entra_tenant_id character varying(500);

UPDATE public.sync_configurations
   SET entra_tenant_id = entra_workspace_id
 WHERE entra_tenant_id IS NULL AND entra_workspace_id IS NOT NULL;

CREATE OR REPLACE FUNCTION public.sync_configurations_entra_tenant_sync()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.entra_tenant_id    := COALESCE(NEW.entra_tenant_id, NEW.entra_workspace_id);
        NEW.entra_workspace_id := COALESCE(NEW.entra_workspace_id, NEW.entra_tenant_id);
    ELSIF NEW.entra_tenant_id IS DISTINCT FROM OLD.entra_tenant_id THEN
        NEW.entra_workspace_id := NEW.entra_tenant_id;
    ELSIF NEW.entra_workspace_id IS DISTINCT FROM OLD.entra_workspace_id THEN
        NEW.entra_tenant_id := NEW.entra_workspace_id;
    END IF;
    RETURN NEW;
END $$;

DROP TRIGGER IF EXISTS trg_sync_configurations_entra_tenant ON public.sync_configurations;
CREATE TRIGGER trg_sync_configurations_entra_tenant
    BEFORE INSERT OR UPDATE ON public.sync_configurations
    FOR EACH ROW EXECUTE FUNCTION public.sync_configurations_entra_tenant_sync();

-- resource_uri per workspace (071). Kept identical to migrations/master/118_resource_uri_per_workspace.sql.
-- ============================================================================
-- 071: resource_servers.resource_uri unique per workspace, not globally (AS-060)
--
-- resource_servers_workspace_resource_uri_uq (workspace_id, resource_uri)
-- already exists. The global unique index is dropped: a workspace that owns a
-- URI's host (a verified workspace_domains entry for the host or a parent
-- domain) may now register a URI another workspace registered first, and the
-- pre-workspace lookup resolves the URI to the owner's resource server
-- (services/resource_server_service.go GetByResourceURI). The application
-- refuses the same URI from a workspace that does not own its host, so an
-- unowned URI stays single-holder. The plain index on resource_uri stays for
-- the lookup.
--
-- Idempotent. 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

DROP INDEX IF EXISTS public.idx_resource_servers_resource_uri_active;
CREATE INDEX IF NOT EXISTS idx_resource_servers_resource_uri ON public.resource_servers (resource_uri);

-- workload identity provider issuer per workspace (072). Kept identical to migrations/master/119_wip_issuer_per_workspace.sql.
-- ============================================================================
-- 072: workload_identity_providers.issuer unique per workspace (AS-060)
--
-- A public issuer (GitHub Actions, a shared SPIRE server) could be federated
-- by one workspace only. The token endpoint now tries every active provider
-- registered for a token's issuer, each verifying the signature, audience and
-- trust domain and mapping the subject within its own workspace, and accepts
-- the token only when exactly one provider does (services/client_auth.go
-- authenticateSPIFFESVID). Expand first: the per-workspace unique index is
-- created before the global one is dropped.
--
-- Idempotent. 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

CREATE UNIQUE INDEX IF NOT EXISTS uq_wip_workspace_issuer
    ON public.workload_identity_providers (workspace_id, issuer);
DROP INDEX IF EXISTS public.uq_wip_issuer;
CREATE INDEX IF NOT EXISTS idx_wip_issuer ON public.workload_identity_providers (issuer);

-- embedded SPIRE control plane tables (120). Kept identical to migrations/master/120_spire_control_plane_tenancy.sql.
-- ============================================================================
-- 120: embedded SPIRE control plane tables, per workspace (AS-081)
--
-- The embedded SPIRE control plane (internal/spire, ENABLE_EMBEDDED_SPIRE)
-- queried agents, workload_entries, workloads, certificates,
-- attestation_policies, audit_icp_logs and workload_svids: tables of the old
-- per-tenant databases that the shared database never had. They are created
-- here with a spire_ prefix, owned by a workspace:
--
--   spire_agents                 attested nodes (agent SVIDs)
--   spire_join_tokens            single-use node attestation tokens; the
--                                token, not the caller, decides the workspace
--   spire_workload_entries       registration entries (selectors -> SPIFFE ID)
--   spire_workload_svids         X.509 SVIDs issued to workloads by agents
--   spire_attested_workloads     workloads attested directly (mTLS /v1/attest);
--                                spire_workloads is the headless registry and
--                                has a different shape
--   spire_certificates           certificates issued to attested workloads
--   spire_attestation_policies   attestation policies
--   spire_icp_audit_logs         attest / renew / revoke audit trail
--
-- Every table: workspace_id NOT NULL with a cascading FK to workspaces, a
-- workspace-leading index, per-workspace uniques, UNIQUE (workspace_id, id)
-- where children reference it, and row-level security
-- (tenancy_enable_rls). spire_join_tokens.token_hash stays globally unique:
-- it is a SHA-256 of 32 random bytes and is looked up before any workspace is
-- known.
--
-- spire_policies.name becomes unique per workspace instead of globally: the
-- policy engine now reads only the caller's workspace's policies.
--
-- Idempotent. 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.spire_agents (
    id                 uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id       uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    node_id            varchar(255) NOT NULL,
    spiffe_id          varchar(512) NOT NULL,
    attestation_type   varchar(100) NOT NULL,
    node_selectors     jsonb DEFAULT '{}'::jsonb NOT NULL,
    certificate_serial varchar(255),
    status             varchar(50) DEFAULT 'active' NOT NULL,
    cluster_name       varchar(255),
    join_token_id      uuid,
    last_seen          timestamptz,
    last_heartbeat     timestamptz,
    created_at         timestamptz DEFAULT now() NOT NULL,
    updated_at         timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT spire_agents_pkey PRIMARY KEY (id),
    CONSTRAINT spire_agents_status_check CHECK (status IN ('active', 'expired', 'revoked')),
    CONSTRAINT uq_spire_agents_workspace_id UNIQUE (workspace_id, id),
    CONSTRAINT uq_spire_agents_workspace_spiffe UNIQUE (workspace_id, spiffe_id),
    CONSTRAINT uq_spire_agents_workspace_node UNIQUE (workspace_id, node_id)
);
CREATE INDEX IF NOT EXISTS idx_spire_agents_workspace_status
    ON public.spire_agents (workspace_id, status);

CREATE TABLE IF NOT EXISTS public.spire_join_tokens (
    id               uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id     uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    token_hash       char(64) NOT NULL,
    description      text,
    created_by       uuid,
    expires_at       timestamptz NOT NULL,
    used_at          timestamptz,
    used_by_node_id  varchar(255),
    revoked_at       timestamptz,
    created_at       timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT spire_join_tokens_pkey PRIMARY KEY (id),
    CONSTRAINT uq_spire_join_tokens_workspace_id UNIQUE (workspace_id, id),
    CONSTRAINT uq_spire_join_tokens_hash UNIQUE (token_hash)
);
CREATE INDEX IF NOT EXISTS idx_spire_join_tokens_workspace_created
    ON public.spire_join_tokens (workspace_id, created_at DESC);

CREATE TABLE IF NOT EXISTS public.spire_workload_entries (
    id              uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id    uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    spiffe_id       varchar(512) NOT NULL,
    parent_id       varchar(512) DEFAULT '' NOT NULL,
    selectors       jsonb NOT NULL,
    ttl             integer,
    admin           boolean DEFAULT false NOT NULL,
    downstream      boolean DEFAULT false NOT NULL,
    federates_with  text[],
    dns_names       text[],
    spire_entry_id  varchar(255),
    created_at      timestamptz DEFAULT now() NOT NULL,
    updated_at      timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT spire_workload_entries_pkey PRIMARY KEY (id),
    CONSTRAINT uq_spire_workload_entries_workspace_id UNIQUE (workspace_id, id),
    CONSTRAINT uq_spire_workload_entries_workspace_spiffe UNIQUE (workspace_id, spiffe_id)
);
CREATE INDEX IF NOT EXISTS idx_spire_workload_entries_workspace_parent
    ON public.spire_workload_entries (workspace_id, parent_id);

CREATE TABLE IF NOT EXISTS public.spire_workload_svids (
    id               uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id     uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    entry_id         uuid NOT NULL,
    agent_spiffe_id  varchar(512),
    spiffe_id        varchar(512) NOT NULL,
    serial_number    varchar(255) NOT NULL,
    ttl              integer,
    issued_at        timestamptz DEFAULT now() NOT NULL,
    expires_at       timestamptz,
    revoked_at       timestamptz,
    created_at       timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT spire_workload_svids_pkey PRIMARY KEY (id),
    CONSTRAINT uq_spire_workload_svids_workspace_serial UNIQUE (workspace_id, serial_number),
    CONSTRAINT fk_spire_workload_svids_entry FOREIGN KEY (workspace_id, entry_id)
        REFERENCES public.spire_workload_entries (workspace_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_spire_workload_svids_workspace_entry
    ON public.spire_workload_svids (workspace_id, entry_id);

CREATE TABLE IF NOT EXISTS public.spire_attested_workloads (
    id                uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id      uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    spiffe_id         varchar(512) NOT NULL,
    selectors         jsonb DEFAULT '{}'::jsonb NOT NULL,
    vault_role        varchar(255) NOT NULL,
    status            varchar(50) DEFAULT 'active' NOT NULL,
    attestation_type  varchar(50) NOT NULL,
    created_at        timestamptz DEFAULT now() NOT NULL,
    updated_at        timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT spire_attested_workloads_pkey PRIMARY KEY (id),
    CONSTRAINT uq_spire_attested_workloads_workspace_id UNIQUE (workspace_id, id),
    CONSTRAINT uq_spire_attested_workloads_workspace_spiffe UNIQUE (workspace_id, spiffe_id)
);

CREATE TABLE IF NOT EXISTS public.spire_certificates (
    id                  uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id        uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    workload_id         uuid NOT NULL,
    serial_number       varchar(255) NOT NULL,
    sha256_fingerprint  varchar(128),
    spiffe_id           varchar(512) NOT NULL,
    cert_pem            text NOT NULL,
    ca_chain            jsonb DEFAULT '[]'::jsonb NOT NULL,
    issued_at           timestamptz DEFAULT now() NOT NULL,
    expires_at          timestamptz NOT NULL,
    revoked_at          timestamptz,
    status              varchar(50) DEFAULT 'active' NOT NULL,
    issue_type          varchar(50) NOT NULL,
    created_at          timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT spire_certificates_pkey PRIMARY KEY (id),
    CONSTRAINT uq_spire_certificates_workspace_id UNIQUE (workspace_id, id),
    CONSTRAINT uq_spire_certificates_workspace_serial UNIQUE (workspace_id, serial_number),
    CONSTRAINT fk_spire_certificates_workload FOREIGN KEY (workspace_id, workload_id)
        REFERENCES public.spire_attested_workloads (workspace_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_spire_certificates_workspace_workload
    ON public.spire_certificates (workspace_id, workload_id, status);

CREATE TABLE IF NOT EXISTS public.spire_attestation_policies (
    id                uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id      uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    name              varchar(255) NOT NULL,
    description       text,
    attestation_type  varchar(50) NOT NULL,
    selector_rules    jsonb DEFAULT '{}'::jsonb NOT NULL,
    vault_role        varchar(255) NOT NULL,
    ttl               integer DEFAULT 3600 NOT NULL,
    priority          integer DEFAULT 0 NOT NULL,
    enabled           boolean DEFAULT true NOT NULL,
    created_at        timestamptz DEFAULT now() NOT NULL,
    updated_at        timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT spire_attestation_policies_pkey PRIMARY KEY (id),
    CONSTRAINT uq_spire_attestation_policies_workspace_id UNIQUE (workspace_id, id),
    CONSTRAINT uq_spire_attestation_policies_workspace_name UNIQUE (workspace_id, name)
);
CREATE INDEX IF NOT EXISTS idx_spire_attestation_policies_workspace_type
    ON public.spire_attestation_policies (workspace_id, attestation_type);

CREATE TABLE IF NOT EXISTS public.spire_icp_audit_logs (
    id              uuid DEFAULT gen_random_uuid() NOT NULL,
    workspace_id    uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    event_type      varchar(50) NOT NULL,
    workload_id     varchar(255),
    certificate_id  varchar(255),
    spiffe_id       varchar(512),
    success         boolean NOT NULL,
    error_message   text,
    metadata        jsonb,
    ip_address      varchar(64),
    user_agent      text,
    created_at      timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT spire_icp_audit_logs_pkey PRIMARY KEY (id)
);
CREATE INDEX IF NOT EXISTS idx_spire_icp_audit_logs_workspace_created
    ON public.spire_icp_audit_logs (workspace_id, created_at DESC);

-- Audit rows are not rewritten (DELETE stays for retention and workspace
-- deletion, as for audit_events in 108).
CREATE OR REPLACE FUNCTION public.spire_icp_audit_logs_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'spire_icp_audit_logs rows are append-only';
END;
$$;
DROP TRIGGER IF EXISTS trg_spire_icp_audit_logs_immutable ON public.spire_icp_audit_logs;
CREATE TRIGGER trg_spire_icp_audit_logs_immutable
    BEFORE UPDATE ON public.spire_icp_audit_logs
    FOR EACH ROW EXECUTE FUNCTION public.spire_icp_audit_logs_immutable();

SELECT public.tenancy_enable_rls('public.spire_agents');
SELECT public.tenancy_enable_rls('public.spire_join_tokens');
SELECT public.tenancy_enable_rls('public.spire_workload_entries');
SELECT public.tenancy_enable_rls('public.spire_workload_svids');
SELECT public.tenancy_enable_rls('public.spire_attested_workloads');
SELECT public.tenancy_enable_rls('public.spire_certificates');
SELECT public.tenancy_enable_rls('public.spire_attestation_policies');
SELECT public.tenancy_enable_rls('public.spire_icp_audit_logs');

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authsec_tenant') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON
            public.spire_agents, public.spire_join_tokens,
            public.spire_workload_entries, public.spire_workload_svids,
            public.spire_attested_workloads, public.spire_certificates,
            public.spire_attestation_policies, public.spire_icp_audit_logs
        TO authsec_tenant;
    END IF;
END $$;

-- spire_policies.name: unique per workspace (expand, then drop the global one).
CREATE UNIQUE INDEX IF NOT EXISTS uq_spire_policies_workspace_name
    ON public.spire_policies (workspace_id, name);
DROP INDEX IF EXISTS public.idx_spire_policies_name;

-- RLS fails closed for the restricted role (130). Kept identical to migrations/master/130_rls_restricted_role_strict.sql.
-- ============================================================================
-- 130: RLS fails closed for the restricted role (ADR-0001 §4.4, Phase 6)
--
-- The tenancy_isolation policy let every row through when app.workspace_id
-- was unset (the ADR's transitional clause), for every role. The scoped layer
-- (internal/tenancy) always sets app.workspace_id and switches to
-- authsec_tenant, so a statement of that role without the setting would be a
-- bug -- and it saw every workspace's rows. Now:
--
--   - authsec_tenant without app.workspace_id sees and writes nothing;
--   - with it set, every role sees only that workspace (unchanged);
--   - other roles without it keep the transitional allowance. Those are the
--     application's own connections outside the scoped layer and platform
--     jobs; ADR §4.4's authsec_platform BYPASSRLS role replaces this once the
--     production role layout is confirmed (a superuser deploy step).
--
-- tenancy_enable_rls is redefined and re-applied to every table that has the
-- policy. Idempotent. 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

CREATE OR REPLACE FUNCTION public.tenancy_unscoped_allowed() RETURNS boolean
LANGUAGE sql STABLE AS $$
    SELECT public.tenancy_current_workspace() IS NULL
       AND current_user <> 'authsec_tenant'
$$;

CREATE OR REPLACE FUNCTION public.tenancy_enable_rls(tbl regclass) RETURNS void
LANGUAGE plpgsql AS $$
DECLARE
    col_type text;
    ws       text;
    null_ok  boolean;
BEGIN
    SELECT format_type(a.atttypid, a.atttypmod) INTO col_type
      FROM pg_attribute a
     WHERE a.attrelid = tbl AND a.attname = 'workspace_id' AND NOT a.attisdropped;
    IF col_type IS NULL THEN
        RAISE EXCEPTION 'tenancy_enable_rls: % has no workspace_id column', tbl;
    END IF;

    -- Compare as the column's type (two legacy tables store text).
    IF col_type = 'uuid' THEN
        ws := 'public.tenancy_current_workspace()';
    ELSE
        ws := 'public.tenancy_current_workspace()::text';
    END IF;

    -- Platform catalog tables keep their shared (workspace_id IS NULL) rows
    -- readable; everywhere else NULL rows are not a tenant's to see.
    null_ok := tbl::text IN ('permissions', 'roles', 'role_permissions',
                             'trusted_issuers', 'oidc_providers', 'sod_rules');

    EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', tbl);
    EXECUTE format('ALTER TABLE %s FORCE ROW LEVEL SECURITY', tbl);
    EXECUTE format('DROP POLICY IF EXISTS tenancy_isolation ON %s', tbl);
    EXECUTE format(
        'CREATE POLICY tenancy_isolation ON %s
           USING (public.tenancy_unscoped_allowed()%s OR workspace_id = %s)
           WITH CHECK (public.tenancy_unscoped_allowed() OR workspace_id = %s)',
        tbl,
        CASE WHEN null_ok THEN ' OR (workspace_id IS NULL AND public.tenancy_current_workspace() IS NOT NULL)' ELSE '' END,
        ws, ws);
END;
$$;

DO $$
DECLARE
    r record;
BEGIN
    FOR r IN
        SELECT DISTINCT format('%I.%I', schemaname, tablename) AS tbl
          FROM pg_policies
         WHERE policyname = 'tenancy_isolation' AND schemaname = 'public'
    LOOP
        PERFORM public.tenancy_enable_rls(r.tbl::regclass);
    END LOOP;
END $$;

-- ============================================================================
-- 131: row-level security on every workspace table; members' user rows
--
-- 1. 111 enabled RLS on the tables that had workspace_id when it ran. A table
--    created by a migration that sorts before 111 but was applied after it
--    (047-059 on a database built from the tenancy branch before it merged
--    authsec-staging) was left without the policy. Every public table with a
--    workspace_id column and no tenancy_isolation policy gets it now.
--    Idempotent; a table that already has the policy is not touched.
--
-- 2. An operator may hold memberships in workspaces other than their home one
--    (ADR-0001 §3). Under RLS a workspace saw only the users homed in it, so
--    such a member vanished from every member read of that workspace (owner
--    rules, reviews, approvals). The users table gains a second, SELECT-only
--    policy: a user row is readable in a workspace that has a membership row
--    for it. Writes stay limited to the home workspace (tenancy_isolation's
--    WITH CHECK); the membership subquery is itself under RLS, so it sees
--    only the current workspace's memberships.
--
-- 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

DO $$
DECLARE
    t regclass;
BEGIN
    FOR t IN
        SELECT c.oid::regclass
          FROM pg_class c
          JOIN pg_namespace n ON n.oid = c.relnamespace
          JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'workspace_id' AND NOT a.attisdropped
         WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
           AND NOT EXISTS (SELECT 1 FROM pg_policies p
                            WHERE p.schemaname = 'public' AND p.tablename = c.relname
                              AND p.policyname = 'tenancy_isolation')
         ORDER BY 1
    LOOP
        PERFORM public.tenancy_enable_rls(t);
    END LOOP;
END $$;

DROP POLICY IF EXISTS tenancy_member_users ON public.users;
CREATE POLICY tenancy_member_users ON public.users
    FOR SELECT
    USING (EXISTS (SELECT 1 FROM public.workspace_memberships m
                    WHERE m.user_id = users.id
                      AND m.workspace_id = public.tenancy_current_workspace()));

-- 132: iga_gov_notification is unique per workspace
-- (see 132_iga_gov_notification_unique_per_workspace.sql).
CREATE UNIQUE INDEX IF NOT EXISTS iga_gov_notification_ws_subject_channel_recipient_key
    ON public.iga_gov_notification (workspace_id, subject_kind, subject_id, channel, recipient);

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = 'public.iga_gov_notification'::regclass
                      AND conname = 'iga_gov_notification_ws_subject_channel_recipient_key') THEN
        ALTER TABLE public.iga_gov_notification
            ADD CONSTRAINT iga_gov_notification_ws_subject_channel_recipient_key
            UNIQUE USING INDEX iga_gov_notification_ws_subject_channel_recipient_key;
    END IF;
END $$;

ALTER TABLE public.iga_gov_notification
    DROP CONSTRAINT IF EXISTS iga_gov_notification_subject_kind_subject_id_channel_recipi_key;

-- ============================================================================
-- 133: iga_gov_job's kind CHECK carries every job kind
--
-- 052 was edited in place (eef366a0) to add the kind 'resolve_unknown' to
-- the iga_gov_job.kind CHECK. A database that applied the earlier 052 still
-- has the old constraint, refuses a resolve_unknown job, and is not caught
-- by the runner (052 is recorded as applied). The constraint is re-created
-- here with 052's current kind list (repositories.GovJobKinds; checked by
-- tests/igagovschema TestGovJobKindsMatch052Check).
--
-- Idempotent: dropped and re-added under its own name, skipped when the
-- table does not exist. 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

DO $$
BEGIN
    IF to_regclass('public.iga_gov_job') IS NOT NULL THEN
        ALTER TABLE public.iga_gov_job DROP CONSTRAINT IF EXISTS iga_gov_job_kind_check;
        ALTER TABLE public.iga_gov_job ADD CONSTRAINT iga_gov_job_kind_check
            CHECK (kind IN ('evaluate_owner_rules','compile_plans','notify','refresh_activity',
                            'observe_tick','deploy','verify','drift_check','verify_binding','iac_sync',
                            'prune_evidence','metrics_rollup','resolve_unknown'));
    END IF;
END $$;
-- ============================================================================
-- 134: iga_gov_job's kind CHECK keeps the R2 kinds; RLS on the R1b/R2/R3
--      tables of a database that applied 060-062 after 131
--
-- 1. 133 re-created iga_gov_job_kind_check with the kinds of 052 (up to
--    resolve_unknown). 061 (R2, merged from authsec-staging) had widened the
--    same CHECK with 'temp_grant', 'session_revoke' and 'time_bound'; 133 runs
--    after 061 on every database (fresh: 001 then 002..133 in order;
--    upgraded staging: 133 is new) and dropped them, so R2 jobs were refused
--    and VerifyPolicyR2Schema kept IGA_POLICY_R2 misconfigured. The CHECK is
--    re-created with every kind (repositories.GovJobKinds; checked by
--    tests/igagovschema TestGovJobKindsMatch052Check).
--
-- 2. 060-062 sort before 111 but a database built from the tenancy branch
--    before it merged authsec-staging applies them after 111 and 131, and
--    their tables were left without the tenancy_isolation policy. Every
--    public table with a workspace_id column and no policy gets it (131's
--    loop, again). A fresh or upgraded staging database already has it.
--
-- Idempotent. 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

DO $$
BEGIN
    IF to_regclass('public.iga_gov_job') IS NOT NULL THEN
        ALTER TABLE public.iga_gov_job DROP CONSTRAINT IF EXISTS iga_gov_job_kind_check;
        ALTER TABLE public.iga_gov_job ADD CONSTRAINT iga_gov_job_kind_check
            CHECK (kind IN ('evaluate_owner_rules','compile_plans','notify','refresh_activity',
                            'observe_tick','deploy','verify','drift_check','verify_binding','iac_sync',
                            'prune_evidence','metrics_rollup','resolve_unknown',
                            'temp_grant','session_revoke','time_bound'));
    END IF;
END $$;

DO $$
DECLARE
    t regclass;
BEGIN
    FOR t IN
        SELECT c.oid::regclass
          FROM pg_class c
          JOIN pg_namespace n ON n.oid = c.relnamespace
          JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'workspace_id' AND NOT a.attisdropped
         WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
           AND NOT EXISTS (SELECT 1 FROM pg_policies p
                            WHERE p.schemaname = 'public' AND p.tablename = c.relname
                              AND p.policyname = 'tenancy_isolation')
         ORDER BY 1
    LOOP
        PERFORM public.tenancy_enable_rls(t);
    END LOOP;
END $$;

-- ============================================================================
-- 135: iga_gov_plan_kind_chk is NULL-safe (R2, DECISION R2-13)
--
-- 061 admits a split / split_revert plan delivered DIRECTLY only when its
-- subject is a Lambda function: (diff -> 'split' ->> 'subject_kind') =
-- 'lambda_function'. For a plan whose diff names no subject kind that
-- comparison is NULL, and a CHECK whose result is NULL passes -- so any
-- direct split without a subject kind was accepted. The comparison now
-- treats a missing kind as not a Lambda function. Every row valid under 061's
-- intent stays valid; the constraint is added NOT VALID and then validated
-- (a row that slipped through before would fail the validation and is left
-- for review rather than blocking the upgrade).
-- 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

ALTER TABLE iga_gov_plan DROP CONSTRAINT IF EXISTS iga_gov_plan_kind_chk;
ALTER TABLE iga_gov_plan ADD CONSTRAINT iga_gov_plan_kind_chk CHECK (
    (kind IN ('split','split_revert')) = (desired_attachment = 'unchanged')
    AND (kind <> 'apply' OR desired_attachment = 'present')
    AND (kind NOT IN ('split','split_revert') OR delivery IN ('iac_pr','export')
         OR (delivery = 'direct' AND (eligibility = 'ineligible'
             OR (eligibility = 'eligible'
                 AND COALESCE(diff -> 'split' ->> 'subject_kind', '') = 'lambda_function'))))) NOT VALID;

DO $$
BEGIN
    ALTER TABLE iga_gov_plan VALIDATE CONSTRAINT iga_gov_plan_kind_chk;
EXCEPTION WHEN check_violation THEN
    RAISE NOTICE '135: existing iga_gov_plan rows violate iga_gov_plan_kind_chk (a direct split without a Lambda subject); constraint left NOT VALID for review';
END $$;

-- ============================================================================
-- 136: R3 runtime holds and budgets reference their policy, version and
-- resumed decision within their own workspace
--
-- 062 left iga_gov_runtime_hold.policy_id / version_id / resumed_decision_id
-- and iga_gov_runtime_budget.version_id as bare uuids, so a row could name
-- another workspace's policy, version or decision. They get composite keys
-- on (workspace_id, ...), the same shape 062 already uses for the budget's
-- policy and the budget entry's version. Added NOT VALID, then validated;
-- a row that already names another workspace's object leaves the key NOT
-- VALID (new rows are still checked) and is reported for review.
-- 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

DO $$
DECLARE
    k record;
BEGIN
    FOR k IN SELECT * FROM (VALUES
        ('iga_gov_runtime_hold', 'iga_gov_rth_policy_ws_fkey',
         'FOREIGN KEY (workspace_id, policy_id) REFERENCES public.iga_gov_policy (workspace_id, id) ON DELETE CASCADE'),
        ('iga_gov_runtime_hold', 'iga_gov_rth_version_ws_fkey',
         'FOREIGN KEY (workspace_id, version_id, policy_id) REFERENCES public.iga_gov_runtime_version (workspace_id, id, policy_id) ON DELETE CASCADE'),
        ('iga_gov_runtime_hold', 'iga_gov_rth_resumed_decision_ws_fkey',
         'FOREIGN KEY (workspace_id, resumed_decision_id) REFERENCES public.iga_gov_runtime_decision (workspace_id, id)'),
        ('iga_gov_runtime_budget', 'iga_gov_rtb_version_ws_fkey',
         'FOREIGN KEY (workspace_id, version_id, policy_id) REFERENCES public.iga_gov_runtime_version (workspace_id, id, policy_id) ON DELETE CASCADE')
    ) AS v(tbl, name, def)
    LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = k.name) THEN
            EXECUTE format('ALTER TABLE public.%I ADD CONSTRAINT %I %s NOT VALID', k.tbl, k.name, k.def);
        END IF;
        BEGIN
            EXECUTE format('ALTER TABLE public.%I VALIDATE CONSTRAINT %I', k.tbl, k.name);
        EXCEPTION WHEN foreign_key_violation THEN
            RAISE NOTICE '136: % has rows naming another workspace''s object; % left NOT VALID for review', k.tbl, k.name;
        END;
    END LOOP;
END $$;

-- ============================================================================
-- 138: deleting an ended access policy hides it (iga_gov_policy.deleted_at).
-- Same block as migrations/master/138_access_policy_delete.sql.
-- ============================================================================

ALTER TABLE public.iga_gov_policy ADD COLUMN IF NOT EXISTS deleted_at timestamptz;

CREATE INDEX IF NOT EXISTS idx_iga_gov_policy_not_deleted
  ON public.iga_gov_policy (workspace_id, family) WHERE deleted_at IS NULL;

-- ============================================================================
-- 139: per-connector schedule for automatic AWS rescans (cloud_scan_schedule)
-- Same block as migrations/master/139_cloud_scan_schedule.sql.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.cloud_scan_schedule (
    connector_id     uuid        PRIMARY KEY,
    workspace_id     uuid        NOT NULL,
    enabled          boolean     NOT NULL DEFAULT false,
    -- 6 hours .. 7 days. Hourly is deliberately not offered (API cost and
    -- throttling for little gain until events exist).
    interval_minutes integer     NOT NULL DEFAULT 1440,
    next_due_at      timestamptz,
    last_enqueued_at timestamptz,
    -- Scheduled runs older than this do not count toward the pause decision.
    -- Set when the schedule is turned on or resumed, so a resumed schedule is
    -- not paused again by the failures that paused it.
    streak_since     timestamptz,
    -- '' = not paused. Otherwise a short code and the last error.
    paused_reason    text        NOT NULL DEFAULT '',
    updated_by       text        NOT NULL DEFAULT '',
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT cloud_scan_schedule_interval_chk
        CHECK (interval_minutes BETWEEN 360 AND 10080),
    -- Workspace-qualified, like every cloud_* table (027): a schedule cannot
    -- name another workspace's connector.
    CONSTRAINT cloud_scan_schedule_connector_fkey
        FOREIGN KEY (workspace_id, connector_id)
        REFERENCES public.cloud_connector (workspace_id, id) ON DELETE CASCADE
);

-- The scheduler's due-scan query reads only schedules that are on and not paused.
CREATE INDEX IF NOT EXISTS idx_cloud_scan_schedule_due
    ON public.cloud_scan_schedule (next_due_at)
    WHERE enabled AND paused_reason = '';

COMMENT ON TABLE public.cloud_scan_schedule IS
    'When an AWS connector rescans itself. The scans it causes are cloud_scan_run rows with trigger = scheduled.';

-- Required for every workspace table; guarded as in 137_access_policies.sql.
DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.cloud_scan_schedule');
    END IF;
END $$;

-- ============================================================================
-- 140: a chosen time of day, timezone and weekday for automatic AWS rescans.
--
-- Until now a schedule ran one interval after it was turned on, so the time of
-- day was whenever an administrator happened to switch it on. These columns let
-- the administrator choose it. All three are optional: time_of_day_minutes NULL
-- keeps the original behaviour, so every existing schedule is unchanged.
--
--   time_of_day_minutes  minutes after local midnight, on a quarter hour.
--   timezone             IANA zone name the time is read in. UTC by default.
--   day_of_week          0 = Sunday .. 6 = Saturday. Used by weekly schedules.
--
-- Expand only. Idempotent: safe to run again.
-- 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

ALTER TABLE public.cloud_scan_schedule
    ADD COLUMN IF NOT EXISTS time_of_day_minutes integer,
    ADD COLUMN IF NOT EXISTS timezone            text     NOT NULL DEFAULT 'UTC',
    ADD COLUMN IF NOT EXISTS day_of_week         smallint;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'cloud_scan_schedule_time_chk') THEN
        ALTER TABLE public.cloud_scan_schedule
            ADD CONSTRAINT cloud_scan_schedule_time_chk
            CHECK (time_of_day_minutes IS NULL
                   OR (time_of_day_minutes BETWEEN 0 AND 1439 AND time_of_day_minutes % 15 = 0));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'cloud_scan_schedule_weekday_chk') THEN
        ALTER TABLE public.cloud_scan_schedule
            ADD CONSTRAINT cloud_scan_schedule_weekday_chk
            CHECK (day_of_week IS NULL OR day_of_week BETWEEN 0 AND 6);
    END IF;
END $$;

-- 144_azure_access_policies: access policies on Azure resources (role
-- assignments AuthSec creates, or removes and restores).
CREATE TABLE IF NOT EXISTS iga_gov_azure_access (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id        uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  policy_id           uuid NOT NULL,
  version_id          uuid NOT NULL,
  connector_id        uuid NOT NULL,
  identity_account_id uuid NOT NULL,
  tenant_id           text NOT NULL,
  subscription_id     text NOT NULL,
  principal_id        text NOT NULL,
  principal_type      text NOT NULL DEFAULT 'ServicePrincipal',
  principal_name      text NOT NULL DEFAULT '',
  scope               text NOT NULL CHECK (scope LIKE '/subscriptions/%'),
  effect              text NOT NULL CHECK (effect IN ('allow','deny')),
  access              jsonb NOT NULL DEFAULT '[]'::jsonb,
  -- allow: the role AuthSec assigns and the assignment's fixed name.
  role_definition_id  text NOT NULL DEFAULT '',
  assignment_name     text NOT NULL DEFAULT '',
  -- block: the assignments removed, each as it was (azure.RoleAssignmentSpec).
  revoked             jsonb NOT NULL DEFAULT '[]'::jsonb,
  state               text NOT NULL DEFAULT 'approved' CHECK (state IN ('approved','deploying','active','expiring','expired','revoked','failed')),
  state_reason        text NOT NULL DEFAULT '',
  end_reason          text NOT NULL DEFAULT '',
  drift               text NOT NULL DEFAULT '',
  starts_at           timestamptz,
  expires_at          timestamptz NOT NULL,
  deployed_at         timestamptz,
  verified_at         timestamptz,
  last_readback_at    timestamptz,
  ended_at            timestamptz,
  created_by          uuid NOT NULL REFERENCES users(id),
  ops                 jsonb NOT NULL DEFAULT '[]'::jsonb,
  created_at          timestamptz NOT NULL DEFAULT now(),
  updated_at          timestamptz NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, id),
  FOREIGN KEY (workspace_id, version_id, policy_id) REFERENCES iga_gov_access_policy_version (workspace_id, id, policy_id),
  CONSTRAINT iga_gov_aa_window_chk CHECK (expires_at > created_at AND (starts_at IS NULL OR starts_at < expires_at))
);
CREATE INDEX IF NOT EXISTS idx_iga_gov_azure_access_policy ON iga_gov_azure_access (workspace_id, policy_id, version_id);
CREATE INDEX IF NOT EXISTS idx_iga_gov_azure_access_live ON iga_gov_azure_access (state)
  WHERE state IN ('approved','deploying','active','expiring');

DO $$
BEGIN
    IF to_regclass('public.iga_gov_job') IS NOT NULL THEN
        ALTER TABLE public.iga_gov_job DROP CONSTRAINT IF EXISTS iga_gov_job_kind_check;
        ALTER TABLE public.iga_gov_job ADD CONSTRAINT iga_gov_job_kind_check
            CHECK (kind IN ('evaluate_owner_rules','compile_plans','notify','refresh_activity',
                            'observe_tick','deploy','verify','drift_check','verify_binding','iac_sync',
                            'prune_evidence','metrics_rollup','resolve_unknown',
                            'temp_grant','session_revoke','time_bound','azure_access'));
    END IF;
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.iga_gov_azure_access');
    END IF;
END $$;

-- ============================================================================
-- 145: cloud_scan_schedule's workspace index (idx_<table>_tenancy_ws, 048).
-- Same block as migrations/master/145_cloud_scan_schedule_tenancy_index.sql.
-- ============================================================================

CREATE INDEX IF NOT EXISTS idx_cloud_scan_schedule_tenancy_ws
    ON public.cloud_scan_schedule (workspace_id);

-- ============================================================================
-- 146: Kubernetes access policies (iga_gov_k8s_access, job k8s_access,
-- binding-subject instructions, discovery_sources.enforcement_bindings).
-- Same objects as migrations/master/146_k8s_access_policies.sql.
-- ============================================================================

CREATE TABLE IF NOT EXISTS iga_gov_k8s_access (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id        uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  policy_id           uuid NOT NULL,
  version_id          uuid NOT NULL,
  -- The discovery source (in-cluster agent) that saw the binding and acts on it.
  connector_id        uuid NOT NULL,
  identity_account_id uuid NOT NULL,
  cluster             text NOT NULL CHECK (cluster <> ''),
  binding_kind        text NOT NULL CHECK (binding_kind IN ('RoleBinding','ClusterRoleBinding')),
  binding_namespace   text NOT NULL DEFAULT '',
  binding_name        text NOT NULL CHECK (binding_name <> ''),
  role_kind           text NOT NULL CHECK (role_kind IN ('Role','ClusterRole')),
  role_name           text NOT NULL,
  -- The subject removed: {kind, name, namespace}.
  subject             jsonb NOT NULL,
  effect              text NOT NULL CHECK (effect IN ('deny')),
  access              jsonb NOT NULL DEFAULT '[]'::jsonb,
  -- What the agent reported removing: the binding's uid and the subject's
  -- position, so the restore re-adds it to the same object only.
  removed             jsonb NOT NULL DEFAULT '{}'::jsonb,
  -- The open instruction the row waits on (provisioning_instructions.id).
  instruction_id      uuid,
  state               text NOT NULL DEFAULT 'approved' CHECK (state IN ('approved','deploying','active','expiring','expired','revoked','failed')),
  state_reason        text NOT NULL DEFAULT '',
  end_reason          text NOT NULL DEFAULT '',
  drift               text NOT NULL DEFAULT '',
  starts_at           timestamptz,
  expires_at          timestamptz NOT NULL,
  deployed_at         timestamptz,
  verified_at         timestamptz,
  last_readback_at    timestamptz,
  ended_at            timestamptz,
  created_by          uuid NOT NULL REFERENCES users(id),
  ops                 jsonb NOT NULL DEFAULT '[]'::jsonb,
  created_at          timestamptz NOT NULL DEFAULT now(),
  updated_at          timestamptz NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, id),
  FOREIGN KEY (workspace_id, version_id, policy_id) REFERENCES iga_gov_access_policy_version (workspace_id, id, policy_id),
  CONSTRAINT iga_gov_ka_window_chk CHECK (expires_at > created_at AND (starts_at IS NULL OR starts_at < expires_at)),
  CONSTRAINT iga_gov_ka_namespace_chk CHECK ((binding_kind = 'RoleBinding') = (binding_namespace <> ''))
);
CREATE INDEX IF NOT EXISTS idx_iga_gov_k8s_access_policy ON iga_gov_k8s_access (workspace_id, policy_id, version_id);
CREATE INDEX IF NOT EXISTS idx_iga_gov_k8s_access_live ON iga_gov_k8s_access (state)
  WHERE state IN ('approved','deploying','active','expiring');

ALTER TABLE public.discovery_sources ADD COLUMN IF NOT EXISTS enforcement_bindings boolean NOT NULL DEFAULT false;

DO $$
BEGIN
    IF to_regclass('public.iga_gov_job') IS NOT NULL THEN
        ALTER TABLE public.iga_gov_job DROP CONSTRAINT IF EXISTS iga_gov_job_kind_check;
        ALTER TABLE public.iga_gov_job ADD CONSTRAINT iga_gov_job_kind_check
            CHECK (kind IN ('evaluate_owner_rules','compile_plans','notify','refresh_activity',
                            'observe_tick','deploy','verify','drift_check','verify_binding','iac_sync',
                            'prune_evidence','metrics_rollup','resolve_unknown',
                            'temp_grant','session_revoke','time_bound','azure_access','k8s_access'));
    END IF;
    IF to_regclass('public.provisioning_instructions') IS NOT NULL THEN
        ALTER TABLE public.provisioning_instructions DROP CONSTRAINT IF EXISTS provisioning_instructions_kind_chk;
        ALTER TABLE public.provisioning_instructions ADD CONSTRAINT provisioning_instructions_kind_chk
            CHECK (kind IN ('quarantine', 'unquarantine', 'verify_uptake',
                            'evict_pods', 'delete_workload', 'force_delete_pods',
                            'remove_binding_subject', 'restore_binding_subject'));
    END IF;
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.iga_gov_k8s_access');
    END IF;
END $$;

-- ============================================================================
-- 147: CloudTrail read cursors for model-call evidence (cloud_trail_cursor).
-- Same block as migrations/master/147_cloud_trail_cursor.sql.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.cloud_trail_cursor (
    id              uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id    uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    connector_id    uuid        NOT NULL,
    region          text        NOT NULL,
    stream          text        NOT NULL,
    -- The window the last successful read was asked to settle: from the
    -- previous read_to (or the 90-day limit) ...
    window_from     timestamptz NOT NULL,
    -- ... how far back it actually reached (= window_from unless a cap was
    -- hit) ...
    covered_from    timestamptz NOT NULL,
    -- ... and the high-water mark the next read starts from.
    read_to         timestamptz NOT NULL,
    partial         boolean     NOT NULL DEFAULT false,
    pages           integer     NOT NULL DEFAULT 0,
    events          integer     NOT NULL DEFAULT 0,
    -- The last failed attempt, '' after a successful one.
    last_error      text        NOT NULL DEFAULT '',
    last_attempt_at timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT cloud_trail_cursor_stream_chk CHECK (stream IN ('general', 'bedrock')),
    CONSTRAINT cloud_trail_cursor_region_chk CHECK (region <> ''),
    CONSTRAINT cloud_trail_cursor_window_chk
        CHECK (window_from <= covered_from AND covered_from <= read_to),
    CONSTRAINT cloud_trail_cursor_counts_chk CHECK (pages >= 0 AND events >= 0),
    -- Workspace-qualified, like every cloud_* table (027): a cursor cannot
    -- name another workspace's connector.
    CONSTRAINT cloud_trail_cursor_connector_fkey
        FOREIGN KEY (workspace_id, connector_id)
        REFERENCES public.cloud_connector (workspace_id, id) ON DELETE CASCADE,
    -- One cursor per stream per region per connector. Leads with
    -- workspace_id, so it is also the table's workspace index.
    CONSTRAINT uq_cloud_trail_cursor
        UNIQUE (workspace_id, connector_id, region, stream)
);

COMMENT ON TABLE public.cloud_trail_cursor IS
    'How far CloudTrail LookupEvents was read per connector, region and stream (general | bedrock); partial = a page cap left [window_from, covered_from) unread.';

-- Required for every workspace table; guarded as in 139_cloud_scan_schedule.sql.
DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.cloud_trail_cursor');
    END IF;
END $$;

-- ============================================================================
-- 148: agent runtime inference on AWS (agent_suggestion, agent_finding).
-- Same objects as migrations/master/148_agent_runtime_inference.sql.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.agent_suggestion (
    id             uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id   uuid        NOT NULL,
    -- The workload incarnation (iga_workload is one row per incarnation).
    workload_id    uuid        NOT NULL,
    -- The account whose evidence proposed it.
    connector_id   uuid        NOT NULL,
    -- The identity whose model calls are the evidence (cloud_identity).
    identity_id    uuid,
    rule           text        NOT NULL,
    rule_version   integer     NOT NULL,
    evidence       jsonb       NOT NULL DEFAULT '{}'::jsonb,
    state          text        NOT NULL DEFAULT 'pending',
    -- The deciding user (confirmed, dismissed); NULL for a superseded row,
    -- which the system closed. A user id, never an email.
    decided_by     uuid,
    decided_at     timestamptz,
    -- Dismiss: the person's reason. Confirm: the classification reason.
    -- Superseded: classified | shared_role.
    reason         text        NOT NULL DEFAULT '',
    -- Confirm: the classification decision it ran (same transaction).
    decision_id    uuid,
    operation_id   uuid,
    version        integer     NOT NULL DEFAULT 1,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT agent_suggestion_pkey PRIMARY KEY (id),
    CONSTRAINT agent_suggestion_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT agent_suggestion_workspace_id_key UNIQUE (workspace_id, id),
    -- One row per incarnation: a dismissed row is never replaced.
    CONSTRAINT agent_suggestion_workload_key UNIQUE (workspace_id, workload_id),
    CONSTRAINT agent_suggestion_workload_fkey FOREIGN KEY (workspace_id, workload_id)
        REFERENCES public.iga_workload (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT agent_suggestion_connector_fkey FOREIGN KEY (workspace_id, connector_id)
        REFERENCES public.cloud_connector (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT agent_suggestion_identity_fkey FOREIGN KEY (identity_id)
        REFERENCES public.cloud_identity (id) ON DELETE SET NULL,
    CONSTRAINT agent_suggestion_decision_fkey FOREIGN KEY (workspace_id, decision_id)
        REFERENCES public.iga_workload_classification (workspace_id, id),
    CONSTRAINT agent_suggestion_state_chk
        CHECK (state IN ('pending', 'confirmed', 'dismissed', 'superseded')),
    CONSTRAINT agent_suggestion_rule_chk CHECK (rule <> '' AND rule_version > 0),
    CONSTRAINT agent_suggestion_version_chk CHECK (version > 0),
    CONSTRAINT agent_suggestion_decided_chk
        CHECK ((state = 'pending') = (decided_at IS NULL)),
    CONSTRAINT agent_suggestion_decider_chk
        CHECK (state NOT IN ('confirmed', 'dismissed') OR decided_by IS NOT NULL),
    CONSTRAINT agent_suggestion_reason_chk
        CHECK (state NOT IN ('dismissed', 'superseded') OR reason <> ''),
    CONSTRAINT agent_suggestion_confirm_chk
        CHECK (state <> 'confirmed' OR (decision_id IS NOT NULL AND operation_id IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS idx_agent_suggestion_state
    ON public.agent_suggestion (workspace_id, state, created_at DESC, id);
CREATE INDEX IF NOT EXISTS idx_agent_suggestion_connector
    ON public.agent_suggestion (workspace_id, connector_id);
CREATE INDEX IF NOT EXISTS idx_agent_suggestion_identity
    ON public.agent_suggestion (identity_id) WHERE identity_id IS NOT NULL;

COMMENT ON TABLE public.agent_suggestion IS
    'Likely agents proposed from observed behaviour (rule aws_agent_suggest_v1), one per workload incarnation. Never sets classification.';

CREATE TABLE IF NOT EXISTS public.agent_finding (
    id            uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id  uuid        NOT NULL,
    connector_id  uuid        NOT NULL,
    kind          text        NOT NULL,
    -- What the finding is about, stable across scans: the identity's ARN and
    -- immutable id (shared_role, human_credentials, long_lived_key) or the
    -- secret's ARN (model_key_secret).
    subject_key   text        NOT NULL,
    -- The identity it names, when it names one (cloud_identity).
    identity_id   uuid,
    -- References and display: {arn, name, kind, workloads[], secret{}...}.
    subject       jsonb       NOT NULL DEFAULT '{}'::jsonb,
    evidence      jsonb       NOT NULL DEFAULT '{}'::jsonb,
    state         text        NOT NULL DEFAULT 'open',
    first_seen    timestamptz NOT NULL DEFAULT now(),
    last_seen     timestamptz NOT NULL DEFAULT now(),
    resolved_at   timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT agent_finding_pkey PRIMARY KEY (id),
    CONSTRAINT agent_finding_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT agent_finding_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT agent_finding_subject_key UNIQUE (workspace_id, kind, subject_key),
    CONSTRAINT agent_finding_connector_fkey FOREIGN KEY (workspace_id, connector_id)
        REFERENCES public.cloud_connector (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT agent_finding_identity_fkey FOREIGN KEY (identity_id)
        REFERENCES public.cloud_identity (id) ON DELETE SET NULL,
    CONSTRAINT agent_finding_kind_chk
        CHECK (kind IN ('shared_role', 'human_credentials', 'long_lived_key', 'model_key_secret')),
    CONSTRAINT agent_finding_subject_chk CHECK (subject_key <> ''),
    CONSTRAINT agent_finding_state_chk CHECK (state IN ('open', 'resolved')),
    CONSTRAINT agent_finding_resolved_chk CHECK ((state = 'resolved') = (resolved_at IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS idx_agent_finding_list
    ON public.agent_finding (workspace_id, state, kind, last_seen DESC, id);
CREATE INDEX IF NOT EXISTS idx_agent_finding_connector
    ON public.agent_finding (workspace_id, connector_id, state);
CREATE INDEX IF NOT EXISTS idx_agent_finding_identity
    ON public.agent_finding (identity_id) WHERE identity_id IS NOT NULL;

COMMENT ON TABLE public.agent_finding IS
    'Risky credentials and identities of AI workloads on AWS: shared roles, human or long-lived credentials, model-key secrets (names only).';

-- Required for every workspace table; guarded as in 139 and 146.
DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agent_suggestion');
        PERFORM public.tenancy_enable_rls('public.agent_finding');
    END IF;
END $$;

-- ============================================================================
-- 149: agent runtime event stream (agent_event_stream, agent_event_seen).
-- Same objects as migrations/master/149_agent_event_stream.sql.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.agent_event_stream (
    connector_id     uuid        PRIMARY KEY,
    workspace_id     uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    -- sha256 of the secret, lower-case hex. The secret is shown once.
    secret_hash      text        NOT NULL,
    -- The first characters of the secret, to tell secrets apart.
    secret_prefix    text        NOT NULL,
    created_by       text        NOT NULL DEFAULT '',
    created_at       timestamptz NOT NULL DEFAULT now(),
    rotated_at       timestamptz,
    revoked_at       timestamptz,
    -- When an accepted event last arrived, and the newest eventTime seen.
    last_received_at timestamptz,
    last_event_time  timestamptz,
    -- Events accepted (new and duplicate) and refused (wrong account,
    -- unparseable, oversize).
    received_count   bigint      NOT NULL DEFAULT 0,
    rejected_count   bigint      NOT NULL DEFAULT 0,
    silent_after     interval    NOT NULL DEFAULT interval '6 hours',
    CONSTRAINT agent_event_stream_hash_chk
        CHECK (secret_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT agent_event_stream_silent_after_chk
        CHECK (silent_after BETWEEN interval '15 minutes' AND interval '7 days'),
    CONSTRAINT agent_event_stream_workspace_id_key
        UNIQUE (workspace_id, connector_id),
    -- Workspace-qualified, like every cloud_* table (027): a stream cannot
    -- name another workspace's connector.
    CONSTRAINT agent_event_stream_connector_fkey
        FOREIGN KEY (workspace_id, connector_id)
        REFERENCES public.cloud_connector (workspace_id, id) ON DELETE CASCADE
);

-- The ingest's credential lookup.
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_event_stream_secret_hash
    ON public.agent_event_stream (secret_hash);

COMMENT ON TABLE public.agent_event_stream IS
    'Per-connector CloudTrail event stream (EventBridge API destination): the event secret hash and the stream health.';

CREATE TABLE IF NOT EXISTS public.agent_event_seen (
    workspace_id uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    connector_id uuid        NOT NULL,
    -- CloudTrail eventID.
    event_id     text        NOT NULL,
    received_at  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT agent_event_seen_event_id_chk
        CHECK (event_id <> '' AND length(event_id) <= 128),
    CONSTRAINT agent_event_seen_workspace_event_key
        UNIQUE (workspace_id, event_id),
    CONSTRAINT agent_event_seen_stream_fkey
        FOREIGN KEY (workspace_id, connector_id)
        REFERENCES public.agent_event_stream (workspace_id, connector_id) ON DELETE CASCADE
);

-- The purge (per workspace, by age) and the FK.
CREATE INDEX IF NOT EXISTS idx_agent_event_seen_received
    ON public.agent_event_seen (workspace_id, received_at);
CREATE INDEX IF NOT EXISTS idx_agent_event_seen_connector
    ON public.agent_event_seen (workspace_id, connector_id);

COMMENT ON TABLE public.agent_event_seen IS
    'CloudTrail eventIDs the event stream already accepted (idempotency), kept 14 days.';

-- Required for every workspace table; guarded as in 139_cloud_scan_schedule.sql.
DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agent_event_stream');
        PERFORM public.tenancy_enable_rls('public.agent_event_seen');
    END IF;
END $$;

-- ============================================================================
-- 150: agent runtime alerts (agent_alert, agent_alert_delivery,
-- agent_alert_baseline, agent_alert_setting, agent_alert_siem_endpoint,
-- agent_alert_event_seen; iga_gov_notification admits 'agent_alert').
-- Same objects as migrations/master/150_agent_runtime_alerts.sql.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.agent_alert (
    id               uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id     uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    connector_id     uuid        NOT NULL,
    identity_id      uuid        NOT NULL,
    workload_ids     jsonb       NOT NULL DEFAULT '[]'::jsonb,
    subject_label    text        NOT NULL CHECK (subject_label IN ('ai_workload', 'suggested_agent', 'agent')),
    subject_name     text        NOT NULL DEFAULT '',
    detection        text        NOT NULL CHECK (detection IN ('D1','D2','D3','D4','D5','D6','D7','D8')),
    severity         text        NOT NULL CHECK (severity IN ('high', 'medium')),
    title            text        NOT NULL,
    dedupe_key       text        NOT NULL,
    first_seen       timestamptz NOT NULL,
    last_seen        timestamptz NOT NULL,
    event_count      integer     NOT NULL DEFAULT 1 CHECK (event_count >= 1),
    evidence         jsonb       NOT NULL DEFAULT '[]'::jsonb,
    state            text        NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'acknowledged', 'resolved')),
    state_changed_by uuid,
    state_changed_at timestamptz,
    reason           text        NOT NULL DEFAULT '',
    created_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (workspace_id, id),
    CONSTRAINT agent_alert_seen_chk CHECK (last_seen >= first_seen)
);
CREATE INDEX IF NOT EXISTS idx_agent_alert_ws_created
    ON public.agent_alert (workspace_id, created_at DESC, id DESC);
-- The dedupe lookup reads only alerts that are not resolved.
CREATE INDEX IF NOT EXISTS idx_agent_alert_dedupe
    ON public.agent_alert (workspace_id, dedupe_key, last_seen) WHERE state <> 'resolved';
CREATE INDEX IF NOT EXISTS idx_agent_alert_ws_identity
    ON public.agent_alert (workspace_id, identity_id);
CREATE INDEX IF NOT EXISTS idx_agent_alert_retention
    ON public.agent_alert (workspace_id, last_seen);

CREATE TABLE IF NOT EXISTS public.agent_alert_siem_endpoint (
    id           uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    url          text        NOT NULL CHECK (url LIKE 'https://%'),
    -- Vault path of the HMAC secret; '' once the endpoint is deleted.
    secret_ref   text        NOT NULL DEFAULT '',
    enabled      boolean     NOT NULL DEFAULT true,
    created_by   uuid        NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    deleted_at   timestamptz,
    UNIQUE (workspace_id, id)
);
CREATE INDEX IF NOT EXISTS idx_agent_alert_siem_endpoint_ws
    ON public.agent_alert_siem_endpoint (workspace_id) WHERE deleted_at IS NULL;

CREATE TABLE IF NOT EXISTS public.agent_alert_delivery (
    id              uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id    uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    alert_id        uuid        NOT NULL,
    channel         text        NOT NULL CHECK (channel IN ('slack', 'siem')),
    endpoint_id     uuid,
    attempt         integer     NOT NULL DEFAULT 0,
    status          text        NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sent', 'failed')),
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    leased_until    timestamptz,
    last_error      text        NOT NULL DEFAULT '',
    sent_at         timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (workspace_id, id),
    FOREIGN KEY (workspace_id, alert_id) REFERENCES public.agent_alert (workspace_id, id) ON DELETE CASCADE,
    FOREIGN KEY (workspace_id, endpoint_id) REFERENCES public.agent_alert_siem_endpoint (workspace_id, id),
    CONSTRAINT agent_alert_delivery_endpoint_chk CHECK ((channel = 'siem') = (endpoint_id IS NOT NULL)),
    CONSTRAINT agent_alert_delivery_sent_chk CHECK ((status = 'sent') = (sent_at IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS idx_agent_alert_delivery_alert
    ON public.agent_alert_delivery (workspace_id, alert_id);
CREATE INDEX IF NOT EXISTS idx_agent_alert_delivery_endpoint
    ON public.agent_alert_delivery (workspace_id, endpoint_id) WHERE endpoint_id IS NOT NULL;
-- The delivery worker's scan: due SIEM rows.
CREATE INDEX IF NOT EXISTS idx_agent_alert_delivery_due
    ON public.agent_alert_delivery (next_attempt_at) WHERE status = 'pending' AND channel = 'siem';
-- One delivery per channel and endpoint per alert.
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_alert_delivery_target
    ON public.agent_alert_delivery (workspace_id, alert_id, channel, COALESCE(endpoint_id, '00000000-0000-0000-0000-000000000000'::uuid));

CREATE TABLE IF NOT EXISTS public.agent_alert_baseline (
    workspace_id uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    identity_id  uuid        NOT NULL,
    kind         text        NOT NULL CHECK (kind IN ('model', 'role', 'ip', 'region', 'hourly', 'denied', 'observed')),
    key          text        NOT NULL,
    first_seen   timestamptz NOT NULL,
    last_seen    timestamptz NOT NULL,
    count        bigint      NOT NULL DEFAULT 0,
    PRIMARY KEY (workspace_id, identity_id, kind, key)
);
-- Retention of the hourly and per-minute counters.
CREATE INDEX IF NOT EXISTS idx_agent_alert_baseline_counters
    ON public.agent_alert_baseline (workspace_id, last_seen) WHERE kind IN ('hourly', 'denied');

CREATE TABLE IF NOT EXISTS public.agent_alert_setting (
    workspace_id          uuid        PRIMARY KEY REFERENCES public.workspaces(id) ON DELETE CASCADE,
    -- {"D5": {"enabled": true, "n": 10, "minutes": 5}, "D6": {"enabled": true, "k": 5}, ...}
    detections            jsonb       NOT NULL DEFAULT '{}'::jsonb,
    slack_enabled         boolean     NOT NULL DEFAULT true,
    dedupe_window_minutes integer     NOT NULL DEFAULT 60 CHECK (dedupe_window_minutes BETWEEN 5 AND 1440),
    retention_days        integer     NOT NULL DEFAULT 90 CHECK (retention_days BETWEEN 7 AND 3650),
    updated_by            uuid,
    updated_at            timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.agent_alert_event_seen (
    workspace_id uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    event_id     text        NOT NULL,
    identity_id  uuid        NOT NULL,
    event_time   timestamptz NOT NULL,
    seen_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, event_id)
);
CREATE INDEX IF NOT EXISTS idx_agent_alert_event_seen_age
    ON public.agent_alert_event_seen (workspace_id, seen_at);

COMMENT ON TABLE public.agent_alert IS
    'Agent runtime alerts (D1-D8) on AI workloads and agents; opened and resolved are also logged in iga_gov_event.';

DO $$
BEGIN
    IF to_regclass('public.iga_gov_notification') IS NOT NULL THEN
        ALTER TABLE public.iga_gov_notification DROP CONSTRAINT IF EXISTS iga_gov_notification_subject_kind_check;
        ALTER TABLE public.iga_gov_notification ADD CONSTRAINT iga_gov_notification_subject_kind_check
            CHECK (subject_kind IN ('owner_review','approval_request','deployment','drift','canary_gate','finding_digest',
                                    'temporary_grant','session_revocation','time_bound','agent_alert'));
    END IF;
    -- Required for every workspace table; guarded as in 139 and 146.
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agent_alert');
        PERFORM public.tenancy_enable_rls('public.agent_alert_siem_endpoint');
        PERFORM public.tenancy_enable_rls('public.agent_alert_delivery');
        PERFORM public.tenancy_enable_rls('public.agent_alert_baseline');
        PERFORM public.tenancy_enable_rls('public.agent_alert_setting');
        PERFORM public.tenancy_enable_rls('public.agent_alert_event_seen');
    END IF;
END $$;

-- ============================================================================
-- 151: agent containment (agent_containment, agent_containment_step, job
-- agent_contain). Same objects as migrations/master/151_agent_containment.sql.
-- ============================================================================

CREATE TABLE IF NOT EXISTS agent_containment (
  id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id         uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  connector_id         uuid NOT NULL,
  identity_id          uuid NOT NULL,
  identity_kind        text NOT NULL CHECK (identity_kind IN ('iam_role','iam_user')),
  identity_arn         text NOT NULL CHECK (identity_arn <> ''),
  -- The identity's AWS unique id (AROA... / AIDA...) at request time: a
  -- role recreated under the same name is not this identity.
  unique_id            text NOT NULL DEFAULT '',
  workload_ids         uuid[] NOT NULL DEFAULT '{}',
  level                text NOT NULL CHECK (level IN ('workload','identity','model')),
  state                text NOT NULL DEFAULT 'previewed'
                       CHECK (state IN ('previewed','containing','contained','partially_contained','failed','releasing','released')),
  state_reason         text NOT NULL DEFAULT '',
  reason               text NOT NULL CHECK (btrim(reason) <> ''),
  release_reason       text NOT NULL DEFAULT '',
  -- Behavioural verification: NULL until decided; false with the late
  -- events in verification when a successful call followed containment.
  effective            boolean,
  verification         jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_by           uuid NOT NULL REFERENCES users(id),
  contained_at         timestamptz,
  verified_at          timestamptz,
  release_requested_at timestamptz,
  released_at          timestamptz,
  released_by          uuid REFERENCES users(id),
  -- A deferred restore (the session revocation) is due at this time.
  pending_restore_at   timestamptz,
  preview              jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at           timestamptz NOT NULL DEFAULT now(),
  updated_at           timestamptz NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, id),
  CONSTRAINT agent_containment_workload_ids_chk CHECK (level = 'workload' OR cardinality(workload_ids) = 0),
  CONSTRAINT agent_containment_released_chk CHECK ((state = 'released') = (released_at IS NOT NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_containment_live ON agent_containment (workspace_id, identity_id, level)
  WHERE state IN ('previewed','containing','contained','partially_contained','releasing');
CREATE INDEX IF NOT EXISTS idx_agent_containment_ws_state ON agent_containment (workspace_id, state, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_agent_containment_identity ON agent_containment (workspace_id, identity_id);
CREATE INDEX IF NOT EXISTS idx_agent_containment_open ON agent_containment (state)
  WHERE state IN ('previewed','containing','contained','partially_contained','releasing') OR pending_restore_at IS NOT NULL;

CREATE TABLE IF NOT EXISTS agent_containment_step (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id   uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  containment_id uuid NOT NULL,
  seq            integer NOT NULL,
  kind           text NOT NULL CHECK (kind IN ('lambda_concurrency','ecs_desired','ecs_autoscaling','iam_policy','session_revoke','access_key')),
  target         text NOT NULL CHECK (target <> ''),
  region         text NOT NULL DEFAULT '',
  before         jsonb NOT NULL DEFAULT '{}'::jsonb,
  after          jsonb NOT NULL DEFAULT '{}'::jsonb,
  state          text NOT NULL DEFAULT 'pending'
                 CHECK (state IN ('pending','applied','skipped','failed','restoring','restored','restore_failed')),
  error          text NOT NULL DEFAULT '',
  restore_after  timestamptz,
  applied_at     timestamptz,
  restored_at    timestamptz,
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, containment_id, kind, target),
  FOREIGN KEY (workspace_id, containment_id) REFERENCES agent_containment (workspace_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_agent_containment_step_seq ON agent_containment_step (workspace_id, containment_id, seq);

DO $$
BEGIN
    IF to_regclass('public.iga_gov_job') IS NOT NULL THEN
        ALTER TABLE public.iga_gov_job DROP CONSTRAINT IF EXISTS iga_gov_job_kind_check;
        ALTER TABLE public.iga_gov_job ADD CONSTRAINT iga_gov_job_kind_check
            CHECK (kind IN ('evaluate_owner_rules','compile_plans','notify','refresh_activity',
                            'observe_tick','deploy','verify','drift_check','verify_binding','iac_sync',
                            'prune_evidence','metrics_rollup','resolve_unknown',
                            'temp_grant','session_revoke','time_bound','azure_access','k8s_access',
                            'agent_contain'));
    END IF;
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agent_containment');
        PERFORM public.tenancy_enable_rls('public.agent_containment_step');
    END IF;
END $$;

-- ============================================================================
-- 152: live model-call evidence (agent_live_event_seen).
-- Same objects as migrations/master/152_agent_live_event_seen.sql.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.agent_live_event_seen (
    workspace_id uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    event_id     text        NOT NULL CHECK (event_id <> '' AND length(event_id) <= 128),
    connector_id uuid        NOT NULL,
    identity_id  uuid        NOT NULL,
    event_time   timestamptz NOT NULL,
    seen_at      timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT agent_live_event_seen_pkey PRIMARY KEY (workspace_id, event_id)
);
CREATE INDEX IF NOT EXISTS idx_agent_live_event_seen_age
    ON public.agent_live_event_seen (workspace_id, seen_at);

COMMENT ON TABLE public.agent_live_event_seen IS
    'CloudTrail event ids the live model-call sink counted, per workspace (idempotency across the poller and the event stream).';

DO $$
BEGIN
    -- Required for every workspace table; guarded as in 139 and 146.
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agent_live_event_seen');
    END IF;
END $$;

-- ============================================================================
-- 152 (continued): agent_finding admits 'ai_config_hint' and
-- 'ai_network_traffic'; agent_alert.subject_label admits
-- 'possible_ai_workload'. Same objects as
-- migrations/master/152_agent_live_event_seen.sql.
-- ============================================================================

DO $$
BEGIN
    IF to_regclass('public.agent_finding') IS NOT NULL THEN
        ALTER TABLE public.agent_finding DROP CONSTRAINT IF EXISTS agent_finding_kind_chk;
        ALTER TABLE public.agent_finding ADD CONSTRAINT agent_finding_kind_chk
            CHECK (kind IN ('shared_role', 'human_credentials', 'long_lived_key', 'model_key_secret',
                            'ai_config_hint', 'ai_network_traffic'));
    END IF;
    IF to_regclass('public.agent_alert') IS NOT NULL THEN
        ALTER TABLE public.agent_alert DROP CONSTRAINT IF EXISTS agent_alert_subject_label_check;
        ALTER TABLE public.agent_alert ADD CONSTRAINT agent_alert_subject_label_check
            CHECK (subject_label IN ('ai_workload', 'suggested_agent', 'agent', 'possible_ai_workload'));
    END IF;
END $$;

-- ============================================================================
-- 153: DNS-based detection of direct model-provider calls (agent_finding kind
-- ai_network_traffic and ai_config_hint, cloud_dns_cursor).
-- Same objects as migrations/master/153_agent_runtime_dns.sql.
-- ============================================================================

DO $$
BEGIN
    IF to_regclass('public.agent_finding') IS NOT NULL THEN
        ALTER TABLE public.agent_finding DROP CONSTRAINT IF EXISTS agent_finding_kind_chk;
        ALTER TABLE public.agent_finding ADD CONSTRAINT agent_finding_kind_chk
            CHECK (kind IN ('shared_role', 'human_credentials', 'long_lived_key', 'model_key_secret',
                            'ai_config_hint', 'ai_network_traffic'));
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS public.cloud_dns_cursor (
    id              uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id    uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    connector_id    uuid        NOT NULL,
    region          text        NOT NULL,
    stream          text        NOT NULL DEFAULT 'dns',
    -- The CloudWatch Logs log group a Resolver query logging configuration
    -- writes to (its ARN, without ":*").
    log_group_arn   text        NOT NULL,
    window_from     timestamptz NOT NULL,
    covered_from    timestamptz NOT NULL,
    -- The high-water mark the next read starts from (exclusive end).
    read_to         timestamptz NOT NULL,
    partial         boolean     NOT NULL DEFAULT false,
    -- truncated | lapsed | truncated,lapsed; '' when whole.
    partial_reason  text        NOT NULL DEFAULT '',
    -- Logs Insights statistics of the last read: what the customer paid for.
    records_scanned bigint      NOT NULL DEFAULT 0,
    bytes_scanned   bigint      NOT NULL DEFAULT 0,
    -- Groups (source, VPC, model host) the last read returned.
    groups          integer     NOT NULL DEFAULT 0,
    last_error      text        NOT NULL DEFAULT '',
    last_attempt_at timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT cloud_dns_cursor_stream_chk CHECK (stream IN ('dns')),
    CONSTRAINT cloud_dns_cursor_region_chk CHECK (region <> ''),
    CONSTRAINT cloud_dns_cursor_log_group_chk CHECK (log_group_arn <> ''),
    CONSTRAINT cloud_dns_cursor_window_chk
        CHECK (window_from <= read_to AND covered_from <= read_to),
    CONSTRAINT cloud_dns_cursor_counts_chk
        CHECK (records_scanned >= 0 AND bytes_scanned >= 0 AND groups >= 0),
    CONSTRAINT cloud_dns_cursor_connector_fkey
        FOREIGN KEY (workspace_id, connector_id)
        REFERENCES public.cloud_connector (workspace_id, id) ON DELETE CASCADE,
    -- One cursor per log group per region per connector. Leads with
    -- workspace_id, so it is also the table's workspace index.
    CONSTRAINT uq_cloud_dns_cursor
        UNIQUE (workspace_id, connector_id, region, stream, log_group_arn)
);

COMMENT ON TABLE public.cloud_dns_cursor IS
    'How far each Route 53 Resolver query-log group (CloudWatch Logs) was read for model-endpoint lookups, per connector and region; counts only, no DNS data.';

-- Required for every workspace table; guarded as in 139 and 146.
DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.cloud_dns_cursor');
    END IF;
END $$;

-- ============================================================================
-- 154: model provider usage (model_provider_connection, model_provider_key,
-- model_provider_usage; agent_finding kinds and provider_connection_id).
-- Same objects as migrations/master/154_model_provider_usage.sql.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.model_provider_connection (
    id                   uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id         uuid        NOT NULL,
    provider             text        NOT NULL,
    display_name         text        NOT NULL DEFAULT '',
    -- Vault path of the admin key; '' once revoked. Never the key.
    secret_ref           text        NOT NULL DEFAULT '',
    -- '...' + last 4 characters + ' sha256:' + 12 hex characters.
    key_fingerprint      text        NOT NULL,
    -- As the provider reports them; '' when it names none.
    org_id               text        NOT NULL DEFAULT '',
    org_name             text        NOT NULL DEFAULT '',
    status               text        NOT NULL DEFAULT 'active',
    last_sync_at         timestamptz,
    last_sync_attempt_at timestamptz,
    -- When the worker syncs it next; NULL: not scheduled (revoked, or an
    -- error waiting for a rotation or a manual sync).
    next_sync_at         timestamptz,
    sync_lease_until     timestamptz,
    -- High-water mark of the usage read (start of the newest hour read).
    usage_cursor         timestamptz,
    last_error           text        NOT NULL DEFAULT '',
    created_by           uuid        NOT NULL,
    created_at           timestamptz NOT NULL DEFAULT now(),
    updated_at           timestamptz NOT NULL DEFAULT now(),
    revoked_at           timestamptz,
    revoked_by           uuid,
    CONSTRAINT model_provider_connection_pkey PRIMARY KEY (id),
    CONSTRAINT model_provider_connection_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT model_provider_connection_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT model_provider_connection_provider_chk CHECK (provider IN ('openai', 'anthropic')),
    CONSTRAINT model_provider_connection_status_chk CHECK (status IN ('active', 'error', 'revoked')),
    CONSTRAINT model_provider_connection_fingerprint_chk CHECK (key_fingerprint <> ''),
    CONSTRAINT model_provider_connection_revoked_chk CHECK ((status = 'revoked') = (revoked_at IS NOT NULL)),
    CONSTRAINT model_provider_connection_secret_chk CHECK (status = 'revoked' OR secret_ref <> '')
);

-- One live connection per organisation.
CREATE UNIQUE INDEX IF NOT EXISTS uq_model_provider_connection_live
    ON public.model_provider_connection (workspace_id, provider, org_id)
    WHERE status <> 'revoked';
CREATE INDEX IF NOT EXISTS idx_model_provider_connection_ws
    ON public.model_provider_connection (workspace_id, created_at DESC, id);
-- The sync worker's due scan.
CREATE INDEX IF NOT EXISTS idx_model_provider_connection_due
    ON public.model_provider_connection (next_sync_at)
    WHERE status <> 'revoked' AND next_sync_at IS NOT NULL;

COMMENT ON TABLE public.model_provider_connection IS
    'A connected OpenAI / Anthropic organisation (opt-in). The admin key is in Vault (secret_ref); never stored here.';

CREATE TABLE IF NOT EXISTS public.model_provider_key (
    id                  uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id        uuid        NOT NULL,
    connection_id       uuid        NOT NULL,
    provider_key_id     text        NOT NULL,
    name                text        NOT NULL DEFAULT '',
    -- The provider's own redacted hint (e.g. sk-...abcd). Never the key.
    key_hint            text        NOT NULL DEFAULT '',
    -- OpenAI project / Anthropic workspace.
    project_id          text        NOT NULL DEFAULT '',
    project_name        text        NOT NULL DEFAULT '',
    owner_type          text        NOT NULL DEFAULT '',
    owner_id            text        NOT NULL DEFAULT '',
    owner_name          text        NOT NULL DEFAULT '',
    created_at_provider timestamptz,
    last_used_at        timestamptz,
    status              text        NOT NULL DEFAULT 'active',
    -- Weak attribution: [{strength, via, matched, ...}] (spec §5).
    links               jsonb       NOT NULL DEFAULT '[]'::jsonb,
    first_seen          timestamptz NOT NULL DEFAULT now(),
    last_seen           timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT model_provider_key_pkey PRIMARY KEY (id),
    CONSTRAINT model_provider_key_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT model_provider_key_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT model_provider_key_connection_fkey FOREIGN KEY (workspace_id, connection_id)
        REFERENCES public.model_provider_connection (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT model_provider_key_key UNIQUE (workspace_id, connection_id, provider_key_id),
    CONSTRAINT model_provider_key_id_chk CHECK (provider_key_id <> ''),
    CONSTRAINT model_provider_key_owner_chk CHECK (owner_type IN ('', 'user', 'service_account')),
    CONSTRAINT model_provider_key_status_chk
        CHECK (status IN ('active', 'inactive', 'archived', 'expired', 'deleted', 'unknown'))
);

CREATE INDEX IF NOT EXISTS idx_model_provider_key_connection
    ON public.model_provider_key (workspace_id, connection_id, status, name);

COMMENT ON TABLE public.model_provider_key IS
    'Provider API keys of a connected organisation as last listed: names, project, owner, dates. Never a key value.';

CREATE TABLE IF NOT EXISTS public.model_provider_usage (
    id                  uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id        uuid        NOT NULL,
    connection_id       uuid        NOT NULL,
    -- '' for usage the provider ties to no key (console, playground).
    provider_key_id     text        NOT NULL DEFAULT '',
    project_id          text        NOT NULL DEFAULT '',
    model               text        NOT NULL DEFAULT '',
    bucket_start        timestamptz NOT NULL,
    -- NULL when the provider reports no request count (Anthropic).
    requests            bigint,
    input_tokens        bigint      NOT NULL DEFAULT 0,
    cached_input_tokens bigint      NOT NULL DEFAULT 0,
    output_tokens       bigint      NOT NULL DEFAULT 0,
    updated_at          timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT model_provider_usage_pkey PRIMARY KEY (id),
    CONSTRAINT model_provider_usage_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT model_provider_usage_connection_fkey FOREIGN KEY (workspace_id, connection_id)
        REFERENCES public.model_provider_connection (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT model_provider_usage_bucket_key
        UNIQUE (workspace_id, connection_id, provider_key_id, project_id, model, bucket_start),
    CONSTRAINT model_provider_usage_counts_chk
        CHECK ((requests IS NULL OR requests >= 0) AND input_tokens >= 0 AND cached_input_tokens >= 0 AND output_tokens >= 0)
);

CREATE INDEX IF NOT EXISTS idx_model_provider_usage_bucket
    ON public.model_provider_usage (workspace_id, connection_id, bucket_start);

COMMENT ON TABLE public.model_provider_usage IS
    'Hourly model usage per provider key, project and model (token and request counts only; never a prompt).';

-- agent_finding: the kinds of every branch, and provider-connection findings.
DO $$
BEGIN
    IF to_regclass('public.agent_finding') IS NOT NULL THEN
        ALTER TABLE public.agent_finding DROP CONSTRAINT IF EXISTS agent_finding_kind_chk;
        ALTER TABLE public.agent_finding ADD CONSTRAINT agent_finding_kind_chk
            CHECK (kind IN ('shared_role', 'human_credentials', 'long_lived_key', 'model_key_secret',
                            'ai_config_hint', 'ai_network_traffic', 'unaccounted_model_usage'));
        ALTER TABLE public.agent_finding ALTER COLUMN connector_id DROP NOT NULL;
        ALTER TABLE public.agent_finding ADD COLUMN IF NOT EXISTS provider_connection_id uuid;
        ALTER TABLE public.agent_finding DROP CONSTRAINT IF EXISTS agent_finding_provider_connection_fkey;
        ALTER TABLE public.agent_finding ADD CONSTRAINT agent_finding_provider_connection_fkey
            FOREIGN KEY (workspace_id, provider_connection_id)
            REFERENCES public.model_provider_connection (workspace_id, id) ON DELETE CASCADE;
        ALTER TABLE public.agent_finding DROP CONSTRAINT IF EXISTS agent_finding_source_chk;
        ALTER TABLE public.agent_finding ADD CONSTRAINT agent_finding_source_chk
            CHECK (connector_id IS NOT NULL OR provider_connection_id IS NOT NULL);
        CREATE INDEX IF NOT EXISTS idx_agent_finding_provider_connection
            ON public.agent_finding (workspace_id, provider_connection_id, state)
            WHERE provider_connection_id IS NOT NULL;
    END IF;
END $$;

-- Required for every workspace table; guarded as in 139 and 146.
DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.model_provider_connection');
        PERFORM public.tenancy_enable_rls('public.model_provider_key');
        PERFORM public.tenancy_enable_rls('public.model_provider_usage');
    END IF;
END $$;

-- ============================================================================
-- 155: agent runtime activity timeline (agent_activity_event, agent_activity_setting,
-- agent_activity_cursor, agent_otlp_token). Same objects as
-- migrations/master/155_agent_activity.sql.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.agent_activity_event (
    id                uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id      uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    connector_id      uuid,
    identity_id       uuid,
    workload_id       uuid,
    source            text        NOT NULL CHECK (source IN ('cloudtrail', 'cloudtrail_data', 'agentcore_span', 'otlp', 'authsec_decision')),
    kind              text        NOT NULL CHECK (kind IN ('model_call', 'tool_call', 'agent_step', 'cloud_action', 'data_access', 'sign_in', 'decision')),
    occurred_at       timestamptz NOT NULL,
    received_at       timestamptz NOT NULL DEFAULT now(),
    action            text        NOT NULL DEFAULT '' CHECK (length(action) <= 200),
    resource_ref      text        NOT NULL DEFAULT '' CHECK (length(resource_ref) <= 512),
    outcome           text        NOT NULL CHECK (outcome IN ('success', 'denied', 'error')),
    on_behalf_of      text        CHECK (on_behalf_of IS NULL OR length(on_behalf_of) <= 256),
    trace_id          text        NOT NULL DEFAULT '' CHECK (length(trace_id) <= 64),
    span_id           text        NOT NULL DEFAULT '' CHECK (length(span_id) <= 64),
    parent_span_id    text        NOT NULL DEFAULT '' CHECK (length(parent_span_id) <= 64),
    provider_event_id text        NOT NULL CHECK (provider_event_id <> '' AND length(provider_event_id) <= 300),
    attrs             jsonb       NOT NULL DEFAULT '{}'::jsonb
                                  CHECK (jsonb_typeof(attrs) = 'object' AND pg_column_size(attrs) <= 16384),
    CONSTRAINT agent_activity_event_provider_key UNIQUE (workspace_id, source, provider_event_id)
);

-- The timeline (newest first), per identity, per workload, per trace; the
-- retention purge uses the first.
CREATE INDEX IF NOT EXISTS idx_agent_activity_ws_time
    ON public.agent_activity_event (workspace_id, occurred_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_agent_activity_ws_identity_time
    ON public.agent_activity_event (workspace_id, identity_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_agent_activity_ws_workload_time
    ON public.agent_activity_event (workspace_id, workload_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_agent_activity_ws_trace
    ON public.agent_activity_event (workspace_id, trace_id) WHERE trace_id <> '';

COMMENT ON TABLE public.agent_activity_event IS
    'Agent runtime activity timeline (CloudTrail, AgentCore spans, OTLP), append-only, sanitised; purged by per-workspace retention.';

CREATE OR REPLACE FUNCTION public.agent_activity_event_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' AND (current_setting('authsec.activity_retention', true) = 'on'
                             OR current_setting('authsec.workspace_purge', true) = 'on') THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'agent_activity_event rows are append-only';
END;
$$;

DROP TRIGGER IF EXISTS trg_agent_activity_event_immutable ON public.agent_activity_event;
CREATE TRIGGER trg_agent_activity_event_immutable
    BEFORE UPDATE OR DELETE ON public.agent_activity_event
    FOR EACH ROW EXECUTE FUNCTION public.agent_activity_event_immutable();

CREATE TABLE IF NOT EXISTS public.agent_activity_setting (
    workspace_id   uuid        PRIMARY KEY REFERENCES public.workspaces(id) ON DELETE CASCADE,
    retention_days integer     NOT NULL DEFAULT 90 CHECK (retention_days BETWEEN 1 AND 400),
    updated_by     uuid,
    updated_at     timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.agent_activity_cursor (
    workspace_id uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    connector_id uuid        NOT NULL,
    region       text        NOT NULL CHECK (region <> '' AND length(region) <= 32),
    stream       text        NOT NULL CHECK (stream IN ('aws_spans')),
    cursor_at    timestamptz,
    state        text        NOT NULL DEFAULT 'reached'
                             CHECK (state IN ('reached', 'partial', 'permission_missing', 'not_configured', 'error')),
    last_error   text        NOT NULL DEFAULT '' CHECK (length(last_error) <= 1000),
    error_code   text        NOT NULL DEFAULT '' CHECK (length(error_code) <= 128),
    last_scan_at timestamptz NOT NULL DEFAULT now(),
    rows_written bigint      NOT NULL DEFAULT 0,
    PRIMARY KEY (workspace_id, connector_id, region, stream),
    -- Workspace-qualified, like every cloud_* table (027).
    CONSTRAINT agent_activity_cursor_connector_fkey
        FOREIGN KEY (workspace_id, connector_id)
        REFERENCES public.cloud_connector (workspace_id, id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS public.agent_otlp_token (
    id           uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    label        text        NOT NULL DEFAULT '' CHECK (length(label) <= 200),
    -- sha256 of the token, lower-case hex. The token is shown once.
    token_hash   text        NOT NULL CHECK (token_hash ~ '^[0-9a-f]{64}$'),
    -- The first characters of the token, to tell tokens apart.
    token_prefix text        NOT NULL,
    created_by   text        NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz,
    revoked_at   timestamptz,
    last_used_at timestamptz,
    UNIQUE (workspace_id, id)
);
-- The ingest's credential lookup.
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_otlp_token_hash
    ON public.agent_otlp_token (token_hash);
CREATE INDEX IF NOT EXISTS idx_agent_otlp_token_ws
    ON public.agent_otlp_token (workspace_id, created_at DESC);

COMMENT ON TABLE public.agent_otlp_token IS
    'Per-workspace OTLP/HTTP ingest tokens (sha256 hash only) for POST /authsec/ingest/otlp/v1/traces.';

-- Required for every workspace table; guarded as in 146_k8s_access_policies.sql.
DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agent_activity_event');
        PERFORM public.tenancy_enable_rls('public.agent_activity_setting');
        PERFORM public.tenancy_enable_rls('public.agent_activity_cursor');
        PERFORM public.tenancy_enable_rls('public.agent_otlp_token');
    END IF;
END $$;

-- ============================================================================
-- 156: agent runtime gateway (agent_gateway, agent_gateway_setting,
-- agent_tool_policy, agent_gateway_decision).
-- Same objects as migrations/master/156_agent_runtime_gateway.sql.
-- ============================================================================

CREATE TABLE IF NOT EXISTS agent_gateway (
  id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id      uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  name              text NOT NULL CHECK (btrim(name) <> '' AND length(name) <= 200),
  credential_hash   text NOT NULL CHECK (credential_hash ~ '^[0-9a-f]{64}$'),
  credential_prefix text NOT NULL,
  created_by        uuid NOT NULL REFERENCES users(id),
  created_at        timestamptz NOT NULL DEFAULT now(),
  updated_at        timestamptz NOT NULL DEFAULT now(),
  rotated_at        timestamptz,
  revoked_at        timestamptz,
  last_seen_at      timestamptz,
  software_version  text NOT NULL DEFAULT '' CHECK (length(software_version) <= 64),
  version           integer NOT NULL DEFAULT 1,
  UNIQUE (workspace_id, id)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_gateway_credential ON agent_gateway (credential_hash);
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_gateway_live_name ON agent_gateway (workspace_id, lower(name))
  WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_agent_gateway_ws ON agent_gateway (workspace_id, created_at DESC);

CREATE TABLE IF NOT EXISTS agent_gateway_setting (
  workspace_id            uuid PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
  mode                    text NOT NULL DEFAULT 'observe' CHECK (mode IN ('observe','enforce')),
  cache_ttl_seconds       integer NOT NULL DEFAULT 30 CHECK (cache_ttl_seconds BETWEEN 0 AND 300),
  decision_retention_days integer NOT NULL DEFAULT 30 CHECK (decision_retention_days BETWEEN 7 AND 3650),
  updated_by              uuid REFERENCES users(id),
  updated_at              timestamptz NOT NULL DEFAULT now(),
  version                 integer NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS agent_tool_policy (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id        uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  name                text NOT NULL CHECK (btrim(name) <> '' AND length(name) <= 200),
  description         text NOT NULL DEFAULT '' CHECK (length(description) <= 2000),
  -- Subject selector: every non-empty field must match; none = every agent.
  subject_identity_id uuid,
  subject_workload_id uuid,
  subject_agent_label text NOT NULL DEFAULT '' CHECK (length(subject_agent_label) <= 200),
  subject_client_id   text NOT NULL DEFAULT '' CHECK (length(subject_client_id) <= 512),
  gateway_id          uuid,
  effect              text NOT NULL CHECK (effect IN ('allow','deny')),
  kind                text NOT NULL CHECK (kind IN ('mcp_tool','model')),
  -- Target patterns ('*' matches any run of characters; '' = any).
  target_server       text NOT NULL DEFAULT '' CHECK (length(target_server) <= 512),
  target_server_url   text NOT NULL DEFAULT '' CHECK (length(target_server_url) <= 512),
  target_tool         text NOT NULL DEFAULT '' CHECK (length(target_tool) <= 512),
  target_provider     text NOT NULL DEFAULT '' CHECK (length(target_provider) <= 512),
  target_model        text NOT NULL DEFAULT '' CHECK (length(target_model) <= 512),
  conditions          jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(conditions) = 'object'),
  deny_unlisted       boolean NOT NULL DEFAULT false,
  priority            integer NOT NULL DEFAULT 0 CHECK (priority BETWEEN -1000000 AND 1000000),
  enabled             boolean NOT NULL DEFAULT true,
  created_by          uuid NOT NULL REFERENCES users(id),
  updated_by          uuid REFERENCES users(id),
  created_at          timestamptz NOT NULL DEFAULT now(),
  updated_at          timestamptz NOT NULL DEFAULT now(),
  version             integer NOT NULL DEFAULT 1,
  UNIQUE (workspace_id, id),
  CONSTRAINT agent_tool_policy_target_kind_chk CHECK (
    (kind = 'mcp_tool' AND target_provider = '' AND target_model = '') OR
    (kind = 'model' AND target_server = '' AND target_server_url = '' AND target_tool = '')),
  CONSTRAINT agent_tool_policy_deny_unlisted_chk CHECK (effect = 'allow' OR NOT deny_unlisted)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_tool_policy_name ON agent_tool_policy (workspace_id, lower(name));
CREATE INDEX IF NOT EXISTS idx_agent_tool_policy_ws ON agent_tool_policy (workspace_id, kind, enabled);

CREATE TABLE IF NOT EXISTS agent_gateway_decision (
  id              uuid NOT NULL DEFAULT gen_random_uuid(),
  workspace_id    uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  gateway_id      uuid NOT NULL,
  record_type     text NOT NULL DEFAULT 'decision' CHECK (record_type IN ('decision','outcome')),
  -- Who decided: the PDP, or the gateway from its cache, its fail mode or
  -- its own checks (tool definition pinning).
  source          text NOT NULL CHECK (source IN ('pdp','cache','gateway','fail_open','fail_closed')),
  decided_at      timestamptz NOT NULL,
  received_at     timestamptz NOT NULL DEFAULT now(),
  subject_type    text NOT NULL DEFAULT 'agent' CHECK (length(subject_type) <= 64),
  subject_id      text NOT NULL CHECK (length(subject_id) <= 512),
  subject         jsonb NOT NULL DEFAULT '{}'::jsonb,
  action          text NOT NULL CHECK (length(action) <= 128),
  kind            text NOT NULL CHECK (kind IN ('mcp_tool','model')),
  resource_id     text NOT NULL CHECK (length(resource_id) <= 1024),
  resource        jsonb NOT NULL DEFAULT '{}'::jsonb,
  decision        text NOT NULL CHECK (decision IN ('allow','deny')),
  reason          text NOT NULL DEFAULT '' CHECK (length(reason) <= 64),
  policy_id       uuid,
  -- The PDP decision a cached decision or an outcome refers to.
  decision_ref    uuid,
  latency_ms      double precision CHECK (latency_ms IS NULL OR latency_ms >= 0),
  args_digest     text CHECK (args_digest IS NULL OR args_digest ~ '^sha256:[0-9a-f]{64}$'),
  usage           jsonb,
  upstream_status integer CHECK (upstream_status IS NULL OR upstream_status BETWEEN 100 AND 599),
  request_id      text NOT NULL DEFAULT '' CHECK (length(request_id) <= 128),
  PRIMARY KEY (workspace_id, id)
);
CREATE INDEX IF NOT EXISTS idx_agent_gateway_decision_ws_time ON agent_gateway_decision (workspace_id, decided_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_agent_gateway_decision_gateway ON agent_gateway_decision (workspace_id, gateway_id, decided_at DESC);
CREATE INDEX IF NOT EXISTS idx_agent_gateway_decision_subject ON agent_gateway_decision (workspace_id, subject_id, decided_at DESC);
CREATE INDEX IF NOT EXISTS idx_agent_gateway_decision_retention ON agent_gateway_decision (decided_at);

CREATE OR REPLACE FUNCTION agent_gateway_decision_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' AND current_setting('authsec.workspace_purge', true) = 'on' THEN
    RETURN OLD;
  END IF;
  IF TG_OP = 'DELETE' AND current_setting('authsec.gateway_decision_purge', true) = 'on'
     AND OLD.decided_at < now() - interval '7 days' THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'agent_gateway_decision is append-only';
END $$;
DROP TRIGGER IF EXISTS agent_gateway_decision_no_update ON agent_gateway_decision;
CREATE TRIGGER agent_gateway_decision_no_update BEFORE UPDATE OR DELETE ON agent_gateway_decision
  FOR EACH ROW EXECUTE FUNCTION agent_gateway_decision_immutable();

-- Required for every workspace table; guarded as in 146.
DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agent_gateway');
        PERFORM public.tenancy_enable_rls('public.agent_gateway_setting');
        PERFORM public.tenancy_enable_rls('public.agent_tool_policy');
        PERFORM public.tenancy_enable_rls('public.agent_gateway_decision');
    END IF;
END $$;

-- 157: recovery-plan approval, accepted drift and the review_response notice
-- (157_iga_gov_recovery_approval.sql, mirrored verbatim).
-- ============================================================================
-- 157_iga_gov_recovery_approval.sql — recovery-plan approval, accepted drift, author notices.
--
-- expand only. Idempotent: safe to run again.
--
-- WHY
-- §8.9: a blocked undo (artifact_consumers_changed) offers a role-only recovery
-- plan whose hash is not in the original approval, "so it needs its own
-- approval (or governance:emergency)". Until now the only way to give it one
-- was the emergency path: uq_iga_gov_approval_live allows ONE live approve row
-- per version, and the deployment's foreign key (workspace_id, approval_id,
-- version_id) requires an iga_gov_approval row of that version, so a second
-- approval of the same version could not be stored.
--
-- A recovery approval is a row of the same table, scoped to one plan:
--
--   scope = 'version'   the approval of a proposal (every row so far)
--   scope = 'recovery'  the approval of ONE side plan (recovery_plan_id), with
--                       plan_hashes = {that plan's hash}; it never marks the
--                       version approved and never counts as its live approval
--
-- uq_iga_gov_approval_live now applies to scope = 'version' only; a recovery
-- plan has at most one live approval of its own (uq_iga_gov_approval_recovery).
-- Readers of "the version's approval" filter scope = 'version'.

ALTER TABLE iga_gov_approval ADD COLUMN IF NOT EXISTS scope text NOT NULL DEFAULT 'version';
ALTER TABLE iga_gov_approval ADD COLUMN IF NOT EXISTS recovery_plan_id uuid;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'iga_gov_approval_scope_chk' AND conrelid = 'iga_gov_approval'::regclass) THEN
    ALTER TABLE iga_gov_approval ADD CONSTRAINT iga_gov_approval_scope_chk CHECK (
      scope IN ('version','recovery')
      AND ((scope = 'recovery') = (recovery_plan_id IS NOT NULL))
      AND (scope = 'version' OR decision = 'approve'));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'iga_gov_approval_recovery_plan_fkey' AND conrelid = 'iga_gov_approval'::regclass) THEN
    ALTER TABLE iga_gov_approval ADD CONSTRAINT iga_gov_approval_recovery_plan_fkey
      FOREIGN KEY (workspace_id, recovery_plan_id, version_id) REFERENCES iga_gov_plan (workspace_id, id, version_id);
  END IF;
END $$;

DROP INDEX IF EXISTS uq_iga_gov_approval_live;
CREATE UNIQUE INDEX uq_iga_gov_approval_live
  ON iga_gov_approval (version_id) WHERE decision = 'approve' AND revoked_at IS NULL AND scope = 'version';
CREATE UNIQUE INDEX IF NOT EXISTS uq_iga_gov_approval_recovery
  ON iga_gov_approval (recovery_plan_id) WHERE scope = 'recovery' AND decision = 'approve' AND revoked_at IS NULL;

-- ACCEPTED DRIFT (§8.8)
-- "Accept drift" closes a drifted deployment: the deployment stays `drifted`
-- (it still describes what AuthSec applied, which AWS no longer matches) and
-- records who accepted it, when and why, so the console stops offering the
-- choice and the event log keeps the decision. The actor is an audit
-- reference like emergency_by: NO ACTION, so the user survives their record.
ALTER TABLE iga_gov_deployment ADD COLUMN IF NOT EXISTS drift_accepted_at timestamptz;
ALTER TABLE iga_gov_deployment ADD COLUMN IF NOT EXISTS drift_accepted_by uuid REFERENCES users(id);
ALTER TABLE iga_gov_deployment ADD COLUMN IF NOT EXISTS drift_accepted_reason text NOT NULL DEFAULT '';

-- AUTHOR NOTICE (§9.3 S4)
-- "Keep a service" and "This will break something" create a version or block
-- one, "and tell the author". The notice is its own subject kind, review_response,
-- one row per (review, channel, recipient), resent on each new response.
ALTER TABLE iga_gov_notification DROP CONSTRAINT IF EXISTS iga_gov_notification_subject_kind_check;
ALTER TABLE iga_gov_notification ADD CONSTRAINT iga_gov_notification_subject_kind_check
  CHECK (subject_kind IN ('owner_review','approval_request','deployment','drift','canary_gate','finding_digest','temporary_grant','session_revocation','time_bound','agent_alert','review_response'));

-- ============================================================================
-- 158: the legacy agent-policy feature retired; its tables are dropped
-- (158_retire_legacy_agent_policy.sql, mirrored verbatim).
-- ============================================================================
-- Superseded pre-Phase-3 policy implementation, removed by product decision.
-- No customer migration/compatibility period is required. Shared discovery,
-- graph, workspace and runtime authorization tables are deliberately untouched.
DROP TABLE IF EXISTS public.agent_policy_warnings;
DROP TABLE IF EXISTS public.agent_policy_confirmations;
DROP TABLE IF EXISTS public.agent_policy_actions;
DROP TABLE IF EXISTS public.agent_policies;
DROP TABLE IF EXISTS public.governance_notification_settings;

UPDATE public.iga_gov_settings SET notify_channels_source = 'phase3' WHERE notify_channels_source = 'legacy_copy';
ALTER TABLE public.iga_gov_settings DROP CONSTRAINT IF EXISTS iga_gov_settings_notify_channels_source_check;
ALTER TABLE public.iga_gov_settings ADD CONSTRAINT iga_gov_settings_notify_channels_source_check CHECK (notify_channels_source IN ('default','phase3'));
ALTER TABLE public.iga_gov_settings DROP COLUMN IF EXISTS notify_channels_copied_at;

-- ============================================================================
-- 159: one live containment per target (159_agent_containment_live_target.sql,
-- mirrored verbatim).
-- ============================================================================
-- 159_agent_containment_live_target.sql
--
-- One live containment per target (SPEC-agent-runtime-visibility.md §5.8).
--
-- A step records the target's exact before-state before AuthSec writes. When
-- two live containments hold the same target (the same Lambda function, ECS
-- service, scaling target or access key), the second records the first's
-- change (concurrency 0, desired count 0) as its "before", and releasing in
-- the wrong order restores a contained state. The partial unique index below
-- makes that impossible: a step is LIVE while it holds a change that is not
-- yet restored (pending, applied, restoring, restore_failed). A failed or
-- skipped step changed nothing and holds nothing; a restored one has let go.
--
-- The containment job maps the violation to a failed step that names the
-- holding containment ("target already held by containment <id>").
--
-- Expand only; idempotent. 001_bootstrap.sql carries the same index.

CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_containment_step_live_target
  ON agent_containment_step (workspace_id, kind, target)
  WHERE state IN ('pending','applied','restoring','restore_failed');

-- ============================================================================
-- 160: CloudTrail event ids already counted as model-call evidence
-- (SPEC-agent-runtime-visibility.md §5.1).
--
-- CloudTrail delivers some events later than its "within 15 minutes on
-- average": an event can reach LookupEvents hours after its eventTime. A read
-- that starts exactly at the previous read_to never sees it. Reads now overlap
-- by a lookback (re-reading from read_to less an hour), and this table is what
-- keeps the overlap from counting an event twice: an event whose id is here
-- was already folded into cloud_usage and is skipped.
--
-- One row per counted event per connector, kept TRAILING_DAYS (7) by the
-- writer (rows older than that by event_time are deleted in the same
-- transaction that adds new ones). The id is CloudTrail's eventID: an opaque
-- id, never a credential or a request body.
--
-- Expand only. Idempotent. 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.cloud_trail_seen_event (
    workspace_id uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    connector_id uuid        NOT NULL,
    event_id     text        NOT NULL,
    event_time   timestamptz NOT NULL,
    seen_at      timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT cloud_trail_seen_event_id_chk CHECK (event_id <> ''),
    CONSTRAINT cloud_trail_seen_event_connector_fkey
        FOREIGN KEY (workspace_id, connector_id)
        REFERENCES public.cloud_connector (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT uq_cloud_trail_seen_event
        PRIMARY KEY (workspace_id, connector_id, event_id)
);
CREATE INDEX IF NOT EXISTS idx_cloud_trail_seen_event_time
    ON public.cloud_trail_seen_event (workspace_id, connector_id, event_time);

COMMENT ON TABLE public.cloud_trail_seen_event IS
    'CloudTrail eventIDs already counted as model-call evidence, kept 7 days so overlapping reads never count an event twice.';

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.cloud_trail_seen_event');
    END IF;
END $$;

-- ============================================================================
-- 161: the event stream ledger records whether consumers ran
-- (161_agent_event_seen_dispatched.sql, mirrored verbatim).
-- ============================================================================
-- 161_agent_event_seen_dispatched.sql
--
-- The event stream's dedupe ledger records whether an event's consumers ran
-- (SPEC-agent-runtime-visibility.md §5.6).
--
-- Until now an event's row in agent_event_seen was committed BEFORE the
-- consumers (live counter, alerts, activity, containment check) ran, and only
-- a normal dispatch error removed it. A process that died between the commit
-- and the dispatch left the row behind: EventBridge's retry of the same event
-- was then deduplicated away and the consumers never saw it.
--
-- Now a row is inserted with dispatched_at NULL, set once every consumer has
-- returned; a delivery whose rows are still NULL is dispatched again. Every
-- consumer is idempotent by eventID, so a second dispatch changes nothing.
--
-- Expand + backfill. Idempotent. Existing rows were dispatched (or released on
-- error), so they are marked dispatched at their receipt time.
-- 001_bootstrap.sql carries the same block at its end.

ALTER TABLE public.agent_event_seen ADD COLUMN IF NOT EXISTS dispatched_at timestamptz;
UPDATE public.agent_event_seen SET dispatched_at = received_at WHERE dispatched_at IS NULL;

-- ============================================================================
-- 162: AuthSec Agent Kit (agentkit_events, agentkit_policies).
-- Same objects as migrations/master/162_agentkit.sql.
-- ============================================================================

CREATE TABLE IF NOT EXISTS agentkit_events (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id        uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  discovery_source_id uuid NOT NULL,
  observed_at         timestamptz NOT NULL,
  received_at         timestamptz NOT NULL DEFAULT now(),
  type                text NOT NULL CHECK (type IN ('decision','detection','agent_started','agent_stopped','sensor','access')),
  kind                text NOT NULL DEFAULT '' CHECK (length(kind) <= 40),
  action              text NOT NULL DEFAULT '' CHECK (length(action) <= 40),
  rule                text NOT NULL DEFAULT '' CHECK (length(rule) <= 200),
  severity            text NOT NULL DEFAULT '' CHECK (severity IN ('','high','medium','low')),
  enforced            boolean NOT NULL DEFAULT false,
  agent_id            text NOT NULL DEFAULT '' CHECK (length(agent_id) <= 100),
  agent_name          text NOT NULL DEFAULT '' CHECK (length(agent_name) <= 200),
  agent_pid           integer NOT NULL DEFAULT 0,
  -- The whole record as the daemon logged it (names, paths, scrubbed
  -- command lines; never secret values), at most 16 KiB.
  record              jsonb NOT NULL CHECK (pg_column_size(record) <= 16384),
  UNIQUE (workspace_id, id),
  FOREIGN KEY (workspace_id, discovery_source_id) REFERENCES discovery_sources (workspace_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_agentkit_events_ws_time ON agentkit_events (workspace_id, observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_agentkit_events_source ON agentkit_events (workspace_id, discovery_source_id, observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_agentkit_events_type ON agentkit_events (workspace_id, type, observed_at DESC);

CREATE TABLE IF NOT EXISTS agentkit_policies (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  -- The agent the policy applies to (a recogniser id such as claude-code),
  -- or '*' for every agent without its own.
  agent_id     text NOT NULL CHECK (agent_id ~ '^(\*|[a-z0-9][a-z0-9._-]{0,99})$'),
  version      integer NOT NULL CHECK (version > 0),
  document     text NOT NULL CHECK (length(document) BETWEEN 1 AND 262144),
  sha256       text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
  comment      text NOT NULL DEFAULT '' CHECK (length(comment) <= 500),
  created_by   uuid, -- the console user who saved it (audit_events has the rest)
  created_at   timestamptz NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, id),
  UNIQUE (workspace_id, agent_id, version)
);
CREATE INDEX IF NOT EXISTS idx_agentkit_policies_latest ON agentkit_policies (workspace_id, agent_id, version DESC);

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agentkit_events');
        PERFORM public.tenancy_enable_rls('public.agentkit_policies');
    END IF;
END $$;

-- 171 (was 163): per-gateway fail mode and cache cap; pending_change (two-person changes, AS-174).
ALTER TABLE agent_gateway ADD COLUMN IF NOT EXISTS fail_mode text NOT NULL DEFAULT 'auto'
  CHECK (fail_mode IN ('closed','auto','open'));
ALTER TABLE agent_gateway ADD COLUMN IF NOT EXISTS cache_ttl_seconds integer NOT NULL DEFAULT 30
  CHECK (cache_ttl_seconds BETWEEN 0 AND 300);

CREATE TABLE IF NOT EXISTS pending_change (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id    uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  kind            text NOT NULL CHECK (kind ~ '^[a-z0-9_.]{1,64}$'),
  target_ref      text NOT NULL CHECK (btrim(target_ref) <> '' AND length(target_ref) <= 512),
  payload         jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(payload) = 'object'),
  reason          text NOT NULL DEFAULT '' CHECK (length(reason) <= 2000),
  state           text NOT NULL DEFAULT 'pending'
                  CHECK (state IN ('pending','approved','rejected','applied','expired')),
  requested_by    uuid NOT NULL REFERENCES users(id),
  requested_at    timestamptz NOT NULL DEFAULT now(),
  expires_at      timestamptz NOT NULL,
  approved_by     uuid REFERENCES users(id),
  approved_at     timestamptz,
  rejected_by     uuid REFERENCES users(id),
  rejected_at     timestamptz,
  decision_reason text NOT NULL DEFAULT '' CHECK (length(decision_reason) <= 2000),
  applied_at      timestamptz,
  break_glass     boolean NOT NULL DEFAULT false,
  review_due_at   timestamptz,
  updated_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, id),
  CONSTRAINT pending_change_second_person_chk CHECK (approved_by IS NULL OR approved_by <> requested_by),
  CONSTRAINT pending_change_break_glass_chk CHECK (NOT break_glass OR (approved_by IS NULL AND review_due_at IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS idx_pending_change_ws_state ON pending_change (workspace_id, state, requested_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS uq_pending_change_open ON pending_change (workspace_id, kind, target_ref)
  WHERE state IN ('pending','approved');

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.pending_change');
    END IF;
END $$;

-- ============================================================================
-- 164: mirrored verbatim from migrations/master/164_agent_detection_rule_version.sql.
-- ============================================================================
-- ============================================================================
-- 164: versioned detection rules (SecOps F6, AS-179).
--
-- agent_alert_setting was one row per workspace, overwritten in place, and
-- its audit row carried only the new value. Every change is now a row of
-- agent_detection_rule_version:
--
--   proposed    a loosening change (a detection disabled, a threshold raised,
--               a severity lowered, Slack off, a longer dedupe window, a
--               shorter retention) waiting for a second person holding
--               governance:approve (tier 3; approved_by <> proposed_by)
--   active      the version the detections read (at most one per workspace)
--   rejected    a proposal turned down
--   superseded  a version that was active, or a proposal overtaken by a newer
--               active version
--
-- A tightening change is active at once. break_glass marks a loosening that
-- the workspace's only governance:approve holder applied alone; it is due a
-- review within 24 hours (review_due_at).
--
-- Every existing agent_alert_setting row becomes the workspace's version 1,
-- active. agent_alert_setting stays (it mirrors the active version) until a
-- contract migration retires it.
--
-- Expand only. Idempotent: safe to run again.
-- 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.agent_detection_rule_version (
    id                    uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id          uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    version_no            integer     NOT NULL CHECK (version_no >= 1),
    -- The version this one was proposed against (NULL for the first).
    base_version_no       integer,
    -- Same shape as agent_alert_setting.detections:
    -- {"D5": {"enabled": true, "n": 10, "minutes": 5, "severity": ""}, ...}
    detections            jsonb       NOT NULL DEFAULT '{}'::jsonb,
    slack_enabled         boolean     NOT NULL DEFAULT true,
    dedupe_window_minutes integer     NOT NULL DEFAULT 60 CHECK (dedupe_window_minutes BETWEEN 5 AND 1440),
    retention_days        integer     NOT NULL DEFAULT 90 CHECK (retention_days BETWEEN 7 AND 3650),
    -- The loosening changes this version makes over its base ([] = none).
    loosening             jsonb       NOT NULL DEFAULT '[]'::jsonb,
    state                 text        NOT NULL CHECK (state IN ('proposed', 'active', 'rejected', 'superseded')),
    proposed_by           uuid,
    proposed_at           timestamptz NOT NULL DEFAULT now(),
    approved_by           uuid,
    approved_at           timestamptz,
    rejected_by           uuid,
    rejected_at           timestamptz,
    activated_at          timestamptz,
    superseded_at         timestamptz,
    reason                text        NOT NULL DEFAULT '' CHECK (length(reason) <= 1000),
    break_glass           boolean     NOT NULL DEFAULT false,
    review_due_at         timestamptz,
    UNIQUE (workspace_id, id),
    UNIQUE (workspace_id, version_no),
    -- Separation of duties: nobody approves their own proposal.
    CONSTRAINT agent_detection_rule_version_sod_chk
        CHECK (approved_by IS NULL OR proposed_by IS NULL OR approved_by <> proposed_by),
    CONSTRAINT agent_detection_rule_version_approved_chk
        CHECK ((approved_by IS NULL) = (approved_at IS NULL)),
    CONSTRAINT agent_detection_rule_version_break_glass_chk
        CHECK (NOT break_glass OR review_due_at IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS idx_agent_detection_rule_version_ws
    ON public.agent_detection_rule_version (workspace_id, version_no DESC);
-- One active version, and at most one open proposal, per workspace.
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_detection_rule_version_active
    ON public.agent_detection_rule_version (workspace_id) WHERE state = 'active';
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_detection_rule_version_proposed
    ON public.agent_detection_rule_version (workspace_id) WHERE state = 'proposed';

-- Existing settings become version 1, active.
INSERT INTO public.agent_detection_rule_version (workspace_id, version_no, detections, slack_enabled, dedupe_window_minutes,
                                                 retention_days, state, proposed_by, proposed_at, activated_at, reason)
SELECT s.workspace_id, 1, s.detections, s.slack_enabled, s.dedupe_window_minutes, s.retention_days, 'active',
       s.updated_by, s.updated_at, s.updated_at, 'migrated from agent_alert_setting'
  FROM public.agent_alert_setting s
 WHERE NOT EXISTS (SELECT 1 FROM public.agent_detection_rule_version v WHERE v.workspace_id = s.workspace_id);

COMMENT ON TABLE public.agent_detection_rule_version IS
    'Versioned agent runtime detection rules: loosening changes need a second person (tier 3); every change is an iga_gov_event.';

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agent_detection_rule_version');
    END IF;
END $$;

-- ============================================================================
-- 165: mirrored verbatim from migrations/master/165_agent_alert_lifecycle.sql.
-- ============================================================================
-- ============================================================================
-- 165: agent alert lifecycle (SecOps F8, AS-180).
--
-- 1. agent_alert.state admits 'reopened' (a resolved alert reopened with a
--    reason); severity admits 'low'.
-- 2. Per-transition actors on the alert: acknowledged_by/at, resolved_by/at
--    and the resolution's outcome code (true_positive | benign |
--    false_positive | duplicate), reopened_by/at and reopen_count.
--    Resolving no longer overwrites who acknowledged. state_changed_by/at
--    stay: the latest transition.
-- 3. agent_alert_transition: every acknowledge / resolve / reopen, with its
--    actor, outcome and reason, in order. Rows are only inserted; they go
--    with their alert (retention). The summary columns of (2) show the
--    latest cycle; this table keeps every cycle.
--
-- Existing acknowledged and resolved alerts get their summary columns from
-- state_changed_by/at; their outcome stays NULL (it was never recorded).
--
-- Expand only. Idempotent: safe to run again.
-- 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

ALTER TABLE public.agent_alert DROP CONSTRAINT IF EXISTS agent_alert_state_check;
ALTER TABLE public.agent_alert ADD CONSTRAINT agent_alert_state_check
    CHECK (state IN ('open', 'acknowledged', 'resolved', 'reopened'));
ALTER TABLE public.agent_alert DROP CONSTRAINT IF EXISTS agent_alert_severity_check;
ALTER TABLE public.agent_alert ADD CONSTRAINT agent_alert_severity_check
    CHECK (severity IN ('high', 'medium', 'low'));

ALTER TABLE public.agent_alert ADD COLUMN IF NOT EXISTS acknowledged_by uuid;
ALTER TABLE public.agent_alert ADD COLUMN IF NOT EXISTS acknowledged_at timestamptz;
ALTER TABLE public.agent_alert ADD COLUMN IF NOT EXISTS resolved_by     uuid;
ALTER TABLE public.agent_alert ADD COLUMN IF NOT EXISTS resolved_at     timestamptz;
ALTER TABLE public.agent_alert ADD COLUMN IF NOT EXISTS outcome         text;
ALTER TABLE public.agent_alert ADD COLUMN IF NOT EXISTS reopened_by     uuid;
ALTER TABLE public.agent_alert ADD COLUMN IF NOT EXISTS reopened_at     timestamptz;
ALTER TABLE public.agent_alert ADD COLUMN IF NOT EXISTS reopen_count    integer NOT NULL DEFAULT 0;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'agent_alert_outcome_check'
                      AND conrelid = 'public.agent_alert'::regclass) THEN
        ALTER TABLE public.agent_alert ADD CONSTRAINT agent_alert_outcome_check
            CHECK (outcome IS NULL OR outcome IN ('true_positive', 'benign', 'false_positive', 'duplicate'));
    END IF;
END $$;

UPDATE public.agent_alert SET acknowledged_by = state_changed_by, acknowledged_at = state_changed_at
 WHERE state = 'acknowledged' AND acknowledged_at IS NULL AND state_changed_at IS NOT NULL;
UPDATE public.agent_alert SET resolved_by = state_changed_by, resolved_at = state_changed_at
 WHERE state = 'resolved' AND resolved_at IS NULL AND state_changed_at IS NOT NULL;

CREATE TABLE IF NOT EXISTS public.agent_alert_transition (
    id           uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    alert_id     uuid        NOT NULL,
    from_state   text        NOT NULL,
    to_state     text        NOT NULL CHECK (to_state IN ('acknowledged', 'resolved', 'reopened')),
    actor_id     uuid        NOT NULL,
    outcome      text        CHECK (outcome IS NULL OR outcome IN ('true_positive', 'benign', 'false_positive', 'duplicate')),
    reason       text        NOT NULL DEFAULT '' CHECK (length(reason) <= 1000),
    at           timestamptz NOT NULL DEFAULT now(),
    UNIQUE (workspace_id, id),
    FOREIGN KEY (workspace_id, alert_id) REFERENCES public.agent_alert (workspace_id, id) ON DELETE CASCADE,
    -- A resolution always carries its outcome; nothing else does.
    CONSTRAINT agent_alert_transition_outcome_chk CHECK ((to_state = 'resolved') = (outcome IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS idx_agent_alert_transition_alert
    ON public.agent_alert_transition (workspace_id, alert_id, at);

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agent_alert_transition');
    END IF;
END $$;

-- ============================================================================
-- 166: mirrored verbatim from migrations/master/166_agent_alert_suppression.sql.
-- ============================================================================
-- ============================================================================
-- 166: agent alert suppressions (SecOps P6, AS-179/AS-180 follow-on).
--
-- A suppression keeps the alerts of one agent identity and one detection
-- (optionally one instance digest) from being delivered to Slack and SIEM
-- for at most 90 days. The alerts are still stored, with suppressed_by set.
--
--   proposed  requested; a second person holding governance:approve
--             approves (tier 3; approved_by <> requested_by)
--   active    in force between starts_at and ends_at
--   rejected  turned down
--   ended     ended early by a member, or replaced by its approved renewal
--   expired   reached ends_at
--
-- A suppression never silences an alert recording a succeeded harmful
-- outcome (services/agent_runtime_alert_suppression.go): it cannot name
-- D1-D4 or D7, which fire only on a call that succeeded.
-- renewals counts the earlier suppressions of the same identity and
-- detection that came into force (per agent x rule, however requested).
-- break_glass marks one the workspace's only governance:approve holder
-- applied alone; it is due a review within 24 hours.
--
-- Expand only. Idempotent: safe to run again.
-- 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.agent_alert_suppression (
    id              uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id    uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    identity_id     uuid        NOT NULL,
    detection       text        NOT NULL CHECK (detection IN ('D1','D2','D3','D4','D5','D6','D7','D8')),
    instance_digest text        NOT NULL DEFAULT '' CHECK (length(instance_digest) <= 200),
    reason          text        NOT NULL CHECK (length(reason) BETWEEN 1 AND 1000),
    duration_days   integer     NOT NULL CHECK (duration_days BETWEEN 1 AND 90),
    state           text        NOT NULL CHECK (state IN ('proposed', 'active', 'rejected', 'ended', 'expired')),
    renewal_of      uuid,
    renewals        integer     NOT NULL DEFAULT 0 CHECK (renewals >= 0),
    requested_by    uuid        NOT NULL,
    requested_at    timestamptz NOT NULL DEFAULT now(),
    approved_by     uuid,
    approved_at     timestamptz,
    rejected_by     uuid,
    rejected_at     timestamptz,
    starts_at       timestamptz,
    ends_at         timestamptz,
    ended_by        uuid,
    ended_at        timestamptz,
    end_reason      text        NOT NULL DEFAULT '' CHECK (length(end_reason) <= 1000),
    break_glass     boolean     NOT NULL DEFAULT false,
    review_due_at   timestamptz,
    UNIQUE (workspace_id, id),
    FOREIGN KEY (workspace_id, renewal_of) REFERENCES public.agent_alert_suppression (workspace_id, id),
    CONSTRAINT agent_alert_suppression_sod_chk CHECK (approved_by IS NULL OR approved_by <> requested_by),
    -- In force means a window, never longer than 90 days.
    CONSTRAINT agent_alert_suppression_window_chk CHECK (
        (starts_at IS NULL) = (ends_at IS NULL)
        AND (ends_at IS NULL OR (ends_at > starts_at AND ends_at <= starts_at + interval '90 days'))),
    CONSTRAINT agent_alert_suppression_active_chk CHECK (state NOT IN ('active', 'expired') OR starts_at IS NOT NULL),
    CONSTRAINT agent_alert_suppression_break_glass_chk CHECK (NOT break_glass OR review_due_at IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS idx_agent_alert_suppression_ws
    ON public.agent_alert_suppression (workspace_id, requested_at DESC, id DESC);
-- The sink's lookup: active suppressions of an identity and detection.
CREATE INDEX IF NOT EXISTS idx_agent_alert_suppression_match
    ON public.agent_alert_suppression (workspace_id, identity_id, detection) WHERE state = 'active';
-- One request waiting and one suppression in force per scope.
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_alert_suppression_proposed
    ON public.agent_alert_suppression (workspace_id, identity_id, detection, instance_digest) WHERE state = 'proposed';
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_alert_suppression_active
    ON public.agent_alert_suppression (workspace_id, identity_id, detection, instance_digest) WHERE state = 'active';

-- The suppression that kept an alert from being delivered.
ALTER TABLE public.agent_alert ADD COLUMN IF NOT EXISTS suppressed_by uuid;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'agent_alert_suppressed_by_fkey'
                      AND conrelid = 'public.agent_alert'::regclass) THEN
        ALTER TABLE public.agent_alert ADD CONSTRAINT agent_alert_suppressed_by_fkey
            FOREIGN KEY (workspace_id, suppressed_by) REFERENCES public.agent_alert_suppression (workspace_id, id);
    END IF;
END $$;
CREATE INDEX IF NOT EXISTS idx_agent_alert_suppressed_by
    ON public.agent_alert (workspace_id, suppressed_by) WHERE suppressed_by IS NOT NULL;

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agent_alert_suppression');
    END IF;
END $$;


-- 167_audit_chain. Kept identical to migrations/master/167_audit_chain.sql.

ALTER TABLE public.audit_events ADD COLUMN IF NOT EXISTS record_class text;
ALTER TABLE public.audit_events ADD COLUMN IF NOT EXISTS seq bigint;
ALTER TABLE public.audit_events ADD COLUMN IF NOT EXISTS prev_hash text;
ALTER TABLE public.audit_events ADD COLUMN IF NOT EXISTS hash text;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conname = 'audit_events_record_class_chk'
                      AND conrelid = 'public.audit_events'::regclass) THEN
        ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_record_class_chk
            CHECK (record_class IS NULL OR record_class IN ('admin_change', 'auth', 'access_decision', 'export', 'default'));
    END IF;
END $$;

CREATE UNIQUE INDEX IF NOT EXISTS uq_audit_events_chain
    ON public.audit_events (workspace_id, seq) WHERE seq IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_audit_events_ws_actor_time
    ON public.audit_events (workspace_id, user_id, "timestamp");
CREATE INDEX IF NOT EXISTS idx_audit_events_ws_class_time
    ON public.audit_events (workspace_id, record_class, "timestamp");

-- One field of the canonical form: NULL is "~", anything else is its byte
-- length in UTF-8 (whatever the database encoding), a colon and the value
-- (so no value can imitate a separator).
CREATE OR REPLACE FUNCTION public.audit_chain_field(v text) RETURNS text
LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE WHEN v IS NULL THEN '~' ELSE octet_length(convert_to(v, 'UTF8'))::text || ':' || v END
$$;

-- The canonical form a link's hash is taken over. internal/auditchain
-- (Canonical) builds the same string in Go, which is how verification
-- recomputes hashes without trusting this function.
CREATE OR REPLACE FUNCTION public.audit_event_canonical(e public.audit_events) RETURNS text
LANGUAGE sql STABLE AS $$
    SELECT 'authsec.audit.v1'
        || '|' || public.audit_chain_field(e.id::text)
        || '|' || public.audit_chain_field(e.workspace_id)
        || '|' || public.audit_chain_field(e.seq::text)
        || '|' || public.audit_chain_field(e.prev_hash)
        || '|' || public.audit_chain_field(e.record_class)
        || '|' || public.audit_chain_field(e.request_id)
        || '|' || public.audit_chain_field(e.actor_realm)
        || '|' || public.audit_chain_field(e.user_id)
        || '|' || public.audit_chain_field(e.action)
        || '|' || public.audit_chain_field(e.resource)
        || '|' || public.audit_chain_field(e.resource_id)
        || '|' || public.audit_chain_field(e.method)
        || '|' || public.audit_chain_field(e.path)
        || '|' || public.audit_chain_field(e.user_agent)
        || '|' || public.audit_chain_field(e.client_ip)
        || '|' || public.audit_chain_field(e.status_code::text)
        || '|' || public.audit_chain_field(e.duration::text)
        || '|' || public.audit_chain_field(e.old_values::text)
        || '|' || public.audit_chain_field(e.new_values::text)
        || '|' || public.audit_chain_field(e.error)
        || '|' || public.audit_chain_field(to_char(e."timestamp" AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'))
$$;

CREATE TABLE IF NOT EXISTS public.audit_chain_anchor (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id uuid REFERENCES public.workspaces(id) ON DELETE CASCADE,
    chain        text        NOT NULL,
    day          date        NOT NULL,
    last_seq     bigint      NOT NULL,
    head_hash    text        NOT NULL,
    reason       text        NOT NULL DEFAULT 'daily',
    created_at   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT audit_chain_anchor_seq_chk CHECK (last_seq > 0),
    CONSTRAINT audit_chain_anchor_hash_chk CHECK (head_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT audit_chain_anchor_reason_chk CHECK (reason IN ('daily', 'purge')),
    CONSTRAINT audit_chain_anchor_chain_chk CHECK (workspace_id IS NULL OR chain = workspace_id::text),
    CONSTRAINT uq_audit_chain_anchor UNIQUE (chain, last_seq)
);
CREATE INDEX IF NOT EXISTS idx_audit_chain_anchor_ws_day
    ON public.audit_chain_anchor (workspace_id, day);

CREATE TABLE IF NOT EXISTS public.audit_chain_gap (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id uuid REFERENCES public.workspaces(id) ON DELETE CASCADE,
    chain        text        NOT NULL,
    from_seq     bigint      NOT NULL,
    to_seq       bigint      NOT NULL,
    prev_hash    text        NOT NULL,
    last_hash    text        NOT NULL,
    purge_run    uuid        NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT audit_chain_gap_range_chk CHECK (from_seq >= 1 AND to_seq >= from_seq),
    CONSTRAINT audit_chain_gap_hash_chk CHECK (prev_hash ~ '^[0-9a-f]{64}$' AND last_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT audit_chain_gap_chain_chk CHECK (workspace_id IS NULL OR chain = workspace_id::text),
    CONSTRAINT uq_audit_chain_gap UNIQUE (chain, from_seq)
);
CREATE INDEX IF NOT EXISTS idx_audit_chain_gap_ws_chain
    ON public.audit_chain_gap (workspace_id, chain, to_seq);

CREATE TABLE IF NOT EXISTS public.audit_write_failure (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id uuid REFERENCES public.workspaces(id) ON DELETE CASCADE,
    event        jsonb       NOT NULL,
    error        text        NOT NULL,
    attempts     integer     NOT NULL DEFAULT 0,
    state        text        NOT NULL DEFAULT 'pending',
    notified_at  timestamptz,
    replayed_at  timestamptz,
    replayed_seq bigint,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT audit_write_failure_state_chk CHECK (state IN ('pending', 'replayed', 'dead'))
);
CREATE INDEX IF NOT EXISTS idx_audit_write_failure_ws_state
    ON public.audit_write_failure (workspace_id, state, created_at);

COMMENT ON TABLE public.audit_chain_anchor IS
    'Heads of the audit_events hash chains (daily and before every retention purge); append-only.';
COMMENT ON TABLE public.audit_chain_gap IS
    'Runs of audit_events links removed by retention, with the hashes around them; append-only.';
COMMENT ON TABLE public.audit_write_failure IS
    'Audit events that could not be written after retries; replayed into the chain by the audit governance job.';

-- The chain: seq, prev_hash and hash are assigned here, never by the writer.
CREATE OR REPLACE FUNCTION public.audit_events_chain() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    head_seq  bigint;
    head_hash text;
    gap_seq   bigint;
    gap_hash  text;
BEGIN
    NEW.workspace_id := COALESCE(NEW.workspace_id, '');
    IF NEW."timestamp" IS NULL THEN
        NEW."timestamp" := now();
    END IF;
    IF NEW.record_class IS NULL OR NEW.record_class = '' THEN
        NEW.record_class := 'default';
    END IF;
    -- One writer per chain at a time, until its transaction ends.
    PERFORM pg_advisory_xact_lock(1096107092, hashtext(NEW.workspace_id));
    SELECT a.seq, a.hash INTO head_seq, head_hash
      FROM public.audit_events a
     WHERE a.workspace_id = NEW.workspace_id AND a.seq IS NOT NULL
     ORDER BY a.seq DESC LIMIT 1;
    SELECT g.to_seq, g.last_hash INTO gap_seq, gap_hash
      FROM public.audit_chain_gap g
     WHERE g.chain = NEW.workspace_id
     ORDER BY g.to_seq DESC LIMIT 1;
    IF gap_seq IS NOT NULL AND (head_seq IS NULL OR gap_seq > head_seq) THEN
        head_seq := gap_seq;
        head_hash := gap_hash;
    END IF;
    NEW.seq := COALESCE(head_seq, 0) + 1;
    NEW.prev_hash := COALESCE(head_hash, repeat('0', 64));
    NEW.hash := encode(sha256(convert_to(public.audit_event_canonical(NEW), 'UTF8')), 'hex');
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_events_chain ON public.audit_events;
CREATE TRIGGER trg_audit_events_chain
    BEFORE INSERT ON public.audit_events
    FOR EACH ROW EXECUTE FUNCTION public.audit_events_chain();

CREATE OR REPLACE FUNCTION public.audit_events_delete_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF current_setting('authsec.audit_retention', true) = 'on'
       OR current_setting('authsec.workspace_purge', true) = 'on' THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'audit_events rows are deleted only by the audit retention job';
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_events_delete_guard ON public.audit_events;
CREATE TRIGGER trg_audit_events_delete_guard
    BEFORE DELETE ON public.audit_events
    FOR EACH ROW EXECUTE FUNCTION public.audit_events_delete_guard();

CREATE OR REPLACE FUNCTION public.audit_chain_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' AND current_setting('authsec.workspace_purge', true) = 'on' THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION '% rows are append-only', TG_TABLE_NAME;
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_chain_anchor_immutable ON public.audit_chain_anchor;
CREATE TRIGGER trg_audit_chain_anchor_immutable
    BEFORE UPDATE OR DELETE ON public.audit_chain_anchor
    FOR EACH ROW EXECUTE FUNCTION public.audit_chain_immutable();

DROP TRIGGER IF EXISTS trg_audit_chain_gap_immutable ON public.audit_chain_gap;
CREATE TRIGGER trg_audit_chain_gap_immutable
    BEFORE UPDATE OR DELETE ON public.audit_chain_gap
    FOR EACH ROW EXECUTE FUNCTION public.audit_chain_immutable();

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.audit_chain_anchor');
        PERFORM public.tenancy_enable_rls('public.audit_chain_gap');
        PERFORM public.tenancy_enable_rls('public.audit_write_failure');
    END IF;
END $$;

-- 168_audit_retention. Kept identical to migrations/master/168_audit_retention.sql.

CREATE TABLE IF NOT EXISTS public.audit_retention_policy (
    workspace_id uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    record_class text        NOT NULL,
    retain_days  integer     NOT NULL,
    updated_by   uuid,
    change_id    uuid,
    updated_at   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT audit_retention_policy_class_chk
        CHECK (record_class IN ('admin_change', 'auth', 'access_decision', 'export', 'default')),
    CONSTRAINT audit_retention_policy_days_chk CHECK (retain_days BETWEEN 7 AND 2557),
    CONSTRAINT audit_retention_policy_pkey PRIMARY KEY (workspace_id, record_class)
);

CREATE TABLE IF NOT EXISTS public.audit_legal_hold (
    id                uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id      uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    from_ts           timestamptz NOT NULL,
    to_ts             timestamptz NOT NULL,
    reason            text        NOT NULL,
    created_by        uuid        NOT NULL,
    created_at        timestamptz NOT NULL DEFAULT now(),
    released_at       timestamptz,
    released_by       uuid,
    release_change_id uuid,
    CONSTRAINT audit_legal_hold_window_chk CHECK (to_ts > from_ts),
    CONSTRAINT audit_legal_hold_reason_chk CHECK (length(btrim(reason)) BETWEEN 1 AND 1000),
    CONSTRAINT uq_audit_legal_hold_ws_id UNIQUE (workspace_id, id)
);
CREATE INDEX IF NOT EXISTS idx_audit_legal_hold_live
    ON public.audit_legal_hold (workspace_id, from_ts, to_ts) WHERE released_at IS NULL;

CREATE TABLE IF NOT EXISTS public.audit_governance_change (
    id              uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id    uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    kind            text        NOT NULL,
    target          text        NOT NULL,
    payload         jsonb       NOT NULL DEFAULT '{}'::jsonb,
    reason          text        NOT NULL,
    status          text        NOT NULL DEFAULT 'pending',
    requested_by    uuid        NOT NULL,
    requested_at    timestamptz NOT NULL DEFAULT now(),
    expires_at      timestamptz NOT NULL,
    decided_by      uuid,
    decided_at      timestamptz,
    decision_reason text,
    break_glass     boolean     NOT NULL DEFAULT false,
    review_due_at   timestamptz,
    reviewed_by     uuid,
    reviewed_at     timestamptz,
    CONSTRAINT audit_governance_change_kind_chk
        CHECK (kind IN ('retention_shorten', 'legal_hold_release', 'operator_unsuspend')),
    CONSTRAINT audit_governance_change_status_chk
        CHECK (status IN ('pending', 'applied', 'rejected', 'withdrawn', 'expired')),
    CONSTRAINT audit_governance_change_reason_chk CHECK (length(btrim(reason)) BETWEEN 1 AND 1000),
    -- Separation of duties: nobody approves or rejects their own request;
    -- only break-glass applies alone, and then someone else reviews it.
    CONSTRAINT audit_governance_change_second_person_chk
        CHECK (decided_by IS NULL OR break_glass OR status = 'withdrawn' OR decided_by <> requested_by),
    CONSTRAINT audit_governance_change_break_glass_chk CHECK (NOT break_glass OR review_due_at IS NOT NULL),
    CONSTRAINT audit_governance_change_reviewer_chk CHECK (reviewed_by IS NULL OR reviewed_by <> requested_by),
    CONSTRAINT uq_audit_governance_change_ws_id UNIQUE (workspace_id, id)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_audit_governance_change_pending
    ON public.audit_governance_change (workspace_id, kind, target) WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS idx_audit_governance_change_ws_status
    ON public.audit_governance_change (workspace_id, status, requested_at);

COMMENT ON TABLE public.audit_retention_policy IS
    'Audit retention per workspace and record class (days); missing rows use the built-in defaults.';
COMMENT ON TABLE public.audit_legal_hold IS
    'Windows of audit_events the retention job must keep while the hold is live.';
COMMENT ON TABLE public.audit_governance_change IS
    'Tier-3 audit governance changes (shorter retention, hold release, unsuspend) awaiting or applied by a second person.';

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.audit_retention_policy');
        PERFORM public.tenancy_enable_rls('public.audit_legal_hold');
        PERFORM public.tenancy_enable_rls('public.audit_governance_change');
    END IF;
END $$;

-- 169_operator_governance. Kept identical to migrations/master/169_operator_governance.sql.

CREATE TABLE IF NOT EXISTS public.operator_activity_hour (
    workspace_id uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    user_id      text        NOT NULL,
    hour         timestamptz NOT NULL,
    writes       integer     NOT NULL DEFAULT 0,
    elevated     integer     NOT NULL DEFAULT 0,
    exports      integer     NOT NULL DEFAULT 0,
    computed_at  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT operator_activity_hour_counts_chk CHECK (writes >= 0 AND elevated >= 0 AND exports >= 0),
    CONSTRAINT operator_activity_hour_pkey PRIMARY KEY (workspace_id, user_id, hour)
);

CREATE TABLE IF NOT EXISTS public.operator_alert (
    id           uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    user_id      text        NOT NULL,
    hour         timestamptz NOT NULL,
    metric       text        NOT NULL,
    observed     integer     NOT NULL,
    baseline_p95 numeric     NOT NULL,
    threshold    integer     NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT operator_alert_metric_chk CHECK (metric IN ('writes', 'elevated', 'exports')),
    CONSTRAINT uq_operator_alert UNIQUE (workspace_id, user_id, hour, metric)
);
CREATE INDEX IF NOT EXISTS idx_operator_alert_ws_time
    ON public.operator_alert (workspace_id, created_at DESC);

CREATE TABLE IF NOT EXISTS public.operator_suspension (
    id             uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id   uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    user_id        uuid        NOT NULL,
    mechanism      text        NOT NULL,
    membership_id  uuid,
    reason         text        NOT NULL,
    suspended_by   uuid        NOT NULL,
    suspended_at   timestamptz NOT NULL DEFAULT now(),
    lifted_at      timestamptz,
    lifted_by      uuid,
    lift_change_id uuid,
    CONSTRAINT operator_suspension_mechanism_chk CHECK (mechanism IN ('membership', 'user')),
    CONSTRAINT operator_suspension_reason_chk CHECK (length(btrim(reason)) BETWEEN 1 AND 1000),
    CONSTRAINT operator_suspension_self_chk CHECK (suspended_by <> user_id),
    CONSTRAINT uq_operator_suspension_ws_id UNIQUE (workspace_id, id)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_operator_suspension_live
    ON public.operator_suspension (workspace_id, user_id) WHERE lifted_at IS NULL;

COMMENT ON TABLE public.operator_activity_hour IS
    'Hourly console writes, elevated (tier 2/3) writes and exports per operator, from audit_events.';
COMMENT ON TABLE public.operator_alert IS
    'Hours in which an operator exceeded their baseline (max(10, 3 x trailing 14-day p95)).';
COMMENT ON TABLE public.operator_suspension IS
    'Operators suspended in a workspace (governance:emergency); lifted by a second person.';

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.operator_activity_hour');
        PERFORM public.tenancy_enable_rls('public.operator_alert');
        PERFORM public.tenancy_enable_rls('public.operator_suspension');
    END IF;
END $$;

-- ============================================================================
-- 170: agent runtime evidence store and coverage.
-- Same objects as migrations/master/170_agent_evidence_coverage.sql.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.agent_evidence_event (
    id               uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id     uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    -- The event id's namespace: CloudTrail ids are unique per AWS, Azure
    -- record ids per Azure, audit ids per cluster.
    provider         text        NOT NULL CHECK (provider IN ('aws', 'azure', 'k8s', 'gateway')),
    -- The path that delivered the event first.
    source           text        NOT NULL CHECK (source IN ('aws_stream', 'cloudtrail_poll', 'trail_backfill',
                                                            'azure_diag', 'k8s_audit', 'gateway', 'other')),
    event_id         text        NOT NULL CHECK (length(event_id) BETWEEN 1 AND 256),
    connector_id     uuid,
    event_time       timestamptz NOT NULL,
    received_at      timestamptz NOT NULL DEFAULT now(),
    -- received_at - event_time, in milliseconds (a negative value is a clock
    -- ahead of ours).
    skew_ms          bigint      NOT NULL DEFAULT 0,
    -- The attributed principal (an assumed role's role ARN, an IAM user's
    -- ARN, an Entra object id, a Kubernetes user name) and its kind.
    principal        text        NOT NULL DEFAULT '' CHECK (length(principal) <= 2048),
    principal_kind   text        NOT NULL DEFAULT '' CHECK (length(principal_kind) <= 64),
    -- The caller as the record states it (an assumed-role session ARN).
    principal_detail text        NOT NULL DEFAULT '' CHECK (length(principal_detail) <= 2048),
    account_id       text        NOT NULL DEFAULT '' CHECK (length(account_id) <= 256),
    region           text        NOT NULL DEFAULT '' CHECK (length(region) <= 64),
    event_source     text        NOT NULL DEFAULT '' CHECK (length(event_source) <= 256),
    event_name       text        NOT NULL DEFAULT '' CHECK (length(event_name) <= 256),
    outcome          text        NOT NULL DEFAULT 'success' CHECK (outcome IN ('success', 'denied', 'error')),
    raw_hash         text        NOT NULL CHECK (raw_hash ~ '^[0-9a-f]{64}$'),
    body             jsonb       NOT NULL DEFAULT '{}'::jsonb CHECK (pg_column_size(body) <= 16384),
    record_class     text        NOT NULL DEFAULT 'default' CHECK (record_class IN ('default', 'elevated', 'regulated')),
    pin_count        integer     NOT NULL DEFAULT 0 CHECK (pin_count >= 0),
    UNIQUE (workspace_id, id),
    CONSTRAINT agent_evidence_event_dedupe_key UNIQUE (workspace_id, provider, event_id)
);
CREATE INDEX IF NOT EXISTS idx_agent_evidence_event_ws_time
    ON public.agent_evidence_event (workspace_id, event_time DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_agent_evidence_event_ws_principal
    ON public.agent_evidence_event (workspace_id, principal, event_time DESC);
CREATE INDEX IF NOT EXISTS idx_agent_evidence_event_ws_source
    ON public.agent_evidence_event (workspace_id, source, event_time DESC);
-- The retention purge reads unpinned rows by class and receipt.
CREATE INDEX IF NOT EXISTS idx_agent_evidence_event_retention
    ON public.agent_evidence_event (workspace_id, record_class, received_at) WHERE pin_count = 0;

CREATE TABLE IF NOT EXISTS public.agent_evidence_retention (
    workspace_id   uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    record_class   text        NOT NULL CHECK (record_class IN ('default', 'elevated', 'regulated')),
    retention_days integer     NOT NULL CHECK (retention_days BETWEEN 30 AND 3650),
    updated_by     uuid,
    updated_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, record_class)
);

CREATE TABLE IF NOT EXISTS public.source_heartbeat (
    id                     uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id           uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    source_kind            text        NOT NULL CHECK (source_kind IN ('aws_stream', 'cloudtrail_poll', 'trail_backfill',
                                                                       'azure_diag', 'k8s_audit', 'gateway', 'other')),
    -- e.g. "connector/<id>" (a stream), "connector/<id>/region/<r>" (a poll).
    source_ref             text        NOT NULL CHECK (length(source_ref) BETWEEN 1 AND 300),
    connector_id           uuid,
    last_event_at          timestamptz,
    last_received_at       timestamptz,
    -- The longest gap between events expected in normal operation
    -- (informational; NULL = unknown).
    expected_floor_seconds integer     CHECK (expected_floor_seconds IS NULL OR expected_floor_seconds > 0),
    -- Silent once nothing arrived for this long; NULL = never judged silent
    -- (a source delivered only when someone runs a scan).
    silent_after_seconds   integer     CHECK (silent_after_seconds IS NULL OR silent_after_seconds > 0),
    state                  text        NOT NULL DEFAULT 'ok' CHECK (state IN ('ok', 'silent')),
    silent_since           timestamptz,
    created_at             timestamptz NOT NULL DEFAULT now(),
    updated_at             timestamptz NOT NULL DEFAULT now(),
    UNIQUE (workspace_id, id),
    CONSTRAINT source_heartbeat_source_key UNIQUE (workspace_id, source_kind, source_ref),
    CONSTRAINT source_heartbeat_silent_chk CHECK ((state = 'silent') = (silent_since IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS idx_source_heartbeat_ws_connector
    ON public.source_heartbeat (workspace_id, connector_id);

CREATE TABLE IF NOT EXISTS public.agent_capability_state (
    id              uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id    uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    -- An AWS account id, an Azure tenant id, a cluster (discovery source id),
    -- or 'workspace'.
    estate_scope    text        NOT NULL CHECK (length(estate_scope) BETWEEN 1 AND 256),
    scope_kind      text        NOT NULL CHECK (scope_kind IN ('account', 'tenant', 'subscription', 'cluster', 'workspace')),
    connector_id    uuid,
    capability      text        NOT NULL CHECK (capability IN ('C1','C2','C3','C4','C5','C6','C7','C8','C9','C10','C11','C12','C13')),
    state           text        NOT NULL CHECK (state IN ('on', 'partial', 'off')),
    gap_kind        text        NOT NULL DEFAULT 'none' CHECK (gap_kind IN ('none', 'declared', 'broken')),
    since           timestamptz NOT NULL DEFAULT now(),
    detail          text        NOT NULL DEFAULT '' CHECK (length(detail) <= 2000),
    fallback        text        NOT NULL DEFAULT '' CHECK (length(fallback) <= 2000),
    declared_by     uuid,
    declared_at     timestamptz,
    declared_reason text        NOT NULL DEFAULT '' CHECK (length(declared_reason) <= 2000),
    computed_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (workspace_id, id),
    CONSTRAINT agent_capability_state_scope_key UNIQUE (workspace_id, estate_scope, capability),
    CONSTRAINT agent_capability_state_gap_chk CHECK ((state = 'on') = (gap_kind = 'none'))
);
CREATE INDEX IF NOT EXISTS idx_agent_capability_state_ws_cap
    ON public.agent_capability_state (workspace_id, capability);

CREATE TABLE IF NOT EXISTS public.agent_capability_declaration (
    id               uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id     uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    capability_state_id uuid     NOT NULL,
    reason           text        NOT NULL CHECK (length(btrim(reason)) BETWEEN 1 AND 2000),
    requested_by     uuid        NOT NULL,
    requested_at     timestamptz NOT NULL DEFAULT now(),
    state            text        NOT NULL DEFAULT 'pending'
                                 CHECK (state IN ('pending', 'applied', 'rejected', 'withdrawn')),
    decided_by       uuid,
    decided_at       timestamptz,
    decision_reason  text        NOT NULL DEFAULT '' CHECK (length(decision_reason) <= 2000),
    -- Applied alone: the workspace had one approver (decision 4).
    break_glass      boolean     NOT NULL DEFAULT false,
    review_due_at    timestamptz,
    reviewed_by      uuid,
    reviewed_at      timestamptz,
    UNIQUE (workspace_id, id),
    FOREIGN KEY (workspace_id, capability_state_id)
        REFERENCES public.agent_capability_state (workspace_id, id) ON DELETE CASCADE,
    -- Separation: a second person decides, except break-glass.
    CONSTRAINT agent_capability_declaration_separation_chk
        CHECK (decided_by IS NULL OR break_glass OR decided_by <> requested_by),
    CONSTRAINT agent_capability_declaration_break_glass_chk
        CHECK (NOT break_glass OR (state = 'applied' AND review_due_at IS NOT NULL)),
    CONSTRAINT agent_capability_declaration_decided_chk
        CHECK ((state = 'pending') = (decided_at IS NULL))
);
-- One open request per capability state.
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_capability_declaration_pending
    ON public.agent_capability_declaration (workspace_id, capability_state_id) WHERE state = 'pending';
CREATE INDEX IF NOT EXISTS idx_agent_capability_declaration_ws
    ON public.agent_capability_declaration (workspace_id, requested_at DESC);

CREATE TABLE IF NOT EXISTS public.agent_ingest_secret (
    connector_id     uuid        NOT NULL,
    workspace_id     uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    kind             text        NOT NULL CHECK (kind IN ('azure_diag')),
    secret_hash      text        NOT NULL CHECK (secret_hash ~ '^[0-9a-f]{64}$'),
    secret_prefix    text        NOT NULL,
    created_by       text        NOT NULL DEFAULT '',
    created_at       timestamptz NOT NULL DEFAULT now(),
    rotated_at       timestamptz,
    revoked_at       timestamptz,
    last_received_at timestamptz,
    received_count   bigint      NOT NULL DEFAULT 0,
    rejected_count   bigint      NOT NULL DEFAULT 0,
    PRIMARY KEY (workspace_id, connector_id, kind),
    CONSTRAINT agent_ingest_secret_connector_fkey
        FOREIGN KEY (workspace_id, connector_id)
        REFERENCES public.cloud_connector (workspace_id, id) ON DELETE CASCADE
);
-- The ingest's credential lookup.
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_ingest_secret_hash
    ON public.agent_ingest_secret (secret_hash);

CREATE TABLE IF NOT EXISTS public.agent_trail_backfill (
    id            uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id  uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    connector_id  uuid        NOT NULL,
    window_from   timestamptz NOT NULL,
    window_to     timestamptz NOT NULL,
    cause         text        NOT NULL CHECK (cause IN ('manual', 'gap')),
    -- For cause 'gap': the heartbeat whose silence it fills.
    heartbeat_id  uuid,
    state         text        NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'running', 'done', 'failed')),
    requested_by  uuid,
    objects_read  integer     NOT NULL DEFAULT 0,
    events_read   integer     NOT NULL DEFAULT 0,
    partial       boolean     NOT NULL DEFAULT false,
    last_error    text        NOT NULL DEFAULT '' CHECK (length(last_error) <= 2000),
    leased_until  timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now(),
    started_at    timestamptz,
    finished_at   timestamptz,
    UNIQUE (workspace_id, id),
    CONSTRAINT agent_trail_backfill_window_chk CHECK (window_to > window_from)
);
CREATE INDEX IF NOT EXISTS idx_agent_trail_backfill_ws
    ON public.agent_trail_backfill (workspace_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_agent_trail_backfill_due
    ON public.agent_trail_backfill (created_at) WHERE state IN ('queued', 'running');
-- One automatic backfill per heartbeat silence.
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_trail_backfill_gap
    ON public.agent_trail_backfill (workspace_id, heartbeat_id, window_from) WHERE cause = 'gap';

-- Coverage alerts (COV-01) are agent_alert rows: the detection id and the
-- subject label 'source' are admitted, and a source has at most one alert
-- that is not resolved. For COV-01, identity_id holds the source_heartbeat id.
ALTER TABLE public.agent_alert DROP CONSTRAINT IF EXISTS agent_alert_detection_check;
ALTER TABLE public.agent_alert DROP CONSTRAINT IF EXISTS agent_alert_detection_chk;
ALTER TABLE public.agent_alert ADD CONSTRAINT agent_alert_detection_chk
    CHECK (detection IN ('D1','D2','D3','D4','D5','D6','D7','D8','COV-01'));
ALTER TABLE public.agent_alert DROP CONSTRAINT IF EXISTS agent_alert_subject_label_check;
ALTER TABLE public.agent_alert DROP CONSTRAINT IF EXISTS agent_alert_subject_label_chk;
ALTER TABLE public.agent_alert ADD CONSTRAINT agent_alert_subject_label_chk
    CHECK (subject_label IN ('ai_workload', 'suggested_agent', 'agent', 'possible_ai_workload', 'source'));
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_alert_coverage_open
    ON public.agent_alert (workspace_id, dedupe_key) WHERE detection = 'COV-01' AND state <> 'resolved';

COMMENT ON TABLE public.agent_evidence_event IS
    'Agent runtime evidence: every normalised event of a connected account (all principals), redacted, deduplicated per provider event id; retention by record class, pinned rows kept.';
COMMENT ON TABLE public.source_heartbeat IS
    'Per delivering source: last event and receipt, silence threshold and state (COV-01 coverage alerts).';
COMMENT ON TABLE public.agent_capability_state IS
    'Coverage: capability C1..C13 per estate scope (on|partial|off), broken or declared gap, detail and fallback.';

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agent_evidence_event');
        PERFORM public.tenancy_enable_rls('public.agent_evidence_retention');
        PERFORM public.tenancy_enable_rls('public.source_heartbeat');
        PERFORM public.tenancy_enable_rls('public.agent_capability_state');
        PERFORM public.tenancy_enable_rls('public.agent_capability_declaration');
        PERFORM public.tenancy_enable_rls('public.agent_ingest_secret');
        PERFORM public.tenancy_enable_rls('public.agent_trail_backfill');
    END IF;
END $$;

-- ============================================================================
-- 177: one agent id (agent, agent_alias, purpose, risk class, pending changes).
-- Same objects as migrations/master/177_agent_identity.sql (the backfill has
-- nothing to read on a fresh database and is left out).
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.agent (
    id              uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id    uuid        NOT NULL,
    display_name    text        NOT NULL DEFAULT '',
    -- Where the agent was first seen (cloud_workload, k8s_webhook, agentkit,
    -- iga, ...). Descriptive only.
    kind            text        NOT NULL DEFAULT 'unknown',
    state           text        NOT NULL DEFAULT 'active',
    ended_reason    text        NOT NULL DEFAULT '',
    -- The person who ended it; NULL for deleted_at_source (a pass, no actor).
    ended_by        uuid,
    ended_at        timestamptz,
    merged_into     uuid,
    -- Transferred: to whom (a team, a business unit), as the decider wrote it.
    transferred_to  text        NOT NULL DEFAULT '',
    -- Decision 1 keeps a responder group per estate scope; these let a named
    -- owner or sponsor replace the group later without a schema change.
    owner_user_id   uuid,
    sponsor_user_id uuid,
    version         bigint      NOT NULL DEFAULT 1,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT agent_pkey PRIMARY KEY (id),
    CONSTRAINT agent_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT agent_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT agent_merged_fkey FOREIGN KEY (workspace_id, merged_into)
        REFERENCES public.agent (workspace_id, id),
    CONSTRAINT agent_state_chk CHECK (state IN
        ('active', 'retired', 'merged', 'transferred', 'deleted_at_source', 'not_an_agent')),
    CONSTRAINT agent_merged_chk CHECK ((state = 'merged') = (merged_into IS NOT NULL)),
    CONSTRAINT agent_merged_self_chk CHECK (merged_into IS NULL OR merged_into <> id),
    CONSTRAINT agent_ended_chk CHECK ((state = 'active') = (ended_at IS NULL)),
    CONSTRAINT agent_ended_reason_chk CHECK (state = 'active' OR ended_reason <> ''),
    CONSTRAINT agent_transferred_chk CHECK (state <> 'transferred' OR transferred_to <> ''),
    CONSTRAINT agent_kind_chk CHECK (kind <> '')
);
CREATE INDEX IF NOT EXISTS idx_agent_ws_state ON public.agent (workspace_id, state, created_at DESC, id);

CREATE TABLE IF NOT EXISTS public.agent_alias (
    id           uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id uuid        NOT NULL,
    agent_id     uuid        NOT NULL,
    source_table text        NOT NULL,
    -- text: Agent Kit recogniser ids and client ids are not uuids.
    source_id    text        NOT NULL,
    -- 'system' (projection, sweep), 'backfill' (this migration) or a user id.
    linked_by    text        NOT NULL DEFAULT 'system',
    linked_at    timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT agent_alias_pkey PRIMARY KEY (id),
    CONSTRAINT agent_alias_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT agent_alias_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT agent_alias_agent_fkey FOREIGN KEY (workspace_id, agent_id)
        REFERENCES public.agent (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT agent_alias_source_key UNIQUE (workspace_id, source_table, source_id),
    CONSTRAINT agent_alias_source_chk CHECK (source_table IN
        ('iga_workload', 'discovered_agents', 'iga_agents', 'agentkit', 'resource_servers', 'mcp_oauth_clients')),
    CONSTRAINT agent_alias_source_id_chk CHECK (source_id <> '')
);
CREATE INDEX IF NOT EXISTS idx_agent_alias_agent ON public.agent_alias (workspace_id, agent_id);

CREATE TABLE IF NOT EXISTS public.agent_purpose_version (
    id               uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id     uuid        NOT NULL,
    agent_id         uuid        NOT NULL,
    version          integer     NOT NULL,
    purpose          text        NOT NULL,
    assessor_user_id uuid        NOT NULL,
    assessed_at      timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT agent_purpose_version_pkey PRIMARY KEY (id),
    CONSTRAINT agent_purpose_version_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT agent_purpose_version_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT agent_purpose_version_agent_fkey FOREIGN KEY (workspace_id, agent_id)
        REFERENCES public.agent (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT agent_purpose_version_key UNIQUE (workspace_id, agent_id, version),
    CONSTRAINT agent_purpose_version_chk CHECK (version > 0),
    CONSTRAINT agent_purpose_text_chk CHECK (length(purpose) BETWEEN 1 AND 2000)
);

CREATE TABLE IF NOT EXISTS public.agent_risk_class (
    id                  uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id        uuid        NOT NULL,
    agent_id            uuid        NOT NULL,
    version             integer     NOT NULL,
    risk_class          text        NOT NULL,
    -- What the class obliges ("human oversight", "logging"): a JSON array of
    -- strings, as the assessor wrote them.
    obligations         jsonb       NOT NULL DEFAULT '[]'::jsonb,
    reason              text        NOT NULL,
    assessor_user_id    uuid        NOT NULL,
    -- Set when the version lowered the class: the second person.
    approved_by_user_id uuid,
    pending_change_id   uuid,
    assessed_at         timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT agent_risk_class_pkey PRIMARY KEY (id),
    CONSTRAINT agent_risk_class_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT agent_risk_class_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT agent_risk_class_agent_fkey FOREIGN KEY (workspace_id, agent_id)
        REFERENCES public.agent (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT agent_risk_class_key UNIQUE (workspace_id, agent_id, version),
    CONSTRAINT agent_risk_class_version_chk CHECK (version > 0),
    CONSTRAINT agent_risk_class_chk CHECK (risk_class IN ('minimal', 'limited', 'high', 'prohibited')),
    CONSTRAINT agent_risk_class_obligations_chk CHECK (jsonb_typeof(obligations) = 'array'),
    CONSTRAINT agent_risk_class_reason_chk CHECK (reason <> ''),
    CONSTRAINT agent_risk_class_second_person_chk CHECK
        (approved_by_user_id IS NULL OR approved_by_user_id <> assessor_user_id)
);

CREATE TABLE IF NOT EXISTS public.agent_pending_change (
    id              uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id    uuid        NOT NULL,
    kind            text        NOT NULL,
    subject_id      uuid        NOT NULL,
    -- The change as requested (the new class and obligations, or the new
    -- classification); applied verbatim by the approver.
    payload         jsonb       NOT NULL DEFAULT '{}'::jsonb,
    reason          text        NOT NULL,
    requested_by    uuid        NOT NULL,
    requested_at    timestamptz NOT NULL DEFAULT now(),
    state           text        NOT NULL DEFAULT 'pending',
    decided_by      uuid,
    decided_at      timestamptz,
    decision_reason text        NOT NULL DEFAULT '',
    CONSTRAINT agent_pending_change_pkey PRIMARY KEY (id),
    CONSTRAINT agent_pending_change_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT agent_pending_change_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT agent_pending_change_kind_chk CHECK (kind IN
        ('agent_risk_class_lower', 'resource_classification_lower')),
    CONSTRAINT agent_pending_change_state_chk CHECK (state IN ('pending', 'applied', 'rejected', 'withdrawn')),
    CONSTRAINT agent_pending_change_reason_chk CHECK (reason <> ''),
    CONSTRAINT agent_pending_change_decided_chk CHECK ((state = 'pending') = (decided_at IS NULL)),
    -- Separation (decision 4): the requester never applies or rejects their own
    -- change; withdrawing it is theirs.
    CONSTRAINT agent_pending_change_second_person_chk CHECK
        (state NOT IN ('applied', 'rejected') OR decided_by <> requested_by),
    CONSTRAINT agent_pending_change_withdraw_chk CHECK
        (state <> 'withdrawn' OR decided_by = requested_by)
);
CREATE INDEX IF NOT EXISTS idx_agent_pending_change_list
    ON public.agent_pending_change (workspace_id, state, requested_at DESC, id);
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_pending_change_open
    ON public.agent_pending_change (workspace_id, kind, subject_id) WHERE state = 'pending';

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agent');
        PERFORM public.tenancy_enable_rls('public.agent_alias');
        PERFORM public.tenancy_enable_rls('public.agent_purpose_version');
        PERFORM public.tenancy_enable_rls('public.agent_risk_class');
        PERFORM public.tenancy_enable_rls('public.agent_pending_change');
    END IF;
END $$;

-- agent_identity_link links the workspace's unlinked source rows (all of them,
-- or one: p_table/p_id) and returns how many aliases it wrote. SECURITY
-- INVOKER: under the request's row-level security it sees only p_ws's rows.
CREATE OR REPLACE FUNCTION public.agent_identity_link(p_ws uuid, p_table text DEFAULT NULL, p_id text DEFAULT NULL)
RETURNS integer LANGUAGE plpgsql AS $$
DECLARE
    n   integer := 0;
    r   record;
    aid uuid;
BEGIN
    IF p_ws IS NULL THEN
        RAISE EXCEPTION 'agent_identity_link: workspace is required';
    END IF;

    -- 1. Workloads the graph calls an agent.
    IF p_table IS NULL OR p_table = 'iga_workload' THEN
        FOR r IN
            SELECT w.id::text AS sid, w.display_name, w.provider
              FROM public.iga_workload w
             WHERE w.workspace_id = p_ws
               AND w.classification IN ('provider_native_agent', 'classified_agent')
               AND (p_id IS NULL OR w.id::text = p_id)
               AND NOT EXISTS (SELECT 1 FROM public.agent_alias a
                                WHERE a.workspace_id = p_ws AND a.source_table = 'iga_workload' AND a.source_id = w.id::text)
             ORDER BY w.created_at, w.id
        LOOP
            INSERT INTO public.agent (workspace_id, display_name, kind)
                 VALUES (p_ws, r.display_name, r.provider || '_workload') RETURNING id INTO aid;
            INSERT INTO public.agent_alias (workspace_id, agent_id, source_table, source_id)
                 VALUES (p_ws, aid, 'iga_workload', r.sid);
            n := n + 1;
        END LOOP;
    END IF;

    -- 2. Sightings.
    IF p_table IS NULL OR p_table = 'discovered_agents' THEN
        FOR r IN
            SELECT d.id::text AS sid, d.display_name, d.source, d.matched_client_id,
                   (SELECT a.agent_id FROM public.agent_alias a
                     WHERE a.workspace_id = p_ws AND a.source_table = 'iga_workload'
                       AND a.source_id = d.metadata->>'iga_workload_id') AS via_workload,
                   (SELECT a.agent_id FROM public.discovered_agent_iga_links l
                      JOIN public.agent_alias a ON a.workspace_id = l.workspace_id
                       AND a.source_table = 'iga_agents' AND a.source_id = l.iga_agent_id::text
                     WHERE l.workspace_id = p_ws AND l.discovered_agent_id = d.id AND l.state = 'accepted'
                     LIMIT 1) AS via_link
              FROM public.discovered_agents d
             WHERE d.workspace_id = p_ws
               AND (p_id IS NULL OR d.id::text = p_id)
               AND NOT EXISTS (SELECT 1 FROM public.agent_alias a
                                WHERE a.workspace_id = p_ws AND a.source_table = 'discovered_agents' AND a.source_id = d.id::text)
             ORDER BY d.first_seen_at, d.id
        LOOP
            aid := COALESCE(r.via_workload, r.via_link);
            IF aid IS NULL THEN
                INSERT INTO public.agent (workspace_id, display_name, kind)
                     VALUES (p_ws, r.display_name,
                             CASE WHEN r.source = 'vm_sensor' THEN 'agentkit' ELSE COALESCE(NULLIF(r.source, ''), 'discovered') END)
                  RETURNING id INTO aid;
            END IF;
            INSERT INTO public.agent_alias (workspace_id, agent_id, source_table, source_id)
                 VALUES (p_ws, aid, 'discovered_agents', r.sid);
            n := n + 1;
            IF r.matched_client_id IS NOT NULL THEN
                INSERT INTO public.agent_alias (workspace_id, agent_id, source_table, source_id)
                     VALUES (p_ws, aid, 'mcp_oauth_clients', r.matched_client_id::text)
                ON CONFLICT (workspace_id, source_table, source_id) DO NOTHING;
            END IF;
        END LOOP;
    END IF;

    -- 3. Logical agents of the IGA estate.
    IF p_table IS NULL OR p_table = 'iga_agents' THEN
        FOR r IN
            SELECT g.id::text AS sid, g.display_name,
                   (SELECT a.agent_id FROM public.discovered_agent_iga_links l
                      JOIN public.agent_alias a ON a.workspace_id = l.workspace_id
                       AND a.source_table = 'discovered_agents' AND a.source_id = l.discovered_agent_id::text
                     WHERE l.workspace_id = p_ws AND l.iga_agent_id = g.id AND l.state = 'accepted'
                     LIMIT 1) AS via_link
              FROM public.iga_agents g
             WHERE g.workspace_id = p_ws
               AND (p_id IS NULL OR g.id::text = p_id)
               AND NOT EXISTS (SELECT 1 FROM public.agent_alias a
                                WHERE a.workspace_id = p_ws AND a.source_table = 'iga_agents' AND a.source_id = g.id::text)
             ORDER BY g.created_at, g.id
        LOOP
            aid := r.via_link;
            IF aid IS NULL THEN
                INSERT INTO public.agent (workspace_id, display_name, kind)
                     VALUES (p_ws, r.display_name, 'iga') RETURNING id INTO aid;
            END IF;
            INSERT INTO public.agent_alias (workspace_id, agent_id, source_table, source_id)
                 VALUES (p_ws, aid, 'iga_agents', r.sid);
            n := n + 1;
        END LOOP;
    END IF;
    RETURN n;
END;
$$;


-- ============================================================================
-- 178: same objects as migrations/master/178_agent_instances.sql.
-- ============================================================================

ALTER TABLE public.iga_agent_instances ALTER COLUMN agent_id DROP NOT NULL;
ALTER TABLE public.iga_agent_instances
    ADD COLUMN IF NOT EXISTS agent_ref         uuid,
    ADD COLUMN IF NOT EXISTS source_table      text        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS source_id         text        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS artifact_digest   text        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS artifact_version  text        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS model             text        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS model_version     text        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS environment       text        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS deployer          text        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS spawned_by        text        NOT NULL DEFAULT '',
    -- The cloud identity the instance acts as (AWS), so hygiene can read its
    -- calls (cloud_usage) without re-deriving the workload.
    ADD COLUMN IF NOT EXISTS cloud_identity_id uuid;

DO $$
BEGIN
    ALTER TABLE public.iga_agent_instances DROP CONSTRAINT IF EXISTS iga_agent_instances_agent_ref_fkey;
    ALTER TABLE public.iga_agent_instances ADD CONSTRAINT iga_agent_instances_agent_ref_fkey
        FOREIGN KEY (workspace_id, agent_ref) REFERENCES public.agent (workspace_id, id) ON DELETE CASCADE;
    ALTER TABLE public.iga_agent_instances DROP CONSTRAINT IF EXISTS iga_agent_instances_owner_chk;
    ALTER TABLE public.iga_agent_instances ADD CONSTRAINT iga_agent_instances_owner_chk
        CHECK (agent_id IS NOT NULL OR agent_ref IS NOT NULL);
END $$;

-- One row per agent, workload and artifact: a new digest is a new instance.
CREATE UNIQUE INDEX IF NOT EXISTS uq_iga_agent_instances_ref
    ON public.iga_agent_instances (workspace_id, agent_ref, native_workload_id, artifact_digest)
    WHERE agent_ref IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_iga_agent_instances_ref
    ON public.iga_agent_instances (workspace_id, agent_ref, last_seen_at DESC)
    WHERE agent_ref IS NOT NULL;

CREATE TABLE IF NOT EXISTS public.agent_deployer (
    id            uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id  uuid        NOT NULL,
    agent_id      uuid        NOT NULL,
    deployer      text        NOT NULL,
    -- 'first_instance' (recorded from the agent's first instance) or a user id.
    recorded_by   text        NOT NULL DEFAULT 'first_instance',
    recorded_at   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT agent_deployer_pkey PRIMARY KEY (id),
    CONSTRAINT agent_deployer_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT agent_deployer_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT agent_deployer_agent_fkey FOREIGN KEY (workspace_id, agent_id)
        REFERENCES public.agent (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT agent_deployer_key UNIQUE (workspace_id, agent_id, deployer),
    CONSTRAINT agent_deployer_chk CHECK (deployer <> '')
);

CREATE TABLE IF NOT EXISTS public.agent_hygiene_finding (
    id           uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id uuid        NOT NULL,
    kind         text        NOT NULL,
    -- Stable across runs: the agent id, the access key id (an identifier,
    -- never material), or agent id + deployer.
    subject_key  text        NOT NULL,
    agent_id     uuid,
    subject      jsonb       NOT NULL DEFAULT '{}'::jsonb,
    evidence     jsonb       NOT NULL DEFAULT '{}'::jsonb,
    state        text        NOT NULL DEFAULT 'open',
    first_seen   timestamptz NOT NULL DEFAULT now(),
    last_seen    timestamptz NOT NULL DEFAULT now(),
    resolved_at  timestamptz,
    CONSTRAINT agent_hygiene_finding_pkey PRIMARY KEY (id),
    CONSTRAINT agent_hygiene_finding_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT agent_hygiene_finding_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT agent_hygiene_finding_agent_fkey FOREIGN KEY (workspace_id, agent_id)
        REFERENCES public.agent (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT agent_hygiene_finding_subject_key UNIQUE (workspace_id, kind, subject_key),
    CONSTRAINT agent_hygiene_finding_kind_chk CHECK (kind IN ('stale_agent', 'overdue_key', 'unknown_deployer')),
    CONSTRAINT agent_hygiene_finding_state_chk CHECK (state IN ('open', 'resolved')),
    CONSTRAINT agent_hygiene_finding_resolved_chk CHECK ((state = 'resolved') = (resolved_at IS NOT NULL)),
    CONSTRAINT agent_hygiene_finding_subject_chk CHECK (subject_key <> '')
);
CREATE INDEX IF NOT EXISTS idx_agent_hygiene_finding_list
    ON public.agent_hygiene_finding (workspace_id, state, kind, last_seen DESC, id);

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agent_deployer');
        PERFORM public.tenancy_enable_rls('public.agent_hygiene_finding');
    END IF;
END $$;

-- ============================================================================
-- 179: same objects as migrations/master/179_resource_classification.sql.
-- ============================================================================

ALTER TABLE public.cloud_resource
    ADD COLUMN IF NOT EXISTS crown_jewel   boolean     NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS data_category text        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS residency     text        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS classified_by uuid,
    ADD COLUMN IF NOT EXISTS classified_at timestamptz;

DO $$
BEGIN
    ALTER TABLE public.cloud_resource DROP CONSTRAINT IF EXISTS cloud_resource_data_category_chk;
    ALTER TABLE public.cloud_resource ADD CONSTRAINT cloud_resource_data_category_chk
        CHECK (length(data_category) <= 64);
    ALTER TABLE public.cloud_resource DROP CONSTRAINT IF EXISTS cloud_resource_residency_chk;
    ALTER TABLE public.cloud_resource ADD CONSTRAINT cloud_resource_residency_chk
        CHECK (length(residency) <= 64);
    ALTER TABLE public.cloud_resource DROP CONSTRAINT IF EXISTS cloud_resource_classified_chk;
    ALTER TABLE public.cloud_resource ADD CONSTRAINT cloud_resource_classified_chk
        CHECK ((classified_by IS NULL) = (classified_at IS NULL));
END $$;

CREATE INDEX IF NOT EXISTS idx_cloud_resource_crown_jewel
    ON public.cloud_resource (workspace_id, id) WHERE crown_jewel;

-- ============================================================================
-- 180: same objects as migrations/master/180_directory_person.sql.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.directory_person (
    id                  uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id        uuid        NOT NULL,
    user_id             uuid,
    source              text        NOT NULL,
    external_id         text        NOT NULL,
    email               text        NOT NULL DEFAULT '',
    display_name        text        NOT NULL DEFAULT '',
    -- The manager as the directory names them (its id there), and the
    -- manager's own row once it is known.
    manager_external_id text        NOT NULL DEFAULT '',
    manager_person_id   uuid,
    status              text        NOT NULL DEFAULT 'active',
    contractor          boolean     NOT NULL DEFAULT false,
    employee_type       text        NOT NULL DEFAULT '',
    leave_from          timestamptz,
    leave_to            timestamptz,
    left_at             timestamptz,
    synced_at           timestamptz NOT NULL DEFAULT now(),
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT directory_person_pkey PRIMARY KEY (id),
    CONSTRAINT directory_person_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT directory_person_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT directory_person_user_fkey FOREIGN KEY (user_id)
        REFERENCES public.users(id) ON DELETE SET NULL,
    CONSTRAINT directory_person_manager_fkey FOREIGN KEY (workspace_id, manager_person_id)
        REFERENCES public.directory_person (workspace_id, id) ON DELETE SET NULL (manager_person_id),
    CONSTRAINT directory_person_external_key UNIQUE (workspace_id, source, external_id),
    CONSTRAINT directory_person_source_chk CHECK (source IN ('scim', 'entra', 'okta')),
    CONSTRAINT directory_person_external_chk CHECK (external_id <> ''),
    CONSTRAINT directory_person_status_chk CHECK (status IN ('active', 'leave', 'left')),
    CONSTRAINT directory_person_left_chk CHECK ((status = 'left') = (left_at IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS idx_directory_person_user
    ON public.directory_person (workspace_id, user_id) WHERE user_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_directory_person_status
    ON public.directory_person (workspace_id, status, id);

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.directory_person');
    END IF;
END $$;

-- ============================================================================
-- 181: same objects as migrations/master/181_responder_groups.sql.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.responder_group (
    id            uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id  uuid        NOT NULL,
    name          text        NOT NULL,
    description   text        NOT NULL DEFAULT '',
    is_default    boolean     NOT NULL DEFAULT false,
    owner_user_id uuid,
    created_by    uuid,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT responder_group_pkey PRIMARY KEY (id),
    CONSTRAINT responder_group_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT responder_group_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT responder_group_name_key UNIQUE (workspace_id, name),
    CONSTRAINT responder_group_name_chk CHECK (length(name) BETWEEN 1 AND 200)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_responder_group_default
    ON public.responder_group (workspace_id) WHERE is_default;

CREATE TABLE IF NOT EXISTS public.responder_group_member (
    id              uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id    uuid        NOT NULL,
    group_id        uuid        NOT NULL,
    user_id         uuid        NOT NULL,
    role            text        NOT NULL DEFAULT 'member',
    state           text        NOT NULL DEFAULT 'candidate',
    assigned_by     uuid,
    assigned_at     timestamptz NOT NULL DEFAULT now(),
    accepted_at     timestamptz,
    delegated_to    uuid,
    delegated_until timestamptz,
    CONSTRAINT responder_group_member_pkey PRIMARY KEY (id),
    CONSTRAINT responder_group_member_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT responder_group_member_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT responder_group_member_group_fkey FOREIGN KEY (workspace_id, group_id)
        REFERENCES public.responder_group (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT responder_group_member_user_fkey FOREIGN KEY (user_id)
        REFERENCES public.users(id) ON DELETE CASCADE,
    CONSTRAINT responder_group_member_key UNIQUE (workspace_id, group_id, user_id),
    CONSTRAINT responder_group_member_role_chk CHECK (role IN ('member', 'lead')),
    CONSTRAINT responder_group_member_state_chk CHECK (state IN ('candidate', 'accepted')),
    CONSTRAINT responder_group_member_accepted_chk CHECK ((state = 'accepted') = (accepted_at IS NOT NULL)),
    CONSTRAINT responder_group_member_delegation_chk CHECK ((delegated_to IS NULL) = (delegated_until IS NULL)),
    CONSTRAINT responder_group_member_delegate_self_chk CHECK (delegated_to IS NULL OR delegated_to <> user_id)
);
CREATE INDEX IF NOT EXISTS idx_responder_group_member_user
    ON public.responder_group_member (workspace_id, user_id);

CREATE TABLE IF NOT EXISTS public.responder_group_scope (
    id           uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id uuid        NOT NULL,
    group_id     uuid        NOT NULL,
    scope_kind   text        NOT NULL,
    -- The account id, subscription id, cluster's discovery source id, agent
    -- id or iga_estate_scopes id, as text.
    scope_ref    text        NOT NULL,
    created_by   uuid,
    created_at   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT responder_group_scope_pkey PRIMARY KEY (id),
    CONSTRAINT responder_group_scope_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT responder_group_scope_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT responder_group_scope_group_fkey FOREIGN KEY (workspace_id, group_id)
        REFERENCES public.responder_group (workspace_id, id) ON DELETE CASCADE,
    -- One group decides for a scope.
    CONSTRAINT responder_group_scope_key UNIQUE (workspace_id, scope_kind, scope_ref),
    CONSTRAINT responder_group_scope_kind_chk CHECK (scope_kind IN
        ('account', 'subscription', 'cluster', 'agent', 'estate_scope')),
    CONSTRAINT responder_group_scope_ref_chk CHECK (scope_ref <> '')
);
CREATE INDEX IF NOT EXISTS idx_responder_group_scope_group
    ON public.responder_group_scope (workspace_id, group_id);

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.responder_group');
        PERFORM public.tenancy_enable_rls('public.responder_group_member');
        PERFORM public.tenancy_enable_rls('public.responder_group_scope');
    END IF;
END $$;

-- ============================================================================
-- 186: agent runtime cases (agent_case, agent_case_alert, agent_case_link,
-- agent_case_note, agent_case_evidence, idx_iga_gov_event_case).
-- Same objects as migrations/master/186_agent_cases.sql.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.agent_case (
    id               uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id     uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    number           integer     NOT NULL CHECK (number > 0),
    title            text        NOT NULL CHECK (btrim(title) <> '' AND char_length(title) <= 300),
    severity         text        NOT NULL CHECK (severity IN ('high', 'medium', 'low')),
    state            text        NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'closed')),
    outcome          text        CHECK (outcome IN ('true_positive', 'benign', 'false_positive', 'duplicate')),
    assignee_user_id uuid,
    -- The first time a person set the severity or the outcome.
    classified_at    timestamptz,
    classified_by    uuid,
    exercise_id      uuid,
    opened_by        text        NOT NULL CHECK (opened_by = 'system'
                                 OR opened_by ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
    opened_at        timestamptz NOT NULL DEFAULT now(),
    closed_by        uuid,
    closed_at        timestamptz,
    close_reason     text        NOT NULL DEFAULT '' CHECK (char_length(close_reason) <= 1000),
    reopened_count   integer     NOT NULL DEFAULT 0 CHECK (reopened_count >= 0),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (workspace_id, id),
    UNIQUE (workspace_id, number),
    CONSTRAINT agent_case_closed_chk CHECK ((state = 'closed') = (outcome IS NOT NULL AND closed_at IS NOT NULL AND closed_by IS NOT NULL)),
    CONSTRAINT agent_case_classified_chk CHECK ((classified_at IS NULL) = (classified_by IS NULL))
);
CREATE INDEX IF NOT EXISTS idx_agent_case_ws_opened
    ON public.agent_case (workspace_id, opened_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_agent_case_ws_state
    ON public.agent_case (workspace_id, state, opened_at DESC);
CREATE INDEX IF NOT EXISTS idx_agent_case_ws_assignee
    ON public.agent_case (workspace_id, assignee_user_id) WHERE assignee_user_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS public.agent_case_alert (
    workspace_id uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    case_id      uuid        NOT NULL,
    alert_id     uuid        NOT NULL,
    indicators   text[]      NOT NULL DEFAULT '{}',
    added_by     text        NOT NULL CHECK (added_by = 'system'
                             OR added_by ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
    added_at     timestamptz NOT NULL DEFAULT now(),
    -- One case per alert.
    PRIMARY KEY (workspace_id, alert_id),
    FOREIGN KEY (workspace_id, case_id) REFERENCES public.agent_case (workspace_id, id) ON DELETE CASCADE,
    FOREIGN KEY (workspace_id, alert_id) REFERENCES public.agent_alert (workspace_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_agent_case_alert_case
    ON public.agent_case_alert (workspace_id, case_id);
CREATE INDEX IF NOT EXISTS idx_agent_case_alert_indicators
    ON public.agent_case_alert USING gin (indicators);

CREATE TABLE IF NOT EXISTS public.agent_case_link (
    id            uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id  uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    case_id       uuid        NOT NULL,
    other_case_id uuid        NOT NULL,
    relation      text        NOT NULL CHECK (relation IN ('duplicate_of', 'related', 'split_from')),
    created_by    text        NOT NULL CHECK (created_by = 'system'
                              OR created_by ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
    created_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (workspace_id, id),
    UNIQUE (workspace_id, case_id, other_case_id, relation),
    CONSTRAINT agent_case_link_self_chk CHECK (case_id <> other_case_id),
    FOREIGN KEY (workspace_id, case_id) REFERENCES public.agent_case (workspace_id, id) ON DELETE CASCADE,
    FOREIGN KEY (workspace_id, other_case_id) REFERENCES public.agent_case (workspace_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_agent_case_link_other
    ON public.agent_case_link (workspace_id, other_case_id);

CREATE TABLE IF NOT EXISTS public.agent_case_note (
    id             uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id   uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    case_id        uuid        NOT NULL,
    author_user_id uuid        NOT NULL,
    body           text        NOT NULL CHECK (btrim(body) <> '' AND char_length(body) <= 10000),
    created_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (workspace_id, id),
    FOREIGN KEY (workspace_id, case_id) REFERENCES public.agent_case (workspace_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_agent_case_note_case
    ON public.agent_case_note (workspace_id, case_id, created_at);

CREATE OR REPLACE FUNCTION public.agent_case_note_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' AND current_setting('authsec.workspace_purge', true) = 'on' THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'agent_case_note is append-only';
END $$;
DROP TRIGGER IF EXISTS agent_case_note_no_update ON public.agent_case_note;
CREATE TRIGGER agent_case_note_no_update BEFORE UPDATE OR DELETE ON public.agent_case_note
  FOR EACH ROW EXECUTE FUNCTION public.agent_case_note_immutable();

-- pins agent_evidence_event (W1) by (source,event_id); pin_count maintained after merge
CREATE TABLE IF NOT EXISTS public.agent_case_evidence (
    id              uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id    uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    case_id         uuid        NOT NULL,
    source          text        NOT NULL CHECK (source <> '' AND char_length(source) <= 64),
    event_id        text        NOT NULL CHECK (event_id <> '' AND char_length(event_id) <= 256),
    -- The alert whose evidence reference this pin copies (no foreign key:
    -- the pin outlives the alert's retention).
    alert_id        uuid,
    alert_event_ref jsonb,
    pinned_by       text        NOT NULL CHECK (pinned_by = 'system'
                                OR pinned_by ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
    pinned_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (workspace_id, id),
    FOREIGN KEY (workspace_id, case_id) REFERENCES public.agent_case (workspace_id, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_case_evidence_pin
    ON public.agent_case_evidence (workspace_id, case_id, source, event_id, COALESCE(alert_id, '00000000-0000-0000-0000-000000000000'::uuid));
CREATE INDEX IF NOT EXISTS idx_agent_case_evidence_alert
    ON public.agent_case_evidence (workspace_id, alert_id) WHERE alert_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_agent_case_evidence_event
    ON public.agent_case_evidence (workspace_id, source, event_id);

-- The case timeline (iga_gov_event rows naming a case).
CREATE INDEX IF NOT EXISTS idx_iga_gov_event_case
    ON public.iga_gov_event (workspace_id, (payload->>'case_id'), id) WHERE (payload->>'case_id') IS NOT NULL;

COMMENT ON TABLE public.agent_case IS
    'Agent runtime cases: alerts grouped into one incident; every change is logged in iga_gov_event (payload case_id).';

-- Required for every workspace table; guarded as in 150.
DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agent_case');
        PERFORM public.tenancy_enable_rls('public.agent_case_alert');
        PERFORM public.tenancy_enable_rls('public.agent_case_link');
        PERFORM public.tenancy_enable_rls('public.agent_case_note');
        PERFORM public.tenancy_enable_rls('public.agent_case_evidence');
    END IF;
END $$;

-- ============================================================================
-- 193: agent containment proof states, stop levels, target, narrowed_from.
-- Same objects as migrations/master/193_agent_containment_proof_levels.sql.
-- ============================================================================

ALTER TABLE public.agent_containment ADD COLUMN IF NOT EXISTS proof_state text NOT NULL DEFAULT 'requested';
ALTER TABLE public.agent_containment ADD COLUMN IF NOT EXISTS proven_by_event_id text;
ALTER TABLE public.agent_containment ADD COLUMN IF NOT EXISTS skew_ms bigint;
ALTER TABLE public.agent_containment ADD COLUMN IF NOT EXISTS token_expiry_at timestamptz;
ALTER TABLE public.agent_containment ADD COLUMN IF NOT EXISTS target text NOT NULL DEFAULT '';
ALTER TABLE public.agent_containment ADD COLUMN IF NOT EXISTS narrowed_from uuid;

ALTER TABLE public.agent_containment DROP CONSTRAINT IF EXISTS agent_containment_proof_state_check;
ALTER TABLE public.agent_containment ADD CONSTRAINT agent_containment_proof_state_check
  CHECK (proof_state IN ('requested','applied','proven','unproven','cannot_verify','kept'));

ALTER TABLE public.agent_containment DROP CONSTRAINT IF EXISTS agent_containment_level_check;
ALTER TABLE public.agent_containment ADD CONSTRAINT agent_containment_level_check
  CHECK (level IN ('workload','identity','model','key','sessions_before','chain','source_identity',
                   'entra','kubernetes','gateway','platform'));

ALTER TABLE public.agent_containment DROP CONSTRAINT IF EXISTS agent_containment_identity_kind_check;
ALTER TABLE public.agent_containment ADD CONSTRAINT agent_containment_identity_kind_check
  CHECK (identity_kind IN ('iam_role','iam_user','entra_service_principal','entra_agent_identity',
                           'k8s_service_account','gateway_agent','platform_principal'));

ALTER TABLE public.agent_containment DROP CONSTRAINT IF EXISTS agent_containment_state_check;
ALTER TABLE public.agent_containment ADD CONSTRAINT agent_containment_state_check
  CHECK (state IN ('previewed','requested','containing','contained','partially_contained','failed','releasing','released'));

ALTER TABLE public.agent_containment_step DROP CONSTRAINT IF EXISTS agent_containment_step_kind_check;
ALTER TABLE public.agent_containment_step ADD CONSTRAINT agent_containment_step_kind_check
  CHECK (kind IN ('lambda_concurrency','ecs_desired','ecs_autoscaling','iam_policy','session_revoke','access_key',
                  'assumer_policy','entra_account','azure_role_assignment','k8s_binding_subject'));

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'agent_containment_narrowed_from_fkey'
                     AND conrelid = 'public.agent_containment'::regclass) THEN
        ALTER TABLE public.agent_containment ADD CONSTRAINT agent_containment_narrowed_from_fkey
          FOREIGN KEY (workspace_id, narrowed_from) REFERENCES public.agent_containment (workspace_id, id);
    END IF;
END $$;
CREATE INDEX IF NOT EXISTS idx_agent_containment_narrowed_from ON public.agent_containment (workspace_id, narrowed_from)
  WHERE narrowed_from IS NOT NULL;

-- One live containment per (workspace, identity, level, target).
DROP INDEX IF EXISTS public.uq_agent_containment_live;
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_containment_live ON public.agent_containment (workspace_id, identity_id, level, target)
  WHERE state IN ('previewed','requested','containing','contained','partially_contained','releasing');

-- Backfill the proof columns of the rows written before 193.
UPDATE public.agent_containment c SET
  proof_state = CASE
    WHEN c.state IN ('previewed','requested','containing','failed') THEN 'requested'
    WHEN c.state = 'released' AND (c.pending_restore_at IS NOT NULL OR EXISTS (
           SELECT 1 FROM public.agent_containment_step s
            WHERE s.workspace_id = c.workspace_id AND s.containment_id = c.id
              AND s.kind = 'access_key' AND s.after->>'rotate_required' = 'true')) THEN 'kept'
    WHEN c.verified_at IS NOT NULL AND c.effective IS TRUE THEN 'proven'
    WHEN c.effective IS FALSE THEN 'unproven'
    WHEN c.verification->'unverifiable'->>'final' = 'true' THEN 'cannot_verify'
    WHEN c.verification ? 'unverifiable' THEN 'unproven'
    WHEN c.state = 'released' THEN 'unproven'
    ELSE 'applied' END,
  proven_by_event_id = NULLIF(c.verification->'proof'->>'event_id', ''),
  token_expiry_at = CASE
    WHEN c.level IN ('identity','model') AND c.identity_kind = 'iam_role'
      THEN date_trunc('second', c.created_at) + interval '13 hours'
    WHEN c.level IN ('identity','model') AND c.identity_kind = 'iam_user'
      THEN date_trunc('second', c.created_at) + interval '36 hours'
    ELSE NULL END
WHERE c.proof_state = 'requested' AND c.proven_by_event_id IS NULL AND c.token_expiry_at IS NULL;

-- ============================================================================
-- 194: containment holds and release requests (second person).
-- Same objects as migrations/master/194_agent_containment_holds.sql.
-- ============================================================================

CREATE TABLE IF NOT EXISTS agent_containment_release_request (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id    uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  containment_id  uuid NOT NULL,
  -- NULL: release of a containment no case holds.
  case_id         uuid,
  reason          text NOT NULL CHECK (btrim(reason) <> ''),
  state           text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','approved','rejected','withdrawn')),
  requested_by    uuid NOT NULL REFERENCES users(id),
  requested_at    timestamptz NOT NULL DEFAULT now(),
  decided_by      uuid REFERENCES users(id),
  decided_at      timestamptz,
  decision_reason text NOT NULL DEFAULT '',
  break_glass     boolean NOT NULL DEFAULT false,
  review_due_at   timestamptz,
  reviewed_by     uuid REFERENCES users(id),
  reviewed_at     timestamptz,
  review_note     text NOT NULL DEFAULT '',
  UNIQUE (workspace_id, id),
  FOREIGN KEY (workspace_id, containment_id) REFERENCES agent_containment (workspace_id, id) ON DELETE CASCADE,
  CONSTRAINT agent_containment_release_request_second_person_chk
    CHECK (decided_by IS NULL OR break_glass OR decided_by <> requested_by),
  CONSTRAINT agent_containment_release_request_review_chk
    CHECK (reviewed_by IS NULL OR reviewed_by <> requested_by),
  CONSTRAINT agent_containment_release_request_break_glass_chk
    CHECK (NOT break_glass OR review_due_at IS NOT NULL),
  CONSTRAINT agent_containment_release_request_decided_chk
    CHECK ((state = 'pending') = (decided_at IS NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_containment_release_request_pending
  ON agent_containment_release_request (workspace_id, containment_id, (coalesce(case_id, '00000000-0000-0000-0000-000000000000'::uuid)))
  WHERE state = 'pending';
CREATE INDEX IF NOT EXISTS idx_agent_containment_release_request_state
  ON agent_containment_release_request (workspace_id, state, requested_at DESC);
CREATE INDEX IF NOT EXISTS idx_agent_containment_release_request_review
  ON agent_containment_release_request (workspace_id, review_due_at)
  WHERE break_glass AND reviewed_at IS NULL;

CREATE TABLE IF NOT EXISTS agent_containment_hold (
  id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id       uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  containment_id     uuid NOT NULL,
  case_id            uuid NOT NULL, -- FK to agent_case added when W3 merges
  state              text NOT NULL DEFAULT 'active' CHECK (state IN ('active','released')),
  held_by            uuid NOT NULL REFERENCES users(id),
  held_at            timestamptz NOT NULL DEFAULT now(),
  released_by        uuid REFERENCES users(id),
  released_at        timestamptz,
  release_reason     text NOT NULL DEFAULT '',
  release_request_id uuid,
  UNIQUE (workspace_id, id),
  FOREIGN KEY (workspace_id, containment_id) REFERENCES agent_containment (workspace_id, id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id, release_request_id) REFERENCES agent_containment_release_request (workspace_id, id),
  CONSTRAINT agent_containment_hold_released_chk CHECK ((state = 'released') = (released_at IS NOT NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_containment_hold_active
  ON agent_containment_hold (workspace_id, containment_id, case_id) WHERE state = 'active';
CREATE INDEX IF NOT EXISTS idx_agent_containment_hold_case ON agent_containment_hold (workspace_id, case_id);

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agent_containment_release_request');
        PERFORM public.tenancy_enable_rls('public.agent_containment_hold');
    END IF;
END $$;

-- 200: same objects as migrations/master/200_iga_snapshot.sql.

CREATE TABLE IF NOT EXISTS public.iga_snapshot (
    id               uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id     uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    snapshot_date    date        NOT NULL,
    kind             text        NOT NULL CHECK (kind IN ('inventory', 'policy_text', 'reach', 'metric_value', 'metric_definition', 'rule_version')),
    stable_id        text        NOT NULL CHECK (stable_id <> '' AND length(stable_id) <= 300),
    hash             text        NOT NULL CHECK (hash ~ '^[0-9a-f]{64}$'),
    body             jsonb       NOT NULL,
    absent           boolean     NOT NULL DEFAULT false,
    legal_hold       boolean     NOT NULL DEFAULT false,
    redacted         boolean     NOT NULL DEFAULT false,
    redacted_at      timestamptz,
    redacted_by      uuid,
    redaction_reason text        NOT NULL DEFAULT '' CHECK (length(redaction_reason) <= 1000),
    prev_chain_hash  text        NOT NULL DEFAULT '' CHECK (prev_chain_hash = '' OR prev_chain_hash ~ '^[0-9a-f]{64}$'),
    chain_hash       text        NOT NULL CHECK (chain_hash ~ '^[0-9a-f]{64}$'),
    created_at       timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT iga_snapshot_pkey PRIMARY KEY (id),
    CONSTRAINT iga_snapshot_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT iga_snapshot_day_stable_key UNIQUE (workspace_id, snapshot_date, kind, stable_id),
    CONSTRAINT iga_snapshot_redacted_chk CHECK (redacted = (redacted_at IS NOT NULL)),
    CONSTRAINT iga_snapshot_redaction_reason_chk CHECK (NOT redacted OR btrim(redaction_reason) <> '')
);
-- As-of reads: the latest row of a stable id at or before a date.
CREATE INDEX IF NOT EXISTS idx_iga_snapshot_asof
    ON public.iga_snapshot (workspace_id, kind, stable_id, snapshot_date DESC);
CREATE INDEX IF NOT EXISTS idx_iga_snapshot_ws_date
    ON public.iga_snapshot (workspace_id, snapshot_date);

CREATE TABLE IF NOT EXISTS public.iga_snapshot_day (
    workspace_id    uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    snapshot_date   date        NOT NULL,
    kinds           jsonb       NOT NULL DEFAULT '{}'::jsonb,
    rows_written    integer     NOT NULL DEFAULT 0 CHECK (rows_written >= 0),
    content_hash    text        NOT NULL CHECK (content_hash ~ '^[0-9a-f]{64}$'),
    prev_chain_hash text        NOT NULL DEFAULT '' CHECK (prev_chain_hash = '' OR prev_chain_hash ~ '^[0-9a-f]{64}$'),
    chain_hash      text        NOT NULL CHECK (chain_hash ~ '^[0-9a-f]{64}$'),
    purged          boolean     NOT NULL DEFAULT false,
    created_at      timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT iga_snapshot_day_pkey PRIMARY KEY (workspace_id, snapshot_date)
);

CREATE TABLE IF NOT EXISTS public.iga_snapshot_hold (
    id                  uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id        uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    from_date           date        NOT NULL,
    to_date             date        NOT NULL,
    kinds               text[]      NOT NULL,
    reason              text        NOT NULL CHECK (btrim(reason) <> '' AND length(reason) <= 1000),
    placed_by           uuid        NOT NULL,
    placed_at           timestamptz NOT NULL DEFAULT now(),
    released_at         timestamptz,
    released_by         uuid,
    release_approval_id uuid,
    CONSTRAINT iga_snapshot_hold_pkey PRIMARY KEY (id),
    CONSTRAINT iga_snapshot_hold_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT iga_snapshot_hold_range_chk CHECK (from_date <= to_date),
    CONSTRAINT iga_snapshot_hold_kinds_chk CHECK (cardinality(kinds) >= 1 AND kinds <@ ARRAY['inventory', 'policy_text', 'reach', 'metric_value', 'metric_definition', 'rule_version']::text[]),
    CONSTRAINT iga_snapshot_hold_released_chk CHECK ((released_at IS NULL) = (released_by IS NULL))
);
CREATE INDEX IF NOT EXISTS idx_iga_snapshot_hold_ws_live
    ON public.iga_snapshot_hold (workspace_id, from_date) WHERE released_at IS NULL;

CREATE TABLE IF NOT EXISTS public.iga_snapshot_setting (
    workspace_id   uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    retention_days integer     NOT NULL DEFAULT 400 CHECK (retention_days BETWEEN 30 AND 3650),
    updated_by     uuid,
    updated_at     timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT iga_snapshot_setting_pkey PRIMARY KEY (workspace_id)
);

COMMENT ON TABLE public.iga_snapshot IS
    'Daily history snapshots by stable id (inventory, policy text, reach, metric values and definitions, rule versions); deduplicated by hash, chained, append-only except legal hold and redaction.';

CREATE OR REPLACE FUNCTION public.iga_snapshot_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF current_setting('authsec.snapshot_purge', true) = 'on'
           OR current_setting('authsec.workspace_purge', true) = 'on' THEN
            RETURN OLD;
        END IF;
        RAISE EXCEPTION 'iga_snapshot rows are removed only by retention';
    END IF;
    IF NEW.workspace_id IS DISTINCT FROM OLD.workspace_id OR NEW.snapshot_date IS DISTINCT FROM OLD.snapshot_date
       OR NEW.kind IS DISTINCT FROM OLD.kind OR NEW.stable_id IS DISTINCT FROM OLD.stable_id
       OR NEW.hash IS DISTINCT FROM OLD.hash OR NEW.absent IS DISTINCT FROM OLD.absent
       OR NEW.prev_chain_hash IS DISTINCT FROM OLD.prev_chain_hash OR NEW.chain_hash IS DISTINCT FROM OLD.chain_hash
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'iga_snapshot % is immutable: only legal_hold and redaction change', OLD.id;
    END IF;
    IF OLD.redacted AND (NOT NEW.redacted OR NEW.body IS DISTINCT FROM OLD.body
                         OR NEW.redacted_at IS DISTINCT FROM OLD.redacted_at
                         OR NEW.redacted_by IS DISTINCT FROM OLD.redacted_by
                         OR NEW.redaction_reason IS DISTINCT FROM OLD.redaction_reason) THEN
        RAISE EXCEPTION 'iga_snapshot % is redacted; a redaction is final', OLD.id;
    END IF;
    IF NOT NEW.redacted AND NEW.body IS DISTINCT FROM OLD.body THEN
        RAISE EXCEPTION 'iga_snapshot % body changes only by redaction', OLD.id;
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_iga_snapshot_guard ON public.iga_snapshot;
CREATE TRIGGER trg_iga_snapshot_guard
    BEFORE UPDATE OR DELETE ON public.iga_snapshot
    FOR EACH ROW EXECUTE FUNCTION public.iga_snapshot_guard();

CREATE OR REPLACE FUNCTION public.iga_snapshot_day_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF current_setting('authsec.workspace_purge', true) = 'on' THEN
            RETURN OLD;
        END IF;
        RAISE EXCEPTION 'iga_snapshot_day rows are append-only';
    END IF;
    IF NEW.workspace_id IS DISTINCT FROM OLD.workspace_id OR NEW.snapshot_date IS DISTINCT FROM OLD.snapshot_date
       OR NEW.kinds IS DISTINCT FROM OLD.kinds OR NEW.rows_written IS DISTINCT FROM OLD.rows_written
       OR NEW.content_hash IS DISTINCT FROM OLD.content_hash OR NEW.prev_chain_hash IS DISTINCT FROM OLD.prev_chain_hash
       OR NEW.chain_hash IS DISTINCT FROM OLD.chain_hash OR NEW.created_at IS DISTINCT FROM OLD.created_at
       OR (OLD.purged AND NOT NEW.purged) THEN
        RAISE EXCEPTION 'iga_snapshot_day is append-only: only purged may be set';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_iga_snapshot_day_guard ON public.iga_snapshot_day;
CREATE TRIGGER trg_iga_snapshot_day_guard
    BEFORE UPDATE OR DELETE ON public.iga_snapshot_day
    FOR EACH ROW EXECUTE FUNCTION public.iga_snapshot_day_guard();

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.iga_snapshot');
        PERFORM public.tenancy_enable_rls('public.iga_snapshot_day');
        PERFORM public.tenancy_enable_rls('public.iga_snapshot_hold');
        PERFORM public.tenancy_enable_rls('public.iga_snapshot_setting');
    END IF;
END $$;

-- 201: same objects as migrations/master/201_iga_history_approval.sql.

CREATE TABLE IF NOT EXISTS public.iga_history_approval (
    id              uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id    uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    action          text        NOT NULL CHECK (action IN ('hold_release', 'snapshot_redact', 'bulk_export')),
    subject_id      uuid,
    params          jsonb       NOT NULL DEFAULT '{}'::jsonb,
    params_hash     text        NOT NULL CHECK (params_hash ~ '^[0-9a-f]{64}$'),
    reason          text        NOT NULL CHECK (btrim(reason) <> '' AND length(reason) <= 1000),
    requested_by    uuid        NOT NULL,
    requested_at    timestamptz NOT NULL DEFAULT now(),
    expires_at      timestamptz NOT NULL,
    state           text        NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'applied', 'rejected', 'withdrawn', 'expired', 'failed')),
    break_glass     boolean     NOT NULL DEFAULT false,
    decided_by      uuid,
    decided_at      timestamptz,
    decision_reason text        NOT NULL DEFAULT '' CHECK (length(decision_reason) <= 1000),
    review_due_at   timestamptz,
    reviewed_by     uuid,
    reviewed_at     timestamptz,
    review_note     text        NOT NULL DEFAULT '' CHECK (length(review_note) <= 1000),
    result          jsonb       NOT NULL DEFAULT '{}'::jsonb,
    CONSTRAINT iga_history_approval_pkey PRIMARY KEY (id),
    CONSTRAINT iga_history_approval_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT iga_history_approval_decided_chk CHECK ((state = 'pending') = (decided_at IS NULL)),
    -- A second person decides, unless the change was a break-glass one.
    CONSTRAINT iga_history_approval_second_person_chk CHECK (break_glass OR decided_by IS NULL OR decided_by <> requested_by),
    CONSTRAINT iga_history_approval_break_glass_chk CHECK (NOT break_glass OR (review_due_at IS NOT NULL AND decided_by = requested_by)),
    CONSTRAINT iga_history_approval_review_chk CHECK ((reviewed_at IS NULL) = (reviewed_by IS NULL) AND (reviewed_by IS NULL OR reviewed_by <> requested_by)),
    CONSTRAINT iga_history_approval_subject_chk CHECK ((action = 'bulk_export') = (subject_id IS NULL))
);
CREATE INDEX IF NOT EXISTS idx_iga_history_approval_ws_state
    ON public.iga_history_approval (workspace_id, state, requested_at DESC);
-- One open request per subject and action.
CREATE UNIQUE INDEX IF NOT EXISTS uq_iga_history_approval_pending
    ON public.iga_history_approval (workspace_id, action, subject_id) WHERE state = 'pending' AND subject_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS public.iga_export (
    id                 uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id       uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    approval_id        uuid        NOT NULL,
    requested_by       uuid        NOT NULL,
    params             jsonb       NOT NULL DEFAULT '{}'::jsonb,
    sha256             text        NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    size_bytes         bigint      NOT NULL CHECK (size_bytes >= 0),
    item_count         integer     NOT NULL CHECK (item_count >= 0),
    content            bytea,
    created_at         timestamptz NOT NULL DEFAULT now(),
    expires_at         timestamptz NOT NULL,
    download_count     integer     NOT NULL DEFAULT 0 CHECK (download_count >= 0),
    last_downloaded_at timestamptz,
    CONSTRAINT iga_export_pkey PRIMARY KEY (id),
    CONSTRAINT iga_export_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT iga_export_approval_key UNIQUE (workspace_id, approval_id),
    CONSTRAINT iga_export_approval_fkey FOREIGN KEY (workspace_id, approval_id)
        REFERENCES public.iga_history_approval (workspace_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_iga_export_ws_created
    ON public.iga_export (workspace_id, created_at DESC);

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.iga_history_approval');
        PERFORM public.tenancy_enable_rls('public.iga_export');
    END IF;
END $$;

-- ============================================================================
-- 230: remediation (cloud_remediation_binding, agent_remediation,
-- agent_remediation_step). Same objects as migrations/master/230_agent_remediation.sql.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.cloud_remediation_binding (
    id               uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id     uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    connector_id     uuid        NOT NULL,
    provider         text        NOT NULL DEFAULT 'aws' CHECK (provider IN ('aws', 'azure', 'k8s')),
    -- The AWS account id, the Azure subscription id or the cluster id.
    account_ref      text        NOT NULL CHECK (btrim(account_ref) <> '' AND length(account_ref) <= 256),
    role_arn         text        NOT NULL DEFAULT '' CHECK (length(role_arn) <= 2048),
    -- Vault path of the remediation ExternalId; never the value.
    auth_ref         text        NOT NULL DEFAULT '' CHECK (length(auth_ref) <= 512),
    template_version text        NOT NULL DEFAULT '' CHECK (length(template_version) <= 64),
    state            text        NOT NULL DEFAULT 'pending'
                     CHECK (state IN ('pending', 'verified', 'error', 'revoked')),
    last_error       text        NOT NULL DEFAULT '' CHECK (length(last_error) <= 2000),
    consented_by     uuid        NOT NULL,
    verified_at      timestamptz,
    revoked_at       timestamptz,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT cloud_remediation_binding_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT cloud_remediation_binding_connector_fkey FOREIGN KEY (workspace_id, connector_id)
        REFERENCES public.cloud_connector (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT cloud_remediation_binding_verified_chk CHECK (state <> 'verified' OR (verified_at IS NOT NULL AND role_arn <> '')),
    CONSTRAINT cloud_remediation_binding_revoked_chk CHECK ((state = 'revoked') = (revoked_at IS NOT NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_cloud_remediation_binding_live
    ON public.cloud_remediation_binding (workspace_id, connector_id) WHERE state <> 'revoked';
CREATE INDEX IF NOT EXISTS idx_cloud_remediation_binding_ws
    ON public.cloud_remediation_binding (workspace_id, state);

CREATE TABLE IF NOT EXISTS public.agent_remediation (
    id               uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id     uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    kind             text        NOT NULL CHECK (kind IN ('remove_grant', 'rotate_secret', 'rotate_iam_key',
                                                          'rotate_provider_key', 'retire_agent', 'revert_snapshot')),
    -- The target: its provider, what it is and its ARN or id, as requested.
    target_provider  text        NOT NULL CHECK (target_provider IN ('aws', 'azure', 'k8s', 'model_provider', 'authsec')),
    target_kind      text        NOT NULL CHECK (target_kind ~ '^[a-z_]{1,64}$'),
    target_ref       text        NOT NULL CHECK (btrim(target_ref) <> '' AND length(target_ref) <= 2048),
    -- The request's own details (policy ARN, inline name, statement sid,
    -- key id, handover secret, snapshot stable id and date, ...). Never a
    -- secret value.
    target_detail    jsonb       NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(target_detail) = 'object'),
    connector_id     uuid,
    agent_id         uuid,
    case_id          uuid,
    state            text        NOT NULL DEFAULT 'draft'
                     CHECK (state IN ('draft', 'prepared', 'awaiting_approval', 'applying', 'applied', 'proven',
                                      'failed', 'pr_open', 'pr_merged', 'pr_closed', 'cancelled')),
    state_reason     text        NOT NULL DEFAULT '' CHECK (length(state_reason) <= 2000),
    mode             text        NOT NULL CHECK (mode IN ('write', 'prepared', 'iac_pr')),
    -- Why this mode (no remediation role, managed by CloudFormation stack X,
    -- the provider cannot create keys, ...).
    mode_reason      text        NOT NULL DEFAULT '' CHECK (length(mode_reason) <= 2000),
    reason           text        NOT NULL CHECK (btrim(reason) <> '' AND length(reason) <= 2000),
    requested_by     uuid        NOT NULL,
    approved_by      uuid,
    pending_change_id uuid,
    break_glass      boolean     NOT NULL DEFAULT false,
    collateral       jsonb       NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(collateral) = 'object'),
    -- The exact change (API calls, JSON documents, CLI commands) for a
    -- person or a pipeline to run; kept in every mode.
    prepared         jsonb       NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(prepared) = 'object'),
    -- IaC detection (CloudFormation stack, Terraform hints) of the target.
    iac              jsonb       NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(iac) = 'object'),
    proof            jsonb       NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(proof) = 'object'),
    error            text        NOT NULL DEFAULT '' CHECK (length(error) <= 2000),
    -- RoleSessionName of the remediation session (write mode): what the
    -- change event's caller must name.
    session_name     text        NOT NULL DEFAULT '' CHECK (length(session_name) <= 64),
    plan_hash        text        NOT NULL DEFAULT '' CHECK (plan_hash = '' OR plan_hash ~ '^[0-9a-f]{64}$'),
    -- Pull request (mode iac_pr).
    iac_source_id    uuid,
    pr_number        integer,
    pr_url           text        NOT NULL DEFAULT '' CHECK (length(pr_url) <= 2048),
    pr_branch        text        NOT NULL DEFAULT '' CHECK (length(pr_branch) <= 256),
    pr_state         text        NOT NULL DEFAULT '' CHECK (pr_state IN ('', 'open', 'merged', 'closed')),
    pr_count         integer     NOT NULL DEFAULT 0 CHECK (pr_count >= 0),
    -- Every ask raised for this remediation (code owners, a provider
    -- console step), as the ask creator returned its references.
    asks             jsonb       NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(asks) = 'array'),
    apply_requested_at timestamptz,
    applied_at       timestamptz,
    proven_at        timestamptz,
    cancelled_at     timestamptz,
    cancelled_by     uuid,
    -- The executor's claim (one run at a time; a crashed run's claim lapses).
    lease_until      timestamptz,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT agent_remediation_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT agent_remediation_proven_chk CHECK ((state = 'proven') = (proven_at IS NOT NULL)),
    CONSTRAINT agent_remediation_cancelled_chk CHECK ((state = 'cancelled') = (cancelled_at IS NOT NULL)),
    CONSTRAINT agent_remediation_second_person_chk CHECK (approved_by IS NULL OR approved_by <> requested_by),
    CONSTRAINT agent_remediation_pr_chk CHECK ((pr_state = '') = (pr_number IS NULL))
);
CREATE INDEX IF NOT EXISTS idx_agent_remediation_ws_state
    ON public.agent_remediation (workspace_id, state, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_agent_remediation_ws_case
    ON public.agent_remediation (workspace_id, case_id) WHERE case_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_agent_remediation_ws_target
    ON public.agent_remediation (workspace_id, target_ref);
-- One open remediation of a kind per target.
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_remediation_open
    ON public.agent_remediation (workspace_id, kind, target_ref)
    WHERE state IN ('draft', 'prepared', 'awaiting_approval', 'applying', 'pr_open', 'pr_closed');
-- The worker's sweep: deferred steps due, pull requests to sync.
CREATE INDEX IF NOT EXISTS idx_agent_remediation_open
    ON public.agent_remediation (state) WHERE state IN ('applying', 'applied', 'pr_open', 'pr_merged');

CREATE TABLE IF NOT EXISTS public.agent_remediation_step (
    id             uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id   uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    remediation_id uuid        NOT NULL,
    seq            integer     NOT NULL CHECK (seq > 0),
    op             text        NOT NULL CHECK (op ~ '^[a-z_]{1,64}$'),
    target         text        NOT NULL CHECK (btrim(target) <> '' AND length(target) <= 2048),
    -- The provider call (CloudTrail eventSource / eventName) whose record
    -- proves the write; '' for a step AuthSec records itself.
    event_source   text        NOT NULL DEFAULT '' CHECK (length(event_source) <= 256),
    event_name     text        NOT NULL DEFAULT '' CHECK (length(event_name) <= 256),
    before         jsonb       NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(before) = 'object'),
    after          jsonb       NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(after) = 'object'),
    readback       jsonb       NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(readback) = 'object'),
    state          text        NOT NULL DEFAULT 'pending'
                   CHECK (state IN ('pending', 'waiting', 'applied', 'skipped', 'failed', 'asked')),
    error          text        NOT NULL DEFAULT '' CHECK (length(error) <= 2000),
    -- A deferred step (deactivate the old key after its grace) is due then.
    due_at         timestamptz,
    applied_at     timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT agent_remediation_step_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT agent_remediation_step_seq_key UNIQUE (workspace_id, remediation_id, seq),
    CONSTRAINT agent_remediation_step_remediation_fkey FOREIGN KEY (workspace_id, remediation_id)
        REFERENCES public.agent_remediation (workspace_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_agent_remediation_step_due
    ON public.agent_remediation_step (due_at) WHERE state = 'waiting';

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.cloud_remediation_binding');
        PERFORM public.tenancy_enable_rls('public.agent_remediation');
        PERFORM public.tenancy_enable_rls('public.agent_remediation_step');
    END IF;
END $$;

-- 220_agent_asks.sql: asks and their delivery (SecOps W4).
CREATE TABLE IF NOT EXISTS public.agent_ask (
    id                       uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id             uuid        NOT NULL,
    about_kind               text        NOT NULL,
    about_id                 text        NOT NULL,
    -- The agent the decider was resolved through (W7's agent table), when any.
    agent_id                 uuid,
    case_id                  uuid,
    question                 text        NOT NULL,
    -- [{"id": "...", "label": "..."}], 2..10 entries.
    choices                  jsonb       NOT NULL,
    severity                 text        NOT NULL,
    -- The tier (SPEC P3) of what an answer decides; tier 2+ answered from
    -- Slack waits for the same person's console confirmation.
    tier                     smallint    NOT NULL DEFAULT 1,
    role                     text        NOT NULL DEFAULT 'responder',
    decider_group_id         uuid,
    decider_user_id          uuid,
    -- The people who could decide at the current step when it began.
    deciders                 uuid[]      NOT NULL DEFAULT '{}',
    resolved_via             text        NOT NULL DEFAULT '',
    path                     jsonb       NOT NULL DEFAULT '[]'::jsonb,
    step                     integer     NOT NULL DEFAULT 0,
    excluded_user_ids        uuid[]      NOT NULL DEFAULT '{}',
    requester_user_id        uuid,
    due_at                   timestamptz NOT NULL,
    due_source               text        NOT NULL,
    external_deadline_at     timestamptz,
    external_deadline_source text        NOT NULL DEFAULT '',
    hours_per_step           integer     NOT NULL,
    state                    text        NOT NULL DEFAULT 'open',
    overdue                  boolean     NOT NULL DEFAULT false,
    overdue_at               timestamptz,
    pending_choice           text,
    pending_by               uuid,
    pending_at               timestamptz,
    answer_choice            text,
    answered_by              uuid,
    answered_at              timestamptz,
    answer_channel           text,
    answer_note              text        NOT NULL DEFAULT '',
    withdrawn_by             uuid,
    withdrawn_at             timestamptz,
    withdraw_reason          text        NOT NULL DEFAULT '',
    created_by_kind          text        NOT NULL DEFAULT 'user',
    created_by               uuid,
    -- A system ask's identity (one open ask per key).
    dedupe_key               text,
    context                  jsonb       NOT NULL DEFAULT '{}'::jsonb,
    created_at               timestamptz NOT NULL DEFAULT now(),
    updated_at               timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT agent_ask_pkey PRIMARY KEY (id),
    CONSTRAINT agent_ask_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT agent_ask_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT agent_ask_case_fkey FOREIGN KEY (workspace_id, case_id)
        REFERENCES public.agent_case (workspace_id, id) ON DELETE SET NULL (case_id),
    CONSTRAINT agent_ask_group_fkey FOREIGN KEY (workspace_id, decider_group_id)
        REFERENCES public.responder_group (workspace_id, id) ON DELETE SET NULL (decider_group_id),
    CONSTRAINT agent_ask_about_kind_chk CHECK (about_kind IN
        ('agent', 'alert', 'key', 'case', 'containment', 'remediation', 'gateway_call')),
    CONSTRAINT agent_ask_about_id_chk CHECK (about_id <> '' AND char_length(about_id) <= 512),
    CONSTRAINT agent_ask_question_chk CHECK (btrim(question) <> '' AND char_length(question) <= 2000),
    CONSTRAINT agent_ask_choices_chk CHECK (jsonb_typeof(choices) = 'array' AND jsonb_array_length(choices) BETWEEN 2 AND 10),
    CONSTRAINT agent_ask_severity_chk CHECK (severity IN ('high', 'medium', 'low')),
    CONSTRAINT agent_ask_tier_chk CHECK (tier BETWEEN 0 AND 4),
    CONSTRAINT agent_ask_role_chk CHECK (role IN ('owner', 'responder', 'code_owner', 'approver')),
    CONSTRAINT agent_ask_path_chk CHECK (jsonb_typeof(path) = 'array'),
    CONSTRAINT agent_ask_step_chk CHECK (step >= 0),
    CONSTRAINT agent_ask_hours_chk CHECK (hours_per_step BETWEEN 1 AND 168),
    CONSTRAINT agent_ask_state_chk CHECK (state IN ('open', 'pending_step_up', 'answered', 'withdrawn', 'expired')),
    CONSTRAINT agent_ask_due_source_chk CHECK (due_source IN ('policy', 'external_deadline')),
    CONSTRAINT agent_ask_external_chk CHECK ((external_deadline_at IS NULL) = (external_deadline_source = '')),
    CONSTRAINT agent_ask_overdue_chk CHECK (overdue = (overdue_at IS NOT NULL)),
    CONSTRAINT agent_ask_pending_chk CHECK ((state = 'pending_step_up')
        = (pending_choice IS NOT NULL AND pending_by IS NOT NULL AND pending_at IS NOT NULL)),
    CONSTRAINT agent_ask_answered_chk CHECK ((state = 'answered')
        = (answer_choice IS NOT NULL AND answered_by IS NOT NULL AND answered_at IS NOT NULL AND answer_channel IS NOT NULL)),
    CONSTRAINT agent_ask_channel_chk CHECK (answer_channel IS NULL OR answer_channel IN ('console', 'slack', 'email')),
    CONSTRAINT agent_ask_withdrawn_chk CHECK ((state = 'withdrawn') = (withdrawn_at IS NOT NULL)),
    CONSTRAINT agent_ask_created_by_chk CHECK (created_by_kind IN ('user', 'system')
        AND (created_by_kind = 'system' OR created_by IS NOT NULL)),
    -- Separation: the requester of the underlying action never answers.
    CONSTRAINT agent_ask_requester_chk CHECK (answered_by IS NULL OR requester_user_id IS NULL OR answered_by <> requester_user_id)
);
CREATE INDEX IF NOT EXISTS idx_agent_ask_ws_created
    ON public.agent_ask (workspace_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_agent_ask_ws_state
    ON public.agent_ask (workspace_id, state, due_at);
CREATE INDEX IF NOT EXISTS idx_agent_ask_ws_about
    ON public.agent_ask (workspace_id, about_kind, about_id);
CREATE INDEX IF NOT EXISTS idx_agent_ask_ws_case
    ON public.agent_ask (workspace_id, case_id) WHERE case_id IS NOT NULL;
-- The escalation worker's scan: live asks not yet at the end of their path.
CREATE INDEX IF NOT EXISTS idx_agent_ask_escalation
    ON public.agent_ask (due_at) WHERE state IN ('open', 'pending_step_up') AND NOT overdue;
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_ask_open_dedupe
    ON public.agent_ask (workspace_id, dedupe_key)
    WHERE dedupe_key IS NOT NULL AND state IN ('open', 'pending_step_up');

CREATE TABLE IF NOT EXISTS public.agent_ask_event (
    id           uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id uuid        NOT NULL,
    ask_id       uuid        NOT NULL,
    kind         text        NOT NULL,
    step         integer     NOT NULL DEFAULT 0,
    actor_kind   text        NOT NULL DEFAULT 'system',
    actor_id     text        NOT NULL DEFAULT '',
    channel      text        NOT NULL DEFAULT '',
    detail       jsonb       NOT NULL DEFAULT '{}'::jsonb,
    created_at   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT agent_ask_event_pkey PRIMARY KEY (id),
    CONSTRAINT agent_ask_event_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT agent_ask_event_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT agent_ask_event_ask_fkey FOREIGN KEY (workspace_id, ask_id)
        REFERENCES public.agent_ask (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT agent_ask_event_kind_chk CHECK (kind IN ('asked', 'delivered', 'delivery_failed', 'escalated', 'overdue',
        'disputed', 'step_up_pending', 'step_up_confirmed', 'step_up_lapsed', 'answered', 'withdrawn', 'expired',
        'ticket_opened', 'ticket_resolved', 'paged', 'page_resolved', 'external_failed')),
    CONSTRAINT agent_ask_event_actor_chk CHECK (actor_kind IN ('user', 'system', 'slack_user'))
);
CREATE INDEX IF NOT EXISTS idx_agent_ask_event_ask
    ON public.agent_ask_event (workspace_id, ask_id, created_at);

CREATE OR REPLACE FUNCTION public.agent_ask_event_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' AND current_setting('authsec.workspace_purge', true) = 'on' THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'agent_ask_event is append-only';
END $$;
DROP TRIGGER IF EXISTS agent_ask_event_no_update ON public.agent_ask_event;
CREATE TRIGGER agent_ask_event_no_update BEFORE UPDATE OR DELETE ON public.agent_ask_event
  FOR EACH ROW EXECUTE FUNCTION public.agent_ask_event_immutable();

CREATE TABLE IF NOT EXISTS public.agent_ask_policy (
    workspace_id     uuid        NOT NULL,
    due_high_hours   integer     NOT NULL DEFAULT 4,
    due_medium_hours integer     NOT NULL DEFAULT 24,
    due_low_hours    integer     NOT NULL DEFAULT 72,
    hours_per_step   integer     NOT NULL DEFAULT 4,
    channel_slack    boolean     NOT NULL DEFAULT true,
    channel_email    boolean     NOT NULL DEFAULT true,
    channel_webhook  boolean     NOT NULL DEFAULT false,
    version          bigint      NOT NULL DEFAULT 1,
    updated_by       uuid,
    updated_at       timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT agent_ask_policy_pkey PRIMARY KEY (workspace_id),
    CONSTRAINT agent_ask_policy_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT agent_ask_policy_due_chk CHECK (due_high_hours BETWEEN 1 AND 720 AND due_medium_hours BETWEEN 1 AND 720
        AND due_low_hours BETWEEN 1 AND 720),
    CONSTRAINT agent_ask_policy_step_chk CHECK (hours_per_step BETWEEN 1 AND 168)
);

CREATE TABLE IF NOT EXISTS public.agent_ask_integration (
    id                 uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id       uuid        NOT NULL,
    provider           text        NOT NULL,
    category           text        NOT NULL,
    enabled            boolean     NOT NULL DEFAULT true,
    -- Non-secret settings (site URL, project key, routing region ...).
    config             jsonb       NOT NULL DEFAULT '{}'::jsonb,
    -- The Vault path of the API token / routing key; never the secret.
    secret_ref         text        NOT NULL DEFAULT '',
    secret_fingerprint text        NOT NULL DEFAULT '',
    last_error         text        NOT NULL DEFAULT '',
    last_ok_at         timestamptz,
    created_by         uuid,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT agent_ask_integration_pkey PRIMARY KEY (id),
    CONSTRAINT agent_ask_integration_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT agent_ask_integration_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT agent_ask_integration_provider_key UNIQUE (workspace_id, provider),
    CONSTRAINT agent_ask_integration_provider_chk CHECK (
        (category = 'ticketing' AND provider IN ('jira', 'servicenow'))
        OR (category = 'paging' AND provider IN ('pagerduty', 'opsgenie'))),
    CONSTRAINT agent_ask_integration_config_chk CHECK (jsonb_typeof(config) = 'object')
);

CREATE TABLE IF NOT EXISTS public.agent_ask_external (
    id              uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id    uuid        NOT NULL,
    provider        text        NOT NULL,
    kind            text        NOT NULL,
    ask_id          uuid,
    case_id         uuid,
    external_key    text        NOT NULL DEFAULT '',
    external_url    text        NOT NULL DEFAULT '',
    state           text        NOT NULL DEFAULT 'pending',
    last_status     text        NOT NULL DEFAULT '',
    attempts        integer     NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    last_error      text        NOT NULL DEFAULT '',
    created_by      uuid,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    resolved_at     timestamptz,
    CONSTRAINT agent_ask_external_pkey PRIMARY KEY (id),
    CONSTRAINT agent_ask_external_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT agent_ask_external_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT agent_ask_external_ask_fkey FOREIGN KEY (workspace_id, ask_id)
        REFERENCES public.agent_ask (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT agent_ask_external_case_fkey FOREIGN KEY (workspace_id, case_id)
        REFERENCES public.agent_case (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT agent_ask_external_provider_chk CHECK (provider IN ('jira', 'servicenow', 'pagerduty', 'opsgenie')),
    CONSTRAINT agent_ask_external_kind_chk CHECK ((kind = 'ticket' AND provider IN ('jira', 'servicenow'))
        OR (kind = 'page' AND provider IN ('pagerduty', 'opsgenie'))),
    CONSTRAINT agent_ask_external_subject_chk CHECK ((ask_id IS NULL) <> (case_id IS NULL)),
    -- pending: not created yet; open: created; resolving: a page to resolve;
    -- resolved: closed (externally, or the page was resolved); failed: gave up.
    CONSTRAINT agent_ask_external_state_chk CHECK (state IN ('pending', 'open', 'resolving', 'resolved', 'failed')),
    CONSTRAINT agent_ask_external_resolved_chk CHECK ((state = 'resolved') = (resolved_at IS NOT NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_ask_external_ask
    ON public.agent_ask_external (workspace_id, provider, ask_id) WHERE ask_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_ask_external_case
    ON public.agent_ask_external (workspace_id, provider, case_id) WHERE case_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_agent_ask_external_due
    ON public.agent_ask_external (next_attempt_at) WHERE state IN ('pending', 'open', 'resolving');

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agent_ask');
        PERFORM public.tenancy_enable_rls('public.agent_ask_event');
        PERFORM public.tenancy_enable_rls('public.agent_ask_policy');
        PERFORM public.tenancy_enable_rls('public.agent_ask_integration');
        PERFORM public.tenancy_enable_rls('public.agent_ask_external');
    END IF;
END $$;

-- The notification outbox delivers asks (subject_kind 'agent_ask'). The
-- allowed kinds are read from the live constraint and 'agent_ask' added, so
-- a kind another migration admitted is kept; a later migration that rewrites
-- the list must keep 'agent_ask'.
DO $$
DECLARE
    def  text;
    vals text[];
BEGIN
    IF to_regclass('public.iga_gov_notification') IS NULL THEN
        RETURN;
    END IF;
    SELECT pg_get_constraintdef(c.oid) INTO def FROM pg_constraint c
     WHERE c.conrelid = 'public.iga_gov_notification'::regclass AND c.conname = 'iga_gov_notification_subject_kind_check';
    IF def IS NULL OR def ~ '''agent_ask''' THEN
        RETURN;
    END IF;
    SELECT array_agg(m.v[1] ORDER BY m.n) INTO vals
      FROM regexp_matches(def, '''([a-z_]+)''', 'g') WITH ORDINALITY AS m(v, n);
    vals := COALESCE(vals, ARRAY[]::text[]) || ARRAY['agent_ask'];
    ALTER TABLE public.iga_gov_notification DROP CONSTRAINT iga_gov_notification_subject_kind_check;
    EXECUTE format('ALTER TABLE public.iga_gov_notification ADD CONSTRAINT iga_gov_notification_subject_kind_check CHECK (subject_kind IN (%s))',
        (SELECT string_agg(quote_literal(v), ', ' ORDER BY n) FROM unnest(vals) WITH ORDINALITY AS u(v, n)));
END $$;

-- 240_agent_gateway_keys.sql
--
-- W6 (SPEC-secops-backend-upgrade.md C6): gateway keys held by AuthSec.
--
-- 1. agent_gateway_provider_key: a model provider API key a workspace's
--    gateways use upstream. The key itself is in Vault under the workspace's
--    path (kv/data/secret/workspaces/<ws>/agent-gateway/provider-keys/<id>-<nonce>);
--    this row holds only that path (secret_ref, '' once revoked) and a
--    fingerprint. A gateway fetches the keys assigned to it (gateway_id, or
--    NULL for every gateway of the workspace) with its agw_ credential and
--    keeps them in memory only. provider_key_id names the provider's own id
--    of the key (OpenAI key_..., Anthropic apikey_...) when known, so provider
--    usage can be joined to what the gateway sent (reconciliation).
-- 2. agent_gateway_agent_key: a per-agent gateway key ("agk_", shown once,
--    stored as its sha256) bound to a workload identity (a SPIFFE id, an
--    AuthSec workload id, or both). A gateway accepts the key only from the
--    workload identity it is bound to. agent_id is the W7 agent and
--    principal_user_id the human the agent acts for, when known (a held
--    call is never approved by that human).
--
-- Expand only; idempotent. 001_bootstrap.sql carries the same objects.

CREATE TABLE IF NOT EXISTS public.agent_gateway_provider_key (
    id               uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id     uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    name             text        NOT NULL CHECK (btrim(name) <> '' AND length(name) <= 200),
    -- The provider as policies name it (openai, anthropic, groq ...).
    provider         text        NOT NULL CHECK (provider ~ '^[a-z][a-z0-9_]{0,63}$'),
    -- NULL: every gateway of the workspace may fetch it.
    gateway_id       uuid,
    -- Vault path of the key; '' once revoked. Never the key.
    secret_ref       text        NOT NULL DEFAULT '',
    key_fingerprint  text        NOT NULL CHECK (key_fingerprint <> ''),
    provider_key_id  text        NOT NULL DEFAULT '' CHECK (length(provider_key_id) <= 200),
    connection_id    uuid,
    state            text        NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'revoked')),
    created_by       uuid        NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    rotated_at       timestamptz,
    revoked_at       timestamptz,
    revoked_by       uuid,
    last_fetched_at  timestamptz,
    version          integer     NOT NULL DEFAULT 1,
    CONSTRAINT agent_gateway_provider_key_pkey PRIMARY KEY (id),
    CONSTRAINT agent_gateway_provider_key_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT agent_gateway_provider_key_gateway_fkey FOREIGN KEY (workspace_id, gateway_id)
        REFERENCES public.agent_gateway (workspace_id, id),
    CONSTRAINT agent_gateway_provider_key_revoked_chk CHECK ((state = 'revoked') = (revoked_at IS NOT NULL)),
    CONSTRAINT agent_gateway_provider_key_secret_chk CHECK (state = 'revoked' OR secret_ref <> '')
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_gateway_provider_key_live_name
    ON public.agent_gateway_provider_key (workspace_id, lower(name)) WHERE state = 'active';
CREATE INDEX IF NOT EXISTS idx_agent_gateway_provider_key_ws
    ON public.agent_gateway_provider_key (workspace_id, provider, state);

COMMENT ON TABLE public.agent_gateway_provider_key IS
    'Model provider keys gateways use upstream; the key is in Vault (secret_ref), never stored here or returned to the console.';

CREATE TABLE IF NOT EXISTS public.agent_gateway_agent_key (
    id                uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id      uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    name              text        NOT NULL CHECK (btrim(name) <> '' AND length(name) <= 200),
    -- The AuthZEN subject.id the gateway decides with.
    client_id         text        NOT NULL CHECK (btrim(client_id) <> '' AND length(client_id) <= 512),
    key_hash          text        NOT NULL CHECK (key_hash ~ '^[0-9a-f]{64}$'),
    key_prefix        text        NOT NULL,
    -- The workload identity the key is bound to: a SPIFFE id, an AuthSec
    -- workload id, or both (both must then match).
    spiffe_id         text        NOT NULL DEFAULT '' CHECK (spiffe_id = '' OR (spiffe_id LIKE 'spiffe://%' AND length(spiffe_id) <= 512)),
    workload_id       uuid,
    identity_id       uuid,
    labels            jsonb       NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(labels) = 'array'),
    agent_id          uuid,
    principal_user_id uuid,
    gateway_id        uuid,
    created_by        uuid        NOT NULL,
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    rotated_at        timestamptz,
    revoked_at        timestamptz,
    revoked_by        uuid,
    revoked_reason    text        NOT NULL DEFAULT '' CHECK (length(revoked_reason) <= 500),
    version           integer     NOT NULL DEFAULT 1,
    CONSTRAINT agent_gateway_agent_key_pkey PRIMARY KEY (id),
    CONSTRAINT agent_gateway_agent_key_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT agent_gateway_agent_key_gateway_fkey FOREIGN KEY (workspace_id, gateway_id)
        REFERENCES public.agent_gateway (workspace_id, id),
    CONSTRAINT agent_gateway_agent_key_bound_chk CHECK (spiffe_id <> '' OR workload_id IS NOT NULL)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_gateway_agent_key_hash
    ON public.agent_gateway_agent_key (key_hash);
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_gateway_agent_key_live_client
    ON public.agent_gateway_agent_key (workspace_id, client_id) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_agent_gateway_agent_key_ws
    ON public.agent_gateway_agent_key (workspace_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_agent_gateway_agent_key_agent
    ON public.agent_gateway_agent_key (workspace_id, agent_id) WHERE agent_id IS NOT NULL;

COMMENT ON TABLE public.agent_gateway_agent_key IS
    'Per-agent gateway keys (agk_, sha256 only) bound to a workload identity; a gateway accepts a key only with that identity.';

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agent_gateway_provider_key');
        PERFORM public.tenancy_enable_rls('public.agent_gateway_agent_key');
    END IF;
END $$;

-- 241_agent_gateway_calls.sql
--
-- W6 (SPEC-secops-backend-upgrade.md C6, P17): what the decision log keeps
-- about a call, and held calls.
--
-- 1. agent_gateway_decision gains, as metadata only:
--    run_id            the X-AuthSec-Run-Id that ties one agent run's calls
--                      across hops;
--    model_version     the model the provider says answered (the "model" of
--                      the OpenAI / Anthropic response), on outcomes;
--    provider_key_ref  the AuthSec-held provider key the gateway used;
--    hold_id           the held call a decision "ask" opened;
--    violations        the bounded argument paths a call broke and which
--                      rule -- never the values.
--    decision admits 'ask' (a call held for a person).
-- 2. agent_gateway_hold: a call held because its arguments are outside the
--    bounds of the policy that allowed it. It names its approver (responder
--    resolution) and expires. held_values are the bounded fields' values,
--    kept for the approver only and cleared when the hold ends; the decision
--    log never has them. The approver is never the agent's own human.
--
-- Expand only; idempotent. 001_bootstrap.sql carries the same objects.

ALTER TABLE public.agent_gateway_decision ADD COLUMN IF NOT EXISTS run_id text NOT NULL DEFAULT ''
    CHECK (length(run_id) <= 128);
ALTER TABLE public.agent_gateway_decision ADD COLUMN IF NOT EXISTS model_version text NOT NULL DEFAULT ''
    CHECK (length(model_version) <= 200);
ALTER TABLE public.agent_gateway_decision ADD COLUMN IF NOT EXISTS provider_key_ref uuid;
ALTER TABLE public.agent_gateway_decision ADD COLUMN IF NOT EXISTS hold_id uuid;
ALTER TABLE public.agent_gateway_decision ADD COLUMN IF NOT EXISTS violations jsonb;
ALTER TABLE public.agent_gateway_decision DROP CONSTRAINT IF EXISTS agent_gateway_decision_decision_check;
ALTER TABLE public.agent_gateway_decision DROP CONSTRAINT IF EXISTS agent_gateway_decision_decision_chk;
ALTER TABLE public.agent_gateway_decision ADD CONSTRAINT agent_gateway_decision_decision_chk
    CHECK (decision IN ('allow', 'deny', 'ask'));
CREATE INDEX IF NOT EXISTS idx_agent_gateway_decision_run
    ON public.agent_gateway_decision (workspace_id, run_id, decided_at) WHERE run_id <> '';
CREATE INDEX IF NOT EXISTS idx_agent_gateway_decision_provider_key
    ON public.agent_gateway_decision (workspace_id, provider_key_ref, decided_at) WHERE provider_key_ref IS NOT NULL;

CREATE TABLE IF NOT EXISTS public.agent_gateway_hold (
    id                 uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id       uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    gateway_id         uuid        NOT NULL,
    subject_id         text        NOT NULL CHECK (length(subject_id) <= 512),
    subject            jsonb       NOT NULL DEFAULT '{}'::jsonb,
    kind               text        NOT NULL CHECK (kind IN ('mcp_tool', 'model')),
    resource_id        text        NOT NULL CHECK (length(resource_id) <= 1024),
    resource           jsonb       NOT NULL DEFAULT '{}'::jsonb,
    policy_id          uuid,
    args_digest        text        NOT NULL CHECK (args_digest ~ '^sha256:[0-9a-f]{64}$'),
    run_id             text        NOT NULL DEFAULT '' CHECK (length(run_id) <= 128),
    request_id         text        NOT NULL DEFAULT '' CHECK (length(request_id) <= 128),
    violations         jsonb       NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(violations) = 'array'),
    -- The bounded fields' values, for the approver; NULL once the hold ended.
    held_values        jsonb,
    agent_key_id       uuid,
    agent_id           uuid,
    principal_user_id  uuid,
    responder_group_id uuid,
    responder_via      text        NOT NULL DEFAULT '',
    approver_user_id   uuid,
    deciders           jsonb       NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(deciders) = 'array'),
    state              text        NOT NULL DEFAULT 'pending'
                       CHECK (state IN ('pending', 'approved', 'denied', 'expired', 'consumed')),
    expires_at         timestamptz NOT NULL,
    created_at         timestamptz NOT NULL DEFAULT now(),
    decided_by         uuid,
    decided_at         timestamptz,
    decision_reason    text        NOT NULL DEFAULT '' CHECK (length(decision_reason) <= 2000),
    consumed_at        timestamptz,
    CONSTRAINT agent_gateway_hold_pkey PRIMARY KEY (id),
    CONSTRAINT agent_gateway_hold_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT agent_gateway_hold_not_principal_chk
        CHECK (decided_by IS NULL OR principal_user_id IS NULL OR decided_by <> principal_user_id),
    CONSTRAINT agent_gateway_hold_decided_chk CHECK ((decided_by IS NULL) = (decided_at IS NULL)),
    CONSTRAINT agent_gateway_hold_values_chk CHECK (held_values IS NULL OR state IN ('pending', 'approved'))
);
CREATE INDEX IF NOT EXISTS idx_agent_gateway_hold_ws_state
    ON public.agent_gateway_hold (workspace_id, state, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_agent_gateway_hold_due
    ON public.agent_gateway_hold (expires_at) WHERE state IN ('pending', 'approved');

COMMENT ON TABLE public.agent_gateway_hold IS
    'Gateway calls held for a person (argument bounds): approver, expiry; bounded values kept for the approver only until the hold ends.';

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agent_gateway_hold');
    END IF;
END $$;

-- 242_agent_runtime_joins.sql
--
-- W6 (SPEC-secops-backend-upgrade.md C3-C5, P15): the rows the usage
-- reconciliation joins.
--
-- 1. agent_dns_lookup: per minute, a source's lookups of a model provider
--    host or a workspace egress host (never any other name): where from
--    (address, interface, instance, VPC), the workload holding the address
--    (resolved holder), the name, the first answer address, the source
--    (route53 Resolver query logs; coredns and azure are admitted for the
--    Kubernetes and Azure readers).
-- 2. agent_flow_summary: per minute, a source's traffic to an address a
--    provider or egress host resolved to (VPC / VNet flow logs): bytes out,
--    packets, the host the address was resolved from.
-- 3. model_provider_usage_minute: a connected organisation's usage per key,
--    project and model at the finest resolution the provider reports
--    (1m for OpenAI and Anthropic usage; cost is daily, 1d), with cost where
--    the provider reports it.
-- 4. model_provider_connection.usage_minute_cursor / cost_cursor: how far
--    the per-minute usage and the daily cost were read.
-- 5. agent_join_setting: per workspace, the egress hosts (beyond the model
--    provider list) whose lookups and flows are kept, and the flow-log log
--    groups to read per AWS connector and region.
--
-- Counts only: no DNS answer other than the first address of a listed
-- host, no payload, no prompt.
--
-- Expand only; idempotent. 001_bootstrap.sql carries the same objects.

CREATE TABLE IF NOT EXISTS public.agent_dns_lookup (
    id                 uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id       uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    connector_id       uuid        NOT NULL,
    source             text        NOT NULL CHECK (source IN ('route53', 'coredns', 'azure')),
    region             text        NOT NULL DEFAULT '',
    -- Start of the minute the lookups were made in.
    observed_at        timestamptz NOT NULL,
    src_ip             text        NOT NULL DEFAULT '',
    src_eni            text        NOT NULL DEFAULT '',
    src_instance       text        NOT NULL DEFAULT '',
    vpc_id             text        NOT NULL DEFAULT '',
    -- The workload holding the source (cloud_workload id), when resolved.
    holder_workload_id uuid,
    holder_ref         text        NOT NULL DEFAULT '' CHECK (length(holder_ref) <= 512),
    query_name         text        NOT NULL CHECK (query_name <> '' AND length(query_name) <= 253),
    host_kind          text        NOT NULL CHECK (host_kind IN ('provider', 'egress')),
    -- The model provider key of the host's list entry; '' for egress hosts.
    provider           text        NOT NULL DEFAULT '',
    answer_ip          text        NOT NULL DEFAULT '',
    queries            bigint      NOT NULL DEFAULT 1 CHECK (queries >= 1),
    log_group_arn      text        NOT NULL DEFAULT '',
    created_at         timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT agent_dns_lookup_pkey PRIMARY KEY (id),
    CONSTRAINT agent_dns_lookup_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT agent_dns_lookup_key UNIQUE (workspace_id, connector_id, source, observed_at, src_ip, src_instance,
                                            vpc_id, query_name, answer_ip)
);
CREATE INDEX IF NOT EXISTS idx_agent_dns_lookup_ws_time
    ON public.agent_dns_lookup (workspace_id, observed_at);
CREATE INDEX IF NOT EXISTS idx_agent_dns_lookup_provider
    ON public.agent_dns_lookup (workspace_id, provider, observed_at) WHERE provider <> '';
CREATE INDEX IF NOT EXISTS idx_agent_dns_lookup_answer
    ON public.agent_dns_lookup (workspace_id, answer_ip) WHERE answer_ip <> '';

CREATE TABLE IF NOT EXISTS public.agent_flow_summary (
    id                 uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id       uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    connector_id       uuid        NOT NULL,
    source             text        NOT NULL CHECK (source IN ('vpc', 'vnet')),
    region             text        NOT NULL DEFAULT '',
    minute             timestamptz NOT NULL,
    src_ip             text        NOT NULL DEFAULT '',
    src_eni            text        NOT NULL DEFAULT '',
    holder_workload_id uuid,
    holder_ref         text        NOT NULL DEFAULT '' CHECK (length(holder_ref) <= 512),
    dst_ip             text        NOT NULL CHECK (dst_ip <> ''),
    dst_host           text        NOT NULL DEFAULT '',
    provider           text        NOT NULL DEFAULT '',
    bytes_out          bigint      NOT NULL DEFAULT 0 CHECK (bytes_out >= 0),
    packets            bigint      NOT NULL DEFAULT 0 CHECK (packets >= 0),
    log_group_arn      text        NOT NULL DEFAULT '',
    created_at         timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT agent_flow_summary_pkey PRIMARY KEY (id),
    CONSTRAINT agent_flow_summary_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT agent_flow_summary_key UNIQUE (workspace_id, connector_id, source, minute, src_ip, src_eni, dst_ip)
);
CREATE INDEX IF NOT EXISTS idx_agent_flow_summary_ws_time
    ON public.agent_flow_summary (workspace_id, minute);
CREATE INDEX IF NOT EXISTS idx_agent_flow_summary_provider
    ON public.agent_flow_summary (workspace_id, provider, minute) WHERE provider <> '';

CREATE TABLE IF NOT EXISTS public.model_provider_usage_minute (
    id                  uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id        uuid        NOT NULL,
    connection_id       uuid        NOT NULL,
    provider            text        NOT NULL CHECK (provider IN ('openai', 'anthropic')),
    -- '' for usage or cost the provider ties to no key.
    provider_key_id     text        NOT NULL DEFAULT '',
    key_hint            text        NOT NULL DEFAULT '',
    project_id          text        NOT NULL DEFAULT '',
    model               text        NOT NULL DEFAULT '',
    bucket_start        timestamptz NOT NULL,
    -- 1m for usage; 1h when a provider reports only hourly; 1d for cost.
    resolution          text        NOT NULL CHECK (resolution IN ('1m', '1h', '1d')),
    requests            bigint,
    input_tokens        bigint      NOT NULL DEFAULT 0,
    cached_input_tokens bigint      NOT NULL DEFAULT 0,
    output_tokens       bigint      NOT NULL DEFAULT 0,
    -- USD, when the provider reports cost at this resolution (cost rows).
    cost_usd            numeric(20, 6),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT model_provider_usage_minute_pkey PRIMARY KEY (id),
    CONSTRAINT model_provider_usage_minute_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT model_provider_usage_minute_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT model_provider_usage_minute_connection_fkey FOREIGN KEY (workspace_id, connection_id)
        REFERENCES public.model_provider_connection (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT model_provider_usage_minute_bucket_key
        UNIQUE (workspace_id, connection_id, resolution, provider_key_id, project_id, model, bucket_start),
    CONSTRAINT model_provider_usage_minute_counts_chk
        CHECK ((requests IS NULL OR requests >= 0) AND input_tokens >= 0 AND cached_input_tokens >= 0
               AND output_tokens >= 0 AND (cost_usd IS NULL OR cost_usd >= 0))
);
CREATE INDEX IF NOT EXISTS idx_model_provider_usage_minute_bucket
    ON public.model_provider_usage_minute (workspace_id, resolution, bucket_start);

ALTER TABLE public.model_provider_connection ADD COLUMN IF NOT EXISTS usage_minute_cursor timestamptz;
ALTER TABLE public.model_provider_connection ADD COLUMN IF NOT EXISTS cost_cursor timestamptz;

-- The flow-log read keeps its cursors beside the DNS ones (stream 'flow').
ALTER TABLE public.cloud_dns_cursor DROP CONSTRAINT IF EXISTS cloud_dns_cursor_stream_chk;
ALTER TABLE public.cloud_dns_cursor ADD CONSTRAINT cloud_dns_cursor_stream_chk CHECK (stream IN ('dns', 'flow'));

CREATE TABLE IF NOT EXISTS public.agent_join_setting (
    workspace_id    uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    -- ["api.example.com", "*.example.net"]
    egress_hosts    jsonb       NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(egress_hosts) = 'array'),
    -- [{"connector_id": "...", "region": "us-east-1", "log_group": "arn:aws:logs:..."}]
    flow_log_groups jsonb       NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(flow_log_groups) = 'array'),
    updated_by      uuid,
    updated_at      timestamptz NOT NULL DEFAULT now(),
    version         integer     NOT NULL DEFAULT 1,
    CONSTRAINT agent_join_setting_pkey PRIMARY KEY (workspace_id)
);

COMMENT ON TABLE public.agent_dns_lookup IS
    'Per-minute lookups of model provider and egress hosts (route53 / coredns / azure), with the resolved holder; counts only.';
COMMENT ON TABLE public.agent_flow_summary IS
    'Per-minute flow-log traffic to addresses provider / egress hosts resolved to: bytes out, packets; counts only.';
COMMENT ON TABLE public.model_provider_usage_minute IS
    'Provider usage per key at the finest resolution reported (1m; cost 1d); token and request counts only.';

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agent_dns_lookup');
        PERFORM public.tenancy_enable_rls('public.agent_flow_summary');
        PERFORM public.tenancy_enable_rls('public.model_provider_usage_minute');
        PERFORM public.tenancy_enable_rls('public.agent_join_setting');
    END IF;
END $$;

-- 243_usage_reconciliation.sql
--
-- W6 (SPEC-secops-backend-upgrade.md P15): the usage reconciliation.
--
-- 1. model_usage_reconciliation: one label per provider key and minute
--    (key_ref '' when the key is unknown: estate traffic with no provider
--    usage to tie it to):
--      observed     the gateway's decision log has calls with the key in the minute;
--      bypass       an estate workload looked the provider up or sent it
--                   traffic in the minute, and the gateway saw no call;
--      outside_use  the provider reports usage of the key in the minute and
--                   neither the gateway nor any estate lookup or flow explains it.
--    evidence holds references (table and id) to the rows behind the label.
-- 2. agent_alert admits detections USAGE-02 (outside use) and USAGE-03
--    (bypass), subject label 'provider_key', and keeps one open alert per
--    dedupe key for them.
--
-- Expand only; idempotent. 001_bootstrap.sql carries the same objects.

CREATE TABLE IF NOT EXISTS public.model_usage_reconciliation (
    id                uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id      uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    provider          text        NOT NULL CHECK (provider ~ '^[a-z][a-z0-9_]{0,63}$'),
    -- The provider's key id; 'agw:<uuid>' for an AuthSec-held key not tied
    -- to one; '' unknown.
    key_ref           text        NOT NULL DEFAULT '' CHECK (length(key_ref) <= 200),
    connection_id     uuid,
    minute            timestamptz NOT NULL,
    label             text        NOT NULL CHECK (label IN ('observed', 'bypass', 'outside_use')),
    gateway_calls     integer     NOT NULL DEFAULT 0 CHECK (gateway_calls >= 0),
    provider_requests bigint,
    input_tokens      bigint      NOT NULL DEFAULT 0,
    output_tokens     bigint      NOT NULL DEFAULT 0,
    dns_lookups       bigint      NOT NULL DEFAULT 0,
    flow_bytes        bigint      NOT NULL DEFAULT 0,
    workload_ids      jsonb       NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(workload_ids) = 'array'),
    evidence          jsonb       NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(evidence) = 'array'),
    alert_id          uuid,
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT model_usage_reconciliation_pkey PRIMARY KEY (id),
    CONSTRAINT model_usage_reconciliation_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT model_usage_reconciliation_key UNIQUE (workspace_id, provider, key_ref, minute)
);
CREATE INDEX IF NOT EXISTS idx_model_usage_reconciliation_ws
    ON public.model_usage_reconciliation (workspace_id, minute DESC);
CREATE INDEX IF NOT EXISTS idx_model_usage_reconciliation_label
    ON public.model_usage_reconciliation (workspace_id, label, minute DESC) WHERE label <> 'observed';

COMMENT ON TABLE public.model_usage_reconciliation IS
    'Per provider key and minute: observed (gateway), bypass (estate traffic, no gateway call) or outside use (provider usage nobody explains), with evidence refs.';

ALTER TABLE public.agent_alert DROP CONSTRAINT IF EXISTS agent_alert_detection_check;
ALTER TABLE public.agent_alert DROP CONSTRAINT IF EXISTS agent_alert_detection_chk;
ALTER TABLE public.agent_alert ADD CONSTRAINT agent_alert_detection_chk
    CHECK (detection IN ('D1','D2','D3','D4','D5','D6','D7','D8','COV-01','USAGE-02','USAGE-03'));
ALTER TABLE public.agent_alert DROP CONSTRAINT IF EXISTS agent_alert_subject_label_check;
ALTER TABLE public.agent_alert DROP CONSTRAINT IF EXISTS agent_alert_subject_label_chk;
ALTER TABLE public.agent_alert ADD CONSTRAINT agent_alert_subject_label_chk
    CHECK (subject_label IN ('ai_workload', 'suggested_agent', 'agent', 'possible_ai_workload', 'source', 'provider_key'));
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_alert_usage_open
    ON public.agent_alert (workspace_id, dedupe_key) WHERE detection IN ('USAGE-02', 'USAGE-03') AND state <> 'resolved';

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.model_usage_reconciliation');
    END IF;
END $$;

-- ============================================================================
-- 210-212 (W5): governance:remediate, second-person reviews and the overdue
-- break-glass reviews. The same statements as those migrations.
-- ============================================================================

INSERT INTO public.permissions (id, workspace_id, resource, action, description, full_permission_string, created_at)
VALUES
  (gen_random_uuid(), NULL, 'governance', 'remediate', 'Apply remediation writes to the customer cloud (tier 4)', 'governance:remediate', NOW())
ON CONFLICT (resource, action) WHERE workspace_id IS NULL DO NOTHING;

INSERT INTO public.role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM public.roles r CROSS JOIN public.permissions p
WHERE r.name = 'admin' AND r.workspace_id IS NOT NULL AND p.workspace_id IS NULL
  AND p.resource = 'governance' AND p.action = 'remediate'
ON CONFLICT (role_id, permission_id) DO NOTHING;

ALTER TABLE public.pending_change ADD COLUMN IF NOT EXISTS reviewed_by uuid REFERENCES public.users(id);
ALTER TABLE public.pending_change ADD COLUMN IF NOT EXISTS reviewed_at timestamptz;
ALTER TABLE public.pending_change DROP CONSTRAINT IF EXISTS pending_change_review_chk;
ALTER TABLE public.pending_change ADD CONSTRAINT pending_change_review_chk
    CHECK ((reviewed_at IS NULL) = (reviewed_by IS NULL) AND (reviewed_by IS NULL OR reviewed_by <> requested_by));

ALTER TABLE public.agent_detection_rule_version ADD COLUMN IF NOT EXISTS reviewed_by uuid;
ALTER TABLE public.agent_detection_rule_version ADD COLUMN IF NOT EXISTS reviewed_at timestamptz;
ALTER TABLE public.agent_detection_rule_version DROP CONSTRAINT IF EXISTS agent_detection_rule_version_review_chk;
ALTER TABLE public.agent_detection_rule_version ADD CONSTRAINT agent_detection_rule_version_review_chk
    CHECK ((reviewed_at IS NULL) = (reviewed_by IS NULL)
           AND (reviewed_by IS NULL OR proposed_by IS NULL OR reviewed_by <> proposed_by));

ALTER TABLE public.agent_alert_suppression ADD COLUMN IF NOT EXISTS reviewed_by uuid;
ALTER TABLE public.agent_alert_suppression ADD COLUMN IF NOT EXISTS reviewed_at timestamptz;
ALTER TABLE public.agent_alert_suppression DROP CONSTRAINT IF EXISTS agent_alert_suppression_review_chk;
ALTER TABLE public.agent_alert_suppression ADD CONSTRAINT agent_alert_suppression_review_chk
    CHECK ((reviewed_at IS NULL) = (reviewed_by IS NULL) AND (reviewed_by IS NULL OR reviewed_by <> requested_by));

ALTER TABLE public.agent_pending_change ADD COLUMN IF NOT EXISTS break_glass boolean NOT NULL DEFAULT false;
ALTER TABLE public.agent_pending_change ADD COLUMN IF NOT EXISTS review_due_at timestamptz;
ALTER TABLE public.agent_pending_change ADD COLUMN IF NOT EXISTS reviewed_by uuid;
ALTER TABLE public.agent_pending_change ADD COLUMN IF NOT EXISTS reviewed_at timestamptz;
ALTER TABLE public.agent_pending_change DROP CONSTRAINT IF EXISTS agent_pending_change_second_person_chk;
ALTER TABLE public.agent_pending_change ADD CONSTRAINT agent_pending_change_second_person_chk
    CHECK (state NOT IN ('applied', 'rejected') OR decided_by <> requested_by OR (break_glass AND state = 'applied'));
ALTER TABLE public.agent_pending_change DROP CONSTRAINT IF EXISTS agent_pending_change_break_glass_chk;
ALTER TABLE public.agent_pending_change ADD CONSTRAINT agent_pending_change_break_glass_chk
    CHECK (NOT break_glass OR (state = 'applied' AND review_due_at IS NOT NULL));
ALTER TABLE public.agent_pending_change DROP CONSTRAINT IF EXISTS agent_pending_change_review_chk;
ALTER TABLE public.agent_pending_change ADD CONSTRAINT agent_pending_change_review_chk
    CHECK ((reviewed_at IS NULL) = (reviewed_by IS NULL) AND (reviewed_by IS NULL OR reviewed_by <> requested_by));

CREATE TABLE IF NOT EXISTS public.governance_review_overdue (
    workspace_id  uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    kind          text        NOT NULL CHECK (kind ~ '^[a-z_]{1,64}$'),
    item_id       uuid        NOT NULL,
    requested_by  uuid,
    review_due_at timestamptz NOT NULL,
    raised_at     timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT governance_review_overdue_pkey PRIMARY KEY (workspace_id, kind, item_id)
);
CREATE INDEX IF NOT EXISTS idx_governance_review_overdue_ws_raised
    ON public.governance_review_overdue (workspace_id, raised_at DESC);

ALTER TABLE public.operator_alert DROP CONSTRAINT IF EXISTS operator_alert_metric_chk;
ALTER TABLE public.operator_alert ADD CONSTRAINT operator_alert_metric_chk
    CHECK (metric IN ('writes', 'elevated', 'exports', 'review_overdue'));

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.governance_review_overdue');
    END IF;
END $$;

-- ============================================================================
-- 195: mirrored verbatim from migrations/master/195_agent_containment_hold_case_fk.sql.
-- ============================================================================
-- 195_agent_containment_hold_case_fk.sql
--
-- A containment hold names the case that holds the stop (194). agent_case
-- (186) is now on the same branch, so the case reference becomes a foreign
-- key within the workspace: a hold can only name a case of its own
-- workspace. W2 shipped holds before cases existed on its branch; no
-- deployed database has rows in agent_containment_hold yet.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'agent_containment_hold_case_fk') THEN
        ALTER TABLE public.agent_containment_hold
            ADD CONSTRAINT agent_containment_hold_case_fk
            FOREIGN KEY (workspace_id, case_id) REFERENCES public.agent_case (workspace_id, id) ON DELETE CASCADE;
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_agent_containment_hold_case ON public.agent_containment_hold (workspace_id, case_id);

-- 244: agent_alert.subject_label admits 'possible_ai_workload' again (170 and
-- 243 above carry it; nothing further to apply on a fresh database).

-- ============================================================================
-- 245: workspace-qualified keys for iga_agent_instances.cloud_identity_id and
-- iga_snapshot_hold.release_approval_id (AS-199). Mirrored from
-- migrations/master/245_secops_workspace_keys.sql (no rows to backfill here).
-- ============================================================================
ALTER TABLE public.iga_agent_instances ADD COLUMN IF NOT EXISTS connector_id uuid;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = 'public.iga_agent_instances'::regclass
                      AND conname = 'iga_agent_instances_cloud_identity_fkey') THEN
        ALTER TABLE public.iga_agent_instances ADD CONSTRAINT iga_agent_instances_cloud_identity_fkey
            FOREIGN KEY (workspace_id, connector_id, cloud_identity_id)
            REFERENCES public.cloud_identity (workspace_id, connector_id, id) ON DELETE SET NULL (cloud_identity_id);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = 'public.iga_snapshot_hold'::regclass
                      AND conname = 'iga_snapshot_hold_release_approval_fkey') THEN
        ALTER TABLE public.iga_snapshot_hold ADD CONSTRAINT iga_snapshot_hold_release_approval_fkey
            FOREIGN KEY (workspace_id, release_approval_id)
            REFERENCES public.iga_history_approval (workspace_id, id);
    END IF;
END $$;

-- ============================================================================
-- secops c1-connect (250-254)
-- ============================================================================

-- 250_aws_connect_guardduty_source.sql
--
-- SecOps C1 (Connect, SPEC-authsec-iga-backend.md §6.1): GuardDuty findings
-- forwarded by the event stream's separate EventBridge rule are their own
-- delivering source. source_heartbeat admits the kind 'aws_guardduty' (one
-- row per connector and region, ref "connector/<id>/region/<region>").
--
-- The event stream's per-region rows use the existing kind 'aws_stream'
-- (ref "connector/<id>/region/<region>"); they need no schema change.
--
-- Expand only (the CHECK admits one more value). Idempotent.
-- 001_bootstrap.sql carries the same statements at its end.

ALTER TABLE public.source_heartbeat DROP CONSTRAINT IF EXISTS source_heartbeat_source_kind_check;
ALTER TABLE public.source_heartbeat ADD CONSTRAINT source_heartbeat_source_kind_check
    CHECK (source_kind IN ('aws_stream', 'cloudtrail_poll', 'trail_backfill', 'azure_diag', 'k8s_audit',
                           'gateway', 'other', 'aws_guardduty'));

-- 251_trail_backfill_progress.sql
--
-- SecOps C1 (Connect, SPEC-authsec-iga-backend.md §6.1 "batch history"): a
-- trail-bucket backfill reports its progress while it runs, so the console
-- can show it per connector.
--
--   units_total   (region, day) prefixes the run will read; 0 until known
--   units_done    prefixes read so far
--   progress_ref  the prefix being read ("<region>/YYYY/MM/DD"), '' when none
--   progress_at   when the progress was last written
--
-- objects_read and events_read (170) are now also written while the run is
-- in progress, not only at its end. How a backfill writes evidence is
-- unchanged.
--
-- Expand only. Idempotent. 001_bootstrap.sql carries the same statements at
-- its end.

ALTER TABLE public.agent_trail_backfill ADD COLUMN IF NOT EXISTS units_total  integer NOT NULL DEFAULT 0;
ALTER TABLE public.agent_trail_backfill ADD COLUMN IF NOT EXISTS units_done   integer NOT NULL DEFAULT 0;
ALTER TABLE public.agent_trail_backfill ADD COLUMN IF NOT EXISTS progress_ref text    NOT NULL DEFAULT '';
ALTER TABLE public.agent_trail_backfill ADD COLUMN IF NOT EXISTS progress_at  timestamptz;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'agent_trail_backfill_progress_chk') THEN
        ALTER TABLE public.agent_trail_backfill ADD CONSTRAINT agent_trail_backfill_progress_chk
            CHECK (units_total >= 0 AND units_done >= 0 AND length(progress_ref) <= 200);
    END IF;
END $$;

-- The per-connector progress read: a connector's newest backfills.
CREATE INDEX IF NOT EXISTS idx_agent_trail_backfill_ws_connector
    ON public.agent_trail_backfill (workspace_id, connector_id, created_at DESC);

-- ============================================================================
-- secops c3-exposure (260-264)
-- ============================================================================

-- ============================================================================
-- 260: mirrored verbatim from migrations/master/260_crown_jewel_aws_tag.sql.
-- ============================================================================
-- 260: crown jewels from AWS tags (SPEC-authsec-iga-backend.md §6.3, C3).
--
-- 1. cloud_resource.sensitivity_source admits 'aws_tag': the AWS scan reads
--    each selected region's tagged resources (Resource Groups Tagging API,
--    tag:GetResources) and a resource carrying the workspace's crown-jewel
--    tag becomes crown_jewel = true, sensitivity high, with this source. A
--    customer classification (customer_classification) is never stamped
--    over; a tag removed is followed only after a complete tag read.
-- 2. crown_jewel_tag_setting: the tag, per workspace. No row means the
--    default authsec:crown-jewel = true. Changing it is tier 3 (resources
--    carrying the old tag lose crown_jewel at the next scan): it waits in
--    agent_pending_change as kind crown_jewel_tag_change for a second person.
-- 3. agent_pending_change.kind admits crown_jewel_tag_change.
--
-- Expand only. Idempotent: safe to run again.
-- 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

ALTER TABLE public.cloud_resource DROP CONSTRAINT IF EXISTS cloud_resource_sensitivity_source_chk;
ALTER TABLE public.cloud_resource ADD CONSTRAINT cloud_resource_sensitivity_source_chk
    CHECK (sensitivity_source IN
        ('heuristic_service', 'provider_metadata', 'customer_classification', 'unknown', 'aws_tag'));

CREATE TABLE IF NOT EXISTS public.crown_jewel_tag_setting (
    workspace_id uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    -- An AWS tag key and value: keys 1..128, values 0..256 characters
    -- (AWS's own limits). Matched exactly, as the Tagging API matches them.
    tag_key      text        NOT NULL CHECK (length(tag_key) BETWEEN 1 AND 128),
    tag_value    text        NOT NULL CHECK (length(tag_value) <= 256),
    updated_by   uuid        NOT NULL,
    updated_at   timestamptz NOT NULL DEFAULT now(),
    -- The pending change that applied it (NULL: the first setting equal to
    -- the default needed none).
    pending_change_id uuid,
    CONSTRAINT crown_jewel_tag_setting_pkey PRIMARY KEY (workspace_id)
);

ALTER TABLE public.agent_pending_change DROP CONSTRAINT IF EXISTS agent_pending_change_kind_chk;
ALTER TABLE public.agent_pending_change ADD CONSTRAINT agent_pending_change_kind_chk CHECK (kind IN
    ('agent_risk_class_lower', 'resource_classification_lower', 'crown_jewel_tag_change'));

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.crown_jewel_tag_setting');
    END IF;
END $$;

-- ============================================================================
-- secops c6-cognito-exposures (265-269): mirrored verbatim from
-- migrations/master/265_cognito_inventory.sql, 266_exposures.sql and
-- 267_remediation_exposure_fixes.sql.
-- ============================================================================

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

-- 267_remediation_exposure_fixes.sql
--
-- The fixes that close exposures (SPEC-authsec-iga-backend.md §7.2; SecOps
-- batch 3, track c6) are remediation kinds (W8, 230):
--
--   cognito_disable_self_signup      UpdateUserPool: admin-only sign-up
--   cognito_disable_unauthenticated  UpdateIdentityPool: no guest identities
--   cognito_set_identity_pool_roles  SetIdentityPoolRoles: replace or remove
--                                    the roles an identity pool hands out
--   s3_block_public_access           PutPublicAccessBlock on one bucket
--   iam_delete_user                  delete a user an attacker created:
--                                    always a prepared change, approved by
--                                    a second person; AuthSec never deletes
--
-- The kind CHECK of agent_remediation is widened to admit them. Expand only
-- (every existing kind stays); idempotent. 001_bootstrap.sql carries the
-- same statement.
--
-- MERGE NOTE: another batch-3 track that widens the same CHECK must keep the
-- union of both lists; the constraint is replaced as a whole.

ALTER TABLE public.agent_remediation DROP CONSTRAINT IF EXISTS agent_remediation_kind_check;
ALTER TABLE public.agent_remediation ADD CONSTRAINT agent_remediation_kind_check CHECK (kind IN (
    'remove_grant', 'rotate_secret', 'rotate_iam_key', 'rotate_provider_key', 'retire_agent', 'revert_snapshot',
    'cognito_disable_self_signup', 'cognito_disable_unauthenticated', 'cognito_set_identity_pool_roles',
    's3_block_public_access', 'iam_delete_user'));

-- ============================================================================
-- secops c4-detect (270-279)
-- ============================================================================

-- 270: mirrored verbatim from migrations/master/270_evidence_contract.sql.
-- ============================================================================
-- 270: the evidence contract (SPEC-authsec-iga-backend §5.1; SecOps C4).
--
-- agent_evidence_event (170) gets the typed, indexed columns every grouping
-- reads -- the access key, the session issuer and name, the source IP, the
-- user agent and the error code -- and record_version: 2 for rows whose body
-- is the allowlisted evidence record (agentruntime.EvidenceRecord) and whose
-- raw_hash is sha256 over that REDACTED record; 1 for rows written before
-- (body = the older normalised shape, raw_hash over the raw record).
--
-- The table has no production rows (PR #110 is unmerged); the backfill below
-- fills the typed columns of older rows from their body for development
-- databases. Expand only. Idempotent: safe to run again.
-- 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

ALTER TABLE public.agent_evidence_event
    ADD COLUMN IF NOT EXISTS record_version smallint NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS access_key_id  text     NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS session_issuer text     NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS session_name   text     NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS source_ip      text     NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS user_agent     text     NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS error_code     text     NOT NULL DEFAULT '';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'agent_evidence_event_typed_len_chk'
                      AND conrelid = 'public.agent_evidence_event'::regclass) THEN
        ALTER TABLE public.agent_evidence_event ADD CONSTRAINT agent_evidence_event_typed_len_chk CHECK (
            record_version IN (1, 2)
            AND length(access_key_id) <= 128 AND length(session_issuer) <= 2048 AND length(session_name) <= 512
            AND length(source_ip) <= 512 AND length(user_agent) <= 512 AND length(error_code) <= 256);
    END IF;
END $$;

-- Older rows: the typed columns from the body they already carry.
UPDATE public.agent_evidence_event
   SET source_ip      = left(COALESCE(body->>'source_ip', ''), 512),
       user_agent     = left(COALESCE(body->>'user_agent', ''), 512),
       error_code     = left(COALESCE(body->>'error_code', ''), 256),
       session_issuer = left(COALESCE(body->>'session_issuer_arn', ''), 2048),
       session_name   = left(COALESCE(body->>'session_name', ''), 512)
 WHERE record_version = 1 AND source_ip = '' AND user_agent = '' AND error_code = ''
   AND session_issuer = '' AND session_name = '';

-- Evidence by key and by address (§5.1.4), and by session (§6.4).
CREATE INDEX IF NOT EXISTS idx_agent_evidence_event_ws_key
    ON public.agent_evidence_event (workspace_id, access_key_id, event_time) WHERE access_key_id <> '';
CREATE INDEX IF NOT EXISTS idx_agent_evidence_event_ws_ip
    ON public.agent_evidence_event (workspace_id, source_ip, event_time) WHERE source_ip <> '';
CREATE INDEX IF NOT EXISTS idx_agent_evidence_event_ws_session
    ON public.agent_evidence_event (workspace_id, session_issuer, session_name, event_time) WHERE session_issuer <> '';

COMMENT ON COLUMN public.agent_evidence_event.record_version IS
    '2: body is the allowlisted evidence record and raw_hash is sha256 over it after redaction; 1: written before the contract.';

-- 271: mirrored verbatim from migrations/master/271_detections_every_principal.sql.
-- ============================================================================
-- 271: detections for every principal (SPEC-authsec-iga-backend §6.4, §6.5;
-- SecOps C4).
--
-- 1. agent_alert admits the C4 rules (R-*) and two subject labels: 'identity'
--    (an inventory identity with no AI label) and 'unresolved' (a principal
--    the inventory does not hold: an unknown access key, a principal of
--    another account, an anonymous caller, the root user). For 'unresolved'
--    identity_id is a stable id derived from the principal or key (no row
--    behind it; identity_id never had a foreign key, 150). The list keeps
--    every label an earlier migration admitted, 'possible_ai_workload'
--    (152) included: the CHECK is replaced whole (batch 3 integration).
-- 2. agent_alert carries the §6.5.4 payload as queryable columns: who (the
--    principal's type and ARN, the access key of the first cited event and
--    every key cited, the session, the source IP(s), the user agent), whether
--    the subject is AI-labelled, whether the cited evidence succeeded or was
--    attempted ('reported' for a GuardDuty finding), and the rule's coverage
--    state when the alert opened. access_key_ids is what grouping by
--    attacker key reads (GIN index).
-- 3. agent_alert_baseline admits the §6.4 kinds (first-seen action, resource,
--    destination, IP, network, user-agent family; per long-term key network,
--    family and first observation; other accounts reached; roles passed).
-- 4. agent_detect_state: the R-* rules' state per identity and key or
--    session (kind 'window'), and the workspace-wide chain (scope_id = the
--    nil uuid): credentials issued ('issued', key = the key id) and Cognito
--    sign-ups ('signup', key = the account). Rows expire (expires_at).
--
-- Expand only. Idempotent: safe to run again.
-- 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

ALTER TABLE public.agent_alert DROP CONSTRAINT IF EXISTS agent_alert_detection_check;
ALTER TABLE public.agent_alert DROP CONSTRAINT IF EXISTS agent_alert_detection_chk;
ALTER TABLE public.agent_alert ADD CONSTRAINT agent_alert_detection_chk
    CHECK (detection IN ('D1','D2','D3','D4','D5','D6','D7','D8','COV-01','USAGE-02','USAGE-03',
                         'R-REFUSED-SWEEP','R-LOG-SECRET-SEARCH','R-SECRET-SWEEP','R-COGNITO-CHAIN','R-ANON-S3',
                         'R-WRITE-DELETE','R-RHYTHM','R-FAST-PIVOT','R-KEY-NEW-PLACE','R-OFF-AWS-ROLE-CREDS',
                         'R-XACCOUNT','R-MODEL-THEN-ACT','R-INDICATOR','R-GUARDDUTY'));
ALTER TABLE public.agent_alert DROP CONSTRAINT IF EXISTS agent_alert_subject_label_check;
ALTER TABLE public.agent_alert DROP CONSTRAINT IF EXISTS agent_alert_subject_label_chk;
ALTER TABLE public.agent_alert ADD CONSTRAINT agent_alert_subject_label_chk
    CHECK (subject_label IN ('ai_workload', 'suggested_agent', 'agent', 'source', 'provider_key', 'identity', 'unresolved',
                             'possible_ai_workload'));

ALTER TABLE public.agent_alert
    ADD COLUMN IF NOT EXISTS subject_ai      boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS principal_type  text    NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS principal_arn   text    NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS access_key_id   text    NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS access_key_ids  text[]  NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS session_key     text    NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS source_ip       text    NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS source_ips      text[]  NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS user_agent      text    NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS evidence_result text    NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS coverage_state  text    NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS coverage_reason text    NOT NULL DEFAULT '';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'agent_alert_c4_payload_chk'
                      AND conrelid = 'public.agent_alert'::regclass) THEN
        ALTER TABLE public.agent_alert ADD CONSTRAINT agent_alert_c4_payload_chk CHECK (
            evidence_result IN ('', 'succeeded', 'attempted', 'reported')
            AND coverage_state IN ('', 'available', 'degraded', 'unavailable')
            AND length(principal_arn) <= 2048 AND length(access_key_id) <= 128 AND length(session_key) <= 2600
            AND length(source_ip) <= 512 AND length(user_agent) <= 512 AND length(coverage_reason) <= 1000
            AND cardinality(access_key_ids) <= 50 AND cardinality(source_ips) <= 50);
    END IF;
END $$;

-- Alerts opened before: AI-labelled subjects are the ones detections ran for.
UPDATE public.agent_alert SET subject_ai = true
 WHERE NOT subject_ai AND subject_label IN ('ai_workload', 'suggested_agent', 'agent');

CREATE INDEX IF NOT EXISTS idx_agent_alert_ws_access_key
    ON public.agent_alert (workspace_id, access_key_id) WHERE access_key_id <> '';
CREATE INDEX IF NOT EXISTS idx_agent_alert_access_key_ids
    ON public.agent_alert USING gin (access_key_ids);
CREATE INDEX IF NOT EXISTS idx_agent_alert_ws_session
    ON public.agent_alert (workspace_id, session_key) WHERE session_key <> '';

ALTER TABLE public.agent_alert_baseline DROP CONSTRAINT IF EXISTS agent_alert_baseline_kind_check;
ALTER TABLE public.agent_alert_baseline DROP CONSTRAINT IF EXISTS agent_alert_baseline_kind_chk;
ALTER TABLE public.agent_alert_baseline ADD CONSTRAINT agent_alert_baseline_kind_chk
    CHECK (kind IN ('model', 'role', 'ip', 'region', 'hourly', 'denied', 'observed',
                    'action', 'resource', 'dest', 'ip_any', 'net', 'ua', 'key_net', 'key_ua', 'key_observed',
                    'xacct', 'passrole'));

CREATE TABLE IF NOT EXISTS public.agent_detect_state (
    workspace_id uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    -- The identity (or the unresolved principal's derived id); the nil uuid
    -- for the workspace-wide chain.
    scope_id     uuid        NOT NULL,
    kind         text        NOT NULL CHECK (kind IN ('window', 'issued', 'signup')),
    key          text        NOT NULL CHECK (length(key) BETWEEN 1 AND 2600),
    state        jsonb       NOT NULL DEFAULT '{}'::jsonb CHECK (pg_column_size(state) <= 16384),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    PRIMARY KEY (workspace_id, scope_id, kind, key)
);
CREATE INDEX IF NOT EXISTS idx_agent_detect_state_expiry
    ON public.agent_detect_state (workspace_id, expires_at);

COMMENT ON TABLE public.agent_detect_state IS
    'Detection rule state: per identity and key or session (windows), and the workspace chain (credentials issued, Cognito sign-ups).';

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agent_detect_state');
    END IF;
END $$;

-- 272: mirrored verbatim from migrations/master/272_guardduty_indicators.sql.
-- ============================================================================
-- 272: GuardDuty findings and the indicator feed (SPEC-authsec-iga-backend
-- §6.5 R-GUARDDUTY, R-INDICATOR; SecOps C4).
--
-- 1. agent_guardduty_finding: one row per workspace and GuardDuty finding id,
--    from the event stream (EventBridge "GuardDuty Finding", source
--    aws.guardduty, through a separate rule). Typed fields only: id, type,
--    severity, the AWS-written title (redacted), the resource's access key,
--    principal, user name and type, the instance and its profile, the API
--    call, caller IP and ASN organisation. A later update of the finding
--    (GuardDuty re-sends it as it changes) updates the row. identity_id and
--    alert_id link it to the identity and the R-GUARDDUTY alert it raised.
-- 2. agent_indicator_feed: the R-INDICATOR list. Platform data, not a
--    workspace's (no workspace_id, no RLS): published attacker indicators
--    (user-agent substrings, IPs or CIDRs) with their source, publication date
--    and the age after which the list is stale (the rule then reads as
--    degraded). An operator adds or retires rows without a deploy. Seeded
--    with the ARTEX address the spec cites (§3, Datadog Security Labs
--    2026-11-09, Unit 42 2026-11-11).
--
-- Expand only. Idempotent: safe to run again.
-- 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.agent_guardduty_finding (
    id                   uuid          PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id         uuid          NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    connector_id         uuid,
    finding_id           text          NOT NULL CHECK (length(finding_id) BETWEEN 1 AND 128),
    finding_arn          text          NOT NULL DEFAULT '' CHECK (length(finding_arn) <= 512),
    finding_type         text          NOT NULL CHECK (length(finding_type) BETWEEN 1 AND 256),
    severity             numeric(4, 1) NOT NULL DEFAULT 0,
    severity_label       text          NOT NULL CHECK (severity_label IN ('high', 'medium', 'low')),
    title                text          NOT NULL DEFAULT '' CHECK (length(title) <= 300),
    account_id           text          NOT NULL DEFAULT '' CHECK (length(account_id) <= 32),
    region               text          NOT NULL DEFAULT '' CHECK (length(region) <= 64),
    resource_type        text          NOT NULL DEFAULT '' CHECK (length(resource_type) <= 64),
    access_key_id        text          NOT NULL DEFAULT '' CHECK (length(access_key_id) <= 128),
    principal_id         text          NOT NULL DEFAULT '' CHECK (length(principal_id) <= 256),
    user_name            text          NOT NULL DEFAULT '' CHECK (length(user_name) <= 256),
    user_type            text          NOT NULL DEFAULT '' CHECK (length(user_type) <= 64),
    instance_id          text          NOT NULL DEFAULT '' CHECK (length(instance_id) <= 64),
    instance_profile_arn text          NOT NULL DEFAULT '' CHECK (length(instance_profile_arn) <= 512),
    api                  text          NOT NULL DEFAULT '' CHECK (length(api) <= 128),
    api_service          text          NOT NULL DEFAULT '' CHECK (length(api_service) <= 128),
    remote_ip            text          NOT NULL DEFAULT '' CHECK (length(remote_ip) <= 64),
    remote_org           text          NOT NULL DEFAULT '' CHECK (length(remote_org) <= 200),
    finding_count        integer       NOT NULL DEFAULT 1,
    archived             boolean       NOT NULL DEFAULT false,
    aws_created_at       timestamptz,
    aws_updated_at       timestamptz   NOT NULL,
    first_seen           timestamptz,
    last_seen            timestamptz,
    identity_id          uuid,
    alert_id             uuid,
    received_at          timestamptz   NOT NULL DEFAULT now(),
    UNIQUE (workspace_id, id),
    UNIQUE (workspace_id, finding_id)
);
CREATE INDEX IF NOT EXISTS idx_agent_guardduty_finding_ws_updated
    ON public.agent_guardduty_finding (workspace_id, aws_updated_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_agent_guardduty_finding_ws_key
    ON public.agent_guardduty_finding (workspace_id, access_key_id) WHERE access_key_id <> '';

COMMENT ON TABLE public.agent_guardduty_finding IS
    'GuardDuty findings delivered by the event stream (typed fields only), linked to the identity and the R-GUARDDUTY alert.';

CREATE TABLE IF NOT EXISTS public.agent_indicator_feed (
    id           uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    kind         text        NOT NULL CHECK (kind IN ('user_agent', 'ip')),
    value        text        NOT NULL CHECK (length(value) BETWEEN 1 AND 256),
    source       text        NOT NULL DEFAULT '' CHECK (length(source) <= 300),
    published_at timestamptz NOT NULL,
    max_age_days integer     NOT NULL DEFAULT 30 CHECK (max_age_days BETWEEN 1 AND 3650),
    added_at     timestamptz NOT NULL DEFAULT now(),
    retired_at   timestamptz,
    UNIQUE (kind, value)
);

COMMENT ON TABLE public.agent_indicator_feed IS
    'Platform-wide R-INDICATOR feed (published attacker user agents and IPs); not workspace data.';

INSERT INTO public.agent_indicator_feed (kind, value, source, published_at, max_age_days)
VALUES ('ip', '103.54.154.40', 'ARTEX (Datadog Security Labs 2026-11-09; Unit 42 2026-11-11)', '2026-11-11T00:00:00Z', 90)
ON CONFLICT (kind, value) DO NOTHING;

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agent_guardduty_finding');
    END IF;
END $$;

-- secops a1-compat-inbox (280-284)
-- 280: agent_alert outcome 'not_recorded' (release compatibility, §5.0).

ALTER TABLE public.agent_alert DROP CONSTRAINT IF EXISTS agent_alert_outcome_check;
ALTER TABLE public.agent_alert ADD CONSTRAINT agent_alert_outcome_check
    CHECK (outcome IS NULL OR outcome IN ('true_positive', 'benign', 'false_positive', 'duplicate', 'not_recorded'));

ALTER TABLE public.agent_alert_transition DROP CONSTRAINT IF EXISTS agent_alert_transition_outcome_check;
ALTER TABLE public.agent_alert_transition ADD CONSTRAINT agent_alert_transition_outcome_check
    CHECK (outcome IS NULL OR outcome IN ('true_positive', 'benign', 'false_positive', 'duplicate', 'not_recorded'));

-- secops c5-cases (285-289)
-- 285_case_correlation.sql: join strength and matched indicators on case
-- membership; the system's reason on case links.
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

-- 286_case_suggested_links.sql: medium indicators become suggested links an
-- operator accepts or rejects.
CREATE TABLE IF NOT EXISTS public.agent_case_suggestion (
    id              uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id    uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    case_id         uuid        NOT NULL,
    alert_id        uuid        NOT NULL,
    strength        text        NOT NULL DEFAULT 'medium' CHECK (strength IN ('medium')),
    indicators      text[]      NOT NULL DEFAULT '{}',
    reason          text        NOT NULL CHECK (btrim(reason) <> '' AND char_length(reason) <= 2000),
    state           text        NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'accepted', 'rejected')),
    created_at      timestamptz NOT NULL DEFAULT now(),
    decided_by      uuid,
    decided_at      timestamptz,
    decision_reason text        NOT NULL DEFAULT '' CHECK (char_length(decision_reason) <= 1000),
    UNIQUE (workspace_id, id),
    -- A pair is suggested once: a rejected pair is never suggested again.
    UNIQUE (workspace_id, case_id, alert_id),
    CONSTRAINT agent_case_suggestion_decided_chk
        CHECK ((state = 'pending') = (decided_at IS NULL) AND (decided_at IS NULL) = (decided_by IS NULL)),
    FOREIGN KEY (workspace_id, case_id) REFERENCES public.agent_case (workspace_id, id) ON DELETE CASCADE,
    FOREIGN KEY (workspace_id, alert_id) REFERENCES public.agent_alert (workspace_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_agent_case_suggestion_case
    ON public.agent_case_suggestion (workspace_id, case_id, state);
CREATE INDEX IF NOT EXISTS idx_agent_case_suggestion_alert
    ON public.agent_case_suggestion (workspace_id, alert_id);

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agent_case_suggestion');
    END IF;
END $$;

-- ============================================================================
-- secops c7-stops (290-294)
-- ============================================================================

-- ============================================================================
-- 290: mirrored verbatim from migrations/master/290_containment_scoped_proof.sql.
-- ============================================================================
-- 290: stops with a scope and a proof per operation (SPEC-authsec-iga-backend
-- §7.1, §7.3; SecOps C7).
--
-- 1. agent_containment carries the proof of its scope:
--    - proof_cutoff_at / proof_skew_ms: the time after which an event counts
--      for or against the stop (contained_at plus the connector's measured
--      evidence skew, at least the propagation grace), fixed when the stop is
--      contained (DECISION C7-1). NULL for stops contained before 290: they
--      keep contained_at plus the grace.
--    - proof_window_from: a key stop's read-back window start (the cutoff,
--      moved past a re-application after the key was found Active again).
--    - proof_window_ends_at: when a stop no evidence has proven is declared
--      inconclusive (token_expiry_at for sessions_before, a day otherwise).
--    - proof_basis: how it was proven (a refusal in the stop's scope naming
--      the stop's own policy, of an action that succeeded before --
--      a key read-back with no
--      success signed by the key, or an active probe).
--    - proof_evidence_ids: the evidence the proof cites (CloudTrail event ids
--      of agent_evidence_event; readback:/coverage:/probe: references).
-- 2. Rollback of an identity stop is verified by a permitted call that
--    succeeds after release: rollback_state ('' when not applicable,
--    pending, verified, inconclusive, failed), its evidence and when it was
--    decided.
-- 3. A stop started from an alert or a case records it (origin_alert_id,
--    origin_case_id): a same-workspace reference that is cleared, never
--    cascaded, when the alert or case is purged.
--
-- Expand only. Idempotent: safe to run again. No new table (agent_containment
-- is already under row-level security).
-- 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

ALTER TABLE public.agent_containment
    ADD COLUMN IF NOT EXISTS proof_cutoff_at       timestamptz,
    ADD COLUMN IF NOT EXISTS proof_skew_ms         bigint,
    ADD COLUMN IF NOT EXISTS proof_window_from     timestamptz,
    ADD COLUMN IF NOT EXISTS proof_window_ends_at  timestamptz,
    ADD COLUMN IF NOT EXISTS proof_basis           text   NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS proof_evidence_ids    text[] NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS rollback_state        text   NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS rollback_evidence_ids text[] NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS rollback_decided_at   timestamptz,
    ADD COLUMN IF NOT EXISTS origin_alert_id       uuid,
    ADD COLUMN IF NOT EXISTS origin_case_id        uuid;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'agent_containment_scoped_proof_chk'
                      AND conrelid = 'public.agent_containment'::regclass) THEN
        ALTER TABLE public.agent_containment ADD CONSTRAINT agent_containment_scoped_proof_chk CHECK (
            proof_basis IN ('', 'refusal_named_policy',
                            'readback_no_success', 'probe')
            AND rollback_state IN ('', 'pending', 'verified', 'inconclusive', 'failed')
            AND cardinality(proof_evidence_ids) <= 20 AND cardinality(rollback_evidence_ids) <= 20
            AND (proof_skew_ms IS NULL OR proof_skew_ms >= 0));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'agent_containment_origin_alert_fk'
                      AND conrelid = 'public.agent_containment'::regclass) THEN
        ALTER TABLE public.agent_containment ADD CONSTRAINT agent_containment_origin_alert_fk
            FOREIGN KEY (workspace_id, origin_alert_id) REFERENCES public.agent_alert (workspace_id, id)
            ON DELETE SET NULL (origin_alert_id);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'agent_containment_origin_case_fk'
                      AND conrelid = 'public.agent_containment'::regclass) THEN
        ALTER TABLE public.agent_containment ADD CONSTRAINT agent_containment_origin_case_fk
            FOREIGN KEY (workspace_id, origin_case_id) REFERENCES public.agent_case (workspace_id, id)
            ON DELETE SET NULL (origin_case_id);
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_agent_containment_origin_alert
    ON public.agent_containment (workspace_id, origin_alert_id) WHERE origin_alert_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_agent_containment_origin_case
    ON public.agent_containment (workspace_id, origin_case_id) WHERE origin_case_id IS NOT NULL;
-- The verify sink reads released identity stops whose rollback is pending.
CREATE INDEX IF NOT EXISTS idx_agent_containment_rollback_pending
    ON public.agent_containment (workspace_id, connector_id) WHERE rollback_state = 'pending';

COMMENT ON COLUMN public.agent_containment.proof_cutoff_at IS
    'contained_at plus the measured evidence skew (at least the propagation grace): events after it count for or against the stop (C7-1).';
COMMENT ON COLUMN public.agent_containment.proof_evidence_ids IS
    'The evidence the proof cites: CloudTrail event ids (agent_evidence_event.event_id), readback:/coverage:/probe: references.';

-- ============================================================================
-- secops b3-integration (295-299)
-- ============================================================================

-- ============================================================================
-- 295: mirrored verbatim from migrations/master/295_alert_suppression_detections.sql.
-- ============================================================================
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

-- ============================================================================
-- 296: mirrored verbatim from migrations/master/296_cognito_role_identity_key.sql.
-- ============================================================================
-- 296_cognito_role_identity_key.sql
--
-- cloud_cognito_identity_pool_role.identity_id (265) names the cloud identity
-- of the role an identity pool hands out, with no key: a row could name
-- another workspace's identity (SPEC-iga-phase2-graph.md §2.9;
-- tests/igagraph TestB9ForeignKeyCatalogGuard). A cloud_identity row is a
-- collection fact keyed per integration (035, cloud_identity_scope_key), so
-- the reference is (workspace_id, connector_id, identity_id) (B20), on the
-- connector that read the pool. The exposure scan links only an identity of
-- that connector; the readers already re-resolve a NULL link by role ARN
-- (services/exposure.go), so a role held by another integration still shows.
-- ON DELETE SET NULL (identity_id): a rescan that drops the identity leaves
-- the pool's role row, as 245 does for agent instances.
--
-- Rows exist only on SecOps lab and scratch databases (none in production):
-- a link to another integration's identity is cleared, then the key is added
-- VALID. Idempotent. 001_bootstrap.sql carries the same block at its end.

UPDATE public.cloud_cognito_identity_pool_role r
   SET identity_id = NULL
 WHERE r.identity_id IS NOT NULL
   AND NOT EXISTS (SELECT 1 FROM public.cloud_identity ci
                    WHERE ci.workspace_id = r.workspace_id AND ci.connector_id = r.connector_id
                      AND ci.id = r.identity_id);

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = 'public.cloud_cognito_identity_pool_role'::regclass
                      AND conname = 'cloud_cognito_identity_pool_role_identity_fkey') THEN
        ALTER TABLE public.cloud_cognito_identity_pool_role ADD CONSTRAINT cloud_cognito_identity_pool_role_identity_fkey
            FOREIGN KEY (workspace_id, connector_id, identity_id)
            REFERENCES public.cloud_identity (workspace_id, connector_id, id) ON DELETE SET NULL (identity_id);
    END IF;
END $$;

-- secops a4-console (300-304)
-- 300_iga_operations.sql: Idempotency-Key operations of the IGA console (§5.4 item 1).
CREATE TABLE IF NOT EXISTS public.iga_operation (
    workspace_id          uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    actor                 text        NOT NULL CHECK (length(actor) BETWEEN 1 AND 256),
    idempotency_key       text        NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 255),
    method                text        NOT NULL CHECK (method IN ('POST', 'PUT', 'PATCH', 'DELETE')),
    route                 text        NOT NULL CHECK (length(route) BETWEEN 1 AND 512),
    path                  text        NOT NULL CHECK (length(path) BETWEEN 1 AND 2048),
    action                text        NOT NULL DEFAULT '' CHECK (length(action) <= 128),
    request_hash          text        NOT NULL CHECK (request_hash LIKE 'sha256:%'),
    state                 text        NOT NULL CHECK (state IN ('in_progress', 'completed', 'failed')),
    attempts              integer     NOT NULL DEFAULT 1 CHECK (attempts >= 1),
    response_status       integer     CHECK (response_status IS NULL OR response_status BETWEEN 100 AND 599),
    response_content_type text        NOT NULL DEFAULT '' CHECK (length(response_content_type) <= 128),
    response_body         bytea       CHECK (response_body IS NULL OR octet_length(response_body) <= 1048576),
    result_kept           boolean     NOT NULL DEFAULT false,
    result_withheld       text        NOT NULL DEFAULT '' CHECK (result_withheld IN ('', 'too_large', 'secret')),
    created_at            timestamptz NOT NULL DEFAULT now(),
    started_at            timestamptz NOT NULL DEFAULT now(),
    completed_at          timestamptz,
    expires_at            timestamptz NOT NULL,
    CONSTRAINT iga_operation_pkey PRIMARY KEY (workspace_id, actor, idempotency_key),
    CONSTRAINT iga_operation_result_chk CHECK (NOT result_kept OR (state = 'completed' AND response_body IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS idx_iga_operation_expiry
    ON public.iga_operation (workspace_id, expires_at);

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.iga_operation');
    END IF;
END $$;

-- secops fix-leaked-key (310-314)
-- 310_leaked_key_workflow.sql: access-key workflows (SecOps review fix F1).
ALTER TABLE public.agent_remediation_step DROP CONSTRAINT IF EXISTS agent_remediation_step_state_check;
ALTER TABLE public.agent_remediation_step ADD CONSTRAINT agent_remediation_step_state_check
    CHECK (state IN ('pending', 'waiting', 'applied', 'skipped', 'failed', 'asked', 'held', 'in_flight', 'needs_attention'));

CREATE TABLE IF NOT EXISTS public.agent_leaked_key (
    id                    uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id          uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    connector_id          uuid        NOT NULL,
    access_key_id         text        NOT NULL CHECK (access_key_id ~ '^AKIA[A-Z0-9]{16}$'),
    identity_id           uuid,
    owner_arn             text        NOT NULL CHECK (owner_arn ~ '^arn:aws[a-z-]*:iam::[0-9]{12}:user/' AND length(owner_arn) <= 2048),
    origin_kind           text        NOT NULL CHECK (origin_kind IN ('alert', 'case', 'key')),
    origin_alert_id       uuid,
    origin_case_id        uuid,
    suspected_compromised boolean     NOT NULL DEFAULT true,
    state                 text        NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'closed')),
    remediation_id        uuid,
    reason                text        NOT NULL CHECK (btrim(reason) <> '' AND length(reason) <= 2000),
    created_by            uuid        NOT NULL,
    created_at            timestamptz NOT NULL DEFAULT now(),
    updated_at            timestamptz NOT NULL DEFAULT now(),
    closed_at             timestamptz,
    closed_reason         text        NOT NULL DEFAULT '' CHECK (length(closed_reason) <= 2000),
    CONSTRAINT agent_leaked_key_pkey PRIMARY KEY (id),
    CONSTRAINT agent_leaked_key_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT agent_leaked_key_connector_fkey FOREIGN KEY (workspace_id, connector_id)
        REFERENCES public.cloud_connector (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT agent_leaked_key_identity_fkey FOREIGN KEY (workspace_id, connector_id, identity_id)
        REFERENCES public.cloud_identity (workspace_id, connector_id, id) ON DELETE SET NULL (identity_id),
    CONSTRAINT agent_leaked_key_alert_fkey FOREIGN KEY (workspace_id, origin_alert_id)
        REFERENCES public.agent_alert (workspace_id, id) ON DELETE SET NULL (origin_alert_id),
    CONSTRAINT agent_leaked_key_case_fkey FOREIGN KEY (workspace_id, origin_case_id)
        REFERENCES public.agent_case (workspace_id, id) ON DELETE SET NULL (origin_case_id),
    CONSTRAINT agent_leaked_key_remediation_fkey FOREIGN KEY (workspace_id, remediation_id)
        REFERENCES public.agent_remediation (workspace_id, id) ON DELETE SET NULL (remediation_id),
    CONSTRAINT agent_leaked_key_origin_chk CHECK (origin_kind <> 'key' OR (origin_alert_id IS NULL AND origin_case_id IS NULL)),
    CONSTRAINT agent_leaked_key_closed_chk CHECK ((state = 'closed') = (closed_at IS NOT NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_leaked_key_open
    ON public.agent_leaked_key (workspace_id, access_key_id) WHERE state = 'open';
CREATE INDEX IF NOT EXISTS idx_agent_leaked_key_list
    ON public.agent_leaked_key (workspace_id, created_at DESC, id);
CREATE INDEX IF NOT EXISTS idx_agent_leaked_key_remediation
    ON public.agent_leaked_key (workspace_id, remediation_id) WHERE remediation_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS public.agent_leaked_key_stop (
    workspace_id   uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    leaked_key_id  uuid        NOT NULL,
    containment_id uuid        NOT NULL,
    kind           text        NOT NULL CHECK (kind IN ('key', 'sessions_before')),
    linked_by      uuid        NOT NULL,
    linked_at      timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT agent_leaked_key_stop_pkey PRIMARY KEY (workspace_id, leaked_key_id, containment_id),
    CONSTRAINT agent_leaked_key_stop_key_fkey FOREIGN KEY (workspace_id, leaked_key_id)
        REFERENCES public.agent_leaked_key (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT agent_leaked_key_stop_containment_fkey FOREIGN KEY (workspace_id, containment_id)
        REFERENCES public.agent_containment (workspace_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_agent_leaked_key_stop_containment
    ON public.agent_leaked_key_stop (workspace_id, containment_id);

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agent_leaked_key');
        PERFORM public.tenancy_enable_rls('public.agent_leaked_key_stop');
    END IF;
END $$;

COMMENT ON TABLE public.agent_leaked_key IS
    'Compromise recovery of one long-term access key (SecOps F1): scope, stops, blast radius, rotation, close. One open per key.';
COMMENT ON TABLE public.agent_leaked_key_stop IS
    'The C7 stops (key, sessions_before) a leaked-key workflow started or took over.';

-- ============================================================================
-- 335: mirrored verbatim from migrations/master/335_agent_automation_identity.sql.
-- ============================================================================
-- ============================================================================
-- 335: declared automation identities (PR #114 review §1.3, L2, AS-214).
--
-- A workspace declares, as data, that a principal pattern is its IaC,
-- secrets-sync or CI (GitHub Actions OIDC) identity. Detections then treat
-- that principal's normal automation as such (internal/agentruntime/detect/
-- automation.go):
--
--   iac           D3 lowered to low (d3_effect 'low') or quiet -- no alert,
--                 the hit counted here (d3_effect 'quiet')
--   secrets_sync  R-SECRET-SWEEP at its normal cadence is quiet
--   ci_oidc       R-FAST-PIVOT for its GitHub Actions OIDC sessions ignores
--                 network changes (hosted runners)
--
-- Declaring loosens detection: it is requested through pending_change
-- (kind 'agent_automation.declare') and a second person holding
-- governance:approve applies it (tier 3, never break-glass); the row exists
-- only once applied. Ending one tightens (tier 1). hit_count / last_hit_at
-- count the quiet hits, so what a declaration silenced stays visible.
--
-- principal_pattern is a glob ("*" = any run) over the role or user ARN that
-- must name a literal account: arn:aws:iam::<12 digits>:...
--
-- Also: agent_detect_state admits kind 'cognito_id' (R-COGNITO-CHAIN's
-- identity first sightings, L2-6).
--
-- Expand only. Idempotent: safe to run again.
-- 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.agent_automation_identity (
    id                 uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id       uuid        NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    kind               text        NOT NULL CHECK (kind IN ('iac', 'secrets_sync', 'ci_oidc')),
    principal_pattern  text        NOT NULL CHECK (principal_pattern ~ '^arn:aws[a-z-]*:iam::[0-9]{12}:' AND length(principal_pattern) <= 512),
    user_agent_product text        NOT NULL DEFAULT '' CHECK (length(user_agent_product) <= 64),
    oidc_provider      text        NOT NULL DEFAULT '' CHECK (length(oidc_provider) <= 256),
    d3_effect          text        NOT NULL DEFAULT '' CHECK (d3_effect IN ('', 'low', 'quiet')),
    reason             text        NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
    state              text        NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'ended')),
    pending_change_id  uuid,
    requested_by       uuid        NOT NULL,
    approved_by        uuid        NOT NULL,
    created_at         timestamptz NOT NULL DEFAULT now(),
    ended_by           uuid,
    ended_at           timestamptz,
    end_reason         text        NOT NULL DEFAULT '' CHECK (length(end_reason) <= 1000),
    hit_count          bigint      NOT NULL DEFAULT 0 CHECK (hit_count >= 0),
    last_hit_at        timestamptz,
    CONSTRAINT agent_automation_identity_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT agent_automation_identity_sod_chk CHECK (approved_by <> requested_by),
    CONSTRAINT agent_automation_identity_effect_chk CHECK ((kind = 'iac') = (d3_effect <> '')),
    CONSTRAINT agent_automation_identity_ended_chk CHECK ((state = 'ended') = (ended_at IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS idx_agent_automation_identity_ws
    ON public.agent_automation_identity (workspace_id, created_at DESC, id DESC);
-- One declaration in force per scope.
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_automation_identity_active
    ON public.agent_automation_identity (workspace_id, kind, principal_pattern, user_agent_product, oidc_provider)
    WHERE state = 'active';

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agent_automation_identity');
    END IF;
END $$;

ALTER TABLE public.agent_detect_state DROP CONSTRAINT IF EXISTS agent_detect_state_kind_check;
ALTER TABLE public.agent_detect_state ADD CONSTRAINT agent_detect_state_kind_check
    CHECK (kind IN ('window', 'issued', 'signup', 'cognito_id'));

-- ============================================================================
-- 336: mirrored verbatim from migrations/master/336_alert_scoped_suppression_cap.sql.
-- ============================================================================
-- ============================================================================
-- 336: scoped alert suppressions and the cap for every rule (PR #114 review
-- §1.3, L2, AS-214).
--
-- agent_alert_suppression (166) named one identity. A suppression may now
-- instead name a SCOPE (identity_id NULL): a principal pattern (glob over the
-- role or user ARN), optionally narrowed by a session-name pattern, a
-- user-agent product and an OIDC provider. The two forms are exclusive: an
-- identity suppression has no scope fields, a scoped one has no identity.
-- That keeps a previous backend (rollback window) from widening a scoped
-- row: it matches suppressions by identity_id only, so it never matches a
-- scoped one.
--
-- Every detection may be suppressed with a scope, including the ones that
-- record a harmful outcome that succeeded (D1-D4, D7, R-SECRET-SWEEP,
-- R-XACCOUNT, R-MODEL-THEN-ACT, R-COGNITO-CHAIN); for those the service
-- requires a literal-account principal pattern plus one narrowing, a second
-- person (never break-glass) and at most 30 days. hit_count / last_hit_at
-- count the hits a suppression kept from delivery; the alerts are still
-- stored with suppressed_by set.
--
-- agent_alert gains:
--   over_cap_count  findings past the daily cap counted on this alert (the
--                   cap now applies to every rule: "N more")
--   automation      the automation the first cited record names (context)
--   automation_id   the automation declaration that lowered this alert
--
-- Expand only (a NOT NULL dropped, columns and indexes added, CHECKs that
-- hold for every existing row). Idempotent: safe to run again.
-- 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

ALTER TABLE public.agent_alert_suppression ALTER COLUMN identity_id DROP NOT NULL;
ALTER TABLE public.agent_alert_suppression
    ADD COLUMN IF NOT EXISTS principal_pattern    text        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS session_name_pattern text        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS user_agent_product   text        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS oidc_provider        text        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS hit_count            bigint      NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS last_hit_at          timestamptz;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.agent_alert_suppression'::regclass
                      AND conname = 'agent_alert_suppression_scope_chk') THEN
        ALTER TABLE public.agent_alert_suppression ADD CONSTRAINT agent_alert_suppression_scope_chk CHECK (
            (identity_id IS NOT NULL AND principal_pattern = '' AND session_name_pattern = ''
                 AND user_agent_product = '' AND oidc_provider = '')
            OR (identity_id IS NULL AND principal_pattern LIKE 'arn:%' AND instance_digest = ''));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.agent_alert_suppression'::regclass
                      AND conname = 'agent_alert_suppression_scope_len_chk') THEN
        ALTER TABLE public.agent_alert_suppression ADD CONSTRAINT agent_alert_suppression_scope_len_chk CHECK (
            length(principal_pattern) <= 512 AND length(session_name_pattern) <= 256
            AND length(user_agent_product) <= 64 AND length(oidc_provider) <= 256 AND hit_count >= 0);
    END IF;
END $$;

-- One request waiting and one suppression in force per scope.
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_alert_suppression_scope_proposed
    ON public.agent_alert_suppression (workspace_id, detection, principal_pattern, session_name_pattern, user_agent_product, oidc_provider)
    WHERE state = 'proposed' AND identity_id IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_alert_suppression_scope_active
    ON public.agent_alert_suppression (workspace_id, detection, principal_pattern, session_name_pattern, user_agent_product, oidc_provider)
    WHERE state = 'active' AND identity_id IS NULL;
-- The sink's lookup: the workspace's suppressions in force.
CREATE INDEX IF NOT EXISTS idx_agent_alert_suppression_active_ws
    ON public.agent_alert_suppression (workspace_id, ends_at) WHERE state = 'active';

ALTER TABLE public.agent_alert
    ADD COLUMN IF NOT EXISTS over_cap_count integer NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS automation     text    NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS automation_id  uuid;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.agent_alert'::regclass
                      AND conname = 'agent_alert_noise_chk') THEN
        ALTER TABLE public.agent_alert ADD CONSTRAINT agent_alert_noise_chk
            CHECK (over_cap_count >= 0 AND length(automation) <= 64);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.agent_alert'::regclass
                      AND conname = 'agent_alert_automation_id_fkey') THEN
        ALTER TABLE public.agent_alert ADD CONSTRAINT agent_alert_automation_id_fkey
            FOREIGN KEY (workspace_id, automation_id) REFERENCES public.agent_automation_identity (workspace_id, id);
    END IF;
END $$;
CREATE INDEX IF NOT EXISTS idx_agent_alert_automation_id
    ON public.agent_alert (workspace_id, automation_id) WHERE automation_id IS NOT NULL;


-- ============================================================================
-- PR #114 review fixes, L3 (340-344): no repeat on an unknown outcome.
-- 340: mirrored verbatim from migrations/master/340_operation_outcome_unknown.sql.
-- ============================================================================
-- 340_operation_outcome_unknown.sql
--
-- PR #114 review fixes, L3 (SPEC-authsec-iga-backend.md §5.4 item 1; review
-- §1.5): write recovery never runs a request again when its outcome is
-- unknown. iga_operation gains the state 'outcome_unknown' (a 5xx, a panic,
-- 408 or the server's deadline, a refusal after an external write started, an
-- operation found in_progress past its window, or an answer that could not be
-- recorded) and outcome_reason, why. A repeat under the key answers 409
-- operation_outcome_unknown (services/iga_operations.go, DECISION L3-1).
--
-- Expand only (the state CHECK is widened, a defaulted column is added);
-- idempotent. 001_bootstrap.sql carries the same block at its end.

ALTER TABLE public.iga_operation ADD COLUMN IF NOT EXISTS outcome_reason text NOT NULL DEFAULT '';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = 'public.iga_operation'::regclass
                      AND conname = 'iga_operation_outcome_reason_check') THEN
        ALTER TABLE public.iga_operation ADD CONSTRAINT iga_operation_outcome_reason_check
            CHECK (outcome_reason IN ('', 'server_error', 'panic', 'timeout', 'abandoned', 'finish_failed',
                                      'refused_after_external_write'));
    END IF;
END $$;

ALTER TABLE public.iga_operation DROP CONSTRAINT IF EXISTS iga_operation_state_check;
ALTER TABLE public.iga_operation ADD CONSTRAINT iga_operation_state_check
    CHECK (state IN ('in_progress', 'completed', 'failed', 'outcome_unknown'));

-- ============================================================================
-- 341: mirrored verbatim from migrations/master/341_remediation_in_flight.sql.
-- ============================================================================
-- 341_remediation_in_flight.sql
--
-- PR #114 review fixes, L3 (review §1.5; SPEC-authsec-iga-backend.md §5.4.1,
-- §7.2): a fix never repeats an AWS write whose outcome is unknown.
--
-- agent_remediation_step:
--   state 'in_flight'        the write's intent is recorded and the call may
--                            have been sent; a later run never sends it again
--                            blindly: it reconciles by reading AWS first
--   state 'needs_attention'  the reconcile could not decide (or found a new
--                            access key nobody received); nothing is written
--                            again until a person applies the fix again
--   intent       jsonb       what the write is about to do: op, target,
--                            expected end state, attempt, start time, the
--                            idempotency token sent with it (rotate_secret's
--                            ClientRequestToken, the handover's), the keys
--                            before a rotation and the new key's id once
--                            created (never a secret)
--   in_flight_at timestamptz when the step went in_flight
--   attempts     integer     how many writes were sent for the step
--   reconcile    jsonb       the last reconcile: result, observed, at
-- agent_remediation: state 'needs_attention' (an open remediation).
--
-- Expand only (CHECKs widened, defaulted columns added, the open-remediation
-- unique index rebuilt over one more state, which no row has yet);
-- idempotent. 001_bootstrap.sql carries the same block at its end.

ALTER TABLE public.agent_remediation_step ADD COLUMN IF NOT EXISTS intent jsonb NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE public.agent_remediation_step ADD COLUMN IF NOT EXISTS in_flight_at timestamptz;
ALTER TABLE public.agent_remediation_step ADD COLUMN IF NOT EXISTS attempts integer NOT NULL DEFAULT 0;
ALTER TABLE public.agent_remediation_step ADD COLUMN IF NOT EXISTS reconcile jsonb NOT NULL DEFAULT '{}'::jsonb;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.agent_remediation_step'::regclass
                      AND conname = 'agent_remediation_step_intent_chk') THEN
        ALTER TABLE public.agent_remediation_step ADD CONSTRAINT agent_remediation_step_intent_chk
            CHECK (jsonb_typeof(intent) = 'object' AND jsonb_typeof(reconcile) = 'object' AND attempts >= 0);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.agent_remediation_step'::regclass
                      AND conname = 'agent_remediation_step_in_flight_chk') THEN
        ALTER TABLE public.agent_remediation_step ADD CONSTRAINT agent_remediation_step_in_flight_chk
            CHECK (state <> 'in_flight' OR in_flight_at IS NOT NULL);
    END IF;
END $$;

ALTER TABLE public.agent_remediation_step DROP CONSTRAINT IF EXISTS agent_remediation_step_state_check;
ALTER TABLE public.agent_remediation_step ADD CONSTRAINT agent_remediation_step_state_check
    CHECK (state IN ('pending', 'waiting', 'applied', 'skipped', 'failed', 'asked', 'in_flight', 'needs_attention'));

ALTER TABLE public.agent_remediation DROP CONSTRAINT IF EXISTS agent_remediation_state_check;
ALTER TABLE public.agent_remediation ADD CONSTRAINT agent_remediation_state_check
    CHECK (state IN ('draft', 'prepared', 'awaiting_approval', 'applying', 'applied', 'proven',
                     'failed', 'pr_open', 'pr_merged', 'pr_closed', 'cancelled', 'needs_attention'));

-- A remediation that needs attention is still open: no second one of its kind
-- for the target.
DROP INDEX IF EXISTS public.uq_agent_remediation_open;
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_remediation_open
    ON public.agent_remediation (workspace_id, kind, target_ref)
    WHERE state IN ('draft', 'prepared', 'awaiting_approval', 'applying', 'pr_open', 'pr_closed', 'needs_attention');

-- The worker's resume: a step left in_flight is reconciled by the sweep.
CREATE INDEX IF NOT EXISTS idx_agent_remediation_step_in_flight
    ON public.agent_remediation_step (workspace_id, remediation_id) WHERE state = 'in_flight';

-- ============================================================================
-- 342: mirrored verbatim from migrations/master/342_containment_in_flight.sql.
-- ============================================================================
-- 342_containment_in_flight.sql
--
-- PR #114 review fixes, L3 (review §1.5 and §5 "the containment job's own
-- re-apply after a crash"): a containment step's AWS write is never sent again
-- blindly after an unknown outcome.
--
-- agent_containment_step:
--   in_flight_at timestamptz  set (with intent) BEFORE the step's write is
--                             sent; cleared when the write's answer is
--                             recorded. A step found with it set is
--                             reconciled by reading AWS before anything else.
--   intent       jsonb        kind, target, expected end state, attempt
--   attempts     integer      how many writes were sent for the step
--   reconcile    jsonb        the last reconcile: result, detail, at
-- agent_containment:
--   needs_attention_at timestamptz  a step's outcome could not be decided:
--                                   the job writes nothing more; a person
--                                   releases it (or contains again)
--   attention          jsonb        which step, what was read, the ask
--
-- Expand only (defaulted and nullable columns); idempotent. 001_bootstrap.sql
-- carries the same block at its end.

ALTER TABLE public.agent_containment_step ADD COLUMN IF NOT EXISTS in_flight_at timestamptz;
ALTER TABLE public.agent_containment_step ADD COLUMN IF NOT EXISTS intent jsonb NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE public.agent_containment_step ADD COLUMN IF NOT EXISTS attempts integer NOT NULL DEFAULT 0;
ALTER TABLE public.agent_containment_step ADD COLUMN IF NOT EXISTS reconcile jsonb NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE public.agent_containment ADD COLUMN IF NOT EXISTS needs_attention_at timestamptz;
ALTER TABLE public.agent_containment ADD COLUMN IF NOT EXISTS attention jsonb NOT NULL DEFAULT '{}'::jsonb;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.agent_containment_step'::regclass
                      AND conname = 'agent_containment_step_intent_chk') THEN
        ALTER TABLE public.agent_containment_step ADD CONSTRAINT agent_containment_step_intent_chk
            CHECK (jsonb_typeof(intent) = 'object' AND jsonb_typeof(reconcile) = 'object' AND attempts >= 0);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.agent_containment'::regclass
                      AND conname = 'agent_containment_attention_chk') THEN
        ALTER TABLE public.agent_containment ADD CONSTRAINT agent_containment_attention_chk
            CHECK (jsonb_typeof(attention) = 'object');
    END IF;
END $$;

-- ============================================================================
-- 343: mirrored verbatim from migrations/master/343_remediation_step_state_union.sql.
-- ============================================================================
-- 343_remediation_step_state_union.sql
--
-- The next-PR merge of SecOps F1 (310) with L3 (341): agent_remediation_step
-- states are the union of both. 310 admits 'held' (a rotation's old-key
-- deactivation and deletion wait for an explicit action, DECISION F1-1) and
-- 'in_flight'; 341 rebuilt the CHECK without 'held' (it was written beside
-- 310, not on top of it). On a fresh install 341 runs after 310, so this
-- re-establishes the union after 341: pending, waiting, applied, skipped,
-- failed, asked (230), held (310), in_flight (310, 341), needs_attention
-- (341). A database upgraded from staging (341 already applied) gets 310
-- (which admits needs_attention too) and then this file; the end state is
-- the same.
--
-- Expand only (the CHECK widened); idempotent. 001_bootstrap.sql carries the
-- same block after 342's.

ALTER TABLE public.agent_remediation_step DROP CONSTRAINT IF EXISTS agent_remediation_step_state_check;
ALTER TABLE public.agent_remediation_step ADD CONSTRAINT agent_remediation_step_state_check
    CHECK (state IN ('pending', 'waiting', 'applied', 'skipped', 'failed', 'asked', 'held', 'in_flight', 'needs_attention'));

-- secops l4-case-close (345-349)
-- 345_case_revision.sql: agent_case.revision, bumped on every update of the row (PR #114 review, the case close rule).
ALTER TABLE public.agent_case ADD COLUMN IF NOT EXISTS revision bigint NOT NULL DEFAULT 1;
ALTER TABLE public.agent_case DROP CONSTRAINT IF EXISTS agent_case_revision_chk;
ALTER TABLE public.agent_case ADD CONSTRAINT agent_case_revision_chk CHECK (revision >= 1);

CREATE OR REPLACE FUNCTION public.agent_case_bump_revision() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  NEW.revision := OLD.revision + 1;
  RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS agent_case_revision_bump ON public.agent_case;
CREATE TRIGGER agent_case_revision_bump BEFORE UPDATE ON public.agent_case
  FOR EACH ROW EXECUTE FUNCTION public.agent_case_bump_revision();

-- 346_ask_withdrawn_notice.sql: the outbox delivers ask withdrawal notices (subject_kind agent_ask_withdrawn).
DO $$
DECLARE
    def  text;
    vals text[];
BEGIN
    IF to_regclass('public.iga_gov_notification') IS NULL THEN
        RETURN;
    END IF;
    SELECT pg_get_constraintdef(c.oid) INTO def FROM pg_constraint c
     WHERE c.conrelid = 'public.iga_gov_notification'::regclass AND c.conname = 'iga_gov_notification_subject_kind_check';
    IF def IS NULL OR def ~ '''agent_ask_withdrawn''' THEN
        RETURN;
    END IF;
    SELECT array_agg(m.v[1] ORDER BY m.n) INTO vals
      FROM regexp_matches(def, '''([a-z_]+)''', 'g') WITH ORDINALITY AS m(v, n);
    vals := COALESCE(vals, ARRAY[]::text[]) || ARRAY['agent_ask_withdrawn'];
    ALTER TABLE public.iga_gov_notification DROP CONSTRAINT iga_gov_notification_subject_kind_check;
    EXECUTE format('ALTER TABLE public.iga_gov_notification ADD CONSTRAINT iga_gov_notification_subject_kind_check CHECK (subject_kind IN (%s))',
        (SELECT string_agg(quote_literal(v), ', ' ORDER BY n) FROM unnest(vals) WITH ORDINALITY AS u(v, n)));
END $$;

-- ============================================================================
-- secops next-detection (350-354)
-- ============================================================================

-- 350_agent_indicator_entry.sql
--
-- SecOps next-detection N1 (PR #114 review §2 "R-INDICATOR has no write
-- route"; SPEC-authsec-iga-backend §6.5.3: "stored as data and updated without
-- a deploy").
--
-- agent_indicator_feed (272) is PLATFORM data (no workspace_id, no RLS) and
-- AuthSec has no platform realm yet (ADR-0001 §4.4: platform operations are
-- unavailable to tenants until it exists), so no workspace token may write it.
-- This table is each workspace's own R-INDICATOR entries, added to the
-- platform feed when its detections run (never replacing or silencing a
-- platform entry: quieting is a suppression's job):
--   kind        'ip' (an address or CIDR) or 'user_agent' (a substring)
--   source      where the indicator comes from (a report, a case), required
--   expires_at  every entry ends (at most 365 days after it was added)
--   retired_at  set when it was expired early, by a second person
--               (pending_change kind 'agent_indicator.expire', tier 3)
-- At most one live (not retired) entry per workspace, kind and value.
--
-- Expand only. Idempotent: safe to run again. 001_bootstrap.sql carries the
-- same block at its end.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.agent_indicator_entry (
    id           uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id uuid        NOT NULL,
    kind         text        NOT NULL CHECK (kind IN ('user_agent', 'ip')),
    value        text        NOT NULL CHECK (length(value) BETWEEN 1 AND 256),
    source       text        NOT NULL CHECK (length(source) BETWEEN 1 AND 300),
    added_by     uuid        NOT NULL,
    added_at     timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    retired_at   timestamptz,
    retired_by   uuid,
    retire_reason text       NOT NULL DEFAULT '' CHECK (length(retire_reason) <= 2000),
    CONSTRAINT agent_indicator_entry_pkey PRIMARY KEY (id),
    CONSTRAINT agent_indicator_entry_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT agent_indicator_entry_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT agent_indicator_entry_expiry_chk CHECK (expires_at > added_at AND expires_at <= added_at + interval '366 days')
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_indicator_entry_live
    ON public.agent_indicator_entry (workspace_id, kind, lower(value)) WHERE retired_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_agent_indicator_entry_ws_expiry
    ON public.agent_indicator_entry (workspace_id, expires_at);

COMMENT ON TABLE public.agent_indicator_entry IS
    'A workspace''s own R-INDICATOR entries (IPs/CIDRs, user-agent substrings) with source and expiry; added to the platform feed (agent_indicator_feed) for that workspace only.';

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agent_indicator_entry');
    END IF;
END $$;

-- secops next-coverage (355-359)
-- 355: mirrored verbatim from migrations/master/355_evidence_canonical_hash.sql.
-- ============================================================================
-- 355: evidence records hashed over canonical JSON (SecOps N2, PR #114 review
-- §2; SPEC-authsec-iga-backend §5.1, §8 "Redacted export").
--
-- record_version 3: body is the allowlisted evidence record in canonical JSON
-- (agentruntime.CanonicalJSON: keys sorted, compact, defined escaping) and
-- raw_hash is sha256 over exactly those bytes, so a body read back from jsonb
-- (which reorders keys) or exported re-hashes to raw_hash after
-- canonicalisation. Version 2 rows keep their hash over Go's encoding of the
-- record and stay verifiable; version 1 rows are unchanged.
--
-- Expand only: the typed-columns check (270) is replaced by the same check
-- admitting version 3. No row changes.
-- ============================================================================

ALTER TABLE public.agent_evidence_event DROP CONSTRAINT IF EXISTS agent_evidence_event_typed_len_chk;
ALTER TABLE public.agent_evidence_event ADD CONSTRAINT agent_evidence_event_typed_len_chk CHECK (
    record_version IN (1, 2, 3)
    AND length(access_key_id) <= 128 AND length(session_issuer) <= 2048 AND length(session_name) <= 512
    AND length(source_ip) <= 512 AND length(user_agent) <= 512 AND length(error_code) <= 256);

COMMENT ON COLUMN public.agent_evidence_event.record_version IS
    '3: body is the allowlisted evidence record in canonical JSON and raw_hash is sha256 over it after redaction; 2: the same record hashed over its Go encoding; 1: written before the contract.';

-- secops next-correlation (360-364)
-- 360_case_alert_outcome_at_join.sql (N3-2): the alert's outcome when it joined its case.
ALTER TABLE public.agent_case_alert ADD COLUMN IF NOT EXISTS outcome_class text;
ALTER TABLE public.agent_case_alert DROP CONSTRAINT IF EXISTS agent_case_alert_outcome_class_chk;
ALTER TABLE public.agent_case_alert ADD CONSTRAINT agent_case_alert_outcome_class_chk
    CHECK (outcome_class IS NULL OR outcome_class IN ('success', 'attempt', 'signal'));
