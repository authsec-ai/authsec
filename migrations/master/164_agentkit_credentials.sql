-- 164_agentkit_credentials.sql
--
-- AuthSec Agent Kit credentials: an agent that a machine runs in an OpenShell
-- sandbox (authsec-cli run --sandbox openshell) gets short-lived AuthSec
-- access tokens for a resource server, under a standing grant an admin made
-- in the console. OpenShell holds the token and adds it only to requests to
-- that resource server; the agent sees a placeholder.
--
-- 1. agentkit_credential_grants: which agent (a recogniser id such as codex),
--    on which machine (a vm_sensor discovery source, or any machine of the
--    workspace), running as which machine account, acting as which claimed
--    agent client, may get a token for which resource server, with which
--    scopes, on behalf of which user, and for how long at most. Revoked,
--    never deleted.
-- 2. agentkit_credential_issuances: every token issued under a grant
--    (append-only), so revoking a grant revokes its live tokens.
-- 3. native_tokens.token_family gains 'agentkit' (the token's provenance; a
--    resource server validates it like any native token).
--
-- Expand only; idempotent. 001_bootstrap.sql carries the same objects.

DO $$
DECLARE
    c text;
BEGIN
    FOR c IN
        SELECT conname
          FROM pg_constraint
         WHERE conrelid = 'public.native_tokens'::regclass
           AND contype = 'c'
           AND pg_get_constraintdef(oid) LIKE '%token_family%'
    LOOP
        EXECUTE format('ALTER TABLE public.native_tokens DROP CONSTRAINT %I', c);
    END LOOP;
END $$;

ALTER TABLE public.native_tokens
    ADD CONSTRAINT native_tokens_token_family_check
    CHECK (token_family IN ('xaa', 'm2m', 'ciba', 'auth_code', 'agentkit'));

CREATE TABLE IF NOT EXISTS agentkit_credential_grants (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id        uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  -- The agent, as machines recognise it (codex, claude-code, ...).
  agent_id            text NOT NULL CHECK (agent_id ~ '^[a-z0-9][a-z0-9._-]{0,99}$'),
  -- One machine, or NULL for every machine of the workspace.
  discovery_source_id uuid,
  -- The claimed agent client the token names (act.client_id).
  client_id           uuid NOT NULL,
  resource_server_id  uuid NOT NULL,
  scopes              text[] NOT NULL CHECK (cardinality(scopes) BETWEEN 1 AND 50),
  -- The user the agent acts for (the token's sub).
  on_behalf_of        uuid NOT NULL REFERENCES users(id),
  -- The machine account the agent must run as: the machine's daemon hands
  -- tokens only to a caller running as this account (or root), so another
  -- account on a shared machine cannot act for on_behalf_of.
  local_user          text NOT NULL CHECK (local_user ~ '^[a-z_][a-z0-9_.-]{0,31}$'),
  max_ttl_seconds     integer NOT NULL CHECK (max_ttl_seconds BETWEEN 60 AND 3600),
  comment             text NOT NULL DEFAULT '' CHECK (length(comment) <= 500),
  created_by          uuid NOT NULL REFERENCES users(id),
  created_at          timestamptz NOT NULL DEFAULT now(),
  revoked_at          timestamptz,
  revoked_by          uuid REFERENCES users(id),
  UNIQUE (workspace_id, id),
  FOREIGN KEY (workspace_id, discovery_source_id) REFERENCES discovery_sources (workspace_id, id) ON DELETE CASCADE,
  -- The resource server is pinned to the grant's workspace; the agent
  -- client's home workspace is checked when the grant is made.
  FOREIGN KEY (resource_server_id, workspace_id) REFERENCES resource_servers (id, workspace_id) ON DELETE CASCADE,
  FOREIGN KEY (client_id) REFERENCES mcp_oauth_clients (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_agentkit_credential_grants_agent
  ON agentkit_credential_grants (workspace_id, agent_id) WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS agentkit_credential_issuances (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id        uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  grant_id            uuid NOT NULL,
  discovery_source_id uuid NOT NULL,
  -- The native token's jti (native_tokens.jti), never the token.
  jti                 uuid NOT NULL,
  sandbox             text NOT NULL DEFAULT '' CHECK (length(sandbox) <= 63),
  issued_at           timestamptz NOT NULL DEFAULT now(),
  expires_at          timestamptz NOT NULL,
  UNIQUE (workspace_id, id),
  UNIQUE (jti),
  FOREIGN KEY (workspace_id, grant_id) REFERENCES agentkit_credential_grants (workspace_id, id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id, discovery_source_id) REFERENCES discovery_sources (workspace_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_agentkit_credential_issuances_grant
  ON agentkit_credential_issuances (workspace_id, grant_id, expires_at);

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.agentkit_credential_grants');
        PERFORM public.tenancy_enable_rls('public.agentkit_credential_issuances');
    END IF;
END $$;
