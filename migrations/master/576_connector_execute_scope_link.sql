-- 576_connector_execute_scope_link.sql
--
-- Links each workspace's connector:execute scope (its Connector Broker) to the
-- connector:execute permission. The code that should have written the link when
-- the first connector was created failed without saying so, so no agent could
-- get a token for connector actions. The code is fixed with this migration;
-- this repairs the brokers that already exist.
--
-- It grants nothing by itself: an agent still needs a connector assignment.
-- Idempotent. Data only.

INSERT INTO public.oauth_scope_permissions (scope_id, permission_id)
SELECT s.id, p.id
  FROM public.oauth_scopes s
  JOIN public.resource_servers rs
    ON rs.id = s.resource_server_id AND rs.workspace_id = s.workspace_id
   AND rs.managed AND rs.application_type = 'connector_broker'
  JOIN public.permissions p
    ON p.workspace_id IS NULL AND p.resource = 'connector' AND p.action = 'execute'
 WHERE s.scope_string = 'connector:execute'
ON CONFLICT DO NOTHING;
