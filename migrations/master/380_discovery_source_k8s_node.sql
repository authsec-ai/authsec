-- 380_discovery_source_k8s_node.sql
--
-- The k8s_node discovery source kind: the iga-agent's node-process DaemonSet
-- (iga-agent 0.7.0, nodeProcess.enabled) reports each AI agent PROCESS that
-- agent-detector sees running on a node, in a pod or on the node itself.
--
-- Its own kind rather than k8s_webhook because the two would otherwise
-- collide on discovered_agents (workspace_id, source, fingerprint) and in
-- MarkAbsent: a node report would replace a deployed agent's metadata, and
-- the webhook's resync manifest (which never lists a node's processes) would
-- retire every node sighting in the namespaces it swept.
--
-- Widens the two kind CHECKs only. No table, no column, no data change.
-- Idempotent: DROP ... IF EXISTS then ADD.

ALTER TABLE public.discovery_sources DROP CONSTRAINT IF EXISTS discovery_sources_kind_chk;
ALTER TABLE public.discovery_sources ADD CONSTRAINT discovery_sources_kind_chk CHECK (
    kind IN ('k8s_webhook', 'aws', 'azure', 'gcp', 'vm_sensor', 'repo_scan', 'k8s_node'));

ALTER TABLE public.discovered_agents DROP CONSTRAINT IF EXISTS discovered_agents_source_chk;
ALTER TABLE public.discovered_agents ADD CONSTRAINT discovered_agents_source_chk CHECK (
    source IN ('k8s_webhook', 'aws', 'azure', 'gcp', 'vm_sensor', 'repo_scan', 'k8s_node'));
