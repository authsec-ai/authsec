-- 577_discovery_source_salesforce.sql
--
-- The salesforce discovery source kind: a Salesforce org whose Agentforce
-- agents are listed over its API (services/salesforce_discovery.go).
--
-- Widens the two kind CHECKs only. No table, no column, no data change.
-- Idempotent: DROP ... IF EXISTS then ADD.

ALTER TABLE public.discovery_sources DROP CONSTRAINT IF EXISTS discovery_sources_kind_chk;
ALTER TABLE public.discovery_sources ADD CONSTRAINT discovery_sources_kind_chk CHECK (
    kind IN ('k8s_webhook', 'aws', 'azure', 'gcp', 'vm_sensor', 'repo_scan', 'k8s_node', 'salesforce'));

ALTER TABLE public.discovered_agents DROP CONSTRAINT IF EXISTS discovered_agents_source_chk;
ALTER TABLE public.discovered_agents ADD CONSTRAINT discovered_agents_source_chk CHECK (
    source IN ('k8s_webhook', 'aws', 'azure', 'gcp', 'vm_sensor', 'repo_scan', 'k8s_node', 'salesforce'));
