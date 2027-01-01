-- ============================================================================
-- 581: Google Cloud audit logs (services/agent_ingest_gcp.go). The evidence
-- store and its heartbeats admit the provider and its path. An ingest row can
-- name the Google service account whose signed token it accepts.
--
-- Expand only: wider CHECKs and one column with a default; no row changes, and
-- a previous backend reads and writes the 'azure_diag' rows as before.
-- Idempotent. 001_bootstrap.sql carries the same block at its end.
-- The evidence table can be large: its checks are added NOT VALID here, and 582
-- validates them in a transaction of its own, which doesn't block writes.
-- ============================================================================

ALTER TABLE public.agent_evidence_event DROP CONSTRAINT IF EXISTS agent_evidence_event_provider_check;
ALTER TABLE public.agent_evidence_event ADD CONSTRAINT agent_evidence_event_provider_check
    CHECK (provider IN ('aws', 'azure', 'gcp', 'k8s', 'gateway')) NOT VALID;
ALTER TABLE public.agent_evidence_event DROP CONSTRAINT IF EXISTS agent_evidence_event_source_check;
ALTER TABLE public.agent_evidence_event ADD CONSTRAINT agent_evidence_event_source_check
    CHECK (source IN ('aws_stream', 'cloudtrail_poll', 'trail_backfill', 'azure_diag', 'gcp_pubsub', 'k8s_audit', 'gateway', 'other')) NOT VALID;
ALTER TABLE public.source_heartbeat DROP CONSTRAINT IF EXISTS source_heartbeat_source_kind_check;
ALTER TABLE public.source_heartbeat ADD CONSTRAINT source_heartbeat_source_kind_check
    CHECK (source_kind IN ('aws_stream', 'cloudtrail_poll', 'trail_backfill', 'azure_diag', 'gcp_pubsub', 'k8s_audit',
                           'gateway', 'other', 'aws_guardduty'));
ALTER TABLE public.agent_ingest_secret DROP CONSTRAINT IF EXISTS agent_ingest_secret_kind_check;
ALTER TABLE public.agent_ingest_secret ADD CONSTRAINT agent_ingest_secret_kind_check
    CHECK (kind IN ('azure_diag', 'gcp_pubsub'));
-- gcp_pubsub: the service account a push is signed for. secret_hash is then the
-- hash of the audience and this address, not of a secret.
ALTER TABLE public.agent_ingest_secret ADD COLUMN IF NOT EXISTS push_account text NOT NULL DEFAULT '';
