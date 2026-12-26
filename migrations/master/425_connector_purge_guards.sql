-- ============================================================================
-- 425_connector_purge_guards.sql
--
-- Purge deletes every last bit of a removed AWS integration (AS-231,
-- services/integration_purge.go). The append-only guards below refused that
-- for the integration's case notes, ask events, history snapshots and
-- activity; each now lets a DELETE through while the purge's own
-- transaction-local flag is on:
--
--     SET LOCAL authsec.connector_purge = 'on'
--
-- set only by PurgeAWSIntegration, inside the one workspace transaction that
-- deletes exactly the integration's rows (every statement bound to the
-- workspace and the connector). It is never set elsewhere, and SET LOCAL ends
-- with the transaction, as authsec.workspace_purge and
-- authsec.activity_retention do.
--
-- iga_gov_event stays append-only for DELETE. Under the same flag a row may
-- be REDACTED once: only its payload changes, and only to a purge marker
-- ({"purged": true, "connector_id": ...}); every other column and an already
-- redacted payload stay as they are, except that an event an AWS principal
-- caused (actor_kind aws) may lose that principal's ARN (actor_id '').
--
-- audit_events is NOT opened: it keeps the record that the removal and the
-- purge happened (CLAUDE.md rule 11).
--
-- Expand only. Idempotent: CREATE OR REPLACE of the guard functions; the
-- triggers are unchanged.
-- ============================================================================

CREATE OR REPLACE FUNCTION public.agent_case_note_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' AND (current_setting('authsec.workspace_purge', true) = 'on'
                           OR current_setting('authsec.connector_purge', true) = 'on') THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'agent_case_note is append-only';
END $$;

CREATE OR REPLACE FUNCTION public.agent_ask_event_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' AND (current_setting('authsec.workspace_purge', true) = 'on'
                           OR current_setting('authsec.connector_purge', true) = 'on') THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'agent_ask_event is append-only';
END $$;

CREATE OR REPLACE FUNCTION public.agent_activity_event_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' AND (current_setting('authsec.activity_retention', true) = 'on'
                             OR current_setting('authsec.workspace_purge', true) = 'on'
                             OR current_setting('authsec.connector_purge', true) = 'on') THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'agent_activity_event rows are append-only';
END;
$$;

CREATE OR REPLACE FUNCTION public.iga_snapshot_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF current_setting('authsec.snapshot_purge', true) = 'on'
           OR current_setting('authsec.workspace_purge', true) = 'on'
           OR current_setting('authsec.connector_purge', true) = 'on' THEN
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

CREATE OR REPLACE FUNCTION public.iga_gov_event_immutable() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
  IF TG_OP = 'DELETE' AND current_setting('authsec.workspace_purge', true) = 'on' THEN
    RETURN OLD;
  END IF;
  -- A connector purge redacts, once: the payload becomes the purge marker and
  -- nothing else changes.
  IF TG_OP = 'UPDATE' AND current_setting('authsec.connector_purge', true) = 'on'
     AND NEW.id = OLD.id AND NEW.workspace_id = OLD.workspace_id AND NEW.occurred_at = OLD.occurred_at
     AND NEW.event = OLD.event AND NEW.actor_kind = OLD.actor_kind
     AND (NEW.actor_id = OLD.actor_id OR (OLD.actor_kind = 'aws' AND NEW.actor_id = ''))
     AND NEW.policy_id IS NOT DISTINCT FROM OLD.policy_id AND NEW.version_id IS NOT DISTINCT FROM OLD.version_id
     AND NEW.deployment_id IS NOT DISTINCT FROM OLD.deployment_id AND NEW.finding_id IS NOT DISTINCT FROM OLD.finding_id
     AND COALESCE(OLD.payload->>'purged', '') <> 'true'
     AND NEW.payload->>'purged' = 'true'
     AND (NEW.payload - 'purged' - 'connector_id') = '{}'::jsonb THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'iga_gov_event is append-only';
END $$;
