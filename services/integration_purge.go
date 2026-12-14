package services

// PURGE of a removed AWS integration (AS-231; requirement 3 of "AuthSec
// follows the account", 2026-12-14): delete every last bit of what was
// collected from or derived from the account, the cloud_connector row
// included, so the Integrations page can no longer show it and re-onboarding
// the account creates a fresh connector with no old data.
//
// DECISION PD-1: one workspace transaction. Either everything of the
// integration is deleted or nothing is; a failed purge leaves the integration
// removed-not-purged and the same purge can be run again.
//
// DECISION PD-2: the Vault secrets of the integration (its discovery,
// enforcement and remediation ExternalIds) are deleted BEFORE the transaction,
// read from the rows that name them. A Vault failure refuses the purge
// (502 secret_delete_failed) with nothing deleted in the database, so the
// rows that name the secrets survive to retry with; a Vault delete is
// idempotent, so a retry after a database failure deletes nothing twice.
//
// DECISION PD-3: only audit_events keeps the record (append-only, hash
// chained): the route writes one audit row with the connector id, the account
// id, the actor and the per-table counts. iga_gov_event rows that name the
// integration are REDACTED to {"purged": true, "connector_id": ...}
// (migration 425); the purge's own governance entry carries the connector id
// and the counts, never the account id.
//
// DECISION PD-4: the workspace's graph revisions stay (gap-free,
// iga_publication): a revision the integration's runs published keeps its
// number and loses its run (migration 426).
//
// DECISION PD-5: what belongs to the account and to another integration
// alike stays, minus the account's part: a case holding another
// integration's alerts keeps its notes and those alerts (this integration's
// alerts, their evidence pins and asks go); an agent with another source
// keeps that source (this integration's aliases go); a graph object another
// source still supports keeps that support.
//
// DECISION PD-6: workspace aggregates that cannot be split by account stay:
// iga_gov_metrics_hourly, operator activity, metric_value history snapshots,
// and exports already produced (they expire on their own).

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/igagraph"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/internal/vault"
	"github.com/authsec-ai/authsec/models"
)

// IntegrationCodeSecretDeleteFailed answers a purge refused because a Vault
// secret of the integration could not be deleted (nothing was deleted).
const IntegrationCodeSecretDeleteFailed = "secret_delete_failed"

// connectorPurgeFlag opens the append-only guards of migration 425 for this
// transaction only.
const connectorPurgeFlag = `SET LOCAL authsec.connector_purge = 'on'`

// IntegrationPurge is what one purge did, per table.
type IntegrationPurge struct {
	ConnectorID uuid.UUID `json:"connector_id"`
	AccountID   string    `json:"account_id"`
	PurgedAt    time.Time `json:"purged_at"`
	// Deleted counts the rows deleted, per table (cascaded rows are counted
	// under the table the purge deleted them from when it deletes them first).
	Deleted map[string]int64 `json:"deleted"`
	// Redacted counts rows kept with the account's data removed: governance
	// log entries, graph revisions, history days, settings.
	Redacted map[string]int64 `json:"redacted"`
	// Kept is empty: nothing of the account is kept. KeptWhy says what holds
	// the record that the purge happened.
	Kept    map[string]int64  `json:"kept"`
	KeptWhy map[string]string `json:"kept_why"`
	// SecretsDeleted counts the Vault secrets deleted.
	SecretsDeleted int `json:"secrets_deleted"`
	// Archive is the archive the purge ran first.
	Archive *IntegrationArchive `json:"archive"`
}

// purgeSecretPaths lists the Vault paths of the integration's secrets, path
// -> kind (integration_secret_deletion's kinds): its discovery ExternalId
// (the connector's auth_ref and the account's discovery path, when the
// removal could not delete it), its enforcement and remediation ExternalIds,
// and every deletion the removal still owes for it. An account-keyed path is
// left alone while another live connector of the same account uses it.
func purgeSecretPaths(tx *gorm.DB, ws, id uuid.UUID, account string) (map[string]string, error) {
	var refs []struct {
		Path string
		Kind string
	}
	if err := tx.Raw(`SELECT auth_ref AS path, ? AS kind FROM cloud_connector WHERE workspace_id = ? AND id = ? AND auth_ref <> ''
	                  UNION SELECT auth_ref, ? FROM cloud_enforcement_binding WHERE workspace_id = ? AND connector_id = ? AND auth_ref <> ''
	                  UNION SELECT auth_ref, ? FROM cloud_remediation_binding WHERE workspace_id = ? AND connector_id = ? AND auth_ref <> ''`,
		secretKindDiscovery, ws, id, secretKindEnforcement, ws, id, secretKindRemediation, ws, id).Scan(&refs).Error; err != nil {
		return nil, err
	}
	// The removal's owed deletions (track R, migration 420): a path its
	// worker has not destroyed yet is destroyed here, before the purge.
	if ok, err := agentCaseTableExists(tx, "integration_secret_deletion"); err != nil {
		return nil, err
	} else if ok {
		var owed []struct {
			Path string
			Kind string
		}
		if err := tx.Raw(`SELECT secret_path AS path, kind FROM integration_secret_deletion
		                  WHERE workspace_id = ? AND connector_id = ? AND done_at IS NULL`, ws, id).Scan(&owed).Error; err != nil {
			return nil, err
		}
		refs = append(refs, owed...)
	}
	var shared int64
	if err := tx.Raw(`SELECT count(*) FROM cloud_connector WHERE workspace_id = ? AND provider = ? AND scope_id = ? AND id <> ? AND status <> ?`,
		ws, models.CloudProviderAWS, account, id, models.CloudConnectorRevoked).Scan(&shared).Error; err != nil {
		return nil, err
	}
	accountPaths := map[string]string{
		awsExternalIDPath(ws, account):         secretKindDiscovery,
		EnforcementExternalIDPath(ws, account): secretKindEnforcement,
		RemediationExternalIDPath(ws, account): secretKindRemediation,
	}
	for p, k := range accountPaths {
		refs = append(refs, struct {
			Path string
			Kind string
		}{p, k})
	}
	out := map[string]string{}
	for _, r := range refs {
		if r.Path == "" {
			continue
		}
		if _, ok := out[r.Path]; ok {
			continue
		}
		if _, ok := accountPaths[r.Path]; ok && shared > 0 {
			continue
		}
		out[r.Path] = r.Kind
	}
	return out, nil
}

// PurgeAWSIntegration deletes every last bit of a removed AWS connector's
// data (the header above). confirm must be the account id; actor is the
// person purging (nil for an automation client); secrets deletes the
// integration's Vault secrets first (nil: no Vault, nothing to delete).
func PurgeAWSIntegration(ctx context.Context, db *gorm.DB, ws, id uuid.UUID, actor *uuid.UUID, confirm string, secrets SecretDeleter) (*IntegrationPurge, error) {
	graph, err := graphSchemaFor(db) // TENANT-EXEMPT: Postgres catalog only (to_regclass), no workspace rows.
	if err != nil {
		return nil, err
	}
	out := &IntegrationPurge{ConnectorID: id, Deleted: map[string]int64{}, Redacted: map[string]int64{},
		Kept: map[string]int64{}, KeptWhy: map[string]string{
			"audit_events": "The audit log keeps the record that the integration was removed and purged (connector id, account id, actor, counts); it is append-only and hash-chained.",
		}}

	// PD-2: the secrets first, from the rows that name them.
	var paths map[string]string
	if err := tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
		c, err := loadRemovedAWSConnector(tx, ws, id)
		if err != nil {
			return err
		}
		if strings.TrimSpace(confirm) != c.ScopeID {
			return govErr(http.StatusBadRequest, IntegrationCodeConfirmMismatch,
				"Type the integration's AWS account id to confirm the purge.", map[string]any{"field": "confirm"})
		}
		paths, err = purgeSecretPaths(tx, ws, id, c.ScopeID)
		return err
	}); err != nil {
		return nil, err
	}
	if secrets != nil {
		sorted := make([]string, 0, len(paths))
		for p := range paths {
			sorted = append(sorted, p)
		}
		sort.Strings(sorted)
		for i, p := range sorted {
			// Destroyed (every version and the metadata) when the client can;
			// DeleteSecret alone is a soft delete on KV v2. Destroying a
			// secret the removal already destroyed is not an error.
			del := secrets.DeleteSecret
			if d, ok := secrets.(vault.SecretDestroyer); ok {
				del = d.DestroySecret
			}
			if err := del(p); err != nil {
				log.Printf("[integration] purge of connector %s: deleting a Vault secret failed: %v", id, err)
				// What is still in the vault stays owed to the removal
				// worker's retry (integration_secret_deletion), whether or not
				// the purge is tried again.
				owed := map[string]string{}
				for _, q := range sorted[i:] {
					owed[q] = paths[q]
				}
				if rerr := tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
					if ok, err := agentCaseTableExists(tx, "integration_secret_deletion"); err != nil || !ok {
						return err
					}
					return recordSecretDeletions(tx, ws, id, owed)
				}); rerr != nil {
					log.Printf("[integration] purge of connector %s: recording the owed secret deletions failed: %v", id, rerr)
				}
				return nil, govErr(http.StatusBadGateway, IntegrationCodeSecretDeleteFailed,
					"A secret of the integration could not be deleted from the vault; nothing was purged. Try again.", nil)
			}
			out.SecretsDeleted++
		}
	}

	err = tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
		c, err := loadRemovedAWSConnector(tx, ws, id)
		if err != nil {
			return err
		}
		if strings.TrimSpace(confirm) != c.ScopeID {
			return govErr(http.StatusBadRequest, IntegrationCodeConfirmMismatch,
				"Type the integration's AWS account id to confirm the purge.", map[string]any{"field": "confirm"})
		}
		out.AccountID = c.ScopeID
		if err := tx.Exec(connectorPurgeFlag).Error; err != nil {
			return err
		}
		// The full archive first: whatever it closes is closed by the same
		// rules as a removal before it is deleted.
		archive := &IntegrationArchive{ConnectorID: id, CasesLeftOpen: []IntegrationCaseLeftOpen{}}
		if _, err := archiveAWSIntegrationTx(tx, ws, id, c, actor, graph, archive); err != nil {
			return fmt.Errorf("archive: %w", err)
		}
		out.Archive = archive
		if err := purgeIntegrationTx(tx, ws, id, c.ScopeID, graph, out); err != nil {
			return err
		}
		out.PurgedAt = time.Now().UTC()
		kind, by := models.GovActorSystem, "integration_purge"
		if actor != nil {
			kind, by = models.GovActorUser, actor.String()
		}
		// PD-3: the connector id and counts only.
		return appendGovEvent(tx, ws, GovEventIntegrationPurged, kind, by, govEventRefs{}, map[string]any{
			"connector_id": id, "deleted": out.Deleted, "redacted": out.Redacted, "secrets_deleted": out.SecretsDeleted,
		})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// purgeSet is what the purge reads before it deletes anything: the
// integration's rows and the records that hang off them, by id.
type purgeSet struct {
	p     map[string]any
	ids   []uuid.UUID
	plan  *purgeAgentPlan
	dagts []uuid.UUID
}

func (s *purgeSet) collect(tx *gorm.DB, key, sql string) error {
	var got []uuid.UUID
	if err := tx.Raw(sql, s.p).Scan(&got).Error; err != nil {
		return fmt.Errorf("collect %s: %w", key, err)
	}
	s.p[key] = uuidArrayParam(got)
	s.ids = append(s.ids, got...)
	return nil
}

// mentions is igagraph.MentionsSQL bound to the purge's parameters.
func mentions(text string) string { return igagraph.MentionsSQL(text) }

// purgeIntegrationTx deletes the integration's rows on tx, in an order that
// respects every key. Every statement is bound to the workspace (@ws, which
// tx's RLS enforces too).
func purgeIntegrationTx(tx *gorm.DB, ws, id uuid.UUID, account string, graph bool, out *IntegrationPurge) error {
	s := &purgeSet{p: map[string]any{"ws": ws, "conn": id, "acct": account, "arn": ":" + account + ":", "qacct": `"` + account + `"`}}
	collects := []struct{ key, sql string }{
		{"alerts", `SELECT id FROM agent_alert WHERE workspace_id = @ws AND connector_id = @conn`},
		{"identities", `SELECT id FROM cloud_identity WHERE workspace_id = @ws AND connector_id = @conn
		                UNION SELECT identity_id FROM agent_alert WHERE workspace_id = @ws AND connector_id = @conn AND identity_id IS NOT NULL`},
		// A case is wholly the integration's when every alert in it is.
		{"cases", `SELECT c.id FROM agent_case c WHERE c.workspace_id = @ws
		           AND EXISTS (SELECT 1 FROM agent_case_alert ca JOIN agent_alert a ON a.workspace_id = ca.workspace_id AND a.id = ca.alert_id
		                        WHERE ca.workspace_id = c.workspace_id AND ca.case_id = c.id AND a.connector_id = @conn)
		           AND NOT EXISTS (SELECT 1 FROM agent_case_alert ca JOIN agent_alert a ON a.workspace_id = ca.workspace_id AND a.id = ca.alert_id
		                            WHERE ca.workspace_id = c.workspace_id AND ca.case_id = c.id AND a.connector_id IS DISTINCT FROM @conn)`},
		{"containments", `SELECT id FROM agent_containment WHERE workspace_id = @ws AND connector_id = @conn`},
		{"leaked", `SELECT id FROM agent_leaked_key WHERE workspace_id = @ws AND connector_id = @conn`},
		{"remediations", `SELECT id FROM agent_remediation WHERE workspace_id = @ws
		                  AND (connector_id = @conn OR case_id = ANY(CAST(@cases AS uuid[])) OR position(@arn in target_ref) > 0)`},
		{"exposures", `SELECT id FROM exposure WHERE workspace_id = @ws AND connector_id = @conn`},
		{"findings", `SELECT id FROM agent_finding WHERE workspace_id = @ws AND connector_id = @conn`},
		{"suggestions", `SELECT id FROM agent_suggestion WHERE workspace_id = @ws AND connector_id = @conn`},
		{"overrides", `SELECT id FROM agent_label_override WHERE workspace_id = @ws AND connector_id = @conn`},
		{"bindings", `SELECT id FROM cloud_enforcement_binding WHERE workspace_id = @ws AND connector_id = @conn
		              UNION SELECT id FROM cloud_remediation_binding WHERE workspace_id = @ws AND connector_id = @conn`},
		{"capstates", `SELECT id FROM agent_capability_state WHERE workspace_id = @ws
		               AND (connector_id = @conn OR (scope_kind = 'account' AND estate_scope = @acct))`},
		{"dagents", `SELECT id FROM discovered_agents WHERE workspace_id = @ws AND source = 'aws' AND metadata->>'connector_id' = CAST(@conn AS text)`},
	}
	for _, c := range collects {
		if err := s.collect(tx, c.key, c.sql); err != nil {
			return err
		}
	}
	var keys []string
	if err := tx.Raw(`SELECT k FROM (SELECT access_key_id AS k FROM agent_leaked_key WHERE workspace_id = @ws AND connector_id = @conn
	                    UNION SELECT unnest(access_key_ids) FROM agent_alert WHERE workspace_id = @ws AND connector_id = @conn
	                    UNION SELECT access_key_id FROM agent_alert WHERE workspace_id = @ws AND connector_id = @conn) x WHERE k <> ''`, s.p).
		Scan(&keys).Error; err != nil {
		return fmt.Errorf("collect keys: %w", err)
	}
	s.p["keys"] = pq.Array(keys)
	// The policy documents its collection read (content-addressed per
	// workspace: deleted once nothing else names them).
	var docs []string
	if err := tx.Raw(`SELECT o.document_hash FROM cloud_resource_policy_observation o
	                   JOIN cloud_scan_run r ON r.workspace_id = o.workspace_id AND r.id = o.scan_run_id
	                  WHERE o.workspace_id = @ws AND r.connector_id = @conn AND o.document_hash IS NOT NULL
	                  UNION SELECT document_hash FROM cloud_policy WHERE workspace_id = @ws AND connector_id = @conn AND document_hash IS NOT NULL`, s.p).
		Scan(&docs).Error; err != nil {
		return fmt.Errorf("collect documents: %w", err)
	}
	s.p["docs"] = pq.Array(docs)
	plan, err := planAgentPurge(tx, ws, id, account)
	if err != nil {
		return fmt.Errorf("plan agents: %w", err)
	}
	s.plan = plan
	s.ids = append(s.ids, plan.Only...)
	s.p["agents"] = uuidArrayParam(plan.Only)
	s.p["ids"] = idTextArray(id, s.ids)
	// Asks about any of it.
	if err := s.collect(tx, "asks", `SELECT id FROM agent_ask WHERE workspace_id = @ws
	     AND (agent_id = ANY(CAST(@agents AS uuid[])) OR case_id = ANY(CAST(@cases AS uuid[]))
	          OR about_id = ANY(CAST(@ids AS text[])) OR (about_kind = 'key' AND about_id = ANY(CAST(@keys AS text[])))
	          OR `+mentions(`dedupe_key || ' ' || context::text`)+`)`); err != nil {
		return err
	}
	var dagents []uuid.UUID
	if err := tx.Raw(`SELECT unnest(CAST(@dagents AS uuid[]))`, s.p).Scan(&dagents).Error; err != nil {
		return err
	}

	// The graph and governance (the IGA side names its own tables).
	if graph {
		res, err := igagraph.PurgeConnector(tx, ws, igagraph.PurgeInput{ConnectorID: id, AccountID: account,
			Agents: plan.Only, DiscoveredAgents: dagents})
		if err != nil {
			return err
		}
		addCounts(out.Deleted, res.Deleted)
		addCounts(out.Redacted, res.Redacted)
		s.ids = append(s.ids, res.IDs...)
	}
	s.p["ids"] = idTextArray(id, s.ids)

	count := func(table string, n int64) {
		if n > 0 {
			out.Deleted[table] += n
		}
	}
	run := func(steps []purgeStep) error {
		for _, st := range steps {
			res := tx.Exec(st.sql, s.p)
			if res.Error != nil {
				return fmt.Errorf("purge %s: %w", st.table, res.Error)
			}
			if strings.HasSuffix(st.table, "+redacted") {
				if res.RowsAffected > 0 {
					out.Redacted[strings.TrimSuffix(st.table, "+redacted")] += res.RowsAffected
				}
				continue
			}
			count(st.table, res.RowsAffected)
		}
		return nil
	}
	if err := run(secopsPurgeSteps); err != nil {
		return err
	}
	if err := applyAgentPurge(tx, ws, plan, func(table string, n int64) {
		if table == "agent_merged_into_cleared" {
			if n > 0 {
				out.Redacted["agent"] += n
			}
			return
		}
		count(table, n)
	}); err != nil {
		return fmt.Errorf("purge agents: %w", err)
	}
	if err := run(cloudPurgeSteps); err != nil {
		return err
	}
	if graph {
		del, red, err := igagraph.PurgeRecordsMentioning(tx, ws, id, account, s.ids)
		if err != nil {
			return err
		}
		addCounts(out.Deleted, del)
		addCounts(out.Redacted, red)
	}
	res := tx.Exec(`DELETE FROM cloud_connector WHERE workspace_id = @ws AND id = @conn`, s.p)
	if res.Error != nil {
		return fmt.Errorf("purge cloud_connector: %w", res.Error)
	}
	count("cloud_connector", res.RowsAffected)
	for k, v := range out.Deleted {
		if v == 0 {
			delete(out.Deleted, k)
		}
	}
	return nil
}

// purgeStep is one statement of the purge: table is the count's key (a
// "+redacted" suffix counts it as redacted), sql the statement with named
// parameters (purgeIntegrationTx).
type purgeStep struct {
	table string
	sql   string
}

// secopsPurgeSteps delete the agent-runtime records of the integration,
// children before parents. Asks, containments, fixes and leaked keys before
// cases and alerts; evidence pins before the evidence.
var secopsPurgeSteps = []purgeStep{
	// Evidence pins of the integration's alerts and events, in any case.
	{"agent_case_evidence", `DELETE FROM agent_case_evidence p WHERE p.workspace_id = @ws
	   AND (p.alert_id = ANY(CAST(@alerts AS uuid[])) OR p.case_id = ANY(CAST(@cases AS uuid[]))
	        OR EXISTS (SELECT 1 FROM agent_evidence_event e WHERE e.workspace_id = p.workspace_id AND e.connector_id = @conn
	                     AND e.source = p.source AND e.event_id = p.event_id))`},
	// Asks (events, with migration 425's flag, and external tickets cascade).
	{"agent_ask", `DELETE FROM agent_ask WHERE workspace_id = @ws AND id = ANY(CAST(@asks AS uuid[]))`},
	{"agent_ask_external", `DELETE FROM agent_ask_external WHERE workspace_id = @ws AND case_id = ANY(CAST(@cases AS uuid[]))`},
	{"agent_containment_release_request", `DELETE FROM agent_containment_release_request WHERE workspace_id = @ws
	   AND (containment_id = ANY(CAST(@containments AS uuid[])) OR case_id = ANY(CAST(@cases AS uuid[])))`},
	{"agent_containment_hold", `DELETE FROM agent_containment_hold WHERE workspace_id = @ws
	   AND (containment_id = ANY(CAST(@containments AS uuid[])) OR case_id = ANY(CAST(@cases AS uuid[])))`},
	{"agent_leaked_key_stop", `DELETE FROM agent_leaked_key_stop WHERE workspace_id = @ws
	   AND (leaked_key_id = ANY(CAST(@leaked AS uuid[])) OR containment_id = ANY(CAST(@containments AS uuid[])))`},
	{"agent_leaked_key", `DELETE FROM agent_leaked_key WHERE workspace_id = @ws AND id = ANY(CAST(@leaked AS uuid[]))`},
	{"agent_containment_step", `DELETE FROM agent_containment_step WHERE workspace_id = @ws AND containment_id = ANY(CAST(@containments AS uuid[]))`},
	{"agent_containment", `DELETE FROM agent_containment WHERE workspace_id = @ws AND id = ANY(CAST(@containments AS uuid[]))`},
	{"agent_remediation_step", `DELETE FROM agent_remediation_step WHERE workspace_id = @ws AND remediation_id = ANY(CAST(@remediations AS uuid[]))`},
	{"agent_remediation", `DELETE FROM agent_remediation WHERE workspace_id = @ws AND id = ANY(CAST(@remediations AS uuid[]))`},
	// Cases wholly the integration's (notes -- migration 425's flag --, links,
	// suggestions and holds cascade); a case with another integration's
	// alerts stays without this one's (PD-5).
	{"agent_case_note", `DELETE FROM agent_case_note WHERE workspace_id = @ws AND case_id = ANY(CAST(@cases AS uuid[]))`},
	{"agent_case_link", `DELETE FROM agent_case_link WHERE workspace_id = @ws
	   AND (case_id = ANY(CAST(@cases AS uuid[])) OR other_case_id = ANY(CAST(@cases AS uuid[])))`},
	{"agent_case_suggestion", `DELETE FROM agent_case_suggestion WHERE workspace_id = @ws
	   AND (alert_id = ANY(CAST(@alerts AS uuid[])) OR case_id = ANY(CAST(@cases AS uuid[])))`},
	{"agent_case_alert", `DELETE FROM agent_case_alert WHERE workspace_id = @ws
	   AND (alert_id = ANY(CAST(@alerts AS uuid[])) OR case_id = ANY(CAST(@cases AS uuid[])))`},
	{"agent_case", `DELETE FROM agent_case WHERE workspace_id = @ws AND id = ANY(CAST(@cases AS uuid[]))`},
	// Alerts and what hangs off them.
	{"agent_alert_transition", `DELETE FROM agent_alert_transition WHERE workspace_id = @ws AND alert_id = ANY(CAST(@alerts AS uuid[]))`},
	{"agent_alert_delivery", `DELETE FROM agent_alert_delivery WHERE workspace_id = @ws AND alert_id = ANY(CAST(@alerts AS uuid[]))`},
	{"agent_alert", `DELETE FROM agent_alert WHERE workspace_id = @ws AND id = ANY(CAST(@alerts AS uuid[]))`},
	// Detection state of its identities, keys and ARNs; suppressions and
	// declared automation scoped to it.
	{"agent_alert_baseline", `DELETE FROM agent_alert_baseline WHERE workspace_id = @ws AND identity_id = ANY(CAST(@identities AS uuid[]))`},
	{"agent_alert_event_seen", `DELETE FROM agent_alert_event_seen WHERE workspace_id = @ws AND identity_id = ANY(CAST(@identities AS uuid[]))`},
	{"agent_detect_state", `DELETE FROM agent_detect_state d WHERE d.workspace_id = @ws
	   AND (d.scope_id = ANY(CAST(@identities AS uuid[])) OR position(@arn in d.key) > 0
	        OR EXISTS (SELECT 1 FROM unnest(CAST(@keys AS text[])) k WHERE position(k in d.key) > 0))`},
	{"agent_alert_suppression", `DELETE FROM agent_alert_suppression WHERE workspace_id = @ws
	   AND (identity_id = ANY(CAST(@identities AS uuid[])) OR position(@arn in principal_pattern) > 0)`},
	{"agent_automation_identity", `DELETE FROM agent_automation_identity WHERE workspace_id = @ws AND position(@arn in principal_pattern) > 0`},
	// Runtime evidence, activity and their cursors.
	{"agent_evidence_event", `DELETE FROM agent_evidence_event WHERE workspace_id = @ws AND connector_id = @conn`},
	{"agent_activity_event", `DELETE FROM agent_activity_event WHERE workspace_id = @ws AND connector_id = @conn`},
	{"agent_activity_cursor", `DELETE FROM agent_activity_cursor WHERE workspace_id = @ws AND connector_id = @conn`},
	{"agent_dns_lookup", `DELETE FROM agent_dns_lookup WHERE workspace_id = @ws AND connector_id = @conn`},
	{"agent_flow_summary", `DELETE FROM agent_flow_summary WHERE workspace_id = @ws AND connector_id = @conn`},
	{"agent_guardduty_finding", `DELETE FROM agent_guardduty_finding WHERE workspace_id = @ws AND connector_id = @conn`},
	{"agent_event_seen", `DELETE FROM agent_event_seen WHERE workspace_id = @ws AND connector_id = @conn`},
	{"agent_live_event_seen", `DELETE FROM agent_live_event_seen WHERE workspace_id = @ws AND connector_id = @conn`},
	{"agent_trail_backfill", `DELETE FROM agent_trail_backfill WHERE workspace_id = @ws AND connector_id = @conn`},
	{"agent_capability_declaration", `DELETE FROM agent_capability_declaration WHERE workspace_id = @ws
	   AND capability_state_id = ANY(CAST(@capstates AS uuid[]))`},
	{"agent_capability_state", `DELETE FROM agent_capability_state WHERE workspace_id = @ws AND id = ANY(CAST(@capstates AS uuid[]))`},
	{"source_heartbeat", `DELETE FROM source_heartbeat WHERE workspace_id = @ws AND connector_id = @conn`},
	// Who decides for the account; hygiene findings about its keys.
	{"responder_group_scope", `DELETE FROM responder_group_scope WHERE workspace_id = @ws AND scope_kind = 'account' AND scope_ref = @acct`},
	{"agent_hygiene_finding", `DELETE FROM agent_hygiene_finding h WHERE h.workspace_id = @ws
	   AND (h.subject->>'connector_id' = CAST(@conn AS text) OR h.subject_key = ANY(CAST(@keys AS text[])) OR ` + igagraph.MentionsSQL(`h.subject::text`) + `)`},
	// The flow-log groups it named stay in the settings without it.
	{"agent_join_setting+redacted", `UPDATE agent_join_setting j
	   SET flow_log_groups = COALESCE((SELECT jsonb_agg(e) FROM jsonb_array_elements(j.flow_log_groups) e
	                                    WHERE e->>'connector_id' IS DISTINCT FROM CAST(@conn AS text)), '[]'::jsonb),
	       version = j.version + 1, updated_at = now()
	 WHERE j.workspace_id = @ws AND jsonb_typeof(j.flow_log_groups) = 'array'
	   AND EXISTS (SELECT 1 FROM jsonb_array_elements(j.flow_log_groups) e WHERE e->>'connector_id' = CAST(@conn AS text))`},
	// Findings, suggestions, exposures and label corrections.
	{"agent_suggestion", `DELETE FROM agent_suggestion WHERE workspace_id = @ws AND connector_id = @conn`},
	{"agent_finding", `DELETE FROM agent_finding WHERE workspace_id = @ws AND connector_id = @conn`},
	{"exposure", `DELETE FROM exposure WHERE workspace_id = @ws AND connector_id = @conn`},
	{"exposure_scan_state", `DELETE FROM exposure_scan_state WHERE workspace_id = @ws AND connector_id = @conn`},
	{"agent_label_override", `DELETE FROM agent_label_override WHERE workspace_id = @ws AND connector_id = @conn`},
	// Approvals waiting on any of it, and reviews due about it.
	{"pending_change", `DELETE FROM pending_change pc WHERE pc.workspace_id = @ws
	   AND (` + igagraph.MentionsSQL(`pc.target_ref || ' ' || pc.payload::text`) + `)`},
	{"agent_pending_change", `DELETE FROM agent_pending_change pc WHERE pc.workspace_id = @ws
	   AND (CAST(pc.subject_id AS text) = ANY(CAST(@ids AS text[])) OR ` + igagraph.MentionsSQL(`pc.payload::text`) + `)`},
	{"governance_review_overdue", `DELETE FROM governance_review_overdue WHERE workspace_id = @ws
	   AND CAST(item_id AS text) = ANY(CAST(@ids AS text[]))`},
	// Stream and binding records.
	{"agent_event_stream", `DELETE FROM agent_event_stream WHERE workspace_id = @ws AND connector_id = @conn`},
	{"agent_ingest_secret", `DELETE FROM agent_ingest_secret WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_enforcement_binding", `DELETE FROM cloud_enforcement_binding WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_remediation_binding", `DELETE FROM cloud_remediation_binding WHERE workspace_id = @ws AND connector_id = @conn`},
	// The removal's secret deletions (migration 420): every one is done by
	// now -- the purge destroyed what was still owed before this
	// transaction, or there is no vault (nothing to destroy).
	{"integration_secret_deletion", `DELETE FROM integration_secret_deletion WHERE workspace_id = @ws AND connector_id = @conn`},
}

// cloudPurgeSteps delete the collected model, children first, then the
// runs (nothing in the graph cites them any more), the schedule and the
// discovered-agent mirror rows.
var cloudPurgeSteps = []purgeStep{
	{"discovered_agent_events", `DELETE FROM discovered_agent_events WHERE workspace_id = @ws AND discovered_agent_id = ANY(CAST(@dagents AS uuid[]))`},
	{"discovered_agents", `DELETE FROM discovered_agents WHERE workspace_id = @ws AND id = ANY(CAST(@dagents AS uuid[]))`},
	{"cloud_resource_policy_observation", `DELETE FROM cloud_resource_policy_observation WHERE workspace_id = @ws
	   AND scan_run_id IN (SELECT id FROM cloud_scan_run WHERE workspace_id = @ws AND connector_id = @conn)`},
	{"cloud_resource_policy_coverage", `DELETE FROM cloud_resource_policy_coverage WHERE workspace_id = @ws AND connector_id = @conn`},
	// Content-addressed policy documents nothing names any more.
	{"cloud_policy_document", `DELETE FROM cloud_policy_document d WHERE d.workspace_id = @ws
	   AND NOT EXISTS (SELECT 1 FROM cloud_resource_policy_observation o WHERE o.workspace_id = d.workspace_id AND o.document_hash = d.document_hash)
	   AND d.document_hash = ANY(CAST(@docs AS text[]))
	   AND NOT EXISTS (SELECT 1 FROM cloud_policy p WHERE p.workspace_id = d.workspace_id AND p.connector_id <> @conn AND p.document_hash = d.document_hash)`},
	{"cloud_cognito_identity_pool_role", `DELETE FROM cloud_cognito_identity_pool_role WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_cognito_identity_pool", `DELETE FROM cloud_cognito_identity_pool WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_cognito_user_pool", `DELETE FROM cloud_cognito_user_pool WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_s3_public_access", `DELETE FROM cloud_s3_public_access WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_usage", `DELETE FROM cloud_usage WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_permission", `DELETE FROM cloud_permission WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_assume_edge", `DELETE FROM cloud_assume_edge WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_secret", `DELETE FROM cloud_secret WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_group_membership", `DELETE FROM cloud_group_membership WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_policy_attachment", `DELETE FROM cloud_policy_attachment WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_observation", `DELETE FROM cloud_observation WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_policy", `DELETE FROM cloud_policy WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_workload", `DELETE FROM cloud_workload WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_resource", `DELETE FROM cloud_resource WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_identity", `DELETE FROM cloud_identity WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_scan_checkpoint", `DELETE FROM cloud_scan_checkpoint WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_trail_cursor", `DELETE FROM cloud_trail_cursor WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_dns_cursor", `DELETE FROM cloud_dns_cursor WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_trail_seen_event", `DELETE FROM cloud_trail_seen_event WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_scan_schedule", `DELETE FROM cloud_scan_schedule WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_scan_run", `DELETE FROM cloud_scan_run WHERE workspace_id = @ws AND connector_id = @conn`},
}

// idTextArray is the connector id and ids as a text[] parameter (@ids).
func idTextArray(conn uuid.UUID, ids []uuid.UUID) any {
	out := make([]string, 0, len(ids)+1)
	out = append(out, conn.String())
	for _, id := range ids {
		out = append(out, id.String())
	}
	return pq.Array(out)
}

// uuidArrayParam is ids as a Postgres uuid[] parameter (empty, never NULL).
func uuidArrayParam(ids []uuid.UUID) any {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = id.String()
	}
	return pq.Array(out)
}

func addCounts(dst, src map[string]int64) {
	for k, v := range src {
		if v > 0 {
			dst[k] += v
		}
	}
}

// ErrIntegrationSecretDelete reports whether err is the purge's refusal for
// a Vault failure.
func ErrIntegrationSecretDelete(err error) bool {
	var ge *GovError
	return errors.As(err, &ge) && ge.Code == IntegrationCodeSecretDeleteFailed
}
