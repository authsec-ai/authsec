package services

// Removing an AWS integration closes everything pending about it,
// automatically, as the system, whoever removed it (a person or an
// automation client), and nothing keeps acting on the removed account
// (2026-12-14, finishing f717864d; migration 420). integration_lifecycle.go
// says what the archive is; this file is what it closes:
//
//   - every agent whose sources went away because their integrations were
//     removed retires silently (retireAgentsOfRemovedIntegrations); the
//     account's Agents-list mirror rows read gone;
//   - every open alert of the account resolves (outcome integration_removed,
//     excluded from metrics); every open case with its alerts closes when no
//     alert of a live integration is left in it (removal wins over anything
//     pending: DECISION PR-3), and leaves the account's alerts behind
//     otherwise (the case stays open for the other account's alerts);
//   - every live ask about the account's objects is withdrawn, whatever its
//     reason: its agents, alerts, the cases that closed, stops, fixes, keys
//     and its agents' held gateway calls (withdrawal notices only to those
//     the ask already reached, L4-7: DECISION PR-4);
//   - pending requests about them are withdrawn (release requests, pending
//     changes, agent pending changes); stops end (state ended), fixes are
//     cancelled, leaked-key responses close, in-flight writes recorded for
//     them are abandoned; queued backfills and scan runs are dropped, its
//     heartbeats go, its queued alert deliveries fail, its schedule is off;
//   - its Vault secrets are destroyed after the commit (discovery,
//     enforcement and remediation ExternalIds), and a failed delete is kept
//     in integration_secret_deletion and retried by the removal worker.
//
// Nothing in AWS is called. Every step is idempotent: a second removal (or
// the worker finishing a half-done one) closes nothing new. The removal
// worker (RunIntegrationRemovalWorker) finishes a removal whose archive did
// not commit (cloud_connector.archived_at NULL) and so closes, once, what an
// older removal left open on an existing database.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentcontain"
	"github.com/authsec-ai/authsec/internal/igagraph"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
	repositories "github.com/authsec-ai/authsec/repository"
)

// AgentAlertOutcomeIntegrationRemoved is the outcome of an alert the system
// resolved because its integration was removed (migration 420). Never a
// client's code; excluded from every outcome metric.
const AgentAlertOutcomeIntegrationRemoved = "integration_removed"

// OperationOutcomeIntegrationRemoved is the outcome_reason of a recorded
// write abandoned because its integration was removed.
const OperationOutcomeIntegrationRemoved = "integration_removed"

// Secret deletion kinds (integration_secret_deletion.kind).
const (
	secretKindDiscovery   = "discovery_external_id"
	secretKindEnforcement = "enforcement_external_id"
	secretKindRemediation = "remediation_external_id"
)

// GovEventContainmentEnded: a stop ended because its integration was
// removed (AuthSec can no longer act on it; nothing in AWS was called).
const GovEventContainmentEnded = "containment.ended"

func init() {
	GovEventVocabulary = append(GovEventVocabulary,
		GovEventKind{GovEventContainmentEnded, GovCatIntegration, "", "A stop ended because its AWS integration was removed: AuthSec can no longer act on it, and nothing in AWS was changed."})
}

// IntegrationClosed counts what one removal closed beyond the graph,
// findings, exposures and bindings (IntegrationArchive).
type IntegrationClosed struct {
	AgentMirrorsGone         int `json:"agent_mirrors_gone"`
	AgentInstancesEnded      int `json:"agent_instances_ended"`
	HygieneFindingsResolved  int `json:"hygiene_findings_resolved"`
	AlertsDetachedFromCases  int `json:"alerts_detached_from_cases"`
	AsksWithdrawn            int `json:"asks_withdrawn"`
	ContainmentsEnded        int `json:"containments_ended"`
	ReleaseRequestsWithdrawn int `json:"release_requests_withdrawn"`
	RemediationsCancelled    int `json:"remediations_cancelled"`
	RemediationStepsSkipped  int `json:"remediation_steps_skipped"`
	LeakedKeysClosed         int `json:"leaked_keys_closed"`
	PendingChangesWithdrawn  int `json:"pending_changes_withdrawn"`
	AgentChangesWithdrawn    int `json:"agent_changes_withdrawn"`
	OperationsAbandoned      int `json:"operations_abandoned"`
	BackfillsCancelled       int `json:"backfills_cancelled"`
	ScanRunsAbandoned        int `json:"scan_runs_abandoned"`
	HeartbeatsRemoved        int `json:"heartbeats_removed"`
	AlertDeliveriesCancelled int `json:"alert_deliveries_cancelled"`
	IngestSecretsRevoked     int `json:"ingest_secrets_revoked"`
	SecretsDestroyed         int `json:"secrets_destroyed"`
	SecretsPending           int `json:"secrets_pending"`
}

// integrationRemovedWhy is the reason recorded on what the removal of
// account closes.
func integrationRemovedWhy(account string) string {
	return fmt.Sprintf("%s: the AWS integration (account %s) was removed; AuthSec no longer watches or acts on the account.",
		IntegrationRemovedReason, account)
}

// archiveAgentMirrors marks the connector's Agents-list mirror rows
// (discovered_agents of source aws) gone, by a lifecycle event (no actor),
// as a pass that no longer sees them does (retireAWSAgents).
func archiveAgentMirrors(tx *gorm.DB, ws, id uuid.UUID, account string, now time.Time) (int, error) {
	var rows []struct{ Fingerprint string }
	if err := tx.Table("discovered_agents").Select("fingerprint").
		Where("workspace_id = ? AND source = ? AND metadata->>'connector_id' = ? AND runtime_status <> ?",
			ws, models.DiscoverySourceAWS, id.String(), models.RuntimeStatusGone).
		Scan(&rows).Error; err != nil {
		return 0, fmt.Errorf("read mirrored agents: %w", err)
	}
	repo := repositories.NewDiscoveryRepository(tx)
	for _, r := range rows {
		if _, err := repo.ApplyLifecycleEvent(&models.DiscoveredAgentEvent{
			WorkspaceID:   ws,
			Source:        models.DiscoverySourceAWS,
			Fingerprint:   r.Fingerprint,
			Event:         models.AgentEventAbsent,
			RuntimeStatus: models.RuntimeStatusGone,
			Reason:        "its AWS integration (account " + account + ") was removed",
			Channel:       "integration_removal",
			ObservedAt:    now,
		}); err != nil {
			return 0, fmt.Errorf("mark %s gone: %w", r.Fingerprint, err)
		}
	}
	return len(rows), nil
}

// archiveAgentInstances ends (lifecycle retired) the agent instances the
// integration alone supported (review of PR #124, P1 #9). Nothing else ever
// ended an instance: RecordAgentInstance only sets it active, the archive
// retired graph objects and W7 agents but left their instances active, and
// a purge before 2026-12-15 kept the row (its identity nulled by the key),
// so a purged account still showed an ACTIVE instance. An instance another
// live source still supports (igagraph.InstanceSupportedElsewhereSQL: its
// workload still an active graph object, or its sighting not gone) stays
// active. Runs after archiveGraph and archiveAgentMirrors.
func archiveAgentInstances(tx *gorm.DB, ws, id uuid.UUID, graph bool) (int, error) {
	if !graph || !agentIdentityReady(tx) {
		return 0, nil
	}
	n, err := igagraph.EndConnectorAgentInstances(tx, ws, id)
	return int(n), err
}

// archiveHygiene resolves the open overdue-key findings of the connector's
// keys (the sweep no longer reads them).
func archiveHygiene(tx *gorm.DB, ws, id uuid.UUID) (int, error) {
	res := tx.Exec(`UPDATE agent_hygiene_finding SET state = 'resolved', resolved_at = now()
	                 WHERE workspace_id = ? AND kind = 'overdue_key' AND state = 'open' AND subject->>'connector_id' = ?`,
		ws, id.String())
	return int(res.RowsAffected), res.Error
}

// archiveStops withdraws the pending release requests of the connector's
// stops, releases their case holds and ends every stop still live (state
// ended: AuthSec can no longer act on it; a deferred restore is dropped, an
// in-flight step is no longer reconciled). No AWS call. It returns the ids
// of the connector's stops (every state) for the asks and operations.
func archiveStops(tx *gorm.DB, ws, id uuid.UUID, why string, now time.Time, out *IntegrationClosed) ([]uuid.UUID, error) {
	if ok, err := agentCaseTableExists(tx, "agent_containment"); err != nil || !ok {
		return nil, err
	}
	var all []uuid.UUID
	if err := tx.Raw(`SELECT id FROM agent_containment WHERE workspace_id = ? AND connector_id = ? ORDER BY id`, ws, id).
		Scan(&all).Error; err != nil {
		return nil, err
	}
	if len(all) == 0 {
		return nil, nil
	}
	if ok, err := agentCaseTableExists(tx, "agent_containment_release_request"); err != nil {
		return nil, err
	} else if ok {
		res := tx.Exec(`UPDATE agent_containment_release_request SET state = 'withdrawn', decided_at = ?, decision_reason = ?
		                 WHERE workspace_id = ? AND state = 'pending' AND containment_id IN ?`, now, clipReason(why, 2000), ws, all)
		if res.Error != nil {
			return nil, res.Error
		}
		out.ReleaseRequestsWithdrawn += int(res.RowsAffected)
	}
	if ok, err := agentCaseTableExists(tx, "agent_containment_hold"); err != nil {
		return nil, err
	} else if ok {
		if err := tx.Exec(`UPDATE agent_containment_hold SET state = 'released', released_at = ?, release_reason = ?
		                    WHERE workspace_id = ? AND state = 'active' AND containment_id IN ?`, now, clipReason(why, 2000), ws, all).Error; err != nil {
			return nil, err
		}
	}
	var ended []uuid.UUID
	if err := tx.Raw(`UPDATE agent_containment SET state = ?, state_reason = ?, pending_restore_at = NULL, needs_attention_at = NULL,
	                         updated_at = ?
	                   WHERE workspace_id = ? AND connector_id = ? AND (state IN ? OR pending_restore_at IS NOT NULL)
	                     AND state <> ?
	               RETURNING id`, agentcontain.StateEnded, clipReason(why, 2000), now, ws, id, agentcontain.LiveStates, agentcontain.StateEnded).
		Scan(&ended).Error; err != nil {
		return nil, err
	}
	if err := tx.Exec(`UPDATE agent_containment_step SET in_flight_at = NULL
	                    WHERE workspace_id = ? AND containment_id IN ? AND in_flight_at IS NOT NULL`, ws, all).Error; err != nil {
		return nil, err
	}
	for _, cid := range ended {
		payload, err := nameStopTx(tx, ws, cid, map[string]any{"containment_id": cid, "connector_id": id, "reason": IntegrationRemovedReason})
		if err != nil {
			return nil, err
		}
		if err := appendGovEvent(tx, ws, GovEventContainmentEnded, models.GovActorSystem, "integration_removal", govEventRefs{}, payload); err != nil {
			return nil, err
		}
	}
	out.ContainmentsEnded += len(ended)
	return all, nil
}

// archiveFixes cancels the connector's fixes that are not finished, settles
// the steps of finished ones that still wait (skipped: nothing more is read
// or written), and closes its open leaked-key responses. It returns the ids
// of the connector's fixes (every state) for the asks, pending changes and
// operations.
func archiveFixes(tx *gorm.DB, ws, id uuid.UUID, why string, now time.Time, out *IntegrationClosed) ([]uuid.UUID, error) {
	if ok, err := agentCaseTableExists(tx, "agent_remediation"); err != nil || !ok {
		return nil, err
	}
	var all []uuid.UUID
	if err := tx.Raw(`SELECT id FROM agent_remediation WHERE workspace_id = ? AND connector_id = ? ORDER BY id`, ws, id).
		Scan(&all).Error; err != nil {
		return nil, err
	}
	if len(all) > 0 {
		var cancelled []uuid.UUID
		if err := tx.Raw(`UPDATE agent_remediation SET state = ?, state_reason = ?, cancelled_at = ?, updated_at = ?
		                   WHERE workspace_id = ? AND connector_id = ? AND state IN ?
		               RETURNING id`, RemediationCancelled, clipReason(why, 2000), now, now, ws, id,
			[]string{RemediationDraft, RemediationPrepared, RemediationAwaitingApproval, RemediationApplying,
				RemediationPROpen, RemediationPRClosed, "needs_attention"}).Scan(&cancelled).Error; err != nil {
			return nil, err
		}
		for _, rid := range cancelled {
			if err := appendGovEvent(tx, ws, GovEventRemediationCancelled, models.GovActorSystem, "integration_removal", govEventRefs{},
				map[string]any{"remediation_id": rid, "connector_id": id, "reason": IntegrationRemovedReason}); err != nil {
				return nil, err
			}
		}
		out.RemediationsCancelled += len(cancelled)
		res := tx.Exec(`UPDATE agent_remediation_step SET state = 'skipped', error = ?, due_at = NULL, in_flight_at = NULL, updated_at = ?
		                 WHERE workspace_id = ? AND remediation_id IN ?
		                   AND state IN ('pending', 'waiting', 'asked', 'held', 'in_flight', 'needs_attention')`,
			clipReason(why, 2000), now, ws, all)
		if res.Error != nil {
			return nil, res.Error
		}
		out.RemediationStepsSkipped += int(res.RowsAffected)
	}
	if ok, err := agentCaseTableExists(tx, "agent_leaked_key"); err != nil {
		return nil, err
	} else if ok {
		res := tx.Exec(`UPDATE agent_leaked_key SET state = 'closed', closed_at = ?, closed_reason = ?, updated_at = ?
		                 WHERE workspace_id = ? AND connector_id = ? AND state = 'open'`, now, clipReason(why, 2000), now, ws, id)
		if res.Error != nil {
			return nil, res.Error
		}
		out.LeakedKeysClosed += int(res.RowsAffected)
	}
	return all, nil
}

// archivePendingChanges withdraws the requests waiting for a second person
// about the account's objects: pending_change on its fixes, exposures and
// AI-label overrides (state expired: the schema has no withdrawn state, and
// expired is "no longer decidable"; DECISION PR-5), and agent_pending_change
// about its retired agents and resources (withdrawn; the schema records a
// withdrawal as the requester's, so decided_by is the requester and the
// reason says the system withdrew it).
func archivePendingChanges(tx *gorm.DB, ws, id uuid.UUID, fixes, exposures, agents []uuid.UUID, graph bool, why string,
	now time.Time, out *IntegrationClosed) error {
	if ok, err := agentCaseTableExists(tx, "pending_change"); err != nil {
		return err
	} else if ok {
		refs := pq.StringArray{}
		for _, f := range fixes {
			refs = append(refs, "agent_remediation:"+f.String(), "agent_remediation:"+f.String()+":old_key")
		}
		for _, e := range exposures {
			refs = append(refs, "exposure:"+e.String())
		}
		res := tx.Exec(`UPDATE pending_change SET state = 'expired', decision_reason = ?, updated_at = ?
		                 WHERE workspace_id = ? AND state IN ('pending', 'approved')
		                   AND (target_ref = ANY(?::text[]) OR target_ref LIKE ?)`,
			clipReason(why, 2000), now, ws, refs, "ai_label:"+id.String()+":%")
		if res.Error != nil {
			return res.Error
		}
		out.PendingChangesWithdrawn += int(res.RowsAffected)
	}
	subjects := append([]uuid.UUID{}, agents...)
	if graph {
		resources, err := igagraph.RetiredByConnectorRemoval(tx, ws, id, models.ObjectResource)
		if err != nil {
			return err
		}
		subjects = append(subjects, resources...)
	}
	if len(subjects) == 0 {
		return nil
	}
	res := tx.Exec(`UPDATE agent_pending_change SET state = 'withdrawn', decided_by = requested_by, decided_at = ?, decision_reason = ?
	                 WHERE workspace_id = ? AND state = 'pending' AND subject_id IN ?`,
		now, clipReason("Withdrawn by the system. "+why, 2000), ws, subjects)
	out.AgentChangesWithdrawn += int(res.RowsAffected)
	return res.Error
}

// archiveAlertsAndCases resolves every open alert of the connector and
// closes its cases (header). Cases are taken under the case lock.
func archiveAlertsAndCases(tx *gorm.DB, ws, id uuid.UUID, account string, removedBy *uuid.UUID, now time.Time,
	out *IntegrationArchive) ([]uuid.UUID, []uuid.UUID, error) {
	if err := lockAgentCases(tx, ws); err != nil {
		return nil, nil, err
	}
	var cases []struct {
		ID     uuid.UUID
		Number int
		Live   bool
	}
	// live: the case holds an alert, or a call a person pinned, of an
	// integration that is not removed (or a call of no integration).
	if err := tx.Raw(`SELECT c.id, c.number,
	                         EXISTS (SELECT 1 FROM agent_case_alert ca JOIN agent_alert a ON a.workspace_id = ca.workspace_id AND a.id = ca.alert_id
	                                   JOIN cloud_connector k ON k.workspace_id = a.workspace_id AND k.id = a.connector_id
	                                  WHERE ca.workspace_id = c.workspace_id AND ca.case_id = c.id AND k.status <> ?)
	                         OR EXISTS (SELECT 1 FROM `+agentCasePinSQL+`
	                                      LEFT JOIN cloud_connector k ON k.workspace_id = e.workspace_id AND k.id = e.connector_id
	                                     WHERE p.workspace_id = c.workspace_id AND p.case_id = c.id
	                                       AND (e.connector_id IS NULL OR k.status <> ?)) AS live
	                    FROM agent_case c
	                   WHERE c.workspace_id = ? AND c.state = 'open'
	                     AND (EXISTS (SELECT 1 FROM agent_case_alert ca JOIN agent_alert a ON a.workspace_id = ca.workspace_id AND a.id = ca.alert_id
	                                   WHERE ca.workspace_id = c.workspace_id AND ca.case_id = c.id AND a.connector_id = ?)
	                          OR EXISTS (SELECT 1 FROM `+agentCasePinSQL+`
	                                      WHERE p.workspace_id = c.workspace_id AND p.case_id = c.id AND e.connector_id = ?))
	                   ORDER BY c.number`, models.CloudConnectorRevoked, models.CloudConnectorRevoked, ws, id, id).Scan(&cases).Error; err != nil {
		return nil, nil, err
	}
	reason := fmt.Sprintf("Its evidence came from AWS account %s, whose integration was removed.", account)
	var closed []uuid.UUID
	for _, k := range cases {
		if k.Live {
			// The other account's alerts keep the case open; this account's
			// alerts leave it (and resolve below).
			n, err := detachConnectorAlerts(tx, ws, k.ID, id, now)
			if err != nil {
				return nil, nil, err
			}
			out.Closed.AlertsDetachedFromCases += n
			out.CasesLeftOpen = append(out.CasesLeftOpen, IntegrationCaseLeftOpen{CaseID: k.ID, Number: k.Number, Why: "other_integrations"})
			continue
		}
		c, err := getAgentCase(tx, ws, k.ID)
		if err != nil {
			return nil, nil, err
		}
		ch, err := closeAgentCaseTx(tx, ws, c, agentCaseCloseSpec{outcome: AgentCaseOutcomeIntegrationRemoved, reason: reason,
			system: true, ignorePending: true}, integrationSystemActor, now)
		if err != nil {
			return nil, nil, err
		}
		closed = append(closed, k.ID)
		out.CasesClosed++
		out.AlertsResolved += len(ch.AlertIDs)
		out.Closed.AsksWithdrawn += len(ch.AskIDs)
	}
	var alerts []uuid.UUID
	if err := tx.Raw(`SELECT id FROM agent_alert WHERE workspace_id = ? AND connector_id = ? AND state IN ? ORDER BY id`,
		ws, id, []string{AgentAlertOpen, AgentAlertAcknowledged, AgentAlertReopened}).Scan(&alerts).Error; err != nil {
		return nil, nil, err
	}
	why := clipReason("Integration removed: "+reason, 1000)
	extra := map[string]any{"connector_id": id, "via": IntegrationRemovedReason}
	if removedBy != nil {
		extra["removed_by"] = *removedBy
	}
	for _, aid := range alerts {
		if _, err := transitionAgentAlertTx(tx, ws, aid, integrationSystemActor, AgentAlertResolved, AgentAlertOutcomeIntegrationRemoved,
			why, now, extra); err != nil {
			return nil, nil, err
		}
		out.AlertsResolved++
	}
	return closed, alerts, nil
}

// detachConnectorAlerts takes the connector's alerts out of open case
// caseID (logged on the case); it returns how many left.
func detachConnectorAlerts(tx *gorm.DB, ws, caseID, connectorID uuid.UUID, now time.Time) (int, error) {
	var ids []uuid.UUID
	if err := tx.Raw(`DELETE FROM agent_case_alert ca USING agent_alert a
	                   WHERE ca.workspace_id = ? AND ca.case_id = ? AND a.workspace_id = ca.workspace_id AND a.id = ca.alert_id
	                     AND a.connector_id = ?
	               RETURNING ca.alert_id`, ws, caseID, connectorID).Scan(&ids).Error; err != nil {
		return 0, err
	}
	for _, aid := range ids {
		if err := appendGovEvent(tx, ws, GovEventAgentCaseAlertRemoved, integrationSystemActor.kind, integrationSystemActor.id, govEventRefs{},
			map[string]any{"case_id": caseID, "alert_id": aid, "reason": IntegrationRemovedReason, "connector_id": connectorID}); err != nil {
			return 0, err
		}
	}
	if len(ids) > 0 {
		if err := touchAgentCase(tx, ws, caseID, now); err != nil {
			return 0, err
		}
	}
	return len(ids), nil
}

// archiveAsks withdraws every live ask about the account's objects
// (header), as the system.
func archiveAsks(tx *gorm.DB, ws, id uuid.UUID, alerts, closedCases, stops, fixes, agents []uuid.UUID, why string,
	now time.Time) (int, error) {
	strs := func(ids []uuid.UUID) pq.StringArray {
		out := make(pq.StringArray, 0, len(ids))
		for _, i := range ids {
			out = append(out, i.String())
		}
		return out
	}
	// Every alert of the connector, open or not: an ask about one is about
	// the account.
	var allAlerts []uuid.UUID
	if err := tx.Raw(`SELECT id FROM agent_alert WHERE workspace_id = ? AND connector_id = ?`, ws, id).Scan(&allAlerts).Error; err != nil {
		return 0, err
	}
	allAlerts = append(allAlerts, alerts...)
	// The connector's access keys (asks about a key name its id).
	var keys []string
	if err := tx.Raw(`SELECT native_id FROM cloud_secret WHERE workspace_id = ? AND connector_id = ? AND kind = 'access_key'`, ws, id).
		Scan(&keys).Error; err != nil {
		return 0, err
	}
	n := 0
	k, err := withdrawAsksWhereTx(tx, ws, `((about_kind = 'alert' AND about_id = ANY(?::text[]))
	        OR (about_kind = 'case' AND about_id = ANY(?::text[])) OR case_id::text = ANY(?::text[])
	        OR (about_kind = 'containment' AND about_id = ANY(?::text[]))
	        OR (about_kind = 'remediation' AND about_id = ANY(?::text[]))
	        OR (about_kind = 'key' AND about_id = ANY(?::text[]))
	        OR agent_id::text = ANY(?::text[])
	        OR (about_kind = 'gateway_call' AND context->>'subject_id' = ANY(?::text[])))`,
		[]any{strs(allAlerts), strs(closedCases), strs(closedCases), strs(stops), strs(fixes), pq.StringArray(keys),
			strs(agents), strs(agents)}, why, now)
	n += k
	if err != nil {
		return n, err
	}
	for _, a := range agents {
		k, err := closeAllAgentAsksTx(tx, ws, a, why, now)
		n += k
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// archiveCollection stops what still runs for the account: queued trail
// backfills and scan runs, its heartbeats (no silence, no coverage row), its
// queued alert deliveries, its Azure/other ingest secrets and its schedule.
func archiveCollection(tx *gorm.DB, ws, id uuid.UUID, why string, now time.Time, out *IntegrationClosed) error {
	steps := []struct {
		table, sql string
		args       []any
		n          *int
	}{
		{"agent_trail_backfill", `UPDATE agent_trail_backfill SET state = 'failed', last_error = ?, finished_at = ?, leased_until = NULL
		                           WHERE workspace_id = ? AND connector_id = ? AND state IN ('queued', 'running')`,
			[]any{clipReason(why, 2000), now, ws, id}, &out.BackfillsCancelled},
		// Queued AND running runs: a running one's lease is fenced
		// (lease_version moves on), so a scan still in flight when the
		// integration is removed or purged publishes nothing -- its fenced
		// writes answer lease lost (no late resurrection).
		{"cloud_scan_run", `UPDATE cloud_scan_run SET status = 'abandoned', last_error = ?, lease_owner = '', lease_expires_at = NULL,
		                            lease_version = lease_version + 1, updated_at = ?
		                     WHERE workspace_id = ? AND connector_id = ? AND status IN ('queued', 'running')`,
			[]any{clipReason(why, 2000), now, ws, id}, &out.ScanRunsAbandoned},
		{"source_heartbeat", `DELETE FROM source_heartbeat WHERE workspace_id = ? AND connector_id = ?`,
			[]any{ws, id}, &out.HeartbeatsRemoved},
		// No scan is left to offer them again.
		{"agent_poll_pending_event", `DELETE FROM agent_poll_pending_event WHERE workspace_id = ? AND connector_id = ?`,
			[]any{ws, id}, nil},
		{"agent_alert_delivery", `UPDATE agent_alert_delivery d SET status = 'failed', last_error = ?, leased_until = NULL
		                           FROM agent_alert a
		                          WHERE d.workspace_id = ? AND d.status = 'pending' AND a.workspace_id = d.workspace_id
		                            AND a.id = d.alert_id AND a.connector_id = ?`,
			[]any{clipReason(why, 2000), ws, id}, &out.AlertDeliveriesCancelled},
		{"agent_ingest_secret", `UPDATE agent_ingest_secret SET revoked_at = ? WHERE workspace_id = ? AND connector_id = ? AND revoked_at IS NULL`,
			[]any{now, ws, id}, &out.IngestSecretsRevoked},
		{"cloud_scan_schedule", `UPDATE cloud_scan_schedule SET enabled = false, updated_at = ? WHERE workspace_id = ? AND connector_id = ? AND enabled`,
			[]any{now, ws, id}, nil},
	}
	for _, st := range steps {
		if ok, err := agentCaseTableExists(tx, st.table); err != nil {
			return err
		} else if !ok {
			continue
		}
		res := tx.Exec(st.sql, st.args...)
		if res.Error != nil {
			return fmt.Errorf("%s: %w", st.table, res.Error)
		}
		if st.n != nil {
			*st.n += int(res.RowsAffected)
		}
	}
	return nil
}

// recordSecretDeletions records the Vault paths of the removed account to
// delete (one owed deletion per path); the caller deletes them after the
// commit (destroySecretDeletions).
func recordSecretDeletions(tx *gorm.DB, ws, id uuid.UUID, paths map[string]string) error {
	if ok, err := agentCaseTableExists(tx, "integration_secret_deletion"); err != nil || !ok {
		return err
	}
	for path, kind := range paths {
		if strings.TrimSpace(path) == "" {
			continue
		}
		if err := tx.Exec(`INSERT INTO integration_secret_deletion (workspace_id, connector_id, kind, secret_path)
		                    VALUES (?, ?, ?, ?) ON CONFLICT (workspace_id, secret_path) WHERE done_at IS NULL DO NOTHING`,
			ws, id, kind, path).Error; err != nil {
			return err
		}
	}
	return nil
}

// retireSecretPath records path (of connector id) as an owed deletion and
// destroys it now (destroySecretDeletions: in-use paths are kept, failures
// stay owed to the removal worker). Best effort: logged, never fatal.
func retireSecretPath(ctx context.Context, db *gorm.DB, ws, id uuid.UUID, path, kind string, secrets SecretDeleter) {
	if err := tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
		return recordSecretDeletions(tx, ws, id, map[string]string{path: kind})
	}); err != nil {
		log.Printf("[integration] connector %s: recording a secret to delete failed: %v", id, err)
		return
	}
	if _, _, err := destroySecretDeletions(ctx, db, ws, &id, secrets); err != nil {
		log.Printf("[integration] connector %s: deleting an old secret failed (retried by the removal worker): %v", id, err)
	}
}

// secretDestroy removes a secret permanently when the store can (KV v2:
// every version), else deletes it.
func secretDestroy(s SecretDeleter, path string) error {
	if d, ok := s.(interface{ DestroySecret(string) error }); ok {
		return d.DestroySecret(path)
	}
	return s.DeleteSecret(path)
}

// destroySecretDeletions deletes ws's owed secret deletions (one connector's
// when connector is set) that are due, each in its own transaction: a path
// a live row uses again (a re-onboard, a new binding) is not deleted
// (done_reason in_use); a failure is recorded and retried later. It returns
// how many were destroyed and how many are still owed.
func destroySecretDeletions(ctx context.Context, db *gorm.DB, ws uuid.UUID, connector *uuid.UUID, secrets SecretDeleter) (int, int, error) {
	type owed struct {
		ID          uuid.UUID
		SecretPath  string
		Kind        string
		ConnectorID *uuid.UUID
		Attempts    int
	}
	var rows []owed
	err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		if ok, err := agentCaseTableExists(tx, "integration_secret_deletion"); err != nil || !ok {
			return err
		}
		q := `SELECT id, secret_path, kind, connector_id, attempts FROM integration_secret_deletion WHERE workspace_id = ? AND done_at IS NULL`
		args := []any{ws}
		if connector != nil {
			q += ` AND connector_id = ?`
			args = append(args, *connector)
		} else {
			q += ` AND next_attempt_at <= now()`
		}
		return tx.Raw(q+` ORDER BY created_at, id LIMIT 200`, args...).Scan(&rows).Error
	})
	if err != nil || len(rows) == 0 {
		return 0, 0, err
	}
	destroyed, owedLeft := 0, 0
	for _, r := range rows {
		var (
			inUse bool
			derr  error
		)
		// One transaction per deletion, holding the owning connector's row
		// FOR SHARE: a reconnect (which locks it FOR UPDATE) waits for the
		// deletion in flight, and a deletion after a reconnect sees the
		// connector live again and keeps what the live connection uses -- the
		// path a live row names, and the account's enforcement and
		// remediation ExternalIds (reused per account by design). Nothing a
		// newer connection wrote can be deleted by an older cleanup.
		err := tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
			live := false
			if r.ConnectorID != nil {
				var st []string
				if err := tx.Raw(`SELECT status FROM cloud_connector WHERE workspace_id = ? AND id = ? FOR SHARE`, ws, *r.ConnectorID).
					Scan(&st).Error; err != nil {
					return err
				}
				live = len(st) == 1 && st[0] != models.CloudConnectorRevoked
			}
			if err := tx.Raw(`SELECT EXISTS (SELECT 1 FROM cloud_connector WHERE workspace_id = ? AND auth_ref = ? AND status <> 'revoked')
			                   OR EXISTS (SELECT 1 FROM cloud_enforcement_binding WHERE workspace_id = ? AND auth_ref = ? AND state <> 'revoked')
			                   OR EXISTS (SELECT 1 FROM cloud_remediation_binding WHERE workspace_id = ? AND auth_ref = ? AND state <> 'revoked')`,
				ws, r.SecretPath, ws, r.SecretPath, ws, r.SecretPath).Scan(&inUse).Error; err != nil {
				return err
			}
			inUse = inUse || (live && (r.Kind == secretKindEnforcement || r.Kind == secretKindRemediation))
			switch {
			case inUse:
			case secrets == nil:
				derr = errors.New("no secrets store configured")
			default:
				derr = secretDestroy(secrets, r.SecretPath)
			}
			switch {
			case inUse:
				return tx.Exec(`UPDATE integration_secret_deletion SET done_at = now(), done_reason = 'in_use' WHERE workspace_id = ? AND id = ?`,
					ws, r.ID).Error
			case derr == nil:
				return tx.Exec(`UPDATE integration_secret_deletion SET done_at = now(), done_reason = 'deleted', attempts = attempts + 1,
				                       last_error = '' WHERE workspace_id = ? AND id = ?`, ws, r.ID).Error
			}
			backoff := time.Duration(1<<min(r.Attempts, 6)) * 15 * time.Minute
			return tx.Exec(`UPDATE integration_secret_deletion SET attempts = attempts + 1, last_error = ?, next_attempt_at = ?
			                 WHERE workspace_id = ? AND id = ?`, clipReason(derr.Error(), 1000), time.Now().Add(backoff), ws, r.ID).Error
		})
		if err != nil {
			return destroyed, owedLeft, err
		}
		switch {
		case derr != nil:
			owedLeft++
			log.Printf("[integration] workspace %s: deleting a removed integration's secret failed (retried later): %v", ws, derr)
		case !inUse:
			destroyed++
		}
	}
	return destroyed, owedLeft, nil
}

/* ------------------------------------------------------------------------- */
/*                               Removal worker                               */
/* ------------------------------------------------------------------------- */

// IntegrationRemovalInterval is how often the removal worker runs.
const IntegrationRemovalInterval = 15 * time.Minute

// FinishPendingRemovals archives ws's removed AWS connectors whose archive
// never committed (archived_at NULL: a removal that failed half-way, or one
// made before migration 420), as the system, resumes ws's purges that
// started and stopped (purge_started_at set: a crash, a restart, a failed
// Vault or database step), then retries ws's owed secret deletions. It
// returns how many removals and purges it finished.
func FinishPendingRemovals(ctx context.Context, db *gorm.DB, ws uuid.UUID, secrets SecretDeleter) (int, error) {
	var ids []uuid.UUID
	var purges []struct {
		ID      uuid.UUID
		ScopeID string
	}
	if err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		var ok bool
		// TENANT-EXEMPT: Postgres catalog only, whether 435's column is there (420's comes before it).
		if err := tx.Raw(`SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public'
		                   AND table_name = 'cloud_connector' AND column_name = 'purge_started_at')`).Scan(&ok).Error; err != nil || !ok {
			return err
		}
		// A purging connector is not archived again: its purge archives and
		// deletes it.
		if err := tx.Raw(`SELECT id FROM cloud_connector WHERE workspace_id = ? AND provider = ? AND status = ? AND archived_at IS NULL
		                    AND purge_started_at IS NULL AND purged_at IS NULL ORDER BY id`,
			ws, models.CloudProviderAWS, models.CloudConnectorRevoked).Scan(&ids).Error; err != nil {
			return err
		}
		// Purges that started and stopped (a crash, a restart, a failed
		// step). A row an OLDER release marked purged (purged_at, no
		// purge_started_at) is not resumed on its own: an operator finishes
		// it (POST .../purge, or cmd/purge-reconcile after its dry run).
		return tx.Raw(`SELECT id, scope_id FROM cloud_connector WHERE workspace_id = ? AND provider = ? AND purge_started_at IS NOT NULL ORDER BY id`,
			ws, models.CloudProviderAWS).Scan(&purges).Error
	}); err != nil {
		return 0, err
	}
	n := 0
	var first error
	for _, id := range ids {
		if _, err := ArchiveAWSIntegration(ctx, db, ws, id, nil, secrets); err != nil {
			if first == nil {
				first = fmt.Errorf("connector %s: %w", id, err)
			}
			continue
		}
		n++
	}
	for _, p := range purges {
		_, err := PurgeAWSIntegration(ctx, db, ws, p.ID, IntegrationPurgeOptions{Confirm: p.ScopeID, Secrets: secrets})
		var ge *GovError
		switch {
		case err == nil:
			n++
			log.Printf("[integration] workspace %s: finished the purge of connector %s", ws, p.ID)
		case errors.As(err, &ge) && ge.Code == IntegrationCodePurgeInProgress:
			// Another process runs it.
		case first == nil:
			first = fmt.Errorf("purge of connector %s: %w", p.ID, err)
		}
	}
	if _, _, err := destroySecretDeletions(ctx, db, ws, nil, secrets); err != nil && first == nil {
		first = err
	}
	return n, first
}

// RunIntegrationRemovalWorker finishes pending removals and owed secret
// deletions in every workspace at start and every
// IntegrationRemovalInterval until ctx ends
// (AUTHSEC_DISABLE_INTEGRATION_REMOVAL_WORKER=true stops it). secrets may be
// nil (deletions stay owed until a process with a store runs).
func RunIntegrationRemovalWorker(ctx context.Context, db *gorm.DB, secrets SecretDeleter) {
	if os.Getenv("AUTHSEC_DISABLE_INTEGRATION_REMOVAL_WORKER") == "true" {
		log.Printf("[integration] removal worker not started: AUTHSEC_DISABLE_INTEGRATION_REMOVAL_WORKER=true")
		return
	}
	for {
		wss, err := listWorkspaceIDs(ctx, db)
		if err != nil && ctx.Err() == nil {
			log.Printf("[integration] list workspaces: %v", err)
		}
		for _, ws := range wss {
			if ctx.Err() != nil {
				return
			}
			if n, err := FinishPendingRemovals(ctx, db, ws, secrets); err != nil {
				log.Printf("[integration] workspace %s: finishing removals: %v", ws, err)
			} else if n > 0 {
				log.Printf("[integration] workspace %s: finished %d removal(s)", ws, n)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(IntegrationRemovalInterval):
		}
	}
}
