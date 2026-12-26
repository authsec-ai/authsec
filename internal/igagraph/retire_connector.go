package igagraph

import (
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

// RetireConnectorResult counts what RetireConnector changed. Rev and RunID
// are the revision and run its lifecycle events were recorded under (nil
// when it retired nothing).
type RetireConnectorResult struct {
	ObjectsRetired int `json:"objects_retired"`
	SupportEnded   int `json:"support_ended"`
	ClaimsEnded    int `json:"claims_ended"`
	// CredentialsRevoked counts the access keys of retired identities
	// revoked (iga_credentials lifecycle revoked).
	CredentialsRevoked int        `json:"credentials_revoked"`
	Rev                *int64     `json:"rev"`
	RunID              *uuid.UUID `json:"run_id"`
}

// RetireConnector withdraws everything one AWS connector vouched for, because
// the integration was removed (P2-DECISIONS D-89 as revised 2026-12-08). It
// runs in the caller's transaction and deletes nothing:
//
//   - every AWS object this connector supported that no OTHER source still
//     supports is retired with reason integration_removed, and what hangs off
//     it ends by the reconciler's own cascade (cascadeRetired);
//   - the connector's support rows end (integration_removed);
//   - its own claims -- relationships, assignments and grants it wrote -- end
//     (integration_removed), stamped valid_to = at.
//
// Retirements are recorded as lifecycle events, so the Changes history says
// when and why. A removal publishes no revision (there is no scan run to
// publish), so its events carry the workspace's CURRENT revision -- the one
// in force when the integration was removed -- and the connector's last
// published run, the run whose evidence was withdrawn. Nothing is restored
// by guess: canEnd is not consulted, because this is not a scan that failed
// to look but an operator removing the source.
//
// The workspace barrier row (iga_pipeline_lease) is locked FOR UPDATE first,
// so a projection transaction (which locks it in AssertHeldTx) runs wholly
// before or wholly after this one.
func RetireConnector(tx *gorm.DB, ws, connectorID uuid.UUID, at time.Time) (RetireConnectorResult, error) {
	var out RetireConnectorResult
	at = PassTime(at)
	ctx, q, err := txTenant(tx, ws)
	if err != nil {
		return out, err
	}
	var lease string
	err = tenancy.QueryRowContext(ctx, q, `SELECT state FROM iga_pipeline_lease WHERE workspace_id = $1 FOR UPDATE`, nil, &lease)
	if err != nil && !errors.Is(err, tenancy.ErrNotFound) {
		return out, fmt.Errorf("lock the workspace barrier: %w", err)
	}

	retiredBy := map[string][]uuid.UUID{}
	for _, class := range models.NodeClasses {
		col, table := models.SupportColumn(class), models.NodeTable(class)
		if col == "" || table == "" {
			return out, fmt.Errorf("unmapped node class %q", class)
		}
		rows, err := tenancy.QueryContext(ctx, q, fmt.Sprintf(`
			UPDATE %[1]s n
			   SET lifecycle = 'retired', retired_reason = $2
			 WHERE n.workspace_id = $1 AND n.provider = 'aws'
			   AND n.lifecycle = 'active'
			   AND EXISTS (SELECT 1 FROM iga_object_support s
			                WHERE s.workspace_id = n.workspace_id AND s.%[2]s = n.id
			                  AND s.connector_id = $3)
			   AND NOT EXISTS (SELECT 1 FROM iga_object_support s
			                    WHERE s.workspace_id = n.workspace_id AND s.%[2]s = n.id
			                      AND s.state <> 'ended'
			                      AND s.connector_id IS DISTINCT FROM $3)
			RETURNING n.id`, table, col), models.RetiredIntegrationRemoved, connectorID)
		if err != nil {
			return out, fmt.Errorf("retire %s: %w", table, err)
		}
		ids, err := scanIDs(rows, nil)
		if err != nil {
			return out, fmt.Errorf("retire %s: %w", table, err)
		}
		retiredBy[class] = ids
		out.ObjectsRetired += len(ids)
	}

	res := tx.Model(&models.IGAObjectSupport{}).
		Where("workspace_id = ? AND connector_id = ? AND state <> ?", ws, connectorID, models.RelEnded).
		Updates(map[string]any{"state": models.RelEnded, "ended_reason": models.EndedIntegrationRemoved})
	if res.Error != nil {
		return out, fmt.Errorf("end support: %w", res.Error)
	}
	out.SupportEnded = int(res.RowsAffected)

	end := map[string]any{"state": models.RelEnded, "valid_to": at, "ended_reason": models.EndedIntegrationRemoved}
	for _, model := range []any{&models.IGARelationship{}, &models.IGAPolicyAssignment{}, &models.IGAAccessEdge{}} {
		res := tx.Model(model).
			Where("workspace_id = ? AND connector_id = ? AND state <> ?", ws, connectorID, models.RelEnded).
			Updates(end)
		if res.Error != nil {
			return out, fmt.Errorf("end claims: %w", res.Error)
		}
		out.ClaimsEnded += int(res.RowsAffected)
	}

	if err := cascadeRetired(tx, ws, retiredBy, at); err != nil {
		return out, err
	}
	// The access keys of every identity the removal retired end with it
	// (also those retired by a removal before cascadeRetired revoked them;
	// idempotent).
	idents, err := RetiredByConnectorRemoval(tx, ws, connectorID, models.ObjectIdentity)
	if err != nil {
		return out, err
	}
	if n, err := revokeCredentialsOf(tx, ws, idents, models.EndedIntegrationRemoved); err != nil {
		return out, err
	} else {
		out.CredentialsRevoked = n
	}
	if out.ObjectsRetired == 0 {
		return out, nil
	}
	return out, recordRemoval(tx, ws, connectorID, at, retiredBy, &out)
}

// recordRemoval writes one retired lifecycle event per object RetireConnector
// retired, under the workspace's current revision and the connector's last
// published run (see RetireConnector). A connector with retired objects has
// a published run: support rows are written only by a projection.
func recordRemoval(tx *gorm.DB, ws, connectorID uuid.UUID, at time.Time, retiredBy map[string][]uuid.UUID, out *RetireConnectorResult) error {
	ctx, q, err := txTenant(tx, ws)
	if err != nil {
		return err
	}
	var rev int64
	if err := tenancy.QueryRowContext(ctx, q, `SELECT COALESCE(max(rev), 0) FROM iga_publication WHERE workspace_id = $1`, nil, &rev); err != nil {
		return fmt.Errorf("current revision: %w", err)
	}
	var run uuid.UUID
	err = tenancy.QueryRowContext(ctx, q, `SELECT p.scan_run_id FROM iga_publication p
		  JOIN cloud_scan_run r ON r.workspace_id = p.workspace_id AND r.id = p.scan_run_id
		 WHERE p.workspace_id = $1 AND r.connector_id = $2
		 ORDER BY p.rev DESC LIMIT 1`, []any{connectorID}, &run)
	if errors.Is(err, tenancy.ErrNotFound) || rev == 0 {
		// Nothing of this connector was ever published: no revision to name.
		return nil
	}
	if err != nil {
		return fmt.Errorf("last published run: %w", err)
	}
	log := NewEventLog(ws, rev, run, at)
	for _, class := range models.NodeClasses {
		for _, id := range retiredBy[class] {
			log.Retired(class, id, models.RetiredIntegrationRemoved)
		}
	}
	if len(log.events) > 0 {
		if err := tx.CreateInBatches(log.events, 500).Error; err != nil {
			return fmt.Errorf("write lifecycle events: %w", err)
		}
	}
	out.Rev, out.RunID = &rev, &run
	return nil
}

// ConnectorCitedRows lists the connector's collected rows a purge must keep
// because the graph or a governance record cites them: observations the
// graph's evidence tables reference, and scan runs named by a publication, a
// lifecycle event, a statement revision or a governance record (each a
// RESTRICT or NO ACTION key). A purge deletes the connector's other rows;
// this package owns which iga_* rows cite what, so callers outside it never
// name a graph table (scripts/ci-iga-isolation-check.sh).
func ConnectorCitedRows(tx *gorm.DB, ws, connectorID uuid.UUID) (observations, runs []uuid.UUID, err error) {
	if err = tx.Raw(`SELECT o.id FROM cloud_observation o
		WHERE o.workspace_id = ? AND o.connector_id = ?
		  AND (EXISTS (SELECT 1 FROM iga_access_edge_evidence e WHERE e.workspace_id = o.workspace_id AND e.observation_id = o.id)
		    OR EXISTS (SELECT 1 FROM iga_relationship_evidence e WHERE e.workspace_id = o.workspace_id AND e.observation_id = o.id)
		    OR EXISTS (SELECT 1 FROM iga_assignment_evidence e WHERE e.workspace_id = o.workspace_id AND e.observation_id = o.id))`,
		ws, connectorID).Scan(&observations).Error; err != nil {
		return nil, nil, fmt.Errorf("cited observations: %w", err)
	}
	if err = tx.Raw(`SELECT r.id FROM cloud_scan_run r
		WHERE r.workspace_id = ? AND r.connector_id = ?
		  AND (EXISTS (SELECT 1 FROM iga_publication x WHERE x.workspace_id = r.workspace_id AND x.scan_run_id = r.id)
		    OR EXISTS (SELECT 1 FROM iga_lifecycle_event x WHERE x.workspace_id = r.workspace_id AND x.scan_run_id = r.id)
		    OR EXISTS (SELECT 1 FROM iga_statement_revision x WHERE x.workspace_id = r.workspace_id AND x.first_seen_run_id = r.id)
		    OR EXISTS (SELECT 1 FROM iga_gov_activity_evidence x WHERE x.workspace_id = r.workspace_id AND x.scan_run_id = r.id)
		    OR EXISTS (SELECT 1 FROM iga_gov_action_evidence x WHERE x.workspace_id = r.workspace_id AND x.scan_run_id = r.id)
		    OR EXISTS (SELECT 1 FROM iga_gov_finding_result x WHERE x.workspace_id = r.workspace_id AND x.evidence_scan_run_id = r.id)
		    OR EXISTS (SELECT 1 FROM iga_gov_service_posture x WHERE x.workspace_id = r.workspace_id AND x.evidence_scan_run_id = r.id)
		    OR EXISTS (SELECT 1 FROM iga_gov_plan x WHERE x.workspace_id = r.workspace_id AND x.resource_policy_scan_run_id = r.id)
		    OR EXISTS (SELECT 1 FROM iga_gov_revalidation x WHERE x.workspace_id = r.workspace_id AND x.resource_policy_scan_run_id = r.id))`,
		ws, connectorID).Scan(&runs).Error; err != nil {
		return nil, nil, fmt.Errorf("cited scan runs: %w", err)
	}
	return observations, runs, nil
}

// ConnectorSupportRows counts the connector's support rows, which a purge
// keeps: the graph is retired, never deleted, so its history stays.
func ConnectorSupportRows(tx *gorm.DB, ws, connectorID uuid.UUID) (int64, error) {
	var n int64
	err := tx.Raw(`SELECT count(*) FROM iga_object_support WHERE workspace_id = ? AND connector_id = ?`, ws, connectorID).
		Scan(&n).Error
	return n, err
}

// RetiredByConnectorRemoval lists the class's nodes of ws that a removal of
// connectorID retired (lifecycle retired, reason integration_removed, with a
// support row of the connector): what the removed integration's objects
// were, for the records that name them (pending changes, credentials).
func RetiredByConnectorRemoval(tx *gorm.DB, ws, connectorID uuid.UUID, class string) ([]uuid.UUID, error) {
	col, table := models.SupportColumn(class), models.NodeTable(class)
	if col == "" || table == "" {
		return nil, fmt.Errorf("unmapped node class %q", class)
	}
	ctx, q, err := txTenant(tx, ws)
	if err != nil {
		return nil, err
	}
	rows, err := tenancy.QueryContext(ctx, q, fmt.Sprintf(`
		SELECT n.id FROM %[1]s n
		 WHERE n.workspace_id = $1 AND n.lifecycle = 'retired' AND n.retired_reason = $2
		   AND EXISTS (SELECT 1 FROM iga_object_support s
		                WHERE s.workspace_id = n.workspace_id AND s.%[2]s = n.id AND s.connector_id = $3)
		 ORDER BY n.id`, table, col), models.RetiredIntegrationRemoved, connectorID)
	if err != nil {
		return nil, fmt.Errorf("read retired %s: %w", table, err)
	}
	return scanIDs(rows, nil)
}

// revokeCredentialsOf revokes the active access keys of identities ids
// (lifecycle revoked, never rotated: nothing replaced them), with reason. It
// returns how many it revoked.
func revokeCredentialsOf(tx *gorm.DB, ws uuid.UUID, ids []uuid.UUID, reason string) (int, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	res := tx.Model(&models.IGACredential{}).
		Where("workspace_id = ? AND lifecycle = ? AND identity_account_id IN ?", ws, models.LifecycleActive, ids).
		Updates(map[string]any{"lifecycle": "revoked", "retired_reason": reason, "updated_at": time.Now()})
	return int(res.RowsAffected), res.Error
}
