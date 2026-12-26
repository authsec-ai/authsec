package services

// Reconciliation of purges an older release left unfinished (review of PR
// #124, P0 #1). A purge before 2026-12-15 set cloud_connector.purged_at and
// left graph rows, projection state and jobs, scan runs, observations, the
// schedule, governance findings, publications' scan refs and agent instances
// behind; such a row reads "purging" (internal/integrationlifecycle) and is
// never reactivated by a connect (409 purge_incomplete). cmd/purge-reconcile
// lists every such connector with what is left (dry run) and, asked to,
// finishes it with today's purge (PurgeAWSIntegration: no hand-written
// DELETE lists), then verifies nothing is left. A purge that started under
// this release and stopped is reported too.

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/igagraph"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

// PurgeResidue is what is left of one purging connector (a dry run reads it;
// nothing is changed).
type PurgeResidue struct {
	WorkspaceID    uuid.UUID  `json:"workspace_id"`
	ConnectorID    uuid.UUID  `json:"connector_id"`
	AccountID      string     `json:"account_id"`
	Status         string     `json:"status"`
	PurgedAt       *time.Time `json:"purged_at"`
	PurgeStartedAt *time.Time `json:"purge_started_at"`
	Historical     bool       `json:"historical"`
	// RowsLeft counts the connector's rows per table with a connector_id
	// column (the connector row itself included).
	RowsLeft map[string]int64 `json:"rows_left"`
	// GraphOwned are graph objects only this integration supports (deleted
	// by the purge); GraphShared are objects another source still supports
	// (kept, minus this integration's support).
	GraphOwned  map[string]int64 `json:"graph_owned"`
	GraphShared map[string]int64 `json:"graph_shared"`
	// AWSWrites are AuthSec writes in AWS that may still be live for the
	// records the purge deletes; LiveElsewhere is true for one in another
	// account AuthSec manages (the purge refuses until it is ended).
	AWSWrites []PurgeResidueWrite `json:"aws_writes"`
	// SecretsConfirmed / SecretsDerived are the Vault paths (handles, never
	// values) the purge destroys; confirmed ones refuse a purge without a
	// secret store.
	SecretsConfirmed []string `json:"secrets_confirmed"`
	SecretsDerived   []string `json:"secrets_derived"`
}

// PurgeResidueWrite is one AWS write of a residue.
type PurgeResidueWrite struct {
	igagraph.AWSWrite
	LiveElsewhere bool `json:"live_elsewhere"`
}

// Total is the number of rows left (the connector row included).
func (r *PurgeResidue) Total() int64 {
	var n int64
	for _, v := range r.RowsLeft {
		n += v
	}
	return n
}

// ListPurgingAWSConnectors lists every workspace's purging AWS connectors
// (purge started, or purged_at set by an older release), each workspace read
// under its own row-level security.
func ListPurgingAWSConnectors(ctx context.Context, db *gorm.DB, only *uuid.UUID) ([]PurgeResidue, error) {
	wss, err := listWorkspaceIDs(ctx, db)
	if err != nil {
		return nil, err
	}
	var out []PurgeResidue
	for _, ws := range wss {
		if only != nil && ws != *only {
			continue
		}
		var rows []models.CloudConnector
		if err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
			return tx.Where("workspace_id = ? AND provider = ? AND (purged_at IS NOT NULL OR purge_started_at IS NOT NULL)",
				ws, models.CloudProviderAWS).Order("id").Find(&rows).Error
		}); err != nil {
			return nil, fmt.Errorf("workspace %s: %w", ws, err)
		}
		for _, c := range rows {
			out = append(out, PurgeResidue{WorkspaceID: ws, ConnectorID: c.ID, AccountID: c.ScopeID, Status: c.Status,
				PurgedAt: c.PurgedAt, PurgeStartedAt: c.PurgeStartedAt, Historical: c.PurgeStartedAt == nil})
		}
	}
	return out, nil
}

// PurgeResidueOf reads what is left of connector id in ws: rows per
// connector table, graph objects owned and shared, AWS writes, owed secrets.
// It also works on a connector already deleted (rows left elsewhere).
func PurgeResidueOf(ctx context.Context, db *gorm.DB, ws, id uuid.UUID, account string) (*PurgeResidue, error) {
	graph, err := graphSchemaFor(db) // TENANT-EXEMPT: Postgres catalog only (to_regclass), no workspace rows.
	if err != nil {
		return nil, err
	}
	out := &PurgeResidue{WorkspaceID: ws, ConnectorID: id, AccountID: account, RowsLeft: map[string]int64{},
		GraphOwned: map[string]int64{}, GraphShared: map[string]int64{}, AWSWrites: []PurgeResidueWrite{}}
	var tables []string
	// TENANT-EXEMPT: Postgres catalog only, the tables that have a connector_id column.
	if err := db.WithContext(ctx).Raw(`SELECT c.table_name FROM information_schema.columns c
	        JOIN information_schema.tables t ON t.table_schema = c.table_schema AND t.table_name = c.table_name AND t.table_type = 'BASE TABLE'
	       WHERE c.table_schema = 'public' AND c.column_name = 'connector_id'
	         AND EXISTS (SELECT 1 FROM information_schema.columns w WHERE w.table_schema = 'public' AND w.table_name = c.table_name
	                       AND w.column_name = 'workspace_id')
	       ORDER BY 1`).Scan(&tables).Error; err != nil {
		return nil, err
	}
	err = tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		var c []models.CloudConnector
		if err := tx.Where("workspace_id = ? AND id = ?", ws, id).Limit(1).Find(&c).Error; err != nil {
			return err
		}
		if len(c) == 1 {
			out.RowsLeft["cloud_connector"] = 1
			out.Status, out.PurgedAt, out.PurgeStartedAt = c[0].Status, c[0].PurgedAt, c[0].PurgeStartedAt
			out.Historical = c[0].PurgeStartedAt == nil && c[0].PurgedAt != nil
			if account == "" {
				out.AccountID = c[0].ScopeID
			}
		}
		for _, t := range tables {
			var n int64
			// The table name comes from the catalog above, never from input.
			if err := tx.Raw(fmt.Sprintf(`SELECT count(*) FROM %q WHERE workspace_id = ? AND connector_id = ?`, t), ws, id).
				Scan(&n).Error; err != nil {
				return fmt.Errorf("count %s: %w", t, err)
			}
			if n > 0 {
				out.RowsLeft[t] = n
			}
		}
		if !graph || out.AccountID == "" {
			return nil
		}
		in := igagraph.PurgeInput{ConnectorID: id, AccountID: out.AccountID}
		var err error
		if out.GraphOwned, out.GraphShared, err = igagraph.PurgeOwnership(tx, ws, in); err != nil {
			return err
		}
		writes, err := igagraph.PurgeAWSWrites(tx, ws, in)
		if err != nil {
			return err
		}
		var live []string
		if err := tx.Raw(`SELECT scope_id FROM cloud_connector WHERE workspace_id = ? AND provider = ? AND status <> ?
		                   AND purge_started_at IS NULL AND purged_at IS NULL`,
			ws, models.CloudProviderAWS, models.CloudConnectorRevoked).Scan(&live).Error; err != nil {
			return err
		}
		managed := map[string]bool{}
		for _, a := range live {
			managed[a] = true
		}
		for _, w := range writes {
			out.AWSWrites = append(out.AWSWrites, PurgeResidueWrite{AWSWrite: w,
				LiveElsewhere: w.AccountID != out.AccountID && managed[w.AccountID]})
		}
		obl, err := purgeSecretObligations(tx, ws, id, out.AccountID)
		if err != nil {
			return err
		}
		for p := range obl.confirmed {
			out.SecretsConfirmed = append(out.SecretsConfirmed, p)
		}
		for p := range obl.derived {
			if _, ok := obl.confirmed[p]; !ok {
				out.SecretsDerived = append(out.SecretsDerived, p)
			}
		}
		sort.Strings(out.SecretsConfirmed)
		sort.Strings(out.SecretsDerived)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ReconcilePurge finishes the purge of connector id in ws with today's purge
// (PurgeAWSIntegration, which writes its own audit event) and verifies that
// no row of the connector is left in any connector table. secrets may be nil
// (no store: refused when secrets are owed).
func ReconcilePurge(ctx context.Context, db *gorm.DB, ws, id uuid.UUID, secrets SecretDeleter) (*IntegrationPurge, *PurgeResidue, error) {
	before, err := PurgeResidueOf(ctx, db, ws, id, "")
	if err != nil {
		return nil, nil, err
	}
	if before.RowsLeft["cloud_connector"] == 0 {
		return nil, before, fmt.Errorf("connector %s is not in workspace %s (already purged?)", id, ws)
	}
	res, err := PurgeAWSIntegration(ctx, db, ws, id, IntegrationPurgeOptions{Confirm: before.AccountID, Secrets: secrets,
		Audit: AuditActor{Method: "CLI", Path: "cmd/purge-reconcile"}})
	if err != nil {
		return nil, before, err
	}
	after, err := PurgeResidueOf(ctx, db, ws, id, before.AccountID)
	if err != nil {
		return res, nil, err
	}
	if after.Total() > 0 || len(after.GraphOwned) > 0 {
		return res, after, fmt.Errorf("connector %s: rows left after the purge: %v (graph %v)", id, after.RowsLeft, after.GraphOwned)
	}
	return res, after, nil
}
