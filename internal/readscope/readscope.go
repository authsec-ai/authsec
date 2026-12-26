// Package readscope is the ONE place the integration lifecycle's read
// categories are defined (REVIEW-pr124 P1 #7, the §13 lifecycle contract,
// wt/CONTRACT-lifecycle.md "Read categories"). Every reader of data a cloud
// integration collected picks one category and takes its predicate from here:
// raw SQL through the *SQL functions, GORM through the scopes, Go code through
// the In* functions. Nothing else writes its own "status <> 'revoked'" or
// "purged_at IS NULL" test for a read.
//
// The connector lifecycle (lc-core owns the states and transitions):
//
//	connected, access_lost        status active | error
//	removing, removed, purging    status revoked (purging is always revoked)
//	purged                        the row is gone (purged_at set on a row
//	                              purged before the purge deleted the row)
//
// The categories:
//
//   - CurrentInventory: what the console shows as the estate now (Overview,
//     Identities, Workloads, Resources, Access, Agents, Attack surface, open
//     Incidents and Actions, Coverage, Pipeline, Search, detail pages,
//     exports). Only connected and access_lost integrations; access_lost data
//     is shown, labelled stale. A row naming a removed, purging or purged
//     integration -- or one whose connector row is gone -- is not current.
//   - IntegrationManagement: the Integrations page and its connector routes.
//     Every state but purged (a purged integration has no row); a purging one
//     is listed so its purge can be resumed (§13 matrix).
//   - HistoricalInvestigation: closed and resolved items read by state
//     (resolved alerts, closed cases, ended stops). Current integrations and
//     removed ones; never a purging or purged one (purge_started_at or
//     purged_at set, or no row).
//   - PurgeAudit: what survives a purge -- the audit_events record only. No
//     collected row is in it.
//
// The predicates compare the row's OWN workspace_id with the connector's, so
// they never widen a read beyond the workspace the statement is bound to.
package readscope

import (
	"fmt"
	"time"

	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/models"
)

// Category is a read category.
type Category int

const (
	CurrentInventory Category = iota
	IntegrationManagement
	HistoricalInvestigation
	PurgeAudit
)

// String names the category (logs, tests).
func (c Category) String() string {
	switch c {
	case CurrentInventory:
		return "current_inventory"
	case IntegrationManagement:
		return "integration_management"
	case HistoricalInvestigation:
		return "historical_investigation"
	case PurgeAudit:
		return "purge_audit"
	}
	return fmt.Sprintf("category(%d)", int(c))
}

// PurgeAuditTables are the only tables that keep a record of a purged
// integration (DECISION PD-3).
var PurgeAuditTables = []string{"audit_events"}

// connectorCond is the condition on a cloud_connector row aliased a.
func connectorCond(c Category, a string) string {
	p := ""
	if a != "" {
		p = a + "."
	}
	switch c {
	case CurrentInventory:
		return p + "status <> '" + models.CloudConnectorRevoked + "'"
	case IntegrationManagement:
		return "true"
	case HistoricalInvestigation:
		return p + "purged_at IS NULL AND " + p + "purge_started_at IS NULL"
	default: // PurgeAudit: no collected row
		return "false"
	}
}

// ConnectorSQL is the predicate admitting a cloud_connector row (aliased
// alias; "" for unqualified columns) to category c.
func ConnectorSQL(c Category, alias string) string { return connectorCond(c, alias) }

// RowSQL is true when the row aliased alias, whose uuid column col names the
// cloud connector it came from, is in category c. A NULL col (a row of no
// integration: a model provider finding, a gateway alert, a Kubernetes
// support row) is in every category but PurgeAudit; a col naming a missing
// connector row (purged) is in none.
func RowSQL(c Category, alias, col string) string {
	if c == PurgeAudit {
		return "false"
	}
	// TENANT-EXEMPT: a predicate correlated on the outer row's own workspace_id; the caller binds that workspace.
	return fmt.Sprintf(`(%[1]s.%[2]s IS NULL OR EXISTS (SELECT 1 FROM cloud_connector rsc
	   WHERE rsc.workspace_id = %[1]s.workspace_id AND rsc.id = %[1]s.%[2]s AND %[3]s))`, alias, col, connectorCond(c, "rsc"))
}

// RowTextSQL is RowSQL for a text expression naming the connector (a jsonb
// field such as metadata->>'connector_id'); an empty or absent value is a
// row of no integration.
func RowTextSQL(c Category, alias, expr string) string {
	if c == PurgeAudit {
		return "false"
	}
	// TENANT-EXEMPT: a predicate correlated on the outer row's own workspace_id; the caller binds that workspace.
	return fmt.Sprintf(`(COALESCE(%[2]s, '') = '' OR EXISTS (SELECT 1 FROM cloud_connector rsc
	   WHERE rsc.workspace_id = %[1]s.workspace_id AND rsc.id::text = %[2]s AND %[3]s))`, alias, expr, connectorCond(c, "rsc"))
}

// RowAnySQL is RowSQL for a uuid[] column: a row of several integrations is
// in c while ANY of them is (an empty or NULL array is a row of none).
func RowAnySQL(c Category, alias, col string) string {
	if c == PurgeAudit {
		return "false"
	}
	// TENANT-EXEMPT: a predicate correlated on the outer row's own workspace_id; the caller binds that workspace.
	return fmt.Sprintf(`(cardinality(COALESCE(%[1]s.%[2]s, '{}')) = 0 OR EXISTS (SELECT 1 FROM cloud_connector rsc
	   WHERE rsc.workspace_id = %[1]s.workspace_id AND rsc.id = ANY(%[1]s.%[2]s) AND %[3]s))`, alias, col, connectorCond(c, "rsc"))
}

// NotCurrentConnectorIDsSQL selects the ids of the workspace's connectors
// that are NOT current inventory (bind: workspace_id). For a reader that
// filters in Go.
// TENANT-EXEMPT: bound to workspace_id = ? by the caller's argument.
const NotCurrentConnectorIDsSQL = `SELECT id FROM cloud_connector WHERE workspace_id = ? AND status = '` + models.CloudConnectorRevoked + `'`

// Connectors is the GORM scope admitting cloud_connector rows to category c
// (unqualified columns: use it on a query of the cloud_connector model).
func Connectors(c Category) func(*gorm.DB) *gorm.DB {
	return func(db *gorm.DB) *gorm.DB { return db.Where(connectorCond(c, "")) }
}

// In reports whether a connector with this status and purge time is in
// category c (a nil connector -- a missing row -- is in none).
func In(c Category, conn *models.CloudConnector) bool {
	if conn == nil {
		return false
	}
	return InStatus(c, conn.Status, conn.PurgedAt, conn.PurgeStartedAt)
}

// InStatus is In over the stored columns.
func InStatus(c Category, status string, purgedAt, purgeStartedAt *time.Time) bool {
	switch c {
	case CurrentInventory:
		return status != models.CloudConnectorRevoked
	case IntegrationManagement:
		return true
	case HistoricalInvestigation:
		return purgedAt == nil && purgeStartedAt == nil
	}
	return false
}

// Current reports whether a connector status is current inventory.
func Current(status string) bool { return status != models.CloudConnectorRevoked }
