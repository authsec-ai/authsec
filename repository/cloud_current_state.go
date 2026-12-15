package repositories

import "github.com/authsec-ai/authsec/internal/readscope"

// liveConnectorSQL is true when the row of table is current inventory
// (internal/readscope): the legacy /authsec/discovery/aws/* lists are
// current-state reads and never show what a removed or purged integration
// collected (DECISION PV-3). The rows stay until the purge; only the reads
// leave them out. Every caller binds workspace_id = ? on table.
func liveConnectorSQL(table string) string {
	return readscope.RowSQL(readscope.CurrentInventory, table, "connector_id")
}
