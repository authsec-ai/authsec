package repositories

import "fmt"

// liveConnectorSQL is true unless the row of table names a removed (revoked)
// or purged cloud connector of its own workspace: the legacy
// /authsec/discovery/aws/* lists are current-state reads and never show
// what a removed integration collected (DECISION PV-3). The rows stay until
// the purge; only the reads leave them out.
// TENANT-EXEMPT: correlated on the row's own workspace_id; every caller binds workspace_id = ? on table.
func liveConnectorSQL(table string) string {
	return fmt.Sprintf(`NOT EXISTS (SELECT 1 FROM cloud_connector rc WHERE rc.workspace_id = %[1]s.workspace_id
		AND rc.id = %[1]s.connector_id AND (rc.status = 'revoked' OR rc.purged_at IS NOT NULL))`, table)
}
