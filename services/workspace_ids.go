package services

import (
	"context"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// listWorkspaceIDs lists every workspace id, in id order, for a background
// worker that visits each workspace in turn (the coverage worker, the agent
// identity sweep, the break-glass review worker, the daily history snapshot).
//
// It is the one place those workers read the tenant registry. The workers
// themselves are IGA or SecOps code, which may not name the platform's
// `workspaces` table (scripts/ci-iga-isolation-check.sh): a Go call is a seam
// that survives IGA moving to its own database, a table name in an IGA query
// is not. Ids only; every statement a worker runs afterwards runs in that
// workspace's own workspace-bound transaction (tenancy.InWorkspace).
func listWorkspaceIDs(ctx context.Context, db *gorm.DB) ([]uuid.UUID, error) {
	var ids []uuid.UUID
	// TENANT-EXEMPT: background workers run across workspaces (no request tenant); this lists workspace ids from the tenant registry only, and each workspace is then read and written in its own workspace-bound transaction.
	err := db.WithContext(ctx).Raw(`SELECT id FROM workspaces ORDER BY id`).Scan(&ids).Error
	return ids, err
}
