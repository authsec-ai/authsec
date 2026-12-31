package services

import (
	"context"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// Reads of the platform's tenant registry (workspaces, memberships, roles) for
// IGA and SecOps code. Those files may not name the platform tables in SQL
// (scripts/ci-iga-isolation-check.sh): a Go call here is a seam that survives
// IGA moving to its own database, a table name in an IGA query is not.

// listWorkspaceIDs lists every tenant workspace id, in id order, for a
// background worker that visits each workspace in turn (the coverage, agent
// identity, remediation, exposure and operation sweeps, the break-glass
// review worker, the daily history snapshot, the event-scan recovery). Ids
// only; every statement a worker runs afterwards runs in that workspace's
// own workspace-bound transaction (tenancy.InWorkspace).
//
// The system workspace (uuid.Nil; ADR-0001 §6.3, migration 112) stays in the
// registry but is no tenant: tenancy.InWorkspace refuses it. Listed, it
// failed every worker on every pass, and a worker that stops at its first
// error (the event-scan recovery) never reached a real workspace, since it
// sorts first.
func listWorkspaceIDs(ctx context.Context, db *gorm.DB) ([]uuid.UUID, error) {
	var ids []uuid.UUID
	// TENANT-EXEMPT: background workers run across workspaces (no request tenant); this lists workspace ids from the tenant registry only, and each workspace is then read and written in its own workspace-bound transaction.
	err := db.WithContext(ctx).Raw(`SELECT id FROM workspaces WHERE id <> ? ORDER BY id`, uuid.Nil).Scan(&ids).Error
	return ids, err
}

// workspaceAdmins are the active members of ws holding an admin role
// (workspaceAdminRoles): the default responder group's leads and the last
// step of an ask's escalation path. Runs on the caller's workspace
// transaction.
func workspaceAdmins(tx *gorm.DB, ws uuid.UUID) ([]uuid.UUID, error) {
	var ids []uuid.UUID
	err := tx.Raw(`SELECT DISTINCT m.user_id FROM workspace_memberships m JOIN roles r ON r.id = m.role_id
	        WHERE m.workspace_id = ? AND m.status = 'active' AND m.user_id IS NOT NULL AND LOWER(r.name) IN ?`,
		ws, workspaceAdminRoles).Scan(&ids).Error
	return ids, err
}
