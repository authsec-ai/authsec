package services

import (
	"database/sql"
	"strings"

	"github.com/authsec-ai/authsec/config"
	"github.com/google/uuid"
)

// ReservedWorkspace is an existing workspace whose address is now reserved
// (SecOps review fix F4, AS-211). It keeps working; it is reported.
type ReservedWorkspace struct {
	ID       uuid.UUID
	Domain   string
	Slug     string
	Reserved string
}

// ReservedWorkspaces lists the workspaces whose domain or slug is a reserved
// name. Read once at startup, across the tenant registry.
func ReservedWorkspaces(db *sql.DB) ([]ReservedWorkspace, error) {
	// TENANT-EXEMPT: boot-time platform report over the tenant registry (workspaces has no workspace_id); names only, nothing changes.
	rows, err := db.Query(`SELECT id, COALESCE(workspace_domain, ''), COALESCE(slug, '') FROM workspaces`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ReservedWorkspace
	for rows.Next() {
		var w ReservedWorkspace
		if err := rows.Scan(&w.ID, &w.Domain, &w.Slug); err != nil {
			return nil, err
		}
		var re *config.ReservedWorkspaceNameError
		if err := config.CheckWorkspaceDomain(w.Domain); err != nil {
			if e, ok := err.(*config.ReservedWorkspaceNameError); ok {
				re = e
			}
		}
		if re == nil && strings.TrimSpace(w.Slug) != "" && !strings.Contains(w.Slug, ".") {
			if r, ok := config.ReservedWorkspaceLabel(w.Slug); ok {
				re = &config.ReservedWorkspaceNameError{Name: w.Slug, Reserved: r}
			}
		}
		if re != nil {
			w.Reserved = re.Reserved
			out = append(out, w)
		}
	}
	return out, rows.Err()
}
