package middlewares

import (
	"database/sql"
	"encoding/json"
	"log"

	"github.com/authsec-ai/authsec/config"
	"github.com/google/uuid"
)

// principalActiveInWorkspace reports whether the token's user may still act
// in the token's workspace: an active, not deleted user of that workspace, or
// an active member of it. Checked on every request so that removing,
// suspending or deactivating someone takes effect immediately instead of when
// their token expires (AS-032, ADR-0001 §4.1).
//
// A membership whose sessions_revoked_before is set (suspension or removal,
// AS-252) also refuses every token issued at or before that second (iat), so
// reactivating someone does not revive the sessions they held.
//
// ok=true with checked=false means the check could not apply (no database,
// or a token without a user id, such as some service tokens).
func principalActiveInWorkspace(workspaceID, userID string, issuedAt int64) (ok bool, checked bool) {
	ws, err1 := uuid.Parse(workspaceID)
	uid, err2 := uuid.Parse(userID)
	if err1 != nil || err2 != nil {
		return true, false
	}
	conn := config.GetDatabase()
	if conn == nil || conn.DB == nil {
		return true, false
	}
	var active bool
	// The account itself must be active; then a membership row for this
	// workspace, if one exists, decides (so suspending works even in the
	// user's home workspace); otherwise only the home workspace is allowed.
	err := conn.DB.QueryRow(`
		SELECT EXISTS (
		  SELECT 1 FROM users u -- TENANT-EXEMPT: an operator's user row is in its home workspace
		   WHERE u.id = $2 AND COALESCE(u.active, true) AND u.deleted_at IS NULL
		     AND CASE
		           WHEN EXISTS (SELECT 1 FROM workspace_memberships m -- TENANT-EXEMPT: bound to $1 below; this check establishes the tenant context
		                         WHERE m.workspace_id = $1 AND m.user_id = $2)
		           THEN EXISTS (SELECT 1 FROM workspace_memberships m -- TENANT-EXEMPT: bound to $1 below
		                         WHERE m.workspace_id = $1 AND m.user_id = $2 AND m.status = 'active'
		                           AND (m.sessions_revoked_before IS NULL
		                                OR $3 > floor(extract(epoch FROM m.sessions_revoked_before))::bigint))
		           ELSE u.workspace_id = $1
		         END)`,
		ws, uid, issuedAt).Scan(&active)
	if err != nil && err != sql.ErrNoRows {
		// Fail closed: a database error must not let a revoked session through.
		log.Printf("auth: membership check failed: %v", err)
		return false, true
	}
	return active, true
}

// claimIssuedAt returns a token's iat in Unix seconds (0 when absent).
func claimIssuedAt(claims map[string]interface{}) int64 {
	switch v := claims["iat"].(type) {
	case float64:
		return int64(v)
	case int64:
		return v
	case int:
		return int64(v)
	case json.Number:
		n, _ := v.Int64()
		return n
	}
	return 0
}
