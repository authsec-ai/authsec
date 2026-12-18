package services

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/authsec-ai/authsec/internal/operatorauth"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/google/uuid"
)

// Workspace members (AS-252): the administrators of a workspace, read and
// managed by the console's Settings -> Members. workspace_memberships is the
// authority (operatorauth); every statement runs in the workspace's own
// row-level security transaction and binds workspace_id = $1, so another
// workspace's member is simply not found (404).
//
// Rules:
//   - nobody suspends themselves (409 cannot_target_self); removing
//     yourself is leaving, under the rules below;
//   - the workspace's creator is never suspended or removed (409 workspace_owner);
//   - the last active administrator is never suspended, removed or demoted
//     (409 last_admin);
//   - suspending or removing ends every session the person holds in the
//     workspace (operatorauth.EndSessions) and refuses new sign-ins;
//     reactivating allows sign-in again but does not revive old sessions;
//   - removing keeps the membership row (status removed) so the per-request
//     check keeps refusing the person's tokens, and deletes the workspace-wide
//     role binding of the membership's role. The account and its audit
//     history stay; a new invitation brings the person back.

// Member statuses as the API names them.
const (
	MemberStatusActive    = "active"
	MemberStatusSuspended = "suspended"
	MemberStatusRemoved   = "removed"
)

// MemberError is a refusal of a member or invitation operation, answered as
// {"error": Message, "code": Code, "detail": Detail}.
type MemberError struct {
	Status  int
	Code    string
	Message string
	Detail  map[string]interface{}
}

func (e *MemberError) Error() string { return e.Code + ": " + e.Message }

// Body is the JSON answer for the refusal.
func (e *MemberError) Body() map[string]interface{} {
	b := map[string]interface{}{"error": e.Message, "code": e.Code}
	if len(e.Detail) > 0 {
		b["detail"] = e.Detail
	}
	return b
}

func memberErr(status int, code, msg string, detail map[string]interface{}) *MemberError {
	return &MemberError{Status: status, Code: code, Message: msg, Detail: detail}
}

// ErrMemberNotFound is a member (or invitation) that is not in this workspace.
var ErrMemberNotFound = memberErr(http.StatusNotFound, "not_found", "Not found.", nil)

// ConsoleMember is one console member as the Members API shows it.
type ConsoleMember struct {
	MembershipID *uuid.UUID `json:"membership_id"`
	UserID       uuid.UUID  `json:"user_id"`
	Email        string     `json:"email"`
	Name         string     `json:"name"`
	Role         string     `json:"role"`
	Status       string     `json:"status"`
	IsOwner      bool       `json:"is_owner"`
	IsYou        bool       `json:"is_you"`
	MFAEnrolled  bool       `json:"mfa_enrolled"`
	LastActiveAt *time.Time `json:"last_active_at"`
	JoinedAt     time.Time  `json:"joined_at"`
	Source       string     `json:"source"`
}

// WorkspaceMembers manages a workspace's members and invitations.
type WorkspaceMembers struct {
	db *sql.DB
}

// NewWorkspaceMembers returns the service on db.
func NewWorkspaceMembers(db *sql.DB) *WorkspaceMembers { return &WorkspaceMembers{db: db} }

func wsCtx(ctx context.Context, ws uuid.UUID) context.Context {
	return tenancy.WithContext(ctx, tenancy.Context{WorkspaceID: ws})
}

// apiMemberStatus maps a membership status to the API's.
func apiMemberStatus(s string) string {
	switch s {
	case "removed", "left":
		return MemberStatusRemoved
	default:
		return s
	}
}

// memberSelect lists a workspace's memberships (bar invited ones) with the
// person, and the creator of a workspace from before memberships, who has
// none (membership_id NULL). $1 is the workspace.
const memberSelect = `
	SELECT m.id, m.user_id, COALESCE(u.email, ''), COALESCE(u.name, ''), COALESCE(LOWER(r.name), ''), m.status,
	       COALESCE(w.owner_user_id = m.user_id OR (w.owner_user_id IS NULL AND u.workspace_id = w.id AND LOWER(w.email) = LOWER(u.email)), false), COALESCE(u.mfa_enabled, false), u.last_login, m.created_at, m.source
	  FROM workspace_memberships m
	  JOIN workspaces w ON w.id = m.workspace_id
	  LEFT JOIN users u ON u.id = m.user_id
	  LEFT JOIN roles r ON r.id = m.role_id AND r.workspace_id = m.workspace_id
	 WHERE m.workspace_id = $1 AND m.status <> 'invited'
	UNION ALL
	SELECT NULL, u.id, u.email, COALESCE(u.name, ''), 'owner', 'active',
	       true, COALESCE(u.mfa_enabled, false), u.last_login, u.created_at, 'signup'
	  FROM workspaces w
	  JOIN users u ON u.id = w.owner_user_id AND u.workspace_id = w.id
	 WHERE w.id = $1 AND u.deleted_at IS NULL AND COALESCE(u.active, false)
	   AND NOT EXISTS (SELECT 1 FROM workspace_memberships m2 WHERE m2.workspace_id = $1 AND m2.user_id = u.id) -- TENANT-EXEMPT: fragment of a scoped statement, bound to $1
`

func scanMember(rows *sql.Rows, me uuid.UUID) (ConsoleMember, error) {
	var (
		m        ConsoleMember
		mID      uuid.NullUUID
		last     sql.NullTime
		status   string
		source   sql.NullString
		joinedAt time.Time
	)
	if err := rows.Scan(&mID, &m.UserID, &m.Email, &m.Name, &m.Role, &status, &m.IsOwner, &m.MFAEnrolled, &last, &joinedAt, &source); err != nil {
		return m, err
	}
	if mID.Valid {
		id := mID.UUID
		m.MembershipID = &id
	}
	if last.Valid {
		t := last.Time
		m.LastActiveAt = &t
	}
	m.Status = apiMemberStatus(status)
	m.JoinedAt = joinedAt
	m.Source = source.String
	m.IsYou = m.UserID == me
	return m, nil
}

// ListMembers lists the workspace's members. filter: "" or "current" (active
// and suspended), "active", "suspended", "removed", "all".
func (s *WorkspaceMembers) ListMembers(ctx context.Context, ws, me uuid.UUID, filter string) ([]ConsoleMember, error) {
	ctx = wsCtx(ctx, ws)
	out := []ConsoleMember{}
	err := tenancy.WithTx(ctx, s.db, ws, func(tx *sql.Tx) error {
		rows, err := tenancy.QueryContext(ctx, tx, `SELECT * FROM (`+memberSelect+`) x ORDER BY 10 ASC`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			m, err := scanMember(rows, me)
			if err != nil {
				return err
			}
			if memberMatches(m.Status, filter) {
				out = append(out, m)
			}
		}
		return rows.Err()
	})
	return out, err
}

func memberMatches(status, filter string) bool {
	switch filter {
	case "", "current":
		return status == MemberStatusActive || status == MemberStatusSuspended
	case "all":
		return true
	default:
		return status == filter
	}
}

// getMember reads one member of ws inside tx.
func getMember(ctx context.Context, tx *sql.Tx, user, me uuid.UUID) (*ConsoleMember, error) {
	rows, err := tenancy.QueryContext(ctx, tx, `SELECT * FROM (`+memberSelect+`) x WHERE x.user_id = $2`, user)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return nil, err
		}
		return nil, ErrMemberNotFound
	}
	m, err := scanMember(rows, me)
	if err != nil {
		return nil, err
	}
	return &m, rows.Close()
}

// otherActiveAdmins counts the workspace's active administrators other than
// user: active memberships with a console role, and a creator from before
// memberships (no membership row) whose account is active.
func otherActiveAdmins(ctx context.Context, tx *sql.Tx, user uuid.UUID) (int, error) {
	var n int
	err := tenancy.QueryRowContext(ctx, tx, `
		SELECT (SELECT count(*) FROM workspace_memberships m
		          JOIN roles r ON r.id = m.role_id AND r.workspace_id = m.workspace_id
		          JOIN users u ON u.id = m.user_id
		         WHERE m.workspace_id = $1 AND m.user_id <> $2 AND m.status = 'active'
		           AND LOWER(r.name) IN ('owner', 'admin')
		           AND COALESCE(u.active, false) AND u.deleted_at IS NULL)
		     + (SELECT count(*) FROM workspaces w
		          JOIN users u ON u.id = w.owner_user_id AND u.workspace_id = w.id
		         WHERE w.id = $1 AND u.id <> $2 AND COALESCE(u.active, false) AND u.deleted_at IS NULL
		           AND NOT EXISTS (SELECT 1 FROM workspace_memberships m2 WHERE m2.workspace_id = $1 AND m2.user_id = u.id))`,
		[]interface{}{user}, &n)
	return n, err
}

// memberAction is suspend, reactivate or remove.
type memberAction string

const (
	actionSuspend    memberAction = "suspend"
	actionReactivate memberAction = "reactivate"
	actionRemove     memberAction = "remove"
)

// SuspendMember suspends target's membership and ends their sessions.
func (s *WorkspaceMembers) SuspendMember(ctx context.Context, ws, actor, target uuid.UUID) (*ConsoleMember, error) {
	return s.change(ctx, ws, actor, target, actionSuspend)
}

// ReactivateMember reactivates a suspended membership.
func (s *WorkspaceMembers) ReactivateMember(ctx context.Context, ws, actor, target uuid.UUID) (*ConsoleMember, error) {
	return s.change(ctx, ws, actor, target, actionReactivate)
}

// RemoveMember removes target's membership and ends their sessions.
func (s *WorkspaceMembers) RemoveMember(ctx context.Context, ws, actor, target uuid.UUID) (*ConsoleMember, error) {
	return s.change(ctx, ws, actor, target, actionRemove)
}

func (s *WorkspaceMembers) change(ctx context.Context, ws, actor, target uuid.UUID, action memberAction) (*ConsoleMember, error) {
	ctx = wsCtx(ctx, ws)
	var out *ConsoleMember
	err := tenancy.WithTx(ctx, s.db, ws, func(tx *sql.Tx) error {
		// One member change at a time per workspace, so two administrators
		// cannot remove each other past the last-admin rule.
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext('workspace_admins:' || $1::text))`, ws.String()); err != nil { // TENANT-EXEMPT: an advisory lock keyed by the caller's workspace id; reads no table
			return err
		}
		cur, err := getMember(ctx, tx, target, actor)
		if err != nil {
			return err
		}
		if action != actionReactivate {
			// Removing yourself is leaving (still under the rules below);
			// suspending yourself would only lock you out.
			if target == actor && action == actionSuspend {
				return memberErr(http.StatusConflict, "cannot_target_self", "You cannot suspend yourself.", nil)
			}
			if cur.IsOwner {
				return memberErr(http.StatusConflict, "workspace_owner", "The workspace's creator cannot be suspended or removed.", nil)
			}
		}
		if cur.MembershipID == nil {
			// Only a creator from before memberships has no row: refused above.
			return ErrMemberNotFound
		}
		var status string
		if err := tenancy.QueryRowContext(ctx, tx, `SELECT status FROM workspace_memberships
			 WHERE workspace_id = $1 AND user_id = $2 FOR UPDATE`, []interface{}{target}, &status); err != nil {
			return err
		}
		removed := status == "removed" || status == "left"
		switch action {
		case actionSuspend:
			if removed {
				return memberErr(http.StatusConflict, "member_removed", "This member was removed; invite them again instead.", nil)
			}
			if status == "suspended" {
				out = cur
				return nil
			}
		case actionReactivate:
			if removed {
				return memberErr(http.StatusConflict, "member_removed", "This member was removed; invite them again instead.", nil)
			}
			if status == "active" {
				out = cur
				return nil
			}
		case actionRemove:
			if removed {
				out = cur
				return nil
			}
		}
		if action != actionReactivate && status == "active" && operatorauth.IsConsoleRole(cur.Role) {
			n, err := otherActiveAdmins(ctx, tx, target)
			if err != nil {
				return err
			}
			if n == 0 {
				return memberErr(http.StatusConflict, "last_admin", "This is the workspace's last active administrator.", nil)
			}
		}
		next := map[memberAction]string{actionSuspend: "suspended", actionReactivate: "active", actionRemove: "removed"}[action]
		if _, err := tenancy.ExecContext(ctx, tx, `UPDATE workspace_memberships SET status = $3, updated_at = now()
			 WHERE workspace_id = $1 AND user_id = $2`, target, next); err != nil {
			return err
		}
		if action != actionReactivate {
			if err := operatorauth.EndSessions(ctx, tx, ws, target); err != nil {
				return err
			}
		}
		if action == actionRemove {
			// The workspace-wide binding of the membership's role (the admin
			// role binding an invitation made); OAuth bindings to other roles
			// and scoped bindings stay.
			if _, err := tenancy.ExecContext(ctx, tx, `DELETE FROM role_bindings
				 WHERE workspace_id = $1 AND user_id = $2 AND scope_type IS NULL AND scope_id IS NULL
				   AND role_id = (SELECT role_id FROM workspace_memberships WHERE workspace_id = $1 AND user_id = $2)`, target); err != nil {
				return err
			}
		}
		out, err = getMember(ctx, tx, target, actor)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// SetMembershipStatus applies a status change requested through the older
// v2 memberships API with the same rules: active, suspended and removed only.
func (s *WorkspaceMembers) SetMembershipStatus(ctx context.Context, ws, actor, target uuid.UUID, status string) (*ConsoleMember, error) {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "active":
		return s.ReactivateMember(ctx, ws, actor, target)
	case "suspended":
		return s.SuspendMember(ctx, ws, actor, target)
	case "removed", "left":
		return s.RemoveMember(ctx, ws, actor, target)
	}
	return nil, memberErr(http.StatusBadRequest, "invalid_status", "status must be active, suspended or removed.", nil)
}

// CheckRoleChange refuses moving the workspace's last active administrator
// to a role that is not a console role (409 last_admin).
func (s *WorkspaceMembers) CheckRoleChange(ctx context.Context, ws, target uuid.UUID, newRole string) error {
	if operatorauth.IsConsoleRole(newRole) {
		return nil
	}
	ctx = wsCtx(ctx, ws)
	return tenancy.WithTx(ctx, s.db, ws, func(tx *sql.Tx) error {
		cur, err := getMember(ctx, tx, target, uuid.Nil)
		if errors.Is(err, ErrMemberNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if cur.Status != MemberStatusActive || !operatorauth.IsConsoleRole(cur.Role) {
			return nil
		}
		n, err := otherActiveAdmins(ctx, tx, target)
		if err != nil {
			return err
		}
		if n == 0 {
			return memberErr(http.StatusConflict, "last_admin", "This is the workspace's last active administrator.", nil)
		}
		return nil
	})
}

// AsMemberError returns err as a *MemberError when it is one.
func AsMemberError(err error) (*MemberError, bool) {
	var e *MemberError
	if errors.As(err, &e) {
		return e, true
	}
	return nil, false
}
