// Package operatorauth is the one place that decides who may hold a console
// (operator) session in a workspace, and the shared password step of the two
// admin sign-in endpoints (/uflow/login and /uflow/auth/admin/login, AS-250).
//
// The rule (AS-251): workspace_memberships is the authority for console
// membership. A person may hold a console session in workspace W when their
// account is active and not deleted, and
//
//   - they hold an ACTIVE membership of W whose role is a console role
//     (owner or admin), or
//   - they hold NO membership row in W and are W's owner
//     (workspaces.owner_user_id, or the workspace's email when no owner is
//     recorded): workspaces created before memberships existed.
//
// A membership row that is not active (invited, suspended, removed, left)
// always refuses, even for the owner. Role bindings no longer decide console
// access; they stay the authority for OAuth resource authorization.
//
// The same rule runs at the password step, at every MFA step carrying an
// admin login ticket, at session issuance and (through the per-request
// membership check) on every request.
package operatorauth

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

// ConsoleRoles are the membership roles that may hold a console session.
var ConsoleRoles = []string{"owner", "admin"}

// IsConsoleRole reports whether a membership role name is a console role.
func IsConsoleRole(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	for _, r := range ConsoleRoles {
		if n == r {
			return true
		}
	}
	return false
}

// EligibleUserSQL is the eligibility rule as a predicate on a users row
// aliased u, in u's own workspace (u.workspace_id). Lookups that resolve an
// account by email use it so they agree with Check.
const EligibleUserSQL = `u.active = true AND u.deleted_at IS NULL AND (
		EXISTS (SELECT 1 FROM workspace_memberships oa_m -- TENANT-EXEMPT: bound to the user's own workspace
		          JOIN roles oa_r ON oa_r.id = oa_m.role_id AND oa_r.workspace_id = oa_m.workspace_id
		         WHERE oa_m.workspace_id = u.workspace_id AND oa_m.user_id = u.id
		           AND oa_m.status = 'active' AND LOWER(oa_r.name) IN ('owner', 'admin'))
		OR (NOT EXISTS (SELECT 1 FROM workspace_memberships oa_m2 -- TENANT-EXEMPT: bound to the user's own workspace
		                 WHERE oa_m2.workspace_id = u.workspace_id AND oa_m2.user_id = u.id)
		    AND EXISTS (SELECT 1 FROM workspaces oa_w -- TENANT-EXEMPT: the tenant registry row of the user's own workspace
		                 WHERE oa_w.id = u.workspace_id
		                   AND (oa_w.owner_user_id = u.id
		                        OR (oa_w.owner_user_id IS NULL AND LOWER(oa_w.email) = LOWER(u.email))))))`

// Refusal is a sign-in refusal with the status and machine code the API
// answers (wt/CONTRACT-members.md).
type Refusal struct {
	Status  int
	Code    string
	Message string
}

func (r *Refusal) Error() string { return r.Code + ": " + r.Message }

// Body is the JSON body a handler answers for the refusal.
func (r *Refusal) Body() map[string]interface{} {
	return map[string]interface{}{"error": r.Message, "code": r.Code}
}

var (
	ErrInvalidCredentials = &Refusal{http.StatusUnauthorized, "invalid_credentials", "Invalid credentials"}
	ErrAccountDisabled    = &Refusal{http.StatusUnauthorized, "account_disabled", "Account is disabled"}
	ErrTemporaryExpired   = &Refusal{http.StatusUnauthorized, "temporary_password_expired",
		"Temporary password has expired. Please use forgot password to reset."}
	ErrNotOperator = &Refusal{http.StatusForbidden, "not_a_console_member",
		"This account is not an administrator of this workspace."}
	ErrSuspended = &Refusal{http.StatusForbidden, "membership_suspended",
		"Your access to this workspace is suspended. Ask an administrator to reactivate it."}
	ErrRemoved = &Refusal{http.StatusForbidden, "membership_removed",
		"Your access to this workspace was removed."}
	ErrInvitationPending = &Refusal{http.StatusForbidden, "invitation_pending",
		"Your invitation to this workspace has not been accepted yet."}
)

// Locked is returned while the account's password counter is locked.
type Locked struct{ Until time.Time }

func (l *Locked) Error() string { return "account locked" }

// AsRefusal returns err as a *Refusal when it is one.
func AsRefusal(err error) (*Refusal, bool) {
	var r *Refusal
	if errors.As(err, &r) {
		return r, true
	}
	return nil, false
}

// Principal is an eligible console operator of a workspace.
type Principal struct {
	WorkspaceID  uuid.UUID
	UserID       uuid.UUID
	Email        string
	Name         string
	MembershipID *uuid.UUID
	// Role is the membership's role, or "owner" for a legacy owner without one.
	Role  string
	Owner bool
}

// Check decides whether userID may hold a console session in ws now. A
// non-eligible person is a *Refusal; a database failure is returned as is
// (callers fail closed).
func Check(ctx context.Context, db *sql.DB, ws, userID uuid.UUID) (*Principal, error) {
	if db == nil || ws == uuid.Nil || userID == uuid.Nil {
		return nil, ErrNotOperator
	}
	var (
		p                     = &Principal{WorkspaceID: ws, UserID: userID}
		active, deleted, home bool
		name                  sql.NullString
		mID                   uuid.NullUUID
		mStatus, mRole        sql.NullString
		owner                 bool
	)
	// TENANT-EXEMPT: the eligibility check that establishes the console session; every row is bound to the verified (workspace, user) pair.
	err := db.QueryRowContext(ctx, `
		SELECT u.email, COALESCE(u.name, ''), COALESCE(u.active, false), u.deleted_at IS NOT NULL,
		       COALESCE(u.workspace_id = $1, false),
		       m.id, m.status, LOWER(r.name),
		       COALESCE(w.owner_user_id = u.id OR (w.owner_user_id IS NULL AND u.workspace_id = w.id AND LOWER(w.email) = LOWER(u.email)), false)
		  FROM users u
		  JOIN workspaces w ON w.id = $1
		  LEFT JOIN workspace_memberships m ON m.workspace_id = $1 AND m.user_id = u.id
		  LEFT JOIN roles r ON r.id = m.role_id AND r.workspace_id = m.workspace_id
		 WHERE u.id = $2`, ws, userID).Scan(&p.Email, &name, &active, &deleted, &home, &mID, &mStatus, &mRole, &owner)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotOperator
	}
	if err != nil {
		return nil, err
	}
	p.Name = name.String
	p.Owner = owner
	if !active || deleted {
		return nil, ErrAccountDisabled
	}
	if !mID.Valid {
		// No membership row: only the home workspace's owner (legacy).
		if home && owner {
			p.Role = "owner"
			return p, nil
		}
		return nil, ErrNotOperator
	}
	id := mID.UUID
	p.MembershipID = &id
	p.Role = mRole.String
	switch mStatus.String {
	case "active":
		if !IsConsoleRole(mRole.String) {
			return nil, ErrNotOperator
		}
		return p, nil
	case "suspended":
		return nil, ErrSuspended
	case "removed", "left":
		return nil, ErrRemoved
	case "invited":
		return nil, ErrInvitationPending
	default:
		return nil, ErrNotOperator
	}
}

// Account is what the password step reads of the account an email names in
// a workspace.
type Account struct {
	UserID                     uuid.UUID
	Email                      string
	PasswordHash               string
	Active                     bool
	TemporaryPassword          bool
	TemporaryPasswordExpiresAt *time.Time
}

// FindAccount returns the account of email in ws (case-insensitive), or
// sql.ErrNoRows. Pre-auth: the workspace was resolved from a verified domain.
func FindAccount(ctx context.Context, db *sql.DB, ws uuid.UUID, email string) (*Account, error) {
	a := &Account{}
	var hash sql.NullString
	var tempExp sql.NullTime
	// TENANT-EXEMPT: pre-auth sign-in; the workspace was resolved from its verified domain and binds the lookup.
	err := db.QueryRowContext(ctx, `
		SELECT id, email, COALESCE(password_hash, ''), COALESCE(active, false),
		       COALESCE(temporary_password, false), temporary_password_expires_at
		  FROM users
		 WHERE workspace_id = $1 AND LOWER(email) = LOWER($2) AND deleted_at IS NULL
		 ORDER BY created_at ASC LIMIT 1`, ws, strings.TrimSpace(email)).
		Scan(&a.UserID, &a.Email, &hash, &a.Active, &a.TemporaryPassword, &tempExp)
	if err != nil {
		return nil, err
	}
	a.PasswordHash = hash.String
	if tempExp.Valid {
		t := tempExp.Time
		a.TemporaryPasswordExpiresAt = &t
	}
	return a, nil
}

// PasswordMatches reports whether password is the account's.
func PasswordMatches(hash, password string) bool {
	if hash == "" || password == "" {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

// LockoutGate is the account-lockout counter the password step uses (the
// internal/lockout package in production; replaced in unit tests).
type LockoutGate interface {
	Locked(ctx context.Context, ws uuid.UUID, subject string) (bool, time.Time)
	Fail(ctx context.Context, ws uuid.UUID, subject string) (bool, time.Time)
	Succeed(ctx context.Context, ws uuid.UUID, subject string)
}

// PasswordSignIn is the password step both admin login endpoints share:
// resolve the account of email in ws, refuse a locked account, verify the
// password, apply the temporary-password expiry, then the eligibility rule.
// Every identity in the result is the RESOLVED person's; the workspace only
// supplies context (AS-250). Unknown email and wrong password are the same
// ErrInvalidCredentials. A disabled account is refused before the password
// is checked, as before.
func PasswordSignIn(ctx context.Context, db *sql.DB, lock LockoutGate, ws uuid.UUID, email, password string) (*Principal, *Account, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if lock != nil {
		if locked, until := lock.Locked(ctx, ws, email); locked {
			return nil, nil, &Locked{Until: until}
		}
	}
	acct, err := FindAccount(ctx, db, ws, email)
	if errors.Is(err, sql.ErrNoRows) {
		// Same cost as a real comparison, so timing does not reveal accounts.
		_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(password))
		if lock != nil {
			if locked, until := lock.Fail(ctx, ws, email); locked {
				return nil, nil, &Locked{Until: until}
			}
		}
		return nil, nil, ErrInvalidCredentials
	}
	if err != nil {
		return nil, nil, err
	}
	if !acct.Active {
		return nil, acct, ErrAccountDisabled
	}
	if !PasswordMatches(acct.PasswordHash, password) {
		if lock != nil {
			if locked, until := lock.Fail(ctx, ws, email); locked {
				return nil, acct, &Locked{Until: until}
			}
		}
		return nil, acct, ErrInvalidCredentials
	}
	if lock != nil {
		lock.Succeed(ctx, ws, email)
	}
	if acct.TemporaryPassword && acct.TemporaryPasswordExpiresAt != nil && time.Now().After(*acct.TemporaryPasswordExpiresAt) {
		return nil, acct, ErrTemporaryExpired
	}
	p, err := Check(ctx, db, ws, acct.UserID)
	if err != nil {
		return nil, acct, err
	}
	return p, acct, nil
}

// dummyHash is a bcrypt hash of a random value, compared against when no
// account matched.
var dummyHash = func() []byte {
	h, _ := bcrypt.GenerateFromPassword([]byte(uuid.NewString()), bcrypt.DefaultCost)
	return h
}()

// EndSessions ends every console session of userID in ws issued until now
// (the per-request check refuses a token whose iat is not after
// sessions_revoked_before) and voids the person's unfinished sign-ins (login
// tickets). Run it in the transaction that suspends or removes the member
// (tx is that workspace's row-level security transaction).
func EndSessions(ctx context.Context, tx tenancy.Querier, ws, userID uuid.UUID) error {
	ctx = tenancy.WithContext(ctx, tenancy.Context{WorkspaceID: ws})
	if _, err := tenancy.ExecContext(ctx, tx, `
		UPDATE workspace_memberships SET sessions_revoked_before = now(), updated_at = now()
		 WHERE workspace_id = $1 AND user_id = $2`, userID); err != nil {
		return err
	}
	_, err := tenancy.ExecContext(ctx, tx, `
		UPDATE login_tickets SET consumed_at = now()
		 WHERE workspace_id = $1 AND user_id = $2 AND consumed_at IS NULL`, userID)
	return err
}
