package services

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"log"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/database"
	"github.com/authsec-ai/authsec/internal/operatorauth"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/utils"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

// Workspace invitations (AS-253, migration 445). An administrator invites a
// person by email; the person gets a single-use link
// (<console>/accept-invitation?ws=<ws>#token=<token>), opens it, sets their own
// password and enrols their own second factor. Only the SHA-256 of the token
// is stored. A resend replaces it (the old link dies) and renews the expiry.
// Accepting creates or activates the user, the admin role binding and the
// membership in ONE transaction; nothing is left half-made on a failure.
// Email delivery is recorded apart from the invitation's status, so a failed
// email leaves a pending invitation that can be re-sent.

// InvitationTTL is how long an invitation link stays valid after it is sent.
const InvitationTTL = 7 * 24 * time.Hour

// InvitationRoleAdmin is the one role the first release invites.
const InvitationRoleAdmin = "admin"

// InvitationAcceptPath is the console route the link opens.
const InvitationAcceptPath = "/accept-invitation"

// InvitationAcceptStepHook, when set, runs before each write of an
// acceptance ("user", "role_binding", "membership"); an error aborts and
// rolls the acceptance back. Tests use it as a failpoint; nil in production.
var InvitationAcceptStepHook func(step string) error

// Invitation statuses as the API names them.
const (
	InvitationPending   = "pending"
	InvitationExpired   = "expired"
	InvitationAccepted  = "accepted"
	InvitationCancelled = "cancelled"
)

// InvitationPerson names who invited.
type InvitationPerson struct {
	UserID *uuid.UUID `json:"user_id,omitempty"`
	Email  string     `json:"email"`
	Name   string     `json:"name"`
}

// InvitationDelivery is the email's state, apart from the invitation's.
type InvitationDelivery struct {
	Status        string     `json:"status"`
	Attempts      int        `json:"attempts"`
	LastAttemptAt *time.Time `json:"last_attempt_at"`
	LastError     *string    `json:"last_error"`
}

// WorkspaceInvitation is an invitation as the API shows it.
type WorkspaceInvitation struct {
	ID             uuid.UUID          `json:"id"`
	WorkspaceID    uuid.UUID          `json:"workspace_id"`
	Email          string             `json:"email"`
	Name           string             `json:"name"`
	Role           string             `json:"role"`
	Status         string             `json:"status"`
	InvitedBy      InvitationPerson   `json:"invited_by"`
	CreatedAt      time.Time          `json:"created_at"`
	ExpiresAt      time.Time          `json:"expires_at"`
	AcceptedAt     *time.Time         `json:"accepted_at"`
	CancelledAt    *time.Time         `json:"cancelled_at"`
	AcceptedUserID *uuid.UUID         `json:"accepted_user_id"`
	AccountExists  bool               `json:"account_exists"`
	Delivery       InvitationDelivery `json:"delivery"`
}

var (
	errInvitationNotPending = memberErr(http.StatusConflict, "invitation_not_pending",
		"This invitation was already accepted or cancelled.", nil)
	ErrInvitationNotFound = memberErr(http.StatusNotFound, "invitation_not_found",
		"This invitation link is not valid. It may have been replaced by a newer one.", nil)
	ErrInvitationExpired = memberErr(http.StatusGone, "invitation_expired",
		"This invitation has expired. Ask an administrator to send it again.", nil)
	ErrInvitationCancelled = memberErr(http.StatusGone, "invitation_cancelled",
		"This invitation was cancelled.", nil)
	ErrInvitationAccepted = memberErr(http.StatusConflict, "invitation_accepted",
		"This invitation was already accepted. Sign in instead.", map[string]interface{}{"sign_in": true})
)

// NormalizeInvitationRole validates the requested role (a name, or the id of
// the workspace's admin role) and returns "admin"; anything else is 422
// role_not_supported.
func NormalizeInvitationRole(role string, adminRoleID uuid.UUID) (string, error) {
	r := strings.ToLower(strings.TrimSpace(role))
	if r == "" || r == InvitationRoleAdmin || r == "administrator" {
		return InvitationRoleAdmin, nil
	}
	if id, err := uuid.Parse(r); err == nil && adminRoleID != uuid.Nil && id == adminRoleID {
		return InvitationRoleAdmin, nil
	}
	return "", memberErr(http.StatusUnprocessableEntity, "role_not_supported",
		"Only administrators can be invited for now.", map[string]interface{}{"supported": []string{InvitationRoleAdmin}})
}

// WorkspaceAdminRoleID returns the id of ws's admin role (uuid.Nil if none).
func (s *WorkspaceMembers) WorkspaceAdminRoleID(ctx context.Context, ws uuid.UUID) (uuid.UUID, error) {
	ctx = wsCtx(ctx, ws)
	var id uuid.UUID
	err := tenancy.QueryRowContext(ctx, s.db, `SELECT id FROM roles WHERE workspace_id = $1 AND LOWER(name) = 'admin' ORDER BY created_at LIMIT 1`, nil, &id)
	if errors.Is(err, tenancy.ErrNotFound) {
		return uuid.Nil, nil
	}
	return id, err
}

func newInvitationToken() (token, hash string, err error) {
	raw := make([]byte, 32)
	if _, err = rand.Read(raw); err != nil {
		return "", "", err
	}
	token = base64.RawURLEncoding.EncodeToString(raw)
	return token, invitationTokenHash(token), nil
}

func invitationTokenHash(token string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(token)))
	return hex.EncodeToString(sum[:])
}

// invitationSelect reads invitations of $1 with the inviter and whether the
// email has an account there.
const invitationSelect = `
	SELECT i.id, i.workspace_id, i.email, i.name, i.role, i.status, i.invited_by,
	       COALESCE(iu.email, ''), COALESCE(iu.name, ''),
	       i.created_at, i.expires_at, i.accepted_at, i.cancelled_at, i.accepted_user_id,
	       EXISTS (SELECT 1 FROM users eu WHERE eu.workspace_id = i.workspace_id AND LOWER(eu.email) = i.email AND eu.deleted_at IS NULL), -- TENANT-EXEMPT: bound to the invitation's workspace (i.workspace_id = $1)
	       i.delivery_status, i.delivery_attempts, i.delivery_last_at, i.delivery_last_error
	  FROM workspace_invitations i
	  LEFT JOIN users iu ON iu.id = i.invited_by
	 WHERE i.workspace_id = $1`

func scanInvitation(scan func(dest ...interface{}) error) (*WorkspaceInvitation, error) {
	var (
		inv                     WorkspaceInvitation
		invitedBy, acceptedUser uuid.NullUUID
		acceptedAt, cancelledAt sql.NullTime
		deliveryLast            sql.NullTime
		deliveryErr             sql.NullString
		status                  string
	)
	if err := scan(&inv.ID, &inv.WorkspaceID, &inv.Email, &inv.Name, &inv.Role, &status, &invitedBy,
		&inv.InvitedBy.Email, &inv.InvitedBy.Name, &inv.CreatedAt, &inv.ExpiresAt, &acceptedAt, &cancelledAt, &acceptedUser,
		&inv.AccountExists, &inv.Delivery.Status, &inv.Delivery.Attempts, &deliveryLast, &deliveryErr); err != nil {
		return nil, err
	}
	if invitedBy.Valid {
		id := invitedBy.UUID
		inv.InvitedBy.UserID = &id
	}
	if acceptedUser.Valid {
		id := acceptedUser.UUID
		inv.AcceptedUserID = &id
	}
	if acceptedAt.Valid {
		t := acceptedAt.Time
		inv.AcceptedAt = &t
	}
	if cancelledAt.Valid {
		t := cancelledAt.Time
		inv.CancelledAt = &t
	}
	if deliveryLast.Valid {
		t := deliveryLast.Time
		inv.Delivery.LastAttemptAt = &t
	}
	if deliveryErr.Valid {
		e := deliveryErr.String
		inv.Delivery.LastError = &e
	}
	inv.Status = status
	if status == InvitationPending && time.Now().After(inv.ExpiresAt) {
		inv.Status = InvitationExpired
	}
	return &inv, nil
}

func getInvitation(ctx context.Context, q tenancy.Querier, id uuid.UUID) (*WorkspaceInvitation, error) {
	var inv *WorkspaceInvitation
	rows, err := tenancy.QueryContext(ctx, q, invitationSelect+` AND i.id = $2`, id)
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
	inv, err = scanInvitation(rows.Scan)
	if err != nil {
		return nil, err
	}
	return inv, rows.Close()
}

// ListInvitations lists ws's invitations: "open" (default; pending and
// expired) or "all".
func (s *WorkspaceMembers) ListInvitations(ctx context.Context, ws uuid.UUID, filter string) ([]WorkspaceInvitation, error) {
	ctx = wsCtx(ctx, ws)
	out := []WorkspaceInvitation{}
	err := tenancy.WithTx(ctx, s.db, ws, func(tx *sql.Tx) error {
		q := invitationSelect
		if filter != "all" {
			q += ` AND i.status = 'pending'`
		}
		rows, err := tenancy.QueryContext(ctx, tx, q+` ORDER BY i.created_at DESC`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			inv, err := scanInvitation(rows.Scan)
			if err != nil {
				return err
			}
			out = append(out, *inv)
		}
		return rows.Err()
	})
	return out, err
}

// NormalizeInvitationEmail validates and lower-cases an invited email.
func NormalizeInvitationEmail(email string) (string, error) {
	e := strings.ToLower(strings.TrimSpace(email))
	if a, err := mail.ParseAddress(e); err != nil || a.Address != e {
		return "", memberErr(http.StatusBadRequest, "invalid_email", "A valid email address is required.", nil)
	}
	return e, nil
}

// CreateInvitation invites email to ws as an administrator and emails the
// link. The invitation is created even when the email cannot be sent (see
// its delivery).
func (s *WorkspaceMembers) CreateInvitation(ctx context.Context, ws, inviter uuid.UUID, email, name, role string) (*WorkspaceInvitation, error) {
	email, err := NormalizeInvitationEmail(email)
	if err != nil {
		return nil, err
	}
	if role != InvitationRoleAdmin {
		return nil, memberErr(http.StatusUnprocessableEntity, "role_not_supported",
			"Only administrators can be invited for now.", map[string]interface{}{"supported": []string{InvitationRoleAdmin}})
	}
	token, hash, err := newInvitationToken()
	if err != nil {
		return nil, err
	}
	ctx = wsCtx(ctx, ws)
	var id uuid.UUID
	err = tenancy.WithTx(ctx, s.db, ws, func(tx *sql.Tx) error {
		// An account with this email in the workspace: refuse what an
		// invitation cannot fix.
		var userID uuid.UUID
		var mStatus, mRole sql.NullString
		err := tenancy.QueryRowContext(ctx, tx, `
			SELECT u.id, m.status, LOWER(r.name)
			  FROM users u
			  LEFT JOIN workspace_memberships m ON m.workspace_id = u.workspace_id AND m.user_id = u.id
			  LEFT JOIN roles r ON r.id = m.role_id AND r.workspace_id = m.workspace_id
			 WHERE u.workspace_id = $1 AND LOWER(u.email) = $2 AND u.deleted_at IS NULL
			 ORDER BY u.created_at LIMIT 1`, []interface{}{email}, &userID, &mStatus, &mRole)
		switch {
		case errors.Is(err, tenancy.ErrNotFound):
		case err != nil:
			return err
		case mStatus.String == "active" && operatorauth.IsConsoleRole(mRole.String):
			return memberErr(http.StatusConflict, "already_member", "This person is already an administrator of this workspace.",
				map[string]interface{}{"user_id": userID})
		case mStatus.String == "suspended":
			return memberErr(http.StatusConflict, "member_suspended", "This person's access is suspended; reactivate them instead.",
				map[string]interface{}{"user_id": userID})
		}
		var open uuid.UUID
		err = tenancy.QueryRowContext(ctx, tx, `SELECT id FROM workspace_invitations
			 WHERE workspace_id = $1 AND email = $2 AND status = 'pending'`, []interface{}{email}, &open)
		if err == nil {
			return memberErr(http.StatusConflict, "invitation_pending", "An invitation to this email is already open; resend it instead.",
				map[string]interface{}{"invitation_id": open})
		}
		if !errors.Is(err, tenancy.ErrNotFound) {
			return err
		}
		id = uuid.New()
		res, err := tenancy.ExecContext(ctx, tx, `
			INSERT INTO workspace_invitations (workspace_id, id, email, name, role, token_hash, status, invited_by, expires_at)
			SELECT $1, $2, $3, $4, $5, $6, 'pending', $7, now() + $8::interval
			 WHERE NOT EXISTS (SELECT 1 FROM workspace_invitations x
			                    WHERE x.workspace_id = $1 AND x.email = $3 AND x.status = 'pending')`,
			id, email, strings.TrimSpace(name), role, hash, nullableUUID(inviter), intervalString(InvitationTTL))
		var pqErr *pq.Error
		if errors.As(err, &pqErr) && pqErr.Code == "23505" {
			return memberErr(http.StatusConflict, "invitation_pending", "An invitation to this email is already open; resend it instead.", nil)
		}
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return memberErr(http.StatusConflict, "invitation_pending", "An invitation to this email is already open; resend it instead.", nil)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	s.deliver(ctx, ws, id, token)
	return s.GetInvitation(ctx, ws, id)
}

// GetInvitation returns one invitation of ws (404 for another workspace's).
func (s *WorkspaceMembers) GetInvitation(ctx context.Context, ws, id uuid.UUID) (*WorkspaceInvitation, error) {
	ctx = wsCtx(ctx, ws)
	var inv *WorkspaceInvitation
	err := tenancy.WithTx(ctx, s.db, ws, func(tx *sql.Tx) error {
		var err error
		inv, err = getInvitation(ctx, tx, id)
		return err
	})
	return inv, err
}

// ResendInvitation gives a pending (or expired) invitation a new token and
// expiry, which kills the previous link, and emails it again.
func (s *WorkspaceMembers) ResendInvitation(ctx context.Context, ws, id uuid.UUID) (*WorkspaceInvitation, error) {
	token, hash, err := newInvitationToken()
	if err != nil {
		return nil, err
	}
	ctx = wsCtx(ctx, ws)
	err = tenancy.WithTx(ctx, s.db, ws, func(tx *sql.Tx) error {
		var status string
		err := tenancy.QueryRowContext(ctx, tx, `SELECT status FROM workspace_invitations WHERE workspace_id = $1 AND id = $2 FOR UPDATE`,
			[]interface{}{id}, &status)
		if errors.Is(err, tenancy.ErrNotFound) {
			return ErrMemberNotFound
		}
		if err != nil {
			return err
		}
		if status != "pending" {
			return errInvitationNotPending
		}
		_, err = tenancy.ExecContext(ctx, tx, `UPDATE workspace_invitations
			   SET token_hash = $3, expires_at = now() + $4::interval, updated_at = now()
			 WHERE workspace_id = $1 AND id = $2`, id, hash, intervalString(InvitationTTL))
		return err
	})
	if err != nil {
		return nil, err
	}
	s.deliver(ctx, ws, id, token)
	return s.GetInvitation(ctx, ws, id)
}

// CancelInvitation cancels a pending invitation (a cancelled one: no-op).
func (s *WorkspaceMembers) CancelInvitation(ctx context.Context, ws, actor, id uuid.UUID) (*WorkspaceInvitation, error) {
	ctx = wsCtx(ctx, ws)
	var inv *WorkspaceInvitation
	err := tenancy.WithTx(ctx, s.db, ws, func(tx *sql.Tx) error {
		var status string
		err := tenancy.QueryRowContext(ctx, tx, `SELECT status FROM workspace_invitations WHERE workspace_id = $1 AND id = $2 FOR UPDATE`,
			[]interface{}{id}, &status)
		if errors.Is(err, tenancy.ErrNotFound) {
			return ErrMemberNotFound
		}
		if err != nil {
			return err
		}
		switch status {
		case "accepted":
			return errInvitationNotPending
		case "pending":
			if _, err := tenancy.ExecContext(ctx, tx, `UPDATE workspace_invitations
				   SET status = 'cancelled', cancelled_at = now(), cancelled_by = $3, updated_at = now()
				 WHERE workspace_id = $1 AND id = $2`, id, nullableUUID(actor)); err != nil {
				return err
			}
		}
		inv, err = getInvitation(ctx, tx, id)
		return err
	})
	return inv, err
}

// deliver emails the invitation link and records the delivery's outcome. It
// never fails the operation: the invitation stays pending and re-sendable.
func (s *WorkspaceMembers) deliver(ctx context.Context, ws, id uuid.UUID, token string) {
	ctx = wsCtx(ctx, ws)
	status, lastErr := "sent", ""
	var (
		email, wsName, inviterName, inviterEmail string
		expires                                  time.Time
	)
	err := tenancy.WithTx(ctx, s.db, ws, func(tx *sql.Tx) error {
		return tenancy.QueryRowContext(ctx, tx, `
			SELECT i.email, COALESCE(w.name, ''), COALESCE(iu.name, ''), COALESCE(iu.email, ''), i.expires_at
			  FROM workspace_invitations i
			  JOIN workspaces w ON w.id = i.workspace_id
			  LEFT JOIN users iu ON iu.id = i.invited_by
			 WHERE i.workspace_id = $1 AND i.id = $2`, []interface{}{id}, &email, &wsName, &inviterName, &inviterEmail, &expires)
	})
	if err != nil {
		log.Printf("invitation %s: cannot read it to deliver: %v", id, err)
		return
	}
	link := ConsoleLink(ws, InvitationAcceptPath+"#token="+token)
	if link == "" {
		status, lastErr = "not_configured", "The console address (IGA_UI_ORIGIN) is not configured, so no link can be sent."
	} else if err := utils.SendInvitationEmail(email, utils.InvitationEmail{
		WorkspaceName: wsName, InviterName: inviterName, InviterEmail: inviterEmail, Link: link, ExpiresAt: expires,
	}); err != nil {
		status, lastErr = "failed", deliveryReason(err)
	}
	err = tenancy.WithTx(ctx, s.db, ws, func(tx *sql.Tx) error {
		_, err := tenancy.ExecContext(ctx, tx, `UPDATE workspace_invitations
			   SET delivery_status = $3, delivery_attempts = delivery_attempts + 1, delivery_last_at = now(),
			       delivery_last_error = NULLIF($4, ''), updated_at = now()
			 WHERE workspace_id = $1 AND id = $2`, id, status, lastErr)
		return err
	})
	if err != nil {
		log.Printf("invitation %s: failed to record delivery: %v", id, err)
	}
}

// deliveryReason is a short reason for a failed email, never a secret.
func deliveryReason(err error) string {
	if errors.Is(err, utils.ErrSMTPNotConfigured) {
		return "Email is not configured on this server."
	}
	return "The email could not be sent."
}

// InvitationPreview is what the public validate endpoint shows.
type InvitationPreview struct {
	Email         string    `json:"email"`
	Name          string    `json:"name"`
	Role          string    `json:"role"`
	ExpiresAt     time.Time `json:"expires_at"`
	AccountExists bool      `json:"account_exists"`
	Workspace     struct {
		ID              uuid.UUID `json:"id"`
		Name            string    `json:"name"`
		WorkspaceDomain string    `json:"workspace_domain"`
	} `json:"workspace"`
	InvitedBy struct {
		Name  string `json:"name"`
		Email string `json:"email"`
	} `json:"invited_by"`

	id     uuid.UUID
	status string
}

// lookupInvitationToken finds the invitation a token names (pre-auth: the
// workspace comes from the row) and refuses one that cannot be accepted.
func (s *WorkspaceMembers) lookupInvitationToken(ctx context.Context, token string) (*InvitationPreview, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, ErrInvitationNotFound
	}
	p := &InvitationPreview{}
	var expires time.Time
	// TENANT-EXEMPT: pre-auth invitation link; the row is found by the hash of its random single-use token and decides the workspace.
	err := s.db.QueryRowContext(ctx, `
		SELECT i.id, i.workspace_id, i.email, i.name, i.role, i.status, i.expires_at,
		       COALESCE(w.name, ''), COALESCE(w.workspace_domain, ''),
		       COALESCE(iu.name, ''), COALESCE(iu.email, ''),
		       EXISTS (SELECT 1 FROM users eu WHERE eu.workspace_id = i.workspace_id AND LOWER(eu.email) = i.email AND eu.deleted_at IS NULL)
		  FROM workspace_invitations i
		  JOIN workspaces w ON w.id = i.workspace_id
		  LEFT JOIN users iu ON iu.id = i.invited_by
		 WHERE i.token_hash = $1`, invitationTokenHash(token)).
		Scan(&p.id, &p.Workspace.ID, &p.Email, &p.Name, &p.Role, &p.status, &expires,
			&p.Workspace.Name, &p.Workspace.WorkspaceDomain, &p.InvitedBy.Name, &p.InvitedBy.Email, &p.AccountExists)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrInvitationNotFound
	}
	if err != nil {
		return nil, err
	}
	p.ExpiresAt = expires
	switch {
	case p.status == "accepted":
		return p, ErrInvitationAccepted
	case p.status == "cancelled":
		return p, ErrInvitationCancelled
	case time.Now().After(expires):
		return p, ErrInvitationExpired
	}
	return p, nil
}

// ValidateInvitation answers the public validate endpoint.
func (s *WorkspaceMembers) ValidateInvitation(ctx context.Context, token string) (*InvitationPreview, error) {
	p, err := s.lookupInvitationToken(ctx, token)
	if err != nil {
		return nil, err
	}
	return p, nil
}

// AcceptedInvitation is the result of an acceptance.
type AcceptedInvitation struct {
	WorkspaceID     uuid.UUID
	WorkspaceDomain string
	UserID          uuid.UUID
	MembershipID    uuid.UUID
	Email           string
	CreatedAccount  bool
}

// AcceptInvitation accepts the invitation a token names: a new account gets
// password (which must meet the policy); an existing account of the email in
// the workspace must prove itself with its current password, which is not
// changed. One transaction creates or activates the user, the admin role
// binding and the active membership and marks the invitation accepted. A
// second acceptance is refused (409 invitation_accepted) and never makes a
// second account or membership.
func (s *WorkspaceMembers) AcceptInvitation(ctx context.Context, token, password, name string) (*AcceptedInvitation, error) {
	p, err := s.lookupInvitationToken(ctx, token)
	if err != nil {
		return nil, err
	}
	if !p.AccountExists {
		if err := utils.ValidatePassword(password); err != nil {
			return nil, memberErr(http.StatusUnprocessableEntity, "password_policy", "The password does not meet the policy.",
				map[string]interface{}{"reason": err.Error()})
		}
	}
	ws := p.Workspace.ID
	ctx = wsCtx(ctx, ws)
	res := &AcceptedInvitation{WorkspaceID: ws, WorkspaceDomain: p.Workspace.WorkspaceDomain}
	step := func(name string) error {
		if InvitationAcceptStepHook != nil {
			return InvitationAcceptStepHook(name)
		}
		return nil
	}
	err = tenancy.WithTx(ctx, s.db, ws, func(tx *sql.Tx) error {
		// Claim the invitation first: of two concurrent acceptances one wins.
		err := tenancy.QueryRowContext(ctx, tx, `UPDATE workspace_invitations
			   SET status = 'accepted', accepted_at = now(), updated_at = now()
			 WHERE workspace_id = $1 AND id = $2 AND token_hash = $3 AND status = 'pending' AND expires_at > now()
			 RETURNING email`, []interface{}{p.id, invitationTokenHash(token)}, &res.Email)
		if errors.Is(err, tenancy.ErrNotFound) {
			return errInvitationClaimLost
		}
		if err != nil {
			return err
		}
		displayName := strings.TrimSpace(name)
		if displayName == "" {
			displayName = p.Name
		}

		var hash string
		err = tenancy.QueryRowContext(ctx, tx, `SELECT id, COALESCE(password_hash, '') FROM users
			 WHERE workspace_id = $1 AND LOWER(email) = $2 AND deleted_at IS NULL
			 ORDER BY created_at LIMIT 1 FOR UPDATE`, []interface{}{res.Email}, &res.UserID, &hash)
		switch {
		case err == nil:
			if !operatorauth.PasswordMatches(hash, password) {
				return operatorauth.ErrInvalidCredentials
			}
			if err := step("user"); err != nil {
				return err
			}
			if _, err := tenancy.ExecContext(ctx, tx, `UPDATE users SET active = true, updated_at = now(),
				       name = CASE WHEN COALESCE(name, '') IN ('', 'Not Provided') AND $3 <> '' THEN $3 ELSE name END
				 WHERE workspace_id = $1 AND id = $2`, res.UserID, displayName); err != nil {
				return err
			}
		case errors.Is(err, tenancy.ErrNotFound):
			hashed, err := utils.HashPassword(password)
			if err != nil {
				return err
			}
			if err := step("user"); err != nil {
				return err
			}
			res.UserID = uuid.New()
			res.CreatedAccount = true
			if displayName == "" {
				displayName = res.Email
			}
			if _, err := tenancy.ExecContext(ctx, tx, `
				INSERT INTO users (workspace_id, id, client_id, project_id, email, username, name, password_hash,
				                   workspace_domain, provider, active, invited_by, invited_at, created_at, updated_at)
				SELECT $1, $2, $3,
				       (SELECT ou.project_id FROM users ou JOIN workspaces ow ON ow.owner_user_id = ou.id
				         WHERE ou.workspace_id = $1 AND ow.id = $1 LIMIT 1),
				       $4, $4, $5, $6,
				       COALESCE((SELECT w.workspace_domain FROM workspaces w WHERE w.id = $1), ''),
				       'local', true,
				       (SELECT i.invited_by FROM workspace_invitations i WHERE i.workspace_id = $1 AND i.id = $7),
				       now(), now(), now()`,
				res.UserID, uuid.New(), res.Email, displayName, hashed, p.id); err != nil {
				return err
			}
		default:
			return err
		}

		if err := step("role_binding"); err != nil {
			return err
		}
		roleID, err := database.NewAdminSeedRepository(config.GetDatabase()).EnsureAdminRoleAndPermissionsTx(ctx, tx)
		if err != nil {
			return err
		}
		if _, err := tenancy.ExecContext(ctx, tx, `
			INSERT INTO role_bindings (id, workspace_id, user_id, role_id, scope_type, scope_id, created_at, updated_at)
			SELECT $2, $1, $3, $4, NULL, NULL, now(), now()
			 WHERE NOT EXISTS (SELECT 1 FROM role_bindings WHERE workspace_id = $1 AND user_id = $3 AND role_id = $4
			                     AND scope_type IS NULL AND scope_id IS NULL)`, uuid.New(), res.UserID, roleID); err != nil {
			return err
		}

		if err := step("membership"); err != nil {
			return err
		}
		if err := tenancy.QueryRowContext(ctx, tx, `
			INSERT INTO workspace_memberships (workspace_id, id, user_id, role_id, status, source, created_at, updated_at)
			VALUES ($1, $2, $3, $4, 'active', 'invite', now(), now())
			ON CONFLICT (workspace_id, user_id) DO UPDATE
			   SET status = 'active', role_id = EXCLUDED.role_id, updated_at = now()
			 WHERE workspace_memberships.workspace_id = $1
			RETURNING id`, []interface{}{uuid.New(), res.UserID, roleID}, &res.MembershipID); err != nil {
			return err
		}
		_, err = tenancy.ExecContext(ctx, tx, `UPDATE workspace_invitations SET accepted_user_id = $3
			 WHERE workspace_id = $1 AND id = $2`, p.id, res.UserID)
		return err
	})
	if errors.Is(err, errInvitationClaimLost) {
		// Accepted, cancelled, replaced or expired since the lookup.
		if _, lerr := s.lookupInvitationToken(ctx, token); lerr != nil {
			return nil, lerr
		}
		return nil, ErrInvitationAccepted
	}
	if err != nil {
		return nil, err
	}
	return res, nil
}

// errInvitationClaimLost: the invitation could not be claimed in the
// acceptance's transaction.
var errInvitationClaimLost = errors.New("invitation no longer pending")

func nullableUUID(id uuid.UUID) interface{} {
	if id == uuid.Nil {
		return nil
	}
	return id
}

// intervalString renders d as a PostgreSQL interval.
func intervalString(d time.Duration) string {
	return strconv.FormatInt(int64(d/time.Second), 10) + " seconds"
}
