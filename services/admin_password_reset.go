package services

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"

	"github.com/authsec-ai/authsec/database"
	"github.com/authsec-ai/authsec/internal/lockout"
	"github.com/authsec-ai/authsec/internal/operatorauth"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/utils"
	"github.com/google/uuid"
)

// ErrResetCodeInvalid is the one answer to a reset that proves nothing: a
// wrong, expired, used or locked code, an email that is no admin, and one that
// is an admin in several workspaces with none named. Which it was must not
// reach the caller: it would tell whether the account exists.
var ErrResetCodeInvalid = errors.New("the reset code is wrong or has expired")

// AdminPasswordReset completes an admin's forgotten password with the emailed
// code. The code is issued for one admin account (its email and workspace).
type AdminPasswordReset struct {
	db    *sql.DB
	users *database.AdminUserRepository
}

// NewAdminPasswordReset returns the service on conn.
func NewAdminPasswordReset(conn *database.DBConnection) *AdminPasswordReset {
	return &AdminPasswordReset{db: conn.DB, users: database.NewAdminUserRepository(conn)}
}

// ResetAdmin is the account a reset changed.
type ResetAdmin struct {
	WorkspaceID uuid.UUID
	UserID      uuid.UUID
}

// resetAttempts is the lockout subject that counts wrong codes of one reset
// flow (its otp purpose) for email, apart from the counter of the sign-in codes.
func resetAttempts(purpose, email string) string { return purpose + ":" + email }

// attempt counts one try of a code for email in ws before the code is looked
// at, so that parallel guesses cannot all pass the check first. It reports
// false once the account's tries are used up; a refused try does not extend
// the lock. The per-address request limit does not bound guesses that come
// from many addresses: this does.
func attempt(ctx context.Context, db *sql.DB, ws uuid.UUID, subject string) (bool, error) {
	locked, _, err := lockout.Locked(ctx, db, ws, lockout.OTP, subject)
	if err != nil || locked {
		return false, err
	}
	locked, _, err = lockout.Fail(ctx, db, ws, lockout.OTP, subject)
	return err == nil && !locked, err
}

// proved clears what earlier wrong tries counted.
func proved(ctx context.Context, db *sql.DB, ws uuid.UUID, kind lockout.Kind, subject string) {
	if err := lockout.Succeed(ctx, db, ws, kind, subject); err != nil {
		log.Printf("password reset: failed to clear a counter: %v", err)
	}
}

// Complete sets password for the admin that email names (in the workspace of
// domain, needed when it is an admin in several), if code is that account's
// live, unused code. One transaction consumes the code, changes the password
// and ends the account's sessions: of two uses of a code one wins, and a
// failure leaves the code usable. Second factors stay as they are. The caller
// checks the password policy first.
func (s *AdminPasswordReset) Complete(ctx context.Context, email, domain, code, password string) (*ResetAdmin, error) {
	// Hashed before the account is looked up: the slowest step takes as long
	// for an email that is no admin.
	hash, err := utils.HashPassword(password)
	if err != nil {
		return nil, err
	}
	admin, err := s.users.ResolveAdminForPasswordReset(email, domain)
	if errors.Is(err, sql.ErrNoRows) || errors.Is(err, database.ErrAmbiguousAdminEmail) {
		return nil, ErrResetCodeInvalid
	}
	if err != nil {
		return nil, err
	}
	if admin.WorkspaceID == nil {
		return nil, fmt.Errorf("admin %s has no workspace", admin.ID)
	}
	ws := *admin.WorkspaceID
	attempts := resetAttempts(database.OTPPurposeAdminPasswordReset, email)
	ok, err := attempt(ctx, s.db, ws, attempts)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrResetCodeInvalid
	}
	sctx := wsCtx(ctx, ws)
	err = tenancy.WithTx(sctx, s.db, ws, func(tx *sql.Tx) error {
		var id uuid.UUID
		err := tenancy.QueryRowContext(sctx, tx, `
			DELETE FROM otp_entries
			 WHERE workspace_id = $1 AND purpose = $2 AND email = $3 AND otp = $4
			   AND verified = false AND expires_at > now()
			RETURNING id`, []interface{}{database.OTPPurposeAdminPasswordReset, email, code}, &id)
		if errors.Is(err, tenancy.ErrNotFound) {
			return ErrResetCodeInvalid
		}
		if err != nil {
			return err
		}
		res, err := tenancy.ExecContext(sctx, tx, `
			UPDATE users u SET password_hash = $3, temporary_password = false, temporary_password_expires_at = NULL,
			       failed_login_attempts = 0, account_locked_at = NULL, password_reset_required = false, updated_at = now()
			 WHERE u.workspace_id = $1 AND u.id = $2 AND `+operatorauth.EligibleUserSQL, admin.ID, hash)
		if err != nil {
			return err
		}
		// Suspended or removed since it was resolved.
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return errors.Join(ErrResetCodeInvalid, err)
		}
		if _, err := tenancy.ExecContext(sctx, tx, `
			DELETE FROM otp_entries WHERE workspace_id = $1 AND purpose = $2 AND email = $3`,
			database.OTPPurposeAdminPasswordReset, email); err != nil {
			return err
		}
		return operatorauth.EndSessions(sctx, tx, ws, admin.ID)
	})
	if err != nil {
		return nil, err
	}
	proved(ctx, s.db, ws, lockout.OTP, attempts)
	// Forgetting a password usually locks its counter first.
	proved(ctx, s.db, ws, lockout.AdminPassword, email)
	return &ResetAdmin{WorkspaceID: ws, UserID: admin.ID}, nil
}

// VerifyCode marks a live code of email verified for the older two-step reset
// (POST /forgot-password/verify-otp, then /reset), and counts wrong tries
// against the same limit as Complete. It returns the proof the second step must
// present: the row's new id. The id from before is not secret (it is logged).
func (s *AdminPasswordReset) VerifyCode(ctx context.Context, email, code string) (uuid.UUID, error) {
	return verifyResetCode(ctx, s.db, database.OTPPurposeAdminPasswordReset, email, code)
}

// VerifyEndUserResetCode is VerifyCode for an end user's forgotten password,
// with the same limit on wrong codes.
func VerifyEndUserResetCode(ctx context.Context, db *sql.DB, email, code string) (uuid.UUID, error) {
	return verifyResetCode(ctx, db, database.OTPPurposeEndUserPasswordReset, email, code)
}

func verifyResetCode(ctx context.Context, db *sql.DB, purpose, email, code string) (uuid.UUID, error) {
	attempts := resetAttempts(purpose, email)
	// TENANT-EXEMPT: pre-auth; the workspaces this email's live codes are for.
	rows, err := db.QueryContext(ctx, `
		SELECT DISTINCT workspace_id FROM otp_entries
		 WHERE purpose = $1 AND email = $2 AND verified = false AND expires_at > now() AND workspace_id IS NOT NULL`,
		purpose, email)
	if err != nil {
		return uuid.Nil, err
	}
	defer rows.Close()
	var issued []uuid.UUID
	for rows.Next() {
		var ws uuid.UUID
		if err := rows.Scan(&ws); err != nil {
			return uuid.Nil, err
		}
		issued = append(issued, ws)
	}
	if err := rows.Err(); err != nil {
		return uuid.Nil, err
	}
	for _, ws := range issued {
		ok, err := attempt(ctx, db, ws, attempts)
		if err != nil {
			return uuid.Nil, err
		}
		if !ok {
			continue
		}
		proof := uuid.New()
		res, err := tenancy.ExecContext(wsCtx(ctx, ws), db, `
			UPDATE otp_entries SET verified = true, id = $5, updated_at = now()
			 WHERE workspace_id = $1 AND purpose = $2 AND email = $3 AND otp = $4
			   AND verified = false AND expires_at > now()`,
			purpose, email, code, proof)
		if err != nil {
			return uuid.Nil, err
		}
		if n, err := res.RowsAffected(); err != nil {
			return uuid.Nil, err
		} else if n > 0 {
			proved(ctx, db, ws, lockout.OTP, attempts)
			return proof, nil
		}
	}
	return uuid.Nil, ErrResetCodeInvalid
}
