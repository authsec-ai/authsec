package admin

import (
	"context"
	"database/sql"
	"log"
	"time"

	"github.com/authsec-ai/authsec/internal/lockout"
	"github.com/authsec-ai/authsec/internal/operatorauth"
	"github.com/google/uuid"
)

// adminPasswordLockout is operatorauth's LockoutGate in production: the admin password
// counter in auth_lockouts (AS-034), shared by both admin login endpoints.
type adminPasswordLockout struct{ db *sql.DB }

// adminPasswordGate returns the admin password lockout counter.
func adminPasswordGate(db *sql.DB) operatorauth.LockoutGate { return adminPasswordLockout{db: db} }

func (l adminPasswordLockout) Locked(ctx context.Context, ws uuid.UUID, subject string) (bool, time.Time) {
	locked, until, err := lockout.Locked(ctx, l.db, ws, lockout.AdminPassword, subject)
	if err != nil {
		log.Printf("operatorauth: lockout check failed: %v", err)
	}
	return locked, until
}

func (l adminPasswordLockout) Fail(ctx context.Context, ws uuid.UUID, subject string) (bool, time.Time) {
	locked, until, err := lockout.Fail(ctx, l.db, ws, lockout.AdminPassword, subject)
	if err != nil {
		log.Printf("operatorauth: failed to record a failed attempt: %v", err)
	}
	return locked, until
}

func (l adminPasswordLockout) Succeed(ctx context.Context, ws uuid.UUID, subject string) {
	if err := lockout.Succeed(ctx, l.db, ws, lockout.AdminPassword, subject); err != nil {
		log.Printf("operatorauth: failed to reset the lockout counter: %v", err)
	}
}
