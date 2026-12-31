package services

import (
	"context"
	"database/sql/driver"
	"hash/fnv"
	"log"

	"gorm.io/gorm"
)

// tryAdvisoryLock takes the session-level Postgres advisory lock key on a
// connection of its own, and reports whether it got it. The lock belongs to
// that database session: taken or released through the pool, the two statements
// can land on different sessions, which leaves the lock held. Call release when
// got is true.
func tryAdvisoryLock(ctx context.Context, db *gorm.DB, key int64) (release func(), got bool, err error) {
	sqlDB, err := db.DB()
	if err != nil {
		return nil, false, err
	}
	conn, err := sqlDB.Conn(ctx)
	if err != nil {
		return nil, false, err
	}
	if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock($1)`, key).Scan(&got); err != nil || !got {
		conn.Close()
		return nil, false, err
	}
	return func() {
		defer conn.Close()
		if _, err := conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, key); err != nil {
			log.Printf("[advisory-lock] unlock failed: %v", err)
			// End the session, and the lock with it, instead of pooling it.
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		}
	}, true, nil
}

// RunAsLeader runs fn only if this replica holds the Postgres advisory lock
// for name, so periodic jobs run once across replicas instead of once per
// replica (duplicate Hydra calls and reminder emails, AS-037). The lock is
// session-level on a dedicated connection and released when fn returns.
func RunAsLeader(ctx context.Context, db *gorm.DB, name string, fn func()) {
	h := fnv.New64a()
	_, _ = h.Write([]byte("authsec-job:" + name))
	release, got, err := tryAdvisoryLock(ctx, db, int64(h.Sum64()))
	if err != nil {
		log.Printf("[leader] %s: %v", name, err)
		return
	}
	if !got {
		return // another replica is running it
	}
	defer release()
	fn()
}
