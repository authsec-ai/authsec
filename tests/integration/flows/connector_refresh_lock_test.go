//go:build integration

package flows

import (
	"context"
	"sync"
	"testing"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/internal/testsupport"
	"github.com/authsec-ai/authsec/models"
	"github.com/authsec-ai/authsec/services"
	"github.com/google/uuid"
)

// A token refresh gives its advisory lock back also when many run at once. A
// lock left behind on a pooled connection makes every later refresh of that
// connection skip, so it stops working when its access token expires. There are
// more refreshes than pooled connections, so they must not wait for each other.
func Test_ConnectorRefresh_ReleasesItsLock(t *testing.T) {
	testsupport.Get(t)
	pool, err := config.DB.DB()
	if err != nil {
		t.Fatal(err)
	}
	before := pool.Stats().MaxOpenConnections
	pool.SetMaxOpenConns(30)
	defer pool.SetMaxOpenConns(before)
	svc := services.NewConnectorOAuthService(config.DB, nil)
	keys := make([]int64, 200)
	var wg sync.WaitGroup
	for i := range keys {
		// The connection has no provider, so the refresh ends right after the
		// lock; how it ends does not matter here.
		conn := &models.ConnectorConnection{ID: uuid.New(), RefreshTokenPresent: true, VaultPath: "none"}
		keys[i] = int64(conn.ID.ID())
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := svc.Refresh(context.Background(), conn); err == nil {
				t.Error("a refresh without a provider succeeded")
			}
		}()
	}
	wg.Wait()
	var held int64
	if err := config.DB.Raw(`SELECT count(*) FROM pg_locks
		WHERE locktype = 'advisory' AND classid = 0 AND objsubid = 1 AND objid::bigint IN ?`, keys).Scan(&held).Error; err != nil {
		t.Fatal(err)
	}
	if held != 0 {
		t.Fatalf("%d of %d refresh locks are still held", held, len(keys))
	}
}
