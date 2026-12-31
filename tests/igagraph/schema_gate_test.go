package igagraph_test

// The graph gate and its schema verification (SPEC §2.8, T1.1, B13/B14).
// There is no switch: main installs the gate on, and the schema decides. It
// replaces the graph branch's table probing, which cached a transient database
// error as "absent" for the life of the process and so silently disabled the
// barrier.
//
//	off (tests)                  Phase 1 exactly; claims allowed; no pipeline
//	graph schema absent          claims allowed in Phase 1 (no barrier table:
//	                             nothing can be projecting); /capabilities says so
//	partial, or a database error FAIL CLOSED: no claims; /capabilities misconfigured
//	verified                     pipeline mode
//
// S1_DSN is a database migrated to 036 or later.

import (
	"os"
	"testing"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/authsec-ai/authsec/services"
)

func openAt(t *testing.T, env string) *gorm.DB {
	t.Helper()
	dsn := os.Getenv(env)
	if dsn == "" {
		t.Skipf("%s not set; skipping staged-schema gate", env)
	}
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatalf("open %s: %v", env, err)
	}
	return db
}

// B14: a transient error is RETRIED, never cached as an answer. The graph
// branch's sync.Once turned one failed probe into "tables absent" forever.
func TestGraphGateTransientErrorIsNotCached(t *testing.T) {
	good := openAt(t, "S1_DSN")
	// A connection that fails every query: the transient database error a
	// startup check can meet. (GORM pings at open, so an unreachable host
	// cannot be opened at all; a closed pool behaves exactly like one.)
	bad := openAt(t, "S1_DSN")
	sqlDB, err := bad.DB()
	if err != nil {
		t.Fatal(err)
	}
	_ = sqlDB.Close()
	gate := services.NewGraphProjectionGate(true)
	if err := gate.Verify(bad); err == nil {
		t.Fatal("verification succeeded against an unreachable database")
	}
	if mode, _, _ := gate.Status(); mode != services.GraphProjectionMisconfigured || gate.ClaimAllowed() {
		t.Fatal("a verification ERROR must fail closed")
	}
	if err := gate.Verify(good); err != nil {
		t.Fatalf("the retry against a healthy 036 database failed: %v", err)
	}
	if !gate.PipelineMode() {
		t.Fatal("the error was cached: the gate never recovered after a successful check")
	}
}
