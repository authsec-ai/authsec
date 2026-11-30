package testsupport

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	_ "github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"
)

const (
	pgDB    = "authtest"
	pgImage = "postgres:16-alpine"
)

// The role and databases the harness uses. A container gets the defaults;
// an existing server (TESTSUPPORT_PG_HOST, below) its own role and a database
// prefix, so a shared scratch server keeps each run's databases apart.
var (
	pgUser       = "authtest"
	pgPassword   = "authtest"
	templateName = "bootstrap_template"
	workingName  = "authtest_work"
)

// PGContainer holds the testcontainers Postgres instance and connection details.
type PGContainer struct {
	Container *tcpostgres.PostgresContainer
	Host      string
	Port      string
	DSN       string // points at the working (cloned) DB
	AdminDSN  string // connects to the superuser DB for management
}

// StartPostgres starts a Postgres container, builds the bootstrap_template via
// the real MasterMigrationRunner, then clones one working DB from it.
// Returns the container; caller MUST call pg.Terminate() in TestMain after m.Run().
//
// With TESTSUPPORT_PG_HOST set it starts no container and uses that server
// instead (for machines without Docker): TESTSUPPORT_PG_PORT (default 5432),
// TESTSUPPORT_PG_USER / TESTSUPPORT_PG_PASSWORD (a role that may CREATE
// DATABASE and roles; default postgres), TESTSUPPORT_PG_ADMIN_DB (default
// postgres) and TESTSUPPORT_PG_DB_PREFIX (default authtest; the run creates
// <prefix>_bootstrap_template and <prefix>_work, dropping them first). Never
// point it at a server holding data you need.
func StartPostgres(migrationsDir string) (*PGContainer, error) {
	if host := os.Getenv("TESTSUPPORT_PG_HOST"); host != "" {
		return useExistingPostgres(host, migrationsDir)
	}
	ctx := context.Background()

	pg, err := tcpostgres.Run(ctx, pgImage,
		tcpostgres.WithDatabase(pgDB),
		tcpostgres.WithUsername(pgUser),
		tcpostgres.WithPassword(pgPassword),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(90*time.Second),
		),
	)
	if err != nil {
		return nil, fmt.Errorf("start postgres container: %w", err)
	}

	host, err := pg.Host(ctx)
	if err != nil {
		return nil, fmt.Errorf("get container host: %w", err)
	}
	port, err := pg.MappedPort(ctx, "5432")
	if err != nil {
		return nil, fmt.Errorf("get container port: %w", err)
	}
	portStr := port.Port()

	adminDSN := pgDSN(host, portStr, pgDB)

	if err := buildBootstrapTemplate(adminDSN, templateName, migrationsDir, host, portStr); err != nil {
		return nil, fmt.Errorf("build bootstrap template: %w", err)
	}

	if err := cloneDB(adminDSN, templateName, workingName); err != nil {
		return nil, fmt.Errorf("clone working DB: %w", err)
	}

	workDSN := pgDSN(host, portStr, workingName)

	return &PGContainer{
		Container: pg,
		Host:      host,
		Port:      portStr,
		DSN:       workDSN,
		AdminDSN:  adminDSN,
	}, nil
}

// useExistingPostgres is StartPostgres against a server that is already
// running (TESTSUPPORT_PG_HOST).
func useExistingPostgres(host, migrationsDir string) (*PGContainer, error) {
	env := func(k, def string) string {
		if v := os.Getenv(k); v != "" {
			return v
		}
		return def
	}
	port := env("TESTSUPPORT_PG_PORT", "5432")
	pgUser = env("TESTSUPPORT_PG_USER", "postgres")
	pgPassword = os.Getenv("TESTSUPPORT_PG_PASSWORD")
	prefix := env("TESTSUPPORT_PG_DB_PREFIX", "authtest")
	templateName, workingName = prefix+"_bootstrap_template", prefix+"_work"
	adminDSN := pgDSN(host, port, env("TESTSUPPORT_PG_ADMIN_DB", "postgres"))
	if err := buildBootstrapTemplate(adminDSN, templateName, migrationsDir, host, port); err != nil {
		return nil, fmt.Errorf("build bootstrap template: %w", err)
	}
	if err := cloneDB(adminDSN, templateName, workingName); err != nil {
		return nil, fmt.Errorf("clone working DB: %w", err)
	}
	return &PGContainer{
		Host:     host,
		Port:     port,
		DSN:      pgDSN(host, port, workingName),
		AdminDSN: adminDSN,
	}, nil
}

// Terminate stops the container. Call in TestMain after m.Run() via env.Teardown().
func (p *PGContainer) Terminate() {
	if p.Container != nil {
		_ = p.Container.Terminate(context.Background())
	}
}

// cloneDB creates workingName as a copy of templateName using TEMPLATE syntax.
func cloneDB(adminDSN, templateName, workingName string) error {
	db, err := sql.Open("postgres", adminDSN)
	if err != nil {
		return fmt.Errorf("open admin DB: %w", err)
	}
	defer db.Close()

	// Drop if exists (idempotent for retries).
	_, _ = db.Exec(fmt.Sprintf(`DROP DATABASE IF EXISTS %q`, workingName))
	if _, err := db.Exec(fmt.Sprintf(`CREATE DATABASE %q TEMPLATE %q`, workingName, templateName)); err != nil {
		return fmt.Errorf("CREATE DATABASE ... TEMPLATE: %w", err)
	}
	return nil
}

// pgDSN is a key=value DSN for dbname on host:port as pgUser. Every value is
// quoted: with an empty password (trust auth, TESTSUPPORT_PG_PASSWORD unset)
// an unquoted "password= dbname=x" makes lib/pq read "dbname=x" as the
// password, so every connection silently went to the user's default
// database (postgres) instead of the template and working databases.
func pgDSN(host, port, dbname string) string {
	q := func(v string) string {
		return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(v) + "'"
	}
	return fmt.Sprintf("host=%s port=%s user=%s password=%s dbname=%s sslmode=disable",
		q(host), q(port), q(pgUser), q(pgPassword), q(dbname))
}

// TestNonce returns a short deterministic string derived from t.Name(), safe for
// embedding in email addresses, domains, and other unique natural keys.
func TestNonce(t testing.TB) string {
	n := t.Name()
	n = strings.NewReplacer("/", "_", " ", "_", ".", "_").Replace(n)
	n = strings.ToLower(n)
	if len(n) > 32 {
		n = n[len(n)-32:]
	}
	return n
}
