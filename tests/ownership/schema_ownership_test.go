// Package ownership contains regression tests that prove the workspace
// ownership model is enforced by the database schema itself — not merely by
// application convention. They bootstrap the canonical schema
// (migrations/master/001_bootstrap.sql) into a throwaway Postgres and assert
// that cross-workspace and orphan rows are rejected.
//
// These tests require a Postgres instance. Set TEST_DATABASE_URL to a
// postgres:// URL naming a throwaway database (its name must contain "test"):
// every test drops and recreates it, and <name>_tpl beside it holds the
// bootstrapped schema, e.g.:
//
//	TEST_DATABASE_URL="postgres://postgres:test@localhost:55432/authtest?sslmode=disable" \
//	    go test ./tests/ownership/...
//
// When TEST_DATABASE_URL is unset the suite skips, so `go test ./...` stays
// green in environments without a database.
package ownership

import (
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/lib/pq"
)

const (
	wsA = "11111111-1111-1111-1111-111111111111"
	wsB = "22222222-2222-2222-2222-222222222222"
)

// setupSchema gives the test a fresh copy of the bootstrapped schema in the
// database TEST_DATABASE_URL names, or skips the test. The bootstrap is applied
// once per run, into <name>_tpl; each test gets CREATE DATABASE ... TEMPLATE.
// Applying it per test took minutes and serialised parallel runs: it grants the
// authsec_tenant role, which locks that cluster-wide role until it commits.
func setupSchema(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping schema ownership tests")
	}
	u, err := url.Parse(dsn)
	name := ""
	if err == nil {
		name = strings.Trim(u.Path, "/")
	}
	if name == "" || !strings.Contains(name, "test") {
		t.Fatalf("TEST_DATABASE_URL must be a postgres:// URL naming a database whose name contains \"test\" (it is dropped and recreated): %q", dsn)
	}
	admin := *u
	admin.Path = "/postgres"
	adb, err := sql.Open("postgres", admin.String())
	if err != nil {
		t.Fatalf("open admin db: %v", err)
	}
	defer adb.Close()

	tpl := name + "_tpl"
	templateOnce.Do(func() { templateErr = buildTemplate(adb, u, tpl) })
	if templateErr != nil {
		t.Fatalf("build the bootstrap template: %v", templateErr)
	}
	for _, q := range []string{
		fmt.Sprintf("DROP DATABASE IF EXISTS %s WITH (FORCE)", pq.QuoteIdentifier(name)),
		fmt.Sprintf("CREATE DATABASE %s TEMPLATE %s", pq.QuoteIdentifier(name), pq.QuoteIdentifier(tpl)),
	} {
		if _, err := adb.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}

	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	if err := db.Ping(); err != nil {
		t.Fatalf("ping db: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

var (
	templateOnce sync.Once
	templateErr  error
)

// buildTemplate creates tpl and applies the canonical bootstrap to it.
func buildTemplate(adb *sql.DB, u *url.URL, tpl string) error {
	for _, q := range []string{
		fmt.Sprintf("DROP DATABASE IF EXISTS %s WITH (FORCE)", pq.QuoteIdentifier(tpl)),
		fmt.Sprintf("CREATE DATABASE %s", pq.QuoteIdentifier(tpl)),
	} {
		if _, err := adb.Exec(q); err != nil {
			return fmt.Errorf("%s: %w", q, err)
		}
	}
	tu := *u
	tu.Path = "/" + tpl
	tdb, err := sql.Open("postgres", tu.String())
	if err != nil {
		return err
	}
	defer tdb.Close()
	bootstrapPath, err := filepath.Abs(filepath.Join("..", "..", "migrations", "master", "001_bootstrap.sql"))
	if err != nil {
		return err
	}
	sqlBytes, err := os.ReadFile(bootstrapPath)
	if err != nil {
		return err
	}
	if _, err := tdb.Exec(string(sqlBytes)); err != nil {
		return fmt.Errorf("apply bootstrap: %w", err)
	}
	return nil
}

// seedWorkspaces inserts the two reference workspaces plus a user in A.
func seedBaseline(t *testing.T, db *sql.DB) {
	t.Helper()
	exec(t, db, "INSERT INTO workspaces (id, name) VALUES ($1,'ws-A')", wsA)
	exec(t, db, "INSERT INTO workspaces (id, name) VALUES ($1,'ws-B')", wsB)
	exec(t, db,
		"INSERT INTO users (id, email, workspace_id) VALUES ($1,'u@a.com',$2)",
		"aaaaaaaa-0000-0000-0000-000000000001", wsA)
}

func exec(t *testing.T, db *sql.DB, q string, args ...interface{}) {
	t.Helper()
	if _, err := db.Exec(q, args...); err != nil {
		t.Fatalf("exec %q: %v", q, err)
	}
}

// mustFail asserts a statement is rejected by the database.
func mustFail(t *testing.T, db *sql.DB, what, q string, args ...interface{}) {
	t.Helper()
	if _, err := db.Exec(q, args...); err == nil {
		t.Fatalf("%s: expected the database to reject this, but it succeeded", what)
	}
}

// TestUserGroup_CrossWorkspaceRejected proves a user cannot be added to a group
// that belongs to a different workspace (composite FK fk_ug_group).
func TestUserGroup_CrossWorkspaceRejected(t *testing.T) {
	db := setupSchema(t)
	seedBaseline(t, db)

	// A group in workspace B.
	exec(t, db,
		"INSERT INTO groups (id, name, workspace_id) VALUES ($1,'grp-B',$2)",
		"bbbbbbbb-0000-0000-0000-000000000001", wsB)

	// A's user → B's group, tagged as workspace A: must violate fk_ug_group.
	mustFail(t, db, "cross-workspace group membership",
		"INSERT INTO user_groups (workspace_id, user_id, group_id) VALUES ($1,$2,$3)",
		wsA, "aaaaaaaa-0000-0000-0000-000000000001", "bbbbbbbb-0000-0000-0000-000000000001")
}

// TestUserGroup_SameWorkspaceAllowed proves the legitimate same-workspace path
// still works (no over-restriction).
func TestUserGroup_SameWorkspaceAllowed(t *testing.T) {
	db := setupSchema(t)
	seedBaseline(t, db)

	exec(t, db,
		"INSERT INTO groups (id, name, workspace_id) VALUES ($1,'grp-A',$2)",
		"cccccccc-0000-0000-0000-000000000001", wsA)
	exec(t, db,
		"INSERT INTO user_groups (workspace_id, user_id, group_id) VALUES ($1,$2,$3)",
		wsA, "aaaaaaaa-0000-0000-0000-000000000001", "cccccccc-0000-0000-0000-000000000001")
}

// TestRoleBinding_NullWorkspaceRejected proves role_bindings.workspace_id is
// NOT NULL, so a binding cannot escape workspace scope.
func TestRoleBinding_NullWorkspaceRejected(t *testing.T) {
	db := setupSchema(t)
	seedBaseline(t, db)

	mustFail(t, db, "role_binding with NULL workspace_id",
		"INSERT INTO role_bindings (id, user_id, role_id, workspace_id) VALUES (gen_random_uuid(),$1,gen_random_uuid(),NULL)",
		"aaaaaaaa-0000-0000-0000-000000000001")
}

// TestAppSpiffeIdentity_CrossWorkspaceRejected proves an application's SPIFFE
// identity cannot bind to an application in a different workspace
// (composite FK fk_app_spiffe_application).
func TestAppSpiffeIdentity_CrossWorkspaceRejected(t *testing.T) {
	db := setupSchema(t)
	seedBaseline(t, db)

	// A resource server (application) in workspace B.
	exec(t, db,
		"INSERT INTO resource_servers (id, workspace_id, resource_uri, name, public_base_url) VALUES ($1,$2,'https://b.example/api','app-B','https://b.example')",
		"dddddddd-0000-0000-0000-000000000001", wsB)

	// SPIFFE identity tagged workspace A pointing at B's application: must fail.
	mustFail(t, db, "cross-workspace application_spiffe_identities binding",
		`INSERT INTO application_spiffe_identities (workspace_id, application_id, spiffe_id, trust_domain)
		 VALUES ($1,$2,'spiffe://td/wl/x','td')`,
		wsA, "dddddddd-0000-0000-0000-000000000001")
}
