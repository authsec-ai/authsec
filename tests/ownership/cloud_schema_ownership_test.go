// GCP-02 conformance regression tests: proves the claims in
// authsec/docs/gcp/schema-conformance-review.md against the database itself,
// not just in prose. These assert what the AWS-landed cloud_* schema
// (migrations/master/010-013) already guarantees; GCP-02 lands nothing new.
//
// A separate file from schema_ownership_test.go on purpose (per GCP-02's own
// scope: additive only, no edit to the existing suite), but it shares that
// file's package-level setupSchema/seedBaseline/exec/mustFail helpers and the
// wsA/wsB constants.
//
// Requires TEST_DATABASE_URL, and skips without it, like the rest of this
// package — see schema_ownership_test.go's header for the connection-string
// convention.
package ownership

import (
	"database/sql"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

// setupCloudSchema layers the AWS-landed cloud discovery migrations
// (010-013) on top of the schema setupSchema(t) just built from
// 001_bootstrap.sql. Bootstrap has not been regenerated to fold these four
// files in yet (confirmed in schema-conformance-review.md: grepping
// cloud_connector/cloud_identity/etc. against 001_bootstrap.sql finds
// nothing), so a GCP-02 conformance test needs both, applied in the same
// numeric order internal/migration/runner.go uses at boot.
func setupCloudSchema(t *testing.T, db *sql.DB) {
	t.Helper()
	for _, name := range []string{
		"010_cloud_discovery_connector.sql",
		"011_cloud_identity_and_secret.sql",
		"012_cloud_assume_edge.sql",
		"013_cloud_permission_and_resource.sql",
	} {
		p, err := filepath.Abs(filepath.Join("..", "..", "migrations", "master", name))
		if err != nil {
			t.Fatalf("resolve %s: %v", name, err)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if _, err := db.Exec(string(b)); err != nil {
			t.Fatalf("apply %s: %v", name, err)
		}
	}
}

// columnsOf returns the set of column names Postgres actually has for table,
// read from information_schema rather than assumed from the migration source
// — the point of this file is to check what landed, not what was intended.
func columnsOf(t *testing.T, db *sql.DB, table string) map[string]bool {
	t.Helper()
	rows, err := db.Query(
		`SELECT column_name FROM information_schema.columns
		 WHERE table_schema = 'public' AND table_name = $1`,
		table)
	if err != nil {
		t.Fatalf("query columns of %s: %v", table, err)
	}
	defer rows.Close()

	cols := map[string]bool{}
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			t.Fatalf("scan column of %s: %v", table, err)
		}
		cols[c] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate columns of %s: %v", table, err)
	}
	return cols
}

// TestCloudSecret_NoSecretValueColumn proves cloud_secret is metadata-only --
// there is no column anywhere on it that could hold a credential value.
// Asserted structurally, as the exact expected column set from migration
// 011, rather than a blacklist of guessed dangerous names: a blacklist only
// catches a column named "value" or "secret", and would miss one named
// something else entirely that still ends up holding key material.
func TestCloudSecret_NoSecretValueColumn(t *testing.T) {
	db := setupSchema(t)
	setupCloudSchema(t, db)

	want := []string{
		"id", "workspace_id", "connector_id", "identity_id", "kind",
		"native_id", "created_at", "expires_at", "last_used_at", "status",
		"attrs", "last_seen_generation", "first_seen_at", "last_seen_at",
		"row_updated_at",
	}
	wantSet := map[string]bool{}
	for _, w := range want {
		wantSet[w] = true
	}

	got := columnsOf(t, db, "cloud_secret")
	for _, w := range want {
		if !got[w] {
			t.Errorf("cloud_secret: expected column %q missing", w)
		}
	}

	var extra []string
	for c := range got {
		if !wantSet[c] {
			extra = append(extra, c)
		}
	}
	if len(extra) > 0 {
		sort.Strings(extra)
		t.Errorf("cloud_secret: unexpected column(s) %v -- if one of these holds secret material, this table has stopped being metadata-only", extra)
	}
}
