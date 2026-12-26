package services

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
)

// requireThrowawayDatabase refuses to continue unless TEST_DATABASE_URL names a
// database that is obviously disposable.
//
// setupGCPOnboardingTestDB runs DROP SCHEMA public CASCADE. Pointed at a real
// database -- a developer's local dev instance, say -- that destroys every table
// in it: users, workspaces, roles, role_permissions, everything. The data is not
// recoverable, because the stock postgres image archives no WAL and there is no
// base backup to recover from.
//
// This has actually happened. The failure is total and silent: the test still
// passes, and the damage only surfaces later as unrelated-looking permission
// errors. So this is a hard failure rather than a warning.
//
// The check is on the database NAME, deliberately, not the host or port:
// "localhost" is exactly where both the throwaway database and the precious one
// live, so a host check would catch nothing.
//
// Set TEST_DATABASE_URL to a database whose name contains "test", e.g.
//
//	postgres://user:pass@localhost:5432/authsec_test?sslmode=disable
//
// and create that database separately. This helper must never be the thing that
// decides a database is expendable.
func requireThrowawayDatabase(t *testing.T, dsn string) {
	t.Helper()

	name, err := databaseNameFromDSN(dsn)
	if err != nil {
		t.Fatalf("refusing to run: TEST_DATABASE_URL could not be parsed (%v). "+
			"This helper runs DROP SCHEMA public CASCADE and will not guess which database that would hit.", err)
	}
	if !strings.Contains(strings.ToLower(name), "test") {
		t.Fatalf("refusing to run against database %q: it does not look like a throwaway test database. "+
			"This helper runs DROP SCHEMA public CASCADE, which would destroy every table in it. "+
			"Point TEST_DATABASE_URL at a database whose name contains %q.", name, "test")
	}
}

// databaseNameFromDSN extracts the database name from either DSN form the Go
// postgres drivers accept: a URL ("postgres://user@host:5432/name?...") or a
// keyword string ("host=... dbname=...").
func databaseNameFromDSN(dsn string) (string, error) {
	trimmed := strings.TrimSpace(dsn)

	if strings.HasPrefix(trimmed, "postgres://") || strings.HasPrefix(trimmed, "postgresql://") {
		u, err := url.Parse(trimmed)
		if err != nil {
			return "", err
		}
		name := strings.TrimPrefix(u.Path, "/")
		if name == "" {
			return "", fmt.Errorf("no database name in %q", trimmed)
		}
		return name, nil
	}

	for _, field := range strings.Fields(trimmed) {
		if rest, ok := strings.CutPrefix(field, "dbname="); ok && rest != "" {
			return rest, nil
		}
	}
	return "", fmt.Errorf("no dbname in %q", trimmed)
}
