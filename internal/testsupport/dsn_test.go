package testsupport

import (
	"database/sql"
	"os"
	"testing"
)

// pgDSN must reach the database it names even when the password is empty
// (trust auth, TESTSUPPORT_PG_PASSWORD unset). Unquoted, lib/pq read
// "password= dbname=x" as the password "dbname=x" and connected to the
// user's default database: the flows suites ran in the server's postgres
// database instead of their template and working databases. Needs an
// existing server (TESTSUPPORT_PG_HOST); skipped otherwise.
func TestPgDSNReachesTheNamedDatabase(t *testing.T) {
	host := os.Getenv("TESTSUPPORT_PG_HOST")
	if host == "" {
		t.Skip("TESTSUPPORT_PG_HOST not set")
	}
	port := os.Getenv("TESTSUPPORT_PG_PORT")
	if port == "" {
		port = "5432"
	}
	saveUser, savePass := pgUser, pgPassword
	defer func() { pgUser, pgPassword = saveUser, savePass }()
	pgUser = os.Getenv("TESTSUPPORT_PG_USER")
	if pgUser == "" {
		pgUser = "postgres"
	}
	pgPassword = os.Getenv("TESTSUPPORT_PG_PASSWORD")
	db, err := sql.Open("postgres", pgDSN(host, port, "template1"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var name string
	if err := db.QueryRow(`SELECT current_database()`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	if name != "template1" {
		t.Fatalf("pgDSN(..., template1) connected to %q", name)
	}
}
