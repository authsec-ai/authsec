// Command purge-reconcile finishes AWS integration purges an older release
// left unfinished (review of PR #124, P0 #1), from the command line only (it
// is not a route).
//
//	purge-reconcile                                   dry run: every workspace's purging AWS connector and what is left
//	purge-reconcile -workspace <id>                   dry run of one workspace
//	purge-reconcile -execute -workspace <id> -connector <id>
//	                                                  run today's purge on that connector, verify nothing is left;
//	                                                  the purge writes its own audit event
//
// The database is -dsn, else $DATABASE_URL, else the server's DB_HOST,
// DB_PORT, DB_USER, DB_PASSWORD, DB_NAME, DB_SSL_MODE. The Vault secrets of
// the integration are destroyed with VAULT_ADDR / VAULT_TOKEN; without them
// a purge that owes secrets is refused (and stays purging). -json prints the
// report as JSON. Nothing is written without -execute.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/authsec-ai/authsec/internal/vault"
	"github.com/authsec-ai/authsec/services"
)

func main() {
	dsn := flag.String("dsn", "", "Postgres DSN (default $DATABASE_URL, else the DB_* variables)")
	wsFlag := flag.String("workspace", "", "workspace id (required with -execute)")
	connFlag := flag.String("connector", "", "connector id (required with -execute)")
	execute := flag.Bool("execute", false, "run the purge (default: dry run)")
	asJSON := flag.Bool("json", false, "print JSON")
	flag.Parse()

	db, err := open(*dsn)
	if err != nil {
		fail("database: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()

	var only *uuid.UUID
	if *wsFlag != "" {
		ws, err := uuid.Parse(*wsFlag)
		if err != nil {
			fail("-workspace: %v", err)
		}
		only = &ws
	}

	if *execute {
		if only == nil || *connFlag == "" {
			fail("-execute needs -workspace and -connector")
		}
		id, err := uuid.Parse(*connFlag)
		if err != nil {
			fail("-connector: %v", err)
		}
		var secrets services.SecretDeleter
		if addr, token := os.Getenv("VAULT_ADDR"), os.Getenv("VAULT_TOKEN"); addr != "" && token != "" {
			vc, err := vault.NewClient(addr, token)
			if err != nil {
				fail("vault: %v", err)
			}
			secrets = vc
		}
		res, after, err := services.ReconcilePurge(ctx, db, *only, id, secrets)
		if err != nil {
			if after != nil {
				printResidue(*after, *asJSON)
			}
			fail("purge of connector %s: %v", id, err)
		}
		if *asJSON {
			_ = json.NewEncoder(os.Stdout).Encode(res)
			return
		}
		fmt.Printf("PURGED connector %s (account %s) at %s; audit event %d; secrets deleted %d\n",
			res.ConnectorID, res.AccountID, res.PurgedAt.Format(time.RFC3339), res.AuditEventID, res.SecretsDeleted)
		printCounts("deleted", res.Deleted)
		printCounts("redacted", res.Redacted)
		for _, l := range res.LeftInAWS {
			fmt.Printf("  LEFT IN AWS: %s %s on %s (%s): %s\n", l.Kind, l.AWSPolicy, l.RoleARN, l.AccountID, l.HowToRemove)
		}
		fmt.Println("verified: no row of the connector is left")
		return
	}

	list, err := services.ListPurgingAWSConnectors(ctx, db, only)
	if err != nil {
		fail("list: %v", err)
	}
	if len(list) == 0 && !*asJSON {
		fmt.Println("no purging AWS connector")
		return
	}
	var out []services.PurgeResidue
	for _, c := range list {
		r, err := services.PurgeResidueOf(ctx, db, c.WorkspaceID, c.ConnectorID, c.AccountID)
		if err != nil {
			fail("report of connector %s: %v", c.ConnectorID, err)
		}
		out = append(out, *r)
	}
	if *asJSON {
		_ = json.NewEncoder(os.Stdout).Encode(out)
		return
	}
	for _, r := range out {
		printResidue(r, false)
	}
	fmt.Println("DRY RUN: nothing was changed. Finish one with -execute -workspace <id> -connector <id>.")
}

func printResidue(r services.PurgeResidue, asJSON bool) {
	if asJSON {
		_ = json.NewEncoder(os.Stdout).Encode(r)
		return
	}
	kind := "purge started"
	if r.Historical {
		kind = "historical purge (purged_at set by an older release)"
	}
	fmt.Printf("workspace %s connector %s account %s: %s, status %s\n", r.WorkspaceID, r.ConnectorID, r.AccountID, kind, r.Status)
	printCounts("rows left", r.RowsLeft)
	printCounts("graph objects only it supports (deleted)", r.GraphOwned)
	printCounts("shared graph objects (kept)", r.GraphShared)
	for _, w := range r.AWSWrites {
		where := "left in AWS (reported)"
		if w.LiveElsewhere {
			where = "LIVE IN ANOTHER MANAGED ACCOUNT: the purge refuses until it is ended"
		}
		fmt.Printf("  AWS %s %s policy %q role %s account %s state %s: %s\n", w.Kind, w.ID, w.PolicyName, w.RoleARN, w.AccountID, w.State, where)
	}
	if len(r.SecretsConfirmed) > 0 {
		fmt.Printf("  secrets owed (confirmed): %s\n", strings.Join(r.SecretsConfirmed, ", "))
	}
	if len(r.SecretsDerived) > 0 {
		fmt.Printf("  secret paths of older releases (derived): %s\n", strings.Join(r.SecretsDerived, ", "))
	}
}

func printCounts(label string, m map[string]int64) {
	if len(m) == 0 {
		fmt.Printf("  %s: none\n", label)
		return
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, m[k]))
	}
	fmt.Printf("  %s: %s\n", label, strings.Join(parts, " "))
}

func open(dsn string) (*gorm.DB, error) {
	if dsn == "" {
		dsn = os.Getenv("DATABASE_URL")
	}
	if dsn == "" {
		ssl := os.Getenv("DB_SSL_MODE")
		if ssl == "" {
			ssl = "disable"
		}
		dsn = fmt.Sprintf("host=%s port=%s user=%s password=%s dbname=%s sslmode=%s TimeZone=UTC",
			os.Getenv("DB_HOST"), os.Getenv("DB_PORT"), os.Getenv("DB_USER"), os.Getenv("DB_PASSWORD"), os.Getenv("DB_NAME"), ssl)
	}
	return gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "purge-reconcile: "+format+"\n", args...)
	os.Exit(1)
}
