// Command model-usage-day-report lists the identities whose stored per-day
// model-call counts hold another number of calls than their recorded total,
// why, and what a repair would write. It is a dry run only: it reads in a READ
// ONLY transaction and has no way to apply anything.
//
//	model-usage-day-report                    every workspace
//	model-usage-day-report -workspace <id>    one workspace
//	model-usage-day-report -json              the report as JSON, with the day before and after
//
// The database is -dsn, else $DATABASE_URL, else the server's DB_HOST,
// DB_PORT, DB_USER, DB_PASSWORD, DB_NAME, DB_SSL_MODE. -limit bounds the
// identities read per workspace.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/google/uuid"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/authsec-ai/authsec/services"
)

func main() {
	dsn := flag.String("dsn", "", "Postgres DSN (default $DATABASE_URL, else the DB_* variables)")
	wsFlag := flag.String("workspace", "", "workspace id (default: every workspace)")
	limit := flag.Int("limit", 5000, "identities read per workspace, at most")
	asJSON := flag.Bool("json", false, "print JSON")
	flag.Parse()
	if *limit < 1 {
		fail("-limit must be at least 1")
	}
	var only *uuid.UUID
	if *wsFlag != "" {
		ws, err := uuid.Parse(*wsFlag)
		if err != nil {
			fail("-workspace: %v", err)
		}
		only = &ws
	}
	db, err := open(*dsn)
	if err != nil {
		fail("database: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	reports, err := services.ModelUsageDayReports(ctx, db, only, *limit, time.Now())
	if err != nil {
		fail("report: %v", err)
	}
	if *asJSON {
		if err := json.NewEncoder(os.Stdout).Encode(reports); err != nil {
			fail("write: %v", err)
		}
		return
	}
	for _, r := range reports {
		printReport(r)
	}
	fmt.Println("DRY RUN: nothing was changed. This command can't change anything.")
}

func printReport(r services.UsageDayReport) {
	fmt.Printf("workspace %s: %d identities checked, %d differ", r.WorkspaceID, r.Checked, len(r.Differences))
	if r.Unreadable > 0 {
		fmt.Printf(", %d unreadable", r.Unreadable)
	}
	if r.Truncated {
		fmt.Print(" (limit reached: more identities were not checked)")
	}
	fmt.Println()
	for _, d := range r.Differences {
		fmt.Printf("  identity %s (connector %s)\n    stored days: %s\n    total:       %s\n    %s: %s\n",
			d.IdentityID, d.ConnectorID, counts(d.StoredDays), counts(d.RecordedTotal), d.Cause, d.Reason)
		if p := d.Proposed; p != nil {
			fmt.Printf("    a repair would write %s: successful %d -> %d, errors %d -> %d, denied %d -> %d\n",
				p.Day, p.From.Calls, p.To.Calls, p.From.Errors, p.To.Errors, p.From.Denied, p.To.Denied)
		}
	}
}

func counts(c services.UsageCounts) string {
	return fmt.Sprintf("%d attempts (%d successful, %d errors, %d denied)", c.Attempts, c.Successful, c.Errors, c.Denied)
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
	fmt.Fprintf(os.Stderr, "model-usage-day-report: "+format+"\n", args...)
	os.Exit(1)
}
