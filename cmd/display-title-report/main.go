// Command display-title-report lists the alerts and cases whose title, as it is
// written today from their evidence, differs from the one stored with them. It
// is a dry run only: it reads in READ ONLY transactions and has no way to apply
// anything. The console shows the title of today; the stored one stays.
//
//	display-title-report                    every workspace
//	display-title-report -workspace <id>    one workspace
//	display-title-report -json              the report as JSON
//
// The database is -dsn, else $DATABASE_URL, else the server's DB_HOST,
// DB_PORT, DB_USER, DB_PASSWORD, DB_NAME, DB_SSL_MODE. -limit bounds the alerts
// and the cases read per workspace, newest first. Titles name the customer's
// own resources: keep the output where the evidence may be kept.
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
	limit := flag.Int("limit", 5000, "alerts and cases read per workspace, at most")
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
	reports, err := services.DisplayTitleReports(ctx, db, only, *limit)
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

func printReport(r services.DisplayTitleReport) {
	fmt.Printf("workspace %s: %d alerts and %d cases read, %d titles differ, %d written by a person (kept)", r.WorkspaceID, r.Alerts, r.Cases,
		len(r.Differences), r.AnalystTitles)
	if r.Truncated {
		fmt.Print(" (limit reached: older ones were not read)")
	}
	fmt.Println()
	for _, d := range r.Differences {
		name := d.Kind + " " + d.ID.String()
		if d.Number > 0 {
			name = fmt.Sprintf("%s #%d %s", d.Kind, d.Number, d.ID)
		}
		fmt.Printf("  %s (%s)\n    stored: %s\n    shown:  %s\n", name, d.At.Format("2006-01-02"), d.Stored, d.Display)
	}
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
	fmt.Fprintf(os.Stderr, "display-title-report: "+format+"\n", args...)
	os.Exit(1)
}
