package services

import (
	"context"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/tenancy"
)

// Which stored titles read otherwise today (cmd/display-title-report). Read
// only: the stored title is the record of what was said at the time, and
// nothing here, or anywhere, rewrites it.

// DisplayTitleDifference is an alert or a case whose generated display title is
// not its stored one.
type DisplayTitleDifference struct {
	Kind    string    `json:"kind"` // alert | case
	ID      uuid.UUID `json:"id"`
	Number  int64     `json:"number,omitempty"` // a case's
	At      time.Time `json:"at"`               // first seen, or opened
	Stored  string    `json:"stored_title"`
	Display string    `json:"display_title"`
}

// DisplayTitleReport is one workspace's.
type DisplayTitleReport struct {
	WorkspaceID uuid.UUID `json:"workspace_id"`
	Alerts      int       `json:"alerts"`
	Cases       int       `json:"cases"`
	// AnalystTitles are the cases whose title a person wrote: kept as they are.
	AnalystTitles int                      `json:"analyst_titles"`
	Differences   []DisplayTitleDifference `json:"differences"`
	// Truncated says the limit was reached: more alerts or cases were not read.
	Truncated bool `json:"truncated"`
}

const displayReportPage = 200

// DisplayTitleReports reads the newest limit alerts and cases of only, or of
// every workspace, in READ ONLY transactions.
func DisplayTitleReports(ctx context.Context, db *gorm.DB, only *uuid.UUID, limit int) ([]DisplayTitleReport, error) {
	ids := []uuid.UUID{}
	if only != nil {
		ids = append(ids, *only)
	} else {
		var err error
		if ids, err = listWorkspaceIDs(ctx, db); err != nil {
			return nil, err
		}
	}
	// TENANT-EXEMPT: the case schema check reads the Postgres catalog only.
	cases, _ := AgentCasesStatus(db)
	out := make([]DisplayTitleReport, 0, len(ids))
	for _, ws := range ids {
		r := DisplayTitleReport{WorkspaceID: ws, Differences: []DisplayTitleDifference{}}
		if err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
			if err := r.readAlerts(tx, limit); err != nil || !cases {
				return err
			}
			return r.readCases(tx, limit)
		}); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

func (r *DisplayTitleReport) add(kind string, id uuid.UUID, number int64, at time.Time, stored, display, source string) {
	if source == TitleSourceGenerated && display != stored {
		r.Differences = append(r.Differences, DisplayTitleDifference{Kind: kind, ID: id, Number: number, At: at.UTC(), Stored: stored, Display: display})
	}
}

func (r *DisplayTitleReport) readAlerts(tx *gorm.DB, limit int) error {
	page, args := "", []any{r.WorkspaceID}
	for r.Alerts < limit {
		var rows []AgentAlert
		size := min(displayReportPage, limit-r.Alerts)
		if err := tx.Raw(`SELECT `+agentAlertColumns+` FROM agent_alert WHERE workspace_id = ? AND `+
			notPurgedConnectorSQL("agent_alert", "connector_id")+page+` ORDER BY created_at DESC, id DESC LIMIT ?`,
			append(args[:len(args):len(args)], size+1)...).Scan(&rows).Error; err != nil {
			return err
		}
		more := len(rows) > size
		rows = rows[:min(len(rows), size)]
		if err := setAgentAlertDisplayTitles(tx, r.WorkspaceID, agentAlertPtrs(rows), true); err != nil {
			return err
		}
		for _, a := range rows {
			r.add("alert", a.ID, 0, a.FirstSeen, a.Title, a.DisplayTitle, a.TitleSource)
		}
		r.Alerts += len(rows)
		if !more {
			return nil
		}
		last := rows[len(rows)-1]
		page, args = ` AND (created_at, id) < (?, ?)`, []any{r.WorkspaceID, last.CreatedAt, last.ID}
	}
	r.Truncated = true
	return nil
}

func (r *DisplayTitleReport) readCases(tx *gorm.DB, limit int) error {
	page, args := "", []any{r.WorkspaceID}
	for r.Cases < limit {
		var rows []AgentCase
		size := min(displayReportPage, limit-r.Cases)
		if err := tx.Raw(agentCaseSelect+` WHERE c.workspace_id = ?`+page+` ORDER BY c.opened_at DESC, c.id DESC LIMIT ?`,
			append(args[:len(args):len(args)], size+1)...).Scan(&rows).Error; err != nil {
			return err
		}
		more := len(rows) > size
		rows = rows[:min(len(rows), size)]
		if _, err := setAgentCaseTitles(tx, r.WorkspaceID, rows, true); err != nil {
			return err
		}
		for _, c := range rows {
			if c.TitleSource == TitleSourceAnalyst {
				r.AnalystTitles++
			}
			r.add("case", c.ID, int64(c.Number), c.OpenedAt, c.Title, c.DisplayTitle, c.TitleSource)
		}
		r.Cases += len(rows)
		if !more {
			return nil
		}
		last := rows[len(rows)-1]
		page, args = ` AND (c.opened_at, c.id) < (?, ?)`, []any{r.WorkspaceID, last.OpenedAt, last.ID}
	}
	r.Truncated = true
	return nil
}
