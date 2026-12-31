package services

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/tenancy"
)

// The dry-run report behind cmd/model-usage-day-report: identities whose
// stored days hold another number of model calls than their total, why, and
// what a repair would write. It reads, in a READ ONLY transaction per
// workspace, and there is no function that applies it.

// Causes of a difference between an identity's days and its total.
const (
	// UsageCauseFirstBatchTwice: an older release added an identity's first
	// records to the day of its first call and then again to their own days.
	UsageCauseFirstBatchTwice = "first_batch_counted_twice"
	UsageCauseOther           = "other"
	UsageCauseCannotTell      = "cannot_tell"
)

// UsageCounts are model-call attempts by outcome.
type UsageCounts struct {
	Attempts   int `json:"attempts"`
	Successful int `json:"successful"`
	Errors     int `json:"errors"`
	Denied     int `json:"denied"`
}

func usageCountsOf(b modelCallDayBucket) UsageCounts {
	return UsageCounts{Attempts: b.attempts(), Successful: b.Calls, Errors: b.Errors, Denied: b.Denied}
}

// UsageDayRepair is the one day a repair would rewrite, as stored and as it
// would be written.
type UsageDayRepair struct {
	Day  string             `json:"day"`
	From modelCallDayBucket `json:"from"`
	To   modelCallDayBucket `json:"to"`
}

// UsageDayDifference is one identity whose days and total disagree.
type UsageDayDifference struct {
	ConnectorID   uuid.UUID   `json:"connector_id"`
	IdentityID    uuid.UUID   `json:"identity_id"`
	FirstCallAt   *time.Time  `json:"first_call_at"`
	LastCallAt    *time.Time  `json:"last_call_at"`
	StoredDays    UsageCounts `json:"stored_days"`
	RecordedTotal UsageCounts `json:"recorded_total"`
	Cause         string      `json:"cause"`
	Reason        string      `json:"reason"`
	// Proposed is nil unless the cause names the day to change.
	Proposed *UsageDayRepair `json:"proposed"`
}

// UsageDayReport is one workspace's report. Unreadable counts documents that
// could not be decoded; Truncated says the row limit was reached.
type UsageDayReport struct {
	WorkspaceID uuid.UUID            `json:"workspace_id"`
	Checked     int                  `json:"identities_checked"`
	Unreadable  int                  `json:"unreadable"`
	Truncated   bool                 `json:"truncated"`
	Differences []UsageDayDifference `json:"differences"`
}

// ModelUsageDayReports reports every workspace, or only one, reading at most
// limit identities of each.
func ModelUsageDayReports(ctx context.Context, db *gorm.DB, only *uuid.UUID, limit int, now time.Time) ([]UsageDayReport, error) {
	var ids []uuid.UUID
	if only != nil {
		ids = []uuid.UUID{*only}
	} else {
		var err error
		if ids, err = listWorkspaceIDs(ctx, db); err != nil {
			return nil, err
		}
	}
	out := []UsageDayReport{}
	for _, ws := range ids {
		r, err := modelUsageDayReport(ctx, db, ws, limit, now)
		if err != nil {
			return nil, err
		}
		if r.Checked > 0 {
			out = append(out, r)
		}
	}
	return out, nil
}

func modelUsageDayReport(ctx context.Context, db *gorm.DB, ws uuid.UUID, limit int, now time.Time) (UsageDayReport, error) {
	out := UsageDayReport{WorkspaceID: ws, Differences: []UsageDayDifference{}}
	var rows []struct {
		ConnectorID uuid.UUID
		IdentityID  uuid.UUID
		Attrs       json.RawMessage
	}
	err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		if err := tx.Exec(`SET LOCAL statement_timeout = '30s'`).Error; err != nil {
			return err
		}
		return tx.Raw(`SELECT connector_id, identity_id, attrs FROM cloud_usage
		                WHERE workspace_id = ? AND source = ? AND service = ?
		                ORDER BY connector_id, identity_id LIMIT ?`,
			ws, agentruntime.UsageSource, agentruntime.UsageService, limit+1).Scan(&rows).Error
	})
	if err != nil {
		return out, err
	}
	if len(rows) > limit {
		out.Truncated, rows = true, rows[:limit]
	}
	out.Checked = len(rows)
	for _, r := range rows {
		var doc modelCallDoc
		if json.Unmarshal(r.Attrs, &doc) != nil {
			out.Unreadable++
			continue
		}
		if d, differs := usageDayDifference(doc, now); differs {
			d.ConnectorID, d.IdentityID = r.ConnectorID, r.IdentityID
			out.Differences = append(out.Differences, d)
		}
	}
	return out, nil
}

// usageDayDifference compares a document's days with its total. A document
// with no days has nothing to compare. Pure.
func usageDayDifference(doc modelCallDoc, now time.Time) (UsageDayDifference, bool) {
	var stored modelCallDayBucket
	for _, b := range doc.Days {
		if b != nil {
			stored.add(b)
		}
	}
	total := doc.totals()
	extra := excessOf(&stored, &total)
	if len(doc.Days) == 0 || !extra.more && !extra.fewer {
		return UsageDayDifference{}, false
	}
	d := UsageDayDifference{FirstCallAt: doc.FirstCallAt, LastCallAt: doc.LastCallAt,
		StoredDays: usageCountsOf(stored), RecordedTotal: usageCountsOf(total)}
	kept := modelCallDayKey(now.UTC().AddDate(0, 0, -(maxModelCallDays - 1)))
	switch {
	case doc.FirstCallAt == nil || modelCallDayKey(*doc.FirstCallAt) < kept:
		d.Cause, d.Reason = UsageCauseCannotTell, "Part of the history is older than the days kept, so the days and the total cover different periods."
	case extra.fewer && !extra.more:
		d.Cause, d.Reason = UsageCauseCannotTell, "The days hold fewer calls than the total. Which days are missing calls isn't recorded."
	case extra.oneUnplaced():
		d.Cause, d.Reason = UsageCauseCannotTell, "The days hold one extra call. It may lie on the first day or on the last day of the first read."
	default:
		d.Cause, d.Reason = UsageCauseOther, "The extra calls don't fit in the day of the first call, so counting the first records twice doesn't explain them."
		if !extra.fewer {
			if fix := repairFirstDay(doc, extra); fix != nil {
				d.Cause, d.Proposed = UsageCauseFirstBatchTwice, fix
				d.Reason = "Every extra call fits in the day of the first call, where an older release added the first records a second time."
			}
		}
	}
	return d, true
}

// usageExcess is by how much an identity's days exceed its total.
type usageExcess struct {
	by          modelCallDayBucket
	more, fewer bool
}

func excessOf(stored, total *modelCallDayBucket) usageExcess {
	var e usageExcess
	diff := func(a, b int) int {
		e.more, e.fewer = e.more || a > b, e.fewer || a < b
		return a - b
	}
	counts := func(a, b map[string]int) map[string]int {
		var out map[string]int
		for k, n := range a {
			if d := diff(n, b[k]); d > 0 {
				out = addModelCallCount(out, k, d)
			}
		}
		for k, n := range b {
			if a[k] == 0 {
				diff(0, n)
			}
		}
		return out
	}
	e.by = modelCallDayBucket{Calls: diff(stored.Calls, total.Calls), Errors: diff(stored.Errors, total.Errors),
		Denied: diff(stored.Denied, total.Denied), Interactive: diff(stored.Interactive, total.Interactive),
		OffAWS: diff(stored.OffAWS, total.OffAWS), Models: counts(stored.Models, total.Models),
		OtherServices: counts(stored.OtherServices, total.OtherServices)}
	return e
}

// oneUnplaced: a first read that began before the 30-day window added one
// call or refusal, without its model, on the read's last day instead. That
// day isn't recorded.
func (e usageExcess) oneUnplaced() bool {
	return !e.fewer && e.by.attempts() == 1 && e.by.Errors == 0 && len(e.by.Models) == 0 && len(e.by.OtherServices) == 0
}

// repairFirstDay is the first call's day without the excess, or nil when the
// excess does not fit there: more than the day holds, nothing left of a day
// that had the first call, or signals the older release never added twice.
func repairFirstDay(doc modelCallDoc, e usageExcess) *UsageDayRepair {
	day := modelCallDayKey(*doc.FirstCallAt)
	b := doc.Days[day]
	if b == nil || e.by.Interactive != 0 || e.by.OffAWS != 0 ||
		e.by.Calls > b.Calls || e.by.Errors > b.Errors || e.by.Denied > b.Denied || e.by.attempts() >= b.attempts() {
		return nil
	}
	to := modelCallDayBucket{Calls: b.Calls - e.by.Calls, Errors: b.Errors - e.by.Errors, Denied: b.Denied - e.by.Denied,
		Interactive: b.Interactive, OffAWS: b.OffAWS, errorSplit: b.errorSplit}
	if to.Throttled != nil {
		if to.Unsplit < e.by.Errors {
			return nil
		}
		to.Unsplit -= e.by.Errors
	}
	var fits bool
	if to.Models, fits = lessCounts(b.Models, e.by.Models); !fits {
		return nil
	}
	if to.OtherServices, fits = lessCounts(b.OtherServices, e.by.OtherServices); !fits {
		return nil
	}
	return &UsageDayRepair{Day: day, From: *b, To: to}
}

// lessCounts is a without b; false when b holds more of a key than a.
func lessCounts(a, b map[string]int) (map[string]int, bool) {
	for k, n := range b {
		if n > a[k] {
			return nil, false
		}
	}
	var out map[string]int
	for k, n := range a {
		if n -= b[k]; n > 0 {
			out = addModelCallCount(out, k, n)
		}
	}
	return out, true
}
