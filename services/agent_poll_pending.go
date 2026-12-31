package services

import (
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/tenancy"
)

// The CloudTrail poll's ledger (AS-482, migration 572). The cursor moves past
// what a scan read, so an event a consumer then failed on was never offered
// again: stored as evidence, never judged. A scan now writes the ids it read in
// the transaction that moves the cursor (oweEvents), deletes each once every
// consumer took it (settleEvents), and the next scan reads from CloudTrail what
// is left (offerTrailEvents), whatever its age, under the consumers' own dedupe.

const (
	// pollPendingAttempts: from here on an event is offered once a day.
	pollPendingAttempts = 10
	pollPendingRetry    = 24 * time.Hour
	pollPendingBatch    = 5000
	// pollPendingPages bounds what one scan reads again in one region.
	pollPendingPages = 200

	// A failed delivery is tried again at once, whole and then in halves.
	redeliveryTries = 32
	redeliveryTime  = 2 * time.Minute
	// pollSettleTimeout: the outcome is recorded even when the scan is ending.
	pollSettleTimeout = 30 * time.Second
)

var errPollEventGone = errors.New("CloudTrail did not return this event again")

// pollPendingGate: without 572 a failed delivery is only logged, as before.
var pollPendingGate = &agentSchemaGate{head: "572", relations: []string{"agent_poll_pending_event", "agent_alert_event_seen"},
	columns: [][2]string{{"agent_trail_backfill", "attempts"}, {"agent_trail_backfill", "retry_at"}}}

func pollPendingReady(db *gorm.DB) bool {
	if db == nil {
		return false
	}
	ok, reason := pollPendingGate.status(db)
	if !ok {
		pollPendingGate.logWait("offering unprocessed CloudTrail events again", reason)
	}
	return ok
}

// oweEvents records events as read and not processed yet, in the transaction
// that moves the cursor past them. The ones the alert pipeline already judged
// (the stream delivered them, or the last scan's overlap) are not owed.
func oweEvents(tx *gorm.DB, ws, connectorID uuid.UUID, region string, events []agentruntime.Event, now time.Time) error {
	oldest := now.Add(-awsdiscovery.TrailLookbackLimit)
	var ids, times []string
	for _, e := range events {
		if e.EventID == "" || len(e.EventID) > agentEvidenceMaxIDLen || e.EventTime.Before(oldest) {
			continue
		}
		ids = append(ids, e.EventID)
		times = append(times, e.EventTime.UTC().Format(time.RFC3339Nano))
	}
	for start := 0; start < len(ids); start += pollPendingBatch {
		end := min(start+pollPendingBatch, len(ids))
		if err := tx.Exec(`INSERT INTO agent_poll_pending_event (workspace_id, connector_id, region, event_id, event_time, created_at)
		    SELECT ?, ?, ?, x.id, x.at, ? FROM unnest(?::text[], ?::timestamptz[]) AS x(id, at)
		     WHERE NOT EXISTS (SELECT 1 FROM agent_alert_event_seen s WHERE s.workspace_id = ? AND s.event_id = left(x.id, 128))
		    ON CONFLICT DO NOTHING`, ws, connectorID, region, now,
			pq.StringArray(ids[start:end]), pq.StringArray(times[start:end]), ws).Error; err != nil {
			return fmt.Errorf("record the events to process: %w", err)
		}
	}
	return nil
}

// settleEvents records what became of offered events: left are still owed, the
// others are done. ctx may be ending; the record is written all the same.
func settleEvents(ctx context.Context, db *gorm.DB, ws, connectorID uuid.UUID, offered, left []string, cause string, now time.Time) error {
	if len(offered) == 0 {
		return nil
	}
	if left == nil {
		left = []string{} // a nil array is NULL, and no row would be deleted
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), pollSettleTimeout)
	defer cancel()
	return tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
		if err := tx.Exec(`DELETE FROM agent_poll_pending_event WHERE workspace_id = ? AND connector_id = ?
		    AND event_id = ANY(?::text[]) AND NOT event_id = ANY(?::text[])`,
			ws, connectorID, pq.StringArray(offered), pq.StringArray(left)).Error; err != nil {
			return err
		}
		if len(left) == 0 {
			return nil
		}
		return tx.Exec(`UPDATE agent_poll_pending_event SET attempts = attempts + 1, last_error = ?, last_attempt_at = ?
		    WHERE workspace_id = ? AND connector_id = ? AND event_id = ANY(?::text[])`,
			clipReason(cause, 500), now, ws, connectorID, pq.StringArray(left)).Error
	})
}

// owedEvents are the region's events to offer again now: least tried first,
// then newest. What CloudTrail can no longer return is dropped first.
func owedEvents(ctx context.Context, db *gorm.DB, ws, connectorID uuid.UUID, region string, floor, now time.Time) ([]awsdiscovery.TrailEventRef, error) {
	oldest := now.Add(-awsdiscovery.TrailLookbackLimit)
	if floor.After(oldest) {
		oldest = floor
	}
	var rows []struct {
		EventID   string
		EventTime time.Time
	}
	err := tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
		// In every region: one that is no longer scanned has no other reader.
		res := tx.Exec(`DELETE FROM agent_poll_pending_event WHERE workspace_id = ? AND connector_id = ? AND event_time < ?`,
			ws, connectorID, oldest)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected > 0 {
			log.Printf("[poll-pending] workspace=%s connector=%s: %d events were never processed and CloudTrail no longer keeps them",
				ws, connectorID, res.RowsAffected)
		}
		return tx.Raw(`SELECT event_id, event_time FROM agent_poll_pending_event
		    WHERE workspace_id = ? AND connector_id = ? AND region = ? AND (attempts < ? OR last_attempt_at < ?)
		    ORDER BY attempts, event_time DESC, event_id LIMIT ?`,
			ws, connectorID, region, pollPendingAttempts, now.Add(-pollPendingRetry), pollPendingBatch).Scan(&rows).Error
	})
	out := make([]awsdiscovery.TrailEventRef, 0, len(rows))
	for _, r := range rows {
		out = append(out, awsdiscovery.TrailEventRef{ID: r.EventID, Time: r.EventTime.UTC()})
	}
	return out, err
}

// trailOffer is what one scan offers the consumers for one region.
type trailOffer struct {
	ws, connector uuid.UUID
	events        []agentruntime.Event         // read by this scan
	owed          []awsdiscovery.TrailEventRef // read by an earlier one and not processed
	ledger        bool                         // the outcome can be recorded
	now           time.Time
}

// offerTrailEvents offers what earlier scans left, then this scan's events, and
// records what is still owed. ctx carries the delivery.
func offerTrailEvents(ctx context.Context, db *gorm.DB, trail *awsdiscovery.CloudTrailReader, o trailOffer, warn func(string, ...any)) {
	settle := func(offered, left []string, err error) {
		if !o.ledger {
			return
		}
		cause := ""
		if err != nil {
			cause = err.Error()
		}
		if serr := settleEvents(ctx, db, o.ws, o.connector, offered, left, cause, o.now); serr != nil {
			warn("recording which events were processed: %v", serr)
		}
	}
	offer := func(what string, events []agentruntime.Event) {
		left, err := newDelivery(o.ws, o.connector, agentruntime.Dispatch).deliver(ctx, events)
		settle(agentEventIDs(events), agentEventIDs(left), err)
		if err != nil {
			warn("agent-runtime dispatch: %v; %d of %d %s events were not processed", err, len(left), len(events), what)
		}
	}
	// This scan's overlap may have read some of them again.
	again := map[string]bool{}
	for _, e := range o.events {
		again[e.EventID] = true
	}
	owed := slices.DeleteFunc(slices.Clone(o.owed), func(r awsdiscovery.TrailEventRef) bool { return again[r.ID] })
	if len(owed) > 0 {
		read := trail.ReadEvents(ctx, owed, pollPendingPages)
		if read.Err != nil {
			warn("reading %d unprocessed events again: %v", len(owed), read.Err)
		}
		settle(read.Gone, read.Gone, errPollEventGone)
		events := make([]agentruntime.Event, 0, len(read.Records))
		for _, rec := range read.Records {
			events = append(events, rec.Event)
		}
		slices.SortStableFunc(events, func(a, b agentruntime.Event) int { return a.EventTime.Compare(b.EventTime) })
		offer("earlier", events)
	}
	offer("new", o.events)
}

func agentEventIDs(events []agentruntime.Event) []string {
	ids := make([]string, 0, len(events))
	for _, e := range events {
		if e.EventID != "" {
			ids = append(ids, e.EventID)
		}
	}
	return ids
}

// delivery hands one connector's events to the consumers and gives what they
// leave more tries, whole and then in halves: a passing fault costs nothing,
// and one event a consumer cannot take does not hold back the others.
type delivery struct {
	ws, connector uuid.UUID
	dispatch      func(ctx context.Context, ws, connectorID uuid.UUID, events []agentruntime.Event) error
	tries         int
	until         time.Time // zero: set by the first failure
}

func newDelivery(ws, connectorID uuid.UUID, dispatch func(context.Context, uuid.UUID, uuid.UUID, []agentruntime.Event) error) *delivery {
	return &delivery{ws: ws, connector: connectorID, dispatch: dispatch, tries: redeliveryTries}
}

// deliver returns the events no try got through, with why; nil and nil when
// every consumer took all of them.
func (d *delivery) deliver(ctx context.Context, events []agentruntime.Event) ([]agentruntime.Event, error) {
	left, err := d.once(ctx, events)
	if len(left) == 0 {
		return nil, err
	}
	return d.again(ctx, left, err)
}

func (d *delivery) again(ctx context.Context, events []agentruntime.Event, cause error) ([]agentruntime.Event, error) {
	if d.until.IsZero() {
		d.until = time.Now().Add(redeliveryTime)
	}
	if d.tries <= 0 || ctx.Err() != nil || time.Now().After(d.until) {
		return events, cause
	}
	d.tries--
	left, err := d.once(ctx, events)
	if len(left) < 2 {
		return left, err
	}
	half := len(left) / 2
	a, aerr := d.again(ctx, left[:half], err)
	b, berr := d.again(ctx, left[half:], err)
	if aerr == nil {
		aerr = berr
	}
	return slices.Concat(a, b), aerr
}

// once dispatches events. A consumer that panics leaves all of them.
func (d *delivery) once(ctx context.Context, events []agentruntime.Event) (left []agentruntime.Event, err error) {
	defer func() {
		if p := recover(); p != nil {
			left, err = events, fmt.Errorf("a consumer panicked: %v", p)
		}
	}()
	err = d.dispatch(ctx, d.ws, d.connector, events)
	return agentruntime.Unfinished(err, events), err
}
