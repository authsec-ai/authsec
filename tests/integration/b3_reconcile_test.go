package integration

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/services"
)

// B3 (wt/SPEC-2026-12-28-iga-backend.md): why stored AWS evidence and stored
// tracking decisions can count differently. Each test drives one mechanism
// through the real sinks (stream ingest or the poll's dispatch) and checks
// both counts and what GET /tracking/gaps calls the difference. Findings:
// docs/b3-reconciliation.md. Needs IGA_TEST_DSN (skipped otherwise).

type b3Counts struct {
	Evidence, EvidenceMultiPath, Seen, Decisions, DecidedEvents, Work, Alerts int64
}

func b3Count(t *testing.T, db *gorm.DB, ws uuid.UUID) b3Counts {
	t.Helper()
	var c b3Counts
	if err := db.Raw(`SELECT
	        (SELECT count(*) FROM agent_evidence_event WHERE workspace_id = @ws AND provider = 'aws') AS evidence,
	        (SELECT count(*) FROM agent_evidence_event WHERE workspace_id = @ws AND provider = 'aws' AND cardinality(delivery_paths) > 1) AS evidence_multi_path,
	        (SELECT count(*) FROM agent_alert_event_seen WHERE workspace_id = @ws) AS seen,
	        (SELECT count(*) FROM agent_tracking_decision WHERE workspace_id = @ws) AS decisions,
	        (SELECT count(DISTINCT (provider, event_id)) FROM agent_tracking_decision WHERE workspace_id = @ws) AS decided_events,
	        (SELECT count(*) FROM agent_tracking_work WHERE workspace_id = @ws) AS work,
	        (SELECT count(*) FROM agent_alert WHERE workspace_id = @ws) AS alerts`,
		map[string]any{"ws": ws}).Scan(&c).Error; err != nil {
		t.Fatal(err)
	}
	return c
}

// b3Recs are n refused IAM reads by one session, minutes ago.
func b3Recs(name string, n int) []map[string]any {
	base := time.Now().UTC().Add(-20 * time.Minute).Truncate(time.Second)
	f := &c5Fixture{base: base, ident: c5Session(name, c5AttackerKey, base.Add(-5*time.Minute)), ip: "198.51.100.20", ua: "aws-cli/2.15.0"}
	var recs []map[string]any
	for i := 0; i < n; i++ {
		recs = append(recs, f.rec(i*5, "iam.amazonaws.com", "ListRolePolicies", map[string]any{"errorCode": "AccessDenied"}))
	}
	return recs
}

// b3PollDispatch hands records to the sinks exactly as the scan's poll does
// (cloud_aws_workload_scan.go scanCloudTrail) and returns the dispatch error,
// which the scan only logs as a warning.
func b3PollDispatch(ws, conn uuid.UUID, recs ...map[string]any) error {
	var evs []agentruntime.Event
	for _, r := range recs {
		raw, _ := json.Marshal(r)
		at, _ := time.Parse(time.RFC3339, r["eventTime"].(string))
		evs = append(evs, awsdiscovery.TrailRecordFrom(cttypes.Event{CloudTrailEvent: aws.String(string(raw)),
			EventId: aws.String(r["eventID"].(string)), EventName: aws.String(r["eventName"].(string)), EventTime: &at}).Event)
	}
	ctx := agentruntime.WithDelivery(context.Background(), agentruntime.Delivery{Kind: agentruntime.DeliveryCloudTrailPoll})
	return agentruntime.Dispatch(ctx, ws, conn, evs)
}

// b3FailingResolver fails every resolution while down is set, as a database
// error inside the resolver does; the alert sink then skips the principal's
// events before its transaction.
type b3FailingResolver struct {
	next agentruntime.SubjectResolver
	down atomic.Bool
}

func (r *b3FailingResolver) Resolve(ctx context.Context, ws, conn uuid.UUID, a agentruntime.Attribution) (agentruntime.Subject, error) {
	if r.down.Load() {
		return agentruntime.Subject{}, errors.New("b3: resolver unavailable")
	}
	return r.next.Resolve(ctx, ws, conn, a)
}

func b3Gaps(t *testing.T, db *gorm.DB, ws uuid.UUID, now time.Time) *services.TrackingGapReport {
	t.Helper()
	rep, err := services.NewAgentEvidenceService(db).TrackingGaps(context.Background(), ws, now.Add(-2*time.Hour), now.Add(time.Minute), now)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func b3Reasons(rep *services.TrackingGapReport) map[string]int64 {
	out := map[string]int64{}
	for _, c := range rep.Counts {
		out[c.State+"|"+c.Reason] += c.Events
	}
	return out
}

// One CloudTrail event delivered by the stream and by the poll, in either
// order, is one evidence row (both paths recorded) and one decision: the
// eventID dedupe of the evidence store and of the alert sink's marker keep
// the two counts equal. Neither delivery writes a second revision.
func TestB3OneEventByStreamAndPollIsOneRowAndOneDecision(t *testing.T) {
	db := igaDB(t)
	c4Setup(t, db)
	w := c4NewWorld(t, db, "b3-two-paths")
	ws := w.g.ws
	recs := b3Recs("b3-two-paths", 6)

	c5Post(t, w, recs[:3]...)                                     // stream first
	if err := b3PollDispatch(ws, w.g.conn, recs...); err != nil { // the poll reads all six
		t.Fatal(err)
	}
	c5Post(t, w, recs[3:]...) // then the stream delivers the poll's three

	c := b3Count(t, db, ws)
	if c.Evidence != 6 || c.EvidenceMultiPath != 6 || c.Seen != 6 || c.Decisions != 6 || c.DecidedEvents != 6 || c.Work != 0 {
		t.Fatalf("one row, one marker and one decision per event, both paths kept: %+v", c)
	}
	var firsts []struct {
		Source string
		N      int
	}
	db.Raw(`SELECT source, count(*) AS n FROM agent_evidence_event WHERE workspace_id = ? GROUP BY 1 ORDER BY 1`, ws).Scan(&firsts)
	if len(firsts) != 2 || firsts[0].N != 3 || firsts[1].N != 3 {
		t.Fatalf("the first path is kept as source: %+v", firsts)
	}
	rep := b3Gaps(t, db, ws, time.Now().UTC())
	if rep.Evidence != 6 || rep.States[services.TrackingStateRecorded] != 6 || len(rep.Events) != 0 {
		t.Fatalf("reconciles: %+v", rep.States)
	}
}

// The decision write fails after the alert committed, and the other path
// redelivers the event: the redelivery is dropped as already seen, so before
// migration 556 the decision was lost for good (AS-427). Now the captured
// inputs keep it pending, the recovery worker writes it once, and no alert is
// raised again.
func TestB3InterruptedWriteRedeliveredByThePollIsRecovered(t *testing.T) {
	db := igaDB(t)
	c4Setup(t, db)
	w := c4NewWorld(t, db, "b3-interrupted")
	ws := w.g.ws
	recs := b3Recs("b3-interrupted", 10)

	fix := trkBreakDecisions(t, db, ws)
	c5Post(t, w, recs...)
	if err := b3PollDispatch(ws, w.g.conn, recs...); err != nil {
		t.Fatal(err)
	}
	broken := b3Count(t, db, ws)
	if broken.Evidence != 10 || broken.Seen != 10 || broken.Decisions != 0 || broken.Work != 10 || broken.Alerts == 0 {
		t.Fatalf("alerts and evidence stand, every decision waits: %+v", broken)
	}
	rep := b3Gaps(t, db, ws, time.Now().UTC().Add(10*time.Minute))
	if rep.States[services.TrackingStatePending] != 10 || rep.Backlog.Pending != 10 {
		t.Fatalf("the waiting decisions are pending, not missing: %+v %+v", rep.States, rep.Backlog)
	}
	fix()
	n, bad, err := services.RecoverTrackingDecisions(context.Background(), db, ws, time.Now().UTC().Add(3*time.Minute))
	if err != nil || n != 10 || bad != 0 {
		t.Fatalf("recovery: settled=%d failed=%d %v", n, bad, err)
	}
	done := b3Count(t, db, ws)
	if done.Decisions != 10 || done.DecidedEvents != 10 || done.Work != 0 || done.Alerts != broken.Alerts || done.Seen != broken.Seen {
		t.Fatalf("decided once each, nothing raised again: %+v, was %+v", done, broken)
	}
	var recovered int64
	db.Raw(`SELECT count(*) FROM agent_tracking_decision WHERE workspace_id = ? AND context->'recovery' IS NOT NULL`, ws).Scan(&recovered)
	if recovered != 10 {
		t.Fatalf("a recovered decision says so: %d of 10", recovered)
	}
}

// The alert sink fails before its transaction on a poll delivery (here: the
// subject resolver is down). The evidence sink, registered first, has
// already stored the events. Nothing marks them seen, captures their inputs
// or retries them: the poll only logs the dispatch error, and only a later
// read inside the one-hour overlap offers them again. They read as missing
// with no processing record, and live detection never ran on them either.
// The stream path returns 503 instead, so EventBridge's retry decides them.
func TestB3AlertSinkFailureOnThePollLeavesEvidenceWithoutDecision(t *testing.T) {
	db := igaDB(t)
	r := c4Setup(t, db)
	fr := &b3FailingResolver{next: r}
	agentruntime.SetResolver(fr)
	w := c4NewWorld(t, db, "b3-never-offered")
	ws, ctx := w.g.ws, context.Background()
	polled, streamed, overlap := b3Recs("b3-poll", 4), b3Recs("b3-stream", 3), b3Recs("b3-overlap", 2)

	fr.down.Store(true)
	if err := b3PollDispatch(ws, w.g.conn, append(append([]map[string]any{}, polled...), overlap...)...); err == nil {
		t.Fatal("the poll's dispatch reports the alert sink's failure")
	}
	code, _ := c4Post(t, c4Engine(db), w.secret, b3Envelopes(streamed)...)
	if code != http.StatusServiceUnavailable {
		t.Fatalf("the stream answers 503 so the delivery is retried: %d", code)
	}
	c := b3Count(t, db, ws)
	if c.Evidence != 9 || c.Seen != 0 || c.Decisions != 0 || c.Work != 0 {
		t.Fatalf("evidence stored, nothing processed or captured: %+v", c)
	}
	// Nothing recovers them: no inputs were captured.
	if n, bad, err := services.RecoverTrackingDecisions(ctx, db, ws, time.Now().UTC().Add(time.Hour)); err != nil || n+bad != 0 {
		t.Fatalf("recovery has nothing to work from: settled=%d failed=%d %v", n, bad, err)
	}

	fr.down.Store(false)
	c5Post(t, w, streamed...)                                        // EventBridge's retry
	if err := b3PollDispatch(ws, w.g.conn, overlap...); err != nil { // the next poll's one-hour overlap
		t.Fatal(err)
	}
	c = b3Count(t, db, ws)
	if c.Evidence != 9 || c.DecidedEvents != 5 || c.Work != 0 {
		t.Fatalf("the retried and the re-read events are decided, the four polled ones are not: %+v", c)
	}
	// Past the five-minute grace (the listed events read the clock).
	if err := db.Exec(`UPDATE agent_evidence_event SET received_at = received_at - interval '20 minutes' WHERE workspace_id = ?`, ws).Error; err != nil {
		t.Fatal(err)
	}
	rep := b3Gaps(t, db, ws, time.Now().UTC())
	got := b3Reasons(rep)
	if rep.Evidence != 9 || got["recorded|"] != 5 || got["missing|no_processing_record"] != 4 || len(rep.Events) != 4 {
		t.Fatalf("four missing with no processing record: %+v", got)
	}
	for _, e := range rep.Events {
		if e.Proposal.Action != "retrospective_only" || len(e.Alerts) != 0 {
			t.Fatalf("only a retrospective reading is possible, and no alert exists: %+v", e.Proposal)
		}
	}
}

// A late arrival: an event two days old is received now. Its decision is
// written and dated by its event time, while the evidence is dated by receipt, so per-day counts on
// different time columns disagree without any loss. Inside the five-minute
// grace an undecided event is pending; after it, an event whose inputs could
// not be captured either is missing although the alert pipeline handled it.
func TestB3LateArrivalAndCaptureLoss(t *testing.T) {
	db := igaDB(t)
	c4Setup(t, db)
	w := c4NewWorld(t, db, "b3-late")
	ws := w.g.ws
	old := time.Now().UTC().Add(-50 * time.Hour).Truncate(time.Second)
	f := &c5Fixture{base: old, ident: c5Session("b3-late", c5AttackerKey, old.Add(-5*time.Minute)), ip: "198.51.100.20", ua: "aws-cli/2.15.0"}
	late := []map[string]any{f.rec(0, "iam.amazonaws.com", "ListRolePolicies", map[string]any{"errorCode": "AccessDenied"})}
	c5Post(t, w, late...)
	var row struct {
		EventDay, ReceiptDay, DecisionDay string
	}
	db.Raw(`SELECT to_char(e.event_time AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS event_day,
	               to_char(e.received_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS receipt_day,
	               to_char(d.event_time AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS decision_day
	          FROM agent_evidence_event e JOIN agent_tracking_decision d ON d.workspace_id = e.workspace_id AND d.event_id = e.event_id
	         WHERE e.workspace_id = ?`, ws).Scan(&row)
	if row.EventDay == "" || row.ReceiptDay == row.EventDay || row.DecisionDay != row.EventDay {
		t.Fatalf("the decision is dated by event time, the evidence by receipt: %+v", row)
	}

	// Decision write AND capture both fail: the alert stands, nothing waits.
	const name = "b3_test_capture_down"
	if err := db.Exec(`ALTER TABLE agent_tracking_work ADD CONSTRAINT ` + name + ` CHECK (workspace_id <> '` + ws.String() + `') NOT VALID`).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Exec(`ALTER TABLE agent_tracking_work DROP CONSTRAINT IF EXISTS ` + name) })
	trkBreakDecisions(t, db, ws)
	lost := b3Recs("b3-capture", 3)
	c5Post(t, w, lost...)
	if c := b3Count(t, db, ws); c.Evidence != 4 || c.Seen != 4 || c.DecidedEvents != 1 || c.Work != 0 {
		t.Fatalf("handled, not decided, nothing captured: %+v", c)
	}
	now := time.Now().UTC()
	if got := b3Reasons(b3Gaps(t, db, ws, now)); got["pending|just_received"] != 3 {
		t.Fatalf("inside the grace it is on its way: %+v", got)
	}
	if got := b3Reasons(b3Gaps(t, db, ws, now.Add(10*time.Minute))); got["missing|processed_without_decision"] != 3 || got["recorded|"] != 1 {
		t.Fatalf("after the grace it is missing, and the marker says it was handled: %+v", got)
	}
}

func b3Envelopes(recs []map[string]any) []map[string]any {
	var out []map[string]any
	for _, r := range recs {
		out = append(out, c4Envelope(r))
	}
	return out
}

// An Azure (or Kubernetes) event reaches the alert sink through the same
// dispatch. Tracking decides AWS events only (the gap report calls the rest
// unsupported), so such an event must not get a decision stored under
// provider 'aws': that row would count as an AWS decision while matching no
// AWS evidence row.
func TestB3NonAWSEventsGetNoAWSDecision(t *testing.T) {
	db := igaDB(t)
	c4Setup(t, db)
	w := c4NewWorld(t, db, "b3-azure")
	ws := w.g.ws
	at := time.Now().UTC().Add(-15 * time.Minute)
	var evs []agentruntime.Event
	for i := 0; i < 3; i++ {
		evs = append(evs, agentruntime.Event{Provider: agentruntime.ProviderAzure, EventID: "b3-azure-" + uuid.NewString(),
			EventTime: at.Add(time.Duration(i) * time.Second), EventSource: "azure:microsoft.keyvault",
			EventName: "Microsoft.KeyVault/vaults/secrets/read", PrincipalType: "User",
			PrincipalID: "00000000-0000-0000-0000-00000000b3a1", PrincipalARN: "b3-user@example.test", SourceIP: "198.51.100.30"})
	}
	ctx := agentruntime.WithDelivery(context.Background(), agentruntime.Delivery{Kind: agentruntime.DeliveryAzureDiag})
	if err := agentruntime.Dispatch(ctx, ws, w.g.conn, evs); err != nil {
		t.Fatal(err)
	}
	var stored, decided int64
	db.Raw(`SELECT count(*) FROM agent_evidence_event WHERE workspace_id = ? AND provider = 'azure'`, ws).Scan(&stored)
	db.Raw(`SELECT count(*) FROM agent_tracking_decision WHERE workspace_id = ?`, ws).Scan(&decided)
	if stored != 3 || decided != 0 {
		t.Fatalf("azure evidence stored (%d of 3), no decision under any provider (%d)", stored, decided)
	}
	rep := b3Gaps(t, db, ws, time.Now().UTC().Add(10*time.Minute))
	if rep.States[services.TrackingStateUnsupported] != 3 {
		t.Fatalf("not assessed: %+v", rep.States)
	}
}
