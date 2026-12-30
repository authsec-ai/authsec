package integration

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/services"
)

// AS-482, through the real scanner, sinks and database: an event a CloudTrail
// poll or a trail backfill delivered and a consumer failed on is offered again
// until every consumer took it, whatever its age, and is judged once.

// pollConsumer is a consumer after the evidence store and the alerts, and the
// resolver they use: act runs on every batch, down fails a principal's lookup.
type pollConsumer struct {
	next agentruntime.SubjectResolver
	down func(agentruntime.Attribution) bool
	act  func([]agentruntime.Event) error
}

func (p *pollConsumer) Name() string { return "test_consumer" }

func (p *pollConsumer) Process(_ context.Context, _, _ uuid.UUID, events []agentruntime.Event) error {
	if p.act == nil {
		return nil
	}
	return p.act(events)
}

func (p *pollConsumer) Resolve(ctx context.Context, ws, conn uuid.UUID, a agentruntime.Attribution) (agentruntime.Subject, error) {
	if p.down != nil && p.down(a) {
		return agentruntime.Subject{}, errors.New("lookup unavailable")
	}
	return p.next.Resolve(ctx, ws, conn, a)
}

type pollWorld struct {
	p1aEnv
	t     *testing.T
	db    *gorm.DB
	trail *countingTrail
	fault *pollConsumer
	now   time.Time
}

type countingTrail struct {
	p1aTrail
	reads int
}

func (c *countingTrail) LookupEvents(ctx context.Context, in *cloudtrail.LookupEventsInput, opts ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error) {
	c.reads++
	return c.p1aTrail.LookupEvents(ctx, in, opts...)
}

const pollOtherRole = "arn:aws:iam::429418377036:role/other-agent"

// newPollWorld is a workspace with two events of one role and one of another,
// three hours old: past the overlap the next poll reads again anyway.
func newPollWorld(t *testing.T, db *gorm.DB, fault *pollConsumer, name string) *pollWorld {
	t.Helper()
	w := &pollWorld{p1aEnv: newP1aEnv(t, db, name), t: t, db: db, trail: &countingTrail{}, fault: fault, now: time.Now().UTC().Truncate(time.Second)}
	t.Cleanup(func() {
		for _, tb := range []string{"agent_poll_pending_event", "agent_alert", "agent_alert_event_seen", "agent_tracking_decision", "agent_evidence_event"} {
			db.Exec(`DELETE FROM `+tb+` WHERE workspace_id = ?`, w.ws)
		}
	})
	arExec(t, db, `UPDATE cloud_connector SET attrs = attrs || jsonb_build_object('monitoring_since', ?::text) WHERE workspace_id = ? AND id = ?`,
		w.now.Add(-24*time.Hour).Format(time.RFC3339), w.ws, w.conn)
	at := w.now.Add(-3 * time.Hour)
	stop := map[string]any{"requestParameters": map[string]any{"name": "org-trail"}}
	other := map[string]any{"requestParameters": map[string]any{"name": "org-trail"}, "userIdentity": map[string]any{
		"type": "AssumedRole", "principalId": "AROAOTHER:run", "arn": "arn:aws:sts::429418377036:assumed-role/other-agent/run", "accountId": "429418377036",
		"sessionContext": map[string]any{"sessionIssuer": map[string]any{"type": "Role", "principalId": "AROAOTHER", "arn": pollOtherRole, "accountId": "429418377036"}}}}
	w.trail.events = []cttypes.Event{
		p1aEvent(t, "poll-1", "cloudtrail.amazonaws.com", "StopLogging", "AwsApiCall", "AROAEXAMPLEAGENT", at, stop),
		p1aEvent(t, "poll-2", "cloudtrail.amazonaws.com", "StopLogging", "AwsApiCall", "AROAEXAMPLEAGENT", at.Add(time.Minute), stop),
		p1aEvent(t, "poll-3", "cloudtrail.amazonaws.com", "StopLogging", "AwsApiCall", "AROAOTHER", at.Add(2*time.Minute), other),
	}
	return w
}

// pollFaults installs the consumers with a third one that can fail.
func pollFaults(t *testing.T, db *gorm.DB) *pollConsumer {
	t.Helper()
	f := &pollConsumer{next: c4Setup(t, db)}
	agentruntime.SetResolver(f)
	agentruntime.RegisterSink(f)
	return f
}

func (w *pollWorld) scan(at time.Time) []string {
	w.t.Helper()
	l, ec, c, p := populatedWorkloads()
	out, err := services.NewAWSWorkloadScanner(w.db, w.svc).WithWorkloadAPIs(l, ec, c, p).
		WithCloudTrailAPI(w.trail).WithTrailClock(func() time.Time { return at }).ScanFromSnapshot(context.Background(), w.ws, w.snap)
	if err != nil {
		w.t.Errorf("a consumer's failure failed the scan: %v", err)
		return nil
	}
	return out.Warnings
}

type pollOwed struct {
	EventID, LastError string
	Attempts           int
}

func (w *pollWorld) owed() []pollOwed {
	w.t.Helper()
	var rows []pollOwed
	if err := w.db.Raw(`SELECT event_id, last_error, attempts FROM agent_poll_pending_event WHERE workspace_id = ? AND connector_id = ? ORDER BY event_id`,
		w.ws, w.conn).Scan(&rows).Error; err != nil {
		w.t.Fatal(err)
	}
	return rows
}

// want checks what is still owed, what was judged, and that evidence is whole.
func (w *pollWorld) want(what string, owed []string, attempts int, judged, alerts int64) {
	w.t.Helper()
	var ids []string
	for _, r := range w.owed() {
		ids = append(ids, r.EventID)
		if r.Attempts != attempts {
			w.t.Errorf("%s: %s was tried %d times, want %d", what, r.EventID, r.Attempts, attempts)
		}
	}
	c := b3Count(w.t, w.db, w.ws)
	if !slices.Equal(ids, owed) || c.Evidence != 3 || c.Seen != judged || c.DecidedEvents != judged || c.Decisions != judged || c.Alerts != alerts {
		w.t.Fatalf("%s: owed %v, counts %+v; want owed %v, %d judged once each, %d alerts", what, ids, c, owed, judged, alerts)
	}
}

func TestPollOffersAgainWhatAConsumerFailedOn(t *testing.T) {
	db := igaDB(t)
	fault := pollFaults(t, db)
	a, b := newPollWorld(t, db, fault, "poll-again-a"), newPollWorld(t, db, fault, "poll-again-b")

	fault.down = func(agentruntime.Attribution) bool { return true }
	for _, w := range []*pollWorld{a, b} {
		warnings := strings.Join(w.scan(w.now), "\n")
		if !strings.Contains(warnings, "lookup unavailable; 3 of 3 new events were not processed") {
			t.Fatalf("the scan says what was not processed: %q", warnings)
		}
		w.want("after the failure", []string{"poll-1", "poll-2", "poll-3"}, 1, 0, 0)
	}
	if o := a.owed()[0]; !strings.Contains(o.LastError, "lookup unavailable") {
		t.Fatalf("why it is owed: %+v", o)
	}
	rep := b3Gaps(t, db, a.ws, a.now)
	if got := b3Reasons(rep); got["pending|offered_again"] != 3 || len(rep.Events) != 3 || rep.Events[0].Proposal.Action != "recover" {
		t.Fatalf("the difference report calls them pending, not missing: %+v %+v", got, rep.Events)
	}

	// Only one role's lookup still fails: the other's events are done.
	fault.down = func(at agentruntime.Attribution) bool { return at.ARN == pollOtherRole }
	a.scan(a.now.Add(3 * time.Hour))
	a.want("one role still fails", []string{"poll-3"}, 2, 2, 1)

	fault.down = nil
	if w := a.scan(a.now.Add(6 * time.Hour)); len(w) != 0 {
		t.Fatalf("warnings %v", w)
	}
	a.want("offered again", nil, 0, 3, 2)
	// Nothing left to offer: the trail is not read for it, and nothing is judged twice.
	before := a.trail.reads
	a.scan(a.now.Add(9 * time.Hour))
	quiet := a.trail.reads - before
	a.want("a quiet scan", nil, 0, 3, 2)
	if got := b3Reasons(b3Gaps(t, db, a.ws, a.now)); got["recorded|"] != 3 {
		t.Fatalf("recorded: %+v", got)
	}

	// The other workspace, same account and event ids, still has its own.
	b.want("another workspace", []string{"poll-1", "poll-2", "poll-3"}, 1, 0, 0)
	before = b.trail.reads
	b.scan(b.now.Add(3 * time.Hour))
	b.want("its own scan", nil, 0, 3, 2)
	if again := b.trail.reads - before; again != quiet+1 {
		t.Errorf("three events two minutes apart took %d reads, want one", again-quiet)
	}
}

// The process dies after the cursor moved and before the alerts ran.
func TestPollOffersAgainAfterTheProcessDied(t *testing.T) {
	db := igaDB(t)
	fault := pollFaults(t, db)
	w := newPollWorld(t, db, fault, "poll-died")
	agentruntime.ResetSinks()
	agentruntime.SetResolver(fault)
	agentruntime.RegisterSink(services.NewAgentEvidenceSink(db))
	fault.act = func([]agentruntime.Event) error { runtime.Goexit(); return nil }
	agentruntime.RegisterSink(fault)
	agentruntime.RegisterSink(services.NewAgentAlertSink(db))
	done := make(chan struct{})
	go func() { defer close(done); w.scan(w.now) }()
	<-done
	w.want("died", []string{"poll-1", "poll-2", "poll-3"}, 0, 0, 0)

	fault.act = nil
	w.scan(w.now.Add(3 * time.Hour))
	w.want("the next scan", nil, 0, 3, 2)
}

// One event a consumer cannot take holds back no other, is offered once a day
// after ten tries, and is dropped once CloudTrail no longer keeps it.
func TestPollEventNoConsumerCanTake(t *testing.T) {
	db := igaDB(t)
	fault := pollFaults(t, db)
	w := newPollWorld(t, db, fault, "poll-poison")
	fault.act = func(events []agentruntime.Event) error {
		if slices.ContainsFunc(events, func(e agentruntime.Event) bool { return e.EventID == "poll-2" }) {
			panic("cannot take poll-2")
		}
		return nil
	}
	if warnings := strings.Join(w.scan(w.now), "\n"); !strings.Contains(warnings, "a consumer panicked: cannot take poll-2; 1 of 3 new events") {
		t.Fatalf("warnings %q", warnings)
	}
	w.want("one is left", []string{"poll-2"}, 1, 3, 2)

	arExec(t, db, `UPDATE agent_poll_pending_event SET attempts = 10, last_attempt_at = ? WHERE workspace_id = ?`, w.now, w.ws)
	w.scan(w.now.Add(3 * time.Hour))
	w.want("not offered within the day", []string{"poll-2"}, 10, 3, 2)
	w.scan(w.now.Add(25 * time.Hour))
	w.want("offered once a day", []string{"poll-2"}, 11, 3, 2)

	// CloudTrail does not return it: still owed, and it says so.
	events := w.trail.events
	w.trail.events = nil
	w.scan(w.now.Add(50 * time.Hour))
	if o := w.owed(); len(o) != 1 || o[0].Attempts != 12 || o[0].LastError != "CloudTrail did not return this event again" {
		t.Fatalf("not returned: %+v", o)
	}
	w.trail.events = events
	w.scan(w.now.Add(89 * 24 * time.Hour))
	w.want("89 days on", []string{"poll-2"}, 13, 3, 2)
	w.scan(w.now.Add(91 * 24 * time.Hour))
	w.want("past what CloudTrail keeps", nil, 0, 3, 2)
}

func TestBackfillRunsAgainForWhatAConsumerFailedOn(t *testing.T) {
	db := igaDB(t)
	fault := pollFaults(t, db)
	w := c4NewWorld(t, db, "backfill-again")
	ws, ctx := w.g.ws, context.Background()
	day := time.Now().UTC().Add(-48 * time.Hour).Truncate(24 * time.Hour)
	ident := c5Session("backfill-again", c5AttackerKey, day)
	raw, _ := json.Marshal(map[string]any{"Records": []any{
		c4Rec("bfa-1", day.Add(time.Hour), "s3.amazonaws.com", "ListBuckets", ident, nil),
		c4Rec("bfa-2", day.Add(2*time.Hour), "s3.amazonaws.com", "ListBuckets", ident, nil)}})
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(raw)
	_ = zw.Close()
	bucket := &evBucket{objects: map[string][]byte{"AWSLogs/" + c4Account + "/CloudTrail/us-east-1/" + day.Format("2006/01/02") + "/" + c4Account +
		"_CloudTrail_us-east-1_" + day.Add(2*time.Hour).Format("20060102T1504Z") + "_x.json.gz": gz.Bytes()}}
	now := time.Now().UTC().Truncate(time.Second)
	svc := services.NewTrailBackfillService(db, func(context.Context, uuid.UUID, uuid.UUID, string) (services.TrailBucketAPI, services.TrailLocation, error) {
		return bucket, services.TrailLocation{Bucket: "trail", AccountID: c4Account}, nil
	}).WithClock(func() time.Time { return now })
	start := func() uuid.UUID {
		t.Helper()
		b, err := svc.Request(ctx, ws, w.g.conn, w.g.author, day, day.Add(24*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return b.ID
	}
	run := func(id uuid.UUID, want bool) services.TrailBackfill {
		t.Helper()
		if ran, err := svc.Run(ctx, ws, id); err != nil || ran != want {
			t.Fatalf("ran %v (want %v): %v", ran, want, err)
		}
		rows, err := svc.List(ctx, ws)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			if r.ID == id {
				return r
			}
		}
		t.Fatal("the backfill is gone")
		return services.TrailBackfill{}
	}

	fault.down = func(agentruntime.Attribution) bool { return true }
	id := start()
	b := run(id, true)
	if b.State != "queued" || b.Attempts != 1 || b.RetryAt == nil || !b.RetryAt.Equal(now.Add(5*time.Minute)) || b.FinishedAt != nil ||
		!strings.Contains(b.LastError, "2 of 2 events were not processed") || !strings.Contains(b.LastError, "lookup unavailable") {
		t.Fatalf("queued again: %+v", b)
	}
	if got := b3Reasons(b3Gaps(t, db, ws, now)); got["pending|offered_again"] != 2 {
		t.Fatalf("the difference report calls them pending: %+v", got)
	}
	run(id, false) // not due yet
	fault.down = nil
	now = now.Add(5 * time.Minute)
	if n, err := svc.RunDue(ctx, 50); err != nil || n < 1 {
		t.Fatalf("the worker runs it when due: %d %v", n, err)
	}
	b = run(id, false)
	if c := b3Count(t, db, ws); b.State != "done" || b.RetryAt != nil || b.LastError != "" || b.FinishedAt == nil || c.Evidence != 2 || c.DecidedEvents != 2 {
		t.Fatalf("done: %+v %+v", b, c)
	}

	// A consumer that keeps failing: five runs, then failed.
	arExec(t, db, `DELETE FROM agent_alert_event_seen WHERE workspace_id = ?`, ws)
	fault.down = func(agentruntime.Attribution) bool { return true }
	id = start()
	for i := 1; i <= 5; i++ {
		if b = run(id, true); b.Attempts != i {
			t.Fatalf("run %d: %+v", i, b)
		}
		now = now.Add(5 * time.Hour)
	}
	if b.State != "failed" || b.RetryAt != nil || b.FinishedAt == nil {
		t.Fatalf("failed after five runs: %+v", b)
	}
	run(id, false)
}
