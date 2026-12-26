package integration

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/services"
)

type trkCounts struct{ Alerts, Seen, Decisions, Work int64 }

func trkCount(t *testing.T, db *gorm.DB, ws uuid.UUID) trkCounts {
	t.Helper()
	var c trkCounts
	if err := db.Raw(`SELECT (SELECT count(*) FROM agent_alert WHERE workspace_id = @ws) AS alerts,
	                         (SELECT count(*) FROM agent_alert_event_seen WHERE workspace_id = @ws) AS seen,
	                         (SELECT count(*) FROM agent_tracking_decision WHERE workspace_id = @ws) AS decisions,
	                         (SELECT count(*) FROM agent_tracking_work WHERE workspace_id = @ws) AS work`,
		map[string]any{"ws": ws}).Scan(&c).Error; err != nil {
		t.Fatal(err)
	}
	return c
}

// trkBreakDecisions makes every decision insert of ws fail, as a crash or a
// lost connection after the alert commit does, until the returned func runs.
func trkBreakDecisions(t *testing.T, db *gorm.DB, ws uuid.UUID) func() {
	t.Helper()
	const name = "trk_test_decisions_down"
	if err := db.Exec(`ALTER TABLE agent_tracking_decision ADD CONSTRAINT ` + name + ` CHECK (workspace_id <> '` + ws.String() + `') NOT VALID`).Error; err != nil {
		t.Fatal(err)
	}
	fix := func() { db.Exec(`ALTER TABLE agent_tracking_decision DROP CONSTRAINT IF EXISTS ` + name) }
	t.Cleanup(fix)
	return fix
}

func trkState(t *testing.T, db *gorm.DB, ws uuid.UUID, eventID string) services.TrackingItem {
	t.Helper()
	items, _, err := services.NewAgentEvidenceService(db).Tracking(context.Background(), ws, services.TrackingFilter{}, "", 200)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range items {
		if it.EventID == eventID {
			return it
		}
	}
	t.Fatalf("event %s not listed", eventID)
	return services.TrackingItem{}
}

// The alert commits and its decision does not: the event reads as waiting,
// is decided later from the inputs of its time, and raises nothing again.
func TestTrackingDecisionSurvivesAFailureAfterTheAlert(t *testing.T) {
	db := igaDB(t)
	c4Setup(t, db)
	w, other := c4NewWorld(t, db, "trk-recovery"), c4NewWorld(t, db, "trk-recovery-other")
	ws, ctx := w.g.ws, context.Background()
	base := time.Now().UTC().Add(-20 * time.Minute).Truncate(time.Second)
	f := &c5Fixture{base: base, ident: c5Session("recovery-run", c5AttackerKey, base.Add(-5*time.Minute)), ip: "198.51.100.20", ua: "aws-cli/2.15.0"}
	var recs []map[string]any
	for i := 0; i < 10; i++ {
		recs = append(recs, f.rec(i*5, "iam.amazonaws.com", "ListRolePolicies", map[string]any{"errorCode": "AccessDenied"}))
	}
	first := recs[0]["eventID"].(string)

	fix := trkBreakDecisions(t, db, ws)
	c5Post(t, w, recs...)
	c5Post(t, other, recs...) // the same event ids in another workspace
	broken := trkCount(t, db, ws)
	if broken.Alerts == 0 || broken.Seen != 10 || broken.Decisions != 0 || broken.Work != 10 {
		t.Fatalf("alerts stand and every decision waits: %+v", broken)
	}
	if c := trkCount(t, db, other.g.ws); c.Decisions != 10 || c.Work != 0 {
		t.Fatalf("the other workspace is decided at once: %+v", c)
	}
	if it := trkState(t, db, ws, first); it.Decision.State != services.TrackingStatePending || it.Candidate.Evaluation == "persisted" {
		t.Fatalf("a waiting decision says so: %+v", it.Decision)
	}
	// The delivery again changes nothing: the events are already seen.
	c5Post(t, w, recs...)
	if c := trkCount(t, db, ws); c != broken {
		t.Fatalf("a redelivery: %+v, was %+v", c, broken)
	}

	// Still failing: it keeps waiting, and says why without the error's text.
	later := time.Now().UTC().Add(3 * time.Minute)
	if n, bad, err := services.RecoverTrackingDecisions(ctx, db, ws, later); err != nil || n != 0 || bad != 10 {
		t.Fatalf("recovery while it fails: settled=%d failed=%d %v", n, bad, err)
	}
	var why []string
	db.Raw(`SELECT DISTINCT last_error FROM agent_tracking_work WHERE workspace_id = ?`, ws).Scan(&why)
	if len(why) != 1 || why[0] == "" || len(why[0]) > 64 {
		t.Fatalf("the failure's class: %q", why)
	}

	fix()
	if n, bad, err := services.RecoverTrackingDecisions(ctx, db, ws, later.Add(time.Hour)); err != nil || n != 10 || bad != 0 {
		t.Fatalf("recovery: settled=%d failed=%d %v", n, bad, err)
	}
	done := trkCount(t, db, ws)
	if done.Alerts != broken.Alerts || done.Seen != broken.Seen || done.Decisions != 10 || done.Work != 0 {
		t.Fatalf("decided once each, no other alert: %+v, was %+v", done, broken)
	}
	if n, _, err := services.RecoverTrackingDecisions(ctx, db, ws, later.Add(2*time.Hour)); err != nil || n != 0 {
		t.Fatalf("nothing left: %d %v", n, err)
	}

	// The recovered decisions are what the other workspace decided live,
	// except for saying that they were recovered.
	type dec struct {
		EventID, Disposition, Impact, Suspicion string
		Severity                                *string
		Reasons, Context, Observed              string
	}
	read := func(ws uuid.UUID) map[string]dec {
		var rows []dec
		if err := db.Raw(`SELECT event_id, disposition, impact, suspicion, severity, array_to_string(reasons, ',') AS reasons,
		                         context::text AS context, observed::text AS observed FROM agent_tracking_decision WHERE workspace_id = ?`, ws).Scan(&rows).Error; err != nil {
			t.Fatal(err)
		}
		out := map[string]dec{}
		for _, r := range rows {
			out[r.EventID] = r
		}
		return out
	}
	got, want := read(ws), read(other.g.ws)
	for id, g := range got {
		x := want[id]
		if g.Disposition != x.Disposition || g.Impact != x.Impact || g.Suspicion != x.Suspicion || g.Reasons != x.Reasons ||
			(g.Severity == nil) != (x.Severity == nil) || (g.Severity != nil && *g.Severity != *x.Severity) {
			t.Fatalf("%s recovered differently:\n%+v\n%+v", id, g, x)
		}
		var c, cx struct {
			Recovery *services.TrackingRecovery `json:"recovery"`
			Baseline json.RawMessage            `json:"baseline_before"`
		}
		if json.Unmarshal([]byte(g.Context), &c) != nil || json.Unmarshal([]byte(x.Context), &cx) != nil {
			t.Fatal("context")
		}
		if c.Recovery == nil || c.Recovery.Basis != services.TrackingRecoveryOriginal || c.Recovery.CapturedPolicy != services.TrackingPolicyVersion ||
			c.Recovery.CapturedAt.IsZero() || cx.Recovery != nil {
			t.Fatalf("%s provenance: %+v / %+v", id, c.Recovery, cx.Recovery)
		}
	}
	if it := trkState(t, db, ws, first); it.Decision.State != services.TrackingStateRecorded || it.Candidate.Evaluation != "persisted" {
		t.Fatalf("recorded: %+v", it.Decision)
	}
}

// What was lost before inputs were captured is missing, counted, and never
// invented: the report proposes a retrospective reading and writes nothing.
func TestTrackingGapReportNamesEveryState(t *testing.T) {
	db := igaDB(t)
	c4Setup(t, db)
	w, other := c4NewWorld(t, db, "trk-gaps"), c4NewWorld(t, db, "trk-gaps-other")
	ws, ctx := w.g.ws, context.Background()
	base := time.Now().UTC().Add(-30 * time.Minute).Truncate(time.Second)
	f := &c5Fixture{base: base, ident: c5Session("gap-run", c5AttackerKey, base.Add(-5*time.Minute)), ip: "198.51.100.20", ua: "aws-cli/2.15.0"}
	var recs []map[string]any
	for i := 0; i < 12; i++ {
		recs = append(recs, f.rec(i*5, "iam.amazonaws.com", "ListRolePolicies", map[string]any{"errorCode": "AccessDenied"}))
	}
	id := func(i int) string { return recs[i]["eventID"].(string) }
	c5Post(t, w, recs...)
	c5Post(t, other, recs[:1]...)
	do := func(q string, args ...any) {
		t.Helper()
		if err := db.Exec(q, args...).Error; err != nil {
			t.Fatal(err)
		}
	}
	// 0: lost, cited by an alert, marker gone. 1: lost, marker kept. 2: lost,
	// nothing says it was processed. 3: just arrived. 4: another provider's.
	// 5: still failing. The rest: recorded.
	do(`UPDATE agent_evidence_event SET received_at = now() - interval '20 minutes' WHERE workspace_id = ?`, ws)
	do(`DELETE FROM agent_tracking_decision WHERE workspace_id = ? AND event_id IN ?`, ws, []string{id(0), id(1), id(2), id(3), id(5)})
	do(`DELETE FROM agent_alert_event_seen WHERE workspace_id = ? AND event_id IN ?`, ws, []string{id(0), id(2)})
	do(`UPDATE agent_alert SET evidence = (SELECT coalesce(jsonb_agg(r), '[]') FROM jsonb_array_elements(evidence) r WHERE r->>'event_id' <> ?) WHERE workspace_id = ?`, id(2), ws)
	do(`UPDATE agent_evidence_event SET received_at = now() WHERE workspace_id = ? AND event_id = ?`, ws, id(3))
	do(`UPDATE agent_evidence_event SET provider = 'azure' WHERE workspace_id = ? AND event_id = ?`, ws, id(4))
	do(`INSERT INTO agent_tracking_work (workspace_id, provider, event_id, event_time, policy_version, capture, state, attempts, last_error)
	    VALUES (?, 'aws', ?, now(), 'tracking/4', '{}', 'failed', 10, 'canceled')`, ws, id(5))

	before := trkCount(t, db, ws)
	svc := services.NewAgentEvidenceService(db)
	now := time.Now().UTC()
	rep, err := svc.TrackingGaps(ctx, ws, now.Add(-time.Hour), now.Add(time.Minute), now)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int64{"recorded": 6, "missing": 3, "pending": 1, "failed": 1, "unsupported": 1}
	if rep.Mode != "dry_run" || rep.Evidence != 12 || len(rep.States) != len(want) {
		t.Fatalf("report: %+v", rep)
	}
	for k, n := range want {
		if rep.States[k] != n {
			t.Fatalf("%s = %d, want %d: %+v", k, rep.States[k], n, rep.States)
		}
	}
	reasons := map[string]string{id(0): "processed_without_decision", id(1): "processed_without_decision", id(2): "no_processing_record",
		id(3): "just_received", id(5): "canceled"}
	if len(rep.Events) != len(reasons) || rep.Truncated {
		t.Fatalf("listed: %+v", rep.Events)
	}
	for _, e := range rep.Events {
		if e.Decision.Reason != reasons[e.EventID] {
			t.Fatalf("%s: %+v, want %s", e.EventID, e.Decision, reasons[e.EventID])
		}
		retro := e.Decision.State == services.TrackingStateMissing
		if retro != (e.Proposal.Action == "retrospective_only") || retro != (e.Proposal.Candidate != nil) {
			t.Fatalf("%s: %+v", e.EventID, e.Proposal)
		}
	}
	if after := trkCount(t, db, ws); after != before {
		t.Fatalf("a dry run writes nothing: %+v, was %+v", after, before)
	}
	// The list finds the same events, and says what each is.
	items, _, err := svc.Tracking(ctx, ws, services.TrackingFilter{Undecided: true}, "", 100)
	if err != nil || len(items) != len(reasons) {
		t.Fatalf("undecided: %d %v", len(items), err)
	}
	for _, it := range items {
		if it.Missing["decision"] == "" || it.Decision.State == services.TrackingStateRecorded {
			t.Fatalf("%s must not read as decided: %+v", it.EventID, it.Decision)
		}
	}
	// Another workspace with the same event id is not touched by any of it.
	orep, err := svc.TrackingGaps(ctx, other.g.ws, now.Add(-time.Hour), now.Add(time.Minute), now)
	if err != nil || orep.Evidence != 1 || orep.States["recorded"] != 1 || len(orep.Events) != 0 {
		t.Fatalf("other workspace: %+v %v", orep, err)
	}
}

// One event whose inputs can't be kept doesn't cost the others theirs.
func TestOneRefusedCaptureKeepsTheOthers(t *testing.T) {
	db := igaDB(t)
	c4Setup(t, db)
	w := c4NewWorld(t, db, "trk-refused")
	ws, ctx := w.g.ws, context.Background()
	base := time.Now().UTC().Add(-20 * time.Minute).Truncate(time.Second)
	f := &c5Fixture{base: base, ident: c5Session("refused-run", c5AttackerKey, base.Add(-5*time.Minute)), ip: "198.51.100.20", ua: "aws-cli/2.15.0"}
	var recs []map[string]any
	for i := 0; i < 10; i++ {
		recs = append(recs, f.rec(i*5, "iam.amazonaws.com", "ListRolePolicies", map[string]any{"errorCode": "AccessDenied"}))
	}
	const name = "trk_test_one_refused"
	if err := db.Exec(`ALTER TABLE agent_tracking_work ADD CONSTRAINT ` + name + ` CHECK (event_id <> '` + recs[3]["eventID"].(string) + `') NOT VALID`).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Exec(`ALTER TABLE agent_tracking_work DROP CONSTRAINT IF EXISTS ` + name) })
	fix := trkBreakDecisions(t, db, ws)
	c5Post(t, w, recs...)
	if c := trkCount(t, db, ws); c.Alerts == 0 || c.Seen != 10 || c.Work != 9 {
		t.Fatalf("the alert stands and nine inputs are kept: %+v", c)
	}
	fix()
	if n, bad, err := services.RecoverTrackingDecisions(ctx, db, ws, time.Now().UTC().Add(time.Hour)); err != nil || n != 9 || bad != 0 {
		t.Fatalf("recovery: settled=%d failed=%d %v", n, bad, err)
	}
}
