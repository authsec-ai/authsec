package integration

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/services"
)

// R-DORMANT-KEY and R-SESSION-TWO-PLACES through the event pipeline, on the
// stored baseline and windows: a key whose stored last use is two months old
// wakes once; CloudTrail not read is not silence; a temporary key's two calls,
// delivered in separate batches and out of order, raise one alert that cites
// both.
func TestCredentialAbuseAlerts(t *testing.T) {
	db := igaDB(t)
	dormant, unread, fresh := liveSeed(t, db, "cr-dormant"), liveSeed(t, db, "cr-unread"), liveSeed(t, db, "cr-fresh")
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	live := services.NewAgentLiveSink(db).WithInference(func(context.Context, uuid.UUID, uuid.UUID) error { return nil }, time.Hour)
	agentruntime.ResetSinks()
	t.Cleanup(agentruntime.ResetSinks)
	agentruntime.SetResolver(services.NewAgentRuntimeResolver(db))
	agentruntime.RegisterSink(live)
	agentruntime.RegisterSink(services.NewAgentAlertSink(db))

	send := func(w *liveWorld, evs ...agentruntime.Event) {
		t.Helper()
		if err := agentruntime.Dispatch(ctx, w.g.ws, w.g.conn, evs); err != nil {
			t.Fatal(err)
		}
	}
	type alert struct{ Detection, Severity, Title, Evidence string }
	alerts := func(w *liveWorld, detection string) (out []alert) {
		t.Helper()
		if err := db.Raw(`SELECT detection, severity, title, evidence::text AS evidence FROM agent_alert
		                   WHERE workspace_id = ? AND detection = ?`, w.g.ws, detection).Scan(&out).Error; err != nil {
			t.Fatal(err)
		}
		return out
	}
	const akia, asia = "AKIADORMANT000000002", "ASIATEMPORARY0000002"
	key := func(w *liveWorld, id string, at time.Time) agentruntime.Event {
		e := w.event(id, "ec2.amazonaws.com", "DescribeInstances", at)
		e.AccessKeyID, e.UserAgent = akia, "Boto3/1.34"
		return e
	}
	for i, w := range []*liveWorld{dormant, unread, fresh} {
		id := "cr-" + string(rune('a'+i))
		send(w, key(w, id+"-1", now.Add(-2*time.Hour)))
		if w != fresh {
			// The key's uses are two months old; its key_observed row is not.
			res := db.Exec(`UPDATE agent_alert_baseline SET first_seen = ?, last_seen = ?
			                 WHERE workspace_id = ? AND kind IN ('key_net', 'key_ua')`,
				now.Add(-60*24*time.Hour), now.Add(-60*24*time.Hour), w.g.ws)
			if res.Error != nil || res.RowsAffected != 2 {
				t.Fatalf("key rows: %d %v", res.RowsAffected, res.Error)
			}
		}
		if w == unread {
			// The last read was cut short two days back: before that, unread.
			arExec(t, db, `INSERT INTO cloud_trail_cursor (workspace_id, connector_id, region, stream, window_from, covered_from, read_to, partial)
				VALUES (?, ?, 'us-east-1', 'general', ?, ?, ?, true)`, w.g.ws, w.g.conn,
				now.Add(-60*24*time.Hour), now.Add(-48*time.Hour), now.Add(-time.Hour))
		}
		if w == dormant {
			// Another stream's backlog, and another connector's, are not this
			// one's: CloudTrail was read.
			arExec(t, db, `INSERT INTO cloud_trail_cursor (workspace_id, connector_id, region, stream, window_from, covered_from, read_to, partial)
				VALUES (?, ?, 'us-east-1', 'bedrock', ?, ?, ?, true)`, w.g.ws, w.g.conn,
				now.Add(-60*24*time.Hour), now.Add(-48*time.Hour), now.Add(-time.Hour))
			other := uuid.New()
			arExec(t, db, `INSERT INTO cloud_connector (id, workspace_id, provider, scope_kind, scope_id, status, auth_ref)
				VALUES (?, ?, 'aws', 'account', '222222222222', 'active', 'vault://aws/test')`, other, w.g.ws)
			arExec(t, db, `INSERT INTO cloud_trail_cursor (workspace_id, connector_id, region, stream, window_from, covered_from, read_to, partial)
				VALUES (?, ?, 'us-east-1', 'general', ?, ?, ?, true)`, w.g.ws, other,
				now.Add(-60*24*time.Hour), now.Add(-48*time.Hour), now.Add(-time.Hour))
		}
		refused := key(w, id+"-2", now.Add(-3*time.Minute))
		refused.ErrorCode, refused.AuthorizationDenied = "AccessDenied", true
		send(w, refused)
		send(w, refused) // the poller after the stream
		again := key(w, id+"-3", now.Add(-2*time.Minute))
		again.ErrorCode, again.AuthorizationDenied = "AccessDenied", true
		send(w, again) // the stored mark: once
		send(w, key(w, id+"-4", now.Add(-time.Minute)))
	}
	got := alerts(dormant, "R-DORMANT-KEY")
	if len(got) != 1 || got[0].Severity != "medium" || !strings.Contains(got[0].Title, "unused for 45 days or more") ||
		strings.Contains(got[0].Evidence, "cr-a-4") {
		t.Fatalf("an unused key: %+v", got)
	}
	t.Log(got[0].Title)
	if a := alerts(unread, "R-DORMANT-KEY"); len(a) != 0 {
		t.Errorf("CloudTrail not read: %+v", a)
	}
	if a := alerts(fresh, "R-DORMANT-KEY"); len(a) != 0 {
		t.Errorf("a key in use: %+v", a)
	}

	session := func(id, ip, ua string, at time.Time) agentruntime.Event {
		e := fresh.event(id, "s3.amazonaws.com", "ListBuckets", at)
		e.AccessKeyID, e.SourceIP, e.UserAgent = asia, ip, ua
		return e
	}
	send(fresh, session("cr-s-2", "198.51.100.9", "Boto3/1.34", now.Add(-time.Minute)))
	if a := alerts(fresh, "R-SESSION-TWO-PLACES"); len(a) != 0 {
		t.Fatalf("one place: %+v", a)
	}
	send(fresh, session("cr-s-1", "203.0.113.30", "aws-cli/2.15", now.Add(-5*time.Minute))) // late
	send(fresh, session("cr-s-3", "198.51.100.9", "Boto3/1.34", now.Add(-30*time.Second)))
	send(fresh, session("cr-s-4", "203.0.113.30", "aws-cli/2.15", now.Add(-20*time.Second)))
	two := alerts(fresh, "R-SESSION-TWO-PLACES")
	if len(two) != 1 || two[0].Severity != "medium" || !strings.Contains(two[0].Title, "from another network and client") ||
		!strings.Contains(two[0].Evidence, "cr-s-1") || !strings.Contains(two[0].Evidence, "cr-s-2") ||
		strings.Contains(two[0].Evidence, "cr-s-3") {
		t.Fatalf("two places: %+v", two)
	}
	t.Log(two[0].Title)
}
