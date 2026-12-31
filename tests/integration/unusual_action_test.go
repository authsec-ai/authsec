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

// R-UNUSUAL-ACTION through the event pipeline: an agent AuthSec has observed
// for ten days deletes a table for the first time. One alert is stored, once,
// for its workspace alone; the same call in the agent's first week is not
// reported, and neither is a role that is no agent.
func TestUnusualActionAlert(t *testing.T) {
	db := igaDB(t)
	old, fresh, plain := liveSeed(t, db, "ua-old"), liveSeed(t, db, "ua-fresh"), liveSeed(t, db, "ua-plain")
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
	type alert struct{ Detection, Severity, Title, SubjectLabel string }
	alerts := func(w *liveWorld) (out []alert) {
		t.Helper()
		if err := db.Raw(`SELECT detection, severity, title, subject_label FROM agent_alert WHERE workspace_id = ?
		                   AND detection = 'R-UNUSUAL-ACTION'`, w.g.ws).Scan(&out).Error; err != nil {
			t.Fatal(err)
		}
		return out
	}
	for i, w := range []*liveWorld{old, fresh, plain} {
		id := "ua-" + string(rune('a'+i))
		// Two hours apart, so R-MODEL-THEN-ACT has nothing to say.
		usual := []agentruntime.Event{w.event(id+"-1", "dynamodb.amazonaws.com", "CreateTable", now.Add(-119*time.Minute))}
		if w != plain {
			usual = append(usual, w.event(id+"-0", agentruntime.SourceBedrock, "Converse", now.Add(-2*time.Hour)))
		}
		send(w, usual...)
		if w != fresh {
			arExec(t, db, `UPDATE agent_alert_baseline SET first_seen = ? WHERE workspace_id = ? AND identity_id = ? AND kind = 'observed'`,
				now.Add(-10*24*time.Hour), w.g.ws, w.role)
		}
		del := w.event(id+"-2", "dynamodb.amazonaws.com", "DeleteTable", now.Add(-time.Minute))
		send(w, del)
		send(w, del) // the poller after the stream
	}
	got := alerts(old)
	if len(got) != 1 || got[0].Severity != "medium" || got[0].SubjectLabel != agentruntime.LabelAIWorkload ||
		!strings.Contains(got[0].Title, "which this agent had not done before") {
		t.Fatalf("an agent observed for ten days: %+v", got)
	}
	t.Log(got[0].Title)
	if a := alerts(fresh); len(a) != 0 {
		t.Errorf("in the first week: %+v", a)
	}
	if a := alerts(plain); len(a) != 0 {
		t.Errorf("a role that is no agent: %+v", a)
	}
}
