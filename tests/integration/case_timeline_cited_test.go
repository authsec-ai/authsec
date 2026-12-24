package integration

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/services"
)

// DECISION C5-6a: a D5 alert ("N authorization denials within M minutes")
// cites denials from every session of its role, each session with its own
// temporary key. The case timeline selected only the alert's own key and
// session, so a case titled "10 denied calls" showed one cited call. Every
// cited call is now in the timeline, with the citing alert; an uncited call
// of another session is not; another workspace's record with the same
// CloudTrail id never is.

// ctcEvent inserts one denied AWS record of ws.
func ctcEvent(t *testing.T, db *gorm.DB, ws, conn uuid.UUID, eventID, key string, at time.Time) {
	t.Helper()
	sum := sha256.Sum256([]byte(ws.String() + eventID))
	p3exec(t, db, `INSERT INTO agent_evidence_event (workspace_id, provider, source, event_id, connector_id, event_time, outcome,
	                   raw_hash, access_key_id, principal)
	               VALUES (?, 'aws', 'aws_stream', ?, ?, ?, 'denied', ?, ?, 'arn:aws:iam::111111111111:role/cfn-deployer')`,
		ws, eventID, conn, at, hex.EncodeToString(sum[:]), key)
}

// ctcAlert inserts a D5 alert of ws citing the events (id -> time), with the
// given key ("" for none) as its own credential.
func ctcAlert(t *testing.T, db *gorm.DB, ws, conn uuid.UUID, key string, first, last time.Time, cites map[string]time.Time) uuid.UUID {
	t.Helper()
	var refs []map[string]any
	for id, at := range cites {
		refs = append(refs, map[string]any{"event_id": id, "time": at,
			"source": "iam.amazonaws.com", "name": "CreateRole", "error": "AccessDenied", "result": "attempted"})
	}
	ev, _ := json.Marshal(refs)
	sessionKey, keys := "", "{}"
	if key != "" {
		sessionKey, keys = "key:"+key, "{"+key+"}"
	}
	var ids []uuid.UUID
	if err := db.Raw(`INSERT INTO agent_alert (workspace_id, connector_id, identity_id, workload_ids, subject_label, subject_name, detection,
	                     severity, title, dedupe_key, first_seen, last_seen, event_count, evidence, state,
	                     access_key_id, access_key_ids, session_key)
	                  VALUES (?, ?, ?, '[]'::jsonb, 'agent', 'cfn-deployer', 'D5', 'medium', ?, ?, ?, ?, ?, ?::jsonb, 'open', ?, ?::text[], ?)
	                  RETURNING id`,
		ws, conn, uuid.New(), "10 denied calls: cfn-deployer", "ctc/"+uuid.NewString(), first, last, len(cites), string(ev),
		key, keys, sessionKey).Scan(&ids).Error; err != nil || len(ids) != 1 {
		t.Fatal(err, ids)
	}
	return ids[0]
}

// ctcTimeline reads the whole timeline of case id, by event id.
func ctcTimeline(t *testing.T, db *gorm.DB, ws, id uuid.UUID) (map[string]services.AgentCaseTimelineEntry, *services.AgentCaseTimelineScope) {
	t.Helper()
	out := map[string]services.AgentCaseTimelineEntry{}
	cursor := ""
	var scope *services.AgentCaseTimelineScope
	var last time.Time
	for {
		rows, sc, next, err := services.NewAgentCaseService(db).Timeline(context.Background(), ws, id, cursor, 2)
		if err != nil {
			t.Fatal(err)
		}
		scope = sc
		for _, r := range rows {
			if r.EventTime.Before(last) {
				t.Fatal("timeline not in time order")
			}
			last = r.EventTime
			if _, dup := out[r.EventID]; dup {
				t.Fatalf("record %s twice across pages", r.EventID)
			}
			out[r.EventID] = r
		}
		if next == "" {
			return out, scope
		}
		cursor = next
	}
}

func TestCaseTimelineHoldsEveryCitedCall(t *testing.T) {
	db := igaDB(t)
	a := p3NewGov(t, db, "case-cited-a")
	b := p3NewGov(t, db, "case-cited-b")
	t0 := time.Now().UTC().Add(-3 * time.Hour).Truncate(time.Second)

	// Three sessions of one role, each with its own temporary key. The
	// alert's own key is session 1's; it cites denials of sessions 1, 2 and
	// 3 (session 3's is days earlier: outside any window).
	const own, s2, s3 = "ASIACTCSESSION0001", "ASIACTCSESSION0002", "ASIACTCSESSION0003"
	ev1, ev2, ev3 := "ctc-"+uuid.NewString(), "ctc-"+uuid.NewString(), "ctc-"+uuid.NewString()
	uncited := "ctc-" + uuid.NewString()
	at := map[string]time.Time{ev1: t0, ev2: t0.Add(time.Minute), ev3: t0.Add(-72 * time.Hour), uncited: t0.Add(2 * time.Minute)}
	ctcEvent(t, db, a.ws, a.conn, ev1, own, at[ev1])
	ctcEvent(t, db, a.ws, a.conn, ev2, s2, at[ev2])
	ctcEvent(t, db, a.ws, a.conn, ev3, s3, at[ev3])
	ctcEvent(t, db, a.ws, a.conn, uncited, s2, at[uncited])
	// B holds a record with A's cited CloudTrail id (ids are unique per
	// workspace and provider, not across workspaces).
	ctcEvent(t, db, b.ws, b.conn, ev2, s2, at[ev2])

	alert := ctcAlert(t, db, a.ws, a.conn, own, t0, t0.Add(2*time.Minute),
		map[string]time.Time{ev1: at[ev1], ev2: at[ev2], ev3: at[ev3]})
	acCluster(t, db, a.ws, t0)
	caseID := acCaseOf(t, db, a.ws, alert)
	if caseID == uuid.Nil {
		t.Fatal("the alert opened no case")
	}

	got, sc := ctcTimeline(t, db, a.ws, caseID)
	for _, ev := range []string{ev1, ev2, ev3} {
		r, ok := got[ev]
		if !ok {
			t.Fatalf("cited call %s is not in the timeline (%d records)", ev, len(got))
		}
		if len(r.AlertIDs) != 1 || r.AlertIDs[0] != alert || len(r.Rules) != 1 || r.Rules[0] != "D5" {
			t.Fatalf("cited call %s does not name its alert: %v %v", ev, r.AlertIDs, r.Rules)
		}
		if r.ConnectorID == nil || *r.ConnectorID != a.conn {
			t.Fatalf("cited call %s is another workspace's record", ev)
		}
	}
	if _, ok := got[uncited]; ok {
		t.Fatal("an uncited call of another session is in the timeline")
	}
	if len(got) != 3 || sc.Reason != nil {
		t.Fatalf("timeline: %d records, reason %v", len(got), sc.Reason)
	}
	if sc.From == nil || sc.From.After(t0.Add(-72*time.Hour)) {
		t.Fatalf("the window does not reach the earliest cited call: %v", sc.From)
	}
	// The case's credentials are unchanged: only the alert's own key.
	if len(sc.AccessKeys) != 1 || sc.AccessKeys[0] != own {
		t.Fatalf("scope keys widened: %v", sc.AccessKeys)
	}

	// An alert naming no credential still shows what it cites.
	bare := ctcAlert(t, db, a.ws, a.conn, "", t0.Add(2*time.Hour), t0.Add(2*time.Hour),
		map[string]time.Time{uncited: at[uncited]})
	acCluster(t, db, a.ws, t0.Add(2*time.Hour))
	bareCase := acCaseOf(t, db, a.ws, bare)
	if bareCase == uuid.Nil || bareCase == caseID {
		t.Fatalf("the bare alert's case: %s", bareCase)
	}
	got, sc = ctcTimeline(t, db, a.ws, bareCase)
	if _, ok := got[uncited]; !ok || len(got) != 1 || sc.Reason != nil {
		t.Fatalf("no-credential case timeline: %d records, reason %v", len(got), sc.Reason)
	}

	// Another workspace never reads the case.
	if _, _, _, err := services.NewAgentCaseService(db).Timeline(context.Background(), b.ws, caseID, "", 0); !isGovNotFound(err) {
		t.Fatalf("B reads A's timeline: %v", err)
	}
}
