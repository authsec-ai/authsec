package integration

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
)

// order=priority ranks every open incident, not the newest page: an old
// high-severity one comes before every newer medium one, across pages.
func TestAgentCasesByPriorityAcrossPages(t *testing.T) {
	db := igaDB(t)
	a, b := p3NewGov(t, db, "ar-cases-prio-a"), p3NewGov(t, db, "ar-cases-prio-b")
	p3Audit(t, db, a.ws, b.ws)
	api := p3NewOwnersAPI(t, db)
	tok := api.token(a.ws, a.author, a.authorMember, "governance:read governance:enforce")
	now := time.Now().UTC().Truncate(time.Second)

	open := func(g *p3Gov, sev string, openedAgo, lastAgo time.Duration) string {
		at := now.Add(-openedAgo)
		alert := acAlert(t, db, g.ws, g.conn, uuid.New(), nil, "D1", sev, at, now.Add(-lastAgo))
		acCluster(t, db, g.ws, at)
		id := acCaseOf(t, db, g.ws, alert)
		p3exec(t, db, `UPDATE agent_case SET opened_at = ? WHERE id = ?`, at, id)
		return id.String()
	}
	oldHigh := open(a, "high", 90*time.Hour, 80*time.Hour)
	quietMedium := open(a, "medium", 50*time.Hour, 40*time.Hour)
	busyMedium := open(a, "medium", 60*time.Hour, 1*time.Hour)
	newLow := open(a, "low", 2*time.Hour, 2*time.Hour)
	noAlert := uuid.New().String()
	p3exec(t, db, `INSERT INTO agent_case (id, workspace_id, number, title, severity, state, opened_by, opened_at)
		VALUES (?, ?, 900, 'opened by hand', 'low', 'open', ?, ?)`, noAlert, a.ws, a.author.String(), now)
	closed := open(a, "high", 3*time.Hour, 3*time.Hour)
	if code, body := arCall(t, api, http.MethodPost, "/cases/"+closed+"/close", tok, map[string]any{"outcome": "benign"}); code != http.StatusOK {
		t.Fatalf("close: %d %v", code, body)
	}
	open(b, "high", time.Hour, time.Hour)

	var got []string
	path := "/cases?order=priority&limit=2"
	for next := ""; ; {
		code, body := arCall(t, api, http.MethodGet, path+next, tok, nil)
		if code != http.StatusOK || dig(body, "meta", "order") != "priority" {
			t.Fatalf("page: %d %v", code, body)
		}
		for _, c := range digl(body, "data") {
			got = append(got, digs(c, "id"))
		}
		cursor := digs(body, "meta", "next_cursor")
		if cursor == "" {
			break
		}
		next = "&cursor=" + cursor
	}
	want := []string{oldHigh, busyMedium, quietMedium, newLow, noAlert, closed}
	if len(got) != len(want) {
		t.Fatalf("%d incidents, want %d: %v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("place %d: %s, want %s", i, got[i], want[i])
		}
	}
	// A cursor belongs to its order, and an unknown order is refused.
	_, body := arCall(t, api, http.MethodGet, path, tok, nil)
	for _, bad := range []string{"/cases?cursor=" + digs(body, "meta", "next_cursor"), "/cases?order=severity"} {
		if code, _ := arCall(t, api, http.MethodGet, bad, tok, nil); code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", bad, code)
		}
	}
}

// order=consequence compares incidents of one severity by how their cited
// calls were answered, over every incident the filter matches: one whose call
// succeeded comes before any number of newer ones that were only refused.
func TestAgentCasesByConsequenceAcrossPages(t *testing.T) {
	db := igaDB(t)
	a := p3NewGov(t, db, "ar-cases-cons")
	p3Audit(t, db, a.ws)
	api := p3NewOwnersAPI(t, db)
	tok := api.token(a.ws, a.author, a.authorMember, "governance:read")
	now := time.Now().UTC().Truncate(time.Second)

	// open is an incident citing calls with these outcomes ("" no record).
	open := func(sev string, ago time.Duration, outcomes ...string) string {
		at := now.Add(-ago)
		alert := acAlert(t, db, a.ws, a.conn, uuid.New(), nil, "D1", sev, at, at)
		var refs []map[string]any
		for _, o := range outcomes {
			id := "ev-" + uuid.NewString()
			refs = append(refs, map[string]any{"event_id": id, "time": at, "source": "s3.amazonaws.com", "name": "GetObject"})
			if o != "" {
				p3exec(t, db, `INSERT INTO agent_evidence_event (workspace_id, provider, source, event_id, connector_id, event_time, outcome, raw_hash)
					VALUES (?, 'aws', 'aws_stream', ?, ?, ?, ?, repeat('a', 64))`, a.ws, id, a.conn, at, o)
			}
		}
		raw, _ := json.Marshal(refs)
		p3exec(t, db, `UPDATE agent_alert SET evidence = ?::jsonb, event_count = ? WHERE id = ?`, string(raw), len(refs), alert)
		acCluster(t, db, a.ws, at)
		return acCaseOf(t, db, a.ws, alert).String()
	}
	lowDone := open("low", time.Hour, "success")
	refusedNew := open("high", 2*time.Hour, "denied")
	refusedOld := open("high", 3*time.Hour, "denied", "error")
	unknown := open("high", 60*time.Hour, "denied", "")
	oldest := open("high", 90*time.Hour, "denied", "denied", "denied", "denied", "denied", "denied", "denied", "denied", "denied", "denied", "denied", "success")

	var got []string
	answers := map[string]any{}
	for next := ""; ; {
		code, body := arCall(t, api, http.MethodGet, "/cases?order=consequence&limit=2"+next, tok, nil)
		if code != http.StatusOK || dig(body, "meta", "order") != "consequence" {
			t.Fatalf("page: %d %v", code, body)
		}
		for _, c := range digl(body, "data") {
			got = append(got, digs(c, "id"))
			answers[digs(c, "id")] = dig(c, "cited_answers")
		}
		cursor := digs(body, "meta", "next_cursor")
		if cursor == "" {
			break
		}
		next = "&cursor=" + cursor
	}
	if want := []string{oldest, unknown, refusedNew, refusedOld, lowDone}; !slices.Equal(got, want) {
		t.Fatalf("order %v, want %v", got, want)
	}
	// Every cited call is counted, more than a list carries included.
	for id, want := range map[string][5]int64{oldest: {1, 11, 0, 0, 0}, refusedOld: {0, 1, 1, 0, 0}, unknown: {0, 1, 0, 1, 0}} {
		a := answers[id]
		if have := [5]int64{num(a, "succeeded"), num(a, "refused"), num(a, "failed"), num(a, "no_record"), num(a, "not_cited")}; have != want {
			t.Errorf("answers of %s: %v, want %v", id, have, want)
		}
	}
	// A cursor belongs to its order.
	_, body := arCall(t, api, http.MethodGet, "/cases?order=consequence&limit=2", tok, nil)
	if code, _ := arCall(t, api, http.MethodGet, "/cases?order=priority&cursor="+digs(body, "meta", "next_cursor"), tok, nil); code != http.StatusBadRequest {
		t.Errorf("another order's cursor: %d, want 400", code)
	}
}
