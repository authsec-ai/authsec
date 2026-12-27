package integration

import (
	"net/http"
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
