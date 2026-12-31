package integration

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/services"
)

// GET /cases?q= finds a case by a call its alerts cite, names that call, and
// never finds another session's case or another workspace's.
func TestC5CaseSearchFindsCitedCalls(t *testing.T) {
	db := igaDB(t)
	c4Setup(t, db)
	if ok, reason := services.AgentCasesStatus(db); !ok {
		t.Skipf("case schema not present: %s", reason)
	}
	a, b := c4NewWorld(t, db, "c5-search-a"), c4NewWorld(t, db, "c5-search-b")
	base := time.Now().UTC().Add(-45 * time.Minute).Truncate(time.Second)
	writeDelete := func(f *c5Fixture, bucket string) {
		obj := map[string]any{"bucketName": bucket, "key": "probe/marker.txt"}
		c5Post(t, a, f.rec(300, "s3.amazonaws.com", "PutObject", map[string]any{"requestParameters": obj, "eventCategory": "Data"}),
			f.rec(330, "s3.amazonaws.com", "DeleteObject", map[string]any{"requestParameters": obj, "eventCategory": "Data"}))
	}
	writeDelete(&c5Fixture{base: base, ident: c5Session("attacker-sess", c5AttackerKey, base.Add(-5*time.Minute)),
		ip: c4IndicatorIP, ua: "python-requests/2.31"}, "acme-backups")
	writeDelete(&c5Fixture{base: base, ident: c5Session("ci-run-7", c5CIKey, base.Add(-30*time.Minute)),
		ip: "198.51.100.20", ua: "aws-cli/2.15.0"}, "acme-artifacts")

	svc := services.NewAgentCaseService(db)
	find := func(ws uuid.UUID, q string) []services.AgentCase {
		t.Helper()
		rows, _, err := svc.List(context.Background(), ws, services.AgentCaseFilter{Q: q}, "", 0)
		if err != nil {
			t.Fatalf("q=%q: %v", q, err)
		}
		return rows
	}
	if all := find(a.g.ws, ""); len(all) < 2 || all[0].Match != nil {
		t.Fatalf("no q lists every case and names no match: %+v", all)
	}
	for _, c := range find(a.g.ws, "") {
		if len(c.CitedCalls) == 0 {
			t.Fatalf("case #%d lists no cited call", c.Number)
		}
		for i, e := range c.CitedCalls {
			if e.AccessKeyID != c.CitedCalls[0].AccessKeyID || (i > 0 && e.EventTime.Before(c.CitedCalls[i-1].EventTime)) {
				t.Fatalf("case #%d mixes sessions or is out of order: %+v", c.Number, c.CitedCalls)
			}
		}
	}
	got := find(a.g.ws, "ACME-Backups")
	if len(got) != 1 || got[0].Match == nil {
		t.Fatalf("one case cites acme-backups: %+v", got)
	}
	if m := got[0].Match; m.EventName != "PutObject" || m.AccessKeyID != c5AttackerKey {
		t.Fatalf("the match is the attacker's first cited call: %s %s", m.EventName, m.AccessKeyID)
	}
	if n := find(a.g.ws, fmt.Sprintf("#%d", got[0].Number)); len(n) != 1 || n[0].ID != got[0].ID || n[0].Match != nil {
		t.Fatalf("by number: %+v", n)
	}
	for _, q := range []string{"acme_backups", "acme%", "target_basis", "no-such-bucket"} {
		if rows := find(a.g.ws, q); len(rows) != 0 {
			t.Fatalf("q=%q must match nothing, literally and by value: %+v", q, rows)
		}
	}
	if rows := find(b.g.ws, "acme-backups"); len(rows) != 0 {
		t.Fatalf("another workspace's case was found: %+v", rows)
	}
	// More cited calls than the limit: the case lists none, never a part.
	var clone string
	if err := db.Raw(`SELECT string_agg(quote_ident(column_name), ',') FROM information_schema.columns
	                   WHERE table_schema = 'public' AND table_name = 'agent_evidence_event' AND is_generated = 'NEVER'
	                     AND column_name NOT IN ('id', 'event_id')`).Scan(&clone).Error; err != nil {
		t.Fatal(err)
	}
	for i := 0; i <= services.AgentCaseCitedMax; i++ {
		ev := fmt.Sprintf("extra-%d-%s", i, uuid.NewString())
		if err := db.Exec(`INSERT INTO agent_evidence_event (id, event_id, `+clone+`)
			SELECT gen_random_uuid(), ?, `+clone+` FROM agent_evidence_event WHERE workspace_id = ? AND id = ?`, ev, a.g.ws, got[0].Match.ID).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.Exec(`UPDATE agent_alert SET evidence = evidence || jsonb_build_array(jsonb_build_object('event_id', ?::text))
			WHERE workspace_id = ? AND id IN (SELECT alert_id FROM agent_case_alert WHERE workspace_id = ? AND case_id = ?)`,
			ev, a.g.ws, a.g.ws, got[0].ID).Error; err != nil {
			t.Fatal(err)
		}
	}
	if c := find(a.g.ws, "acme-backups"); len(c) != 1 || c[0].CitedCalls != nil || c[0].Match == nil {
		t.Fatalf("over the limit lists no cited calls and still matches: %+v", c)
	}
	var ge *services.GovError
	if _, _, err := svc.List(context.Background(), a.g.ws, services.AgentCaseFilter{Q: "a"}, "", 0); !errors.As(err, &ge) || ge.Status != http.StatusBadRequest {
		t.Fatalf("a one character q: %v", err)
	}
}
