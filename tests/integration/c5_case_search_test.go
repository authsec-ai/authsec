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
	var ge *services.GovError
	if _, _, err := svc.List(context.Background(), a.g.ws, services.AgentCaseFilter{Q: "a"}, "", 0); !errors.As(err, &ge) || ge.Status != http.StatusBadRequest {
		t.Fatalf("a one character q: %v", err)
	}
}
