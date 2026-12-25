package integration

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/authsec-ai/authsec/services"
)

// An alert records one key, while a rule can cite an identity's calls across
// its sessions. The case follows every key its cited calls used, so another
// of its sessions going on is later activity, not "none observed".
func TestC5CaseFollowsEveryCitedKey(t *testing.T) {
	db := igaDB(t)
	c4Setup(t, db)
	if ok, reason := services.AgentCasesStatus(db); !ok {
		t.Skipf("case schema not present: %s", reason)
	}
	w := c4NewWorld(t, db, "c5-cited-keys")
	const other = "ASIAC5SECONDSESSION1"
	base := time.Now().UTC().Add(-45 * time.Minute).Truncate(time.Second)
	deny := map[string]any{"errorCode": "AccessDenied"}
	first := &c5Fixture{base: base, ident: c5Session("stack-run", c5AttackerKey, base.Add(-5*time.Minute)), ip: "198.51.100.20", ua: "aws-cli/2.15.0"}
	second := &c5Fixture{base: base, n: 50, ident: c5Session("stack-run", other, base.Add(-4*time.Minute)), ip: "198.51.100.20", ua: "aws-cli/2.15.0"}
	var recs []map[string]any
	for i := 0; i < 6; i++ {
		recs = append(recs, first.rec(i*10, "iam.amazonaws.com", "ListRolePolicies", deny),
			second.rec(i*10+5, "iam.amazonaws.com", "ListAttachedRolePolicies", deny))
	}
	c5Post(t, w, recs...)

	svc, ctx := services.NewAgentCaseService(db), context.Background()
	rows, _, err := svc.List(ctx, w.g.ws, services.AgentCaseFilter{}, "", 0)
	if err != nil || len(rows) != 1 {
		t.Fatalf("one case: %+v %v", rows, err)
	}
	v, err := svc.Get(ctx, w.g.ws, rows[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Alerts) != 1 || len(v.Alerts[0].AccessKeyIDs) != 1 {
		t.Fatalf("the rule's one alert records one key: %+v", v.Alerts)
	}
	if got := v.Attribution.AccessKeys; !slices.Equal(got, []string{c5AttackerKey, other}) {
		t.Fatalf("the case follows both cited keys: %v", got)
	}

	// Whichever key the alert recorded, both sessions going on is activity.
	c5Post(t, w, first.rec(600, "iam.amazonaws.com", "GetAccountSummary", nil), second.rec(601, "iam.amazonaws.com", "GetAccountSummary", nil))
	im, err := svc.Impact(ctx, w.g.ws, rows[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if im.Activity.Succeeded != 2 {
		t.Fatalf("later activity counts both sessions' calls: %+v", im.Activity)
	}

	// The keys' other calls fill the timeline's first page; the case's own
	// calls still come whole and alone, page by page, oldest first.
	own, _, next, err := svc.Evidence(ctx, w.g.ws, rows[0].ID, "", 5)
	if err != nil || next == "" {
		t.Fatalf("first page of evidence: %q %v", next, err)
	}
	rest, _, next, err := svc.Evidence(ctx, w.g.ws, rows[0].ID, next, 100)
	if err != nil || next != "" {
		t.Fatalf("rest of the evidence: %q %v", next, err)
	}
	var refs []services.AgentAlertEventRef
	if err := json.Unmarshal(v.Alerts[0].Evidence, &refs); err != nil || len(refs) <= 5 {
		t.Fatalf("the alert cites more than one page: %d %v", len(refs), err)
	}
	cited := map[string]bool{}
	for _, r := range refs {
		cited[r.EventID] = true
	}
	own = append(own, rest...)
	for i, e := range own {
		if !cited[e.EventID] || (i > 0 && e.EventTime.Before(own[i-1].EventTime)) {
			t.Fatalf("only cited calls, once each, in order: %+v", e.AgentEvidenceEvent)
		}
		delete(cited, e.EventID)
	}
	if len(cited) != 0 {
		t.Fatalf("every cited call: %v missing", cited)
	}
}
