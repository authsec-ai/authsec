package integration

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentruntime/awsranges"
	"github.com/authsec-ai/authsec/services"
)

// AS-445: two functions share a role and read the same secret every run, each
// run with a new credential. One function's like runs stay on one alert and in
// one case; the other function, another target, client or place opens its own.
func TestAS445ASharedRolesLikeRunsKeepOneAlert(t *testing.T) {
	db := igaDB(t)
	w := &wgWorld{g: p3NewGov(t, db, "as445-shared-runs")}
	wgSetup(t, db)
	ranges, err := awsranges.Parse([]byte(`{"prefixes":[{"ip_prefix":"203.0.113.0/25","region":"us-east-1"},
		{"ip_prefix":"203.0.113.128/25","region":"eu-west-1"}]}`), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	awsranges.Install(ranges)
	t.Cleanup(func() { awsranges.Install(nil) })
	arn, rid := w.wgRole(t, "shared-agents-role", "fn-alpha", "fn-beta")
	now := time.Now().UTC().Truncate(time.Second)
	runs := 0
	read := func(session, secret, ip, client string) {
		t.Helper()
		runs++
		e := wgRun(fmt.Sprintf("as445-%d", runs), arn, rid, session, fmt.Sprintf("ASIASHARED%010d", runs), secret,
			now.Add(time.Duration(15*(runs-12))*time.Minute))
		e.SourceIP, e.UserAgent = ip, client
		wgDispatch(t, w.g, e)
	}
	const secret = "prod/model-key"
	want := func(events ...int) []wgAlert {
		t.Helper()
		as := wgAlerts(t, db, w.g.ws)
		if len(as) != len(events) {
			t.Fatalf("%d alerts after %d runs, want %d: %+v", len(as), runs, len(events), as)
		}
		for i, n := range events {
			if as[i].EventCount != n || as[i].GroupedBy != "" || len(as[i].AccessKeyIDs) != 1 {
				t.Fatalf("alert %d is %+v, want %d calls, no workload named and only its first credential", i, as[i], n)
			}
		}
		if n := wgCases(t, db, w.g.ws); n != int64(len(events)) {
			t.Fatalf("%d cases, want %d", n, len(events))
		}
		return as
	}

	read("fn-alpha", secret, "203.0.113.10", wgUA)
	read("fn-alpha", secret, "203.0.113.11", wgUA)
	read("fn-beta", secret, "203.0.113.12", wgUA)
	read("fn-alpha", secret, "203.0.113.13", wgUA)
	read("fn-beta", secret, "203.0.113.14", wgUA)
	first := want(3, 2)[0]
	read("fn-alpha", "prod/payments", "203.0.113.15", wgUA) // another target
	want(3, 2, 1)
	read("fn-alpha", secret, "203.0.113.16", "aws-cli/2.17") // another client
	want(3, 2, 1, 1)
	read("fn-alpha", secret, "198.51.100.7", wgUA) // outside AWS
	want(3, 2, 1, 1, 1)
	read("fn-alpha", secret, "203.0.113.200", wgUA) // another AWS region
	as := want(3, 2, 1, 1, 1, 1)

	// Every run's call is kept, and none is counted as a later day's repeat.
	v, err := services.NewAgentAlertService(db).Get(context.Background(), w.g.ws, first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if v.RecurrenceCount != 0 || v.OverCapCount != 0 || len(v.SourceIPs) != 3 {
		t.Errorf("recurrence %d, over cap %d, addresses %v: want 0, 0 and each run's address", v.RecurrenceCount, v.OverCapCount, v.SourceIPs)
	}
	seen := map[uuid.UUID]bool{}
	for _, a := range as {
		seen[a.ID] = true
	}
	if len(seen) != 6 {
		t.Errorf("alerts share an id: %+v", as)
	}
}
