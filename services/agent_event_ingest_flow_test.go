package services

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
)

// AS-271: the per-connector limit is per region, so a StackSet stream's
// regions (each sending up to the template's InvocationRateLimit) do not
// share one bucket; forged regions cannot multiply it without bound.
func TestAgentEventLimiterPerRegion(t *testing.T) {
	svc := (&AgentRuntimeIngestService{}).WithRateLimit(0.0001, 2)
	a, b := uuid.New(), uuid.New()
	if !svc.AllowRegion(a, "us-east-1") || !svc.AllowRegion(a, "us-east-1") {
		t.Fatal("the burst must pass")
	}
	if svc.AllowRegion(a, "us-east-1") {
		t.Fatal("over the burst in us-east-1 must be refused")
	}
	if !svc.AllowRegion(a, "eu-west-1") || !svc.AllowRegion(a, "eu-west-1") {
		t.Fatal("another region of the same connector has its own bucket")
	}
	if !svc.AllowRegion(b, "us-east-1") {
		t.Fatal("another connector has its own bucket")
	}
	// Unreadable regions share one bucket.
	if !svc.AllowRegion(a, "") || !svc.AllowRegion(a, "not a region") || svc.AllowRegion(a, "") {
		t.Fatal("unreadable regions must share one bucket")
	}
}

func TestAgentEventLimiterRegionCap(t *testing.T) {
	svc := (&AgentRuntimeIngestService{}).WithRateLimit(0.0001, 1)
	c := uuid.New()
	for i := 0; i < streamMaxRegions; i++ {
		if !svc.AllowRegion(c, fmt.Sprintf("xx-test-%d", i+1)) {
			t.Fatalf("region %d must get its own bucket", i)
		}
	}
	// Beyond the cap every new region shares the overflow bucket.
	if !svc.AllowRegion(c, "zz-west-1") {
		t.Fatal("the overflow bucket's first request must pass")
	}
	if svc.AllowRegion(c, "zz-west-2") {
		t.Fatal("a second region beyond the cap must share the overflow bucket")
	}
}

func TestAgentEventRegionOf(t *testing.T) {
	cases := map[string]string{
		`{"region":"us-east-1","detail":{}}`:       "us-east-1",
		` [{"region":"eu-west-2"},{"region":"x"}]`: "eu-west-2",
		`{"region":"../../etc"}`:                   "",
		`not json`:                                 "",
		`[]`:                                       "",
		`{"detail":{"awsRegion":"us-east-1"}}`:     "",
	}
	for body, want := range cases {
		if got := AgentEventRegionOf([]byte(body)); got != want {
			t.Errorf("%s: %q, want %q", body, got, want)
		}
	}
}

// The sinks end before the request's budget, keeping the mark's reserve.
func TestAgentEventDispatchContextKeepsReserve(t *testing.T) {
	svc := &AgentRuntimeIngestService{dispatchTimeout: AgentEventDispatchTimeout}
	ctx, cancel := context.WithTimeout(context.Background(), AgentEventRequestBudget)
	defer cancel()
	dctx, dcancel := svc.dispatchContext(ctx)
	defer dcancel()
	dl, _ := dctx.Deadline()
	reqDL, _ := ctx.Deadline()
	if gap := reqDL.Sub(dl); gap < agentEventMarkReserve-50*time.Millisecond {
		t.Fatalf("dispatch ends %s before the request deadline, want at least %s", gap, agentEventMarkReserve)
	}
	if AgentEventRequestBudget >= 5*time.Second {
		t.Fatal("the request budget must stay under EventBridge's 5 seconds")
	}
	// No request deadline: the dispatch timeout alone.
	dctx2, c2 := svc.dispatchContext(context.Background())
	defer c2()
	if dl2, ok := dctx2.Deadline(); !ok || time.Until(dl2) > AgentEventDispatchTimeout {
		t.Fatalf("dispatch deadline %v", dl2)
	}
}

// A retry of an event still being dispatched waits for that dispatch and
// answers by its outcome instead of dispatching it again.
func TestAgentEventInflightClaims(t *testing.T) {
	svc := &AgentRuntimeIngestService{}
	ws := uuid.New()
	mine1, theirs1, release1 := svc.claimInflight(ws, []string{"e1", "e2"})
	if !mine1["e1"] || !mine1["e2"] || len(theirs1) != 0 {
		t.Fatalf("first delivery: mine %v theirs %d", mine1, len(theirs1))
	}
	mine2, theirs2, release2 := svc.claimInflight(ws, []string{"e2", "e3"})
	if mine2["e2"] || !mine2["e3"] || len(theirs2) != 1 {
		t.Fatalf("retry: mine %v theirs %d", mine2, len(theirs2))
	}
	// Another workspace's same event id is not this one.
	if m, th, r := svc.claimInflight(uuid.New(), []string{"e1"}); !m["e1"] || len(th) != 0 {
		t.Fatal("event ids are claimed per workspace")
	} else {
		r(nil)
	}
	release2(nil)

	// The first dispatch fails: the waiting retry answers 503.
	done := make(chan error, 1)
	go func() { done <- waitInflight(context.Background(), theirs2) }()
	release1(errors.New("sink failed"))
	if err := <-done; !errors.Is(err, ErrAgentEventDispatch) {
		t.Fatalf("waiting on a failed dispatch: %v", err)
	}
	release1(nil) // a second release is a no-op

	// Released ids can be claimed again.
	if m, th, r := svc.claimInflight(ws, []string{"e1"}); !m["e1"] || len(th) != 0 {
		t.Fatal("a released id must be claimable")
	} else {
		r(nil)
	}

	// A dispatch that does not finish within the budget: 503.
	_, _, hold := svc.claimInflight(ws, []string{"slow"})
	_, th, r := svc.claimInflight(ws, []string{"slow"})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := waitInflight(ctx, th); !errors.Is(err, ErrAgentEventDispatch) {
		t.Fatalf("waiting past the budget: %v", err)
	}
	r(nil)
	hold(nil)
	// A successful one: nil.
	_, _, ok1 := svc.claimInflight(ws, []string{"ok"})
	_, th2, r2 := svc.claimInflight(ws, []string{"ok"})
	ok1(nil)
	if err := waitInflight(context.Background(), th2); err != nil {
		t.Fatalf("waiting on a successful dispatch: %v", err)
	}
	r2(nil)
}

func TestAgentEventIngestStatsWindow(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	svc := (&AgentRuntimeIngestService{}).WithClock(func() time.Time { return now })
	svc.RecordIngest("c1", http.StatusAccepted, 100*time.Millisecond)
	svc.RecordIngest("c1", http.StatusTooManyRequests, time.Millisecond)
	svc.RecordIngest("c1", http.StatusServiceUnavailable, 4*time.Second)
	w := svc.stats["c1"]
	if w == nil || w.n != 3 || w.c202 != 1 || w.c429 != 1 || w.c503 != 1 || w.slow != 1 || w.max != 4*time.Second {
		t.Fatalf("window %+v", w)
	}
	now = now.Add(agentEventStatsEvery)
	svc.RecordIngest("c1", http.StatusAccepted, time.Millisecond)
	if svc.stats["c1"] != nil {
		t.Fatal("a full window is logged and reset")
	}
	svc.RecordIngest("", http.StatusUnauthorized, time.Millisecond)
	if svc.stats["unauthenticated"] == nil {
		t.Fatal("answers before the secret check are counted as unauthenticated")
	}
}
