package integration

// PR #114 review fixes, L3 (review §1.5 and §5 "the containment job's own
// re-apply after a crash"): the agent_contain job records each step in flight
// before its AWS write and reconciles a step found in flight before anything
// else. Faults are injected into the fake account: a crash after the write
// returned (the worker dies before recording it), a lost answer, a call that
// never reached AWS followed by a change outside AuthSec. Each write is sent
// exactly once per intent; an unknown outcome stops the job for a person
// (needs_attention_at and an ask) until a release restores the before-state.
//
// Needs IGA_TEST_DSN (skipped otherwise).

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentcontain"
	"github.com/authsec-ai/authsec/services"
)

type l3ContainCrash struct{ method string }

var errL3Transport = errors.New("read tcp: connection reset by peer (injected)")

// l3FaultyAWS wraps the containment fake: it counts the writes AWS applied
// and injects crash / lose / drop per method, once each.
type l3FaultyAWS struct {
	*acAWS
	mu                sync.Mutex
	writes            map[string]int
	crash, lose, drop map[string]bool
}

func (f *l3FaultyAWS) do(method string, call func() error) error {
	f.mu.Lock()
	dropped := f.drop[method]
	delete(f.drop, method)
	f.mu.Unlock()
	if dropped {
		return errL3Transport
	}
	if err := call(); err != nil {
		return err
	}
	f.mu.Lock()
	f.writes[method]++
	crash, lose := f.crash[method], f.lose[method]
	delete(f.crash, method)
	delete(f.lose, method)
	f.mu.Unlock()
	if crash {
		panic(l3ContainCrash{method})
	}
	if lose {
		return errL3Transport
	}
	return nil
}

func (f *l3FaultyAWS) count(method string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.writes[method]
}

func (f *l3FaultyAWS) PutFunctionConcurrency(ctx context.Context, fn string, n int32) error {
	return f.do("PutFunctionConcurrency", func() error { return f.acAWS.PutFunctionConcurrency(ctx, fn, n) })
}
func (f *l3FaultyAWS) CreatePolicy(ctx context.Context, name, doc string, tags map[string]string) (string, error) {
	var arn string
	err := f.do("CreatePolicy", func() error {
		var err error
		arn, err = f.acAWS.CreatePolicy(ctx, name, doc, tags)
		return err
	})
	return arn, err
}
func (f *l3FaultyAWS) AttachPolicy(ctx context.Context, p agentcontain.Principal, arn string) error {
	return f.do("AttachPolicy", func() error { return f.acAWS.AttachPolicy(ctx, p, arn) })
}

type l3ContainAccess struct {
	*acAccess
	f *l3FaultyAWS
}

func (a *l3ContainAccess) Open(context.Context, uuid.UUID, uuid.UUID, uuid.UUID) (agentcontain.AWS, error) {
	return a.f, nil
}

func newL3ContainLab(t *testing.T) (*acLab, *l3FaultyAWS) {
	l := newACLab(t)
	f := &l3FaultyAWS{acAWS: l.fake, writes: map[string]int{}, crash: map[string]bool{}, lose: map[string]bool{}, drop: map[string]bool{}}
	services.SetAgentContainAccess(&l3ContainAccess{acAccess: l.access, f: f})
	return l, f
}

// pass runs one claimed job, as the worker does; an injected crash is the
// worker dying in the middle (the worker records the attempt as failed and the
// job is claimed again after its backoff).
func (l *acLab) l3Pass(ws uuid.UUID) {
	l.t.Helper()
	p3exec(l.t, l.db, `UPDATE iga_gov_job SET run_after = now() - interval '1 hour'
		WHERE workspace_id = ? AND kind = 'agent_contain' AND status = 'queued'`, ws)
	if _, err := l.worker.RunOnce(context.Background()); err != nil {
		l.t.Fatal(err)
	}
}

func (l *acLab) l3Step(ws, id uuid.UUID) (state string, inFlight bool, reconcile string) {
	l.t.Helper()
	var row struct {
		State     string
		InFlight  bool
		Reconcile string
	}
	l.db.Raw(`SELECT state, in_flight_at IS NOT NULL AS in_flight, reconcile::text AS reconcile FROM agent_containment_step
	    WHERE workspace_id = ? AND containment_id = ? ORDER BY seq LIMIT 1`, ws, id).Scan(&row)
	return row.State, row.InFlight, row.Reconcile
}

func TestL3ContainCrashAfterWriteNeverWritesTwice(t *testing.T) {
	ctx := context.Background()
	for _, fault := range []string{"crash", "lose"} {
		l, f := newL3ContainLab(t)
		a := l.tenant("l3-contain-" + fault)
		c, err := l.svc.Contain(ctx, a.g.ws, a.g.author, services.AgentContainRequest{IdentityID: a.identity.String(),
			Level: agentcontain.LevelWorkload, WorkloadIDs: []string{a.lambda.String()}, Reason: "l3"})
		if err != nil {
			t.Fatal(err)
		}
		if fault == "crash" {
			f.crash["PutFunctionConcurrency"] = true
		} else {
			f.lose["PutFunctionConcurrency"] = true
		}
		l.l3Pass(a.g.ws)
		if st, inFlight, _ := l.l3Step(a.g.ws, c.ID); st != agentcontain.StepPending || !inFlight {
			t.Fatalf("%s: after the faulty pass the step is %s in_flight=%v", fault, st, inFlight)
		}
		got := l.run(a.g.ws, c.ID)
		if got.State != agentcontain.StateContained {
			t.Fatalf("%s: %s (%s)", fault, got.State, got.StateReason)
		}
		if n := f.count("PutFunctionConcurrency"); n != 1 {
			t.Fatalf("%s: PutFunctionConcurrency written %d times", fault, n)
		}
		if st, inFlight, rec := l.l3Step(a.g.ws, c.ID); st != agentcontain.StepApplied || inFlight || !strings.Contains(rec, "applied") {
			t.Fatalf("%s: step %s in_flight=%v reconcile %s", fault, st, inFlight, rec)
		}
	}

	// Identity level: the deny-all policy is created and attached, then the
	// worker dies; the reconcile finds it attached and ours: no second create
	// or attach.
	l, f := newL3ContainLab(t)
	a := l.tenant("l3-contain-id")
	c, err := l.svc.Contain(ctx, a.g.ws, a.g.author, services.AgentContainRequest{IdentityID: a.identity.String(),
		Level: agentcontain.LevelIdentity, Reason: "l3"})
	if err != nil {
		t.Fatal(err)
	}
	f.crash["AttachPolicy"] = true
	l.l3Pass(a.g.ws)
	got := l.run(a.g.ws, c.ID)
	if got.State != agentcontain.StateContained {
		t.Fatalf("identity: %s (%s)", got.State, got.StateReason)
	}
	if f.count("CreatePolicy") != 2 || f.count("AttachPolicy") != 2 {
		t.Fatalf("identity: CreatePolicy %d AttachPolicy %d, want 2 and 2 (deny-all and the revocation, once each)",
			f.count("CreatePolicy"), f.count("AttachPolicy"))
	}
}

func TestL3ContainUnknownOutcomeNeedsAttention(t *testing.T) {
	ctx := context.Background()
	l, f := newL3ContainLab(t)
	a := l.tenant("l3-contain-unk")
	b := l.tenant("l3-contain-unk-b")
	c, err := l.svc.Contain(ctx, a.g.ws, a.g.author, services.AgentContainRequest{IdentityID: a.identity.String(),
		Level: agentcontain.LevelWorkload, WorkloadIDs: []string{a.lambda.String()}, Reason: "l3"})
	if err != nil {
		t.Fatal(err)
	}
	f.drop["PutFunctionConcurrency"] = true
	l.l3Pass(a.g.ws)
	// Changed outside AuthSec while the answer was lost.
	three := int32(3)
	l.fake.mu.Lock()
	l.fake.lambda[a.fnARN] = &three
	l.fake.mu.Unlock()
	got := l.run(a.g.ws, c.ID)
	if got.NeedsAttentionAt == nil || got.State != agentcontain.StateContaining || !strings.Contains(string(got.Attention), "unknown") {
		t.Fatalf("unknown outcome: %s needs_attention_at %v attention %s", got.State, got.NeedsAttentionAt, got.Attention)
	}
	if n := f.count("PutFunctionConcurrency"); n != 0 {
		t.Fatalf("written %d times after an unknown outcome", n)
	}
	var asks int
	l.db.Raw(`SELECT count(*) FROM agent_ask WHERE workspace_id = ? AND about_kind = 'containment' AND about_id = ?`, a.g.ws, c.ID.String()).Scan(&asks)
	if asks != 1 {
		t.Fatalf("asks %d", asks)
	}
	// More runs write nothing.
	p3exec(t, l.db, `INSERT INTO iga_gov_job (workspace_id, kind, subject_id, dedupe_key, status, run_after)
		VALUES (?, 'agent_contain', ?, ?, 'queued', now() - interval '1 hour') ON CONFLICT DO NOTHING`, a.g.ws, c.ID, "agent_containment:"+c.ID.String())
	l.run(a.g.ws, c.ID)
	if n := f.count("PutFunctionConcurrency"); n != 0 || *l.fake.lambda[a.fnARN] != 3 {
		t.Fatalf("a later run wrote: %d (concurrency %d)", n, *l.fake.lambda[a.fnARN])
	}
	// Workspace B cannot see or release it.
	if _, err := l.svc.Get(ctx, b.g.ws, c.ID); govStatus(err) != 404 {
		t.Fatalf("B read A's containment: %v", err)
	}
	if _, err := l.svc.Release(ctx, b.g.ws, b.g.author, c.ID, services.AgentContainReleaseRequest{Reason: "x"}); govStatus(err) != 404 {
		t.Fatalf("B released A's containment: %v", err)
	}
	// A person releases it: the step goes back to its recorded before-state.
	if _, err := l.svc.Release(ctx, a.g.ws, a.g.author, c.ID, services.AgentContainReleaseRequest{Reason: "checked by hand"}); err != nil {
		t.Fatal(err)
	}
	got = l.run(a.g.ws, c.ID)
	if got.State != agentcontain.StateReleased || l.fake.lambda[a.fnARN] == nil || *l.fake.lambda[a.fnARN] != 7 {
		t.Fatalf("release: %s concurrency %v", got.State, l.fake.lambda[a.fnARN])
	}
}
