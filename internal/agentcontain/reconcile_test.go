package agentcontain

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// PR #114 review fixes, L3 (review §1.5, §5): every containment step kind
// reconciles from what AWS shows -- applied with no write, not applied when
// the before-state is still there, unknown when it is neither -- so a step
// whose write may have been sent is never written again blindly.

func writeCalls(f *fakeAWS) int {
	n := 0
	for _, c := range f.calls {
		for _, w := range []string{"Put", "Delete", "Set", "Create", "Attach", "Detach", "Update"} {
			if strings.HasPrefix(c, w) {
				n++
				break
			}
		}
	}
	return n
}

func mustReconcile(t *testing.T, e *Engine, st Step, want string) {
	t.Helper()
	got, detail, err := e.Reconcile(context.Background(), &st)
	if err != nil || got != want {
		t.Fatalf("%s %s: reconcile %s (%s) %v, want %s", st.Kind, st.Target, got, detail, err, want)
	}
}

func TestL3ReconcileWorkloadSteps(t *testing.T) {
	f := newFake()
	f.lambda[fnA] = i32(5)
	f.ecs[svcA] = 3
	f.scaling[scID] = &ScalableTarget{Suspended: Suspended{Scheduled: true}, MinCapacity: 1, MaxCapacity: 10}
	w := newWorld()
	p := BuildPreview(PreviewInput{Subject: roleSubject(), Workloads: []Workload{w.lambdaA, w.ecsW},
		Selected: []uuid.UUID{w.lambdaA.ID, w.ecsW.ID}, Cap: fullCap()})
	e := &Engine{AWS: f, Run: runOf(roleSubject(), LevelWorkload)}
	steps := contain(t, e, WorkloadSteps(p.Level(LevelWorkload)))
	writes := writeCalls(f)
	// The writes landed (the answers were lost): applied, and nothing written.
	for _, st := range steps {
		mustReconcile(t, e, st, ReconcileApplied)
	}
	if writeCalls(f) != writes {
		t.Fatal("a reconcile wrote")
	}
	// The writes never reached AWS: not applied.
	f.lambda[fnA], f.ecs[svcA] = i32(5), 3
	f.scaling[scID].Suspended = Suspended{Scheduled: true}
	for _, st := range steps {
		mustReconcile(t, e, st, ReconcileNotApplied)
	}
	// Changed outside AuthSec meanwhile: unknown.
	f.lambda[fnA], f.ecs[svcA] = i32(2), 1
	f.scaling[scID].Suspended = Suspended{DynamicIn: true}
	for _, st := range steps {
		mustReconcile(t, e, st, ReconcileUnknown)
	}
}

func TestL3ReconcilePolicyAndKeySteps(t *testing.T) {
	f := newFake()
	s := userSubject()
	f.keys[s.Name] = map[string]bool{"AKIAACTIVE1": true}
	r := runOf(s, LevelIdentity)
	e := &Engine{AWS: f, Run: r}
	keys, err := AccessKeySteps(context.Background(), f, s.Name)
	if err != nil {
		t.Fatal(err)
	}
	steps := contain(t, e, append(r.IAMSteps(), keys...))
	writes := writeCalls(f)
	deny, key := steps[0], steps[1]
	mustReconcile(t, e, deny, ReconcileApplied)
	mustReconcile(t, e, key, ReconcileApplied)
	if writeCalls(f) != writes {
		t.Fatal("a reconcile wrote")
	}
	// Created but not attached: not applied (the write reads first and only
	// attaches); not created: not applied; the key Active again: not applied.
	delete(f.policies[deny.Target].attached, s.Name)
	mustReconcile(t, e, deny, ReconcileNotApplied)
	delete(f.policies, deny.Target)
	mustReconcile(t, e, deny, ReconcileNotApplied)
	f.keys[s.Name]["AKIAACTIVE1"] = true
	mustReconcile(t, e, key, ReconcileNotApplied)
	// A deleted key is unusable: applied.
	delete(f.keys[s.Name], "AKIAACTIVE1")
	mustReconcile(t, e, key, ReconcileApplied)
	// A policy of that name that is not this containment's, or carries
	// another document: unknown.
	f.policies[deny.Target] = &fakePolicy{doc: `{"Version":"2012-10-17","Statement":[]}`, tags: map[string]string{"x": "y"},
		attached: map[string]bool{s.Name: true}}
	mustReconcile(t, e, deny, ReconcileUnknown)

	// Session revocation (a role's identity level).
	rs := roleSubject()
	rr := runOf(rs, LevelIdentity)
	g := newFake()
	re := &Engine{AWS: g, Run: rr}
	rsteps := contain(t, re, rr.IAMSteps())
	revoke := rsteps[1]
	if revoke.Kind != StepSessionRevoke {
		t.Fatalf("second identity step %s", revoke.Kind)
	}
	mustReconcile(t, re, revoke, ReconcileApplied)
}
