package integration

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/aws/smithy-go"
	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentcontain"
	"github.com/authsec-ai/authsec/internal/awsbroker"
	"github.com/authsec-ai/authsec/services"
)

// F2 (review of PR #114 §2 "Stops and fixes"): every proof counts only
// events dated after the change plus the measured skew. An event dated
// before the change but delivered after it never proves or fails a stop,
// its probe or its rollback. Records enter through the real stream
// endpoint (c7Setup).

func f2BrokerProbe(t *testing.T, w *c7World) *w2Broker {
	t.Helper()
	p3exec(t, w.l.db, `INSERT INTO iga_gov_runtime_broker_role (workspace_id, connector_id, account_id, role_arn, created_by)
		VALUES (?, ?, '111111111111', ?, ?)`, w.a.g.ws, w.a.g.conn, w.a.roleARN, w.a.g.author)
	broker := &w2Broker{}
	prev := services.CurrentRuntimeBrokerDeps()
	services.SetRuntimeBrokerDeps(&services.RuntimeBrokerDeps{Broker: broker, Inputs: func(context.Context, uuid.UUID, uuid.UUID) (*services.RuntimeBrokerInputs, error) {
		return &services.RuntimeBrokerInputs{AccountID: "111111111111", ExternalID: "ext", Region: "us-east-1"}, nil
	}})
	t.Cleanup(func() { services.SetRuntimeBrokerDeps(prev) })
	return broker
}

func TestF2ProbeCountsOnlyAfterTheCutoffAndForAnEarlierSuccess(t *testing.T) {
	w := c7Setup(t, "f2-probe")
	l, a, ctx := w.l, w.a, context.Background()
	broker := f2BrokerProbe(t, w)
	c, err := l.svc.Contain(ctx, a.g.ws, a.g.author, services.AgentContainRequest{IdentityID: a.identity.String(),
		Level: agentcontain.LevelIdentity, Reason: "probe me"})
	if err != nil {
		t.Fatal(err)
	}
	got := l.run(a.g.ws, c.ID)
	policy := agentcontain.ContainPolicyName(a.roleID, c.ID)

	// Before the cutoff an allowed call may only mean the deny has not
	// propagated: the probe is refused and makes no call; the stop is not
	// marked not in effect.
	t.Cleanup(services.SetContainProbeCaller(func(context.Context, *awsbroker.Credentials, string) error { return nil }))
	if _, err := l.svc.Probe(ctx, a.g.ws, a.g.author, c.ID); govCode(err) != services.GovCodeProbeNotPossible ||
		!strings.Contains(err.Error(), "cutoff") {
		t.Fatalf("probe before the cutoff: %v", err)
	}
	if v := l.get(a.g.ws, c.ID); v.Effective != nil || len(broker.reqs) != 0 {
		t.Fatalf("a probe before the cutoff decided the stop or called AWS: %v %d", v.Effective, len(broker.reqs))
	}

	// After the cutoff, a refusal naming the policy, but the role never
	// listed buckets before the stop: inconclusive, not proof.
	l.clock = got.ProofCutoffAt.Add(time.Minute)
	t.Cleanup(services.SetContainProbeCaller(func(context.Context, *awsbroker.Credentials, string) error {
		return &smithy.GenericAPIError{Code: "AccessDenied", Message: c7DenyMsg(policy)}
	}))
	res, err := l.svc.Probe(ctx, a.g.ws, a.g.author, c.ID)
	if err != nil || res.Result != "inconclusive" || res.Containment.ProofState == agentcontain.ProofProven {
		t.Fatalf("a refusal of an action never done before proved the stop: %+v %v", res, err)
	}
	// The role's earlier ListBuckets success (dated before the stop,
	// delivered only now): the next probe proves it and cites it.
	sess := w.roleSession(a.roleARN, a.roleID, "worker", "ASIAF2PROBE000000001", got.CreatedAt.Add(-2*time.Hour))
	w.post(t, c4Rec("f2-probe-prior", got.CreatedAt.Add(-time.Hour), "s3.amazonaws.com", "ListBuckets", sess, nil))
	res, err = l.svc.Probe(ctx, a.g.ws, a.g.author, c.ID)
	if err != nil || res.Result != "proven" || res.Containment.ProofState != agentcontain.ProofProven ||
		!strings.Contains(strings.Join(res.Containment.ProofEvidenceIDs, ","), "f2-probe-prior") {
		t.Fatalf("probe with an earlier success: %+v %v", res, err)
	}
}

func TestF2LateEventsNeverDecideAStopOrItsRollback(t *testing.T) {
	w := c7Setup(t, "f2-late")
	l, a, ctx := w.l, w.a, context.Background()
	sess := w.roleSession(a.roleARN, a.roleID, "worker", "ASIAF2LATE0000000001", time.Now().UTC().Add(-3*time.Hour))
	w.post(t, c4Rec("f2-late-get-ok", time.Now().UTC().Add(-2*time.Hour), "s3.amazonaws.com", "GetObject", sess, nil))
	c, err := l.svc.Contain(ctx, a.g.ws, a.g.author, services.AgentContainRequest{IdentityID: a.identity.String(),
		Level: agentcontain.LevelIdentity, Reason: "late events"})
	if err != nil {
		t.Fatal(err)
	}
	got := l.run(a.g.ws, c.ID)
	policy := agentcontain.ContainPolicyName(a.roleID, c.ID)
	// Dated before the change, delivered after it: a success (would fail
	// the stop) and a refusal naming the policy (would prove it).
	w.post(t,
		c4Rec("f2-late-success-before", got.ContainedAt.Add(-time.Minute), "s3.amazonaws.com", "GetObject", sess, nil),
		c7Denied(c4Rec("f2-late-refusal-before", got.ContainedAt.Add(-30*time.Second), "s3.amazonaws.com", "GetObject", sess, nil), c7DenyMsg(policy)))
	v := l.get(a.g.ws, c.ID)
	if v.Effective != nil || v.VerifiedAt != nil || v.ProofState != agentcontain.ProofApplied {
		t.Fatalf("an event dated before the change decided the stop: %v %v %s", v.Effective, v.VerifiedAt, v.ProofState)
	}

	// Release: the rollback's cutoff is fixed at release (after the last
	// restore) plus the measured skew.
	if _, err := l.svc.Release(ctx, a.g.ws, a.g.author, c.ID, services.AgentContainReleaseRequest{Reason: "done"}); err != nil {
		t.Fatal(err)
	}
	got = l.run(a.g.ws, c.ID)
	var vv struct {
		Scope *struct {
			CutoffAt time.Time `json:"cutoff_at"`
		} `json:"rollback_scope"`
	}
	_ = json.Unmarshal(got.Verification, &vv)
	if got.RollbackState != services.RollbackPending || vv.Scope == nil || vv.Scope.CutoffAt.Before(got.ReleasedAt.Add(agentcontain.VerifyGrace)) {
		t.Fatalf("rollback pending with a cutoff of at least the grace after release: %s %s", got.RollbackState, got.Verification)
	}
	newSess := w.roleSession(a.roleARN, a.roleID, "worker2", "ASIAF2LATE0000000002", got.ReleasedAt.Add(-time.Hour))
	// Dated before release (or inside the allowance), delivered after it:
	// neither a success nor a refusal naming the deny decides the rollback.
	w.post(t,
		c4Rec("f2-late-ok-before-release", got.ReleasedAt.Add(-time.Minute), "s3.amazonaws.com", "GetObject", newSess, nil),
		c7Denied(c4Rec("f2-late-denied-before-release", got.ReleasedAt.Add(-2*time.Minute), "s3.amazonaws.com", "GetObject", newSess, nil), c7DenyMsg(policy)),
		c4Rec("f2-late-ok-in-allowance", got.ReleasedAt.Add(time.Minute), "s3.amazonaws.com", "GetObject", newSess, nil))
	if v = l.get(a.g.ws, c.ID); v.RollbackState != services.RollbackPending {
		t.Fatalf("an event dated before the rollback cutoff decided it: %s %v", v.RollbackState, v.RollbackEvidenceIDs)
	}
	w.post(t, c4Rec("f2-late-ok-after", vv.Scope.CutoffAt.Add(time.Minute), "s3.amazonaws.com", "GetObject", newSess, nil))
	if v = l.get(a.g.ws, c.ID); v.RollbackState != services.RollbackVerified || strings.Join(v.RollbackEvidenceIDs, ",") != "f2-late-ok-after" {
		t.Fatalf("rollback verified by the call after the cutoff: %s %v", v.RollbackState, v.RollbackEvidenceIDs)
	}
}

func TestF2KeyStopIgnoresASuccessDatedBeforeTheChange(t *testing.T) {
	w := c7Setup(t, "f2-key-late")
	l, a, ctx := w.l, w.a, context.Background()
	user, name, _ := c7KeyTenant(t, w)
	c, err := l.svc.Contain(ctx, a.g.ws, a.g.author, services.AgentContainRequest{IdentityID: user.String(), Level: agentcontain.LevelKey,
		Target: "AKIAC7LEAKED00000001", Reason: "key on GitHub"})
	if err != nil {
		t.Fatal(err)
	}
	got := l.run(a.g.ws, c.ID)
	cut := *got.ProofCutoffAt
	// The key's last successful calls, dated before the change and inside
	// the allowance, delivered only now; then CloudTrail past the read-back.
	w.post(t,
		c4Rec("f2-key-before", got.ContainedAt.Add(-time.Minute), "s3.amazonaws.com", "ListBuckets", c7UserIdent(name, "AKIAC7LEAKED00000001"), nil),
		c4Rec("f2-key-allowance", got.ContainedAt.Add(time.Minute), "s3.amazonaws.com", "ListBuckets", c7UserIdent(name, "AKIAC7LEAKED00000001"), nil),
		c4Rec("f2-key-coverage", cut.Add(30*time.Minute), "s3.amazonaws.com", "ListBuckets", c7UserIdent(name, "AKIAC7OTHERKEY000001"), nil))
	if v := l.get(a.g.ws, c.ID); v.Effective != nil {
		t.Fatalf("a success dated before the cutoff failed the key stop: %v %s", *v.Effective, v.Verification)
	}
	l.clock = cut.Add(15 * time.Minute)
	if got = l.runOnly(a.g.ws, c.ID); got.ProofState != agentcontain.ProofProven ||
		strings.Contains(strings.Join(got.ProofEvidenceIDs, ","), "f2-key-before") {
		t.Fatalf("proven by the read-back, citing nothing from before the change: %s %v", got.ProofState, got.ProofEvidenceIDs)
	}
}
