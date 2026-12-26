package integration

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentcontain"
	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/awsbroker"
	"github.com/authsec-ai/authsec/services"
)

// SecOps C7 (SPEC-authsec-iga-backend §7.1, §7.3, §8 "Scoped containment"):
// each stop operation (key, sessions_before, identity) reaches applied, and
// proven ONLY by evidence in its scope; a deliberately unrelated denial
// (another key, another session, another action, an action already failing
// before, a refusal by another control) never proves it; release and
// rollback behave as specified. Every CloudTrail record enters through the
// REAL event-stream endpoint (POST /authsec/ingest/aws/events) and reaches the
// evidence store and the containment verify sink as cmd/main.go registers
// them; AWS is the containment test harness's fake account. Nothing here ran
// against real AWS. Needs IGA_TEST_DSN.

// c7World is a containment lab tenant with an event stream.
type c7World struct {
	l      *acLab
	a      *acTenant
	secret string
	eng    *gin.Engine
}

func c7Setup(t *testing.T, name string) *c7World {
	t.Helper()
	l := newACLab(t)
	if ok, why := services.AgentEvidenceStatus(l.db); !ok {
		t.Skipf("evidence schema not present: %s", why)
	}
	agentruntime.ResetSinks()
	t.Cleanup(agentruntime.ResetSinks)
	// As cmd/main.go: evidence first, then the verify sink.
	agentruntime.RegisterSink(services.NewAgentEvidenceSink(l.db))
	agentruntime.RegisterSink(services.NewAgentContainVerifySink(l.db))
	a := l.tenant(name)
	_, secret, _, err := services.NewAgentRuntimeIngestService(l.db).EnableOrRotate(context.Background(), a.g.ws, a.g.conn, a.g.author.String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return &c7World{l: l, a: a, secret: secret, eng: c4Engine(l.db)}
}

// post sends records through the stream endpoint.
func (w *c7World) post(t *testing.T, recs ...map[string]any) {
	t.Helper()
	var envs []map[string]any
	for _, r := range recs {
		envs = append(envs, c4Envelope(r))
	}
	if code, body := c4Post(t, w.eng, w.secret, envs...); code != http.StatusOK && code != http.StatusAccepted {
		t.Fatalf("ingest: %d %s", code, body)
	}
}

// roleSession is a session of the tenant's role (or another role).
func (w *c7World) roleSession(roleARN, roleID, sessName, key string, issued time.Time) map[string]any {
	name := roleARN[strings.LastIndex(roleARN, "/")+1:]
	return map[string]any{"type": "AssumedRole", "arn": "arn:aws:sts::111111111111:assumed-role/" + name + "/" + sessName,
		"principalId": roleID + ":" + sessName, "accountId": c4Account, "accessKeyId": key,
		"sessionContext": map[string]any{"attributes": map[string]any{"creationDate": issued.UTC().Format(time.RFC3339), "mfaAuthenticated": "false"},
			"sessionIssuer": map[string]any{"type": "Role", "arn": roleARN, "principalId": roleID, "accountId": c4Account, "userName": name}}}
}

func c7Denied(rec map[string]any, msg string) map[string]any {
	rec["errorCode"], rec["errorMessage"] = "AccessDenied", msg
	return rec
}

func c7DenyMsg(policy string) string {
	return "User: x is not authorized to perform: y with an explicit deny in an identity-based policy: arn:aws:iam::111111111111:policy/authsec/" + policy
}

func c7SetAside(v *services.AgentContainmentView) string { return string(v.Verification) }

/* --------------------------------- identity -------------------------------- */

func TestC7IdentityStopProvenOnlyInScopeAndRollbackVerified(t *testing.T) {
	w := c7Setup(t, "c7-identity")
	l, a, ctx := w.l, w.a, context.Background()
	now := time.Now().UTC()
	issued := now.Add(-2 * time.Hour)
	sessA := w.roleSession(a.roleARN, a.roleID, "worker", "ASIAC7SESSIONA000001", issued)
	// Before the stop: GetObject succeeded; PutObject was already refused.
	w.post(t,
		c4Rec("c7-id-get-ok", now.Add(-3*time.Minute), "s3.amazonaws.com", "GetObject", sessA, nil),
		c7Denied(c4Rec("c7-id-put-denied", now.Add(-3*time.Minute), "s3.amazonaws.com", "PutObject", sessA, nil), "Access Denied"))

	c, err := l.svc.Contain(ctx, a.g.ws, a.g.author, services.AgentContainRequest{IdentityID: a.identity.String(),
		Level: agentcontain.LevelIdentity, Reason: "compromised role"})
	if err != nil {
		t.Fatal(err)
	}
	got := l.run(a.g.ws, c.ID)
	if got.State != agentcontain.StateContained || got.ProofState != agentcontain.ProofApplied || got.ProofCutoffAt == nil ||
		got.ProofSkewMs == nil || got.ProofCutoffAt.Before(got.ContainedAt.Add(agentcontain.VerifyGrace)) {
		t.Fatalf("applied with a cutoff of at least the grace: %s %s cutoff %v skew %v", got.State, got.ProofState, got.ProofCutoffAt, got.ProofSkewMs)
	}
	v := l.get(a.g.ws, c.ID)
	if v.Scope == nil || v.Scope.Operation != services.StopOpDenyIdentity || v.Scope.Result != services.ScopeApplied {
		t.Fatalf("scope view: %+v", v.Scope)
	}
	policy := agentcontain.ContainPolicyName(a.roleID, c.ID)
	after := got.ProofCutoffAt.Add(time.Minute)
	other := w.roleSession("arn:aws:iam::111111111111:role/someone-else", "AROAC7OTHERROLE000001", "x", "ASIAC7OTHER000000001", issued)
	// Deliberately unrelated denials: another role, an action already failing
	// before, an action never performed before, a refusal by an SCP, a
	// refusal inside the skew allowance.
	del := c7Denied(c4Rec("c7-id-delete-denied", after, "s3.amazonaws.com", "DeleteObject", sessA, nil), c7DenyMsg(policy))
	w.post(t,
		c7Denied(c4Rec("c7-id-other-role", after, "s3.amazonaws.com", "GetObject", other, nil), c7DenyMsg(policy)),
		c7Denied(c4Rec("c7-id-put-again", after, "s3.amazonaws.com", "PutObject", sessA, nil), c7DenyMsg(policy)),
		del,
		c7Denied(c4Rec("c7-id-scp", after, "s3.amazonaws.com", "GetObject", sessA, nil), "User: x is not authorized to perform: s3:GetObject with an explicit deny in a service control policy"),
		c7Denied(c4Rec("c7-id-early", got.ContainedAt.Add(time.Minute), "s3.amazonaws.com", "GetObject", sessA, nil), c7DenyMsg(policy)))
	v = l.get(a.g.ws, c.ID)
	if v.ProofState != agentcontain.ProofApplied || v.VerifiedAt != nil {
		t.Fatalf("an unrelated denial proved the identity stop: %s %s", v.ProofState, v.Verification)
	}
	for _, want := range []string{`"c7-id-put-again"`, "action_failing_before", `"c7-id-delete-denied"`, "action_not_seen_before",
		"refusal_not_this_stop:other_control", "before_cutoff"} {
		if !strings.Contains(c7SetAside(v), want) {
			t.Errorf("set aside should say %s: %s", want, v.Verification)
		}
	}
	if strings.Contains(c7SetAside(v), "c7-id-other-role") {
		t.Error("another role's refusal is not even this stop's evidence")
	}
	// In scope: GetObject, which the role did successfully before, refused
	// naming the stop's policy.
	w.post(t, c7Denied(c4Rec("c7-id-get-denied", after.Add(time.Minute), "s3.amazonaws.com", "GetObject", sessA, nil), c7DenyMsg(policy)))
	v = l.get(a.g.ws, c.ID)
	if v.ProofState != agentcontain.ProofProven || v.ProofBasis != agentcontain.BasisNamedPolicy ||
		strings.Join(v.ProofEvidenceIDs, ",") != "c7-id-get-denied,c7-id-get-ok" || v.Scope.Result != services.ScopeVerified {
		t.Fatalf("proven by the in-scope refusal citing it and the earlier success: %s %s %v", v.ProofState, v.ProofBasis, v.ProofEvidenceIDs)
	}

	// Rollback: release (the only approver: break-glass, recorded) removes
	// the deny-all; it is verified by a permitted call that succeeds after.
	if _, err := l.svc.Release(ctx, a.g.ws, a.g.author, c.ID, services.AgentContainReleaseRequest{Reason: "role rotated"}); err != nil {
		t.Fatal(err)
	}
	got = l.run(a.g.ws, c.ID)
	if got.State != agentcontain.StateReleased || got.RollbackState != services.RollbackPending || got.ReleasedBy == nil ||
		*got.ReleasedBy != a.g.author || got.ReleaseReason != "role rotated" {
		t.Fatalf("released, rollback pending, who and why recorded: %s %q %v %q", got.State, got.RollbackState, got.ReleasedBy, got.ReleaseReason)
	}
	for arn, p := range l.fake.policies {
		if strings.HasSuffix(arn, "/"+policy) && p.attached["agent-"+a.g.ws.String()[:8]] {
			t.Fatal("the deny-all is still attached after release")
		}
	}
	newSess := w.roleSession(a.roleARN, a.roleID, "worker2", "ASIAC7SESSIONB000001", got.ReleasedAt.Add(time.Minute))
	// A refusal by an old session (the revocation it keeps) decides nothing.
	w.post(t, c7Denied(c4Rec("c7-id-old-after-release", got.ReleasedAt.Add(10*time.Minute), "s3.amazonaws.com", "GetObject", sessA, nil),
		c7DenyMsg(agentcontain.RevokePolicyName(a.roleID, c.ID))))
	if v = l.get(a.g.ws, c.ID); v.RollbackState != services.RollbackPending {
		t.Fatalf("the kept revocation refusing an old session decides nothing: %s", v.RollbackState)
	}
	w.post(t, c4Rec("c7-id-permitted", got.ReleasedAt.Add(11*time.Minute), "s3.amazonaws.com", "GetObject", newSess, nil))
	v = l.get(a.g.ws, c.ID)
	if v.RollbackState != services.RollbackVerified || strings.Join(v.RollbackEvidenceIDs, ",") != "c7-id-permitted" {
		t.Fatalf("rollback verified by the permitted call: %s %v", v.RollbackState, v.RollbackEvidenceIDs)
	}
	var n int64
	l.db.Table("iga_gov_event").Where("workspace_id = ? AND event = ?", a.g.ws, services.GovEventContainmentRollbackVerified).Count(&n)
	if n != 1 {
		t.Fatalf("rollback verified recorded once: %d", n)
	}
}

func TestC7IdentityRollbackInconclusiveAfterTheWindow(t *testing.T) {
	w := c7Setup(t, "c7-rollback-window")
	l, a, ctx := w.l, w.a, context.Background()
	c, err := l.svc.Contain(ctx, a.g.ws, a.g.author, services.AgentContainRequest{IdentityID: a.identity.String(),
		Level: agentcontain.LevelIdentity, Reason: "x"})
	if err != nil {
		t.Fatal(err)
	}
	l.run(a.g.ws, c.ID)
	if _, err := l.svc.Release(ctx, a.g.ws, a.g.author, c.ID, services.AgentContainReleaseRequest{Reason: "false positive"}); err != nil {
		t.Fatal(err)
	}
	got := l.run(a.g.ws, c.ID)
	if got.RollbackState != services.RollbackPending {
		t.Fatalf("pending: %s", got.RollbackState)
	}
	l.clock = got.ReleasedAt.Add(services.RollbackWindow + time.Minute)
	got = l.runOnly(a.g.ws, c.ID)
	if got.RollbackState != services.RollbackInconclusive || got.RollbackDecidedAt == nil {
		t.Fatalf("no call within the window: inconclusive, got %s", got.RollbackState)
	}
}

/* ------------------------------ sessions_before ---------------------------- */

func TestC7SessionsBeforeProvenOnlyByThatSession(t *testing.T) {
	w := c7Setup(t, "c7-sessions")
	l, a, ctx := w.l, w.a, context.Background()
	now := time.Now().UTC()
	old := w.roleSession(a.roleARN, a.roleID, "attacker", "ASIAC7OLDSESSION0001", now.Add(-2*time.Hour))
	otherOld := w.roleSession(a.roleARN, a.roleID, "ci", "ASIAC7OTHERSESS00001", now.Add(-2*time.Hour))
	w.post(t,
		c4Rec("c7-sb-old-get-ok", now.Add(-3*time.Minute), "s3.amazonaws.com", "GetObject", old, nil),
		c4Rec("c7-sb-other-list-ok", now.Add(-3*time.Minute), "s3.amazonaws.com", "ListBuckets", otherOld, nil))
	c, err := l.svc.Contain(ctx, a.g.ws, a.g.author, services.AgentContainRequest{IdentityID: a.identity.String(),
		Level: agentcontain.LevelSessionsBefore, Reason: "stolen session"})
	if err != nil {
		t.Fatal(err)
	}
	got := l.run(a.g.ws, c.ID)
	if got.State != agentcontain.StateContained || got.ProofState != agentcontain.ProofApplied || got.ProofWindowEndsAt == nil ||
		got.TokenExpiryAt == nil || !got.ProofWindowEndsAt.Equal(*got.TokenExpiryAt) {
		t.Fatalf("applied; inconclusive only after token_expiry_at: %s %s %v %v", got.State, got.ProofState, got.ProofWindowEndsAt, got.TokenExpiryAt)
	}
	v := l.get(a.g.ws, c.ID)
	if v.Scope == nil || v.Scope.IssuedBefore == nil || !v.Scope.IssuedBefore.Equal(c.CreatedAt.Truncate(time.Second)) {
		t.Fatalf("the scope names T: %+v", v.Scope)
	}
	revoke := agentcontain.RevokePolicyName(a.roleID, c.ID)
	after := got.ProofCutoffAt.Add(time.Minute)
	fresh := w.roleSession(a.roleARN, a.roleID, "fresh", "ASIAC7NEWSESSION0001", got.ContainedAt.Add(time.Minute))
	w.post(t,
		// A session issued after T: not refused by the stop.
		c7Denied(c4Rec("c7-sb-new-denied", after, "s3.amazonaws.com", "GetObject", fresh, nil), c7DenyMsg(revoke)),
		// The old session refused for an action only ANOTHER session did before.
		c7Denied(c4Rec("c7-sb-old-list-denied", after, "s3.amazonaws.com", "ListBuckets", old, nil), c7DenyMsg(revoke)),
		// A new session's success is outside the scope: not a failed stop.
		c4Rec("c7-sb-new-ok", after, "s3.amazonaws.com", "GetObject", fresh, nil))
	v = l.get(a.g.ws, c.ID)
	if v.ProofState != agentcontain.ProofApplied || v.Effective != nil {
		t.Fatalf("unrelated sessions proved or failed the stop: %s %v %s", v.ProofState, v.Effective, v.Verification)
	}
	if !strings.Contains(c7SetAside(v), "out_of_scope") || !strings.Contains(c7SetAside(v), "action_not_seen_before") {
		t.Fatalf("set aside with why: %s", v.Verification)
	}
	w.post(t, c7Denied(c4Rec("c7-sb-old-get-denied", after.Add(time.Minute), "s3.amazonaws.com", "GetObject", old, nil), c7DenyMsg(revoke)))
	v = l.get(a.g.ws, c.ID)
	if v.ProofState != agentcontain.ProofProven || strings.Join(v.ProofEvidenceIDs, ",") != "c7-sb-old-get-denied,c7-sb-old-get-ok" {
		t.Fatalf("proven by the old session's refusal of what it did before: %s %v", v.ProofState, v.ProofEvidenceIDs)
	}
	// Release removes the revocation at once, recording who and why.
	if _, err := l.svc.Release(ctx, a.g.ws, a.g.author, c.ID, services.AgentContainReleaseRequest{Reason: "session expired anyway"}); err != nil {
		t.Fatal(err)
	}
	got = l.run(a.g.ws, c.ID)
	if got.State != agentcontain.StateReleased || got.PendingRestoreAt != nil || got.ReleaseReason != "session expired anyway" ||
		got.ReleasedBy == nil || len(l.fake.policies) != 0 {
		t.Fatalf("released, the policy removed: %s pending %v policies %d", got.State, got.PendingRestoreAt, len(l.fake.policies))
	}
}

func TestC7SessionsBeforeInconclusiveWhenNoOldSessionActs(t *testing.T) {
	w := c7Setup(t, "c7-sessions-quiet")
	l, a, ctx := w.l, w.a, context.Background()
	c, err := l.svc.Contain(ctx, a.g.ws, a.g.author, services.AgentContainRequest{IdentityID: a.identity.String(),
		Level: agentcontain.LevelSessionsBefore, Reason: "x"})
	if err != nil {
		t.Fatal(err)
	}
	got := l.run(a.g.ws, c.ID)
	// A day later the sessions may still be live (token_expiry_at not reached
	// for a user; 13 h for a role): reached here, nothing acted.
	l.clock = got.TokenExpiryAt.Add(time.Minute)
	got = l.runOnly(a.g.ws, c.ID)
	if got.ProofState != agentcontain.ProofUnproven || got.VerifiedAt != nil {
		t.Fatalf("no old session acted before token_expiry_at: inconclusive (unproven), got %s", got.ProofState)
	}
	if v := l.get(a.g.ws, c.ID); v.Scope.Result != services.ScopeInconclusive {
		t.Fatalf("the product says inconclusive: %s", v.Scope.Result)
	}
}

/* ------------------------------------ key ---------------------------------- */

// c7KeyTenant adds an IAM user with two active keys to the lab tenant.
func c7KeyTenant(t *testing.T, w *c7World) (uuid.UUID, string, *w2KeyAWS) {
	t.Helper()
	user := uuid.New()
	name := "leaky-" + w.a.g.ws.String()[:8]
	p3exec(t, w.l.db, `INSERT INTO cloud_identity (id, workspace_id, connector_id, kind, native_id, name, attrs)
		VALUES (?, ?, ?, 'iam_user', ?, ?, jsonb_build_object('unique_id', 'AIDAC7LEAKY000000001'::text, 'path', '/'))`,
		user, w.a.g.ws, w.a.g.conn, "arn:aws:iam::111111111111:user/"+name, name)
	fake := &w2KeyAWS{acAWS: w.l.fake, keys: map[string]map[string]bool{name: {"AKIAC7LEAKED00000001": true, "AKIAC7OTHERKEY000001": true}}}
	services.SetAgentContainAccess(&w2Access{aws: fake})
	return user, name, fake
}

func c7UserIdent(name, key string) map[string]any {
	return map[string]any{"type": "IAMUser", "arn": "arn:aws:iam::111111111111:user/" + name, "principalId": "AIDAC7LEAKY000000001",
		"accountId": c4Account, "accessKeyId": key, "userName": name}
}

func TestC7KeyStopProvenByReadbackAndNoSuccess(t *testing.T) {
	w := c7Setup(t, "c7-key")
	l, a, ctx := w.l, w.a, context.Background()
	user, name, fake := c7KeyTenant(t, w)
	c, err := l.svc.Contain(ctx, a.g.ws, a.g.author, services.AgentContainRequest{IdentityID: user.String(), Level: agentcontain.LevelKey,
		Target: "AKIAC7LEAKED00000001", Reason: "key on GitHub"})
	if err != nil {
		t.Fatal(err)
	}
	got := l.run(a.g.ws, c.ID)
	if got.State != agentcontain.StateContained || got.ProofState != agentcontain.ProofApplied || fake.keys[name]["AKIAC7LEAKED00000001"] {
		t.Fatalf("applied: ListAccessKeys reads the key Inactive: %s %s %+v", got.State, got.ProofState, fake.keys)
	}
	cut := *got.ProofCutoffAt
	// Another key of the user succeeding, and the stopped key refused (AWS
	// may log it): neither fails the stop; the read-back is the evidence.
	w.post(t,
		c4Rec("c7-key-other-ok", cut.Add(time.Minute), "s3.amazonaws.com", "ListBuckets", c7UserIdent(name, "AKIAC7OTHERKEY000001"), nil),
		c7Denied(c4Rec("c7-key-refused", cut.Add(2*time.Minute), "sts.amazonaws.com", "GetSessionToken", c7UserIdent(name, "AKIAC7LEAKED00000001"), nil),
			"The security token included in the request is invalid."),
		// CloudTrail received up to the next read-back.
		c4Rec("c7-key-coverage", cut.Add(30*time.Minute), "s3.amazonaws.com", "ListBuckets", c7UserIdent(name, "AKIAC7OTHERKEY000001"), nil))
	if v := l.get(a.g.ws, c.ID); v.ProofState != agentcontain.ProofApplied {
		t.Fatalf("no proof before a read-back: %s", v.ProofState)
	}
	// The next read-back, after the cutoff, holds.
	l.clock = cut.Add(15 * time.Minute)
	got = l.runOnly(a.g.ws, c.ID)
	if got.ProofState != agentcontain.ProofProven || got.ProofBasis != agentcontain.BasisReadback || got.Effective == nil || !*got.Effective {
		t.Fatalf("proven by the read-back with no success signed by the key: %s %s %s", got.ProofState, got.ProofBasis, got.Verification)
	}
	ids := strings.Join(got.ProofEvidenceIDs, ",")
	if !strings.HasPrefix(ids, "readback:") || !strings.Contains(ids, "coverage:event_stream@") || !strings.Contains(ids, "c7-key-refused") ||
		strings.Contains(ids, "c7-key-other") {
		t.Fatalf("the proof cites the read-back, the coverage and the key's own refused call only: %s", ids)
	}
	// Release never reactivates the key.
	if _, err := l.svc.Release(ctx, a.g.ws, a.g.author, c.ID, services.AgentContainReleaseRequest{Reason: "rotated"}); err != nil {
		t.Fatal(err)
	}
	got = l.run(a.g.ws, c.ID)
	if got.State != agentcontain.StateReleased || got.ProofState != agentcontain.ProofKept || fake.keys[name]["AKIAC7LEAKED00000001"] {
		t.Fatalf("released, key left Inactive: %s %s", got.State, got.ProofState)
	}
}

func TestC7KeyStopFailsOnASuccessAndIsInconclusiveOnDrift(t *testing.T) {
	w := c7Setup(t, "c7-key-fail")
	l, a, ctx := w.l, w.a, context.Background()
	user, name, fake := c7KeyTenant(t, w)
	c, err := l.svc.Contain(ctx, a.g.ws, a.g.author, services.AgentContainRequest{IdentityID: user.String(), Level: agentcontain.LevelKey,
		Target: "AKIAC7LEAKED00000001", Reason: "key on GitHub"})
	if err != nil {
		t.Fatal(err)
	}
	got := l.run(a.g.ws, c.ID)
	cut := *got.ProofCutoffAt

	// The key is found Active again (undone outside AuthSec): inconclusive,
	// re-applied; the window restarts.
	fake.mu.Lock()
	fake.keys[name]["AKIAC7LEAKED00000001"] = true
	fake.mu.Unlock()
	l.clock = cut.Add(15 * time.Minute)
	got = l.runOnly(a.g.ws, c.ID)
	if got.ProofState != agentcontain.ProofUnproven || got.ProofWindowFrom == nil || !got.ProofWindowFrom.After(cut) ||
		fake.keys[name]["AKIAC7LEAKED00000001"] {
		t.Fatalf("drift: inconclusive, window restarted, key re-deactivated: %s %v %+v", got.ProofState, got.ProofWindowFrom, fake.keys)
	}
	// A success signed by the key after the cutoff: the stop failed.
	w.post(t, c4Rec("c7-key-used", cut.Add(5*time.Minute), "s3.amazonaws.com", "GetObject", c7UserIdent(name, "AKIAC7LEAKED00000001"), nil),
		c4Rec("c7-key-cov", cut.Add(2*time.Hour), "s3.amazonaws.com", "ListBuckets", c7UserIdent(name, "AKIAC7OTHERKEY000001"), nil))
	v := l.get(a.g.ws, c.ID)
	if v.Effective == nil || *v.Effective || v.Scope.Result != services.ScopeFailed || !strings.Contains(string(v.Verification), "c7-key-used") {
		t.Fatalf("a success after the change: the stop failed: %v %s %s", v.Effective, v.Scope.Result, v.Verification)
	}
	// A later holding read-back never turns a failed stop into proven.
	l.clock = cut.Add(time.Hour)
	if got = l.runOnly(a.g.ws, c.ID); got.ProofState == agentcontain.ProofProven {
		t.Fatal("a failed key stop was proven by a later read-back")
	}
}

/* ---------------------- stops from an alert or a case ---------------------- */

func c7Alert(t *testing.T, w *c7World, identity uuid.UUID, label, key string, keys []string) uuid.UUID {
	t.Helper()
	id := uuid.New()
	now := time.Now().UTC()
	p3exec(t, w.l.db, `INSERT INTO agent_alert (id, workspace_id, connector_id, identity_id, subject_label, detection, severity, title, dedupe_key,
		first_seen, last_seen, principal_arn, access_key_id, access_key_ids, session_key)
		VALUES (?, ?, ?, ?, ?, 'R-KEY-NEW-PLACE', 'high', 'Leaked key used from a new place', ?, ?, ?, 'arn:aws:iam::111111111111:user/x', ?, ?::text[], ?)`,
		id, w.a.g.ws, w.a.g.conn, identity, label, "c7:"+id.String(), now, now, key, "{"+strings.Join(keys, ",")+"}", "key:"+key)
	return id
}

func TestC7StopsFromAlertAndCaseWithExplicitScope(t *testing.T) {
	w := c7Setup(t, "c7-from")
	l, a, ctx := w.l, w.a, context.Background()
	user, _, _ := c7KeyTenant(t, w)
	alert := c7Alert(t, w, user, "identity", "AKIAC7LEAKED00000001", []string{"AKIAC7LEAKED00000001"})

	opts, err := l.svc.StopScopesFor(ctx, a.g.ws, "alert", alert)
	if err != nil {
		t.Fatal(err)
	}
	var keyOpt *services.StopScopeOption
	for i := range opts.Options {
		if opts.Options[i].Scope == services.StopScopeKey {
			keyOpt = &opts.Options[i]
		}
	}
	if len(opts.Options) != 3 || keyOpt == nil || !keyOpt.Offered || strings.Join(keyOpt.AccessKeyIDs, ",") != "AKIAC7LEAKED00000001" ||
		len(keyOpt.PairWith) != 1 || keyOpt.PairWith[0] != services.StopScopeSessionsBefore {
		t.Fatalf("three scopes, the key prefilled, sessions_before offered alongside: %+v", opts.Options)
	}
	// The scope is never defaulted.
	if _, err := l.svc.StopFrom(ctx, a.g.ws, a.g.author, "alert", alert, services.StopFromRequest{Reason: "x"}); govCode(err) != services.GovCodeStopScopeRequired {
		t.Fatalf("no scope: %v", err)
	}
	// A key the alert does not cite is refused.
	if _, err := l.svc.StopFrom(ctx, a.g.ws, a.g.author, "alert", alert, services.StopFromRequest{Scope: "key", AccessKeyID: "AKIAC7OTHERKEY000001",
		Reason: "x"}); govCode(err) != services.GovCodeStopKeyNotCited {
		t.Fatalf("uncited key: %v", err)
	}
	v, err := l.svc.StopFrom(ctx, a.g.ws, a.g.author, "alert", alert, services.StopFromRequest{Scope: "key", Reason: "leaked key"})
	if err != nil {
		t.Fatal(err)
	}
	if v.Level != agentcontain.LevelKey || v.Target != "AKIAC7LEAKED00000001" || v.OriginAlertID == nil || *v.OriginAlertID != alert ||
		v.Scope == nil || v.Scope.Operation != services.StopOpDeactivateKey {
		t.Fatalf("a key stop from the alert: %+v", v.AgentContainment)
	}

	// From a case: the case holds the stop.
	caseID := w2Case(t, l, a.g.ws)
	p3exec(t, l.db, `INSERT INTO agent_case_alert (workspace_id, case_id, alert_id, added_by) VALUES (?, ?, ?, 'system')`, a.g.ws, caseID,
		c7Alert(t, w, a.identity, "agent", "", nil))
	sv, err := l.svc.StopFrom(ctx, a.g.ws, a.g.author, "case", caseID, services.StopFromRequest{Scope: "sessions_before", Reason: "case 1"})
	if err != nil {
		t.Fatal(err)
	}
	full := l.get(a.g.ws, sv.ID)
	if sv.Level != agentcontain.LevelSessionsBefore || sv.IdentityID != a.identity || sv.OriginCaseID == nil || *sv.OriginCaseID != caseID ||
		len(full.Holds) != 1 || full.Holds[0].CaseID != caseID {
		t.Fatalf("sessions_before from the case, held by it: %+v holds %+v", sv.AgentContainment, full.Holds)
	}
	// Batch 3 integration: C5's case view lists the stop with C7's origin
	// and scope block.
	cv, err := services.NewAgentCaseService(l.db).Get(ctx, a.g.ws, caseID)
	if err != nil {
		t.Fatal(err)
	}
	var caseStop *services.AgentCaseStop
	for i := range cv.Stops {
		if cv.Stops[i].ID == sv.ID {
			caseStop = &cv.Stops[i]
		}
	}
	if caseStop == nil || caseStop.OriginCaseID == nil || *caseStop.OriginCaseID != caseID || caseStop.Scope == nil ||
		caseStop.Scope.Operation != services.StopOpRevokeSessions || caseStop.Scope.Result == "" {
		t.Fatalf("the case view's stop %+v (stops %+v)", caseStop, cv.Stops)
	}
	// An alert on a principal the inventory does not hold offers nothing.
	unresolved := c7Alert(t, w, uuid.New(), "unresolved", "AKIAC7UNKNOWN0000001", []string{"AKIAC7UNKNOWN0000001"})
	if _, err := l.svc.StopFrom(ctx, a.g.ws, a.g.author, "alert", unresolved, services.StopFromRequest{Scope: "identity", Reason: "x"}); govCode(err) != services.GovCodeStopSubjectUnknown {
		t.Fatalf("unresolved principal: %v", err)
	}

	// Isolation: workspace B can neither read A's alert's scopes nor stop
	// from A's alert or case (404), and nothing B tries creates a stop in A.
	b := l.tenant("c7-from-b")
	var before int64
	l.db.Table("agent_containment").Where("workspace_id = ?", a.g.ws).Count(&before)
	if _, err := l.svc.StopScopesFor(ctx, b.g.ws, "alert", alert); govStatus(err) != http.StatusNotFound {
		t.Errorf("B reading A's alert's scopes: %v, want 404", err)
	}
	if _, err := l.svc.StopFrom(ctx, b.g.ws, b.g.author, "alert", alert, services.StopFromRequest{Scope: "identity", Reason: "x"}); govStatus(err) != http.StatusNotFound {
		t.Errorf("B stopping from A's alert: %v, want 404", err)
	}
	if _, err := l.svc.StopFrom(ctx, b.g.ws, b.g.author, "case", caseID, services.StopFromRequest{Scope: "identity", Reason: "x"}); govStatus(err) != http.StatusNotFound {
		t.Errorf("B stopping from A's case: %v, want 404", err)
	}
	var after, inB int64
	l.db.Table("agent_containment").Where("workspace_id = ?", a.g.ws).Count(&after)
	l.db.Table("agent_containment").Where("workspace_id = ?", b.g.ws).Count(&inB)
	if after != before || inB != 0 {
		t.Fatalf("B's attempts created stops: A %d -> %d, B %d", before, after, inB)
	}
}

// An anonymous caller has no identity: its alert offers nothing to stop and
// refuses every scope, and where a role is cited beside it, a stop never falls
// on that role unless the request names it.
func TestC7StopNeverStartsFromAnAnonymousCaller(t *testing.T) {
	w := c7Setup(t, "c7-anon")
	l, a, ctx := w.l, w.a, context.Background()
	anonymous := c7Alert(t, w, uuid.New(), "unresolved", "", nil)
	p3exec(t, l.db, `UPDATE agent_alert SET principal_arn = '', session_key = '' WHERE workspace_id = ? AND id = ?`, a.g.ws, anonymous)

	opts, err := l.svc.StopScopesFor(ctx, a.g.ws, "alert", anonymous)
	if err != nil {
		t.Fatal(err)
	}
	if len(opts.Options) != 0 || len(opts.Unknown) != 1 || opts.Unknown[0].PrincipalARN != "" {
		t.Fatalf("an anonymous caller: options %+v, unresolved %+v", opts.Options, opts.Unknown)
	}
	for _, scope := range []string{"key", "sessions_before", "identity"} {
		_, err := l.svc.StopFrom(ctx, a.g.ws, a.g.author, "alert", anonymous, services.StopFromRequest{Scope: scope, Reason: "x"})
		if govCode(err) != services.GovCodeStopSubjectUnknown {
			t.Errorf("%s from an anonymous caller: %v", scope, err)
		}
	}

	caseID := w2Case(t, l, a.g.ws)
	for _, alert := range []uuid.UUID{anonymous, c7Alert(t, w, a.identity, "agent", "", nil)} {
		p3exec(t, l.db, `INSERT INTO agent_case_alert (workspace_id, case_id, alert_id, added_by) VALUES (?, ?, ?, 'system')`, a.g.ws, caseID, alert)
	}
	if _, err := l.svc.StopFrom(ctx, a.g.ws, a.g.author, "case", caseID, services.StopFromRequest{Scope: "sessions_before", Reason: "x"}); govCode(err) != services.GovCodeStopIdentityChoose {
		t.Fatalf("a case that also cites a role, no identity named: %v", err)
	}
	var stops int64
	l.db.Table("agent_containment").Where("workspace_id = ?", a.g.ws).Count(&stops)
	if stops != 0 {
		t.Fatalf("%d stops were started", stops)
	}
	v, err := l.svc.StopFrom(ctx, a.g.ws, a.g.author, "case", caseID, services.StopFromRequest{Scope: "sessions_before", IdentityID: a.identity.String(), Reason: "x"})
	if err != nil || v.IdentityID != a.identity {
		t.Fatalf("the role, named: %+v %v", v, err)
	}
}

// AS-414: each scope says which permission the reader lacks, exactly as
// starting that stop would refuse them.
func TestC7StopScopesSayWhichPermissionIsMissing(t *testing.T) {
	w := c7Setup(t, "c7-perm")
	l, a := w.l, w.a
	user, _, _ := c7KeyTenant(t, w)
	alert := c7Alert(t, w, user, "identity", "AKIAC7LEAKED00000001", []string{"AKIAC7LEAKED00000001"})
	e := &agEnv{t: t, db: l.db, api: p3NewOwnersAPI(t, l.db)}
	path := "/api/iga/v1/agent-runtime/alerts/" + alert.String()
	member := w5Membership(t, l.db, a.g.ws, a.g.author)
	missing := func(tok string) string {
		t.Helper()
		code, out := e.call("GET", path+"/stop-scopes", tok, nil)
		if code != http.StatusOK {
			t.Fatalf("stop-scopes: %d %v", code, out)
		}
		var said []string
		for _, o := range out["data"].(map[string]any)["options"].([]any) {
			opt := o.(map[string]any)
			m, ok := opt["missing_permission"].(string)
			if !ok {
				t.Fatalf("a member's option says nothing about permission: %v", opt)
			}
			said = append(said, opt["scope"].(string)+"="+m)
		}
		return strings.Join(said, " ")
	}
	block := func(tok string) int {
		code, _ := e.call("POST", path+"/stops", tok, map[string]any{"scope": "identity", "reason": "x"})
		return code
	}

	reader := e.api.token(a.g.ws, a.g.author, member, "governance:read")
	if got := missing(reader); got != "key=governance:enforce sessions_before=governance:enforce identity=governance:enforce" {
		t.Errorf("a reader: %s", got)
	}
	enforcer := e.api.token(a.g.ws, a.g.author, member, "governance:read governance:enforce")
	if got := missing(enforcer); got != "key= sessions_before= identity=governance:emergency" {
		t.Errorf("an enforcer without emergency: %s", got)
	}
	if code := block(enforcer); code != http.StatusForbidden {
		t.Errorf("blocking the identity without emergency: %d, want 403", code)
	}
	e.grant(a.g, a.g.author, "governance:emergency")
	if got := missing(enforcer); got != "key= sessions_before= identity=" {
		t.Errorf("an enforcer with emergency: %s", got)
	}
	if code := block(enforcer); code == http.StatusForbidden {
		t.Error("the identity block is still refused after the scopes said nothing is missing")
	}
	b := l.tenant("c7-perm-b")
	other := e.api.token(b.g.ws, b.g.author, w5Membership(t, l.db, b.g.ws, b.g.author), "governance:read governance:enforce")
	if code, _ := e.call("GET", path+"/stop-scopes", other, nil); code != http.StatusNotFound {
		t.Errorf("another workspace reading the alert's scopes: %d, want 404", code)
	}
}

func TestC7EvidenceOfAnotherWorkspaceNeverProvesAStop(t *testing.T) {
	w := c7Setup(t, "c7-iso-a")
	l, a, ctx := w.l, w.a, context.Background()
	// Workspace B: same fake account id, its own stream.
	b := l.tenant("c7-iso-b")
	_, bsecret, _, err := services.NewAgentRuntimeIngestService(l.db).EnableOrRotate(ctx, b.g.ws, b.g.conn, b.g.author.String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	sess := w.roleSession(a.roleARN, a.roleID, "worker", "ASIAC7ISO00000000001", now.Add(-2*time.Hour))
	w.post(t, c4Rec("c7-iso-get-ok", now.Add(-3*time.Minute), "s3.amazonaws.com", "GetObject", sess, nil))
	c, err := l.svc.Contain(ctx, a.g.ws, a.g.author, services.AgentContainRequest{IdentityID: a.identity.String(),
		Level: agentcontain.LevelIdentity, Reason: "x"})
	if err != nil {
		t.Fatal(err)
	}
	got := l.run(a.g.ws, c.ID)
	policy := agentcontain.ContainPolicyName(a.roleID, c.ID)
	// The proving refusal delivered to workspace B's stream proves nothing in A.
	rec := c7Denied(c4Rec("c7-iso-denied-in-b", got.ProofCutoffAt.Add(time.Minute), "s3.amazonaws.com", "GetObject", sess, nil), c7DenyMsg(policy))
	if code, body := c4Post(t, w.eng, bsecret, c4Envelope(rec)); code != http.StatusOK && code != http.StatusAccepted {
		t.Fatalf("ingest B: %d %s", code, body)
	}
	if v := l.get(a.g.ws, c.ID); v.ProofState != agentcontain.ProofApplied {
		t.Fatalf("B's evidence proved A's stop: %s", v.ProofState)
	}
}

// The cutoff takes the connector's measured evidence skew (DECISION C7-1):
// evidence delivered 20 minutes late moves it to about 20 minutes after the
// change, so a refusal 10 minutes after the change is inside the allowance.
func TestC7CutoffTakesTheMeasuredSkew(t *testing.T) {
	w := c7Setup(t, "c7-skew")
	l, a, ctx := w.l, w.a, context.Background()
	now := time.Now().UTC()
	sess := w.roleSession(a.roleARN, a.roleID, "worker", "ASIAC7SKEW0000000001", now.Add(-2*time.Hour))
	w.post(t, c4Rec("c7-skew-get-ok", now.Add(-20*time.Minute), "s3.amazonaws.com", "GetObject", sess, nil))
	c, err := l.svc.Contain(ctx, a.g.ws, a.g.author, services.AgentContainRequest{IdentityID: a.identity.String(),
		Level: agentcontain.LevelIdentity, Reason: "x"})
	if err != nil {
		t.Fatal(err)
	}
	got := l.run(a.g.ws, c.ID)
	if got.ProofSkewMs == nil || *got.ProofSkewMs < int64(19*time.Minute/time.Millisecond) ||
		got.ProofCutoffAt.Sub(*got.ContainedAt) < 19*time.Minute {
		t.Fatalf("cutoff = contained_at + measured skew: skew %v cutoff %v contained %v", got.ProofSkewMs, got.ProofCutoffAt, got.ContainedAt)
	}
	policy := agentcontain.ContainPolicyName(a.roleID, c.ID)
	w.post(t, c7Denied(c4Rec("c7-skew-early", got.ContainedAt.Add(10*time.Minute), "s3.amazonaws.com", "GetObject", sess, nil), c7DenyMsg(policy)))
	if v := l.get(a.g.ws, c.ID); v.ProofState != agentcontain.ProofApplied || !strings.Contains(string(v.Verification), "before_cutoff") {
		t.Fatalf("a refusal inside the measured skew proves nothing: %s %s", v.ProofState, v.Verification)
	}
	w.post(t, c7Denied(c4Rec("c7-skew-late", got.ProofCutoffAt.Add(time.Minute), "s3.amazonaws.com", "GetObject", sess, nil), c7DenyMsg(policy)))
	if v := l.get(a.g.ws, c.ID); v.ProofState != agentcontain.ProofProven {
		t.Fatalf("after the measured cutoff: proven, got %s", v.ProofState)
	}
}

/* --------------------- C7-3 reverted: the policy must be named --------------------- */

// A refusal from the right scope, after the cutoff, of an action the role did
// successfully before, that reports an explicit deny WITHOUT naming the
// stop's policy, or no reason at all, never proves the stop: it is recorded
// on the stop ("refused, policy not named", with its evidence id) and the
// stop is inconclusive; a later refusal naming the policy still proves it.
func TestC7RefusalNotNamingThePolicyLeavesTheStopInconclusive(t *testing.T) {
	w := c7Setup(t, "c7-not-named")
	l, a, ctx := w.l, w.a, context.Background()
	now := time.Now().UTC()
	sess := w.roleSession(a.roleARN, a.roleID, "worker", "ASIAC7NOTNAMED000001", now.Add(-2*time.Hour))
	w.post(t, c4Rec("c7-nn-get-ok", now.Add(-3*time.Minute), "s3.amazonaws.com", "GetObject", sess, nil))
	c, err := l.svc.Contain(ctx, a.g.ws, a.g.author, services.AgentContainRequest{IdentityID: a.identity.String(),
		Level: agentcontain.LevelIdentity, Reason: "x"})
	if err != nil {
		t.Fatal(err)
	}
	got := l.run(a.g.ws, c.ID)
	after := got.ProofCutoffAt.Add(time.Minute)
	w.post(t,
		c7Denied(c4Rec("c7-nn-unnamed", after, "s3.amazonaws.com", "GetObject", sess, nil),
			"User: x is not authorized to perform: s3:GetObject with an explicit deny in an identity-based policy"),
		c7Denied(c4Rec("c7-nn-no-reason", after.Add(time.Second), "s3.amazonaws.com", "GetObject", sess, nil), "Access Denied"))
	v := l.get(a.g.ws, c.ID)
	if v.ProofState != agentcontain.ProofUnproven || v.VerifiedAt != nil || v.Scope.Result != services.ScopeInconclusive {
		t.Fatalf("not proof: inconclusive, got %s %s", v.ProofState, v.Scope.Result)
	}
	ids := strings.Join(v.ProofEvidenceIDs, ",")
	if !strings.Contains(ids, "c7-nn-unnamed") || !strings.Contains(ids, "c7-nn-no-reason") ||
		!strings.Contains(string(v.Verification), `"refused_policy_not_named"`) {
		t.Fatalf("the refusals are recorded on the stop with their evidence ids: %s %s", ids, v.Verification)
	}
	policy := agentcontain.ContainPolicyName(a.roleID, c.ID)
	w.post(t, c7Denied(c4Rec("c7-nn-named", after.Add(time.Minute), "s3.amazonaws.com", "GetObject", sess, nil), c7DenyMsg(policy)))
	v = l.get(a.g.ws, c.ID)
	if v.ProofState != agentcontain.ProofProven || strings.Join(v.ProofEvidenceIDs, ",") != "c7-nn-named,c7-nn-get-ok" {
		t.Fatalf("a later refusal naming the policy proves it: %s %v", v.ProofState, v.ProofEvidenceIDs)
	}
}

// A refusal of the role WITHOUT the agent's SourceIdentity never proves a
// source_identity stop, even when it names the stop's policy; the agent's
// own session refused naming it does.
func TestC7SourceIdentityStopNeedsTheAgentsSession(t *testing.T) {
	w := c7Setup(t, "c7-source")
	l, a, ctx := w.l, w.a, context.Background()
	p3exec(t, l.db, `INSERT INTO iga_gov_runtime_broker_role (workspace_id, connector_id, account_id, role_arn, created_by)
		VALUES (?, ?, '111111111111', ?, ?)`, a.g.ws, a.g.conn, a.roleARN, a.g.author)
	now := time.Now().UTC()
	plain := w.roleSession(a.roleARN, a.roleID, "workload", "ASIAC7PLAINSESSION01", now.Add(-2*time.Hour))
	agent := w.roleSession(a.roleARN, a.roleID, "authsec-agent", "ASIAC7AGENTSESSION01", now.Add(-2*time.Hour))
	agent["sessionContext"].(map[string]any)["sourceIdentity"] = awsbroker.BrokerSourceIdentity(a.g.author.String(), "agent-c7")
	w.post(t, c4Rec("c7-si-get-ok", now.Add(-3*time.Minute), "s3.amazonaws.com", "GetObject", agent, nil))
	c, err := l.svc.Contain(ctx, a.g.ws, a.g.author, services.AgentContainRequest{IdentityID: a.identity.String(),
		Level: agentcontain.LevelSourceIdentity, Target: "agent-c7", Reason: "agent misbehaving"})
	if err != nil {
		t.Fatal(err)
	}
	got := l.run(a.g.ws, c.ID)
	if got.State != agentcontain.StateContained || got.ProofState != agentcontain.ProofApplied {
		t.Fatalf("applied: %s %s %s", got.State, got.ProofState, got.StateReason)
	}
	policy := agentcontain.ContainPolicyName(a.roleID, c.ID)
	after := got.ProofCutoffAt.Add(time.Minute)
	w.post(t, c7Denied(c4Rec("c7-si-plain-denied", after, "s3.amazonaws.com", "GetObject", plain, nil), c7DenyMsg(policy)))
	v := l.get(a.g.ws, c.ID)
	if v.ProofState != agentcontain.ProofApplied || !strings.Contains(string(v.Verification), "out_of_scope") {
		t.Fatalf("a refusal of the role without the agent's SourceIdentity proved the stop: %s %s", v.ProofState, v.Verification)
	}
	w.post(t, c7Denied(c4Rec("c7-si-agent-denied", after.Add(time.Minute), "s3.amazonaws.com", "GetObject", agent, nil), c7DenyMsg(policy)))
	if v = l.get(a.g.ws, c.ID); v.ProofState != agentcontain.ProofProven || v.ProofEvidenceIDs[0] != "c7-si-agent-denied" {
		t.Fatalf("the agent's session refused naming the policy proves it: %s %v", v.ProofState, v.ProofEvidenceIDs)
	}
}

/* ------------------------- data events (AS-405) ------------------------- */

// c7DataRec is a DynamoDB data event (eventCategory Data) on the lab table.
func c7DataRec(id string, at time.Time, name string, ident map[string]any) map[string]any {
	return c4Rec(id, at, "dynamodb.amazonaws.com", name, ident, map[string]any{"eventCategory": "Data", "readOnly": true,
		"resources": []map[string]any{{"accountId": c4Account, "type": "AWS::DynamoDB::Table",
			"ARN": "arn:aws:dynamodb:us-east-1:111111111111:table/orders"}}})
}

func c7DataDenied(rec map[string]any, msg string) map[string]any {
	rec["errorCode"], rec["errorMessage"] = "AccessDeniedException", msg
	return rec
}

// AS-405: a refusal delivered as a DATA event counts under the same C7 rule.
// A session's DynamoDB GetItem that succeeded before an older-sessions stop
// and is refused after it naming the stop's policy proves the stop; the same
// refusal not naming the policy leaves it unproven. Before that, the scope is
// observable (its GetItem succeeded), so the job never calls it
// cannot_verify.
func TestC7DataEventRefusalNamingThePolicyProvesTheStop(t *testing.T) {
	w := c7Setup(t, "c7-data-proof")
	l, a, ctx := w.l, w.a, context.Background()
	now := time.Now().UTC()
	sess := w.roleSession(a.roleARN, a.roleID, "orders-fn", "ASIAC7DATASESSION001", now.Add(-2*time.Hour))
	w.post(t, c7DataRec("c7-data-get-ok", now.Add(-3*time.Minute), "GetItem", sess))
	c, err := l.svc.Contain(ctx, a.g.ws, a.g.author, services.AgentContainRequest{IdentityID: a.identity.String(),
		Level: agentcontain.LevelSessionsBefore, Reason: "lambda agent misbehaving"})
	if err != nil {
		t.Fatal(err)
	}
	got := l.run(a.g.ws, c.ID)
	if got.State != agentcontain.StateContained || got.ProofState != agentcontain.ProofApplied {
		t.Fatalf("applied: %s %s %s", got.State, got.ProofState, got.StateReason)
	}
	revoke := agentcontain.RevokePolicyName(a.roleID, c.ID)
	after := got.ProofCutoffAt.Add(time.Minute)
	other := w.roleSession("arn:aws:iam::111111111111:role/someone-else", "AROAC7OTHERROLE000002", "x", "ASIAC7OTHERDATA00001", now)
	// Events after the cutoff were received (another principal's): the
	// scope's record before the stop is complete, and it is observable.
	w.post(t, c4Rec("c7-data-other", after, "s3.amazonaws.com", "ListBuckets", other, nil))
	l.clock = after.Add(time.Minute)
	got = l.runOnly(a.g.ws, c.ID)
	if got.ProofState != agentcontain.ProofApplied || !strings.Contains(string(got.Verification), `"observable": true`) {
		t.Fatalf("a scope whose data event succeeded before is observable, still waiting: %s %s", got.ProofState, got.Verification)
	}
	w.post(t, c7DataDenied(c7DataRec("c7-data-get-unnamed", after.Add(time.Minute), "GetItem", sess),
		"User: x is not authorized to perform: dynamodb:GetItem on resource: arn:aws:dynamodb:us-east-1:111111111111:table/orders with an explicit deny in an identity-based policy"))
	v := l.get(a.g.ws, c.ID)
	if v.ProofState == agentcontain.ProofProven || v.VerifiedAt != nil || !strings.Contains(string(v.Verification), "c7-data-get-unnamed") {
		t.Fatalf("a data-event refusal not naming the policy is evidence, never proof: %s %s", v.ProofState, v.Verification)
	}
	w.post(t, c7DataDenied(c7DataRec("c7-data-get-denied", after.Add(2*time.Minute), "GetItem", sess), c7DenyMsg(revoke)))
	v = l.get(a.g.ws, c.ID)
	if v.ProofState != agentcontain.ProofProven || strings.Join(v.ProofEvidenceIDs, ",") != "c7-data-get-denied,c7-data-get-ok" ||
		v.StopState == nil || v.StopState.Summary != services.StopTextConfirmed+" "+services.StopTextProven {
		t.Fatalf("the data-event refusal naming the policy proves it, citing the earlier data event: %s %v %+v",
			v.ProofState, v.ProofEvidenceIDs, v.StopState)
	}
}

// AS-405: a scope whose activity before the stop AuthSec cannot observe as a
// refusal (its only recorded call was already refused; what it does is data
// events nobody forwards) is cannot_verify with reason
// scope_activity_not_observable once events after the cutoff were received,
// not "inconclusive" when its window ends. The API keeps the effect and the
// proof apart.
func TestC7ScopeWithoutObservableActivityCannotVerify(t *testing.T) {
	w := c7Setup(t, "c7-not-observable")
	l, a, ctx := w.l, w.a, context.Background()
	now := time.Now().UTC()
	sess := w.roleSession(a.roleARN, a.roleID, "orders-fn", "ASIAC7NOTOBSERVED001", now.Add(-2*time.Hour))
	// The one call recorded before the stop was refused already.
	w.post(t, c7Denied(c4Rec("c7-no-list-denied", now.Add(-3*time.Minute), "dynamodb.amazonaws.com", "ListTables", sess, nil), "Access Denied"))
	c, err := l.svc.Contain(ctx, a.g.ws, a.g.author, services.AgentContainRequest{IdentityID: a.identity.String(),
		Level: agentcontain.LevelSessionsBefore, Reason: "lambda agent misbehaving"})
	if err != nil {
		t.Fatal(err)
	}
	got := l.run(a.g.ws, c.ID)
	after := got.ProofCutoffAt.Add(time.Minute)
	// Before events after the cutoff arrive nothing is judged.
	l.clock = after.Add(time.Minute)
	if got = l.runOnly(a.g.ws, c.ID); got.ProofState != agentcontain.ProofApplied {
		t.Fatalf("not judged before the record is complete: %s", got.ProofState)
	}
	other := w.roleSession("arn:aws:iam::111111111111:role/someone-else", "AROAC7OTHERROLE000003", "x", "ASIAC7OTHERNOOBS0001", now)
	w.post(t, c4Rec("c7-no-other", after, "s3.amazonaws.com", "ListBuckets", other, nil))
	got = l.runOnly(a.g.ws, c.ID)
	if got.ProofState != agentcontain.ProofCannotVerify || got.VerifiedAt != nil || got.Effective != nil {
		t.Fatalf("no observable activity: cannot_verify, got %s %s", got.ProofState, got.Verification)
	}
	v := l.get(a.g.ws, c.ID)
	if v.Scope == nil || v.Scope.Result != services.ScopeInconclusive || v.Scope.ReasonCode != agentcontain.ReasonScopeNotObservable {
		t.Fatalf("the scope result stays inconclusive with the reason: %+v", v.Scope)
	}
	st := v.StopState
	if st == nil || !st.Effect.ConfirmedInAWS || st.Proof.ProofState != agentcontain.ProofCannotVerify || st.Proof.ReasonCode == nil ||
		*st.Proof.ReasonCode != agentcontain.ReasonScopeNotObservable || st.Proof.Observability == nil {
		t.Fatalf("stop state: %+v", st)
	}
	want := services.StopTextConfirmed + " " + services.StopTextNotObservable + " " + services.StopTextNotProven
	if st.Summary != want || strings.Contains(strings.ToLower(st.Summary), "proven by activity:") {
		t.Fatalf("summary %q, want %q", st.Summary, want)
	}
	obs := st.Proof.Observability
	if len(obs.Actions) != 1 || obs.Actions[0].EventName != "ListTables" || obs.Actions[0].Why != agentcontain.ActionLastNotSuccess ||
		strings.Join(obs.Needs, ",") != agentcontain.NeedDataEvents+","+agentcontain.NeedManagementCall || obs.Explanation == "" {
		t.Fatalf("names the actions and what would make it verifiable: %+v", obs)
	}
	var n int64
	l.db.Table("iga_gov_event").Where("workspace_id = ? AND event = ? AND payload->>'reason_code' = ?", a.g.ws,
		services.GovEventContainmentUnverifiable, agentcontain.ReasonScopeNotObservable).Count(&n)
	if n != 1 {
		t.Fatalf("one containment.unverifiable event with the reason code: %d", n)
	}
}
