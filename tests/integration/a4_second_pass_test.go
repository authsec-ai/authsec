package integration

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentcontain"
	"github.com/authsec-ai/authsec/services"
)

// SecOps batch 3, a4-console second pass (SPEC-authsec-iga-backend.md §5.4
// items 2 and 7): preview revisions on stops and fixes, and the three-part
// stop state. Workspace B never applies A's revision nor reads A's stop.

func a4GovErr(t *testing.T, err error) *services.GovError {
	t.Helper()
	var ge *services.GovError
	if !errors.As(err, &ge) {
		t.Fatalf("want a GovError, got %v", err)
	}
	return ge
}

// Item 2, stops: the preview carries a revision; a stop with the current
// revision runs; after the impact changed (a second workload on the role)
// or after expiry the stop is 409 preview_stale carrying the new preview and
// its revision, which then works; without a revision a stop runs as today;
// B's preview of A's identity is 404 and A's revision on B's identity is stale.
func TestA4ContainmentPreviewRevision(t *testing.T) {
	t.Setenv("JWT_DEF_SECRET", "a4-int-preview-secret")
	l := newACLab(t)
	a, b := l.tenant("a4-rev-a"), l.tenant("a4-rev-b")
	ctx := context.Background()
	preq := services.AgentContainPreviewRequest{IdentityID: a.identity.String(), WorkloadIDs: []string{a.lambda.String()}}

	p, err := l.svc.Preview(ctx, a.g.ws, preq)
	if err != nil || p.PreviewRevision == nil || p.PreviewExpires == nil || !p.PreviewExpires.After(l.clock) {
		t.Fatalf("preview revision: %v %+v", err, p)
	}
	rev := *p.PreviewRevision
	// B: A's identity is not B's (404); A's revision on B's own identity is stale.
	if _, err := l.svc.Preview(ctx, b.g.ws, preq); govStatus(err) != http.StatusNotFound {
		t.Fatalf("B previewing A's identity: %v", err)
	}
	_, err = l.svc.Contain(ctx, b.g.ws, b.g.author, services.AgentContainRequest{IdentityID: b.identity.String(),
		WorkloadIDs: []string{b.lambda.String()}, Level: agentcontain.LevelWorkload, Reason: "x", PreviewRevision: rev})
	if ge := a4GovErr(t, err); ge.Code != services.GovCodePreviewStale {
		t.Fatalf("A's revision on B: %v", err)
	}
	// The impact changes: a second workload runs as the role.
	second := uuid.New()
	p3exec(t, l.db, `INSERT INTO cloud_workload (id, workspace_id, connector_id, identity_id, runtime_kind, native_id, name, region)
		VALUES (?, ?, ?, ?, 'lambda_function', ?, 'second', 'us-east-1')`, second, a.g.ws, a.g.conn, a.identity, a.fnARN+"-2")
	l.fake.mu.Lock()
	r7 := int32(7)
	l.fake.lambda[a.fnARN+"-2"] = &r7
	l.fake.mu.Unlock()
	_, err = l.svc.Contain(ctx, a.g.ws, a.g.author, services.AgentContainRequest{IdentityID: a.identity.String(),
		WorkloadIDs: []string{a.lambda.String()}, Level: agentcontain.LevelIdentity, Reason: "compromised", PreviewRevision: rev})
	ge := a4GovErr(t, err)
	np, _ := ge.Detail["preview"].(*services.ContainmentPreview)
	if ge.Status != http.StatusConflict || ge.Code != services.GovCodePreviewStale || ge.Detail["reason"] != services.PreviewChanged ||
		np == nil || np.PreviewRevision == nil || *np.PreviewRevision == rev || len(np.Workloads) != 2 {
		t.Fatalf("stale after the impact changed: %+v", ge)
	}
	var n int64
	l.db.Table("agent_containment").Where("workspace_id = ?", a.g.ws).Count(&n)
	if n != 0 {
		t.Fatal("a stale stop recorded a containment")
	}
	// Expired: the new revision, 16 minutes later.
	l.clock = l.clock.Add(services.PreviewRevisionTTL + time.Minute)
	_, err = l.svc.Contain(ctx, a.g.ws, a.g.author, services.AgentContainRequest{IdentityID: a.identity.String(),
		WorkloadIDs: []string{a.lambda.String()}, Level: agentcontain.LevelIdentity, Reason: "compromised", PreviewRevision: *np.PreviewRevision})
	if ge := a4GovErr(t, err); ge.Code != services.GovCodePreviewStale || ge.Detail["reason"] != services.PreviewExpired {
		t.Fatalf("expired: %+v", ge)
	}
	// A fresh preview's revision works.
	p, err = l.svc.Preview(ctx, a.g.ws, preq)
	if err != nil {
		t.Fatal(err)
	}
	c, err := l.svc.Contain(ctx, a.g.ws, a.g.author, services.AgentContainRequest{IdentityID: a.identity.String(),
		WorkloadIDs: []string{a.lambda.String()}, Level: agentcontain.LevelIdentity, Reason: "compromised", PreviewRevision: *p.PreviewRevision})
	if err != nil {
		t.Fatalf("current revision: %v", err)
	}
	// A malformed revision is 400; none at all runs as today (B's own stop).
	if _, err := l.svc.Contain(ctx, b.g.ws, b.g.author, services.AgentContainRequest{IdentityID: b.identity.String(),
		Level: agentcontain.LevelIdentity, Reason: "x", PreviewRevision: "garbage"}); govStatus(err) != http.StatusBadRequest {
		t.Fatalf("malformed revision: %v", err)
	}
	if _, err := l.svc.Contain(ctx, b.g.ws, b.g.author, services.AgentContainRequest{IdentityID: b.identity.String(),
		Level: agentcontain.LevelIdentity, Reason: "no revision"}); err != nil {
		t.Fatalf("without a revision: %v", err)
	}
	_ = c
}

// Item 7: the stop's three parts, each with its own status, in the list
// and the detail; the approval is the newest release request's; B sees
// neither A's stop nor its state.
func TestA4StopStateThreeParts(t *testing.T) {
	l := newACLab(t)
	a, b := l.tenant("a4-stop-a"), l.tenant("a4-stop-b")
	ctx := context.Background()
	c, err := l.svc.Contain(ctx, a.g.ws, a.g.author, services.AgentContainRequest{IdentityID: a.identity.String(),
		Level: agentcontain.LevelIdentity, Reason: "compromised"})
	if err != nil {
		t.Fatal(err)
	}
	if c.StopState == nil || c.StopState.Effect.Status != services.StopEffectRequested || c.StopState.Approval.Status != services.StopApprovalNone ||
		!c.StopState.Proof.Scoped || c.StopState.Proof.Status != services.ScopeRequested {
		t.Fatalf("new stop: %+v", c.StopState)
	}
	l.run(a.g.ws, c.ID)
	v := l.get(a.g.ws, c.ID)
	st := v.StopState
	if st.Effect.Status != services.StopEffectApplied || st.Effect.At == nil || st.Proof.Status != services.ScopeApplied ||
		st.Proof.Operation == nil || *st.Proof.Operation != services.StopOpDenyIdentity || st.Proof.Rule == nil ||
		!strings.Contains(*st.Proof.Rule, "names the stop's own policy") {
		t.Fatalf("applied stop: %+v", st)
	}
	// A second approver: the release waits; effect stays applied, approval pending.
	p3exec(t, l.db, `INSERT INTO role_permissions (role_id, permission_id)
		SELECT m.role_id, p.id FROM workspace_memberships m, permissions p
		 WHERE m.workspace_id = ? AND m.user_id = ? AND p.workspace_id IS NULL AND p.resource = 'governance' AND p.action = 'approve'
		ON CONFLICT DO NOTHING`, a.g.ws, a.g.approver)
	out, err := l.svc.Release(ctx, a.g.ws, a.g.author, c.ID, services.AgentContainReleaseRequest{Reason: "done"})
	if err != nil || out.Applied {
		t.Fatalf("release waits: %v %+v", err, out)
	}
	v = l.get(a.g.ws, c.ID)
	if v.StopState.Approval.Status != "pending" || v.StopState.Approval.ReleaseRequestID == nil ||
		*v.StopState.Approval.ReleaseRequestID != out.Request.ID || v.StopState.Effect.Status != services.StopEffectApplied {
		t.Fatalf("pending release: %+v", v.StopState)
	}
	list, err := l.svc.List(ctx, a.g.ws, "", 0)
	if err != nil || len(list) != 1 || list[0].StopState == nil || list[0].StopState.Approval.Status != "pending" {
		t.Fatalf("list: %v %+v", err, list)
	}
	// B: no stop, and A's is 404.
	if bl, err := l.svc.List(ctx, b.g.ws, "", 0); err != nil || len(bl) != 0 {
		t.Fatalf("B's list: %v %d", err, len(bl))
	}
	if _, err := l.svc.Get(ctx, b.g.ws, c.ID); govStatus(err) != http.StatusNotFound {
		t.Fatalf("B reading A's stop: %v", err)
	}
}

// Item 2, fixes: a write-mode draft carries a revision; apply with it runs;
// apply with an expired one or one of another remediation is 409
// preview_stale with the remediation and its new revision; without one it
// runs as today; B cannot use A's revision (404 on A's remediation, stale
// on B's own).
func TestA4RemediationPreviewRevision(t *testing.T) {
	t.Setenv("JWT_DEF_SECRET", "a4-int-preview-secret")
	db := igaDB(t)
	w := remSeed(t, db, "a4rev", true)
	b := remSeed(t, db, "a4revb", true)
	// The fake AWS account is process-wide: A's is installed for A's
	// create, B's for B's; the applies below write nothing to AWS (a second
	// person is asked).
	remInstall(t, db, w.fake, nil)
	setup := func(x *remWorld) string {
		pol := x.fake.PolicyARN("/", "S3Wide")
		x.fake.AddPolicy(pol, remS3Doc, nil)
		r := x.fake.AddRole(strings.TrimPrefix(x.roleARN, "arn:aws:iam::"+x.account+":role/"), nil)
		r.Attached = []string{pol}
		return pol
	}
	pol, polB := setup(w), setup(b)
	api := newRemAPI(t, db)
	create := func(x *remWorld, p string) map[string]any {
		t.Helper()
		code, body := api.as(x.ws, x.requester, x.requesterM).do("POST", "/remediations", map[string]any{"kind": "remove_grant", "reason": "x",
			"target": map[string]any{"ref": x.roleARN, "detail": map[string]any{"policy_arn": p}}})
		if code != 200 {
			t.Fatalf("create: %d %v", code, body)
		}
		return remData(body)
	}
	rem := create(w, pol)
	id, rev := rem["id"].(string), rem["preview_revision"]
	if rev == nil || rem["preview_expires_at"] == nil {
		t.Fatalf("a write-mode draft has a revision: %v", rem)
	}
	_, body := api.as(w.ws, w.requester, w.requesterM).do("GET", "/remediations/"+id, nil)
	if remData(body)["preview_revision"] == nil {
		t.Fatal("GET carries the revision")
	}
	remInstall(t, db, b.fake, nil)
	remB := create(b, polB)
	// B: A's remediation is 404 whatever the revision; A's revision on B's own is stale.
	if code, _ := api.as(b.ws, b.requester, b.requesterM).do("POST", "/remediations/"+id+"/apply", map[string]any{"preview_revision": rev}); code != 404 {
		t.Fatalf("B applying A's: %d", code)
	}
	code, body := api.as(b.ws, b.requester, b.requesterM).do("POST", "/remediations/"+remB["id"].(string)+"/apply", map[string]any{"preview_revision": rev})
	if code != 409 || remErrCode(body) != services.GovCodePreviewStale {
		t.Fatalf("A's revision on B's remediation: %d %v", code, body)
	}
	// A malformed revision: 400.
	if code, body := api.as(w.ws, w.requester, w.requesterM).do("POST", "/remediations/"+id+"/apply", map[string]any{"preview_revision": "nope"}); code != 400 {
		t.Fatalf("malformed: %d %v", code, body)
	}
	// The current revision: apply proceeds (a second person is asked).
	code, body = api.as(w.ws, w.requester, w.requesterM).do("POST", "/remediations/"+id+"/apply", map[string]any{"preview_revision": rev, "reason": "go"})
	if code != 200 || remData(body)["pending_change"] == nil || body["pending_change_id"] == nil {
		t.Fatalf("apply with the current revision: %d %v", code, body)
	}
	// Now awaiting approval: its old revision is stale, and the remediation
	// in the 409 has no new revision (no longer a draft).
	code, body = api.as(w.ws, w.requester, w.requesterM).do("POST", "/remediations/"+id+"/apply", map[string]any{"preview_revision": rev})
	if code != 409 || remErrCode(body) != services.GovCodePreviewStale {
		t.Fatalf("after apply: %d %v", code, body)
	}
	// B's own, without a revision: the new console must send one (N4,
	// 400 preview_revision_required); today's console is not asked for one.
	if code, body := api.as(b.ws, b.requester, b.requesterM).do("POST", "/remediations/"+remB["id"].(string)+"/apply", nil); code != 400 ||
		remErrCode(body) != "preview_revision_required" {
		t.Fatalf("B without a revision (new console): %d %v", code, body)
	}
	api.legacy = true
	defer func() { api.legacy = false }()
	// (today's console is told a second person is needed, SecOps L1: 409
	// second_person_required, never preview_revision_required).
	if code, body := api.as(b.ws, b.requester, b.requesterM).do("POST", "/remediations/"+remB["id"].(string)+"/apply", nil); code != 409 ||
		remErrCode(body) != "second_person_required" {
		t.Fatalf("B without a revision (today's console): %d %v", code, body)
	}
}
