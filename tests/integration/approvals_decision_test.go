package integration

import (
	"context"
	"net/http"
	"testing"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/services"
)

// Each request in the inbox says what the person asking may do with it, by
// the rule the approve route applies, and Overview counts the same answers:
// a request you made, or a fix you planned, waits for someone else.
func TestApprovalsSayWhoMayDecide(t *testing.T) {
	e := agSetup(t)
	a, b := e.gov("ap-decide-a"), e.gov("ap-decide-b")
	for _, u := range []uuid.UUID{a.author, a.approver} {
		e.grant(a, u, "governance:approve")
	}
	change := func(kind, target string, by uuid.UUID) string {
		id := uuid.New()
		p3exec(t, e.db, `INSERT INTO pending_change (id, workspace_id, kind, target_ref, reason, requested_by, expires_at)
			VALUES (?, ?, ?, ?, 'x', ?, now() + interval '7 days')`, id, a.ws, kind, target, by)
		return id.String()
	}
	fix := uuid.New()
	p3exec(t, e.db, `INSERT INTO agent_remediation (id, workspace_id, kind, target_provider, target_kind, target_ref, mode, reason, requested_by)
		VALUES (?, ?, 'remove_grant', 'aws', 'iam_role', 'role-a', 'write', 'x', ?)`, fix, a.ws, a.author)
	target := "agent_remediation:" + fix.String()
	mine := change("agent_gateway.runtime", "agent_gateway:x", a.author)
	theirs := change("agent_gateway.runtime", "agent_gateway:y", a.approver)
	// The author planned this fix; the approver asked for it to be applied.
	planned := change(services.PendingChangeKindRemediation, target, a.approver)
	// Deleting the old key refuses only whoever requested the deletion.
	oldKey := change(services.PendingChangeKindOldKeyDelete, target+":old_key", a.approver)

	decisions := func(user, member uuid.UUID) map[string]map[string]any {
		t.Helper()
		code, body := c4Call(t, e.api, "/approvals", e.api.token(a.ws, user, member, "governance:read"))
		if code != http.StatusOK {
			t.Fatalf("approvals: %d %v", code, body)
		}
		out := map[string]map[string]any{}
		for _, it := range digl(body, "data") {
			d, _ := dig(it, "decision").(map[string]any)
			out[digs(it, "id")] = d
		}
		return out
	}
	author := decisions(a.author, a.authorMember)
	for id, want := range map[string]struct {
		can, yours bool
		code       string
		others     float64
	}{
		mine:    {false, true, "self_approval", 1},
		planned: {false, true, "self_approval", 0},
		theirs:  {true, false, "", 0},
		oldKey:  {true, false, "", 0},
	} {
		d := author[id]
		if d == nil || d["can_approve"] != want.can || d["yours"] != want.yours || d["code"] != want.code || d["other_approvers"] != want.others {
			t.Errorf("request %s: %v, want %+v", id, d, want)
		}
	}
	forYou := func(user, member uuid.UUID) any {
		t.Helper()
		code, body := c4Call(t, e.api, "/overview", e.api.token(a.ws, user, member, "governance:read"))
		if code != http.StatusOK {
			t.Fatalf("overview: %d %v", code, body)
		}
		return dig(body, "data", "approvals", "for_you")
	}
	if v := forYou(a.author, a.authorMember); num(v, "decide") != 2 || num(v, "yours") != 2 || num(v, "others") != 0 || num(v, "no_approver") != 1 {
		t.Errorf("the author's overview: %v", v)
	}
	if v := forYou(a.approver, w5Membership(t, e.db, a.ws, a.approver)); num(v, "decide") != 1 || num(v, "yours") != 3 {
		t.Errorf("the approver's overview: %v", v)
	}
	// The answer is the route's own: the author approving their request is refused with the code shown.
	_, _, err := services.NewPendingChangeService(e.db).Approve(context.Background(), a.ws, uuid.MustParse(mine), a.author)
	if govCode(err) != services.GovCodeSelfApproval {
		t.Errorf("approving your own request: %v", err)
	}
	// Another workspace sees nothing.
	if code, body := c4Call(t, e.api, "/approvals", e.api.token(b.ws, b.author, b.authorMember, "governance:read")); code != http.StatusOK || len(digl(body, "data")) != 0 {
		t.Errorf("B's inbox: %d %v", code, body)
	}
}
