package integration

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/services"
)

// A declared policy: set at once, loosened or ended by two people, and an
// operation outside it alerts for its identity and workspace alone.
func TestDeclaredPolicy(t *testing.T) {
	db := igaDB(t)
	a, b := liveSeed(t, db, "dp-a"), liveSeed(t, db, "dp-b")
	agentruntime.ResetSinks()
	t.Cleanup(agentruntime.ResetSinks)
	agentruntime.SetResolver(services.NewAgentRuntimeResolver(db))
	agentruntime.RegisterSink(services.NewAgentAlertSink(db))
	api := p3NewOwnersAPI(t, db)
	arGrantApprove(t, db, a.g.ws, a.g.author)
	arGrantApprove(t, db, a.g.ws, a.g.approver)
	author := api.token(a.g.ws, a.g.author, a.g.authorMember, arAll)
	approver := api.token(a.g.ws, a.g.approver, a.g.membershipOf(a.g.approver), arAll)
	other := api.token(b.g.ws, b.g.author, b.g.authorMember, arAll)
	path := "/declared-policies/" + a.role.String()
	put := func(tok string, allow ...string) (int, map[string]any) {
		t.Helper()
		return arCall(t, api, http.MethodPut, path, tok, map[string]any{"allow": allow, "reason": "what it is for"})
	}
	active := func() (out string) {
		t.Helper()
		if err := db.Raw(`SELECT COALESCE((SELECT allow::text FROM agent_declared_policy WHERE workspace_id = ? AND identity_id = ? AND state = 'active'), '')`,
			a.g.ws, a.role).Scan(&out).Error; err != nil {
			t.Fatal(err)
		}
		return out
	}
	approve := func(tok, id string) (int, map[string]any) {
		t.Helper()
		return pcCall(t, api, http.MethodPost, "/pending-changes/"+id+"/approve", tok, nil)
	}

	applied := func(out map[string]any) string {
		data, _ := out["data"].(map[string]any)
		return fmt.Sprint(data["applied"])
	}

	for name, allow := range map[string][]string{"nothing": {}, "a bare star": {"*"}, "a line break": {"s3:get\x01"}, "an empty entry": {"s3:*", " "}} {
		if code, out := put(author, allow...); code != http.StatusBadRequest {
			t.Errorf("%s: %d %v", name, code, out)
		}
	}
	if code, _ := put(other, "s3:*"); code != http.StatusNotFound {
		t.Errorf("another workspace set it: %d", code)
	}
	if code, _ := arCall(t, api, http.MethodPost, path+"/end", author, map[string]any{"reason": "x"}); code != http.StatusNotFound {
		t.Errorf("ending none: %d", code)
	}
	if code, out := put(author, "dynamodb:*", "S3:Get*", "s3:get*"); code != http.StatusOK || applied(out) != "true" || active() != `["dynamodb:*", "s3:get*"]` {
		t.Fatalf("first policy: %d %v, in force %s", code, out, active())
	}

	now := time.Now().UTC()
	send := func(w *liveWorld, id, src, name string, at time.Time) {
		t.Helper()
		if err := agentruntime.Dispatch(context.Background(), w.g.ws, w.g.conn, []agentruntime.Event{w.event(id, src, name, at)}); err != nil {
			t.Fatal(err)
		}
	}
	alerts := func(ws uuid.UUID) (out []string) {
		t.Helper()
		if err := db.Raw(`SELECT title FROM agent_alert WHERE workspace_id = ? AND detection = 'R-OUTSIDE-POLICY'`, ws).Scan(&out).Error; err != nil {
			t.Fatal(err)
		}
		return out
	}
	send(a, "dp-1", "dynamodb.amazonaws.com", "DeleteTable", now.Add(time.Second))
	send(a, "dp-2", "sqs.amazonaws.com", "DeleteQueue", now.Add(-time.Hour)) // before it was declared
	send(b, "dp-3", "sqs.amazonaws.com", "DeleteQueue", now.Add(time.Second))
	if got := alerts(a.g.ws); len(got) != 0 {
		t.Errorf("allowed or earlier calls: %v", got)
	}
	send(a, "dp-4", "sqs.amazonaws.com", "DeleteQueue", now.Add(time.Second))
	send(a, "dp-4", "sqs.amazonaws.com", "DeleteQueue", now.Add(time.Second)) // delivered twice
	if got := alerts(a.g.ws); len(got) != 1 || !strings.Contains(got[0], "which its declared policy does not list") {
		t.Errorf("outside the policy: %v", got)
	}
	if got := alerts(b.g.ws); len(got) != 0 {
		t.Errorf("an identity with no policy: %v", got)
	}

	// Less is at once; more waits, and the requester can't approve.
	if code, out := put(author, "dynamodb:Get*", "s3:get*"); code != http.StatusOK || applied(out) != "true" {
		t.Fatalf("narrower: %d %v", code, out)
	}
	narrow := active()
	// A call is judged by the policy of its own time, however late it arrives.
	calls := func() (n int) {
		t.Helper()
		if err := db.Raw(`SELECT COALESCE(sum(event_count), 0) FROM agent_alert WHERE workspace_id = ? AND detection = 'R-OUTSIDE-POLICY'`, a.g.ws).Scan(&n).Error; err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := calls()
	send(a, "dp-5", "dynamodb.amazonaws.com", "DeleteTable", now)
	if got := calls(); got != before {
		t.Errorf("a late call its policy allowed: %d alerted calls, want %d", got, before)
	}
	send(a, "dp-6", "sqs.amazonaws.com", "PurgeQueue", now)
	if got := calls(); got != before+1 {
		t.Errorf("a late call its policy did not allow: %d alerted calls, want %d", got, before+1)
	}
	code, out := put(author, "dynamodb:*", "s3:get*")
	wider := digs(out, "data", "pending_change", "id")
	if code != http.StatusOK || applied(out) != "false" || digs(out, "pending_change_id") != wider || active() != narrow {
		t.Fatalf("wider: %d %v, in force %s", code, out, active())
	}
	if code, _ := put(author, "*:*", "sqs:*"); code == http.StatusOK {
		t.Error("a second request on the same policy")
	}
	if code, _ := approve(author, wider); code != http.StatusForbidden || active() != narrow {
		t.Errorf("the requester approved: %d", code)
	}
	if code, out := approve(approver, wider); code != http.StatusOK || active() != `["dynamodb:*", "s3:get*"]` {
		t.Fatalf("approve: %d %v, in force %s", code, out, active())
	}
	// A request the policy has moved on from is refused.
	_, out = arCall(t, api, http.MethodPost, path+"/end", author, map[string]any{"reason": "retired"})
	end := digs(out, "data", "pending_change", "id")
	if end == "" || active() == "" {
		t.Fatalf("end: %v, in force %q", out, active())
	}
	if code, out := put(author, "s3:get*"); code != http.StatusOK || applied(out) != "true" {
		t.Fatalf("narrower while an end waits: %d %v", code, out)
	}
	if code, _ := approve(approver, end); code != http.StatusConflict || active() != `["s3:get*"]` {
		t.Errorf("a stale end: %d, in force %s", code, active())
	}
	if code, out := arCall(t, api, http.MethodGet, "/declared-policies?state=active&identity_id="+a.role.String(), author, nil); code != http.StatusOK || len(digl(out, "data")) != 1 {
		t.Errorf("list: %d %v", code, out)
	}
	if code, out := arCall(t, api, http.MethodGet, "/declared-policies", other, nil); code != http.StatusOK || len(digl(out, "data")) != 0 {
		t.Errorf("another workspace lists: %d %v", code, out)
	}

	// Silencing its alerts takes two people, as ending it does, even where one
	// person may silence others alone.
	arGrantApprove(t, db, b.g.ws, b.g.author)
	for rule, want := range map[string]string{"R-OUTSIDE-POLICY": "proposed", "D5": "active"} {
		_, out := arCall(t, api, http.MethodPost, "/suppressions", other, map[string]any{"identity_id": b.role, "detection": rule, "reason": "noisy"})
		if got := digs(out, "data", "suppression", "state"); got != want {
			t.Errorf("one person silences %s: %q, want %q (%v)", rule, got, want, out)
		}
	}
}
