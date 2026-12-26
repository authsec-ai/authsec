package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/services"
)

// PR #114 review fix L4: the case close rule (the reviewer's §1.6). Close
// resolves the case's alerts with its outcome and withdraws its asks (with a
// withdrawal notice to those an ask reached), refuses while approvals or
// fixes of the case are pending (409 case_has_pending) or the caller's
// revision is stale (409 case_changed), answers the alert and ask ids it
// changed and what the case leaves behind, and never crosses workspaces.

// l4Call is arCall with request headers, returning the response headers.
func l4Call(t *testing.T, api *p3OwnersAPI, method, path, tok string, body any, hdr map[string]string) (int, map[string]any, http.Header) {
	t.Helper()
	var rd io.Reader = http.NoBody
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, "/api/iga/v1/agent-runtime"+path, rd)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	api.eng.ServeHTTP(w, req)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out, w.Header()
}

func l4Revision(t *testing.T, db *gorm.DB, caseID uuid.UUID) int64 {
	t.Helper()
	var rev int64
	if err := db.Raw(`SELECT revision FROM agent_case WHERE id = ?`, caseID).Scan(&rev).Error; err != nil {
		t.Fatal(err)
	}
	return rev
}

func l4AlertState(t *testing.T, db *gorm.DB, id uuid.UUID) (state, outcome string) {
	t.Helper()
	var row struct {
		State   string
		Outcome *string
	}
	db.Raw(`SELECT state, outcome FROM agent_alert WHERE id = ?`, id).Scan(&row)
	if row.Outcome != nil {
		outcome = *row.Outcome
	}
	return row.State, outcome
}

func l4CaseState(t *testing.T, db *gorm.DB, id uuid.UUID) string {
	t.Helper()
	var s string
	db.Raw(`SELECT state FROM agent_case WHERE id = ?`, id).Scan(&s)
	return s
}

func l4IDs(v []any) []string {
	out := make([]string, 0, len(v))
	for _, x := range v {
		s, _ := x.(string)
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func l4Sorted(ids ...uuid.UUID) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, id.String())
	}
	sort.Strings(out)
	return out
}

func l4Equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// l4Case opens a case of three alerts of one identity in g's workspace.
func l4Case(t *testing.T, db *gorm.DB, g *p3Gov) (caseID uuid.UUID, alerts []uuid.UUID) {
	t.Helper()
	t0 := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second)
	x := uuid.New()
	for _, det := range []string{"D1", "D2", "D3"} {
		alerts = append(alerts, acAlert(t, db, g.ws, g.conn, x, nil, det, "high", t0, t0))
	}
	acCluster(t, db, g.ws, t0)
	caseID = acCaseOf(t, db, g.ws, alerts[0])
	if caseID == uuid.Nil || acCaseOf(t, db, g.ws, alerts[2]) != caseID {
		t.Fatal("alerts not clustered into one case")
	}
	return caseID, alerts
}

// l4Ask raises an ask about the case; when the ask machinery cannot route it
// here it is inserted as a plain open ask of the case.
func l4Ask(t *testing.T, db *gorm.DB, ws, caseID uuid.UUID) uuid.UUID {
	t.Helper()
	id, err := services.CreateAsk(context.Background(), db, ws, services.AskInput{AboutKind: "case", AboutID: caseID.String(),
		Question: "Was this the CI job?", Choices: []services.AskChoice{{ID: "yes", Label: "Yes"}, {ID: "no", Label: "No"}}, Tier: 1})
	if err == nil {
		return id
	}
	t.Logf("CreateAsk: %v; inserting the ask", err)
	id = uuid.New()
	p3exec(t, db, `INSERT INTO agent_ask (id, workspace_id, about_kind, about_id, case_id, question, choices, severity, due_at, due_source, hours_per_step)
		VALUES (?, ?, 'case', ?, ?, 'Was this the CI job?', '[{"id":"yes","label":"Yes"},{"id":"no","label":"No"}]'::jsonb, 'high',
		        now() + interval '4 hours', 'policy', 4)`, id, ws, caseID.String(), caseID)
	return id
}

func TestL4CaseCloseResolvesAlertsWithdrawsAsksAndIsolation(t *testing.T) {
	db := igaDB(t)
	if ok, reason := services.AgentCasesStatus(db); !ok {
		t.Skipf("case schema not present: %s", reason)
	}
	a := p3NewGov(t, db, "l4-close-a")
	b := p3NewGov(t, db, "l4-close-b")
	p3Audit(t, db, a.ws, b.ws)
	api := p3NewOwnersAPI(t, db)
	all := "governance:read governance:enforce"
	tokA := api.token(a.ws, a.author, a.authorMember, all)
	tokB := api.token(b.ws, b.author, b.authorMember, all)
	ctx := context.Background()

	caseA, al := l4Case(t, db, a)
	cA := caseA.String()
	// al[1] acknowledged, al[2] already resolved by hand: only al[0] and al[1]
	// are the close's.
	alerts := services.NewAgentAlertService(db)
	if _, err := alerts.Acknowledge(ctx, a.ws, al[1], a.author, "looking"); err != nil {
		t.Fatal(err)
	}
	if _, err := alerts.Resolve(ctx, a.ws, al[2], a.author, "benign", "the deploy role"); err != nil {
		t.Fatal(err)
	}
	ask := l4Ask(t, db, a.ws, caseA)
	// The ask's e-mail reached the author: the withdrawal goes there too. A
	// notice still pending reached nobody and gets no withdrawal.
	p3exec(t, db, `INSERT INTO iga_gov_notification (workspace_id, subject_kind, subject_id, channel, recipient, state, sent_at)
		VALUES (?, 'agent_ask', ?, 'email', ?, 'sent', now())
		ON CONFLICT (workspace_id, subject_kind, subject_id, channel, recipient) DO UPDATE SET state = 'sent', sent_at = now()`,
		a.ws, ask, services.GovUserRecipient(a.author))
	p3exec(t, db, `INSERT INTO iga_gov_notification (workspace_id, subject_kind, subject_id, channel, recipient, state)
		VALUES (?, 'agent_ask', ?, 'email', ?, 'pending')
		ON CONFLICT (workspace_id, subject_kind, subject_id, channel, recipient) DO UPDATE SET state = 'pending', sent_at = NULL`,
		a.ws, ask, services.GovUserRecipient(a.approver))

	caseB, bl := l4Case(t, db, b)

	// The detail carries the revision (and ETag) and the impact.
	code, body, h := l4Call(t, api, http.MethodGet, "/cases/"+cA, tokA, nil, nil)
	rev := num(body, "data", "revision")
	if code != http.StatusOK || rev < 1 || h.Get("ETag") != `"`+strconv.FormatInt(rev, 10)+`"` {
		t.Fatalf("detail: %d rev %d etag %q", code, rev, h.Get("ETag"))
	}
	if dig(body, "data", "impact") == nil || dig(body, "data", "impact", "controls", "available") != true ||
		dig(body, "data", "impact", "activity", "available") != true || dig(body, "data", "impact", "reach", "subjects") == nil {
		t.Fatalf("impact: %v", dig(body, "data", "impact"))
	}
	if rev != l4Revision(t, db, caseA) {
		t.Fatalf("revision %d, row %d", rev, l4Revision(t, db, caseA))
	}

	// A note moves the revision on; a close based on the old one is refused
	// and changes nothing.
	code, body, _ = l4Call(t, api, http.MethodPost, "/cases/"+cA+"/notes", tokA, map[string]any{"body": "triage"},
		map[string]string{"If-Match": `"` + strconv.FormatInt(rev, 10) + `"`})
	if code != http.StatusCreated {
		t.Fatalf("note at the current revision: %d %v", code, body)
	}
	cur := l4Revision(t, db, caseA)
	if cur <= rev {
		t.Fatalf("a note did not move the revision: %d -> %d", rev, cur)
	}
	code, body, _ = l4Call(t, api, http.MethodPost, "/cases/"+cA+"/close", tokA, map[string]any{"outcome": "true_positive"},
		map[string]string{"If-Match": `"` + strconv.FormatInt(rev, 10) + `"`})
	if code != http.StatusConflict || digs(body, "error", "code") != "case_changed" || num(body, "error", "detail", "revision") != cur {
		t.Fatalf("stale close: %d %v", code, body)
	}
	// The body's revision is the same check.
	code, body, _ = l4Call(t, api, http.MethodPost, "/cases/"+cA+"/assign", tokA, map[string]any{"assignee_user_id": a.author, "revision": rev}, nil)
	if code != http.StatusConflict || digs(body, "error", "code") != "case_changed" {
		t.Fatalf("stale assign: %d %v", code, body)
	}
	for _, bad := range []map[string]string{{"If-Match": `"abc"`}, {"If-Match": `"0"`}} {
		if code, body, _ := l4Call(t, api, http.MethodPost, "/cases/"+cA+"/close", tokA, map[string]any{"outcome": "true_positive"}, bad); code != http.StatusBadRequest {
			t.Fatalf("malformed If-Match %v: %d %v", bad, code, body)
		}
	}
	if code, body, _ := l4Call(t, api, http.MethodPost, "/cases/"+cA+"/close", tokA, map[string]any{"outcome": "true_positive", "revision": cur + 5},
		map[string]string{"If-Match": `"` + strconv.FormatInt(cur, 10) + `"`}); code != http.StatusBadRequest {
		t.Fatalf("If-Match and body disagree: %d %v", code, body)
	}
	if st, _ := l4AlertState(t, db, al[0]); st != "open" || l4CaseState(t, db, caseA) != "open" {
		t.Fatalf("a refused close changed something: alert %s case %s", st, l4CaseState(t, db, caseA))
	}

	// Workspace B: A's case is 404 for every close, with or without a
	// revision (never 409, which would confirm it).
	for _, hdr := range []map[string]string{nil, {"If-Match": `"1"`}, {"If-Match": `"` + strconv.FormatInt(cur, 10) + `"`}} {
		if code, _, _ := l4Call(t, api, http.MethodPost, "/cases/"+cA+"/close", tokB, map[string]any{"outcome": "benign"}, hdr); code != http.StatusNotFound {
			t.Fatalf("B closes A's case (%v): %d", hdr, code)
		}
	}

	// The close: current revision, an Idempotency-Key.
	key := map[string]string{"If-Match": `"` + strconv.FormatInt(cur, 10) + `"`, "Idempotency-Key": "l4-close-" + uuid.NewString()}
	code, body, h = l4Call(t, api, http.MethodPost, "/cases/"+cA+"/close", tokA, map[string]any{"outcome": "true_positive", "reason": "the leaked key"}, key)
	if code != http.StatusOK || digs(body, "data", "state") != "closed" || digs(body, "data", "outcome") != "true_positive" {
		t.Fatalf("close: %d %v", code, body)
	}
	if got, want := l4IDs(digl(body, "changed", "alert_ids")), l4Sorted(al[0], al[1]); !l4Equal(got, want) {
		t.Fatalf("changed alerts %v, want %v", got, want)
	}
	if got, want := l4IDs(digl(body, "changed", "ask_ids")), l4Sorted(ask); !l4Equal(got, want) {
		t.Fatalf("changed asks %v, want %v", got, want)
	}
	if digs(body, "changed", "alert_outcome") != "true_positive" || dig(body, "impact") == nil {
		t.Fatalf("close answer: %v", body)
	}
	if num(body, "data", "revision") <= cur || h.Get("ETag") == "" {
		t.Fatalf("revision after close: %d (was %d), etag %q", num(body, "data", "revision"), cur, h.Get("ETag"))
	}
	for _, id := range al[:2] {
		if st, oc := l4AlertState(t, db, id); st != "resolved" || oc != "true_positive" {
			t.Fatalf("alert %s after close: %s %s", id, st, oc)
		}
	}
	if st, oc := l4AlertState(t, db, al[2]); st != "resolved" || oc != "benign" {
		t.Fatalf("the hand-resolved alert was touched: %s %s", st, oc)
	}
	var askState string
	db.Raw(`SELECT state FROM agent_ask WHERE id = ?`, ask).Scan(&askState)
	if askState != "withdrawn" {
		t.Fatalf("ask after close: %s", askState)
	}
	var notices []struct{ Channel, Recipient string }
	db.Raw(`SELECT channel, recipient FROM iga_gov_notification WHERE workspace_id = ? AND subject_kind = 'agent_ask_withdrawn' AND subject_id = ?`,
		a.ws, ask).Scan(&notices)
	if len(notices) != 1 || notices[0].Channel != "email" || notices[0].Recipient != services.GovUserRecipient(a.author) {
		t.Fatalf("withdrawal notices: %+v", notices)
	}
	// The case log and the audit row name what changed.
	var logged int
	db.Raw(`SELECT count(*) FROM iga_gov_event WHERE workspace_id = ? AND event = 'case.closed' AND payload->>'case_id' = ?
	          AND payload->'alert_ids' @> jsonb_build_array(?::text) AND payload->'ask_ids' @> jsonb_build_array(?::text)`, a.ws, cA, al[0].String(), ask.String()).Scan(&logged)
	if logged != 1 {
		t.Fatalf("case.closed events naming the changes: %d", logged)
	}
	var audited int
	db.Raw(`SELECT count(*) FROM audit_events WHERE workspace_id = ? AND action = 'agent_case.close' AND resource_id = ?
	          AND new_values::text LIKE ? AND new_values::text LIKE ?`, a.ws.String(), cA, "%"+al[1].String()+"%", "%"+ask.String()+"%").Scan(&audited)
	if audited != 1 {
		t.Fatalf("audit rows of the close: %d", audited)
	}
	var resolvedVia int
	db.Raw(`SELECT count(*) FROM iga_gov_event WHERE workspace_id = ? AND event = 'agent_alert.resolved' AND payload->>'case_id' = ?
	          AND payload->>'via' = 'case_close'`, a.ws, cA).Scan(&resolvedVia)
	if resolvedVia != 2 {
		t.Fatalf("alert resolutions logged with their case: %d", resolvedVia)
	}

	// The same key replays the first answer; a plain repeat is case_closed.
	code2, body2, h2 := l4Call(t, api, http.MethodPost, "/cases/"+cA+"/close", tokA, map[string]any{"outcome": "true_positive", "reason": "the leaked key"}, key)
	if code2 != http.StatusOK || h2.Get("Idempotency-Replayed") != "true" ||
		!l4Equal(l4IDs(digl(body2, "changed", "alert_ids")), l4Sorted(al[0], al[1])) {
		t.Fatalf("replay: %d %q %v", code2, h2.Get("Idempotency-Replayed"), body2)
	}
	if code, body, _ := l4Call(t, api, http.MethodPost, "/cases/"+cA+"/close", tokA, map[string]any{"outcome": "true_positive"}, nil); code != http.StatusConflict ||
		digs(body, "error", "code") != "case_closed" {
		t.Fatalf("closing again: %d %v", code, body)
	}

	// Reopen leaves the alerts resolved and the ask withdrawn (L4-5).
	before := l4Revision(t, db, caseA)
	if code, body, _ := l4Call(t, api, http.MethodPost, "/cases/"+cA+"/reopen", tokA, map[string]any{"reason": "more activity"}, nil); code != http.StatusOK ||
		digs(body, "data", "state") != "open" || num(body, "data", "revision") <= before {
		t.Fatalf("reopen: %d %v", code, body)
	}
	if st, _ := l4AlertState(t, db, al[0]); st != "resolved" {
		t.Fatalf("reopen un-resolved an alert: %s", st)
	}

	// B's case and alerts were never touched; B closes its own case without
	// a revision (today's console) and gets its own changes only.
	if st, _ := l4AlertState(t, db, bl[0]); st != "open" || l4CaseState(t, db, caseB) != "open" {
		t.Fatalf("B's case touched by A's close: %s %s", st, l4CaseState(t, db, caseB))
	}
	code, body, _ = l4Call(t, api, http.MethodPost, "/cases/"+caseB.String()+"/close", tokB, map[string]any{"outcome": "false_positive"}, nil)
	if code != http.StatusOK || !l4Equal(l4IDs(digl(body, "changed", "alert_ids")), l4Sorted(bl...)) ||
		len(digl(body, "changed", "ask_ids")) != 0 || digs(body, "changed", "alert_outcome") != "false_positive" {
		t.Fatalf("B's close: %d %v", code, body)
	}
	// Without an outcome close is still refused (L4-2) and changes nothing.
	caseA2, al2 := l4Case(t, db, a)
	if code, _, _ := l4Call(t, api, http.MethodPost, "/cases/"+caseA2.String()+"/close", tokA, map[string]any{"reason": "done"}, nil); code != http.StatusBadRequest {
		t.Fatalf("close without an outcome: %d", code)
	}
	if st, _ := l4AlertState(t, db, al2[0]); st != "open" {
		t.Fatalf("a refused close resolved an alert: %s", st)
	}
}

// l4Containment inserts a stop of g's workspace started from caseID.
func l4Containment(t *testing.T, db *gorm.DB, g *p3Gov, caseID uuid.UUID) uuid.UUID {
	t.Helper()
	id := uuid.New()
	p3exec(t, db, `INSERT INTO agent_containment (id, workspace_id, connector_id, identity_id, identity_kind, identity_arn, unique_id,
		level, state, reason, created_by, contained_at, proof_state, target, origin_case_id)
		VALUES (?, ?, ?, ?, 'iam_role', 'arn:aws:iam::111111111111:role/l4', 'AROAL4', 'identity', 'contained', 'l4 stop', ?, now(), 'applied', ?, ?)`,
		id, g.ws, g.conn, uuid.New(), g.author, "l4/"+id.String()[:8], caseID)
	return id
}

func l4Remediation(t *testing.T, db *gorm.DB, g *p3Gov, caseID uuid.UUID, state string) uuid.UUID {
	t.Helper()
	id := uuid.New()
	p3exec(t, db, `INSERT INTO agent_remediation (id, workspace_id, kind, target_provider, target_kind, target_ref, mode, reason, requested_by, case_id, state)
		VALUES (?, ?, 'rotate_iam_key', 'aws', 'iam_access_key', ?, 'write', 'leaked key', ?, ?, ?)`,
		id, g.ws, "AKIAL4"+id.String()[:8], g.author, caseID, state)
	return id
}

func l4Pending(t *testing.T, body map[string]any) map[string]bool {
	t.Helper()
	kinds := map[string]bool{}
	for i := range digl(body, "error", "detail", "pending") {
		kinds[digs(body, "error", "detail", "pending", i, "kind")] = true
	}
	return kinds
}

func TestL4CaseCloseBlocksOnPendingApprovalsAndFixes(t *testing.T) {
	db := igaDB(t)
	if ok, reason := services.AgentCasesStatus(db); !ok {
		t.Skipf("case schema not present: %s", reason)
	}
	for _, rel := range []string{"agent_containment_release_request", "agent_remediation", "pending_change"} {
		var ok bool
		db.Raw(`SELECT to_regclass(?) IS NOT NULL`, "public."+rel).Scan(&ok)
		if !ok {
			t.Skipf("%s not present", rel)
		}
	}
	a := p3NewGov(t, db, "l4-pending-a")
	b := p3NewGov(t, db, "l4-pending-b")
	p3Audit(t, db, a.ws, b.ws)
	api := p3NewOwnersAPI(t, db)
	all := "governance:read governance:enforce"
	tokA := api.token(a.ws, a.author, a.authorMember, all)
	tokB := api.token(b.ws, b.author, b.authorMember, all)
	caseA, al := l4Case(t, db, a)
	cA := caseA.String()
	closeA := func() (int, map[string]any) {
		code, body, _ := l4Call(t, api, http.MethodPost, "/cases/"+cA+"/close", tokA, map[string]any{"outcome": "true_positive"}, nil)
		return code, body
	}
	unchanged := func(what string) {
		t.Helper()
		if st, _ := l4AlertState(t, db, al[0]); st != "open" || l4CaseState(t, db, caseA) != "open" {
			t.Fatalf("%s: a blocked close changed something", what)
		}
	}

	// 1. A pending release request of a stop the case started.
	stop := l4Containment(t, db, a, caseA)
	rr := uuid.New()
	p3exec(t, db, `INSERT INTO agent_containment_release_request (id, workspace_id, containment_id, reason, requested_by) VALUES (?, ?, ?, 'done', ?)`,
		rr, a.ws, stop, a.author)
	code, body := closeA()
	if code != http.StatusConflict || digs(body, "error", "code") != "case_has_pending" || !l4Pending(t, body)["release_request"] ||
		digs(body, "error", "detail", "pending", 0, "id") != rr.String() {
		t.Fatalf("release request pending: %d %v", code, body)
	}
	unchanged("release request")
	// Workspace B's pending items never block A, and B cannot see A's: 404.
	if code, _, _ := l4Call(t, api, http.MethodPost, "/cases/"+cA+"/close", tokB, map[string]any{"outcome": "benign"}, nil); code != http.StatusNotFound {
		t.Fatalf("B on A's blocked case: %d", code)
	}
	p3exec(t, db, `UPDATE agent_containment_release_request SET state = 'rejected', decided_at = now(), decided_by = ? WHERE id = ?`, a.approver, rr)

	// 2. A pending change on a (draft) fix of the case. A draft alone does
	// not block (L4-4).
	draft := l4Remediation(t, db, a, caseA, "draft")
	pc := uuid.New()
	p3exec(t, db, `INSERT INTO pending_change (id, workspace_id, kind, target_ref, reason, requested_by, expires_at)
		VALUES (?, ?, 'remediation.apply', ?, 'rotate', ?, now() + interval '7 days')`, pc, a.ws, "agent_remediation:"+draft.String(), a.author)
	code, body = closeA()
	if k := l4Pending(t, body); code != http.StatusConflict || !k["pending_change"] || k["fix"] || k["release_request"] {
		t.Fatalf("pending change: %d %v", code, body)
	}
	unchanged("pending change")
	p3exec(t, db, `UPDATE pending_change SET state = 'rejected', rejected_by = ?, rejected_at = now() WHERE id = ?`, a.approver, pc)

	// 3. An unfinished fix (applying).
	running := l4Remediation(t, db, a, caseA, "applying")
	code, body = closeA()
	if k := l4Pending(t, body); code != http.StatusConflict || !k["fix"] || len(k) != 1 ||
		digs(body, "error", "detail", "pending", 0, "remediation_id") != running.String() {
		t.Fatalf("unfinished fix: %d %v", code, body)
	}
	unchanged("unfinished fix")
	// The impact lists the stop, both fixes and what is pending.
	_, detail, _ := l4Call(t, api, http.MethodGet, "/cases/"+cA, tokA, nil, nil)
	if len(digl(detail, "data", "impact", "controls", "pending")) != 1 || len(digl(detail, "data", "impact", "controls", "fixes")) != 2 ||
		len(digl(detail, "data", "impact", "controls", "active_stops")) < 1 {
		t.Fatalf("impact controls: %v", dig(detail, "data", "impact", "controls"))
	}
	p3exec(t, db, `UPDATE agent_remediation SET state = 'failed' WHERE id = ?`, running)

	// Nothing pending: the active stop does not block (L4-3); it stays.
	// AS-407: the case also holds it; the close answer says it is still held
	// and names the release step.
	p3exec(t, db, `INSERT INTO agent_containment_hold (workspace_id, containment_id, case_id, held_by, held_at) VALUES (?, ?, ?, ?, now())`,
		a.ws, stop, caseA, a.author)
	code, body = closeA()
	if code != http.StatusOK || len(digl(body, "changed", "alert_ids")) != 3 {
		t.Fatalf("close once nothing is pending: %d %v", code, body)
	}
	if len(digl(body, "impact", "controls", "active_stops")) < 1 {
		t.Fatalf("the close answer does not show the stop left behind: %v", dig(body, "impact", "controls"))
	}
	if held := digl(body, "held_stops"); len(held) != 1 || digs(body, "held_stops", 0, "containment_id") != stop.String() ||
		digs(body, "held_stops", 0, "release", "action") != services.AgentCaseReleaseHold ||
		digs(body, "held_stops", 0, "release", "path") != "/api/iga/v1/agent-runtime/containments/"+stop.String()+"/holds/"+cA+"/release" {
		t.Fatalf("the close answer names the held stop and its release step: %v", dig(body, "held_stops"))
	}
	exp, err := services.NewAgentCaseService(db).Export(context.Background(), a.ws, caseA, a.author)
	if err != nil || !strings.Contains(string(exp.Bundle), `"held_stops":[`) || !strings.Contains(string(exp.Bundle), `"action":"release_hold"`) {
		t.Fatalf("the export states the stop is still held: %v %s", err, func() string {
			if exp == nil {
				return ""
			}
			return string(exp.Bundle)
		}())
	}
	var stopState string
	db.Raw(`SELECT state FROM agent_containment WHERE id = ?`, stop).Scan(&stopState)
	if stopState != "contained" {
		t.Fatalf("the stop changed with the case: %s", stopState)
	}
}

// Concurrent closes of one case: exactly one wins; each alert is resolved
// once.
func TestL4CaseCloseConcurrent(t *testing.T) {
	db := igaDB(t)
	if ok, reason := services.AgentCasesStatus(db); !ok {
		t.Skipf("case schema not present: %s", reason)
	}
	a := p3NewGov(t, db, "l4-concurrent")
	p3Audit(t, db, a.ws)
	caseA, al := l4Case(t, db, a)
	rev := l4Revision(t, db, caseA)
	const n = 4
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = services.NewAgentCaseService(db).ExpectRevision(&rev).Close(context.Background(), a.ws, caseA, a.author,
				services.AgentCaseClose{Outcome: "benign"})
		}(i)
	}
	wg.Wait()
	won := 0
	for _, err := range errs {
		var ge *services.GovError
		switch {
		case err == nil:
			won++
		case errors.As(err, &ge) && ge.Status == http.StatusConflict && (ge.Code == "case_changed" || ge.Code == "case_closed"):
		default:
			t.Fatalf("concurrent close: %v", err)
		}
	}
	if won != 1 {
		t.Fatalf("%d closes won", won)
	}
	var transitions int
	db.Raw(`SELECT count(*) FROM agent_alert_transition WHERE workspace_id = ? AND alert_id IN ? AND to_state = 'resolved'`, a.ws, al).Scan(&transitions)
	if transitions != len(al) {
		t.Fatalf("resolutions: %d, want %d", transitions, len(al))
	}
}

// The emptied case of an accepted suggestion goes through the same rule: it
// stays open while it has something pending (L4-6).
func TestL4EmptiedCaseWithPendingStaysOpen(t *testing.T) {
	db := igaDB(t)
	c4Setup(t, db)
	if ok, reason := services.AgentCasesStatus(db); !ok {
		t.Skipf("case schema not present: %s", reason)
	}
	w, sweepCase, wd := c5MediumWorld(t, db, "l4-emptied")
	p3Audit(t, db, w.g.ws)
	api := p3NewOwnersAPI(t, db)
	tok := api.token(w.g.ws, w.g.author, w.g.authorMember, "governance:read governance:enforce")
	emptied := *wd.CaseID
	stop := l4Containment(t, db, w.g, emptied)
	p3exec(t, db, `INSERT INTO agent_containment_release_request (id, workspace_id, containment_id, reason, requested_by) VALUES (?, ?, ?, 'done', ?)`,
		uuid.New(), w.g.ws, stop, w.g.author)
	sid := c5PendingSuggestion(t, api, tok, sweepCase, wd.ID)
	rev := l4Revision(t, db, sweepCase)
	// A stale revision of the case the suggestion is decided through is refused.
	if code, body, _ := l4Call(t, api, http.MethodPost, "/cases/"+sweepCase.String()+"/suggestions/"+sid+"/accept", tok, map[string]any{"revision": rev + 10}, nil); code != http.StatusConflict ||
		digs(body, "error", "code") != "case_changed" {
		t.Fatalf("stale accept: %d %v", code, body)
	}
	if code, body, _ := l4Call(t, api, http.MethodPost, "/cases/"+sweepCase.String()+"/suggestions/"+sid+"/accept", tok, map[string]any{"revision": rev}, nil); code != http.StatusOK {
		t.Fatalf("accept: %d %v", code, body)
	}
	if st := l4CaseState(t, db, emptied); st != "open" {
		t.Fatalf("the emptied case with a pending release request: %s, want open", st)
	}
	if l4Revision(t, db, sweepCase) <= rev {
		t.Fatal("accepting a suggestion did not move the case's revision")
	}
}
