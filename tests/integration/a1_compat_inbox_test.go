package integration

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/services"
)

// SecOps batch 3, A1 (SPEC-authsec-iga-backend.md §5.0, §7.3): the three
// changed contracts serve today's console (Authsec-ui authsec-staging,
// src/app/api/igaAgentRuntimeApi.ts:603, 612, 646) and the approvals inbox
// lists containment release requests under the one second-person rule.
// Every case has a workspace B that gets 404 for A's rows and sees none of
// them. Needs IGA_TEST_DSN (skipped otherwise).

const a1Scopes = "governance:read governance:enforce governance:approve discovery:read"

// a1ContainOn turns containment on for the test (policy gate, R2, the fake
// AWS access of the containment lab), as production serves it once its
// schema verifies; the routes answer 503 otherwise.
func a1ContainOn(t *testing.T) { t.Helper(); _ = newACLab(t) }

// a1Alert inserts an open alert of ws on a fresh role identity.
func a1Alert(t *testing.T, g *p3Gov) uuid.UUID {
	t.Helper()
	identity, alert := uuid.New(), uuid.New()
	p3exec(t, g.db, `INSERT INTO cloud_identity (id, workspace_id, connector_id, kind, native_id, name) VALUES (?, ?, ?, 'iam_role', ?, 'a1-role')`,
		identity, g.ws, g.conn, "arn:aws:iam::111111111111:role/a1-"+identity.String()[:8])
	p3exec(t, g.db, `INSERT INTO agent_alert (id, workspace_id, connector_id, identity_id, subject_label, detection, severity, title, dedupe_key, first_seen, last_seen)
		VALUES (?, ?, ?, ?, 'agent', 'D5', 'medium', 'refused calls', ?, now(), now())`, alert, g.ws, g.conn, identity, "a1:"+alert.String())
	return alert
}

// §5.0 row 1: POST /alerts/:id/resolve with today's {reason} is accepted and
// records outcome not_recorded (never inferred); a client cannot send
// not_recorded itself; B cannot resolve A's alert.
func TestA1ResolveWithoutOutcomeRecordsNotRecorded(t *testing.T) {
	e := agSetup(t)
	a, b := e.gov("a1-resolve-a"), e.gov("a1-resolve-b")
	tok := e.api.token(a.ws, a.author, a.authorMember, a1Scopes)
	tokB := e.api.token(b.ws, b.author, b.authorMember, a1Scopes)
	al, other := a1Alert(t, a), a1Alert(t, a)

	if code, body := arCall(t, e.api, http.MethodPost, "/alerts/"+al.String()+"/resolve", tokB, map[string]any{"reason": "mine?"}); code != http.StatusNotFound {
		t.Fatalf("B resolving A's alert: %d %v", code, body)
	}
	code, body := arCall(t, e.api, http.MethodPost, "/alerts/"+al.String()+"/resolve", tok, map[string]any{"reason": "handled"})
	if code != http.StatusOK || digs(body, "data", "state") != "resolved" || digs(body, "data", "outcome") != services.AgentAlertOutcomeNotRecorded ||
		digs(body, "data", "reason") != "handled" || digs(body, "data", "resolved_by") != a.author.String() {
		t.Fatalf("resolve with {reason} only: %d %v", code, body)
	}
	var outcomes []string
	e.db.Raw(`SELECT outcome FROM agent_alert_transition WHERE workspace_id = ? AND alert_id = ? AND to_state = 'resolved'`, a.ws, al).Scan(&outcomes)
	if len(outcomes) != 1 || outcomes[0] != "not_recorded" {
		t.Fatalf("transition outcome: %v", outcomes)
	}
	// Explicit not_recorded, or any other non-code, is refused.
	for _, o := range []string{"not_recorded", "fixed"} {
		if code, body := arCall(t, e.api, http.MethodPost, "/alerts/"+other.String()+"/resolve", tok, map[string]any{"outcome": o}); code != http.StatusBadRequest {
			t.Errorf("outcome %q: %d %v", o, code, body)
		}
	}
	// A body-less resolve (no JSON at all) is accepted too.
	if code, body := arCall(t, e.api, http.MethodPost, "/alerts/"+other.String()+"/resolve", tok, nil); code != http.StatusOK ||
		digs(body, "data", "outcome") != services.AgentAlertOutcomeNotRecorded {
		t.Fatalf("resolve without a body: %d %v", code, body)
	}
	// The new console's named outcome is unchanged.
	third := a1Alert(t, a)
	if code, body := arCall(t, e.api, http.MethodPost, "/alerts/"+third.String()+"/resolve", tok, map[string]any{"outcome": "benign"}); code != http.StatusOK ||
		digs(body, "data", "outcome") != "benign" {
		t.Fatalf("named outcome: %d %v", code, body)
	}
}

// §5.0 row 3: PUT /alert-settings that loosens answers 202 with data = the
// STILL-ACTIVE settings and pending_version beside it; a tightening answers
// 200 without pending_version. B's settings never show A's proposal.
func TestA1AlertSettingsPendingVersionBesideActiveData(t *testing.T) {
	e := agSetup(t)
	a, b := e.gov("a1-settings-a"), e.gov("a1-settings-b")
	e.grant(a, a.author, "governance:approve")
	e.grant(a, a.approver, "governance:approve")
	tok := e.api.token(a.ws, a.author, a.authorMember, a1Scopes)
	tokB := e.api.token(b.ws, b.author, b.authorMember, a1Scopes)

	code, body := arCall(t, e.api, http.MethodPut, "/alert-settings", tok, map[string]any{
		"detections": map[string]any{"D5": map[string]any{"n": 5}}, "reason": "tighter"})
	if code != http.StatusOK || body["pending_version"] != nil || dig(body, "data", "detections", "D5", "n") != float64(5) {
		t.Fatalf("tighten: %d %v", code, body)
	}
	code, body = arCall(t, e.api, http.MethodPut, "/alert-settings", tok, map[string]any{
		"detections": map[string]any{"D1": map[string]any{"enabled": false}}, "reason": "noisy"})
	if code != http.StatusAccepted {
		t.Fatalf("loosen: %d %v", code, body)
	}
	// data is what is in force now: D1 still on, D5 as tightened.
	if dig(body, "data", "detections", "D1", "enabled") != true || dig(body, "data", "detections", "D5", "n") != float64(5) {
		t.Fatalf("data must be the still-active settings: %v", body["data"])
	}
	pv, _ := body["pending_version"].(map[string]any)
	if pv == nil || digs(pv, "state") != "proposed" || digs(pv, "id") == "" || digs(pv, "id") != digs(body, "change", "version", "id") ||
		digs(body, "data", "pending_version_id") != digs(pv, "id") {
		t.Fatalf("pending_version beside data: %v", body)
	}
	if code, body := arCall(t, e.api, http.MethodGet, "/alert-settings", tokB, nil); code != http.StatusOK ||
		dig(body, "data", "pending_version_id") != nil || dig(body, "data", "detections", "D5", "n") == float64(5) {
		t.Fatalf("B's settings show A's change: %d %v", code, body)
	}
	if code, _ := arCall(t, e.api, http.MethodPost, "/alert-settings/versions/"+digs(pv, "id")+"/approve", tokB, nil); code != http.StatusNotFound {
		t.Fatalf("B approving A's version: %d", code)
	}
}

// §5.0 row 2 and §7.3: POST /containments/:id/release keeps data = the
// containment with release_request and applied beside it. With a second
// approver the stop stays in force and the request waits in the inbox
// (kind containment_release); the author cannot approve; the approver can.
// B gets 404 everywhere and an empty inbox.
func TestA1ReleaseKeepsContainmentAsDataAndJoinsTheInbox(t *testing.T) {
	a1ContainOn(t)
	e := agSetup(t)
	a, b := e.gov("a1-release-a"), e.gov("a1-release-b")
	e.grant(a, a.author, "governance:approve")
	e.grant(a, a.approver, "governance:approve")
	cA := w5Containment(t, e.db, a.ws, a.author)
	cB := w5Containment(t, e.db, b.ws, b.author)
	tok := e.api.token(a.ws, a.author, a.authorMember, a1Scopes)
	tokApprover := e.api.token(a.ws, a.approver, a.membershipOf(a.approver), a1Scopes)
	tokB := e.api.token(b.ws, b.author, b.authorMember, a1Scopes)

	if code, body := arCall(t, e.api, http.MethodPost, "/containments/"+cA.String()+"/release", tokB, map[string]any{"reason": "x"}); code != http.StatusNotFound {
		t.Fatalf("B releasing A's containment: %d %v", code, body)
	}
	code, body := arCall(t, e.api, http.MethodPost, "/containments/"+cA.String()+"/release", tok, map[string]any{"reason": "key rotated"})
	if code != http.StatusOK {
		t.Fatalf("release: %d %v", code, body)
	}
	// Today's console reads data as a Containment.
	if digs(body, "data", "id") != cA.String() || digs(body, "data", "state") != "contained" || digs(body, "data", "level") != "model" {
		t.Fatalf("data must be the containment, still in force: %v", body["data"])
	}
	if dig(body, "data", "release_request") != nil || dig(body, "data", "applied") != nil {
		t.Fatalf("data carries only the containment: %v", body["data"])
	}
	rid := digs(body, "release_request", "id")
	if body["applied"] != false || rid == "" || digs(body, "release_request", "state") != "pending" ||
		digs(body, "release_request", "containment_id") != cA.String() || body["meta"] == nil {
		t.Fatalf("release_request and applied beside data: %v", body)
	}

	// The inbox: A sees the request with its own routes; B sees nothing.
	items := w5List(t, e, w5Base+"/approvals?kind=containment_release", tokApprover)
	if len(items) != 1 || items[0]["id"] != rid || items[0]["subkind"] != "containment_release" || items[0]["containment_id"] != cA.String() {
		t.Fatalf("inbox: %v", items)
	}
	links := items[0]["links"].(map[string]any)
	if got := w5List(t, e, w5Base+"/approvals?kind=containment_release", tokB); len(got) != 0 {
		t.Fatalf("B's inbox lists A's request: %v", got)
	}
	if code, out := e.call("POST", links["approve"].(string), tokB, map[string]any{"reason": "x"}); code != http.StatusNotFound {
		t.Fatalf("B approving A's request: %d %v", code, out)
	}
	// B's own containment is not A's to release either way.
	if code, _ := arCall(t, e.api, http.MethodPost, "/containments/"+cB.String()+"/release", tok, map[string]any{"reason": "x"}); code != http.StatusNotFound {
		t.Fatalf("A releasing B's containment: %d", code)
	}
	// The author cannot approve their own request (shared rule, A1-4).
	if code, out := e.call("POST", links["approve"].(string), tok, map[string]any{"reason": "mine"}); code != http.StatusForbidden ||
		w5Code(out) != services.GovCodeSelfApproval {
		t.Fatalf("author approving: %d %v", code, out)
	}
	if code, out := e.call("POST", links["approve"].(string), tokApprover, map[string]any{"reason": "agreed"}); code != http.StatusOK ||
		digs(out, "data", "containment", "state") != "releasing" {
		t.Fatalf("second person approving: %d %v", code, out)
	}
	if got := w5List(t, e, w5Base+"/approvals?kind=containment_release", tokApprover); len(got) != 0 {
		t.Fatalf("a decided request stays in the inbox: %v", got)
	}
}

// DECISION A1-4: break-glass only for the workspace's only approver (it is
// applied, listed for review, and reviewed by a second person through the
// shared review route); a requester without governance:approve in a
// workspace where nobody holds it leaves a pending request; an automation
// identity never breaks glass and never decides.
func TestA1ReleaseBreakGlassFollowsTheSharedRule(t *testing.T) {
	a1ContainOn(t)
	e := agSetup(t)
	ctx := context.Background()
	svc := services.NewAgentContain(e.db)

	// Sole approver: applied alone, due a review.
	s := e.gov("a1-bg-sole")
	e.grant(s, s.author, "governance:approve")
	c1 := w5Containment(t, e.db, s.ws, s.author)
	tok := e.api.token(s.ws, s.author, s.authorMember, a1Scopes)
	code, body := arCall(t, e.api, http.MethodPost, "/containments/"+c1.String()+"/release", tok, map[string]any{"reason": "rotated"})
	if code != http.StatusOK || body["applied"] != true || dig(body, "release_request", "break_glass") != true ||
		digs(body, "data", "state") != "releasing" || digs(body, "data", "id") != c1.String() {
		t.Fatalf("sole approver break-glass: %d %v", code, body)
	}
	rid := digs(body, "release_request", "id")
	// Listed for review; a second person (granted later) reviews it through
	// the shared route; the requester cannot.
	e.grant(s, s.approver, "governance:approve")
	tokReviewer := e.api.token(s.ws, s.approver, s.membershipOf(s.approver), a1Scopes)
	revs := w5List(t, e, w5Base+"/approvals/reviews?kind=containment_release", tokReviewer)
	if len(revs) != 1 || revs[0]["id"] != rid || revs[0]["containment_id"] != c1.String() {
		t.Fatalf("break-glass release awaiting review: %v", revs)
	}
	path := w5Base + "/approvals/reviews/containment_release/" + rid
	if code, out := e.call("POST", path, tok, map[string]any{"note": "mine"}); code != http.StatusForbidden || w5Code(out) != services.GovCodeSelfApproval {
		t.Fatalf("requester reviewing: %d %v", code, out)
	}
	other := e.gov("a1-bg-other")
	tokOther := e.api.token(other.ws, other.author, other.authorMember, a1Scopes)
	if code, _ := e.call("POST", path, tokOther, map[string]any{"note": "x"}); code != http.StatusNotFound {
		t.Fatalf("another workspace reviewing: %d", code)
	}
	if code, out := e.call("POST", path, tokReviewer, map[string]any{"note": "checked"}); code != http.StatusOK ||
		digs(out, "data", "reviewed_by") != s.approver.String() || digs(out, "data", "review_note") != "checked" {
		t.Fatalf("second person reviewing: %d %v", code, out)
	}
	var reviewed int64
	e.db.Raw(`SELECT count(*) FROM iga_gov_event WHERE workspace_id = ? AND event = ?`, s.ws, services.GovEventContainmentReleaseReviewed).Scan(&reviewed)
	if reviewed != 1 {
		t.Fatalf("containment.release_reviewed events: %d", reviewed)
	}

	// Nobody holds governance:approve: the request waits (no auto-release).
	n := e.gov("a1-bg-none")
	c2 := w5Containment(t, e.db, n.ws, n.author)
	out, err := svc.Release(ctx, n.ws, n.author, c2, services.AgentContainReleaseRequest{Reason: "done"})
	if err != nil || out.Applied || out.Request.BreakGlass || out.Request.State != services.ReleaseRequestPending || out.Containment.State != "contained" {
		t.Fatalf("no approver anywhere: %+v %v", out, err)
	}

	// An automation identity, even the sole approver, never breaks glass and
	// never decides.
	m := e.gov("a1-bg-auto")
	e.grant(m, m.author, "governance:approve")
	c3 := w5Containment(t, e.db, m.ws, m.author)
	auto := services.WithGovActorAutomation(ctx, true)
	out, err = svc.Release(auto, m.ws, m.author, c3, services.AgentContainReleaseRequest{Reason: "playbook"})
	if err != nil || out.Applied || out.Request.State != services.ReleaseRequestPending {
		t.Fatalf("automation requester: %+v %v", out, err)
	}
	e.grant(m, m.approver, "governance:approve")
	if _, err := svc.ApproveRelease(auto, m.ws, m.approver, c3, out.Request.ID, services.AgentContainDecisionRequest{}); govCode(err) != services.GovCodeAutomationNotDecider {
		t.Fatalf("automation approving: %v", err)
	}
	bot := w5AutomationToken(t, m.ws, m.approver, m.membershipOf(m.approver), w5Scopes)
	if code, body := arCall(t, e.api, http.MethodPost, "/containments/"+c3.String()+"/release-requests/"+out.Request.ID.String()+"/approve", bot,
		map[string]any{"reason": "playbook"}); code != http.StatusForbidden || w5Code(body) != services.GovCodeAutomationTier {
		t.Fatalf("automation approve route: %d %v", code, body)
	}
}

// The subject of an open case about the contained identity never approves
// its release (CheckApprover's case rule, A1-4); once the case is closed
// they may.
func TestA1ReleaseCaseSubjectCannotApprove(t *testing.T) {
	a1ContainOn(t)
	e := agSetup(t)
	a := e.gov("a1-subject")
	e.grant(a, a.author, "governance:approve")
	e.grant(a, a.approver, "governance:approve")
	var email string
	e.db.Raw(`SELECT email FROM users WHERE id = ?`, a.approver).Scan(&email)
	identity, alert, kase, contain := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	arn := "arn:aws:iam::111111111111:user/" + identity.String()
	p3exec(t, e.db, `INSERT INTO cloud_identity (id, workspace_id, connector_id, kind, native_id, name) VALUES (?, ?, ?, 'iam_user', ?, ?)`,
		identity, a.ws, a.conn, arn, strings.Split(email, "@")[0])
	p3exec(t, e.db, `INSERT INTO agent_alert (id, workspace_id, connector_id, identity_id, subject_label, detection, severity, title, dedupe_key, first_seen, last_seen)
		VALUES (?, ?, ?, ?, 'agent', 'D5', 'medium', 'refused calls', ?, now(), now())`, alert, a.ws, a.conn, identity, "a1:"+alert.String())
	p3exec(t, e.db, `INSERT INTO agent_case (id, workspace_id, number, title, severity, opened_by) VALUES (?, ?, 9201, 'iam user', 'medium', 'system')`, kase, a.ws)
	p3exec(t, e.db, `INSERT INTO agent_case_alert (workspace_id, case_id, alert_id, added_by) VALUES (?, ?, ?, 'system')`, a.ws, kase, alert)
	p3exec(t, e.db, `INSERT INTO agent_containment (id, workspace_id, connector_id, identity_id, identity_kind, identity_arn, unique_id,
		level, state, reason, created_by, contained_at) VALUES (?, ?, ?, ?, 'iam_user', ?, 'AIDAA1', 'model', 'contained', 'stop it', ?, now())`,
		contain, a.ws, a.conn, identity, arn, a.author)

	tok := e.api.token(a.ws, a.author, a.authorMember, a1Scopes)
	tokSubject := e.api.token(a.ws, a.approver, a.membershipOf(a.approver), a1Scopes)
	code, body := arCall(t, e.api, http.MethodPost, "/containments/"+contain.String()+"/release", tok, map[string]any{"reason": "done"})
	if code != http.StatusOK || body["applied"] != false {
		t.Fatalf("release request: %d %v", code, body)
	}
	approve := "/containments/" + contain.String() + "/release-requests/" + digs(body, "release_request", "id") + "/approve"
	if code, out := arCall(t, e.api, http.MethodPost, approve, tokSubject, map[string]any{"reason": "fine"}); code != http.StatusForbidden ||
		w5Code(out) != services.GovCodeCaseSubject {
		t.Fatalf("case subject approving: %d %v", code, out)
	}
	p3exec(t, e.db, `UPDATE agent_case SET state = 'closed', outcome = 'benign', closed_at = now(), closed_by = ? WHERE id = ?`, a.author, kase)
	if code, out := arCall(t, e.api, http.MethodPost, approve, tokSubject, map[string]any{"reason": "fine"}); code != http.StatusOK {
		t.Fatalf("approving once the case is closed: %d %v", code, out)
	}
}
