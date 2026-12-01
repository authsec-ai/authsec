package integration

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/authsec-ai/authsec/middlewares"
	"github.com/authsec-ai/authsec/services"
)

// SecOps L1 (PR #114 review item 1; SPEC-authsec-iga-backend.md §5.0, §5.4
// item 3; DECISION L1-1): today's console sends no X-AuthSec-Client and
// treats any 2xx as saved, so a change that waits for a second person
// answers it 409 second_person_required with a sentence and the waiting id;
// the request is still created and waits in the inbox. The new console
// (iga-console/<version>) keeps A4's 202/200 answers. Every case through the
// production route chain, with a workspace B that sees none of A's requests.
// Needs IGA_TEST_DSN (skipped otherwise).

// l1ConsoleClient is what the shared request helpers send: the suites that
// assert A4's answers speak as the new console.
const l1ConsoleClient = "iga-console/test"

// l1Legacy calls the route as today's console does: no X-AuthSec-Client.
func l1Legacy(t *testing.T, e *agEnv, method, path, tok string, body any) (int, map[string]any) {
	t.Helper()
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	e.api.eng.ServeHTTP(w, req)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

// l1Refused checks the 409 and returns the waiting id.
func l1Refused(t *testing.T, what string, code int, body map[string]any, kind, sentence string) string {
	t.Helper()
	msg := digs(body, "error", "message")
	id := digs(body, "error", "detail", "pending_change_id")
	if code != http.StatusConflict || digs(body, "error", "code") != services.GovCodeSecondPersonRequired || id == "" ||
		digs(body, "error", "detail", "pending_kind") != kind || !strings.HasPrefix(msg, sentence) || body["data"] != nil {
		t.Fatalf("%s without X-AuthSec-Client: %d %v", what, code, body)
	}
	return id
}

// l1InInbox reports whether the approvals inbox of tok lists id.
func l1InInbox(t *testing.T, e *agEnv, tok, kind, id string) bool {
	t.Helper()
	for _, it := range w5List(t, e, w5Base+"/approvals?kind="+kind, tok) {
		if it["id"] == id {
			return true
		}
	}
	return false
}

// PUT /alert-settings that loosens (review: agent_runtime_alerts_controller.go
// 349-362): today's console gets 409 and the settings in force are
// unchanged; the version waits in the inbox and a second person can approve
// it; the new console gets 202 with pending_change_id. A tightening answers
// both 200.
func TestL1AlertSettingsLoosenPerClient(t *testing.T) {
	e := agSetup(t)
	a, b := e.gov("l1-settings-a"), e.gov("l1-settings-b")
	e.grant(a, a.author, "governance:approve")
	e.grant(a, a.approver, "governance:approve")
	tok := e.api.token(a.ws, a.author, a.authorMember, a1Scopes)
	tokApprover := e.api.token(a.ws, a.approver, a.membershipOf(a.approver), a1Scopes)
	tokB := e.api.token(b.ws, b.author, b.authorMember, a1Scopes)
	const path = "/api/iga/v1/agent-runtime/alert-settings"

	if code, body := l1Legacy(t, e, http.MethodPut, path, tok, map[string]any{
		"detections": map[string]any{"D5": map[string]any{"n": 5}}, "reason": "tighter"}); code != http.StatusOK || body["pending_change_id"] != nil {
		t.Fatalf("tighten, today's console: %d %v", code, body)
	}
	code, body := l1Legacy(t, e, http.MethodPut, path, tok, map[string]any{
		"detections": map[string]any{"D1": map[string]any{"enabled": false}}, "reason": "noisy"})
	id := l1Refused(t, "loosen", code, body, services.ApprovalKindRuleVersion, "The alert settings were not changed")
	if _, body := l1Legacy(t, e, http.MethodGet, path, tok, nil); dig(body, "data", "detections", "D1", "enabled") != true ||
		digs(body, "data", "pending_version_id") != id {
		t.Fatalf("after the 409 D1 must still be on and the version waiting: %v", body["data"])
	}
	if !l1InInbox(t, e, tokApprover, services.ApprovalKindRuleVersion, id) {
		t.Fatalf("the waiting version %s is not in the inbox", id)
	}
	// Workspace B: not in its inbox, 404 on approve, settings untouched.
	if l1InInbox(t, e, tokB, services.ApprovalKindRuleVersion, id) {
		t.Fatal("B's inbox lists A's version")
	}
	if code, _ := l1Legacy(t, e, http.MethodPost, path+"/versions/"+id+"/approve", tokB, nil); code != http.StatusNotFound {
		t.Fatalf("B approving A's version: %d", code)
	}
	// A second person approves it: then it is in force.
	if code, body := arCall(t, e.api, http.MethodPost, "/alert-settings/versions/"+id+"/approve", tokApprover, nil); code != http.StatusOK {
		t.Fatalf("approve: %d %v", code, body)
	}
	if _, body := l1Legacy(t, e, http.MethodGet, path, tok, nil); dig(body, "data", "detections", "D1", "enabled") != false {
		t.Fatalf("approved: D1 must be off: %v", body["data"])
	}
	// The new console: 202 with the id and kind.
	code, body = arCall(t, e.api, http.MethodPut, "/alert-settings", tok, map[string]any{
		"detections": map[string]any{"D2": map[string]any{"enabled": false}}, "reason": "noisy too"})
	if code != http.StatusAccepted || digs(body, "pending_change_id") == "" || body["pending_kind"] != services.ApprovalKindRuleVersion ||
		digs(body, "pending_change_id") != digs(body, "pending_version", "id") {
		t.Fatalf("new console loosen: %d %v", code, body)
	}
}

// POST /containments/:id/release (review: agent_runtime_contain_controller.go
// 285-292): today's console gets 409 and the stop stays in force; the
// request waits in the inbox; asking again is 409 release_request_pending;
// the new console's answer keeps A1-3's shape. Break-glass by the only
// approver applies and answers 200 to both.
func TestL1ReleasePerClient(t *testing.T) {
	a1ContainOn(t)
	e := agSetup(t)
	a, b := e.gov("l1-release-a"), e.gov("l1-release-b")
	e.grant(a, a.author, "governance:approve")
	e.grant(a, a.approver, "governance:approve")
	cA := w5Containment(t, e.db, a.ws, a.author)
	cA2 := w5Containment(t, e.db, a.ws, a.author)
	tok := e.api.token(a.ws, a.author, a.authorMember, a1Scopes)
	tokApprover := e.api.token(a.ws, a.approver, a.membershipOf(a.approver), a1Scopes)
	tokB := e.api.token(b.ws, b.author, b.authorMember, a1Scopes)
	base := "/api/iga/v1/agent-runtime/containments/"

	if code, _ := l1Legacy(t, e, http.MethodPost, base+cA.String()+"/release", tokB, map[string]any{"reason": "x"}); code != http.StatusNotFound {
		t.Fatalf("B releasing A's stop: %d", code)
	}
	code, body := l1Legacy(t, e, http.MethodPost, base+cA.String()+"/release", tok, map[string]any{"reason": "key rotated"})
	rid := l1Refused(t, "release", code, body, services.ApprovalKindContainmentRelease, "The stop is still in place")
	if code, body := l1Legacy(t, e, http.MethodGet, base+cA.String(), tok, nil); code != http.StatusOK || digs(body, "data", "state") != "contained" {
		t.Fatalf("the stop must still be in force: %d %v", code, body)
	}
	if !l1InInbox(t, e, tokApprover, services.ApprovalKindContainmentRelease, rid) || l1InInbox(t, e, tokB, services.ApprovalKindContainmentRelease, rid) {
		t.Fatalf("the request %s must be in A's inbox only", rid)
	}
	// Asking again from today's console: one request waits already.
	if code, body := l1Legacy(t, e, http.MethodPost, base+cA.String()+"/release", tok, map[string]any{"reason": "again"}); code != http.StatusConflict ||
		digs(body, "error", "code") != services.GovCodeReleasePending {
		t.Fatalf("second ask: %d %v", code, body)
	}
	// The new console on another stop: 200, data = containment, applied false.
	code, body = arCall(t, e.api, http.MethodPost, "/containments/"+cA2.String()+"/release", tok, map[string]any{"reason": "rotated"})
	if code != http.StatusOK || body["applied"] != false || digs(body, "data", "id") != cA2.String() ||
		digs(body, "pending_change_id") != digs(body, "release_request", "id") || body["pending_kind"] != services.ApprovalKindContainmentRelease {
		t.Fatalf("new console release: %d %v", code, body)
	}

	// Break-glass: the workspace's only approver; applied, 200 for today's console.
	s := e.gov("l1-release-solo")
	e.grant(s, s.author, "governance:approve")
	cS := w5Containment(t, e.db, s.ws, s.author)
	tokS := e.api.token(s.ws, s.author, s.authorMember, a1Scopes)
	if code, body := l1Legacy(t, e, http.MethodPost, base+cS.String()+"/release", tokS, map[string]any{"reason": "sole"}); code != http.StatusOK ||
		body["applied"] != true || body["pending_change_id"] != nil {
		t.Fatalf("break-glass, today's console: %d %v", code, body)
	}
}

// Two more enumerated routes through their handlers: a suppression request
// (tier 3) and an audit retention shortening. Today's console: 409, the
// request waits; the new console: 202 with the id.
func TestL1SuppressionAndRetentionPerClient(t *testing.T) {
	e := agSetup(t)
	a, b := e.gov("l1-more-a"), e.gov("l1-more-b")
	e.grant(a, a.author, "governance:approve")
	e.grant(a, a.approver, "governance:approve")
	scope := a1Scopes + " governance:author"
	tok := e.api.token(a.ws, a.author, a.authorMember, scope)
	tokApprover := e.api.token(a.ws, a.approver, a.membershipOf(a.approver), scope)
	tokB := e.api.token(b.ws, b.author, b.authorMember, scope)

	// Suppression of a D5 alert's identity.
	al := a1Alert(t, a)
	var identity string
	e.db.Raw(`SELECT identity_id::text FROM agent_alert WHERE workspace_id = ? AND id = ?`, a.ws, al).Scan(&identity)
	sup := map[string]any{"identity_id": identity, "detection": "D5", "reason": "scanner", "days": 7}
	if code, _ := l1Legacy(t, e, http.MethodPost, "/api/iga/v1/agent-runtime/suppressions", tokB, sup); code != http.StatusNotFound {
		t.Fatalf("B suppressing A's identity: %d", code)
	}
	code, body := l1Legacy(t, e, http.MethodPost, "/api/iga/v1/agent-runtime/suppressions", tok, sup)
	sid := l1Refused(t, "suppression", code, body, services.ApprovalKindSuppression, "The suppression is not in force")
	if !l1InInbox(t, e, tokApprover, services.ApprovalKindSuppression, sid) || l1InInbox(t, e, tokB, services.ApprovalKindSuppression, sid) {
		t.Fatalf("suppression %s must be in A's inbox only", sid)
	}
	if code, body := arCall(t, e.api, http.MethodGet, "/suppressions/"+sid, tok, nil); code != http.StatusOK || digs(body, "data", "state") != "proposed" {
		t.Fatalf("the suppression must wait: %d %v", code, body)
	}

	// Audit retention shortening.
	const ret = "/api/iga/v1/audit/retention"
	code, body = l1Legacy(t, e, http.MethodPut, ret, tok, map[string]any{"record_class": "default", "retain_days": 30, "reason": "cost"})
	cid := l1Refused(t, "retention", code, body, services.ApprovalKindAuditChange, "The audit retention was not changed")
	if !l1InInbox(t, e, tokApprover, services.ApprovalKindAuditChange, cid) || l1InInbox(t, e, tokB, services.ApprovalKindAuditChange, cid) {
		t.Fatalf("audit change %s must be in A's inbox only", cid)
	}
	code, body = e.call(http.MethodPut, ret, tok, map[string]any{"record_class": "auth", "retain_days": 30, "reason": "cost"})
	if code != http.StatusAccepted || digs(body, "pending_change_id") != digs(body, "data", "change", "id") ||
		body["pending_kind"] != services.ApprovalKindAuditChange {
		t.Fatalf("new console retention: %d %v", code, body)
	}
	// A value the backend does not recognise is today's console.
	req := httptest.NewRequest(http.MethodPut, ret, bytes.NewReader([]byte(`{"record_class":"admin_change","retain_days":30,"reason":"cost"}`)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set(middlewares.AuthSecClientHeader, "some-tool/1.0")
	w := httptest.NewRecorder()
	e.api.eng.ServeHTTP(w, req)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	l1Refused(t, "retention, unknown client", w.Code, out, services.ApprovalKindAuditChange, "The audit retention was not changed")
}
