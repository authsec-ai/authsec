package integration

import (
	"bytes"
	"encoding/json"
	"github.com/authsec-ai/authsec/middlewares"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
)

// SecOps batch 3, a4-console (SPEC-authsec-iga-backend.md §5.4 item 1):
// write recovery. A write under /api/iga/v1 carrying Idempotency-Key runs
// once; a repeat with the same key and body answers the kept result without
// acting; another request under the key is 409 idempotency_conflict; GET
// /api/iga/v1/operations/:key returns the operation to its own actor only.
// Workspace B (and another person of A) never see A's operations.

// a4Call calls path (absolute) with an optional Idempotency-Key, returning
// the status, the decoded body, the raw body and the response headers.
func a4Call(t *testing.T, e *agEnv, method, path, tok, key string, body any) (int, map[string]any, []byte, http.Header) {
	t.Helper()
	var rd io.Reader = http.NoBody
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, rd)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set(middlewares.AuthSecClientHeader, l1ConsoleClient) // the new console (SecOps L1)
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	w := httptest.NewRecorder()
	e.api.eng.ServeHTTP(w, req)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out, w.Body.Bytes(), w.Header()
}

func a4Transitions(t *testing.T, e *agEnv, ws, alert uuid.UUID) int {
	t.Helper()
	var n int
	e.db.Raw(`SELECT count(*) FROM agent_alert_transition WHERE workspace_id = ? AND alert_id = ?`, ws, alert).Scan(&n)
	return n
}

func TestA4IdempotencyKeyReplaysConflictsAndIsolates(t *testing.T) {
	e := agSetup(t)
	a, b := e.gov("a4-idem-a"), e.gov("a4-idem-b")
	tok := e.api.token(a.ws, a.author, a.authorMember, a1Scopes)
	tokOther := e.api.token(a.ws, a.approver, a.membershipOf(a.approver), a1Scopes)
	tokB := e.api.token(b.ws, b.author, b.authorMember, a1Scopes)
	al, al2 := a1Alert(t, a), a1Alert(t, a)
	base := "/api/iga/v1/agent-runtime/alerts/"
	key := "a4-" + uuid.NewString()

	code, first, raw, _ := a4Call(t, e, http.MethodPost, base+al.String()+"/resolve", tok, key, map[string]any{"outcome": "benign", "reason": "known job"})
	if code != http.StatusOK || digs(first, "data", "state") != "resolved" {
		t.Fatalf("first resolve: %d %v", code, first)
	}
	if n := a4Transitions(t, e, a.ws, al); n != 1 {
		t.Fatalf("transitions after the first resolve: %d", n)
	}
	// The same request again (keys reordered: canonical JSON) is the kept
	// answer, byte for byte, and acts no second time (a plain second resolve
	// would be 409).
	code, _, raw2, hdr := a4Call(t, e, http.MethodPost, base+al.String()+"/resolve", tok, key, map[string]any{"reason": "known job", "outcome": "benign"})
	if code != http.StatusOK || !bytes.Equal(raw, raw2) || hdr.Get("Idempotency-Replayed") != "true" {
		t.Fatalf("replay: %d replayed=%q same=%v %s", code, hdr.Get("Idempotency-Replayed"), bytes.Equal(raw, raw2), raw2)
	}
	if n := a4Transitions(t, e, a.ws, al); n != 1 {
		t.Fatalf("a replay acted: %d transitions", n)
	}
	// Same key, other body; same key, other record: 409 idempotency_conflict.
	if code, body, _, _ := a4Call(t, e, http.MethodPost, base+al.String()+"/resolve", tok, key, map[string]any{"outcome": "false_positive"}); code != http.StatusConflict ||
		digs(body, "error", "code") != "idempotency_conflict" {
		t.Fatalf("other body: %d %v", code, body)
	}
	if code, body, _, _ := a4Call(t, e, http.MethodPost, base+al2.String()+"/resolve", tok, key, map[string]any{"outcome": "benign", "reason": "known job"}); code != http.StatusConflict ||
		digs(body, "error", "code") != "idempotency_conflict" {
		t.Fatalf("other record: %d %v", code, body)
	}
	if n := a4Transitions(t, e, a.ws, al2); n != 0 {
		t.Fatalf("the conflicting request acted on al2: %d", n)
	}

	// The operation read: its actor sees it with the result; another person
	// of A gets 403 operation_not_yours (N4-2; 404 before N4) and workspace B
	// 404.
	code, op, _, _ := a4Call(t, e, http.MethodGet, "/api/iga/v1/operations/"+key, tok, "", nil)
	if code != http.StatusOK || digs(op, "data", "state") != "completed" || dig(op, "data", "response_status") != float64(200) ||
		dig(op, "data", "result_kept") != true || digs(op, "data", "result", "data", "id") != al.String() ||
		digs(op, "data", "action") != "agent_alert.resolve" || digs(op, "data", "route") != "/api/iga/v1/agent-runtime/alerts/:id/resolve" {
		t.Fatalf("operation read: %d %v", code, op)
	}
	if code, body, _, _ := a4Call(t, e, http.MethodGet, "/api/iga/v1/operations/"+key, tokOther, "", nil); code != http.StatusForbidden ||
		digs(body, "error", "code") != "operation_not_yours" {
		t.Fatalf("another person of A reads the operation: %d %v", code, body)
	}
	if code, body, _, _ := a4Call(t, e, http.MethodGet, "/api/iga/v1/operations/"+key, tokB, "", nil); code != http.StatusNotFound {
		t.Fatalf("workspace B reads A's operation: %d %v", code, body)
	}
	if code, _, _, _ := a4Call(t, e, http.MethodGet, "/api/iga/v1/operations/never-used-"+uuid.NewString(), tok, "", nil); code != http.StatusNotFound {
		t.Fatalf("unknown key: %d", code)
	}

	// B's same key on B's own alert is B's own operation: it runs.
	alB := a1Alert(t, b)
	if code, body, _, hdr := a4Call(t, e, http.MethodPost, base+alB.String()+"/resolve", tokB, key, map[string]any{"outcome": "benign"}); code != http.StatusOK ||
		hdr.Get("Idempotency-Replayed") != "" || digs(body, "data", "id") != alB.String() {
		t.Fatalf("B's own key: %d %v", code, body)
	}
	// B naming A's alert with the key: 404 (kept as B's answer), and A's
	// alert is untouched.
	keyB := "a4-b-" + uuid.NewString()
	if code, _, _, _ := a4Call(t, e, http.MethodPost, base+al2.String()+"/resolve", tokB, keyB, map[string]any{"outcome": "benign"}); code != http.StatusNotFound {
		t.Fatalf("B resolving A's alert under a key: %d", code)
	}
	if code, _, _, hdr := a4Call(t, e, http.MethodPost, base+al2.String()+"/resolve", tokB, keyB, map[string]any{"outcome": "benign"}); code != http.StatusNotFound ||
		hdr.Get("Idempotency-Replayed") != "true" {
		t.Fatalf("B's kept 404: %d", code)
	}
	if n := a4Transitions(t, e, a.ws, al2); n != 0 {
		t.Fatalf("B acted on A's alert: %d", n)
	}

	// An invalid key is refused; no header runs as before.
	if code, body, _, _ := a4Call(t, e, http.MethodPost, base+al2.String()+"/resolve", tok, "has space", map[string]any{"outcome": "benign"}); code != http.StatusBadRequest ||
		digs(body, "error", "code") != "idempotency_key_invalid" {
		t.Fatalf("invalid key: %d %v", code, body)
	}
	if code, body, _, _ := a4Call(t, e, http.MethodPost, base+al2.String()+"/resolve", tok, "", map[string]any{"outcome": "benign"}); code != http.StatusOK {
		t.Fatalf("no key: %d %v", code, body)
	}
}

// DECISIONS A4-3 and A4-4: a request whose first is still running gets 409
// idempotency_in_progress with Retry-After; an abandoned one runs again; a
// refusal that means "not taken in" (403) leaves the operation failed, and a
// repeat runs again.
func TestA4IdempotencyInProgressAbandonedAndFailed(t *testing.T) {
	e := agSetup(t)
	a := e.gov("a4-idem-state")
	tok := e.api.token(a.ws, a.author, a.authorMember, a1Scopes)
	al := a1Alert(t, a)
	path := "/api/iga/v1/agent-runtime/alerts/" + al.String() + "/resolve"
	body := map[string]any{"outcome": "benign"}

	// A first that is still running (as another replica would leave it).
	key := "a4-run-" + uuid.NewString()
	code, out, _, _ := a4Call(t, e, http.MethodPost, path, tok, key, body)
	if code != http.StatusOK {
		t.Fatalf("seed: %d %v", code, out)
	}
	p3exec(t, e.db, `UPDATE iga_operation SET state = 'in_progress', response_status = NULL, response_body = NULL, result_kept = false, completed_at = NULL, started_at = now()
		WHERE workspace_id = ? AND idempotency_key = ?`, a.ws, key)
	code, out, _, hdr := a4Call(t, e, http.MethodPost, path, tok, key, body)
	if code != http.StatusConflict || digs(out, "error", "code") != "idempotency_in_progress" || hdr.Get("Retry-After") == "" {
		t.Fatalf("in progress: %d %v", code, out)
	}
	if code, op, _, _ := a4Call(t, e, http.MethodGet, "/api/iga/v1/operations/"+key, tok, "", nil); code != http.StatusOK ||
		digs(op, "data", "state") != "in_progress" || dig(op, "data", "abandoned") != false {
		t.Fatalf("in-progress read: %d %v", code, op)
	}
	// Abandoned (past the stale bound): its outcome is unknown, so the
	// repeat is refused and the handler is NOT run again (L3, DECISION L3-1;
	// before L3 it ran again).
	p3exec(t, e.db, `UPDATE iga_operation SET started_at = now() - interval '10 minutes' WHERE workspace_id = ? AND idempotency_key = ?`, a.ws, key)
	if code, op, _, _ := a4Call(t, e, http.MethodGet, "/api/iga/v1/operations/"+key, tok, "", nil); code != http.StatusOK ||
		digs(op, "data", "state") != "outcome_unknown" || dig(op, "data", "abandoned") != true {
		t.Fatalf("abandoned read: %d %v", code, op)
	}
	code, out, _, hdr = a4Call(t, e, http.MethodPost, path, tok, key, body)
	if hdr.Get("Idempotency-Replayed") != "" || code != http.StatusConflict || digs(out, "error", "code") != "operation_outcome_unknown" ||
		digs(out, "error", "detail", "operation_id") != key || digs(out, "error", "detail", "operation", "reason") != "abandoned" {
		t.Fatalf("abandoned repeat: %d %v", code, out)
	}
	var attempts int
	e.db.Raw(`SELECT attempts FROM iga_operation WHERE workspace_id = ? AND idempotency_key = ?`, a.ws, key).Scan(&attempts)
	if attempts != 1 {
		t.Fatalf("attempts after the refused repeat: %d", attempts)
	}

	// 403 (the route's own permission) is not kept: failed, and the same key
	// runs once the person holds the right.
	al2 := a1Alert(t, a)
	path2 := "/api/iga/v1/agent-runtime/alerts/" + al2.String() + "/resolve"
	weak := e.api.token(a.ws, a.author, a.authorMember, "discovery:read")
	key2 := "a4-perm-" + uuid.NewString()
	if code, out, _, _ := a4Call(t, e, http.MethodPost, path2, weak, key2, body); code != http.StatusForbidden {
		t.Fatalf("without the right: %d %v", code, out)
	}
	if code, op, _, _ := a4Call(t, e, http.MethodGet, "/api/iga/v1/operations/"+key2, weak, "", nil); code != http.StatusOK ||
		digs(op, "data", "state") != "failed" || dig(op, "data", "result_kept") != false {
		t.Fatalf("failed read: %d %v", code, op)
	}
	if code, out, _, hdr := a4Call(t, e, http.MethodPost, path2, tok, key2, body); code != http.StatusOK || hdr.Get("Idempotency-Replayed") != "" {
		t.Fatalf("rerun after the grant: %d %v", code, out)
	}

	// Retention: an expired operation is unknown and its key free again.
	p3exec(t, e.db, `UPDATE iga_operation SET expires_at = now() - interval '1 minute' WHERE workspace_id = ? AND idempotency_key = ?`, a.ws, key2)
	if code, _, _, _ := a4Call(t, e, http.MethodGet, "/api/iga/v1/operations/"+key2, tok, "", nil); code != http.StatusNotFound {
		t.Fatalf("expired operation read: %d", code)
	}
}
