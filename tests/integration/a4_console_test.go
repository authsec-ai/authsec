package integration

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/controllers/platform"
	"github.com/authsec-ai/authsec/middlewares"
)

// SecOps batch 3, a4-console (SPEC-authsec-iga-backend.md §5.4 items 3, 5,
// 6, 8, and the console capabilities): through the production chain
// (SetupIGARoutes), with workspace B never seeing or changing A's records.

const a4AdminScopes = a1Scopes + " discovery:admin"

func a4StreamPath(conn uuid.UUID, suffix string) string {
	return "/authsec/discovery/aws/connectors/" + conn.String() + "/event-stream" + suffix
}

func a4SecretHash(t *testing.T, e *agEnv, ws, conn uuid.UUID) string {
	t.Helper()
	var h string
	e.db.Raw(`SELECT secret_hash FROM agent_event_stream WHERE workspace_id = ? AND connector_id = ?`, ws, conn).Scan(&h)
	return h
}

// Item 5: enable is idempotent (a secret only when it turned the stream on),
// rotate is explicit, the old POST still enables-or-rotates (Deprecation),
// GET reports the setup stages; B gets 404 on A's connector everywhere; an
// enable's answer (a secret) is never kept by write recovery.
func TestA4EventStreamEnableRotateSetup(t *testing.T) {
	e := agSetup(t)
	a, b := e.gov("a4-stream-a"), e.gov("a4-stream-b")
	t.Cleanup(func() {
		for _, ws := range []uuid.UUID{a.ws, b.ws} {
			e.db.Exec(`DELETE FROM agent_event_stream WHERE workspace_id = ?`, ws)
			e.db.Exec(`DELETE FROM iga_operation WHERE workspace_id = ?`, ws)
		}
	})
	tok := e.api.token(a.ws, a.author, a.authorMember, a4AdminScopes)
	tokB := e.api.token(b.ws, b.author, b.authorMember, a4AdminScopes)
	// The legacy POST and the GET are mounted by routes.go (not
	// SetupIGARoutes): mount them as production does.
	legacy := platform.NewAgentRuntimeIngestController(e.db)
	e.api.eng.POST("/authsec/discovery/aws/connectors/:id/event-stream", middlewares.AuthMiddleware(),
		middlewares.Require("discovery", "admin"), legacy.CreateEventStream)
	e.api.eng.GET("/authsec/discovery/aws/connectors/:id/event-stream", middlewares.AuthMiddleware(),
		middlewares.Require("discovery", "read"), legacy.GetEventStream)

	// B cannot enable, rotate or read A's stream.
	for _, p := range []string{"/enable", "/rotate"} {
		if code, body, _, _ := a4Call(t, e, http.MethodPost, a4StreamPath(a.conn, p), tokB, "", nil); code != http.StatusNotFound {
			t.Fatalf("B %s on A's connector: %d %v", p, code, body)
		}
	}
	// Rotate before enable: 409.
	if code, body, _, _ := a4Call(t, e, http.MethodPost, a4StreamPath(a.conn, "/rotate"), tok, "", nil); code != http.StatusConflict ||
		digs(body, "error", "code") != "event_stream_not_enabled" {
		t.Fatalf("rotate before enable: %d %v", code, body)
	}
	// First enable: the secret, once.
	key := "a4-enable-" + uuid.NewString()
	code, body, _, hdr := a4Call(t, e, http.MethodPost, a4StreamPath(a.conn, "/enable"), tok, key, nil)
	secret := digs(body, "data", "secret")
	if code != http.StatusOK || dig(body, "data", "enabled") != true || len(secret) < 10 || hdr.Get("Cache-Control") != "no-store" {
		t.Fatalf("first enable: %d %v", code, body)
	}
	h1 := a4SecretHash(t, e, a.ws, a.conn)
	sum := sha256.Sum256([]byte(secret))
	if h1 != hex.EncodeToString(sum[:]) {
		t.Fatal("the stored hash is not the returned secret's")
	}
	// The kept operation holds no secret; a replay is refused, never the secret again.
	var stored []byte
	var withheld string
	e.db.Raw(`SELECT response_body, result_withheld FROM iga_operation WHERE workspace_id = ? AND idempotency_key = ?`, a.ws, key).Row().Scan(&stored, &withheld)
	if len(stored) != 0 || withheld != "secret" {
		t.Fatalf("an enable's answer was kept: %q withheld=%q", stored, withheld)
	}
	if code, body, _, _ := a4Call(t, e, http.MethodPost, a4StreamPath(a.conn, "/enable"), tok, key, nil); code != http.StatusConflict ||
		digs(body, "error", "code") != "idempotency_result_not_kept" {
		t.Fatalf("replayed enable: %d %v", code, body)
	}
	// Enable again (a retry under a new key, or a second click): no rotation.
	code, body, _, _ = a4Call(t, e, http.MethodPost, a4StreamPath(a.conn, "/enable"), tok, "", map[string]any{"silent_after_minutes": 60})
	if code != http.StatusOK || dig(body, "data", "enabled") != false || dig(body, "data", "secret") != nil ||
		dig(body, "data", "stream", "silent_after_minutes") != float64(60) {
		t.Fatalf("second enable: %d %v", code, body)
	}
	if a4SecretHash(t, e, a.ws, a.conn) != h1 {
		t.Fatal("a second enable rotated the secret")
	}
	// Rotate: a new secret.
	code, body, _, _ = a4Call(t, e, http.MethodPost, a4StreamPath(a.conn, "/rotate"), tok, "", nil)
	if code != http.StatusOK || dig(body, "data", "rotated") != true || digs(body, "data", "secret") == secret {
		t.Fatalf("rotate: %d %v", code, body)
	}
	h2 := a4SecretHash(t, e, a.ws, a.conn)
	if h2 == h1 {
		t.Fatal("rotate kept the secret")
	}
	// B's own stream is B's; A's is untouched by B's enable.
	if code, body, _, _ := a4Call(t, e, http.MethodPost, a4StreamPath(b.conn, "/enable"), tokB, "", nil); code != http.StatusOK || dig(body, "data", "enabled") != true {
		t.Fatalf("B's own enable: %d %v", code, body)
	}
	if a4SecretHash(t, e, a.ws, a.conn) != h2 {
		t.Fatal("B's enable changed A's stream")
	}
	// The old POST, deprecated: on an active stream it no longer rotates
	// (DECISION F4-11); it answers like enable.
	code, body, _, hdr = a4Call(t, e, http.MethodPost, a4StreamPath(a.conn, ""), tok, "", nil)
	if code != http.StatusOK || dig(body, "data", "rotated") != false || dig(body, "data", "enabled") != false ||
		dig(body, "data", "secret") != nil || hdr.Get("Deprecation") != "true" || dig(body, "meta", "deprecated") == nil {
		t.Fatalf("old POST: %d %v %v", code, body, hdr)
	}
	if a4SecretHash(t, e, a.ws, a.conn) != h2 {
		t.Fatal("the old POST rotated an active stream")
	}

	// GET: setup stages in order; the fixture's connector has a published
	// scan; nothing delivered yet.
	code, body, _, _ = a4Call(t, e, http.MethodGet, a4StreamPath(a.conn, ""), tok, "", nil)
	stages, _ := dig(body, "data", "setup", "stages").([]any)
	if code != http.StatusOK || len(stages) != 9 {
		t.Fatalf("GET setup: %d %v", code, dig(body, "data", "setup"))
	}
	want := []string{"role_verified", "first_scan", "graph_published", "stack_launched", "trail_logging", "rule_ready",
		"destination_ready", "delivery_healthy", "events_received"}
	for i, s := range stages {
		m := s.(map[string]any)
		if m["stage"] != want[i] {
			t.Fatalf("stage %d: %v", i, m)
		}
	}
	if st := stages[1].(map[string]any); st["state"] != "done" || st["ref"] != a.run.String() {
		t.Fatalf("first scan: %v", st)
	}
	// Nothing read from AWS here (no probe): the prerequisites are not
	// verified, so events are blocked, never "wait" (AWS unified onboarding P1).
	if st := stages[8].(map[string]any); st["state"] != "blocked" || st["reason_code"] != "blocked_by_prerequisite" {
		t.Fatalf("events before delivery: %v", st)
	}
	if code, _, _, _ := a4Call(t, e, http.MethodGet, a4StreamPath(a.conn, ""), tokB, "", nil); code != http.StatusNotFound {
		t.Fatalf("B reading A's setup: %d", code)
	}
}

// Item 3: a 202 carries pending_change_id (= the waiting object's id, the
// inbox's) and pending_kind; an applied change carries both null.
func TestA4PendingChangeIDOnSecondPersonAnswers(t *testing.T) {
	e := agSetup(t)
	a, b := e.gov("a4-pending-a"), e.gov("a4-pending-b")
	e.grant(a, a.author, "governance:approve")
	e.grant(a, a.approver, "governance:approve")
	tok := e.api.token(a.ws, a.author, a.authorMember, a1Scopes)
	tokB := e.api.token(b.ws, b.author, b.authorMember, a1Scopes)

	code, body := arCall(t, e.api, http.MethodPut, "/alert-settings", tok, map[string]any{
		"detections": map[string]any{"D5": map[string]any{"n": 5}}, "reason": "tighter"})
	if v, ok := body["pending_change_id"]; code != http.StatusOK || !ok || v != nil || body["pending_kind"] != nil {
		t.Fatalf("applied: %d %v", code, body)
	}
	code, body = arCall(t, e.api, http.MethodPut, "/alert-settings", tok, map[string]any{
		"detections": map[string]any{"D1": map[string]any{"enabled": false}}, "reason": "noisy"})
	id := digs(body, "pending_change_id")
	if code != http.StatusAccepted || id == "" || id != digs(body, "pending_version", "id") || body["pending_kind"] != "detection_rule_version" {
		t.Fatalf("pending: %d %v", code, body)
	}
	// The id is the inbox's.
	code, inbox, _, _ := a4Call(t, e, http.MethodGet, "/api/iga/v1/approvals?kind=detection_rule_version", tok, "", nil)
	found := false
	for _, r := range func() []any { l, _ := inbox["data"].([]any); return l }() {
		if m, _ := r.(map[string]any); m != nil && m["id"] == id {
			found = true
		}
	}
	if code != http.StatusOK || !found {
		t.Fatalf("pending_change_id %s not in the inbox: %d %v", id, code, inbox)
	}
	// B: not in B's inbox, and B cannot approve it.
	if code, _ := arCall(t, e.api, http.MethodPost, "/alert-settings/versions/"+id+"/approve", tokB, nil); code != http.StatusNotFound {
		t.Fatalf("B approving A's pending id: %d", code)
	}
}

// Item 6: the alert detail attributes the subject, the window, its
// coverage and the subject's calls (succeeded / refused / failed, and after
// the window); another key's and B's calls never count; B gets 404.
func TestA4AlertAttribution(t *testing.T) {
	e := agSetup(t)
	a, b := e.gov("a4-attr-a"), e.gov("a4-attr-b")
	t.Cleanup(func() {
		for _, ws := range []uuid.UUID{a.ws, b.ws} {
			e.db.Exec(`DELETE FROM agent_evidence_event WHERE workspace_id = ?`, ws)
		}
	})
	tok := e.api.token(a.ws, a.author, a.authorMember, a1Scopes)
	tokB := e.api.token(b.ws, b.author, b.authorMember, a1Scopes)
	al := a1Alert(t, a)
	from := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second)
	to := from.Add(time.Hour)
	const key, other = "AKIAA4TESTKEY00001", "AKIAA4OTHERKEY0002"
	p3exec(t, e.db, `UPDATE agent_alert SET session_key = ?, access_key_id = ?, first_seen = ?, last_seen = ? WHERE workspace_id = ? AND id = ?`,
		"key:"+key, key, from, to, a.ws, al)
	ev := func(ws, conn uuid.UUID, k, outcome string, at time.Time) {
		id := uuid.NewString()
		sum := sha256.Sum256([]byte(id))
		p3exec(t, e.db, `INSERT INTO agent_evidence_event (workspace_id, provider, source, event_id, connector_id, event_time, outcome, raw_hash, access_key_id)
			VALUES (?, 'aws', 'cloudtrail_poll', ?, ?, ?, ?, ?, ?)`, ws, id, conn, at, outcome, hex.EncodeToString(sum[:]), k)
	}
	in := from.Add(10 * time.Minute)
	ev(a.ws, a.conn, key, "success", in)
	ev(a.ws, a.conn, key, "success", in.Add(time.Minute))
	ev(a.ws, a.conn, key, "denied", in.Add(2*time.Minute))
	ev(a.ws, a.conn, key, "error", in.Add(3*time.Minute))
	ev(a.ws, a.conn, key, "success", to.Add(30*time.Minute)) // still happening
	ev(a.ws, a.conn, other, "success", in)                   // another key
	ev(b.ws, b.conn, key, "success", in)                     // B's

	code, body := arCall(t, e.api, http.MethodGet, "/alerts/"+al.String(), tok, nil)
	att, _ := dig(body, "data", "attribution").(map[string]any)
	if code != http.StatusOK || att == nil {
		t.Fatalf("detail: %d %v", code, body)
	}
	if digs(att, "subject", "kind") != "access_key" || digs(att, "subject", "access_key_id") != key {
		t.Fatalf("subject: %v", att["subject"])
	}
	calls := att["calls"].(map[string]any)
	if calls["succeeded"] != float64(2) || calls["refused"] != float64(1) || calls["failed"] != float64(1) || calls["total"] != float64(4) ||
		calls["basis"] != "evidence_store" || calls["complete"] != true || dig(calls, "after_window", "succeeded") != float64(1) {
		t.Fatalf("calls: %v", calls)
	}
	if digs(att, "coverage", "state") != "available" || att["correlation"] != nil {
		t.Fatalf("coverage/correlation: %v %v", att["coverage"], att["correlation"])
	}
	if w := att["window"].(map[string]any); w["from"] == nil || w["to"] == nil {
		t.Fatalf("window: %v", w)
	}
	// A silence of the connector during the window degrades it.
	cov := uuid.New()
	p3exec(t, e.db, `INSERT INTO agent_alert (id, workspace_id, connector_id, identity_id, subject_label, detection, severity, title, dedupe_key, first_seen, last_seen)
		SELECT ?, workspace_id, connector_id, identity_id, subject_label, 'COV-01', 'medium', 'silent', ?, ?, ? FROM agent_alert WHERE workspace_id = ? AND id = ?`,
		cov, "cov:"+cov.String(), from.Add(5*time.Minute), from.Add(5*time.Minute), a.ws, al)
	_, body = arCall(t, e.api, http.MethodGet, "/alerts/"+al.String(), tok, nil)
	if digs(body, "data", "attribution", "coverage", "state") != "degraded" {
		t.Fatalf("silent window: %v", dig(body, "data", "attribution", "coverage"))
	}
	if code, _ := arCall(t, e.api, http.MethodGet, "/alerts/"+al.String(), tokB, nil); code != http.StatusNotFound {
		t.Fatalf("B reading A's alert: %d", code)
	}
}

// Capabilities: the console block declares each contract (any token).
func TestA4ConsoleCapabilities(t *testing.T) {
	e := agSetup(t)
	a := e.gov("a4-caps")
	tok := e.api.token(a.ws, a.author, a.authorMember, a1Scopes)
	code, body, _, _ := a4Call(t, e, http.MethodGet, "/api/iga/v1/capabilities", tok, "", nil)
	c, _ := dig(body, "data", "console").(map[string]any)
	if code != http.StatusOK || c == nil {
		t.Fatalf("capabilities: %d %v", code, body)
	}
	if dig(c, "write_recovery", "available") != true || dig(c, "write_recovery", "header") != "Idempotency-Key" {
		t.Fatalf("write_recovery: %v", c["write_recovery"])
	}
	for _, k := range []string{"pending_answers", "links", "event_stream_setup", "alert_attribution", "fix_progress", "pending_contracts"} {
		if c[k] == nil {
			t.Errorf("console.%s missing", k)
		}
	}
}
