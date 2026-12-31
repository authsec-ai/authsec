package integration

// PR #114 review §2 "Write recovery and console contracts" and "Release", N4
// (SPEC-authsec-iga-backend.md §5.4 items 1-2):
//   - the reservation model: POST /operations, its states (reserved,
//     in_progress, completed, abandoned, needs_reconciliation,
//     reconcile_failed), ?mine=1, 403 operation_not_yours for another
//     person's key and 404 for another workspace's;
//   - preview_revision required from the new console, optional for today's;
//   - containment and fix reads show when a step is retried next, and never
//     for an unknown outcome.
//
// Needs IGA_TEST_DSN (skipped otherwise).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"

	platform "github.com/authsec-ai/authsec/controllers/platform"
	"github.com/authsec-ai/authsec/internal/agentcontain"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/middlewares"
	"github.com/authsec-ai/authsec/services"
)

type n4OpsEnv struct {
	t    *testing.T
	eng  *gin.Engine
	mu   sync.Mutex
	runs map[string]int
	ws   uuid.UUID
	user string
}

func newN4OpsEnv(t *testing.T, db *gorm.DB) *n4OpsEnv {
	gin.SetMode(gin.TestMode)
	e := &n4OpsEnv{t: t, runs: map[string]int{}}
	platform.SetOperationsDB(func() *gorm.DB { return db })
	eng := gin.New()
	eng.Use(middlewares.RecoveryMiddleware())
	g := eng.Group("/api/iga/v1")
	g.Use(func(c *gin.Context) {
		tenancy.Set(c, tenancy.Context{WorkspaceID: e.ws, PrincipalKind: "user"})
		c.Set("user_id", e.user)
		c.Set("client_id", "console")
		c.Next()
	})
	g.POST("/agent-runtime/alerts/:id/resolve", platform.TierGuard(), func(c *gin.Context) {
		e.mu.Lock()
		e.runs[c.Param("id")]++
		e.mu.Unlock()
		c.JSON(http.StatusOK, gin.H{"data": gin.H{"id": c.Param("id")}})
	})
	ctl := &platform.IGAOperationsController{}
	g.GET("/operations/:key", ctl.GetOperation)
	g.GET("/operations", ctl.ListOperations)
	g.POST("/operations", ctl.ReserveOperation)
	e.eng = eng
	return e
}

func (e *n4OpsEnv) as(ws uuid.UUID, user string) *n4OpsEnv { e.ws, e.user = ws, user; return e }

func (e *n4OpsEnv) do(method, path, key string, body any) (int, map[string]any) {
	e.t.Helper()
	var rd *bytes.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	} else {
		rd = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rd)
	req.Header.Set("Content-Type", "application/json")
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	w := httptest.NewRecorder()
	e.eng.ServeHTTP(w, req)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func n4Path(id string) string { return "/api/iga/v1/agent-runtime/alerts/" + id + "/resolve" }

var n4WriteBody = map[string]any{"outcome": "benign"}

func (e *n4OpsEnv) reserve(key, id string) (int, map[string]any) {
	return e.do(http.MethodPost, "/api/iga/v1/operations", "", map[string]any{"key": key, "method": "POST", "path": n4Path(id),
		"body": n4WriteBody, "deadline_seconds": 60})
}

func (e *n4OpsEnv) write(key, id string) (int, map[string]any) {
	return e.do(http.MethodPost, n4Path(id), key, n4WriteBody)
}

func (e *n4OpsEnv) read(key string) (int, map[string]any) {
	return e.do(http.MethodGet, "/api/iga/v1/operations/"+key, "", nil)
}

func (e *n4OpsEnv) ran(id string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.runs[id]
}

func TestN4OperationReservationLifecycle(t *testing.T) {
	db := igaDB(t)
	e := newN4OpsEnv(t, db)
	wsA, wsB := newWorkspace(t, db, "n4-ops-a"), newWorkspace(t, db, "n4-ops-b")
	t.Cleanup(func() { db.Exec(`DELETE FROM iga_operation WHERE workspace_id IN (?, ?)`, wsA, wsB) })
	alice, bob, carol := uuid.NewString(), uuid.NewString(), uuid.NewString()
	store := services.NewIGAOperations(db)
	ctx := context.Background()
	sweep := func(ws uuid.UUID) services.OperationSweepResult {
		t.Helper()
		r, err := store.SweepOperations(ctx, ws)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	// inFlightPastDeadline: the write started (under the reservation) and its
	// process died; its deadline and stale window have passed.
	inFlightPastDeadline := func(key string) {
		t.Helper()
		if err := db.Exec(`UPDATE iga_operation SET state = 'in_progress', started_at = now() - interval '10 minutes',
			route = '/api/iga/v1/agent-runtime/alerts/:id/resolve', deadline_at = now() - interval '1 minute'
			WHERE workspace_id = ? AND idempotency_key = ?`, wsA, key).Error; err != nil {
			t.Fatal(err)
		}
	}
	state := func(key string) map[string]any {
		t.Helper()
		code, op := e.read(key)
		if code != http.StatusOK {
			t.Fatalf("read %s: %d %v", key, code, op)
		}
		return op["data"].(map[string]any)
	}

	// 1. Reserve, reserve again, the write runs once under it, a repeat replays.
	e.as(wsA, alice)
	id, key := "ok-"+uuid.NewString(), "n4-ok-"+uuid.NewString()
	code, body := e.reserve(key, id)
	if code != http.StatusCreated || digs(body, "data", "state") != "reserved" || dig(body, "data", "reserved") != true ||
		dig(body, "data", "deadline_at") == nil || digs(body, "data", "rerun") != "starts_on_first_write" {
		t.Fatalf("reserve: %d %v", code, body)
	}
	if code, body := e.reserve(key, id); code != http.StatusOK || digs(body, "data", "state") != "reserved" {
		t.Fatalf("reserve again: %d %v", code, body)
	}
	if code, body := e.reserve(key, "other-"+uuid.NewString()); code != http.StatusConflict || digs(body, "error", "code") != "idempotency_conflict" {
		t.Fatalf("reserve the key for another request: %d %v", code, body)
	}
	if code, body := e.write(key, id); code != http.StatusOK || e.ran(id) != 1 {
		t.Fatalf("write under the reservation: %d %v runs %d", code, body, e.ran(id))
	}
	if op := state(key); op["state"] != "completed" || op["reserved"] != true || digs(op, "result", "data", "id") != id {
		t.Fatalf("completed: %v", op)
	}
	if code, _ := e.write(key, id); code != http.StatusOK || e.ran(id) != 1 {
		t.Fatalf("replay ran the write: %d runs %d", code, e.ran(id))
	}

	// 2. The deadline passes before the write starts: abandoned, nothing runs.
	id2, key2 := "late-"+uuid.NewString(), "n4-late-"+uuid.NewString()
	e.reserve(key2, id2)
	p3exec(t, db, `UPDATE iga_operation SET deadline_at = now() - interval '1 second' WHERE workspace_id = ? AND idempotency_key = ?`, wsA, key2)
	if r := sweep(wsA); r.Abandoned != 1 {
		t.Fatalf("sweep: %+v", r)
	}
	if op := state(key2); op["state"] != "abandoned" || op["outcome_reason"] != "deadline_passed" || op["rerun"] != "never" {
		t.Fatalf("abandoned: %v", op)
	}
	if code, body := e.write(key2, id2); code != http.StatusConflict || digs(body, "error", "code") != "operation_abandoned" || e.ran(id2) != 0 {
		t.Fatalf("write after the deadline: %d %v runs %d", code, body, e.ran(id2))
	}

	// 3. In flight past the deadline: needs_reconciliation, never run again.
	id3, key3 := "lost-"+uuid.NewString(), "n4-lost-"+uuid.NewString()
	e.reserve(key3, id3)
	inFlightPastDeadline(key3)
	if r := sweep(wsA); r.NeedsReconciliation != 1 {
		t.Fatalf("sweep: %+v", r)
	}
	if op := state(key3); op["state"] != "needs_reconciliation" || op["outcome_reason"] != "in_flight_past_deadline" {
		t.Fatalf("needs_reconciliation: %v", op)
	}
	if code, body := e.write(key3, id3); code != http.StatusConflict || digs(body, "error", "code") != "operation_outcome_unknown" ||
		digs(body, "error", "detail", "operation", "state") != "needs_reconciliation" || e.ran(id3) != 0 {
		t.Fatalf("repeat of needs_reconciliation: %d %v runs %d", code, body, e.ran(id3))
	}

	// 4. Reconcile: a reconciler that keeps failing ends reconcile_failed;
	// one that reads "applied" completes it; "not applied" abandons it.
	restore := services.RegisterOperationReconciler(http.MethodPost, "/api/iga/v1/agent-runtime/alerts/:id/resolve",
		func(_ context.Context, _ *gorm.DB, _ uuid.UUID, _ *services.Operation, params map[string]string) (services.OperationReconcileResult, error) {
			switch {
			case strings.HasPrefix(params["id"], "rfail-"):
				return services.OperationReconcileResult{}, errors.New("the record could not be read")
			case strings.HasPrefix(params["id"], "rok-"):
				return services.OperationReconcileResult{Outcome: services.OperationReconcileApplied}, nil
			case strings.HasPrefix(params["id"], "rno-"):
				return services.OperationReconcileResult{Outcome: services.OperationReconcileNotApplied}, nil
			}
			return services.OperationReconcileResult{Outcome: services.OperationReconcileUnknown, Detail: "cannot tell"}, nil
		})
	t.Cleanup(restore)
	// key3 ("lost-") reads unknown on the first sweep below.
	idF, keyF := "rfail-"+uuid.NewString(), "n4-rfail-"+uuid.NewString()
	idOK, keyOK := "rok-"+uuid.NewString(), "n4-rok-"+uuid.NewString()
	idNo, keyNo := "rno-"+uuid.NewString(), "n4-rno-"+uuid.NewString()
	for _, k := range [][2]string{{keyF, idF}, {keyOK, idOK}, {keyNo, idNo}} {
		e.reserve(k[0], k[1])
		inFlightPastDeadline(k[0])
	}
	sweep(wsA)
	if op := state(keyF); op["state"] != "needs_reconciliation" || op["reconcile_attempts"] != float64(1) ||
		!strings.Contains(op["reconcile_error"].(string), "could not be read") {
		t.Fatalf("first reconcile failure: %v", op)
	}
	if op := state(key3); op["state"] != "reconcile_failed" || op["reconcile_error"] != "cannot tell" {
		t.Fatalf("reconcile cannot decide: %v", op)
	}
	if op := state(keyOK); op["state"] != "completed" || op["reconcile_outcome"] != "applied" || op["result_withheld"] != "reconciled" {
		t.Fatalf("reconciled applied: %v", op)
	}
	if op := state(keyNo); op["state"] != "abandoned" || op["outcome_reason"] != "reconciled_not_applied" {
		t.Fatalf("reconciled not applied: %v", op)
	}
	sweep(wsA)
	sweep(wsA)
	if op := state(keyF); op["state"] != "reconcile_failed" || op["reconcile_attempts"] != float64(3) {
		t.Fatalf("reconcile_failed after the last attempt: %v", op)
	}
	sweep(wsA) // nothing more is tried
	if op := state(keyF); op["reconcile_attempts"] != float64(3) {
		t.Fatalf("reconcile tried past its attempts: %v", op)
	}
	if code, body := e.write(keyF, idF); code != http.StatusConflict || digs(body, "error", "code") != "operation_outcome_unknown" ||
		digs(body, "error", "detail", "operation", "state") != "reconcile_failed" || e.ran(idF) != 0 {
		t.Fatalf("repeat of reconcile_failed: %d %v", code, body)
	}
	if code, body := e.write(keyOK, idOK); code != http.StatusConflict || digs(body, "error", "code") != "idempotency_result_not_kept" || e.ran(idOK) != 0 {
		t.Fatalf("repeat of a reconciled operation: %d %v", code, body)
	}
	if code, body := e.write(keyNo, idNo); code != http.StatusConflict || digs(body, "error", "code") != "operation_abandoned" || e.ran(idNo) != 0 {
		t.Fatalf("repeat of a not-applied operation: %d %v", code, body)
	}

	// 5. Another person of the workspace: 403 operation_not_yours on the
	// read, the write (never a new operation) and a reservation; a
	// header-only key too.
	hid, hkey := "hdr-"+uuid.NewString(), "n4-hdr-"+uuid.NewString()
	if code, _ := e.write(hkey, hid); code != http.StatusOK {
		t.Fatalf("header-only write: %d", code)
	}
	e.as(wsA, bob)
	for _, k := range [][2]string{{key, id}, {hkey, hid}, {key2, id2}} {
		if code, body := e.read(k[0]); code != http.StatusForbidden || digs(body, "error", "code") != "operation_not_yours" {
			t.Fatalf("bob reads alice's %s: %d %v", k[0], code, body)
		}
		before := e.ran(k[1])
		if code, body := e.write(k[0], k[1]); code != http.StatusForbidden || digs(body, "error", "code") != "operation_not_yours" || e.ran(k[1]) != before {
			t.Fatalf("bob writes under alice's %s: %d %v", k[0], code, body)
		}
		if code, body := e.reserve(k[0], k[1]); code != http.StatusForbidden || digs(body, "error", "code") != "operation_not_yours" {
			t.Fatalf("bob reserves alice's %s: %d %v", k[0], code, body)
		}
	}
	bobKey := "n4-bob-" + uuid.NewString()
	if code, _ := e.reserve(bobKey, "bob-"+uuid.NewString()); code != http.StatusCreated {
		t.Fatalf("bob's own reservation: %d", code)
	}

	// 6. ?mine=1: only alice's, newest first, paginated; mine is required.
	e.as(wsA, alice)
	if code, _ := e.do(http.MethodGet, "/api/iga/v1/operations", "", nil); code != http.StatusBadRequest {
		t.Fatalf("list without mine=1: %d", code)
	}
	seen := map[string]bool{}
	cursor := ""
	for page := 0; page < 10; page++ {
		path := "/api/iga/v1/operations?mine=1&limit=3"
		if cursor != "" {
			path += "&cursor=" + cursor
		}
		code, body := e.do(http.MethodGet, path, "", nil)
		if code != http.StatusOK {
			t.Fatalf("list: %d %v", code, body)
		}
		for _, it := range body["data"].([]any) {
			k := it.(map[string]any)["key"].(string)
			if seen[k] {
				t.Fatalf("%s listed twice", k)
			}
			if it.(map[string]any)["result"] != nil {
				t.Fatalf("the list carries a result: %v", it)
			}
			seen[k] = true
		}
		next, _ := dig(body, "meta", "next_cursor").(string)
		if next == "" {
			break
		}
		cursor = next
	}
	for _, k := range []string{key, key2, key3, keyF, keyOK, keyNo, hkey} {
		if !seen[k] {
			t.Fatalf("alice's %s not listed (%d listed)", k, len(seen))
		}
	}
	if seen[bobKey] || len(seen) != 7 {
		t.Fatalf("the list is not alice's alone: %v", seen)
	}

	// 7. Another workspace: A's key is unknown there (404), its list is
	// empty, and the same key in B is B's own operation.
	e.as(wsB, carol)
	if code, _ := e.read(key); code != http.StatusNotFound {
		t.Fatalf("workspace B reads A's operation: %d", code)
	}
	if code, body := e.do(http.MethodGet, "/api/iga/v1/operations?mine=1", "", nil); code != http.StatusOK || len(body["data"].([]any)) != 0 {
		t.Fatalf("workspace B's list: %d %v", code, body)
	}
	idB := "b-" + uuid.NewString()
	if code, _ := e.write(key, idB); code != http.StatusOK || e.ran(idB) != 1 {
		t.Fatalf("B's own operation under the same key: %d", code)
	}
}

// Item 2: the new console (X-AuthSec-Client: iga-console/<v>) must send the
// preview's revision on a stop and on a fix apply; today's console need not.
func TestN4PreviewRevisionRequiredForNewConsole(t *testing.T) {
	t.Setenv("JWT_DEF_SECRET", "n4-int-preview-secret")
	ctx := context.Background()

	// Stops (the controller sets RequireRevision from the header).
	l := newACLab(t)
	a, b := l.tenant("n4-rev-a"), l.tenant("n4-rev-b")
	req := services.AgentContainRequest{IdentityID: a.identity.String(), WorkloadIDs: []string{a.lambda.String()},
		Level: agentcontain.LevelWorkload, Reason: "n4", RequireRevision: true}
	_, err := l.svc.Contain(ctx, a.g.ws, a.g.author, req)
	if ge := a4GovErr(t, err); ge.Status != http.StatusBadRequest || ge.Code != services.GovCodePreviewRevisionRequired {
		t.Fatalf("new console without a revision: %+v", ge)
	}
	var n int64
	l.db.Table("agent_containment").Where("workspace_id = ?", a.g.ws).Count(&n)
	if n != 0 {
		t.Fatal("a refused stop recorded a containment")
	}
	p, err := l.svc.Preview(ctx, a.g.ws, services.AgentContainPreviewRequest{IdentityID: a.identity.String(), WorkloadIDs: []string{a.lambda.String()}})
	if err != nil || p.PreviewRevision == nil {
		t.Fatalf("preview: %v", err)
	}
	req.PreviewRevision = *p.PreviewRevision
	if _, err := l.svc.Contain(ctx, a.g.ws, a.g.author, req); err != nil {
		t.Fatalf("new console with the revision: %v", err)
	}
	// Today's console: no revision, runs as before.
	if _, err := l.svc.Contain(ctx, b.g.ws, b.g.author, services.AgentContainRequest{IdentityID: b.identity.String(),
		WorkloadIDs: []string{b.lambda.String()}, Level: agentcontain.LevelWorkload, Reason: "today"}); err != nil {
		t.Fatalf("today's console without a revision: %v", err)
	}

	// Fixes, over HTTP (the header is read by the controller).
	db := l.db
	w := remSeed(t, db, "n4rev", true)
	o := remSeed(t, db, "n4revo", true)
	setup := func(x *remWorld) string {
		pol := x.fake.PolicyARN("/", "S3Wide")
		x.fake.AddPolicy(pol, remS3Doc, nil)
		r := x.fake.AddRole(strings.TrimPrefix(x.roleARN, "arn:aws:iam::"+x.account+":role/"), nil)
		r.Attached = []string{pol}
		return pol
	}
	api := newRemAPI(t, db)
	create := func(x *remWorld) string {
		t.Helper()
		remInstall(t, db, x.fake, nil)
		code, body := api.as(x.ws, x.requester, x.requesterM).do("POST", "/remediations", map[string]any{"kind": "remove_grant", "reason": "x",
			"target": map[string]any{"ref": x.roleARN, "detail": map[string]any{"policy_arn": setup(x)}}})
		if code != 200 || remData(body)["preview_revision"] == nil {
			t.Fatalf("create: %d %v", code, body)
		}
		return remData(body)["id"].(string)
	}
	apply := func(x *remWorld, id, client string, body map[string]any) (int, map[string]any) {
		t.Helper()
		api.as(x.ws, x.requester, x.requesterM)
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest(http.MethodPost, "/api/iga/v1/remediations/"+id+"/apply", bytes.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
		if client != "" {
			r.Header.Set("X-AuthSec-Client", client)
		}
		rec := httptest.NewRecorder()
		api.eng.ServeHTTP(rec, r)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	id := create(w)
	if code, body := apply(w, id, "iga-console/2.0.0", map[string]any{"reason": "go"}); code != http.StatusBadRequest ||
		remErrCode(body) != services.GovCodePreviewRevisionRequired {
		t.Fatalf("new console applies without a revision: %d %v", code, body)
	}
	_, got := api.as(w.ws, w.requester, w.requesterM).do("GET", "/remediations/"+id, nil)
	rev := remData(got)["preview_revision"]
	if remData(got)["state"] != "draft" || rev == nil {
		t.Fatalf("the refused apply changed the fix: %v", got)
	}
	if code, body := apply(w, id, "iga-console/2.0.0", map[string]any{"reason": "go", "preview_revision": rev}); code != http.StatusOK {
		t.Fatalf("new console applies with the revision: %d %v", code, body)
	}
	// Today's console (no header, or a header naming no known console).
	oid := create(o)
	// It is never asked for a revision; since SecOps L1 it is told a
	// second person is needed (409 second_person_required, the change
	// recorded) instead of a 200 it cannot read.
	if code, body := apply(o, oid, "some-other-tool/1", map[string]any{"reason": "today"}); code != http.StatusConflict ||
		digs(body, "error", "code") != "second_person_required" {
		t.Fatalf("today's console applies without a revision: %d %v", code, body)
	}
}

// Release / fix retry time: reads show the next retry, the attempts and the
// last error, and never a retry for an unknown outcome.
func TestN4RetryTimeOnStopAndFixReads(t *testing.T) {
	ctx := context.Background()
	l := newACLab(t)
	a, b := l.tenant("n4-retry-a"), l.tenant("n4-retry-b")
	c, err := l.svc.Contain(ctx, a.g.ws, a.g.author, services.AgentContainRequest{IdentityID: a.identity.String(),
		WorkloadIDs: []string{a.lambda.String()}, Level: agentcontain.LevelWorkload, Reason: "n4"})
	if err != nil {
		t.Fatal(err)
	}
	if got := l.runOnly(a.g.ws, c.ID); got.State != agentcontain.StateContained {
		t.Fatalf("contained: %s", got.State)
	}
	// A release whose restore was refused, retried by the queued job.
	next := time.Now().Add(5 * time.Minute).UTC().Truncate(time.Second)
	p3exec(t, l.db, `UPDATE agent_containment SET state = 'releasing', release_requested_at = now() WHERE workspace_id = ? AND id = ?`, a.g.ws, c.ID)
	p3exec(t, l.db, `UPDATE agent_containment_step SET state = 'restore_failed', error = 'Throttling', attempts = 2, in_flight_at = NULL
		WHERE workspace_id = ? AND containment_id = ?`, a.g.ws, c.ID)
	p3exec(t, l.db, `DELETE FROM iga_gov_job WHERE workspace_id = ? AND dedupe_key = ?`, a.g.ws, "agent_containment:"+c.ID.String())
	p3exec(t, l.db, `INSERT INTO iga_gov_job (workspace_id, kind, subject_id, dedupe_key, status, run_after, attempts, last_error)
		VALUES (?, 'agent_contain', ?, ?, 'queued', ?, 1, 'retry later: restoring')`, a.g.ws, c.ID, "agent_containment:"+c.ID.String(), next)
	v := l.get(a.g.ws, c.ID)
	if v.Retry == nil || !v.Retry.WillRetry || v.Retry.NextRetryAt == nil || !v.Retry.NextRetryAt.Equal(next) {
		t.Fatalf("containment retry: %+v", v.Retry)
	}
	if len(v.Steps) == 0 {
		t.Fatal("no steps")
	}
	for _, st := range v.Steps {
		r := st.Retry
		if r == nil || !r.WillRetry || r.NextRetryAt == nil || !r.NextRetryAt.Equal(next) || r.Attempts != 2 || r.LastError != "Throttling" ||
			r.Reason != services.RetryRetrying {
			t.Fatalf("release step retry: %+v", r)
		}
	}
	// The JSON carries it.
	raw, _ := json.Marshal(v)
	if !strings.Contains(string(raw), `"next_retry_at":"`+next.Format(time.RFC3339)) {
		t.Fatalf("the read's JSON has no next_retry_at: %s", raw)
	}
	// An unknown outcome (L3-6): never retried, no next time.
	p3exec(t, l.db, `UPDATE agent_containment SET state = 'containing', needs_attention_at = now() WHERE workspace_id = ? AND id = ?`, a.g.ws, c.ID)
	p3exec(t, l.db, `UPDATE agent_containment_step SET state = 'pending', in_flight_at = now(), error = '' WHERE workspace_id = ? AND containment_id = ?`, a.g.ws, c.ID)
	v = l.get(a.g.ws, c.ID)
	if v.Retry == nil || v.Retry.WillRetry || v.Retry.NextRetryAt != nil || v.Retry.Reason != services.RetryOutcomeUnknown {
		t.Fatalf("containment retry on an unknown outcome: %+v", v.Retry)
	}
	for _, st := range v.Steps {
		if r := st.Retry; r == nil || r.WillRetry || r.NextRetryAt != nil || r.Reason != services.RetryOutcomeUnknown {
			t.Fatalf("step retry on an unknown outcome: %+v", r)
		}
	}
	if _, err := l.svc.Get(ctx, b.g.ws, c.ID); govStatus(err) != http.StatusNotFound {
		t.Fatalf("B reads A's containment: %v", err)
	}

	// Fixes.
	db := l.db
	w := remSeed(t, db, "n4retry", true)
	remInstall(t, db, w.fake, nil)
	pol := w.fake.PolicyARN("/", "S3Wide")
	w.fake.AddPolicy(pol, remS3Doc, nil)
	w.fake.AddRole(strings.TrimPrefix(w.roleARN, "arn:aws:iam::"+w.account+":role/"), nil).Attached = []string{pol}
	api := newRemAPI(t, db)
	code, body := api.as(w.ws, w.requester, w.requesterM).do("POST", "/remediations", map[string]any{"kind": "remove_grant", "reason": "x",
		"target": map[string]any{"ref": w.roleARN, "detail": map[string]any{"policy_arn": pol}}})
	if code != 200 {
		t.Fatalf("create: %d %v", code, body)
	}
	id := remData(body)["id"].(string)
	step := func() map[string]any {
		t.Helper()
		code, body := api.as(w.ws, w.requester, w.requesterM).do("GET", "/remediations/"+id, nil)
		steps, _ := remData(body)["steps"].([]any)
		if code != 200 || len(steps) == 0 {
			t.Fatalf("read: %d %v", code, body)
		}
		return steps[0].(map[string]any)
	}
	if r := step()["retry"]; r != nil {
		t.Fatalf("a draft's step has a retry: %v", r)
	}
	// Applying, the step's write refused for now: retried at the next sweep.
	p3exec(t, db, `UPDATE agent_remediation SET state = 'applying', lease_until = NULL WHERE workspace_id = ? AND id = ?`, w.ws, id)
	p3exec(t, db, `UPDATE agent_remediation_step SET state = 'pending', attempts = 1, error = 'Throttling: rate exceeded'
		WHERE workspace_id = ? AND remediation_id = ? AND seq = 1`, w.ws, id)
	st := step()
	if dig(st, "retry", "will_retry") != true || dig(st, "retry", "next_retry_at") == nil || dig(st, "retry", "attempts") != float64(1) ||
		digs(st, "retry", "last_error") != "Throttling: rate exceeded" || digs(st, "retry", "reason") != services.RetryRetrying {
		t.Fatalf("applying step retry: %v", st["retry"])
	}
	// A deferred step: its due time.
	due := time.Now().Add(24 * time.Hour).UTC().Truncate(time.Second)
	p3exec(t, db, `UPDATE agent_remediation_step SET state = 'waiting', due_at = ? WHERE workspace_id = ? AND remediation_id = ? AND seq = 1`, due, w.ws, id)
	st = step()
	if at, _ := time.Parse(time.RFC3339, digs(st, "retry", "next_retry_at")); !at.Equal(due) || digs(st, "retry", "reason") != services.RetryDeferred {
		t.Fatalf("deferred step retry: %v", st["retry"])
	}
	// An unknown outcome (L3): never retried; a person applies it again.
	p3exec(t, db, `UPDATE agent_remediation SET state = 'needs_attention' WHERE workspace_id = ? AND id = ?`, w.ws, id)
	p3exec(t, db, `UPDATE agent_remediation_step SET state = 'needs_attention', due_at = NULL WHERE workspace_id = ? AND remediation_id = ? AND seq = 1`, w.ws, id)
	st = step()
	if dig(st, "retry", "will_retry") != false || dig(st, "retry", "next_retry_at") != nil || digs(st, "retry", "reason") != services.RetryOutcomeUnknown ||
		dig(st, "retry", "attempts") != float64(1) {
		t.Fatalf("unknown outcome step retry: %v", st["retry"])
	}
}
