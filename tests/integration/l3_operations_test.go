package integration

// PR #114 review fixes, L3 (review §1.5; SPEC-authsec-iga-backend.md §5.4
// item 1): write recovery never runs a handler again when its outcome is
// unknown. A tiered route (agent_alert.resolve's path) is served by a test
// handler that counts its runs and its external writes and answers as the
// case needs: 500, a panic, past the server's deadline, 403 before or after an
// external write, an answer whose recording fails, an operation left
// in_progress past its window. Each unknown outcome is recorded
// outcome_unknown, a repeat under the key is 409 operation_outcome_unknown
// with the operation id, and the handler ran exactly once. Workspace B never
// reads A's operation.
//
// Needs IGA_TEST_DSN (skipped otherwise).

import (
	"bytes"
	"encoding/json"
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
	"github.com/authsec-ai/authsec/internal/opsafety"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/middlewares"
)

type l3OpsEnv struct {
	t      *testing.T
	db     *gorm.DB
	eng    *gin.Engine
	mu     sync.Mutex
	runs   map[string]int
	writes map[string]int
	ws     uuid.UUID
	user   string
}

func newL3OpsEnv(t *testing.T, db *gorm.DB) *l3OpsEnv {
	gin.SetMode(gin.TestMode)
	e := &l3OpsEnv{t: t, db: db, runs: map[string]int{}, writes: map[string]int{}}
	platform.SetOperationsDB(func() *gorm.DB { return db })
	prevGrace := middlewares.TimeoutWriteGrace
	middlewares.TimeoutWriteGrace = 4 * time.Second
	t.Cleanup(func() { middlewares.TimeoutWriteGrace = prevGrace })
	eng := gin.New()
	eng.Use(middlewares.RecoveryMiddleware())
	eng.Use(middlewares.TimeoutMiddleware(1500 * time.Millisecond))
	g := eng.Group("/api/iga/v1")
	g.Use(func(c *gin.Context) {
		tenancy.Set(c, tenancy.Context{WorkspaceID: e.ws, PrincipalKind: "user"})
		c.Set("user_id", e.user)
		c.Set("client_id", "console")
		c.Next()
	})
	g.POST("/agent-runtime/alerts/:id/resolve", platform.TierGuard(), func(c *gin.Context) {
		id := c.Param("id")
		mode, _, _ := strings.Cut(id, "-")
		e.mu.Lock()
		e.runs[id]++
		e.mu.Unlock()
		write := func() bool {
			end, err := opsafety.BeginExternal(c.Request.Context())
			if err != nil {
				return false
			}
			defer end()
			e.mu.Lock()
			e.writes[id]++
			e.mu.Unlock()
			return true
		}
		switch mode {
		case "ok":
			write()
			c.JSON(http.StatusOK, gin.H{"data": gin.H{"id": id}})
		case "e500":
			write()
			c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "internal"}})
		case "panic":
			write()
			panic("boom after the write")
		case "slow":
			// The write is in flight when the deadline passes; the context
			// is not cancelled under it, and no second write may start.
			end, _ := opsafety.BeginExternal(c.Request.Context())
			e.mu.Lock()
			e.writes[id]++
			e.mu.Unlock()
			time.Sleep(2500 * time.Millisecond)
			end()
			write()
			<-c.Request.Context().Done()
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": gin.H{"code": "deadline"}})
		case "deny":
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": gin.H{"code": "forbidden"}})
		case "denyafter":
			write()
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": gin.H{"code": "forbidden"}})
		}
	})
	g.GET("/operations/:key", (&platform.IGAOperationsController{}).GetOperation)
	e.eng = eng
	return e
}

func (e *l3OpsEnv) call(method, path, key string) (int, map[string]any) {
	e.t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewReader([]byte(`{"outcome":"benign"}`)))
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

func (e *l3OpsEnv) count(id string) (int, int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.runs[id], e.writes[id]
}

func TestL3WriteRecoveryNeverRerunsAnUnknownOutcome(t *testing.T) {
	db := igaDB(t)
	e := newL3OpsEnv(t, db)
	wsA, wsB := newWorkspace(t, db, "l3-ops-a"), newWorkspace(t, db, "l3-ops-b")
	t.Cleanup(func() { db.Exec(`DELETE FROM iga_operation WHERE workspace_id IN (?, ?)`, wsA, wsB) })
	e.ws, e.user = wsA, uuid.NewString()
	path := func(id string) string { return "/api/iga/v1/agent-runtime/alerts/" + id + "/resolve" }

	for _, c := range []struct {
		mode, reason string
	}{
		{"e500", "server_error"},
		{"panic", "panic"},
		{"slow", "timeout"},
		{"denyafter", "refused_after_external_write"},
	} {
		id := c.mode + "-" + uuid.NewString()
		key := "l3-" + c.mode + "-" + uuid.NewString()
		first, fb := e.call(http.MethodPost, path(id), key)
		if first == http.StatusOK {
			t.Fatalf("%s: first answer 200", c.mode)
		}
		t.Logf("%s: first answer %d %v", c.mode, first, fb)
		code, op := e.call(http.MethodGet, "/api/iga/v1/operations/"+key, "")
		if code != http.StatusOK || digs(op, "data", "state") != "outcome_unknown" || digs(op, "data", "outcome_reason") != c.reason {
			t.Fatalf("%s: operation %d %v", c.mode, code, op)
		}
		for i := 0; i < 2; i++ {
			code, body := e.call(http.MethodPost, path(id), key)
			if code != http.StatusConflict || digs(body, "error", "code") != "operation_outcome_unknown" ||
				digs(body, "error", "detail", "operation_id") != key || digs(body, "error", "detail", "operation", "reason") != c.reason ||
				digs(body, "error", "detail", "reconcile", "read") != "/api/iga/v1/operations/"+key {
				t.Fatalf("%s: repeat %d: %d %v", c.mode, i, code, body)
			}
		}
		runs, writes := e.count(id)
		if runs != 1 || writes != 1 {
			t.Fatalf("%s: the handler ran %d times and wrote %d times; want exactly once", c.mode, runs, writes)
		}
	}

	// A refusal before any external write: failed, and the repeat runs again.
	id := "deny-" + uuid.NewString()
	key := "l3-deny-" + uuid.NewString()
	e.call(http.MethodPost, path(id), key)
	if code, op := e.call(http.MethodGet, "/api/iga/v1/operations/"+key, ""); code != http.StatusOK || digs(op, "data", "state") != "failed" {
		t.Fatalf("deny: %d %v", code, op)
	}
	e.call(http.MethodPost, path(id), key)
	if runs, writes := e.count(id); runs != 2 || writes != 0 {
		t.Fatalf("deny: runs %d writes %d", runs, writes)
	}

	// Recording the answer fails after it was sent: retried, then
	// outcome_unknown (before L3 it stayed in_progress and ran again later).
	if err := db.Exec(`CREATE OR REPLACE FUNCTION l3_refuse_finish() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF NEW.idempotency_key LIKE 'l3-finfail-%' AND NEW.state IN ('completed', 'failed') THEN
				RAISE EXCEPTION 'l3: recording refused';
			END IF;
			RETURN NEW;
		END $$`).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`CREATE TRIGGER l3_refuse_finish BEFORE UPDATE ON iga_operation FOR EACH ROW EXECUTE FUNCTION l3_refuse_finish()`).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		db.Exec(`DROP TRIGGER IF EXISTS l3_refuse_finish ON iga_operation`)
		db.Exec(`DROP FUNCTION IF EXISTS l3_refuse_finish()`)
	})
	id = "ok-" + uuid.NewString()
	key = "l3-finfail-" + uuid.NewString()
	if code, _ := e.call(http.MethodPost, path(id), key); code != http.StatusOK {
		t.Fatalf("finish failure: first answer %d", code)
	}
	// The record is retried for a few seconds after the answer went out.
	var op map[string]any
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if _, op = e.call(http.MethodGet, "/api/iga/v1/operations/"+key, ""); digs(op, "data", "state") != "in_progress" {
			break
		}
	}
	if digs(op, "data", "state") != "outcome_unknown" || digs(op, "data", "outcome_reason") != "finish_failed" {
		t.Fatalf("finish failure: operation %v", op)
	}
	if code, body := e.call(http.MethodPost, path(id), key); code != http.StatusConflict || digs(body, "error", "code") != "operation_outcome_unknown" {
		t.Fatalf("finish failure: repeat %d %v", code, body)
	}
	if runs, writes := e.count(id); runs != 1 || writes != 1 {
		t.Fatalf("finish failure: runs %d writes %d", runs, writes)
	}

	db.Exec(`DROP TRIGGER IF EXISTS l3_refuse_finish ON iga_operation`)

	// Workspace B never reads A's operation (another actor too).
	e.ws = wsB
	if code, _ := e.call(http.MethodGet, "/api/iga/v1/operations/"+key, ""); code != http.StatusNotFound {
		t.Fatalf("workspace B read A's operation: %d", code)
	}
	// B's own use of the same key is B's own operation: it runs.
	idB := "ok-" + uuid.NewString()
	if code, _ := e.call(http.MethodPost, path(idB), key); code != http.StatusOK {
		t.Fatalf("B's own key: %d", code)
	}
	if runs, _ := e.count(idB); runs != 1 {
		t.Fatalf("B's run: %d", runs)
	}
}
