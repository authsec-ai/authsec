package middlewares

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/authsec-ai/authsec/internal/opsafety"
)

// timeoutPanicChildEnv marks the child process that actually serves the
// panicking request. Before the fix the panic escaped on the timeout
// goroutine and killed the process, so the parent runs it out of process to
// observe that as a test failure rather than a crashed test binary.
const timeoutPanicChildEnv = "AUTHSEC_TIMEOUT_PANIC_CHILD"

func newTimeoutTestRouter(timeout time.Duration) *gin.Engine {
	r := gin.New()
	r.Use(RecoveryMiddleware())
	r.Use(TimeoutMiddleware(timeout))
	r.GET("/panic", func(c *gin.Context) {
		var m map[string]string
		m["boom"] = "x" // nil map write panics
	})
	r.GET("/slow", func(c *gin.Context) {
		time.Sleep(200 * time.Millisecond)
	})
	r.GET("/ok", func(c *gin.Context) {
		c.String(http.StatusOK, "ok")
	})
	return r
}

func TestTimeoutMiddleware_HandlerPanicBecomes500(t *testing.T) {
	if os.Getenv(timeoutPanicChildEnv) == "1" {
		r := newTimeoutTestRouter(5 * time.Second)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/panic", nil))
		if w.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", w.Code)
		}
		return
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestTimeoutMiddleware_HandlerPanicBecomes500$")
	cmd.Env = append(os.Environ(), timeoutPanicChildEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("handler panic was not turned into a 500 (process crashed or wrong status): %v\n%s", err, out)
	}
}

func TestTimeoutMiddleware_StillTimesOut(t *testing.T) {
	r := newTimeoutTestRouter(20 * time.Millisecond)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/slow", nil))
	if w.Code != http.StatusRequestTimeout {
		t.Fatalf("status = %d, want 408", w.Code)
	}
	// Let the abandoned handler goroutine finish before the test exits.
	time.Sleep(250 * time.Millisecond)
}

func TestTimeoutMiddleware_PassesThrough(t *testing.T) {
	r := newTimeoutTestRouter(5 * time.Second)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/ok", nil))
	if w.Code != http.StatusOK || w.Body.String() != "ok" {
		t.Fatalf("got %d %q, want 200 ok", w.Code, w.Body.String())
	}
}

// DECISION L3-2: at the deadline the request is fenced, not answered while
// the handler keeps writing. An external write in flight is not cancelled; no
// new one may start; the handler's own answer stands.
func TestTimeoutMiddleware_FencesInsteadOfAnsweringOverAWrite(t *testing.T) {
	var writes, refused int
	var ctxErrDuringWrite error
	r := gin.New()
	r.Use(RecoveryMiddleware())
	r.Use(TimeoutMiddleware(20 * time.Millisecond))
	r.POST("/write", func(c *gin.Context) {
		ctx := c.Request.Context()
		end, err := opsafety.BeginExternal(ctx)
		if err != nil {
			t.Errorf("first write refused: %v", err)
			return
		}
		writes++
		time.Sleep(80 * time.Millisecond) // the deadline passes mid-write
		ctxErrDuringWrite = ctx.Err()
		end()
		if _, err := opsafety.BeginExternal(ctx); err != nil {
			refused++
		} else {
			writes++
		}
		<-ctx.Done() // cancelled now that nothing is in flight
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "stopped at the deadline"})
	})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/write", nil))
	if w.Code != http.StatusServiceUnavailable || writes != 1 || refused != 1 || ctxErrDuringWrite != nil {
		t.Fatalf("status %d writes %d refused %d ctx during write %v body %s", w.Code, writes, refused, ctxErrDuringWrite, w.Body.String())
	}
}

// A handler that ignores its context gets the 408 after the grace.
func TestTimeoutMiddleware_GraceThen408(t *testing.T) {
	prev := TimeoutWriteGrace
	TimeoutWriteGrace = 30 * time.Millisecond
	defer func() { TimeoutWriteGrace = prev }()
	release := make(chan struct{})
	r := gin.New()
	r.Use(TimeoutMiddleware(10 * time.Millisecond))
	r.GET("/stuck", func(c *gin.Context) { <-release })
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/stuck", nil))
	close(release)
	if w.Code != http.StatusRequestTimeout {
		t.Fatalf("status %d, want 408", w.Code)
	}
	time.Sleep(20 * time.Millisecond)
}
