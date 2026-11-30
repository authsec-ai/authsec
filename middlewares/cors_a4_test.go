package middlewares

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/authsec-ai/authsec/config"
	"github.com/gin-gonic/gin"
)

// TestA4CORSPreflightAllowsIdempotencyKeyAndIfMatch: the IGA console's write
// recovery (Idempotency-Key) and optimistic concurrency (If-Match) headers
// pass a browser preflight (SPEC-authsec-iga-backend.md §5.4 item 1), and the
// headers it reads back are exposed.
func TestA4CORSPreflightAllowsIdempotencyKeyAndIfMatch(t *testing.T) {
	gin.SetMode(gin.TestMode)
	prev := config.AppConfig
	config.AppConfig = &config.Config{CorsAllowOrigin: "https://iga.example.test"}
	t.Cleanup(func() { config.AppConfig = prev })

	r := gin.New()
	r.Use(CORSMiddleware())
	r.POST("/api/iga/v1/x", func(c *gin.Context) { c.Status(http.StatusOK) })

	req := httptest.NewRequest(http.MethodOptions, "/api/iga/v1/x", nil)
	req.Header.Set("Origin", "https://iga.example.test")
	req.Header.Set("Access-Control-Request-Method", "POST")
	req.Header.Set("Access-Control-Request-Headers", "idempotency-key, if-match, content-type")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("preflight status %d", w.Code)
	}
	allowed := map[string]bool{}
	for _, h := range strings.Split(w.Header().Get("Access-Control-Allow-Headers"), ",") {
		allowed[strings.ToLower(strings.TrimSpace(h))] = true
	}
	for _, want := range []string{"idempotency-key", "if-match", "content-type", "authorization"} {
		if !allowed[want] {
			t.Errorf("Access-Control-Allow-Headers lacks %q: %q", want, w.Header().Get("Access-Control-Allow-Headers"))
		}
	}
	exposed := strings.ToLower(w.Header().Get("Access-Control-Expose-Headers"))
	for _, want := range []string{"etag", "idempotency-replayed", "retry-after"} {
		if !strings.Contains(exposed, want) {
			t.Errorf("Access-Control-Expose-Headers lacks %q: %q", want, exposed)
		}
	}

	// A refused origin gets none of them.
	req = httptest.NewRequest(http.MethodOptions, "/api/iga/v1/x", nil)
	req.Header.Set("Origin", "https://evil.example.test")
	w = httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden || w.Header().Get("Access-Control-Allow-Headers") != "" {
		t.Fatalf("refused origin: status %d headers %q", w.Code, w.Header().Get("Access-Control-Allow-Headers"))
	}
}
