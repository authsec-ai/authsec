package middlewares

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/authsec-ai/authsec/config"
	"github.com/gin-gonic/gin"
)

// SecOps L1 (PR #114 review items 1 and 2): X-AuthSec-Client is parsed once
// (DECISION L1-2) and passes a browser preflight for reads and writes.

func TestL1ParseAuthSecClient(t *testing.T) {
	for _, tc := range []struct {
		in      string
		ok      bool
		product string
		version string
	}{
		{"iga-console/1.4.0", true, ClientIGAConsole, "1.4.0"},
		{"  IGA-Console/2026.12.01-rc.1+build5 ", true, ClientIGAConsole, "2026.12.01-rc.1+build5"},
		{"iga-console/dev", true, ClientIGAConsole, "dev"},
		{"", false, "", ""},
		{"iga-console", false, "", ""},
		{"iga-console/", false, "", ""},
		{"/1.0", false, "", ""},
		{"admin-console/1.0", false, "", ""},
		{"iga-console/1.0 extra", false, "", ""},
		{"iga-console/1.0, iga-console/2.0", false, "", ""},
		{"iga-console/-1", false, "", ""},
		{"iga-console/" + strings.Repeat("9", 33), false, "", ""},
	} {
		got, ok := ParseAuthSecClient(tc.in)
		if ok != tc.ok || got.Product != tc.product || got.Version != tc.version {
			t.Errorf("ParseAuthSecClient(%q) = %+v, %v; want %s/%s, %v", tc.in, got, ok, tc.product, tc.version, tc.ok)
		}
		if got.ReadsPendingAnswers() != tc.ok || got.Named() != tc.ok {
			t.Errorf("%q: reads pending %v, named %v", tc.in, got.ReadsPendingAnswers(), got.Named())
		}
	}
}

func TestL1GetAuthSecClientOnTheContext(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	var seen []AuthSecClient
	r.GET("/x", func(c *gin.Context) {
		a := GetAuthSecClient(c)
		seen = append(seen, a, GetAuthSecClient(c))
		c.Status(http.StatusOK)
	})
	do := func(vals ...string) AuthSecClient {
		seen = nil
		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		for _, v := range vals {
			req.Header.Add(AuthSecClientHeader, v)
		}
		r.ServeHTTP(httptest.NewRecorder(), req)
		if len(seen) != 2 || seen[0] != seen[1] {
			t.Fatalf("the helper is not stable on one request: %v", seen)
		}
		return seen[0]
	}
	if a := do("iga-console/1.2.3"); a.String() != "iga-console/1.2.3" || !a.ReadsPendingAnswers() {
		t.Errorf("named client: %+v", a)
	}
	if a := do(); a.Named() || a.String() != "" {
		t.Errorf("no header: %+v", a)
	}
	if a := do("iga-console/1.0", "iga-console/2.0"); a.Named() {
		t.Errorf("a repeated header names no client: %+v", a)
	}
}

// TestL1CORSPreflightAllowsAuthSecClient: the new console sends
// X-AuthSec-Client on every call, so the preflight must allow it on reads as
// well as writes (review item 2).
func TestL1CORSPreflightAllowsAuthSecClient(t *testing.T) {
	gin.SetMode(gin.TestMode)
	prev := config.AppConfig
	config.AppConfig = &config.Config{CorsAllowOrigin: "https://iga.example.test"}
	t.Cleanup(func() { config.AppConfig = prev })

	r := gin.New()
	r.Use(CORSMiddleware())
	r.GET("/api/iga/v1/x", func(c *gin.Context) { c.Status(http.StatusOK) })
	r.PUT("/api/iga/v1/x", func(c *gin.Context) { c.Status(http.StatusOK) })

	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodPost} {
		req := httptest.NewRequest(http.MethodOptions, "/api/iga/v1/x", nil)
		req.Header.Set("Origin", "https://iga.example.test")
		req.Header.Set("Access-Control-Request-Method", method)
		req.Header.Set("Access-Control-Request-Headers", "x-authsec-client, authorization, content-type, idempotency-key")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("%s preflight status %d", method, w.Code)
		}
		allowed := map[string]bool{}
		for _, h := range strings.Split(w.Header().Get("Access-Control-Allow-Headers"), ",") {
			allowed[strings.ToLower(strings.TrimSpace(h))] = true
		}
		for _, want := range []string{"x-authsec-client", "authorization", "content-type", "idempotency-key", "if-match"} {
			if !allowed[want] {
				t.Errorf("%s: Access-Control-Allow-Headers lacks %q: %q", method, want, w.Header().Get("Access-Control-Allow-Headers"))
			}
		}
	}

	// The actual read carries the header and is answered with the CORS headers.
	req := httptest.NewRequest(http.MethodGet, "/api/iga/v1/x", nil)
	req.Header.Set("Origin", "https://iga.example.test")
	req.Header.Set(AuthSecClientHeader, "iga-console/1.0.0")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK || w.Header().Get("Access-Control-Allow-Origin") != "https://iga.example.test" {
		t.Fatalf("read with the header: %d %q", w.Code, w.Header().Get("Access-Control-Allow-Origin"))
	}

	// A refused origin still gets none of it.
	req = httptest.NewRequest(http.MethodOptions, "/api/iga/v1/x", nil)
	req.Header.Set("Origin", "https://evil.example.test")
	req.Header.Set("Access-Control-Request-Headers", "x-authsec-client")
	w = httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden || w.Header().Get("Access-Control-Allow-Headers") != "" {
		t.Fatalf("refused origin: status %d headers %q", w.Code, w.Header().Get("Access-Control-Allow-Headers"))
	}
}
