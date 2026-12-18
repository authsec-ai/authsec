package middlewares

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/authsec-ai/authsec/config"
	"github.com/gin-gonic/gin"
)

// SecOps review fix F4: the IGA console origin (IGA_UI_ORIGIN) is ADDED to
// the CORS list and the request-host allowlist; unset, both are as before.

func f4Preflight(r *gin.Engine, origin string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodOptions, "/x", nil)
	req.Header.Set("Origin", origin)
	req.Header.Set("Access-Control-Request-Method", "POST")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func f4CORS(t *testing.T, console string) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)
	prev := config.AppConfig
	config.AppConfig = &config.Config{CorsAllowOrigin: "https://app.authsec.test", Environment: "production"}
	t.Cleanup(func() { config.AppConfig = prev })
	t.Setenv("ENVIRONMENT", "production")
	t.Setenv(config.IGAUIOriginEnv, console)
	r := gin.New()
	r.Use(CORSMiddleware())
	r.POST("/x", func(c *gin.Context) { c.Status(http.StatusOK) })
	return r
}

func TestF4CORSAddsTheConsoleOrigin(t *testing.T) {
	r := f4CORS(t, "https://iga.authsec.test/")
	for _, o := range []string{"https://iga.authsec.test", "https://app.authsec.test"} {
		w := f4Preflight(r, o)
		if w.Code != http.StatusOK || w.Header().Get("Access-Control-Allow-Origin") != o {
			t.Errorf("%s: %d %q", o, w.Code, w.Header().Get("Access-Control-Allow-Origin"))
		}
	}
	for _, o := range []string{"https://evil.test", "http://iga.authsec.test", "https://iga.authsec.test.evil.test"} {
		if w := f4Preflight(r, o); w.Code != http.StatusForbidden {
			t.Errorf("%s allowed: %d", o, w.Code)
		}
	}
}

func TestF4CORSUnsetIsUnchanged(t *testing.T) {
	r := f4CORS(t, "")
	if w := f4Preflight(r, "https://iga.authsec.test"); w.Code != http.StatusForbidden {
		t.Fatalf("console origin allowed without IGA_UI_ORIGIN: %d", w.Code)
	}
	if w := f4Preflight(r, "https://app.authsec.test"); w.Code != http.StatusOK {
		t.Fatalf("configured origin refused: %d", w.Code)
	}
	// An invalid value in production adds nothing.
	r = f4CORS(t, "http://iga.authsec.test")
	if w := f4Preflight(r, "http://iga.authsec.test"); w.Code != http.StatusForbidden {
		t.Fatalf("invalid console origin allowed: %d", w.Code)
	}
}

// The console host may be redirected to (admin social login returns there).
func TestF4HostAllowedConsole(t *testing.T) {
	prev := config.AppConfig
	config.AppConfig = &config.Config{CorsAllowOrigin: "https://app.authsec.test", Environment: "production"}
	t.Cleanup(func() { config.AppConfig = prev })
	t.Setenv("ENVIRONMENT", "production")
	t.Setenv(config.IGAUIOriginEnv, "")
	if HostAllowed("iga.authsec.test") {
		t.Fatal("console host allowed without a console")
	}
	t.Setenv(config.IGAUIOriginEnv, "https://iga.authsec.test")
	if !HostAllowed("iga.authsec.test") || !HostAllowed("IGA.authsec.test:443") {
		t.Fatal("console host refused")
	}
	if HostAllowed("x.iga.authsec.test") {
		t.Fatal("a subdomain of the console host allowed")
	}
}
