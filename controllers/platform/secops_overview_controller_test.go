package platform

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/services"
)

// SecOps A2: GET /overview without a workspace is 401, with any parameter
// 400 (nothing in the request names a workspace), and with no part
// available 503 overview_unavailable naming every part's reason.
func TestA2OverviewRouteGuards(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctl := NewOverviewControllerWith(nil)
	call := func(ws uuid.UUID, path string) (int, map[string]any) {
		eng := gin.New()
		g := eng.Group("/api/iga/v1")
		g.Use(func(c *gin.Context) {
			if ws != uuid.Nil {
				tenancy.Set(c, tenancy.Context{WorkspaceID: ws, PrincipalKind: "user"})
			}
			c.Next()
		})
		RegisterOverviewRoutes(g, ctl, func(c *gin.Context) { c.Next() })
		w := httptest.NewRecorder()
		eng.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, http.NoBody))
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	if code, _ := call(uuid.Nil, "/api/iga/v1/overview"); code != http.StatusUnauthorized {
		t.Errorf("no workspace: %d", code)
	}
	ws := uuid.New()
	if code, _ := call(ws, "/api/iga/v1/overview?workspace_id="+uuid.NewString()); code != http.StatusBadRequest {
		t.Errorf("with a parameter: %d", code)
	}
	code, out := call(ws, "/api/iga/v1/overview")
	errObj, _ := out["error"].(map[string]any)
	if code != http.StatusServiceUnavailable || errObj["code"] != services.GovCodeOverviewUnavailable {
		t.Fatalf("no part available: %d %v", code, out)
	}
	parts, _ := errObj["detail"].(map[string]any)["parts"].(map[string]any)
	for _, p := range services.OverviewParts {
		if r, ok := parts[p].(string); !ok || r == "" {
			t.Errorf("503 detail.parts.%s: %v", p, parts[p])
		}
	}
}
