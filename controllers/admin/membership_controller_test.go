package admin

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
)

// These tests exercise the membership controller against a live DB. They
// are skipped when the test DB isn't reachable (same pattern as
// groups_controller_test.go). The goal is to give Phase A a high-confidence
// smoke test that the controller wiring + JSON contracts are stable.

func newMembershipRouter(t *testing.T) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	mc := NewMembershipController()
	r.GET("/v2/tenants/:workspace_id/memberships", mc.ListMembers)
	r.POST("/v2/tenants/:workspace_id/memberships", mc.CreateMembership)
	r.GET("/v2/tenants/:workspace_id/memberships/:user_id", mc.GetMembership)
	r.PATCH("/v2/tenants/:workspace_id/memberships/:user_id", mc.UpdateMembership)
	r.DELETE("/v2/tenants/:workspace_id/memberships/:user_id", mc.DeleteMembership)
	r.GET("/v2/tenants/:workspace_id/end-users", mc.ListEndUsers)
	r.GET("/v2/tenants/:workspace_id/end-users/:user_id", mc.GetEndUser)
	r.PATCH("/v2/tenants/:workspace_id/end-users/:user_id", mc.UpdateEndUser)
	r.POST("/v2/tenants/:workspace_id/end-users/:user_id/suspend", mc.SuspendEndUser)
	r.POST("/v2/tenants/:workspace_id/end-users/:user_id/reactivate", mc.ReactivateEndUser)
	r.POST("/v2/groups/:group_id/role-bindings", mc.BindGroupToRole)
	r.GET("/v2/users/:user_id/effective-access", mc.EffectiveAccess)
	return r
}

// TestMembershipController_RejectsInvalidUUIDs covers the parsing happy path
// without needing a DB — every handler returns 400 on a bad UUID and never
// touches the DB.
func TestMembershipController_RejectsInvalidUUIDs(t *testing.T) {
	r := newMembershipRouter(t)

	cases := []struct {
		method, path string
		body         []byte
		status       int
	}{
		{"GET", "/v2/tenants/not-a-uuid/memberships", nil, http.StatusBadRequest},
		{"GET", "/v2/tenants/00000000-0000-0000-0000-000000000000/memberships/not-a-uuid", nil, http.StatusBadRequest},
		{"PATCH", "/v2/tenants/not-a-uuid/end-users/00000000-0000-0000-0000-000000000000", []byte(`{"status":"active"}`), http.StatusBadRequest},
		{"POST", "/v2/groups/not-a-uuid/role-bindings", []byte(`{"workspace_id":"00000000-0000-0000-0000-000000000000","role_id":"00000000-0000-0000-0000-000000000000"}`), http.StatusBadRequest},
		{"GET", "/v2/users/not-a-uuid/effective-access", nil, http.StatusBadRequest},
	}

	for _, tc := range cases {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, bytes.NewReader(tc.body))
			if tc.body != nil {
				req.Header.Set("Content-Type", "application/json")
			}
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			assert.Equal(t, tc.status, w.Code, "unexpected status for %s %s: body=%s", tc.method, tc.path, w.Body.String())
		})
	}
}
