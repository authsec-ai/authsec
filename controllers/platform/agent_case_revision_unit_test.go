package platform

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

// PR #114 review fix L4: the expected case revision comes from If-Match or
// the body; a malformed one or two that disagree is 400.
func TestL4CaseRevisionFromIfMatchOrBody(t *testing.T) {
	gin.SetMode(gin.TestMode)
	five, six, zero := int64(5), int64(6), int64(0)
	for _, tc := range []struct {
		name    string
		ifMatch string
		body    *int64
		want    *int64
		ok      bool
	}{
		{"none", "", nil, nil, true},
		{"any", "*", nil, nil, true},
		{"body", "", &five, &five, true},
		{"quoted", `"5"`, nil, &five, true},
		{"weak", `W/"5"`, nil, &five, true},
		{"bare", "5", nil, &five, true},
		{"both agree", `"5"`, &five, &five, true},
		{"both differ", `"5"`, &six, nil, false},
		{"malformed", `"abc"`, nil, nil, false},
		{"zero", `"0"`, nil, nil, false},
		{"zero body", "", &zero, nil, false},
	} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/cases/x/close", nil)
		if tc.ifMatch != "" {
			c.Request.Header.Set("If-Match", tc.ifMatch)
		}
		got, ok := agentCaseRevision(c, tc.body)
		if ok != tc.ok {
			t.Errorf("%s: ok %v, want %v", tc.name, ok, tc.ok)
			continue
		}
		if !ok {
			if w.Code != http.StatusBadRequest {
				t.Errorf("%s: status %d, want 400", tc.name, w.Code)
			}
			continue
		}
		if (got == nil) != (tc.want == nil) || (got != nil && *got != *tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}
