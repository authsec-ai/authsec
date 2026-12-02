package platform

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	hydramodels "github.com/authsec-ai/authsec/internal/hydra/models"
	"github.com/authsec-ai/authsec/services"
)

// renderConsentPageForTest renders the MCP consent page for one granted and one
// blocked scope and returns its HTML.
func renderConsentPageForTest(t *testing.T) string {
	t.Helper()
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/authsec/hmgr/consent", nil)

	req := &hydramodels.HydraConsentRequest{}
	req.Client.ClientID = "support-copilot"
	report := &services.ScopeResolutionReport{
		Diagnostics: []services.ScopeDiagnostic{
			{Scope: "crm:read", Granted: true},
			{Scope: "crm:admin", Granted: false},
		},
	}
	(&HmgrController{}).renderMCPConsentPage(c, "challenge-123", req, report, nil)
	return w.Body.String()
}

// The consent page asks how long the client may act for the person, with
// preset lengths and a custom one, instead of a fixed 30-day remember box.
func TestConsentPageOffersDurations(t *testing.T) {
	page := renderConsentPageForTest(t)

	if strings.Contains(page, "Remember this decision for 30 days") {
		t.Fatal("the fixed 30-day remember box should be gone")
	}
	for _, want := range []string{
		"How long can support-copilot act for you?",
		`value="once"`, `value="1h"`, `value="1d" checked`, `value="7d"`, `value="30d"`, `value="custom"`,
		`name="custom_amount"`, `name="custom_unit"`,
		`<option value="minutes">`, `<option value="hours" selected>`, `<option value="days">`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("consent page is missing %q", want)
		}
	}
}

func postForm(values url.Values) *gin.Context {
	gin.SetMode(gin.TestMode)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/authsec/hmgr/consent", strings.NewReader(values.Encode()))
	c.Request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return c
}

func TestConsentTTLFromForm(t *testing.T) {
	tests := []struct {
		name        string
		form        url.Values
		ttl         time.Duration
		timeLimited bool
		wantErr     bool
	}{
		{"preset is time-limited", url.Values{"consent_duration": {"7d"}}, 7 * 24 * time.Hour, true, false},
		{"custom is time-limited", url.Values{"consent_duration": {"custom"}, "custom_amount": {" 90 "}, "custom_unit": {"minutes"}}, 90 * time.Minute, true, false},
		{"just this once stores nothing", url.Values{"consent_duration": {"once"}}, 0, false, false},
		{"bad custom is rejected", url.Values{"consent_duration": {"custom"}, "custom_amount": {"0"}, "custom_unit": {"hours"}}, 0, false, true},
		{"unknown choice is rejected", url.Values{"consent_duration": {"forever"}}, 0, false, true},
		// A page rendered before this change posts only "remember".
		{"old form, remember ticked", url.Values{"remember": {"true"}}, services.DefaultConsentTTL, false, false},
		{"old form, remember cleared", url.Values{}, 0, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ttl, limited, err := consentTTLFromForm(postForm(tt.form))
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected an error, got ttl=%v", ttl)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if ttl != tt.ttl || limited != tt.timeLimited {
				t.Fatalf("got (%v, %v), want (%v, %v)", ttl, limited, tt.ttl, tt.timeLimited)
			}
		})
	}
}
