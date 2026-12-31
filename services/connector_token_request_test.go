package services

import (
	"io"
	"testing"

	"github.com/authsec-ai/authsec/models"
)

func TestNewTokenRequestFormats(t *testing.T) {
	fields := map[string]string{"grant_type": "refresh_token", "refresh_token": "r&1"}
	for key, want := range map[string]struct {
		contentType, body string
		basic             bool
	}{
		"hubspot": {"application/x-www-form-urlencoded", "client_id=id&client_secret=s%3D&grant_type=refresh_token&refresh_token=r%261", false},
		"jira":    {"application/json", `{"client_id":"id","client_secret":"s=","grant_type":"refresh_token","refresh_token":"r\u00261"}`, false},
		"notion":  {"application/json", `{"grant_type":"refresh_token","refresh_token":"r\u00261"}`, true},
	} {
		req, err := newTokenRequest(&models.ConnectorProvider{Key: key, OAuthTokenURL: "https://provider.example/token"}, "id", "s=", fields)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(req.Body)
		user, pass, basic := req.BasicAuth()
		if string(body) != want.body || req.Header.Get("Content-Type") != want.contentType || basic != want.basic {
			t.Errorf("%s: %s %s basic=%v", key, req.Header.Get("Content-Type"), body, basic)
		}
		if basic && (user != "id" || pass != "s=") {
			t.Errorf("%s: credentials %s %s", key, user, pass)
		}
	}
}
