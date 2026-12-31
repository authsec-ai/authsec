//go:build integration

package flows

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/authsec-ai/authsec/internal/testsupport"
	"github.com/google/uuid"
)

// resetToken is the proof a verify step returned; its cookie must match.
func resetToken(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		ResetToken string `json:"reset_token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.ResetToken == "" {
		t.Fatalf("no reset_token in %s", w.Body.String())
	}
	for _, ck := range w.Result().Cookies() {
		if strings.HasPrefix(ck.Name, "authsec_reset_") && ck.Value == body.ResetToken && ck.HttpOnly && ck.SameSite == http.SameSiteLaxMode {
			return body.ResetToken
		}
	}
	t.Fatalf("no matching HttpOnly cookie: %v", w.Result().Cookies())
	return ""
}

// Someone who knows the email of a user who just verified a reset code cannot
// set the password; the browser that entered the code can, with its cookie.
func Test_EndUserPasswordReset_NeedsTheProof(t *testing.T) {
	env := testsupport.Get(t)
	n := emailSafeNonce()
	ws := seedWorkspace(t, n)
	email := "reset-" + n + "@example.test"
	user := seedCustomUser(t, ws, email)
	hash := func() string { return scalar(t, `SELECT password_hash FROM users WHERE id = ?`, user) }
	before := hash()

	env.Do("POST", "/authsec/uflow/user/forgot-password", map[string]string{"email": email, "workspace_id": ws.WorkspaceID.String()}, "")
	oldID := scalar(t, `SELECT id::text FROM otp_entries WHERE email = ?`, email)
	verify := map[string]string{"email": email, "otp": latestOTP(t, email)}
	v := env.Do("POST", "/authsec/uflow/user/forgot-password/verify-otp", verify, "")
	assertStatus(t, v, http.StatusOK)
	token := resetToken(t, v)
	assertStatus(t, env.Do("POST", "/authsec/uflow/user/forgot-password/verify-otp", verify, ""), http.StatusBadRequest)

	reset := func(token, cookie string) int {
		b, _ := json.Marshal(map[string]string{"email": email, "new_password": "Changed" + n + "1!",
			"workspace_id": ws.WorkspaceID.String(), "reset_token": token})
		req := httptest.NewRequest("POST", "/authsec/uflow/user/forgot-password/reset", strings.NewReader(string(b)))
		req.Header.Set("Content-Type", "application/json")
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: "authsec_reset_user", Value: cookie})
		}
		w := httptest.NewRecorder()
		env.Router.ServeHTTP(w, req)
		return w.Code
	}
	// Nothing, a guess, and the id the row had (and logged) before.
	for _, bad := range []string{"", uuid.NewString(), oldID, "x"} {
		if code := reset(bad, ""); code != http.StatusBadRequest {
			t.Errorf("reset with proof %q: %d", bad, code)
		}
	}
	if hash() != before {
		t.Fatal("the password was reset without the proof")
	}
	if code := reset("", token); code != http.StatusOK || hash() == before {
		t.Errorf("reset with the cookie: %d", code)
	}
	if code := reset("", token); code != http.StatusBadRequest {
		t.Errorf("the proof worked twice: %d", code)
	}
}

// Wrong reset codes are counted per account: after five the right code is
// refused too, also a newly sent one, with the answer of a wrong code.
func Test_EndUserPasswordReset_LimitsWrongCodes(t *testing.T) {
	env := testsupport.Get(t)
	n := emailSafeNonce()
	ws := seedWorkspace(t, n)
	email, other := "limit-"+n+"@example.test", "limit2-"+n+"@example.test"
	send := func(email string) string {
		env.Do("POST", "/authsec/uflow/user/forgot-password", map[string]string{"email": email, "workspace_id": ws.WorkspaceID.String()}, "")
		return latestOTP(t, email)
	}
	verify := func(email, otp string) *httptest.ResponseRecorder {
		return env.Do("POST", "/authsec/uflow/user/forgot-password/verify-otp", map[string]string{"email": email, "otp": otp}, "")
	}
	seedCustomUser(t, ws, email)
	seedCustomUser(t, ws, other)
	code, otherCode := send(email), send(other)

	var wrong string
	for range 5 {
		w := verify(email, "nope")
		assertStatus(t, w, http.StatusBadRequest)
		wrong = w.Body.String()
	}
	for _, c := range []string{code, send(email)} {
		if w := verify(email, c); w.Code != http.StatusBadRequest || w.Body.String() != wrong {
			t.Fatalf("after five wrong codes: %d %s", w.Code, w.Body)
		}
	}
	// Another account is not affected, the right code counts up to the last try
	// of the limit, and it clears the count.
	for range 2 {
		for range 4 {
			assertStatus(t, verify(other, "nope"), http.StatusBadRequest)
		}
		assertStatus(t, verify(other, otherCode), http.StatusOK)
		otherCode = send(other)
	}
}

// A token issued to an MCP client is held by that client's server. It must not
// buy an AuthSec session for the user (whose MFA is off here).
func Test_OIDCLogin_RefusesResourceServerTokens(t *testing.T) {
	env := testsupport.Get(t)
	ws, u := seedEndUser(t)
	mcpClient := uuid.NewString()
	mustExec(t, `INSERT INTO mcp_oauth_clients (id, client_id, hydra_client_id, client_name) VALUES ($1, $2, $3, 'mcp')`,
		uuid.New(), "mcp-"+mcpClient, mcpClient)
	mustExec(t, `UPDATE users SET mfa_enabled = false WHERE id = $1`, u.UserID)
	t.Cleanup(env.Fakes.Hydra.ResetIntrospect)

	login := func(clientID, use string, active bool, extra map[string]interface{}) *httptest.ResponseRecorder {
		ext := map[string]interface{}{"workspace_id": ws.WorkspaceID.String(), "email": u.Email}
		for k, v := range extra {
			ext[k] = v
		}
		env.Fakes.Hydra.OnIntrospect(func(string) map[string]interface{} {
			if !active {
				return map[string]interface{}{"active": false}
			}
			return map[string]interface{}{"active": true, "client_id": clientID, "scope": "openid", "token_use": use, "ext": ext}
		})
		return env.Do("POST", "/authsec/uflow/user/oidc/login", map[string]string{"access_token": "t"}, "")
	}
	first := "first-party-" + uuid.NewString()
	rs := map[string]interface{}{"resource_server_id": uuid.NewString()}
	for name, w := range map[string]*httptest.ResponseRecorder{
		"a registered MCP client": login(mcpClient, "access_token", true, nil),
		"a deleted MCP client":    login(first, "access_token", true, rs),
		"no client":               login("", "access_token", true, nil),
		"a refresh token":         login(first, "refresh_token", true, nil),
		"an inactive token":       login(first, "access_token", false, nil),
	} {
		if w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), `"token"`) || strings.Contains(w.Body.String(), "login_ticket") {
			t.Errorf("%s: %d %s", name, w.Code, w.Body.String())
		}
	}
	// AuthSec's own sign-in clients still work; the seeded one is in
	// mcp_oauth_clients too.
	for name, w := range map[string]*httptest.ResponseRecorder{
		"a workspace's sign-in client": login(first, "access_token", true, nil),
		"the hosted login page":        login("authsec-login-ui", "access_token", true, rs),
	} {
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"token"`) {
			t.Errorf("%s: %d %s", name, w.Code, w.Body.String())
		}
	}
}
