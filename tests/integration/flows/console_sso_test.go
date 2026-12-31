//go:build integration

package flows

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/internal/testsupport"
	"github.com/authsec-ai/authsec/middlewares"
	"github.com/authsec-ai/authsec/services"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// Console sign-in with Google and Microsoft (AS-514..AS-517): a fake identity
// provider (token endpoint + JWKS) signs real id_tokens; the platform
// provider row is a test-named one verified with the google or microsoft
// rules (services.SetConsoleSSOProfileForTest).

const ssoConsoleOrigin = "https://console.mu.test.local" // newInviteMailbox's IGA_UI_ORIGIN

type ssoIdP struct {
	t        *testing.T
	kind     string
	provider string
	clientID string
	srv      *httptest.Server
	key      *rsa.PrivateKey
	kid      string

	mu           sync.Mutex
	identity     jwt.MapClaims
	lastRedirect string
}

func newSSOIdP(t *testing.T, kind string) *ssoIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	n := emailSafeNonce()
	f := &ssoIdP{t: t, kind: kind, provider: kind[:1] + "sso" + n, clientID: "cid-" + n, key: key, kid: "k-" + n}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/jwks":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"keys": []map[string]string{{
				"kty": "RSA", "kid": f.kid, "use": "sig", "alg": "RS256",
				"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
			}}})
		case "/token":
			_ = r.ParseForm()
			f.mu.Lock()
			f.lastRedirect = r.Form.Get("redirect_uri")
			claims := jwt.MapClaims{}
			for k, v := range f.identity {
				claims[k] = v
			}
			f.mu.Unlock()
			now := time.Now()
			claims["aud"], claims["iat"], claims["exp"] = f.clientID, now.Unix(), now.Add(5*time.Minute).Unix()
			if f.kind == "google" {
				claims["iss"] = f.srv.URL
			} else {
				claims["iss"] = f.srv.URL + "/" + claims["tid"].(string) + "/v2.0"
			}
			tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
			tok.Header["kid"] = f.kid
			signed, _ := tok.SignedString(key)
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "at", "token_type": "Bearer", "id_token": signed})
		case "/userinfo":
			t.Errorf("a console provider's userinfo must not be read")
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.srv.Close)
	insertOIDCProvider(t, nil, f.provider, f.clientID, f.srv.URL)
	restore := services.SetConsoleSSOProfileForTest(f.provider, services.ConsoleSSOProfile{
		Kind: kind, JWKSURL: f.srv.URL + "/jwks", Issuers: []string{f.srv.URL}, IssuerPrefix: f.srv.URL + "/",
	})
	t.Cleanup(restore)
	return f
}

// google sets the next Google identity.
func (f *ssoIdP) google(sub, email string, verified bool) {
	f.mu.Lock()
	f.identity = jwt.MapClaims{"sub": sub, "email": email, "email_verified": verified, "name": "SSO Person"}
	f.mu.Unlock()
}

// microsoft sets the next Microsoft identity; edov is xms_edov.
func (f *ssoIdP) microsoft(tid, oid, email string, edov bool) {
	f.mu.Lock()
	f.identity = jwt.MapClaims{"sub": "pairwise-" + oid, "tid": tid, "oid": oid, "email": email, "name": "SSO Person"}
	if edov {
		f.identity["xms_edov"] = true
	}
	f.mu.Unlock()
}

// initiate starts a sign-in from origin ("" = no Origin header) and returns
// the state and the redirect_uri sent to the provider.
func (f *ssoIdP) initiate(env *testsupport.Env, origin string) (state, redirectURI string) {
	f.t.Helper()
	middlewares.ResetRateLimitsForTest()
	bs, _ := json.Marshal(map[string]string{"provider": f.provider})
	req := httptest.NewRequest("POST", "/authsec/uflow/oidc/initiate", bytes.NewReader(bs))
	req.Header.Set("Content-Type", "application/json")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	w := httptest.NewRecorder()
	env.Router.ServeHTTP(w, req)
	assertStatus(f.t, w, http.StatusOK)
	resp := body(f.t, w)
	u, err := url.Parse(resp["redirect_url"].(string))
	if err != nil {
		f.t.Fatalf("redirect_url: %v", err)
	}
	if u.Query().Get("access_type") != "" {
		f.t.Fatalf("sign-in must not ask for offline access: %s", u)
	}
	return resp["state"].(string), u.Query().Get("redirect_uri")
}

// signIn runs initiate + exchange-code from the console.
func (f *ssoIdP) signIn(env *testsupport.Env) *httptest.ResponseRecorder {
	f.t.Helper()
	state, _ := f.initiate(env, ssoConsoleOrigin)
	middlewares.ResetRateLimitsForTest()
	return env.Do("POST", "/authsec/uflow/oidc/exchange-code", map[string]string{"code": "c", "state": state}, "")
}

func identityLinks(t *testing.T, ws uuid.UUID, userID string) int64 {
	t.Helper()
	var n int64
	config.DB.Raw(`SELECT count(*) FROM oidc_user_identities WHERE workspace_id = ? AND user_id = ?`, ws, userID).Scan(&n)
	return n
}

func ticketsOf(t *testing.T, userID string) int64 {
	t.Helper()
	var n int64
	config.DB.Raw(`SELECT count(*) FROM login_tickets WHERE user_id = ?`, userID).Scan(&n)
	return n
}

// A console sign-in returns to <IGA_UI_ORIGIN>/sign-in/callback for both the
// authorization and the token exchange; any other origin keeps BASE_URL's
// callback and the legacy needs_domain answer.
func Test_ConsoleSSO_RedirectURIConsoleVersusLegacy(t *testing.T) {
	env := testsupport.Get(t)
	newInviteMailbox(t) // sets IGA_UI_ORIGIN
	idp := newSSOIdP(t, "google")
	idp.google("sub-"+emailSafeNonce(), "nobody-"+emailSafeNonce()+"@example.test", true)

	state, redirect := idp.initiate(env, ssoConsoleOrigin)
	if redirect != ssoConsoleOrigin+"/sign-in/callback" {
		t.Fatalf("console redirect_uri = %q", redirect)
	}
	middlewares.ResetRateLimitsForTest()
	w := env.Do("POST", "/authsec/uflow/oidc/exchange-code", map[string]string{"code": "c", "state": state}, "")
	wantCode(t, w, http.StatusForbidden, "no_console_account")
	if idp.lastRedirect != redirect {
		t.Fatalf("token exchange sent redirect_uri %q, authorization sent %q", idp.lastRedirect, redirect)
	}
	if _, ok := body(t, w)["needs_domain"]; ok {
		t.Fatalf("the console never offers workspace sign-up: %s", w.Body.String())
	}

	state, redirect = idp.initiate(env, "")
	if !strings.HasSuffix(redirect, "/authsec/uflow/oidc/callback") || strings.HasPrefix(redirect, ssoConsoleOrigin) {
		t.Fatalf("legacy redirect_uri = %q", redirect)
	}
	middlewares.ResetRateLimitsForTest()
	w = env.Do("POST", "/authsec/uflow/oidc/exchange-code", map[string]string{"code": "c", "state": state}, "")
	assertStatus(t, w, http.StatusNotFound)
	if body(t, w)["needs_domain"] != true || idp.lastRedirect != redirect {
		t.Fatalf("legacy discover must keep needs_domain and its redirect_uri: %s (exchange sent %q)", w.Body.String(), idp.lastRedirect)
	}
}

// The full journey: an invited administrator with TOTP signs in with Google;
// the ticket is theirs, enrolment is refused on it, verification works, and
// the identity is linked only once the session is issued.
func Test_ConsoleSSO_SignInVerifiesAndLinksAfterMFA(t *testing.T) {
	env := testsupport.Get(t)
	mb := newInviteMailbox(t)
	a, _ := TwoTenants(t)
	email := "sso-" + emailSafeNonce() + "@" + a.WS.WorkspaceDomain
	_, token := invite(t, env, mb, a.AdminToken, email)
	mate, _ := acceptAndEnrol(t, env, token, email)
	sub := "g-" + emailSafeNonce()
	idp := newSSOIdP(t, "google")
	idp.google(sub, strings.ToUpper(email), true)

	w := idp.signIn(env)
	assertStatus(t, w, http.StatusOK)
	resp := body(t, w)
	ticket, _ := resp["login_ticket"].(string)
	if ticket == "" || resp["workspace_id"] != a.WS.WorkspaceID.String() || resp["user_id"] != mate.userID ||
		resp["mfa_required"] != true || resp["mfa_method"] != "totp" {
		t.Fatalf("Google sign-in must start the teammate's MFA step: %v", resp)
	}
	if tok, ok := resp["token"]; ok && tok != "" {
		t.Fatalf("no session before MFA: %v", resp)
	}
	if n := identityLinks(t, a.WS.WorkspaceID, mate.userID); n != 0 {
		t.Fatalf("identity linked before MFA (%d rows)", n)
	}

	// Enrolment is refused on a provider ticket.
	for _, path := range []string{
		"/authsec/webauthn/admin/beginRegistration",
		"/authsec/webauthn/admin/finishRegistration",
		"/authsec/webauthn/beginRegistration",
		"/authsec/webauthn/totp/beginLoginSetup",
		"/authsec/webauthn/totp/confirmLoginSetup",
		"/authsec/webauthn/sms/beginSetup",
		"/authsec/webauthn/biometric/beginLoginSetup",
	} {
		wantCode(t, ticketStep(t, env, path, ticket, map[string]interface{}{"email": email, "workspace_id": mate.workspaceID}),
			http.StatusForbidden, "mfa_enrol_requires_password")
	}
	// Verification of the existing factor works; the session links the identity.
	mate.session(t, env, ticket)
	var linkedSub string
	config.DB.Raw(`SELECT provider_user_id FROM oidc_user_identities WHERE workspace_id = ? AND user_id = ? AND provider_name = ?`,
		a.WS.WorkspaceID, mate.userID, idp.provider).Scan(&linkedSub)
	if linkedSub != sub {
		t.Fatalf("after MFA the identity must be linked: got %q", linkedSub)
	}

	// A later sign-in is matched by the linked subject, even with another email.
	idp.google(sub, "renamed-"+emailSafeNonce()+"@elsewhere.test", true)
	w = idp.signIn(env)
	assertStatus(t, w, http.StatusOK)
	if r := body(t, w); r["user_id"] != mate.userID || r["workspace_id"] != a.WS.WorkspaceID.String() {
		t.Fatalf("linked sign-in answered for someone else: %v", r)
	}
}

// An email the provider does not vouch for never matches: Google
// email_verified false, Microsoft without xms_edov. No ticket is issued.
// Microsoft with xms_edov signs in and links tid/oid.
func Test_ConsoleSSO_UnverifiedEmailRefused(t *testing.T) {
	env := testsupport.Get(t)
	mb := newInviteMailbox(t)
	a, _ := TwoTenants(t)
	email := "unv-" + emailSafeNonce() + "@" + a.WS.WorkspaceDomain
	_, token := invite(t, env, mb, a.AdminToken, email)
	mate, _ := acceptAndEnrol(t, env, token, email)
	before := ticketsOf(t, mate.userID)

	g := newSSOIdP(t, "google")
	g.google("g-"+emailSafeNonce(), email, false)
	wantCode(t, g.signIn(env), http.StatusForbidden, "email_not_verified")

	m := newSSOIdP(t, "microsoft")
	tid, oid := uuid.NewString(), uuid.NewString()
	m.microsoft(tid, oid, email, false)
	wantCode(t, m.signIn(env), http.StatusForbidden, "email_not_verified")
	if n := ticketsOf(t, mate.userID); n != before {
		t.Fatalf("an unverified email issued %d ticket(s)", n-before)
	}

	m.microsoft(tid, oid, email, true)
	w := m.signIn(env)
	assertStatus(t, w, http.StatusOK)
	ticket := body(t, w)["login_ticket"].(string)
	mate.session(t, env, ticket)
	var linked string
	config.DB.Raw(`SELECT provider_user_id FROM oidc_user_identities WHERE workspace_id = ? AND user_id = ? AND provider_name = ?`,
		a.WS.WorkspaceID, mate.userID, m.provider).Scan(&linked)
	if linked != strings.ToLower(tid+"/"+oid) {
		t.Fatalf("Microsoft identity must be keyed on tid/oid, got %q", linked)
	}
}

// Workspace isolation: an administrator of A who is an end user in B gets a
// ticket for A only; an end user who administers nothing gets
// no_console_account; the link is written in A alone.
func Test_ConsoleSSO_CrossWorkspace(t *testing.T) {
	env := testsupport.Get(t)
	mb := newInviteMailbox(t)
	a, b := TwoTenants(t)
	email := "x-" + emailSafeNonce() + "@shared.test"
	_, token := invite(t, env, mb, a.AdminToken, email)
	mate, _ := acceptAndEnrol(t, env, token, email)
	mustExec(t, `UPDATE users SET email = $1 WHERE id = $2`, email, b.EndUser.UserID) // also an end user of B

	idp := newSSOIdP(t, "google")
	sub := "g-" + emailSafeNonce()
	idp.google(sub, email, true)
	for i := 0; i < 2; i++ { // before and after the link
		w := idp.signIn(env)
		assertStatus(t, w, http.StatusOK)
		r := body(t, w)
		if r["workspace_id"] != a.WS.WorkspaceID.String() || r["user_id"] != mate.userID {
			t.Fatalf("sign-in %d must be A's administrator only: %v", i, r)
		}
		if i == 0 {
			mate.session(t, env, r["login_ticket"].(string))
		}
	}
	if n := identityLinks(t, b.WS.WorkspaceID, b.EndUser.UserID.String()); n != 0 {
		t.Fatalf("workspace B got %d identity link(s)", n)
	}
	if n := identityLinks(t, a.WS.WorkspaceID, mate.userID); n != 1 {
		t.Fatalf("workspace A links: %d, want 1", n)
	}

	// An end user only (of B, and of A): no console account.
	idp.google("g-"+emailSafeNonce(), a.EndUser.Email, true)
	wantCode(t, idp.signIn(env), http.StatusForbidden, "no_console_account")
	if n := ticketsOf(t, a.EndUser.UserID.String()); n != 0 {
		t.Fatalf("an end user got %d console ticket(s)", n)
	}
}

// Invited but not accepted: no_console_account. A suspended member is refused
// at the MFA step of a sign-in already started, and at sign-in.
func Test_ConsoleSSO_InvitedAndSuspendedRefused(t *testing.T) {
	env := testsupport.Get(t)
	mb := newInviteMailbox(t)
	a, _ := TwoTenants(t)
	idp := newSSOIdP(t, "google")

	pending := "pend-" + emailSafeNonce() + "@" + a.WS.WorkspaceDomain
	invite(t, env, mb, a.AdminToken, pending)
	idp.google("g-"+emailSafeNonce(), pending, true)
	wantCode(t, idp.signIn(env), http.StatusForbidden, "no_console_account")

	email := "susp-" + emailSafeNonce() + "@" + a.WS.WorkspaceDomain
	_, token := invite(t, env, mb, a.AdminToken, email)
	mate, _ := acceptAndEnrol(t, env, token, email)
	idp.google("g-"+emailSafeNonce(), email, true)
	w := idp.signIn(env)
	assertStatus(t, w, http.StatusOK)
	ticket := body(t, w)["login_ticket"].(string)

	assertStatus(t, env.Do("POST", "/authsec/uflow/admin/members/"+mate.userID+"/suspend", nil, a.AdminToken), http.StatusOK)
	w = ticketStep(t, env, "/authsec/webauthn/totp/verifyLogin", ticket,
		map[string]interface{}{"email": email, "workspace_id": mate.workspaceID, "code": mate.totpCode(t)})
	if w.Code != http.StatusForbidden && w.Code != http.StatusUnauthorized {
		t.Fatalf("MFA step of a suspended member: %d %s", w.Code, w.Body.String())
	}
	if n := identityLinks(t, a.WS.WorkspaceID, mate.userID); n != 0 {
		t.Fatalf("a refused sign-in linked the identity")
	}
	wantCode(t, idp.signIn(env), http.StatusForbidden, "no_console_account")
}

// An administrator with no second factor yet cannot finish with a provider:
// no ticket, 403 mfa_enrol_requires_password. Their password sign-in still
// enrols as before.
func Test_ConsoleSSO_NoSecondFactorNeedsPassword(t *testing.T) {
	env := testsupport.Get(t)
	newInviteMailbox(t)
	a, _ := TwoTenants(t)
	idp := newSSOIdP(t, "google")
	idp.google("g-"+emailSafeNonce(), a.WS.AdminEmail, true)
	before := ticketsOf(t, a.WS.AdminUserID.String())
	wantCode(t, idp.signIn(env), http.StatusForbidden, "mfa_enrol_requires_password")
	if n := ticketsOf(t, a.WS.AdminUserID.String()); n != before {
		t.Fatalf("a refused provider sign-in issued a ticket")
	}

	ticket := adminPasswordLogin(t, env, a.WS)
	w := ticketStep(t, env, "/authsec/webauthn/totp/beginLoginSetup", ticket,
		map[string]interface{}{"email": a.WS.AdminEmail, "workspace_id": a.WS.WorkspaceID.String()})
	if w.Code == http.StatusForbidden || w.Code == http.StatusUnauthorized {
		t.Fatalf("password-ticket enrolment must stay allowed: %d %s", w.Code, w.Body.String())
	}
}
