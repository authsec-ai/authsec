package services

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/models"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// fakeIdPKeys serves a JWKS for one RSA key and signs id_tokens with it.
type fakeIdPKeys struct {
	key *rsa.PrivateKey
	kid string
	srv *httptest.Server
}

func newFakeIdPKeys(t *testing.T) *fakeIdPKeys {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	f := &fakeIdPKeys{key: k, kid: "kid-" + uuid.NewString()[:8]}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"keys": []map[string]string{{
			"kty": "RSA", "kid": f.kid, "use": "sig", "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(k.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.E)).Bytes()),
		}}})
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeIdPKeys) sign(t *testing.T, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = f.kid
	s, err := tok.SignedString(f.key)
	require.NoError(t, err)
	return s
}

func baseClaims(iss, aud string) jwt.MapClaims {
	now := time.Now()
	return jwt.MapClaims{"iss": iss, "aud": aud, "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix()}
}

func TestVerifyConsoleIDToken_Google(t *testing.T) {
	keys := newFakeIdPKeys(t)
	p := ConsoleSSOProfile{Kind: "google", JWKSURL: keys.srv.URL, Issuers: []string{"https://accounts.google.com"}}

	c := baseClaims("https://accounts.google.com", "cid")
	c["sub"], c["email"], c["email_verified"], c["name"] = "g-sub", "Person@Example.com", true, "Person"
	info, err := verifyConsoleIDToken(p, "cid", keys.sign(t, c), nil)
	require.NoError(t, err)
	require.Equal(t, "g-sub", info.Sub)
	require.Equal(t, "person@example.com", info.Email)
	require.True(t, info.EmailVerified)

	// email_verified false: the email is not usable.
	c["email_verified"] = false
	info, err = verifyConsoleIDToken(p, "cid", keys.sign(t, c), nil)
	require.NoError(t, err)
	require.False(t, info.EmailVerified)
	require.Empty(t, info.Email)

	// Wrong audience, wrong issuer, expired, unsigned or missing: refused.
	c["email_verified"] = true
	for name, mut := range map[string]func(jwt.MapClaims){
		"audience": func(m jwt.MapClaims) { m["aud"] = "other-client" },
		"issuer":   func(m jwt.MapClaims) { m["iss"] = "https://evil.example" },
		"expired":  func(m jwt.MapClaims) { m["exp"] = time.Now().Add(-10 * time.Minute).Unix() },
		"no-exp":   func(m jwt.MapClaims) { delete(m, "exp") },
		"no-sub":   func(m jwt.MapClaims) { delete(m, "sub") },
	} {
		m := jwt.MapClaims{}
		for k, v := range c {
			m[k] = v
		}
		mut(m)
		_, err := verifyConsoleIDToken(p, "cid", keys.sign(t, m), nil)
		require.Truef(t, errors.Is(err, ErrIdentityNotVerified), "%s: want refusal, got %v", name, err)
	}

	other := newFakeIdPKeys(t) // same kid space, different key: signature fails
	other.kid = keys.kid
	_, err = verifyConsoleIDToken(p, "cid", other.sign(t, c), nil)
	require.ErrorIs(t, err, ErrIdentityNotVerified)

	unsigned := jwt.NewWithClaims(jwt.SigningMethodNone, c)
	raw, _ := unsigned.SignedString(jwt.UnsafeAllowNoneSignatureType)
	_, err = verifyConsoleIDToken(p, "cid", raw, nil)
	require.ErrorIs(t, err, ErrIdentityNotVerified)

	_, err = verifyConsoleIDToken(p, "cid", "", nil)
	require.ErrorIs(t, err, ErrIdentityNotVerified)
}

func TestVerifyConsoleIDToken_Microsoft(t *testing.T) {
	keys := newFakeIdPKeys(t)
	prefix := "https://login.example/"
	p := ConsoleSSOProfile{Kind: "microsoft", JWKSURL: keys.srv.URL, IssuerPrefix: prefix}
	tid, oid := uuid.NewString(), uuid.NewString()

	c := baseClaims(prefix+tid+"/v2.0", "cid")
	c["sub"], c["tid"], c["oid"], c["email"], c["xms_edov"] = "pairwise", tid, oid, "a@contoso.test", true
	info, err := verifyConsoleIDToken(p, "cid", keys.sign(t, c), nil)
	require.NoError(t, err)
	require.Equal(t, tid+"/"+oid, info.Sub, "the identity is keyed on tid + oid, not the pairwise sub")
	require.True(t, info.EmailVerified)
	require.Equal(t, "a@contoso.test", info.Email)

	// Without xms_edov the email is never used; preferred_username is never an email.
	delete(c, "xms_edov")
	c["preferred_username"] = "a@contoso.test"
	info, err = verifyConsoleIDToken(p, "cid", keys.sign(t, c), nil)
	require.NoError(t, err)
	require.False(t, info.EmailVerified)
	require.Empty(t, info.Email)

	// Issuer of another tenant than tid, or no oid: refused.
	c["xms_edov"] = true
	c["iss"] = prefix + uuid.NewString() + "/v2.0"
	_, err = verifyConsoleIDToken(p, "cid", keys.sign(t, c), nil)
	require.ErrorIs(t, err, ErrIdentityNotVerified)
	c["iss"] = prefix + tid + "/v2.0"
	delete(c, "oid")
	_, err = verifyConsoleIDToken(p, "cid", keys.sign(t, c), nil)
	require.ErrorIs(t, err, ErrIdentityNotVerified)
}

// The console's redirect_uri is used for a console sign-in with a platform
// provider, for both the authorization and the token exchange; any other
// sign-in keeps the row's or BASE_URL's callback.
func TestRedirectURIConsoleVersusLegacy(t *testing.T) {
	old, had := os.LookupEnv(config.IGAUIOriginEnv)
	require.NoError(t, os.Setenv(config.IGAUIOriginEnv, "https://iga.example.test"))
	t.Cleanup(func() {
		if had {
			os.Setenv(config.IGAUIOriginEnv, old)
		} else {
			os.Unsetenv(config.IGAUIOriginEnv)
		}
	})
	if config.AppConfig == nil {
		config.AppConfig = &config.Config{}
	}
	prevBase := config.AppConfig.BaseURL
	config.AppConfig.BaseURL = "https://app.example.test"
	t.Cleanup(func() { config.AppConfig.BaseURL = prevBase })

	svc := &OIDCService{}
	platform := &models.OIDCProvider{ProviderName: "google"}
	ws := uuid.New()
	workspaceRow := &models.OIDCProvider{ProviderName: "google", WorkspaceID: &ws, RedirectURI: "https://tenant.example/cb"}

	require.Equal(t, "https://iga.example.test/sign-in/callback", svc.redirectURIFor(platform, true))
	require.Equal(t, "https://app.example.test/authsec/uflow/oidc/callback", svc.redirectURIFor(platform, false))
	require.Equal(t, "https://tenant.example/cb", svc.redirectURIFor(workspaceRow, true), "a workspace's own app keeps its registered URI")

	var form url.Values
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, r.ParseForm())
		form = r.Form
		_, _ = w.Write([]byte(`{"access_token":"x"}`))
	}))
	defer tokenSrv.Close()
	svc.httpClient = tokenSrv.Client()
	platform.TokenURL = tokenSrv.URL
	_, err := svc.exchangeCodeForTokens(platform, "code", "v", "s", svc.redirectURIFor(platform, true))
	require.NoError(t, err)
	require.Equal(t, "https://iga.example.test/sign-in/callback", form.Get("redirect_uri"))

	auth, err := svc.buildAuthorizationURL(&models.OIDCProvider{ProviderName: "google", AuthorizationURL: "https://accounts.example/auth"}, "st", "ch", "https://iga.example.test/sign-in/callback")
	require.NoError(t, err)
	u, _ := url.Parse(auth)
	require.Empty(t, u.Query().Get("access_type"), "sign-in asks for no offline access")
	require.Equal(t, "https://iga.example.test/sign-in/callback", u.Query().Get("redirect_uri"))
}

func TestEnsureConsoleSSOProvidersSkipsUnset(t *testing.T) {
	// No client id set: nothing is touched (a nil DB would fail any query).
	names, err := EnsureConsoleSSOProviders(context.Background(), nil, func(string) string { return "" })
	require.NoError(t, err)
	require.Empty(t, names)
	// A client id without its secret is not configured either.
	names, err = EnsureConsoleSSOProviders(context.Background(), nil, func(k string) string {
		if strings.HasPrefix(k, "CONSOLE_SSO_") {
			return "cid"
		}
		return ""
	})
	require.NoError(t, err)
	require.Empty(t, names)
}
