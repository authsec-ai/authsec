package services

// Console sign-in with Google and Microsoft (AS-514): the identity is the
// provider's id_token, verified here, and nothing else. The signature is
// checked against the provider's published keys (JWKS), the audience must be
// the provider row's client_id, the issuer the provider's, and the token
// unexpired. Userinfo answers and unverified token payloads are never read
// for these providers.
//
//   google     iss accounts.google.com; email_verified must be true, else the
//              identity carries no usable email (the flow refuses).
//   microsoft  iss https://login.microsoftonline.com/<tid>/v2.0; the identity
//              is keyed on tid + oid; the email counts only when xms_edov
//              (email domain owner verified) is true. preferred_username and
//              upn are never an email.
//
// Only platform provider rows (workspace_id IS NULL, the console's own
// OAuth apps) named google or microsoft go through this path. Workspace-owned
// rows keep their earlier handling (AS-518 records what is left there).

import (
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/authsec-ai/authsec/models"
	"github.com/golang-jwt/jwt/v5"
)

// ConsoleSSOProfile is how one provider kind's id_tokens are verified.
type ConsoleSSOProfile struct {
	// Kind is "google" or "microsoft".
	Kind string
	// JWKSURL is the provider's published signing keys.
	JWKSURL string
	// Issuers are the accepted iss values (google).
	Issuers []string
	// IssuerPrefix is the start of the tenant-specific issuer (microsoft):
	// iss must equal IssuerPrefix + tid + "/v2.0".
	IssuerPrefix string
}

var (
	consoleSSOMu       sync.RWMutex
	consoleSSOProfiles = map[string]ConsoleSSOProfile{
		"google": {
			Kind:    "google",
			JWKSURL: "https://www.googleapis.com/oauth2/v3/certs",
			Issuers: []string{"https://accounts.google.com", "accounts.google.com"},
		},
		"microsoft": {
			Kind:         "microsoft",
			JWKSURL:      "https://login.microsoftonline.com/common/discovery/v2.0/keys",
			IssuerPrefix: "https://login.microsoftonline.com/",
		},
	}
)

// SetConsoleSSOProfileForTest makes the platform provider named providerName
// verify its id_tokens with p (a fake IdP's keys and issuer) and returns the
// function that restores the previous setting. Tests only.
func SetConsoleSSOProfileForTest(providerName string, p ConsoleSSOProfile) (restore func()) {
	consoleSSOMu.Lock()
	prev, had := consoleSSOProfiles[providerName]
	consoleSSOProfiles[providerName] = p
	consoleSSOMu.Unlock()
	return func() {
		consoleSSOMu.Lock()
		if had {
			consoleSSOProfiles[providerName] = prev
		} else {
			delete(consoleSSOProfiles, providerName)
		}
		consoleSSOMu.Unlock()
	}
}

// consoleSSOProfileFor returns the verification profile of a platform
// provider row, if it is one of the console's identity providers.
func consoleSSOProfileFor(provider *models.OIDCProvider) (ConsoleSSOProfile, bool) {
	if provider == nil || provider.WorkspaceID != nil {
		return ConsoleSSOProfile{}, false
	}
	consoleSSOMu.RLock()
	defer consoleSSOMu.RUnlock()
	p, ok := consoleSSOProfiles[provider.ProviderName]
	return p, ok
}

// ErrIdentityNotVerified is returned when the provider's id_token is missing
// or does not verify. The flow refuses; nothing else is read instead.
var ErrIdentityNotVerified = errors.New("identity_not_verified")

// idTokenLeeway is the clock skew tolerated on exp, nbf and iat.
const idTokenLeeway = 2 * time.Minute

// verifyConsoleIDToken verifies a console provider's id_token and returns the
// identity it proves. EmailVerified is true only when the provider vouches
// for the email (google email_verified, microsoft xms_edov).
func verifyConsoleIDToken(p ConsoleSSOProfile, clientID, rawIDToken string, client *http.Client) (*models.OIDCUserInfo, error) {
	if strings.TrimSpace(rawIDToken) == "" {
		return nil, fmt.Errorf("%w: the provider returned no id_token", ErrIdentityNotVerified)
	}
	if strings.TrimSpace(clientID) == "" {
		return nil, fmt.Errorf("%w: provider has no client_id", ErrIdentityNotVerified)
	}
	claims := jwt.MapClaims{}
	_, err := jwt.ParseWithClaims(rawIDToken, claims, func(t *jwt.Token) (interface{}, error) {
		kid, _ := t.Header["kid"].(string)
		return jwksKey(p.JWKSURL, kid, client)
	},
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithAudience(clientID),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(idTokenLeeway),
	)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrIdentityNotVerified, err)
	}

	iss, _ := claims["iss"].(string)
	sub, _ := claims["sub"].(string)
	email, _ := claims["email"].(string)
	name, _ := claims["name"].(string)
	info := &models.OIDCUserInfo{Name: name}
	if pic, ok := claims["picture"].(string); ok {
		info.Picture = pic
	}

	switch p.Kind {
	case "google":
		if !containsString(p.Issuers, iss) {
			return nil, fmt.Errorf("%w: unexpected issuer", ErrIdentityNotVerified)
		}
		if sub == "" {
			return nil, fmt.Errorf("%w: id_token has no subject", ErrIdentityNotVerified)
		}
		info.Sub = sub
		info.Email = strings.ToLower(strings.TrimSpace(email))
		info.EmailVerified = info.Email != "" && claimTrue(claims["email_verified"])
	case "microsoft":
		tid, _ := claims["tid"].(string)
		oid, _ := claims["oid"].(string)
		if tid == "" || oid == "" {
			return nil, fmt.Errorf("%w: id_token has no tenant or object id", ErrIdentityNotVerified)
		}
		if p.IssuerPrefix == "" || iss != p.IssuerPrefix+tid+"/v2.0" {
			return nil, fmt.Errorf("%w: unexpected issuer", ErrIdentityNotVerified)
		}
		// The person is the directory object in its tenant, the same for
		// every app (sub is pairwise per app).
		info.Sub = strings.ToLower(tid) + "/" + strings.ToLower(oid)
		info.Email = strings.ToLower(strings.TrimSpace(email))
		info.EmailVerified = info.Email != "" && claimTrue(claims["xms_edov"])
	default:
		return nil, fmt.Errorf("%w: unknown provider kind", ErrIdentityNotVerified)
	}
	if !info.EmailVerified {
		// An email the provider does not vouch for is not an email here.
		info.Email = ""
	}
	return info, nil
}

// claimTrue reads a boolean claim; some issuers send "true" or "1".
func claimTrue(v interface{}) bool {
	switch b := v.(type) {
	case bool:
		return b
	case string:
		return strings.EqualFold(b, "true") || b == "1"
	case float64:
		return b == 1
	}
	return false
}

// ── JWKS cache ──────────────────────────────────────────────────────────────

type jwksEntry struct {
	keys      map[string]*rsa.PublicKey
	fetchedAt time.Time
}

var (
	jwksMu     sync.Mutex
	jwksByURL  = map[string]*jwksEntry{}
	jwksFailed = map[string]time.Time{} // when a fetch last failed

	// errJWKSUnavailable: the keys could not be fetched, which says nothing
	// about the token.
	errJWKSUnavailable = errors.New("signing keys unavailable")
)

const (
	jwksMaxAge     = time.Hour
	jwksMinRefresh = time.Minute
	// jwksRetryAfter keeps callers from queueing behind one slow fetch after
	// another while a provider is down.
	jwksRetryAfter = 5 * time.Second
)

// jwksKey returns the RSA key kid names at url. The set is cached for an
// hour and fetched again for an unknown kid at most once a minute (the
// providers rotate keys).
func jwksKey(url, kid string, client *http.Client) (*rsa.PublicKey, error) {
	if url == "" {
		return nil, errors.New("no JWKS URL")
	}
	jwksMu.Lock()
	defer jwksMu.Unlock()
	e := jwksByURL[url]
	if e != nil && time.Since(e.fetchedAt) < jwksMaxAge {
		if k := pickKey(e.keys, kid); k != nil {
			return k, nil
		}
		if time.Since(e.fetchedAt) < jwksMinRefresh {
			return nil, fmt.Errorf("unknown signing key %q", kid)
		}
	}
	if at, failed := jwksFailed[url]; failed && time.Since(at) < jwksRetryAfter {
		return nil, fmt.Errorf("%w: a fetch failed moments ago", errJWKSUnavailable)
	}
	keys, err := fetchJWKS(url, client)
	if err != nil {
		jwksFailed[url] = time.Now()
		return nil, fmt.Errorf("%w: %v", errJWKSUnavailable, err)
	}
	delete(jwksFailed, url)
	jwksByURL[url] = &jwksEntry{keys: keys, fetchedAt: time.Now()}
	if k := pickKey(keys, kid); k != nil {
		return k, nil
	}
	return nil, fmt.Errorf("unknown signing key %q", kid)
}

func pickKey(keys map[string]*rsa.PublicKey, kid string) *rsa.PublicKey {
	if kid != "" {
		return keys[kid]
	}
	if len(keys) == 1 {
		for _, k := range keys {
			return k
		}
	}
	return nil
}

func fetchJWKS(url string, client *http.Client) (map[string]*rsa.PublicKey, error) {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := client.Get(url)
	if err != nil {
		return nil, fmt.Errorf("fetch JWKS: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch JWKS: status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read JWKS: %w", err)
	}
	var set struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			Use string `json:"use"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, fmt.Errorf("parse JWKS: %w", err)
	}
	keys := map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "RSA" || (k.Use != "" && k.Use != "sig") {
			continue
		}
		nb, err1 := base64.RawURLEncoding.DecodeString(strings.TrimRight(k.N, "="))
		eb, err2 := base64.RawURLEncoding.DecodeString(strings.TrimRight(k.E, "="))
		if err1 != nil || err2 != nil || len(nb) == 0 || len(eb) == 0 {
			continue
		}
		e := new(big.Int).SetBytes(eb)
		if !e.IsInt64() || e.Int64() < 3 {
			continue
		}
		keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: int(e.Int64())}
	}
	if len(keys) == 0 {
		return nil, errors.New("JWKS has no RSA signing keys")
	}
	return keys, nil
}
