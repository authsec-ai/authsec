package config

import (
	"encoding/hex"
	"fmt"
	"log"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// NormalizeRPID ensures the RP ID is a registrable domain (no scheme, no port).
// If a full URL is provided, it extracts the hostname part.

// ValidateSubdomainOrigin checks if an origin matches the allowed subdomain pattern
func ValidateSubdomainOrigin(origin string) bool {
	if origin == "" {
		return false
	}

	// Parse the origin URL
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}

	// Local development escape hatch: allow http(s)://localhost[:port] and
	// 127.0.0.1 when ENVIRONMENT=development.
	if strings.ToLower(os.Getenv("ENVIRONMENT")) == "development" {
		host := u.Hostname()
		if host == "localhost" || host == "127.0.0.1" {
			return true
		}
	}

	// Must be HTTPS for production
	if u.Scheme != "https" {
		return false
	}

	// Check if it's a valid authsec.dev domain (app or staging)
	host := u.Host

	// The hosted base domains (one table, passkey_domains.go).
	allowedDomains := append([]string(nil), HostedPasskeyDomains...)

	// Include the deployment's own base domain (WORKSPACE_DOMAIN_SUFFIX, e.g.
	// "app.authsec.ai") so its tenant subdomains pass WebAuthn origin
	// validation — including at SIGNUP time, before any workspace_domains
	// row exists.
	if AppConfig != nil && strings.TrimSpace(AppConfig.WorkspaceDomainSuffix) != "" {
		allowedDomains = append(allowedDomains, strings.TrimSpace(AppConfig.WorkspaceDomainSuffix))
	}

	for _, domain := range allowedDomains {
		// Check if it's the base domain
		if host == domain {
			return true
		}

		// Check if it's a subdomain (*.domain)
		if strings.HasSuffix(host, "."+domain) {
			// Extract subdomain part
			subdomain := strings.TrimSuffix(host, "."+domain)

			// Basic subdomain validation (alphanumeric, hyphens, no dots)
			if len(subdomain) > 0 && len(subdomain) <= 63 {
				for _, r := range subdomain {
					if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
						(r >= '0' && r <= '9') || r == '-') {
						return false
					}
				}
				return true
			}
		}
	}

	return false
}

// CreateDynamicWebAuthnConfig creates a WebAuthn config with the provided origin
func CreateDynamicWebAuthnConfig(rpDisplayName, rpID, origin string) *webauthn.Config {
	rpID = NormalizeRPID(rpID)

	return &webauthn.Config{
		RPDisplayName: rpDisplayName,
		RPID:          rpID,
		RPOrigins:     []string{origin},
	}
}

// TOTPEncryptionKey encrypts MFA secrets (TOTP seeds, backup codes, SMS codes).
var TOTPEncryptionKey []byte

// LegacyTOTPEncryptionKey is the key every deployment actually used until the
// env var name was fixed: the code read the misspelled TOTP_ENCRYPTION_key, so
// this hardcoded value encrypted all MFA secrets (AS-020). It is kept only to
// decrypt existing ciphertexts and re-encrypt them under TOTPEncryptionKey;
// nothing new is encrypted with it.
var LegacyTOTPEncryptionKey = mustDecodeTOTPKey("6AB33320B8A8E177655F72CEDDAE56593D045BE5A47416FDE7C7CF983D5B80D6")

func init() {
	TOTPEncryptionKey = loadTOTPEncryptionKey()
}

// loadTOTPEncryptionKey reads TOTP_ENCRYPTION_KEY (64 hex chars).
func loadTOTPEncryptionKey() []byte {
	keyHex := os.Getenv("TOTP_ENCRYPTION_KEY")
	if keyHex == "" {
		if strings.EqualFold(os.Getenv("ENVIRONMENT"), "production") {
			log.Fatal("TOTP_ENCRYPTION_KEY must be set in production")
		}
		log.Println("[WARN] TOTP_ENCRYPTION_KEY not set, using the legacy development key.")
		return LegacyTOTPEncryptionKey
	}
	return mustDecodeTOTPKey(keyHex)
}

func mustDecodeTOTPKey(keyHex string) []byte {
	key, err := hex.DecodeString(keyHex)
	if err != nil {
		log.Fatalf("Invalid TOTP_ENCRYPTION_KEY format: %v", err)
	}
	if len(key) != 32 {
		log.Fatalf("TOTP_ENCRYPTION_KEY must be 32 bytes (64 hex chars), got %d", len(key))
	}
	return key
}

// SetupWebAuthn configures and returns a WebAuthn instance
func SetupWebAuthn(rpName, rpID, origin string) *webauthn.WebAuthn {
	// Normalize RP ID (strip scheme, lowercase)
	rpID = NormalizeRPID(rpID)

	log.Printf("SetupWebAuthn: rpName=%s, rpID=%s, origin=%s", rpName, rpID, origin)

	// The RP ID follows the origin's host (DeriveRPID, passkey_domains.go):
	// a hosted base domain, else the host itself. Unchanged by F4: existing
	// passkeys are bound to these RP IDs.
	rpID = DeriveRPID(rpID, origin)

	// Build origins list - the dynamic validation will create per-request instances
	rpOrigins := []string{
		origin,                          // The configured origin from env
		fmt.Sprintf("https://%s", rpID), // Base domain
	}

	log.Printf("SetupWebAuthn: Final config - rpID=%s, rpOrigins=%v", rpID, rpOrigins)
	return buildWebAuthn(rpName, rpID, rpOrigins)
}

// buildWebAuthn is the WebAuthn instance for one RP ID and its origins.
func buildWebAuthn(rpName, rpID string, rpOrigins []string) *webauthn.WebAuthn {
	cfg := &webauthn.Config{
		RPDisplayName:         rpName,                       // Friendly name
		RPID:                  rpID,                         // e.g. "app.authsec.dev"
		RPOrigins:             rpOrigins,                    // ✅ now includes origin, base, wildcard
		AttestationPreference: protocol.PreferNoAttestation, // Allow "none" attestation format
		// Enable debug mode for better error reporting
		Debug:                true,
		EncodeUserIDAsString: false,
		// Additional configuration for better compatibility
		// Note: AuthenticatorSelection will be set during registration
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			UserVerification: protocol.VerificationPreferred, // Prefer user verification for biometrics
			// Don't specify AuthenticatorAttachment to allow both platform and cross-platform by default
			ResidentKey: protocol.ResidentKeyRequirementDiscouraged, // Don't require resident keys
		},
		// Timeout settings for better UX
		Timeouts: webauthn.TimeoutsConfig{
			Login: webauthn.TimeoutConfig{
				Enforce:    false,
				Timeout:    time.Second * 60,
				TimeoutUVD: time.Second * 60,
			},
			Registration: webauthn.TimeoutConfig{
				Enforce:    false,
				Timeout:    time.Second * 60,
				TimeoutUVD: time.Second * 60,
			},
		},
	}

	w, err := webauthn.New(cfg)
	if err != nil {
		panic(fmt.Sprintf("failed to create webauthn instance: %v", err))
	}
	return w
}

// NormalizeRPID strips scheme/port and lowercases
func NormalizeRPID(raw string) string {
	// Remove scheme if present
	raw = strings.TrimPrefix(raw, "https://")
	raw = strings.TrimPrefix(raw, "http://")
	// Remove any port suffix
	if strings.Contains(raw, ":") {
		raw = strings.Split(raw, ":")[0]
	}
	return strings.ToLower(raw)
}
