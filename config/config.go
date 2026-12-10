package config

import (
	"context"
	"fmt"
	"github.com/authsec-ai/authsec/internal/safehttp"
	"log"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/authsec-ai/authsec/monitoring"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

// AuthManagerTokenService interface for token generation using auth-manager patterns
// This avoids import cycles while providing type-safe token generation
type AuthManagerTokenService interface {
	GenerateWorkspaceToken(userID uuid.UUID, workspaceID uuid.UUID, membershipID uuid.UUID, clientID string, email string, expiresIn time.Duration) (string, error)
	GenerateAdminToken(adminUserID uuid.UUID, email string, workspaceID *uuid.UUID, workspaceDomain string, roles []string) (string, error)
	GenerateTenantUserToken(userID uuid.UUID, workspaceID uuid.UUID, email string, expiresIn time.Duration) (string, error)
	GenerateEndUserToken(userID uuid.UUID, workspaceID string, clientID string, email string, scopes []string, expiresIn time.Duration) (string, error)
	GenerateVoiceAuthToken(userID uuid.UUID, workspaceID uuid.UUID, email string, scopes []string, expiresIn time.Duration) (string, error)
	GenerateDeviceAuthToken(userID uuid.UUID, workspaceID uuid.UUID, email string, scopes []string, expiresIn time.Duration) (string, error)
	GenerateCIBAToken(userID uuid.UUID, workspaceID uuid.UUID, email string, scopes []string, expiresIn time.Duration) (string, error)
	GenerateTenantCIBAToken(userID uuid.UUID, workspaceID uuid.UUID, clientID uuid.UUID, email string, scopes []string, expiresIn time.Duration) (string, error)
	GenerateTOTPToken(userID uuid.UUID, workspaceID uuid.UUID, email string, expiresIn time.Duration) (string, error)
}

type Config struct {
	Port                  string
	DBName                string
	DBUser                string
	DBPassword            string
	DBHost                string
	DBPort                string
	DBSchema              string
	DBSSLMode             string
	DatabaseURL           string
	JWTDefSecret          string
	JWTSdkSecret          string
	JWTSecret             string // Primary JWT secret (ext-service / hydra-service / SPIFFE delegate)
	VaultAddr             string
	VaultToken            string
	HydraAdminURL         string
	SMTPHost              string
	SMTPPort              string
	SMTPUser              string
	SMTPPassword          string
	SMTPFromName          string // Display name for the From: header (e.g. "AuthSec"). Optional; defaults to just the email.
	WorkspaceDomainSuffix string
	CorsAllowOrigin       string
	RedisURL              string
	ICPServiceURL         string // ICP service URL for PKI provisioning
	BillingServiceURL     string // BILLING_SERVICE_URL — empty disables MAU gating (OSS / single-tenant mode)
	BaseURL               string // Base URL for app/browser callbacks (e.g., https://dev.authsec.dev)
	OAuthIssuerURL        string // Public OAuth/OIDC issuer base URL (e.g., https://dev.api.authsec.dev)

	// Runtime environment ("development" | "production" | "staging")
	Environment string

	// TOTP / encryption
	TotpEncryptionKey       string // 64-hex-char AES-256 key for TOTP secrets at rest
	SyncConfigEncryptionKey string // 64-hex-char AES-256 key for AD/Entra sync configs

	// Twilio (SMS MFA / voice)
	TwilioAccountSid string
	TwilioAuthToken  string
	TwilioFromNumber string

	// SPIFFE / SVID OIDC
	SpiffeOIDCIssuer       string
	SpiffeJWKSKeyID        string
	SpiffeRSAPrivateKeyB64 string
	SpiffeTrustDomain      string

	// Agent Identity feature flags (all default off). XAA_NATIVE_SEALER is the
	// one-way migration gate for the NativeSealer token families: when on,
	// AuthSec validates native tokens, publishes native keys on /oauth/jwks, and
	// revokes them. The per-grant flags (XAA_M2M / XAA_REDEMPTION / XAA_ISSUANCE
	// / XAA_CIBA) — added in later phases — gate new issuance only.
	XAANativeSealer bool
	// XAAm2m enables client_credentials (M2M) issuance via the NativeSealer.
	// When true, AuthSec re-adds client_credentials to grant_types_supported
	// in AS metadata and routes M2M token requests through the native handler.
	XAAm2m bool
	// XAARedemption enables jwt-bearer (ID-JAG redemption) grant type.
	XAARedemption bool
	// XAADPOP enables DPoP binding on XAA tokens (requires XAARedemption).
	XAADPOP bool
	// XAACiba enables native RS-bearer CIBA minting via the NativeIssuer (tf=ciba,
	// RS256, short-lived). When true the workspace-plane CIBA stack mints native
	// tokens introspected at /oauth/introspect; the user-plane HMAC stack is frozen.
	XAACiba bool
	// XAAIssuance enables token-exchange → ID-JAG issuance and the
	// client-authenticated GET /oauth/requester-bootstrap endpoint.
	// Requires XAA_NATIVE_SEALER. token-exchange is only advertised in AS
	// metadata when this flag is on.
	XAAIssuance bool
	// PlaygroundEnabled (default off) gives every workspace a sandbox
	// Playground: a hosted Notes MCP server, two test people and a built-in
	// agent that walks the ID-JAG flow (services/playground_service.go). Off,
	// every Playground route returns 404 and sign-up creates nothing. The
	// agent run needs XAA_NATIVE_SEALER, XAA_ISSUANCE and XAA_REDEMPTION.
	PlaygroundEnabled bool
	// EnableEmbeddedSpire (default off) mounts the embedded SPIRE control
	// plane: the /authsec/spire headless routes and the /authsec/spiresvc
	// identity service. It is workspace-scoped (AS-081): its spire_* tables
	// are workspace-owned (migration 120) and every route takes its workspace
	// from a verified credential, so it may run in production. The
	// SPIFFE-SVID M2M path (service_accounts, application_spiffe_identities,
	// external SPIFFE_OIDC_ISSUER verification) is independent of this flag
	// and always available.
	EnableEmbeddedSpire bool

	// PolicyEngineMode controls the token-issuance PDP (internal/policy/).
	// "off" (default) — PDP not consulted.
	// "shadow" — PDP runs but never blocks; discrepancies logged to auth_issuance_audit.
	// "enforce" — PDP deny blocks issuance; no_policy defers to existing gates.
	PolicyEngineMode string

	// Okta CIBA integration
	OktaDomain       string
	OktaClientID     string
	OktaClientSecret string
	OktaIssuer       string
	OktaAPIToken     string

	// OIDC token validation
	AuthExpectIss string // Expected issuer claim for incoming OIDC tokens
	AuthExpectAud string // Expected audience claim for incoming OIDC tokens

	// Server auth gate (maps to REQUIRE_SERVER_AUTH; default true)
	RequireServerAuth string

	// OIDC Provider credentials (fallback when Vault is not available)
	GoogleClientSecret    string
	GitHubClientSecret    string
	MicrosoftClientSecret string

	// HubSpot integration
	HubSpotAccessToken string

	// Hydra service fields
	HydraPublicURL      string // Hydra public endpoint (e.g., https://hydra.authsec.dev)
	ReactAppURL         string // Deprecated legacy combined UI URL; use UIOrigin/UIBasePath instead
	UIOrigin            string // Frontend origin for redirects (e.g., https://app.authsec.dev)
	UIBasePath          string // Optional frontend base path (e.g., /authsec)
	IdentityProviderURL string // Identity provider base URL for OIDC callbacks

	// SDK-Manager migration (all optional)
	OAuthAuthURL             string // OAuth authorization endpoint
	OAuthTokenURL            string // OAuth token exchange endpoint
	OAuthUserInfoURL         string // OAuth userinfo endpoint
	PKCEChallenge            string // Pre-computed PKCE challenge (if static)
	OAuthRedirectURI         string // Default OAuth redirect URI
	OAuthRedirectURITemplate string // Redirect URI template with {workspace_id}
	MCPToolTimeout           int    // MCP tool execution timeout in seconds (default 15)

	// Azure OpenAI (for playground + voice)
	AzureOpenAIKey           string
	AzureOpenAIEndpoint      string
	AzureOpenAIDeployment    string
	AzureOpenAIVersion       string
	AzureOpenAITTSDeployment string

	// Playground AI agent: an OpenAI-compatible chat completions API with
	// tool calling (NVIDIA's API by default). Off while the key is empty.
	PlaygroundAIBaseURL string
	PlaygroundAIAPIKey  string
	PlaygroundAIModel   string

	// Playground sample MCP server (cmd/playground-example-mcp): its address
	// and the shared key AuthSec registers workspaces with. Off while either
	// is empty.
	PlaygroundExampleMCPURL      string
	PlaygroundExampleMCPAdminKey string

	// SDK behavior flags
	SDKAlwaysExposeProtectedTools bool   // default true
	SDKHideUnauthorizedTools      bool   // default false
	SDKRequireSessionID           bool   // default false
	SDKRedirectSource             string // "db" or "env"

	// OIDCStateHMACKey is the HMAC secret used to sign the OIDC state parameter
	// (services.MintSignedState / VerifySignedState). Production deployments
	// MUST set AUTHSEC_OIDC_STATE_HMAC_KEY to a 32+ byte random value. When
	// empty, services/oidc_state.go falls back to JWTSecret so dev/local-k8s
	// still works; the fallback logs a warning at startup.
	OIDCStateHMACKey string // AUTHSEC_OIDC_STATE_HMAC_KEY
}

var (
	AppConfig    *Config
	CacheManager *monitoring.CacheManager
	AuditLogger  *monitoring.AuditLogger
	TokenService AuthManagerTokenService // Global token service using auth-manager patterns

	// Redis client singleton
	redisClient *redis.Client
	redisOnce   sync.Once
)

// DefaultBaseURL is BASE_URL when the environment does not set it. It is a
// development default: console links never use it (services/console_link.go,
// DECISION F4-9).
const DefaultBaseURL = "https://app.authsec.dev"

func LoadConfig() *Config {
	// Return existing config if already loaded
	if AppConfig != nil {
		return AppConfig
	}

	// Load individual database variables
	dbName := getEnv("DB_NAME", "kloudone_db")
	dbUser := getEnv("DB_USER", "")
	dbPassword := getEnv("DB_PASSWORD", "")
	dbHost := getEnv("DB_HOST", "postgres")
	dbPort := getEnv("DB_PORT", "5432")
	dbSchema := getEnv("DB_SCHEMA", "public")
	dbSSLMode := getEnv("DB_SSL_MODE", "disable")

	// Construct DatabaseURL
	databaseURL := fmt.Sprintf(
		"host=%s user=%s password=%s dbname=%s port=%s sslmode=%s search_path=%s",
		dbHost, dbUser, dbPassword, dbName, dbPort, dbSSLMode, dbSchema,
	)

	err := os.Setenv("DATABASE_URL", databaseURL)
	if err != nil {
		fmt.Println("Error setting env var:", err)
	}

	// Load other configuration variables
	port := getEnv("PORT", "7468")
	jwtSdkSecret := getEnv("JWT_SDK_SECRET", "")
	jwtDefSecret := getEnv("JWT_DEF_SECRET", "")
	jwtSecret := getEnv("JWT_SECRET", "")

	vaultAddr := getEnv("VAULT_ADDR", "http://localhost:8200")
	vaultToken := getEnv("VAULT_TOKEN", "")
	hydraAdminURL := getEnv("HYDRA_ADMIN_URL", "http://localhost:4445")

	corsAllowOrigin := getEnv("CORS_ALLOW_ORIGIN", "https://*.app.authsec.dev,https://app.authsec.dev,https://*.authsec.dev,https://authsec.dev,https://*.authsec.ai,https://200xx.app.authsec.dev")

	// Load Tenant Domain Suffix
	workspaceDomainSuffix := getEnv("TENANT_DOMAIN_SUFFIX", "app.authsec.ai")

	// Load Redis configuration
	redisURL := getEnv("REDIS_URL", "")

	// Load ICP service configuration
	icpServiceURL := getEnv("ICP_SERVICE_URL", "http://localhost:7001")

	// Load billing service URL (empty = OSS mode, no MAU gating)
	billingServiceURL := getEnv("BILLING_SERVICE_URL", "")

	// Load SMTP configuration
	smtpHost := getEnv("SMTP_HOST", "")
	smtpPort := getEnv("SMTP_PORT", "")
	smtpUser := getEnv("SMTP_USER", "")
	smtpPassword := getEnv("SMTP_PASSWORD", "")
	smtpFromName := getEnv("SMTP_FROM_NAME", "AuthSec") // Display name shown in mail clients; doesn't affect deliverability

	// Load Base URL for OIDC callbacks
	baseURL := getEnv("BASE_URL", DefaultBaseURL)
	oauthIssuerURL := getEnv("OAUTH_ISSUER_URL", baseURL)

	// Runtime environment
	environment := getEnv("ENVIRONMENT", "development")

	// TOTP / encryption keys
	totpEncryptionKey := getEnv("TOTP_ENCRYPTION_KEY", "")
	syncConfigEncryptionKey := getEnv("SYNC_CONFIG_ENCRYPTION_KEY", "")

	// Twilio (SMS MFA)
	twilioAccountSid := getEnv("TWILIO_ACCOUNT_SID", "")
	twilioAuthToken := getEnv("TWILIO_AUTH_TOKEN", "")
	twilioFromNumber := getEnv("TWILIO_FROM_NUMBER", "")

	// SPIFFE / SVID OIDC
	spiffeOIDCIssuer := getEnv("SPIFFE_OIDC_ISSUER", "")
	// Operator-configured, so it may live on a private address.
	safehttp.TrustOperatorURL(spiffeOIDCIssuer)
	spiffeJWKSKeyID := getEnv("SPIFFE_JWKS_KEY_ID", "")
	spiffeRSAPrivateKeyB64 := getEnv("SPIFFE_RSA_PRIVATE_KEY_B64", "")
	spiffeTrustDomain := getEnv("SPIFFE_TRUST_DOMAIN", "")

	// Okta CIBA integration
	oktaDomain := getEnv("OKTA_DOMAIN", "")
	oktaClientID := getEnv("OKTA_CLIENT_ID", "")
	oktaClientSecret := getEnv("OKTA_CLIENT_SECRET", "")
	oktaIssuer := getEnv("OKTA_ISSUER", "")
	oktaAPIToken := getEnv("OKTA_API_TOKEN", "")

	// OIDC token validation expectations
	authExpectIss := getEnv("AUTH_EXPECT_ISS", "")
	authExpectAud := getEnv("AUTH_EXPECT_AUD", "")

	// Server auth gate
	requireServerAuth := getEnv("REQUIRE_SERVER_AUTH", "true")

	// Load OIDC provider credentials (fallback for when Vault is not available)
	googleClientSecret := getEnv("GOOGLE_CLIENT_SECRET", "")
	githubClientSecret := getEnv("GITHUB_CLIENT_SECRET", "")
	microsoftClientSecret := getEnv("MICROSOFT_CLIENT_SECRET", "")

	// Load HubSpot configuration
	hubSpotAccessToken := getEnv("HUBSPOT_ACCESS_TOKEN", "")

	// Load Hydra service configuration
	hydraPublicURL := getEnv("HYDRA_PUBLIC_URL", "http://localhost:4444")
	publicUIOrigin := getEnv("PUBLIC_UI_ORIGIN", "")
	publicUIBasePath := getEnv("PUBLIC_UI_BASE_PATH", "")
	// REACT_APP_URL and IDENTITY_PROVIDER_URL fall back to PUBLIC_UI_ORIGIN
	// (or BASE_URL) so there's no hardcoded domain. Only localhost if nothing is set.
	uiFallback := publicUIOrigin
	if uiFallback == "" {
		uiFallback = baseURL
	}
	if uiFallback == "" {
		uiFallback = "http://localhost:3000"
	}
	reactAppURL := getEnv("REACT_APP_URL", uiFallback)
	identityProviderURL := getEnv("IDENTITY_PROVIDER_URL", uiFallback)

	uiOrigin, uiBasePath, err := resolveUIConfig(publicUIOrigin, publicUIBasePath, reactAppURL)
	if err != nil {
		log.Fatalf("invalid UI redirect configuration: %v", err)
	}

	// SDK-Manager migration config (all optional)
	oauthAuthURL := getEnv("OAUTH_AUTH_URL", "")
	oauthTokenURL := getEnv("OAUTH_TOKEN_URL", "")
	oauthUserInfoURL := getEnv("OAUTH_USERINFO_URL", "")
	pkceChallenge := getEnv("PKCE_CHALLENGE", "")
	oauthRedirectURI := getEnv("OAUTH_REDIRECT_URI", "")
	oauthRedirectURITemplate := getEnv("OAUTH_REDIRECT_URI_TEMPLATE", "")
	mcpToolTimeout := 15
	if v := os.Getenv("MCP_TOOL_TIMEOUT"); v != "" {
		if parsed, err := fmt.Sscanf(v, "%d", &mcpToolTimeout); err != nil || parsed == 0 {
			mcpToolTimeout = 15
		}
	}

	// Azure OpenAI
	azureOpenAIKey := getEnv("AZURE_OPENAI_API_KEY", "")
	azureOpenAIEndpoint := getEnv("AZURE_OPENAI_ENDPOINT", "")
	azureOpenAIDeployment := getEnv("AZURE_OPENAI_DEPLOYMENT", "")
	azureOpenAIVersion := getEnv("AZURE_OPENAI_VERSION", "2024-02-15-preview")
	azureOpenAITTSDeployment := getEnv("AZURE_OPENAI_TTS_DEPLOYMENT", "tts")

	// Playground AI agent
	playgroundAIKey := getEnv("PLAYGROUND_AI_API_KEY", getEnv("NVIDIA_API_KEY", ""))
	playgroundAIBaseURL := strings.TrimRight(getEnv("PLAYGROUND_AI_BASE_URL", "https://integrate.api.nvidia.com/v1"), "/")
	playgroundAIModel := getEnv("PLAYGROUND_AI_MODEL", "nvidia/nemotron-3.5-lightning-30b-a3b")
	playgroundExampleMCPURL := strings.TrimRight(getEnv("PLAYGROUND_EXAMPLE_MCP_URL", ""), "/")
	playgroundExampleMCPAdminKey := getEnv("PLAYGROUND_EXAMPLE_MCP_ADMIN_KEY", "")

	// SDK behavior flags
	sdkAlwaysExposeProtectedTools := getEnv("AUTHSEC_ALWAYS_EXPOSE_PROTECTED_TOOLS", "true") == "true"
	sdkHideUnauthorizedTools := getEnv("AUTHSEC_HIDE_UNAUTHORIZED_TOOLS", "false") == "true"
	sdkRequireSessionID := getEnv("AUTHSEC_REQUIRE_SESSION_ID", "false") == "true"
	sdkRedirectSource := getEnv("AUTHSEC_REDIRECT_SOURCE", "db")

	// OIDC state HMAC key — production deployments must supply this.
	oidcStateHMACKey := getEnv("AUTHSEC_OIDC_STATE_HMAC_KEY", "")
	if oidcStateHMACKey == "" && getEnv("APP_ENV", "") == "production" {
		log.Println("WARNING: AUTHSEC_OIDC_STATE_HMAC_KEY is unset in production; signed OIDC state will fall back to JWTSecret. Set a 32+ byte random value for full protection.")
	}

	// Validate critical variables
	if dbName == "" || dbUser == "" || dbHost == "" || dbPort == "" {
		log.Fatal("DB_NAME, DB_USER, DB_HOST, and DB_PORT are required")
	}
	if port == "" {
		log.Fatal("PORT is required")
	}

	AppConfig = &Config{
		Port:                    port,
		DBName:                  dbName,
		DBUser:                  dbUser,
		DBPassword:              dbPassword,
		DBHost:                  dbHost,
		DBPort:                  dbPort,
		DBSchema:                dbSchema,
		DBSSLMode:               dbSSLMode,
		DatabaseURL:             databaseURL,
		JWTDefSecret:            jwtDefSecret,
		JWTSdkSecret:            jwtSdkSecret,
		JWTSecret:               jwtSecret,
		VaultAddr:               vaultAddr,
		VaultToken:              vaultToken,
		HydraAdminURL:           hydraAdminURL,
		SMTPHost:                smtpHost,
		SMTPPort:                smtpPort,
		SMTPUser:                smtpUser,
		SMTPPassword:            smtpPassword,
		SMTPFromName:            smtpFromName,
		WorkspaceDomainSuffix:   workspaceDomainSuffix,
		CorsAllowOrigin:         corsAllowOrigin,
		RedisURL:                redisURL,
		ICPServiceURL:           icpServiceURL,
		BillingServiceURL:       billingServiceURL,
		BaseURL:                 baseURL,
		OAuthIssuerURL:          oauthIssuerURL,
		Environment:             environment,
		TotpEncryptionKey:       totpEncryptionKey,
		SyncConfigEncryptionKey: syncConfigEncryptionKey,
		TwilioAccountSid:        twilioAccountSid,
		TwilioAuthToken:         twilioAuthToken,
		TwilioFromNumber:        twilioFromNumber,
		SpiffeOIDCIssuer:        spiffeOIDCIssuer,
		SpiffeJWKSKeyID:         spiffeJWKSKeyID,
		SpiffeRSAPrivateKeyB64:  spiffeRSAPrivateKeyB64,
		SpiffeTrustDomain:       spiffeTrustDomain,
		XAANativeSealer:         getEnvBool("XAA_NATIVE_SEALER", false),
		XAAm2m:                  getEnvBool("XAA_M2M", false),
		XAARedemption:           getEnvBool("XAA_REDEMPTION", false),
		XAADPOP:                 getEnvBool("XAA_DPOP", false),
		XAACiba:                 getEnvBool("XAA_CIBA", false),
		XAAIssuance:             getEnvBool("XAA_ISSUANCE", false),
		PlaygroundEnabled:       getEnvBool("PLAYGROUND_ENABLED", false),
		EnableEmbeddedSpire:     getEnvBool("ENABLE_EMBEDDED_SPIRE", false),
		PolicyEngineMode:        getEnv("POLICY_ENGINE_MODE", "enforce"), // deny policies block (AS-035); "shadow"/"off" only for diagnosis
		OktaDomain:              oktaDomain,
		OktaClientID:            oktaClientID,
		OktaClientSecret:        oktaClientSecret,
		OktaIssuer:              oktaIssuer,
		OktaAPIToken:            oktaAPIToken,
		AuthExpectIss:           authExpectIss,
		AuthExpectAud:           authExpectAud,
		RequireServerAuth:       requireServerAuth,
		GoogleClientSecret:      googleClientSecret,
		GitHubClientSecret:      githubClientSecret,
		MicrosoftClientSecret:   microsoftClientSecret,
		HubSpotAccessToken:      hubSpotAccessToken,
		HydraPublicURL:          hydraPublicURL,
		ReactAppURL:             strings.TrimRight(uiOrigin, "/") + uiBasePath,
		UIOrigin:                uiOrigin,
		UIBasePath:              uiBasePath,
		IdentityProviderURL:     identityProviderURL,

		// SDK-Manager migration
		OAuthAuthURL:                  oauthAuthURL,
		OAuthTokenURL:                 oauthTokenURL,
		OAuthUserInfoURL:              oauthUserInfoURL,
		PKCEChallenge:                 pkceChallenge,
		OAuthRedirectURI:              oauthRedirectURI,
		OAuthRedirectURITemplate:      oauthRedirectURITemplate,
		MCPToolTimeout:                mcpToolTimeout,
		AzureOpenAIKey:                azureOpenAIKey,
		PlaygroundAIBaseURL:           playgroundAIBaseURL,
		PlaygroundAIAPIKey:            playgroundAIKey,
		PlaygroundAIModel:             playgroundAIModel,
		PlaygroundExampleMCPURL:       playgroundExampleMCPURL,
		PlaygroundExampleMCPAdminKey:  playgroundExampleMCPAdminKey,
		AzureOpenAIEndpoint:           azureOpenAIEndpoint,
		AzureOpenAIDeployment:         azureOpenAIDeployment,
		AzureOpenAIVersion:            azureOpenAIVersion,
		AzureOpenAITTSDeployment:      azureOpenAITTSDeployment,
		SDKAlwaysExposeProtectedTools: sdkAlwaysExposeProtectedTools,
		SDKHideUnauthorizedTools:      sdkHideUnauthorizedTools,
		SDKRequireSessionID:           sdkRequireSessionID,
		SDKRedirectSource:             sdkRedirectSource,
		OIDCStateHMACKey:              oidcStateHMACKey,
	}

	// XAA issuance flags mint NativeSealer tokens; without the sealer those
	// tokens are inactive at introspection and their keys are not on JWKS
	// (AS-067). Refuse to start rather than issue unusable tokens.
	if err := AppConfig.ValidateXAAFlags(); err != nil {
		log.Fatalf("CRITICAL: invalid XAA feature flags: %v. Cannot start.", err)
	}

	// Validate required secrets are set — fail fast if missing (warn-only in test mode)
	requiredSecrets := map[string]string{
		"DB_USER":        dbUser,
		"DB_PASSWORD":    dbPassword,
		"JWT_SDK_SECRET": jwtSdkSecret,
		"JWT_DEF_SECRET": jwtDefSecret,
	}
	for name, val := range requiredSecrets {
		if val == "" {
			if testing.Testing() {
				log.Printf("WARNING: Required config %s is not set (test mode, continuing)", name)
			} else {
				log.Fatalf("CRITICAL: Required config %s is not set. Cannot start.", name)
			}
		}
	}

	return AppConfig
}

// ValidateXAAFlags checks the dependencies between the XAA feature flags:
// every issuance flag (XAA_M2M, XAA_REDEMPTION, XAA_CIBA, XAA_ISSUANCE)
// mints NativeSealer tokens and so needs XAA_NATIVE_SEALER. XAA_DPOP is
// refused: DPoP proofs are not validated, so the flag would accept them
// unchecked.
func (c *Config) ValidateXAAFlags() error {
	if c == nil {
		return nil
	}
	var missing []string
	if !c.XAANativeSealer {
		for _, f := range []struct {
			name string
			on   bool
		}{
			{"XAA_M2M", c.XAAm2m},
			{"XAA_REDEMPTION", c.XAARedemption},
			{"XAA_CIBA", c.XAACiba},
			{"XAA_ISSUANCE", c.XAAIssuance},
			{"XAA_DPOP", c.XAADPOP},
		} {
			if f.on {
				missing = append(missing, f.name)
			}
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%s require XAA_NATIVE_SEALER=true (tokens they mint would be inactive at introspection and absent from JWKS)", strings.Join(missing, ", "))
	}
	if c.XAADPOP {
		// The token endpoint does not validate DPoP proofs; with the flag on
		// it would accept them unchecked (AS-073). Keep it off until it does.
		return fmt.Errorf("XAA_DPOP is not supported: DPoP proof validation is not implemented")
	}
	return nil
}

func (c *Config) OAuthBaseURL() string {
	if c == nil {
		return ""
	}
	if strings.TrimSpace(c.OAuthIssuerURL) != "" {
		return strings.TrimRight(strings.TrimSpace(c.OAuthIssuerURL), "/")
	}
	return strings.TrimRight(strings.TrimSpace(c.BaseURL), "/")
}

func (c *Config) UIBaseURL() string {
	if c == nil {
		return ""
	}
	return strings.TrimRight(strings.TrimSpace(c.UIOrigin), "/") + c.UIBasePath
}

func (c *Config) BuildUIRouteURL(route string, query url.Values) string {
	if c == nil {
		return ""
	}

	base, err := url.Parse(c.UIBaseURL())
	if err != nil {
		return ""
	}

	base.Path = joinURLPath(c.UIBasePath, route)
	base.RawQuery = query.Encode()
	return base.String()
}

// BuildUIRouteURLAt is BuildUIRouteURL on another origin of the UI -- a
// workspace's own domain -- that the caller has already checked belongs to the
// UI. An empty or unparsable origin falls back to the configured UI origin.
func (c *Config) BuildUIRouteURLAt(origin, route string, query url.Values) string {
	if c == nil {
		return ""
	}
	base, err := url.Parse(strings.TrimRight(strings.TrimSpace(origin), "/"))
	if strings.TrimSpace(origin) == "" || err != nil || base.Scheme == "" || base.Host == "" {
		return c.BuildUIRouteURL(route, query)
	}
	base.Path = joinURLPath(c.UIBasePath, route)
	base.RawQuery = query.Encode()
	return base.String()
}

// BuildReturnURL is where a browser goes back to after an outside sign-in
// (Azure, GCP onboarding) started from origin: on the IGA console's origin
// (IGA_UI_ORIGIN) the route at its root (the console has no
// PUBLIC_UI_BASE_PATH); otherwise BuildUIRouteURLAt (a checked workspace
// origin, or "" for the configured UI origin).
func (c *Config) BuildReturnURL(origin, route string, query url.Values) string {
	if IsConsoleOrigin(origin) {
		ca, _ := Console()
		u, err := url.Parse(ca.Origin)
		if err != nil {
			return ""
		}
		u.Path = joinURLPath("", route)
		u.RawQuery = query.Encode()
		return u.String()
	}
	return c.BuildUIRouteURLAt(origin, route, query)
}

func (c *Config) BuildUILoginURL(loginChallenge string) string {
	query := url.Values{}
	query.Set("login_challenge", loginChallenge)
	return c.BuildUIRouteURL("/oidc/login", query)
}

// ADD THIS: New getter function
func GetConfig() *Config {
	if AppConfig == nil {
		log.Fatal("Configuration not loaded. Call LoadConfig() first.")
	}
	return AppConfig
}

// sensitiveKeywords lists substrings that indicate a key holds a secret value.
var sensitiveKeywords = []string{"SECRET", "PASSWORD", "TOKEN", "KEY", "CREDENTIAL"}

func isSensitiveKey(key string) bool {
	upper := strings.ToUpper(key)
	for _, s := range sensitiveKeywords {
		if strings.Contains(upper, s) {
			return true
		}
	}
	return false
}

// redactURLCredentials masks the password in a URL-shaped value
// (redis://:pw@host, postgres://user:pw@host) so a variable whose NAME looks
// harmless never logs the credential inside it. Anything else is returned
// unchanged.
func redactURLCredentials(value string) string {
	u, err := url.Parse(value)
	if err != nil || u.User == nil {
		return value
	}
	if _, has := u.User.Password(); !has {
		return value
	}
	u.User = url.UserPassword(u.User.Username(), "***")
	return u.String()
}

func getEnv(key, fallback string) string {
	if value, exists := os.LookupEnv(key); exists {
		if isSensitiveKey(key) {
			log.Printf("Loaded %s: ***", key)
		} else {
			log.Printf("Loaded %s: %s", key, redactURLCredentials(value))
		}
		return value
	}
	if isSensitiveKey(key) {
		log.Printf("Using fallback for %s: ***", key)
	} else {
		log.Printf("Using fallback for %s: %s", key, redactURLCredentials(fallback))
	}
	return fallback
}

// GetEnv is a public wrapper for getEnv
func GetEnv(key, fallback string) string {
	return getEnv(key, fallback)
}

// getEnvBool reads a boolean env var (true/1/yes/on, case-insensitive),
// returning fallback when unset or unparseable.
func getEnvBool(key string, fallback bool) bool {
	v, exists := os.LookupEnv(key)
	if !exists {
		log.Printf("Using fallback for %s: %t", key, fallback)
		return fallback
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		log.Printf("Unparseable bool for %s=%q, using fallback %t", key, v, fallback)
		return fallback
	}
}

// GetRedisClient returns a singleton Redis client instance
func GetRedisClient() *redis.Client {
	redisOnce.Do(func() {
		if AppConfig == nil {
			log.Println("Warning: Config not loaded, Redis client may use default configuration")
		}

		// Get Redis configuration
		redisURL := ""
		if AppConfig != nil {
			redisURL = AppConfig.RedisURL
		}
		if redisURL == "" {
			redisURL = getEnv("REDIS_URL", "redis://localhost:6379")
		}

		// Parse Redis URL or use default options
		opt, err := redis.ParseURL(redisURL)
		if err != nil {
			// Fallback to default Redis configuration
			log.Printf("Failed to parse Redis URL, using default: %v", err)
			opt = &redis.Options{
				Addr:     "localhost:6379",
				Password: "",
				DB:       0,
			}
		}

		redisClient = redis.NewClient(opt)

		// Test connection
		ctx := context.Background()
		_, err = redisClient.Ping(ctx).Result()
		if err != nil {
			log.Printf("Warning: Failed to connect to Redis: %v", err)
			log.Println("Token revocation and refresh features will not be available")
		} else {
			log.Println("Successfully connected to Redis")
		}
	})

	return redisClient
}
