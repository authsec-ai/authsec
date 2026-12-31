package services

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/database"
	"github.com/authsec-ai/authsec/models"
	"github.com/google/uuid"
)

// OIDCService handles OIDC provider interactions
type OIDCService struct {
	providerRepo *database.OIDCProviderRepository
	stateRepo    *database.OIDCStateRepository
	identityRepo *database.OIDCUserIdentityRepository
	httpClient   *http.Client
}

// InitiateOptions is what the initiating request contributes to a flow. It is
// passed per call: the service is shared by every request and keeps no
// request state (AS-515: the request's host and origin used to be set on the
// shared service, racing between requests).
type InitiateOptions struct {
	// OriginDomain is the allowed host the sign-in started on (where the
	// browser returns after it), or "".
	OriginDomain string
	// Console is true when the sign-in started on the IGA console
	// (IGA_UI_ORIGIN). A platform provider then returns the browser to
	// <IGA_UI_ORIGIN>/sign-in/callback.
	Console bool
}

// NewOIDCService creates a new OIDC service
func NewOIDCService(db *database.DBConnection) *OIDCService {
	return &OIDCService{
		providerRepo: database.NewOIDCProviderRepository(db),
		stateRepo:    database.NewOIDCStateRepository(db),
		identityRepo: database.NewOIDCUserIdentityRepository(db),
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

// GetActiveProviders returns global/platform OIDC providers for the generic
// admin login screen. Workspace-owned providers are loaded with
// GetActiveProvidersForWorkspace after the workspace/domain is known.
func (s *OIDCService) GetActiveProviders() ([]models.OIDCProviderPublic, error) {
	providers, err := s.providerRepo.GetActiveProviders()
	if err != nil {
		return nil, err
	}

	return publicOIDCProviders(providers), nil
}

// GetActiveProvidersForWorkspace returns only providers configured for the
// resolved workspace through the canonical identity_providers table.
func (s *OIDCService) GetActiveProvidersForWorkspace(workspaceID uuid.UUID) ([]models.OIDCProviderPublic, error) {
	var providers []models.OIDCProvider

	// Workspace-owned providers
	err := config.DB.
		Table("identity_providers ip").
		Select("op.*").
		Joins("JOIN oidc_providers op ON op.id = ip.oidc_provider_id").
		Where("ip.workspace_id = ?", workspaceID).
		Where("ip.provider_type = ?", models.IdentityProviderOIDC).
		Where("ip.status <> ?", "disabled").
		Where("op.is_active = ?", true).
		Order("op.display_name ASC").
		Find(&providers).Error
	if err != nil {
		return nil, fmt.Errorf("list workspace OIDC providers: %w", err)
	}

	// Merge in platform-level providers (workspace_id IS NULL) that aren't
	// already overridden by a workspace-owned provider with the same name.
	wsNames := make(map[string]bool, len(providers))
	for _, p := range providers {
		wsNames[p.ProviderName] = true
	}
	var platformProviders []models.OIDCProvider
	config.DB.Where("workspace_id IS NULL AND is_active = true").Find(&platformProviders)
	for _, p := range platformProviders {
		if !wsNames[p.ProviderName] {
			providers = append(providers, p)
		}
	}

	return publicOIDCProviders(providers), nil
}

func publicOIDCProviders(providers []models.OIDCProvider) []models.OIDCProviderPublic {
	publicProviders := make([]models.OIDCProviderPublic, 0, len(providers))
	for _, p := range providers {
		publicProviders = append(publicProviders, models.OIDCProviderPublic{
			ProviderName: p.ProviderName,
			DisplayName:  p.DisplayName,
			IconURL:      p.IconURL,
		})
	}

	return publicProviders
}

// InitiateOIDCFlow starts the OIDC authentication flow.
//
// Workspace gate (v4): when workspaceID is set, the workspace must have an
// identity_providers row with provider_type='oidc', status != 'disabled',
// referencing an oidc_providers row with the requested provider_name. When
// input.ApplicationID is set AND the Application has any
// application_identity_provider_policies rows, the IDP must be in the enabled
// set (default-allow when no policies exist).
func (s *OIDCService) InitiateOIDCFlow(input *models.OIDCInitiateInput, action string, workspaceIDPtr *uuid.UUID, opts InitiateOptions) (*models.OIDCInitiateResponse, error) {
	var provider *models.OIDCProvider
	var signedState string
	var err error

	if workspaceIDPtr != nil {
		provider, err = s.resolveEnabledProvider(*workspaceIDPtr, input.Provider, input.ApplicationID)
		if err != nil {
			return nil, err
		}

		// Mint a v4 signed state binding the workspace (and Application when known).
		// Persisted alongside the random state token so the callback can verify the
		// workspace context out-of-band.
		signedState, _, err = MintSignedState(*workspaceIDPtr, input.ApplicationID)
		if err != nil {
			return nil, fmt.Errorf("failed to mint signed OIDC state: %w", err)
		}
	} else {
		provider, err = s.providerRepo.GetProviderByName(input.Provider)
		if err != nil {
			return nil, fmt.Errorf("global provider %q not configured", input.Provider)
		}
		if !provider.IsActive {
			return nil, fmt.Errorf("global provider %q is inactive", input.Provider)
		}
	}

	// Generate state token (for CSRF protection and tenant context)
	stateToken, err := generateSecureToken(32)
	if err != nil {
		return nil, fmt.Errorf("failed to generate state token: %w", err)
	}

	// Generate PKCE code verifier and challenge
	codeVerifier, err := generateSecureToken(64)
	if err != nil {
		return nil, fmt.Errorf("failed to generate code verifier: %w", err)
	}
	codeChallenge := generateCodeChallenge(codeVerifier)

	// The redirect_uri is decided here, once, and kept on the state: the
	// token exchange must send the same value.
	callbackURL := s.redirectURIFor(provider, opts.Console)

	// Store state in database (expires in 30 minutes)
	state := &models.OIDCState{
		StateToken:      stateToken,
		WorkspaceID:     workspaceIDPtr,
		ApplicationID:   input.ApplicationID,
		SignedState:     signedState,
		WorkspaceDomain: input.WorkspaceDomain,
		OriginDomain:    opts.OriginDomain, // Store origin domain for post-auth redirect
		ProviderName:    input.Provider,
		Action:          action, // "login" | "register" | "discover" | "hydra_login"
		CodeVerifier:    codeVerifier,
		RedirectAfter:   input.RedirectAfter,
		RedirectURI:     callbackURL,
		LoginChallenge:  input.LoginChallenge, // populated only for action=="hydra_login"
		ExpiresAt:       time.Now().Add(30 * time.Minute),
	}

	if err := s.stateRepo.CreateState(state); err != nil {
		log.Printf("ERROR: Failed to store OIDC state: %v", err)
		return nil, fmt.Errorf("failed to store OIDC state: %w", err)
	}

	// Build authorization URL
	authURL, err := s.buildAuthorizationURL(provider, stateToken, codeChallenge, callbackURL)
	if err != nil {
		return nil, fmt.Errorf("failed to build authorization URL: %w", err)
	}

	return &models.OIDCInitiateResponse{
		RedirectURL: authURL,
		State:       stateToken,
	}, nil
}

// HandleCallback processes the OIDC callback and returns user info
func (s *OIDCService) HandleCallback(input *models.OIDCCallbackInput) (*models.OIDCState, *models.OIDCUserInfo, error) {
	// Check for error from provider
	if input.Error != "" {
		return nil, nil, fmt.Errorf("OIDC provider error: %s", input.Error)
	}

	// Validate and retrieve state
	state, err := s.stateRepo.GetStateByToken(input.State)
	if err != nil {
		log.Printf("ERROR HandleCallback: state lookup failed: %v", err)
		return nil, nil, fmt.Errorf("invalid or expired state: %w", err)
	}
	log.Printf("DEBUG HandleCallback: Found state: workspace_domain='%s', action='%s', provider='%s'", state.WorkspaceDomain, state.Action, state.ProviderName)

	// If the row carries a v4 signed-state payload, verify it before
	// trusting the workspace/application columns. Mismatches mean either
	// tampered state or a stale row that pre-dates the workspace_id
	// rollout — log loudly and fail closed.
	if state.SignedState != "" {
		claims, verr := VerifySignedState(state.SignedState)
		if verr != nil {
			log.Printf("ERROR HandleCallback: signed state failed verification: %v", verr)
			return nil, nil, fmt.Errorf("oidc state signature invalid: %w", verr)
		}
		if state.WorkspaceID != nil && claims.WorkspaceID != *state.WorkspaceID {
			log.Printf("ERROR HandleCallback: signed workspace_id %s != row workspace_id %s",
				claims.WorkspaceID, state.WorkspaceID)
			return nil, nil, fmt.Errorf("oidc state workspace mismatch")
		}
		if state.ApplicationID != nil && (claims.ApplicationID == nil || *claims.ApplicationID != *state.ApplicationID) {
			log.Printf("ERROR HandleCallback: signed application_id mismatch")
			return nil, nil, fmt.Errorf("oidc state application mismatch")
		}
	}

	// Re-run the same gate used at initiation. This fails closed if an operator
	// disables the workspace IDP or removes its Application policy while the
	// upstream login is in flight.
	var provider *models.OIDCProvider
	if state.WorkspaceID != nil {
		provider, err = s.resolveEnabledProvider(*state.WorkspaceID, state.ProviderName, state.ApplicationID)
	} else {
		provider, err = s.providerRepo.GetProviderByName(state.ProviderName)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("provider not found: %s", state.ProviderName)
	}

	// Get client secret from Vault
	clientSecret, err := s.getClientSecret(provider)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to get client secret: %w", err)
	}

	// The token exchange sends the redirect_uri the authorization sent.
	callbackURL := state.RedirectURI
	if callbackURL == "" {
		callbackURL = s.resolveCallbackURL(provider) // a state from before 573
	}

	// Exchange authorization code for tokens
	tokens, err := s.exchangeCodeForTokens(provider, input.Code, state.CodeVerifier, clientSecret, callbackURL)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to exchange code for tokens: %w", err)
	}

	// The console's identity providers (platform google / microsoft): the
	// verified id_token is the identity, and nothing else is read (AS-514).
	if profile, ok := consoleSSOProfileFor(provider); ok {
		userInfo, verr := verifyConsoleIDToken(profile, provider.ClientID, tokens.IDToken, s.httpClient)
		if verr != nil {
			log.Printf("OIDC %s: id_token refused: %v", provider.ProviderName, verr)
			return nil, nil, verr
		}
		if err := s.stateRepo.DeleteState(input.State); err != nil {
			log.Printf("Warning: failed to delete OIDC state: %v", err)
		}
		return state, userInfo, nil
	}

	// Get user info from provider
	userInfo, err := s.getUserInfo(provider, tokens.AccessToken)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to get user info: %w", err)
	}

	// If userinfo didn't return sub/email (e.g. v1 userinfo endpoint or missing
	// openid scope), fall back to the id_token JWT claims. Workspace-owned
	// providers only; see AS-518 for what is left to verify here.
	if (userInfo.Sub == "" || userInfo.Email == "") && tokens.IDToken != "" {
		if claims, parseErr := parseIDTokenClaims(tokens.IDToken); parseErr == nil {
			if userInfo.Sub == "" {
				userInfo.Sub = claims.Sub
			}
			if userInfo.Email == "" {
				userInfo.Email = claims.Email
			}
			if userInfo.Email == "" {
				userInfo.Email = claims.PreferredUsername
			}
			if userInfo.Email == "" {
				userInfo.Email = claims.UPN
			}
			if userInfo.Email == "" {
				userInfo.Email = claims.UniqueName
			}
			if !userInfo.EmailVerified {
				userInfo.EmailVerified = claims.EmailVerified
			}
			if userInfo.Name == "" {
				userInfo.Name = claims.Name
			}
		} else {
			log.Printf("DEBUG HandleCallback: id_token parse failed: %v", parseErr)
		}
	}

	// Delete used state
	if err := s.stateRepo.DeleteState(input.State); err != nil {
		log.Printf("Warning: failed to delete OIDC state: %v", err)
	}

	return state, userInfo, nil
}

func (s *OIDCService) resolveEnabledProvider(workspaceID uuid.UUID, providerName string, applicationID *uuid.UUID) (*models.OIDCProvider, error) {
	var resolved struct {
		IdentityProviderID uuid.UUID
		Status             string
		ProviderModel      models.OIDCProvider `gorm:"embedded"`
	}
	err := config.DB.
		Table("identity_providers ip").
		Select(`ip.id AS identity_provider_id,
		        ip.status AS status,
		        op.*`).
		Joins("JOIN oidc_providers op ON op.id = ip.oidc_provider_id").
		Where("ip.workspace_id = ?", workspaceID).
		Where("ip.provider_type = ?", models.IdentityProviderOIDC).
		Where("op.provider_name = ?", providerName).
		First(&resolved).Error
	if err != nil {
		return nil, fmt.Errorf("provider %q not enabled for workspace", providerName)
	}
	if resolved.Status == "disabled" {
		return nil, fmt.Errorf("provider %q is disabled for workspace", providerName)
	}
	if !resolved.ProviderModel.IsActive {
		return nil, fmt.Errorf("provider %q is inactive", providerName)
	}

	if applicationID != nil {
		var policyCount int64
		if err := config.DB.Table("application_identity_provider_policies").
			Where("workspace_id = ? AND application_id = ?", workspaceID, *applicationID).
			Count(&policyCount).Error; err != nil {
			return nil, fmt.Errorf("check application IDP policies: %w", err)
		}
		if policyCount > 0 {
			var enabledCount int64
			if err := config.DB.Table("application_identity_provider_policies").
				Where("workspace_id = ? AND application_id = ? AND identity_provider_id = ? AND enabled = ?",
					workspaceID, *applicationID, resolved.IdentityProviderID, true).
				Count(&enabledCount).Error; err != nil {
				return nil, fmt.Errorf("check application IDP enabled: %w", err)
			}
			if enabledCount == 0 {
				return nil, fmt.Errorf("provider %q not enabled for application", providerName)
			}
		}
	}

	provider := &resolved.ProviderModel
	provider.ID = resolved.ProviderModel.ID
	return provider, nil
}

// GetIdentityByTenantAndProviderUser looks up if a provider user exists in a specific workspace.
// This is the only sanctioned identity lookup — global (cross-workspace) lookups are forbidden.
func (s *OIDCService) GetIdentityByTenantAndProviderUser(workspaceID uuid.UUID, providerName, providerUserID string) (*models.OIDCUserIdentity, error) {
	return s.identityRepo.GetIdentityByTenantAndProviderUser(workspaceID, providerName, providerUserID)
}

// CreateIdentity creates a new OIDC user identity link
func (s *OIDCService) CreateIdentity(identity *models.OIDCUserIdentity) error {
	return s.identityRepo.CreateIdentity(identity)
}

// UpdateLastLogin updates the last login timestamp for an identity
func (s *OIDCService) UpdateLastLogin(identityID uuid.UUID) error {
	return s.identityRepo.UpdateLastLogin(identityID)
}

// GetIdentitiesByUser retrieves all OIDC identities for a user
func (s *OIDCService) GetIdentitiesByUser(workspaceID, userID uuid.UUID) ([]models.OIDCUserIdentity, error) {
	return s.identityRepo.GetIdentitiesByUserID(workspaceID, userID)
}

// UnlinkIdentity removes an OIDC identity from a user
func (s *OIDCService) UnlinkIdentity(workspaceID, userID uuid.UUID, providerName string) error {
	return s.identityRepo.DeleteIdentity(workspaceID, userID, providerName)
}

// GetTenantsByEmail finds all tenants where a user with this email has OIDC identity
func (s *OIDCService) GetTenantsByEmail(email string) ([]uuid.UUID, error) {
	return s.identityRepo.GetTenantsByProviderEmail(email)
}

// GetStateByToken retrieves OIDC state by token
func (s *OIDCService) GetStateByToken(token string) (*models.OIDCState, error) {
	return s.stateRepo.GetStateByToken(token)
}

// registrationStateAction marks the oidc_states row that lets an identity the
// discover flow just verified finish sign-up at /oidc/complete-registration.
const registrationStateAction = "complete_reg"

// registrationIdentity is the verified identity a registration state is bound
// to (stored in the row's signed_state column).
type registrationIdentity struct {
	Email string `json:"email"`
	Sub   string `json:"sub"`
}

// IssueRegistrationState records that provider has just verified userInfo and
// returns a single-use token, valid for 15 minutes, that
// ConsumeRegistrationState redeems for exactly that identity.
func (s *OIDCService) IssueRegistrationState(providerName string, userInfo *models.OIDCUserInfo, originDomain string) (string, error) {
	token, err := generateSecureToken(32)
	if err != nil {
		return "", err
	}
	binding, err := json.Marshal(registrationIdentity{Email: strings.ToLower(userInfo.Email), Sub: userInfo.Sub})
	if err != nil {
		return "", err
	}
	state := &models.OIDCState{
		StateToken:   token,
		OriginDomain: originDomain,
		ProviderName: providerName,
		Action:       registrationStateAction,
		SignedState:  string(binding),
		ExpiresAt:    time.Now().Add(15 * time.Minute),
	}
	if err := s.stateRepo.CreateState(state); err != nil {
		return "", err
	}
	return token, nil
}

// ConsumeRegistrationState redeems a registration state token once and
// returns the provider and identity it was issued for.
func (s *OIDCService) ConsumeRegistrationState(token string) (providerName, email, sub string, err error) {
	state, err := s.stateRepo.ConsumeState(token, registrationStateAction)
	if err != nil {
		return "", "", "", err
	}
	var id registrationIdentity
	if err := json.Unmarshal([]byte(state.SignedState), &id); err != nil || id.Email == "" || id.Sub == "" {
		return "", "", "", fmt.Errorf("invalid registration state")
	}
	return state.ProviderName, id.Email, id.Sub, nil
}

// CleanupExpiredStates removes expired OIDC states (should be called periodically)
func (s *OIDCService) CleanupExpiredStates() error {
	return s.stateRepo.DeleteExpiredStates()
}

// ========================================
// Admin methods for managing providers
// ========================================

// GetWorkspaceProviders returns the OIDC providers owned by a workspace (for its admins)
func (s *OIDCService) GetWorkspaceProviders(workspaceID uuid.UUID) ([]models.OIDCProvider, error) {
	return s.providerRepo.GetWorkspaceProviders(workspaceID)
}

// GetProviderByName returns a specific OIDC provider
func (s *OIDCService) GetProviderByName(name string) (*models.OIDCProvider, error) {
	return s.providerRepo.GetProviderByName(name)
}

// UpdateProvider updates a workspace-owned OIDC provider configuration
func (s *OIDCService) UpdateProvider(workspaceID uuid.UUID, providerName string, input *models.OIDCProviderUpdateInput) error {
	return s.providerRepo.UpdateProvider(workspaceID, providerName, input)
}

// ========================================
// Helper methods
// ========================================

// getCallbackURL returns the platform-default OIDC callback URL derived from
// BASE_URL. Used when a provider row has no per-workspace redirect_uri stored.
func (s *OIDCService) getCallbackURL() string {
	baseURL := config.AppConfig.BaseURL
	if baseURL == "" {
		baseURL = "https://app.authsec.dev"
	}
	callbackURL := fmt.Sprintf("%s/authsec/uflow/oidc/callback", baseURL)
	log.Printf("DEBUG getCallbackURL: Using BASE_URL='%s', callbackURL='%s'", baseURL, callbackURL)
	return callbackURL
}

// resolveCallbackURL returns the redirect_uri to send to the upstream OIDC
// provider for this row. Workspace-registered apps (their own Google/GitHub
// OAuth app) store the URI on oidc_providers.redirect_uri so it matches what
// the operator registered in the provider console; rows without one fall back
// to the BASE_URL default.
func (s *OIDCService) resolveCallbackURL(provider *models.OIDCProvider) string {
	if provider != nil && provider.RedirectURI != "" {
		return provider.RedirectURI
	}
	return s.getCallbackURL()
}

// ConsoleSignInCallbackPath is the IGA console page a console sign-in
// returns to with ?code=&state=; it hands them to
// POST /authsec/uflow/oidc/exchange-code.
const ConsoleSignInCallbackPath = "/sign-in/callback"

// redirectURIFor returns the redirect_uri a flow sends: the console's own
// callback page when the sign-in started on the IGA console and the provider
// is a platform provider (the console's OAuth app); otherwise the provider
// row's redirect_uri or the BASE_URL default, as before.
func (s *OIDCService) redirectURIFor(provider *models.OIDCProvider, console bool) string {
	if console && provider != nil && provider.WorkspaceID == nil {
		if ca, ok := config.Console(); ok {
			return ca.Origin + ConsoleSignInCallbackPath
		}
	}
	return s.resolveCallbackURL(provider)
}

// buildAuthorizationURL constructs the OAuth2 authorization URL
func (s *OIDCService) buildAuthorizationURL(provider *models.OIDCProvider, state, codeChallenge, callbackURL string) (string, error) {
	log.Printf("DEBUG buildAuthorizationURL: Building auth URL for provider '%s' with redirect_uri='%s'", provider.ProviderName, callbackURL)

	params := url.Values{}
	params.Set("client_id", provider.ClientID)
	params.Set("redirect_uri", callbackURL)
	params.Set("response_type", "code")
	params.Set("scope", provider.Scopes)
	params.Set("state", state)

	// Add PKCE parameters
	params.Set("code_challenge", codeChallenge)
	params.Set("code_challenge_method", "S256")

	// Provider-specific parameters
	switch provider.ProviderName {
	case "google":
		// No access_type=offline: sign-in needs no refresh token.
		params.Set("prompt", "select_account")
	case "github":
		// GitHub doesn't support PKCE, but we include state for CSRF
		params.Del("code_challenge")
		params.Del("code_challenge_method")
	case "microsoft":
		params.Set("response_mode", "query")
	}

	return fmt.Sprintf("%s?%s", provider.AuthorizationURL, params.Encode()), nil
}

// exchangeCodeForTokens exchanges the authorization code for access tokens
func (s *OIDCService) exchangeCodeForTokens(provider *models.OIDCProvider, code, codeVerifier, clientSecret, callbackURL string) (*models.OIDCTokenResponse, error) {
	// URL decode the code before setting it, to prevent double encoding issues
	decodedCode, err := url.QueryUnescape(code)
	if err != nil {
		log.Printf("Warning: failed to URL unescape code: %v", err)
		decodedCode = code // Use original code if unescaping fails
	}

	data := url.Values{}
	data.Set("grant_type", "authorization_code")
	data.Set("client_id", provider.ClientID)
	data.Set("client_secret", clientSecret)
	data.Set("code", decodedCode)
	data.Set("redirect_uri", callbackURL)

	// Add PKCE verifier (except for GitHub)
	if provider.ProviderName != "github" && codeVerifier != "" {
		data.Set("code_verifier", codeVerifier)
	}

	req, err := http.NewRequest("POST", provider.TokenURL, strings.NewReader(data.Encode()))
	if err != nil {
		return nil, err
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode != http.StatusOK {
		// The body may echo request details; log only the status.
		log.Printf("Token exchange with %s failed with status %d", provider.ProviderName, resp.StatusCode)
		return nil, fmt.Errorf("token exchange failed with status %d", resp.StatusCode)
	}

	var tokens models.OIDCTokenResponse
	if err := json.Unmarshal(body, &tokens); err != nil {
		return nil, fmt.Errorf("failed to parse token response: %w", err)
	}

	return &tokens, nil
}

// getUserInfo retrieves user info from the OIDC provider
func (s *OIDCService) getUserInfo(provider *models.OIDCProvider, accessToken string) (*models.OIDCUserInfo, error) {
	req, err := http.NewRequest("GET", provider.UserinfoURL, nil)
	if err != nil {
		return nil, err
	}

	req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", accessToken))
	req.Header.Set("Accept", "application/json")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode != http.StatusOK {
		log.Printf("UserInfo request to %s failed with status %d", provider.ProviderName, resp.StatusCode)
		return nil, fmt.Errorf("userinfo request failed with status %d", resp.StatusCode)
	}

	// Parse response based on provider
	var userInfo models.OIDCUserInfo
	switch provider.ProviderName {
	case "github":
		userInfo, err = parseGitHubUserInfo(body, accessToken, s.httpClient)
	case "microsoft":
		userInfo, err = parseMicrosoftUserInfo(body)
	default:
		err = json.Unmarshal(body, &userInfo)
	}

	if err != nil {
		return nil, fmt.Errorf("failed to parse userinfo response: %w", err)
	}

	return &userInfo, nil
}

// getClientSecret retrieves the client secret for a provider.
//
// Vault is the only source for workspace-owned providers. The env-var fallback
// below holds PLATFORM credentials, which are paired with the platform's own
// client_id — handing them to a workspace provider sends the platform secret
// to whatever token_url that workspace configured. Fail closed instead.
func (s *OIDCService) getClientSecret(provider *models.OIDCProvider) (string, error) {
	vaultPath := provider.ClientSecretVaultPath

	// Try Vault first
	secret, err := GetSecretFromVault(vaultPath)
	if err == nil && secret != "" {
		return secret, nil
	}

	if provider.WorkspaceID != nil {
		log.Printf("ERROR getClientSecret: no Vault secret for workspace provider %s/%s at %q (env fallback refused for workspace-scoped providers): %v",
			provider.WorkspaceID, provider.ProviderName, vaultPath, err)
		return "", fmt.Errorf("client secret unavailable for workspace provider %q: %w", provider.ProviderName, err)
	}

	// Fallback to environment variables — platform-global providers only.
	switch {
	case strings.Contains(strings.ToLower(vaultPath), "google"):
		sec := config.AppConfig.GoogleClientSecret
		log.Printf("DEBUG getClientSecret: vault_path=%q matched 'google', secret_empty=%v", vaultPath, sec == "")
		return sec, nil
	case strings.Contains(strings.ToLower(vaultPath), "github"):
		sec := config.AppConfig.GitHubClientSecret
		log.Printf("DEBUG getClientSecret: vault_path=%q matched 'github', secret_empty=%v", vaultPath, sec == "")
		return sec, nil
	case strings.Contains(strings.ToLower(vaultPath), "microsoft"):
		sec := config.AppConfig.MicrosoftClientSecret
		log.Printf("DEBUG getClientSecret: vault_path=%q matched 'microsoft', secret_empty=%v", vaultPath, sec == "")
		return sec, nil
	}

	log.Printf("DEBUG getClientSecret: vault_path=%q did not match any known provider pattern", vaultPath)
	return "", fmt.Errorf("client secret not found for path: %s", vaultPath)
}

// ========================================
// Utility functions
// ========================================

// generateSecureToken generates a cryptographically secure random token
// idTokenClaims holds the fields we care about from a JWT id_token payload.
type idTokenClaims struct {
	Sub               string `json:"sub"`
	Email             string `json:"email"`
	EmailVerified     bool   `json:"email_verified"`
	Name              string `json:"name"`
	PreferredUsername string `json:"preferred_username"`
	UPN               string `json:"upn"`
	UniqueName        string `json:"unique_name"`
}

// parseIDTokenClaims decodes the payload of a JWT id_token without verifying
// the signature. Safe to call when the token was received directly from the
// provider's token endpoint over HTTPS (the transport already proves
// authenticity).
func parseIDTokenClaims(idToken string) (*idTokenClaims, error) {
	parts := strings.SplitN(idToken, ".", 3)
	if len(parts) != 3 {
		return nil, fmt.Errorf("id_token is not a valid JWT (expected 3 parts, got %d)", len(parts))
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("id_token payload base64 decode: %w", err)
	}
	var claims idTokenClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("id_token payload JSON: %w", err)
	}
	return &claims, nil
}

func generateSecureToken(length int) (string, error) {
	bytes := make([]byte, length)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(bytes), nil
}

// generateCodeChallenge generates a PKCE code challenge from the verifier
func generateCodeChallenge(verifier string) string {
	hash := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(hash[:])
}

// parseGitHubUserInfo parses GitHub's userinfo response
// GitHub's response format is different from standard OIDC
func parseGitHubUserInfo(body []byte, accessToken string, client *http.Client) (models.OIDCUserInfo, error) {
	var ghUser struct {
		ID        int    `json:"id"`
		Login     string `json:"login"`
		Name      string `json:"name"`
		Email     string `json:"email"`
		AvatarURL string `json:"avatar_url"`
	}

	if err := json.Unmarshal(body, &ghUser); err != nil {
		return models.OIDCUserInfo{}, err
	}

	userInfo := models.OIDCUserInfo{
		Sub:     fmt.Sprintf("%d", ghUser.ID),
		Name:    ghUser.Name,
		Picture: ghUser.AvatarURL,
	}

	// GitHub might not return email in main response, need to fetch from /user/emails
	if ghUser.Email != "" {
		userInfo.Email = ghUser.Email
		userInfo.EmailVerified = true
	} else {
		// Fetch primary email from GitHub
		email, err := fetchGitHubPrimaryEmail(accessToken, client)
		if err == nil && email != "" {
			userInfo.Email = email
			userInfo.EmailVerified = true
		}
	}

	return userInfo, nil
}

// parseMicrosoftUserInfo accepts both the standard Entra OIDC userinfo shape
// and the older Graph /me shape that some existing rows may still store.
func parseMicrosoftUserInfo(body []byte) (models.OIDCUserInfo, error) {
	var msUser struct {
		Sub               string `json:"sub"`
		ID                string `json:"id"`
		Email             string `json:"email"`
		Mail              string `json:"mail"`
		UserPrincipalName string `json:"userPrincipalName"`
		PreferredUsername string `json:"preferred_username"`
		Name              string `json:"name"`
		DisplayName       string `json:"displayName"`
		GivenName         string `json:"given_name"`
		Surname           string `json:"surname"`
	}

	if err := json.Unmarshal(body, &msUser); err != nil {
		return models.OIDCUserInfo{}, err
	}

	userInfo := models.OIDCUserInfo{
		Sub:        coalesceProfileString(msUser.Sub, msUser.ID),
		Email:      coalesceProfileString(msUser.Email, msUser.Mail, msUser.PreferredUsername, msUser.UserPrincipalName),
		Name:       coalesceProfileString(msUser.Name, msUser.DisplayName),
		GivenName:  msUser.GivenName,
		FamilyName: msUser.Surname,
	}
	return userInfo, nil
}

func coalesceProfileString(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

// fetchGitHubPrimaryEmail fetches the primary email from GitHub API
func fetchGitHubPrimaryEmail(accessToken string, client *http.Client) (string, error) {
	req, err := http.NewRequest("GET", "https://api.github.com/user/emails", nil)
	if err != nil {
		return "", err
	}

	req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", accessToken))
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("failed to fetch GitHub emails")
	}

	var emails []struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&emails); err != nil {
		return "", err
	}

	for _, email := range emails {
		if email.Primary && email.Verified {
			return email.Email, nil
		}
	}

	return "", fmt.Errorf("no primary verified email found")
}

// GetSecretFromVault reads the `client_secret` value at the given Vault KV2
// path. The path is the value stored on oidc_providers.client_secret_vault_path
// which for v4 workspace-owned IDPs is built by config.WorkspaceIDPSecretPath.
//
// Returns an empty string + non-nil error when Vault is unconfigured or the
// path has no value — the caller falls back to env vars in dev.
func GetSecretFromVault(path string) (string, error) {
	if config.VaultClient == nil {
		return "", fmt.Errorf("vault client not initialized")
	}
	if path == "" {
		return "", fmt.Errorf("vault path is empty")
	}
	secret, err := config.VaultClient.Logical().Read(path)
	if err != nil {
		return "", fmt.Errorf("read vault path %s: %w", path, err)
	}
	if secret == nil {
		return "", fmt.Errorf("secret not found at %s", path)
	}
	data, err := config.GetSecretData(secret)
	if err != nil {
		return "", fmt.Errorf("decode vault data: %w", err)
	}
	if v, ok := data["client_secret"].(string); ok {
		return v, nil
	}
	return "", fmt.Errorf("client_secret not present in vault entry %s", path)
}
