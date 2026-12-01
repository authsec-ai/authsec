package platform

// AuthSec Agent Kit credentials (migration 164): an admin grants an agent
// that machines run in OpenShell sandboxes short-lived access tokens for a
// resource server; the machine asks for them with its actuation credential
// and hands them to OpenShell, which adds them only to requests to that
// resource server.
//
// Console (session, discovery:read / discovery:admin):
//   GET    /authsec/discovery/agentkit/credential-grants
//   POST   /authsec/discovery/agentkit/credential-grants
//   DELETE /authsec/discovery/agentkit/credential-grants/:id   revoke (and its live tokens)
// Machine (its actuation credential only, never an ingest token):
//   GET    /authsec/discovery/agentkit/machine/credential-grants?agent_id=
//   POST   /authsec/discovery/agentkit/machine/credentials          {grant_id, agent_id, ttl_seconds, sandbox}
//   POST   /authsec/discovery/agentkit/machine/credentials/revoke   {jti}

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/internal/policy"
	"github.com/authsec-ai/authsec/internal/tokens"
	"github.com/authsec-ai/authsec/models"
	"github.com/authsec-ai/authsec/services"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// Why a token was not issued. The handler maps them to answers.
var (
	ErrAgentKitTokensOff    = errors.New("AuthSec native tokens are off on this deployment (XAA_NATIVE_SEALER)")
	ErrAgentKitClientGone   = errors.New("the agent client is no longer active")
	ErrAgentKitNotApproved  = errors.New("the agent client has no approved registration with the resource server")
	ErrAgentKitNoAccess     = errors.New("the user's access gives none of the grant's scopes on the resource server")
	ErrAgentKitPolicyDenied = errors.New("a policy denied the token")
	ErrAgentKitResourceGone = errors.New("the resource server is no longer active")
)

// AgentKitMint is a token issued under a credential grant.
type AgentKitMint struct {
	Token       string
	JTI         uuid.UUID
	ExpiresAt   time.Time
	ResourceURI string
	Scope       string
}

// AgentKitMinter issues and revokes tokens for machine agents. The OAuth
// authorization server implements it with its native issuer.
type AgentKitMinter interface {
	MintAgentKitToken(ctx context.Context, g *models.AgentKitCredentialGrant, ttl time.Duration) (*AgentKitMint, error)
	RevokeAgentKitToken(ctx context.Context, jti uuid.UUID, expiresAt time.Time, reason string) error
}

// MintAgentKitToken issues a native access token for a grant with the gates
// an agent redeeming a user's grant meets (tokenJWTBearerGrant): the agent
// client's approved registration with the resource server, the user's live
// access (scopes resolved by RBAC, intersected with the grant's), and the
// policy engine. sub is the user, act.client_id the agent client, aud the
// resource server's resource_uri; the token family is agentkit.
func (ctrl *OAuthASController) MintAgentKitToken(ctx context.Context, g *models.AgentKitCredentialGrant, ttl time.Duration) (*AgentKitMint, error) {
	if config.AppConfig == nil || !config.AppConfig.XAANativeSealer {
		return nil, ErrAgentKitTokensOff
	}
	rs, err := ctrl.rsService.GetByIDAndTenant(g.ResourceServerID.String(), g.WorkspaceID.String())
	if err != nil {
		return nil, ErrAgentKitResourceGone
	}
	client, err := ctrl.service.GetClientByUUID(ctx, g.ClientID)
	if err != nil || client.SyncStatus != models.MCPClientSyncActive || client.ClientKind != models.ClientKindAgent ||
		client.HomeWorkspaceID == nil || *client.HomeWorkspaceID != g.WorkspaceID {
		return nil, ErrAgentKitClientGone
	}
	approved, err := ctrl.service.CheckClientApprovedForRS(ctx, client.ID, rs.ID)
	if err != nil {
		return nil, err
	}
	if !approved {
		return nil, ErrAgentKitNotApproved
	}
	principal := tokens.Principal{SubjectType: tokens.SubjectTypeUser, SubjectID: g.OnBehalfOf, WorkspaceID: g.WorkspaceID}
	granted, err := ctrl.scopeResolver.ResolvePrincipalEffectiveScopes(ctx, principal, rs.ID.String(), []string(g.Scopes), rs, client)
	if err != nil {
		return nil, err
	}
	granted = intersectScopes(granted, g.Scopes)
	if !services.HasAccessBearingScope(granted) {
		return nil, ErrAgentKitNoAccess
	}
	scope := strings.Join(granted, " ")
	if ctrl.evalPDP(ctx, policy.PolicyRequest{
		WorkspaceID: g.WorkspaceID, ClientID: client.ClientID, SubjectType: "user", SubjectID: g.OnBehalfOf,
		ResourceServerID: rs.ID, TokenFamily: models.TokenFamilyAgentKit, RequestedScopes: strings.Join(g.Scopes, " "),
	}, scope) {
		return nil, ErrAgentKitPolicyDenied
	}
	max := time.Duration(g.MaxTTLSeconds) * time.Second
	if ttl <= 0 || ttl > max {
		ttl = max
	}
	act := client.ClientID
	tok, jti, err := ctrl.nativeIssuer.Issue(ctx, tokens.NativeClaims{
		Family: models.TokenFamilyAgentKit, WorkspaceID: g.WorkspaceID,
		SubjectType: tokens.SubjectTypeUser, SubjectID: g.OnBehalfOf,
		ClientID: client.ClientID, ActorClientID: &act,
		ResourceServerID: rs.ID, Audience: rs.ResourceURI, Scope: scope, TTL: ttl,
	})
	if err != nil {
		return nil, err
	}
	return &AgentKitMint{Token: tok, JTI: jti, ExpiresAt: time.Now().UTC().Add(ttl), ResourceURI: rs.ResourceURI, Scope: scope}, nil
}

// RevokeAgentKitToken revokes a native token by its jti.
func (ctrl *OAuthASController) RevokeAgentKitToken(ctx context.Context, jti uuid.UUID, expiresAt time.Time, reason string) error {
	return tokens.RevokeAccessToken(ctx, config.DB, ctrl.nativeIssuer.IssuerURL(), jti.String(), reason, expiresAt)
}

// intersectScopes keeps the scopes of a that are in b, in a's order.
func intersectScopes(a []string, b []string) []string {
	in := map[string]bool{}
	for _, s := range b {
		in[s] = true
	}
	out := make([]string, 0, len(a))
	for _, s := range a {
		if in[s] {
			out = append(out, s)
		}
	}
	return out
}

/* --------------------------------- console -------------------------------- */

// MountAgentKitCredentialConsoleRoutes registers the console routes on an
// AUTHENTICATED discovery group.
func MountAgentKitCredentialConsoleRoutes(g gin.IRouter, ctl *DiscoveryController, minter AgentKitMinter, require func(resource, action string) gin.HandlerFunc) {
	g.GET("/agentkit/credential-grants", require("discovery", "read"), ctl.AgentKitListGrants)
	g.POST("/agentkit/credential-grants", require("discovery", "admin"), ctl.AgentKitCreateGrant)
	g.DELETE("/agentkit/credential-grants/:id", require("discovery", "admin"), func(c *gin.Context) { ctl.AgentKitRevokeGrant(c, minter) })
}

func (ctl *DiscoveryController) AgentKitListGrants(c *gin.Context) {
	ws, _, err := ctl.workspace(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	var source *uuid.UUID
	if raw := c.Query("discovery_source_id"); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "discovery_source_id must be a uuid"})
			return
		}
		source = &id
	}
	grants, err := ctl.agentKit().ListCredentialGrants(c.Request.Context(), ws, source, c.Query("include_revoked") == "true")
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not list credential grants"})
		return
	}
	if grants == nil {
		grants = []services.AgentKitGrantView{}
	}
	c.JSON(http.StatusOK, gin.H{"grants": grants, "tokens_available": config.AppConfig != nil && config.AppConfig.XAANativeSealer})
}

func (ctl *DiscoveryController) AgentKitCreateGrant(c *gin.Context) {
	ws, _, err := ctl.workspace(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	actor := ctl.actingUser(c)
	if actor == nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "a signed-in user is required"})
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 16*1024)
	var in services.AgentKitGrantInput
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "agent_id, client_id, resource_server_id, scopes and on_behalf_of are required"})
		return
	}
	g, err := ctl.agentKit().CreateCredentialGrant(c.Request.Context(), ws, *actor, in)
	switch {
	case errors.Is(err, services.ErrAgentKitGrantInvalid):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	case err != nil:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not save the credential grant"})
		return
	}
	auditAdminMutation(c, ws.String(), "create", "agentkit_credential_grant", g.ID.String(), http.StatusCreated, nil,
		gin.H{"agent_id": g.AgentID, "resource_server_id": g.ResourceServerID, "client_id": g.ClientID,
			"on_behalf_of": g.OnBehalfOf, "local_user": g.LocalUser, "scopes": g.Scopes, "max_ttl_seconds": g.MaxTTLSeconds, "discovery_source_id": g.DiscoverySourceID})
	c.JSON(http.StatusCreated, gin.H{"grant": g})
}

func (ctl *DiscoveryController) AgentKitRevokeGrant(c *gin.Context, minter AgentKitMinter) {
	ws, _, err := ctl.workspace(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}
	actor := ctl.actingUser(c)
	if actor == nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "a signed-in user is required"})
		return
	}
	live, err := ctl.agentKit().RevokeCredentialGrant(c.Request.Context(), ws, id, *actor)
	switch {
	case errors.Is(err, services.ErrAgentKitGrantNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	case err != nil:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not revoke the credential grant"})
		return
	}
	revoked := 0
	for _, iss := range live {
		if minter.RevokeAgentKitToken(c.Request.Context(), iss.JTI, iss.ExpiresAt, "agentkit credential grant revoked") == nil {
			revoked++
		}
	}
	auditAdminMutation(c, ws.String(), "revoke", "agentkit_credential_grant", id.String(), http.StatusOK, nil,
		gin.H{"tokens_revoked": revoked})
	c.JSON(http.StatusOK, gin.H{"revoked": true, "tokens_revoked": revoked})
}

/* --------------------------------- machine -------------------------------- */

// MountAgentKitCredentialMachineRoutes registers the machine routes on the
// discovery ingress group (no session; the machine's credential).
func MountAgentKitCredentialMachineRoutes(g gin.IRouter, ctl *DiscoveryController, minter AgentKitMinter) {
	g.GET("/agentkit/machine/credential-grants", ctl.AgentKitMachineGrants)
	g.POST("/agentkit/machine/credentials", func(c *gin.Context) { ctl.AgentKitMachineMint(c, minter) })
	g.POST("/agentkit/machine/credentials/revoke", func(c *gin.Context) { ctl.AgentKitMachineRevoke(c, minter) })
}

// agentKitActuated authenticates a machine by its actuation credential only:
// tokens go to a machine the console has given enforcement to, never to a
// holder of the workspace's ingest token.
func (ctl *DiscoveryController) agentKitActuated(c *gin.Context) (uuid.UUID, uuid.UUID, bool) {
	presented := bearerToken(c)
	src, err := services.NewActuationManager(ctl.db).AuthenticateAgent(presented)
	if presented == "" || err != nil || src.Kind != models.DiscoverySourceVMSensor {
		c.Header("WWW-Authenticate", `Bearer realm="authsec-discovery"`)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "credentials need the machine's own credential: turn enforcement on for this machine in the console"})
		return uuid.Nil, uuid.Nil, false
	}
	return src.WorkspaceID, src.ID, true
}

func (ctl *DiscoveryController) AgentKitMachineGrants(c *gin.Context) {
	ws, source, ok := ctl.agentKitActuated(c)
	if !ok {
		return
	}
	agent := c.Query("agent_id")
	if !services.ValidAgentKitAgentID(agent) || agent == "*" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "agent_id is required"})
		return
	}
	grants, err := ctl.agentKit().MachineGrantsFor(c.Request.Context(), ws, source, agent)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not list credential grants"})
		return
	}
	type machineGrant struct {
		ID            uuid.UUID `json:"id"`
		ResourceName  string    `json:"resource_name"`
		ResourceURI   string    `json:"resource_uri"`
		Scopes        []string  `json:"scopes"`
		MaxTTLSeconds int       `json:"max_ttl_seconds"`
		LocalUser     string    `json:"local_user"`
	}
	out := make([]machineGrant, 0, len(grants))
	for _, g := range grants {
		out = append(out, machineGrant{ID: g.ID, ResourceName: g.ResourceName, ResourceURI: g.ResourceURI, Scopes: g.Scopes,
			MaxTTLSeconds: g.MaxTTLSeconds, LocalUser: g.LocalUser})
	}
	c.JSON(http.StatusOK, gin.H{"grants": out, "tokens_available": config.AppConfig != nil && config.AppConfig.XAANativeSealer})
}

// AgentKitMintRequest is a machine asking for a token.
type AgentKitMintRequest struct {
	GrantID    uuid.UUID `json:"grant_id" binding:"required"`
	AgentID    string    `json:"agent_id" binding:"required"`
	TTLSeconds int       `json:"ttl_seconds"`
	Sandbox    string    `json:"sandbox"`
}

func (ctl *DiscoveryController) AgentKitMachineMint(c *gin.Context, minter AgentKitMinter) {
	ws, source, ok := ctl.agentKitActuated(c)
	if !ok {
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 4096)
	var req AgentKitMintRequest
	if err := c.ShouldBindJSON(&req); err != nil || !services.ValidAgentKitAgentID(req.AgentID) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "grant_id and agent_id are required"})
		return
	}
	ctx := c.Request.Context()
	g, err := ctl.agentKit().MachineGrant(ctx, ws, source, req.AgentID, req.GrantID)
	if err != nil {
		// Another workspace's grant, a revoked one, another agent's or
		// another machine's: all look alike.
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}
	mint, err := minter.MintAgentKitToken(ctx, g, time.Duration(req.TTLSeconds)*time.Second)
	switch {
	case errors.Is(err, ErrAgentKitTokensOff):
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": err.Error(), "reason": "native_tokens_off"})
		return
	case errors.Is(err, ErrAgentKitNotApproved), errors.Is(err, ErrAgentKitNoAccess), errors.Is(err, ErrAgentKitPolicyDenied),
		errors.Is(err, ErrAgentKitClientGone), errors.Is(err, ErrAgentKitResourceGone):
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
		return
	case err != nil:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not issue the token"})
		return
	}
	// The issuance is logged before the token leaves; if it cannot be, the
	// token is revoked and not handed out.
	if err := ctl.agentKit().RecordIssuance(ctx, ws, models.AgentKitCredentialIssuance{
		GrantID: g.ID, DiscoverySourceID: source, JTI: mint.JTI, Sandbox: req.Sandbox, ExpiresAt: mint.ExpiresAt,
	}); err != nil {
		_ = minter.RevokeAgentKitToken(ctx, mint.JTI, mint.ExpiresAt, "agentkit issuance could not be recorded")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not issue the token"})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"access_token": mint.Token, "token_type": "Bearer", "jti": mint.JTI,
		"expires_at": mint.ExpiresAt, "resource_uri": mint.ResourceURI, "scope": mint.Scope,
	})
}

func (ctl *DiscoveryController) AgentKitMachineRevoke(c *gin.Context, minter AgentKitMinter) {
	ws, source, ok := ctl.agentKitActuated(c)
	if !ok {
		return
	}
	var req struct {
		JTI uuid.UUID `json:"jti" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "jti is required"})
		return
	}
	iss, err := ctl.agentKit().MachineIssuance(c.Request.Context(), ws, source, req.JTI)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}
	if err := minter.RevokeAgentKitToken(c.Request.Context(), iss.JTI, iss.ExpiresAt, "revoked by the machine"); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not revoke the token"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"revoked": true})
}
