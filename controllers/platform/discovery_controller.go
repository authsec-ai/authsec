package platform

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/authsec-ai/authsec/internal/igaread"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/internal/vault"
	"github.com/authsec-ai/authsec/middlewares"
	"github.com/authsec-ai/authsec/models"
	repositories "github.com/authsec-ai/authsec/repository"
	"github.com/authsec-ai/authsec/services"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

// DiscoveryController serves the workspace-scoped agent-discovery inventory:
// connector registration, the Unregistered Agents report, and the claim /
// quarantine decisions that bring a discovered agent under management.
//
// Discovery is safe to run against production because a sighting grants
// nothing — rows land unregistered and only a human moves them forward.
type DiscoveryController struct {
	db *gorm.DB
}

// NewDiscoveryController constructs a DiscoveryController.
func NewDiscoveryController(db *gorm.DB) *DiscoveryController {
	return &DiscoveryController{db: db}
}

/* -------------------------------------------------------------------------- */
/*                              Request types                                 */
/* -------------------------------------------------------------------------- */

// DiscoverySourceCreateRequest is the body for POST /authsec/discovery/sources.
type DiscoverySourceCreateRequest struct {
	Kind        string                 `json:"kind" binding:"required"`
	DisplayName string                 `json:"display_name" binding:"required"`
	Config      map[string]interface{} `json:"config,omitempty"`
	Enabled     *bool                  `json:"enabled,omitempty"`
}

// DiscoverySourceUpdateRequest is the body for PUT /authsec/discovery/sources/:id.
type DiscoverySourceUpdateRequest struct {
	DisplayName *string                `json:"display_name,omitempty"`
	Config      map[string]interface{} `json:"config,omitempty"`
	Enabled     *bool                  `json:"enabled,omitempty"`
	LastStatus  *string                `json:"last_status,omitempty"`
	LastError   *string                `json:"last_error,omitempty"`
}

// SightingRequest is the body for POST /authsec/discovery/sightings — what a
// connector reports. Idempotent on (source, fingerprint) within the workspace.
type SightingRequest struct {
	// WorkspaceID is supplied by the connector, which is configured with it at
	// deploy time. The sightings route has no user token to derive the workspace
	// from, so the caller asserts it and its ingest token vouches for it (see
	// discovery_ingest_auth.go).
	//
	// Typed as a string rather than uuid.UUID on purpose: `binding:"required"` on a
	// uuid.UUID treats the all-zero UUID as absent, and the all-zero UUID is the
	// real System workspace. A string plus an explicit parse avoids silently
	// rejecting it and yields a clearer error.
	WorkspaceID       string                 `json:"workspace_id" binding:"required"`
	Source            string                 `json:"source" binding:"required"`
	DiscoverySourceID *uuid.UUID             `json:"discovery_source_id,omitempty"`
	Fingerprint       string                 `json:"fingerprint" binding:"required"`
	DisplayName       string                 `json:"display_name,omitempty"`
	Metadata          map[string]interface{} `json:"metadata,omitempty"`
	DeploymentOrigin  string                 `json:"deployment_origin,omitempty"`
	Archetype         string                 `json:"archetype,omitempty"`
	// ObservedAt is when the connector saw this, which orders runtime-state
	// transitions. Optional for backward compatibility with connectors that predate
	// lifecycle tracking; absent means "now".
	ObservedAt *time.Time `json:"observed_at,omitempty"`
	// RuntimeStatus is "running" (the default when absent) or "stopped": a
	// workload the Kubernetes connector saw scaled to zero. Optional.
	RuntimeStatus string `json:"runtime_status,omitempty"`
}

// AgentRegistrationRequest is the body for POST
// /authsec/discovery/agent-registration — a deployed connector announcing itself
// and then heartbeating.
//
// Ingest-token authenticated, exactly like /sightings, and for the same reason: the
// agent is configured with its workspace at deploy time and asserts it. WorkspaceID is a
// string for the same reason too — `binding:"required"` on a uuid.UUID rejects the
// all-zero UUID, which is the real System workspace.
type AgentRegistrationRequest struct {
	WorkspaceID string `json:"workspace_id" binding:"required"`
	Kind        string `json:"kind" binding:"required"`
	// InstanceID is the stable key this agent re-registers under, so a restart,
	// upgrade, or reschedule updates its row instead of creating another.
	InstanceID   string                 `json:"instance_id" binding:"required"`
	DisplayName  string                 `json:"display_name,omitempty"`
	ClusterName  string                 `json:"cluster_name" binding:"required"`
	ClusterUID   string                 `json:"cluster_uid,omitempty"`
	AgentVersion string                 `json:"agent_version,omitempty"`
	Status       string                 `json:"status,omitempty"`
	Error        string                 `json:"error,omitempty"`
	Runtime      map[string]interface{} `json:"runtime,omitempty"`
	// ReportedSightings lets a heartbeat advance last_sync_at only when the agent
	// has actually produced output. An idle cluster's agent is healthy but has
	// nothing to sync.
	ReportedSightings int64 `json:"reported_sightings,omitempty"`
	// ActuationToken is the credential the agent generated, offered while its
	// connector is pending (the response's "actuation"). Taken only from a call
	// a valid ingest token authenticated; see RegisterAgent.
	ActuationToken string `json:"actuation_token,omitempty"`
}

// LifecycleEventRequest is the body for POST /authsec/discovery/lifecycle — a
// connector reporting that an agent's runtime state changed.
type LifecycleEventRequest struct {
	WorkspaceID       string                 `json:"workspace_id" binding:"required"`
	Source            string                 `json:"source" binding:"required"`
	DiscoverySourceID *uuid.UUID             `json:"discovery_source_id,omitempty"`
	Fingerprint       string                 `json:"fingerprint" binding:"required"`
	Event             string                 `json:"event" binding:"required"`
	Reason            string                 `json:"reason,omitempty"`
	Actor             string                 `json:"actor,omitempty"`
	Channel           string                 `json:"channel,omitempty"`
	ClusterName       string                 `json:"cluster,omitempty"`
	Metadata          map[string]interface{} `json:"metadata,omitempty"`
	ObservedAt        *time.Time             `json:"observed_at,omitempty"`
}

// ResyncManifestRequest is the body for POST /authsec/discovery/resync-manifest —
// the complete set of agents a sweep observed, which is what makes disappearance
// detectable by diff.
type ResyncManifestRequest struct {
	WorkspaceID       string     `json:"workspace_id" binding:"required"`
	Source            string     `json:"source" binding:"required"`
	DiscoverySourceID *uuid.UUID `json:"discovery_source_id,omitempty"`
	ClusterName       string     `json:"cluster" binding:"required"`
	// ClusterUID is the kube-system namespace UID of the swept cluster.
	// When it and the connection's recorded UID are both known and differ,
	// the manifest is refused (409 cluster_uid_mismatch). Omitted while the
	// connection has recorded a UID, it is refused too (409
	// cluster_uid_required) unless IGA_K8S_REQUIRE_CLUSTER_UID=false.
	ClusterUID string `json:"cluster_uid,omitempty"`
	ScanKind   string `json:"scan_kind,omitempty"`
	// Complete is false when any LIST in the sweep failed. A partial manifest is
	// accepted but retires nothing — see services.ReconcileManifest.
	Complete     bool     `json:"complete"`
	Namespaces   []string `json:"namespaces"`
	Fingerprints []string `json:"fingerprints"`
	// StoppedFingerprints is the subset of fingerprints seen scaled to zero:
	// present, so never marked gone. Optional.
	StoppedFingerprints []string   `json:"stopped_fingerprints,omitempty"`
	SweepStartedAt      *time.Time `json:"sweep_started_at,omitempty"`
	ObservedAt          *time.Time `json:"observed_at,omitempty"`
}

// AgentUpdateRequest is the body for PUT /authsec/discovery/agents/:id.
// Registering an agent is not done here — that is the claim endpoint.
type AgentUpdateRequest struct {
	DisplayName      *string                `json:"display_name,omitempty"`
	Metadata         map[string]interface{} `json:"metadata,omitempty"`
	DeploymentOrigin *string                `json:"deployment_origin,omitempty"`
	Archetype        *string                `json:"archetype,omitempty"`
	Status           *string                `json:"status,omitempty"`
	OwnerUserID      *uuid.UUID             `json:"owner_user_id,omitempty"`
}

// ClaimAgentRequest is the body for POST /authsec/discovery/agents/:id/claim.
// Both fields are mandatory: an agent needs an identity for its tokens and a
// human who is accountable for it.
type ClaimAgentRequest struct {
	// MatchedClientID is OPTIONAL. Omit it and the platform mints a governed
	// identity from the sighting, named after the workload. Most discovered agents
	// are workloads that never authenticate to AuthSec, so requiring an operator to
	// pick a credential-holder for them was ceremony blocking the only judgement
	// that needs a human: who is accountable.
	//
	// Supply it to bind this sighting to an identity that already exists.
	MatchedClientID uuid.UUID `json:"matched_client_id,omitempty"`
	OwnerUserID     uuid.UUID `json:"owner_user_id" binding:"required"`
	Archetype       string    `json:"archetype,omitempty"`
}

// QuarantineAgentRequest is the body for POST /authsec/discovery/agents/:id/quarantine.
type QuarantineAgentRequest struct {
	Reason string `json:"reason" binding:"required"`
}

/* -------------------------------------------------------------------------- */
/*                            Internal helpers                                */
/* -------------------------------------------------------------------------- */

func (ctl *DiscoveryController) manager() services.DiscoveryManager {
	return services.NewDiscoveryManager(repositories.NewDiscoveryRepository(ctl.db))
}

// workspace returns the caller's workspace and principal from the token. The
// workspace is never taken from the request body — a caller must not be able to
// name someone else's workspace.
func (ctl *DiscoveryController) workspace(c *gin.Context) (uuid.UUID, string, error) {
	workspaceStr := middlewares.WorkspaceIDString(c)
	if workspaceStr == "" {
		return uuid.Nil, "", fmt.Errorf("workspace_id not found in token")
	}
	wsID, err := uuid.Parse(workspaceStr)
	if err != nil {
		return uuid.Nil, "", fmt.Errorf("invalid workspace_id: %w", err)
	}

	principal := c.GetString("client_id")
	if principal == "" {
		if userID, uerr := middlewares.ResolveUserID(c); uerr == nil {
			principal = userID
		}
	}
	if principal == "" {
		principal = workspaceStr
	}
	return wsID, principal, nil
}

// workspaceExists reports whether the workspace a connector asserts in its
// request body exists.
//
// Used by the ingress routes (agent-registration, sightings, lifecycle,
// resync-manifest, rbac-snapshot) through ingressWorkspace, which first checks
// the call's ingest token against that workspace (discovery_ingest_auth.go) —
// the agent is configured with its workspace at deploy time and asserts it.
//
// The existence check is not redundant with the foreign key: without it a
// typo'd workspace id surfaces as a raw Postgres FK violation. Only a caller
// whose ingest token vouches for the workspace is told it is unknown;
// ingressWorkspace answers an unauthenticated one as it answers enforce mode,
// so the ingress is never an oracle for which workspace ids exist.
func (ctl *DiscoveryController) workspaceExists(wsID uuid.UUID) (bool, error) {
	var exists int64
	// workspaces is the tenant registry itself, not a workspace-owned table:
	// the lookup is by the asserted id and returns only a count.
	if err := ctl.db.Table("workspaces").Where("id = ?", wsID).Count(&exists).Error; err != nil {
		return false, err
	}
	return exists > 0, nil
}

// connectorCredentialPrefix marks a per-connector credential minted by
// POST /authsec/governance/connectors/:id/actuation.
const connectorCredentialPrefix = "authsec_act_"

// ingress authenticates a discovery report and returns the workspace it may
// write to, and the connector when one authenticated the call.
//
//   - A connector's actuation token (Authorization: Bearer) decides the
//     workspace and the source; a body naming another workspace or source is
//     not found. A malformed connector credential is refused.
//   - Otherwise the ingest token is checked per IGA_DISCOVERY_INGEST_AUTH
//     (off | warn | enforce; discovery_ingest_auth.go), which vouches for the
//     body's workspace.
//   - Either way, a report about a connector that holds an actuation
//     credential must come with that credential (AS-014): nothing else may
//     speak for it.
func (ctl *DiscoveryController) ingress(c *gin.Context, rawWS string, sourceID **uuid.UUID,
	source func(uuid.UUID) func() (*uuid.UUID, error), lookup connectorLookup) (uuid.UUID, *models.DiscoverySource, bool) {

	token := strings.TrimSpace(strings.TrimPrefix(c.GetHeader("Authorization"), "Bearer "))
	if token != "" {
		src, err := services.NewActuationManager(ctl.db).AuthenticateAgent(token)
		if err == nil {
			if ws, perr := uuid.Parse(rawWS); rawWS != "" && (perr != nil || ws != src.WorkspaceID) {
				c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
				return uuid.Nil, nil, false
			}
			if *sourceID != nil && **sourceID != src.ID {
				c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
				return uuid.Nil, nil, false
			}
			id := src.ID
			*sourceID = &id
			return src.WorkspaceID, src, true
		}
		if strings.HasPrefix(token, connectorCredentialPrefix) {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid connector credential"})
			return uuid.Nil, nil, false
		}
	}

	wsID, ok := ctl.ingressWorkspace(c, rawWS, source)
	if !ok {
		return uuid.Nil, nil, false
	}
	locked, err := ctl.credentialedConnector(wsID, *sourceID, lookup)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not verify connector"})
		return uuid.Nil, nil, false
	}
	if locked {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "this connector has a credential: send it as " +
			"the bearer token (set controlPlane.sourceToken to the connector's actuation token)"})
		return uuid.Nil, nil, false
	}
	return wsID, nil, true
}

// connectorLookup is what an ingress body carries that identifies a connector
// besides discovery_source_id.
type connectorLookup struct {
	ClusterName string
	InstanceID  string
	// Source and Fingerprint identify an inventory row whose connector is checked.
	Source      string
	Fingerprint string
}

// credentialedConnector reports whether the connector a request identifies, in
// wsID, holds a per-connector credential.
func (ctl *DiscoveryController) credentialedConnector(wsID uuid.UUID, sourceID *uuid.UUID,
	lookup connectorLookup) (bool, error) {

	if sourceID == nil && lookup.ClusterName == "" && lookup.InstanceID == "" && lookup.Fingerprint == "" {
		return false, nil
	}
	// One fixed statement: a lookup field left empty (or a nil source id,
	// bound as NULL) matches nothing, so only the fields the request named
	// identify the connector.
	var source interface{}
	if sourceID != nil {
		source = *sourceID
	}
	sqlDB, err := ctl.db.DB()
	if err != nil {
		return false, err
	}
	ctx := tenancy.WithContext(context.Background(), tenancy.Context{WorkspaceID: wsID})
	var n int64
	err = tenancy.QueryRowContext(ctx, sqlDB, `SELECT count(*) FROM discovery_sources s
		WHERE s.workspace_id = $1 AND s.actuation_token_hash <> ''
		  AND (s.id = $2::uuid
		    OR ($3 <> '' AND s.cluster_name = $3)
		    OR ($4 <> '' AND s.instance_id = $4)
		    OR ($6 <> '' AND s.id IN (SELECT a.discovery_source_id FROM discovered_agents a
		          WHERE a.workspace_id = $1 AND a.source = $5 AND a.fingerprint = $6
		            AND a.discovery_source_id IS NOT NULL)))`,
		[]interface{}{source, lookup.ClusterName, lookup.InstanceID, lookup.Source, lookup.Fingerprint}, &n)
	return n > 0, err
}

// actingUser returns the authenticated user id, used to attribute a claim or a
// quarantine to a person. Nil when the caller is a machine principal.
func (ctl *DiscoveryController) actingUser(c *gin.Context) *uuid.UUID {
	raw, err := middlewares.ResolveUserID(c)
	if err != nil || raw == "" {
		return nil
	}
	parsed, err := uuid.Parse(raw)
	if err != nil || parsed == uuid.Nil {
		return nil
	}
	return &parsed
}

// pathID parses the :id path parameter.
func pathID(c *gin.Context) (uuid.UUID, error) {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		return uuid.Nil, fmt.Errorf("invalid id: %w", err)
	}
	return id, nil
}

// discoveryError maps a service/repository error to the right HTTP status.
func discoveryError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, gorm.ErrRecordNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
	case errors.Is(err, repositories.ErrQuarantined):
		// The agent exists but is flagged untrusted — a conflict, not a 500.
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	case errors.Is(err, repositories.ErrForwardOnly):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	}
}

/* -------------------------------------------------------------------------- */
/*                          Handlers — sources                                */
/* -------------------------------------------------------------------------- */

// CreateDiscoverySource handles POST /authsec/discovery/sources.
func (ctl *DiscoveryController) CreateDiscoverySource(c *gin.Context) {
	wsID, principal, err := ctl.workspace(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	var req DiscoverySourceCreateRequest
	if err = c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	out, err := ctl.manager().CreateSource(wsID, principal, services.DiscoverySourceInput{
		Kind:        req.Kind,
		DisplayName: req.DisplayName,
		Config:      req.Config,
		Enabled:     req.Enabled,
	})
	if err != nil {
		discoveryError(c, err)
		return
	}

	auditAdminMutation(c, wsID.String(), "create", "discovery_source", out.ID.String(),
		http.StatusCreated, nil, out)
	c.JSON(http.StatusCreated, out)
}

// ListDiscoverySources handles GET /authsec/discovery/sources.
func (ctl *DiscoveryController) ListDiscoverySources(c *gin.Context) {
	wsID, _, err := ctl.workspace(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}

	out, err := ctl.manager().ListSources(wsID, c.Query("kind"), c.Query("enabled") == "true")
	if err != nil {
		discoveryError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"sources": out})
}

// GetDiscoverySource handles GET /authsec/discovery/sources/:id.
func (ctl *DiscoveryController) GetDiscoverySource(c *gin.Context) {
	wsID, _, err := ctl.workspace(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	id, err := pathID(c)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	out, err := ctl.manager().GetSource(wsID, id)
	if err != nil {
		discoveryError(c, err)
		return
	}
	c.JSON(http.StatusOK, out)
}

// UpdateDiscoverySource handles PUT /authsec/discovery/sources/:id.
func (ctl *DiscoveryController) UpdateDiscoverySource(c *gin.Context) {
	wsID, _, err := ctl.workspace(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	id, err := pathID(c)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	var req DiscoverySourceUpdateRequest
	if err = c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	mgr := ctl.manager()
	before, err := mgr.GetSource(wsID, id)
	if err != nil {
		discoveryError(c, err)
		return
	}

	out, err := mgr.UpdateSource(wsID, id, services.DiscoverySourceUpdateInput{
		DisplayName: req.DisplayName,
		Config:      req.Config,
		Enabled:     req.Enabled,
		LastStatus:  req.LastStatus,
		LastError:   req.LastError,
	})
	if err != nil {
		discoveryError(c, err)
		return
	}

	auditAdminMutation(c, wsID.String(), "update", "discovery_source", id.String(),
		http.StatusOK, before, out)
	c.JSON(http.StatusOK, out)
}

// vaultClient builds a secrets-store client for the one thing this controller
// needs it for: purging a GitHub App private key whose registration has just
// been deleted.
func (ctl *DiscoveryController) vaultClient() (vault.VaultClient, error) {
	addr, token := os.Getenv("VAULT_ADDR"), os.Getenv("VAULT_TOKEN")
	if addr == "" || token == "" {
		return nil, errors.New("VAULT_ADDR/VAULT_TOKEN not configured")
	}
	return vault.NewClient(addr, token)
}

// DeleteDiscoverySource handles DELETE /authsec/discovery/sources/:id.
//
// Delete means delete: the source, the integration binding it owns, and the
// agents it found all go. When it was the workspace's last GitHub organisation,
// the GitHub App registration goes with it and its private key is purged from
// the secrets store, so nothing GitHub-related is left behind with nothing using
// it. The App itself remains on github.com -- only its owner can remove it
// there. A Salesforce org's credential is purged the same way.
//
// The one exception is the source's ingest tokens: they are revoked, not
// deleted, and kept as history (source_bound, no source) -- see
// DISCOVERY_INGEST_AUTH.md.
func (ctl *DiscoveryController) DeleteDiscoverySource(c *gin.Context) {
	wsID, _, err := ctl.workspace(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	id, err := pathID(c)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	purgePath, err := ctl.manager().DeleteSource(wsID, id)
	if err != nil {
		discoveryError(c, err)
		return
	}

	// After the commit, never before: the row's removal has to be real before
	// the key it points at is destroyed. A failure here is logged and not
	// returned -- the delete the caller asked for has already succeeded, and a
	// 500 would tell them it had not.
	if purgePath != "" {
		if vc, verr := ctl.vaultClient(); verr == nil {
			if derr := services.PurgeDiscoverySecret(vc, purgePath); derr != nil {
				log.Printf("[discovery] deleted source %s but could not purge its secret at %s: %v",
					id, purgePath, derr)
			}
		} else {
			log.Printf("[discovery] deleted source %s but Vault is unreachable, its secret at %s not purged: %v",
				id, purgePath, verr)
		}
	}

	auditAdminMutation(c, wsID.String(), "delete", "discovery_source", id.String(),
		http.StatusNoContent, nil, gin.H{"secret_purged": purgePath != ""})
	c.Status(http.StatusNoContent)
}

/* -------------------------------------------------------------------------- */
/*                        Handlers — sightings & agents                       */
/* -------------------------------------------------------------------------- */

// ReportSighting handles POST /authsec/discovery/sightings — the connector
// ingress and the only path that creates an inventory row.
//
// Returns 201 for a newly seen agent and 200 when an existing row was bumped.
// Neither is an error: a connector must be able to re-report on every scan.
func (ctl *DiscoveryController) ReportSighting(c *gin.Context) {
	var req SightingRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// A connector's actuation token decides workspace and source; otherwise
	// the ingest token (per IGA_DISCOVERY_INGEST_AUTH) vouches for the body's
	// workspace. See ingress and discovery_ingest_auth.go.
	wsID, conn, ok := ctl.ingress(c, req.WorkspaceID, &req.DiscoverySourceID,
		staticIngestSource(req.DiscoverySourceID),
		connectorLookup{Source: req.Source, Fingerprint: req.Fingerprint})
	if !ok {
		return
	}

	// Attributed to the connector or ingest token that authenticated the call,
	// or explicitly marked unauthenticated, so a row's provenance is never
	// overstated when someone reads it later.
	principal := ingestPrincipal(c, req.Source)
	if conn != nil {
		principal = "connector:" + conn.ID.String()
	}

	agent, created, err := ctl.manager().ReportSighting(wsID, principal, services.SightingInput{
		Source:            req.Source,
		DiscoverySourceID: req.DiscoverySourceID,
		Fingerprint:       req.Fingerprint,
		DisplayName:       req.DisplayName,
		Metadata:          req.Metadata,
		DeploymentOrigin:  req.DeploymentOrigin,
		Archetype:         req.Archetype,
		ObservedAt:        req.ObservedAt,
		RuntimeStatus:     req.RuntimeStatus,
	})
	if err != nil {
		discoveryError(c, err)
		return
	}

	status := http.StatusOK
	if created {
		status = http.StatusCreated
		// Only a first sighting is a governance event worth auditing; a bump is
		// routine telemetry and would flood the admin-mutation log.
		auditAdminMutation(c, wsID.String(), "discover", "discovered_agent",
			agent.ID.String(), status, nil, agent)
	}
	if conn == nil {
		// An unauthenticated caller does not get the inventory row back: it could
		// otherwise read another workspace's agent by reporting its fingerprint.
		c.JSON(status, gin.H{"agent": gin.H{"id": agent.ID}, "created": created})
		return
	}
	c.JSON(status, gin.H{"agent": agent, "created": created})
}

// RegisterAgent handles POST /authsec/discovery/agent-registration — a deployed
// connector announcing itself, then heartbeating on a timer.
//
// This is what makes a fleet legible. One control plane serves discovery agents in
// many clusters; before this, the only record of which cluster a sighting came
// from was a string buried in its metadata, so "which clusters are reporting?",
// "what version is each running?" and "has one gone quiet?" had no answer. The
// response returns the connector's id, which the agent then stamps on every
// sighting — turning cluster attribution into a foreign key instead of a jsonb dig.
//
// Returns 201 on first registration and 200 for a heartbeat. Neither is an error.
func (ctl *DiscoveryController) RegisterAgent(c *gin.Context) {
	var req AgentRegistrationRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	var sourceID *uuid.UUID
	wsID, conn, ok := ctl.ingress(c, req.WorkspaceID, &sourceID,
		ctl.registrationIngestSource(req.Kind, req.InstanceID),
		connectorLookup{InstanceID: req.InstanceID})
	if !ok {
		return
	}
	if conn != nil && (conn.InstanceID != req.InstanceID || conn.Kind != req.Kind) {
		// A credential speaks for its own connector only.
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}

	source, created, err := ctl.manager().RegisterAgent(wsID, services.AgentRegistrationInput{
		Kind:              req.Kind,
		InstanceID:        req.InstanceID,
		DisplayName:       req.DisplayName,
		ClusterName:       req.ClusterName,
		ClusterUID:        req.ClusterUID,
		AgentVersion:      req.AgentVersion,
		Status:            req.Status,
		Error:             req.Error,
		Runtime:           req.Runtime,
		ReportedSightings: req.ReportedSightings,
	})
	if err != nil {
		discoveryError(c, err)
		return
	}

	status := http.StatusOK
	if created {
		status = http.StatusCreated
		// Only first contact is a governance event worth auditing. A heartbeat every
		// 60 seconds from every cluster would drown the admin-mutation log.
		auditAdminMutation(c, wsID.String(), "register", "discovery_source",
			source.ID.String(), status, nil, source)
	}
	resp := gin.H{
		// Named discovery_source_id, not id: this is the value the agent copies onto
		// every sighting and lifecycle event it sends.
		"discovery_source_id": source.ID,
		"created":             created,
	}
	// The connector row (admin-owned config included) only goes back to an
	// authenticated connector; the agent reads nothing but the id.
	if conn != nil {
		resp["source"] = source
	}
	// Where enforcement stands, so an agent with the actuation role knows when
	// to hand over its credential. Only to a verified caller: it says whether
	// this cluster is enforcing.
	verified := conn != nil || c.GetString(ctxIngestTokenID) != ""
	if verified {
		resp["actuation"] = source.ActuationState
	}
	if req.ActuationToken != "" && conn == nil {
		ctl.acceptAgentToken(c, wsID, source, req.ActuationToken, verified, resp)
	}
	c.JSON(status, resp)
}

// acceptAgentToken takes the credential a pending connector's agent offers.
//
// The offer rides on the agent's ingest token, so only a call that token
// verified may make it -- in warn or off mode an unauthenticated registration
// would otherwise let anyone who knows a workspace and instance id become the
// cluster's enforcer. It is taken once: from then on discovery for the
// connector needs the credential (ingress), so an ingest-token holder cannot
// replace it. Turning enforcement on again (rotation) is what reopens it.
func (ctl *DiscoveryController) acceptAgentToken(c *gin.Context, wsID uuid.UUID,
	source *models.DiscoverySource, token string, verified bool, resp gin.H) {

	if !verified {
		resp["actuation_error"] = "an actuation credential is only taken from a call a valid ingest token authenticates"
		return
	}
	if source.ActuationState != models.ActuationPending {
		return
	}
	ok, err := services.NewActuationManager(ctl.db).AcceptAgentToken(wsID, source.ID, token)
	if err != nil {
		resp["actuation_error"] = err.Error()
		return
	}
	if !ok {
		// Taken by another replica's offer, or turned off, since the row was read.
		return
	}
	resp["actuation"] = models.ActuationOn
	auditAdminMutation(c, wsID.String(), "accept_actuation_credential", "discovery_source",
		source.ID.String(), http.StatusOK, nil, gin.H{"actuation_state": models.ActuationOn})
}

// ReportLifecycleEvent handles POST /authsec/discovery/lifecycle — a connector
// reporting that an agent's observed runtime state changed.
//
// The gap this closes: sightings only ever asserted "this exists". A workload that
// was deleted left a row indistinguishable from a running one, forever. This
// endpoint carries the other half — that it was deleted, when, and (from admission,
// where the API server authenticates the caller) by whom.
//
// It writes runtime_status, never status: what a human decided about an agent and
// what we observed about it are separate axes. An agent that was claimed and then
// deleted must stay registered — the audit trail is the point — while its runtime
// status becomes gone.
func (ctl *DiscoveryController) ReportLifecycleEvent(c *gin.Context) {
	var req LifecycleEventRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	wsID, conn, ok := ctl.ingress(c, req.WorkspaceID, &req.DiscoverySourceID,
		staticIngestSource(req.DiscoverySourceID),
		connectorLookup{ClusterName: req.ClusterName, Source: req.Source, Fingerprint: req.Fingerprint})
	if !ok {
		return
	}

	agent, event, err := ctl.manager().RecordLifecycleEvent(wsID, services.LifecycleEventInput{
		Source:            req.Source,
		DiscoverySourceID: req.DiscoverySourceID,
		Fingerprint:       req.Fingerprint,
		Event:             req.Event,
		Reason:            req.Reason,
		Actor:             req.Actor,
		Channel:           req.Channel,
		ClusterName:       req.ClusterName,
		Metadata:          req.Metadata,
		ObservedAt:        req.ObservedAt,
	})
	if err != nil {
		discoveryError(c, err)
		return
	}

	// 202 when the event was kept but matched no inventory row. That happens for
	// real: an agent created and destroyed between two resyncs, or deleted while the
	// reporting queue was backed up. The event is the only evidence it ever existed,
	// so it is recorded rather than rejected — but the connector should be able to
	// tell that case from a fold into a known agent.
	status := http.StatusOK
	if agent == nil {
		status = http.StatusAccepted
	}
	if conn == nil {
		// No inventory row back to an unauthenticated caller.
		c.JSON(status, gin.H{"matched": agent != nil})
		return
	}
	c.JSON(status, gin.H{"agent": agent, "event": event, "matched": agent != nil})
}

// ReportResyncManifest handles POST /authsec/discovery/resync-manifest — the
// complete set of agents one sweep observed.
//
// This is the third lifecycle signal, and the only one that catches an agent
// destroyed while nobody was watching: admission sees deletions live but not the
// ones that happened before install or during an outage. A manifest states a fact
// ("at T, sweeping these namespaces, these were present, and my sweep was
// complete") and the control plane decides what absence means.
//
// A partial manifest (complete=false) is accepted and retires NOTHING. One
// transient RBAC error or API timeout during a sweep would otherwise retire a
// large part of a customer's inventory in a single request.
func (ctl *DiscoveryController) ReportResyncManifest(c *gin.Context) {
	var req ResyncManifestRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	wsID, _, ok := ctl.ingress(c, req.WorkspaceID, &req.DiscoverySourceID,
		staticIngestSource(req.DiscoverySourceID),
		connectorLookup{ClusterName: req.ClusterName})
	if !ok {
		return
	}

	result, err := ctl.manager().ReconcileManifest(wsID, services.ManifestInput{
		Source:              req.Source,
		DiscoverySourceID:   req.DiscoverySourceID,
		ClusterName:         req.ClusterName,
		ClusterUID:          req.ClusterUID,
		ScanKind:            req.ScanKind,
		Complete:            req.Complete,
		Namespaces:          req.Namespaces,
		Fingerprints:        req.Fingerprints,
		StoppedFingerprints: req.StoppedFingerprints,
		SweepStartedAt:      req.SweepStartedAt,
		ObservedAt:          req.ObservedAt,
	})
	if errors.Is(err, services.ErrClusterUIDMismatch) {
		// A different cluster under this connection's name: its absences say
		// nothing about this cluster's agents. Refused; nothing was changed.
		c.JSON(http.StatusConflict, gin.H{"error": "cluster_uid_mismatch", "detail": err.Error()})
		return
	}
	if errors.Is(err, services.ErrClusterUIDRequired) {
		// The connection recorded a cluster UID and this manifest states none:
		// it cannot be shown to come from this cluster (IGA_K8S_REQUIRE_CLUSTER_UID).
		// Refused; nothing was changed.
		c.JSON(http.StatusConflict, gin.H{"error": "cluster_uid_required", "detail": err.Error()})
		return
	}
	if err != nil {
		discoveryError(c, err)
		return
	}

	if result.MarkedGone > 0 {
		// Retiring agents from the inventory IS a governance-visible change, unlike a
		// routine sighting, so it is audited even though the caller is a machine.
		auditAdminMutation(c, wsID.String(), "retire", "discovered_agent",
			req.ClusterName, http.StatusOK, nil, result)
	}
	c.JSON(http.StatusOK, result)
}

// ListAgentLifecycle handles GET /authsec/discovery/agents/:id/events — the
// history behind an agent's current runtime status.
//
// The inventory row says an agent is gone; this says when it was deleted, through
// which channel it was observed, and which principal the API server attributed it
// to. That is the difference between knowing an agent vanished and being able to
// answer for it.
func (ctl *DiscoveryController) ListAgentLifecycle(c *gin.Context) {
	wsID, _, err := ctl.workspace(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	id, err := pathID(c)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	limit, _ := strconv.Atoi(c.Query("limit"))
	events, err := ctl.manager().ListAgentEvents(wsID, id, limit)
	if err != nil {
		discoveryError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"events": events, "total": len(events)})
}

// queryList is a query parameter's values, repeated (?a=x&a=y) or
// comma-separated (?a=x,y), trimmed, empty ones dropped.
func queryList(c *gin.Context, name string) []string {
	var out []string
	for _, raw := range c.QueryArray(name) {
		for _, v := range strings.Split(raw, ",") {
			if v = strings.TrimSpace(v); v != "" {
				out = append(out, v)
			}
		}
	}
	return out
}

// ListDiscoveredAgents handles GET /authsec/discovery/agents.
// Filter with ?status=&deployment_origin=&source=&archetype=&unowned=true.
// status=unregistered is the Unregistered Agents report; manual-origin agents
// sort first because they are the hardest to attribute.
func (ctl *DiscoveryController) ListDiscoveredAgents(c *gin.Context) {
	wsID, _, err := ctl.workspace(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}

	limit, _ := strconv.Atoi(c.Query("limit"))
	offset, _ := strconv.Atoi(c.Query("offset"))

	// ?discovery_source_id= is in practice "agents in this cluster" — the question
	// self-registration exists to make answerable. A malformed value is ignored
	// rather than fatal: a filter is a narrowing, and silently returning everything
	// is less surprising in a console than a 400 on a stale bookmark.
	var sourceID *uuid.UUID
	if raw := c.Query("discovery_source_id"); raw != "" {
		if parsed, perr := uuid.Parse(raw); perr == nil {
			sourceID = &parsed
		}
	}

	// ?subscription= and ?resource_group= narrow Azure agents to where they live:
	// repeated or comma-separated, any one of each. An agent with no ARM id of
	// its own is where its identity is, as the Azure projection placed it.
	subscriptions, groups := queryList(c, "subscription"), queryList(c, "resource_group")
	var subIDs, groupIDs []string
	if len(subscriptions) > 0 || len(groups) > 0 {
		if subIDs, groupIDs, err = igaread.PlacedIdentityObjectIDs(c.Request.Context(), ctl.db, wsID, subscriptions, groups); err != nil {
			discoveryError(c, err)
			return
		}
	}

	agents, total, err := ctl.manager().ListAgents(wsID, repositories.AgentFilter{
		Status:           c.Query("status"),
		DeploymentOrigin: c.Query("deployment_origin"),
		Source:           c.Query("source"),
		Archetype:        c.Query("archetype"),
		UnownedOnly:      c.Query("unowned") == "true",
		RuntimeStatus:    c.Query("runtime_status"),
		// The list is the current agents (DECISION PV-2): agents observed to
		// be destroyed are left out unless ?live=false, or runtime_status=gone
		// names them.
		LiveOnly:          c.Query("live") != "false" && c.Query("runtime_status") != models.RuntimeStatusGone,
		DiscoverySourceID: sourceID,
		// ?tenant_id= narrows Azure agents to one Entra tenant, on the server so
		// paging and totals count only that tenant.
		TenantID:              strings.TrimSpace(c.Query("tenant_id")),
		Subscriptions:         subscriptions,
		ResourceGroups:        groups,
		SubscriptionObjectIDs: subIDs,
		GroupObjectIDs:        groupIDs,
		// ?only_agents=true leaves out identities that are not one agent
		// (inferred from sign-ins, or an agent identity not tied to one agent).
		OnlyAgents: c.Query("only_agents") == "true",
		Limit:      limit,
		Offset:     offset,
	})
	if err != nil {
		discoveryError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"agents": agents, "total": total})
}

// GetDiscoveredAgent handles GET /authsec/discovery/agents/:id. Pass
// ?source=&fingerprint= instead of an id to look one up by fingerprint.
func (ctl *DiscoveryController) GetDiscoveredAgent(c *gin.Context) {
	wsID, _, err := ctl.workspace(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	id, err := pathID(c)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	out, err := ctl.manager().GetAgent(wsID, id)
	if err != nil {
		discoveryError(c, err)
		return
	}
	c.JSON(http.StatusOK, out)
}

// LookupDiscoveredAgent handles GET /authsec/discovery/agents/lookup?source=&fingerprint=
// — the connector-side "do you already know this agent?" check.
func (ctl *DiscoveryController) LookupDiscoveredAgent(c *gin.Context) {
	wsID, _, err := ctl.workspace(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}

	out, err := ctl.manager().GetAgentByFingerprint(wsID, c.Query("source"), c.Query("fingerprint"))
	if err != nil {
		discoveryError(c, err)
		return
	}
	c.JSON(http.StatusOK, out)
}

// UpdateDiscoveredAgent handles PUT /authsec/discovery/agents/:id — operator
// corrections (a misclassified origin, a known archetype) and the move to
// 'ignored'. Registering goes through the claim endpoint.
func (ctl *DiscoveryController) UpdateDiscoveredAgent(c *gin.Context) {
	wsID, _, err := ctl.workspace(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	id, err := pathID(c)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	var req AgentUpdateRequest
	if err = c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	mgr := ctl.manager()
	before, err := mgr.GetAgent(wsID, id)
	if err != nil {
		discoveryError(c, err)
		return
	}

	out, err := mgr.UpdateAgent(wsID, id, services.AgentUpdateInput{
		DisplayName:      req.DisplayName,
		Metadata:         req.Metadata,
		DeploymentOrigin: req.DeploymentOrigin,
		Archetype:        req.Archetype,
		Status:           req.Status,
		OwnerUserID:      req.OwnerUserID,
	})
	if err != nil {
		discoveryError(c, err)
		return
	}

	auditAdminMutation(c, wsID.String(), "update", "discovered_agent", id.String(),
		http.StatusOK, before, out)
	c.JSON(http.StatusOK, out)
}

// DeleteDiscoveredAgent handles DELETE /authsec/discovery/agents/:id. Prefer
// status='ignored' to keep the row as evidence; this drops it outright.
func (ctl *DiscoveryController) DeleteDiscoveredAgent(c *gin.Context) {
	wsID, _, err := ctl.workspace(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	id, err := pathID(c)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if err := ctl.manager().DeleteAgent(wsID, id); err != nil {
		discoveryError(c, err)
		return
	}

	auditAdminMutation(c, wsID.String(), "delete", "discovered_agent", id.String(),
		http.StatusNoContent, nil, nil)
	c.Status(http.StatusNoContent)
}

/* -------------------------------------------------------------------------- */
/*                     Handlers — claim / quarantine / KPI                    */
/* -------------------------------------------------------------------------- */

// ClaimAgent handles POST /authsec/discovery/agents/:id/claim — the transition
// from "seen" to "governed". Quarantine blocks it and an owner is mandatory.
func (ctl *DiscoveryController) ClaimAgent(c *gin.Context) {
	wsID, _, err := ctl.workspace(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	id, err := pathID(c)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	var req ClaimAgentRequest
	if err = c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	out, err := ctl.manager().ClaimAgent(wsID, id, services.ClaimInput{
		MatchedClientID: req.MatchedClientID,
		OwnerUserID:     req.OwnerUserID,
		Archetype:       req.Archetype,
		// Who claimed it comes from the token, never the body.
		ClaimedBy: ctl.actingUser(c),
	})
	if err != nil {
		discoveryError(c, err)
		return
	}

	auditAdminMutation(c, wsID.String(), "claim", "discovered_agent", id.String(),
		http.StatusOK, nil, out)
	c.JSON(http.StatusOK, out)
}

// QuarantineAgent handles POST /authsec/discovery/agents/:id/quarantine — the
// alternative to a claim. Flags the agent untrusted and blocks a later claim.
func (ctl *DiscoveryController) QuarantineAgent(c *gin.Context) {
	wsID, _, err := ctl.workspace(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	id, err := pathID(c)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	var req QuarantineAgentRequest
	if err = c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	out, err := ctl.manager().QuarantineAgent(wsID, id, req.Reason, ctl.actingUser(c))
	if err != nil {
		discoveryError(c, err)
		return
	}

	auditAdminMutation(c, wsID.String(), "quarantine", "discovered_agent", id.String(),
		http.StatusOK, nil, out)
	c.JSON(http.StatusOK, out)
}

// UnquarantineAgent handles POST /authsec/discovery/agents/:id/unquarantine — the
// release half of the quarantine loop.
//
// Same permission as quarantine (discovery:quarantine), deliberately: whoever can cut
// an agent off can restore it. Splitting them would mean an operator able to contain
// an incident but not to undo a mistake, which is how a mis-click becomes an outage
// nobody present can fix.
//
// No body. A quarantine needs a reason because it is an accusation that must be
// answerable; a release does not, because it restores the status quo. The actor and
// timestamp are recorded either way.
func (ctl *DiscoveryController) UnquarantineAgent(c *gin.Context) {
	wsID, _, err := ctl.workspace(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	id, err := pathID(c)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	out, err := ctl.manager().ReleaseQuarantine(wsID, id, ctl.actingUser(c))
	if err != nil {
		discoveryError(c, err)
		return
	}

	auditAdminMutation(c, wsID.String(), "unquarantine", "discovered_agent", id.String(),
		http.StatusOK, nil, out)
	c.JSON(http.StatusOK, out)
}

// GetCoverage handles GET /authsec/discovery/coverage — the headline governance
// KPI: what share of discovered agents is under management, split by origin.
func (ctl *DiscoveryController) GetCoverage(c *gin.Context) {
	wsID, _, err := ctl.workspace(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}

	out, err := ctl.manager().Coverage(wsID)
	if err != nil {
		discoveryError(c, err)
		return
	}
	c.JSON(http.StatusOK, out)
}

/* ------------------------- Kubernetes RBAC snapshot ----------------------- */

// ReportRBACSnapshot handles POST /authsec/discovery/rbac-snapshot.
//
// The in-cluster agent's periodic reading of the cluster's authorization model:
// ServiceAccounts, Roles, ClusterRoles and the bindings between them. It is
// projected into the shared iga_* graph under provider 'k8s', which is what lets
// the console answer "what can this agent actually do in there?".
//
// Unauthenticated, on the same ingress and for the same reason as sightings: the
// caller is a workload in a customer's cluster with no console credential, and
// the payload GRANTS NOTHING — it describes authorization that already exists
// somewhere else. The workspace is asserted in the body, as it is for every
// route in this group.
//
// The body carries no secret material by construction. RBAC objects hold
// authorization structure; the agent never reads a Secret, and the only secret
// reference here is a token secret's NAME.
func (ctl *DiscoveryController) ReportRBACSnapshot(c *gin.Context) {
	var snap models.K8sRBACSnapshot
	if err := c.ShouldBindJSON(&snap); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	var sourceID *uuid.UUID
	if id, perr := uuid.Parse(strings.TrimSpace(snap.DiscoverySourceID)); perr == nil {
		sourceID = &id
	}
	wsID, conn, ok := ctl.ingress(c, snap.WorkspaceID, &sourceID,
		parsedIngestSource(snap.DiscoverySourceID),
		connectorLookup{ClusterName: snap.Cluster})
	if !ok {
		return
	}
	if conn != nil {
		snap.DiscoverySourceID = sourceID.String()
	}

	out, err := services.NewK8sRBACManager(ctl.db, services.GraphProjection()).
		Ingest(wsID, snap)
	if errors.Is(err, services.ErrClusterUIDMismatch) {
		// A different cluster installed under this one's name. Refused, not
		// merged; nothing was written.
		c.JSON(http.StatusConflict, gin.H{"error": "cluster_uid_mismatch", "detail": err.Error()})
		return
	}
	if errors.Is(err, services.ErrClusterUIDRequired) {
		// The source recorded a cluster UID and this snapshot states none
		// (IGA_K8S_REQUIRE_CLUSTER_UID). Refused; nothing was written.
		c.JSON(http.StatusConflict, gin.H{"error": "cluster_uid_required", "detail": err.Error()})
		return
	}
	if errors.Is(err, services.ErrSweepStale) {
		// A replayed or late snapshot (K-1): an older reading than the one the
		// graph already holds. Refused whole and not retryable -- sending it
		// again changes nothing; the agent's next sweep is newer.
		c.JSON(http.StatusConflict, gin.H{"error": "sweep_stale", "retryable": false, "detail": err.Error()})
		return
	}
	if errors.Is(err, services.ErrSweepConflict) {
		// Another sweep of this cluster was projected at the same moment and
		// took the generation. Nothing of this snapshot was written, and the
		// snapshot is not wrong -- it lost a race -- so it is a 409 the agent
		// retries (its next cycle re-sends), never a 400 it would log as a
		// malformed payload and drop.
		c.JSON(http.StatusConflict, gin.H{"error": "sweep_conflict", "retryable": true,
			"detail": err.Error()})
		return
	}
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// 202 when the projection gate is off: the snapshot was well-formed and
	// received, and nothing was written. A 200 would imply it landed in the
	// graph; a 4xx would make a correctly-configured agent log errors against a
	// control plane that is simply not projecting yet.
	status := http.StatusOK
	if !out.Accepted {
		status = http.StatusAccepted
	}
	c.JSON(status, out)
}
