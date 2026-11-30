package services

// AuthSec Agent Kit credentials (migration 164). An admin grants an agent
// that machines run in OpenShell sandboxes short-lived access tokens for a
// resource server: acting as a claimed agent client, on behalf of a user,
// with fixed scopes. A machine asks for a token with its actuation
// credential; the token itself is minted by the OAuth authorization server's
// native issuer (OAuthASController.MintAgentKitToken), which applies the same
// gates as an agent redeeming a user's grant: approved registration, the
// user's live access, the policy engine.
//
// Every statement runs under RLS for one workspace (tenancy.InWorkspace /
// InWorkspaceRead); the references a grant makes are checked to belong to
// the grant's workspace.

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"
)

var (
	// ErrAgentKitGrantInvalid wraps a grant the service refuses (400).
	ErrAgentKitGrantInvalid = errors.New("invalid credential grant")
	// ErrAgentKitGrantNotFound: no such grant in the workspace (404), or, for
	// a machine, no live grant for that agent and resource.
	ErrAgentKitGrantNotFound = errors.New("credential grant not found")
)

const (
	agentKitMinTTL = 60
	agentKitMaxTTL = 3600
)

var agentKitLocalUserRe = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)

var agentKitScopeRe = regexp.MustCompile(`^[\x21\x23-\x5B\x5D-\x7E]{1,200}$`) // RFC 6749 scope-token

// AgentKitGrantInput is what the console asks for.
type AgentKitGrantInput struct {
	AgentID           string     `json:"agent_id"`
	DiscoverySourceID *uuid.UUID `json:"discovery_source_id"`
	ClientID          uuid.UUID  `json:"client_id"`
	ResourceServerID  uuid.UUID  `json:"resource_server_id"`
	Scopes            []string   `json:"scopes"`
	OnBehalfOf        uuid.UUID  `json:"on_behalf_of"`
	LocalUser         string     `json:"local_user"`
	MaxTTLSeconds     int        `json:"max_ttl_seconds"`
	Comment           string     `json:"comment"`
}

// AgentKitGrantView is a grant with the names the console shows.
type AgentKitGrantView struct {
	models.AgentKitCredentialGrant
	MachineName    string `json:"machine_name,omitempty"`
	ClientName     string `json:"client_name"`
	ClientIDString string `json:"client_identifier"`
	ResourceName   string `json:"resource_name"`
	ResourceURI    string `json:"resource_uri"`
	OnBehalfEmail  string `json:"on_behalf_of_email"`
	LiveTokens     int64  `json:"live_tokens"`
}

func grantInvalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrAgentKitGrantInvalid, fmt.Sprintf(format, a...))
}

// normaliseScopes trims, checks and de-duplicates scopes, keeping order.
func normaliseScopes(in []string) ([]string, error) {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		if !agentKitScopeRe.MatchString(s) {
			return nil, grantInvalid("scope %q is not a valid scope", clipAgentKit(s, 60))
		}
		seen[s] = true
		out = append(out, s)
	}
	if len(out) == 0 || len(out) > 50 {
		return nil, grantInvalid("give 1 to 50 scopes")
	}
	return out, nil
}

func clipAgentKit(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// CreateCredentialGrant records a grant after checking that everything it
// names is in the workspace: the machine (a vm_sensor source), the resource
// server, the agent client (an agent whose home is this workspace) and the
// user (an active member).
func (s *AgentKit) CreateCredentialGrant(ctx context.Context, ws, actor uuid.UUID, in AgentKitGrantInput) (*models.AgentKitCredentialGrant, error) {
	if !ValidAgentKitAgentID(in.AgentID) || in.AgentID == "*" {
		return nil, grantInvalid("agent_id must name one agent (such as codex)")
	}
	if in.MaxTTLSeconds == 0 {
		in.MaxTTLSeconds = 900
	}
	if in.MaxTTLSeconds < agentKitMinTTL || in.MaxTTLSeconds > agentKitMaxTTL {
		return nil, grantInvalid("max_ttl_seconds must be between %d and %d", agentKitMinTTL, agentKitMaxTTL)
	}
	scopes, err := normaliseScopes(in.Scopes)
	if err != nil {
		return nil, err
	}
	in.LocalUser = strings.TrimSpace(in.LocalUser)
	if !agentKitLocalUserRe.MatchString(in.LocalUser) || in.LocalUser == "root" {
		return nil, grantInvalid("local_user must name the machine account the agent runs as (not root)")
	}
	if len(in.Comment) > agentKitMaxCommentLen {
		return nil, grantInvalid("comment is longer than %d characters", agentKitMaxCommentLen)
	}
	g := &models.AgentKitCredentialGrant{
		ID: uuid.New(), WorkspaceID: ws, AgentID: in.AgentID, DiscoverySourceID: in.DiscoverySourceID,
		ClientID: in.ClientID, ResourceServerID: in.ResourceServerID, Scopes: pq.StringArray(scopes),
		OnBehalfOf: in.OnBehalfOf, LocalUser: in.LocalUser, MaxTTLSeconds: in.MaxTTLSeconds, Comment: strings.TrimSpace(in.Comment),
		CreatedBy: actor, CreatedAt: time.Now().UTC(),
	}
	err = tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		var n int64
		if in.DiscoverySourceID != nil {
			if err := tx.Model(&models.DiscoverySource{}).
				Where("workspace_id = ? AND id = ? AND kind = ?", ws, *in.DiscoverySourceID, models.DiscoverySourceVMSensor).
				Count(&n).Error; err != nil {
				return err
			}
			if n == 0 {
				return grantInvalid("the machine is not in this workspace")
			}
		}
		if err := tx.Model(&models.ResourceServer{}).Where("workspace_id = ? AND id = ?", ws, in.ResourceServerID).
			Count(&n).Error; err != nil {
			return err
		}
		if n == 0 {
			return grantInvalid("the resource server is not in this workspace")
		}
		var client models.MCPOAuthClient
		if err := tx.Where("id = ?", in.ClientID).First(&client).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return grantInvalid("the agent client is not in this workspace")
			}
			return err
		}
		if client.HomeWorkspaceID == nil || *client.HomeWorkspaceID != ws {
			return grantInvalid("the agent client is not in this workspace")
		}
		if client.ClientKind != models.ClientKindAgent {
			return grantInvalid("the client is not an agent client (claim the agent first)")
		}
		if err := tx.Raw(`SELECT count(*) FROM workspace_memberships WHERE workspace_id = ? AND user_id = ? AND status = 'active'`,
			ws, in.OnBehalfOf).Scan(&n).Error; err != nil {
			return err
		}
		if n == 0 {
			return grantInvalid("the user is not an active member of this workspace")
		}
		return tx.Create(g).Error
	})
	if err != nil {
		return nil, err
	}
	return g, nil
}

// ListCredentialGrants lists the workspace's grants, newest first; with
// source set, those that apply to that machine (its own and the
// workspace-wide ones). Revoked grants are included when asked for.
func (s *AgentKit) ListCredentialGrants(ctx context.Context, ws uuid.UUID, source *uuid.UUID, includeRevoked bool) ([]AgentKitGrantView, error) {
	var out []AgentKitGrantView
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		var grants []models.AgentKitCredentialGrant
		q := tx.Where("workspace_id = ?", ws)
		if source != nil {
			q = q.Where("discovery_source_id IS NULL OR discovery_source_id = ?", *source)
		}
		if !includeRevoked {
			q = q.Where("revoked_at IS NULL")
		}
		if err := q.Order("created_at DESC").Limit(500).Find(&grants).Error; err != nil {
			return err
		}
		now := time.Now().UTC()
		for _, g := range grants {
			v := AgentKitGrantView{AgentKitCredentialGrant: g}
			var rs models.ResourceServer
			if tx.Where("workspace_id = ? AND id = ?", ws, g.ResourceServerID).First(&rs).Error == nil {
				v.ResourceName, v.ResourceURI = rs.Name, rs.ResourceURI
			}
			var client models.MCPOAuthClient
			if tx.Where("id = ?", g.ClientID).First(&client).Error == nil {
				v.ClientName, v.ClientIDString = client.ClientName, client.ClientID
			}
			_ = tx.Raw(`SELECT email FROM users WHERE id = ?`, g.OnBehalfOf).Scan(&v.OnBehalfEmail).Error
			if g.DiscoverySourceID != nil {
				var src models.DiscoverySource
				if tx.Where("workspace_id = ? AND id = ?", ws, *g.DiscoverySourceID).First(&src).Error == nil {
					v.MachineName = src.DisplayName
				}
			}
			_ = tx.Model(&models.AgentKitCredentialIssuance{}).
				Where("workspace_id = ? AND grant_id = ? AND expires_at > ?", ws, g.ID, now).Count(&v.LiveTokens).Error
			out = append(out, v)
		}
		return nil
	})
	return out, err
}

// RevokeCredentialGrant revokes a grant and returns the issuances whose
// tokens are still live, for the caller to revoke.
func (s *AgentKit) RevokeCredentialGrant(ctx context.Context, ws, id, actor uuid.UUID) ([]models.AgentKitCredentialIssuance, error) {
	var live []models.AgentKitCredentialIssuance
	err := tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		var g models.AgentKitCredentialGrant
		if err := tx.Where("workspace_id = ? AND id = ?", ws, id).First(&g).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrAgentKitGrantNotFound
			}
			return err
		}
		if g.RevokedAt == nil {
			now := time.Now().UTC()
			if err := tx.Model(&models.AgentKitCredentialGrant{}).Where("workspace_id = ? AND id = ?", ws, id).
				Updates(map[string]any{"revoked_at": now, "revoked_by": actor}).Error; err != nil {
				return err
			}
		}
		return tx.Where("workspace_id = ? AND grant_id = ? AND expires_at > ?", ws, id, time.Now().UTC()).
			Find(&live).Error
	})
	return live, err
}

// MachineGrant finds the live grant that lets this machine's agent get a
// token for the resource (by resource server id).
func (s *AgentKit) MachineGrant(ctx context.Context, ws, source uuid.UUID, agentID string, grantID uuid.UUID) (*models.AgentKitCredentialGrant, error) {
	var g models.AgentKitCredentialGrant
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		return tx.Where("workspace_id = ? AND id = ? AND agent_id = ? AND revoked_at IS NULL AND (discovery_source_id IS NULL OR discovery_source_id = ?)",
			ws, grantID, agentID, source).First(&g).Error
	})
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrAgentKitGrantNotFound
	}
	return &g, err
}

// MachineGrantsFor lists the live grants of an agent on this machine.
func (s *AgentKit) MachineGrantsFor(ctx context.Context, ws, source uuid.UUID, agentID string) ([]AgentKitGrantView, error) {
	all, err := s.ListCredentialGrants(ctx, ws, &source, false)
	if err != nil {
		return nil, err
	}
	out := all[:0]
	for _, v := range all {
		if v.AgentID == agentID {
			out = append(out, v)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ResourceURI < out[j].ResourceURI })
	return out, nil
}

// RecordIssuance logs a token issued under a grant.
func (s *AgentKit) RecordIssuance(ctx context.Context, ws uuid.UUID, iss models.AgentKitCredentialIssuance) error {
	iss.WorkspaceID = ws
	if iss.ID == uuid.Nil {
		iss.ID = uuid.New()
	}
	iss.Sandbox = clipAgentKit(iss.Sandbox, 63)
	return tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		return tx.Create(&iss).Error
	})
}

// MachineIssuance finds a token this machine was issued (to revoke it).
func (s *AgentKit) MachineIssuance(ctx context.Context, ws, source, jti uuid.UUID) (*models.AgentKitCredentialIssuance, error) {
	var iss models.AgentKitCredentialIssuance
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		return tx.Where("workspace_id = ? AND discovery_source_id = ? AND jti = ?", ws, source, jti).First(&iss).Error
	})
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrAgentKitGrantNotFound
	}
	return &iss, err
}
