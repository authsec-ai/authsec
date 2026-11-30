package models

import (
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// TokenFamilyAgentKit marks a native token issued to an agent a machine runs
// in a sandbox, under an AgentKitCredentialGrant (migration 164).
const TokenFamilyAgentKit = "agentkit"

// AgentKitCredentialGrant lets an agent (a recogniser id such as codex), on
// one machine or on every machine of the workspace, get short-lived access
// tokens for a resource server: acting as a claimed agent client, on behalf
// of a user, with these scopes, for at most MaxTTLSeconds. Revoked, never
// deleted.
type AgentKitCredentialGrant struct {
	ID                uuid.UUID      `json:"id" gorm:"type:uuid;primaryKey;default:gen_random_uuid()"`
	WorkspaceID       uuid.UUID      `json:"workspace_id" gorm:"type:uuid;not null"`
	AgentID           string         `json:"agent_id" gorm:"not null"`
	DiscoverySourceID *uuid.UUID     `json:"discovery_source_id,omitempty" gorm:"type:uuid"`
	ClientID          uuid.UUID      `json:"client_id" gorm:"type:uuid;not null"`
	ResourceServerID  uuid.UUID      `json:"resource_server_id" gorm:"type:uuid;not null"`
	Scopes            pq.StringArray `json:"scopes" gorm:"type:text[];not null"`
	OnBehalfOf        uuid.UUID      `json:"on_behalf_of" gorm:"column:on_behalf_of;type:uuid;not null"`
	// LocalUser is the machine account the agent must run as (the daemon
	// hands tokens only to that account, or root).
	LocalUser     string     `json:"local_user" gorm:"column:local_user;not null"`
	MaxTTLSeconds int        `json:"max_ttl_seconds" gorm:"column:max_ttl_seconds;not null"`
	Comment       string     `json:"comment" gorm:"not null;default:''"`
	CreatedBy     uuid.UUID  `json:"created_by" gorm:"type:uuid;not null"`
	CreatedAt     time.Time  `json:"created_at" gorm:"not null;default:now()"`
	RevokedAt     *time.Time `json:"revoked_at,omitempty"`
	RevokedBy     *uuid.UUID `json:"revoked_by,omitempty" gorm:"type:uuid"`
}

func (AgentKitCredentialGrant) TableName() string { return "agentkit_credential_grants" }

// AgentKitCredentialIssuance is one token issued under a grant (its jti,
// never the token). Append-only.
type AgentKitCredentialIssuance struct {
	ID                uuid.UUID `json:"id" gorm:"type:uuid;primaryKey;default:gen_random_uuid()"`
	WorkspaceID       uuid.UUID `json:"workspace_id" gorm:"type:uuid;not null"`
	GrantID           uuid.UUID `json:"grant_id" gorm:"type:uuid;not null"`
	DiscoverySourceID uuid.UUID `json:"discovery_source_id" gorm:"type:uuid;not null"`
	JTI               uuid.UUID `json:"jti" gorm:"column:jti;type:uuid;not null"`
	Sandbox           string    `json:"sandbox" gorm:"not null;default:''"`
	IssuedAt          time.Time `json:"issued_at" gorm:"not null;default:now()"`
	ExpiresAt         time.Time `json:"expires_at" gorm:"not null"`
}

func (AgentKitCredentialIssuance) TableName() string { return "agentkit_credential_issuances" }
