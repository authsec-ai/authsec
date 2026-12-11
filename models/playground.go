package models

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

// Playground is one workspace's sandbox (migration 390). Secrets are stored
// encrypted (utils.Encrypt) and decrypted only to answer the workspace's own
// admins.
type Playground struct {
	WorkspaceID   uuid.UUID `json:"workspace_id" gorm:"type:uuid;primaryKey"`
	NotesRSID     uuid.UUID `json:"notes_rs_id" gorm:"column:notes_rs_id;type:uuid;not null"`
	AssistantRSID uuid.UUID `json:"assistant_rs_id" gorm:"column:assistant_rs_id;type:uuid;not null"`
	AgentClientID uuid.UUID `json:"agent_client_id" gorm:"column:agent_client_id;type:uuid;not null"`
	AgentSecret   string    `json:"-" gorm:"column:agent_secret;not null"`
	SamUserID     uuid.UUID `json:"sam_user_id" gorm:"column:sam_user_id;type:uuid;not null"`
	SamPassword   string    `json:"-" gorm:"column:sam_password;not null"`
	AlexUserID    uuid.UUID `json:"alex_user_id" gorm:"column:alex_user_id;type:uuid;not null"`
	AlexPassword  string    `json:"-" gorm:"column:alex_password;not null"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

func (Playground) TableName() string { return "playground" }

// PlaygroundNote is a note held by the Playground's Notes MCP server.
type PlaygroundNote struct {
	ID          uuid.UUID `json:"id" gorm:"type:uuid;primaryKey;default:gen_random_uuid()"`
	WorkspaceID uuid.UUID `json:"-" gorm:"type:uuid;not null"`
	Title       string    `json:"title" gorm:"not null"`
	Body        string    `json:"body" gorm:"not null;default:''"`
	CreatedBy   string    `json:"created_by" gorm:"not null;default:''"`
	CreatedAt   time.Time `json:"created_at"`
}

func (PlaygroundNote) TableName() string { return "playground_notes" }

// PlaygroundCall records one request to the Notes MCP server: who called,
// for whom, which tool, and whether AuthSec let it through (and why not).
type PlaygroundCall struct {
	ID          uuid.UUID `json:"id" gorm:"type:uuid;primaryKey;default:gen_random_uuid()"`
	WorkspaceID uuid.UUID `json:"-" gorm:"type:uuid;not null"`
	At          time.Time `json:"at" gorm:"not null;default:now()"`
	ClientID    string    `json:"client_id" gorm:"not null;default:''"`
	ClientName  string    `json:"client_name" gorm:"not null;default:''"`
	Person      string    `json:"person" gorm:"not null;default:''"`
	Method      string    `json:"method" gorm:"not null;default:''"`
	Tool        string    `json:"tool" gorm:"not null;default:''"`
	Allowed     bool      `json:"allowed" gorm:"not null"`
	HTTPStatus  int       `json:"http_status" gorm:"column:http_status;not null"`
	Reason      string    `json:"reason" gorm:"not null;default:''"`
	Scopes      string    `json:"scopes" gorm:"not null;default:''"`
}

func (PlaygroundCall) TableName() string { return "playground_calls" }

// PlaygroundRun is one run of the built-in agent for Sam or Alex. Tokens and
// the PKCE verifier are stored encrypted and never returned raw.
type PlaygroundRun struct {
	ID           uuid.UUID       `json:"id" gorm:"type:uuid;primaryKey;default:gen_random_uuid()"`
	WorkspaceID  uuid.UUID       `json:"-" gorm:"type:uuid;not null"`
	CreatedBy    *uuid.UUID      `json:"-" gorm:"type:uuid"`
	Person       string          `json:"person" gorm:"not null"`
	OAuthState   string          `json:"-" gorm:"column:oauth_state;not null"`
	PKCEVerifier string          `json:"-" gorm:"column:pkce_verifier;not null;default:''"`
	IDToken      string          `json:"-" gorm:"column:id_token;not null;default:''"`
	IDJAG        string          `json:"-" gorm:"column:id_jag;not null;default:''"`
	AccessToken  string          `json:"-" gorm:"column:access_token;not null;default:''"`
	Steps        json.RawMessage `json:"steps" gorm:"type:jsonb;not null;default:'{}'"`
	// Servers is the agent's state per MCP server (migration 395): keyed by
	// resource server id. Tokens in it are encrypted.
	Servers   json.RawMessage `json:"-" gorm:"type:jsonb;not null;default:'{}'"`
	ExpiresAt time.Time       `json:"expires_at" gorm:"not null"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedAt time.Time       `json:"updated_at"`
}

func (PlaygroundRun) TableName() string { return "playground_runs" }

// PlaygroundSampleItem is a note or a task held by one of the Playground's
// sample MCP servers (migration 400).
type PlaygroundSampleItem struct {
	ID          uuid.UUID `json:"id" gorm:"type:uuid;primaryKey;default:gen_random_uuid()"`
	WorkspaceID uuid.UUID `json:"-" gorm:"type:uuid;not null"`
	App         string    `json:"-" gorm:"not null"`
	Title       string    `json:"title" gorm:"not null"`
	Body        string    `json:"body,omitempty" gorm:"not null;default:''"`
	Done        bool      `json:"done" gorm:"not null;default:false"`
	CreatedAt   time.Time `json:"created_at"`
}

func (PlaygroundSampleItem) TableName() string { return "playground_sample_items" }
