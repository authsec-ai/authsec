package models

import (
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// ResourceServer represents an MCP server registered with AuthSec.
// This is what developers register — their MCP server (the tool provider).
// It is an OAuth 2.1 Resource Server, NOT an OAuth client.
type ResourceServer struct {
	ID                      uuid.UUID      `json:"id" gorm:"type:uuid;primary_key;default:gen_random_uuid()"`
	WorkspaceID             uuid.UUID      `json:"workspace_id" gorm:"type:uuid;not null;index"`
	ApplicationType         string         `json:"application_type" gorm:"type:text;not null;default:'mcp_server'"`
	AgentType               *string        `json:"agent_type,omitempty" gorm:"column:agent_type;type:text"` // ai_agent only (AS-046)
	LegacyClientID          *uuid.UUID     `json:"legacy_client_id,omitempty" gorm:"type:uuid;index"`
	Name                    string         `json:"name" gorm:"not null"`
	PublicBaseURL           string         `json:"public_base_url" gorm:"not null"`
	ProtectedBasePath       string         `json:"protected_base_path" gorm:"not null;default:'/mcp'"`
	ResourceURI             string         `json:"resource_uri" gorm:"not null;uniqueIndex"`
	ScopesSupported         pq.StringArray `json:"scopes_supported" gorm:"type:text[];default:'{}'"`
	RegistrationModes       pq.StringArray `json:"registration_modes" gorm:"type:text[];default:'{dcr,cimd,prereg}'"`
	IntrospectionSecret     string         `json:"-" gorm:"column:introspection_secret"`                // Legacy plaintext, cleared after backfill
	IntrospectionSecretHash string         `json:"-" gorm:"column:introspection_secret_hash;type:text"` // Bcrypt hash (primary for new rows)
	Active                  bool           `json:"active" gorm:"default:true"`

	// State is the new gated state machine: pending_scan → needs_setup → ready | scan_failed.
	// Preserved alongside Status during migration; Status will be dropped in a follow-up.
	State            string     `json:"state" gorm:"type:text;not null;default:'pending_scan'"`
	SetupCompletedAt *time.Time `json:"setup_completed_at,omitempty"`
	SetupCompletedBy *uuid.UUID `json:"setup_completed_by,omitempty" gorm:"type:uuid"`

	// Scan lifecycle — ScanInProgress is internal and never exposed in API responses.
	Status                   string     `json:"status" gorm:"type:text;not null;default:'pending_scan'"`
	ScanGeneration           int        `json:"scan_generation" gorm:"not null;default:0"`
	LastSuccessfulGeneration int        `json:"last_successful_generation" gorm:"not null;default:0"`
	ScanInProgress           bool       `json:"-" gorm:"not null;default:false"`
	LastScanStatus           *string    `json:"last_scan_status,omitempty" gorm:"type:text"`
	LastScanError            *string    `json:"last_scan_error,omitempty" gorm:"type:text"`
	LastScanStartedAt        *time.Time `json:"last_scan_started_at,omitempty"`
	LastScanCompletedAt      *time.Time `json:"last_scan_completed_at,omitempty"`
	LastValidatedAt          *time.Time `json:"last_validated_at,omitempty" gorm:"type:timestamptz"`
	LastValidationStatus     *string    `json:"last_validation_status,omitempty" gorm:"type:text"`
	LastValidationError      *string    `json:"last_validation_error,omitempty" gorm:"type:text"`

	// PRM (RFC 9728) manual-override escape hatch (plan §7).
	PRMSource            string     `json:"prm_source" gorm:"type:text;default:'fetched'"`
	PRMOverrideExpiresAt *time.Time `json:"prm_override_expires_at,omitempty" gorm:"type:timestamptz"`
	MetadataStale        bool       `json:"metadata_stale" gorm:"default:false"`

	// Managed marks a system-owned RS (e.g. the per-workspace Connector Broker)
	// that is not an admin-created Application. The Applications UI filters it out.
	Managed bool `json:"managed" gorm:"not null;default:false"`

	// IsSandbox marks a Playground RS (services/playground_service.go). It is
	// left out of every Applications list and count; only the Playground
	// shows it.
	IsSandbox bool `json:"is_sandbox" gorm:"column:is_sandbox;not null;default:false"`

	CreatedAt time.Time `json:"created_at" gorm:"default:CURRENT_TIMESTAMP"`
	UpdatedAt time.Time `json:"updated_at" gorm:"default:CURRENT_TIMESTAMP"`

	ToolsCount        int64  `json:"tools_count,omitempty" gorm:"-"`
	ScopesCount       int64  `json:"scopes_count,omitempty" gorm:"-"`
	RolesCount        int64  `json:"roles_count,omitempty" gorm:"-"`
	BindingsCount     int64  `json:"bindings_count,omitempty" gorm:"-"`
	EndUsersCount     int64  `json:"end_users_count,omitempty" gorm:"-"`
	DefaultRoleName   string `json:"default_role_name,omitempty" gorm:"-"`
	LatestAccessIssue string `json:"latest_access_issue,omitempty" gorm:"-"`
}

func (ResourceServer) TableName() string {
	return "resource_servers"
}

// RS state constants.
const (
	RSStatePendingScan = "pending_scan"
	RSStateNeedsSetup  = "needs_setup"
	RSStateReady       = "ready"
	RSStateScanFailed  = "scan_failed"
)

const (
	ApplicationTypeMCPServer       = "mcp_server"
	ApplicationTypeAIAgent         = "ai_agent"
	ApplicationTypeClawbot         = "clawbot"
	ApplicationTypeAPIService      = "api_service"
	ApplicationTypeConnectorBroker = "connector_broker" // system-managed broker RS
)

// IsReady returns true when the RS is fully activated and end-user OAuth is allowed.
func (rs *ResourceServer) IsReady() bool {
	return rs.State == RSStateReady
}

// AllowsRegistrationMode checks if the RS accepts the given client registration mode.
func (rs *ResourceServer) AllowsRegistrationMode(mode string) bool {
	for _, m := range rs.RegistrationModes {
		if m == mode {
			return true
		}
	}
	return false
}

// SupportsScopes checks if all requested scopes are in the RS's supported set.
func (rs *ResourceServer) SupportsScopes(requested []string) bool {
	supported := make(map[string]bool, len(rs.ScopesSupported))
	for _, s := range rs.ScopesSupported {
		supported[s] = true
	}
	for _, r := range requested {
		if r == "" {
			continue
		}
		if !supported[r] {
			return false
		}
	}
	return true
}
