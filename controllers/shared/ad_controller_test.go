package shared

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/internal/sharedmodels"
	"github.com/authsec-ai/authsec/models"
	"github.com/go-ldap/ldap/v3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func setupADTestDB(t *testing.T) *gorm.DB {
	if config.DB != nil {
		return config.DB
	}

	skipWithoutPostgres(t, getenvDefault("DB_HOST", "localhost"), getenvDefault("DB_PORT", "5432"))
	dsn := fmt.Sprintf(
		"host=%s user=%s password=%s dbname=%s port=%s sslmode=disable",
		getenvDefault("DB_HOST", "localhost"),
		getenvDefault("DB_USER", "postgres"),
		getenvDefault("DB_PASSWORD", "postgres"),
		getenvDefault("DB_NAME", "authsec"),
		getenvDefault("DB_PORT", "5432"),
	)

	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	require.NoError(t, err, "fallback DB should connect")
	config.DB = db
	return db
}

func strPtr(s string) *string { return &s }

func TestADSyncController_syncUserToDatabase(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping DB integration test in short mode (requires a bootstrapped Postgres)")
	}
	controller := &ADSyncController{}

	tests := []struct {
		name         string
		adUser       models.ADUser
		seedExisting bool
		wantErr      bool
	}{
		{
			name: "create new user",
			adUser: models.ADUser{
				ObjectGUID:        uuid.New().String(),
				UserPrincipalName: "newuser@example.com",
				DisplayName:       "New User",
				Email:             "newuser@example.com",
				Username:          "newuser",
				Department:        "IT",
				Title:             "Developer",
				Groups:            []string{"Developers"},
				IsActive:          true,
			},
			wantErr: false, // Database connection now works with correct credentials
		},
		{
			name: "update existing user",
			adUser: models.ADUser{
				ObjectGUID:        uuid.New().String(),
				UserPrincipalName: "existing@example.com",
				DisplayName:       "Updated User",
				Email:             "existing@example.com",
				Username:          "existing",
				Department:        "HR",
				Title:             "Manager",
				Groups:            []string{"Managers"},
				IsActive:          true,
			},
			seedExisting: true,
			wantErr:      false, // Database connection now works with correct credentials
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db := setupADTestDB(t)
			workspaceID := uuid.New()
			// users.workspace_id references workspaces (fk_users_tenancy_ws).
			require.NoError(t, db.Exec(`INSERT INTO workspaces (id, name) VALUES (?, ?)`, workspaceID, "ad-sync-test").Error)
			clientID := uuid.New()
			projectID := uuid.New()

			if tt.seedExisting {
				existing := models.ExtendedUser{
					User: sharedmodels.User{
						ID:              uuid.New(),
						ClientID:        clientID,
						WorkspaceID:     workspaceID,
						ProjectID:       projectID,
						Name:            "Existing User",
						Username:        strPtr(tt.adUser.Username),
						Email:           tt.adUser.Email,
						Provider:        "ad_sync",
						ProviderID:      tt.adUser.UserPrincipalName,
						WorkspaceDomain: "app.authsec.ai",
						Active:          true,
						CreatedAt:       time.Now(),
						UpdatedAt:       time.Now(),
					},
					ExternalID:   strPtr(tt.adUser.ObjectGUID),
					SyncSource:   strPtr("active_directory"),
					IsSyncedUser: true,
				}
				require.NoError(t, db.Create(&existing).Error)
			}

			err := controller.syncUserToDatabase(db, tt.adUser, workspaceID.String(), clientID.String(), projectID.String())
			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestADSyncController_syncAgentUserToDatabase(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping DB integration test in short mode (requires a bootstrapped Postgres)")
	}
	controller := &ADSyncController{}

	tests := []struct {
		name         string
		agentUser    models.AgentUserData
		seedExisting bool
		wantErr      bool
	}{
		{
			name: "create new agent user",
			agentUser: models.AgentUserData{
				ExternalID:   uuid.New().String(),
				Email:        "agent@example.com",
				Name:         "Agent User",
				Username:     "agentuser",
				Provider:     "ad_agent",
				ProviderID:   "agent@example.com",
				ProviderData: map[string]interface{}{"test": "data"},
				IsActive:     true,
				IsSyncedUser: true,
				SyncSource:   "active_directory_agent",
			},
			wantErr: false, // Database connection now works with correct credentials
		},
		{
			name: "update existing agent user",
			agentUser: models.AgentUserData{
				ExternalID:   uuid.New().String(),
				Email:        "existingagent@example.com",
				Name:         "Updated Agent User",
				Username:     "existingagent",
				Provider:     "ad_agent",
				ProviderID:   "existingagent@example.com",
				ProviderData: map[string]interface{}{"updated": "data"},
				IsActive:     true,
				IsSyncedUser: true,
				SyncSource:   "active_directory_agent",
			},
			seedExisting: true,
			wantErr:      false, // Database connection now works with correct credentials
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db := setupADTestDB(t)
			workspaceID := uuid.New()
			// users.workspace_id references workspaces (fk_users_tenancy_ws).
			require.NoError(t, db.Exec(`INSERT INTO workspaces (id, name) VALUES (?, ?)`, workspaceID, "ad-sync-test").Error)
			clientID := uuid.New()
			projectID := uuid.New()

			if tt.seedExisting {
				existing := models.ExtendedUser{
					User: sharedmodels.User{
						ID:              uuid.New(),
						ClientID:        clientID,
						WorkspaceID:     workspaceID,
						ProjectID:       projectID,
						Name:            "Existing Agent",
						Username:        strPtr(tt.agentUser.Username),
						Email:           tt.agentUser.Email,
						Provider:        tt.agentUser.Provider,
						ProviderID:      tt.agentUser.ProviderID,
						WorkspaceDomain: "app.authsec.ai",
						Active:          true,
						CreatedAt:       time.Now(),
						UpdatedAt:       time.Now(),
					},
					ExternalID:   strPtr(tt.agentUser.ExternalID),
					SyncSource:   strPtr(tt.agentUser.SyncSource),
					IsSyncedUser: true,
				}
				require.NoError(t, db.Create(&existing).Error)
			}

			err := controller.syncAgentUserToDatabase(db, tt.agentUser, workspaceID.String(), projectID.String(), clientID.String())
			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestADSyncController_mapLDAPEntryToUser(t *testing.T) {
	controller := &ADSyncController{}

	// Create a mock LDAP entry
	entry := &ldap.Entry{
		DN: "CN=Test User,OU=Users,DC=test,DC=com",
		Attributes: []*ldap.EntryAttribute{
			{
				Name:       "objectGUID",
				Values:     []string{string([]byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef})}, // Valid 16-byte binary GUID
				ByteValues: [][]byte{[]byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}},         // Set ByteValues for GetRawAttributeValue
			},
			{
				Name:   "userPrincipalName",
				Values: []string{"test@example.com"},
			},
			{
				Name:   "displayName",
				Values: []string{"Test User"},
			},
			{
				Name:   "mail",
				Values: []string{"test@example.com"},
			},
			{
				Name:   "sAMAccountName",
				Values: []string{"testuser"},
			},
			{
				Name:   "department",
				Values: []string{"IT"},
			},
			{
				Name:   "title",
				Values: []string{"Developer"},
			},
			{
				Name:   "memberOf",
				Values: []string{"CN=Developers,OU=Groups,DC=test,DC=com", "CN=Users,OU=Groups,DC=test,DC=com"},
			},
			{
				Name:   "userAccountControl",
				Values: []string{"66048"}, // Normal account, not disabled (bit 2 not set)
			},
		},
	}

	user := controller.mapLDAPEntryToUser(entry)

	assert.NotEmpty(t, user.ObjectGUID)
	assert.Equal(t, "test@example.com", user.UserPrincipalName)
	assert.Equal(t, "Test User", user.DisplayName)
	assert.Equal(t, "test@example.com", user.Email)
	assert.Equal(t, "testuser", user.Username)
	assert.Equal(t, "IT", user.Department)
	assert.Equal(t, "Developer", user.Title)
	assert.Contains(t, user.Groups, "Developers")
	assert.Contains(t, user.Groups, "Users")
	assert.True(t, user.IsActive)
}

// skipWithoutPostgres skips a DB-backed test when no Postgres is listening,
// instead of failing the package (CI provides one on :5432).
func skipWithoutPostgres(t *testing.T, host, port string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), 500*time.Millisecond)
	if err != nil {
		t.Skipf("no Postgres at %s:%s: %v", host, port, err)
	}
	conn.Close()
}
