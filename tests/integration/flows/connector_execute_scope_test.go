//go:build integration

package flows

import (
	"context"
	"os"
	"testing"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/internal/tokens"
	repositories "github.com/authsec-ai/authsec/repository"
	"github.com/authsec-ai/authsec/services"
	"github.com/google/uuid"
)

// An agent granted a connector can hold connector:execute on the workspace's
// broker, and one that was not granted cannot. Migration 576 repairs a broker
// whose scope was never linked to the permission.
func Test_ConnectorGrant_GivesExecuteScope(t *testing.T) {
	a, _ := TwoTenants(t)
	n := emailSafeNonce()
	app, err := AddResourceServer(config.DB, a.WS, "https://app-"+n+".example.com", n)
	if err != nil {
		t.Fatal(err)
	}
	granted, err := AddServiceAccountWithScopes(config.DB, a.WS, app, n)
	if err != nil {
		t.Fatal(err)
	}
	other, err := AddServiceAccountWithScopes(config.DB, a.WS, app, n+"x")
	if err != nil {
		t.Fatal(err)
	}
	broker, err := services.EnsureBrokerResourceServer(config.DB, a.WS.WorkspaceID)
	if err != nil {
		t.Fatal(err)
	}
	connector := uuid.New()
	mustExec(t, `INSERT INTO connectors (id, workspace_id, provider_key, name, created_by) VALUES (?, ?, 'github', ?, 'test')`,
		connector, a.WS.WorkspaceID, "gh-"+n)
	repo := repositories.NewConnectorRepository(config.DB)
	rsID, permID, err := repo.BrokerGrantContext(a.WS.WorkspaceID, broker.ResourceURI)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.GrantAssignmentTx(repositories.GrantAssignmentInput{
		WorkspaceID: a.WS.WorkspaceID, ConnectorID: connector, ClientID: granted.ClientIDString, CreatedBy: "test",
		BrokerRSID: rsID, ExecutePermID: permID, ExecuteRoleName: "connector-executor",
	}); err != nil {
		t.Fatal(err)
	}

	expect := func(what string, sa *SAScenario, want int) {
		t.Helper()
		got, err := services.NewScopeResolver(config.DB).ResolvePrincipalEffectiveScopes(context.Background(),
			tokens.Principal{SubjectType: tokens.SubjectTypeServiceAccount, SubjectID: sa.SAID, WorkspaceID: a.WS.WorkspaceID},
			broker.ID.String(), []string{services.BrokerExecuteScope}, broker, nil)
		if err != nil || len(got) != want {
			t.Fatalf("%s: scopes %v, %v; want %d", what, got, err, want)
		}
	}
	expect("granted", granted, 1)
	expect("not granted", other, 0)

	mustExec(t, `DELETE FROM oauth_scope_permissions WHERE permission_id = ? AND scope_id IN (SELECT id FROM oauth_scopes WHERE resource_server_id = ?)`, permID, broker.ID)
	expect("link missing", granted, 0)
	repair, err := os.ReadFile("../../../migrations/master/576_connector_execute_scope_link.sql")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := config.DB.Exec(string(repair)).Error; err != nil {
			t.Fatal(err)
		}
	}
	expect("repaired", granted, 1)
	expect("still not granted", other, 0)
}
