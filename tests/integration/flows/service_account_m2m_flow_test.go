//go:build integration

package flows

import (
	"net/http"
	"testing"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/internal/testsupport"
)

// Test_SA_ClientCredentials_InactiveSA verifies that a service account with
// status='inactive' is rejected when attempting client_credentials.
func Test_SA_ClientCredentials_InactiveSA(t *testing.T) {
	env := testsupport.Get(t)
	n := nonce(t)

	ws, err := SeedWorkspaceWithAdmin(config.DB, n)
	if err != nil {
		t.Fatalf("SeedWorkspaceWithAdmin: %v", err)
	}

	rs, err := AddResourceServer(config.DB, ws, "https://"+n+".example.com", n)
	if err != nil {
		t.Fatalf("AddResourceServer: %v", err)
	}

	sa, err := AddServiceAccountWithScopes(config.DB, ws, rs, n)
	if err != nil {
		t.Fatalf("AddServiceAccountWithScopes: %v", err)
	}

	// Deactivate the service account. Allowed statuses are 'active', 'disabled',
	// 'suspended' (service_accounts_status_chk); 'disabled' models an inactive SA.
	if err := config.DB.Exec(
		`UPDATE service_accounts SET status = 'disabled' WHERE id = $1 AND workspace_id = $2`,
		sa.SAID, sa.WorkspaceID,
	).Error; err != nil {
		t.Fatalf("deactivate service account: %v", err)
	}

	body := formBody(
		"grant_type", "client_credentials",
		"scope", "read:"+n,
		"resource", rs.ResourceURI,
	)

	w := env.DoBasicAuth("POST", "/oauth/token", body, sa.ClientIDString, sa.ClientSecret)

	// Inactive SA must be rejected with 401 (invalid_client) or 400.
	if w.Code != http.StatusUnauthorized && w.Code != http.StatusBadRequest {
		t.Errorf("Test_SA_ClientCredentials_InactiveSA: expected 401 or 400 for inactive SA, got %d (body: %s)", w.Code, readBody(w))
	}
}

// Test_SA_ClientCredentials_BadSecret verifies that supplying a wrong client
// secret in Basic auth is rejected with 401.
func Test_SA_ClientCredentials_BadSecret(t *testing.T) {
	env := testsupport.Get(t)
	n := nonce(t)

	ws, err := SeedWorkspaceWithAdmin(config.DB, n)
	if err != nil {
		t.Fatalf("SeedWorkspaceWithAdmin: %v", err)
	}

	rs, err := AddResourceServer(config.DB, ws, "https://"+n+".example.com", n)
	if err != nil {
		t.Fatalf("AddResourceServer: %v", err)
	}

	sa, err := AddServiceAccountWithScopes(config.DB, ws, rs, n)
	if err != nil {
		t.Fatalf("AddServiceAccountWithScopes: %v", err)
	}

	body := formBody(
		"grant_type", "client_credentials",
		"scope", "read:"+n,
		"resource", rs.ResourceURI,
	)

	w := env.DoBasicAuth("POST", "/oauth/token", body, sa.ClientIDString, "wrong-secret")

	assertStatus(t, w, http.StatusUnauthorized)
}
