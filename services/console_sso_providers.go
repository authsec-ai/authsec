package services

// Console sign-in providers from the environment (AS-514). At boot, for each
// provider whose client id AND client secret are set, the platform
// oidc_providers row (workspace_id IS NULL) is created or brought up to date,
// so no hand-written SQL is needed in production:
//
//   CONSOLE_SSO_GOOGLE_CLIENT_ID     + GOOGLE_CLIENT_SECRET
//   CONSOLE_SSO_MICROSOFT_CLIENT_ID  + MICROSOFT_CLIENT_SECRET
//
// Unset means unchanged: no row is created, none is changed or deleted. The
// secret never reaches the database: the row names a Vault path, and
// getClientSecret falls back to the environment variable for platform rows.
// The row's redirect_uri is left as it is (NULL derives it per sign-in: the
// console's /sign-in/callback for a console sign-in, else BASE_URL's).

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"os"
	"strings"
)

// ConsoleSSOProviderSpec is one console identity provider's fixed settings.
type ConsoleSSOProviderSpec struct {
	Name             string
	DisplayName      string
	ClientIDEnv      string
	SecretEnv        string
	VaultPath        string
	AuthorizationURL string
	TokenURL         string
	UserinfoURL      string
	Scopes           string
}

// ConsoleSSOProviderSpecs are the console's identity providers.
var ConsoleSSOProviderSpecs = []ConsoleSSOProviderSpec{
	{
		Name:             "google",
		DisplayName:      "Google",
		ClientIDEnv:      "CONSOLE_SSO_GOOGLE_CLIENT_ID",
		SecretEnv:        "GOOGLE_CLIENT_SECRET",
		VaultPath:        "kv/data/secret/platform/oidc/google",
		AuthorizationURL: "https://accounts.google.com/o/oauth2/v2/auth",
		TokenURL:         "https://oauth2.googleapis.com/token",
		UserinfoURL:      "https://openidconnect.googleapis.com/v1/userinfo",
		Scopes:           "openid email profile",
	},
	{
		Name:             "microsoft",
		DisplayName:      "Microsoft",
		ClientIDEnv:      "CONSOLE_SSO_MICROSOFT_CLIENT_ID",
		SecretEnv:        "MICROSOFT_CLIENT_SECRET",
		VaultPath:        "kv/data/secret/platform/oidc/microsoft",
		AuthorizationURL: "https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize",
		TokenURL:         "https://login.microsoftonline.com/organizations/oauth2/v2.0/token",
		UserinfoURL:      "https://graph.microsoft.com/oidc/userinfo",
		Scopes:           "openid email profile",
	},
}

// EnsureConsoleSSOProviders creates or updates the platform provider rows of
// the console identity providers configured in the environment (getenv is
// os.Getenv outside tests). It returns the names it configured.
func EnsureConsoleSSOProviders(ctx context.Context, db *sql.DB, getenv func(string) string) ([]string, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	var done []string
	for _, spec := range ConsoleSSOProviderSpecs {
		clientID := strings.TrimSpace(getenv(spec.ClientIDEnv))
		if clientID == "" {
			continue
		}
		if strings.TrimSpace(getenv(spec.SecretEnv)) == "" {
			log.Printf("[console-sso] %s is set but %s is not: %s sign-in is not configured", spec.ClientIDEnv, spec.SecretEnv, spec.DisplayName)
			continue
		}
		if err := upsertPlatformProvider(ctx, db, spec, clientID); err != nil {
			return done, fmt.Errorf("configure %s: %w", spec.Name, err)
		}
		done = append(done, spec.Name)
	}
	return done, nil
}

func upsertPlatformProvider(ctx context.Context, db *sql.DB, spec ConsoleSSOProviderSpec, clientID string) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	// Replicas booting together must not both insert.
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext('console-sso-provider:' || $1))`, spec.Name); err != nil {
		return err
	}
	// TENANT-EXEMPT: platform provider rows (workspace_id IS NULL), shared by every workspace; configured from the environment at boot.
	res, err := tx.ExecContext(ctx, `
		UPDATE oidc_providers
		   SET client_id = $2, client_secret_vault_path = $3, authorization_url = $4, token_url = $5,
		       userinfo_url = $6, scopes = $7, is_active = true, updated_at = now()
		 WHERE workspace_id IS NULL AND provider_name = $1`,
		spec.Name, clientID, spec.VaultPath, spec.AuthorizationURL, spec.TokenURL, spec.UserinfoURL, spec.Scopes)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		// TENANT-EXEMPT: platform provider rows (workspace_id IS NULL), shared by every workspace; configured from the environment at boot.
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO oidc_providers (id, workspace_id, provider_name, display_name, client_id, client_secret_vault_path,
			                            authorization_url, token_url, userinfo_url, scopes, is_active, created_at, updated_at)
			VALUES (gen_random_uuid(), NULL, $1, $2, $3, $4, $5, $6, $7, $8, true, now(), now())`,
			spec.Name, spec.DisplayName, clientID, spec.VaultPath, spec.AuthorizationURL, spec.TokenURL, spec.UserinfoURL, spec.Scopes); err != nil {
			return err
		}
	}
	return tx.Commit()
}
