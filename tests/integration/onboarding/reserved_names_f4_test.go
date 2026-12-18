//go:build integration

package onboarding

import (
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/internal/testsupport"
	"github.com/authsec-ai/authsec/services"
)

// SecOps review fix F4: a workspace may not take a system address. Sign-up
// with a reserved name (or a look-alike, or the console's label) answers 409
// workspace_name_reserved and creates nothing; other names sign up as
// before; existing workspaces that already have such a name are reported,
// not broken.
func Test_F4_ReservedWorkspaceNamesRefusedAtSignup(t *testing.T) {
	env := testsupport.Get(t)
	n := dnSafe(testsupport.TestNonce(t))
	t.Setenv(config.IGAUIOriginEnv, "https://f4console.example.test")

	for i, name := range []string{"api", "ADMIN", "аpi", "f4console"} {
		email := "f4-reserved-" + string(rune('a'+i)) + "@" + n + ".test.local"
		w := env.Do("POST", "/authsec/uflow/auth/admin/register", map[string]interface{}{
			"email": email, "password": "SecurePass123!", "name": "F4", "workspace_domain": name,
		}, "")
		require.Equal(t, 409, w.Code, "%q: %s", name, w.Body.String())
		assert.Equal(t, config.WorkspaceNameReservedCode, stringField(parseBody(w), "code"), name)
		var pending int
		require.NoError(t, config.GetDatabase().DB.QueryRow(
			`SELECT count(*) FROM pending_registrations WHERE email = $1`, email).Scan(&pending))
		assert.Zero(t, pending, "%q: a reserved name left a pending registration", name)
	}

	// Another name still signs up.
	w := env.Do("POST", "/authsec/uflow/auth/admin/register", map[string]interface{}{
		"email": "f4-ok@" + n + ".test.local", "password": "SecurePass123!", "name": "F4", "workspace_domain": "f4-" + n,
	}, "")
	require.Equal(t, 201, w.Code, w.Body.String())

	// An existing workspace already named "status" keeps its row and is
	// reported (AS-211); an ordinary one is not.
	reserved, ordinary := uuid.New(), uuid.New()
	db := config.GetDatabase().DB
	for id, dom := range map[uuid.UUID]string{reserved: "status.test.local", ordinary: "f4-ord-" + n + ".test.local"} {
		_, err := db.Exec(`INSERT INTO workspaces (id, name, workspace_domain, email, status, created_at, updated_at)
			VALUES ($1, 'F4', $2, $3, 'active', NOW(), NOW())`, id, dom, id.String()+"@f4.test.local")
		require.NoError(t, err)
	}
	got, err := services.ReservedWorkspaces(db)
	require.NoError(t, err)
	seen := map[uuid.UUID]string{}
	for _, w := range got {
		seen[w.ID] = w.Reserved
	}
	assert.Equal(t, "status", seen[reserved], "the reserved workspace is reported")
	_, listed := seen[ordinary]
	assert.False(t, listed, "an ordinary workspace is not reported")
}
