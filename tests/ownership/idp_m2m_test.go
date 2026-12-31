package ownership

import (
	"testing"
)

// TestAppIDPPolicy_CrossWorkspaceRejected proves a policy cannot wire an
// application to an IDP across workspace boundaries (composite FKs on the
// policy table).
func TestAppIDPPolicy_CrossWorkspaceRejected(t *testing.T) {
	db := setupSchema(t)
	seedBaseline(t, db)

	// App in A, IDP in B.
	app := "dddddddd-0000-0000-0000-0000000000a2"
	exec(t, db,
		"INSERT INTO resource_servers (id, workspace_id, resource_uri, name, public_base_url) VALUES ($1,$2,'https://a2.example/api','app-A2','https://a2.example')",
		app, wsA)
	// A user in B to satisfy created_by_user_id.
	exec(t, db, "INSERT INTO users (id, email, workspace_id) VALUES ($1,'u@b.com',$2)",
		"aaaaaaaa-0000-0000-0000-0000000000b1", wsB)
	idpB := "eeeeeeee-0000-0000-0000-0000000000b1"
	exec(t, db,
		`INSERT INTO identity_providers (id, workspace_id, provider_type, display_name, created_by_user_id)
		 VALUES ($1,$2,'ad','idp-B',$3)`,
		idpB, wsB, "aaaaaaaa-0000-0000-0000-0000000000b1")

	// Policy claiming workspace A, app A, but IDP from B: must violate the
	// idp composite FK (identity_provider_id, workspace_id).
	mustFail(t, db, "cross-workspace app-IDP policy",
		"INSERT INTO application_identity_provider_policies (workspace_id, application_id, identity_provider_id, enabled) VALUES ($1,$2,$3,true)",
		wsA, app, idpB)
}
