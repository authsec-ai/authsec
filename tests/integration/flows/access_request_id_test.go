//go:build integration

package flows

import (
	"context"
	"testing"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/services"
	"github.com/google/uuid"
)

// The id handed to a waiting agent is the saved request's own, and asking
// again refreshes that request instead of opening a second one.
func Test_AccessRequest_ReturnsItsID(t *testing.T) {
	a, _ := TwoTenants(t)
	n := emailSafeNonce()
	app, err := AddResourceServer(config.DB, a.WS, "https://app-"+n+".example.com", n)
	if err != nil {
		t.Fatal(err)
	}
	svc, subject := &services.OAuthASService{}, uuid.New()
	ask := func(scopes string) uuid.UUID {
		t.Helper()
		id, err := svc.UpsertAccessRequest(context.Background(), a.WS.WorkspaceID, app.RSID,
			"user", subject, "client-"+n, scopes, "", nil)
		if err != nil || id == uuid.Nil {
			t.Fatalf("access request: id %s, %v", id, err)
		}
		return id
	}
	first := ask("read")
	if again := ask("read write"); again != first {
		t.Fatalf("asking again opened %s, want %s refreshed", again, first)
	}
	var rows []struct{ RequestedScopes string }
	if err := config.DB.Raw(`SELECT requested_scopes FROM access_requests WHERE workspace_id = ? AND id = ?`,
		a.WS.WorkspaceID, first).Scan(&rows).Error; err != nil || len(rows) != 1 || rows[0].RequestedScopes != "read write" {
		t.Fatalf("saved request: %+v, %v", rows, err)
	}
}
