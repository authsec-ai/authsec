package integration

import (
	"context"
	"testing"
	"time"

	"github.com/authsec-ai/authsec/models"
	repositories "github.com/authsec-ai/authsec/repository"
	"github.com/authsec-ai/authsec/services"
)

// A GitHub finding lands as DECLARED, with no runtime observation, and the
// database refuses to let that change.
//
// This is the ticket's whole reason for existing: the naive integration writes a
// parsed file into a table whose contract is "a sighting means it is running",
// and the product then states something it does not know. Enforcing it in the
// DATABASE means no future call site can reintroduce the lie by forgetting a
// field.
func TestGitHubFindingIsDeclaredAndNeverRunning(t *testing.T) {
	db := igaDB(t)
	disco := services.NewDiscoveryManager(repositories.NewDiscoveryRepository(db))
	ws := newWorkspace(t, db, "ws-evidence-declared")
	srcID := repoScanSource(t, disco, ws, "acme-evidence")

	if _, err := services.NewGitHubRepoScannerWithProvider(db, oneRepoProvider()).
		Scan(context.Background(), ws, srcID, "admin"); err != nil {
		t.Fatalf("scan: %v", err)
	}

	var rows []struct {
		EvidenceMode          string
		DeploymentOrigin      string
		LastObservedRunningAt *time.Time
		LastSeenAt            time.Time
	}
	db.Raw(`SELECT evidence_mode, deployment_origin, last_observed_running_at, last_seen_at
	        FROM discovered_agents WHERE workspace_id=?`, ws).Scan(&rows)
	if len(rows) == 0 {
		t.Fatal("expected at least one GitHub finding")
	}

	for _, r := range rows {
		if r.EvidenceMode != models.EvidenceDeclared {
			t.Fatalf("a repository finding must be DECLARED, got %q", r.EvidenceMode)
		}
		// The NULL is the correct answer, not missing data.
		if r.LastObservedRunningAt != nil {
			t.Fatalf("a declared row must have no runtime timestamp, got %v",
				r.LastObservedRunningAt)
		}
		if r.DeploymentOrigin != models.DeploymentOriginUnknown {
			t.Fatalf("a declaration does not establish deployment, got %q",
				r.DeploymentOrigin)
		}
		// And the trap: evidence-seen IS recent. A UI reading this column
		// instead of the runtime one renders a file as a live process.
		if r.LastSeenAt.IsZero() {
			t.Fatal("evidence-seen should be stamped even on a declared row")
		}
	}
	t.Logf("PASS: %d declared row(s), runtime timestamp NULL, origin unknown", len(rows))

	// The service refuses the contradiction with a clear error...
	_, _, err := disco.ReportSighting(ws, "admin", services.SightingInput{
		Source:            models.DiscoverySourceRepoScan,
		DiscoverySourceID: &srcID,
		Fingerprint:       "gh:bogus:runtime-claim",
		EvidenceMode:      models.EvidenceDeclared,
		ObservedRunningAt: func() *time.Time { n := time.Now(); return &n }(),
	})
	if err == nil {
		t.Fatal("a declared sighting carrying a runtime timestamp must be refused")
	}
	t.Logf("PASS: service refused the contradiction: %v", err)

	// ...and the database refuses it too, so the service is not the only guard.
	raw := db.Exec(`UPDATE discovered_agents SET last_observed_running_at = now()
	                WHERE workspace_id = ? AND evidence_mode = 'declared'`, ws)
	if raw.Error == nil {
		t.Fatal("the DB CHECK must refuse a runtime timestamp on a declared row")
	}
	t.Logf("PASS: database refused it as well: %v", raw.Error)
}
