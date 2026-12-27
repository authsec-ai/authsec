package integration

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/igaread"
)

// TestConnectionReadingWhileScanning: until a run publishes, a connection's
// coverage and discovery are its last published run's (AS-444). The connector's
// own report says "complete" once a scan's first part is in, whatever the parts
// after it go on to miss.
func TestConnectionReadingWhileScanning(t *testing.T) {
	db := igaDB(t)
	w := pvSeed(t, db, "conn-reading")
	r := igaread.NewReader(db, readTestCursorKey)
	read := func() igaread.Connection {
		t.Helper()
		res, err := r.ListConnections(wsCtx(context.Background(), w.ws))
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range res.(igaread.ConnectionList).Connections {
			if c.ID == w.live.String() {
				return c
			}
		}
		t.Fatal("live connector not listed")
		return igaread.Connection{}
	}
	const firstPart = `{"generation":2,"status":"complete","finished_at":"2026-12-27T06:20:00Z","surfaces":{"roles":{"state":"reached"}}}`
	const lastFinished = `{"generation":1,"status":"partial","finished_at":"2026-12-27T01:20:00Z",
		"surfaces":{"roles":{"state":"reached"},"resource-policies":{"state":"partial"}}}`
	run := func(generation int, status, requested, coverage string) uuid.UUID {
		id := uuid.New()
		arExec(t, db, `INSERT INTO cloud_scan_run (id, workspace_id, connector_id, generation, status, trigger, requested_at, started_at,
				lease_owner, lease_version, lease_expires_at, published_at, coverage)
			VALUES (?, ?, ?, ?, ?, 'manual', ?::timestamptz, ?::timestamptz, 'conn-test', 1, now() + interval '1 hour', CASE WHEN ? = 'published' THEN ?::timestamptz END, ?::jsonb)`,
			id, w.ws, w.live, generation, status, requested, requested, status, requested, coverage)
		return id
	}
	arExec(t, db, `UPDATE cloud_connector SET coverage = ?::jsonb WHERE workspace_id = ? AND id = ?`, firstPart, w.ws, w.live)

	// The first scan of all: nothing is known until it publishes.
	first := run(2, "running", "2026-12-27T06:19:00Z", `{}`)
	if c := read(); c.Scan.State != "running" || c.Coverage.State != "unknown" || len(c.Coverage.Gaps) != 0 || c.Discovery.Ready {
		t.Fatalf("first scan running: %+v", c)
	}

	// A later scan: what the published one read stands, its gap included.
	run(1, "published", "2026-12-27T01:19:00Z", lastFinished)
	for _, status := range []string{"running", "queued", "failed"} {
		arExec(t, db, `UPDATE cloud_scan_run SET status = ? WHERE workspace_id = ? AND id = ?`, status, w.ws, first)
		c := read()
		if c.Coverage.State != "partial" || len(c.Coverage.Gaps) != 1 || c.Coverage.Gaps[0].Surface != "resource-policies" || !c.Discovery.Ready {
			t.Fatalf("later scan %s: %+v", status, c)
		}
	}

	// Published: its own report, which has no gap.
	arExec(t, db, `UPDATE cloud_scan_run SET status = 'published', published_at = now(), coverage = ?::jsonb WHERE workspace_id = ? AND id = ?`,
		firstPart, w.ws, first)
	if c := read(); c.Scan.State != "finished" || c.Coverage.State != "complete" || len(c.Coverage.Gaps) != 0 || !c.Discovery.Ready {
		t.Fatalf("published: %+v", c)
	}
}
