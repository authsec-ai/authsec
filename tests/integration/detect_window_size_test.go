package integration

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

// A session that reads many parameters fills its window. What the window is
// stored as must fit agent_detect_state's limit: a row the table refuses
// fails the whole batch, and every retry of it. The event ids are UUIDs, as
// CloudTrail's are: they take more room than the short ones of other tests.
func TestDetectWindowOfABusySessionIsStored(t *testing.T) {
	db := igaDB(t)
	c4Setup(t, db)
	w := c4NewWorld(t, db, "busy-window")
	base := time.Now().UTC().Add(-45 * time.Minute).Truncate(time.Second)
	f := &c5Fixture{base: base, ident: c5Session("app-run", c5CIKey, base.Add(-30*time.Minute)), ip: "198.51.100.20", ua: "aws-cli/2.15.0"}
	var recs []map[string]any
	for i := 0; i < 240; i++ {
		rec := f.rec(i, "ssm.amazonaws.com", "GetParameter", map[string]any{
			"requestParameters": map[string]any{"name": "/example/" + uuid.NewString()}, "readOnly": true})
		rec["eventID"] = uuid.NewString()
		recs = append(recs, rec)
	}
	c5Post(t, w, recs...)

	var rows, largest int
	if err := db.Raw(`SELECT count(*), coalesce(max(pg_column_size(state)), 0) FROM agent_detect_state WHERE workspace_id = ?`, w.g.ws).
		Row().Scan(&rows, &largest); err != nil {
		t.Fatal(err)
	}
	if rows == 0 || largest < 8000 || largest > 16384 {
		t.Fatalf("%d rows, the largest %d bytes: want a full window within 16384", rows, largest)
	}
}
