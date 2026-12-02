package integration

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// SecOps N1 (PR #114 review §2 "Detection"), through the REAL ingest paths
// (the event-stream endpoint and the CloudTrail poll parser, as c4_detect):
//   - arrival order: the stream delivers four refused services, then the
//     poll delivers the fifth, which happened EARLIER: R-REFUSED-SWEEP fires;
//   - evidence cited: the sweep's alert cites all five refusals, the
//     write-delete alert cites its PutObject and its DeleteObject (the
//     delete arriving first), each a stored evidence record.

type n1Ref struct {
	EventID string `json:"event_id"`
	Name    string `json:"name"`
	Result  string `json:"result"`
}

func n1Refs(t *testing.T, raw string) []n1Ref {
	t.Helper()
	var refs []n1Ref
	if err := json.Unmarshal([]byte(raw), &refs); err != nil {
		t.Fatalf("evidence %s: %v", raw, err)
	}
	return refs
}

func TestN1LateArrivalSweepAndCitedEvidence(t *testing.T) {
	db := igaDB(t)
	c4Setup(t, db)
	a := c4NewWorld(t, db, "n1-late-a")
	b := c4NewWorld(t, db, "n1-late-b")
	eng := c4Engine(db)
	base := time.Now().UTC().Add(-30 * time.Minute).Truncate(time.Second)
	deny := map[string]any{"errorCode": "AccessDenied", "errorMessage": "User is not authorized"}
	var sweep []map[string]any
	for i, c := range [][2]string{{"s3", "ListBuckets"}, {"secretsmanager", "ListSecrets"}, {"ssm", "DescribeParameters"},
		{"sns", "ListTopics"}, {"logs", "DescribeLogGroups"}} {
		sweep = append(sweep, c4Rec(fmt.Sprintf("n1-sweep-%d-%s", i, uuid.NewString()[:8]), base.Add(time.Duration(i)*40*time.Second),
			c[0]+".amazonaws.com", c[1], c4Leaked(), deny))
	}
	// The stream delivers the four later refusals: four services, quiet.
	var envs []map[string]any
	for _, r := range sweep[1:] {
		envs = append(envs, c4Envelope(r))
	}
	if code, body := c4Post(t, eng, a.secret, envs...); code != http.StatusAccepted {
		t.Fatalf("stream ingest: %d %s", code, body)
	}
	if al, ok := c4Alerts(t, db, a.g.ws)["R-REFUSED-SWEEP"]; ok {
		t.Fatalf("R-REFUSED-SWEEP on four services: %+v", al)
	}
	// The poll delivers the earliest refusal: the sweep is complete.
	c4Poll(t, a.g.ws, a.g.conn, sweep[0])
	alerts := c4Alerts(t, db, a.g.ws)
	sw, ok := alerts["R-REFUSED-SWEEP"]
	if !ok {
		t.Fatalf("the late, earlier refusal did not complete R-REFUSED-SWEEP; alerts %v", c4KeysOf(alerts))
	}
	if !strings.Contains(sw.Title, "attempted and refused") || sw.EvidenceResult != "attempted" {
		t.Errorf("sweep title %q result %q", sw.Title, sw.EvidenceResult)
	}
	var want, got []string
	for _, r := range sweep {
		want = append(want, r["eventID"].(string))
	}
	for _, r := range n1Refs(t, sw.Evidence) {
		got = append(got, r.EventID)
		if r.Name == "" || r.Result != "attempted" {
			t.Errorf("sweep cites %+v without its call", r)
		}
		if n := evCount(t, db, `SELECT count(*) FROM agent_evidence_event WHERE workspace_id = ? AND provider = 'aws' AND event_id = ?`,
			a.g.ws, r.EventID); n != 1 {
			t.Errorf("sweep cites %s, which resolves to %d evidence rows", r.EventID, n)
		}
	}
	sort.Strings(want)
	sort.Strings(got)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("sweep cites %v, want all five refusals %v", got, want)
	}

	// Write-delete: the DeleteObject arrives first (stream), its earlier
	// PutObject later (poll).
	obj := map[string]any{"bucketName": "acme-backups", "key": "probe/n1.txt"}
	put := c4Rec("n1-put-"+uuid.NewString()[:8], base.Add(5*time.Minute), "s3.amazonaws.com", "PutObject", c4Leaked(),
		map[string]any{"requestParameters": obj, "eventCategory": "Data"})
	del := c4Rec("n1-del-"+uuid.NewString()[:8], base.Add(6*time.Minute), "s3.amazonaws.com", "DeleteObject", c4Leaked(),
		map[string]any{"requestParameters": obj, "eventCategory": "Data"})
	if code, body := c4Post(t, eng, a.secret, c4Envelope(del)); code != http.StatusAccepted {
		t.Fatalf("stream ingest: %d %s", code, body)
	}
	c4Poll(t, a.g.ws, a.g.conn, put)
	wd, ok := c4Alerts(t, db, a.g.ws)["R-WRITE-DELETE"]
	if !ok {
		t.Fatal("R-WRITE-DELETE not raised when the PutObject arrived after the DeleteObject")
	}
	names := map[string]string{}
	for _, r := range n1Refs(t, wd.Evidence) {
		names[r.EventID] = r.Name
	}
	if names[put["eventID"].(string)] != "PutObject" || names[del["eventID"].(string)] != "DeleteObject" {
		t.Errorf("write-delete cites %v, want its PutObject and DeleteObject", names)
	}
	// Workspace B saw nothing.
	if n := evCount(t, db, `SELECT count(*) FROM agent_alert WHERE workspace_id = ?`, b.g.ws); n != 0 {
		t.Errorf("workspace B alerts: %d", n)
	}
}
