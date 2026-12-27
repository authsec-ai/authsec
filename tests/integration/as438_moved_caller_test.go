package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/awsranges"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	"github.com/authsec-ai/authsec/services"
)

// AS-438: a function gets another address from AWS on most runs. Its model
// calls stay on one alert, which keeps every address, and one case. Whatever
// else is new about a call opens its own alert.
func TestAS438ACallerThatOnlyMovedInsideAWSKeepsOneAlert(t *testing.T) {
	db := igaDB(t)
	w := &wgWorld{g: p3NewGov(t, db, "as438-moved")}
	wgSetup(t, db)
	ranges, err := awsranges.Parse([]byte(`{"prefixes":[{"ip_prefix":"203.0.113.0/25","region":"us-east-1"},
		{"ip_prefix":"203.0.113.128/25","region":"eu-west-1"}]}`), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	awsranges.Install(ranges)
	t.Cleanup(func() { awsranges.Install(nil) })

	// A role two functions share, watched for days and known to call models.
	arn, rid := w.wgRole(t, "shared-agents-role", "fn-alpha", "fn-beta")
	var role struct{ ID uuid.UUID }
	if err := db.Raw(`SELECT id FROM cloud_identity WHERE workspace_id = ? AND native_id = ?`, w.g.ws, arn).Scan(&role).Error; err != nil {
		t.Fatal(err)
	}
	identity := role.ID
	now := time.Now().UTC().Truncate(time.Second)
	used, _ := json.Marshal(agentruntime.ModelCallUsage{Calls: 5, FirstCallAt: &now, LastCallAt: &now})
	arExec(t, db, `INSERT INTO cloud_usage (workspace_id, connector_id, identity_id, service, source, attrs, last_used_at)
		VALUES (?, ?, ?, ?, ?, ?::jsonb, now())`, w.g.ws, w.g.conn, identity, agentruntime.UsageService, agentruntime.UsageSource, string(used))
	for _, known := range [][2]string{{detect.KindObserved, ""}, {detect.KindModel, "nova"}, {detect.KindRegion, "us-east-1"}} {
		arExec(t, db, `INSERT INTO agent_alert_baseline (workspace_id, identity_id, kind, key, first_seen, last_seen, count)
			VALUES (?, ?, ?, ?, ?, ?, 1)`, w.g.ws, identity, known[0], known[1], now.Add(-96*time.Hour), now.Add(-96*time.Hour))
	}
	runs := 0
	call := func(session, ip, client string) {
		t.Helper()
		runs++
		e := wgRun(fmt.Sprintf("as438-%d", runs), arn, rid, session, fmt.Sprintf("ASIAMOVED%011d", runs), "", now.Add(time.Duration(runs-60)*time.Minute))
		e.EventSource, e.EventName, e.SourceIP, e.UserAgent = agentruntime.SourceBedrock, "Converse", ip, client
		e.RequestFacts = map[string]string{agentruntime.FactModelID: "nova"}
		wgDispatch(t, w.g, e)
	}
	type row struct {
		ID         uuid.UUID
		EventCount int
		SourceIPs  pq.StringArray `gorm:"column:source_ips;type:text[]"`
	}
	alerts := func(want int) []row {
		t.Helper()
		var rows []row
		if err := db.Raw(`SELECT id, event_count, source_ips FROM agent_alert WHERE workspace_id = ? AND detection = 'D8'
			ORDER BY first_seen`, w.g.ws).Scan(&rows).Error; err != nil {
			t.Fatal(err)
		}
		if len(rows) != want {
			t.Fatalf("%d D8 alerts after %d calls, want %d: %+v", len(rows), runs, want, rows)
		}
		return rows
	}

	// Another host's kernel, and botocore's features in another order (AS-448).
	for i, ua := range []string{"os/linux#5.10.1 exec-env/AWS_Lambda_python3.12 m/Z,D,b", "os/linux#5.10.2 exec-env/AWS_Lambda_python3.12 m/D,b,Z",
		"os/linux#5.10.2 exec-env/AWS_Lambda_python3.12 m/b,Z,D"} {
		call("fn-alpha", fmt.Sprintf("203.0.113.%d", 10+i), "Boto3/1.34 "+ua)
	}
	first := alerts(1)[0]
	if first.EventCount != 3 || len(first.SourceIPs) != 3 {
		t.Fatalf("one function's alert %+v, want 3 calls and their 3 addresses", first)
	}
	if n := wgCases(t, db, w.g.ws); n != 1 {
		t.Fatalf("%d cases, want 1", n)
	}
	v, err := services.NewAgentAlertService(db).Get(context.Background(), w.g.ws, first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if v.GroupedBy != "" || v.RecurrenceCount != 0 {
		t.Errorf("grouped_by %q, recurrence_count %d: the role is shared, so no workload is named", v.GroupedBy, v.RecurrenceCount)
	}

	const lambda = "Boto3/1.34 os/linux#5.10.2 exec-env/AWS_Lambda_python3.12 m/D,Z,b"
	call("fn-beta", "203.0.113.20", lambda) // another function's session
	alerts(2)
	call("fn-alpha", "203.0.113.21", "aws-cli/2.17") // another client with the same session name
	alerts(3)
	call("fn-alpha", "203.0.113.200", lambda) // another AWS region
	alerts(4)
	call("fn-alpha", "198.51.100.7", lambda) // outside AWS
	alerts(5)
	call("fn-alpha", "203.0.113.21", "Boto3/1.34 os/linux#5.10.2 exec-env/AWS_Lambda_python3.12 m/D,Z") // other features
	alerts(6)

	// Resolved, the next address opens a new alert.
	if _, err := services.NewAgentAlertService(db).Resolve(context.Background(), w.g.ws, first.ID, w.g.author, "benign", "scheduled job"); err != nil {
		t.Fatal(err)
	}
	call("fn-alpha", "203.0.113.22", lambda)
	alerts(7)
}
