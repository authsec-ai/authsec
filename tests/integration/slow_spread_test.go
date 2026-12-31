package integration

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/services"
)

// R-SLOW-SPREAD over the evidence store: events go through the evidence sink,
// the daily analysis reads them back. One new service every other day raises
// one alert that cites them; a second run adds nothing.
func TestSlowSpreadAlerts(t *testing.T) {
	db := igaDB(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	agentruntime.SetResolver(services.NewAgentRuntimeResolver(db))
	sink, svc := services.NewAgentEvidenceSink(db), services.NewSlowSpreadService(db)
	ago := func(d int) time.Time { return now.Add(-time.Duration(d)*24*time.Hour - time.Hour) }
	readOnly := true
	n := 0
	call := func(w *liveWorld, source, name string, at time.Time) agentruntime.Event {
		n++
		e := w.event(fmt.Sprintf("sl-%03d-%s", n, uuid.NewString()[:8]), source+".amazonaws.com", name, at)
		e.ReadOnly = &readOnly
		return e
	}
	spread := []string{"ec2", "rds", "dynamodb", "lambda", "ecs", "redshift"}
	// world seeds a role, and fill its ordinary use on each of the last days before the window,
	// then the spread, each call passed through change (nil: as it is).
	delivery := agentruntime.DeliveryCloudTrailPoll
	fill := func(w *liveWorld, days int, change func(*agentruntime.Event)) []agentruntime.Event {
		t.Helper()
		var evs, slow []agentruntime.Event
		for d := 0; d < days; d++ {
			evs = append(evs, call(w, "s3", "ListBuckets", ago(14+days-d)))
		}
		for i, s := range spread {
			e := call(w, s, "DescribeThings", ago(12-2*i))
			if i%2 == 1 {
				e.ErrorCode, e.AuthorizationDenied = "AccessDenied", true
			}
			if change != nil {
				change(&e)
			}
			slow = append(slow, e)
		}
		ctx := agentruntime.WithDelivery(ctx, agentruntime.Delivery{Kind: delivery})
		if err := sink.Process(ctx, w.g.ws, w.g.conn, append(evs, slow...)); err != nil {
			t.Fatal(err)
		}
		return slow
	}
	world := func(name string, days int, change func(*agentruntime.Event)) (*liveWorld, []agentruntime.Event) {
		t.Helper()
		w := liveSeed(t, db, name)
		return w, fill(w, days, change)
	}
	type alert struct{ Severity, Title, Evidence, State string }
	alerts := func(w *liveWorld) (out []alert) {
		t.Helper()
		if err := db.Raw(`SELECT severity, title, evidence::text AS evidence, state FROM agent_alert
		                   WHERE workspace_id = ? AND detection = 'R-SLOW-SPREAD' ORDER BY created_at`, w.g.ws).Scan(&out).Error; err != nil {
			t.Fatal(err)
		}
		return out
	}
	run := func(w *liveWorld) int {
		t.Helper()
		got, err := svc.Run(ctx, w.g.ws)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}

	w, slow := world("sl-spread", 30, nil)
	if got := run(w); got != 1 {
		t.Fatalf("raised %d", got)
	}
	a := alerts(w)
	if len(a) != 1 || a[0].Severity != "medium" || !strings.Contains(a[0].Title, "the latest of 6 services it had not called in the 30 days before") {
		t.Fatalf("alerts %+v", a)
	}
	for _, e := range slow {
		if !strings.Contains(a[0].Evidence, e.EventID) {
			t.Errorf("%s (%s) is not cited: %s", e.EventID, e.EventSource, a[0].Evidence)
		}
	}
	t.Log(a[0].Title)
	if got := run(w); got != 0 || len(alerts(w)) != 1 {
		t.Errorf("a second run raised %d, %d alerts", got, len(alerts(w)))
	}
	// Resolved: the same services do not come back.
	arExec(t, db, `UPDATE agent_alert SET state = 'resolved' WHERE workspace_id = ?`, w.g.ws)
	if got := run(w); got != 0 {
		t.Errorf("raised %d again after it was resolved", got)
	}

	for name, change := range map[string]func(*agentruntime.Event){
		"aws-made": func(e *agentruntime.Event) { e.InvokedBy = "cloudformation.amazonaws.com" },
		"console":  func(e *agentruntime.Event) { e.FromConsole = true },
		"service":  func(e *agentruntime.Event) { e.EventType = "AwsServiceEvent" },
	} {
		w, _ := world("sl-"+name, 30, change)
		if got := run(w); got != 0 {
			t.Errorf("%s: raised %+v", name, alerts(w))
		}
	}
	// Roles that are not a program's own, known to the inventory and with a
	// history; the last shows that the name alone makes the difference.
	for arn, want := range map[string]int{
		"arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123456789abcdef": 0,
		"arn:aws:iam::111111111111:role/aws-service-role/ecs.amazonaws.com/AWSServiceRoleForECS":              0,
		"arn:aws:iam::111111111111:role/service/reserved-sso":                                                 1,
	} {
		n++
		w := liveSeed(t, db, fmt.Sprintf("sl-role-%d", n))
		w.roleARN = arn
		arExec(t, db, `UPDATE cloud_identity SET native_id = ? WHERE id = ?`, arn, w.role)
		fill(w, 30, nil)
		if got := run(w); got != want {
			t.Errorf("%s: raised %d, want %d", arn, got, want)
		}
	}
	// A scan's read of CloudTrail left out part of the 30 days: its events do
	// not show what the role called then. The stream's do.
	cut := func(w *liveWorld, from, covered time.Time) {
		arExec(t, db, `INSERT INTO cloud_trail_cursor (workspace_id, connector_id, region, stream, window_from, covered_from, read_to, partial)
		               VALUES (?, ?, 'us-east-1', 'general', ?, ?, ?, true)`, w.g.ws, w.g.conn, from, covered, now)
	}
	w, _ = world("sl-cut", 30, nil)
	cut(w, ago(80), ago(30))
	if got := run(w); got != 0 {
		t.Errorf("CloudTrail was not read to the end: %+v", alerts(w))
	}
	delivery = agentruntime.DeliveryAWSStream
	w, _ = world("sl-cut-stream", 30, nil)
	cut(w, ago(80), ago(30))
	if got := run(w); got != 1 {
		t.Errorf("CloudTrail was not read to the end, the stream sent everything: raised %d", got)
	}
	delivery = agentruntime.DeliveryCloudTrailPoll
	w, _ = world("sl-cut-before", 30, nil)
	cut(w, ago(80), ago(60))
	if got := run(w); got != 1 {
		t.Errorf("only what is older than the 44 days was not read: raised %d", got)
	}
	w, _ = world("sl-cut-after", 30, nil)
	cut(w, ago(2), ago(1))
	if got := run(w); got != 1 {
		t.Errorf("only part of the last days was not read: raised %d", got)
	}
	// The connection sent everything only from 20 days before the window on.
	if w, _ := world("sl-narrow", 20, nil); run(w) != 0 {
		t.Errorf("not every event reached AuthSec before the window: %+v", alerts(w))
	}
	// The same, with calls of its own from the start: the services are new, but
	// come from a region that sent nothing before the window.
	if w, _ := world("sl-region", 30, func(e *agentruntime.Event) { e.Region = "eu-west-1" }); run(w) != 0 {
		t.Errorf("a region added in the window: %+v", alerts(w))
	}
	// Only events of the stream's own selection before the window.
	w = liveSeed(t, db, "sl-selected")
	var evs []agentruntime.Event
	write := false
	for d := 0; d < 25; d++ {
		e := call(w, "iam", "CreateUser", ago(40-d))
		e.ReadOnly = &write
		evs = append(evs, e)
	}
	for i, s := range spread {
		evs = append(evs, call(w, s, "DescribeThings", ago(12-2*i)))
	}
	if err := sink.Process(ctx, w.g.ws, w.g.conn, evs); err != nil {
		t.Fatal(err)
	}
	if got := run(w); got != 0 {
		t.Errorf("the forwarding was turned on in the window: %+v", alerts(w))
	}
	// The forwarding stopped long before the window: what came after is not known.
	w = liveSeed(t, db, "sl-stopped")
	evs = nil
	for d := 0; d < 20; d++ {
		evs = append(evs, call(w, "s3", "ListBuckets", ago(44-d)))
	}
	for i, s := range spread {
		evs = append(evs, call(w, s, "DescribeThings", ago(12-2*i)))
	}
	if err := sink.Process(ctx, w.g.ws, w.g.conn, evs); err != nil {
		t.Fatal(err)
	}
	if got := run(w); got != 0 {
		t.Errorf("the forwarding stopped before the window: %+v", alerts(w))
	}
	// Ordinary events are deleted before the read's start.
	w, _ = world("sl-short", 30, nil)
	arExec(t, db, `INSERT INTO agent_evidence_retention (workspace_id, record_class, retention_days) VALUES (?, 'default', 30)`, w.g.ws)
	if got := run(w); got != 0 {
		t.Errorf("events kept for 30 days: %+v", alerts(w))
	}
	coverage := func(w *liveWorld) string {
		t.Helper()
		rules, err := services.RuleCoverageList(ctx, db, w.g.ws, now)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rules {
			if r.ID == "R-SLOW-SPREAD" {
				return r.State + ": " + r.Reason
			}
		}
		return "missing"
	}
	if got := coverage(w); got != "unavailable: Ordinary events are kept for 30 days; the rule reads the last 44." {
		t.Errorf("coverage with events kept for 30 days: %q", got)
	}
	arExec(t, db, `UPDATE agent_evidence_retention SET retention_days = 44 WHERE workspace_id = ?`, w.g.ws)
	if got := run(w); got != 1 {
		t.Errorf("events kept for 44 days: raised %d", got)
	}
	if got := coverage(w); got != "available: " {
		t.Errorf("coverage with events kept for 44 days: %q", got)
	}
	t.Setenv("AUTHSEC_DISABLE_HISTORY_ANALYSIS", "true")
	if got := coverage(w); !strings.HasPrefix(got, "unavailable: The daily analysis") {
		t.Errorf("coverage with the analysis switched off: %q", got)
	}
	t.Setenv("AUTHSEC_DISABLE_HISTORY_ANALYSIS", "")
	// Declared automation.
	w, slow = world("sl-declared", 30, nil)
	arExec(t, db, `INSERT INTO agent_automation_identity (workspace_id, kind, principal_pattern, d3_effect, reason, requested_by, approved_by)
	               VALUES (?, 'iac', ?, 'low', 'test', gen_random_uuid(), gen_random_uuid())`, w.g.ws, slow[0].SessionIssuerARN)
	if got := run(w); got != 0 {
		t.Errorf("declared automation: %+v", alerts(w))
	}
	// The rule switched off.
	w, _ = world("sl-off", 30, nil)
	arExec(t, db, `UPDATE agent_detection_rule_version SET state = 'superseded', superseded_at = now() WHERE workspace_id = ? AND state = 'active'`, w.g.ws)
	arExec(t, db, `INSERT INTO agent_detection_rule_version (workspace_id, version_no, detections, state, activated_at)
	               VALUES (?, 1000, '{"R-SLOW-SPREAD":{"enabled":false}}', 'active', now())`, w.g.ws)
	if got := run(w); got != 0 {
		t.Errorf("switched off: %+v", alerts(w))
	}
}
