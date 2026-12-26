package integration

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/services"
)

// A role's model calls through the real scan, database and detail read: each
// outcome is counted once and apart; a count an older release stored too high
// is served corrected and reported, never changed, by the dry-run report; a
// second workspace sees none of it.
func TestRoleUsageIsCountedOnceAndServedByOutcome(t *testing.T) {
	db := igaDB(t)
	ctx := context.Background()
	a := newP1aEnv(t, db, "usage-integrity-a")
	b := newP1aEnv(t, db, "usage-integrity-b")
	now := time.Now().UTC().Truncate(time.Second)
	at := now.AddDate(0, 0, -3)
	call := func(id string, at time.Time, code string) cttypes.Event {
		extra := map[string]any{"requestParameters": map[string]any{"modelId": "example.model"}}
		if code != "" {
			extra["errorCode"] = code
		}
		return p1aEvent(t, id, agentruntime.SourceBedrock, "Converse", "AwsApiCall", "AROAEXAMPLEAGENT", at, extra)
	}
	trail := &p1aTrail{events: []cttypes.Event{call("u-ok", at, ""), call("u-t1", at, "ThrottlingException"),
		call("u-t2", at.Add(time.Minute), "ThrottlingException"), call("u-bad", at, "ValidationException"),
		call("u-no", at, "AccessDeniedException")}}
	a.scan(t, db, trail, now)
	// The next read overlaps the first and adds one call.
	trail.events = append(trail.events, call("u-ok2", now.Add(-10*time.Minute), ""))
	a.scan(t, db, trail, now.Add(time.Hour))

	_, role := p1aUsage(t, db, a.ws)
	workload := func(ws uuid.UUID) uuid.UUID {
		t.Helper()
		var ids []uuid.UUID
		if err := db.Raw(`SELECT w.id FROM cloud_workload w JOIN cloud_identity i ON i.workspace_id = w.workspace_id AND i.id = w.identity_id
		                   WHERE w.workspace_id = ? AND i.native_id = ? ORDER BY w.id`, ws, agentRoleARN).Scan(&ids).Error; err != nil || len(ids) == 0 {
			t.Fatalf("no workload runs as the role: %v", err)
		}
		return ids[0]
	}
	// The trust policy: one AWS service and two principals.
	for _, e := range [][2]string{{"cloud_service", "ecs-tasks.amazonaws.com"}, {"identity", agentRoleARN + "-caller"}, {"external_account", "444455556666"}} {
		if err := db.Exec(`INSERT INTO cloud_assume_edge (workspace_id, connector_id, identity_id, subject_kind, subject, mechanism)
		                   VALUES (?, ?, ?, ?, ?, 'sts_trust')`, a.ws, a.conn, role, e[0], e[1]).Error; err != nil {
			t.Fatal(err)
		}
	}
	svc := services.NewAgentIdentityService(db)
	detail := func() *services.AWSAgentView {
		t.Helper()
		v, err := svc.GetAWSAgent(ctx, a.ws, workload(a.ws))
		if err != nil || v.Config == nil || v.Config.Usage == nil || v.Config.Usage.Window == nil || v.Attribution == nil {
			t.Fatalf("detail %+v: %v", v, err)
		}
		return v
	}
	outcomes := func(name string, o services.AWSAgentOutcomes) {
		t.Helper()
		if o.Attempts != 6 || o.Successful != 2 || o.Denied != 1 || !o.SplitKnown || o.Throttled == nil || *o.Throttled != 2 ||
			o.OtherErrors == nil || *o.OtherErrors != 1 {
			raw, _ := json.Marshal(o)
			t.Fatalf("%s: %s; want 6 attempts: 2 successful, 2 throttled, 1 other error, 1 denied", name, raw)
		}
	}
	v := detail()
	outcomes("all", v.Config.Usage.AWSAgentOutcomes)
	outcomes("window", v.Config.Usage.Window.AWSAgentOutcomes)
	if w := v.Config.Usage.Window; w.CountState != "as_recorded" || w.StoredAttempts != 6 || w.TimeZone != "UTC" {
		t.Fatalf("window %+v", w)
	}
	who := v.Attribution
	if who.Actor != "role" || who.ActorARN != agentRoleARN || who.CandidateWorkloads != 2 || who.TrustedServices != 1 || who.TrustedOthers != 2 ||
		who.ProvenRuns == nil || *who.ProvenRuns != 0 || who.ProvenRunsReason == nil || *who.ProvenRunsReason != services.AttributionNoExecutionID {
		t.Fatalf("attribution %+v", who)
	}

	// Nothing differs, so nothing is reported.
	report := func(ws uuid.UUID) services.UsageDayReport {
		t.Helper()
		rs, err := services.ModelUsageDayReports(ctx, db, &ws, 100, now)
		if err != nil || len(rs) > 1 {
			t.Fatalf("report %+v: %v", rs, err)
		}
		if len(rs) == 0 {
			return services.UsageDayReport{}
		}
		return rs[0]
	}
	if r := report(a.ws); r.Checked != 1 || len(r.Differences) != 0 {
		t.Fatalf("report %+v; want one identity, no difference", r)
	}

	// What an older release stored: the first read's five records twice on the
	// first call's day, and no split of the errors.
	day := at.Format("2006-01-02")
	if err := db.Exec(`UPDATE cloud_usage SET attrs = jsonb_set(attrs - 'throttled' - 'errors_unsplit', ARRAY['days', ?],
	        '{"calls": 2, "errors": 6, "denied": 2, "models": {"example.model": 2}}'::jsonb)
	      WHERE workspace_id = ? AND identity_id = ? AND source = 'cloudtrail'`, day, a.ws, role).Error; err != nil {
		t.Fatal(err)
	}
	stored := func() (raw string) {
		t.Helper()
		if err := db.Raw(`SELECT attrs::text FROM cloud_usage WHERE workspace_id = ? AND identity_id = ? AND source = 'cloudtrail'`, a.ws, role).
			Row().Scan(&raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	before := stored()
	u := detail().Config.Usage
	if u.Attempts != 6 || u.SplitKnown || u.Throttled != nil || u.ErrorsUnsplit != 3 {
		t.Fatalf("old record: %+v; want 6 attempts and 3 errors that can't be divided", u.AWSAgentOutcomes)
	}
	if w := u.Window; w.Attempts != 6 || w.CountState != "corrected" || w.StoredAttempts != 11 {
		t.Fatalf("old record's window %+v; want 6 attempts, corrected from 11", w)
	}
	r := report(a.ws)
	if len(r.Differences) != 1 {
		t.Fatalf("report %+v; want one difference", r)
	}
	d := r.Differences[0]
	if d.IdentityID != role || d.Cause != services.UsageCauseFirstBatchTwice || d.StoredDays.Attempts != 11 || d.RecordedTotal.Attempts != 6 ||
		d.Proposed == nil || d.Proposed.Day != day || d.Proposed.To.Calls != 1 || d.Proposed.To.Errors != 3 || d.Proposed.To.Denied != 1 {
		t.Fatalf("difference %+v; want the first day back to 1 call, 3 errors and 1 denial", d)
	}
	if after := stored(); after != before {
		t.Fatalf("the dry run changed the record:\n%s\n%s", before, after)
	}

	// Another workspace, same role ARN: none of it.
	if r := report(b.ws); r.Checked != 0 {
		t.Fatalf("B's report read A's row: %+v", r)
	}
	if _, err := svc.GetAWSAgent(ctx, b.ws, workload(a.ws)); err == nil {
		t.Fatal("B can open A's agent")
	}
}
