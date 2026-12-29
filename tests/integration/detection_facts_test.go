package integration

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/igagraph"
	"github.com/authsec-ai/authsec/models"
	"github.com/authsec-ai/authsec/services"
)

// AS-499: each rule says when it last ran, by the calls it reads, and when it
// last matched. A rule that is off has not run, whatever arrives.
func TestDetectionRulesSayWhenTheyLastRan(t *testing.T) {
	db := igaDB(t)
	r := c4Setup(t, db)
	a, b := c4NewWorld(t, db, "rule-runs-a"), c4NewWorld(t, db, "rule-runs-b")
	r.set(a.g.ws, c4LeakedUser, agentruntime.Subject{IdentityID: uuid.New(), ConnectorID: a.g.conn, Label: agentruntime.LabelAgent, Name: "leaked-ci"})
	api := p3NewOwnersAPI(t, db)
	tok := func(w *c4World) string {
		return api.token(w.g.ws, w.g.author, w.g.authorMember, "governance:read governance:enforce")
	}
	runs := func(w *c4World) map[string]any {
		t.Helper()
		code, body := c4Call(t, api, "/coverage/rules", tok(w))
		m, _ := dig(body, "runs").(map[string]any)
		if code != http.StatusOK || len(m) == 0 || num(body, "meta", "runs_kept_hours") != 192 {
			t.Fatalf("coverage/rules: %d %v", code, body)
		}
		return m
	}
	at := time.Now().UTC().Add(-10 * time.Minute)
	read := c4Rec("ev-run-"+uuid.NewString(), at, "secretsmanager.amazonaws.com", "GetSecretValue", c4Leaked(),
		map[string]any{"requestParameters": map[string]any{"secretId": "prod/db"}, "readOnly": true})
	if code, body := c4Post(t, c4Engine(db), a.secret, c4Envelope(read)); code >= 300 {
		t.Fatalf("ingest: %d %s", code, body)
	}

	got := runs(a)
	for rule, ran := range map[string]bool{"D1": true, "R-SECRET-SWEEP": true, "R-KEY-NEW-PLACE": true, "D7": false, "D5": false,
		"R-ANON-S3": false, "R-GUARDDUTY": false} {
		if have := digs(got, rule, "last_run_at") != ""; have != ran {
			t.Errorf("%s ran: %v, want %v (%v)", rule, have, ran, got[rule])
		}
	}
	if m := digs(got, "D1", "last_match_at"); m != at.Truncate(time.Second).Format(time.RFC3339) {
		t.Errorf("D1 last match %q, want the call's time %s", m, at)
	}
	if digs(got, "R-SECRET-SWEEP", "last_match_at") != "" {
		t.Errorf("a rule with no alert has a match: %v", got["R-SECRET-SWEEP"])
	}
	for rule, run := range runs(b) {
		if digs(run, "last_run_at") != "" || digs(run, "last_match_at") != "" {
			t.Errorf("another workspace's %s: %v", rule, run)
		}
	}
	// Off, it has no run; back on, none from before.
	version := func(no int, detections string) {
		p3exec(t, db, `UPDATE agent_detection_rule_version SET state = 'superseded', superseded_at = now() WHERE workspace_id = ? AND state = 'active'`, a.g.ws)
		p3exec(t, db, `INSERT INTO agent_detection_rule_version (workspace_id, version_no, detections, state, activated_at) VALUES (?, ?, ?::jsonb, 'active', now())`,
			a.g.ws, no, detections)
	}
	for no, detections := range []string{`{"D1": {"enabled": false}}`, `{"D1": {"enabled": true}}`} {
		version(no+1, detections)
		if now := runs(a); digs(now, "D1", "last_run_at") != "" || digs(now, "R-SECRET-SWEEP", "last_run_at") == "" {
			t.Errorf("%s: D1 %v, R-SECRET-SWEEP %v", detections, now["D1"], now["R-SECRET-SWEEP"])
		}
	}
}

// AS-503: a published indicator past its stated age no longer matches, and is
// listed as such; one within its age still does.
func TestPublishedIndicatorStopsAtItsAge(t *testing.T) {
	db := igaDB(t)
	r := c4Setup(t, db)
	a := c4NewWorld(t, db, "indicator-age")
	r.set(a.g.ws, c4LeakedUser, agentruntime.Subject{IdentityID: uuid.New(), ConnectorID: a.g.conn, Label: agentruntime.LabelAgent, Name: "leaked-ci"})
	const old, live = "203.0.113.201", "203.0.113.202"
	for ip, days := range map[string]int{old: 31, live: 29} {
		p3exec(t, db, `INSERT INTO agent_indicator_feed (kind, value, source, published_at, max_age_days)
			VALUES ('ip', ?, 'test', now() - make_interval(days => ?), 30)`, ip, days)
	}
	t.Cleanup(func() { db.Exec(`DELETE FROM agent_indicator_feed WHERE value IN (?, ?)`, old, live) })
	matched := func(ip string) int64 {
		t.Helper()
		rec := c4Rec("ev-ind-"+uuid.NewString(), time.Now().UTC().Add(-time.Minute), "ec2.amazonaws.com", "DescribeInstances", c4Leaked(),
			map[string]any{"sourceIPAddress": ip, "readOnly": true})
		if code, body := c4Post(t, c4Engine(db), a.secret, c4Envelope(rec)); code >= 300 {
			t.Fatalf("ingest: %d %s", code, body)
		}
		return int64(evCount(t, db, `SELECT count(*) FROM agent_alert WHERE workspace_id = ? AND detection = 'R-INDICATOR'`, a.g.ws))
	}
	if n := matched(old); n != 0 {
		t.Errorf("an indicator past its age raised %d alerts", n)
	}
	if n := matched(live); n != 1 {
		t.Errorf("an indicator within its age raised %d alerts, want 1", n)
	}
	rows, err := services.NewAgentIndicatorService(db).List(context.Background(), a.g.ws, false)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, i := range rows {
		seen[i.Value] = i.Live
	}
	if isLive, listed := seen[old]; !listed || isLive || !seen[live] {
		t.Errorf("listed as live: old %v (listed %v), current %v", isLive, listed, seen[live])
	}
}

// AS-501: when a scan no longer finds a role, AWS's own record of its deletion
// says when and by whom: the first one after a scan last found it. A refused
// deletion, one of an earlier role of that name, or another account's is not it.
func TestDeletedIdentitySaysWhenAWSRecordedIt(t *testing.T) {
	db := igaDB(t)
	c4Setup(t, db)
	a := c4NewWorld(t, db, "identity-deleted")
	now := time.Now().UTC().Truncate(time.Second)
	seen, gone := now.Add(-3*time.Hour), now.Add(-time.Hour)
	const role = "arn:aws:iam::" + c4Account + ":role/teams/payroll"
	src := services.AgentRuntimeGraphSource{}
	find := func(arn string) string {
		t.Helper()
		d, err := src.IdentityDeletion(db, a.g.ws, arn, seen, gone)
		if err != nil {
			t.Fatal(err)
		}
		if d == nil {
			return ""
		}
		if d.By != c4LeakedUser || d.EventID == "" || d.EvidenceID == uuid.Nil {
			t.Errorf("deletion %+v", d)
		}
		return d.At.Format(time.RFC3339)
	}
	del := func(at time.Time, name string, extra map[string]any) {
		t.Helper()
		e := map[string]any{"requestParameters": map[string]any{"roleName": name}, "readOnly": false}
		for k, v := range extra {
			e[k] = v
		}
		c4Poll(t, a.g.ws, a.g.conn, c4Rec("ev-del-"+uuid.NewString(), at, "iam.amazonaws.com", "DeleteRole", c4Leaked(), e))
	}
	del(seen.Add(-time.Hour), "payroll", nil)
	del(seen.Add(10*time.Minute), "payroll", map[string]any{"errorCode": "AccessDenied", "errorMessage": "no"})
	del(seen.Add(20*time.Minute), "payroll-2", nil)
	del(gone.Add(time.Minute), "payroll", nil)
	if at := find(role); at != "" {
		t.Fatalf("deleted at %s, but no record of its own deletion exists", at)
	}
	want := seen.Add(30 * time.Minute)
	del(seen.Add(50*time.Minute), "payroll", nil)
	del(want, "Payroll", nil) // IAM names differ by case only when they are the same
	if at := find(role); at != want.Format(time.RFC3339) {
		t.Errorf("deleted at %q, want %s", at, want)
	}
	if at := find("arn:aws:iam::222222222222:role/payroll"); at != "" {
		t.Errorf("another account's role: %s", at)
	}

	// The incident carries it beside the scan's time.
	alert := acAlert(t, db, a.g.ws, a.g.conn, uuid.New(), nil, "D1", "high", seen, seen)
	p3exec(t, db, `UPDATE agent_alert SET principal_arn = ?, principal_type = 'AssumedRole' WHERE id = ?`, role, alert)
	acCluster(t, db, a.g.ws, now)
	node := uuid.New()
	p3exec(t, db, `INSERT INTO iga_identity_accounts (id, workspace_id, account_kind, provider, source_key, continuity, immutable_key, display_name,
		provider_attrs, lifecycle, retired_reason, last_seen_at) VALUES (?, ?, 'iam_role', 'aws', ?, 'immutable', ?, 'payroll', '{}'::jsonb, 'retired', 'unsupported', ?)`,
		node, a.g.ws, igagraph.IdentityARNKey(role), "AROA"+uuid.NewString()[:8], seen)
	if err := db.Create(&models.IGALifecycleEvent{WorkspaceID: a.g.ws, Rev: 1, ScanRunID: a.g.run, OccurredAt: gone,
		Event: models.LifecycleRetired, Reason: models.RetiredUnsupported, IdentityAccountID: &node}).Error; err != nil {
		t.Fatal(err)
	}
	v, err := services.NewAgentCaseService(db).Get(context.Background(), a.g.ws, acCaseOf(t, db, a.g.ws, alert))
	if err != nil || len(v.Attribution.Identities) != 1 {
		t.Fatalf("case: %+v %v", v, err)
	}
	if i := v.Attribution.Identities[0]; i.RetiredAt == nil || !i.RetiredAt.Equal(gone) || i.Deletion == nil || !i.Deletion.At.Equal(want) {
		t.Errorf("identity %+v, deletion %+v", i, i.Deletion)
	}
}
