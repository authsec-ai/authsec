package integration

// SecOps A2 (SPEC-authsec-iga-backend.md §7.4 Report, §8 "Source coverage")
// against a real database, through the production route chain:
//   - GET /coverage/sources: per connection, region and source the state and
//     the measured skew, from CloudTrail and GuardDuty events sent through
//     the real stream endpoint (never inserted rows); turning the stream off
//     makes the stream and GuardDuty silent and their rules unavailable;
//   - GET /overview: every part counted for its own workspace only;
//   - /capabilities: every batch-3 block present and in the contract;
//   - a second workspace reads nothing of the first's.
//
// Needs IGA_TEST_DSN (skipped otherwise).

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/services"
)

/* ------------------------------ contract shapes ----------------------------- */

var contractA2Skew = contractNullable(contractObj(
	contractReq("p50", contractInt), contractReq("p95", contractInt),
	contractReq("samples", contractInt), contractReq("window_hours", contractInt),
))

// One source's state on Coverage (DECISION A2-1).
var contractA2CoverageSource = contractObj(
	contractReq("source", contractEnum("aws_stream", "cloudtrail_poll", "aws_guardduty")),
	contractReq("state", contractEnum("receiving", "silent", "never_seen")),
	contractReq("last_received_at", contractNullable(contractTime)),
	contractReq("last_event_at", contractNullable(contractTime)),
	contractReq("silent_since", contractNullable(contractTime)),
	contractReq("silent_after_minutes", contractInt),
	contractReq("skew_ms", contractA2Skew),
)

// GET /coverage/sources: W1's heartbeat list (data, unchanged), the AWS
// sources per connection and region, and every rule's state.
var contractA2CoverageSources = contractObj(
	contractReq("data", contractArr(contractSourceHeartbeat)),
	contractReq("aws", contractObj(
		contractReq("available", contractBool), contractReq("reason", contractNullable(contractNonEmpty)),
		contractReq("connectors", contractArr(contractObj(
			contractReq("connector_id", contractNonEmpty), contractReq("account_id", contractAccountID),
			contractReq("status", contractNonEmpty),
			contractReq("stream", contractEnum("not_configured", "active", "revoked")),
			contractReq("step", contractEnum("pending", "partial", "complete")),
			contractReq("trail", contractEnum("stream", "poll", "none")),
			contractReq("sources", contractArrMin(3, contractA2CoverageSource)),
			contractReq("expected_regions", contractArr(contractNonEmpty)),
			contractReq("regions", contractArr(contractObj(
				contractReq("region", contractNonEmpty), contractReq("expected", contractBool),
				contractReq("sources", contractArrMin(3, contractA2CoverageSource)),
			))),
			// What the scheduled poll left out (AS-401): null before
			// migration 535, an object (zeros included) after it.
			contractReq("excluded_own_eventbridge_invocations", contractNullable(contractObj(
				contractReq("reason", contractEnum("own_eventbridge_invocation")),
				contractReq("total_count", contractInt),
				contractReq("last_excluded_at", contractNullable(contractTime)),
				contractReq("last_event_at", contractNullable(contractTime)),
				contractReq("regions", contractArr(contractObj(
					contractReq("region", contractNonEmpty), contractReq("total_count", contractInt),
					contractReq("last_run_seen", contractInt), contractReq("last_run_at", contractTime),
					contractReq("last_excluded_at", contractNullable(contractTime)),
					contractReq("last_event_at", contractNullable(contractTime)),
				))),
			))),
		))),
		contractReq("truncated", contractBool), contractReq("note", contractNonEmpty),
	)),
	contractReq("rules", contractObj(
		contractReq("available", contractBool), contractReq("reason", contractNullable(contractNonEmpty)),
		contractReq("rules", contractArr(contractRuleCoverage)),
	)),
)

// An overview part: available with its fields, or exactly {available:
// false, reason, code} (DECISION A2-4).
func contractA2Part(fields ...contractField) contractShape {
	up := contractObj(append([]contractField{contractReq("available", contractConst(true)), contractReq("reason", contractNull),
		contractReq("code", contractNull)}, fields...)...)
	down := contractObj(contractReq("available", contractConst(false)), contractReq("reason", contractNonEmpty),
		contractReq("code", contractNonEmpty))
	return contractFunc(func(path string, v any, errs *[]string) {
		if m, ok := v.(map[string]any); ok && m["available"] == false {
			down.check(path, v, errs)
			return
		}
		up.check(path, v, errs)
	})
}

var contractA2Counts = contractMap(contractInt)

// GET /overview.
var contractA2Overview = contractObj(contractReq("data", contractObj(
	contractReq("generated_at", contractTime),
	contractReq("cases", contractA2Part(
		contractReq("open", contractInt), contractReq("by_severity", contractA2Counts),
		contractReq("by_confidence", contractA2Counts), contractReq("matrix", contractMap(contractA2Counts)),
		contractReq("unassigned", contractInt), contractReq("truncated", contractBool),
		contractReq("by_assignee", contractArr(contractObj(
			contractReq("user_id", contractNullable(contractNonEmpty)), contractReq("open", contractInt),
			contractReq("high", contractInt), contractReq("oldest_opened_at", contractTime),
		))),
	)),
	contractReq("stops", contractA2Part(
		contractReq("inconclusive", contractInt), contractReq("by_proof_state", contractA2Counts),
		contractReq("items", contractArr(contractObj(
			contractReq("id", contractNonEmpty), contractReq("level", contractNonEmpty), contractReq("state", contractNonEmpty),
			contractReq("proof_state", contractEnum("unproven", "cannot_verify")), contractReq("identity_id", contractNonEmpty),
			contractReq("identity_arn", contractStr), contractReq("target", contractStr), contractReq("created_at", contractTime),
		))),
	)),
	contractReq("approvals", contractA2Part(
		contractReq("pending", contractInt), contractReq("by_kind", contractA2Counts),
		contractReq("oldest_requested_at", contractNullable(contractTime)), contractReq("overdue_reviews", contractInt),
		contractReq("for_you", contractNullable(contractObj(contractReq("decide", contractInt), contractReq("reviews_overdue", contractInt),
			contractReq("yours", contractInt), contractReq("others", contractInt), contractReq("no_approver", contractInt)))),
		contractReq("route", contractConst("/api/iga/v1/approvals")),
	)),
	contractReq("exposures", contractA2Part(
		contractReq("new", contractInt), contractReq("new_since", contractTime), contractReq("new_by_severity", contractA2Counts),
		contractReq("open", contractInt), contractReq("open_by_severity", contractA2Counts),
	)),
	contractReq("sources", contractA2Part(
		contractReq("silent", contractInt), contractReq("silent_guardduty", contractInt), contractReq("by_state", contractA2Counts),
		contractReq("items", contractArr(contractObj(
			contractReq("source", contractNonEmpty), contractReq("connector_id", contractNullable(contractNonEmpty)),
			contractReq("account_id", contractStr), contractReq("source_ref", contractNonEmpty),
			contractReq("silent_since", contractNullable(contractTime)),
		))),
		contractReq("truncated", contractBool), contractReq("route", contractConst("/api/iga/v1/coverage/sources")),
	)),
	contractReq("rules", contractA2Part(
		contractReq("unavailable", contractInt), contractReq("degraded", contractInt), contractReq("by_state", contractA2Counts),
		contractReq("items", contractArr(contractObj(
			contractReq("id", contractNonEmpty), contractReq("name", contractNonEmpty),
			contractReq("state", contractEnum("degraded", "unavailable")), contractReq("reason", contractNonEmpty),
		))),
		contractReq("route", contractConst("/api/iga/v1/coverage/sources")),
	)),
)))

/* --------------------------------- helpers --------------------------------- */

// a2Find is the element of the list at path whose key equals val.
func a2Find(list any, key, val string) map[string]any {
	l, _ := list.([]any)
	for _, x := range l {
		if m, ok := x.(map[string]any); ok && m[key] == val {
			return m
		}
	}
	return nil
}

// a2Source is a connection's (or region's) source of that name.
func a2Source(holder map[string]any, source string) map[string]any {
	if holder == nil {
		return nil
	}
	return a2Find(holder["sources"], "source", source)
}

func a2RuleStates(body map[string]any) map[string]string {
	out := map[string]string{}
	rules, _ := dig(body, "rules", "rules").([]any)
	for _, r := range rules {
		m := r.(map[string]any)
		out[m["id"].(string)] = m["state"].(string)
	}
	return out
}

func a2JSON(v any) string {
	raw, _ := json.Marshal(v)
	return string(raw)
}

/* ---------------------------------- tests ---------------------------------- */

// §8 "Source coverage": each region shows receiving or silent correctly;
// turning a source off makes it silent and its rules unavailable; the
// measured skew is recorded. All through the real stream endpoint.
func TestA2CoverageSourcesThroughIngestAndStreamOff(t *testing.T) {
	db := igaDB(t)
	c4Setup(t, db)
	if ok, reason := services.AWSConnectStatus(db); !ok {
		t.Skipf("connect schema not present: %s", reason)
	}
	t.Cleanup(services.ResetRuleCoverageCache)
	a := c4NewWorld(t, db, "a2-cov-a")
	b := c4NewWorld(t, db, "a2-cov-b")
	eng := c4Engine(db)
	api := p3NewOwnersAPI(t, db)
	tokA := api.token(a.g.ws, a.g.author, a.g.authorMember, "governance:read")
	tokB := api.token(b.g.ws, b.g.author, b.g.authorMember, "governance:read")
	now := time.Now().UTC().Truncate(time.Second)

	// Before anything arrives: the stream is on and never delivered, so no
	// connection's CloudTrail reaches the rules.
	code, body := c4Call(t, api, "/coverage/sources", tokA)
	if code != http.StatusOK {
		t.Fatalf("coverage/sources: %d %v", code, body)
	}
	contractCheck(t, "coverage/sources (empty)", body, contractA2CoverageSources)
	conn := a2Find(dig(body, "aws", "connectors"), "connector_id", a.g.conn.String())
	if conn == nil || conn["stream"] != "active" || conn["trail"] != "none" || a2Source(conn, "aws_stream")["state"] != "never_seen" {
		t.Fatalf("A before delivery: %s", a2JSON(conn))
	}
	if st := a2RuleStates(body); st["D3"] != "unavailable" || st["R-GUARDDUTY"] != "unavailable" {
		t.Fatalf("rules before delivery: %v", st)
	}

	// A CloudTrail call and a GuardDuty finding through the stream. The call
	// is a read the stream's selection does not forward, so the stack
	// forwards every management event (DECISION N2-2) and the rules reading
	// calls outside the selection are available.
	if code, out := c4Post(t, eng, a.secret, c4Envelope(c4Rec("a2-ct-"+uuid.NewString()[:8], now.Add(-2*time.Minute),
		"s3.amazonaws.com", "ListBuckets", c4Leaked(), map[string]any{"readOnly": true}))); code != http.StatusAccepted {
		t.Fatalf("CloudTrail event: %d %s", code, out)
	}
	if code, out := c4Post(t, eng, a.secret, c4GuardDuty("a2-gd-"+uuid.NewString()[:8], c4Account, c4LeakedKey, now.Add(-time.Minute), 5)); code != http.StatusAccepted {
		t.Fatalf("GuardDuty finding: %d %s", code, out)
	}

	code, body = c4Call(t, api, "/coverage/sources", tokA)
	if code != http.StatusOK {
		t.Fatalf("coverage/sources: %d %v", code, body)
	}
	contractCheck(t, "coverage/sources", body, contractA2CoverageSources)
	conn = a2Find(dig(body, "aws", "connectors"), "connector_id", a.g.conn.String())
	if conn == nil || conn["trail"] != "stream" {
		t.Fatalf("A after delivery: %s", a2JSON(conn))
	}
	stream, gd := a2Source(conn, "aws_stream"), a2Source(conn, "aws_guardduty")
	if stream["state"] != "receiving" || gd["state"] != "receiving" || a2Source(conn, "cloudtrail_poll")["state"] != "never_seen" {
		t.Fatalf("A's sources: %s", a2JSON(conn["sources"]))
	}
	use1 := a2Find(conn["regions"], "region", "us-east-1")
	if use1 == nil || use1["expected"] != true || a2Source(use1, "aws_stream")["state"] != "receiving" ||
		a2Source(use1, "aws_guardduty")["state"] != "receiving" {
		t.Fatalf("us-east-1: %s", a2JSON(use1))
	}
	// Measured skew: event time to receipt, about two minutes.
	skew, _ := a2Source(use1, "aws_stream")["skew_ms"].(map[string]any)
	if skew == nil || num(skew, "samples") < 1 || num(skew, "p50") < 60_000 || num(skew, "p95") < num(skew, "p50") {
		t.Fatalf("us-east-1 stream skew: %s", a2JSON(skew))
	}
	if s, _ := stream["skew_ms"].(map[string]any); s == nil || num(s, "samples") < 1 {
		t.Errorf("connection-level stream skew: %s", a2JSON(stream["skew_ms"]))
	}
	if st := a2RuleStates(body); st["D3"] != "available" || st["R-GUARDDUTY"] != "available" {
		t.Fatalf("rules after delivery: %v", st)
	}

	// B reads only its own connection, which never delivered.
	code, bodyB := c4Call(t, api, "/coverage/sources", tokB)
	if code != http.StatusOK {
		t.Fatalf("B coverage/sources: %d %v", code, bodyB)
	}
	conns, _ := dig(bodyB, "aws", "connectors").([]any)
	if len(conns) != 1 || digs(conns[0], "connector_id") != b.g.conn.String() || strings.Contains(a2JSON(bodyB), a.g.conn.String()) {
		t.Fatalf("B's coverage shows another workspace's: %s", a2JSON(dig(bodyB, "aws")))
	}
	if st := a2RuleStates(bodyB); st["D3"] != "unavailable" || st["R-GUARDDUTY"] != "unavailable" {
		t.Errorf("B's rules follow A's delivery: %v", st)
	}

	// Turn the stream off (DELETE .../event-stream's service call).
	if _, _, err := services.NewAgentRuntimeIngestService(db).Revoke(context.Background(), a.g.ws, a.g.conn); err != nil {
		t.Fatal(err)
	}
	if code, _ := c4Post(t, eng, a.secret, c4Envelope(c4Rec("a2-late-"+uuid.NewString()[:8], now, "s3.amazonaws.com",
		"ListBuckets", c4Leaked(), nil))); code == http.StatusAccepted {
		t.Fatal("a revoked stream still accepts events")
	}
	code, body = c4Call(t, api, "/coverage/sources", tokA)
	if code != http.StatusOK {
		t.Fatalf("coverage/sources after off: %d %v", code, body)
	}
	contractCheck(t, "coverage/sources (off)", body, contractA2CoverageSources)
	conn = a2Find(dig(body, "aws", "connectors"), "connector_id", a.g.conn.String())
	stream, gd = a2Source(conn, "aws_stream"), a2Source(conn, "aws_guardduty")
	if conn["stream"] != "revoked" || conn["trail"] != "none" || stream["state"] != "silent" || stream["silent_since"] == nil ||
		gd["state"] != "silent" || gd["silent_since"] == nil {
		t.Fatalf("A after the stream is off: %s", a2JSON(conn))
	}
	use1 = a2Find(conn["regions"], "region", "us-east-1")
	if a2Source(use1, "aws_stream")["state"] != "silent" || a2Source(use1, "aws_guardduty")["state"] != "silent" ||
		a2Source(use1, "aws_stream")["silent_since"] == nil {
		t.Fatalf("us-east-1 after off: %s", a2JSON(use1))
	}
	st := a2RuleStates(body)
	if st["D3"] != "unavailable" || st["R-GUARDDUTY"] != "unavailable" || st["R-RHYTHM"] != "unavailable" {
		t.Fatalf("rules after the stream is off: %v", st)
	}
	if r := a2Find(dig(body, "rules", "rules"), "id", "D3"); r == nil || !strings.Contains(r["reason"].(string), "CloudTrail") {
		t.Errorf("D3's reason: %v", r)
	}
	// /coverage/rules and /capabilities say the same.
	code, rb := c4Call(t, api, "/coverage/rules", tokA)
	if r := a2Find(rb["data"], "id", "D3"); code != http.StatusOK || r == nil || r["state"] != "unavailable" {
		t.Errorf("coverage/rules D3: %d %v", code, r)
	}
	code, cb := c4Call(t, api, "/capabilities", tokA)
	if r := a2Find(dig(cb, "data", "detection_rules", "rules"), "id", "R-GUARDDUTY"); code != http.StatusOK || r == nil || r["state"] != "unavailable" {
		t.Errorf("capabilities R-GUARDDUTY: %d %v", code, r)
	}

	// The overview counts the silent sources and the unavailable rules.
	code, ov := c4Call(t, api, "/overview", tokA)
	if code != http.StatusOK {
		t.Fatalf("overview: %d %v", code, ov)
	}
	contractCheck(t, "overview (A)", ov, contractA2Overview)
	if num(ov, "data", "sources", "silent") < 2 || a2Find(dig(ov, "data", "sources", "items"), "source", "aws_stream") == nil ||
		a2Find(dig(ov, "data", "rules", "items"), "id", "D3") == nil {
		t.Errorf("overview sources/rules: %s / %s", a2JSON(dig(ov, "data", "sources")), a2JSON(dig(ov, "data", "rules", "unavailable")))
	}
	code, ov = c4Call(t, api, "/overview", tokB)
	if code != http.StatusOK || num(ov, "data", "sources", "silent") != 0 || strings.Contains(a2JSON(ov), a.g.conn.String()) {
		t.Errorf("B's overview: %d %s", code, a2JSON(dig(ov, "data", "sources")))
	}
}

// a2Seed writes one workspace's overview facts: two open cases (high with a
// medium join, low with none), a closed case, three stops (unproven,
// cannot_verify, proven), a released unproven one, a failed one, a release request
// and a pending change, a new and an old open exposure and a fixed one, a
// silent "other" heartbeat. It returns the inconclusive stops' ids.
func a2Seed(t *testing.T, db *gorm.DB, g *p3Gov, base int) []uuid.UUID {
	t.Helper()
	identity := uuid.New()
	arn := "arn:aws:iam::111111111111:role/a2-" + identity.String()[:8]
	p3exec(t, db, `INSERT INTO cloud_identity (id, workspace_id, connector_id, kind, native_id, name) VALUES (?, ?, ?, 'iam_role', ?, 'a2-role')`,
		identity, g.ws, g.conn, arn)
	alert, high, low, closed := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	p3exec(t, db, `INSERT INTO agent_alert (id, workspace_id, connector_id, identity_id, subject_label, detection, severity, title, dedupe_key, first_seen, last_seen)
		VALUES (?, ?, ?, ?, 'agent', 'D5', 'high', 'refused calls', ?, now(), now())`, alert, g.ws, g.conn, identity, "a2:"+alert.String())
	p3exec(t, db, `INSERT INTO agent_case (id, workspace_id, number, title, severity, opened_by) VALUES (?, ?, ?, 'a2 high', 'high', 'system')`, high, g.ws, base+1)
	p3exec(t, db, `INSERT INTO agent_case_alert (workspace_id, case_id, alert_id, added_by, join_strength) VALUES (?, ?, ?, 'system', 'medium')`, g.ws, high, alert)
	p3exec(t, db, `INSERT INTO agent_case (id, workspace_id, number, title, severity, opened_by, assignee_user_id) VALUES (?, ?, ?, 'a2 low', 'low', 'system', ?)`, low, g.ws, base+2, g.author)
	p3exec(t, db, `INSERT INTO agent_case (id, workspace_id, number, title, severity, opened_by, state, outcome, closed_at, closed_by)
		VALUES (?, ?, ?, 'a2 closed', 'high', 'system', 'closed', 'benign', now(), ?)`, closed, g.ws, base+3, g.author)

	stop := func(state, proof string) uuid.UUID {
		id := uuid.New()
		released := state == "released"
		p3exec(t, db, `INSERT INTO agent_containment (id, workspace_id, connector_id, identity_id, identity_kind, identity_arn, unique_id,
			level, state, reason, created_by, contained_at, proof_state, released_at, released_by, target)
			VALUES (?, ?, ?, ?, 'iam_role', ?, 'AROAA2', 'identity', ?, 'a2 stop', ?, now(), ?,
			        CASE WHEN ? THEN now() END, CASE WHEN ? THEN ?::uuid END, ?)`,
			id, g.ws, g.conn, identity, arn, state, g.author, proof, released, released, g.author, "a2/"+id.String()[:8])
		return id
	}
	unproven, cannot := stop("contained", "unproven"), stop("contained", "cannot_verify")
	live := stop("contained", "proven")
	stop("released", "unproven")
	// A failed stop (a call succeeded after it): C7's scope result is
	// "failed", not "inconclusive", so the overview leaves it out.
	failed := stop("contained", "unproven")
	p3exec(t, db, `UPDATE agent_containment SET effective = false WHERE workspace_id = ? AND id = ?`, g.ws, failed)
	p3exec(t, db, `INSERT INTO agent_containment_release_request (id, workspace_id, containment_id, reason, requested_by)
		VALUES (?, ?, ?, 'done', ?)`, uuid.New(), g.ws, live, g.author)
	p3exec(t, db, `INSERT INTO pending_change (id, workspace_id, kind, target_ref, reason, requested_by, expires_at)
		VALUES (?, ?, 'agent_gateway.runtime', 'agent_gateway:x', 'loosen', ?, now() + interval '7 days')`, uuid.New(), g.ws, g.author)

	exposure := func(sev, status string, age time.Duration) {
		fp := uuid.NewString()
		p3exec(t, db, `INSERT INTO exposure (workspace_id, connector_id, kind, fingerprint, severity, account_id, resource_type, resource_ref,
			title, why, status, fixed_at, first_seen_at) VALUES (?, ?, 'public_s3_bucket', ?, ?, '111111111111', 's3_bucket', ?, 'public bucket',
			'anyone can read it', ?, CASE WHEN ? = 'fixed' THEN now() END, now() - make_interval(secs => ?))`,
			g.ws, g.conn, fp, sev, "arn:aws:s3:::a2-"+fp[:8], status, status, age.Seconds())
	}
	exposure("high", "open", time.Hour)
	exposure("medium", "open", 30*24*time.Hour)
	exposure("critical", "fixed", time.Hour)

	p3exec(t, db, `INSERT INTO source_heartbeat (workspace_id, source_kind, source_ref, last_received_at, silent_after_seconds, state, silent_since, created_at)
		VALUES (?, 'other', 'collector/a2', now() - interval '2 days', 3600, 'silent', now() - interval '1 day', now() - interval '3 days')`, g.ws)
	return []uuid.UUID{unproven, cannot}
}

// GET /overview: each part counted for the token's workspace only, the
// contract field by field, no parameters.
func TestA2OverviewPartsAndIsolation(t *testing.T) {
	db := igaDB(t)
	c4Setup(t, db)
	for _, st := range services.OverviewStatus(db) {
		if !st.Available {
			t.Skipf("overview schema not present: %s", st.Reason)
		}
	}
	t.Cleanup(services.ResetRuleCoverageCache)
	a := p3NewGov(t, db, "a2-ov-a")
	b := p3NewGov(t, db, "a2-ov-b")
	t.Cleanup(func() {
		for _, ws := range []uuid.UUID{a.ws, b.ws} {
			db.Exec(`DELETE FROM agent_containment_release_request WHERE workspace_id = ?`, ws)
			db.Exec(`DELETE FROM agent_containment WHERE workspace_id = ?`, ws)
			db.Exec(`DELETE FROM agent_case_alert WHERE workspace_id = ?`, ws)
			db.Exec(`DELETE FROM agent_case WHERE workspace_id = ?`, ws)
			db.Exec(`DELETE FROM agent_alert WHERE workspace_id = ?`, ws)
			db.Exec(`DELETE FROM pending_change WHERE workspace_id = ?`, ws)
			db.Exec(`DELETE FROM exposure WHERE workspace_id = ?`, ws)
			db.Exec(`DELETE FROM source_heartbeat WHERE workspace_id = ?`, ws)
		}
	})
	stops := a2Seed(t, db, a, 7100)

	api := p3NewOwnersAPI(t, db)
	tokA := api.token(a.ws, a.author, a.authorMember, "governance:read")
	tokB := api.token(b.ws, b.author, b.authorMember, "discovery:read")

	code, body := c4Call(t, api, "/overview", tokA)
	if code != http.StatusOK {
		t.Fatalf("overview: %d %v", code, body)
	}
	contractCheck(t, "overview", body, contractA2Overview)
	d := dig(body, "data").(map[string]any)
	// Cases: two open; high has a medium join, low has none (strong).
	if num(d, "cases", "open") != 2 || num(d, "cases", "unassigned") != 1 || num(d, "cases", "by_severity", "high") != 1 || num(d, "cases", "by_severity", "low") != 1 ||
		num(d, "cases", "by_confidence", "medium") != 1 || num(d, "cases", "by_confidence", "strong") != 1 ||
		num(d, "cases", "matrix", "high", "medium") != 1 || dig(d, "cases", "truncated") != false {
		t.Errorf("cases: %s", a2JSON(d["cases"]))
	}
	// Who has them: nobody's first, then per person, together every open case.
	load, _ := dig(d, "cases", "by_assignee").([]any)
	if len(load) != 2 || dig(load[0], "user_id") != nil || num(load[0], "open") != 1 || dig(load[1], "user_id") == nil ||
		num(load[1], "open") != 1 || num(load[0], "high")+num(load[1], "high") != 1 {
		t.Errorf("cases by assignee: %s", a2JSON(load))
	}
	// Stops: unproven and cannot_verify, not proven, not released.
	items, _ := dig(d, "stops", "items").([]any)
	if num(d, "stops", "inconclusive") != 2 || num(d, "stops", "by_proof_state", "unproven") != 1 ||
		num(d, "stops", "by_proof_state", "cannot_verify") != 1 || len(items) != 2 ||
		a2Find(items, "id", stops[0].String()) == nil || a2Find(items, "id", stops[1].String()) == nil {
		t.Errorf("stops: %s", a2JSON(d["stops"]))
	}
	// Approvals: the release request and the pending change.
	if num(d, "approvals", "pending") != 2 || num(d, "approvals", "by_kind", "containment_release") != 1 ||
		num(d, "approvals", "by_kind", "pending_change") != 1 || dig(d, "approvals", "oldest_requested_at") == nil {
		t.Errorf("approvals: %s", a2JSON(d["approvals"]))
	}
	// Exposures: two open (one new), the fixed one out.
	if num(d, "exposures", "open") != 2 || num(d, "exposures", "new") != 1 || num(d, "exposures", "new_by_severity", "high") != 1 ||
		num(d, "exposures", "open_by_severity", "medium") != 1 || num(d, "exposures", "open_by_severity", "critical") != 0 {
		t.Errorf("exposures: %s", a2JSON(d["exposures"]))
	}
	// Sources: the silent "other" heartbeat; A's connection has no stream
	// (never_seen, not silent).
	if num(d, "sources", "silent") != 1 || a2Find(dig(d, "sources", "items"), "source_ref", "collector/a2") == nil ||
		num(d, "sources", "by_state", "never_seen") < 3 {
		t.Errorf("sources: %s", a2JSON(d["sources"]))
	}
	// Rules: no CloudTrail at all, so the trail rules are unavailable.
	if num(d, "rules", "unavailable") < 1 || a2Find(dig(d, "rules", "items"), "id", "D3") == nil {
		t.Errorf("rules: %s", a2JSON(d["rules"]))
	}

	// B: nothing of A's.
	code, body = c4Call(t, api, "/overview", tokB)
	if code != http.StatusOK {
		t.Fatalf("B overview: %d %v", code, body)
	}
	contractCheck(t, "overview (B)", body, contractA2Overview)
	d = dig(body, "data").(map[string]any)
	if num(d, "cases", "open") != 0 || num(d, "stops", "inconclusive") != 0 || num(d, "approvals", "pending") != 0 ||
		num(d, "exposures", "open") != 0 || num(d, "sources", "silent") != 0 || strings.Contains(a2JSON(d), stops[0].String()) {
		t.Errorf("B's overview shows A's facts: %s", a2JSON(d))
	}

	// No parameters, and no workspace from the request.
	if code, out := c4Call(t, api, "/overview?workspace_id="+a.ws.String(), tokB); code != http.StatusBadRequest && code != http.StatusNotFound {
		t.Errorf("overview with a parameter: %d %v", code, out)
	}
	// Without a read permission: 403.
	tokNone := api.token(a.ws, a.author, a.authorMember, "iga:read")
	if code, _ := c4Call(t, api, "/overview", tokNone); code != http.StatusForbidden {
		t.Errorf("overview without governance:read or discovery:read: %d", code)
	}
}

// /capabilities carries every batch-3 block, each in the contract, each
// available here (every schema verifies on the test database) with a null
// reason.
func TestA2CapabilitiesBatch3Blocks(t *testing.T) {
	db := igaDB(t)
	c4Setup(t, db)
	g := p3NewGov(t, db, "a2-caps")
	api := p3NewOwnersAPI(t, db)
	tok := api.token(g.ws, g.author, g.authorMember, "governance:read")
	code, body := c4Call(t, api, "/capabilities", tok)
	if code != http.StatusOK {
		t.Fatalf("capabilities: %d %v", code, body)
	}
	contractCheck(t, "/capabilities", body, contractCapabilities)
	for _, k := range []string{"aws_connect", "agent_inventory", "reach", "detection_rules", "case_correlation", "exposures",
		"coverage", "overview", "approvals", "agent_evidence", "agent_alerts", "agent_cases", "remediation"} {
		blk, ok := dig(body, "data", k).(map[string]any)
		if !ok {
			t.Errorf("capabilities.%s missing", k)
			continue
		}
		if _, ok := blk["available"].(bool); !ok {
			t.Errorf("capabilities.%s.available: %v", k, blk["available"])
		}
		if blk["available"] == false && blk["reason"] == nil {
			t.Errorf("capabilities.%s unavailable with no reason", k)
		}
		if blk["available"] == true && blk["reason"] != nil {
			t.Errorf("capabilities.%s available with a reason %v", k, blk["reason"])
		}
	}
	// Reach is a graph read: it follows graph_projection.
	if mode := digs(body, "data", "graph_projection"); (mode == "on") != (dig(body, "data", "reach", "available") == true) {
		t.Errorf("reach.available %v with the graph %s", dig(body, "data", "reach", "available"), mode)
	}
	for p, st := range dig(body, "data", "overview", "parts").(map[string]any) {
		if st.(map[string]any)["available"] != true {
			t.Errorf("overview part %s: %v", p, st)
		}
	}
}
