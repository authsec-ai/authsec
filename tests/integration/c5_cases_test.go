package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/igaread"
	"github.com/authsec-ai/authsec/services"
)

// SecOps C5 (SPEC-authsec-iga-backend.md §6.6, §8 "Case correlation" and
// "Redacted export"): sanitized CloudTrail fixtures enter through the REAL
// stream ingest (POST /authsec/ingest/aws/events with the connector's event
// secret), never as inserted alert or evidence rows. Credentials, accounts
// and addresses are test values; markers are planted to prove redaction.
//
//   - same-key activity forms one case (strong joins);
//   - a success after refusals forms a linked case (success_after_attempts);
//   - unrelated activity on the SAME ROLE from ANOTHER SESSION stays out of
//     the attacker's cases (weak: a "related" link only), even when it fires
//     the same rule (C5-1);
//   - the timeline holds the attacker's records (refused calls included),
//     never the other session's; the export verifies its own hash and
//     carries no planted credential or search-pattern text;
//   - "still reachable" by configured path, with the active stops;
//   - every new route is 404 from another workspace.

const (
	c5Role        = "arn:aws:iam::111111111111:role/c5-app"
	c5RoleID      = "AROAC5APPROLE0000001"
	c5AttackerKey = "ASIAC5ATTACKER000001"
	c5CIKey       = "ASIAC5CIRUNSEVEN0001"
)

// c5Session is an assumed-role identity of c5-app.
func c5Session(name, key string, issued time.Time) map[string]any {
	return map[string]any{"type": "AssumedRole", "principalId": c5RoleID + ":" + name,
		"arn": "arn:aws:sts::111111111111:assumed-role/c5-app/" + name, "accountId": c4Account, "accessKeyId": key,
		"sessionContext": map[string]any{
			"sessionIssuer": map[string]any{"type": "Role", "principalId": c5RoleID, "arn": c5Role, "accountId": c4Account, "userName": "c5-app"},
			"attributes":    map[string]any{"creationDate": issued.UTC().Format(time.RFC3339), "mfaAuthenticated": "false"},
		}}
}

type c5Fixture struct {
	base   time.Time
	n      int
	ident  map[string]any
	ip, ua string
}

func (f *c5Fixture) rec(sec int, source, name string, extra map[string]any) map[string]any {
	f.n++
	r := c4Rec(fmt.Sprintf("c5-%02d-%s", f.n, uuid.NewString()[:8]), f.base.Add(time.Duration(sec)*time.Second), source, name, f.ident, extra)
	r["sourceIPAddress"], r["userAgent"] = f.ip, f.ua
	return r
}

func c5Post(t *testing.T, w *c4World, recs ...map[string]any) {
	t.Helper()
	var envs []map[string]any
	for _, r := range recs {
		envs = append(envs, c4Envelope(r))
	}
	if code, body := c4Post(t, c4Engine(w.g.db), w.secret, envs...); code != http.StatusAccepted {
		t.Fatalf("stream ingest: %d %s", code, body)
	}
}

type c5AlertRow struct {
	ID           uuid.UUID
	IdentityID   uuid.UUID
	Detection    string
	AccessKeyIDs string
	SessionKey   string
	CaseID       *uuid.UUID
	JoinStrength *string
	Matched      string
}

func c5Alerts(t *testing.T, db *gorm.DB, ws uuid.UUID) []c5AlertRow {
	t.Helper()
	var rows []c5AlertRow
	if err := db.Raw(`SELECT a.id, a.identity_id, a.detection, a.access_key_ids::text AS access_key_ids, a.session_key,
	                         ca.case_id, ca.join_strength, ca.matched::text AS matched
	                    FROM agent_alert a LEFT JOIN agent_case_alert ca ON ca.workspace_id = a.workspace_id AND ca.alert_id = a.id
	                   WHERE a.workspace_id = ? ORDER BY a.created_at, a.id`, ws).Scan(&rows).Error; err != nil {
		t.Fatal(err)
	}
	return rows
}

func c5Raw(t *testing.T, api *p3OwnersAPI, method, path, tok string) (int, []byte) {
	t.Helper()
	req := httptest.NewRequest(method, "/api/iga/v1/agent-runtime"+path, http.NoBody)
	req.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	api.eng.ServeHTTP(w, req)
	return w.Code, w.Body.Bytes()
}

func TestC5CaseCorrelationTimelineExportThroughTheStream(t *testing.T) {
	db := igaDB(t)
	c4Setup(t, db)
	if ok, reason := services.AgentCasesStatus(db); !ok {
		t.Skipf("case schema not present: %s", reason)
	}
	a := c4NewWorld(t, db, "c5-corr-a")
	b := c4NewWorld(t, db, "c5-corr-b")
	p3Audit(t, db, a.g.ws, b.g.ws)
	base := time.Now().UTC().Add(-45 * time.Minute).Truncate(time.Second)
	attacker := &c5Fixture{base: base, ident: c5Session("attacker-sess", c5AttackerKey, base.Add(-5*time.Minute)),
		ip: c4IndicatorIP, ua: "python-requests/2.31 " + c4MarkerSecret}
	ci := &c5Fixture{base: base, ident: c5Session("ci-run-7", c5CIKey, base.Add(-30*time.Minute)),
		ip: "198.51.100.20", ua: "aws-cli/2.15.0"}
	deny := map[string]any{"errorCode": "AccessDenied", "errorMessage": "User is not authorized; " + c4MarkerPass}

	// Phase 1: the attacker's session sweeps services (refused) and searches
	// logs for secrets. Same key: one case.
	var p1 []map[string]any
	for i, c := range [][2]string{{"s3", "ListBuckets"}, {"secretsmanager", "ListSecrets"}, {"ssm", "DescribeParameters"},
		{"sns", "ListTopics"}, {"logs", "DescribeLogGroups"}, {"apigateway", "GetRestApis"}, {"ecr", "DescribeRepositories"},
		{"lambda", "ListFunctions20150331"}} {
		p1 = append(p1, attacker.rec(i*10, c[0]+".amazonaws.com", c[1], deny))
	}
	// The log search is refused too (N3-2: the split reads outcomes, so a
	// succeeded search would make phase 1 more than attempts).
	p1 = append(p1, attacker.rec(120, "logs.amazonaws.com", "FilterLogEvents", map[string]any{"requestParameters": map[string]any{
		"logGroupName": "/aws/lambda/payments", "limit": 1000, "filterPattern": `"AKIA" ?"password" ` + c4MarkerSecret},
		"errorCode": "AccessDenied", "errorMessage": "User is not authorized; " + c4MarkerPass}))
	c5Post(t, a, p1...)
	al := c5Alerts(t, db, a.g.ws)
	if len(al) < 2 {
		t.Fatalf("phase 1 raised %d alerts", len(al))
	}
	case1 := al[0].CaseID
	if case1 == nil {
		t.Fatal("the first alert is in no case")
	}
	// One alert opened the case (alerts of one batch share created_at, so
	// which one is not fixed); every other joined strong on the key.
	sawSweep, opened := false, 0
	for _, x := range al {
		if x.CaseID == nil || *x.CaseID != *case1 {
			t.Fatalf("same-key activity split across cases: %+v", al)
		}
		if !strings.Contains(x.AccessKeyIDs, c5AttackerKey) {
			t.Fatalf("alert %s does not cite the attacker key: %s", x.Detection, x.AccessKeyIDs)
		}
		switch {
		case x.JoinStrength != nil && *x.JoinStrength == "opened":
			opened++
		case x.JoinStrength == nil || *x.JoinStrength != "strong" || !strings.Contains(x.Matched, "access_key:"+c5AttackerKey):
			t.Fatalf("%s joined %v on %s, want strong on the key", x.Detection, x.JoinStrength, x.Matched)
		}
		sawSweep = sawSweep || x.Detection == "R-REFUSED-SWEEP"
	}
	if !sawSweep || opened != 1 {
		t.Fatalf("phase 1 alerts (opened %d): %+v", opened, al)
	}

	// Phase 2: the same session gets through: reads secrets. A success after
	// refusals opens a linked case.
	c5Post(t, a, attacker.rec(180, "secretsmanager.amazonaws.com", "ListSecrets", nil),
		attacker.rec(190, "secretsmanager.amazonaws.com", "GetSecretValue", map[string]any{"requestParameters": map[string]any{"secretId": "prod/db"}, "readOnly": true}),
		attacker.rec(200, "secretsmanager.amazonaws.com", "GetSecretValue", map[string]any{"requestParameters": map[string]any{"secretId": "prod/stripe"}, "readOnly": true}),
		attacker.rec(210, "secretsmanager.amazonaws.com", "GetSecretValue", map[string]any{"requestParameters": map[string]any{"secretId": "prod/github"}, "readOnly": true}))
	var sweep c5AlertRow
	for _, x := range c5Alerts(t, db, a.g.ws) {
		if x.Detection == "R-SECRET-SWEEP" {
			sweep = x
		}
	}
	if sweep.CaseID == nil || *sweep.CaseID == *case1 {
		t.Fatalf("a success after refusals must open its own case: %+v", sweep)
	}
	case2 := *sweep.CaseID
	listed, _, err := services.NewAgentCaseService(db).List(context.Background(), a.g.ws, services.AgentCaseFilter{}, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	recurs := map[string]bool{}
	for _, c := range listed {
		// One caller set off several rules here: still one recurring pattern.
		if c.RecurrenceKey == "" || recurs[c.RecurrenceKey] {
			t.Fatalf("case #%d has the recurrence key %q", c.Number, c.RecurrenceKey)
		}
		recurs[c.RecurrenceKey] = true
		var reads int64
		db.Raw(`SELECT count(*) FROM agent_case_alert ca JOIN agent_alert a ON a.workspace_id = ca.workspace_id AND a.id = ca.alert_id
			WHERE ca.workspace_id = ? AND ca.case_id = ? AND a.evidence @> '[{"name":"GetSecretValue"}]'`, a.g.ws, c.ID).Scan(&reads)
		want := ""
		if reads > 0 {
			want = "prod/db prod/stripe prod/github"
		}
		if got := strings.Join(c.SecretsRead, " "); got != want || (c.ID == case2 && reads == 0) {
			t.Fatalf("case #%d has %d alerts on secret reads and lists the secrets %q, want %q", c.Number, reads, got, want)
		}
	}
	if v, err := services.NewAgentCaseService(db).Get(context.Background(), a.g.ws, case2); err != nil || len(v.SecretsRead) != 3 {
		t.Fatalf("the case names its secrets as its list row does: %v %v", v, err)
	}
	var linkReason string
	db.Raw(`SELECT reason FROM agent_case_link WHERE workspace_id = ? AND case_id = ? AND other_case_id = ? AND relation = 'related'`,
		a.g.ws, case2, *case1).Scan(&linkReason)
	if linkReason != "success_after_attempts" {
		t.Fatalf("success case link reason %q", linkReason)
	}

	// Phase 3: the attacker writes then deletes a test object; later, the
	// SAME ROLE from ANOTHER SESSION (a CI run) does the same: one rule, one
	// role, two sessions.
	obj := map[string]any{"bucketName": "acme-backups", "key": "probe/c5.txt"}
	c5Post(t, a, attacker.rec(300, "s3.amazonaws.com", "PutObject", map[string]any{"requestParameters": obj, "eventCategory": "Data"}),
		attacker.rec(330, "s3.amazonaws.com", "DeleteObject", map[string]any{"requestParameters": obj, "eventCategory": "Data"}))
	ciObj := map[string]any{"bucketName": "acme-artifacts", "key": "build/7/marker.txt"}
	c5Post(t, a, ci.rec(600, "s3.amazonaws.com", "PutObject", map[string]any{"requestParameters": ciObj, "eventCategory": "Data"}),
		ci.rec(620, "s3.amazonaws.com", "DeleteObject", map[string]any{"requestParameters": ciObj, "eventCategory": "Data"}))
	var attackerWD, ciWD c5AlertRow
	all := c5Alerts(t, db, a.g.ws)
	for _, x := range all {
		if x.Detection != "R-WRITE-DELETE" {
			continue
		}
		switch {
		case strings.Contains(x.AccessKeyIDs, c5CIKey):
			ciWD = x
		case strings.Contains(x.AccessKeyIDs, c5AttackerKey):
			attackerWD = x
		}
	}
	if attackerWD.ID == uuid.Nil || ciWD.ID == uuid.Nil || attackerWD.ID == ciWD.ID {
		t.Fatalf("one alert per session (C5-1): attacker %v CI %v; alerts %+v", attackerWD.ID, ciWD.ID, all)
	}
	if strings.Contains(attackerWD.AccessKeyIDs, c5CIKey) || strings.Contains(ciWD.AccessKeyIDs, c5AttackerKey) {
		t.Fatalf("an alert mixes the sessions' keys: %s / %s", attackerWD.AccessKeyIDs, ciWD.AccessKeyIDs)
	}
	if attackerWD.IdentityID != ciWD.IdentityID {
		t.Fatal("both sessions are the same role: one identity")
	}
	if attackerWD.CaseID == nil || (*attackerWD.CaseID != *case1 && *attackerWD.CaseID != case2) {
		t.Fatalf("the attacker's write/delete left the attacker's cases: %v", attackerWD.CaseID)
	}
	if ciWD.CaseID == nil || *ciWD.CaseID == *case1 || *ciWD.CaseID == case2 {
		t.Fatalf("unrelated activity on the same role from another session joined the attacker's case: %v", ciWD.CaseID)
	}
	case3 := *ciWD.CaseID
	var weak int
	db.Raw(`SELECT count(*) FROM agent_case_link WHERE workspace_id = ? AND case_id = ? AND relation = 'related' AND reason = 'weak_indicator'
	          AND other_case_id IN (?, ?)`, a.g.ws, case3, *case1, case2).Scan(&weak)
	if weak == 0 {
		t.Fatal("the other session's case is not linked related (weak_indicator) to the attacker's")
	}
	for _, x := range all {
		if x.CaseID != nil && (*x.CaseID == *case1 || *x.CaseID == case2) && strings.Contains(x.AccessKeyIDs, c5CIKey) {
			t.Fatalf("an attacker case holds the CI session's key: %+v", x)
		}
	}

	api := p3NewOwnersAPI(t, db)
	tokA := api.token(a.g.ws, a.g.author, a.g.authorMember, "governance:read governance:enforce")
	tokB := api.token(b.g.ws, b.g.author, b.g.authorMember, "governance:read governance:enforce")
	c1 := case1.String()

	// Case detail: confidence, why each alert is in it, who did it.
	code, body := arCall(t, api, http.MethodGet, "/cases/"+c1, tokA, nil)
	if code != http.StatusOK || digs(body, "data", "confidence") != "strong" {
		t.Fatalf("case 1: %d confidence %q", code, digs(body, "data", "confidence"))
	}
	for i := range digl(body, "data", "alerts") {
		if digs(body, "data", "alerts", i, "why") == "" || digs(body, "data", "alerts", i, "join_strength") == "" {
			t.Fatalf("alert %d has no why/join_strength: %v", i, dig(body, "data", "alerts", i))
		}
		// The view reads the matched indicators back (a strong join names the key).
		if digs(body, "data", "alerts", i, "join_strength") == "strong" &&
			(len(digl(body, "data", "alerts", i, "matched")) == 0 || !strings.Contains(digs(body, "data", "alerts", i, "why"), c5AttackerKey) ||
				len(digl(body, "data", "alerts", i, "indicators")) == 0) {
			t.Fatalf("alert %d: matched %v indicators %v why %q", i, dig(body, "data", "alerts", i, "matched"),
				dig(body, "data", "alerts", i, "indicators"), digs(body, "data", "alerts", i, "why"))
		}
	}
	keys, _ := json.Marshal(dig(body, "data", "attribution"))
	if !strings.Contains(string(keys), c5AttackerKey) || !strings.Contains(string(keys), c4IndicatorIP) || strings.Contains(string(keys), c5CIKey) ||
		strings.Contains(string(keys), c4MarkerSecret) {
		t.Fatalf("attribution: %s", keys)
	}
	code, body = arCall(t, api, http.MethodGet, "/cases/"+case2.String(), tokA, nil)
	if code != http.StatusOK || len(digl(body, "data", "links")) == 0 || digs(body, "data", "links", 0, "reason") != "success_after_attempts" {
		t.Fatalf("case 2 links: %d %v", code, dig(body, "data", "links"))
	}

	// Timeline: the attacker key's records, in order, refused calls with
	// their rule; paginated; never the CI session's records.
	var timeline []map[string]any
	cursor := ""
	for page := 0; page < 20; page++ {
		path := "/cases/" + c1 + "/timeline?limit=4"
		if cursor != "" {
			path += "&cursor=" + cursor
		}
		code, body := arCall(t, api, http.MethodGet, path, tokA, nil)
		if code != http.StatusOK {
			t.Fatalf("timeline: %d %v", code, body)
		}
		for _, r := range digl(body, "data") {
			timeline = append(timeline, r.(map[string]any))
		}
		if cursor = digs(body, "meta", "next_cursor"); cursor == "" {
			if keys := digl(body, "meta", "scope", "access_keys"); len(keys) != 1 || keys[0] != c5AttackerKey {
				t.Fatalf("timeline scope: %v", dig(body, "meta", "scope"))
			}
			break
		}
	}
	// 8 refused + refused search + list + 3 reads + put + delete.
	if len(timeline) != 15 {
		t.Fatalf("timeline holds %d records, want 15", len(timeline))
	}
	refused, citedRefused := 0, 0
	for i, r := range timeline {
		if r["access_key_id"] != c5AttackerKey {
			t.Fatalf("timeline record of another key: %v", r)
		}
		if i > 0 && digs(timeline[i-1], "event_time") > digs(r, "event_time") {
			t.Fatal("timeline not in time order")
		}
		if r["result"] == "refused" {
			refused++
			for _, rule := range digl(r, "rules") {
				if rule == "R-REFUSED-SWEEP" {
					citedRefused++
					break
				}
			}
		}
	}
	if refused != 9 || citedRefused == 0 {
		t.Fatalf("refused records %d (want 9), cited by the sweep %d", refused, citedRefused)
	}
	rawTL, _ := json.Marshal(timeline)
	for _, m := range []string{c4MarkerSecret, c4MarkerPass, `?\"password\"`, "requestParameters", "responseElements"} {
		if strings.Contains(string(rawTL), m) {
			t.Fatalf("the timeline carries %q", m)
		}
	}

	// A stop on the role: live (applied) and released; "still reachable"
	// lists the live one with its proof state, under configured-path wording.
	stop, released := uuid.New(), uuid.New()
	p3exec(t, db, `INSERT INTO agent_containment (id, workspace_id, connector_id, identity_id, identity_kind, identity_arn, unique_id,
		level, state, reason, created_by, contained_at, proof_state) VALUES (?, ?, ?, ?, 'iam_role', ?, ?, 'identity', 'contained',
		'c5 stop', ?, now(), 'applied')`, stop, a.g.ws, a.g.conn, attackerWD.IdentityID, c5Role, c5RoleID, a.g.author)
	p3exec(t, db, `INSERT INTO agent_containment (id, workspace_id, connector_id, identity_id, identity_kind, identity_arn, unique_id,
		level, state, reason, created_by, contained_at, released_at, released_by, proof_state) VALUES (?, ?, ?, ?, 'iam_role', ?, ?, 'model',
		'released', 'c5 old stop', ?, now() - interval '2 hours', now() - interval '1 hour', ?, 'proven')`,
		released, a.g.ws, a.g.conn, attackerWD.IdentityID, c5Role, c5RoleID, a.g.author, a.g.author)
	code, body = arCall(t, api, http.MethodGet, "/cases/"+c1+"/reach", tokA, nil)
	if code != http.StatusOK || digs(body, "data", "claim") != "configured_path" || digs(body, "data", "claim_text") == "" {
		t.Fatalf("reach: %d %v", code, body)
	}
	if act := digl(body, "data", "active_stops"); len(act) != 1 || digs(act[0], "id") != stop.String() || digs(act[0], "proof_state") != "applied" {
		t.Fatalf("active stops: %v", act)
	}
	states := map[string]string{}
	for _, s := range digl(body, "data", "subjects") {
		states[digs(s, "kind")+"|"+digs(s, "ref")] = digs(s, "state")
		if digs(s, "kind") == "identity" && len(digl(s, "stops")) != 1 {
			t.Fatalf("the role's stops: %v", s)
		}
	}
	if states["access_key|"+c5AttackerKey] != "session_key" || states["identity|"+c5Role] != "not_in_inventory" {
		t.Fatalf("reach subjects: %v", states)
	}

	// Export: verifies its own hash, carries the records, stops with proof
	// state and no planted marker or search-pattern text.
	code, raw := c5Raw(t, api, http.MethodPost, "/cases/"+c1+"/export", tokA)
	if code != http.StatusOK {
		t.Fatalf("export: %d %s", code, raw)
	}
	var env struct {
		Data struct {
			Bundle json.RawMessage `json:"bundle"`
			SHA256 string          `json:"sha256"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	canon, err := services.AgentCaseCanonicalJSON(env.Data.Bundle)
	if err != nil || services.AgentCaseBundleHash(canon) != env.Data.SHA256 {
		t.Fatalf("the export does not verify its own hash: %v", err)
	}
	for _, m := range []string{c4MarkerSecret, c4MarkerPass, `?\"password\"`, `"requestParameters"`, `"responseElements"`, "not authorized"} {
		if bytes.Contains(raw, []byte(m)) {
			t.Fatalf("the export carries %q", m)
		}
	}
	var bundle struct {
		Format  string `json:"format"`
		Records []struct {
			Body    json.RawMessage `json:"body"`
			RawHash string          `json:"raw_hash"`
			Result  string          `json:"result"`
		} `json:"records"`
		Stops []struct {
			ID         string `json:"id"`
			ProofState string `json:"proof_state"`
		} `json:"stops"`
		Fixes []any `json:"fixes"`
	}
	if err := json.Unmarshal(env.Data.Bundle, &bundle); err != nil {
		t.Fatal(err)
	}
	if bundle.Format != services.AgentCaseExportFormat || len(bundle.Records) != 15 || bundle.Fixes == nil || len(bundle.Stops) != 2 {
		t.Fatalf("bundle: format %s records %d stops %d fixes %v", bundle.Format, len(bundle.Records), len(bundle.Stops), bundle.Fixes)
	}
	for _, r := range bundle.Records {
		if !agentruntime.VerifyRecordHash(r.Body, r.RawHash) {
			t.Fatalf("an exported record does not verify against its hash: %s", r.Body)
		}
	}
	for _, s := range bundle.Stops {
		if s.ProofState == "" {
			t.Fatalf("a stop without its proof state: %+v", s)
		}
	}

	// Workspace B: every new route is 404 on A's case; B has no case.
	for _, path := range []string{"/cases/" + c1, "/cases/" + c1 + "/timeline", "/cases/" + c1 + "/reach"} {
		if code, _ := arCall(t, api, http.MethodGet, path, tokB, nil); code != http.StatusNotFound {
			t.Errorf("B GET %s: %d, want 404", path, code)
		}
	}
	if code, _ := arCall(t, api, http.MethodPost, "/cases/"+c1+"/export", tokB, nil); code != http.StatusNotFound {
		t.Errorf("B exports A's case: %d, want 404", code)
	}
	if code, body := arCall(t, api, http.MethodGet, "/cases", tokB, nil); code != http.StatusOK || len(digl(body, "data")) != 0 {
		t.Errorf("B lists cases: %d %v", code, body)
	}
	// The Go API refuses another workspace's case the same way.
	if _, err := services.NewAgentCaseService(db).Reach(context.Background(), b.g.ws, *case1); !isGovNotFound(err) {
		t.Errorf("Reach across workspaces: %v", err)
	}
	if _, _, _, err := services.NewAgentCaseService(db).Timeline(context.Background(), b.g.ws, *case1, "", 0); !isGovNotFound(err) {
		t.Errorf("Timeline across workspaces: %v", err)
	}
}

func isGovNotFound(err error) bool {
	var ge *services.GovError
	return errors.As(err, &ge) && ge.Status == http.StatusNotFound
}

// TestC5CaseReachConfiguredPath: a case on a leaked long-term key of an
// inventoried user shows C3 reach (configured path) for the key, walked once
// for the key and its user, over a real scan and projection.
func TestC5CaseReachConfiguredPath(t *testing.T) {
	l, acct := c3ReachLab(t)
	l.scanAndProject(acct)
	c4Setup(t, l.db)
	if ok, reason := services.AgentCasesStatus(l.db); !ok {
		t.Skipf("case schema not present: %s", reason)
	}
	_, secret, _, err := services.NewAgentRuntimeIngestService(l.db).EnableOrRotate(context.Background(), l.ws, acct.conn, uuid.NewString(), nil)
	if err != nil {
		t.Fatal(err)
	}
	userARN := "arn:aws:iam::" + accountA + ":user/c3-dev"
	base := time.Now().UTC().Add(-30 * time.Minute).Truncate(time.Second)
	f := &c5Fixture{base: base, ip: c4IndicatorIP, ua: "python-requests/2.31",
		ident: map[string]any{"type": "IAMUser", "arn": userARN, "principalId": "AIDAC3DEVUSER0000001", "accountId": accountA,
			"accessKeyId": c3DevKey, "userName": "c3-dev"}}
	deny := map[string]any{"errorCode": "AccessDenied"}
	var recs []map[string]any
	for i, c := range [][2]string{{"s3", "ListBuckets"}, {"secretsmanager", "ListSecrets"}, {"ssm", "DescribeParameters"},
		{"sns", "ListTopics"}, {"logs", "DescribeLogGroups"}, {"apigateway", "GetRestApis"}, {"ecr", "DescribeRepositories"},
		{"lambda", "ListFunctions20150331"}} {
		r := f.rec(i*10, c[0]+".amazonaws.com", c[1], deny)
		r["recipientAccountId"] = accountA
		recs = append(recs, r)
	}
	var envs []map[string]any
	for _, r := range recs {
		e := c4Envelope(r)
		e["account"] = accountA
		envs = append(envs, e)
	}
	if code, body := c4Post(t, c4Engine(l.db), secret, envs...); code != http.StatusAccepted {
		t.Fatalf("stream ingest: %d %s", code, body)
	}
	var caseIDs []uuid.UUID
	l.db.Raw(`SELECT DISTINCT ca.case_id FROM agent_case_alert ca JOIN agent_alert a ON a.workspace_id = ca.workspace_id AND a.id = ca.alert_id
	           WHERE a.workspace_id = ? AND a.access_key_ids @> ARRAY[?]::text[]`, l.ws, c3DevKey).Scan(&caseIDs)
	if len(caseIDs) != 1 {
		t.Fatalf("the key's alerts are in %d cases, want 1", len(caseIDs))
	}
	caseID := caseIDs[0]
	reach, err := services.NewAgentCaseService(l.db).Reach(context.Background(), l.ws, caseID)
	if err != nil {
		t.Fatal(err)
	}
	if reach.Claim != igaread.ReachClaim || len(reach.Subjects) != 1 {
		t.Fatalf("reach subjects (the key walks its user once): %+v", reach.Subjects)
	}
	s := reach.Subjects[0]
	if s.Kind != "access_key" || s.Ref != c3DevKey || s.State != services.AgentCaseReachConfigured || s.Reach == nil ||
		s.Reach.AccessKey == nil || s.Reach.Identity.Name != "c3-dev" || len(s.Reach.Resources) == 0 {
		t.Fatalf("key subject: %+v", s)
	}
	found := false
	for _, r := range s.Reach.Resources {
		found = found || r.Text == c3Table()
	}
	if !found {
		t.Fatalf("the key's reach does not show the table it can reach by configured path")
	}
	// Another workspace: NotFound, as the route's 404.
	other := c4NewWorld(t, l.db, "c5-reach-b")
	if _, err := services.NewAgentCaseService(l.db).Reach(context.Background(), other.g.ws, caseID); !isGovNotFound(err) {
		t.Fatalf("reach across workspaces: %v", err)
	}
}
