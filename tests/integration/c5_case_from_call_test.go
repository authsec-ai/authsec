package integration

import (
	"context"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/services"
)

// c5EventRef is the evidence id of ws's event with this provider event id.
func c5EventRef(t *testing.T, db *gorm.DB, ws uuid.UUID, eventID string) uuid.UUID {
	t.Helper()
	var ids []uuid.UUID
	if err := db.Raw(`SELECT id FROM agent_evidence_event WHERE workspace_id = ? AND event_id = ?`, ws, eventID).Scan(&ids).Error; err != nil {
		t.Fatal(err)
	}
	if len(ids) != 1 {
		t.Fatalf("event %s has %d evidence rows", eventID, len(ids))
	}
	return ids[0]
}

func c5Count(t *testing.T, db *gorm.DB, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := db.Raw(sql, args...).Scan(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n
}

// POST /cases with event_ref opens a case on a call no alert cites: the call is
// its evidence, its caller and its timeline, no alert is made, and the call can
// start one open case only, in its own workspace only.
func TestC5CaseFromCall(t *testing.T) {
	db := igaDB(t)
	c4Setup(t, db)
	if ok, reason := services.AgentCasesStatus(db); !ok {
		t.Skipf("case schema not present: %s", reason)
	}
	a, b := c4NewWorld(t, db, "c5-from-call-a"), c4NewWorld(t, db, "c5-from-call-b")
	ws := a.g.ws
	p3Audit(t, db, ws, b.g.ws)
	api := p3NewOwnersAPI(t, db)
	const scopes = "governance:read governance:enforce"
	tokA, tokB := api.token(ws, a.g.author, a.g.authorMember, scopes), api.token(b.g.ws, b.g.author, b.g.authorMember, scopes)

	base := time.Now().UTC().Add(-45 * time.Minute).Truncate(time.Second)
	quiet := &c5Fixture{base: base, ident: c5Session("ops-run", c5CIKey, base.Add(-30*time.Minute)), ip: "198.51.100.20", ua: "aws-cli/2.15.0"}
	first := quiet.rec(60, "ec2.amazonaws.com", "DescribeVpcs", nil)
	second := quiet.rec(90, "ec2.amazonaws.com", "DescribeSubnets", nil)
	c5Post(t, a, first, second)
	// A call that did raise an alert.
	loud := &c5Fixture{base: base, ident: c5Session("attacker-sess", c5AttackerKey, base.Add(-5*time.Minute)), ip: c4IndicatorIP, ua: "python-requests/2.31"}
	obj := map[string]any{"bucketName": "acme-backups", "key": "probe/marker.txt"}
	put := loud.rec(300, "s3.amazonaws.com", "PutObject", map[string]any{"requestParameters": obj, "eventCategory": "Data"})
	del := loud.rec(330, "s3.amazonaws.com", "DeleteObject", map[string]any{"requestParameters": obj, "eventCategory": "Data"})
	c5Post(t, a, put, del)

	ref := c5EventRef(t, db, ws, first["eventID"].(string))
	alerts := c5Count(t, db, `SELECT count(*) FROM agent_alert WHERE workspace_id = ?`, ws)

	refuse := func(name, tok string, body map[string]any, status int, code string) map[string]any {
		t.Helper()
		got, res := arCall(t, api, http.MethodPost, "/cases", tok, body)
		if got != status || (code != "" && errCode(res) != code) {
			t.Fatalf("%s: %d %v, want %d %s", name, got, res, status, code)
		}
		return res
	}
	refuse("another workspace's call", tokB, map[string]any{"event_ref": ref}, http.StatusNotFound, "")
	refuse("an unknown call", tokA, map[string]any{"event_ref": uuid.New()}, http.StatusNotFound, "")
	refuse("alerts and a call", tokA, map[string]any{"event_ref": ref, "alert_ids": []uuid.UUID{uuid.New()}}, http.StatusBadRequest, "")
	refuse("a severity that isn't one", tokA, map[string]any{"event_ref": ref, "severity": "urgent"}, http.StatusBadRequest, "")
	refuse("neither", tokA, map[string]any{"title": "x"}, http.StatusBadRequest, "")
	cited := refuse("a call an alert cites", tokA, map[string]any{"event_ref": c5EventRef(t, db, ws, put["eventID"].(string))}, http.StatusConflict, "call_has_alert")
	if digs(cited, "error", "detail", "case_id") == "" || digs(cited, "error", "detail", "alert_id") == "" {
		t.Fatalf("the refusal names the alert and its case: %v", cited)
	}

	code, body := arCall(t, api, http.MethodPost, "/cases", tokA, map[string]any{"event_ref": ref, "severity": "low", "note": " Why was this run? "})
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, body)
	}
	id := digs(body, "data", "id")
	if digs(body, "data", "title") != "c5-app called ec2:DescribeVpcs" || digs(body, "data", "severity") != "low" || digs(body, "data", "opened_by") != a.g.author.String() {
		t.Fatalf("the case is the person's, titled by the call: %v", body)
	}
	dup := refuse("the same call twice", tokA, map[string]any{"event_ref": ref}, http.StatusConflict, "call_in_open_case")
	if digs(dup, "error", "detail", "case_id") != id {
		t.Fatalf("the refusal names the open case: %v", dup)
	}
	if n := c5Count(t, db, `SELECT count(*) FROM agent_alert WHERE workspace_id = ?`, ws); n != alerts {
		t.Fatalf("alerts went from %d to %d: opening a case makes none", alerts, n)
	}

	if code, body = arCall(t, api, http.MethodGet, "/cases/"+id, tokA, nil); code != http.StatusOK {
		t.Fatalf("read: %d %v", code, body)
	}
	who := digl(body, "data", "attribution", "identities")
	if len(digl(body, "data", "alerts")) != 0 || len(who) != 1 || digs(who[0], "principal_arn") != c5Role ||
		len(digl(body, "data", "attribution", "access_keys")) != 1 || digs(body, "data", "attribution", "access_keys", 0) != c5CIKey {
		t.Fatalf("the caller comes from the call: %v", dig(body, "data", "attribution"))
	}
	if notes := digl(body, "data", "notes"); len(notes) != 1 || digs(notes[0], "body") != "Why was this run?" {
		t.Fatalf("the opening note: %v", notes)
	}
	if pins := digl(body, "data", "evidence"); len(pins) != 1 || digs(pins[0], "event_id") != first["eventID"] {
		t.Fatalf("the call is pinned: %v", pins)
	}

	for _, st := range digl(body, "data", "summary", "next_steps") {
		if digs(st, "action") == services.CaseStepStopAccess && digs(st, "connector_id") != a.g.conn.String() {
			t.Fatalf("the stop step names the call's account: %v", st)
		}
	}

	// The timeline: the call and its session's other call, never the attacker's.
	if code, body = arCall(t, api, http.MethodGet, "/cases/"+id+"/timeline", tokA, nil); code != http.StatusOK {
		t.Fatalf("timeline: %d %v", code, body)
	}
	seen := map[string]bool{}
	for _, e := range digl(body, "data") {
		seen[digs(e, "event_name")] = true
		if p, _ := dig(e, "pinned").(bool); p != (digs(e, "id") == ref.String()) {
			t.Fatalf("only the call it was opened from is pinned: %v", e)
		}
	}
	if len(seen) != 2 || !seen["DescribeVpcs"] || !seen["DescribeSubnets"] || dig(body, "meta", "scope", "reason") != nil {
		t.Fatalf("timeline of the call's session: %v %v", seen, dig(body, "meta", "scope"))
	}
	if code, _ = arCall(t, api, http.MethodGet, "/cases/"+id, tokB, nil); code != http.StatusNotFound {
		t.Fatalf("another workspace reads the case: %d", code)
	}
	if code, body = arCall(t, api, http.MethodGet, "/cases?q=DescribeVpcs", tokA, nil); code != http.StatusOK || len(digl(body, "data")) != 1 {
		t.Fatalf("the case is found by its call: %d %v", code, body)
	}

	// Closed, the call can start another case.
	if code, body = arCall(t, api, http.MethodPost, "/cases/"+id+"/close", tokA, map[string]any{"outcome": "benign", "reason": "expected"}); code != http.StatusOK {
		t.Fatalf("close: %d %v", code, body)
	}
	if code, body = arCall(t, api, http.MethodPost, "/cases", tokA, map[string]any{"event_ref": ref, "title": "Again"}); code != http.StatusCreated ||
		digs(body, "data", "title") != "Again" || digs(body, "data", "severity") != "medium" {
		t.Fatalf("after a close: %d %v", code, body)
	}
	again := digs(body, "data", "id")

	// Removing the integration takes the case off the current list, then closes it.
	listed := func() int {
		_, body := arCall(t, api, http.MethodGet, "/cases", tokA, nil)
		return len(digl(body, "data"))
	}
	open := listed()
	if err := db.Exec(`UPDATE cloud_connector SET status = 'revoked' WHERE workspace_id = ? AND id = ?`, ws, a.g.conn).Error; err != nil {
		t.Fatal(err)
	}
	if now := listed(); now >= open || c5Count(t, db, `SELECT count(*) FROM agent_case WHERE workspace_id = ? AND id = ? AND state = 'open'`, ws, again) != 1 {
		t.Fatalf("a removed integration's cases aren't current: %d open cases listed, %d before", now, open)
	}
	if _, err := services.ArchiveAWSIntegration(context.Background(), db, ws, a.g.conn, &a.g.author, nil); err != nil {
		t.Fatalf("archive: %v", err)
	}
	var state, outcome string
	db.Raw(`SELECT state FROM agent_case WHERE workspace_id = ? AND id = ?`, ws, again).Scan(&state)
	db.Raw(`SELECT outcome FROM agent_case WHERE workspace_id = ? AND id = ?`, ws, again).Scan(&outcome)
	if state != "closed" || outcome != "integration_removed" {
		t.Fatalf("after the removal: %s %s", state, outcome)
	}
}

// GET /alerts names the case each alert is in, and null for an alert in none,
// from the caller's own workspace only.
func TestC5AlertListNamesItsCase(t *testing.T) {
	db := igaDB(t)
	c4Setup(t, db)
	if ok, reason := services.AgentCasesStatus(db); !ok {
		t.Skipf("case schema not present: %s", reason)
	}
	a, b := c4NewWorld(t, db, "c5-alert-case-a"), c4NewWorld(t, db, "c5-alert-case-b")
	ws := a.g.ws
	api := p3NewOwnersAPI(t, db)
	const scopes = "governance:read governance:enforce"
	tokA, tokB := api.token(ws, a.g.author, a.g.authorMember, scopes), api.token(b.g.ws, b.g.author, b.g.authorMember, scopes)

	base := time.Now().UTC().Add(-45 * time.Minute).Truncate(time.Second)
	loud := &c5Fixture{base: base, ident: c5Session("attacker-sess", c5AttackerKey, base.Add(-5*time.Minute)), ip: c4IndicatorIP, ua: "python-requests/2.31"}
	obj := map[string]any{"bucketName": "acme-backups", "key": "probe/marker.txt"}
	c5Post(t, a,
		loud.rec(300, "s3.amazonaws.com", "PutObject", map[string]any{"requestParameters": obj, "eventCategory": "Data"}),
		loud.rec(330, "s3.amazonaws.com", "DeleteObject", map[string]any{"requestParameters": obj, "eventCategory": "Data"}))

	list := func(tok string) []any {
		t.Helper()
		code, body := arCall(t, api, http.MethodGet, "/alerts", tok, nil)
		if code != http.StatusOK {
			t.Fatalf("list: %d %v", code, body)
		}
		return digl(body, "data")
	}
	rows := list(tokA)
	if len(rows) == 0 {
		t.Fatal("no alert was raised")
	}
	for _, r := range rows {
		var want struct {
			ID     uuid.UUID
			Number int
			Title  string
			State  string
		}
		if err := db.Raw(`SELECT c.id, c.number, c.title, c.state FROM agent_case_alert ca JOIN agent_case c ON c.id = ca.case_id
			WHERE ca.workspace_id = ? AND ca.alert_id = ?`, ws, digs(r, "id")).Scan(&want).Error; err != nil {
			t.Fatal(err)
		}
		if n, _ := dig(r, "case", "number").(float64); digs(r, "case", "id") != want.ID.String() || int(n) != want.Number ||
			digs(r, "case", "title") != want.Title || digs(r, "case", "state") != want.State {
			t.Fatalf("the alert names its case: %v, want %+v", dig(r, "case"), want)
		}
	}
	loose := digs(rows[0], "id")
	if err := db.Exec(`DELETE FROM agent_case_alert WHERE workspace_id = ? AND alert_id = ?`, ws, loose).Error; err != nil {
		t.Fatal(err)
	}
	for _, r := range list(tokA) {
		if v, sent := r.(map[string]any)["case"]; digs(r, "id") == loose && (!sent || v != nil) {
			t.Fatalf("an alert in no case says so: %v", v)
		}
	}
	if other := list(tokB); len(other) != 0 {
		t.Fatalf("another workspace lists the alerts: %v", other)
	}
}

// c5FromCallWorld is a workspace with the case and evidence schema, its author's
// token, and quiet, a caller whose calls raise no alert.
func c5FromCallWorld(t *testing.T, name string) (db *gorm.DB, w *c4World, api *p3OwnersAPI, tok string, quiet *c5Fixture) {
	t.Helper()
	db = igaDB(t)
	c4Setup(t, db)
	if ok, reason := services.AgentCasesStatus(db); !ok {
		t.Skipf("case schema not present: %s", reason)
	}
	w = c4NewWorld(t, db, name)
	p3Audit(t, db, w.g.ws)
	api = p3NewOwnersAPI(t, db)
	tok = api.token(w.g.ws, w.g.author, w.g.authorMember, "governance:read governance:enforce discovery:read")
	base := time.Now().UTC().Add(-45 * time.Minute).Truncate(time.Second)
	quiet = &c5Fixture{base: base, ip: "198.51.100.20", ua: "aws-cli/2.15.0"}
	return db, w, api, tok, quiet
}

// c5OpenFromCall opens a case on the call with this event id.
func c5OpenFromCall(t *testing.T, db *gorm.DB, w *c4World, api *p3OwnersAPI, tok, eventID string) uuid.UUID {
	t.Helper()
	code, body := arCall(t, api, http.MethodPost, "/cases", tok, map[string]any{"event_ref": c5EventRef(t, db, w.g.ws, eventID)})
	if code != http.StatusCreated {
		t.Fatalf("open from a call: %d %v", code, body)
	}
	return uuid.MustParse(digs(body, "data", "id"))
}

// The caller of a pinned call is a subject of its case like an alert's: they
// can't approve as the second person, the case is found by them, its stop
// options and its confidence come from the call, and the call's explanation
// names the case.
func TestC5CaseFromCallCallerIsASubject(t *testing.T) {
	db, a, api, tok, quiet := c5FromCallWorld(t, "c5-from-call-subject")
	ws := a.g.ws
	var email string
	db.Raw(`SELECT email FROM users WHERE id = ?`, a.g.approver).Scan(&email)
	name, _, _ := strings.Cut(email, "@")
	const key = "AKIAC5QUIETUSER00001"
	arn := "arn:aws:iam::" + c4Account + ":user/" + name
	identity, workload := uuid.New(), uuid.New()
	p3exec(t, db, `INSERT INTO cloud_identity (id, workspace_id, connector_id, kind, native_id, name) VALUES (?, ?, ?, 'iam_user', ?, ?)`,
		identity, ws, a.g.conn, arn, name)
	p3exec(t, db, `INSERT INTO cloud_workload (id, workspace_id, connector_id, identity_id, runtime_kind, native_id, name, region)
		VALUES (?, ?, ?, ?, 'lambda_function', ?, 'quiet-fn', 'us-east-1')`, workload, ws, a.g.conn, identity,
		"arn:aws:lambda:us-east-1:"+c4Account+":function:quiet-fn")
	quiet.ident = map[string]any{"type": "IAMUser", "arn": arn, "principalId": "AIDAC5QUIETUSER00001", "accountId": c4Account, "accessKeyId": key, "userName": name}
	call := quiet.rec(60, "ec2.amazonaws.com", "DescribeVpcs", nil)
	c5Post(t, a, call)
	id := c5OpenFromCall(t, db, a, api, tok, call["eventID"].(string))

	subject := func(user uuid.UUID, cases, identities []uuid.UUID) bool {
		t.Helper()
		var is bool
		if err := db.Transaction(func(tx *gorm.DB) error {
			var err error
			is, err = services.IsCaseSubject(tx, ws, user, cases, identities)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return is
	}
	if !subject(a.g.approver, []uuid.UUID{id}, nil) || !subject(a.g.approver, nil, []uuid.UUID{identity}) {
		t.Fatal("the caller of the pinned call is not seen as the case's subject")
	}
	if subject(a.g.author, []uuid.UUID{id}, []uuid.UUID{identity}) {
		t.Fatal("somebody else is the case's subject")
	}

	code, body := arCall(t, api, http.MethodGet, "/cases/"+id.String(), tok, nil)
	if code != http.StatusOK || digs(body, "data", "confidence") != "operator" {
		t.Fatalf("a case without an alert rests on a person's decision: %d %v", code, digs(body, "data", "confidence"))
	}
	for agent, want := range map[uuid.UUID]int{identity: 1, workload: 1, uuid.New(): 0} {
		if code, body = arCall(t, api, http.MethodGet, "/cases?agent="+agent.String(), tok, nil); code != http.StatusOK || len(digl(body, "data")) != want {
			t.Fatalf("cases of %s: %d %v, want %d", agent, code, digl(body, "data"), want)
		}
	}

	scopes, err := newACLab(t).svc.StopScopesFor(context.Background(), ws, "case", id)
	if err != nil {
		t.Fatal(err)
	}
	keyed := false
	for _, o := range scopes.Options {
		keyed = keyed || slices.Contains(o.AccessKeyIDs, key)
	}
	if !keyed || len(scopes.Unknown) != 0 {
		t.Fatalf("the caller's key can be stopped: %+v", scopes)
	}

	ref := c5EventRef(t, db, ws, call["eventID"].(string))
	if code, body = arCall(t, api, http.MethodGet, "/tracking/events/"+ref.String()+"/explain", tok, nil); code != http.StatusOK {
		t.Fatalf("explain: %d %v", code, body)
	}
	named, internal := false, regexp.MustCompile(`[a-z]+_[a-z_]+|\bS\d{2}\b|tracking/\d`)
	for _, st := range digl(body, "data", "statements") {
		if said := digs(st, "statement"); said == "" || internal.MatchString(said) {
			t.Errorf("a statement says a code: %q", said)
		}
		named = named || digs(st, "basis") == "no_alert" && strings.Contains(digs(st, "statement"), "1 incident holds it as evidence")
	}
	if !named {
		t.Fatalf("the explanation names the case that holds the call: %v", digl(body, "data", "statements"))
	}

	p3exec(t, db, `UPDATE agent_case SET state = 'closed', outcome = 'benign', closed_at = now(), closed_by = ? WHERE id = ?`, a.g.author, id)
	if subject(a.g.approver, []uuid.UUID{id}, []uuid.UUID{identity}) {
		t.Fatal("a closed case still has a subject")
	}
}

// Activity names what a call's request named and the AWS service that made it
// (AS-420), from CloudTrail records posted to the stream; a call that named
// nothing carries nothing, and a name is never taken for a resolved target.
func TestC5ActivityNamesTheRequestAndTheService(t *testing.T) {
	db, a, api, tok, quiet := c5FromCallWorld(t, "c5-activity-names")
	quiet.ident = c5Session("ops-run", c5CIKey, quiet.base.Add(-30*time.Minute))
	stream := quiet.rec(60, "logs.amazonaws.com", "CreateLogStream", map[string]any{
		"requestParameters": map[string]any{"logGroupName": "/aws/lambda/orders", "logStreamName": "2026/12/25/[$LATEST]1"}})
	plain := quiet.rec(70, "ec2.amazonaws.com", "DescribeRegions", nil)
	const key = "arn:aws:kms:us-east-1:111122223333:key/5f0c8a52-0000-4000-8000-000000000001"
	decrypt := quiet.rec(75, "kms.amazonaws.com", "Decrypt", map[string]any{
		"resources": []any{map[string]any{"ARN": key, "accountId": "111122223333", "type": "AWS::KMS::Key"}}})
	quiet.ident = map[string]any{"type": "AWSService", "invokedBy": "lambda.amazonaws.com"}
	assume := quiet.rec(80, "sts.amazonaws.com", "AssumeRole", map[string]any{
		"requestParameters": map[string]any{"roleArn": c5Role, "roleSessionName": "orders"}})
	quiet.ident = map[string]any{"type": "AWSAccount", "accountId": "999988887777", "principalId": "AROAEXTERNAL:scan"}
	outside := quiet.rec(90, "sts.amazonaws.com", "AssumeRole", map[string]any{
		"requestParameters": map[string]any{"roleArn": c5Role, "roleSessionName": "scan"}})
	c5Post(t, a, stream, plain, decrypt, assume, outside)

	code, body := arCall(t, api, http.MethodGet, "/tracking/events", tok, nil)
	if code != http.StatusOK {
		t.Fatalf("activity: %d %v", code, body)
	}
	seen := map[string]any{}
	for _, it := range digl(body, "data") {
		seen[digs(it, "event_id")] = it
	}
	item := func(rec map[string]any) any { return seen[rec["eventID"].(string)] }
	if got := digs(item(stream), "facts", "log_group"); got != "/aws/lambda/orders" || dig(item(stream), "target", "ref") != nil {
		t.Errorf("the log group is named, not resolved: %v", item(stream))
	}
	if digs(item(stream), "principal", "invoked_by") != "" {
		t.Errorf("no service made this call: %v", item(stream))
	}
	if got := digl(item(decrypt), "resources"); len(got) != 1 || got[0] != key || dig(item(decrypt), "target", "ref") != nil {
		t.Errorf("the key AWS listed on the call is named, not resolved: %v", item(decrypt))
	}
	if item(plain) == nil || dig(item(plain), "facts") != nil || dig(item(plain), "resources") != nil {
		t.Errorf("a call that named nothing: %v", item(plain))
	}
	if got := item(assume); digs(got, "principal", "ref") != "" || digs(got, "principal", "invoked_by") != "lambda.amazonaws.com" ||
		digs(got, "facts", "role_arn") != c5Role {
		t.Errorf("the service and the role it opened: %v", got)
	}
	if got := item(outside); digs(got, "principal", "ref") != "" || digs(got, "principal", "account_id") != "999988887777" {
		t.Errorf("a caller in another account is named by its account: %v", got)
	}

	// One call's own page says the same.
	ref := c5EventRef(t, db, a.g.ws, assume["eventID"].(string))
	if code, body = arCall(t, api, http.MethodGet, "/tracking/events/"+ref.String()+"/explain", tok, nil); code != http.StatusOK ||
		digs(body, "data", "event", "principal", "invoked_by") != "lambda.amazonaws.com" || digs(body, "data", "event", "facts", "role_arn") != c5Role {
		t.Errorf("explain: %d %v", code, dig(body, "data", "event"))
	}
}

// exclude_self leaves out AuthSec's everyday calls and nothing else (AS-422):
// its discovery role's reads and its own principal opening that role. What the
// role never does by design, whoever only looks like AuthSec, and a call an
// alert cites stay listed. Each row says when a call was proven AuthSec's own
// (AS-455), and never for one that only looks like it.
func TestC5ActivityWithoutAuthSecsRoutineCalls(t *testing.T) {
	const (
		platform  = "999988887777"
		userID    = "AIDAC5AUTHSECUSER001"
		discovery = "arn:aws:iam::111111111111:role/c5-discovery"
	)
	t.Setenv("AUTHSEC_AWS_DISCOVERY_PRINCIPAL_ARN", "arn:aws:iam::"+platform+":user/authsec-discovery")
	t.Setenv("AUTHSEC_AWS_DISCOVERY_PRINCIPAL_ID", userID)
	db, a, api, tok, quiet := c5FromCallWorld(t, "c5-activity-routine")
	p3exec(t, db, `UPDATE cloud_connector SET attrs = COALESCE(attrs, '{}'::jsonb) || jsonb_build_object('role_arn', ?::text) WHERE id = ?`, discovery, a.g.conn)
	session := func(role string) map[string]any {
		return map[string]any{"type": "AssumedRole", "principalId": "AROAC5" + role + ":scan", "accountId": c4Account,
			"arn": "arn:aws:sts::111111111111:assumed-role/" + role + "/scan", "accessKeyId": "ASIAC5DISCOVERY00001",
			"sessionContext": map[string]any{"sessionIssuer": map[string]any{"type": "Role", "principalId": "AROAC5" + role,
				"arn": "arn:aws:iam::111111111111:role/" + role, "accountId": c4Account, "userName": role}}}
	}
	outside := func(id string) map[string]any {
		return map[string]any{"type": "AWSAccount", "accountId": platform, "principalId": id}
	}
	// The session name AuthSec's scans use: the proof wants it with AuthSec's own principal id.
	scan := "authsec-discovery-" + strings.ReplaceAll(a.g.conn.String(), "-", "")[:16]
	open := map[string]any{"requestParameters": map[string]any{"roleArn": discovery, "roleSessionName": scan}}
	refused := map[string]any{"errorCode": "AccessDenied"}

	var recs []map[string]any
	var cases []struct {
		name string
		id   string
		kept bool
	}
	add := func(name string, kept bool, who map[string]any, source, call string, extra map[string]any) string {
		quiet.ident = who
		rec := quiet.rec(60+len(recs), source+".amazonaws.com", call, extra)
		recs = append(recs, rec)
		id := rec["eventID"].(string)
		cases = append(cases, struct {
			name string
			id   string
			kept bool
		}{name, id, kept})
		return id
	}
	own := session("c5-discovery")
	add("a scan's read", false, own, "ec2", "DescribeRegions", nil)
	add("a scan's refused read", false, own, "ec2", "DescribeInstances", refused)
	add("a read whose name carries a date", false, own, "lambda", "GetPolicy20150331v2", nil)
	add("what Lambda is refused for it", false, func() map[string]any {
		who := session("c5-discovery")
		who["invokedBy"] = "lambda.amazonaws.com"
		return who
	}(), "kms", "Decrypt", refused)
	add("AuthSec opening its role", false, outside(userID), "sts", "AssumeRole", open)
	cited := add("a read an alert cites", true, own, "ec2", "DescribeNetworkInterfaces", nil)
	add("a change by the read-only role", true, own, "ec2", "TerminateInstances", nil)
	add("a refused secret read by it", true, own, "secretsmanager", "GetSecretValue", refused)
	add("a refused read its template denies", true, own, "ssm", "GetParameterHistory", refused)
	add("a denied read named Describe", true, own, "cognito-idp", "DescribeUserPoolClient", refused)
	add("its own decrypt", true, own, "kms", "Decrypt", refused)
	add("a Describe call that returns keys", true, own, "ec2", "DescribeVpnConnections", nil)
	add("a List call AuthSec never makes", true, own, "cognito-idp", "ListUsers", refused)
	add("a read that could be of any rule", true, own, "events", "ListTargetsByRule", nil)
	add("a log search", true, own, "logs", "StartQuery", refused)
	add("a call that hands out credentials", true, own, "sts", "GetSessionToken", nil)
	add("a read AuthSec never makes", true, own, "logs", "GetLogEvents", nil)
	add("a role named like AuthSec's", true, session("AuthSec-c5-discovery"), "ec2", "DescribeRegions", nil)
	add("another caller of AuthSec's account", true, outside("AIDAC5SOMEONEELSE001"), "sts", "AssumeRole", open)
	add("a federated user who chose the role's ARN as a name", true, map[string]any{"type": "SAMLUser", "principalId": "idp:x", "userName": discovery},
		"sts", "AssumeRoleWithSAML", map[string]any{"requestParameters": map[string]any{"roleArn": c5Role}})
	c5Post(t, a, recs...)
	// Any alert of the workspace will do, as long as it cites that read alone.
	p3exec(t, db, `UPDATE agent_alert SET evidence = '[]'::jsonb WHERE workspace_id = ?`, a.g.ws)
	res := db.Exec(`UPDATE agent_alert SET evidence = jsonb_build_array(jsonb_build_object('event_id', ?::text)), last_seen = now()
		WHERE id = (SELECT id FROM agent_alert WHERE workspace_id = ? ORDER BY id LIMIT 1)`, cited, a.g.ws)
	if res.Error != nil || res.RowsAffected != 1 {
		t.Fatalf("no alert to cite the call with: %v", res.Error)
	}

	proven := map[string]string{}
	list := func(query string, applied bool) map[string]bool {
		t.Helper()
		code, body := arCall(t, api, http.MethodGet, "/tracking/events"+query, tok, nil)
		if code != http.StatusOK || dig(body, "meta", "exclude_self") != applied {
			t.Fatalf("%q: %d %v", query, code, body)
		}
		seen := map[string]bool{}
		for _, it := range digl(body, "data") {
			seen[digs(it, "event_id")] = true
			proven[query+digs(it, "event_id")] = digs(it, "own_activity")
		}
		return seen
	}
	all, others := list("", false), list("?exclude_self=true", true)
	want := map[string]string{
		"a scan's read":                                       services.OwnCallByRole,
		"AuthSec opening its role":                            services.OwnCallDiscoveryOpened,
		"a change by the read-only role":                      "",
		"a role named like AuthSec's":                         "",
		"another caller of AuthSec's account":                 "",
		"a federated user who chose the role's ARN as a name": "",
	}
	for _, c := range cases {
		own, checked := want[c.name]
		if checked && proven[c.id] != own {
			t.Errorf("%s: own_activity %q, want %q", c.name, proven[c.id], own)
		}
		if c.kept && proven["?exclude_self=true"+c.id] != proven[c.id] {
			t.Errorf("%s: own_activity %q with the filter and %q without", c.name, proven["?exclude_self=true"+c.id], proven[c.id])
		}
	}
	for _, c := range cases {
		if !all[c.id] || others[c.id] != c.kept {
			t.Errorf("%s: listed %v, without AuthSec's routine calls %v, want %v", c.name, all[c.id], others[c.id], c.kept)
		}
	}
	if code, _ := arCall(t, api, http.MethodGet, "/tracking/events?exclude_self=yes", tok, nil); code != http.StatusBadRequest {
		t.Errorf("a value that is neither: %d", code)
	}
}

// A caller the inventory doesn't hold is named by the call, never by an alert
// id that doesn't exist.
func TestC5CaseFromCallUnknownCallerNamesTheCall(t *testing.T) {
	db, a, api, tok, quiet := c5FromCallWorld(t, "c5-from-call-unknown")
	quiet.ident = c5Session("ops-run", c5CIKey, quiet.base.Add(-30*time.Minute))
	call := quiet.rec(60, "ec2.amazonaws.com", "DescribeVpcs", nil)
	c5Post(t, a, call)
	id := c5OpenFromCall(t, db, a, api, tok, call["eventID"].(string))
	scopes, err := newACLab(t).svc.StopScopesFor(context.Background(), a.g.ws, "case", id)
	if err != nil {
		t.Fatal(err)
	}
	if un := scopes.Unknown; len(un) != 1 || un[0].AlertID != nil || un[0].EventRef == nil ||
		*un[0].EventRef != c5EventRef(t, db, a.g.ws, call["eventID"].(string)) {
		t.Fatalf("unresolved caller: %+v", scopes.Unknown)
	}
}

// A call has one open case: a closed case of it can't reopen beside another,
// and an alert that turns out to cite it joins the case instead of opening one.
func TestC5CaseFromCallStaysOneCase(t *testing.T) {
	db, a, api, tok, loud := c5FromCallWorld(t, "c5-from-call-one")
	ws := a.g.ws
	loud.ident, loud.ip, loud.ua = c5Session("attacker-sess", c5AttackerKey, loud.base.Add(-5*time.Minute)), c4IndicatorIP, "python-requests/2.31"
	obj := map[string]any{"bucketName": "acme-backups", "key": "probe/marker.txt"}
	put := loud.rec(300, "s3.amazonaws.com", "PutObject", map[string]any{"requestParameters": obj, "eventCategory": "Data"})
	del := loud.rec(330, "s3.amazonaws.com", "DeleteObject", map[string]any{"requestParameters": obj, "eventCategory": "Data"})
	c5Post(t, a, put, del)
	rows := c5Alerts(t, db, ws)
	if len(rows) == 0 {
		t.Fatal("no alert was raised")
	}

	// The race: the calls are recorded, a person opens a case on one, and only
	// then is the alert that cites it written and clustered.
	type held struct {
		ID       uuid.UUID
		Evidence string
	}
	var alerts []held
	if err := db.Raw(`SELECT id, evidence::text AS evidence FROM agent_alert WHERE workspace_id = ?`, ws).Scan(&alerts).Error; err != nil {
		t.Fatal(err)
	}
	p3exec(t, db, `DELETE FROM agent_case WHERE workspace_id = ?`, ws)
	p3exec(t, db, `UPDATE agent_alert SET evidence = '[]'::jsonb WHERE workspace_id = ?`, ws)
	cited := ""
	for _, r := range []map[string]any{put, del} {
		if strings.Contains(alerts[0].Evidence, r["eventID"].(string)) {
			cited = r["eventID"].(string)
		}
	}
	if cited == "" {
		t.Fatalf("the alert cites neither call: %s", alerts[0].Evidence)
	}
	first := c5OpenFromCall(t, db, a, api, tok, cited)

	closeCase := func(id uuid.UUID) {
		t.Helper()
		if code, body := arCall(t, api, http.MethodPost, "/cases/"+id.String()+"/close", tok, map[string]any{"outcome": "benign", "reason": "expected"}); code != http.StatusOK {
			t.Fatalf("close: %d %v", code, body)
		}
	}
	reopen := func(id uuid.UUID) (int, map[string]any) {
		t.Helper()
		return arCall(t, api, http.MethodPost, "/cases/"+id.String()+"/reopen", tok, map[string]any{"reason": "look again"})
	}
	closeCase(first)
	second := c5OpenFromCall(t, db, a, api, tok, cited)
	if code, body := reopen(first); code != http.StatusConflict || errCode(body) != "call_in_open_case" || digs(body, "error", "detail", "case_id") != second.String() {
		t.Fatalf("a second open case of one call: %d %v", code, body)
	}
	closeCase(second)
	if code, body := reopen(first); code != http.StatusOK {
		t.Fatalf("reopen with no other open case: %d %v", code, body)
	}

	for _, x := range alerts {
		p3exec(t, db, `UPDATE agent_alert SET evidence = ?::jsonb WHERE id = ?`, x.Evidence, x.ID)
	}
	if _, err := services.NewAgentCaseService(db).ClusterPending(context.Background(), ws); err != nil {
		t.Fatal(err)
	}
	joined := false
	for _, r := range c5Alerts(t, db, ws) {
		if r.ID == alerts[0].ID {
			joined = r.CaseID != nil && *r.CaseID == first && r.JoinStrength != nil && *r.JoinStrength == "strong" && strings.Contains(r.Matched, cited)
		}
	}
	if !joined {
		t.Fatalf("the alert joins the case opened on its call: %+v", c5Alerts(t, db, ws))
	}
	code, body := arCall(t, api, http.MethodGet, "/cases/"+first.String(), tok, nil)
	why := ""
	for _, x := range digl(body, "data", "alerts") {
		if digs(x, "id") == alerts[0].ID.String() {
			why = digs(x, "why")
		}
	}
	if code != http.StatusOK || !strings.Contains(why, "it cites the call this incident was opened on") {
		t.Fatalf("why it joined: %d %q", code, why)
	}
}

// severity and note describe a case opened from a call; beside alerts they are
// refused, never dropped.
func TestC5CreateCaseRefusesWhatItWouldIgnore(t *testing.T) {
	_, _, api, tok, _ := c5FromCallWorld(t, "c5-from-call-ignored")
	for field, v := range map[string]string{"severity": "high", "note": "why"} {
		code, body := arCall(t, api, http.MethodPost, "/cases", tok, map[string]any{"alert_ids": []uuid.UUID{uuid.New()}, field: v})
		if code != http.StatusBadRequest || digs(body, "error", "detail", "parameter") != field {
			t.Fatalf("%s with alert_ids: %d %v", field, code, body)
		}
	}
}
