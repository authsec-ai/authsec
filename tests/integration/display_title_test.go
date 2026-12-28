package integration

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/services"
)

func dtExec(t *testing.T, db *gorm.DB, sql string, args ...any) {
	t.Helper()
	if err := db.Exec(sql, args...).Error; err != nil {
		t.Fatal(err)
	}
}

// What an incident is called is written from its evidence whenever it is read,
// the same in the queue, the preview, the alert, the case and its export. The
// stored title and a person's own title stay as they are.
func TestDisplayTitlesFromEvidence(t *testing.T) {
	db := igaDB(t)
	c4Setup(t, db)
	if ok, reason := services.AgentCasesStatus(db); !ok {
		t.Skipf("case schema not present: %s", reason)
	}
	w := c4NewWorld(t, db, "display-titles")
	ws := w.g.ws
	p3Audit(t, db, ws)
	api := p3NewOwnersAPI(t, db)
	tok := api.token(ws, w.g.author, w.g.authorMember, "governance:read governance:enforce")
	base := time.Now().UTC().Add(-45 * time.Minute).Truncate(time.Second)

	// An attacker's refused model call, and a deployment that writes a role's
	// inline policy through CloudFormation.
	model := &c5Fixture{base: base, ident: c5Session("model-run", c5AttackerKey, base.Add(-5*time.Minute)), ip: c4IndicatorIP, ua: "python-requests/2.31"}
	c5Post(t, w, model.rec(10, "bedrock.amazonaws.com", "Converse", map[string]any{"errorCode": "AccessDeniedException",
		"requestParameters": map[string]any{"modelId": "arn:aws:bedrock:us-east-1:" + c4Account + ":inference-profile/us.amazon.nova-lite-v1:0"}}))
	ident := c5Session("deploy-run", c5CIKey, base.Add(-30*time.Minute))
	ident["invokedBy"] = "cloudformation.amazonaws.com"
	deploy := &c5Fixture{base: base, ident: ident, ip: "cloudformation.amazonaws.com", ua: "cloudformation.amazonaws.com"}
	put := deploy.rec(60, "iam.amazonaws.com", "PutRolePolicy", map[string]any{"requestParameters": map[string]any{"roleName": "example-app",
		"policyName": "app-access", "policyDocument": `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`}})
	c5Post(t, w, put)
	role, fn := uuid.New(), uuid.New()
	dtExec(t, db, `INSERT INTO cloud_identity (id, workspace_id, connector_id, kind, native_id, name) VALUES (?, ?, ?, 'iam_role', ?, 'example-app')`,
		role, ws, w.g.conn, "arn:aws:iam::"+c4Account+":role/service/example-app")
	dtExec(t, db, `INSERT INTO cloud_workload (id, workspace_id, connector_id, runtime_kind, native_id, name, identity_id) VALUES (?, ?, ?, 'lambda_function', ?, 'example-api', ?)`,
		fn, ws, w.g.conn, "arn:aws:lambda:us-east-1:"+c4Account+":function:example-api", role)

	// A caller that was not signed in: refused twice, then reads one object twice.
	anon := &c5Fixture{base: base, ident: map[string]any{"type": "AWSAccount", "principalId": "", "accountId": "anonymous"}, ip: "203.0.113.90", ua: "curl/8.6"}
	object := func(key string, extra map[string]any) map[string]any {
		r := map[string]any{"eventCategory": "Data", "readOnly": true, "requestParameters": map[string]any{"bucketName": "example-docs", "key": key}}
		for k, v := range extra {
			r[k] = v
		}
		return r
	}
	refusedRead := map[string]any{"errorCode": "AccessDenied"}
	c5Post(t, w, anon.rec(100, "s3.amazonaws.com", "GetObject", object("private/notes.txt", refusedRead)),
		anon.rec(110, "s3.amazonaws.com", "GetObject", object("private/other.txt", refusedRead)),
		anon.rec(120, "s3.amazonaws.com", "GetObject", object("public/report.pdf", nil)),
		anon.rec(130, "s3.amazonaws.com", "GetObject", object("public/report.pdf", nil)))

	// As the releases that cut a model id at its last ":" stored them.
	const old = "Role `c5-app` (IAM role) was refused `bedrock:Converse` on model `0`"
	dtExec(t, db, `UPDATE agent_alert SET title = ? WHERE workspace_id = ? AND evidence @> '[{"name":"Converse"}]'`, old, ws)
	dtExec(t, db, `UPDATE agent_case c SET title = ? WHERE workspace_id = ? AND EXISTS (SELECT 1 FROM agent_case_alert ca JOIN agent_alert a
		ON a.workspace_id = ca.workspace_id AND a.id = ca.alert_id WHERE ca.workspace_id = c.workspace_id AND ca.case_id = c.id AND a.title = ?)`, old, ws, old)

	read := func(path string) any {
		t.Helper()
		code, body := arCall(t, api, http.MethodGet, path, tok, nil)
		if code != http.StatusOK {
			t.Fatalf("%s: %d %v", path, code, body)
		}
		return dig(body, "data")
	}
	titled := func(where string, v any, title, source string) {
		t.Helper()
		if digs(v, "display_title") != title || digs(v, "title_source") != source {
			t.Fatalf("%s: %q (%s), want %q (%s)", where, digs(v, "display_title"), digs(v, "title_source"), title, source)
		}
	}
	const denied = "Bedrock model request denied: us.amazon.nova-lite-v1:0"
	var modelCase, roleCase, anonCase string
	for _, c := range digl(read("/cases")) {
		if strings.Contains(digs(c, "title"), "nonymous") {
			anonCase = digs(c, "id")
			titled("queue", c, "Anonymous caller read report.pdf twice", "generated")
		} else if digs(c, "title") == old {
			modelCase = digs(c, "id")
			if got := digs(c, "display_title"); !strings.HasPrefix(got, denied) {
				t.Fatalf("queue: %q", got)
			}
		} else {
			roleCase = digs(c, "id")
			titled("queue", c, "Role example-app: inline policy app-access written through CloudFormation", "generated")
		}
	}
	if modelCase == "" || roleCase == "" || anonCase == "" {
		t.Fatalf("a case each: %v", digl(read("/cases")))
	}
	titled("case", read("/cases/"+anonCase), "Anonymous caller read report.pdf twice", "generated")
	detail := read("/cases/" + modelCase)
	name := digs(detail, "display_title")
	alert := digl(detail, "alerts")[0]
	titled("case", detail, name, "generated")
	titled("the case's alert", alert, name, "generated")
	if digs(detail, "title") != old || digs(alert, "title") != old {
		t.Fatalf("the stored titles changed: %v", detail)
	}
	titled("alert", read("/alerts/"+digs(alert, "id")), name, "generated")
	for _, a := range digl(read("/alerts")) {
		if digs(a, "title") == old {
			titled("alert list", a, name, "generated")
			titled("alert list, its case", dig(a, "case"), name, "generated")
		}
	}

	// Its export says the same, and exporting it again gives the same hash.
	sums := map[string]bool{}
	for range 2 {
		out, err := services.NewAgentCaseService(db).Export(context.Background(), ws, uuid.MustParse(modelCase), w.g.author)
		if err != nil {
			t.Fatal(err)
		}
		sums[out.SHA256] = true
		if b := string(out.Bundle); !strings.Contains(b, `"display_title":"`+name+`"`) || !strings.Contains(b, "`0`") {
			t.Fatalf("export: %s", b)
		}
	}
	if len(sums) != 1 {
		t.Fatal("an unchanged case exports the same")
	}

	// The dry run lists what reads otherwise, and changes nothing.
	reports, err := services.DisplayTitleReports(context.Background(), db, &ws, 100)
	if err != nil || len(reports) != 1 || reports[0].Truncated {
		t.Fatalf("report: %+v %v", reports, err)
	}
	kinds := map[string]int{}
	for _, x := range reports[0].Differences {
		if x.Stored == old && x.Display == name {
			kinds[x.Kind]++
		}
	}
	if kinds["alert"] != 1 || kinds["case"] != 1 || c5Count(t, db, `SELECT count(*) FROM agent_alert WHERE workspace_id = ? AND title = ?`, ws, old) != 1 {
		t.Fatalf("report: %+v", reports[0].Differences)
	}
	keys := digl(read("/access-keys/"+c5AttackerKey), "alerts")
	if len(keys) == 0 {
		t.Fatal("the key's alerts")
	}
	for _, a := range keys {
		if digs(a, "title") == old {
			titled("the key's alert", a, name, "generated")
		}
	}

	// The change apart from who deployed it: whose access, through what, what
	// runs as it, and nothing said of access that wasn't established.
	changes := digl(read("/cases/"+roleCase), "iam_changes")
	if len(changes) != 1 {
		t.Fatalf("one change: %v", changes)
	}
	ch := changes[0]
	if digs(ch, "changed", "name") != "example-app" || digs(ch, "changed", "identity_id") != role.String() || digs(ch, "caller", "name") != "c5-app" ||
		digs(ch, "through") != "cloudformation" || digs(ch, "policy_name") != "app-access" || digs(ch, "workloads", 0, "name") != "example-api" ||
		digs(ch, "event_ref") != c5EventRef(t, db, ws, put["eventID"].(string)).String() {
		t.Fatalf("the change: %v", ch)
	}
	if digs(ch, "assessment", "admin") != "not_admin" || digs(ch, "assessment", "effective_access") == "granted" {
		t.Fatalf("what it grants: %v", dig(ch, "assessment"))
	}

	// A person's words are never rewritten; the title AuthSec filled in is not theirs.
	dtExec(t, db, `UPDATE agent_case SET opened_by = ? WHERE workspace_id = ?`, w.g.author.String(), ws)
	titled("a person kept the alert's title", read("/cases/"+modelCase), name, "generated")
	dtExec(t, db, `UPDATE agent_case SET title = 'Model call from a scraper' WHERE workspace_id = ? AND id = ?`, ws, modelCase)
	titled("a person's title", read("/cases/"+modelCase), "Model call from a scraper", "analyst")
}

// A session that searches several log groups is one alert, and the queue, the
// alert, the case and its sentence say how many, not only the first.
func TestLogSearchTitlesCountTheGroups(t *testing.T) {
	db := igaDB(t)
	c4Setup(t, db)
	if ok, reason := services.AgentCasesStatus(db); !ok {
		t.Skipf("case schema not present: %s", reason)
	}
	w := c4NewWorld(t, db, "log-search-titles")
	ws := w.g.ws
	p3Audit(t, db, ws)
	api := p3NewOwnersAPI(t, db)
	tok := api.token(ws, w.g.author, w.g.authorMember, "governance:read")
	base := time.Now().UTC().Add(-45 * time.Minute).Truncate(time.Second)
	f := &c5Fixture{base: base, ident: c5Session("search-run", c5AttackerKey, base.Add(-5*time.Minute)), ip: "203.0.113.91", ua: "aws-cli/2.31"}
	var recs []map[string]any
	for i, group := range []string{"/example/app", "/example/api", "/example/web", "/example/app"} {
		recs = append(recs, f.rec(10+i, "logs.amazonaws.com", "FilterLogEvents", map[string]any{"readOnly": true,
			"requestParameters": map[string]any{"logGroupName": group, "filterPattern": `?AKIA ?"aws_secret_access_key"`}}))
	}
	c5Post(t, w, recs...)

	read := func(path string) any {
		t.Helper()
		code, body := arCall(t, api, http.MethodGet, path, tok, nil)
		if code != http.StatusOK {
			t.Fatalf("%s: %d %v", path, code, body)
		}
		return dig(body, "data")
	}
	const want = "Searched 3 log groups for credential-like text"
	alerts := 0
	for _, a := range digl(read("/alerts")) {
		if digs(a, "detection") == "R-LOG-SECRET-SEARCH" {
			alerts++
			if got := digs(a, "display_title"); got != want {
				t.Fatalf("alert list: %q", got)
			}
			if got := digs(read("/alerts/"+digs(a, "id")), "display_title"); got != want {
				t.Fatalf("alert: %q", got)
			}
		}
	}
	cases := digl(read("/cases"))
	if alerts != 1 || len(cases) != 1 || digs(cases[0], "display_title") != want {
		t.Fatalf("%d alerts, the queue: %v", alerts, cases)
	}
	detail := read("/cases/" + digs(cases[0], "id"))
	if got := digs(detail, "summary", "sentence"); digs(detail, "display_title") != want || !strings.Contains(got, " searched 3 log groups for credential-like text") {
		t.Fatalf("case: %q, %q", digs(detail, "display_title"), got)
	}
}

// A denied read of a parameter verified sensitive before the call is a medium
// recommendation and no alert. The same denial a day earlier, when it wasn't
// verified yet, is timeline only, and the explanation says why they differ. A
// successful read of another parameter stays its own fact.
func TestDeniedSensitiveReadIsExplained(t *testing.T) {
	db := igaDB(t)
	c4Setup(t, db)
	w := c4NewWorld(t, db, "denied-sensitive-read")
	ws := w.g.ws
	p3Audit(t, db, ws)
	api := p3NewOwnersAPI(t, db)
	tok := api.token(ws, w.g.author, w.g.authorMember, "governance:read governance:enforce")
	base := time.Now().UTC().Add(-45 * time.Minute).Truncate(time.Second)
	arn := func(name string) string { return "arn:aws:ssm:us-east-1:" + c4Account + ":parameter" + name }
	for name, sensitivity := range map[string]string{"/example/ledger": "high", "/example/banner": "low"} {
		dtExec(t, db, `INSERT INTO cloud_resource (workspace_id, connector_id, kind, native_id, name, resource_account, sensitivity, sensitivity_source, classification_observed_at)
			VALUES (?, ?, 'ssm_parameter', ?, ?, ?, ?, 'aws_tag', ?)`, ws, w.g.conn, arn(name), name, c4Account, sensitivity, base.Add(-2*time.Hour))
	}
	f := &c5Fixture{base: base, ident: c5Session("app-run", c5CIKey, base.Add(-30*time.Minute)), ip: "198.51.100.20", ua: "aws-cli/2.15.0"}
	refused := func(name string) map[string]any {
		return map[string]any{"errorCode": "AccessDeniedException", "requestParameters": map[string]any{"name": name}, "readOnly": true,
			"errorMessage": "User: arn:aws:sts::" + c4Account + ":assumed-role/c5-app/app-run is not authorized to perform: ssm:GetParameter on resource: " +
				arn(name) + " because no identity-based policy allows the ssm:GetParameter action"}
	}
	earlier := f.rec(-24*3600, "ssm.amazonaws.com", "GetParameter", refused("/example/ledger"))
	banner := f.rec(0, "ssm.amazonaws.com", "GetParameter", map[string]any{"requestParameters": map[string]any{"name": "/example/banner"}, "readOnly": true,
		"resources": []map[string]any{{"ARN": arn("/example/banner"), "accountId": c4Account}}})
	denied := f.rec(5, "ssm.amazonaws.com", "GetParameter", refused("/example/ledger"))
	c5Post(t, w, earlier, banner, denied)

	if n := c5Count(t, db, `SELECT count(*) FROM agent_alert WHERE workspace_id = ?`, ws); n != 0 {
		t.Fatalf("%d live alerts", n)
	}
	judged := func(rec map[string]any, disposition, severity string) {
		t.Helper()
		c := trkState(t, db, ws, rec["eventID"].(string)).Candidate
		got := ""
		if c.Severity != nil {
			got = *c.Severity
		}
		if c.Evaluation != "persisted" || c.Disposition != disposition || got != severity {
			t.Fatalf("%s judged %s %q (%s), want %s %q", rec["eventID"], c.Disposition, got, c.Evaluation, disposition, severity)
		}
	}
	judged(denied, services.TrackingQueue, "medium")
	judged(earlier, services.TrackingTimeline, "")
	judged(banner, services.TrackingTimeline, "")

	explain := func(rec map[string]any) (any, map[string]string) {
		t.Helper()
		code, body := arCall(t, api, http.MethodGet, "/tracking/events/"+c5EventRef(t, db, ws, rec["eventID"].(string)).String()+"/explain", tok, nil)
		if code != http.StatusOK {
			t.Fatalf("explain: %d %v", code, body)
		}
		said := map[string]string{}
		for _, s := range digl(body, "data", "statements") {
			said[digs(s, "question")] += digs(s, "statement") + "\n"
		}
		return dig(body, "data"), said
	}
	d, said := explain(denied)
	for question, wants := range map[string][]string{
		"severity":         {"at medium severity", "AuthSec has known that since " + base.Add(-2*time.Hour).Format("2 Jan 2006, 15:04:05"), "it read no data"},
		"earlier_call":     {"record it without an alert", "the target wasn't verified as sensitive at that time: it was classified after the call"},
		"missing_for_high": {"No scope is known", "no verified run ID"},
		"before":           {"No GetParameter call that succeeded was on this call's target."},
		"alerts":           {"No alert cites this call"},
	} {
		for _, want := range wants {
			if !strings.Contains(said[question], want) {
				t.Errorf("%s: want %q in %q", question, want, said[question])
			}
		}
	}
	if digs(d, "suggested_title") != "c5-app attempted to read ledger" {
		t.Fatalf("title %q", digs(d, "suggested_title"))
	}
	if d, said = explain(banner); digs(d, "suggested_title") != "c5-app read banner" || said["earlier_call"] != "" {
		t.Fatalf("the banner read: %q %q", digs(d, "suggested_title"), said["earlier_call"])
	}
	// What the inventory says today never rewrites what the call was judged on.
	dtExec(t, db, `UPDATE cloud_resource SET sensitivity = 'low', classification_observed_at = now() WHERE workspace_id = ? AND native_id = ?`,
		ws, arn("/example/ledger"))
	if got := trkState(t, db, ws, denied["eventID"].(string)).Sensitivity; got.Value != "high" || !got.Verified || got.ValidAtEvent != "true" ||
		got.Current == nil || got.Current.Value != "low" {
		t.Fatalf("sensitivity at the time of the call: %+v (today %+v)", got, got.Current)
	}
	// How the earlier one was judged is said only from what was stored.
	dtExec(t, db, `DELETE FROM agent_tracking_decision WHERE workspace_id = ? AND event_id = ?`, ws, earlier["eventID"])
	if _, said = explain(denied); !strings.Contains(said["earlier_call"], "isn't recorded") {
		t.Fatalf("no stored decision: %q", said["earlier_call"])
	}

	if ok, reason := services.AgentCasesStatus(db); !ok {
		t.Skipf("case schema not present: %s", reason)
	}
	ref := c5EventRef(t, db, ws, denied["eventID"].(string))
	code, body := arCall(t, api, http.MethodPost, "/cases", tok, map[string]any{"event_ref": ref, "severity": "medium", "note": "Expected?"})
	if code != http.StatusCreated || digs(body, "data", "title") != "c5-app attempted to read ledger" {
		t.Fatalf("create: %d %v", code, body)
	}
	_, body = arCall(t, api, http.MethodGet, "/cases/"+digs(body, "data", "id"), tok, nil)
	if digs(body, "data", "display_title") != "c5-app attempted to read ledger" || digs(body, "data", "title_source") != "generated" {
		t.Fatalf("read: %q %q", digs(body, "data", "display_title"), digs(body, "data", "title_source"))
	}
	// Another parameter that ends the same: the short name would mean two.
	dtExec(t, db, `INSERT INTO cloud_resource (workspace_id, connector_id, kind, native_id, name, resource_account) VALUES (?, ?, 'ssm_parameter', ?, 'x', ?)`,
		ws, w.g.conn, arn("/other/ledger"), c4Account)
	if d, _ = explain(denied); digs(d, "suggested_title") != "c5-app attempted to read /example/ledger" {
		t.Fatalf("ambiguous: %q", digs(d, "suggested_title"))
	}
}

// A busy session never hides what came right before a call, or all that came
// after it: each direction is read outward and says when there is more.
func TestTrackingExplainReadsBothDirections(t *testing.T) {
	db := igaDB(t)
	c4Setup(t, db)
	w := c4NewWorld(t, db, "explain-window")
	ws := w.g.ws
	p3Audit(t, db, ws)
	api := p3NewOwnersAPI(t, db)
	tok := api.token(ws, w.g.author, w.g.authorMember, "governance:read governance:enforce")
	base := time.Now().UTC().Add(-45 * time.Minute).Truncate(time.Second)
	f := &c5Fixture{base: base, ident: c5Session("app-run", c5CIKey, base.Add(-30*time.Minute)), ip: "198.51.100.20", ua: "aws-cli/2.15.0"}
	read := func(at int) map[string]any {
		return f.rec(at, "ssm.amazonaws.com", "GetParameter", map[string]any{"requestParameters": map[string]any{"name": "/example/banner"}, "readOnly": true})
	}
	var recs []map[string]any
	for i := 1; i <= 230; i++ {
		recs = append(recs, read(-i))
	}
	at := read(0)
	recs = append(recs, at, read(3), read(1), read(2))
	c5Post(t, w, recs...)

	code, body := arCall(t, api, http.MethodGet, "/tracking/events/"+c5EventRef(t, db, ws, at["eventID"].(string)).String()+"/explain", tok, nil)
	if code != http.StatusOK {
		t.Fatalf("explain: %d %v", code, body)
	}
	before, after := digl(body, "data", "before"), digl(body, "data", "after")
	if len(before) != 100 || num(before[99], "offset_seconds") != -1 || dig(body, "data", "before_truncated") != true {
		t.Errorf("%d before, nearest %v, truncated %v", len(before), before[len(before)-1], dig(body, "data", "before_truncated"))
	}
	if len(after) != 3 || num(after[0], "offset_seconds") != 1 || dig(body, "data", "after_truncated") != false {
		t.Errorf("%d after: %v, truncated %v", len(after), after, dig(body, "data", "after_truncated"))
	}
	for _, s := range digl(body, "data", "statements") {
		if q, said := digs(s, "question"), digs(s, "statement"); q == "before" && !strings.HasPrefix(said, "At least 100 calls") ||
			q == "after" && !strings.HasPrefix(said, "3 calls") {
			t.Errorf("%s: %q", q, said)
		}
	}
}
