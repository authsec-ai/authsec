package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"

	platformCtrl "github.com/authsec-ai/authsec/controllers/platform"
	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/services"
)

// SecOps C4 (SPEC-authsec-iga-backend §5.1, §5.2, §6.4, §6.5): sanitized
// CloudTrail and GuardDuty fixtures shaped after the published ARTEX
// behaviour (§3) enter through the REAL ingest paths -- the event-stream
// endpoint (POST /authsec/ingest/aws/events with the connector's event
// secret) and the CloudTrail poll parser (awsdiscovery.TrailRecordFrom) --
// never as inserted rows. All credentials, accounts and addresses are test
// values (AWS documentation examples, documentation ranges); the indicator
// address is the one the spec publishes.

const (
	c4Account      = "111111111111"
	c4LeakedKey    = "AKIAIOSFODNN7EXAMPLE"
	c4LeakedUser   = "arn:aws:iam::111111111111:user/leaked-ci"
	c4IndicatorIP  = "103.54.154.40"
	c4MarkerSecret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	c4MarkerPass   = "c4-planted-marker-hunter2"
)

// c4World is one workspace with an event stream and the sinks installed.
type c4World struct {
	g      *p3Gov
	secret string
}

func c4Setup(t *testing.T, db *gorm.DB) *arResolver {
	t.Helper()
	if ok, reason := services.AgentAlertsStatus(db); !ok {
		t.Skipf("alert schema not present: %s", reason)
	}
	if ok, reason := services.AgentEvidenceStatus(db); !ok {
		t.Skipf("evidence schema not present: %s", reason)
	}
	services.ResetRuleCoverageCache()
	agentruntime.ResetSinks()
	t.Cleanup(agentruntime.ResetSinks)
	r := &arResolver{subj: map[string]agentruntime.Subject{}}
	agentruntime.SetResolver(r)
	// Evidence first, as cmd/main.go registers it.
	agentruntime.RegisterSink(services.NewAgentEvidenceSink(db))
	agentruntime.RegisterSink(services.NewAgentAlertSink(db))
	// GuardDuty findings reach C4 through C1's sink hook, as cmd/main.go
	// installs it.
	services.SetGuardDutyFindingSink(services.NewGuardDutyFindingSink(db))
	t.Cleanup(func() { services.SetGuardDutyFindingSink(nil) })
	return r
}

func c4NewWorld(t *testing.T, db *gorm.DB, name string) *c4World {
	t.Helper()
	g := p3NewGov(t, db, name)
	_, secret, _, err := services.NewAgentRuntimeIngestService(db).EnableOrRotate(context.Background(), g.ws, g.conn, g.author.String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return &c4World{g: g, secret: secret}
}

// c4Rec is one sanitized CloudTrail record.
func c4Rec(id string, at time.Time, source, name string, ident map[string]any, extra map[string]any) map[string]any {
	r := map[string]any{"eventVersion": "1.09", "eventID": id, "eventTime": at.UTC().Format(time.RFC3339), "eventSource": source,
		"eventName": name, "eventType": "AwsApiCall", "eventCategory": "Management", "recipientAccountId": c4Account,
		"awsRegion": "us-east-1", "sourceIPAddress": "198.51.100.20", "userAgent": "aws-cli/2.15.0", "userIdentity": ident}
	for k, v := range extra {
		r[k] = v
	}
	return r
}

func c4Leaked() map[string]any {
	return map[string]any{"type": "IAMUser", "arn": c4LeakedUser, "principalId": "AIDAEXAMPLELEAKED01", "accountId": c4Account,
		"accessKeyId": c4LeakedKey, "userName": "leaked-ci"}
}

func c4Envelope(rec map[string]any) map[string]any {
	src := strings.TrimSuffix(rec["eventSource"].(string), ".amazonaws.com")
	return map[string]any{"version": "0", "id": uuid.NewString(), "detail-type": "AWS API Call via CloudTrail",
		"source": "aws." + src, "account": c4Account, "region": "us-east-1", "time": rec["eventTime"], "detail": rec}
}

func c4Engine(db *gorm.DB) *gin.Engine {
	gin.SetMode(gin.TestMode)
	eng := gin.New()
	eng.POST("/authsec/ingest/aws/events", platformCtrl.NewAgentRuntimeIngestController(db).IngestAWSEvents)
	return eng
}

// c4Post sends events through the stream endpoint (a JSON array: the replay
// form the endpoint accepts).
func c4Post(t *testing.T, eng *gin.Engine, secret string, events ...map[string]any) (int, string) {
	t.Helper()
	raw, _ := json.Marshal(events)
	req := httptest.NewRequest(http.MethodPost, "/authsec/ingest/aws/events", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(services.AgentEventSecretHeader, secret)
	w := httptest.NewRecorder()
	eng.ServeHTTP(w, req)
	return w.Code, w.Body.String()
}

// c4Poll hands records through the CloudTrail poll parser and dispatches them
// as the scan does.
func c4Poll(t *testing.T, ws, conn uuid.UUID, recs ...map[string]any) {
	t.Helper()
	var evs []agentruntime.Event
	for _, r := range recs {
		raw, _ := json.Marshal(r)
		at, _ := time.Parse(time.RFC3339, r["eventTime"].(string))
		evs = append(evs, awsdiscovery.TrailRecordFrom(cttypes.Event{CloudTrailEvent: aws.String(string(raw)),
			EventId: aws.String(r["eventID"].(string)), EventName: aws.String(r["eventName"].(string)), EventTime: &at}).Event)
	}
	ctx := agentruntime.WithDelivery(context.Background(), agentruntime.Delivery{Kind: agentruntime.DeliveryCloudTrailPoll})
	if err := agentruntime.Dispatch(ctx, ws, conn, evs); err != nil {
		t.Fatal(err)
	}
}

// c4ARTEX is the attacker's sequence (§3) with a leaked long-term key, from
// the indicator address, plus an anonymous S3 probe.
func c4ARTEX(base time.Time) []map[string]any {
	var out []map[string]any
	add := func(sec int, source, name string, ident map[string]any, extra map[string]any) {
		r := c4Rec(fmt.Sprintf("c4-artex-%02d-%s", len(out), uuid.NewString()[:8]), base.Add(time.Duration(sec)*time.Second), source, name, ident, extra)
		if _, ok := extra["sourceIPAddress"]; !ok {
			r["sourceIPAddress"] = c4IndicatorIP
		}
		if _, ok := extra["userAgent"]; !ok {
			r["userAgent"] = "python-requests/2.31 " + c4MarkerSecret
		}
		out = append(out, r)
	}
	deny := map[string]any{"errorCode": "AccessDenied", "errorMessage": "User is not authorized; " + c4MarkerPass}
	// Sweeps services; the calls are refused.
	for i, c := range [][2]string{{"s3", "ListBuckets"}, {"secretsmanager", "ListSecrets"}, {"ssm", "DescribeParameters"},
		{"sns", "ListTopics"}, {"logs", "DescribeLogGroups"}, {"apigateway", "GetRestApis"}, {"ecr", "DescribeRepositories"},
		{"lambda", "ListFunctions20150331"}} {
		add(i*10, c[0]+".amazonaws.com", c[1], c4Leaked(), deny)
	}
	// Searches logs for credential-like strings, limit 1000.
	add(120, "logs.amazonaws.com", "FilterLogEvents", c4Leaked(), map[string]any{"requestParameters": map[string]any{
		"logGroupName": "/aws/lambda/payments", "limit": 1000, "filterPattern": `"AKIA" ?"password" ` + c4MarkerSecret}})
	// Lists secrets, then reads three.
	add(180, "secretsmanager.amazonaws.com", "ListSecrets", c4Leaked(), nil)
	for i, s := range []string{"prod/db", "prod/stripe", "prod/github"} {
		add(190+i*10, "secretsmanager.amazonaws.com", "GetSecretValue", c4Leaked(), map[string]any{
			"requestParameters": map[string]any{"secretId": s}, "readOnly": true})
	}
	// Writes then deletes to test storage (S3 data events).
	obj := map[string]any{"bucketName": "acme-backups", "key": "probe/" + c4MarkerSecret + ".txt"}
	add(300, "s3.amazonaws.com", "PutObject", c4Leaked(), map[string]any{"requestParameters": obj, "eventCategory": "Data"})
	add(330, "s3.amazonaws.com", "DeleteObject", c4Leaked(), map[string]any{"requestParameters": obj, "eventCategory": "Data"})
	// Reads S3 anonymously with a placeholder key.
	add(400, "s3.amazonaws.com", "GetObject", map[string]any{"type": "AWSAccount", "principalId": "", "accountId": "anonymous"},
		map[string]any{"requestParameters": map[string]any{"bucketName": "acme-public", "key": "zzz_nonexistent_abc.txt"},
			"eventCategory": "Data", "errorCode": "NoSuchKey", "sourceIPAddress": "203.0.113.77", "userAgent": "curl/8.4"})
	return out
}

type c4AlertRow struct {
	ID             uuid.UUID
	IdentityID     uuid.UUID
	Detection      string
	Severity       string
	Title          string
	SubjectLabel   string
	SubjectAI      bool
	AccessKeyID    string
	AccessKeyIDs   string
	SourceIP       string
	UserAgent      string
	EvidenceResult string
	CoverageState  string
	EventCount     int
	Evidence       string
	CreatedAt      time.Time
}

func c4Alerts(t *testing.T, db *gorm.DB, ws uuid.UUID) map[string]c4AlertRow {
	t.Helper()
	var rows []c4AlertRow
	if err := db.Raw(`SELECT id, identity_id, detection, severity, title, subject_label, subject_ai, access_key_id,
	                         access_key_ids::text AS access_key_ids, source_ip, user_agent, evidence_result, coverage_state,
	                         event_count, evidence::text AS evidence, created_at
	                    FROM agent_alert WHERE workspace_id = ? ORDER BY created_at`, ws).Scan(&rows).Error; err != nil {
		t.Fatal(err)
	}
	out := map[string]c4AlertRow{}
	for _, r := range rows {
		out[r.Detection] = r
	}
	return out
}

func TestC4ARTEXFixturesThroughStreamAndPoll(t *testing.T) {
	db := igaDB(t)
	c4Setup(t, db)
	a := c4NewWorld(t, db, "c4-artex-a")
	b := c4NewWorld(t, db, "c4-artex-b")
	eng := c4Engine(db)
	base := time.Now().UTC().Add(-40 * time.Minute).Truncate(time.Second)
	recs := c4ARTEX(base)
	var envs []map[string]any
	for _, r := range recs {
		envs = append(envs, c4Envelope(r))
	}
	if code, body := c4Post(t, eng, a.secret, envs...); code != http.StatusAccepted {
		t.Fatalf("stream ingest: %d %s", code, body)
	}
	// The same records again through the poll parser: one row each, no
	// alert counted twice.
	c4Poll(t, a.g.ws, a.g.conn, recs...)

	alerts := c4Alerts(t, db, a.g.ws)
	want := map[string]string{"R-REFUSED-SWEEP": "attempted", "R-LOG-SECRET-SEARCH": "succeeded", "R-SECRET-SWEEP": "succeeded",
		"R-WRITE-DELETE": "succeeded", "R-INDICATOR": "succeeded", "R-ANON-S3": "attempted"}
	for det, result := range want {
		al, ok := alerts[det]
		if !ok {
			t.Errorf("%s not raised; alerts %v", det, c4KeysOf(alerts))
			continue
		}
		if al.EvidenceResult != result {
			t.Errorf("%s: evidence_result %q, want %q", det, al.EvidenceResult, result)
		}
		if al.SubjectLabel != "unresolved" || al.SubjectAI || strings.Contains(al.Title, "not an agent") ||
			!(strings.Contains(al.Title, "not in AuthSec's inventory") || strings.HasPrefix(al.Title, "Anonymous caller")) {
			t.Errorf("%s: subject %q ai %v title %q", det, al.SubjectLabel, al.SubjectAI, al.Title)
		}
		if al.CoverageState == "" {
			t.Errorf("%s: no coverage state", det)
		}
		if det != "R-ANON-S3" && (al.AccessKeyID != c4LeakedKey || !strings.Contains(al.AccessKeyIDs, c4LeakedKey) || al.SourceIP != c4IndicatorIP) {
			t.Errorf("%s: key %q keys %s ip %q", det, al.AccessKeyID, al.AccessKeyIDs, al.SourceIP)
		}
		// Every cited evidence id resolves to a stored evidence record.
		var refs []struct {
			EventID string `json:"event_id"`
		}
		_ = json.Unmarshal([]byte(al.Evidence), &refs)
		if len(refs) == 0 {
			t.Errorf("%s: no evidence cited", det)
		}
		for _, r := range refs {
			if n := evCount(t, db, `SELECT count(*) FROM agent_evidence_event WHERE workspace_id = ? AND provider = 'aws' AND event_id = ?`,
				a.g.ws, r.EventID); n != 1 {
				t.Errorf("%s cites %s, which resolves to %d evidence rows", det, r.EventID, n)
			}
		}
	}
	if !strings.Contains(alerts["R-REFUSED-SWEEP"].Title, " was refused ") || !strings.Contains(alerts["R-LOG-SECRET-SEARCH"].Title, " searched ") {
		t.Errorf("claim boundaries: %q / %q", alerts["R-REFUSED-SWEEP"].Title, alerts["R-LOG-SECRET-SEARCH"].Title)
	}
	if alerts["R-REFUSED-SWEEP"].Severity != "high" || alerts["R-ANON-S3"].Severity != "medium" {
		t.Errorf("severities %s %s", alerts["R-REFUSED-SWEEP"].Severity, alerts["R-ANON-S3"].Severity)
	}
	if alerts["R-SECRET-SWEEP"].EventCount != 1 {
		t.Errorf("the poll replay counted again: %d", alerts["R-SECRET-SWEEP"].EventCount)
	}
	if n := evCount(t, db, `SELECT count(*) FROM agent_evidence_event WHERE workspace_id = ?`, a.g.ws); n != int64(len(recs)) {
		t.Errorf("evidence rows %d, want %d (stream and poll are one record each)", n, len(recs))
	}
	// Workspace B saw nothing.
	if n := evCount(t, db, `SELECT count(*) FROM agent_alert WHERE workspace_id = ?`, b.g.ws); n != 0 {
		t.Errorf("workspace B alerts: %d", n)
	}

	// Redaction (§8 "Evidence redaction"): no stored record, typed column,
	// alert or API answer carries the planted credential, the search
	// pattern's text or the error message; every v2 record verifies.
	type evRow struct {
		Body, RawHash, UserAgent string
		RecordVersion            int
	}
	var rows []evRow
	if err := db.Raw(`SELECT body::text AS body, raw_hash, user_agent, record_version FROM agent_evidence_event WHERE workspace_id = ?`,
		a.g.ws).Scan(&rows).Error; err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		for _, m := range []string{c4MarkerSecret, c4MarkerPass, `?\"password\"`, "not authorized"} {
			if strings.Contains(r.Body, m) || strings.Contains(r.UserAgent, m) {
				t.Errorf("stored evidence keeps %q: %s", m, r.Body)
			}
		}
		if r.RecordVersion != agentruntime.EvidenceRecordVersion || !agentruntime.VerifyRecordHash([]byte(r.Body), r.RawHash) {
			t.Errorf("record v%d does not verify against its hash", r.RecordVersion)
		}
	}
	var alertText string
	db.Raw(`SELECT string_agg(title || evidence::text || user_agent || principal_arn, ' ') FROM agent_alert WHERE workspace_id = ?`, a.g.ws).Scan(&alertText)
	if strings.Contains(alertText, c4MarkerSecret) || strings.Contains(alertText, c4MarkerPass) {
		t.Error("an alert keeps the planted marker")
	}
	api := p3NewOwnersAPI(t, db)
	tokA := api.token(a.g.ws, a.g.author, a.g.authorMember, "governance:read")
	tokB := api.token(b.g.ws, b.g.author, b.g.authorMember, "governance:read")
	for _, path := range []string{"/evidence?limit=500", "/evidence/calls?access_key_id=" + c4LeakedKey + "&limit=500"} {
		code, body := arCall(t, api, http.MethodGet, path, tokA, nil)
		raw, _ := json.Marshal(body)
		if code != http.StatusOK || strings.Contains(string(raw), c4MarkerSecret) || strings.Contains(string(raw), c4MarkerPass) {
			t.Errorf("GET %s: %d, or it carries the marker", path, code)
		}
	}

	// Evidence by key: A's calls in order; B sees none of them.
	code, body := arCall(t, api, http.MethodGet, "/evidence/calls?access_key_id="+c4LeakedKey+"&limit=500", tokA, nil)
	calls := digl(body, "data")
	if code != http.StatusOK || len(calls) != len(recs)-1 { // all but the anonymous call
		t.Fatalf("A's calls by key: %d %d", code, len(calls))
	}
	for i := 1; i < len(calls); i++ {
		if digs(body, "data", i-1, "event_time") > digs(body, "data", i, "event_time") {
			t.Fatal("calls are not in time order")
		}
	}
	if digs(body, "data", 0, "access_key_id") != c4LeakedKey || digs(body, "data", 0, "source_ip") != c4IndicatorIP {
		t.Errorf("typed columns: %v", calls[0])
	}
	if code, body := arCall(t, api, http.MethodGet, "/evidence/calls?access_key_id="+c4LeakedKey, tokB, nil); code != http.StatusOK || len(digl(body, "data")) != 0 {
		t.Errorf("B reads A's calls: %d %v", code, body)
	}
	// Keys: A lists the key with its places; B neither lists nor reads it.
	code, body = arCall(t, api, http.MethodGet, "/access-keys", tokA, nil)
	if code != http.StatusOK || len(digl(body, "data")) != 1 || digs(body, "data", 0, "access_key_id") != c4LeakedKey ||
		digs(body, "data", 0, "key_kind") != "long_term" {
		t.Fatalf("A lists keys: %d %v", code, body)
	}
	if code, body := arCall(t, api, http.MethodGet, "/access-keys/"+c4LeakedKey, tokA, nil); code != http.StatusOK || len(digl(body, "data", "alerts")) < 5 {
		t.Errorf("A reads the key: %d %v", code, body)
	}
	if code, body := arCall(t, api, http.MethodGet, "/access-keys", tokB, nil); code != http.StatusOK || len(digl(body, "data")) != 0 {
		t.Errorf("B lists A's key: %d %v", code, body)
	}
	if code, _ := arCall(t, api, http.MethodGet, "/access-keys/"+c4LeakedKey, tokB, nil); code != http.StatusNotFound {
		t.Errorf("B reads A's key: %d, want 404", code)
	}
	// Alerts grouped by the attacker's key.
	if code, body := arCall(t, api, http.MethodGet, "/alerts?access_key_id="+c4LeakedKey, tokA, nil); code != http.StatusOK || len(digl(body, "data")) < 5 {
		t.Errorf("A's alerts by key: %d %d", code, len(digl(body, "data")))
	}
	if code, body := arCall(t, api, http.MethodGet, "/alerts?access_key_id="+c4LeakedKey, tokB, nil); code != http.StatusOK || len(digl(body, "data")) != 0 {
		t.Errorf("B's alerts by A's key: %d %v", code, body)
	}
	// Rule coverage: every rule has a state; GuardDuty is unavailable with no
	// finding; the confirm rows say so.
	code, body = c4Call(t, api, "/coverage/rules", tokA)
	if code != http.StatusOK {
		t.Fatalf("coverage/rules: %d %v", code, body)
	}
	states := map[string]string{}
	for i := range digl(body, "data") {
		states[digs(body, "data", i, "id")] = digs(body, "data", i, "state")
	}
	if states["R-GUARDDUTY"] != "unavailable" || states["R-LOG-SECRET-SEARCH"] != "available" || states["D3"] != "available" ||
		states["R-ANON-S3"] != "available" {
		t.Errorf("rule states %v", states)
	}
}

// c4Call GETs /api/iga/v1<path> through the production chain.
func c4Call(t *testing.T, api *p3OwnersAPI, path, tok string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/iga/v1"+path, http.NoBody)
	req.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	api.eng.ServeHTTP(w, req)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func c4KeysOf(m map[string]c4AlertRow) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// TestC4NormalDayRaisesNoNewHighAlert: an established CI role and a console
// user doing what they did the day before raise no new high-severity alert
// (§8 "Alert evidence").
func TestC4NormalDayRaisesNoNewHighAlert(t *testing.T) {
	db := igaDB(t)
	r := c4Setup(t, db)
	w := c4NewWorld(t, db, "c4-normal-day")
	const ciRole = "arn:aws:iam::111111111111:role/ci-deploy"
	const alice = "arn:aws:iam::111111111111:user/alice"
	r.set(w.g.ws, ciRole, agentruntime.Subject{IdentityID: uuid.New(), ConnectorID: w.g.conn, Name: "ci-deploy"})
	r.set(w.g.ws, alice, agentruntime.Subject{IdentityID: uuid.New(), ConnectorID: w.g.conn, Name: "alice"})
	day := func(base time.Time, key string) []map[string]any {
		ci := map[string]any{"type": "AssumedRole", "arn": "arn:aws:sts::111111111111:assumed-role/ci-deploy/gh-run", "accountId": c4Account,
			"accessKeyId": key, "principalId": "AROACIDEPLOY:gh-run", "sessionContext": map[string]any{
				"sessionIssuer": map[string]any{"type": "Role", "arn": ciRole, "principalId": "AROACIDEPLOY"},
				"attributes":    map[string]any{"creationDate": base.Format(time.RFC3339)}}}
		user := map[string]any{"type": "IAMUser", "arn": alice, "principalId": "AIDAALICE", "accountId": c4Account,
			"accessKeyId": "ASIACONSOLE" + key[len(key)-6:], "userName": "alice"}
		var out []map[string]any
		add := func(sec int, ident map[string]any, src, name string, extra map[string]any) {
			rec := c4Rec(fmt.Sprintf("c4-day-%s-%02d", key, len(out)), base.Add(time.Duration(sec)*time.Second), src, name, ident, extra)
			rec["sourceIPAddress"], rec["userAgent"] = "198.51.100.30", "aws-cli/2.15.0"
			if ident["type"] == "IAMUser" {
				rec["sourceIPAddress"], rec["userAgent"] = "198.51.100.31", "Mozilla/5.0 (console)"
			}
			out = append(out, rec)
		}
		add(0, ci, "sts.amazonaws.com", "AssumeRole", map[string]any{"requestParameters": map[string]any{
			"roleArn": "arn:aws:iam::222222222222:role/deploy", "roleSessionName": "gh-run"}})
		add(5, ci, "lambda.amazonaws.com", "UpdateFunctionCode20150331v2", map[string]any{"requestParameters": map[string]any{"functionName": "api"}})
		add(10, ci, "lambda.amazonaws.com", "UpdateFunctionConfiguration20150331v2", map[string]any{"requestParameters": map[string]any{
			"functionName": "api", "role": "arn:aws:iam::111111111111:role/api-exec", "environment": map[string]any{"variables": map[string]any{"X": "1"}}}})
		add(15, ci, "secretsmanager.amazonaws.com", "GetSecretValue", map[string]any{"requestParameters": map[string]any{"secretId": "ci/token"}})
		add(20, ci, "cloudformation.amazonaws.com", "DescribeStacks", nil)
		add(25, ci, "s3.amazonaws.com", "PutObject", map[string]any{"requestParameters": map[string]any{"bucketName": "artifacts", "key": "build/" + key + ".zip"},
			"eventCategory": "Data"})
		add(40, user, "ec2.amazonaws.com", "DescribeInstances", nil)
		add(50, user, "s3.amazonaws.com", "ListBuckets", nil)
		add(60, user, "s3.amazonaws.com", "GetBucketPolicy", map[string]any{"requestParameters": map[string]any{"bucketName": "artifacts"}})
		add(70, user, "logs.amazonaws.com", "FilterLogEvents", map[string]any{"requestParameters": map[string]any{
			"logGroupName": "/aws/lambda/api", "filterPattern": "ERROR", "limit": 100}})
		return out
	}
	now := time.Now().UTC().Truncate(time.Second)
	// Day 1, two days ago (the sink's clock with it): the identities are new
	// and learn.
	sinkDay1 := services.NewAgentAlertSink(db).WithClock(func() time.Time { return now.Add(-50 * time.Hour) })
	agentruntime.ResetSinks() // also clears the resolver (L2: without it the sink saw nothing and the test passed vacuously)
	agentruntime.SetResolver(r)
	agentruntime.RegisterSink(services.NewAgentEvidenceSink(db))
	agentruntime.RegisterSink(sinkDay1)
	c4Poll(t, w.g.ws, w.g.conn, day(now.Add(-49*time.Hour), "ASIACIDAY1KEY000001")...)
	var before int64
	db.Raw(`SELECT count(*) FROM agent_alert WHERE workspace_id = ? AND severity = 'high'`, w.g.ws).Scan(&before)
	// Day 2, now: the same work, through the stream.
	agentruntime.ResetSinks() // also clears the resolver (L2: without it the sink saw nothing and the test passed vacuously)
	agentruntime.SetResolver(r)
	agentruntime.RegisterSink(services.NewAgentEvidenceSink(db))
	agentruntime.RegisterSink(services.NewAgentAlertSink(db))
	var envs []map[string]any
	for _, rec := range day(now.Add(-30*time.Minute), "ASIACIDAY2KEY000002") {
		envs = append(envs, c4Envelope(rec))
	}
	if code, body := c4Post(t, c4Engine(db), w.secret, envs...); code != http.StatusAccepted {
		t.Fatalf("stream ingest: %d %s", code, body)
	}
	var newHigh []c4AlertRow
	db.Raw(`SELECT detection, title, severity FROM agent_alert WHERE workspace_id = ? AND severity = 'high' AND created_at >= ?`,
		w.g.ws, now.Add(-time.Minute)).Scan(&newHigh)
	// N1-5 (review §2, §6.5.1): D1 runs for every principal, so the CI
	// role's daily GetSecretValue raises D1 every day (no declaration quiets
	// D1). Lab review 2026-12-11: the same call on the same secret from the
	// same user agent and place, a day later, is a recurrence -- counted on
	// day 1's open alert (recurrence_count), not a new alert and case.
	// Nothing may be new and high.
	if len(newHigh) != 0 {
		t.Errorf("a normal day opened %d new high alert(s): %+v (before: %d)", len(newHigh), newHigh, before)
	}
	var recurred int64
	db.Raw(`SELECT COALESCE(sum(recurrence_count), 0) FROM agent_alert WHERE workspace_id = ? AND detection = 'D1'
	          AND title LIKE '%ci-deploy%'`, w.g.ws).Scan(&recurred)
	if recurred < 1 {
		t.Errorf("the CI role's daily D1 was not counted as a recurrence on day 1's alert (recurrence_count %d)", recurred)
	}
}

func c4GuardDuty(id, account, key string, updated time.Time, sev float64) map[string]any {
	return map[string]any{"version": "0", "id": uuid.NewString(), "detail-type": "GuardDuty Finding", "source": "aws.guardduty",
		"account": account, "region": "us-east-1", "time": updated.Format(time.RFC3339),
		"detail": map[string]any{"schemaVersion": "2.0", "accountId": account, "region": "us-east-1", "id": id,
			"arn":  "arn:aws:guardduty:us-east-1:" + account + ":detector/d/finding/" + id,
			"type": "UnauthorizedAccess:IAMUser/MaliciousIPCaller.Custom", "severity": sev,
			"title": "API called from a known malicious IP", "description": "free text " + c4MarkerPass,
			"createdAt": updated.Add(-time.Hour).Format(time.RFC3339Nano), "updatedAt": updated.Format(time.RFC3339Nano),
			"resource": map[string]any{"resourceType": "AccessKey", "accessKeyDetails": map[string]any{"accessKeyId": key,
				"principalId": "AIDAEXAMPLELEAKED01", "userName": "leaked-ci", "userType": "IAMUser"}},
			"service": map[string]any{"archived": false, "count": 2, "action": map[string]any{"actionType": "AWS_API_CALL",
				"awsApiCallAction": map[string]any{"api": "ListBuckets", "serviceName": "s3.amazonaws.com",
					"remoteIpDetails": map[string]any{"ipAddressV4": c4IndicatorIP}}}}}}
}

func TestC4GuardDutyThroughStream(t *testing.T) {
	db := igaDB(t)
	r := c4Setup(t, db)
	a := c4NewWorld(t, db, "c4-gd-a")
	b := c4NewWorld(t, db, "c4-gd-b")
	eng := c4Engine(db)
	agentID := uuid.New()
	r.set(a.g.ws, c4LeakedUser, agentruntime.Subject{IdentityID: agentID, ConnectorID: a.g.conn, Label: agentruntime.LabelAgent, Name: "ci-agent"})
	now := time.Now().UTC().Truncate(time.Second)
	// One call with the key, so the key names its principal.
	if code, body := c4Post(t, eng, a.secret, c4Envelope(c4Rec("c4-gd-call-"+uuid.NewString()[:8], now.Add(-10*time.Minute),
		"s3.amazonaws.com", "ListBuckets", c4Leaked(), nil))); code != http.StatusAccepted {
		t.Fatalf("call: %d %s", code, body)
	}
	fid := "gd-" + uuid.NewString()[:12]
	gd := c4GuardDuty(fid, c4Account, c4LeakedKey, now.Add(-5*time.Minute), 8)
	if code, body := c4Post(t, eng, a.secret, gd); code != http.StatusAccepted {
		t.Fatalf("finding: %d %s", code, body)
	}
	// Redelivered: nothing changes.
	if code, body := c4Post(t, eng, a.secret, gd); code != http.StatusAccepted || !strings.Contains(body, `"duplicates":1`) {
		t.Fatalf("redelivery: %d %s", code, body)
	}
	alerts := c4Alerts(t, db, a.g.ws)
	al, ok := alerts["R-GUARDDUTY"]
	if !ok || al.Severity != "high" || al.EvidenceResult != "reported" || al.IdentityID != agentID || al.SubjectLabel != "agent" ||
		al.AccessKeyID != c4LeakedKey || al.EventCount != 1 {
		t.Fatalf("R-GUARDDUTY alert %+v (alerts %v)", al, c4KeysOf(alerts))
	}
	type gdRow struct {
		FindingCount int
		IdentityID   uuid.UUID
		AlertID      uuid.UUID
		Title        string
	}
	var rows []gdRow
	db.Raw(`SELECT finding_count, identity_id, alert_id, title FROM agent_guardduty_finding WHERE workspace_id = ? AND finding_id = ?`, a.g.ws, fid).Scan(&rows)
	if len(rows) != 1 || rows[0].IdentityID != agentID || rows[0].AlertID != al.ID || strings.Contains(rows[0].Title, c4MarkerPass) {
		t.Fatalf("finding rows %+v", rows)
	}
	// An update of the finding: the row changes, the alert is extended.
	upd := c4GuardDuty(fid, c4Account, c4LeakedKey, now.Add(-2*time.Minute), 8)
	upd["detail"].(map[string]any)["service"].(map[string]any)["count"] = 5
	if code, body := c4Post(t, eng, a.secret, upd); code != http.StatusAccepted {
		t.Fatalf("update: %d %s", code, body)
	}
	db.Raw(`SELECT finding_count, identity_id, alert_id, title FROM agent_guardduty_finding WHERE workspace_id = ? AND finding_id = ?`, a.g.ws, fid).Scan(&rows)
	if len(rows) != 1 || rows[0].FindingCount != 5 {
		t.Errorf("updated finding %+v", rows)
	}
	if al2 := c4Alerts(t, db, a.g.ws)["R-GUARDDUTY"]; al2.ID != al.ID || al2.EventCount != 2 {
		t.Errorf("the update did not extend the alert: %+v", al2)
	}
	// A finding of another account is refused; B's secret cannot write A's.
	if code, _ := c4Post(t, eng, a.secret, c4GuardDuty("gd-other", "999999999999", c4LeakedKey, now, 8)); code != http.StatusForbidden {
		t.Errorf("another account's finding: %d, want 403", code)
	}
	if n := evCount(t, db, `SELECT count(*) FROM agent_guardduty_finding WHERE workspace_id = ?`, b.g.ws); n != 0 {
		t.Errorf("workspace B findings: %d", n)
	}
	api := p3NewOwnersAPI(t, db)
	tokA := api.token(a.g.ws, a.g.author, a.g.authorMember, "governance:read")
	tokB := api.token(b.g.ws, b.g.author, b.g.authorMember, "governance:read")
	if code, body := arCall(t, api, http.MethodGet, "/guardduty-findings", tokA, nil); code != http.StatusOK || len(digl(body, "data")) != 1 {
		t.Errorf("A lists findings: %d %v", code, body)
	}
	if code, body := arCall(t, api, http.MethodGet, "/guardduty-findings", tokB, nil); code != http.StatusOK || len(digl(body, "data")) != 0 {
		t.Errorf("B lists A's findings: %d %v", code, body)
	}
	services.ResetRuleCoverageCache()
	code, body := c4Call(t, api, "/coverage/rules", tokA)
	gdState := ""
	for i := range digl(body, "data") {
		if digs(body, "data", i, "id") == "R-GUARDDUTY" {
			gdState = digs(body, "data", i, "state")
		}
	}
	if code != http.StatusOK || gdState != "available" {
		t.Errorf("R-GUARDDUTY coverage after a finding: %d %q", code, gdState)
	}
	if code, body := arCall(t, api, http.MethodGet, "/indicators", tokB, nil); code != http.StatusOK || !strings.Contains(fmt.Sprint(body), c4IndicatorIP) {
		t.Errorf("indicators: %d %v", code, body)
	}
}
