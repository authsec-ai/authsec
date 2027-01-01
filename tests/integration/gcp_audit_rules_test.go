package integration

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/services"
)

// gcpSigner stands in for Google: it publishes a key and signs tokens with it.
func gcpSigner(t *testing.T) func(claims jwt.MapClaims) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kty": "RSA", "kid": "k", "use": "sig",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())}}})
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(services.SetConsoleSSOProfileForTest("google", services.ConsoleSSOProfile{Kind: "google", JWKSURL: srv.URL, Issuers: []string{"https://accounts.google.com"}}))
	return func(claims jwt.MapClaims) string {
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		tok.Header["kid"] = "k"
		s, err := tok.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
}

const gcpPusher = "pusher@proj-one.iam.gserviceaccount.com"

func gcpClaims(conn uuid.UUID) jwt.MapClaims {
	now := time.Now()
	return jwt.MapClaims{"iss": "https://accounts.google.com", "sub": "1", "aud": services.GCPIngestAudience(conn), "email": gcpPusher, "email_verified": true,
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix()}
}

func gcpMessage(entry string) string {
	return `{"message":{"data":"` + base64.StdEncoding.EncodeToString([]byte(entry)) + `","messageId":"1"},"subscription":"projects/p-1/subscriptions/s"}`
}

// gcpAudit is one audit entry; extra is added to its payload.
func gcpAudit(project, log, id, service, method, who string, at time.Time, extra string) string {
	return fmt.Sprintf(`{"insertId":%q,"logName":"projects/%s/logs/cloudaudit.googleapis.com%%2F%s","timestamp":%q,"resource":{"labels":{"project_id":%q}},
		"protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","serviceName":"%s.googleapis.com","methodName":%q,"resourceName":"projects/%s",
		"authenticationInfo":{"principalEmail":%q,"serviceAccountKeyName":"//iam.googleapis.com/projects/p-1/serviceAccounts/x/keys/0a1b"},
		"requestMetadata":{"callerIp":"198.51.100.1","callerSuppliedUserAgent":"google-cloud-sdk/1"}%s}}`,
		id, project, log, at.Format(time.RFC3339Nano), project, service, method, project, who, extra)
}

// Only Google's signature for the chosen account and this connector opens the
// endpoint, and a message that can't be used is not asked for again.
func TestGCPIngestAuth(t *testing.T) {
	db := igaDB(t)
	evSetup(t, db)
	eng, sign, col, ctx := evEngine(db), gcpSigner(t), services.NewCollectorService(db), context.Background()
	a, b := p3NewGov(t, db, "gcp-auth-a"), p3NewGov(t, db, "gcp-auth-b")
	conn, connB := uuid.New(), uuid.New()
	p3exec(t, db, `INSERT INTO cloud_connector (id, workspace_id, provider, scope_kind, scope_id, auth_ref) VALUES (?, ?, 'gcp', 'project', 'p-1', 'test'), (?, ?, 'gcp', 'project', 'p-1', 'test')`,
		conn, a.ws, connB, b.ws)
	for _, bad := range []string{"", "me@example.com", "x@gcp-sa-logging.iam.gserviceaccount.com", "robot@gserviceaccount.com", gcpPusher + ".evil.com"} {
		if _, err := col.EnableGCP(ctx, a.ws, conn, bad, "x"); err != services.ErrGCPPushAccount {
			t.Errorf("account %q: %v", bad, err)
		}
	}
	if _, err := col.EnableGCP(ctx, b.ws, conn, gcpPusher, "x"); err == nil {
		t.Error("another workspace's connector")
	}
	send := func(to uuid.UUID, claims jwt.MapClaims, body string) (int, string) {
		return evPost(eng, services.GCPEventIngestPath+"/"+to.String(), map[string]string{"Authorization": "Bearer " + sign(claims)}, body)
	}
	good := gcpMessage(gcpAudit("p-1", "activity", "auth-1", "storage", "storage.buckets.create", gcpPusher, time.Now(), ""))
	if code, _ := send(conn, gcpClaims(conn), good); code != http.StatusUnauthorized {
		t.Errorf("before it is enabled: %d", code)
	}
	for ws, c := range map[uuid.UUID]uuid.UUID{a.ws: conn, b.ws: connB} {
		if v, err := col.EnableGCP(ctx, ws, c, " "+strings.ToUpper(gcpPusher), "x"); err != nil || v.State != services.AgentEventStreamActive || v.ServiceAccount != gcpPusher {
			t.Fatalf("%+v %v", v, err)
		}
	}
	for name, change := range map[string]func(jwt.MapClaims){
		"another account":     func(c jwt.MapClaims) { c["email"] = "other@p-1.iam.gserviceaccount.com" },
		"an unverified email": func(c jwt.MapClaims) { c["email_verified"] = false },
		"no email":            func(c jwt.MapClaims) { delete(c, "email") },
		"another audience":    func(c jwt.MapClaims) { c["aud"] = "https://example.com" },
		"another connector's": func(c jwt.MapClaims) { c["aud"] = services.GCPIngestAudience(connB) },
		"another issuer":      func(c jwt.MapClaims) { c["iss"] = "https://example.com" },
		"an expired token":    func(c jwt.MapClaims) { c["exp"] = time.Now().Add(-time.Hour).Unix() },
		"no expiry":           func(c jwt.MapClaims) { delete(c, "exp") },
	} {
		c := gcpClaims(conn)
		change(c)
		if code, out := send(conn, c, good); code != http.StatusUnauthorized {
			t.Errorf("%s: %d %s", name, code, out)
		}
	}
	unsigned, _ := jwt.NewWithClaims(jwt.SigningMethodNone, gcpClaims(conn)).SignedString(jwt.UnsafeAllowNoneSignatureType)
	if code, _ := evPost(eng, services.GCPEventIngestPath+"/"+conn.String(), map[string]string{"Authorization": "Bearer " + unsigned}, good); code != http.StatusUnauthorized {
		t.Errorf("unsigned: %d", code)
	}
	if n := evCount(t, db, `SELECT count(*) FROM agent_evidence_event WHERE workspace_id IN (?, ?)`, a.ws, b.ws); n != 0 {
		t.Fatalf("%d events stored from refused requests", n)
	}
	for _, body := range []string{good, good, "not json", gcpMessage("not json"),
		gcpMessage(gcpAudit("p-2", "activity", "auth-2", "storage", "storage.buckets.create", gcpPusher, time.Now(), "")),
		gcpMessage(strings.Replace(gcpAudit("p-1", "activity", "auth-3", "storage", "m", gcpPusher, time.Now(), ""), "cloudaudit", "run", 1))} {
		if code, out := send(conn, gcpClaims(conn), body); code != http.StatusAccepted {
			t.Errorf("%d %s for %.60s", code, out, body)
		}
	}
	if n := evCount(t, db, `SELECT count(*) FROM agent_evidence_event WHERE workspace_id = ? AND provider = 'gcp' AND source = 'gcp_pubsub'`, a.ws); n != 1 {
		t.Errorf("%d events stored, want 1", n)
	}
	v, err := col.GetGCP(ctx, a.ws, conn)
	if err != nil || v.ReceivedCount != 2 || v.RejectedCount != 3 {
		t.Errorf("%+v %v", v, err)
	}
	// Google's keys can't be fetched: AuthSec's failure, not the sender's.
	down := httptest.NewServer(http.NotFoundHandler())
	restore := services.SetConsoleSSOProfileForTest("google", services.ConsoleSSOProfile{Kind: "google", JWKSURL: down.URL, Issuers: []string{"https://accounts.google.com"}})
	for i := 0; i < 2; i++ {
		if code, _ := send(conn, gcpClaims(conn), good); code != http.StatusServiceUnavailable {
			t.Errorf("with Google's keys out of reach: %d", code)
		}
	}
	restore()
	down.Close()
	if _, err := col.RevokeGCP(ctx, a.ws, conn); err != nil {
		t.Fatal(err)
	}
	if code, _ := send(conn, gcpClaims(conn), good); code != http.StatusUnauthorized {
		t.Errorf("after it is revoked: %d", code)
	}
}

// Audit entries pushed to the endpoint raise the risky-change alerts and the
// ones on behaviour, on the inventory's service account, once each.
func TestGCPAuditRules(t *testing.T) {
	db := igaDB(t)
	evSetup(t, db)
	agentruntime.RegisterSink(services.NewAgentAlertSink(db))
	agentruntime.SetResolver(services.NewAgentRuntimeResolver(db))
	sign, ctx, now := gcpSigner(t), context.Background(), time.Now().UTC().Truncate(time.Second)
	ago := func(d int) time.Time { return now.Add(-time.Duration(d)*24*time.Hour - time.Hour) }

	// dataLog: the project sends its Data Access logs. model: the account calls
	// a Vertex AI model. gap: nothing arrived between 30 and 20 days ago.
	run := func(name string, dataLog, model, gap bool) map[string]string {
		t.Helper()
		g, eng := p3NewGov(t, db, "gcp-"+name), evEngine(db)
		conn, known, project := uuid.New(), uuid.New(), "p-"+name
		bot, other := "helper@"+project+".iam.gserviceaccount.com", "other@"+project+".iam.gserviceaccount.com"
		p3exec(t, db, `INSERT INTO cloud_connector (id, workspace_id, provider, scope_kind, scope_id, auth_ref) VALUES (?, ?, 'gcp', 'project', ?, 'test')`, conn, g.ws, project)
		p3exec(t, db, `INSERT INTO cloud_identity (id, workspace_id, connector_id, kind, native_id, name, attrs) VALUES (?, ?, ?, 'gcp_service_account', ?, 'helper', ?::jsonb)`,
			known, g.ws, conn, "//iam.googleapis.com/serviceAccounts/"+name, `{"email":"`+bot+`"}`)
		// An account deleted earlier had the same address, in an organization's
		// connector: the alerts belong to the one seen last.
		org, twin := uuid.New(), uuid.New()
		copy(twin[:4], []byte{0, 0, 0, 0}) // first by id
		p3exec(t, db, `INSERT INTO cloud_connector (id, workspace_id, provider, scope_kind, scope_id, auth_ref) VALUES (?, ?, 'gcp', 'org', ?, 'test')`, org, g.ws, "org-"+name)
		p3exec(t, db, `INSERT INTO cloud_identity (id, workspace_id, connector_id, kind, native_id, name, attrs, last_seen_at) VALUES (?, ?, ?, 'gcp_service_account', ?, 'helper', ?::jsonb, now() - interval '9 days')`,
			twin, g.ws, org, "//iam.googleapis.com/serviceAccounts/old-"+name, `{"email":"`+bot+`"}`)
		if name == "notai" {
			p3exec(t, db, `INSERT INTO agent_label_override (workspace_id, connector_id, identity_arn, label, reason, decided_by, decided_at)
				VALUES (?, ?, ?, 'not_ai_workload', 'a backup job', ?, now())`, g.ws, conn, "//iam.googleapis.com/serviceAccounts/"+name, g.author)
		}
		if _, err := services.NewCollectorService(db).EnableGCP(ctx, g.ws, conn, gcpPusher, g.author.String()); err != nil {
			t.Fatal(err)
		}
		hdr, n := map[string]string{"Authorization": "Bearer " + sign(gcpClaims(conn))}, 0
		post := func(log, service, method, who string, at time.Time, extra string) {
			t.Helper()
			n++
			body := gcpMessage(gcpAudit(project, log, fmt.Sprintf("%s-%d", name, n), service, method, who, at, extra))
			for i := 0; i < 2; i++ { // Pub/Sub may deliver twice
				code, out := evPost(eng, services.GCPEventIngestPath+"/"+conn.String(), hdr, body)
				for code == http.StatusTooManyRequests {
					time.Sleep(50 * time.Millisecond)
					code, out = evPost(eng, services.GCPEventIngestPath+"/"+conn.String(), hdr, body)
				}
				if code != http.StatusAccepted || !strings.Contains(out, `"accepted":1`) {
					t.Fatalf("ingest: %d %s", code, out)
				}
			}
		}
		const noKey = `,"x":0`
		post("activity", "storage", "storage.buckets.update", bot, ago(50), "")
		for d := 49; d >= 1; d-- {
			if gap && d <= 30 && d >= 20 {
				continue
			}
			post("activity", "storage", "storage.buckets.update", other, ago(d), noKey)
			if dataLog {
				post("data_access", "storage", "storage.objects.get", other, ago(d), noKey)
			}
		}
		// The key slept; AuthSec had watched for 50 days.
		p3exec(t, db, `UPDATE agent_alert_baseline SET first_seen = ?, last_seen = ? WHERE workspace_id = ? AND identity_id = ?`, ago(50), ago(50), g.ws, known)
		at := now.Add(-10 * time.Minute)
		if model {
			post("data_access", "aiplatform", "google.cloud.aiplatform.v1.PredictionService.GenerateContent", bot, at, "")
		}
		post("activity", "storage", "storage.buckets.delete", bot, at, "")
		post("activity", "cloudresourcemanager", "SetIamPolicy", bot, at.Add(time.Second),
			`,"serviceData":{"policyDelta":{"bindingDeltas":[{"action":"ADD","role":"roles/owner","member":"user:a@example.com"}]}}`)
		post("activity", "iam", "google.iam.admin.v1.CreateServiceAccountKey", bot, at.Add(2*time.Second), "")
		post("activity", "logging", "google.logging.v2.ConfigServiceV2.DeleteSink", bot, at.Add(3*time.Second), "")
		var rows []struct {
			Detection, Title, SubjectLabel string
			IdentityID                     uuid.UUID
		}
		if err := db.Raw(`SELECT detection, title, subject_label, identity_id FROM agent_alert WHERE workspace_id = ?`, g.ws).Scan(&rows).Error; err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, r := range rows {
			if got[r.Detection] != "" || r.IdentityID != known || (model && name != "notai") != (r.SubjectLabel == agentruntime.LabelAIWorkload) {
				t.Errorf("%s: %+v", name, r)
			}
			got[r.Detection] = r.Title
			t.Logf("%s: %s: %s", name, r.Detection, r.Title)
		}
		return got
	}
	for _, c := range []struct {
		name                string
		dataLog, model, gap bool
		want                string
	}{
		{"agent", true, true, false, "D2 D3 D4 R-DORMANT-KEY R-UNUSUAL-ACTION"},
		{"notai", true, true, false, "D2 D3 D4 R-DORMANT-KEY"},
		{"gap", true, false, true, "D2 D3 D4"},
		{"activity", false, false, false, "D2 D3 D4"},
	} {
		got := run(c.name, c.dataLog, c.model, c.gap)
		for _, id := range []string{"D2", "D3", "D4", "R-DORMANT-KEY", "R-UNUSUAL-ACTION", "R-KEY-NEW-PLACE"} {
			if (got[id] != "") != strings.Contains(c.want, id) {
				t.Errorf("%s: %s: %q, want only %s", c.name, id, got[id], c.want)
			}
		}
	}
}

// A service account that starts changing things in new services, a few at a
// time, raises one alert; not when the project's log had a gap.
func TestGCPSlowSpread(t *testing.T) {
	db := igaDB(t)
	evSetup(t, db)
	agentruntime.SetResolver(services.NewAgentRuntimeResolver(db))
	col, svc := services.NewCollectorService(db), services.NewSlowSpreadService(db)
	ctx, now := context.Background(), time.Now().UTC().Truncate(time.Second)
	for name, want := range map[string]int64{"whole": 1, "gap": 0} {
		g, conn, project := p3NewGov(t, db, "gcp-slow-"+name), uuid.New(), "slow-"+name
		bot := "helper@" + project + ".iam.gserviceaccount.com"
		p3exec(t, db, `INSERT INTO cloud_connector (id, workspace_id, provider, scope_kind, scope_id, auth_ref) VALUES (?, ?, 'gcp', 'project', ?, 'test')`, conn, g.ws, project)
		p3exec(t, db, `INSERT INTO cloud_identity (id, workspace_id, connector_id, kind, native_id, name, attrs) VALUES (?, ?, ?, 'gcp_service_account', ?, 'helper', ?::jsonb)`,
			uuid.New(), g.ws, conn, "//iam.googleapis.com/serviceAccounts/"+project, `{"email":"`+bot+`"}`)
		if _, err := col.EnableGCP(ctx, g.ws, conn, gcpPusher, "x"); err != nil {
			t.Fatal(err)
		}
		n := 0
		post := func(service string, daysAgo int) {
			t.Helper()
			n++
			res, err := col.IngestGCP(ctx, services.CollectorPrincipal{WorkspaceID: g.ws, ConnectorID: conn, Scope: "projects/" + project},
				[]byte(gcpMessage(gcpAudit(project, "activity", fmt.Sprintf("%s-%d", project, n), service, "thing.create", bot, now.Add(-time.Duration(daysAgo)*24*time.Hour-time.Hour), ""))))
			if err != nil || res.Accepted != 1 {
				t.Fatalf("%+v %v", res, err)
			}
		}
		for d := 49; d >= 1; d-- {
			if name == "gap" && d <= 30 && d >= 20 {
				continue
			}
			post("storage", d)
		}
		for i, s := range []string{"run", "compute", "sqladmin", "redis", "pubsub", "bigquery"} {
			post(s, 12-2*i)
		}
		for i := 0; i < 2; i++ {
			if _, err := svc.Run(ctx, g.ws); err != nil {
				t.Fatal(err)
			}
		}
		var titles []string
		db.Raw(`SELECT title FROM agent_alert WHERE workspace_id = ? AND detection = 'R-SLOW-SPREAD'`, g.ws).Scan(&titles)
		if int64(len(titles)) != want {
			t.Errorf("%s: %d alerts, want %d", name, len(titles), want)
		}
		t.Logf("%s: %v", name, titles)
		if want == 1 && len(titles) == 1 && !strings.Contains(titles[0], "services it had not changed in the 30 days before") {
			t.Errorf("says %q", titles[0])
		}
	}
}
