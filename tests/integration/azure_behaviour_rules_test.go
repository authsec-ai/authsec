package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/services"
)

// Azure records posted to the collector, with 46 days of sign-in and activity
// logs before them: an agent's unusual deletion, a secret that wakes up, a
// token used from two places and a slow spread each raise one alert, and none
// does when the logs it rests on did not arrive.
func TestAzureBehaviourRules(t *testing.T) {
	db := igaDB(t)
	evSetup(t, db)
	agentruntime.RegisterSink(services.NewAgentAlertSink(db))
	agentruntime.SetResolver(services.NewAgentRuntimeResolver(db))
	eng, svc := evEngine(db), services.NewSlowSpreadService(db)
	ctx, now := context.Background(), time.Now().UTC().Truncate(time.Second)
	ago := func(d int) time.Time { return now.Add(-time.Duration(d)*24*time.Hour - time.Hour) }

	// run sends one workspace's history and then the events, and returns what
	// was alerted. gap: no log arrived between 30 and 20 days ago. vendor: the
	// app is Microsoft's. declared: the inventory declares the identity an agent.
	run := func(name string, gap, vendor, declared bool) map[string]string {
		t.Helper()
		g := p3NewGov(t, db, "azb-"+name)
		tenant, conn, known, oid, other, sub := uuid.NewString(), uuid.New(), uuid.New(), uuid.NewString(), uuid.NewString(), uuid.NewString()
		p3exec(t, db, `INSERT INTO cloud_connector (id, workspace_id, provider, scope_kind, scope_id, auth_ref)
			VALUES (?, ?, 'azure', 'tenant', ?, ?)`, conn, g.ws, tenant, "azure-app:"+uuid.NewString())
		p3exec(t, db, `INSERT INTO cloud_identity (id, workspace_id, connector_id, kind, native_id, name, attrs) VALUES (?, ?, ?, 'entra_service_principal', ?, 'helper', ?::jsonb)`,
			known, g.ws, conn, oid, fmt.Sprintf(`{"microsoft_first_party":%v}`, vendor))
		if declared {
			p3exec(t, db, `INSERT INTO discovered_agents (id, workspace_id, source, fingerprint, display_name, metadata, evidence_mode, status, runtime_status)
				VALUES (?, ?, 'azure', ?, 'helper', ?::jsonb, 'declared', 'unregistered', 'unknown')`, uuid.New(), g.ws, "azure:"+oid, `{"object_id":"`+oid+`"}`)
		}
		_, secret, err := services.NewCollectorService(db).EnableOrRotateAzure(ctx, g.ws, conn, g.author.String())
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		post := func(records ...string) {
			t.Helper()
			code, out := evPost(eng, "/authsec/ingest/azure/events", map[string]string{services.AgentEventSecretHeader: secret}, `{"records":[`+strings.Join(records, ",")+`]}`)
			if code != http.StatusAccepted || strings.Contains(out, `"rejected":1`) {
				t.Fatalf("ingest: %d %s", code, out)
			}
		}
		activity := func(at time.Time, op string) string {
			n++
			return fmt.Sprintf(`{"time":%q,"operationName":%q,"category":"Administrative","resultType":"Success","tenantId":%q,"eventDataId":"act-%s-%d",
				"resourceId":"/SUBSCRIPTIONS/%s/providers/x","identity":{"claims":{"http://schemas.microsoft.com/identity/claims/objectidentifier":%q,"appid":"app","idtyp":"app"}}}`,
				at.Format(time.RFC3339), op, tenant, name, n, strings.ToUpper(sub), oid)
		}
		signIn := func(at time.Time, who, cred string) string {
			n++
			return fmt.Sprintf(`{"time":%q,"operationName":"Sign-in activity","category":"ServicePrincipalSignInLogs","tenantId":%q,"resultType":"0",
				"properties":{"id":"si-%s-%d","servicePrincipalId":%q,"appId":"app","ipAddress":"198.51.100.1","servicePrincipalCredentialKeyId":%q,"clientCredentialType":"clientSecret"}}`,
				at.Format(time.RFC3339), tenant, name, n, who, cred)
		}
		graph := func(at time.Time, ip, ua string) string {
			n++
			return fmt.Sprintf(`{"time":%q,"operationName":"Microsoft Graph Activity","category":"MicrosoftGraphActivityLogs","tenantId":%q,
				"properties":{"requestId":"gr-%s-%d","signInActivityId":"tok","servicePrincipalId":%q,"appId":"app","ipAddress":%q,"userAgent":%q,"requestMethod":"GET",
				"requestUri":"https://graph.microsoft.com/v1.0/users/private-name","responseStatusCode":200}}`,
				at.Format(time.RFC3339), tenant, name, n, oid, ip, ua)
		}
		history := []string{signIn(ago(50), oid, "sleepy")}
		for d := 49; d >= 1; d-- {
			if gap && d <= 30 && d >= 20 {
				continue
			}
			history = append(history, signIn(ago(d), other, "daily"), activity(ago(d), "MICROSOFT.STORAGE/STORAGEACCOUNTS/WRITE"))
		}
		for i, s := range []string{"WEB/SITES", "COMPUTE/VIRTUALMACHINES", "SQL/SERVERS", "CACHE/REDIS", "EVENTHUB/NAMESPACES", "SEARCH/SEARCHSERVICES"} {
			history = append(history, activity(ago(12-2*i), "MICROSOFT."+s+"/WRITE"))
		}
		post(history...)
		// The history arrived just now; AuthSec had watched for 50 days.
		p3exec(t, db, `UPDATE agent_alert_baseline SET first_seen = ? WHERE workspace_id = ? AND (kind = 'observed' OR key LIKE 'azure-activity:%')`, ago(50), g.ws)
		p3exec(t, db, `DELETE FROM agent_alert WHERE workspace_id = ?`, g.ws)
		at := now.Add(-10 * time.Minute)
		last := []string{signIn(at, oid, "sleepy"), activity(at, "MICROSOFT.STORAGE/STORAGEACCOUNTS/DELETE"),
			graph(at, "198.51.100.1", "python-requests/2.31"), graph(at.Add(time.Minute), "203.0.113.9", "curl/8")}
		post(last...)
		post(last...) // delivered twice
		for i := 0; i < 2; i++ {
			if _, err := svc.Run(ctx, g.ws); err != nil {
				t.Fatal(err)
			}
		}
		var rows []struct {
			Detection, Severity, Title, SubjectLabel string
			IdentityID                               uuid.UUID
			Evidence                                 json.RawMessage
		}
		if err := db.Raw(`SELECT detection, severity, title, subject_label, identity_id, evidence FROM agent_alert WHERE workspace_id = ?`, g.ws).Scan(&rows).Error; err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, r := range rows {
			if got[r.Detection] != "" || r.Severity != "medium" || r.IdentityID != known || declared != (r.SubjectLabel == agentruntime.LabelAgent) {
				t.Errorf("%s: %+v", name, r)
			}
			got[r.Detection] = r.Title
			t.Logf("%s: %s: %s", name, r.Detection, r.Title)
		}
		if c := evCount(t, db, `SELECT count(*) FROM agent_evidence_event WHERE workspace_id = ? AND body::text LIKE '%private-name%'`, g.ws); c != 0 {
			t.Errorf("%d stored records hold the request's URL", c)
		}
		return got
	}
	for _, c := range []struct {
		name                  string
		gap, vendor, declared bool
		want                  string
	}{
		{"all", false, false, true, "R-DORMANT-KEY R-SESSION-TWO-PLACES R-SLOW-SPREAD R-UNUSUAL-ACTION"},
		{"plain", false, false, false, "R-DORMANT-KEY R-SESSION-TWO-PLACES R-SLOW-SPREAD"},
		{"gap", true, false, false, "R-SESSION-TWO-PLACES"},
		{"vendor", false, true, false, ""},
	} {
		got := run(c.name, c.gap, c.vendor, c.declared)
		for _, id := range []string{"R-DORMANT-KEY", "R-SESSION-TWO-PLACES", "R-SLOW-SPREAD", "R-UNUSUAL-ACTION"} {
			if (got[id] != "") != strings.Contains(c.want, id) {
				t.Errorf("%s: %s: %q, want only %s", c.name, id, got[id], c.want)
			}
		}
	}
}
