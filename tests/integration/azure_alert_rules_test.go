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

// Azure events posted to the collector raise D2, D3 and D4, on the inventory
// identity when it holds the caller, and only in their own workspace.
func TestAzureAlertRules(t *testing.T) {
	db := igaDB(t)
	evSetup(t, db)
	agentruntime.RegisterSink(services.NewAgentAlertSink(db))
	agentruntime.SetResolver(services.NewAgentRuntimeResolver(db))
	a, b := p3NewGov(t, db, "az-rules-a"), p3NewGov(t, db, "az-rules-b")
	tenant, conn, known := uuid.NewString(), uuid.New(), uuid.New()
	oid, stranger, ours := uuid.NewString(), uuid.NewString(), uuid.NewString()
	p3exec(t, db, `INSERT INTO cloud_connector (id, workspace_id, provider, scope_kind, scope_id, auth_ref)
		VALUES (?, ?, 'azure', 'tenant', ?, ?)`, conn, a.ws, tenant, "azure-app:"+ours)
	p3exec(t, db, `INSERT INTO cloud_identity (id, workspace_id, connector_id, kind, native_id, name) VALUES (?, ?, ?, 'azure_service_principal', ?, 'deployer')`,
		known, a.ws, conn, oid)
	_, secret, err := services.NewCollectorService(db).EnableOrRotateAzure(context.Background(), a.ws, conn, a.author.String())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Add(-time.Minute)
	activity := func(id, op, result, who, app string) string {
		return fmt.Sprintf(`{"time":%q,"operationName":%q,"category":"Administrative","resultType":%q,"tenantId":%q,"eventDataId":%q,
			"resourceId":"/SUBSCRIPTIONS/S-1/providers/x","identity":{"claims":{"http://schemas.microsoft.com/identity/claims/objectidentifier":%q,"appid":%q,"idtyp":"app"}}}`,
			now.Format(time.RFC3339Nano), op, result, tenant, id, who, app)
	}
	const assign = "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE"
	body := `{"records":[` +
		activity("az-start", assign, "Start", oid, "other") + "," +
		activity("az-assign", assign, "Success", oid, "other") + "," +
		activity("az-own", assign, "Success", stranger, ours) + "," +
		activity("az-log", "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/DELETE", "Success", stranger, "other") + "," +
		fmt.Sprintf(`{"time":%q,"operationName":"Add service principal credentials","category":"AuditLogs","tenantId":%q,
			"properties":{"id":"az-cred","result":"success","initiatedBy":{"app":{"servicePrincipalId":%q,"displayName":"deployer"}}}}`,
			now.Format(time.RFC3339Nano), tenant, oid) + `]}`
	eng := evEngine(db)
	for i := 0; i < 2; i++ { // delivered twice: alerted once
		if code, out := evPost(eng, "/authsec/ingest/azure/events", map[string]string{services.AgentEventSecretHeader: secret}, body); code != http.StatusAccepted {
			t.Fatalf("ingest: %d %s", code, out)
		}
	}
	var rows []struct {
		Detection, Severity, Title, SubjectLabel string
		IdentityID                               uuid.UUID
		Evidence                                 json.RawMessage
	}
	if err := db.Raw(`SELECT detection, severity, title, subject_label, identity_id, evidence FROM agent_alert WHERE workspace_id = ?`, a.ws).Scan(&rows).Error; err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, r := range rows {
		var refs []services.AgentAlertEventRef
		if err := json.Unmarshal(r.Evidence, &refs); err != nil || len(refs) != 1 {
			t.Fatalf("%s evidence %s (%v)", r.Title, r.Evidence, err)
		}
		got[fmt.Sprintf("%s %s %s known=%v %s", refs[0].EventID, r.Detection, r.Severity, r.IdentityID == known, r.SubjectLabel)] = true
		if strings.Contains(r.Title, tenant) || refs[0].EventID == "az-assign" && !strings.Contains(r.Title, "in subscription `s-1`") {
			t.Errorf("title %s", r.Title)
		}
	}
	for _, want := range []string{"az-assign D3 medium known=true identity", "az-cred D2 high known=true identity",
		"az-own D3 low known=false unresolved", "az-log D4 high known=false unresolved"} {
		if !got[want] {
			t.Errorf("no alert %q in %v", want, got)
		}
	}
	if len(rows) != 4 {
		t.Errorf("%d alerts, want 4: %v", len(rows), got)
	}
	if n := evCount(t, db, `SELECT count(*) FROM agent_alert WHERE workspace_id = ?`, b.ws); n != 0 {
		t.Errorf("another workspace has %d alerts", n)
	}
	// Neither the first workspace's app nor its inventory counts in another.
	tenantB, connB := uuid.NewString(), uuid.New()
	p3exec(t, db, `INSERT INTO cloud_connector (id, workspace_id, provider, scope_kind, scope_id, auth_ref)
		VALUES (?, ?, 'azure', 'tenant', ?, ?)`, connB, b.ws, tenantB, "azure-app:"+uuid.NewString())
	_, secretB, err := services.NewCollectorService(db).EnableOrRotateAzure(context.Background(), b.ws, connB, b.author.String())
	if err != nil {
		t.Fatal(err)
	}
	same := strings.ReplaceAll(`{"records":[`+activity("az-b", assign, "Success", oid, ours)+`]}`, tenant, tenantB)
	if code, out := evPost(eng, "/authsec/ingest/azure/events", map[string]string{services.AgentEventSecretHeader: secretB}, same); code != http.StatusAccepted {
		t.Fatalf("ingest: %d %s", code, out)
	}
	if n := evCount(t, db, `SELECT count(*) FROM agent_alert WHERE workspace_id = ? AND detection = 'D3' AND severity = 'medium'
		AND subject_label = 'unresolved' AND identity_id <> ?`, b.ws, known); n != 1 {
		t.Errorf("the other workspace has %d such alerts, want 1", n)
	}
}
