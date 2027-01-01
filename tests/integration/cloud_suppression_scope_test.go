package integration

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/services"
)

// A known Azure pipeline's role assignments stop being delivered once a second
// person agrees: they are stored and counted, and everything else it does, and
// the same operation by anybody else, still alerts.
func TestCloudSuppressionScope(t *testing.T) {
	db := igaDB(t)
	evSetup(t, db)
	agentruntime.RegisterSink(services.NewAgentAlertSink(db))
	agentruntime.SetResolver(services.NewAgentRuntimeResolver(db))
	g, other := p3NewGov(t, db, "cloud-sup-a"), p3NewGov(t, db, "cloud-sup-b")
	api := p3NewOwnersAPI(t, db)
	arGrantApprove(t, db, g.ws, g.author)
	arGrantApprove(t, db, g.ws, g.approver)
	tokAuthor := api.token(g.ws, g.author, g.authorMember, arAll)
	tokApprover := api.token(g.ws, g.approver, g.membershipOf(g.approver), arAll)
	tokOther := api.token(other.ws, other.author, other.authorMember, arAll)

	pipeline, stranger := uuid.NewString(), uuid.NewString()
	const assign, define = "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE", "MICROSOFT.AUTHORIZATION/ROLEDEFINITIONS/WRITE"
	ask := func(m map[string]any) (int, map[string]any) {
		t.Helper()
		body := map[string]any{"detection": "D3", "reason": "our deployment pipeline"}
		for k, v := range m {
			body[k] = v
		}
		return arCall(t, api, http.MethodPost, "/suppressions", tokAuthor, body)
	}
	for name, m := range map[string]map[string]any{
		"no operation":              {"principal_pattern": "azure:" + pipeline},
		"a wildcard caller":         {"principal_pattern": "azure:*", "operation": assign},
		"a wildcard operation":      {"principal_pattern": "azure:" + pipeline, "operation": "Microsoft.Authorization/*"},
		"a display name":            {"principal_pattern": "azure:deployer", "operation": assign},
		"a user agent":              {"principal_pattern": "azure:" + pipeline, "operation": assign, "user_agent_product": "terraform"},
		"over thirty days":          {"principal_pattern": "azure:" + pipeline, "operation": assign, "days": 31},
		"an operation alone":        {"operation": assign},
		"an operation on an ARN":    {"principal_pattern": l2TFRole, "user_agent_product": "terraform", "operation": "CreateUser"},
		"a google wildcard":         {"principal_pattern": "gcp:*@p-1.iam.gserviceaccount.com", "operation": "iam.googleapis.com:SetIamPolicy"},
		"google without a service":  {"principal_pattern": "gcp:ci@p-1.iam.gserviceaccount.com", "operation": "SetIamPolicy"},
		"one operation of many":     {"detection": "R-SLOW-SPREAD", "principal_pattern": "azure:" + pipeline, "operation": assign},
		"an instance digest on one": {"principal_pattern": "azure:" + pipeline, "operation": assign, "instance_digest": "x"},
	} {
		if code, out := ask(m); code != http.StatusBadRequest {
			t.Errorf("%s: %d %v", name, code, out)
		}
	}
	// Written as the log writes it, stored in one form.
	code, out := ask(map[string]any{"principal_pattern": "gcp:CI@p-1.iam.gserviceaccount.com", "operation": "iam.googleapis.com:google.iam.admin.v1.CreateServiceAccountKey"})
	if code != http.StatusAccepted || digs(out, "data", "suppression", "principal_pattern") != "gcp:ci@p-1.iam.gserviceaccount.com" ||
		digs(out, "data", "suppression", "operation") != "iam.googleapis.com:google.iam.admin.v1.createserviceaccountkey" {
		t.Errorf("google scope: %d %v", code, out)
	}
	code, out = ask(map[string]any{"principal_pattern": "azure:" + strings.ToUpper(pipeline), "operation": assign, "days": 14})
	id := digs(out, "data", "suppression", "id")
	if code != http.StatusAccepted || digs(out, "data", "suppression", "state") != "proposed" || digs(out, "data", "suppression", "operation") != strings.ToLower(assign) {
		t.Fatalf("azure scope: %d %v", code, out)
	}
	if code, _ := ask(map[string]any{"principal_pattern": "azure:" + pipeline, "operation": assign}); code != http.StatusConflict {
		t.Errorf("the same scope asked for twice: %d", code)
	}
	if code, _ := ask(map[string]any{"principal_pattern": "azure:" + pipeline, "operation": define}); code != http.StatusAccepted {
		t.Errorf("another operation of the same caller is another scope: %d", code)
	}
	if code, _ := arCall(t, api, http.MethodPost, "/suppressions/"+id+"/approve", tokAuthor, map[string]any{"reason": "self"}); code != http.StatusForbidden {
		t.Errorf("the requester approved: %d", code)
	}
	if code, _ := arCall(t, api, http.MethodPost, "/suppressions/"+id+"/approve", tokOther, map[string]any{"reason": "x"}); code == http.StatusOK {
		t.Error("another workspace approved")
	}
	if code, out := arCall(t, api, http.MethodPost, "/suppressions/"+id+"/approve", tokApprover, map[string]any{"reason": "ok"}); code != http.StatusOK {
		t.Fatalf("approve: %d %v", code, out)
	}

	tenant, conn := uuid.NewString(), uuid.New()
	p3exec(t, db, `INSERT INTO cloud_connector (id, workspace_id, provider, scope_kind, scope_id, auth_ref) VALUES (?, ?, 'azure', 'tenant', ?, 'azure-app:x')`, conn, g.ws, tenant)
	_, secret, err := services.NewCollectorService(db).EnableOrRotateAzure(context.Background(), g.ws, conn, g.author.String())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Add(-time.Minute)
	rec := func(id, op, who string) string {
		return fmt.Sprintf(`{"time":%q,"operationName":%q,"category":"Administrative","resultType":"Success","tenantId":%q,"eventDataId":%q,
			"resourceId":"/SUBSCRIPTIONS/S-1/providers/x","identity":{"claims":{"http://schemas.microsoft.com/identity/claims/objectidentifier":%q,"appid":"app","idtyp":"app"}}}`,
			now.Format(time.RFC3339Nano), op, tenant, id, who)
	}
	body := `{"records":[` + rec("cs-1", assign, pipeline) + "," + rec("cs-2", define, pipeline) + "," + rec("cs-3", assign, stranger) + `]}`
	if code, out := evPost(evEngine(db), "/authsec/ingest/azure/events", map[string]string{services.AgentEventSecretHeader: secret}, body); code != http.StatusAccepted {
		t.Fatalf("ingest: %d %s", code, out)
	}
	for ev, quiet := range map[string]bool{"cs-1": true, "cs-2": false, "cs-3": false} {
		if n := arCount(t, db, `SELECT count(*) FROM agent_alert WHERE workspace_id = ? AND detection = 'D3' AND evidence::text LIKE ?
			AND (suppressed_by IS NOT NULL) = ? AND (suppressed_by IS NULL OR suppressed_by = ?)`, g.ws, "%"+ev+"%", quiet, id); n != 1 {
			t.Errorf("%s: %d alerts with suppressed=%v, want 1", ev, n, quiet)
		}
	}
	if n := arCount(t, db, `SELECT hit_count FROM agent_alert_suppression WHERE workspace_id = ? AND id = ?`, g.ws, id); n != 1 {
		t.Errorf("hit_count %d, want 1", n)
	}
	// A renewal keeps the operation.
	if code, out := arCall(t, api, http.MethodPost, "/suppressions/"+id+"/renew", tokAuthor, map[string]any{"reason": "still ours", "days": 7}); code != http.StatusAccepted ||
		digs(out, "data", "suppression", "operation") != strings.ToLower(assign) {
		t.Errorf("renew: %d %v", code, out)
	}
}
