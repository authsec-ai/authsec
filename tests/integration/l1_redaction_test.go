package integration

import (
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

// SecOps L1 (PR #114 review item 4; SPEC-authsec-iga-backend.md §5.1, §9 "no
// credential values"; DECISION L1-3): a CloudTrail record that carries a
// planted credential in an SSM parameter name, a Secrets Manager secret id,
// other request facts and resource ARNs enters through the REAL ingest
// paths (the event-stream endpoint and the poll parser). The marker never
// appears in agent_activity_event, agent_evidence_event, agent_alert, the
// API reads or a case export; activity and evidence keep the same redacted
// name ("/app/token=[redacted]"). Workspace B gets none of A's rows. Needs
// IGA_TEST_DSN (skipped otherwise).

const (
	l1Token  = "ghp_L1plantedMarker0123456789abcdefABCDEF"
	l1KeyRaw = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
)

func l1Markers() []string {
	return []string{l1Token, l1KeyRaw, "L1plantedMarker", "bPxRfiCYEXAMPLEKEY"}
}

func l1NoMarker(t *testing.T, what, text string) {
	t.Helper()
	for _, m := range l1Markers() {
		if strings.Contains(text, m) {
			t.Errorf("%s keeps the planted marker %q", what, m)
		}
	}
}

func TestL1PlantedMarkerNeverStored(t *testing.T) {
	db := igaDB(t)
	r := c4Setup(t, db)
	agentruntime.RegisterSink(services.NewAgentActivitySink(db))
	a := c4NewWorld(t, db, "l1-redact-a")
	b := c4NewWorld(t, db, "l1-redact-b")
	eng := c4Engine(db)

	role := "arn:aws:iam::" + c4Account + ":role/l1-agent-" + a.g.ws.String()[:8]
	identity := uuid.New()
	p3exec(t, db, `INSERT INTO cloud_identity (id, workspace_id, connector_id, kind, native_id, name) VALUES (?, ?, ?, 'iam_role', ?, 'l1-agent')`,
		identity, a.g.ws, a.g.conn, role)
	r.set(a.g.ws, role, agentruntime.Subject{IdentityID: identity, ConnectorID: a.g.conn, Label: agentruntime.LabelAgent, Name: "l1-agent"})
	ident := map[string]any{"type": "AssumedRole", "arn": "arn:aws:sts::" + c4Account + ":assumed-role/l1-agent/run-1",
		"principalId": "AROAL1EXAMPLE:run-1", "accountId": c4Account, "accessKeyId": "ASIAL1EXAMPLE0000001",
		"sessionContext": map[string]any{"sessionIssuer": map[string]any{"type": "Role", "arn": role, "principalId": "AROAL1EXAMPLE"},
			"attributes": map[string]any{"creationDate": time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)}}}

	base := time.Now().UTC().Add(-30 * time.Minute).Truncate(time.Second)
	param := "/app/token=" + l1Token
	paramARN := "arn:aws:ssm:us-east-1:" + c4Account + ":parameter" + param
	secretARN := "arn:aws:secretsmanager:us-east-1:" + c4Account + ":secret:prod/" + l1KeyRaw + "-AbCdEf"
	var recs []map[string]any
	add := func(sec int, source, name string, extra map[string]any) {
		recs = append(recs, c4Rec(fmt.Sprintf("l1-red-%02d-%s", len(recs), uuid.NewString()[:8]), base.Add(time.Duration(sec)*time.Second),
			source, name, ident, extra))
	}
	add(0, "ssm.amazonaws.com", "GetParameter", map[string]any{"readOnly": true,
		"requestParameters": map[string]any{"name": param, "withDecryption": true},
		"resources":         []map[string]any{{"ARN": paramARN}}})
	add(10, "ssm.amazonaws.com", "GetParametersByPath", map[string]any{"readOnly": true,
		"requestParameters": map[string]any{"path": "/app/api_key=" + l1Token}})
	add(20, "secretsmanager.amazonaws.com", "ListSecrets", map[string]any{"readOnly": true})
	for i, s := range []string{secretARN, "prod/password=" + l1Token, "prod/db"} {
		add(30+i*10, "secretsmanager.amazonaws.com", "GetSecretValue", map[string]any{"readOnly": true,
			"requestParameters": map[string]any{"secretId": s}, "resources": []map[string]any{{"ARN": secretARN}}})
	}
	add(80, "secretsmanager.amazonaws.com", "BatchGetSecretValue", map[string]any{"readOnly": true,
		"requestParameters": map[string]any{"secretIdList": []string{"x/" + l1KeyRaw, "prod/stripe"}}})
	add(90, "iam.amazonaws.com", "GetRole", map[string]any{"readOnly": true,
		"requestParameters": map[string]any{"roleName": "svc-token=" + l1Token}})

	var envs []map[string]any
	for _, rec := range recs {
		envs = append(envs, c4Envelope(rec))
	}
	if code, body := c4Post(t, eng, a.secret, envs...); code != http.StatusAccepted {
		t.Fatalf("stream ingest: %d %s", code, body)
	}
	c4Poll(t, a.g.ws, a.g.conn, recs...) // the same records through the poll parser

	// Every stored row of A, as text.
	dump := func(table string, ws uuid.UUID) (int, string) {
		var rows []string
		if err := db.Raw(`SELECT row_to_json(x)::text FROM `+table+` x WHERE workspace_id = ?`, ws).Scan(&rows).Error; err != nil {
			t.Fatal(err)
		}
		return len(rows), strings.Join(rows, "\n")
	}
	nAct, act := dump("agent_activity_event", a.g.ws)
	nEv, ev := dump("agent_evidence_event", a.g.ws)
	_, al := dump("agent_alert", a.g.ws)
	if nAct != len(recs) || nEv != len(recs) {
		t.Fatalf("rows: activity %d, evidence %d, want %d each (stream and poll are one row)", nAct, nEv, len(recs))
	}
	l1NoMarker(t, "agent_activity_event", act)
	l1NoMarker(t, "agent_evidence_event", ev)
	l1NoMarker(t, "agent_alert", al)
	// Activity and evidence keep the same redacted name; ordinary names stay.
	// (Compared without spaces: jsonb's text form puts one after ":".)
	compact := func(s string) string { return strings.ReplaceAll(strings.ReplaceAll(s, `\"`, `"`), " ", "") }
	for _, want := range []string{`"parameter":"/app/token=[redacted]"`, `"secret_id":"prod/password=[redacted]"`,
		`secret:prod/[redacted]-AbCdEf`, `"secret_id":"prod/db"`} {
		if !strings.Contains(compact(act), want) {
			t.Errorf("agent_activity_event lacks %s", want)
		}
		if !strings.Contains(compact(ev), want) {
			t.Errorf("agent_evidence_event lacks %s", want)
		}
	}
	var bodies []struct{ Body, RawHash string }
	db.Raw(`SELECT body::text AS body, raw_hash FROM agent_evidence_event WHERE workspace_id = ?`, a.g.ws).Scan(&bodies)
	for _, x := range bodies {
		if !agentruntime.VerifyRecordHash([]byte(x.Body), x.RawHash) {
			t.Errorf("a record does not verify against its hash")
		}
	}

	// The API reads and a case export.
	api := p3NewOwnersAPI(t, db)
	scope := "governance:read governance:enforce discovery:read"
	tokA := api.token(a.g.ws, a.g.author, a.g.authorMember, scope)
	tokB := api.token(b.g.ws, b.g.author, b.g.authorMember, scope)
	for _, path := range []string{"/evidence?limit=500", "/activity?limit=200", "/alerts?limit=200"} {
		code, body := arCall(t, api, http.MethodGet, path, tokA, nil)
		raw, _ := json.Marshal(body)
		if code != http.StatusOK {
			t.Errorf("GET %s: %d %s", path, code, raw)
		}
		l1NoMarker(t, "GET "+path, string(raw))
	}
	var alertIDs []uuid.UUID
	db.Raw(`SELECT id FROM agent_alert WHERE workspace_id = ?`, a.g.ws).Scan(&alertIDs)
	if len(alertIDs) == 0 {
		t.Fatal("no alert opened: the export path is not exercised")
	}
	code, body := arCall(t, api, http.MethodPost, "/cases", tokA, map[string]any{"alert_ids": alertIDs, "title": "l1 marker"})
	if code != http.StatusOK && code != http.StatusCreated {
		t.Fatalf("case: %d %v", code, body)
	}
	caseID := digs(body, "data", "id")
	code, raw := c5Raw(t, api, http.MethodPost, "/cases/"+caseID+"/export", tokA)
	if code != http.StatusOK || !strings.Contains(string(raw), "[redacted]") {
		t.Fatalf("export: %d %.300s", code, raw)
	}
	l1NoMarker(t, "case export", string(raw))

	// Workspace B: none of A's rows, 404 on A's case.
	for _, table := range []string{"agent_activity_event", "agent_evidence_event", "agent_alert"} {
		if n, _ := dump(table, b.g.ws); n != 0 {
			t.Errorf("workspace B has %d %s rows", n, table)
		}
	}
	if code, _ := arCall(t, api, http.MethodPost, "/cases/"+caseID+"/export", tokB, nil); code != http.StatusNotFound {
		t.Errorf("B exporting A's case: %d", code)
	}
}
