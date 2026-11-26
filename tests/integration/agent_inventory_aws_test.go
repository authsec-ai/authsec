package integration

// The one AWS agent list (SecOps C2, SPEC-authsec-iga-backend.md §6.2)
// against a real database, through the real path: a workload scan with
// Bedrock and AgentCore clients that answer the configuration reads writes
// cloud_workload attrs; the projector's classification (an iga_workload row
// classified provider_native_agent) and agent_identity_link give the W7
// agent id; agent runtime inference labels the Lambda AI workloads; the
// routes GET /agent-identities?provider=aws and /agent-identities/:id
// (?provider=aws) read it all. Every route is exercised from two
// workspaces: A never sees B's rows, and B's ids are 404 to A.
//
// Needs IGA_TEST_DSN (skipped otherwise), like the rest of this package.

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/bedrockagent"
	bedrockagenttypes "github.com/aws/aws-sdk-go-v2/service/bedrockagent/types"
	"github.com/aws/aws-sdk-go-v2/service/bedrockagentcorecontrol"
	agentcoretypes "github.com/aws/aws-sdk-go-v2/service/bedrockagentcorecontrol/types"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/igagraph"
	"github.com/authsec-ai/authsec/models"
	"github.com/authsec-ai/authsec/services"
)

// Markers that must never reach the database or a response.
const (
	c2InstructionMarker = "C2-INSTRUCTION-MARKER do not store"
	c2SchemaMarker      = "C2-SCHEMA-BODY-MARKER openapi"
	c2EnvMarker         = "C2-ENV-VALUE-MARKER sk-live-abc"
)

// c2Bedrock answers the configuration reads on top of fakeBedrock.
type c2Bedrock struct {
	*fakeBedrock
	denyKB bool
}

func (f *c2Bedrock) ListAgentActionGroups(context.Context, *bedrockagent.ListAgentActionGroupsInput, ...func(*bedrockagent.Options)) (*bedrockagent.ListAgentActionGroupsOutput, error) {
	return &bedrockagent.ListAgentActionGroupsOutput{ActionGroupSummaries: []bedrockagenttypes.ActionGroupSummary{
		{ActionGroupId: aws.String("AG1"), ActionGroupName: aws.String("refunds"), ActionGroupState: bedrockagenttypes.ActionGroupStateEnabled},
		{ActionGroupId: aws.String("AG2"), ActionGroupName: aws.String("code"), ActionGroupState: bedrockagenttypes.ActionGroupStateEnabled},
	}}, nil
}

func (f *c2Bedrock) GetAgentActionGroup(_ context.Context, in *bedrockagent.GetAgentActionGroupInput, _ ...func(*bedrockagent.Options)) (*bedrockagent.GetAgentActionGroupOutput, error) {
	if aws.ToString(in.ActionGroupId) == "AG2" {
		return &bedrockagent.GetAgentActionGroupOutput{AgentActionGroup: &bedrockagenttypes.AgentActionGroup{
			ActionGroupId: in.ActionGroupId, ActionGroupName: aws.String("code"),
			ParentActionSignature: bedrockagenttypes.ActionGroupSignatureAmazonCodeinterpreter}}, nil
	}
	return &bedrockagent.GetAgentActionGroupOutput{AgentActionGroup: &bedrockagenttypes.AgentActionGroup{
		ActionGroupId: in.ActionGroupId, ActionGroupName: aws.String("refunds"), ActionGroupState: bedrockagenttypes.ActionGroupStateEnabled,
		ActionGroupExecutor: &bedrockagenttypes.ActionGroupExecutorMemberLambda{Value: "arn:aws:lambda:us-east-1:" + testAccount + ":function:refunds"},
		ApiSchema:           &bedrockagenttypes.APISchemaMemberPayload{Value: c2SchemaMarker}}}, nil
}

func (f *c2Bedrock) ListAgentKnowledgeBases(context.Context, *bedrockagent.ListAgentKnowledgeBasesInput, ...func(*bedrockagent.Options)) (*bedrockagent.ListAgentKnowledgeBasesOutput, error) {
	if f.denyKB {
		return nil, denied("bedrock:ListAgentKnowledgeBases")
	}
	return &bedrockagent.ListAgentKnowledgeBasesOutput{AgentKnowledgeBaseSummaries: []bedrockagenttypes.AgentKnowledgeBaseSummary{
		{KnowledgeBaseId: aws.String("KB1"), KnowledgeBaseState: bedrockagenttypes.KnowledgeBaseStateEnabled}}}, nil
}

func (f *c2Bedrock) GetKnowledgeBase(_ context.Context, in *bedrockagent.GetKnowledgeBaseInput, _ ...func(*bedrockagent.Options)) (*bedrockagent.GetKnowledgeBaseOutput, error) {
	return &bedrockagent.GetKnowledgeBaseOutput{KnowledgeBase: &bedrockagenttypes.KnowledgeBase{KnowledgeBaseId: in.KnowledgeBaseId,
		Name: aws.String("policies"), Status: bedrockagenttypes.KnowledgeBaseStatusActive,
		StorageConfiguration: &bedrockagenttypes.StorageConfiguration{Type: bedrockagenttypes.KnowledgeBaseStorageTypeOpensearchServerless}}}, nil
}

func (f *c2Bedrock) ListDataSources(_ context.Context, in *bedrockagent.ListDataSourcesInput, _ ...func(*bedrockagent.Options)) (*bedrockagent.ListDataSourcesOutput, error) {
	return &bedrockagent.ListDataSourcesOutput{DataSourceSummaries: []bedrockagenttypes.DataSourceSummary{
		{DataSourceId: aws.String("DS1"), KnowledgeBaseId: in.KnowledgeBaseId, Name: aws.String("docs")}}}, nil
}

func (f *c2Bedrock) GetDataSource(_ context.Context, in *bedrockagent.GetDataSourceInput, _ ...func(*bedrockagent.Options)) (*bedrockagent.GetDataSourceOutput, error) {
	return &bedrockagent.GetDataSourceOutput{DataSource: &bedrockagenttypes.DataSource{DataSourceId: in.DataSourceId,
		DataSourceConfiguration: &bedrockagenttypes.DataSourceConfiguration{Type: bedrockagenttypes.DataSourceTypeS3}}}, nil
}

var _ awsdiscovery.BedrockAgentConfigAPI = (*c2Bedrock)(nil)

// c2Core returns a runtime's network, protocol and environment.
type c2Core struct{ *fakeAgentCore }

func (f *c2Core) GetAgentRuntime(ctx context.Context, in *bedrockagentcorecontrol.GetAgentRuntimeInput, opts ...func(*bedrockagentcorecontrol.Options)) (*bedrockagentcorecontrol.GetAgentRuntimeOutput, error) {
	out, err := f.fakeAgentCore.GetAgentRuntime(ctx, in, opts...)
	if err != nil {
		return out, err
	}
	out.NetworkConfiguration = &agentcoretypes.NetworkConfiguration{NetworkMode: agentcoretypes.NetworkModeVpc}
	out.ProtocolConfiguration = &agentcoretypes.ProtocolConfiguration{ServerProtocol: agentcoretypes.ServerProtocolMcp}
	out.EnvironmentVariables = map[string]string{
		"TOOLS_URL": "https://gw-c2.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp",
		"API_KEY":   c2EnvMarker,
	}
	return out, nil
}

// c2ScanA onboards a second AWS account into A and scans one Bedrock agent,
// one AgentCore runtime and the gateway it names.
func c2ScanA(t *testing.T, db *gorm.DB, ws uuid.UUID, denyKB bool) uuid.UUID {
	t.Helper()
	bedrock := &c2Bedrock{fakeBedrock: &fakeBedrock{agents: map[string]bedrockagenttypes.Agent{
		"C2AGENT": {
			AgentId: aws.String("C2AGENT"), AgentArn: aws.String("arn:aws:bedrock:us-east-1:" + testAccount + ":agent/C2AGENT"),
			AgentName: aws.String("c2-support-agent"), AgentResourceRoleArn: aws.String(agentRoleARN),
			FoundationModel: aws.String("anthropic.claude-3-haiku"), AgentStatus: bedrockagenttypes.AgentStatusPrepared,
			AgentVersion: aws.String("DRAFT"), Instruction: aws.String(c2InstructionMarker),
			IdleSessionTTLInSeconds: aws.Int32(600),
			GuardrailConfiguration:  &bedrockagenttypes.GuardrailConfiguration{GuardrailIdentifier: aws.String("gr-c2"), GuardrailVersion: aws.String("2")},
		},
	}}, denyKB: denyKB}
	core := &c2Core{&fakeAgentCore{
		runtimes: []agentcoretypes.AgentRuntime{{AgentRuntimeId: aws.String("RTC2"),
			AgentRuntimeArn:  aws.String("arn:aws:bedrock-agentcore:us-east-1:" + testAccount + ":runtime/RTC2"),
			AgentRuntimeName: aws.String("c2-runtime")}},
		roleByID: map[string]string{"RTC2": plainRoleARN},
		gateways: []agentcoretypes.GatewaySummary{{GatewayId: aws.String("gw-c2"), Name: aws.String("c2-tools-gateway"),
			Status: agentcoretypes.GatewayStatusReady}},
		gatewayRoleByID: map[string]string{"gw-c2": plainRoleARN},
		targetsByGateway: map[string][]agentcoretypes.TargetSummary{"gw-c2": {
			{TargetId: aws.String("tgt-c2"), Name: aws.String("ticket-lookup"), Status: agentcoretypes.TargetStatusReady}}},
	}}
	svc, _ := newOnboarding(db, okVerifier())
	conn, _, err := svc.Onboard(context.Background(), ws, singleRegionInput(mustMint(t, ws)), "admin")
	if err != nil {
		t.Fatalf("onboard: %v", err)
	}
	snap, err := services.NewAWSIAMScanner(db, svc).WithIAMAPI(populatedIAM()).Scan(context.Background(), ws, conn.ID)
	if err != nil {
		t.Fatalf("identity scan: %v", err)
	}
	if _, err := services.NewAWSWorkloadScanner(db, svc).WithBedrockAPIs(bedrock, core).
		ScanFromSnapshot(context.Background(), ws, snap); err != nil {
		t.Fatalf("workload scan: %v", err)
	}
	return conn.ID
}

func c2Rows(t *testing.T, body map[string]any) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, r := range arData(body) {
		out = append(out, r.(map[string]any))
	}
	return out
}

func c2Find(rows []map[string]any, field, value string) map[string]any {
	for _, r := range rows {
		if s, _ := r[field].(string); s == value {
			return r
		}
	}
	return nil
}

func c2WorkloadID(t *testing.T, db *gorm.DB, ws uuid.UUID, kind, name string) uuid.UUID {
	t.Helper()
	var ids []uuid.UUID
	db.Raw(`SELECT id FROM cloud_workload WHERE workspace_id = ? AND runtime_kind = ? AND name = ?`, ws, kind, name).Scan(&ids)
	if len(ids) != 1 {
		t.Fatalf("cloud_workload %s %s: %d rows", kind, name, len(ids))
	}
	return ids[0]
}

func TestC2AWSAgentListAndIsolation(t *testing.T) {
	db := igaDB(t)
	ctx := context.Background()
	a := arSeedWorld(t, db, "c2a")
	b := arSeedWorld(t, db, "c2b")
	t.Cleanup(func() {
		for _, ws := range []uuid.UUID{a.ws, b.ws} {
			for _, tbl := range []string{"agent_case_alert", "agent_case", "agent_alert", "agent_dns_lookup", "iga_agent_instances",
				"agent_alias", "agent", "cloud_scan_run"} {
				db.Exec(`DELETE FROM `+tbl+` WHERE workspace_id = ?`, ws)
			}
		}
	})
	svc := services.NewAgentRuntimeService(db)
	for _, w := range []*arWorld{a, b} {
		if _, err := svc.RunAgentInference(ctx, w.ws, w.conn); err != nil {
			t.Fatalf("inference: %v", err)
		}
	}
	connA := c2ScanA(t, db, a.ws, false)

	// The projector's classification of the scanned Bedrock agent, then the
	// W7 link: the agent has an id with no activity at all.
	agentCW := c2WorkloadID(t, db, a.ws, models.WorkloadBedrockAgent, "c2-support-agent")
	runtimeCW := c2WorkloadID(t, db, a.ws, models.WorkloadBedrockAgentCoreRT, "c2-runtime")
	var native string
	db.Raw(`SELECT native_id FROM cloud_workload WHERE id = ?`, agentCW).Scan(&native)
	gid := uuid.New()
	arExec(t, db, `INSERT INTO iga_workload (id, workspace_id, runtime_kind, display_name, region, source_key, classification)
		VALUES (?, ?, ?, 'c2-support-agent', 'us-east-1', ?, 'provider_native_agent')`, gid, a.ws, models.WorkloadBedrockAgent,
		igagraph.WorkloadKey(models.CloudWorkload{RuntimeKind: models.WorkloadBedrockAgent, Region: "us-east-1", NativeID: native}, "", testAccount))
	if _, err := services.LinkAgentSourcesInWorkspace(ctx, db, a.ws, "iga_workload", gid.String()); err != nil {
		t.Fatalf("link: %v", err)
	}
	agentID := c2OneID(t, db, `SELECT agent_id FROM agent_alias WHERE workspace_id = ? AND source_table = 'iga_workload' AND source_id = ?`, a.ws, gid.String())
	if agentID == uuid.Nil {
		t.Fatal("the Bedrock agent got no W7 agent id")
	}

	// DNS lookups of a model provider by the support bot Lambda, and an open
	// alert on its role in an open case.
	supportCW := c2WorkloadID(t, db, a.ws, models.WorkloadLambdaFunction, "support-bot-c2a")
	arExec(t, db, `INSERT INTO agent_dns_lookup (workspace_id, connector_id, source, region, observed_at, src_ip, holder_workload_id,
		query_name, host_kind, provider, queries) VALUES (?, ?, 'route53', 'us-east-1', now() - interval '1 hour', '10.0.0.5', ?,
		'api.openai.com', 'provider', 'openai', 7)`, a.ws, a.conn, supportCW)
	alertID := uuid.New()
	wl, _ := json.Marshal([]uuid.UUID{supportCW})
	arExec(t, db, `INSERT INTO agent_alert (id, workspace_id, connector_id, identity_id, workload_ids, subject_label, detection, severity,
		title, dedupe_key, first_seen, last_seen) VALUES (?, ?, ?, ?, ?::jsonb, 'suggested_agent', 'D1', 'high', 'x', ?, now(), now())`,
		alertID, a.ws, a.conn, a.role, string(wl), "c2-"+alertID.String())
	caseID := uuid.New()
	arExec(t, db, `INSERT INTO agent_case (id, workspace_id, number, title, severity, opened_by) VALUES (?, ?, 9001, 'c2 case', 'high', 'system')`,
		caseID, a.ws)
	arExec(t, db, `INSERT INTO agent_case_alert (workspace_id, case_id, alert_id, added_by) VALUES (?, ?, ?, 'system')`, a.ws, caseID, alertID)

	api := newAIAPI(t, db).as(a.ws, a.human, a.membership)
	code, body := api.do(http.MethodGet, "/agent-identities?provider=aws&limit=200", nil)
	if code != 200 || api.lastPerm != "discovery:read" {
		t.Fatalf("A's AWS agents: %d %v (perm %s)", code, body, api.lastPerm)
	}
	raw, _ := json.Marshal(body)
	for _, m := range []string{b.roleARN, b.account, c2InstructionMarker, c2SchemaMarker, c2EnvMarker} {
		if strings.Contains(string(raw), m) {
			t.Fatalf("A's list carries %q: %s", m, raw)
		}
	}
	rows := c2Rows(t, body)

	// The Bedrock agent: listed with no activity, by its W7 agent id, with
	// its tools, knowledge base, guardrail and configured model.
	ag := c2Find(rows, "name", "c2-support-agent")
	if ag == nil || ag["id"] != agentID.String() || ag["id_kind"] != "agent" || ag["label"] != "agent" || ag["kind"] != "bedrock_agent" ||
		ag["account"] != testAccount || ag["region"] != "us-east-1" {
		t.Fatalf("bedrock agent row: %v", ag)
	}
	if role, _ := ag["execution_role"].(map[string]any); role == nil || role["arn"] != agentRoleARN || role["resolved"] != true {
		t.Fatalf("execution role: %v", ag["execution_role"])
	}
	tools, _ := ag["tools"].([]any)
	if len(tools) != 2 {
		t.Fatalf("tools: %v", tools)
	}
	toolKinds := map[string]map[string]any{}
	for _, x := range tools {
		tm := x.(map[string]any)
		toolKinds[tm["kind"].(string)] = tm
	}
	if toolKinds["action_group"]["lambda_arn"] != "arn:aws:lambda:us-east-1:"+testAccount+":function:refunds" ||
		toolKinds["action_group"]["schema_source"] != "inline" || toolKinds["builtin"]["type"] != "AMAZON.CodeInterpreter" {
		t.Fatalf("tools: %v", tools)
	}
	kbs, _ := ag["knowledge_bases"].([]any)
	if len(kbs) != 1 || kbs[0].(map[string]any)["storage_type"] != "OPENSEARCH_SERVERLESS" ||
		strings.Join(c2Strings(kbs[0].(map[string]any)["data_source_types"]), ",") != "S3" {
		t.Fatalf("knowledge bases: %v", kbs)
	}
	if g, _ := ag["guardrail"].(map[string]any); g == nil || g["id"] != "gr-c2" || g["version"] != "2" {
		t.Fatalf("guardrail: %v", ag["guardrail"])
	}
	if m := ag["models"].(map[string]any); strings.Join(c2Strings(m["configured"]), ",") != "anthropic.claude-3-haiku" {
		t.Fatalf("models: %v", m)
	}
	if coll := ag["collection"].(map[string]any); coll["config_collected"] != true || coll["tools_incomplete"] != false {
		t.Fatalf("collection: %v", coll)
	}
	if _, has := ag["config"]; has {
		t.Fatal("the list carries the full configuration")
	}

	// The AgentCore runtime: the targets of the gateway its environment names
	// are its tools; never the environment's values.
	rt := c2Find(rows, "name", "c2-runtime")
	if rt == nil || rt["label"] != "agent" || rt["id"] != runtimeCW.String() || rt["id_kind"] != "workload" {
		t.Fatalf("runtime row: %v", rt)
	}
	rtTools, _ := rt["tools"].([]any)
	if len(rtTools) != 1 || rtTools[0].(map[string]any)["kind"] != "gateway_target" || rtTools[0].(map[string]any)["name"] != "ticket-lookup" {
		t.Fatalf("runtime tools: %v", rtTools)
	}

	// The Lambda AI workloads from inference: the suggested support bot
	// with its observed model, DNS destination, alert and case; the shared
	// role's two Lambdas; the IAM user with its key.
	sb := c2Find(rows, "name", "support-bot-c2a")
	if sb == nil || sb["label"] != "suggested_agent" || sb["has_activity"] != true || sb["open_alerts"] != float64(1) ||
		sb["open_cases"] != float64(1) || sb["account"] != a.account {
		t.Fatalf("support bot: %v", sb)
	}
	if m := sb["models"].(map[string]any); m["observed"].(map[string]any)["anthropic.claude"] != float64(12) ||
		strings.Join(c2Strings(m["providers_contacted"]), ",") != "openai" {
		t.Fatalf("support bot models: %v", m)
	}
	if d, _ := sb["destinations"].([]any); len(d) != 1 || d[0].(map[string]any)["host"] != "api.openai.com" {
		t.Fatalf("support bot destinations: %v", sb["destinations"])
	}
	for _, n := range []string{"refunds-c2a", "orders-c2a"} {
		r := c2Find(rows, "name", n)
		if r == nil || r["label"] != "ai_workload" || r["shared_role"] != true || r["activity_attribution"] != "shared_identity" || r["open_alerts"] != float64(0) {
			t.Fatalf("shared-role Lambda %s: %v", n, r)
		}
	}
	user := c2Find(rows, "id", a.user.String())
	if user == nil || user["kind"] != "iam_user" || user["id_kind"] != "identity" {
		t.Fatalf("IAM user row: %v", user)
	}
	if keys, _ := user["keys"].([]any); len(keys) != 1 || !strings.HasPrefix(keys[0].(map[string]any)["key_id"].(string), "AKIA") {
		t.Fatalf("IAM user keys: %v", user["keys"])
	}

	// Filters and paging.
	for _, c := range []struct {
		q    string
		want int
	}{
		{"label=agent", 2}, {"kind=iam_user", 1}, {"account=" + testAccount, 2}, {"identity_id=" + a.user.String(), 1},
		{"connector_id=" + connA.String(), 2}, {"label=suggested_agent", 1},
	} {
		code, body := api.do(http.MethodGet, "/agent-identities?provider=aws&"+c.q, nil)
		if code != 200 || len(arData(body)) != c.want {
			t.Fatalf("filter %s: %d, %d rows, want %d: %v", c.q, code, len(arData(body)), c.want, body)
		}
	}
	code, body = api.do(http.MethodGet, "/agent-identities?provider=aws&has_activity=false", nil)
	for _, r := range c2Rows(t, body) {
		if code != 200 || r["last_activity_at"] != nil || r["has_activity"] != false {
			t.Fatalf("has_activity=false row: %v", r)
		}
	}
	seen := map[string]bool{}
	cursor := ""
	for page := 0; page < 20; page++ {
		q := "/agent-identities?provider=aws&limit=2"
		if cursor != "" {
			q += "&cursor=" + cursor
		}
		code, body := api.do(http.MethodGet, q, nil)
		if code != 200 {
			t.Fatalf("page: %d %v", code, body)
		}
		for _, r := range c2Rows(t, body) {
			if seen[r["id"].(string)] {
				t.Fatalf("row %s on two pages", r["id"])
			}
			seen[r["id"].(string)] = true
		}
		next, _ := body["meta"].(map[string]any)["next_cursor"].(string)
		if next == "" {
			break
		}
		cursor = next
	}
	if len(seen) != len(rows) {
		t.Fatalf("paging saw %d rows, the list has %d", len(seen), len(rows))
	}
	for _, q := range []string{"provider=gcp", "provider=aws&label=robot", "provider=aws&account=12", "provider=aws&has_activity=maybe",
		"provider=aws&state=active", "provider=aws&cursor=x", "provider=aws&identity_id=nope"} {
		if code, _ := api.do(http.MethodGet, "/agent-identities?"+q, nil); code != 400 {
			t.Fatalf("%s: %d, want 400", q, code)
		}
	}
	// The default view is unchanged: W7 agent rows, no provider fields.
	if code, body := api.do(http.MethodGet, "/agent-identities", nil); code != 200 || len(arData(body)) == 0 ||
		arData(body)[0].(map[string]any)["alias_count"] == nil {
		t.Fatalf("default view: %d %v", code, body)
	}

	// Detail: by the agent id, the cloud_workload id or the graph row, with
	// the full configuration; the W7 detail carries the same AWS view.
	for _, id := range []uuid.UUID{agentID, agentCW, gid} {
		code, body := api.do(http.MethodGet, "/agent-identities/"+id.String()+"?provider=aws", nil)
		d, _ := body["data"].(map[string]any)
		if code != 200 || d["id"] != agentID.String() {
			t.Fatalf("detail by %s: %d %v", id, code, body)
		}
		cfg, _ := d["config"].(map[string]any)
		if cfg == nil || cfg["idle_session_ttl_seconds"] != float64(600) || len(cfg["action_groups"].([]any)) != 2 {
			t.Fatalf("detail config: %v", cfg)
		}
	}
	code, body = api.do(http.MethodGet, "/agent-identities/"+runtimeCW.String()+"?provider=aws", nil)
	cfg := body["data"].(map[string]any)["config"].(map[string]any)
	if code != 200 || cfg["network_mode"] != "VPC" || cfg["protocol"] != "MCP" || len(cfg["gateways"].([]any)) != 1 ||
		cfg["gateways"].([]any)[0].(map[string]any)["gateway_id"] != "gw-c2" {
		t.Fatalf("runtime detail: %d %v", code, cfg)
	}
	raw, _ = json.Marshal(body)
	if strings.Contains(string(raw), c2EnvMarker) || strings.Contains(string(raw), "API_KEY") {
		t.Fatalf("the runtime detail leaks its environment: %s", raw)
	}
	code, body = api.do(http.MethodGet, "/agent-identities/"+agentID.String(), nil)
	if d, _ := body["data"].(map[string]any); code != 200 || d["aws"] == nil || d["aws"].(map[string]any)["kind"] != "bedrock_agent" {
		t.Fatalf("W7 detail aws block: %d %v", code, body)
	}

	// Nothing the collector must not keep reached the database.
	var stored string
	db.Raw(`SELECT string_agg(attrs::text, ' ') FROM cloud_workload WHERE workspace_id = ?`, a.ws).Scan(&stored)
	for _, m := range []string{c2InstructionMarker, c2SchemaMarker, c2EnvMarker} {
		if strings.Contains(stored, m) {
			t.Fatalf("cloud_workload attrs carry %q", m)
		}
	}

	// Isolation: B never sees A's rows, and A's ids are 404 to B (and B's
	// to A), on both detail routes.
	apiB := newAIAPI(t, db).as(b.ws, b.human, b.membership)
	code, body = apiB.do(http.MethodGet, "/agent-identities?provider=aws&limit=200", nil)
	raw, _ = json.Marshal(body)
	if code != 200 || len(arData(body)) == 0 || strings.Contains(string(raw), a.roleARN) || strings.Contains(string(raw), "c2-support-agent") ||
		strings.Contains(string(raw), agentID.String()) || strings.Contains(string(raw), testAccount) {
		t.Fatalf("B's list: %d %s", code, raw)
	}
	for _, id := range []uuid.UUID{agentID, agentCW, runtimeCW, a.user} {
		if code, _ := apiB.do(http.MethodGet, "/agent-identities/"+id.String()+"?provider=aws", nil); code != 404 {
			t.Fatalf("B reads A's %s: %d, want 404", id, code)
		}
	}
	if code, _ := apiB.do(http.MethodGet, "/agent-identities/"+agentID.String(), nil); code != 404 {
		t.Fatalf("B reads A's W7 agent: %d", code)
	}
	if code, _ := api.do(http.MethodGet, "/agent-identities/"+b.user.String()+"?provider=aws", nil); code != 404 {
		t.Fatalf("A reads B's identity row: %d", code)
	}
	if code, _ := api.do(http.MethodGet, "/agent-identities/"+uuid.NewString()+"?provider=aws", nil); code != 404 {
		t.Fatal("an unknown id is not 404")
	}
}

// DECISION C2-5: two source rows of one W7 agent are one row.
func TestC2AWSAgentRowsMergeByAgentID(t *testing.T) {
	db := igaDB(t)
	ctx := context.Background()
	a := arSeedWorld(t, db, "c2m")
	t.Cleanup(func() {
		for _, tbl := range []string{"agent_alias", "agent", "cloud_scan_run"} {
			db.Exec(`DELETE FROM `+tbl+` WHERE workspace_id = ?`, a.ws)
		}
	})
	c2ScanA(t, db, a.ws, false)
	link := func(kind, name string) uuid.UUID {
		cw := c2WorkloadID(t, db, a.ws, kind, name)
		var native string
		db.Raw(`SELECT native_id FROM cloud_workload WHERE id = ?`, cw).Scan(&native)
		gid := uuid.New()
		arExec(t, db, `INSERT INTO iga_workload (id, workspace_id, runtime_kind, display_name, region, source_key, classification)
			VALUES (?, ?, ?, ?, 'us-east-1', ?, 'provider_native_agent')`, gid, a.ws, kind, name,
			igagraph.WorkloadKey(models.CloudWorkload{RuntimeKind: kind, Region: "us-east-1", NativeID: native}, "", testAccount))
		if _, err := services.LinkAgentSourcesInWorkspace(ctx, db, a.ws, "iga_workload", gid.String()); err != nil {
			t.Fatalf("link: %v", err)
		}
		return c2OneID(t, db, `SELECT agent_id FROM agent_alias WHERE workspace_id = ? AND source_id = ?`, a.ws, gid.String())
	}
	agentA := link(models.WorkloadBedrockAgent, "c2-support-agent")
	agentB := link(models.WorkloadBedrockAgentCoreRT, "c2-runtime")
	// What a merge leaves behind (POST .../merge re-points the merged
	// agent's aliases at the survivor).
	arExec(t, db, `UPDATE agent_alias SET agent_id = ? WHERE workspace_id = ? AND agent_id = ?`, agentA, a.ws, agentB)
	arExec(t, db, `UPDATE agent SET state = 'merged', merged_into = ?, ended_at = now(), ended_reason = 'same' WHERE id = ?`, agentA, agentB)

	api := newAIAPI(t, db).as(a.ws, a.human, a.membership)
	code, body := api.do(http.MethodGet, "/agent-identities?provider=aws&label=agent", nil)
	rows := c2Rows(t, body)
	if code != 200 || len(rows) != 1 || rows[0]["id"] != agentA.String() || rows[0]["kind"] != models.WorkloadBedrockAgent {
		t.Fatalf("merged rows: %d %v", code, rows)
	}
	if wls, _ := rows[0]["workloads"].([]any); len(wls) != 2 {
		t.Fatalf("merged workloads: %v", rows[0]["workloads"])
	}
	if tools, _ := rows[0]["tools"].([]any); len(tools) != 3 { // 2 action groups + 1 gateway target
		t.Fatalf("merged tools: %v", rows[0]["tools"])
	}
}

// A configuration list whose read failed keeps the previous list, flagged;
// a later full read replaces it (workloadAttrsMerge, DECISION C2-2).
func TestC2AttrsMergeKeepsUnreadLists(t *testing.T) {
	db := igaDB(t)
	ws := newWorkspace(t, db, "c2-merge")
	defer cleanWorkloadTables(t, db, ws)
	t.Cleanup(func() { db.Exec(`DELETE FROM cloud_scan_run WHERE workspace_id = ?`, ws) })
	c2ScanA(t, db, ws, false)
	read := func() models.AWSWorkloadAttrs {
		var cw models.CloudWorkload
		db.Raw(`SELECT * FROM cloud_workload WHERE workspace_id = ? AND runtime_kind = ?`, ws, models.WorkloadBedrockAgent).Scan(&cw)
		return cw.AWSAttrs()
	}
	if a := read(); len(a.AgentKnowledgeBases) != 1 || a.AgentKnowledgeBasesIncomplete {
		t.Fatalf("first scan: %+v", a)
	}
	// The second scan's ListAgentKnowledgeBases is denied (an older stack).
	c2ScanAgain(t, db, ws, true)
	a := read()
	if len(a.AgentKnowledgeBases) != 1 || !a.AgentKnowledgeBasesIncomplete || len(a.AgentActionGroups) != 2 ||
		!strings.Contains(strings.Join(a.AgentConfigErrors, "|"), "bedrock:ListAgentKnowledgeBases") {
		t.Fatalf("denied scan: %+v", a)
	}
	c2ScanAgain(t, db, ws, false)
	if a := read(); a.AgentKnowledgeBasesIncomplete || len(a.AgentConfigErrors) != 0 || len(a.AgentKnowledgeBases) != 1 {
		t.Fatalf("recovered scan: %+v", a)
	}
}

// c2ScanAgain re-runs the workload scan on the workspace's onboarded
// connector.
func c2ScanAgain(t *testing.T, db *gorm.DB, ws uuid.UUID, denyKB bool) {
	t.Helper()
	conn := c2OneID(t, db, `SELECT connector_id FROM cloud_workload WHERE workspace_id = ? AND runtime_kind = ?`, ws, models.WorkloadBedrockAgent)
	svc, _ := newOnboarding(db, okVerifier())
	snap, err := services.NewAWSIAMScanner(db, svc).WithIAMAPI(populatedIAM()).Scan(context.Background(), ws, conn)
	if err != nil {
		t.Fatalf("identity scan: %v", err)
	}
	bedrock := &c2Bedrock{fakeBedrock: &fakeBedrock{agents: map[string]bedrockagenttypes.Agent{
		"C2AGENT": {AgentId: aws.String("C2AGENT"), AgentArn: aws.String("arn:aws:bedrock:us-east-1:" + testAccount + ":agent/C2AGENT"),
			AgentName: aws.String("c2-support-agent"), AgentResourceRoleArn: aws.String(agentRoleARN), AgentVersion: aws.String("DRAFT"),
			AgentStatus: bedrockagenttypes.AgentStatusPrepared}}}, denyKB: denyKB}
	if _, err := services.NewAWSWorkloadScanner(db, svc).WithBedrockAPIs(bedrock, &fakeAgentCore{}).
		ScanFromSnapshot(context.Background(), ws, snap); err != nil {
		t.Fatalf("workload scan: %v", err)
	}
}

func c2Strings(v any) []string {
	l, _ := v.([]any)
	out := make([]string, 0, len(l))
	for _, x := range l {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}

// c2OneID is the one id a query returns (a zero id fails the test).
func c2OneID(t *testing.T, db *gorm.DB, q string, args ...any) uuid.UUID {
	t.Helper()
	var ids []uuid.UUID
	if err := db.Raw(q, args...).Scan(&ids).Error; err != nil || len(ids) != 1 {
		t.Fatalf("%s: %v (%d rows)", q, err, len(ids))
	}
	return ids[0]
}
