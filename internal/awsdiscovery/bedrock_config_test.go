package awsdiscovery

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/bedrockagent"
	bat "github.com/aws/aws-sdk-go-v2/service/bedrockagent/types"
	"github.com/aws/aws-sdk-go-v2/service/bedrockagentcorecontrol"
	act "github.com/aws/aws-sdk-go-v2/service/bedrockagentcorecontrol/types"
	"github.com/aws/smithy-go"
)

// Markers that must never leave the collector: an instruction, an inline
// API schema body, a function description and an environment value.
const (
	c2Instruction = "C2-INSTRUCTION-MARKER never copy me"
	c2SchemaBody  = "C2-SCHEMA-BODY-MARKER openapi: 3.0.0"
	c2FuncDesc    = "C2-FUNCTION-DESCRIPTION-MARKER"
	c2EnvSecret   = "C2-ENV-SECRET-MARKER sk-live-123"
)

// c2Agents is a Bedrock Agent client with the configuration reads.
type c2Agents struct {
	agents     map[string]bat.Agent
	groups     map[string][]bat.AgentActionGroup // by agent id
	kbs        map[string][]bat.AgentKnowledgeBaseSummary
	kbDetail   map[string]bat.KnowledgeBase
	dataSrc    map[string][]bat.DataSource
	listAGFail error
	getAGFail  map[string]error
	listKBFail error
	getKBCalls map[string]int
}

func (f *c2Agents) ListAgents(context.Context, *bedrockagent.ListAgentsInput, ...func(*bedrockagent.Options)) (*bedrockagent.ListAgentsOutput, error) {
	var out []bat.AgentSummary
	for id, a := range f.agents {
		out = append(out, bat.AgentSummary{AgentId: aws.String(id), AgentName: a.AgentName, AgentStatus: a.AgentStatus})
	}
	return &bedrockagent.ListAgentsOutput{AgentSummaries: out}, nil
}

func (f *c2Agents) GetAgent(_ context.Context, in *bedrockagent.GetAgentInput, _ ...func(*bedrockagent.Options)) (*bedrockagent.GetAgentOutput, error) {
	a := f.agents[aws.ToString(in.AgentId)]
	return &bedrockagent.GetAgentOutput{Agent: &a}, nil
}

func (f *c2Agents) ListAgentActionGroups(_ context.Context, in *bedrockagent.ListAgentActionGroupsInput, _ ...func(*bedrockagent.Options)) (*bedrockagent.ListAgentActionGroupsOutput, error) {
	if f.listAGFail != nil {
		return nil, f.listAGFail
	}
	if aws.ToString(in.AgentVersion) != "DRAFT" {
		return nil, errors.New("unexpected version " + aws.ToString(in.AgentVersion))
	}
	var out []bat.ActionGroupSummary
	for _, g := range f.groups[aws.ToString(in.AgentId)] {
		out = append(out, bat.ActionGroupSummary{ActionGroupId: g.ActionGroupId, ActionGroupName: g.ActionGroupName,
			ActionGroupState: g.ActionGroupState})
	}
	return &bedrockagent.ListAgentActionGroupsOutput{ActionGroupSummaries: out}, nil
}

func (f *c2Agents) GetAgentActionGroup(_ context.Context, in *bedrockagent.GetAgentActionGroupInput, _ ...func(*bedrockagent.Options)) (*bedrockagent.GetAgentActionGroupOutput, error) {
	if err := f.getAGFail[aws.ToString(in.ActionGroupId)]; err != nil {
		return nil, err
	}
	for _, g := range f.groups[aws.ToString(in.AgentId)] {
		if aws.ToString(g.ActionGroupId) == aws.ToString(in.ActionGroupId) {
			g := g
			return &bedrockagent.GetAgentActionGroupOutput{AgentActionGroup: &g}, nil
		}
	}
	return nil, errors.New("no such group")
}

func (f *c2Agents) ListAgentKnowledgeBases(_ context.Context, in *bedrockagent.ListAgentKnowledgeBasesInput, _ ...func(*bedrockagent.Options)) (*bedrockagent.ListAgentKnowledgeBasesOutput, error) {
	if f.listKBFail != nil {
		return nil, f.listKBFail
	}
	return &bedrockagent.ListAgentKnowledgeBasesOutput{AgentKnowledgeBaseSummaries: f.kbs[aws.ToString(in.AgentId)]}, nil
}

func (f *c2Agents) GetKnowledgeBase(_ context.Context, in *bedrockagent.GetKnowledgeBaseInput, _ ...func(*bedrockagent.Options)) (*bedrockagent.GetKnowledgeBaseOutput, error) {
	f.getKBCalls[aws.ToString(in.KnowledgeBaseId)]++
	kb := f.kbDetail[aws.ToString(in.KnowledgeBaseId)]
	return &bedrockagent.GetKnowledgeBaseOutput{KnowledgeBase: &kb}, nil
}

func (f *c2Agents) ListDataSources(_ context.Context, in *bedrockagent.ListDataSourcesInput, _ ...func(*bedrockagent.Options)) (*bedrockagent.ListDataSourcesOutput, error) {
	var out []bat.DataSourceSummary
	for _, d := range f.dataSrc[aws.ToString(in.KnowledgeBaseId)] {
		out = append(out, bat.DataSourceSummary{DataSourceId: d.DataSourceId, KnowledgeBaseId: in.KnowledgeBaseId, Name: d.Name})
	}
	return &bedrockagent.ListDataSourcesOutput{DataSourceSummaries: out}, nil
}

func (f *c2Agents) GetDataSource(_ context.Context, in *bedrockagent.GetDataSourceInput, _ ...func(*bedrockagent.Options)) (*bedrockagent.GetDataSourceOutput, error) {
	for _, d := range f.dataSrc[aws.ToString(in.KnowledgeBaseId)] {
		if aws.ToString(d.DataSourceId) == aws.ToString(in.DataSourceId) {
			d := d
			return &bedrockagent.GetDataSourceOutput{DataSource: &d}, nil
		}
	}
	return nil, errors.New("no such data source")
}

var _ BedrockAgentConfigAPI = (*c2Agents)(nil)

func c2Denied(code string) error {
	return &smithy.GenericAPIError{Code: code, Message: "denied"}
}

func c2Fixture() *c2Agents {
	agent := func(id, name string) bat.Agent {
		return bat.Agent{AgentId: aws.String(id), AgentName: aws.String(name), AgentStatus: bat.AgentStatusPrepared,
			AgentArn:             aws.String("arn:aws:bedrock:us-east-1:111122223333:agent/" + id),
			AgentResourceRoleArn: aws.String("arn:aws:iam::111122223333:role/" + name),
			AgentVersion:         aws.String("DRAFT"), FoundationModel: aws.String("anthropic.claude-3-haiku"),
			Instruction:             aws.String(c2Instruction),
			IdleSessionTTLInSeconds: aws.Int32(900),
			GuardrailConfiguration:  &bat.GuardrailConfiguration{GuardrailIdentifier: aws.String("gr-1"), GuardrailVersion: aws.String("3")},
			OrchestrationType:       bat.OrchestrationTypeDefault,
		}
	}
	return &c2Agents{
		agents: map[string]bat.Agent{"A1": agent("A1", "support"), "A2": agent("A2", "billing")},
		groups: map[string][]bat.AgentActionGroup{"A1": {
			{ActionGroupId: aws.String("G1"), ActionGroupName: aws.String("refunds"), ActionGroupState: bat.ActionGroupStateEnabled,
				ActionGroupExecutor: &bat.ActionGroupExecutorMemberLambda{Value: "arn:aws:lambda:us-east-1:111122223333:function:refunds"},
				ApiSchema:           &bat.APISchemaMemberPayload{Value: c2SchemaBody}},
			{ActionGroupId: aws.String("G2"), ActionGroupName: aws.String("lookup"), ActionGroupState: bat.ActionGroupStateEnabled,
				ActionGroupExecutor: &bat.ActionGroupExecutorMemberCustomControl{Value: bat.CustomControlMethodReturnControl},
				FunctionSchema: &bat.FunctionSchemaMemberFunctions{Value: []bat.Function{
					{Name: aws.String("get_order"), Description: aws.String(c2FuncDesc)},
					{Name: aws.String("cancel_order"), Description: aws.String(c2FuncDesc)}}}},
			{ActionGroupId: aws.String("G3"), ActionGroupName: aws.String("code"), ActionGroupState: bat.ActionGroupStateEnabled,
				ParentActionSignature: bat.ActionGroupSignatureAmazonCodeinterpreter},
			{ActionGroupId: aws.String("G4"), ActionGroupName: aws.String("hidden"), ActionGroupState: bat.ActionGroupStateDisabled,
				ApiSchema: &bat.APISchemaMemberS3{Value: bat.S3Identifier{S3BucketName: aws.String("b")}}},
		}},
		kbs: map[string][]bat.AgentKnowledgeBaseSummary{
			"A1": {{KnowledgeBaseId: aws.String("KB1"), KnowledgeBaseState: bat.KnowledgeBaseStateEnabled}},
			"A2": {{KnowledgeBaseId: aws.String("KB1"), KnowledgeBaseState: bat.KnowledgeBaseStateDisabled}},
		},
		kbDetail: map[string]bat.KnowledgeBase{"KB1": {KnowledgeBaseId: aws.String("KB1"), Name: aws.String("policies"),
			KnowledgeBaseArn: aws.String("arn:aws:bedrock:us-east-1:111122223333:knowledge-base/KB1"), Status: bat.KnowledgeBaseStatusActive,
			RoleArn:                    aws.String("arn:aws:iam::111122223333:role/kb-role"),
			KnowledgeBaseConfiguration: &bat.KnowledgeBaseConfiguration{Type: bat.KnowledgeBaseTypeVector},
			StorageConfiguration:       &bat.StorageConfiguration{Type: bat.KnowledgeBaseStorageTypeOpensearchServerless}}},
		dataSrc: map[string][]bat.DataSource{"KB1": {
			{DataSourceId: aws.String("D1"), Name: aws.String("docs"), DataSourceConfiguration: &bat.DataSourceConfiguration{Type: bat.DataSourceTypeS3}},
			{DataSourceId: aws.String("D2"), Name: aws.String("wiki"), DataSourceConfiguration: &bat.DataSourceConfiguration{Type: bat.DataSourceTypeConfluence}},
			{DataSourceId: aws.String("D3"), Name: aws.String("more"), DataSourceConfiguration: &bat.DataSourceConfiguration{Type: bat.DataSourceTypeS3}},
		}},
		getAGFail:  map[string]error{},
		getKBCalls: map[string]int{},
	}
}

func c2ByName(ws []Workload) map[string]Workload {
	out := map[string]Workload{}
	for _, w := range ws {
		out[w.Name] = w
	}
	return out
}

func TestC2BedrockAgentConfigCollected(t *testing.T) {
	f := c2Fixture()
	ws, err := NewBedrockReader(f, nil).WithScope("aws", "us-east-1", "111122223333").Agents(context.Background())
	if err != nil {
		t.Fatalf("Agents: %v", err)
	}
	support := c2ByName(ws)["support"]
	c := support.AgentConfig
	if c == nil || !c.Collected || c.ActionGroupsIncomplete || c.KnowledgeBasesIncomplete || len(c.Errors) != 0 {
		t.Fatalf("config: %+v", c)
	}
	if c.GuardrailID != "gr-1" || c.GuardrailVersion != "3" || c.IdleSessionTTLSeconds != 900 || c.OrchestrationType != "DEFAULT" {
		t.Fatalf("agent settings: %+v", c)
	}
	if len(c.ActionGroups) != 4 {
		t.Fatalf("action groups: %+v", c.ActionGroups)
	}
	byName := map[string]AgentActionGroup{}
	for _, g := range c.ActionGroups {
		byName[g.Name] = g
	}
	if g := byName["refunds"]; g.Executor != "lambda" || g.ExecutorLambdaARN != "arn:aws:lambda:us-east-1:111122223333:function:refunds" || g.SchemaSource != "inline" {
		t.Fatalf("refunds: %+v", g)
	}
	if g := byName["lookup"]; g.Executor != "return_control" || g.SchemaSource != "function_schema" ||
		strings.Join(g.FunctionNames, ",") != "cancel_order,get_order" {
		t.Fatalf("lookup: %+v", g)
	}
	if g := byName["code"]; g.ParentSignature != "AMAZON.CodeInterpreter" {
		t.Fatalf("code: %+v", g)
	}
	if g := byName["hidden"]; g.State != "DISABLED" || g.SchemaSource != "s3" {
		t.Fatalf("hidden: %+v", g)
	}
	if len(c.KnowledgeBases) != 1 {
		t.Fatalf("kbs: %+v", c.KnowledgeBases)
	}
	kb := c.KnowledgeBases[0]
	if kb.Name != "policies" || kb.AgentState != "ENABLED" || kb.StorageType != "OPENSEARCH_SERVERLESS" || kb.Type != "VECTOR" ||
		strings.Join(kb.DataSourceTypes, ",") != "CONFLUENCE,S3" || kb.DataSourceCount != 3 || kb.RoleARN == "" {
		t.Fatalf("kb: %+v", kb)
	}
	// The second agent shares the knowledge base: read once, its own
	// association state.
	billing := c2ByName(ws)["billing"]
	if f.getKBCalls["KB1"] != 1 || billing.AgentConfig.KnowledgeBases[0].AgentState != "DISABLED" {
		t.Fatalf("shared kb: calls %d, billing %+v", f.getKBCalls["KB1"], billing.AgentConfig.KnowledgeBases)
	}
	// Nothing of an instruction, a schema body or a function description.
	raw, _ := json.Marshal(ws)
	for _, m := range []string{c2Instruction, c2SchemaBody, c2FuncDesc} {
		if strings.Contains(string(raw), m) {
			t.Fatalf("collector kept %q", m)
		}
	}
}

// DECISION C2-2: a denied configuration read is the agent's, never the
// surface's: Agents returns no error, the agent keeps its role and model,
// the list is flagged incomplete and the call named.
func TestC2ConfigFailuresAreTheAgentsNotTheSurfaces(t *testing.T) {
	f := c2Fixture()
	f.listKBFail = c2Denied("AccessDeniedException")
	f.getAGFail["G1"] = c2Denied("AccessDeniedException")
	ws, err := NewBedrockReader(f, nil).Agents(context.Background())
	if err != nil {
		t.Fatalf("a config failure failed the surface: %v", err)
	}
	support := c2ByName(ws)["support"]
	if support.RoleARN == "" || support.FoundationModel == "" || support.DetailIncomplete {
		t.Fatalf("agent detail lost: %+v", support)
	}
	c := support.AgentConfig
	if !c.KnowledgeBasesIncomplete || c.ActionGroupsIncomplete {
		t.Fatalf("flags: %+v", c)
	}
	errs := strings.Join(c.Errors, "|")
	if !strings.Contains(errs, "bedrock:ListAgentKnowledgeBases AccessDeniedException") ||
		!strings.Contains(errs, "bedrock:GetAgentActionGroup AccessDeniedException") {
		t.Fatalf("errors: %v", c.Errors)
	}
	for _, g := range c.ActionGroups {
		if g.ID == "G1" && (g.DetailError == "" || g.Name != "refunds") {
			t.Fatalf("G1 should keep its listing with the detail error: %+v", g)
		}
	}

	f2 := c2Fixture()
	f2.listAGFail = c2Denied("AccessDeniedException")
	ws, err = NewBedrockReader(f2, nil).Agents(context.Background())
	if err != nil {
		t.Fatalf("Agents: %v", err)
	}
	if c := c2ByName(ws)["support"].AgentConfig; !c.ActionGroupsIncomplete || len(c.ActionGroups) != 0 {
		t.Fatalf("list failure: %+v", c)
	}
}

// A client without the configuration reads (an older fake) still reads the
// agent and says the configuration was not collected.
func TestC2ConfigNotCollectedWithoutTheClient(t *testing.T) {
	f := c2Fixture()
	ws, err := NewBedrockReader(struct{ BedrockAgentAPI }{f}, nil).Agents(context.Background())
	if err != nil {
		t.Fatalf("Agents: %v", err)
	}
	c := c2ByName(ws)["support"].AgentConfig
	if c == nil || c.Collected || c.GuardrailID != "gr-1" || len(c.ActionGroups) != 0 {
		t.Fatalf("config: %+v", c)
	}
}

func TestC2GatewayIDsIn(t *testing.T) {
	env := map[string]string{
		"MCP_URL":      "https://Support-GW-abc123.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp",
		"OTHER":        "arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/billing-gw-9x",
		"DUP":          "https://support-gw-abc123.gateway.bedrock-agentcore.us-east-1.amazonaws.com",
		"API_KEY":      c2EnvSecret,
		"NOT_GATEWAY":  "https://example.com/gateway/x",
		"RUNTIME_ARN":  "arn:aws:bedrock-agentcore:us-east-1:111122223333:runtime/rt-1",
		"EMPTY":        "",
		"MULTI_IN_ONE": "a=https://a1.gateway.bedrock-agentcore.eu-west-1.amazonaws.com,b=https://b2.gateway.bedrock-agentcore.eu-west-1.amazonaws.com",
	}
	got := strings.Join(GatewayIDsIn(env), ",")
	if got != "a1,b2,billing-gw-9x,support-gw-abc123" {
		t.Fatalf("GatewayIDsIn = %s", got)
	}
	if len(GatewayIDsIn(nil)) != 0 {
		t.Fatal("nil env")
	}
}

func TestC2RuntimeConfig(t *testing.T) {
	d := &bedrockagentcorecontrol.GetAgentRuntimeOutput{
		NetworkConfiguration:    &act.NetworkConfiguration{NetworkMode: act.NetworkModeVpc},
		ProtocolConfiguration:   &act.ProtocolConfiguration{ServerProtocol: act.ServerProtocolMcp},
		WorkloadIdentityDetails: &act.WorkloadIdentityDetails{WorkloadIdentityArn: aws.String("arn:wi")},
		AuthorizerConfiguration: &act.AuthorizerConfigurationMemberCustomJWTAuthorizer{},
		EnvironmentVariables: map[string]string{"GW": "https://gw-1.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp",
			"SECRET": c2EnvSecret},
	}
	rc := runtimeConfig(d)
	if rc.NetworkMode != "VPC" || rc.Protocol != "MCP" || rc.WorkloadIdentityARN != "arn:wi" || rc.InboundAuth != "custom_jwt" ||
		strings.Join(rc.GatewayIDs, ",") != "gw-1" {
		t.Fatalf("runtime config: %+v", rc)
	}
	raw, _ := json.Marshal(rc)
	if strings.Contains(string(raw), c2EnvSecret) || strings.Contains(string(raw), "SECRET") {
		t.Fatalf("an environment value or name leaked: %s", raw)
	}
	if rc := runtimeConfig(&bedrockagentcorecontrol.GetAgentRuntimeOutput{}); rc.InboundAuth != "iam" || len(rc.GatewayIDs) != 0 {
		t.Fatalf("defaults: %+v", rc)
	}
}

// The permission list grants every configuration read the collector makes,
// and the version constants moved together.
func TestC2TemplateGrantsConfigReads(t *testing.T) {
	want := []string{"bedrock:ListAgentActionGroups", "bedrock:GetAgentActionGroup", "bedrock:ListAgentKnowledgeBases",
		"bedrock:GetKnowledgeBase", "bedrock:ListDataSources", "bedrock:GetDataSource"}
	var listed []string
	for _, p := range AdditionalPermissions() {
		if p.Surface == "bedrock-agents" {
			listed = p.Actions
		}
	}
	for _, a := range want {
		found := false
		for _, l := range listed {
			found = found || l == a
		}
		if !found || !strings.Contains(CloudFormationTemplate, "- "+a) {
			t.Fatalf("%s not granted (list %v)", a, listed)
		}
	}
	if TemplateVersion < AgentConfigTemplateVersion || PermissionsVersion != AgentConfigTemplateVersion {
		t.Fatalf("versions: template %s permissions %s config %s", TemplateVersion, PermissionsVersion, AgentConfigTemplateVersion)
	}
}
