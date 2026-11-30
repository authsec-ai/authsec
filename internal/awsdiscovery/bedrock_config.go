package awsdiscovery

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/bedrockagent"
	bedrockagenttypes "github.com/aws/aws-sdk-go-v2/service/bedrockagent/types"
	"github.com/aws/aws-sdk-go-v2/service/bedrockagentcorecontrol"
	agentcoretypes "github.com/aws/aws-sdk-go-v2/service/bedrockagentcorecontrol/types"
)

// A managed agent's configuration beyond its role (SecOps C2, SPEC-authsec-
// iga-backend.md §6.2 "Tools per agent"): what a Bedrock agent can call
// (action groups), what it can read (knowledge bases), its guardrail and
// session settings; an AgentCore runtime's network mode, protocol, inbound
// authorizer and the gateways it is configured to call.
//
// What is never read or kept:
//   - agent instructions and prompt overrides (GetAgent returns them; the
//     collector copies neither, see bedrock.go's header);
//   - action-group API schema bodies and function descriptions or
//     parameters: only the schema's SOURCE KIND (s3, inline, function
//     schema) and the function NAMES are kept;
//   - an AgentCore runtime's environment variable values: they are scanned
//     in memory for an AgentCore gateway endpoint, and only the gateway id
//     that endpoint names is kept (DECISION C2-3).
//
// DECISION C2-2: a failed configuration read is the agent's own, never its
// surface's. The agent itself was listed and its role read; a configuration
// call the stack does not grant yet (an older discovery template) must not
// turn bedrock-agents:<region> partial, which would stop reconciliation from
// ever deleting a vanished agent. The failure is recorded on the agent
// (AgentConfig.Errors, "<call> <AWS code>"), the list it cost is flagged
// incomplete, and the repository keeps the previous list for it
// (workloadAttrsMerge).

// BedrockAgentConfigAPI is the configuration slice of the Bedrock Agent
// client. Optional: a BedrockAgentAPI that does not also implement it (an
// older test fake) has its agents read without configuration.
type BedrockAgentConfigAPI interface {
	ListAgentActionGroups(ctx context.Context, in *bedrockagent.ListAgentActionGroupsInput, opts ...func(*bedrockagent.Options)) (*bedrockagent.ListAgentActionGroupsOutput, error)
	GetAgentActionGroup(ctx context.Context, in *bedrockagent.GetAgentActionGroupInput, opts ...func(*bedrockagent.Options)) (*bedrockagent.GetAgentActionGroupOutput, error)
	ListAgentKnowledgeBases(ctx context.Context, in *bedrockagent.ListAgentKnowledgeBasesInput, opts ...func(*bedrockagent.Options)) (*bedrockagent.ListAgentKnowledgeBasesOutput, error)
	GetKnowledgeBase(ctx context.Context, in *bedrockagent.GetKnowledgeBaseInput, opts ...func(*bedrockagent.Options)) (*bedrockagent.GetKnowledgeBaseOutput, error)
	ListDataSources(ctx context.Context, in *bedrockagent.ListDataSourcesInput, opts ...func(*bedrockagent.Options)) (*bedrockagent.ListDataSourcesOutput, error)
	GetDataSource(ctx context.Context, in *bedrockagent.GetDataSourceInput, opts ...func(*bedrockagent.Options)) (*bedrockagent.GetDataSourceOutput, error)
}

// Bounds on what one agent's configuration read may cost.
const (
	// maxDataSourcesPerKB bounds the GetDataSource calls one knowledge base
	// costs; the rest are counted, not typed (DataSourcesTruncated).
	maxDataSourcesPerKB = 25
	// maxConfigErrors bounds the errors one agent records.
	maxConfigErrors = 20
)

// AgentConfig is a Bedrock agent's configuration (GetAgent plus the action
// group and knowledge base reads).
type AgentConfig struct {
	// Collected: the action group and knowledge base lists were attempted
	// (the client offers them). False: only GetAgent's own fields are known,
	// and an empty list is unknown, never "none".
	Collected bool

	IdleSessionTTLSeconds int32
	GuardrailID           string
	GuardrailVersion      string
	OrchestrationType     string
	Collaboration         string

	ActionGroups           []AgentActionGroup
	ActionGroupsIncomplete bool

	KnowledgeBases           []AgentKnowledgeBase
	KnowledgeBasesIncomplete bool

	// Errors are "<call> <AWS code>" for each configuration call that failed.
	Errors []string
}

// AgentActionGroup is one action group: a tool the agent can call.
type AgentActionGroup struct {
	ID    string
	Name  string
	State string
	// Executor: lambda (ExecutorLambdaARN names the function), return_control
	// (the calling application runs it) or "" (a built-in signature).
	Executor          string
	ExecutorLambdaARN string
	// SchemaSource: s3, inline, function_schema or "" -- the kind only, never
	// the schema body.
	SchemaSource string
	// FunctionNames are a function schema's function names (names only).
	FunctionNames []string
	// ParentSignature is a built-in action (AMAZON.CodeInterpreter,
	// AMAZON.UserInput, ANTHROPIC.Computer, ...), verbatim.
	ParentSignature string
	// DetailError: GetAgentActionGroup failed; only the listing's fields are
	// known.
	DetailError string
}

// AgentKnowledgeBase is one knowledge base associated with the agent.
type AgentKnowledgeBase struct {
	ID string
	// AgentState is the association's state on this agent (ENABLED,
	// DISABLED); Status is the knowledge base's own.
	AgentState  string
	ARN         string
	Name        string
	Status      string
	Type        string // VECTOR, KENDRA, SQL, ...
	StorageType string // OPENSEARCH_SERVERLESS, PINECONE, RDS, S3_VECTORS, ...
	RoleARN     string
	// DataSourceTypes are the distinct data source kinds (S3, WEB,
	// CONFLUENCE, SALESFORCE, SHAREPOINT, CUSTOM, ...).
	DataSourceTypes      []string
	DataSourceCount      int
	DataSourcesTruncated bool
	DataSourcesError     string
	DetailError          string
}

// RuntimeConfig is an AgentCore runtime's configuration (GetAgentRuntime).
type RuntimeConfig struct {
	NetworkMode         string // PUBLIC, VPC
	Protocol            string // MCP, HTTP, A2A, AGUI
	WorkloadIdentityARN string
	// InboundAuth is custom_jwt when the runtime takes a JWT authorizer, else
	// iam (AgentCore's default: SigV4).
	InboundAuth string
	// GatewayIDs are the AgentCore gateways the runtime's environment names
	// by endpoint or ARN (DECISION C2-3): the runtime's configured tool path.
	GatewayIDs []string
}

func (c *AgentConfig) fail(call string, err error) string {
	e := DetailErrorOf(call, err)
	if len(c.Errors) < maxConfigErrors {
		c.Errors = append(c.Errors, e)
	}
	return e
}

// agentConfig reads one agent's configuration; GetAgent already succeeded.
// Never fails the agent: every error is recorded on the configuration.
func (r *BedrockReader) agentConfig(ctx context.Context, agentID string, a *bedrockagenttypes.Agent) *AgentConfig {
	cfg := &AgentConfig{
		IdleSessionTTLSeconds: aws.ToInt32(a.IdleSessionTTLInSeconds),
		OrchestrationType:     string(a.OrchestrationType),
		Collaboration:         string(a.AgentCollaboration),
	}
	if g := a.GuardrailConfiguration; g != nil {
		cfg.GuardrailID = aws.ToString(g.GuardrailIdentifier)
		cfg.GuardrailVersion = aws.ToString(g.GuardrailVersion)
	}
	api, ok := r.agents.(BedrockAgentConfigAPI)
	if !ok {
		return cfg
	}
	cfg.Collected = true
	// DECISION C2-4: the version GetAgent returns (DRAFT, the working copy).
	// An alias may route to a numbered version whose action groups differ;
	// versions are not read in this batch.
	version := aws.ToString(a.AgentVersion)
	if version == "" {
		version = "DRAFT"
	}
	r.actionGroups(ctx, api, agentID, version, cfg)
	r.knowledgeBases(ctx, api, agentID, version, cfg)
	return cfg
}

func (r *BedrockReader) actionGroups(ctx context.Context, api BedrockAgentConfigAPI, agentID, version string, cfg *AgentConfig) {
	var next *string
	for page := 0; ; page++ {
		if page >= maxPages {
			cfg.ActionGroupsIncomplete = true
			cfg.fail("bedrock:ListAgentActionGroups", errTooManyPages)
			return
		}
		resp, err := api.ListAgentActionGroups(ctx, &bedrockagent.ListAgentActionGroupsInput{
			AgentId: aws.String(agentID), AgentVersion: aws.String(version), NextToken: next})
		if err != nil {
			cfg.ActionGroupsIncomplete = true
			cfg.fail("bedrock:ListAgentActionGroups", err)
			return
		}
		for _, s := range resp.ActionGroupSummaries {
			id := aws.ToString(s.ActionGroupId)
			if id == "" {
				continue
			}
			g := AgentActionGroup{ID: id, Name: aws.ToString(s.ActionGroupName), State: string(s.ActionGroupState)}
			detail, derr := api.GetAgentActionGroup(ctx, &bedrockagent.GetAgentActionGroupInput{
				AgentId: aws.String(agentID), AgentVersion: aws.String(version), ActionGroupId: aws.String(id)})
			if derr == nil && (detail == nil || detail.AgentActionGroup == nil) {
				derr = fmt.Errorf("GetAgentActionGroup returned no action group for %s", id)
			}
			if derr != nil {
				g.DetailError = cfg.fail("bedrock:GetAgentActionGroup", derr)
			} else {
				describeActionGroup(&g, detail.AgentActionGroup)
			}
			cfg.ActionGroups = append(cfg.ActionGroups, g)
		}
		if resp.NextToken == nil || *resp.NextToken == "" {
			return
		}
		next = resp.NextToken
	}
}

// describeActionGroup copies what an action group is, never what its schema
// says: the executor, the schema's source kind and function names.
func describeActionGroup(g *AgentActionGroup, d *bedrockagenttypes.AgentActionGroup) {
	if n := aws.ToString(d.ActionGroupName); n != "" {
		g.Name = n
	}
	if s := string(d.ActionGroupState); s != "" {
		g.State = s
	}
	switch e := d.ActionGroupExecutor.(type) {
	case *bedrockagenttypes.ActionGroupExecutorMemberLambda:
		g.Executor, g.ExecutorLambdaARN = "lambda", e.Value
	case *bedrockagenttypes.ActionGroupExecutorMemberCustomControl:
		g.Executor = "return_control"
	}
	switch d.ApiSchema.(type) {
	case *bedrockagenttypes.APISchemaMemberS3:
		g.SchemaSource = "s3"
	case *bedrockagenttypes.APISchemaMemberPayload:
		g.SchemaSource = "inline"
	}
	if f, ok := d.FunctionSchema.(*bedrockagenttypes.FunctionSchemaMemberFunctions); ok {
		if g.SchemaSource == "" {
			g.SchemaSource = "function_schema"
		}
		for _, fn := range f.Value {
			if n := aws.ToString(fn.Name); n != "" {
				g.FunctionNames = append(g.FunctionNames, n)
			}
		}
		sort.Strings(g.FunctionNames)
	}
	g.ParentSignature = string(d.ParentActionSignature)
}

func (r *BedrockReader) knowledgeBases(ctx context.Context, api BedrockAgentConfigAPI, agentID, version string, cfg *AgentConfig) {
	var next *string
	for page := 0; ; page++ {
		if page >= maxPages {
			cfg.KnowledgeBasesIncomplete = true
			cfg.fail("bedrock:ListAgentKnowledgeBases", errTooManyPages)
			return
		}
		resp, err := api.ListAgentKnowledgeBases(ctx, &bedrockagent.ListAgentKnowledgeBasesInput{
			AgentId: aws.String(agentID), AgentVersion: aws.String(version), NextToken: next})
		if err != nil {
			cfg.KnowledgeBasesIncomplete = true
			cfg.fail("bedrock:ListAgentKnowledgeBases", err)
			return
		}
		for _, s := range resp.AgentKnowledgeBaseSummaries {
			id := aws.ToString(s.KnowledgeBaseId)
			if id == "" {
				continue
			}
			kb := r.knowledgeBase(ctx, api, id, cfg)
			kb.AgentState = string(s.KnowledgeBaseState)
			cfg.KnowledgeBases = append(cfg.KnowledgeBases, kb)
		}
		if resp.NextToken == nil || *resp.NextToken == "" {
			return
		}
		next = resp.NextToken
	}
}

// knowledgeBase reads one knowledge base and its data source kinds, once per
// reader: a knowledge base shared by several agents is read once. Errors are
// recorded on every agent that names it.
func (r *BedrockReader) knowledgeBase(ctx context.Context, api BedrockAgentConfigAPI, id string, cfg *AgentConfig) AgentKnowledgeBase {
	if r.kbCache == nil {
		r.kbCache = map[string]AgentKnowledgeBase{}
	}
	kb, seen := r.kbCache[id]
	if !seen {
		kb = AgentKnowledgeBase{ID: id}
		out, err := api.GetKnowledgeBase(ctx, &bedrockagent.GetKnowledgeBaseInput{KnowledgeBaseId: aws.String(id)})
		if err == nil && (out == nil || out.KnowledgeBase == nil) {
			err = fmt.Errorf("GetKnowledgeBase returned no knowledge base for %s", id)
		}
		if err != nil {
			kb.DetailError = DetailErrorOf("bedrock:GetKnowledgeBase", err)
		} else {
			k := out.KnowledgeBase
			kb.ARN, kb.Name, kb.Status = aws.ToString(k.KnowledgeBaseArn), aws.ToString(k.Name), string(k.Status)
			kb.RoleARN = aws.ToString(k.RoleArn)
			if c := k.KnowledgeBaseConfiguration; c != nil {
				kb.Type = string(c.Type)
			}
			if sc := k.StorageConfiguration; sc != nil {
				kb.StorageType = string(sc.Type)
			}
		}
		r.dataSources(ctx, api, &kb)
		r.kbCache[id] = kb
	}
	if kb.DetailError != "" && len(cfg.Errors) < maxConfigErrors {
		cfg.Errors = append(cfg.Errors, kb.DetailError)
	}
	if kb.DataSourcesError != "" && len(cfg.Errors) < maxConfigErrors {
		cfg.Errors = append(cfg.Errors, kb.DataSourcesError)
	}
	kb.DataSourceTypes = append([]string(nil), kb.DataSourceTypes...)
	return kb
}

func (r *BedrockReader) dataSources(ctx context.Context, api BedrockAgentConfigAPI, kb *AgentKnowledgeBase) {
	types := map[string]bool{}
	var next *string
	read := 0
	defer func() {
		for t := range types {
			kb.DataSourceTypes = append(kb.DataSourceTypes, t)
		}
		sort.Strings(kb.DataSourceTypes)
	}()
	for page := 0; ; page++ {
		if page >= maxPages {
			kb.DataSourcesTruncated = true
			return
		}
		resp, err := api.ListDataSources(ctx, &bedrockagent.ListDataSourcesInput{
			KnowledgeBaseId: aws.String(kb.ID), NextToken: next})
		if err != nil {
			kb.DataSourcesError = DetailErrorOf("bedrock:ListDataSources", err)
			return
		}
		for _, s := range resp.DataSourceSummaries {
			dsID := aws.ToString(s.DataSourceId)
			if dsID == "" {
				continue
			}
			kb.DataSourceCount++
			if read >= maxDataSourcesPerKB {
				kb.DataSourcesTruncated = true
				continue
			}
			read++
			ds, derr := api.GetDataSource(ctx, &bedrockagent.GetDataSourceInput{
				KnowledgeBaseId: aws.String(kb.ID), DataSourceId: aws.String(dsID)})
			if derr == nil && (ds == nil || ds.DataSource == nil) {
				derr = fmt.Errorf("GetDataSource returned no data source for %s", dsID)
			}
			if derr != nil {
				if kb.DataSourcesError == "" {
					kb.DataSourcesError = DetailErrorOf("bedrock:GetDataSource", derr)
				}
				continue
			}
			if c := ds.DataSource.DataSourceConfiguration; c != nil && c.Type != "" {
				types[string(c.Type)] = true
			}
		}
		if resp.NextToken == nil || *resp.NextToken == "" {
			return
		}
		next = resp.NextToken
	}
}

// runtimeConfig is what GetAgentRuntime says about the runtime beyond its
// role. The environment's values are scanned for gateway endpoints and then
// dropped: nothing of them but a gateway id leaves this function.
func runtimeConfig(d *bedrockagentcorecontrol.GetAgentRuntimeOutput) *RuntimeConfig {
	rc := &RuntimeConfig{InboundAuth: "iam"}
	if n := d.NetworkConfiguration; n != nil {
		rc.NetworkMode = string(n.NetworkMode)
	}
	if p := d.ProtocolConfiguration; p != nil {
		rc.Protocol = string(p.ServerProtocol)
	}
	if w := d.WorkloadIdentityDetails; w != nil {
		rc.WorkloadIdentityARN = aws.ToString(w.WorkloadIdentityArn)
	}
	if _, ok := d.AuthorizerConfiguration.(*agentcoretypes.AuthorizerConfigurationMemberCustomJWTAuthorizer); ok {
		rc.InboundAuth = "custom_jwt"
	}
	rc.GatewayIDs = GatewayIDsIn(d.EnvironmentVariables)
	return rc
}

// gatewayRefPattern matches an AgentCore gateway named by its endpoint
// (https://<id>.gateway.bedrock-agentcore.<region>.amazonaws.com/...) or by
// its ARN (arn:<partition>:bedrock-agentcore:<region>:<account>:gateway/<id>).
var gatewayRefPattern = regexp.MustCompile(
	`(?i)(?:\b([a-z0-9][a-z0-9-]{0,99})\.gateway\.bedrock-agentcore\.[a-z0-9-]+\.amazonaws\.com(?:\.cn)?\b` +
		`|arn:aws[a-z-]*:bedrock-agentcore:[a-z0-9-]+:\d{12}:gateway/([a-z0-9][a-z0-9-]{0,99}))`)

// GatewayIDsIn returns the AgentCore gateway ids an environment names, sorted
// and distinct (DECISION C2-3). Only the ids leave: never a variable's name
// or value.
func GatewayIDsIn(env map[string]string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range env {
		for _, m := range gatewayRefPattern.FindAllStringSubmatch(v, -1) {
			id := m[1]
			if id == "" {
				id = m[2]
			}
			id = strings.ToLower(id)
			if id != "" && !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	sort.Strings(out)
	return out
}
