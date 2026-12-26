package services

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/igagraph"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

/* agent_inventory_aws.go is the one AWS agent list (SecOps C2,
   SPEC-authsec-iga-backend.md §6.2 "See"), served from the W7 agent id
   (GET /api/iga/v1/agent-identities?provider=aws and
   GET /agent-identities/:id?provider=aws).

   One row per agent, whether or not it was ever seen active:
     - every Bedrock agent and AgentCore runtime in inventory (cloud_workload),
       which the projector classifies provider_native_agent and
       agent_identity_link (177) gives a W7 agent id;
     - every workload a person classified an agent or the rule suggested
       (agent_suggestion pending);
     - every Lambda / ECS / EC2 AI workload and possible AI workload of the
       agent runtime inference (model calls, network traffic, configuration
       hints), and an identity seen calling a model with nothing collected
       running as it (an IAM user, a role used from EKS).
   Rows are de-duplicated by the W7 agent id (DECISION C2-5): the source rows
   of one agent (two iga_workload aliases after a merge) are one row. A row
   with no agent id yet (a suggestion, an AI workload) is keyed by its
   cloud_workload id, or by its identity id when nothing runs as it.

   Each row carries kind, label, account, region, the execution role and its
   access keys, configured and observed models, tools (action groups,
   gateway targets), knowledge bases, guardrail, destinations (DNS lookups
   and flow summaries of model providers and egress hosts), last activity and
   open alert and case counts.

   Every statement runs in one transaction under row-level security for the
   token's workspace (tenancy.InWorkspaceRead): another workspace's agent is
   never read, and its id is 404 on the detail route. */

// The AWS agent list reads the agent runtime's tables (147-149, 160, 161)
// and the W7 agent id (177). It serves once they verify and answers 503
// with the reason until then (no switch, §9); /capabilities carries the
// same state as agent_inventory.
const (
	AgentInventorySchemaHead         = "147, 148, 149, 160, 161, 177"
	GovCodeAgentInventoryUnavailable = "agent_inventory_unavailable"
)

var agentInventoryGate = &agentSchemaGate{head: AgentInventorySchemaHead,
	relations: append(append([]string{}, agentRuntimeSchemaRelations...), "agent", "agent_alias"),
	columns:   [][2]string{{"agent_event_seen", "dispatched_at"}}}

// AgentInventoryStatus is whether the AWS agent list can serve.
func AgentInventoryStatus(db *gorm.DB) (bool, string) { return agentInventoryGate.status(db) }

// AgentInventoryCapabilities is /capabilities' agent_inventory block: the
// schema gate, the providers the list serves, and the oldest discovery
// template that grants the agent configuration reads (older stacks: each
// agent says which read was denied).
func AgentInventoryCapabilities(db *gorm.DB) map[string]any {
	ok, reason := AgentInventoryStatus(db)
	return map[string]any{"available": ok, "reason": nullable(reason), "providers": []string{models.ProviderAWS},
		"config_template_version": awsdiscovery.AgentConfigTemplateVersion}
}

// RequireAgentInventory is nil while the AWS agent list can serve, else the
// 503.
func RequireAgentInventory(db *gorm.DB) error {
	if ok, reason := AgentInventoryStatus(db); !ok {
		return govErr(http.StatusServiceUnavailable, GovCodeAgentInventoryUnavailable,
			"The AWS agent list is not available on this server.", map[string]any{"reason": reason})
	}
	return nil
}

// Values of AWSAgentView.IDKind.
const (
	AWSAgentIDAgent    = "agent"
	AWSAgentIDWorkload = "workload"
	AWSAgentIDIdentity = "identity"
)

// awsAgentKinds are the kind filter's legal values.
var awsAgentKinds = map[string]bool{
	models.WorkloadBedrockAgent: true, models.WorkloadBedrockAgentCoreRT: true, models.WorkloadBedrockAgentCoreGW: true,
	models.WorkloadLambdaFunction: true, models.WorkloadECSTaskDefinition: true, models.WorkloadEC2Instance: true,
	models.CloudIdentityIAMRole: true, models.CloudIdentityIAMUser: true,
}

// providerNativeKind: the provider's own API calls it an agent (the
// projector classifies it provider_native_agent on insert).
func providerNativeKind(kind string) bool {
	return kind == models.WorkloadBedrockAgent || kind == models.WorkloadBedrockAgentCoreRT
}

// Bounds of one row.
const (
	awsAgentMaxDestinations = 25
)

// AWSAgentView is one row of the AWS agent list.
type AWSAgentView struct {
	// ID is the W7 agent id when the row is linked to one, else the
	// cloud_workload id, else the identity id (IDKind says which).
	ID         uuid.UUID  `json:"id"`
	IDKind     string     `json:"id_kind"`
	AgentID    *uuid.UUID `json:"agent_id"`
	AgentState string     `json:"agent_state"`
	Provider   string     `json:"provider"`
	// Kind is the runtime kind (bedrock_agent, bedrock_agentcore_runtime,
	// lambda_function, ecs_task_definition, ec2_instance), or the identity
	// kind (iam_role, iam_user) when nothing collected runs as it.
	Kind  string `json:"kind"`
	Label string `json:"label"`
	// LabelAssessment is why the identity's AI label is what it is
	// (confidence, reasons, the analyst's override); nil when the row has no
	// AI evidence.
	LabelAssessment *AILabelAssessment `json:"label_assessment,omitempty"`
	Name            string             `json:"name"`
	NativeID        string             `json:"native_id"`
	Status          string             `json:"status"`
	ConnectorID     uuid.UUID          `json:"connector_id"`
	Account         string             `json:"account"`
	Region          string             `json:"region"`

	ExecutionRole *AWSAgentIdentityRef `json:"execution_role"`
	Keys          []AWSAgentKey        `json:"keys"`
	Models        AWSAgentModels       `json:"models"`
	Tools         []AWSAgentTool       `json:"tools"`
	// KnowledgeBases are a Bedrock agent's knowledge bases.
	KnowledgeBases []models.AWSAgentKnowledgeBase `json:"knowledge_bases"`
	Guardrail      *AWSAgentGuardrail             `json:"guardrail"`
	Destinations   []AWSAgentDestination          `json:"destinations"`

	LastActivityAt *time.Time `json:"last_activity_at"`
	HasActivity    bool       `json:"has_activity"`
	// ActivityAttribution: "identity" when the role is this row's alone,
	// "shared_identity" when other workloads or principals use it too (its
	// activity and model calls are the role's, not provably this row's).
	ActivityAttribution string `json:"activity_attribution"`
	OpenAlerts          int    `json:"open_alerts"`
	OpenCases           int    `json:"open_cases"`
	OpenFindings        int    `json:"open_findings"`
	SharedRole          bool   `json:"shared_role"`

	Suggestion *AISuggestionRef `json:"suggestion"`
	// Workloads are the inventory rows this agent is (one, or several after
	// a merge of agents).
	Workloads  []AIWorkloadRef    `json:"workloads"`
	Collection AWSAgentCollection `json:"collection"`

	// Config is the full configuration: the detail route only.
	Config *AWSAgentConfig `json:"config,omitempty"`
	// Attribution is who made the calls and who may have been behind them: the
	// detail route only.
	Attribution *AWSAgentAttribution `json:"attribution,omitempty"`

	// unexported: what the rows are built and merged from.
	identityID *uuid.UUID
	alerts     map[uuid.UUID]bool
	cases      map[uuid.UUID]bool
	graphIDs   []uuid.UUID
	cwIDs      []uuid.UUID
	rank       int
	// observedBy and findingsBy are Models.Observed and OpenFindings per
	// identity: both belong to the identity, so rows of one agent that run as
	// the same role carry the same ones, and a merge must not add them twice.
	observedBy map[uuid.UUID]map[string]int
	findingsBy map[uuid.UUID]int
}

// AWSAgentIdentityRef is the identity an agent runs as.
type AWSAgentIdentityRef struct {
	// ID is the cloud_identity id; nil when the role the workload names was
	// not found in inventory (Resolved false, ARN as the workload names it).
	ID         *uuid.UUID `json:"id"`
	ARN        string     `json:"arn"`
	Name       string     `json:"name"`
	Kind       string     `json:"kind"`
	LastUsedAt *time.Time `json:"last_used_at"`
	Resolved   bool       `json:"resolved"`
}

// AWSAgentKey is one access key of the identity an agent runs as. The key id
// only: a secret access key is never read.
type AWSAgentKey struct {
	ID         uuid.UUID  `json:"id"`
	KeyID      string     `json:"key_id"`
	Status     string     `json:"status"`
	CreatedAt  *time.Time `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
}

// AWSAgentModels are the models an agent is configured with and the ones its
// identity was seen calling.
type AWSAgentModels struct {
	Configured []string       `json:"configured"`
	Observed   map[string]int `json:"observed"`
	// ProvidersContacted are model providers its traffic reached (DNS lookups
	// and flow summaries: openai, anthropic, ...).
	ProvidersContacted []string `json:"providers_contacted"`
}

// AWSAgentTool is one tool the agent can call.
type AWSAgentTool struct {
	// Kind: action_group (Bedrock), builtin (a Bedrock built-in action group
	// signature) or gateway_target (AgentCore).
	Kind  string `json:"kind"`
	ID    string `json:"id"`
	Name  string `json:"name"`
	State string `json:"state"`
	// Type is a gateway target's type (LAMBDA, MCP_SERVER, OPEN_API_SCHEMA,
	// ...) or an action group's executor (lambda, return_control) or
	// built-in signature.
	Type          string   `json:"type"`
	LambdaARN     string   `json:"lambda_arn"`
	FunctionNames []string `json:"function_names"`
	SchemaSource  string   `json:"schema_source"`
	// Gateway names the gateway a target belongs to.
	Gateway *AWSAgentGatewayRef `json:"gateway"`
}

// AWSAgentGatewayRef is an AgentCore gateway.
type AWSAgentGatewayRef struct {
	CloudWorkloadID uuid.UUID `json:"cloud_workload_id"`
	GatewayID       string    `json:"gateway_id"`
	Name            string    `json:"name"`
	NativeID        string    `json:"native_id"`
	Status          string    `json:"status"`
}

// AWSAgentGuardrail is a Bedrock agent's guardrail.
type AWSAgentGuardrail struct {
	ID      string `json:"id"`
	Version string `json:"version"`
}

// AWSAgentDestination is one host the agent's network traffic reached.
type AWSAgentDestination struct {
	Host string `json:"host"`
	// Provider is the model provider the host belongs to, "" for an egress
	// host.
	Provider string `json:"provider"`
	// Source: dns (Route 53 Resolver query logs) or flow (VPC flow logs).
	Source     string    `json:"source"`
	Count      int64     `json:"count"` // lookups (dns) or bytes out (flow)
	LastSeenAt time.Time `json:"last_seen_at"`
}

// AWSAgentCollection is what the collector could and could not read.
type AWSAgentCollection struct {
	// ConfigCollected: the agent's configuration (Bedrock action groups and
	// knowledge bases; AgentCore runtime settings) was read by a collector
	// that reads it. False: tools and knowledge bases are unknown, never
	// "none".
	ConfigCollected          bool     `json:"config_collected"`
	DetailIncomplete         bool     `json:"detail_incomplete"`
	ToolsIncomplete          bool     `json:"tools_incomplete"`
	KnowledgeBasesIncomplete bool     `json:"knowledge_bases_incomplete"`
	Errors                   []string `json:"errors"`
}

// AWSAgentConfig is one agent's full configuration (the detail route).
type AWSAgentConfig struct {
	FoundationModel       string `json:"foundation_model"`
	ArtifactVersion       string `json:"artifact_version"`
	IdleSessionTTLSeconds int32  `json:"idle_session_ttl_seconds"`
	OrchestrationType     string `json:"orchestration_type"`
	Collaboration         string `json:"collaboration"`
	// AgentCore runtimes.
	NetworkMode         string               `json:"network_mode"`
	Protocol            string               `json:"protocol"`
	InboundAuth         string               `json:"inbound_auth"`
	WorkloadIdentityARN string               `json:"workload_identity_arn"`
	Gateways            []AWSAgentGatewayRef `json:"gateways"`
	// GatewaysUnresolved are gateway ids the runtime names that no collected
	// gateway of its account carries.
	GatewaysUnresolved []string `json:"gateways_unresolved"`
	// ActionGroups are a Bedrock agent's action groups as collected.
	ActionGroups []models.AWSAgentActionGroup `json:"action_groups"`
	// EnvVarNames are a Lambda's environment variable NAMES (never values).
	EnvVarNames []string `json:"env_var_names"`
	// ConfigHints and NetworkTraffic are the open findings the AI workload
	// label rests on.
	ConfigHints    []AIFindingRef `json:"config_hints"`
	NetworkTraffic []AIFindingRef `json:"network_traffic"`
	// Usage is the identity's model-call evidence.
	Usage *AWSAgentUsage `json:"usage"`
}

// AWSAgentUsage is the model-call evidence of the identity an agent runs as.
type AWSAgentUsage struct {
	// Calls are the successful ones and Errors every failed one AWS did not
	// refuse for authorization (throttles included), as they always were.
	// AWSAgentOutcomes says the same as separate facts.
	Calls  int `json:"calls"`
	Errors int `json:"errors"`
	AWSAgentOutcomes
	// Window is the same evidence over the last AgentRuntimeWindowDays days.
	Window        *AWSAgentUsageWindow `json:"window"`
	Tokens        int64                `json:"tokens"`
	Endpoints     map[string]int       `json:"endpoints"`
	OtherServices map[string]int       `json:"other_services"`
	FirstCallAt   *time.Time           `json:"first_call_at"`
	LastCallAt    *time.Time           `json:"last_call_at"`
	Coverage      AICoverage           `json:"coverage"`
	Live          AILiveEvidence       `json:"live"`
}

// AWSAgentFilter is the AWS view's parameters.
type AWSAgentFilter struct {
	Label       string
	Kind        string
	Account     string
	Region      string
	ConnectorID *uuid.UUID
	IdentityID  *uuid.UUID
	// HasActivity: nil any, true only rows with a last activity, false only
	// rows without.
	HasActivity *bool
	Cursor      string // the last row id of the previous page
	Limit       int
}

var awsAccountPattern = regexp.MustCompile(`^\d{12}$`)

// validate checks the filter's values (400 naming the parameter).
func (f AWSAgentFilter) validate() error {
	if f.Label != "" && !AIWorkloadLabels[f.Label] {
		return GovBadParam("label", "label must be agent, suggested_agent, ai_workload or possible_ai_workload.")
	}
	if f.Kind != "" && !awsAgentKinds[f.Kind] {
		return GovBadParam("kind", "kind must be bedrock_agent, bedrock_agentcore_runtime, bedrock_agentcore_gateway, lambda_function, ecs_task_definition, ec2_instance, iam_role or iam_user.")
	}
	if f.Account != "" && !awsAccountPattern.MatchString(f.Account) {
		return GovBadParam("account", "account must be a 12-digit AWS account id.")
	}
	if f.Cursor != "" {
		if _, err := uuid.Parse(f.Cursor); err != nil {
			return GovBadParam("cursor", "cursor is not one this endpoint returned.")
		}
	}
	return nil
}

func (f AWSAgentFilter) match(v *AWSAgentView) bool {
	switch {
	case f.Label != "" && v.Label != f.Label,
		f.Kind != "" && v.Kind != f.Kind,
		f.Account != "" && v.Account != f.Account,
		f.Region != "" && v.Region != f.Region,
		f.ConnectorID != nil && v.ConnectorID != *f.ConnectorID,
		f.HasActivity != nil && v.HasActivity != *f.HasActivity:
		return false
	case f.IdentityID != nil:
		return v.identityID != nil && *v.identityID == *f.IdentityID
	}
	return true
}

// ListAWSAgents is GET /agent-identities?provider=aws: the workspace's AWS
// agents, by id, with a cursor to the next page.
func (s *AgentIdentityService) ListAWSAgents(ctx context.Context, ws uuid.UUID, f AWSAgentFilter) ([]*AWSAgentView, *string, error) {
	// TENANT-EXEMPT: the 147-149/160/161/177 schema check reads the Postgres catalog only.
	if err := RequireAgentInventory(s.db); err != nil {
		return nil, nil, err
	}
	if err := f.validate(); err != nil {
		return nil, nil, err
	}
	limit := f.Limit
	if limit <= 0 {
		limit = DefaultAgentRuntimePage
	}
	all, err := s.awsAgents(ctx, ws)
	if err != nil {
		return nil, nil, err
	}
	out := []*AWSAgentView{}
	var next *string
	for _, v := range all {
		if f.Cursor != "" && v.ID.String() <= f.Cursor {
			continue
		}
		if !f.match(v) {
			continue
		}
		if len(out) == limit {
			c := out[len(out)-1].ID.String()
			next = &c
			break
		}
		v.Config = nil
		out = append(out, v)
	}
	return out, next, nil
}

// GetAWSAgent is GET /agent-identities/:id?provider=aws: one AWS agent with
// its full configuration. id is the row's id or any id it stands for (its
// agent, its cloud_workload or iga_workload rows, or, for an identity-only
// row, its identity). Not found in this workspace is 404.
func (s *AgentIdentityService) GetAWSAgent(ctx context.Context, ws, id uuid.UUID) (*AWSAgentView, error) {
	// TENANT-EXEMPT: the 147-149/160/161/177 schema check reads the Postgres catalog only.
	if err := RequireAgentInventory(s.db); err != nil {
		return nil, err
	}
	all, err := s.awsAgents(ctx, ws)
	if err != nil {
		return nil, err
	}
	if v := findAWSAgent(all, id); v != nil {
		return v, s.withAttribution(ctx, ws, v)
	}
	return nil, GovNotFound()
}

// awsAgentForAgent is the AWS view of a W7 agent, nil when it has none (not
// an AWS agent, or not in inventory). For GET /agent-identities/:id.
func (s *AgentIdentityService) awsAgentForAgent(ctx context.Context, ws, id uuid.UUID) (*AWSAgentView, error) {
	// TENANT-EXEMPT: the 147-149/160/161/177 schema check reads the Postgres catalog only.
	if ok, _ := AgentInventoryStatus(s.db); !ok {
		return nil, nil // the W7 detail stands without it
	}
	var n int64
	err := s.readWS(ctx, ws, func(tx *gorm.DB) error {
		// The graph workloads through IGA's own model: the AWS agent view is
		// SecOps code and names no IGA table in SQL
		// (scripts/ci-iga-isolation-check.sh).
		awsWorkloads := tx.Model(&models.IGAWorkload{}).Select("id::text").
			Where("workspace_id = ? AND provider = ?", ws, models.ProviderAWS)
		return tx.Raw(`SELECT count(*) FROM agent_alias a
		                WHERE a.workspace_id = ? AND a.agent_id = ? AND a.source_table = 'iga_workload' AND a.source_id IN (?)`,
			ws, id, awsWorkloads).Scan(&n).Error
	})
	if err != nil || n == 0 {
		return nil, err
	}
	all, err := s.awsAgents(ctx, ws)
	if err != nil {
		return nil, err
	}
	for _, v := range all {
		if v.AgentID != nil && *v.AgentID == id {
			return v, s.withAttribution(ctx, ws, v)
		}
	}
	return nil, nil
}

func findAWSAgent(all []*AWSAgentView, id uuid.UUID) *AWSAgentView {
	for _, v := range all {
		if v.ID == id || (v.AgentID != nil && *v.AgentID == id) {
			return v
		}
	}
	for _, v := range all {
		for _, w := range v.cwIDs {
			if w == id {
				return v
			}
		}
		for _, g := range v.graphIDs {
			if g == id {
				return v
			}
		}
	}
	return nil
}

// awsAgents builds every AWS agent row of the workspace, sorted by id, with
// its configuration (callers drop it for the list).
func (s *AgentIdentityService) awsAgents(ctx context.Context, ws uuid.UUID) ([]*AWSAgentView, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var out []*AWSAgentView
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		var err error
		out, err = buildAWSAgents(tx, ws, time.Now().UTC())
		return err
	})
	return out, err
}

/* ------------------------------ the inventory ------------------------------ */

type awsInvIdentity struct {
	ID          uuid.UUID
	ConnectorID uuid.UUID
	Kind        string
	NativeID    string
	Name        string
	LastUsedAt  *time.Time
}

type awsInvGateway struct {
	ID          uuid.UUID
	ConnectorID uuid.UUID
	NativeID    string
	Name        string
	Region      string
	Attrs       json.RawMessage
}

func (g *awsInvGateway) gatewayID() string {
	id := g.NativeID
	if i := strings.LastIndex(id, ":gateway/"); i >= 0 {
		id = id[i+len(":gateway/"):]
	}
	return strings.ToLower(id)
}

type awsInvDest struct {
	WorkloadID uuid.UUID
	Host       string
	Provider   string
	Source     string
	N          int64
	LastSeen   time.Time
}

type awsInvAlert struct {
	ID          uuid.UUID
	IdentityID  uuid.UUID
	WorkloadIDs json.RawMessage
	workloads   []uuid.UUID
}

// awsInventory is what one build reads.
type awsInventory struct {
	st         *agentRuntimeState
	ais        []*AIWorkload
	workloads  []*arWorkload
	gateways   []*awsInvGateway
	identities map[uuid.UUID]*awsInvIdentity
	keys       map[uuid.UUID][]AWSAgentKey
	lastUsed   map[uuid.UUID]time.Time // max cloud_usage.last_used_at per identity
	agentOf    map[uuid.UUID]uuid.UUID // graph workload id -> agent id
	agentState map[uuid.UUID]string
	sugg       map[uuid.UUID]*arSuggestion // by graph workload id
	dests      map[uuid.UUID][]awsInvDest  // by cloud workload id
	alerts     []awsInvAlert
	caseOf     map[uuid.UUID][]uuid.UUID // alert id -> open case ids
	callCases  map[uuid.UUID][]uuid.UUID // identity id -> open cases a person opened on its calls
	wlCount    map[uuid.UUID]int         // collected workloads per identity
}

func regclassExists(tx *gorm.DB, name string) (bool, error) {
	var ok bool
	err := tx.Raw(`SELECT to_regclass(?) IS NOT NULL`, "public."+name).Scan(&ok).Error
	return ok, err
}

// sourceKeyNativeIDs are the cloud_workload native ids an iga_workload source
// key (igagraph.WorkloadKey: provider, Sep, the workload ARN) can stand for:
// the ARN, and an EC2 instance's bare id.
func sourceKeyNativeIDs(key string) []string {
	prefix := models.ProviderAWS + igagraph.Sep
	if !strings.HasPrefix(key, prefix) {
		return nil
	}
	arn := strings.TrimPrefix(key, prefix)
	if arn == "" || strings.Contains(arn, igagraph.Sep) {
		return nil
	}
	out := []string{arn}
	if i := strings.Index(arn, ":instance/"); i >= 0 && strings.Contains(arn, ":ec2:") {
		out = append(out, arn[i+len(":instance/"):])
	}
	return out
}

func loadAWSInventory(tx *gorm.DB, ws uuid.UUID, now time.Time) (*awsInventory, error) {
	inv := &awsInventory{identities: map[uuid.UUID]*awsInvIdentity{}, keys: map[uuid.UUID][]AWSAgentKey{},
		lastUsed: map[uuid.UUID]time.Time{}, agentOf: map[uuid.UUID]uuid.UUID{}, agentState: map[uuid.UUID]string{},
		sugg: map[uuid.UUID]*arSuggestion{}, dests: map[uuid.UUID][]awsInvDest{}, caseOf: map[uuid.UUID][]uuid.UUID{},
		callCases: map[uuid.UUID][]uuid.UUID{},
		wlCount:   map[uuid.UUID]int{}}
	st, err := loadAgentRuntimeState(tx, ws, nil, nil)
	if err != nil {
		return nil, err
	}
	st.now = now
	inv.st = st
	if len(st.connectors) == 0 {
		return inv, nil
	}
	inv.ais = st.aiWorkloads()
	connIDs := make([]uuid.UUID, 0, len(st.connectors))
	for id := range st.connectors {
		connIDs = append(connIDs, id)
	}

	// The graph rows a person or the rule calls an agent (or a suggested
	// one), and the native ids they stand for.
	var graphRows []struct {
		ID        uuid.UUID
		SourceKey string
	}
	// Through IGA's own model: the AWS agent view is SecOps code and names no
	// IGA table in SQL (scripts/ci-iga-isolation-check.sh).
	if err := tx.Model(&models.IGAWorkload{}).Select("id, source_key").
		Where(`workspace_id = ? AND provider = ? AND lifecycle = ?
		       AND (classification IN (?, ?)
		         OR id IN (SELECT workload_id FROM agent_suggestion WHERE workspace_id = ? AND state = ?))`,
			ws, models.ProviderAWS, models.IGALifecycleActive, models.ClassificationProviderAgent, models.ClassificationClassified,
			ws, SuggestionPending).Scan(&graphRows).Error; err != nil {
		return nil, fmt.Errorf("read agent workloads: %w", err)
	}
	natives := []string{}
	for _, g := range graphRows {
		natives = append(natives, sourceKeyNativeIDs(g.SourceKey)...)
	}
	aiWorkloadIDs := []uuid.UUID{}
	for _, ai := range inv.ais {
		for _, w := range ai.wls {
			aiWorkloadIDs = append(aiWorkloadIDs, w.ID)
		}
	}
	q := tx.Table("cloud_workload").
		Select("id, connector_id, identity_id, runtime_kind, native_id, name, region, attrs").
		Where("workspace_id = ? AND connector_id IN ?", ws, connIDs)
	cond := tx.Where("runtime_kind IN ?", []string{models.WorkloadBedrockAgent, models.WorkloadBedrockAgentCoreRT})
	if len(natives) > 0 {
		cond = cond.Or("native_id IN ?", natives)
	}
	if len(aiWorkloadIDs) > 0 {
		cond = cond.Or("id IN ?", aiWorkloadIDs)
	}
	var wls []*arWorkload
	if err := q.Where(cond).Order("id").Scan(&wls).Error; err != nil {
		return nil, fmt.Errorf("read agent workloads: %w", err)
	}
	if err := attachGraph(tx, ws, st.connectors, wls); err != nil {
		return nil, err
	}
	// A native id found by the source keys but whose graph row is not an
	// agent or suggestion (another connector's row of the same ARN) is
	// dropped below by agentish.
	inv.workloads = wls

	var gws []*awsInvGateway
	if err := tx.Table("cloud_workload").Select("id, connector_id, native_id, name, region, attrs").
		Where("workspace_id = ? AND connector_id IN ? AND runtime_kind = ?", ws, connIDs, models.WorkloadBedrockAgentCoreGW).
		Order("id").Scan(&gws).Error; err != nil {
		return nil, fmt.Errorf("read gateways: %w", err)
	}
	inv.gateways = gws

	// Identities: every one a row runs as, and every AI workload's.
	idSet := map[uuid.UUID]bool{}
	for _, w := range wls {
		if w.IdentityID != nil {
			idSet[*w.IdentityID] = true
		}
	}
	for _, ai := range inv.ais {
		idSet[ai.Identity.ID] = true
	}
	ids := make([]uuid.UUID, 0, len(idSet))
	for id := range idSet {
		ids = append(ids, id)
	}
	if len(ids) > 0 {
		var idents []*awsInvIdentity
		if err := tx.Table("cloud_identity").Select("id, connector_id, kind, native_id, name, last_used_at").
			Where("workspace_id = ? AND id IN ?", ws, ids).Scan(&idents).Error; err != nil {
			return nil, fmt.Errorf("read identities: %w", err)
		}
		for _, i := range idents {
			inv.identities[i.ID] = i
		}
		var keys []struct {
			ID         uuid.UUID
			IdentityID uuid.UUID
			NativeID   string
			Status     string
			CreatedAt  *time.Time
			LastUsedAt *time.Time
		}
		if err := tx.Table("cloud_secret").Select("id, identity_id, native_id, status, created_at, last_used_at").
			Where("workspace_id = ? AND kind = ? AND identity_id IN ?", ws, models.CloudSecretAccessKey, ids).
			Order("native_id").Scan(&keys).Error; err != nil {
			return nil, fmt.Errorf("read access keys: %w", err)
		}
		for _, k := range keys {
			inv.keys[k.IdentityID] = append(inv.keys[k.IdentityID], AWSAgentKey{ID: k.ID, KeyID: k.NativeID,
				Status: k.Status, CreatedAt: k.CreatedAt, LastUsedAt: k.LastUsedAt})
		}
		var used []struct {
			IdentityID uuid.UUID
			Last       *time.Time
		}
		if err := tx.Table("cloud_usage").Select("identity_id, max(last_used_at) AS last").
			Where("workspace_id = ? AND identity_id IN ?", ws, ids).Group("identity_id").Scan(&used).Error; err != nil {
			return nil, fmt.Errorf("read last use: %w", err)
		}
		for _, u := range used {
			if u.Last != nil {
				inv.lastUsed[u.IdentityID] = *u.Last
			}
		}
		var counts []struct {
			IdentityID uuid.UUID
			N          int
		}
		if err := tx.Table("cloud_workload").Select("identity_id, count(*) AS n").
			Where("workspace_id = ? AND identity_id IN ?", ws, ids).Group("identity_id").Scan(&counts).Error; err != nil {
			return nil, fmt.Errorf("count workloads: %w", err)
		}
		for _, c := range counts {
			inv.wlCount[c.IdentityID] = c.N
		}
	}

	// The W7 agent of each graph row, and suggestions.
	var graphIDs []string
	var graphUUIDs []uuid.UUID
	for _, w := range wls {
		if w.GraphID != nil {
			graphIDs = append(graphIDs, w.GraphID.String())
			graphUUIDs = append(graphUUIDs, *w.GraphID)
		}
	}
	if len(graphIDs) > 0 {
		if ok, err := regclassExists(tx, "agent_alias"); err != nil {
			return nil, err
		} else if ok {
			var aliases []struct {
				SourceID string
				AgentID  uuid.UUID
				State    string
			}
			if err := tx.Raw(`SELECT x.source_id, x.agent_id, a.state FROM agent_alias x
			                  JOIN agent a ON a.workspace_id = x.workspace_id AND a.id = x.agent_id
			                  WHERE x.workspace_id = ? AND x.source_table = 'iga_workload' AND x.source_id IN ?`,
				ws, graphIDs).Scan(&aliases).Error; err != nil {
				return nil, fmt.Errorf("read agent aliases: %w", err)
			}
			for _, a := range aliases {
				if gid, err := uuid.Parse(a.SourceID); err == nil {
					inv.agentOf[gid] = a.AgentID
					inv.agentState[a.AgentID] = a.State
				}
			}
		}
		var sugg []*arSuggestion
		if err := tx.Table("agent_suggestion").Select("id, workload_id, state, reason").
			Where("workspace_id = ? AND workload_id IN ?", ws, graphUUIDs).Scan(&sugg).Error; err != nil {
			return nil, fmt.Errorf("read suggestions: %w", err)
		}
		for _, s := range sugg {
			inv.sugg[s.WorkloadID] = s
		}
	}

	if err := inv.loadDestinations(tx, ws, now); err != nil {
		return nil, err
	}
	if err := inv.loadAlerts(tx, ws, ids); err != nil {
		return nil, err
	}
	return inv, nil
}

// loadDestinations reads the DNS lookups and flow summaries (242) attributed
// to the rows' workloads, within the rows' retention.
func (inv *awsInventory) loadDestinations(tx *gorm.DB, ws uuid.UUID, now time.Time) error {
	var cw []uuid.UUID
	for _, w := range inv.workloads {
		cw = append(cw, w.ID)
	}
	if len(cw) == 0 {
		return nil
	}
	since := now.Add(-joinRowRetention)
	if ok, err := regclassExists(tx, "agent_dns_lookup"); err != nil {
		return err
	} else if ok {
		var rows []awsInvDest
		if err := tx.Raw(`SELECT holder_workload_id AS workload_id, query_name AS host, provider, 'dns' AS source,
		                         sum(queries)::bigint AS n, max(observed_at) AS last_seen
		                    FROM agent_dns_lookup
		                   WHERE workspace_id = ? AND holder_workload_id IN ? AND observed_at >= ?
		                   GROUP BY holder_workload_id, query_name, provider`, ws, cw, since).Scan(&rows).Error; err != nil {
			return fmt.Errorf("read dns lookups: %w", err)
		}
		for _, r := range rows {
			inv.dests[r.WorkloadID] = append(inv.dests[r.WorkloadID], r)
		}
	}
	if ok, err := regclassExists(tx, "agent_flow_summary"); err != nil {
		return err
	} else if ok {
		var rows []awsInvDest
		if err := tx.Raw(`SELECT holder_workload_id AS workload_id, COALESCE(NULLIF(dst_host, ''), dst_ip) AS host, provider,
		                         'flow' AS source, sum(bytes_out)::bigint AS n, max(minute) AS last_seen
		                    FROM agent_flow_summary
		                   WHERE workspace_id = ? AND holder_workload_id IN ? AND minute >= ?
		                   GROUP BY holder_workload_id, COALESCE(NULLIF(dst_host, ''), dst_ip), provider`, ws, cw, since).Scan(&rows).Error; err != nil {
			return fmt.Errorf("read flow summaries: %w", err)
		}
		for _, r := range rows {
			inv.dests[r.WorkloadID] = append(inv.dests[r.WorkloadID], r)
		}
	}
	return nil
}

// loadAlerts reads the unresolved alerts on the rows' identities (150) and
// the open cases they are in (186).
func (inv *awsInventory) loadAlerts(tx *gorm.DB, ws uuid.UUID, ids []uuid.UUID) error {
	if len(ids) == 0 {
		return nil
	}
	if ok, err := regclassExists(tx, "agent_alert"); err != nil || !ok {
		return err
	}
	if err := tx.Raw(`SELECT id, identity_id, workload_ids FROM agent_alert
	                  WHERE workspace_id = ? AND identity_id IN ? AND state <> 'resolved' AND NOT historical`, ws, ids).Scan(&inv.alerts).Error; err != nil {
		return fmt.Errorf("read alerts: %w", err)
	}
	alertIDs := make([]uuid.UUID, 0, len(inv.alerts))
	for i := range inv.alerts {
		_ = json.Unmarshal(inv.alerts[i].WorkloadIDs, &inv.alerts[i].workloads)
		alertIDs = append(alertIDs, inv.alerts[i].ID)
	}
	if ok, err := regclassExists(tx, "agent_case_alert"); err != nil || !ok {
		return err
	}
	var called []struct {
		IdentityID uuid.UUID
		CaseID     uuid.UUID
	}
	if err := tx.Raw(`SELECT DISTINCT ci.id AS identity_id, p.case_id FROM `+agentCasePinCallerSQL+`
	                    JOIN agent_case c ON c.workspace_id = p.workspace_id AND c.id = p.case_id AND c.state = 'open'
	                   WHERE p.workspace_id = ? AND ci.id IN ?`, ws, ids).Scan(&called).Error; err != nil {
		return fmt.Errorf("read cases opened from calls: %w", err)
	}
	for _, l := range called {
		inv.callCases[l.IdentityID] = append(inv.callCases[l.IdentityID], l.CaseID)
	}
	if len(alertIDs) == 0 {
		return nil
	}
	var links []struct {
		AlertID uuid.UUID
		CaseID  uuid.UUID
	}
	if err := tx.Raw(`SELECT l.alert_id, l.case_id FROM agent_case_alert l
	                  JOIN agent_case c ON c.workspace_id = l.workspace_id AND c.id = l.case_id
	                  WHERE l.workspace_id = ? AND l.alert_id IN ? AND c.state = 'open'`, ws, alertIDs).Scan(&links).Error; err != nil {
		return fmt.Errorf("read cases: %w", err)
	}
	for _, l := range links {
		inv.caseOf[l.AlertID] = append(inv.caseOf[l.AlertID], l.CaseID)
	}
	return nil
}

/* -------------------------------- the rows --------------------------------- */

// agentish: a workload the list carries on its own, activity or not: the
// provider calls it an agent, a person classified it, or the rule suggested
// it.
func (inv *awsInventory) agentish(w *arWorkload) bool {
	if providerNativeKind(w.RuntimeKind) || w.isAgent() {
		return true
	}
	if w.GraphID != nil {
		if s := inv.sugg[*w.GraphID]; s != nil && s.State == SuggestionPending {
			return true
		}
	}
	return false
}

func buildAWSAgents(tx *gorm.DB, ws uuid.UUID, now time.Time) ([]*AWSAgentView, error) {
	inv, err := loadAWSInventory(tx, ws, now)
	if err != nil {
		return nil, err
	}
	return inv.rows(), nil
}

// rows builds, merges by agent id and sorts the rows.
func (inv *awsInventory) rows() []*AWSAgentView {
	var rows []*AWSAgentView
	covered := map[uuid.UUID]bool{} // cloud workload ids with a row
	for _, ai := range inv.ais {
		if len(ai.wls) == 0 {
			rows = append(rows, inv.identityRow(ai))
			continue
		}
		for _, w := range ai.wls {
			if covered[w.ID] {
				continue
			}
			covered[w.ID] = true
			rows = append(rows, inv.workloadRow(w, ai))
		}
	}
	for _, w := range inv.workloads {
		if covered[w.ID] || !inv.agentish(w) {
			continue
		}
		covered[w.ID] = true
		rows = append(rows, inv.workloadRow(w, nil))
	}
	rows = mergeByAgent(rows)
	sort.Slice(rows, func(i, j int) bool { return rows[i].ID.String() < rows[j].ID.String() })
	return rows
}

// mergeByAgent folds rows of one W7 agent into one (DECISION C2-5): the
// strongest-ranked row leads; tools, models, workloads, destinations,
// alerts and cases are the union; last activity the latest.
func mergeByAgent(rows []*AWSAgentView) []*AWSAgentView {
	byAgent := map[uuid.UUID]*AWSAgentView{}
	var out []*AWSAgentView
	for _, r := range rows {
		if r.AgentID == nil {
			out = append(out, r)
			continue
		}
		lead := byAgent[*r.AgentID]
		if lead == nil {
			byAgent[*r.AgentID] = r
			out = append(out, r)
			continue
		}
		if r.rank > lead.rank || (r.rank == lead.rank && len(r.cwIDs) > 0 && len(lead.cwIDs) > 0 &&
			r.cwIDs[0].String() < lead.cwIDs[0].String()) {
			// The stronger row leads; keep the merged list's slot.
			*lead, *r = *r, *lead
		}
		lead.absorb(r)
	}
	for _, r := range out {
		r.OpenAlerts, r.OpenCases = len(r.alerts), len(r.cases)
	}
	return out
}

func (v *AWSAgentView) absorb(o *AWSAgentView) {
	v.Workloads = append(v.Workloads, o.Workloads...)
	v.cwIDs = append(v.cwIDs, o.cwIDs...)
	v.graphIDs = append(v.graphIDs, o.graphIDs...)
	v.Tools = append(v.Tools, o.Tools...)
	v.KnowledgeBases = append(v.KnowledgeBases, o.KnowledgeBases...)
	v.Destinations = append(v.Destinations, o.Destinations...)
	for _, m := range o.Models.Configured {
		v.Models.Configured = arAppendUnique(v.Models.Configured, m)
	}
	for _, p := range o.Models.ProvidersContacted {
		v.Models.ProvidersContacted = arAppendUnique(v.Models.ProvidersContacted, p)
	}
	for id := range o.alerts {
		v.alerts[id] = true
	}
	for id := range o.cases {
		v.cases[id] = true
	}
	if o.LastActivityAt != nil && (v.LastActivityAt == nil || o.LastActivityAt.After(*v.LastActivityAt)) {
		v.LastActivityAt = o.LastActivityAt
	}
	v.HasActivity = v.LastActivityAt != nil
	v.absorbIdentities(o)
	v.Collection.Errors = append(v.Collection.Errors, o.Collection.Errors...)
	v.Collection.ToolsIncomplete = v.Collection.ToolsIncomplete || o.Collection.ToolsIncomplete
	v.Collection.KnowledgeBasesIncomplete = v.Collection.KnowledgeBasesIncomplete || o.Collection.KnowledgeBasesIncomplete
	v.Collection.DetailIncomplete = v.Collection.DetailIncomplete || o.Collection.DetailIncomplete
}

// absorbIdentities adds what o's identities did, each identity once.
func (v *AWSAgentView) absorbIdentities(o *AWSAgentView) {
	add := func(observed map[string]int, findings int) {
		for m, n := range observed {
			v.Models.Observed[m] += n
		}
		v.OpenFindings += findings
	}
	if len(o.observedBy) == 0 {
		add(o.Models.Observed, o.OpenFindings)
		return
	}
	for id, observed := range o.observedBy {
		if _, counted := v.observedBy[id]; counted {
			continue
		}
		add(observed, o.findingsBy[id])
		if v.observedBy == nil {
			v.observedBy, v.findingsBy = map[uuid.UUID]map[string]int{}, map[uuid.UUID]int{}
		}
		v.observedBy[id], v.findingsBy[id] = observed, o.findingsBy[id]
	}
}

// keepByIdentity records what the row counts as its identity's.
func (v *AWSAgentView) keepByIdentity() {
	if v.identityID == nil {
		return
	}
	v.observedBy = map[uuid.UUID]map[string]int{*v.identityID: mergeModelCallCounts(map[string]int{}, v.Models.Observed)}
	v.findingsBy = map[uuid.UUID]int{*v.identityID: v.OpenFindings}
}

func (inv *awsInventory) newRow(kind, name, native string, conn uuid.UUID, region string) *AWSAgentView {
	v := &AWSAgentView{Provider: models.ProviderAWS, Kind: kind, Name: name, NativeID: native, ConnectorID: conn,
		Region: region, Keys: []AWSAgentKey{}, Tools: []AWSAgentTool{}, KnowledgeBases: []models.AWSAgentKnowledgeBase{},
		Destinations: []AWSAgentDestination{}, Workloads: []AIWorkloadRef{},
		Models:     AWSAgentModels{Configured: []string{}, Observed: map[string]int{}, ProvidersContacted: []string{}},
		Collection: AWSAgentCollection{Errors: []string{}},
		alerts:     map[uuid.UUID]bool{}, cases: map[uuid.UUID]bool{}, ActivityAttribution: "identity"}
	if c, ok := inv.st.connectors[conn]; ok {
		v.Account = c.ScopeID
	}
	return v
}

// identityRow is an AI workload with nothing collected running as it.
func (inv *awsInventory) identityRow(ai *AIWorkload) *AWSAgentView {
	v := inv.newRow(ai.Identity.Kind, ai.Identity.Name, ai.Identity.ARN, ai.Identity.ConnectorID, "")
	v.ID, v.IDKind, v.Label = ai.Identity.ID, AWSAgentIDIdentity, ai.Label
	assessment := ai.Assessment
	v.LabelAssessment = &assessment
	id := ai.Identity.ID
	v.identityID = &id
	v.SharedRole = ai.SharedRole
	if ai.SharedRole || ai.others {
		v.ActivityAttribution = "shared_identity"
	}
	inv.withIdentity(v, &id, "")
	inv.withUsage(v, ai)
	v.OpenFindings = ai.OpenFindings
	inv.withAlerts(v, id, nil)
	v.Config = &AWSAgentConfig{ConfigHints: ai.ConfigHints, NetworkTraffic: ai.NetworkTraffic}
	inv.finishConfig(v, ai)
	v.keepByIdentity()
	return v
}

// workloadRow is one collected workload; ai is the AI workload of its
// identity, nil when it has no model-call, network or configuration evidence.
func (inv *awsInventory) workloadRow(w *arWorkload, ai *AIWorkload) *AWSAgentView {
	var attrs models.AWSWorkloadAttrs
	_ = json.Unmarshal(w.Attrs, &attrs)
	v := inv.newRow(w.RuntimeKind, w.Name, w.NativeID, w.ConnectorID, w.Region)
	v.Status = attrs.Status
	v.ID, v.IDKind = w.ID, AWSAgentIDWorkload
	v.cwIDs = []uuid.UUID{w.ID}
	if w.GraphID != nil {
		v.graphIDs = []uuid.UUID{*w.GraphID}
		if aid, ok := inv.agentOf[*w.GraphID]; ok {
			a := aid
			v.ID, v.IDKind, v.AgentID, v.AgentState = a, AWSAgentIDAgent, &a, inv.agentState[a]
		}
		if s := inv.sugg[*w.GraphID]; s != nil {
			v.Suggestion = &AISuggestionRef{ID: s.ID, State: s.State}
		}
	}
	v.Workloads = []AIWorkloadRef{{CloudWorkloadID: w.ID, WorkloadID: w.GraphID, Name: w.Name, RuntimeKind: w.RuntimeKind,
		NativeID: w.NativeID, Region: w.Region, Classification: arClassification(w)}}

	// Label: provider-native or classified is an agent whatever the
	// evidence; then the AI workload's own label (suggested, AI workload,
	// possible); a pending suggestion with no current evidence stays
	// suggested.
	switch {
	case providerNativeKind(w.RuntimeKind) || w.isAgent():
		v.Label = agentruntime.LabelAgent
	case ai != nil:
		v.Label = ai.Label
		assessment := ai.Assessment
		v.LabelAssessment = &assessment
	case v.Suggestion != nil && v.Suggestion.State == SuggestionPending:
		v.Label = agentruntime.LabelSuggestedAgent
	default:
		v.Label = agentruntime.LabelPossibleAIWorkload
	}
	// Which row leads a merged agent: a Bedrock agent, an AgentCore runtime,
	// then a classified workload, then anything else; equal ranks by the
	// lower cloud_workload id, so the lead never depends on read order.
	switch {
	case w.RuntimeKind == models.WorkloadBedrockAgent:
		v.rank = 4
	case w.RuntimeKind == models.WorkloadBedrockAgentCoreRT:
		v.rank = 3
	case w.isAgent():
		v.rank = 2
	default:
		v.rank = 1
	}

	v.identityID = w.IdentityID
	inv.withIdentity(v, w.IdentityID, attrs.UnresolvedRoleARN)
	if w.IdentityID != nil {
		shared := inv.wlCount[*w.IdentityID] > 1
		if ai != nil {
			shared = shared || ai.SharedRole || ai.others
			v.SharedRole = ai.SharedRole
		} else {
			v.SharedRole = inv.wlCount[*w.IdentityID] > 1
		}
		if shared {
			v.ActivityAttribution = "shared_identity"
		}
	}
	if attrs.FoundationModel != "" {
		v.Models.Configured = append(v.Models.Configured, attrs.FoundationModel)
	}
	if attrs.AgentGuardrailID != "" {
		v.Guardrail = &AWSAgentGuardrail{ID: attrs.AgentGuardrailID, Version: attrs.AgentGuardrailVersion}
	}
	v.Collection.DetailIncomplete = attrs.DetailIncomplete
	if attrs.DetailError != "" {
		v.Collection.Errors = append(v.Collection.Errors, attrs.DetailError)
	}
	v.Collection.Errors = append(v.Collection.Errors, attrs.AgentConfigErrors...)

	cfg := &AWSAgentConfig{FoundationModel: attrs.FoundationModel, ArtifactVersion: attrs.ArtifactVersion,
		IdleSessionTTLSeconds: attrs.AgentIdleSessionTTLSeconds, OrchestrationType: attrs.AgentOrchestrationType,
		Collaboration: attrs.AgentCollaboration, NetworkMode: attrs.RuntimeNetworkMode, Protocol: attrs.RuntimeProtocol,
		InboundAuth: attrs.RuntimeInboundAuth, WorkloadIdentityARN: attrs.RuntimeWorkloadIdentityARN,
		Gateways: []AWSAgentGatewayRef{}, GatewaysUnresolved: []string{},
		ActionGroups: append([]models.AWSAgentActionGroup{}, attrs.AgentActionGroups...),
		EnvVarNames:  append([]string{}, attrs.EnvVarNames...), ConfigHints: []AIFindingRef{}, NetworkTraffic: []AIFindingRef{}}
	v.Config = cfg

	switch w.RuntimeKind {
	case models.WorkloadBedrockAgent:
		v.Collection.ConfigCollected = attrs.AgentConfigCollected
		v.Collection.ToolsIncomplete = attrs.AgentActionGroupsIncomplete
		v.Collection.KnowledgeBasesIncomplete = attrs.AgentKnowledgeBasesIncomplete
		for _, g := range attrs.AgentActionGroups {
			v.Tools = append(v.Tools, actionGroupTool(g))
		}
		v.KnowledgeBases = append(v.KnowledgeBases, attrs.AgentKnowledgeBases...)
	case models.WorkloadBedrockAgentCoreRT:
		v.Collection.ConfigCollected = attrs.RuntimeConfigCollected
		inv.withGateways(v, w, attrs.RuntimeGatewayIDs)
	case models.WorkloadBedrockAgentCoreGW:
		// A gateway a person classified an agent: its own targets.
		v.Collection.ConfigCollected = true
		v.Collection.ToolsIncomplete = attrs.TargetsIncomplete
		ref := AWSAgentGatewayRef{CloudWorkloadID: w.ID, Name: w.Name, NativeID: w.NativeID, Status: attrs.Status,
			GatewayID: (&awsInvGateway{NativeID: w.NativeID}).gatewayID()}
		for _, t := range attrs.GatewayTargets {
			v.Tools = append(v.Tools, gatewayTargetTool(t, ref))
		}
	default:
		// Lambda, ECS, EC2: no provider-declared tools; what they call is
		// what DNS and flow logs show (destinations).
		v.Collection.ConfigCollected = true
	}

	inv.withDestinations(v, w.ID)
	if ai != nil {
		inv.withUsage(v, ai)
		v.OpenFindings = ai.OpenFindings
		cfg.ConfigHints, cfg.NetworkTraffic = ai.ConfigHints, ai.NetworkTraffic
	} else if w.IdentityID != nil {
		// No model-call evidence on the identity: its last use still counts.
		if u := inv.st.usage[*w.IdentityID]; u != nil {
			inv.withUsage(v, &AIWorkload{usageR: u})
		}
	}
	if w.IdentityID != nil {
		inv.withAlerts(v, *w.IdentityID, &w.ID)
	}
	inv.finishConfig(v, ai)
	v.keepByIdentity()
	return v
}

// withIdentity sets the execution role, its keys and its last use.
func (inv *awsInventory) withIdentity(v *AWSAgentView, id *uuid.UUID, unresolvedARN string) {
	if id == nil {
		if unresolvedARN != "" {
			v.ExecutionRole = &AWSAgentIdentityRef{ARN: unresolvedARN, Name: arnLastSegment(unresolvedARN),
				Kind: models.CloudIdentityIAMRole}
		}
		return
	}
	ident := inv.identities[*id]
	if ident == nil {
		return
	}
	iid := ident.ID
	v.ExecutionRole = &AWSAgentIdentityRef{ID: &iid, ARN: ident.NativeID, Name: ident.Name, Kind: ident.Kind,
		LastUsedAt: ident.LastUsedAt, Resolved: true}
	if ks := inv.keys[*id]; len(ks) > 0 {
		v.Keys = append(v.Keys, ks...)
	}
	last := ident.LastUsedAt
	if t, ok := inv.lastUsed[*id]; ok && (last == nil || t.After(*last)) {
		tt := t
		last = &tt
	}
	for _, k := range v.Keys {
		if k.LastUsedAt != nil && (last == nil || k.LastUsedAt.After(*last)) {
			last = k.LastUsedAt
		}
	}
	v.identityUsed(last)
}

// identityUsed records a use of the row's own identity: activity, and the
// role's last use when it is later than the scan's reading of it, which is
// hours old between scans (AS-440). DNS and flow traffic is no use of a role.
func (v *AWSAgentView) identityUsed(t *time.Time) {
	v.bumpActivity(t)
	r := v.ExecutionRole
	if r == nil || t == nil || t.IsZero() || (r.LastUsedAt != nil && !t.After(*r.LastUsedAt)) {
		return
	}
	tt := *t
	r.LastUsedAt = &tt
}

func (v *AWSAgentView) bumpActivity(t *time.Time) {
	if t == nil || t.IsZero() {
		return
	}
	if v.LastActivityAt == nil || t.After(*v.LastActivityAt) {
		tt := *t
		v.LastActivityAt = &tt
	}
	v.HasActivity = true
}

// withUsage adds the identity's model-call evidence (observed models, last
// call).
func (inv *awsInventory) withUsage(v *AWSAgentView, ai *AIWorkload) {
	u := ai.usageR
	if u == nil {
		return
	}
	for m, n := range u.usage.Models {
		v.Models.Observed[m] += n
	}
	for m, n := range u.usage.LiveModels {
		if _, seen := u.usage.Models[m]; !seen {
			v.Models.Observed[m] += n
		}
	}
	v.identityUsed(u.usage.LastCallAt)
	v.identityUsed(u.usage.LiveLastCallAt)
}

// withDestinations adds the workload's DNS and flow destinations, newest
// first, and the model providers among them.
func (inv *awsInventory) withDestinations(v *AWSAgentView, cw uuid.UUID) {
	ds := append([]awsInvDest(nil), inv.dests[cw]...)
	sort.Slice(ds, func(i, j int) bool {
		if !ds[i].LastSeen.Equal(ds[j].LastSeen) {
			return ds[i].LastSeen.After(ds[j].LastSeen)
		}
		return ds[i].Source+ds[i].Host < ds[j].Source+ds[j].Host
	})
	for i, d := range ds {
		if d.Provider != "" {
			v.Models.ProvidersContacted = arAppendUnique(v.Models.ProvidersContacted, d.Provider)
		}
		last := d.LastSeen
		v.bumpActivity(&last)
		if i < awsAgentMaxDestinations {
			v.Destinations = append(v.Destinations, AWSAgentDestination{Host: d.Host, Provider: d.Provider,
				Source: d.Source, Count: d.N, LastSeenAt: d.LastSeen})
		}
	}
	sort.Strings(v.Models.ProvidersContacted)
}

// withAlerts adds the unresolved alerts on the identity that name this
// workload (or no workload at all), and their open cases.
func (inv *awsInventory) withAlerts(v *AWSAgentView, identity uuid.UUID, cw *uuid.UUID) {
	for _, a := range inv.alerts {
		if a.IdentityID != identity {
			continue
		}
		if cw != nil && len(a.workloads) > 0 {
			named := false
			for _, w := range a.workloads {
				if w == *cw {
					named = true
					break
				}
			}
			if !named {
				continue
			}
		}
		v.alerts[a.ID] = true
		for _, c := range inv.caseOf[a.ID] {
			v.cases[c] = true
		}
	}
	for _, c := range inv.callCases[identity] {
		v.cases[c] = true
	}
	v.OpenAlerts, v.OpenCases = len(v.alerts), len(v.cases)
}

// withGateways resolves an AgentCore runtime's gateway ids to the collected
// gateways of its connector and region, and their targets become its tools.
func (inv *awsInventory) withGateways(v *AWSAgentView, w *arWorkload, ids []string) {
	for _, id := range ids {
		var gw *awsInvGateway
		for _, g := range inv.gateways {
			if g.ConnectorID == w.ConnectorID && g.Region == w.Region && g.gatewayID() == strings.ToLower(id) {
				gw = g
				break
			}
		}
		if gw == nil {
			v.Config.GatewaysUnresolved = append(v.Config.GatewaysUnresolved, id)
			continue
		}
		var ga models.AWSWorkloadAttrs
		_ = json.Unmarshal(gw.Attrs, &ga)
		ref := AWSAgentGatewayRef{CloudWorkloadID: gw.ID, GatewayID: gw.gatewayID(), Name: gw.Name, NativeID: gw.NativeID,
			Status: ga.Status}
		v.Config.Gateways = append(v.Config.Gateways, ref)
		if ga.TargetsIncomplete {
			v.Collection.ToolsIncomplete = true
		}
		for _, t := range ga.GatewayTargets {
			v.Tools = append(v.Tools, gatewayTargetTool(t, ref))
		}
	}
}

func (inv *awsInventory) finishConfig(v *AWSAgentView, ai *AIWorkload) {
	if ai == nil || ai.usageR == nil || v.Config == nil {
		return
	}
	v.Config.Usage = awsAgentUsage(ai.usageR, inv.st.clock())
}

func actionGroupTool(g models.AWSAgentActionGroup) AWSAgentTool {
	t := AWSAgentTool{Kind: "action_group", ID: g.ID, Name: g.Name, State: g.State, Type: g.Executor,
		LambdaARN: g.ExecutorLambdaARN, FunctionNames: append([]string{}, g.FunctionNames...), SchemaSource: g.SchemaSource}
	if g.ParentSignature != "" {
		t.Kind, t.Type = "builtin", g.ParentSignature
	}
	return t
}

func gatewayTargetTool(tg models.AWSGatewayTarget, gw AWSAgentGatewayRef) AWSAgentTool {
	ref := gw
	return AWSAgentTool{Kind: "gateway_target", ID: tg.TargetID, Name: tg.Name, State: tg.Status, Type: tg.Type,
		FunctionNames: []string{}, Gateway: &ref}
}

func arnLastSegment(arn string) string {
	if i := strings.LastIndexAny(arn, "/:"); i >= 0 {
		return arn[i+1:]
	}
	return arn
}
