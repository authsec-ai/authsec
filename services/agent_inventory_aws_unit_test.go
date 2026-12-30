package services

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/igagraph"
	"github.com/authsec-ai/authsec/models"
)

func c2Row(rank int, agent *uuid.UUID, kind string) *AWSAgentView {
	inv := &awsInventory{st: &agentRuntimeState{connectors: map[uuid.UUID]arConnector{}}}
	v := inv.newRow(kind, kind, "arn:"+kind, uuid.New(), "us-east-1")
	v.ID, v.AgentID, v.rank = uuid.New(), agent, rank
	if agent != nil {
		v.ID = *agent
	}
	return v
}

// DECISION C2-5: rows of one W7 agent are one row, led by the provider's
// own agent; tools, models, alerts and cases are the union.
func TestC2MergeByAgent(t *testing.T) {
	aid := uuid.New()
	lambda := c2Row(1, &aid, models.WorkloadLambdaFunction)
	lambda.Tools = append(lambda.Tools, AWSAgentTool{Kind: "gateway_target", Name: "t1"})
	lambda.Models.Observed["m1"] = 2
	alertA, caseA := uuid.New(), uuid.New()
	lambda.alerts[alertA], lambda.cases[caseA] = true, AgentCaseTie{Basis: AgentCaseByRole}
	t1 := time.Now().Add(-time.Hour)
	lambda.bumpActivity(&t1)

	bedrock := c2Row(3, &aid, models.WorkloadBedrockAgent)
	bedrock.Models.Configured = []string{"anthropic.claude"}
	bedrock.Models.Observed["m1"] = 1
	bedrock.alerts[alertA] = true
	bedrock.alerts[uuid.New()] = true
	other := c2Row(1, nil, models.WorkloadECSTaskDefinition)

	out := mergeByAgent([]*AWSAgentView{lambda, other, bedrock})
	if len(out) != 2 {
		t.Fatalf("rows: %d", len(out))
	}
	m := out[0]
	if m.Kind != models.WorkloadBedrockAgent || m.ID != aid {
		t.Fatalf("lead: %s %s", m.Kind, m.ID)
	}
	if len(m.Tools) != 1 || m.Models.Observed["m1"] != 3 || strings.Join(m.Models.Configured, ",") != "anthropic.claude" {
		t.Fatalf("union: tools %v models %+v", m.Tools, m.Models)
	}
	if m.OpenAlerts != 2 || m.OpenCases != 1 || !m.HasActivity || m.LastActivityAt == nil {
		t.Fatalf("counts: alerts %d cases %d activity %v", m.OpenAlerts, m.OpenCases, m.LastActivityAt)
	}
	if out[1] != other || other.OpenAlerts != 0 {
		t.Fatalf("an unlinked row was merged")
	}
}

// AS-440: the role's last use is the latest AuthSec knows of, a streamed model
// call included; traffic of the workload is activity, never use of the role.
func TestC2RoleLastUsedIsTheLatestCall(t *testing.T) {
	scan := time.Now().Add(-3 * time.Hour)
	call, dns := scan.Add(2*time.Hour), scan.Add(150*time.Minute)
	v := c2Row(1, nil, models.WorkloadLambdaFunction)
	v.ExecutionRole = &AWSAgentIdentityRef{LastUsedAt: &scan}
	v.identityUsed(&scan)
	v.identityUsed(&call)
	v.identityUsed(nil)
	v.identityUsed(&scan)
	v.bumpActivity(&dns)
	if !v.ExecutionRole.LastUsedAt.Equal(call) || !v.LastActivityAt.Equal(dns) {
		t.Fatalf("role last used %v, want %v; activity %v, want %v", v.ExecutionRole.LastUsedAt, call, v.LastActivityAt, dns)
	}
	bare := c2Row(1, nil, models.WorkloadLambdaFunction)
	bare.identityUsed(&call)
	if bare.ExecutionRole != nil || !bare.LastActivityAt.Equal(call) {
		t.Fatalf("no role: %+v %v", bare.ExecutionRole, bare.LastActivityAt)
	}
}

func TestC2FilterValidateAndMatch(t *testing.T) {
	for _, bad := range []AWSAgentFilter{{Label: "robot"}, {Kind: "gcp_vm"}, {Account: "12"}, {Cursor: "nope"}} {
		if err := bad.validate(); err == nil {
			t.Fatalf("%+v should be refused", bad)
		}
	}
	if err := (AWSAgentFilter{Label: agentruntime.LabelAgent, Kind: models.CloudIdentityIAMUser, Account: "111122223333"}).validate(); err != nil {
		t.Fatalf("valid filter refused: %v", err)
	}
	v := c2Row(1, nil, models.WorkloadLambdaFunction)
	v.Label, v.Account = agentruntime.LabelAIWorkload, "111122223333"
	ident := uuid.New()
	v.identityID = &ident
	yes, no := true, false
	cases := []struct {
		f    AWSAgentFilter
		want bool
	}{
		{AWSAgentFilter{}, true},
		{AWSAgentFilter{Label: agentruntime.LabelAgent}, false},
		{AWSAgentFilter{Kind: models.WorkloadLambdaFunction, Region: "us-east-1"}, true},
		{AWSAgentFilter{Region: "eu-west-1"}, false},
		{AWSAgentFilter{Account: "999988887777"}, false},
		{AWSAgentFilter{HasActivity: &yes}, false},
		{AWSAgentFilter{HasActivity: &no}, true},
		{AWSAgentFilter{IdentityID: &ident}, true},
		{AWSAgentFilter{IdentityID: &v.ID}, false},
		{AWSAgentFilter{ConnectorID: &v.ConnectorID}, true},
	}
	for i, c := range cases {
		if got := c.f.match(v); got != c.want {
			t.Fatalf("case %d: match = %v, want %v", i, got, c.want)
		}
	}
}

// The graph's source key stands for the cloud_workload native id: the ARN,
// and an EC2 instance's bare id.
func TestC2SourceKeyNativeIDs(t *testing.T) {
	lambda := models.CloudWorkload{RuntimeKind: models.WorkloadLambdaFunction, Region: "us-east-1",
		NativeID: "arn:aws:lambda:us-east-1:111122223333:function:f"}
	if got := sourceKeyNativeIDs(igagraph.WorkloadKey(lambda, "", "111122223333")); strings.Join(got, ",") != lambda.NativeID {
		t.Fatalf("lambda: %v", got)
	}
	ec2 := models.CloudWorkload{RuntimeKind: models.WorkloadEC2Instance, Region: "us-east-1", NativeID: "i-0abc"}
	got := sourceKeyNativeIDs(igagraph.WorkloadKey(ec2, "", "111122223333"))
	if len(got) != 2 || got[1] != "i-0abc" || !strings.HasSuffix(got[0], ":instance/i-0abc") {
		t.Fatalf("ec2: %v", got)
	}
	if got := sourceKeyNativeIDs("azure" + igagraph.Sep + "x"); got != nil {
		t.Fatalf("other provider: %v", got)
	}
}

func TestC2ToolsFromConfig(t *testing.T) {
	ag := actionGroupTool(models.AWSAgentActionGroup{ID: "G1", Name: "refunds", Executor: "lambda", ExecutorLambdaARN: "arn:l"})
	if ag.Kind != "action_group" || ag.Type != "lambda" || ag.LambdaARN != "arn:l" || ag.FunctionNames == nil {
		t.Fatalf("action group: %+v", ag)
	}
	bi := actionGroupTool(models.AWSAgentActionGroup{ID: "G2", ParentSignature: "AMAZON.CodeInterpreter"})
	if bi.Kind != "builtin" || bi.Type != "AMAZON.CodeInterpreter" {
		t.Fatalf("builtin: %+v", bi)
	}
	gw := (&awsInvGateway{NativeID: "arn:aws:bedrock-agentcore:us-east-1:1:gateway/My-GW"}).gatewayID()
	if gw != "my-gw" {
		t.Fatalf("gateway id: %s", gw)
	}
}
