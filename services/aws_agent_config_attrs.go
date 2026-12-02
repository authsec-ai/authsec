package services

import (
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/models"
)

// setAgentConfigAttrs copies a managed agent's configuration (SecOps C2,
// awsdiscovery/bedrock_config.go) onto its workload attrs. A Bedrock agent
// whose detail call failed carries none, and the repository keeps the
// previous row's (workloadAttrsMerge's detail_incomplete arm).
func setAgentConfigAttrs(attrs *models.AWSWorkloadAttrs, w awsdiscovery.Workload) {
	if c := w.AgentConfig; c != nil {
		attrs.AgentConfigCollected = c.Collected
		attrs.AgentIdleSessionTTLSeconds = c.IdleSessionTTLSeconds
		attrs.AgentGuardrailID, attrs.AgentGuardrailVersion = c.GuardrailID, c.GuardrailVersion
		attrs.AgentOrchestrationType, attrs.AgentCollaboration = c.OrchestrationType, c.Collaboration
		attrs.AgentActionGroupsIncomplete = c.ActionGroupsIncomplete
		attrs.AgentKnowledgeBasesIncomplete = c.KnowledgeBasesIncomplete
		attrs.AgentConfigErrors = append([]string(nil), c.Errors...)
		for _, g := range c.ActionGroups {
			attrs.AgentActionGroups = append(attrs.AgentActionGroups, models.AWSAgentActionGroup{
				ID: g.ID, Name: g.Name, State: g.State, Executor: g.Executor, ExecutorLambdaARN: g.ExecutorLambdaARN,
				SchemaSource: g.SchemaSource, FunctionNames: nonNilStrings(append([]string(nil), g.FunctionNames...)),
				ParentSignature: g.ParentSignature, DetailError: g.DetailError,
			})
		}
		for _, kb := range c.KnowledgeBases {
			attrs.AgentKnowledgeBases = append(attrs.AgentKnowledgeBases, models.AWSAgentKnowledgeBase{
				ID: kb.ID, AgentState: kb.AgentState, ARN: kb.ARN, Name: kb.Name, Status: kb.Status, Type: kb.Type,
				StorageType: kb.StorageType, RoleARN: kb.RoleARN, DataSourceTypes: nonNilStrings(append([]string(nil), kb.DataSourceTypes...)),
				DataSourceCount: kb.DataSourceCount, DataSourcesTruncated: kb.DataSourcesTruncated,
				DataSourcesError: kb.DataSourcesError, DetailError: kb.DetailError,
			})
		}
	}
	if rc := w.RuntimeConfig; rc != nil {
		attrs.RuntimeConfigCollected = true
		attrs.RuntimeNetworkMode, attrs.RuntimeProtocol = rc.NetworkMode, rc.Protocol
		attrs.RuntimeWorkloadIdentityARN, attrs.RuntimeInboundAuth = rc.WorkloadIdentityARN, rc.InboundAuth
		attrs.RuntimeGatewayIDs = append([]string(nil), rc.GatewayIDs...)
	}
}
