package awsdiscovery

import (
	_ "embed"
)

// Agent runtime visibility templates (SPEC-agent-runtime-visibility.md §5.4
// as amended in §10, and §5.6). Static and embedded: what the customer
// deploys is exactly what this build ships, and nothing is rendered into
// them. The services package serves them (services/agent_runtime_templates.go).

// AgentRuntimeTemplateVersion is the version of the model access templates
// below. Must match each YAML's Metadata.AuthSec.TemplateVersion and
// TemplateVersion output, and the audit document's template_version; the
// template test checks all of them.
const AgentRuntimeTemplateVersion = "2026-11-05"

// AgentEventStreamTemplateVersion is the version of the two event stream
// templates (the per-region stack and the StackSet launcher). 2026-11-27
// added the optional GuardDuty rule (ForwardGuardDutyFindings) and the
// StackSet launcher (SecOps C1). A stack created from 2026-11-05 keeps
// working: the new parameter defaults to 'false'. 2026-12-16: the StackSet
// launcher's region planner answers CloudFormation itself (it imported
// cfnresponse on a combined line, which CloudFormation does not inject, so
// every StackSet launch rolled back); the per-region stack is unchanged.
// 2026-12-17 (AS-270): the per-region rule no longer forwards events whose
// userIdentity.invokedBy is apidestinations.events.amazonaws.com --
// EventBridge's own reads of the connection's secret, made on every delivery,
// which fed each delivery back into the stream. The StackSet launcher is
// unchanged but for its version (it deploys the member by version).
// 2026-12-18 (AWS unified onboarding): both templates take
// EnableGuardDutyDetector (one detector, every optional protection plan
// DISABLED; the launcher creates it in its own region only and never passes
// it to the region stacks), forward GuardDuty findings whenever they create
// the detector, and report what they made through the optional
// Custom::AuthSecEventStreamRegistration (CallbackTopicArn, RequestId,
// RootStackId). The launcher is the Monitoring child of the integration
// stack. A stack from 2026-12-17 keeps working: every new parameter has a
// default that changes nothing.
// 2026-12-21 (AS-334): with ForwardAllManagementEvents 'true' the region
// stack's rule no longer forwards EventBridge assuming the stack's own invoke
// role (sts:AssumeRole, invokedBy events.amazonaws.com, requestParameters.
// roleArn exactly !GetAtt AuthSecEventInvokeRole.Arn), one per delivery;
// every other events.amazonaws.com call is forwarded as before. The StackSet
// launcher is unchanged but for its version (it deploys the member by
// version).
// 2026-12-24 (AS-412): the region stack's rule also forwards every
// dynamodb.amazonaws.com event CloudTrail delivers, data events included
// (GetItem, PutItem, Query... when the trail logs them), in the low-volume
// pair with the same invokedBy exclusion. The StackSet launcher is unchanged
// but for its version.
// 2026-12-31 (AS-513): the StackSet launcher's execution role may also call
// events:ListTagsForResource on the rules and iam:ListRolePolicies /
// iam:ListAttachedRolePolicies on the invoke role (same resources), which
// CloudFormation calls on update and before deleting the role. The region
// template is unchanged but for its version.
const AgentEventStreamTemplateVersion = "2026-12-31"

// AgentEventStreamTemplate is the CloudFormation stack that streams the
// CloudTrail events of one account and region to the AuthSec ingest endpoint
// (§5.6): an optional trail, the EventBridge rule, connection (API key) and
// API destination, and the invoke role.
//
//go:embed authsec-agent-event-stream.yaml
var AgentEventStreamTemplate string

// AgentEventStreamStackSetTemplate is launched ONCE, in one region: it
// creates the one trail (optional), a region planner, the self-managed
// StackSet roles and a StackSet that deploys AgentEventStreamTemplate to every
// enabled region of the account with CreateTrail=false (SecOps C1).
//
//go:embed authsec-agent-event-stream-stackset.yaml
var AgentEventStreamStackSetTemplate string

// ModelAccessSCPTemplate is the tag-gated model access template, deny mode,
// as a service control policy (AWS Organizations).
//
//go:embed authsec-model-access-scp.yaml
var ModelAccessSCPTemplate string

// ModelAccessRCPTemplate is the tag guard of the tag-gated template, deny
// mode, as a resource control policy (AWS Organizations): it refuses the
// authsec:agent session tag on role assumption by any caller, which the SCP
// (in-organization callers only) and the policy form cannot. Deployed with
// the SCP form; it gates no model call itself.
//
//go:embed authsec-model-access-rcp.yaml
var ModelAccessRCPTemplate string

// ModelAccessPolicyTemplate is the tag-gated model access template, deny
// mode, without Organizations: an AuthSec-owned deny policy under
// /authsec-gate/ (outside the enforcement role's /authsec/ reach) attached
// to chosen roles (never a permissions boundary, §10).
//
//go:embed authsec-model-access-policy.yaml
var ModelAccessPolicyTemplate string

// ModelAccessAuditDocument is the audit mode of the tag-gated template: no
// deny, a description of what deny mode would refuse, and a tagging guide.
//
//go:embed authsec-model-access-audit.json
var ModelAccessAuditDocument []byte

// Published file names of the templates.
const (
	AgentEventStreamTemplateFile         = "authsec-agent-event-stream.yaml"
	AgentEventStreamStackSetTemplateFile = "authsec-agent-event-stream-stackset.yaml"
	ModelAccessSCPTemplateFile           = "authsec-model-access-scp.yaml"
	ModelAccessRCPTemplateFile           = "authsec-model-access-rcp.yaml"
	ModelAccessPolicyTemplateFile        = "authsec-model-access-policy.yaml"
)
