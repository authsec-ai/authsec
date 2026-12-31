package awsdiscovery

// The event stream registration (AWS unified onboarding, template
// AgentEventStreamTemplateVersion 2026-12-18; wt/CONTRACT-aws-unified.md
// §B.5): both event stream templates (the StackSet launcher, which is the
// integration stack's Monitoring child, and the per-region stack) report what
// they made through this optional custom resource, condition HasCallback.
// What AuthSec does with it is core's (services/aws_onboarding_request*.go).
const (
	EventStreamRegistrationLogicalID    = "AuthSecEventStreamRegistration"
	EventStreamRegistrationResourceType = "Custom::AuthSecEventStreamRegistration"
)

// EventStreamRegistrationPropertyNames are the properties every event stream
// registration sends (ServiceToken and ServiceTimeout aside). The
// launcher adds EventStreamRegistrationStackSetPropertyNames; list values are
// comma-joined, ” when the resources live only in the StackSet's region
// stacks.
var EventStreamRegistrationPropertyNames = []string{
	"RequestId", "RootStackId", "ConnectorId", "AccountId", "TemplateVersion", "Regions",
	"RuleArns", "GuardDutyRuleArns", "ApiDestinationArns", "ConnectionArns", "InvokeRoleArns",
	"TrailArn", "DetectorId",
}

// EventStreamRegistrationStackSetPropertyNames are the launcher's additional
// properties: the StackSet and the roles it created.
var EventStreamRegistrationStackSetPropertyNames = []string{
	"StackSetId", "StackSetArn", "AdminRoleArn", "ExecutionRoleArn", "RegionPlanRoleArn",
}

// GuardDutyDetectorDisabledFeatures are the optional GuardDuty features a
// detector AuthSec's templates create lists, each DISABLED, so creating it
// turns no protection plan on (GuardDuty enables several by default
// otherwise). The Features names of AWS::GuardDuty::Detector in the
// CloudFormation resource schema of 2026-12-10. EKS_RUNTIME_MONITORING is
// left out on purpose: GuardDuty refuses a request naming it together with
// RUNTIME_MONITORING, which covers EKS too; RUNTIME_MONITORING's three
// agent-management settings are listed DISABLED as well.
var GuardDutyDetectorDisabledFeatures = []string{
	"S3_DATA_EVENTS", "EKS_AUDIT_LOGS", "EBS_MALWARE_PROTECTION", "RDS_LOGIN_EVENTS",
	"LAMBDA_NETWORK_LOGS", "RUNTIME_MONITORING", "AI_PROTECTION", "AI_ANALYST",
}

// GuardDutyRuntimeMonitoringDisabledSettings are RUNTIME_MONITORING's
// AdditionalConfiguration names, each DISABLED.
var GuardDutyRuntimeMonitoringDisabledSettings = []string{
	"EKS_ADDON_MANAGEMENT", "ECS_FARGATE_AGENT_MANAGEMENT", "EC2_AGENT_MANAGEMENT",
}
