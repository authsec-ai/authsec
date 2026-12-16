package awsdiscovery

// TEMPORARY (P2 core, wt/CONTRACT-aws-unified.md "Core answers" T-2): the
// template-side names the templates track defines in integration_template.go,
// event_stream_registration.go and remediation.go. Core builds against them
// before that branch lands. MERGE STEP: delete this file when
// feat/aws-unified-templates and feat/aws-unified-core meet; nothing else in
// core names the file, only the identifiers, which the templates track
// declares with the same values and signatures.

import "sync"

// IntegrationTemplateVersion identifies the parent template.
const IntegrationTemplateVersion = "2026-12-18"

// IntegrationTemplateFile is the parent's published object name.
const IntegrationTemplateFile = "authsec-aws-integration.yaml"

// IntegrationStackName is the parent stack's name.
func IntegrationStackName(suffix string) string { return "AuthSec-Integration-" + suffix }

// IntegrationTemplateURL is the published parent template, "" without a base URL.
func (c CallbackConfig) IntegrationTemplateURL() string {
	if c.TemplateBaseURL == "" {
		return ""
	}
	return c.TemplateBaseURL + "/aws/integration/" + IntegrationTemplateVersion + "/" + IntegrationTemplateFile
}

// The new registration resources.
const (
	EventStreamRegistrationLogicalID    = "AuthSecEventStreamRegistration"
	EventStreamRegistrationResourceType = "Custom::AuthSecEventStreamRegistration"
	RemediationRegistrationLogicalID    = "AuthSecRemediationRegistration"
	RemediationRegistrationResourceType = "Custom::AuthSecRemediationRegistration"
)

// integrationShimParams are the parent's parameters (contract §B.1);
// EventSecret is NoEcho.
var integrationShimParams = []string{"AuthSecPrincipalArn", "CallbackTopicArn", "TemplateBaseUrl", "RequestId",
	"ConnectorId", "NameSuffix", "DiscoveryExternalId", "EnforcementExternalId", "RemediationExternalId",
	"EnforcementNameSuffix", "RemediationNameSuffix", "EndpointUrl", "EventSecret", "EnableMonitoring",
	"MonitoringRegions", "CreateTrailIfMissing", "ForwardGuardDuty", "EnableGuardDutyIfMissing",
	"EnableEnforcement", "EnableRemediation", "HistoryDays"}

var integrationShim struct {
	once             sync.Once
	declared, noEcho map[string]struct{}
}

// IntegrationQuickCreateURL builds a Quick Create link for the parent.
func IntegrationQuickCreateURL(region, templateURL, stackName string, params map[string]string) (string, error) {
	integrationShim.once.Do(func() {
		integrationShim.declared = map[string]struct{}{}
		for _, p := range integrationShimParams {
			integrationShim.declared[p] = struct{}{}
		}
		integrationShim.noEcho = map[string]struct{}{"EventSecret": {}}
	})
	return buildQuickCreateURL(region, templateURL, stackName, params, integrationShim.declared, integrationShim.noEcho)
}
