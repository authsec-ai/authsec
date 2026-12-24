package awsdiscovery

import (
	_ "embed"
	"fmt"
	"regexp"
	"strings"
	"sync"
)

// The AuthSec integration stack (AWS unified onboarding, design §4,
// wt/CONTRACT-aws-unified.md §B.1-§B.2): ONE customer-facing parent template
// whose nested stacks are the existing templates, each at its own published,
// versioned path:
//
//	Discovery   <base>/aws/<TemplateVersion>/authsec-aws-discovery-role.yaml
//	Monitoring  <base>/aws/agent-runtime/<AgentEventStreamTemplateVersion>/authsec-agent-event-stream-stackset.yaml
//	            (member: .../authsec-agent-event-stream.yaml)
//	Enforcement <base>/aws/enforcement/<EnforcementTemplateVersionV2>/authsec-aws-enforcement-role-v2.yaml
//	Remediation <base>/aws/remediation/<RemediationTemplateVersion>/authsec-aws-remediation-role.yaml
//
// The parent pins each child's version in its TemplateURL; the template test
// checks those against the constants, so a child bump without a parent bump
// fails the build. Every child DependsOn Discovery, whose registration
// answers only after AuthSec has verified the account.
//
// This file is the template half: the embed, names and the Quick Create
// link. The callback handling is core's.

// IntegrationCloudFormationTemplate is the parent template.
//
//go:embed authsec-aws-integration.yaml
var IntegrationCloudFormationTemplate string

// IntegrationTemplateVersion identifies the parent template. Must match its
// Metadata.AuthSec.TemplateVersion and TemplateVersion output (the template
// test checks both).
const IntegrationTemplateVersion = "2026-12-24"

// AWSIntegrationTemplateVersion is IntegrationTemplateVersion (the brief's
// name for it).
const AWSIntegrationTemplateVersion = IntegrationTemplateVersion

// IntegrationTemplateFile is the parent's published object name.
const IntegrationTemplateFile = "authsec-aws-integration.yaml"

// The parent's nested stacks, by logical id (contract §B.2).
const (
	IntegrationChildDiscovery   = "Discovery"
	IntegrationChildMonitoring  = "Monitoring"
	IntegrationChildEnforcement = "Enforcement"
	IntegrationChildRemediation = "Remediation"
)

// The parent's parameters (contract §B.1). Booleans are 'true' / 'false'.
const (
	IntegrationParamAuthSecPrincipalArn      = "AuthSecPrincipalArn"
	IntegrationParamCallbackTopicArn         = "CallbackTopicArn"
	IntegrationParamTemplateBaseUrl          = "TemplateBaseUrl"
	IntegrationParamRequestId                = "RequestId"
	IntegrationParamConnectorId              = "ConnectorId"
	IntegrationParamNameSuffix               = "NameSuffix"
	IntegrationParamDiscoveryExternalId      = "DiscoveryExternalId"
	IntegrationParamEnforcementExternalId    = "EnforcementExternalId"
	IntegrationParamRemediationExternalId    = "RemediationExternalId"
	IntegrationParamEnforcementNameSuffix    = "EnforcementNameSuffix"
	IntegrationParamRemediationNameSuffix    = "RemediationNameSuffix"
	IntegrationParamEndpointUrl              = "EndpointUrl"
	IntegrationParamEventSecret              = "EventSecret" // NoEcho: never in a link
	IntegrationParamEnableMonitoring         = "EnableMonitoring"
	IntegrationParamMonitoringRegions        = "MonitoringRegions"
	IntegrationParamCreateTrailIfMissing     = "CreateTrailIfMissing"
	IntegrationParamForwardGuardDuty         = "ForwardGuardDuty"
	IntegrationParamEnableGuardDutyIfMissing = "EnableGuardDutyIfMissing"
	IntegrationParamEnableEnforcement        = "EnableEnforcement"
	IntegrationParamEnableRemediation        = "EnableRemediation"
	IntegrationParamHistoryDays              = "HistoryDays"
	// IntegrationParamDnsQueryLogGroupArns is handed to Discovery (2026-12-24,
	// AS-411): comma separated, validated by ValidateDNSQueryLogGroupARNs.
	IntegrationParamDnsQueryLogGroupArns = "DnsQueryLogGroupArns"
)

// MaxDNSQueryLogGroupARNs bounds DnsQueryLogGroupArns (the DNS read queries
// at most 10 log groups per region per scan; IAM policy size bounds the
// rest).
const MaxDNSQueryLogGroupARNs = 20

// dnsLogGroupARN is a CloudWatch Logs log-group ARN as the console shows it
// (with or without the trailing ":*"). Log group names: letters, digits and
// _ - / . # (CloudWatch Logs CreateLogGroup), 1 to 512 characters.
var dnsLogGroupARN = regexp.MustCompile(`^arn:aws[a-z-]*:logs:[a-z]{2}(-[a-z]+)+-[0-9]+:([0-9]{12}):log-group:[A-Za-z0-9_\-/.#]{1,512}(:\*)?$`)

// ValidateDNSQueryLogGroupARNs checks the log groups a customer names for
// DNS query logs (AS-411): each a CloudWatch Logs log-group ARN, all in ONE
// account, that account when account is not "" (the connector's), at most
// MaxDNSQueryLogGroupARNs. It returns them trimmed, without blanks and
// duplicates, in the order given. An ARN in another account would grant the
// discovery role nothing and the DNS read never queries it.
func ValidateDNSQueryLogGroupARNs(arns []string, account string) ([]string, error) {
	out := make([]string, 0, len(arns))
	seen := map[string]bool{}
	acct := strings.TrimSpace(account)
	for _, a := range arns {
		a = strings.TrimSpace(a)
		if a == "" || seen[a] {
			continue
		}
		m := dnsLogGroupARN.FindStringSubmatch(a)
		if m == nil {
			return nil, fmt.Errorf("%q is not a CloudWatch Logs log group ARN (arn:aws:logs:<region>:<account>:log-group:<name>:*)", a)
		}
		switch {
		case acct == "":
			acct = m[2]
		case m[2] != acct:
			return nil, fmt.Errorf("%q is in account %s, not %s: every log group must be in the connected account", a, m[2], acct)
		}
		seen[a] = true
		out = append(out, a)
	}
	if len(out) > MaxDNSQueryLogGroupARNs {
		return nil, fmt.Errorf("at most %d log groups may be named, got %d", MaxDNSQueryLogGroupARNs, len(out))
	}
	return out, nil
}

// The discovery registration's answer Data keys the discovery template reads
// as outputs (contract §B.3-§B.4), for a request-bound stack only.
const (
	DiscoveryDataTrailAction             = "TrailAction"
	DiscoveryDataGuardDutyAction         = "GuardDutyAction"
	DiscoveryDataCreateTrail             = "CreateTrail"
	DiscoveryDataEnableGuardDutyDetector = "EnableGuardDutyDetector"
)

// IntegrationStackName is the parent's stack name for a request suffix.
func IntegrationStackName(suffix string) string { return "AuthSec-Integration-" + suffix }

// IntegrationDiscoveryRoleName is the discovery role the parent creates
// (AuthSecCloudDiscovery-<NameSuffix>).
func IntegrationDiscoveryRoleName(suffix string) string { return "AuthSecCloudDiscovery-" + suffix }

// IntegrationTemplateURL returns the parent's published URL, or "" without a
// template base URL (no Quick Create then).
func (c CallbackConfig) IntegrationTemplateURL() string {
	if c.TemplateBaseURL == "" {
		return ""
	}
	return c.TemplateBaseURL + "/aws/integration/" + IntegrationTemplateVersion + "/" + IntegrationTemplateFile
}

var (
	integrationParamsOnce sync.Once
	integrationDeclared   map[string]struct{}
	integrationNoEcho     map[string]struct{}
)

// IntegrationTemplateParameters returns the parent's declared and NoEcho
// parameters.
func IntegrationTemplateParameters() (declared, noEcho map[string]struct{}) {
	integrationParamsOnce.Do(func() {
		integrationDeclared, integrationNoEcho = scanTemplateParameters(IntegrationCloudFormationTemplate)
	})
	return integrationDeclared, integrationNoEcho
}

// IntegrationQuickCreateURL builds a Quick Create link for the parent, with
// the checks of every AuthSec link: commercial partition, https template,
// valid stack name, every parameter declared by the embedded parent and none
// NoEcho -- so never EventSecret, which the customer pastes.
func IntegrationQuickCreateURL(region, templateURL, stackName string, params map[string]string) (string, error) {
	declared, noEcho := IntegrationTemplateParameters()
	return buildQuickCreateURL(region, templateURL, stackName, params, declared, noEcho)
}
