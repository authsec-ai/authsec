package awsdiscovery_test

import (
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/awsenforce/enforcetest"
)

// AWS unified onboarding P2 (design §4, wt/CONTRACT-aws-unified.md §B): the
// AuthSec integration stack and the 2026-12-18 children, asserted
// structurally. The order (every child after Discovery), the consent and
// capability conditions, the NoEcho secret, the parameters handed down
// (declared by the child that receives them), the detector's disabled
// features and the registrations' properties.

func integrationTemplate(t *testing.T) map[string]any {
	t.Helper()
	tpl, err := enforcetest.ParseTemplate(awsdiscovery.IntegrationCloudFormationTemplate)
	if err != nil {
		t.Fatalf("parse the integration template: %v", err)
	}
	return tpl
}

func mustParse(t *testing.T, name, src string) map[string]any {
	t.Helper()
	tpl, err := enforcetest.ParseTemplate(src)
	if err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
	return tpl
}

// integrationChild is one nested stack of the parent and the embedded
// template it deploys.
type integrationChild struct {
	id, condition, flag, path, template string
}

func integrationChildren() []integrationChild {
	return []integrationChild{
		{awsdiscovery.IntegrationChildDiscovery, "", "",
			"/aws/" + awsdiscovery.TemplateVersion + "/authsec-aws-discovery-role.yaml", awsdiscovery.CloudFormationTemplate},
		{awsdiscovery.IntegrationChildMonitoring, "MonitoringCond", awsdiscovery.IntegrationParamEnableMonitoring,
			"/aws/agent-runtime/" + awsdiscovery.AgentEventStreamTemplateVersion + "/" + awsdiscovery.AgentEventStreamStackSetTemplateFile,
			awsdiscovery.AgentEventStreamStackSetTemplate},
		{awsdiscovery.IntegrationChildEnforcement, "EnforcementCond", awsdiscovery.IntegrationParamEnableEnforcement,
			"/aws/enforcement/" + awsdiscovery.EnforcementTemplateVersionV2 + "/authsec-aws-enforcement-role-v2.yaml",
			awsdiscovery.EnforcementCloudFormationTemplateV2},
		{awsdiscovery.IntegrationChildRemediation, "RemediationCond", awsdiscovery.IntegrationParamEnableRemediation,
			"/aws/remediation/" + awsdiscovery.RemediationTemplateVersion + "/authsec-aws-remediation-role.yaml",
			awsdiscovery.RemediationCloudFormationTemplate},
	}
}

func TestIntegrationTemplateVersionAndKind(t *testing.T) {
	tpl := integrationTemplate(t)
	if v := enforcetest.Dig(tpl, "Metadata", "AuthSec", "TemplateVersion"); v != awsdiscovery.IntegrationTemplateVersion {
		t.Errorf("Metadata.AuthSec.TemplateVersion %v, want %s", v, awsdiscovery.IntegrationTemplateVersion)
	}
	if v := enforcetest.Dig(tpl, "Outputs", "TemplateVersion", "Value"); v != awsdiscovery.IntegrationTemplateVersion {
		t.Errorf("TemplateVersion output %v", v)
	}
	if awsdiscovery.AWSIntegrationTemplateVersion != awsdiscovery.IntegrationTemplateVersion {
		t.Error("AWSIntegrationTemplateVersion must be IntegrationTemplateVersion")
	}
	if enforcetest.Dig(tpl, "Metadata", "AuthSec", "Kind") != "integration" {
		t.Error("Kind must be integration")
	}
	// CloudFormation refuses a Description over 1024 bytes.
	if d, _ := enforcetest.Dig(tpl, "Description").(string); len(d) == 0 || len(d) > 1024 {
		t.Errorf("Description is %d bytes", len(d))
	}
	if d, _ := enforcetest.Dig(tpl, "Description").(string); !strings.Contains(d, "EventSecret") || !strings.Contains(d, "aev_") {
		t.Error("the Description must say where the event secret goes")
	}
}

// Every nested stack but Discovery DependsOn Discovery, is created only when
// its capability was chosen, and deploys exactly the version this build
// embeds (the parent pins each child's version in its TemplateURL).
func TestIntegrationChildrenOrderConditionsAndVersions(t *testing.T) {
	tpl := integrationTemplate(t)
	res, _ := enforcetest.Dig(tpl, "Resources").(map[string]any)
	stacks := 0
	for id, r := range res {
		if enforcetest.Dig(r, "Type") == "AWS::CloudFormation::Stack" {
			stacks++
		} else {
			t.Errorf("resource %s is a %v: the parent holds nested stacks only", id, enforcetest.Dig(r, "Type"))
		}
	}
	if stacks != 4 {
		t.Fatalf("%d nested stacks, want 4", stacks)
	}
	for _, c := range integrationChildren() {
		r := enforcetest.Dig(res, c.id)
		if r == nil {
			t.Fatalf("no %s nested stack", c.id)
		}
		want := subPrefix + "${TemplateBaseUrl}" + c.path
		if got := sv(enforcetest.Dig(r, "Properties", "TemplateURL")); got != want {
			t.Errorf("%s TemplateURL %s, want %s", c.id, got, want)
		}
		if enforcetest.Dig(r, "Properties", "Tags") != nil {
			t.Errorf("%s carries stack tags: they would be copied to every resource, the self-test role included", c.id)
		}
		if c.condition == "" {
			if enforcetest.Dig(r, "Condition") != nil || enforcetest.Dig(r, "DependsOn") != nil {
				t.Errorf("Discovery must be unconditional and first: %v", r)
			}
			continue
		}
		if got := enforcetest.Dig(r, "Condition"); got != c.condition {
			t.Errorf("%s Condition %v, want %s", c.id, got, c.condition)
		}
		deps := svList(enforcetest.Dig(r, "DependsOn"))
		if !reflect.DeepEqual(deps, []string{awsdiscovery.IntegrationChildDiscovery}) {
			t.Errorf("%s DependsOn %v, want [Discovery]", c.id, deps)
		}
		// The condition is exactly "the capability's flag is 'true'".
		cond := enforcetest.Dig(tpl, "Conditions", c.condition, "Fn::Equals")
		if a, _ := cond.([]any); len(a) != 2 || sv(a[0]) != "ref:"+c.flag || a[1] != "true" {
			t.Errorf("condition %s = %v, want %s == 'true'", c.condition, cond, c.flag)
		}
	}
	if !strings.Contains(awsdiscovery.IntegrationCloudFormationTemplate,
		"${TemplateBaseUrl}/aws/agent-runtime/"+awsdiscovery.AgentEventStreamTemplateVersion+"/"+awsdiscovery.AgentEventStreamTemplateFile) {
		t.Error("MemberTemplateUrl must name the region template of the same event stream version")
	}
}

// Every parameter the parent hands a child is declared by that child; every
// child parameter without a default is handed down; every !Ref names a
// parent parameter or pseudo parameter; every Discovery.Outputs.X is an
// output of the discovery template.
func TestIntegrationChildParametersDeclared(t *testing.T) {
	tpl := integrationTemplate(t)
	parentParams, _ := enforcetest.Dig(tpl, "Parameters").(map[string]any)
	disc := mustParse(t, "discovery", awsdiscovery.CloudFormationTemplate)
	for _, c := range integrationChildren() {
		child := mustParse(t, c.id, c.template)
		childParams, _ := enforcetest.Dig(child, "Parameters").(map[string]any)
		passed, _ := enforcetest.Dig(tpl, "Resources", c.id, "Properties", "Parameters").(map[string]any)
		for k, v := range passed {
			if _, ok := childParams[k]; !ok {
				t.Errorf("%s gets %s, which its template does not declare", c.id, k)
			}
			walkRefs(v, func(ref string) {
				if _, ok := parentParams[ref]; !ok && !strings.HasPrefix(ref, "AWS::") {
					t.Errorf("%s.%s refers to %s, not a parent parameter", c.id, k, ref)
				}
			}, func(res, attr string) {
				if res != awsdiscovery.IntegrationChildDiscovery || !strings.HasPrefix(attr, "Outputs.") {
					t.Errorf("%s.%s reads %s.%s: only Discovery's outputs are handed down", c.id, k, res, attr)
					return
				}
				if enforcetest.Dig(disc, "Outputs", strings.TrimPrefix(attr, "Outputs.")) == nil {
					t.Errorf("%s.%s reads %s, which the discovery template does not output", c.id, k, attr)
				}
			})
		}
		for name, p := range childParams {
			if _, hasDefault := p.(map[string]any)["Default"]; !hasDefault {
				if _, ok := passed[name]; !ok {
					t.Errorf("%s needs %s (no default) and the parent does not pass it", c.id, name)
				}
			}
		}
		// Every child has a registration: each is told the topic, the
		// request and the root.
		for k, want := range map[string]string{"CallbackTopicArn": "ref:CallbackTopicArn", "RequestId": "ref:RequestId",
			"RootStackId": "ref:AWS::StackId"} {
			if got := sv(passed[k]); got != want {
				t.Errorf("%s %s = %s, want %s", c.id, k, got, want)
			}
		}
	}
	// Every contract parameter is declared, and the Go constants name them.
	for _, p := range []string{
		awsdiscovery.IntegrationParamAuthSecPrincipalArn, awsdiscovery.IntegrationParamCallbackTopicArn,
		awsdiscovery.IntegrationParamTemplateBaseUrl, awsdiscovery.IntegrationParamRequestId, awsdiscovery.IntegrationParamConnectorId,
		awsdiscovery.IntegrationParamNameSuffix, awsdiscovery.IntegrationParamDiscoveryExternalId,
		awsdiscovery.IntegrationParamEnforcementExternalId, awsdiscovery.IntegrationParamRemediationExternalId,
		awsdiscovery.IntegrationParamEnforcementNameSuffix, awsdiscovery.IntegrationParamRemediationNameSuffix,
		awsdiscovery.IntegrationParamEndpointUrl, awsdiscovery.IntegrationParamEventSecret, awsdiscovery.IntegrationParamEnableMonitoring,
		awsdiscovery.IntegrationParamMonitoringRegions, awsdiscovery.IntegrationParamCreateTrailIfMissing,
		awsdiscovery.IntegrationParamForwardGuardDuty, awsdiscovery.IntegrationParamEnableGuardDutyIfMissing,
		awsdiscovery.IntegrationParamEnableEnforcement, awsdiscovery.IntegrationParamEnableRemediation,
		awsdiscovery.IntegrationParamHistoryDays, awsdiscovery.IntegrationParamDnsQueryLogGroupArns,
	} {
		if _, ok := parentParams[p]; !ok {
			t.Errorf("the parent does not declare %s", p)
		}
	}
	if len(parentParams) != 22 {
		t.Errorf("the parent declares %d parameters, want the contract's 21 and DnsQueryLogGroupArns", len(parentParams))
	}
	// The discovery role is named after the request's suffix.
	if got := sv(enforcetest.Dig(tpl, "Resources", "Discovery", "Properties", "Parameters", "RoleName")); got != subPrefix+"AuthSecCloudDiscovery-${NameSuffix}" ||
		awsdiscovery.IntegrationDiscoveryRoleName("ab12cd34") != "AuthSecCloudDiscovery-ab12cd34" {
		t.Errorf("discovery RoleName %s", got)
	}
}

// walkRefs calls ref for every Ref and getAtt for every GetAtt in v.
func walkRefs(v any, ref func(string), getAtt func(res, attr string)) {
	switch t := v.(type) {
	case map[string]any:
		if s, ok := t["Ref"].(string); ok && len(t) == 1 {
			ref(s)
			return
		}
		if a, ok := t["Fn::GetAtt"].([]any); ok && len(t) == 1 && len(a) == 2 {
			getAtt(sv(a[0]), sv(a[1]))
			return
		}
		if s, ok := t["Fn::Sub"].(string); ok && len(t) == 1 {
			for _, m := range subRefs(s) {
				if strings.Contains(m, ".") {
					r, a, _ := strings.Cut(m, ".")
					getAtt(r, a)
				} else {
					ref(m)
				}
			}
			return
		}
		for _, x := range t {
			walkRefs(x, ref, getAtt)
		}
	case []any:
		for _, x := range t {
			walkRefs(x, ref, getAtt)
		}
	}
}

func subRefs(s string) []string {
	var out []string
	for {
		i := strings.Index(s, "${")
		if i < 0 {
			return out
		}
		j := strings.Index(s[i:], "}")
		if j < 0 {
			return out
		}
		out = append(out, s[i+2:i+j])
		s = s[i+j+1:]
	}
}

// The event secret is the only NoEcho parameter, is never defaulted to a
// value, reaches only the monitoring child (NoEcho there too), and a stack
// with monitoring on refuses to start without it.
func TestIntegrationEventSecretNoEcho(t *testing.T) {
	tpl := integrationTemplate(t)
	params, _ := enforcetest.Dig(tpl, "Parameters").(map[string]any)
	for name, p := range params {
		noEcho := enforcetest.Dig(p, "NoEcho") == true
		if noEcho != (name == awsdiscovery.IntegrationParamEventSecret) {
			t.Errorf("%s NoEcho=%v: only EventSecret is NoEcho (ExternalIds must be pre-filled by the link)", name, noEcho)
		}
	}
	if d := enforcetest.Dig(params, "EventSecret", "Default"); d != "" {
		t.Errorf("EventSecret default %v", d)
	}
	if p := enforcetest.Dig(params, "EventSecret", "AllowedPattern"); p != "^(aev_[A-Za-z0-9_-]{43})?$" {
		t.Errorf("EventSecret pattern %v", p)
	}
	desc, _ := enforcetest.Dig(params, "EventSecret", "Description").(string)
	if !strings.Contains(desc, "Paste") || !strings.Contains(desc, "aev_") {
		t.Errorf("EventSecret's description must say to paste the aev_ secret from AuthSec: %q", desc)
	}
	groups, _ := enforcetest.Dig(tpl, "Metadata", "AWS::CloudFormation::Interface", "ParameterGroups").([]any)
	if len(groups) == 0 || !reflect.DeepEqual(svList(enforcetest.Dig(groups[0], "Parameters")), []string{"EventSecret"}) ||
		!strings.Contains(sv(enforcetest.Dig(groups[0], "Label", "default")), "Paste") {
		t.Errorf("the first parameter group must be the event secret alone, labelled 'Paste ...': %v", groups)
	}
	// Every parameter is in a group and has a label.
	inGroup := map[string]bool{}
	for _, g := range groups {
		for _, p := range svList(enforcetest.Dig(g, "Parameters")) {
			inGroup[p] = true
		}
	}
	for name := range params {
		if !inGroup[name] {
			t.Errorf("%s is in no parameter group", name)
		}
		if enforcetest.Dig(tpl, "Metadata", "AWS::CloudFormation::Interface", "ParameterLabels", name, "default") == nil {
			t.Errorf("%s has no label", name)
		}
	}
	// Only Monitoring receives it.
	for _, c := range integrationChildren() {
		got := enforcetest.Dig(tpl, "Resources", c.id, "Properties", "Parameters", "EventSecret")
		if (got != nil) != (c.id == awsdiscovery.IntegrationChildMonitoring) {
			t.Errorf("%s EventSecret %v", c.id, got)
		}
	}
	if enforcetest.Dig(mustParse(t, "stackset", awsdiscovery.AgentEventStreamStackSetTemplate), "Parameters", "EventSecret", "NoEcho") != true {
		t.Error("the monitoring child's EventSecret must be NoEcho too")
	}
	// Monitoring on and no secret: the stack is refused before anything.
	rule := enforcetest.Dig(tpl, "Rules", "MonitoringNeedsTheEventSecret")
	if sv(enforcetest.Dig(rule, "RuleCondition", "Fn::Equals", 0)) != "ref:EnableMonitoring" ||
		!strings.Contains(sv(enforcetest.Dig(rule, "Assertions", 0, "Assert")), "EventSecret") {
		t.Errorf("rule %v", rule)
	}
	for _, r := range []string{"EnforcementNeedsItsIds", "RemediationNeedsItsIds", "GuardDutyDetectorNeedsForwarding"} {
		if enforcetest.Dig(tpl, "Rules", r) == nil {
			t.Errorf("no rule %s", r)
		}
	}
}

// The trail and the detector are created only with consent on BOTH sides:
// AuthSec's Data (CreateTrail / EnableGuardDutyDetector, from the discovery
// outputs) and the parent's consent parameters.
func TestIntegrationConsentConditions(t *testing.T) {
	tpl := integrationTemplate(t)
	mon := enforcetest.Dig(tpl, "Resources", "Monitoring", "Properties", "Parameters")
	for _, c := range []struct{ param, cond, out string }{
		{"CreateTrail", "TrailConsentCond", "CreateTrail"},
		{"EnableGuardDutyDetector", "DetectorConsentCond", "EnableGuardDutyDetector"},
	} {
		f, _ := enforcetest.Dig(mon, c.param, "Fn::If").([]any)
		if len(f) != 3 || f[0] != c.cond || sv(f[1]) != "getatt:Discovery.Outputs."+c.out || f[2] != "false" {
			t.Errorf("Monitoring %s = %v, want !If [%s, Discovery.Outputs.%s, 'false']", c.param, f, c.cond, c.out)
		}
	}
	if got := sv(enforcetest.Dig(tpl, "Conditions", "TrailConsentCond", "Fn::Equals", 0)); got != "ref:CreateTrailIfMissing" {
		t.Errorf("TrailConsentCond reads %s", got)
	}
	and, _ := enforcetest.Dig(tpl, "Conditions", "DetectorConsentCond", "Fn::And").([]any)
	var reads []string
	for _, x := range and {
		reads = append(reads, sv(enforcetest.Dig(x, "Fn::Equals", 0)))
	}
	sort.Strings(reads)
	if !reflect.DeepEqual(reads, []string{"ref:EnableGuardDutyIfMissing", "ref:ForwardGuardDuty"}) {
		t.Errorf("DetectorConsentCond reads %v", reads)
	}
	if got := sv(enforcetest.Dig(mon, "ForwardGuardDutyFindings")); got != "ref:ForwardGuardDuty" {
		t.Errorf("ForwardGuardDutyFindings %s", got)
	}
	// Every consent parameter defaults to no.
	for _, p := range []string{"EnableMonitoring", "CreateTrailIfMissing", "ForwardGuardDuty", "EnableGuardDutyIfMissing",
		"EnableEnforcement", "EnableRemediation"} {
		if d := enforcetest.Dig(tpl, "Parameters", p, "Default"); d != "false" {
			t.Errorf("%s default %v, want 'false'", p, d)
		}
	}
}

// The discovery template's registration names the request and the root, and
// its four decision outputs read the registration's Data only for a
// request-bound stack (a Quick Create session's answer has no Data).
func TestDiscoveryRegistrationRequestBound(t *testing.T) {
	tpl := mustParse(t, "discovery", awsdiscovery.CloudFormationTemplate)
	props := enforcetest.Dig(tpl, "Resources", "AuthSecRegistration", "Properties")
	for k, want := range map[string]string{"RequestId": "ref:RequestId", "RootStackId": "ref:RootStackId",
		"TemplateVersion": awsdiscovery.TemplateVersion, "RoleArn": "getatt:AuthSecDiscoveryRole.Arn"} {
		if got := sv(enforcetest.Dig(props, k)); got != want {
			t.Errorf("AuthSecRegistration %s = %s, want %s", k, got, want)
		}
	}
	for _, p := range []string{"RequestId", "RootStackId"} {
		if d := enforcetest.Dig(tpl, "Parameters", p, "Default"); d != "" {
			t.Errorf("%s default %v, want '' (stand-alone stacks)", p, d)
		}
	}
	for out, def := range map[string]string{
		awsdiscovery.DiscoveryDataTrailAction: "none", awsdiscovery.DiscoveryDataGuardDutyAction: "none",
		awsdiscovery.DiscoveryDataCreateTrail: "false", awsdiscovery.DiscoveryDataEnableGuardDutyDetector: "false",
	} {
		f, _ := enforcetest.Dig(tpl, "Outputs", out, "Value", "Fn::If").([]any)
		if len(f) != 3 || f[0] != "IsRequestBound" || sv(f[1]) != "getatt:AuthSecRegistration."+out || f[2] != def {
			t.Errorf("output %s = %v, want !If [IsRequestBound, AuthSecRegistration.%s, %q]", out, f, out, def)
		}
	}
	and, _ := enforcetest.Dig(tpl, "Conditions", "IsRequestBound", "Fn::And").([]any)
	if len(and) != 2 || enforcetest.Dig(and[0], "Condition") != "HasCallback" ||
		sv(enforcetest.Dig(and[1], "Fn::Not", 0, "Fn::Equals", 0)) != "ref:RequestId" {
		t.Errorf("IsRequestBound %v", and)
	}
}

func detectorFeatures(t *testing.T, name string, tpl map[string]any) {
	t.Helper()
	det := enforcetest.Dig(tpl, "Resources", "AuthSecGuardDutyDetector")
	if enforcetest.Dig(det, "Type") != "AWS::GuardDuty::Detector" || enforcetest.Dig(det, "Condition") != "CreateDetectorCond" {
		t.Fatalf("%s: detector %v", name, det)
	}
	if enforcetest.Dig(det, "Properties", "Enable") != true || enforcetest.Dig(det, "Properties", "DataSources") != nil {
		t.Errorf("%s: the detector is enabled with Features, never the legacy DataSources", name)
	}
	feats, _ := enforcetest.Dig(det, "Properties", "Features").([]any)
	var names []string
	for _, f := range feats {
		names = append(names, sv(enforcetest.Dig(f, "Name")))
		if s := enforcetest.Dig(f, "Status"); s != "DISABLED" {
			t.Errorf("%s: feature %v is %v, want DISABLED", name, enforcetest.Dig(f, "Name"), s)
		}
		add, _ := enforcetest.Dig(f, "AdditionalConfiguration").([]any)
		var settings []string
		for _, a := range add {
			settings = append(settings, sv(enforcetest.Dig(a, "Name")))
			if s := enforcetest.Dig(a, "Status"); s != "DISABLED" {
				t.Errorf("%s: %v setting %v is %v", name, enforcetest.Dig(f, "Name"), enforcetest.Dig(a, "Name"), s)
			}
		}
		if enforcetest.Dig(f, "Name") == "RUNTIME_MONITORING" {
			sort.Strings(settings)
			want := append([]string{}, awsdiscovery.GuardDutyRuntimeMonitoringDisabledSettings...)
			sort.Strings(want)
			if !reflect.DeepEqual(settings, want) {
				t.Errorf("%s: RUNTIME_MONITORING settings %v, want %v", name, settings, want)
			}
		}
	}
	sort.Strings(names)
	want := append([]string{}, awsdiscovery.GuardDutyDetectorDisabledFeatures...)
	sort.Strings(want)
	if !reflect.DeepEqual(names, want) {
		t.Errorf("%s: detector features %v, want %v", name, names, want)
	}
	// Every Features name of the 2026-12-10 resource schema is either listed
	// DISABLED or is EKS_RUNTIME_MONITORING (which GuardDuty refuses next to
	// RUNTIME_MONITORING). A new schema name fails here until it is decided.
	schema := []string{"AI_ANALYST", "AI_PROTECTION", "EBS_MALWARE_PROTECTION", "EKS_AUDIT_LOGS", "EKS_RUNTIME_MONITORING",
		"LAMBDA_NETWORK_LOGS", "RDS_LOGIN_EVENTS", "RUNTIME_MONITORING", "S3_DATA_EVENTS"}
	for _, s := range schema {
		if s == "EKS_RUNTIME_MONITORING" {
			if contains(names, s) {
				t.Errorf("%s: EKS_RUNTIME_MONITORING must not be named with RUNTIME_MONITORING", name)
			}
			continue
		}
		if !contains(names, s) {
			t.Errorf("%s: schema feature %s is not listed DISABLED", name, s)
		}
	}
	// Created only by the explicit parameter, and always forwarded.
	if got := sv(enforcetest.Dig(tpl, "Conditions", "CreateDetectorCond", "Fn::Equals", 0)); got != "ref:EnableGuardDutyDetector" {
		t.Errorf("%s: CreateDetectorCond reads %s", name, got)
	}
	if d := enforcetest.Dig(tpl, "Parameters", "EnableGuardDutyDetector", "Default"); d != "false" {
		t.Errorf("%s: EnableGuardDutyDetector default %v", name, d)
	}
	or, _ := enforcetest.Dig(tpl, "Conditions", "GuardDutyCond", "Fn::Or").([]any)
	if len(or) != 2 || sv(enforcetest.Dig(or[0], "Fn::Equals", 0)) != "ref:ForwardGuardDutyFindings" || enforcetest.Dig(or[1], "Condition") != "CreateDetectorCond" {
		t.Errorf("%s: GuardDutyCond %v, want ForwardGuardDutyFindings or CreateDetectorCond", name, or)
	}
}

func TestEventStreamGuardDutyDetector(t *testing.T) {
	detectorFeatures(t, "region", mustParse(t, "region", awsdiscovery.AgentEventStreamTemplate))
	ss := mustParse(t, "stackset", awsdiscovery.AgentEventStreamStackSetTemplate)
	detectorFeatures(t, "stackset", ss)
	// The launcher creates the one detector itself and never asks a region
	// stack for one; it forwards findings whenever it creates it.
	params, _ := enforcetest.Dig(ss, "Resources", "AuthSecEventStreamStackSet", "Properties", "Parameters").([]any)
	for _, p := range params {
		k := enforcetest.Dig(p, "ParameterKey")
		switch k {
		case "EnableGuardDutyDetector", "CallbackTopicArn", "RequestId", "RootStackId":
			t.Errorf("the StackSet passes %v to every region", k)
		case "ForwardGuardDutyFindings":
			f, _ := enforcetest.Dig(p, "ParameterValue", "Fn::If").([]any)
			if len(f) != 3 || f[0] != "GuardDutyCond" || f[1] != "true" || f[2] != "false" {
				t.Errorf("ForwardGuardDutyFindings to the regions %v", enforcetest.Dig(p, "ParameterValue"))
			}
		}
	}
}

func eventStreamRegistrationProps(t *testing.T, name string, tpl map[string]any) map[string]any {
	t.Helper()
	reg := enforcetest.Dig(tpl, "Resources", awsdiscovery.EventStreamRegistrationLogicalID)
	if enforcetest.Dig(reg, "Type") != awsdiscovery.EventStreamRegistrationResourceType || enforcetest.Dig(reg, "Condition") != "HasCallback" {
		t.Fatalf("%s: registration %v", name, reg)
	}
	if got := sv(enforcetest.Dig(tpl, "Conditions", "HasCallback", "Fn::Not", 0, "Fn::Equals", 0)); got != "ref:CallbackTopicArn" {
		t.Errorf("%s: HasCallback reads %s", name, got)
	}
	for _, p := range []string{"CallbackTopicArn", "RequestId", "RootStackId"} {
		if d := enforcetest.Dig(tpl, "Parameters", p, "Default"); d != "" {
			t.Errorf("%s: %s default %v, want ''", name, p, d)
		}
	}
	props, _ := enforcetest.Dig(reg, "Properties").(map[string]any)
	for k, want := range map[string]string{"ServiceToken": "ref:CallbackTopicArn", "RequestId": "ref:RequestId",
		"RootStackId": "ref:RootStackId", "ConnectorId": "ref:ConnectorId", "AccountId": "ref:AWS::AccountId",
		"TemplateVersion": awsdiscovery.AgentEventStreamTemplateVersion} {
		if got := sv(props[k]); got != want {
			t.Errorf("%s: registration %s = %s, want %s", name, k, got, want)
		}
	}
	if props["ServiceTimeout"] != 600 {
		t.Errorf("%s: ServiceTimeout %v", name, props["ServiceTimeout"])
	}
	return props
}

func TestEventStreamRegistrations(t *testing.T) {
	region := eventStreamRegistrationProps(t, "region", mustParse(t, "region", awsdiscovery.AgentEventStreamTemplate))
	want := append([]string{"ServiceToken", "ServiceTimeout"}, awsdiscovery.EventStreamRegistrationPropertyNames...)
	sort.Strings(want)
	if got := keys(region); !reflect.DeepEqual(got, want) {
		t.Errorf("region registration properties\n got %v\nwant %v", got, want)
	}
	// RuleArns names both event rules in forward-all mode (AuthSecEventRuleAll).
	if f, _ := enforcetest.Dig(region["RuleArns"], "Fn::If").([]any); len(f) != 3 || f[0] != "ForwardAllCond" ||
		sv(f[2]) != "getatt:AuthSecEventRule.Arn" {
		t.Errorf("region RuleArns = %v, want !If [ForwardAllCond, both rules, AuthSecEventRule]", region["RuleArns"])
	}
	for k, w := range map[string]string{"Regions": "ref:AWS::Region",
		"ApiDestinationArns": "getatt:AuthSecEventApiDestination.Arn", "ConnectionArns": "getatt:AuthSecEventConnection.Arn",
		"InvokeRoleArns": "getatt:AuthSecEventInvokeRole.Arn"} {
		if got := sv(region[k]); got != w {
			t.Errorf("region %s = %s, want %s", k, got, w)
		}
	}
	for k, cond := range map[string]string{"TrailArn": "CreateTrailCond", "DetectorId": "CreateDetectorCond", "GuardDutyRuleArns": "GuardDutyCond"} {
		if f, _ := enforcetest.Dig(region[k], "Fn::If").([]any); len(f) != 3 || f[0] != cond || f[2] != "" {
			t.Errorf("region %s = %v, want !If [%s, ..., '']", k, region[k], cond)
		}
	}

	ss := eventStreamRegistrationProps(t, "stackset", mustParse(t, "stackset", awsdiscovery.AgentEventStreamStackSetTemplate))
	want = append(append([]string{"ServiceToken", "ServiceTimeout"}, awsdiscovery.EventStreamRegistrationPropertyNames...),
		awsdiscovery.EventStreamRegistrationStackSetPropertyNames...)
	sort.Strings(want)
	if got := keys(ss); !reflect.DeepEqual(got, want) {
		t.Errorf("stackset registration properties\n got %v\nwant %v", got, want)
	}
	for k, w := range map[string]string{"Regions": "getatt:AuthSecStreamRegionPlan.Regions", "StackSetId": "ref:AuthSecEventStreamStackSet",
		"AdminRoleArn": "getatt:AuthSecStackSetAdministrationRole.Arn", "ExecutionRoleArn": "getatt:AuthSecStackSetExecutionRole.Arn",
		"RegionPlanRoleArn": "getatt:AuthSecStreamRegionPlanRole.Arn"} {
		if got := sv(ss[k]); got != w {
			t.Errorf("stackset %s = %s, want %s", k, got, w)
		}
	}
	// The rules and destinations live in the region stacks: '' here.
	for _, k := range []string{"RuleArns", "GuardDutyRuleArns", "ApiDestinationArns", "ConnectionArns", "InvokeRoleArns"} {
		if ss[k] != "" {
			t.Errorf("stackset %s = %v, want ''", k, ss[k])
		}
	}
}

func keys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Enforcement v2 (2026-12-18) passes RequestId and RootStackId on its
// registration, at the new version.
func TestEnforcementV2Registration(t *testing.T) {
	tpl := mustParse(t, "enforcement v2", awsdiscovery.EnforcementCloudFormationTemplateV2)
	for _, path := range [][]any{{"Metadata", "AuthSec", "TemplateVersion"}, {"Outputs", "TemplateVersion", "Value"},
		{"Resources", awsdiscovery.EnforcementRegistrationLogicalID, "Properties", "TemplateVersion"}} {
		if v := enforcetest.Dig(tpl, path...); v != awsdiscovery.EnforcementTemplateVersionV2 {
			t.Errorf("%v = %v, want %s", path, v, awsdiscovery.EnforcementTemplateVersionV2)
		}
	}
	props := enforcetest.Dig(tpl, "Resources", awsdiscovery.EnforcementRegistrationLogicalID, "Properties")
	for k, want := range map[string]string{"RequestId": "ref:RequestId", "RootStackId": "ref:RootStackId"} {
		if got := sv(enforcetest.Dig(props, k)); got != want {
			t.Errorf("enforcement registration %s = %s", k, got)
		}
	}
	if !awsdiscovery.IsEnforcementTemplateV2(awsdiscovery.EnforcementTemplateVersionV2) ||
		!awsdiscovery.IsEnforcementTemplateV2(awsdiscovery.EnforcementTemplateVersionV2Initial) ||
		!awsdiscovery.KnownEnforcementTemplateVersion(awsdiscovery.EnforcementTemplateVersionV2Initial) ||
		awsdiscovery.IsEnforcementTemplateV2(awsdiscovery.EnforcementTemplateVersion) {
		t.Error("both v2 versions are v2 (existing 2026-10-13 bindings keep R2); v1 is not")
	}
	cfg := awsdiscovery.CallbackConfig{TemplateBaseURL: "https://t.s3.amazonaws.com"}
	if u := cfg.EnforcementTemplateURLForVersion(awsdiscovery.EnforcementTemplateVersionV2Initial); u !=
		"https://t.s3.amazonaws.com/aws/enforcement/2026-10-13/authsec-aws-enforcement-role-v2.yaml" {
		t.Errorf("initial v2 URL %s", u)
	}
}

// resolveIf picks each !If branch by the given conditions and drops
// AWS::NoValue, so a template with conditional statements can be simulated.
func resolveIf(v any, conds map[string]bool) any {
	switch t := v.(type) {
	case map[string]any:
		if f, ok := t["Fn::If"].([]any); ok && len(t) == 1 && len(f) == 3 {
			if conds[sv(f[0])] {
				return resolveIf(f[1], conds)
			}
			return resolveIf(f[2], conds)
		}
		out := map[string]any{}
		for k, x := range t {
			out[k] = resolveIf(x, conds)
		}
		return out
	case []any:
		var out []any
		for _, x := range t {
			r := resolveIf(x, conds)
			if m, ok := r.(map[string]any); ok && len(m) == 1 && m["Ref"] == "AWS::NoValue" {
				continue
			}
			out = append(out, r)
		}
		return out
	}
	return v
}

func enforcementV2Simulated(t *testing.T, acct string, split bool) enforcetest.Policy {
	t.Helper()
	tpl := mustParse(t, "enforcement v2", awsdiscovery.EnforcementCloudFormationTemplateV2)
	pols, _ := enforcetest.Dig(tpl, "Resources", "AuthSecEnforcementRole", "Properties", "Policies").([]any)
	if len(pols) != 1 {
		t.Fatalf("%d inline policies", len(pols))
	}
	doc := resolveIf(enforcetest.Dig(pols[0], "PolicyDocument"), map[string]bool{
		"EnableLambdaSplitCond": split, "EnableWorkloadContainmentCond": split})
	doc = enforcetest.Resolve(doc, map[string]string{"AWS::Partition": "aws", "AWS::AccountId": acct})
	p, err := enforcetest.PolicyFromDocument(doc)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// The 2026-12-18 protections of enforcement v2: exact statements, then
// simulated. AuthSec's writer roles never modify the event stream's roles
// (tag authsec:managed-by=authsec, names AuthSecStream*), while the split
// roles AuthSec manages by the same tag stay manageable.
func TestEnforcementV2ProtectsEventStreamRoles(t *testing.T) {
	tpl := mustParse(t, "enforcement v2", awsdiscovery.EnforcementCloudFormationTemplateV2)
	raw, _ := enforcetest.Dig(tpl, "Resources", "AuthSecEnforcementRole", "Properties", "Policies", 0, "PolicyDocument", "Statement").([]any)
	roleActions := []string{"iam:AttachRolePolicy", "iam:DeleteRole", "iam:DeleteRolePermissionsBoundary", "iam:DeleteRolePolicy",
		"iam:DetachRolePolicy", "iam:PassRole", "iam:PutRolePermissionsBoundary", "iam:PutRolePolicy", "iam:TagRole"}
	want := map[string]remStatement{
		"ProtectAuthSecRoles": {Effect: "Deny", Action: roleActions, Resource: []string{"*"},
			Condition: map[string]map[string]string{"StringEquals": {"aws:ResourceTag/ManagedBy": "AuthSec"}}},
		"ProtectAuthSecManagedRoles": {Effect: "Deny", Action: roleActions,
			NotResource: []string{subPrefix + "arn:${AWS::Partition}:iam::${AWS::AccountId}:role/authsec/split/*"},
			Condition:   map[string]map[string]string{"StringEquals": {"aws:ResourceTag/authsec:managed-by": "authsec"}}},
		"ProtectAuthSecStreamRoles": {Effect: "Deny", Action: roleActions,
			Resource: []string{subPrefix + "arn:${AWS::Partition}:iam::${AWS::AccountId}:role/AuthSecStream*"}},
	}
	seen := 0
	for _, r := range raw {
		m, ok := r.(map[string]any)
		if !ok {
			continue
		}
		sid, _ := m["Sid"].(string)
		w, ok := want[sid]
		if !ok {
			continue
		}
		seen++
		got := remStatement{Effect: sv(m["Effect"]), Action: svList(m["Action"]), Resource: svList(m["Resource"]),
			NotResource: svList(m["NotResource"])}
		if c, ok := m["Condition"].(map[string]any); ok {
			got.Condition = map[string]map[string]string{}
			for op, kv := range c {
				got.Condition[op] = map[string]string{}
				for k, v := range kv.(map[string]any) {
					got.Condition[op][k] = sv(v)
				}
			}
		}
		if !reflect.DeepEqual(got, w) {
			t.Errorf("statement %s:\n got  %+v\n want %+v", sid, got, w)
		}
	}
	if seen != len(want) {
		t.Fatalf("found %d of the %d protection statements", seen, len(want))
	}

	const acct = "111122223333"
	authsecPolicy := "arn:aws:iam::" + acct + ":policy/authsec/AuthSecContain-AROA1-x"
	managed := map[string]string{"aws:ResourceTag/authsec:managed-by": "authsec", "iam:PolicyARN": authsecPolicy}
	for _, split := range []bool{false, true} {
		p := enforcementV2Simulated(t, acct, split)
		for _, c := range []struct {
			name, role string
			ctx        map[string]string
			by         string
		}{
			{"event stream invoke role (tag)", "AuthSec-Integration-ab12cd34-Monitoring-X-AuthSecEventInvokeRole-Y", managed, "ProtectAuthSecManagedRoles"},
			{"StackSet execution role (name, untagged)", "AuthSecStreamExec-c1", map[string]string{"iam:PolicyARN": authsecPolicy}, "ProtectAuthSecStreamRoles"},
			{"StackSet administration role (name)", "AuthSecStreamAdmin-c1", map[string]string{"iam:PolicyARN": authsecPolicy}, "ProtectAuthSecStreamRoles"},
		} {
			for _, act := range []string{"iam:AttachRolePolicy", "iam:DetachRolePolicy", "iam:PutRolePermissionsBoundary"} {
				ctx := map[string]string{"iam:PermissionsBoundary": authsecPolicy}
				for k, v := range c.ctx {
					ctx[k] = v
				}
				d := p.Evaluate(enforcetest.Request{Action: act, Resource: "arn:aws:iam::" + acct + ":role/" + c.role, Context: ctx})
				if d.Allowed || !d.Explicit {
					t.Errorf("split=%v %s on %s: allowed=%v by %q", split, act, c.name, d.Allowed, d.By)
				}
			}
		}
		// An ordinary agent role is still reachable with an AuthSec policy.
		d := p.Evaluate(enforcetest.Request{Action: "iam:AttachRolePolicy", Resource: "arn:aws:iam::" + acct + ":role/agent",
			Context: map[string]string{"iam:PolicyARN": authsecPolicy}})
		if !d.Allowed {
			t.Errorf("split=%v: an agent role is no longer reachable (%q)", split, d.By)
		}
		// A split role AuthSec manages (same tag) stays manageable.
		if split {
			d := p.Evaluate(enforcetest.Request{Action: "iam:PutRolePolicy", Resource: "arn:aws:iam::" + acct + ":role/authsec/split/agent-1",
				Context: map[string]string{"aws:ResourceTag/authsec:managed-by": "authsec"}})
			if !d.Allowed {
				t.Errorf("a managed split role must stay manageable, denied by %q", d.By)
			}
		}
	}
}

// The Quick Create link for the parent: every parameter but the secret is
// pre-filled, a link naming EventSecret is refused, and the template URL is
// the parent's versioned key.
func TestIntegrationQuickCreateURL(t *testing.T) {
	cfg, err := awsdiscovery.ParseCallbackConfig("", "", "https://authsec-templates.s3.us-east-1.amazonaws.com", "", "")
	if err != nil {
		t.Fatal(err)
	}
	tplURL := cfg.IntegrationTemplateURL()
	if tplURL != "https://authsec-templates.s3.us-east-1.amazonaws.com/aws/integration/"+awsdiscovery.IntegrationTemplateVersion+"/authsec-aws-integration.yaml" {
		t.Fatalf("template URL %s", tplURL)
	}
	params := map[string]string{
		"AuthSecPrincipalArn": "arn:aws:iam::111111111111:role/AuthSec", "CallbackTopicArn": "arn:aws:sns:us-east-1:111111111111:authsec-cb",
		"TemplateBaseUrl": "https://authsec-templates.s3.us-east-1.amazonaws.com", "RequestId": "0b6c7e5e-1111-4222-8333-944444444444",
		"ConnectorId": "1b6c7e5e-1111-4222-8333-944444444444", "NameSuffix": "ab12cd34", "DiscoveryExternalId": strings.Repeat("d", 40),
		"EnforcementExternalId": strings.Repeat("e", 40), "EnforcementNameSuffix": "e1", "RemediationExternalId": "",
		"RemediationNameSuffix": "", "EndpointUrl": "https://app.example/authsec/ingest/aws/events", "EnableMonitoring": "true",
		"MonitoringRegions": "us-east-1,eu-west-1", "CreateTrailIfMissing": "true", "ForwardGuardDuty": "true",
		"EnableGuardDutyIfMissing": "false", "EnableEnforcement": "true", "EnableRemediation": "false", "HistoryDays": "90",
	}
	link, err := awsdiscovery.IntegrationQuickCreateURL("us-east-1", tplURL, awsdiscovery.IntegrationStackName("ab12cd34"), params)
	if err != nil {
		t.Fatal(err)
	}
	frag := link[strings.Index(link, "#/stacks/create/review?")+len("#/stacks/create/review?"):]
	q, err := url.ParseQuery(frag)
	if err != nil || q.Get("stackName") != "AuthSec-Integration-ab12cd34" || q.Get("templateURL") != tplURL ||
		q.Get("param_MonitoringRegions") != "us-east-1,eu-west-1" || q.Get("param_DiscoveryExternalId") != strings.Repeat("d", 40) {
		t.Fatalf("link query %v %v", q, err)
	}
	if strings.Contains(link, "EventSecret") || strings.Contains(link, "aev_") {
		t.Fatal("the link must never carry the secret")
	}
	params["EventSecret"] = "aev_" + strings.Repeat("x", 43)
	if _, err := awsdiscovery.IntegrationQuickCreateURL("us-east-1", tplURL, "AuthSec-Integration-ab12cd34", params); err == nil {
		t.Error("a link naming EventSecret must be refused")
	}
	if _, err := awsdiscovery.IntegrationQuickCreateURL("us-east-1", tplURL, "AuthSec-Integration-x",
		map[string]string{"MemberTemplateUrl": "x"}); err == nil {
		t.Error("an undeclared parameter must be refused")
	}
	empty, _ := awsdiscovery.ParseCallbackConfig("", "", "", "", "")
	if empty.IntegrationTemplateURL() != "" {
		t.Error("no base URL, no template URL")
	}
	declared, noEcho := awsdiscovery.IntegrationTemplateParameters()
	if _, ok := noEcho["EventSecret"]; !ok || len(noEcho) != 1 || len(declared) != 22 {
		t.Errorf("declared %d, NoEcho %v", len(declared), noEcho)
	}
	// AS-411: the DNS query log groups ride in the link like any parameter.
	params["DnsQueryLogGroupArns"] = "arn:aws:logs:us-east-1:111111111111:log-group:/dns/a:*,arn:aws:logs:eu-west-1:111111111111:log-group:/dns/b:*"
	delete(params, "EventSecret")
	link, err = awsdiscovery.IntegrationQuickCreateURL("us-east-1", tplURL, "AuthSec-Integration-ab12cd34", params)
	if err != nil {
		t.Fatal(err)
	}
	q, _ = url.ParseQuery(link[strings.Index(link, "#/stacks/create/review?")+len("#/stacks/create/review?"):])
	if q.Get("param_DnsQueryLogGroupArns") != params["DnsQueryLogGroupArns"] {
		t.Errorf("DnsQueryLogGroupArns in the link: %q", q.Get("param_DnsQueryLogGroupArns"))
	}
}

// AS-411: the parent takes optional DnsQueryLogGroupArns (a
// CommaDelimitedList defaulting to empty, which changes nothing) and hands it
// to Discovery, whose template declares the same parameter.
func TestIntegrationPassesDnsQueryLogGroupsToDiscovery(t *testing.T) {
	tpl := integrationTemplate(t)
	p := enforcetest.Dig(tpl, "Parameters", awsdiscovery.IntegrationParamDnsQueryLogGroupArns)
	if enforcetest.Dig(p, "Type") != "CommaDelimitedList" || enforcetest.Dig(p, "Default") != "" || enforcetest.Dig(p, "NoEcho") != nil {
		t.Errorf("parent DnsQueryLogGroupArns %v", p)
	}
	passed := enforcetest.Dig(tpl, "Resources", awsdiscovery.IntegrationChildDiscovery, "Properties", "Parameters", "DnsQueryLogGroupArns")
	join, _ := enforcetest.Dig(passed, "Fn::Join").([]any)
	if len(join) != 2 || join[0] != "," || sv(join[1]) != "ref:DnsQueryLogGroupArns" {
		t.Errorf("Discovery DnsQueryLogGroupArns = %v, want !Join [',', !Ref DnsQueryLogGroupArns]", passed)
	}
	disc := mustParse(t, "discovery", awsdiscovery.CloudFormationTemplate)
	if enforcetest.Dig(disc, "Parameters", "DnsQueryLogGroupArns", "Type") != "CommaDelimitedList" {
		t.Error("the discovery template must declare DnsQueryLogGroupArns as a CommaDelimitedList")
	}
	// Placed in the console's parameter groups.
	found := false
	for _, g := range enforcetest.Dig(tpl, "Metadata", "AWS::CloudFormation::Interface", "ParameterGroups").([]any) {
		for _, n := range svList(enforcetest.Dig(g, "Parameters")) {
			found = found || n == "DnsQueryLogGroupArns"
		}
	}
	if !found {
		t.Error("DnsQueryLogGroupArns is in no parameter group")
	}
}

// AS-411: what a request or Complete setup may hand to DnsQueryLogGroupArns.
func TestValidateDNSQueryLogGroupARNs(t *testing.T) {
	a := "arn:aws:logs:us-east-1:111122223333:log-group:/aws/route53/resolver-queries:*"
	b := "arn:aws:logs:eu-west-1:111122223333:log-group:dns_logs.v2#x"
	got, err := awsdiscovery.ValidateDNSQueryLogGroupARNs([]string{" " + a + " ", "", b, a}, "")
	if err != nil || !reflect.DeepEqual(got, []string{a, b}) {
		t.Fatalf("valid list: %v %v", got, err)
	}
	if got, err := awsdiscovery.ValidateDNSQueryLogGroupARNs(nil, "111122223333"); err != nil || len(got) != 0 {
		t.Errorf("empty: %v %v", got, err)
	}
	for name, c := range map[string]struct {
		arns    []string
		account string
	}{
		"not an ARN":          {[]string{"/aws/route53/resolver-queries"}, ""},
		"another service":     {[]string{"arn:aws:s3:::dns-logs"}, ""},
		"a log stream":        {[]string{"arn:aws:logs:us-east-1:111122223333:log-group:dns:log-stream:x"}, ""},
		"two accounts":        {[]string{a, "arn:aws:logs:us-east-1:444455556666:log-group:dns:*"}, ""},
		"not the connector's": {[]string{a}, "444455556666"},
		"wildcard name":       {[]string{"arn:aws:logs:us-east-1:111122223333:log-group:*"}, ""},
	} {
		if _, err := awsdiscovery.ValidateDNSQueryLogGroupARNs(c.arns, c.account); err == nil {
			t.Errorf("%s: accepted %v", name, c.arns)
		}
	}
	many := make([]string, awsdiscovery.MaxDNSQueryLogGroupARNs+1)
	for i := range many {
		many[i] = "arn:aws:logs:us-east-1:111122223333:log-group:dns-" + strings.Repeat("x", i+1)
	}
	if _, err := awsdiscovery.ValidateDNSQueryLogGroupARNs(many, ""); err == nil {
		t.Error("more than the maximum must be refused")
	}
}

// Optional: cfn-lint over EVERY template this package ships, when
// AUTHSEC_CFN_LINT names the binary (as TestP3EnfTemplateCfnLint). Any
// finding fails, except W3037 on the model access templates, whose wildcard
// actions (bedrock:Converse*) are deliberate and valid IAM.
func TestAllTemplatesCfnLint(t *testing.T) {
	bin := os.Getenv("AUTHSEC_CFN_LINT")
	if bin == "" {
		t.Skip("AUTHSEC_CFN_LINT not set; cfn-lint not run (structural tests still apply)")
	}
	files, err := filepath.Glob("*.yaml")
	if err != nil || len(files) < 10 {
		t.Fatalf("templates %v %v", files, err)
	}
	for _, f := range files {
		path, _ := filepath.Abs(f)
		args := []string{path}
		if strings.HasPrefix(f, "authsec-model-access-") {
			args = append(args, "--ignore-checks", "W3037")
		}
		out, err := exec.Command(bin, args...).CombinedOutput()
		if err != nil || strings.TrimSpace(string(out)) != "" {
			t.Errorf("cfn-lint %s: %v\n%s", f, err, out)
		}
	}
}
