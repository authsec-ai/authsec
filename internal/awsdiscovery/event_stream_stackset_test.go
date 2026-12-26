package awsdiscovery_test

import (
	"net/url"
	"sort"
	"strings"
	"testing"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/awsenforce/enforcetest"
)

// SecOps C1 (SPEC-authsec-iga-backend.md §6.1): the event stream across every
// region from one launch, the one trail, the optional GuardDuty rule, and
// Quick Create links that never carry the secret. Structural: cfn-lint is not
// available on the build machine, so the templates are parsed and their
// resources, parameters and conditions asserted here.

func TestEventStreamGuardDutyRule(t *testing.T) {
	tpl := parseAgentTemplate(t, "event stream", awsdiscovery.AgentEventStreamTemplate)
	if d := enforcetest.Dig(tpl, "Parameters", "ForwardGuardDutyFindings", "Default"); d != "false" {
		t.Fatalf("ForwardGuardDutyFindings default %v, want 'false' (an option)", d)
	}
	rule := enforcetest.Dig(tpl, "Resources", "AuthSecGuardDutyRule")
	if enforcetest.Dig(rule, "Type") != "AWS::Events::Rule" || enforcetest.Dig(rule, "Condition") != "GuardDutyCond" {
		t.Fatalf("GuardDuty rule must be a separate, conditional rule: %v", rule)
	}
	pat := enforcetest.Dig(rule, "Properties", "EventPattern")
	if s := strs(enforcetest.Dig(pat, "source")); len(s) != 1 || s[0] != "aws.guardduty" {
		t.Errorf("source %v", s)
	}
	if dt := strs(enforcetest.Dig(pat, "detail-type")); len(dt) != 1 || dt[0] != "GuardDuty Finding" {
		t.Errorf("detail-type %v", dt)
	}
	// Same API destination and invoke role as the CloudTrail rule.
	tgt := enforcetest.Dig(rule, "Properties", "Targets", 0)
	if a, _ := enforcetest.Dig(tgt, "Arn", "Fn::GetAtt").([]any); len(a) == 0 || a[0] != "AuthSecEventApiDestination" {
		t.Errorf("target %v", tgt)
	}
	if enforcetest.Dig(tgt, "DeadLetterConfig") == nil {
		t.Error("GuardDuty deliveries need the dead-letter queue too")
	}
	// The invoke role trusts the three rules (selection, forward-all,
	// GuardDuty) and nothing else.
	src := enforcetest.Dig(tpl, "Resources", "AuthSecEventInvokeRole", "Properties", "AssumeRolePolicyDocument",
		"Statement", 0, "Condition", "StringEquals", "aws:SourceArn")
	arns, _ := src.([]any)
	if len(arns) != 3 || !strings.Contains(enforcetest.Dig(arns[1], "Fn::Sub").(string), "rule/AuthSecAgentRuntimeAll-") ||
		!strings.Contains(enforcetest.Dig(arns[2], "Fn::Sub").(string), "rule/AuthSecGuardDuty-") {
		t.Errorf("invoke role trust: %v", src)
	}
	if strings.Contains(awsdiscovery.AgentEventStreamTemplate, "within about a minute") {
		t.Error("the template must not promise a delivery time")
	}
	if !strings.Contains(awsdiscovery.AgentEventStreamTemplate, "EXACTLY ONE region") {
		t.Error("CreateTrail must warn about duplicate trails")
	}
}

func TestEventStreamStackSetTemplate(t *testing.T) {
	tpl := parseAgentTemplate(t, "stackset", awsdiscovery.AgentEventStreamStackSetTemplate)

	// Parameters: the secret is NoEcho and the trail defaults off.
	if enforcetest.Dig(tpl, "Parameters", "EventSecret", "NoEcho") != true {
		t.Error("EventSecret must be NoEcho")
	}
	for _, p := range []string{"CreateTrail", "ForwardGuardDutyFindings", "DataEventsS3"} {
		if d := enforcetest.Dig(tpl, "Parameters", p, "Default"); d != "false" {
			t.Errorf("%s default %v, want 'false'", p, d)
		}
	}
	if enforcetest.Dig(tpl, "Parameters", "Regions", "Type") != "CommaDelimitedList" {
		t.Error("Regions must be a CommaDelimitedList")
	}

	ss := enforcetest.Dig(tpl, "Resources", "AuthSecEventStreamStackSet")
	if enforcetest.Dig(ss, "Type") != "AWS::CloudFormation::StackSet" {
		t.Fatalf("no StackSet: %v", ss)
	}
	props := enforcetest.Dig(ss, "Properties")
	if enforcetest.Dig(props, "PermissionModel") != "SELF_MANAGED" {
		t.Errorf("permission model %v", enforcetest.Dig(props, "PermissionModel"))
	}
	if r, _ := enforcetest.Dig(props, "TemplateURL", "Ref").(string); r != "MemberTemplateUrl" {
		t.Errorf("StackSet must deploy the member template URL, got %v", enforcetest.Dig(props, "TemplateURL"))
	}
	if a, _ := enforcetest.Dig(props, "AdministrationRoleARN", "Fn::GetAtt").([]any); len(a) == 0 || a[0] != "AuthSecStackSetAdministrationRole" {
		t.Errorf("administration role %v", enforcetest.Dig(props, "AdministrationRoleARN"))
	}
	if r, _ := enforcetest.Dig(props, "ExecutionRoleName", "Ref").(string); r != "AuthSecStackSetExecutionRole" {
		t.Errorf("execution role %v", enforcetest.Dig(props, "ExecutionRoleName"))
	}
	// CreateTrail is 'false' for every stack instance, whatever the launch
	// parameter: the one trail lives in this stack.
	params, _ := enforcetest.Dig(props, "Parameters").([]any)
	got := map[string]any{}
	for _, p := range params {
		got[enforcetest.Dig(p, "ParameterKey").(string)] = enforcetest.Dig(p, "ParameterValue")
	}
	if got["CreateTrail"] != "false" {
		t.Fatalf("StackSet instances must get CreateTrail 'false', got %v", got["CreateTrail"])
	}
	// Every parameter the StackSet passes is declared by the member template.
	declared, _ := awsdiscovery.EventStreamTemplateParameters(awsdiscovery.EventStreamVariantRegion)
	keys := make([]string, 0, len(got))
	for k := range got {
		keys = append(keys, k)
		if _, ok := declared[k]; !ok {
			t.Errorf("StackSet passes %s, which the member template does not declare", k)
		}
	}
	sort.Strings(keys)
	for _, need := range []string{"ConnectorId", "EndpointUrl", "EventSecret", "ForwardGuardDutyFindings"} {
		if _, ok := got[need]; !ok {
			t.Errorf("StackSet does not pass %s (has %v)", need, keys)
		}
	}
	// One account (this one), regions from the planner.
	grp := enforcetest.Dig(props, "StackInstancesGroup", 0)
	if acc, _ := enforcetest.Dig(grp, "DeploymentTargets", "Accounts", 0, "Ref").(string); acc != "AWS::AccountId" {
		t.Errorf("deployment target %v", enforcetest.Dig(grp, "DeploymentTargets"))
	}
	if enforcetest.Dig(grp, "Regions", "Fn::Split") == nil {
		t.Errorf("regions must come from the region plan: %v", enforcetest.Dig(grp, "Regions"))
	}
	if enforcetest.Dig(props, "OperationPreferences", "FailureTolerancePercentage") != 100 {
		t.Error("one failing region must not roll back the others")
	}

	// The trail exists only when asked for, once.
	for _, r := range []string{"AuthSecTrail", "AuthSecTrailBucket", "AuthSecTrailBucketPolicy"} {
		if c := enforcetest.Dig(tpl, "Resources", r, "Condition"); c != "CreateTrailCond" {
			t.Errorf("%s must be conditional on CreateTrail, got %v", r, c)
		}
	}
	if enforcetest.Dig(tpl, "Resources", "AuthSecTrail", "Properties", "IsMultiRegionTrail") != true {
		t.Error("the one trail must be multi-region")
	}

	// The administration role may only assume the execution role.
	adm := enforcetest.Dig(tpl, "Resources", "AuthSecStackSetAdministrationRole", "Properties", "Policies", 0, "PolicyDocument", "Statement")
	if st, _ := adm.([]any); len(st) != 1 || enforcetest.Dig(st[0], "Action") != "sts:AssumeRole" ||
		!strings.Contains(enforcetest.Dig(st[0], "Resource", "Fn::Sub").(string), "role/AuthSecStreamExec-") {
		t.Errorf("administration role policy: %v", adm)
	}
	// The execution role grants no wildcard action except on the stack
	// instances themselves, and never iam:* or AdministratorAccess.
	exe := enforcetest.Dig(tpl, "Resources", "AuthSecStackSetExecutionRole", "Properties")
	// The execution role creates every event rule the member template has, by
	// exact name: the selection rule, the forward-all rule (AS-356; its first
	// deployment rolled back on events:DescribeRule) and the GuardDuty rule.
	{
		member, err := enforcetest.ParseTemplate(awsdiscovery.AgentEventStreamTemplate)
		if err != nil {
			t.Fatal(err)
		}
		var allowed []string
		for _, st := range enforcetest.Dig(exe, "Policies", 0, "PolicyDocument", "Statement").([]any) {
			if sid, _ := enforcetest.Dig(st, "Sid").(string); sid != "Rules" {
				continue
			}
			for _, r := range enforcetest.Dig(st, "Resource").([]any) {
				if sub, ok := enforcetest.Dig(r, "Fn::Sub").(string); ok {
					allowed = append(allowed, sub)
				}
			}
		}
		for name, res := range member["Resources"].(map[string]any) {
			if enforcetest.Dig(res, "Type") != "AWS::Events::Rule" {
				continue
			}
			ruleName, _ := enforcetest.Dig(res, "Properties", "Name", "Fn::Sub").(string)
			ok := false
			for _, a := range allowed {
				if strings.HasSuffix(a, ":rule/"+ruleName) {
					ok = true
				}
			}
			if !ok {
				t.Errorf("member rule %s (%s) is not in the execution role's Rules statement %v", name, ruleName, allowed)
			}
		}
	}
	if enforcetest.Dig(exe, "ManagedPolicyArns") != nil {
		t.Error("execution role must carry no managed policy")
	}
	stmts, _ := enforcetest.Dig(exe, "Policies", 0, "PolicyDocument", "Statement").([]any)
	for _, s := range stmts {
		sid, _ := enforcetest.Dig(s, "Sid").(string)
		for _, a := range append(strs(enforcetest.Dig(s, "Action")), strFrom(enforcetest.Dig(s, "Action"))) {
			if strings.HasSuffix(a, ":*") && sid != "StackInstances" || a == "*" || a == "iam:*" {
				t.Errorf("execution role statement %s grants %s", sid, a)
			}
		}
	}
	if !strings.Contains(awsdiscovery.AgentEventStreamStackSetTemplate, "ec2:DescribeRegions") {
		t.Error("the region planner must list enabled regions")
	}
	if strings.Contains(awsdiscovery.AgentEventStreamStackSetTemplate, "within about a minute") {
		t.Error("no delivery-time promise")
	}
}

func strFrom(v any) string {
	s, _ := v.(string)
	return s
}

func TestEventStreamQuickCreateURL(t *testing.T) {
	cfg, err := awsdiscovery.ParseCallbackConfig("", "", "https://authsec-templates.s3.us-east-1.amazonaws.com", "", "")
	if err != nil {
		t.Fatal(err)
	}
	ssURL := cfg.EventStreamTemplateURLFor(awsdiscovery.EventStreamVariantStackSet)
	member := cfg.EventStreamTemplateURLFor(awsdiscovery.EventStreamVariantRegion)
	if !strings.HasSuffix(ssURL, "/aws/agent-runtime/"+awsdiscovery.AgentEventStreamTemplateVersion+"/authsec-agent-event-stream-stackset.yaml") ||
		!strings.HasSuffix(member, "/authsec-agent-event-stream.yaml") {
		t.Fatalf("template URLs %s %s", ssURL, member)
	}
	link, err := awsdiscovery.EventStreamQuickCreateURL(awsdiscovery.EventStreamVariantStackSet, "us-east-1", ssURL,
		"AuthSec-EventStream-abcd1234", map[string]string{
			"EndpointUrl": "https://app.example/authsec/ingest/aws/events", "ConnectorId": "0b6c7e5e-1111-4222-8333-944444444444",
			"MemberTemplateUrl": member,
		})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(link, "https://us-east-1.console.aws.amazon.com/cloudformation/home?region=us-east-1#/stacks/create/review?") {
		t.Fatalf("link %s", link)
	}
	frag := link[strings.Index(link, "?region=us-east-1#/stacks/create/review?")+len("?region=us-east-1#/stacks/create/review?"):]
	q, err := url.ParseQuery(frag)
	if err != nil || q.Get("param_MemberTemplateUrl") != member || q.Get("templateURL") != ssURL {
		t.Fatalf("link query %v %v", q, err)
	}
	if strings.Contains(link, "EventSecret") || strings.Contains(link, "aev_") {
		t.Fatal("the link must never carry the secret")
	}
	// The secret is NoEcho: naming it is refused for both variants.
	for _, v := range []string{awsdiscovery.EventStreamVariantStackSet, awsdiscovery.EventStreamVariantRegion} {
		if _, err := awsdiscovery.EventStreamQuickCreateURL(v, "us-east-1", ssURL, "AuthSec-EventStream-x",
			map[string]string{"EventSecret": "aev_x"}); err == nil {
			t.Errorf("%s: a link naming EventSecret must be refused", v)
		}
	}
	if _, err := awsdiscovery.EventStreamQuickCreateURL(awsdiscovery.EventStreamVariantRegion, "us-east-1", member,
		"AuthSec-EventStream-x", map[string]string{"MemberTemplateUrl": member}); err == nil {
		t.Error("an undeclared parameter must be refused")
	}
	if _, err := awsdiscovery.EventStreamQuickCreateURL(awsdiscovery.EventStreamVariantRegion, "us-gov-west-1", member,
		"AuthSec-EventStream-x", nil); err == nil {
		t.Error("GovCloud must be refused")
	}
	empty, _ := awsdiscovery.ParseCallbackConfig("", "", "", "", "")
	if empty.EventStreamTemplateURLFor(awsdiscovery.EventStreamVariantStackSet) != "" {
		t.Error("no base URL, no template URL")
	}
}
