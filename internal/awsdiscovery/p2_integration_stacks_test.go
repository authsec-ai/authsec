package awsdiscovery

import "testing"

// The AuthSec integration stack (the parent) carries ConnectorId but no
// MemberTemplateUrl; it is neither an event stream region stack nor the
// launcher. Its Monitoring child is the launcher, and the StackSet's region
// stacks are members, as for a stand-alone launch (design §9).
func TestEventStreamStackKindIntegrationParent(t *testing.T) {
	p := func(kv ...string) []cfnParameter {
		var out []cfnParameter
		for i := 0; i+1 < len(kv); i += 2 {
			out = append(out, cfnParameter{Key: kv[i], Value: kv[i+1]})
		}
		return out
	}
	const conn = "0b6c7e5e-1111-4222-8333-944444444444"
	parent := cfnStack{StackName: IntegrationStackName("ab12cd34"), Parameters: p(
		"ConnectorId", conn, "TemplateBaseUrl", "https://t.s3.amazonaws.com", "DiscoveryExternalId", "x", "RequestId", "x",
		"EnableMonitoring", "true")}
	launcher := cfnStack{StackName: "AuthSec-Integration-ab12cd34-Monitoring-1ABC", Parameters: p(
		"ConnectorId", conn, "MemberTemplateUrl", "https://t.s3.amazonaws.com/aws/agent-runtime/v/authsec-agent-event-stream.yaml")}
	member := cfnStack{StackName: "StackSet-AuthSecEventStream-" + conn + "-1", Parameters: p("ConnectorId", conn)}
	other := cfnStack{StackName: "x", Parameters: p("ConnectorId", "someone-else")}

	for _, c := range []struct {
		name             string
		st               cfnStack
		member, launcher bool
	}{
		{"parent", parent, false, false},
		{"monitoring child (launcher)", launcher, false, true},
		{"region stack", member, true, false},
		{"another connector's stack", other, false, false},
	} {
		if got := isEventStreamMember(c.st, conn); got != c.member {
			t.Errorf("%s: member=%v, want %v", c.name, got, c.member)
		}
		if got := isEventStreamLauncher(c.st, conn); got != c.launcher {
			t.Errorf("%s: launcher=%v, want %v", c.name, got, c.launcher)
		}
	}
	// The parameter that tells the parent apart is declared by the parent and
	// by no child.
	declared, _ := IntegrationTemplateParameters()
	if _, ok := declared[IntegrationParamDiscoveryExternalId]; !ok {
		t.Fatal("the parent must declare DiscoveryExternalId")
	}
	for name, tpl := range map[string]string{"discovery": CloudFormationTemplate, "region": AgentEventStreamTemplate,
		"stackset": AgentEventStreamStackSetTemplate, "enforcement v2": EnforcementCloudFormationTemplateV2,
		"remediation": RemediationCloudFormationTemplate} {
		d, _ := scanTemplateParameters(tpl)
		if _, ok := d[IntegrationParamDiscoveryExternalId]; ok {
			t.Errorf("%s declares DiscoveryExternalId: its stacks would read as the integration stack", name)
		}
	}
}
