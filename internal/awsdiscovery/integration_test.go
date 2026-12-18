package awsdiscovery

import (
	"errors"
	"strings"
	"testing"
)

func TestCFNListAcceptsStringAndArray(t *testing.T) {
	var p EventStreamRegistrationProperties
	req, err := ParseRegistrationRequest(`{"RequestType":"Create","RequestId":"r","StackId":"arn:aws:cloudformation:us-east-1:111111111111:stack/s/1",
		"ResponseURL":"https://x","ResourceType":"Custom::AuthSecEventStreamRegistration","LogicalResourceId":"AuthSecEventStreamRegistration",
		"ResourceProperties":{"Regions":"us-east-1, eu-west-1,","RuleArns":["a"," b ",""]}}`,
		EventStreamRegistrationLogicalID, EventStreamRegistrationResourceType, &p)
	if err != nil {
		t.Fatal(err)
	}
	if req.RequestID != "r" || len(p.Regions) != 2 || p.Regions[1] != "eu-west-1" || len(p.RuleArns) != 2 || p.RuleArns[1] != "b" {
		t.Fatalf("parsed %+v %+v", req, p)
	}
}

func TestParseRegistrationRequestRefusesOtherResources(t *testing.T) {
	var p RemediationRegistrationProperties
	_, err := ParseRegistrationRequest(`{"RequestType":"Create","RequestId":"r","StackId":"s","ResponseURL":"u",
		"ResourceType":"Custom::AuthSecRegistration","LogicalResourceId":"AuthSecRegistration"}`,
		RemediationRegistrationLogicalID, RemediationRegistrationResourceType, &p)
	if !errors.Is(err, ErrMalformedCallback) {
		t.Fatalf("err %v", err)
	}
	msg := `{"ResourceType":"Custom::AuthSecEventStreamRegistration","LogicalResourceId":"AuthSecEventStreamRegistration"}`
	if !IsEventStreamRegistration(msg) || IsRemediationRegistration(msg) || IsDiscoveryRegistration(msg) {
		t.Fatal("routing")
	}
}

// The parent's link never carries the event secret (NoEcho) and carries
// only declared parameters.
func TestIntegrationQuickCreateURL(t *testing.T) {
	ok, err := IntegrationQuickCreateURL("us-east-1", "https://b.s3.amazonaws.com/aws/integration/x/authsec-aws-integration.yaml",
		IntegrationStackName("abcd1234"), map[string]string{"RequestId": "r", "ConnectorId": "c", "DiscoveryExternalId": "e"})
	if err != nil || !strings.Contains(ok, "param_RequestId=r") || !strings.Contains(ok, "stackName=AuthSec-Integration-abcd1234") {
		t.Fatalf("link %s %v", ok, err)
	}
	if _, err := IntegrationQuickCreateURL("us-east-1", "https://b/x.yaml", "AuthSec-Integration-a", map[string]string{"EventSecret": "aev_x"}); err == nil {
		t.Fatal("EventSecret accepted")
	}
	if _, err := IntegrationQuickCreateURL("us-east-1", "https://b/x.yaml", "AuthSec-Integration-a", map[string]string{"Typo": "x"}); err == nil {
		t.Fatal("undeclared parameter accepted")
	}
}

func TestSessionFlowDataKeys(t *testing.T) {
	d := SessionFlowData()
	for _, k := range []string{DataTrailAction, DataGuardDutyAction, DataCreateTrail, DataEnableGuardDutyDetector} {
		if d[k] == "" {
			t.Fatalf("missing %s", k)
		}
	}
}

func TestIntegrationParentIsNotAnEventStreamStack(t *testing.T) {
	parent := cfnStack{Parameters: []cfnParameter{{Key: "ConnectorId", Value: "c"}, {Key: "DiscoveryExternalId", Value: "e"}}}
	member := cfnStack{Parameters: []cfnParameter{{Key: "ConnectorId", Value: "c"}}}
	if isEventStreamMember(parent, "c") || !isEventStreamMember(member, "c") {
		t.Fatal("parent misclassified")
	}
}
