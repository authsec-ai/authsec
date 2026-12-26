package awsdiscovery

import (
	"errors"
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
