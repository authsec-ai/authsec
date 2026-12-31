package services

import (
	"testing"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/awsremediate"
)

func TestRemediationDetectIaC(t *testing.T) {
	cases := []struct {
		tags        map[string]string
		managed     bool
		tool, stack string
	}{
		{map[string]string{"aws:cloudformation:stack-name": "agents-prod"}, true, "cloudformation", "agents-prod"},
		{map[string]string{"ManagedBy": "Terraform"}, true, "terraform", ""},
		{map[string]string{"terraform:workspace": "prod"}, true, "terraform", ""},
		{map[string]string{"tf_module": "iam"}, true, "terraform", ""},
		{map[string]string{"ManagedBy": "AuthSec", "owner": "terraform-team"}, false, "", ""},
		{nil, false, "", ""},
	}
	for i, c := range cases {
		got := detectIaC(c.tags)
		if got.Managed != c.managed || got.Tool != c.tool || got.Stack != c.stack {
			t.Errorf("case %d %v: %+v", i, c.tags, got)
		}
	}
}

func TestRemediationExternalIDDomains(t *testing.T) {
	ws := [16]byte{1}
	ext, err := MintRemediationExternalID(ws)
	if err != nil {
		t.Fatal(err)
	}
	if VerifyRemediationExternalID(ws, ext) != nil {
		t.Fatal("own id refused")
	}
	if VerifyEnforcementExternalID(ws, ext) == nil {
		t.Fatal("a remediation ExternalId verifies as an enforcement one")
	}
	enf, _ := MintEnforcementExternalID(ws)
	if VerifyRemediationExternalID(ws, enf) == nil {
		t.Fatal("an enforcement ExternalId verifies as a remediation one")
	}
}

// AS-207: a new policy's change event is matched by the policy's name.
func TestCreatePolicyEventNamesItsPolicy(t *testing.T) {
	want := remStepFacts(awsremediate.Step{Op: awsremediate.OpCreatePolicy, After: map[string]any{"name": "ReadLicenses"}})
	for _, c := range []struct {
		recorded string
		matched  int
		differs  bool
	}{{"ReadLicenses", 1, false}, {"SomeoneElses", 0, true}, {"", 0, false}} {
		matched, differs := remFactsMatch(want, map[string]string{agentruntime.FactPolicyName: c.recorded})
		if matched != c.matched || differs != c.differs {
			t.Errorf("%q: matched %d, another policy's %v; want %d, %v", c.recorded, matched, differs, c.matched, c.differs)
		}
	}
}
