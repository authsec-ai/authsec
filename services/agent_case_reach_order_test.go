package services

import (
	"fmt"
	"testing"
)

// A case citing many session keys of one role still walks the role (AS-530):
// long-term keys first (each walks its user once), then identities, then
// session keys, so the subject cap never cuts the role off.
func TestCaseReachWalksIdentitiesBeforeSessionKeys(t *testing.T) {
	var targets []agentCaseReachTarget
	for i := 0; i < 50; i++ {
		targets = append(targets, agentCaseReachTarget{kind: "access_key", ref: fmt.Sprintf("ASIAEXAMPLE%09d", i)})
	}
	targets = append(targets,
		agentCaseReachTarget{kind: "access_key", ref: "AKIAEXAMPLE000000001"},
		agentCaseReachTarget{kind: "identity", ref: "arn:aws:iam::111122223333:role/shared-role"})
	got := orderAgentCaseReachTargets(targets)
	if got[0].ref != "AKIAEXAMPLE000000001" || got[1].kind != "identity" {
		t.Fatalf("first two = %+v %+v, want the long-term key then the role", got[0], got[1])
	}
	capped := got[:agentCaseReachMaxSubjects]
	if capped[1].kind != "identity" {
		t.Fatalf("the role is cut off by the cap")
	}
	if got[2].ref != "ASIAEXAMPLE000000000" || got[len(got)-1].ref != "ASIAEXAMPLE000000049" {
		t.Fatalf("session keys keep their order: %s .. %s", got[2].ref, got[len(got)-1].ref)
	}
}
