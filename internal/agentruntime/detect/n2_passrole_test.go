package detect

import (
	"strings"
	"testing"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

// SecOps N2 (PR #114 review §2): attaching an instance profile to a running
// instance is PassRole use, and D3 learns the profile's ROLE, resolved from
// the inventory, not the profile.
func TestN2PassRoleThroughInstanceProfileAssociation(t *testing.T) {
	const profile = "arn:aws:iam::111111111111:instance-profile/web"
	const role = "arn:aws:iam::111111111111:role/web-admin"
	for _, name := range []string{"AssociateIamInstanceProfile", "ReplaceIamInstanceProfileAssociation", "RunInstances"} {
		raw := `{"eventVersion":"1.09","eventID":"n2-` + name + `","eventTime":"2026-11-27T12:00:00Z","eventSource":"ec2.amazonaws.com",
			"eventName":"` + name + `","eventType":"AwsApiCall","awsRegion":"us-east-1","recipientAccountId":"111111111111",
			"userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::111111111111:user/u","accountId":"111111111111","accessKeyId":"AKIAEXAMPLEKEY000001"},
			"requestParameters":{"instanceId":"i-0abc","associationId":"iip-assoc-1","iamInstanceProfile":{"arn":"` + profile + `"}}}`
		e, err := agentruntime.ParseCloudTrailRecord([]byte(raw))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if e.RequestFacts[agentruntime.FactInstanceProfile] != profile {
			t.Fatalf("%s: instance profile fact %q", name, e.RequestFacts[agentruntime.FactInstanceProfile])
		}
		e.EventTime = c4Now
		// Resolved: D3 names (and learns) the role.
		x := EvalContext{ProfileRoles: func(account, p string) []string {
			if account == "111111111111" && p == profile {
				return []string{role}
			}
			return nil
		}}
		b := settled()
		fs := crun(b, x, e)
		if !chas(fs, D3) || !strings.Contains(fs[0].Detail, "passed role "+role+" through instance profile "+profile) {
			t.Fatalf("%s: D3 %v", name, fs)
		}
		// The role is what was learned: the same role through Lambda is not new.
		lambda := cfacts(cev("lambda.amazonaws.com", "UpdateFunctionConfiguration20150331v2", c4Now), agentruntime.FactLambdaChange, "role",
			agentruntime.FactPassedRole, role)
		lambda.EventName = "UpdateFunctionConfiguration20150331v2"
		b.learn(KindAction, api(lambda), c4Now)
		if chas(crun(b, x, lambda), D3) {
			t.Errorf("%s: the role passed again through Lambda raised D3 (the profile, not the role, was learned)", name)
		}
		// Unresolved: the profile itself, saying so.
		fs = crun(settled(), EvalContext{}, e)
		if !chas(fs, D3) || !strings.Contains(fs[0].Detail, "its role is not in the inventory") {
			t.Errorf("%s: unresolved D3 %v", name, fs)
		}
	}
	// An EC2 call that does not attach a profile carries no fact.
	raw := `{"eventVersion":"1.09","eventID":"n2-describe","eventTime":"2026-11-27T12:00:00Z","eventSource":"ec2.amazonaws.com",
		"eventName":"DescribeIamInstanceProfileAssociations","eventType":"AwsApiCall","awsRegion":"us-east-1","recipientAccountId":"111111111111",
		"userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::111111111111:user/u","accountId":"111111111111"},
		"requestParameters":{"iamInstanceProfile":{"arn":"` + profile + `"}}}`
	if e, err := agentruntime.ParseCloudTrailRecord([]byte(raw)); err != nil || e.RequestFacts[agentruntime.FactInstanceProfile] != "" {
		t.Errorf("a describe call kept a PassRole fact: %v %v", err, e.RequestFacts)
	}
}
