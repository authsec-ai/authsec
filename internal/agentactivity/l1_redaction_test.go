package agentactivity

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

// SecOps L1 (PR #114 review item 4): the activity row runs the evidence
// record's redactor, whatever built the event -- here an event that never
// went through the CloudTrail parser, so every planted value is still raw.
func TestL1FromCloudTrailRedactsLikeTheEvidenceRecord(t *testing.T) {
	const tok = "ghp_L1plantedMarker0123456789abcdefABCDEF"
	const key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	// A session name cannot hold "/": the same shape without it.
	const sess = "wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY12"
	e := agentruntime.Event{EventID: "l1-act", EventTime: time.Now().UTC(), EventSource: "ssm.amazonaws.com", EventName: "GetParameter",
		EventType: "AwsApiCall", AccountID: "111111111111", Region: "us-east-1", SourceIP: "198.51.100.1",
		UserAgent:    "aws-cli/2 token=" + tok,
		PrincipalARN: "arn:aws:sts::111111111111:assumed-role/agent/" + sess, SessionName: sess,
		RequestFacts: map[string]string{agentruntime.FactParameter: "/app/token=" + tok, agentruntime.FactSecretID: "prod/" + key,
			agentruntime.FactRoleARN: "arn:aws:iam::111111111111:role/x?password=" + tok},
		Resources: []string{"arn:aws:ssm:us-east-1:111111111111:parameter/app/" + key,
			"arn:aws:secretsmanager:us-east-1:111111111111:secret:prod/" + tok + "-AbCdEf"}}
	before, _ := json.Marshal(e)
	act, ok := FromCloudTrail(e)
	if !ok {
		t.Fatal("not activity")
	}
	raw, _ := json.Marshal(act)
	for _, m := range []string{tok, key, sess, "L1plantedMarker", "bPxRfiCY"} {
		if strings.Contains(string(raw), m) {
			t.Errorf("activity keeps %q: %s", m, raw)
		}
	}
	// What is kept equals the evidence record's value.
	rec := agentruntime.NewEvidenceRecord(e, "test", uuid.Nil, time.Now())
	facts := act.Attrs["request_facts"].(map[string]any)
	for k, v := range rec.Facts {
		if facts[k] != v {
			t.Errorf("fact %s: activity %v, evidence %q", k, facts[k], v)
		}
	}
	if facts[agentruntime.FactParameter] != "/app/token=[redacted]" {
		t.Errorf("parameter: %v", facts[agentruntime.FactParameter])
	}
	res := act.Attrs["resources"].([]any)
	for i, r := range rec.Resources {
		if res[i] != r {
			t.Errorf("resource %d: activity %v, evidence %q", i, res[i], r)
		}
	}
	if act.ResourceRef != rec.Resources[0] || act.Attrs["user_agent"] != rec.UserAgent || act.Attrs["principal_arn"] != rec.PrincipalARN {
		t.Errorf("ref %q ua %v principal %v", act.ResourceRef, act.Attrs["user_agent"], act.Attrs["principal_arn"])
	}
	// The caller's event (shared with the other sinks) is untouched.
	if after, _ := json.Marshal(e); string(after) != string(before) {
		t.Error("FromCloudTrail changed the caller's event")
	}
}
