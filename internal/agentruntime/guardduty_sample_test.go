package agentruntime

import (
	"encoding/json"
	"testing"
)

// P3 health §H.6: GuardDuty sample findings are recognised in every form
// GuardDuty writes service.additionalInfo.
func TestGuardDutySampleForms(t *testing.T) {
	for _, c := range []struct {
		info string
		want bool
	}{
		{`{"sample": true}`, true},
		{`{"sample": "true"}`, true},
		{`{"value": "{\"sample\":true}", "type": "default"}`, true},
		{`{"value": "{\"sample\":false}", "type": "default"}`, false},
		{`{"value": "{}", "type": "default"}`, false},
		{`{"sample": false}`, false},
		{`{}`, false},
		{``, false},
		{`"sample"`, false},
	} {
		if got := guardDutySample(json.RawMessage(c.info)); got != c.want {
			t.Errorf("%s: %v, want %v", c.info, got, c.want)
		}
	}
	raw := []byte(`{"version":"0","id":"x","detail-type":"GuardDuty Finding","source":"aws.guardduty","account":"111111111111",
		"region":"us-east-1","detail":{"id":"f1","type":"Recon:IAMUser/MaliciousIPCaller","severity":5,"accountId":"111111111111",
		"updatedAt":"2026-12-17T10:00:00Z","service":{"count":1,"additionalInfo":{"value":"{\"sample\":true}","type":"default"}}}}`)
	f, err := ParseGuardDutyFinding(raw)
	if err != nil || !f.Sample {
		t.Fatalf("parsed sample %v %+v", err, f)
	}
}
