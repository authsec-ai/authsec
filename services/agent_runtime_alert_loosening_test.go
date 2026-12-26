package services

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
)

// Every code the comparison can write reads as a sentence: no rule id, no
// field name, and the new value before the old one.
func TestRuleLooseningReadsAsSentences(t *testing.T) {
	cur, next := DefaultAgentAlertSettings(), DefaultAgentAlertSettings()
	for _, id := range detect.All {
		c := cur.Detections[string(id)]
		c.Enabled, c.Severity = true, "high"
		n := c
		n.Enabled, n.Severity = false, "low"
		n.N, n.Minutes, n.K = c.N+2, c.Minutes-1, c.K+1
		cur.Detections[string(id)], next.Detections[string(id)] = c, n
	}
	cur.SlackEnabled, next.SlackEnabled = true, false
	next.DedupeWindowMinutes = cur.DedupeWindowMinutes + 30
	next.RetentionDays = cur.RetentionDays - 1
	codes := agentAlertLoosening(cur, next)
	for _, field := range []string{": disabled", " n ", " minutes ", " k ", " severity ", "slack", "dedupe_window_minutes", "retention_days"} {
		if !strings.Contains(strings.Join(codes, "\n"), field) {
			t.Fatalf("no %q among %v", field, codes)
		}
	}
	raw, err := json.Marshal(codes)
	if err != nil {
		t.Fatal(err)
	}
	var words []string
	out, err := json.Marshal(AgentRuleLoosening(raw))
	if err != nil || json.Unmarshal(out, &words) != nil || len(words) != len(codes) {
		t.Fatalf("%v: %s", err, out)
	}
	for i, w := range words {
		if w == codes[i] || strings.Contains(w, "_") || strings.Contains(w, "R-") || strings.Contains(w, "%!") {
			t.Errorf("%q reads %q", codes[i], w)
		}
	}
	for code, want := range map[string]string{
		"D1: disabled":              `"Read a secret" is off`,
		"D5: n raised from 3 to 5":  `"` + detect.Name("D5") + `" needs 5 matching calls, not 3`,
		"slack: disabled":           "Alerts are not sent to Slack",
		"something new from a to b": "something new from a to b",
	} {
		if got := looseningSentence(code); got != want {
			t.Errorf("%q = %q, want %q", code, got, want)
		}
	}
	if got, _ := json.Marshal(AgentRuleLoosening(nil)); string(got) != "[]" {
		t.Errorf("nothing loosened = %s", got)
	}
}
