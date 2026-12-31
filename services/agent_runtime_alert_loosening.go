package services

import (
	"encoding/json"
	"fmt"
	"regexp"

	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
)

// What a rule version loosens, for the person who approves it. The stored and
// audited record is a stable code per change ("D5: n raised from 3 to 5",
// agentAlertLoosening); answers carry a sentence with the rule's own name, so
// every version ever stored reads the same.

// AgentRuleLoosening is agent_detection_rule_version.loosening: codes in the
// database, sentences in JSON.
type AgentRuleLoosening json.RawMessage

// Codes are the stored codes ([] when nothing was loosened).
func (l AgentRuleLoosening) Codes() []string {
	out := []string{}
	if json.Unmarshal(l, &out) != nil || out == nil {
		return []string{}
	}
	return out
}

// MarshalJSON writes the sentences.
func (l AgentRuleLoosening) MarshalJSON() ([]byte, error) {
	return json.Marshal(agentRuleLooseningWords(l.Codes()))
}

var (
	looseningOffRe    = regexp.MustCompile(`^(\S+): disabled$`)
	looseningChangeRe = regexp.MustCompile(`^(?:(\S+): )?(\w+) (?:raised|lowered) from (\S+) to (\S+)$`)
)

// looseningSentences are the sentences of a changed value: the rule's name
// (rules only), the new value and the old one.
var looseningSentences = map[string]string{
	"n":                     `"%s" needs %s matching calls, not %s`,
	"minutes":               `"%s" looks at %s minutes at a time, not %s`,
	"k":                     `"%s" needs %s times the usual level, not %s`,
	"severity":              `"%s" raises %s alerts, not %s`,
	"dedupe_window_minutes": `Repeat alerts are grouped for %s minutes, not %s`,
	"retention_days":        `Alerts are kept for %s days, not %s`,
}

// agentRuleLooseningWords says each code in words. One it does not know is
// passed on as stored, never dropped.
func agentRuleLooseningWords(codes []string) []string {
	out := make([]string, 0, len(codes))
	for _, code := range codes {
		out = append(out, looseningSentence(code))
	}
	return out
}

func looseningSentence(code string) string {
	if m := looseningOffRe.FindStringSubmatch(code); m != nil {
		if m[1] == "slack" {
			return "Alerts are not sent to Slack"
		}
		return fmt.Sprintf(`"%s" is off`, detect.Name(detect.ID(m[1])))
	}
	m := looseningChangeRe.FindStringSubmatch(code)
	if m == nil {
		return code
	}
	format, ok := looseningSentences[m[2]]
	switch {
	case !ok:
		return code
	case m[1] == "":
		return fmt.Sprintf(format, m[4], m[3])
	}
	return fmt.Sprintf(format, detect.Name(detect.ID(m[1])), m[4], m[3])
}
