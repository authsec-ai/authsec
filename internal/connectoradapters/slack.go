package connectoradapters

import (
	"context"
	"encoding/json"
	"fmt"
)

func init() { Register(&slackAdapter{}) }

// slackAdapter implements Slack actions. Endpoints are fixed (SSRF guard).
type slackAdapter struct{}

func (a *slackAdapter) Key() string { return "slack" }

func (a *slackAdapter) Execute(ctx context.Context, cred Credential, req Request) (*Result, error) {
	switch req.ActionKey {
	case "postMessage":
		channel, err := requiredString(req.Input, "channel")
		if err != nil {
			return nil, err
		}
		text, err := requiredString(req.Input, "text")
		if err != nil {
			return nil, err
		}
		// Fixed Slack Web API endpoint; token injected as Bearer.
		res, err := doJSON(ctx, "POST", "https://slack.com/api/chat.postMessage", cred, map[string]interface{}{
			"channel": channel,
			"text":    text,
		})
		if err != nil {
			return nil, err
		}
		// Slack answers 200 to a refused message too; "ok" is the outcome.
		var body struct {
			OK bool `json:"ok"`
		}
		res.OK = res.OK && json.Unmarshal(res.Body, &body) == nil && body.OK
		return res, nil
	default:
		return nil, fmt.Errorf("unknown slack action %q", req.ActionKey)
	}
}
