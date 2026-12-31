package connectoradapters

import (
	"context"
	"encoding/json"
	"fmt"
)

func init() { Register(&slackAdapter{}) }

// slackAdapter implements Slack actions. Endpoints are fixed (SSRF guard).
type slackAdapter struct{}

// slackRefusals are the chat.postMessage errors that mean nothing was posted.
// Any other (internal_error, fatal_error, request_timeout, service_unavailable,
// one not known here) may come after the message went out.
var slackRefusals = map[string]bool{
	"account_inactive": true, "channel_not_found": true, "ekm_access_denied": true,
	"invalid_arguments": true, "invalid_auth": true, "is_archived": true, "missing_scope": true,
	"msg_too_long": true, "no_permission": true, "no_text": true, "not_allowed_token_type": true,
	"not_authed": true, "not_in_channel": true, "org_login_required": true, "rate_limited": true,
	"ratelimited": true, "restricted_action": true, "restricted_action_non_threadable_channel": true,
	"restricted_action_read_only_channel": true, "restricted_action_thread_only_channel": true,
	"team_access_not_granted": true, "token_expired": true, "token_revoked": true,
}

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
			OK    bool   `json:"ok"`
			Error string `json:"error"`
		}
		parsed := json.Unmarshal(res.Body, &body) == nil
		res.OK = res.OK && parsed && body.OK
		res.Refused = parsed && !body.OK && slackRefusals[body.Error]
		return res, nil
	default:
		return nil, fmt.Errorf("unknown slack action %q", req.ActionKey)
	}
}
