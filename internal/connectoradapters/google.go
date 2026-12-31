package connectoradapters

import (
	"context"
	"encoding/base64"
	"fmt"
	"mime"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func init() { Register(&googleAdapter{}) }

// googleAdapter implements Gmail and Calendar actions.
type googleAdapter struct{}

func (a *googleAdapter) Key() string { return "google" }

func (a *googleAdapter) Execute(ctx context.Context, cred Credential, req Request) (*Result, error) {
	events, err := calendarEvents(req.Input)
	if err != nil {
		return nil, err
	}
	switch req.ActionKey {
	case "sendEmail":
		raw, err := gmailMessage(req.Input)
		if err != nil {
			return nil, err
		}
		return doJSON(ctx, http.MethodPost, "https://gmail.googleapis.com/gmail/v1/users/me/messages/send", cred,
			map[string]interface{}{"raw": raw})
	case "createEvent":
		title, err := requiredString(req.Input, "title")
		if err != nil {
			return nil, err
		}
		start, end, err := timeRange(req.Input, "start", "end")
		if err != nil {
			return nil, err
		}
		event := map[string]interface{}{
			"summary": title,
			"start":   map[string]string{"dateTime": start},
			"end":     map[string]string{"dateTime": end},
		}
		if d := optionalString(req.Input, "description"); d != "" {
			event["description"] = d
		}
		return doJSON(ctx, http.MethodPost, events, cred, event)
	case "listEvents":
		from, to, err := timeRange(req.Input, "from", "to")
		if err != nil {
			return nil, err
		}
		n, err := optionalInt(req.Input, "max_results", 10, 50)
		if err != nil {
			return nil, err
		}
		q := url.Values{"timeMin": {from}, "timeMax": {to}, "maxResults": {strconv.Itoa(n)},
			"singleEvents": {"true"}, "orderBy": {"startTime"}}
		return doJSON(ctx, http.MethodGet, events+"?"+q.Encode(), cred, nil)
	default:
		return nil, fmt.Errorf("unknown google action %q", req.ActionKey)
	}
}

func calendarEvents(in map[string]interface{}) (string, error) {
	id := optionalString(in, "calendar_id")
	switch id {
	case "":
		id = "primary"
	case ".", "..":
		return "", inputErrorf("calendar_id is not a calendar")
	}
	return "https://www.googleapis.com/calendar/v3/calendars/" + url.PathEscape(id) + "/events", nil
}

// timeRange reads two RFC 3339 times, the second after the first.
func timeRange(in map[string]interface{}, from, to string) (string, string, error) {
	var out [2]string
	var at [2]time.Time
	for i, k := range []string{from, to} {
		v, err := requiredString(in, k)
		if err != nil {
			return "", "", err
		}
		if at[i], err = time.Parse(time.RFC3339, v); err != nil {
			return "", "", inputErrorf("%s must be an RFC 3339 time with an offset, such as 2027-01-15T10:00:00Z", k)
		}
		out[i] = v
	}
	if !at[1].After(at[0]) {
		return "", "", inputErrorf("%s must be after %s", to, from)
	}
	return out[0], out[1], nil
}

// gmailMessage builds a plain-text message to one address. One, so that an
// assignment's input_constraints on "to" bound every recipient.
func gmailMessage(in map[string]interface{}) (string, error) {
	to, err := requiredString(in, "to")
	if err != nil {
		return "", err
	}
	// Only a bare address: what the constraint saw is what the header says.
	if addr, perr := mail.ParseAddress(to); perr != nil || addr.Address != to {
		return "", inputErrorf("to must be one email address")
	}
	subject, err := requiredString(in, "subject")
	if err != nil {
		return "", err
	}
	if strings.ContainsAny(subject, "\r\n") {
		return "", inputErrorf("subject must be one line")
	}
	text, err := requiredString(in, "text")
	if err != nil {
		return "", err
	}
	var m strings.Builder
	m.WriteString("To: <" + to + ">\r\nSubject: " + mime.QEncoding.Encode("utf-8", subject) +
		"\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n")
	body := base64.StdEncoding.EncodeToString([]byte(text))
	for len(body) > 76 {
		m.WriteString(body[:76] + "\r\n")
		body = body[76:]
	}
	m.WriteString(body + "\r\n")
	return base64.URLEncoding.EncodeToString([]byte(m.String())), nil
}
