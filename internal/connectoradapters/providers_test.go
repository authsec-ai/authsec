package connectoradapters

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/mail"
	"strings"
	"testing"
)

type sent struct {
	method, url, auth, version string
	body                       map[string]any
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// call runs an action and returns the request the provider would get.
func call(t *testing.T, adapter, action, input, answer string) (*sent, *Result, error) {
	t.Helper()
	var got *sent
	old := httpClient
	defer func() { httpClient = old }()
	httpClient = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		got = &sent{method: r.Method, url: r.URL.String(), auth: r.Header.Get("Authorization"), version: r.Header.Get("Notion-Version")}
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&got.body)
		}
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(answer))}, nil
	})}
	a, ok := Get(adapter)
	if !ok {
		t.Fatalf("no adapter %s", adapter)
	}
	var in map[string]any
	if err := json.Unmarshal([]byte(input), &in); err != nil {
		t.Fatal(err)
	}
	res, err := a.Execute(context.Background(), Credential{AccessToken: "tok", TokenType: "bearer"}, Request{ActionKey: action, Input: in})
	return got, res, err
}

const site = "11223344-a1b2-3b33-c444-def123456789"

func TestProviderRequests(t *testing.T) {
	for _, c := range []struct{ adapter, action, input, method, url, body string }{
		{"google", "createEvent", `{"title":"Demo","start":"2027-01-15T10:00:00Z","end":"2027-01-15T10:30:00Z"}`,
			"POST", "https://www.googleapis.com/calendar/v3/calendars/primary/events",
			`{"end":{"dateTime":"2027-01-15T10:30:00Z"},"start":{"dateTime":"2027-01-15T10:00:00Z"},"summary":"Demo"}`},
		{"google", "listEvents", `{"from":"2027-01-15T00:00:00+05:30","to":"2027-01-16T00:00:00+05:30","calendar_id":"a/../b?x@group.calendar.google.com","max_results":5}`,
			"GET", "https://www.googleapis.com/calendar/v3/calendars/a%2F..%2Fb%3Fx@group.calendar.google.com/events?maxResults=5&orderBy=startTime&singleEvents=true&timeMax=2027-01-16T00%3A00%3A00%2B05%3A30&timeMin=2027-01-15T00%3A00%3A00%2B05%3A30", `null`},
		{"hubspot", "getContact", `{"email":"a+b@example.com"}`,
			"GET", "https://api.hubapi.com/crm/objects/2026-09/contacts/a+b@example.com?idProperty=email", `null`},
		{"hubspot", "createContact", `{"email":"a@example.com","firstname":"Ada","hs_lead_status":"x"}`,
			"POST", "https://api.hubapi.com/crm/objects/2026-09/contacts", `{"properties":{"email":"a@example.com","firstname":"Ada"}}`},
		{"notion", "search", `{"query":"plan"}`, "POST", "https://api.notion.com/v1/search", `{"page_size":10,"query":"plan"}`},
		{"notion", "createPage", `{"parent_page_id":"` + site + `","title":"T","markdown":"# H"}`, "POST", "https://api.notion.com/v1/pages",
			`{"markdown":"# H","parent":{"page_id":"` + site + `","type":"page_id"},"properties":{"title":{"title":[{"text":{"content":"T"}}]}}}`},
		{"jira", "listSites", `{}`, "GET", "https://api.atlassian.com/oauth/token/accessible-resources", `null`},
		{"jira", "searchIssues", `{"cloud_id":"` + site + `","jql":"project = X"}`, "POST", "https://api.atlassian.com/ex/jira/" + site + "/rest/api/3/search/jql",
			`{"fields":["summary","status","assignee","priority","updated"],"jql":"project = X","maxResults":10}`},
		{"jira", "createIssue", `{"cloud_id":"` + site + `","project_key":"OPS","summary":"Broken","description":"a\n\nb"}`, "POST", "https://api.atlassian.com/ex/jira/" + site + "/rest/api/3/issue",
			`{"fields":{"description":{"content":[{"content":[{"text":"a","type":"text"}],"type":"paragraph"},{"type":"paragraph"},{"content":[{"text":"b","type":"text"}],"type":"paragraph"}],"type":"doc","version":1},"issuetype":{"name":"Task"},"project":{"key":"OPS"},"summary":"Broken"}}`},
	} {
		got, res, err := call(t, c.adapter, c.action, c.input, `{}`)
		if err != nil || !res.OK {
			t.Errorf("%s.%s: %v", c.adapter, c.action, err)
			continue
		}
		body, _ := json.Marshal(got.body)
		if got.method != c.method || got.url != c.url || string(body) != c.body {
			t.Errorf("%s.%s:\n got %s %s %s\nwant %s %s %s", c.adapter, c.action, got.method, got.url, body, c.method, c.url, c.body)
		}
		if !strings.EqualFold(got.auth, "Bearer tok") || (c.adapter == "notion") != (got.version != "") {
			t.Errorf("%s.%s: headers %+v", c.adapter, c.action, got)
		}
	}
}

func TestGmailMessage(t *testing.T) {
	got, _, err := call(t, "google", "sendEmail", `{"to":"ada@example.com","subject":"Grüße","text":"`+strings.Repeat("long line ", 30)+`"}`, `{}`)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.URLEncoding.DecodeString(got.body["raw"].(string))
	if err != nil {
		t.Fatal(err)
	}
	m, err := mail.ReadMessage(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(base64.NewDecoder(base64.StdEncoding, m.Body))
	if err != nil || string(body) != strings.Repeat("long line ", 30) || m.Header.Get("To") != "<ada@example.com>" || len(m.Header) != 5 {
		t.Fatalf("%v %v %q", err, m.Header, body)
	}
}

func TestProvidersRefuseBadInput(t *testing.T) {
	mailTo := func(to, subject string) string {
		b, _ := json.Marshal(map[string]string{"to": to, "subject": subject, "text": "x"})
		return string(b)
	}
	for name, c := range map[string][3]string{
		"two recipients":      {"google", "sendEmail", mailTo("a@example.com, b@example.com", "s")},
		"a display name":      {"google", "sendEmail", mailTo("a@example.com <b@example.com>", "s")},
		"a header in to":      {"google", "sendEmail", mailTo("a@example.com\r\nBcc: b@example.com", "s")},
		"a header in subject": {"google", "sendEmail", mailTo("a@example.com", "s\r\nBcc: b@example.com")},
		"a dot calendar":      {"google", "createEvent", `{"title":"x","calendar_id":"..","start":"2027-01-15T10:00:00Z","end":"2027-01-15T11:00:00Z"}`},
		"a time without zone": {"google", "createEvent", `{"title":"x","start":"2027-01-15T10:00:00","end":"2027-01-15T11:00:00"}`},
		"an end before start": {"google", "createEvent", `{"title":"x","start":"2027-01-15T10:00:00Z","end":"2027-01-15T09:00:00Z"}`},
		"too many events":     {"google", "listEvents", `{"from":"2027-01-15T10:00:00Z","to":"2027-01-16T10:00:00Z","max_results":51}`},
		"a path as email":     {"hubspot", "getContact", `{"email":"../deals"}`},
		"a path as site":      {"jira", "searchIssues", `{"cloud_id":"../../x","jql":"a"}`},
		"a bad project":       {"jira", "createIssue", `{"cloud_id":"` + site + `","project_key":"A B","summary":"x"}`},
		"a bad parent":        {"notion", "createPage", `{"parent_page_id":"x","title":"x"}`},
		"unknown google":      {"google", "deleteAll", `{}`},
		"unknown hubspot":     {"hubspot", "deleteAll", `{}`},
		"unknown notion":      {"notion", "deleteAll", `{}`},
		"unknown jira":        {"jira", "deleteAll", `{}`},
	} {
		if got, _, err := call(t, c[0], c[1], c[2], `{}`); err == nil || got != nil {
			t.Errorf("%s: err %v, request %+v", name, err, got)
		}
	}
}

func TestSlackRefusalIsNotSuccess(t *testing.T) {
	for answer, want := range map[string]bool{`{"ok":true}`: true, `{"ok":false,"error":"channel_not_found"}`: false, `oops`: false} {
		_, res, err := call(t, "slack", "postMessage", `{"channel":"C1","text":"hi"}`, answer)
		if err != nil || res.OK != want {
			t.Errorf("%s: %+v %v", answer, res, err)
		}
	}
}

// Slack says in a 200 whether it posted. Only an error that means it did not
// marks the result refused.
func TestSlackRefused(t *testing.T) {
	for answer, refused := range map[string]bool{
		`{"ok":true}`:                                false,
		`{"ok":false,"error":"not_in_channel"}`:      true,
		`{"ok":false,"error":"token_revoked"}`:       true,
		`{"ok":false,"error":"internal_error"}`:      false,
		`{"ok":false,"error":"service_unavailable"}`: false,
		`{"ok":false,"error":"something_new"}`:       false,
		`{"ok":false}`:                               false,
		`<html>`:                                     false,
	} {
		_, res, err := call(t, "slack", "postMessage", `{"channel":"C1","text":"a"}`, answer)
		if err != nil || res.Refused != refused {
			t.Errorf("%s: refused %v, %v", answer, res != nil && res.Refused, err)
		}
	}
}

func TestInputRefusedBeforeSending(t *testing.T) {
	for _, c := range []struct{ adapter, action, input string }{
		{"slack", "postMessage", `{"channel":"C1"}`},
		{"github", "createIssue", `{"owner":"a/b","repo":"r","title":"t"}`},
		{"google", "sendEmail", `{"to":"a@example.com, b@example.com","subject":"s","text":"t"}`},
		{"google", "listEvents", `{"from":"tomorrow","to":"2027-01-16T00:00:00Z"}`},
		{"hubspot", "getContact", `{"email":"nobody"}`},
		{"jira", "searchIssues", `{"cloud_id":"x","jql":"a"}`},
		{"notion", "search", `{"query":"a","page_size":500}`},
		{"notion", "createPage", `{"parent_page_id":"x","title":"t"}`},
		{"slack", "postMessage", `{"channel":"C1","text":"` + strings.Repeat("a", maxRequestBodyBytes) + `"}`},
	} {
		got, _, err := call(t, c.adapter, c.action, c.input, `{}`)
		var bad *InputError
		if got != nil || !errors.As(err, &bad) {
			t.Errorf("%s %s: sent %v, %v", c.adapter, c.action, got != nil, err)
		}
	}
}
