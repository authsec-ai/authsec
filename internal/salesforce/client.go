// Package salesforce reads the AI agents of a Salesforce org (Agentforce) over
// its REST API. It only reads: every call is a token request, a describe or a
// SOQL query.
package salesforce

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	// apiVersion is pinned. From 68.0 Salesforce describes agents with new
	// metadata types (AiAgentDefinition); up to 67.0 they are bots.
	apiVersion = "v67.0"
	// maxPages bounds one query (Salesforce returns up to 2,000 rows a page).
	maxPages     = 50
	maxBodyBytes = 16 << 20
)

// ErrPageLimit says a query had more pages than are read.
var ErrPageLimit = errors.New("salesforce: more rows than one read takes")

// APIError is a refusal by Salesforce. It never holds a credential.
type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string {
	return strings.TrimSpace(fmt.Sprintf("salesforce answered %d %s: %s", e.Status, e.Code, e.Message))
}

// myDomain is a My Domain login host: the only hosts credentials are sent to.
// Sandboxes and developer orgs are labels in front of my.salesforce.com.
var myDomain = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9-]+){0,2}\.my\.salesforce\.com$`)

// NormalizeDomain returns the host of a My Domain address, however the admin
// typed it (with or without https:// and a trailing slash).
func NormalizeDomain(s string) (string, error) {
	h := strings.ToLower(strings.TrimSpace(s))
	h = strings.TrimSuffix(strings.TrimPrefix(h, "https://"), "/")
	if len(h) > 253 || !myDomain.MatchString(h) {
		return "", errors.New("my_domain must be the org's My Domain address, such as acme.my.salesforce.com")
	}
	return h, nil
}

// Credentials are those of an External Client App (or connected app) with the
// client credentials flow enabled.
type Credentials struct {
	Domain       string
	ClientID     string
	ClientSecret string
}

// Client reads orgs. The zero value is not usable: use NewClient.
type Client struct {
	http *http.Client
	// base turns a host into a base URL; tests point it at a local server.
	base func(host string) string
}

func NewClient() *Client {
	return newClient(func(host string) string { return "https://" + host })
}

// NewTestClient reads from a local server instead of Salesforce.
func NewTestClient(baseURL string) *Client {
	return newClient(func(string) string { return baseURL })
}

func newClient(base func(string) string) *Client {
	return &Client{base: base, http: &http.Client{
		Timeout: 30 * time.Second,
		// A redirect would carry the credential to a host nobody checked.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// Session is an authenticated org.
type Session struct {
	c     *Client
	base  string
	token string
	// OrgID is the org's 18-character id.
	OrgID string
}

var identityOrg = regexp.MustCompile(`/id/(00D[A-Za-z0-9]{15})/`)

// Login gets an access token with the client credentials flow.
func (c *Client) Login(ctx context.Context, cred Credentials) (*Session, error) {
	host, err := NormalizeDomain(cred.Domain)
	if err != nil {
		return nil, err
	}
	base := c.base(host)
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {cred.ClientID}, "client_secret": {cred.ClientSecret}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/services/oauth2/token", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var out struct {
		AccessToken string `json:"access_token"`
		ID          string `json:"id"`
	}
	if err := c.do(req, &out); err != nil {
		return nil, err
	}
	m := identityOrg.FindStringSubmatch(out.ID)
	if out.AccessToken == "" || m == nil {
		return nil, errors.New("salesforce: the token response names no org")
	}
	return &Session{c: c, base: base, token: out.AccessToken, OrgID: m[1]}, nil
}

// do sends req and decodes a 2xx JSON answer into out.
func (c *Client) do(req *http.Request, out interface{}) error {
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		// url.Error repeats the URL, which holds no credential, but the query.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("salesforce: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		return fmt.Errorf("salesforce: read answer: %w", err)
	}
	if len(body) > maxBodyBytes {
		return errors.New("salesforce: the answer is too large")
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return refusal(resp.StatusCode, body)
	}
	if err := json.Unmarshal(body, out); err != nil {
		return errors.New("salesforce: the answer is not the expected JSON")
	}
	return nil
}

// refusal reads the two error shapes: a list from the REST API, an object from
// the token endpoint.
func refusal(status int, body []byte) error {
	e := &APIError{Status: status}
	var list []struct {
		Code    string `json:"errorCode"`
		Message string `json:"message"`
	}
	var one struct {
		Code    string `json:"error"`
		Message string `json:"error_description"`
	}
	if json.Unmarshal(body, &list) == nil && len(list) > 0 {
		e.Code, e.Message = list[0].Code, list[0].Message
	} else if json.Unmarshal(body, &one) == nil {
		e.Code, e.Message = one.Code, one.Message
	}
	if len(e.Message) > 300 {
		e.Message = strings.ToValidUTF8(e.Message[:300], "") // the cut may split a character
	}
	return e
}

func (s *Session) get(ctx context.Context, path string, out interface{}) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.base+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	return s.c.do(req, out)
}

// fields returns the names of an object's fields this user can read.
func (s *Session) fields(ctx context.Context, object string) (map[string]bool, error) {
	var out struct {
		Fields []struct {
			Name string `json:"name"`
		} `json:"fields"`
	}
	if err := s.get(ctx, "/services/data/"+apiVersion+"/sobjects/"+object+"/describe", &out); err != nil {
		return nil, err
	}
	names := make(map[string]bool, len(out.Fields))
	for _, f := range out.Fields {
		names[f.Name] = true
	}
	return names, nil
}

// query runs SOQL and appends every row to *rows. api is "query", or
// "tooling/query" for setup objects.
func query[T any](ctx context.Context, s *Session, api, soql string, rows *[]T) error {
	next := "/services/data/" + apiVersion + "/" + api + "?q=" + url.QueryEscape(soql)
	for page := 0; next != ""; page++ {
		if page == maxPages {
			return ErrPageLimit
		}
		var out struct {
			Records []T    `json:"records"`
			Done    bool   `json:"done"`
			Next    string `json:"nextRecordsUrl"`
		}
		if err := s.get(ctx, next, &out); err != nil {
			return err
		}
		*rows = append(*rows, out.Records...)
		if out.Done {
			return nil
		}
		// A path on the same org, never another host.
		if !strings.HasPrefix(out.Next, "/services/data/") {
			return errors.New("salesforce: the next page is not on this org")
		}
		next = out.Next
	}
	return nil
}
