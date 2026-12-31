// Package connectoradapters holds the typed provider adapters the connector
// broker uses to perform outbound SaaS calls. Each adapter fixes the provider's
// base URL + method for a given action — there is NO caller-supplied URL, which
// is the SSRF guard. The broker injects the credential; the agent never sees it.
package connectoradapters

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

const (
	defaultTimeout      = 15 * time.Second
	maxResponseBytes    = 1 << 20 // 1 MiB cap on provider responses
	maxRequestBodyBytes = 1 << 20
)

// httpClient makes the provider calls (tests replace it).
var httpClient = http.DefaultClient

// Credential is the resolved secret material the broker injects. Adapters read
// only what they need (e.g. an OAuth access token). It is never logged or
// returned to the caller.
type Credential struct {
	AccessToken string
	TokenType   string // e.g. "Bearer"
	// Extra holds any additional provider-specific secret fields.
	Extra map[string]string
}

// Request is a typed action invocation: the action key + the caller's validated
// input. The adapter maps it onto a fixed provider endpoint.
type Request struct {
	ActionKey string
	Input     map[string]interface{}
}

// Result is the redacted provider outcome returned to the caller. It never
// contains credential material.
type Result struct {
	StatusCode int             `json:"status_code"`
	OK         bool            `json:"ok"`
	Body       json.RawMessage `json:"body,omitempty"`
	Note       string          `json:"note,omitempty"`
	// RetryAfter is the provider's Retry-After header on a refusal.
	RetryAfter string `json:"retry_after,omitempty"`
	// Refused: the provider answered that it did nothing. For a provider that
	// says so without a 4xx status.
	Refused bool `json:"-"`
}

// InputError: the adapter refused the input before anything was sent.
type InputError struct{ err error }

func (e *InputError) Error() string { return e.err.Error() }
func (e *InputError) Unwrap() error { return e.err }

func inputErrorf(format string, args ...any) error { return &InputError{fmt.Errorf(format, args...)} }

// Adapter implements a provider's action set. Implementations must NOT accept a
// caller-supplied URL; the endpoint + method are fixed per action.
type Adapter interface {
	// Key is the adapter_key stored on connector_actions (e.g. "slack").
	Key() string
	// Execute performs the action's fixed provider call with the injected
	// credential and returns a redacted result.
	Execute(ctx context.Context, cred Credential, req Request) (*Result, error)
}

// registry maps adapter_key → Adapter. Curated + compiled-in; no dynamic
// registration from user input.
var registry = map[string]Adapter{}

// Register adds an adapter to the registry. Called from adapter init().
func Register(a Adapter) { registry[a.Key()] = a }

// Get returns the adapter for a key, or false if unknown.
func Get(key string) (Adapter, bool) {
	a, ok := registry[key]
	return a, ok
}

// doJSON performs the fixed outbound HTTP call with a timeout, size cap, and
// JSON body, returning a redacted Result. The endpoint is adapter-fixed — this
// helper never takes a caller URL.
func doJSON(ctx context.Context, method, endpoint string, cred Credential, payload interface{}) (*Result, error) {
	return doJSONWith(ctx, method, endpoint, cred, payload, nil)
}

// doJSONWith is doJSON with extra adapter-fixed request headers.
func doJSONWith(ctx context.Context, method, endpoint string, cred Credential, payload interface{}, headers map[string]string) (*Result, error) {
	var bodyReader io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, fmt.Errorf("marshal request: %w", err)
		}
		if len(b) > maxRequestBodyBytes {
			return nil, inputErrorf("request body exceeds cap")
		}
		bodyReader = bytes.NewReader(b)
	}

	ctx, cancel := context.WithTimeout(ctx, defaultTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	tokenType := cred.TokenType
	if tokenType == "" {
		tokenType = "Bearer"
	}
	if cred.AccessToken != "" {
		req.Header.Set("Authorization", tokenType+" "+cred.AccessToken)
	}

	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("provider call: %w", err)
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	result := &Result{StatusCode: resp.StatusCode, OK: resp.StatusCode < 400}
	if !result.OK {
		result.RetryAfter = resp.Header.Get("Retry-After")
	}
	if json.Valid(raw) {
		result.Body = raw
	} else if len(raw) > 0 {
		result.Note = string(raw)
	}
	return result, nil
}

// requiredString pulls a required string field from the typed input.
func requiredString(in map[string]interface{}, key string) (string, error) {
	v, ok := in[key]
	if !ok {
		return "", inputErrorf("missing required field %q", key)
	}
	s, ok := v.(string)
	if !ok || s == "" {
		return "", inputErrorf("field %q must be a non-empty string", key)
	}
	return s, nil
}

// optionalInt pulls an optional whole number between 1 and limit (def if absent).
func optionalInt(in map[string]interface{}, key string, def, limit int) (int, error) {
	raw, ok := in[key]
	if !ok {
		return def, nil
	}
	n, ok := raw.(float64) // JSON numbers decode as float64
	if !ok || n != float64(int(n)) || n < 1 || n > float64(limit) {
		return 0, inputErrorf("%s must be an integer between 1 and %d", key, limit)
	}
	return int(n), nil
}

// optionalString pulls an optional string field (empty if absent).
func optionalString(in map[string]interface{}, key string) string {
	if v, ok := in[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}
