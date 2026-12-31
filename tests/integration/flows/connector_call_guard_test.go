//go:build integration

package flows

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/internal/connectoradapters"
	"github.com/authsec-ai/authsec/services"
	"github.com/google/uuid"
)

func addSlackConnector(t *testing.T, ws uuid.UUID) uuid.UUID {
	t.Helper()
	id := uuid.New()
	mustExec(t, `INSERT INTO connectors (id, workspace_id, provider_key, name, created_by) VALUES (?, ?, 'slack', ?, 'test')`, id, ws, "guard-"+id.String()[:8])
	return id
}

// A connector action sent twice with one Idempotency-Key runs once, also when
// both arrive together, and nobody else gets its answer.
func Test_ConnectorCall_RunsOncePerKey(t *testing.T) {
	a, b := TwoTenants(t)
	ctx := context.Background()
	g := services.NewConnectorCallGuard(config.DB)
	call := services.ConnectorCall{WorkspaceID: a.WS.WorkspaceID, ConnectorID: addSlackConnector(t, a.WS.WorkspaceID), SubjectID: uuid.New(),
		ClientID: "agent", ActionKey: "postMessage", Key: "k1"}
	input := map[string]interface{}{"channel": "C1", "text": "hello"}

	var started, waiting int32
	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			switch out, err := g.Begin(ctx, call, input); {
			case err == nil && out == nil:
				atomic.AddInt32(&started, 1)
			case errors.Is(err, services.ErrConnectorCallRunning):
				atomic.AddInt32(&waiting, 1)
			default:
				t.Errorf("begin: %+v %v", out, err)
			}
		}()
	}
	wg.Wait()
	if started != 1 || waiting != 9 {
		t.Fatalf("%d calls ran and %d were held back", started, waiting)
	}

	body := `{"ok":true,"text":"a\u0000b"}` // jsonb would refuse this escape
	if err := g.Finish(ctx, call, services.ConnectorCallOutcome{HTTPStatus: 200, Result: &connectoradapters.Result{StatusCode: 200, OK: true, Body: json.RawMessage(body)}}); err != nil {
		t.Fatal(err)
	}
	out, err := g.Begin(ctx, call, input)
	if err != nil || out == nil || out.HTTPStatus != 200 || out.Result == nil || !out.Result.OK || string(out.Result.Body) != body {
		t.Fatalf("the retry did not get the first answer: %+v %v", out, err)
	}
	if _, err := g.Begin(ctx, call, map[string]interface{}{"channel": "C2"}); !errors.Is(err, services.ErrConnectorCallMismatch) {
		t.Fatalf("another input under the same key: %v", err)
	}

	// The same key of another person, agent, action or workspace is its own.
	for name, change := range map[string]func(*services.ConnectorCall){
		"subject": func(c *services.ConnectorCall) { c.SubjectID = uuid.New() },
		"client":  func(c *services.ConnectorCall) { c.ClientID = "other-agent" },
		"action":  func(c *services.ConnectorCall) { c.ActionKey = "createChannel" },
		"workspace": func(c *services.ConnectorCall) {
			c.WorkspaceID, c.ConnectorID = b.WS.WorkspaceID, addSlackConnector(t, b.WS.WorkspaceID)
		},
	} {
		other := call
		change(&other)
		if out, err := g.Begin(ctx, other, input); err != nil || out != nil {
			t.Errorf("another %s got %+v, %v", name, out, err)
		}
	}
	// A workspace cannot use another one's connector.
	cross := call
	cross.WorkspaceID = b.WS.WorkspaceID
	if _, err := g.Begin(ctx, cross, input); err == nil {
		t.Error("workspace B took a key on workspace A's connector")
	}

	// After it expires, the key is free.
	mustExec(t, `UPDATE connector_call_result SET expires_at = now() - interval '1 second' WHERE workspace_id = ? AND client_id = 'agent' AND idempotency_key = 'k1'`, a.WS.WorkspaceID)
	if out, err := g.Begin(ctx, call, input); err != nil || out != nil {
		t.Fatalf("expired key: %+v %v", out, err)
	}
}

// A refusal did nothing, so the key can be used again. An unknown outcome may
// have done something, so it must not run again.
func Test_ConnectorCall_KeepsUnknownOutcomes(t *testing.T) {
	a, _ := TwoTenants(t)
	ctx := context.Background()
	g := services.NewConnectorCallGuard(config.DB)
	connector := addSlackConnector(t, a.WS.WorkspaceID)
	for _, tc := range []struct {
		name     string
		outcome  services.ConnectorCallOutcome
		runAgain bool
	}{
		{"refused", services.ConnectorCallOutcome{HTTPStatus: 200, Result: &connectoradapters.Result{StatusCode: 403}}, true},
		{"refused with a 200", services.ConnectorCallOutcome{HTTPStatus: 200, Result: &connectoradapters.Result{StatusCode: 200, Refused: true}}, true},
		{"failed with a 200", services.ConnectorCallOutcome{HTTPStatus: 200, Result: &connectoradapters.Result{StatusCode: 200}}, false},
		{"rate limited", services.ConnectorCallOutcome{HTTPStatus: 200, Result: &connectoradapters.Result{StatusCode: 429}}, true},
		{"provider error", services.ConnectorCallOutcome{HTTPStatus: 200, Result: &connectoradapters.Result{StatusCode: 503}}, false},
		{"connection failed", services.ConnectorCallOutcome{HTTPStatus: 502}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			call := services.ConnectorCall{WorkspaceID: a.WS.WorkspaceID, ConnectorID: connector, SubjectID: uuid.New(), ClientID: "agent", ActionKey: "postMessage", Key: "k"}
			if out, err := g.Begin(ctx, call, nil); err != nil || out != nil {
				t.Fatalf("first: %+v %v", out, err)
			}
			// The caller has hung up: the outcome is still recorded.
			gone, cancel := context.WithCancel(ctx)
			cancel()
			if err := g.Finish(gone, call, tc.outcome); err != nil {
				t.Fatal(err)
			}
			out, err := g.Begin(ctx, call, nil)
			if err != nil || (out == nil) != tc.runAgain || (out != nil && out.HTTPStatus != tc.outcome.HTTPStatus) {
				t.Fatalf("retry: %+v %v", out, err)
			}
		})
	}
}

// The limit is per client and connector, and holds for calls at the same time.
func Test_ConnectorCall_LimitPerClient(t *testing.T) {
	a, _ := TwoTenants(t)
	ctx := context.Background()
	t.Setenv("CONNECTOR_ACTIONS_PER_MINUTE", "5")
	g := services.NewConnectorCallGuard(config.DB)
	connector := addSlackConnector(t, a.WS.WorkspaceID)
	allow := func(client string) bool {
		ok, wait, err := g.Allow(ctx, a.WS.WorkspaceID, connector, client)
		if err != nil || (!ok && (wait < 1 || wait > 60)) {
			t.Errorf("allow: wait %d, %v", wait, err)
		}
		return ok
	}
	mustExec(t, `INSERT INTO connector_call_window VALUES (?, ?, 'agent', date_trunc('minute', now()), 1)`, a.WS.WorkspaceID, connector)
	var allowed int32
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if allow("agent") {
				atomic.AddInt32(&allowed, 1)
			}
		}()
	}
	wg.Wait()
	// 4 were left in this minute; 5 more only if a new minute began meanwhile.
	if allowed != 4 && allowed != 5 && allowed != 9 {
		t.Fatalf("%d calls were allowed", allowed)
	}
	if !allow("another-agent") {
		t.Fatal("one agent used up another's limit")
	}
	mustExec(t, `UPDATE connector_call_window SET window_start = window_start - interval '1 minute' WHERE connector_id = ? AND client_id = 'agent'`, connector)
	if !allow("agent") {
		t.Fatal("the next minute did not start again")
	}
	t.Setenv("CONNECTOR_ACTIONS_PER_MINUTE", "0")
	for range 10 {
		if !allow("agent") {
			t.Fatal("0 must mean no limit")
		}
	}
}
