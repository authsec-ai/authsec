package platform

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/middlewares"
	"github.com/authsec-ai/authsec/services"
)

// SecOps L1 (PR #114 review item 1; DECISION L1-1): a client without
// X-AuthSec-Client is never answered 2xx for a change that waits for a
// second person. These tests pin answerPending on every enumerated route for
// both client kinds, and that every second-person answer goes through it.

// l1Waiting is a result that waits (or not) as the given kind.
type l1Waiting struct {
	Kind  string    `json:"kind"`
	ID    uuid.UUID `json:"id"`
	Waits bool      `json:"waits"`
}

func (w l1Waiting) PendingRef() (string, uuid.UUID, bool) { return w.Kind, w.ID, w.Waits }

// l1Path turns a gin route into a concrete path.
func l1Path(route string) string {
	parts := strings.Split(route, "/")
	for i, p := range parts {
		if strings.HasPrefix(p, ":") {
			parts[i] = uuid.NewString()
		}
	}
	return strings.Join(parts, "/")
}

func TestL1EverySecondPersonRouteAnswersBothClients(t *testing.T) {
	gin.SetMode(gin.TestMode)
	// 20 at L1, plus F1's three key-workflow routes, N1's indicator expiry,
	// the two AI-label override routes (390) and the two declared-policy
	// routes (584).
	if len(services.SecondPersonAnswers) != 28 {
		t.Fatalf("enumeration has %d routes; this test covers each one, update it with the table", len(services.SecondPersonAnswers))
	}
	for _, route := range services.SecondPersonAnswers {
		route := route
		id := uuid.New()
		for _, waits := range []bool{true, false} {
			waits := waits
			eng := gin.New()
			eng.Handle(route.Method, route.Path, func(c *gin.Context) {
				status := route.PendingStatus
				if !waits {
					status = http.StatusOK
				}
				data := l1Waiting{Kind: route.Kind, ID: id, Waits: waits}
				answerPending(c, status, gin.H{"data": data, "legacy": "kept"}, data)
			})
			for _, client := range []string{"", "iga-console/1.0.0", "admin-console/1.0", "iga-console/"} {
				req := httptest.NewRequest(route.Method, l1Path(route.Path), nil)
				if client != "" {
					req.Header.Set(middlewares.AuthSecClientHeader, client)
				}
				w := httptest.NewRecorder()
				eng.ServeHTTP(w, req)
				var out map[string]any
				if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
					t.Fatalf("%s %s: %v", route.Method, route.Path, err)
				}
				named := client == "iga-console/1.0.0"
				name := route.Method + " " + route.Path + " client=" + client
				switch {
				case !waits:
					// Nothing waits: the same 200 for every client, fields null.
					if w.Code != http.StatusOK || out["legacy"] != "kept" || out["pending_change_id"] != nil {
						t.Errorf("%s applied: %d %v", name, w.Code, out)
					}
				case named:
					// The new console keeps A4's answer.
					if w.Code != route.PendingStatus || out["pending_change_id"] != id.String() || out["pending_kind"] != route.Kind ||
						out["legacy"] != "kept" {
						t.Errorf("%s waiting: %d %v", name, w.Code, out)
					}
				default:
					// Any other client: 409 with a sentence and the id.
					e, _ := out["error"].(map[string]any)
					d, _ := e["detail"].(map[string]any)
					msg, _ := e["message"].(string)
					if w.Code != http.StatusConflict || e["code"] != "second_person_required" || d["pending_change_id"] != id.String() ||
						d["pending_kind"] != route.Kind || d["inbox"] != "/api/iga/v1/approvals" {
						t.Errorf("%s waiting: %d %v", name, w.Code, out)
					}
					if route.NotApplied == "" || !strings.HasPrefix(msg, route.NotApplied) || !strings.Contains(msg, "second person") ||
						!strings.HasSuffix(msg, ".") {
						t.Errorf("%s: the sentence %q", name, msg)
					}
					if out["data"] != nil || out["pending_change_id"] != nil || out["legacy"] != nil {
						t.Errorf("%s: a 409 carries the success body: %v", name, out)
					}
				}
			}
		}
	}
}

// Every second-person answer is written by answerPending: withPending is
// called nowhere else, so no handler can answer a waiting change 2xx to a
// client that does not read it.
func TestL1SecondPersonAnswersGoThroughAnswerPending(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src := string(b)
		n := strings.Count(src, "withPending(c, ")
		if f == "console_contracts.go" {
			if n != 1 {
				t.Errorf("console_contracts.go calls withPending %d times, want once (inside answerPending)", n)
			}
		} else if n > 0 {
			t.Errorf("%s calls withPending directly %d time(s): write the answer with answerPending", f, n)
		}
		calls += strings.Count(src, "answerPending(c, ")
	}
	// alert-settings, suppressions x2, gateway runtime, coverage declare,
	// audit x3, history write, govMutation, arCall, containment release,
	// automation identity declaration (L2), indicator expiry (N1), declared
	// policies (584; one answer for both routes).
	if calls != 15 {
		t.Errorf("answerPending call sites: %d, want 15 (classify a new one here)", calls)
	}
}

// The release answer (DECISION A1-3) for both clients: the new console gets
// data = containment with applied false; today's console gets 409.
func TestL1ReleaseAnswerPerClient(t *testing.T) {
	gin.SetMode(gin.TestMode)
	rid := uuid.New()
	out := &services.AgentContainReleaseOutcome{Request: services.AgentContainmentReleaseRequest{ID: rid, State: "pending"}}
	eng := gin.New()
	eng.POST("/api/iga/v1/agent-runtime/containments/:id/release", func(c *gin.Context) {
		answerPending(c, http.StatusOK, ReleaseCompatBody(out), out)
	})
	call := func(client string) (int, map[string]any) {
		req := httptest.NewRequest(http.MethodPost, "/api/iga/v1/agent-runtime/containments/"+uuid.NewString()+"/release", nil)
		if client != "" {
			req.Header.Set(middlewares.AuthSecClientHeader, client)
		}
		w := httptest.NewRecorder()
		eng.ServeHTTP(w, req)
		var body map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		return w.Code, body
	}
	code, body := call("iga-console/0.1.0")
	if code != http.StatusOK || body["applied"] != false || body["pending_change_id"] != rid.String() ||
		body["pending_kind"] != services.ApprovalKindContainmentRelease || body["data"] == nil {
		t.Errorf("new console: %d %v", code, body)
	}
	code, body = call("")
	e, _ := body["error"].(map[string]any)
	if code != http.StatusConflict || e["code"] != "second_person_required" ||
		!strings.HasPrefix(e["message"].(string), "The stop is still in place") {
		t.Errorf("today's console: %d %v", code, body)
	}
	// Break-glass (applied): 200 for both.
	out.Applied, out.Request.State = true, "approved"
	for _, client := range []string{"", "iga-console/0.1.0"} {
		if code, body := call(client); code != http.StatusOK || body["applied"] != true || body["pending_change_id"] != nil {
			t.Errorf("applied, client %q: %d %v", client, code, body)
		}
	}
}
