package platform

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/services"
)

// SecOps batch 3, a4-console (SPEC-authsec-iga-backend.md §5.4 item 3):
// second-person answers are explicit. These tests pin the enumeration
// (services.SecondPersonAnswers) against the tier map and against every 202
// the controllers write, and the fields withPending adds.

// secondPersonDecisionRoutes are the tier-3 routes that decide, review or
// withdraw a waiting request: they never create one, so they are not in the
// enumeration.
var secondPersonDecisionRoutes = map[string]bool{}

func init() {
	for _, k := range []string{
		"POST /api/iga/v1/agent-runtime/alert-settings/versions/:id/approve",
		"POST /api/iga/v1/agent-runtime/alert-settings/versions/:id/reject",
		"POST /api/iga/v1/agent-runtime/suppressions/:id/approve",
		"POST /api/iga/v1/agent-runtime/suppressions/:id/reject",
		"POST /api/iga/v1/pending-changes/:id/approve",
		"POST /api/iga/v1/pending-changes/:id/reject",
		"POST /api/iga/v1/approvals/reviews/:kind/:id",
		"POST /api/iga/v1/coverage/declarations/:id/approve",
		"POST /api/iga/v1/coverage/declarations/:id/reject",
		"POST /api/iga/v1/coverage/declarations/:id/review",
		"POST /api/iga/v1/agent-changes/:id/approve",
		"POST /api/iga/v1/agent-changes/:id/reject",
		"POST /api/iga/v1/history-approvals/:id/approve",
		"POST /api/iga/v1/history-approvals/:id/reject",
		"POST /api/iga/v1/history-approvals/:id/review",
		"POST /api/iga/v1/audit/changes/:id/approve",
		"POST /api/iga/v1/audit/changes/:id/reject",
		"POST /api/iga/v1/audit/changes/:id/review",
		"POST /api/iga/v1/agent-runtime/containments/:id/release-requests/:rid/approve",
		"POST /api/iga/v1/agent-runtime/containments/:id/release-requests/:rid/reject",
		"POST /api/iga/v1/agent-runtime/containments/:id/release-requests/:rid/review",
		"POST /api/iga/v1/agent-runtime/gateway-holds/:id/decide",
	} {
		secondPersonDecisionRoutes[k] = true
	}
}

// Every enumerated route is a tiered write that can loosen (tier 3, a
// loosening action, or a remediation apply); every tier-3 or loosening route
// is either enumerated or a decision route. A new second-person route fails
// here until it is enumerated (and answers the fields).
func TestA4SecondPersonRoutesEnumerated(t *testing.T) {
	table := services.GovRouteTable()
	enumerated := map[string]bool{}
	for _, a := range services.SecondPersonAnswers {
		key := a.Method + " " + a.Path
		enumerated[key] = true
		action, ok := table[key]
		if !ok {
			t.Errorf("%s: not in the tier map", key)
			continue
		}
		g, _ := services.GovActionFor(action)
		if g.Tier < services.GovTier3 && g.LoosensTo < services.GovTier3 && action != services.GovActionRemediationApply &&
			action != "agent_containment.release" {
			t.Errorf("%s (%s): tier %d, never a second person", key, action, g.Tier)
		}
		if a.PendingStatus != http.StatusAccepted && a.PendingStatus != http.StatusOK {
			t.Errorf("%s: pending status %d", key, a.PendingStatus)
		}
		if a.Kind == "" || !services.IsApprovalKind(a.Kind) {
			t.Errorf("%s: kind %q is not an approvals-inbox kind", key, a.Kind)
		}
		if a.LegacyAt == "" {
			t.Errorf("%s: no legacy place", key)
		}
	}
	var missing []string
	for key, action := range table {
		g, _ := services.GovActionFor(action)
		if g.Tier != services.GovTier3 && g.LoosensTo != services.GovTier3 {
			continue
		}
		if !enumerated[key] && !secondPersonDecisionRoutes[key] {
			missing = append(missing, key+" ("+action+")")
		}
	}
	sort.Strings(missing)
	for _, m := range missing {
		t.Errorf("tier-3 route neither enumerated nor a decision: %s", m)
	}
	for key := range secondPersonDecisionRoutes {
		if _, ok := table[key]; !ok {
			t.Errorf("decision route %s is not in the tier map", key)
		}
	}
}

// a4Accepted pins, per controller file, how many 202s it writes and why:
// "second" (a second person; each in the enumeration) or "async" (queued
// work, ingest, a webhook). A new 202 fails here until it is classified.
var a4Accepted = map[string]struct {
	n   int
	why string
}{
	"agent_runtime_alerts_controller.go":   {2, "second"}, // alert-settings, suppressions (suppressionStatus)
	"agent_automation_controller.go":       {2, "second"}, // automation identity declaration (audit + answer, L2)
	"agent_gateway_controller.go":          {2, "second"}, // gateway runtime (audit + answer)
	"audit_governance_controller.go":       {1, "second"}, // changeStatus: retention, legal-hold release, unsuspend
	"iga_history_controller.go":            {1, "second"}, // request: hold release, redact, bulk export
	"agent_evidence_controller.go":         {4, "mixed"},  // coverage declare (second); backfill x2, collector ingest (async)
	"agent_evidence_gcp_controller.go":     {1, "async"},  // audit log push from Pub/Sub
	"agent_gateway_pdp_controller.go":      {1, "async"},
	"agent_runtime_ingest_controller.go":   {1, "async"},
	"aws_health_controller.go":             {1, "async"}, // Test connection: completed by the stream ingest (P3 health)
	"agent_runtime_provider_controller.go": {2, "async"},
	"cloud_aws_controller.go":              {2, "async"},
	"cloud_gcp_controller.go":              {2, "async"},
	"discovery_controller.go":              {2, "async"},
	"discovery_github_controller.go":       {2, "async"},
	"exposure_controller.go":               {1, "async"}, // the scan's audit record only
	"iga_controller.go":                    {3, "async"},
	"agent_indicator_controller.go":        {1, "second"}, // indicator early expiry (N1)
	"playground_mcp_controller.go":         {1, "async"},  // MCP notifications: the protocol answers a notification 202 with no body
	"playground_sample_controller.go":      {1, "async"},  // the sample MCP servers' notifications, likewise
}

func TestA4EveryAcceptedAnswerIsClassified(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(string(b), "http.StatusAccepted"); n > 0 {
			seen[f] = n
		}
	}
	for f, n := range seen {
		want, ok := a4Accepted[f]
		if !ok {
			t.Errorf("%s writes %d 202(s) that are not classified (second person or async)", f, n)
			continue
		}
		if want.n != n {
			t.Errorf("%s: %d http.StatusAccepted, classified %d: classify the new one", f, n, want.n)
		}
	}
	for f := range a4Accepted {
		if _, ok := seen[f]; !ok {
			t.Errorf("%s: classified but writes no 202 any more", f)
		}
	}
}

// withPending adds pending_change_id and pending_kind on an enumerated
// route only: the id when something waits, null when not; other routes'
// answers are unchanged.
func TestA4WithPendingFields(t *testing.T) {
	gin.SetMode(gin.TestMode)
	id := uuid.New()
	eng := gin.New()
	eng.PUT("/api/iga/v1/agent-runtime/alert-settings", func(c *gin.Context) {
		ch := services.AgentAlertSettingsChange{Pending: true, Version: &services.AgentDetectionRuleVersion{ID: id}}
		c.JSON(http.StatusAccepted, withPending(c, gin.H{"data": gin.H{}, "change": ch}, ch))
	})
	eng.POST("/api/iga/v1/exposures/:id/accept", func(c *gin.Context) {
		r := &services.ExposureAcceptResult{BreakGlass: true, PendingChange: &services.PendingChangeView{ID: id, State: "applied"}}
		c.JSON(http.StatusOK, withPending(c, gin.H{"data": r}, r))
	})
	eng.POST("/api/iga/v1/remediations/:id/apply", func(c *gin.Context) {
		var r *services.RemediationApplyResult
		c.JSON(http.StatusOK, withPending(c, gin.H{"data": r}, r))
	})
	eng.POST("/api/iga/v1/agent-runtime/cases", func(c *gin.Context) {
		c.JSON(http.StatusOK, withPending(c, gin.H{"data": gin.H{}}, nil))
	})
	call := func(method, path string) map[string]any {
		w := httptest.NewRecorder()
		eng.ServeHTTP(w, httptest.NewRequest(method, path, nil))
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out
	}
	out := call(http.MethodPut, "/api/iga/v1/agent-runtime/alert-settings")
	if out["pending_change_id"] != id.String() || out["pending_kind"] != services.ApprovalKindRuleVersion {
		t.Errorf("pending: %v", out)
	}
	out = call(http.MethodPost, "/api/iga/v1/exposures/"+id.String()+"/accept")
	if v, ok := out["pending_change_id"]; !ok || v != nil || out["pending_kind"] != nil {
		t.Errorf("break-glass: both fields present and null: %v", out)
	}
	out = call(http.MethodPost, "/api/iga/v1/remediations/"+id.String()+"/apply")
	if v, ok := out["pending_change_id"]; !ok || v != nil {
		t.Errorf("nil result: %v", out)
	}
	out = call(http.MethodPost, "/api/iga/v1/agent-runtime/cases")
	if _, ok := out["pending_change_id"]; ok {
		t.Errorf("a route outside the enumeration must not grow the fields: %v", out)
	}
}
