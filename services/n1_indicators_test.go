package services

import (
	"testing"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
)

// N1-8: the indicator write routes are tiered (adding tightens: tier 1;
// ending early loosens: tier 3 through a pending change), values are
// checked, and a workspace entry matches like a platform one.
func TestN1IndicatorRoutesTieredAndValuesChecked(t *testing.T) {
	for route, tier := range map[string]GovTier{"POST " + arV1 + "/indicators": GovTier1,
		"POST " + arV1 + "/indicators/:id/expire": GovTier3} {
		action, ok := GovRouteAction("POST", route[len("POST "):])
		if !ok {
			t.Fatalf("%s: not in the tier map", route)
		}
		if g, _ := GovActionFor(action); g.Tier != tier {
			t.Errorf("%s: tier %d, want %d", route, g.Tier, tier)
		}
	}
	if _, ok := SecondPersonRoute("POST", arV1+"/indicators/:id/expire"); !ok {
		t.Error("the early expiry is not enumerated as a second-person answer")
	}
	if pendingChangeApplierFor(PendingChangeKindIndicatorExpire) == nil {
		t.Error("no applier for the expiry pending change")
	}
	for _, c := range []struct{ kind, in, want string }{
		{"ip", "103.54.154.40", "103.54.154.40"}, {"ip", "198.51.100.77/24", "198.51.100.0/24"},
		{"ip", "::ffff:203.0.113.9", "203.0.113.9"}, {"user_agent", "  artex-scanner/1.0 ", "artex-scanner/1.0"},
	} {
		if got, err := normaliseIndicator(c.kind, c.in); err != nil || got != c.want {
			t.Errorf("%s %q: %q %v", c.kind, c.in, got, err)
		}
	}
	for _, c := range []struct{ kind, in string }{{"ip", "not-an-ip"}, {"ip", "10.0.0.0/4"}, {"user_agent", "ab"},
		{"user_agent", "bad\nua"}, {"domain", "x.example"}} {
		if _, err := normaliseIndicator(c.kind, c.in); err == nil {
			t.Errorf("%s %q accepted", c.kind, c.in)
		}
	}
	list := detect.NewIndicators([]detect.Indicator{{Kind: "user_agent", Value: "artex-scanner", Source: "workspace: case 12"}})
	if m := list.Match(agentruntime.Event{UserAgent: "Artex-Scanner/1.0 python"}); m == "" {
		t.Error("a workspace user-agent entry did not match")
	}
}
