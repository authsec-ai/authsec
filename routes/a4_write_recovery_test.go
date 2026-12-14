package routes

import (
	"sort"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	platformCtrl "github.com/authsec-ai/authsec/controllers/platform"
	"github.com/authsec-ai/authsec/services"
)

// SecOps batch 3, a4-console (SPEC-authsec-iga-backend.md §5.4 item 1,
// DECISION A4-12): write recovery (Idempotency-Key) covers every write route
// of the tier map -- the SecOps console's creates, stops, releases, fixes and
// approvals, and the event stream's enable and rotate. The only /api/iga/v1
// writes outside it are the Policy product, the GitHub integration routes and
// their webhook, the classification/ownership decisions of the Phase 2
// review queue and the N4 reservation itself (POST /operations, idempotent by
// its own key) (services.OperationsNotCovered, declared in /capabilities).
// A new /api/iga/v1 write outside both fails here.
func TestA4WriteRecoveryCoversEveryIGAWrite(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("JWT_SDK_SECRET", "tier-test-sdk-secret")
	t.Setenv("JWT_DEF_SECRET", "tier-test-def-secret")
	eng := gin.New()
	ctl := platformCtrl.NewIGAGraphReadControllerWith(nil, services.NewGraphProjectionGate(false), []byte("tier-test-cursor-key-32-bytes!!!"))
	SetupIGARoutes(eng, platformCtrl.NewIGAController(nil), ctl)

	covered, uncovered := 0, map[string]int{}
	var stray []string
	for _, r := range eng.Routes() {
		if !services.GovIsWriteMethod(r.Method) {
			continue
		}
		if _, ok := services.GovRouteAction(r.Method, r.Path); ok {
			covered++
			continue
		}
		if !strings.HasPrefix(r.Path, "/api/iga/v1/") {
			continue
		}
		matched := false
		for _, p := range services.OperationsNotCovered {
			if strings.HasPrefix(r.Path, p) {
				uncovered[p]++
				matched = true
				break
			}
		}
		if !matched {
			stray = append(stray, r.Method+" "+r.Path)
		}
	}
	sort.Strings(stray)
	if len(stray) > 0 {
		t.Errorf("/api/iga/v1 writes outside write recovery and outside the declared exceptions (tier them):\n  %s",
			strings.Join(stray, "\n  "))
	}
	if covered < 100 {
		t.Errorf("only %d covered write routes: the walk is not seeing the tier map", covered)
	}
	for _, p := range services.OperationsNotCovered {
		if uncovered[p] == 0 {
			t.Errorf("declared exception %s matches no route: remove it", p)
		}
	}
	// The event stream's enable and rotate are covered (mounted by
	// SetupIGARoutes, in the tier map).
	for _, k := range []string{"POST /authsec/discovery/aws/connectors/:id/event-stream/enable",
		"POST /authsec/discovery/aws/connectors/:id/event-stream/rotate"} {
		parts := strings.SplitN(k, " ", 2)
		if _, ok := services.GovRouteAction(parts[0], parts[1]); !ok {
			t.Errorf("%s is not tiered", k)
		}
	}
}
