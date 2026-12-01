package integration

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
)

// SecOps batch 3 integration (migration 295): a suppression may name every
// detection the code raises (detect.All, C4's R-* rules included), not only
// 166's D1-D8. Before 295 a suppression of an R-* rule passed the route's
// validation and failed the INSERT (500). Through the production route table:
// every suppressible detection is requested (202, a proposed row with that
// detection), every one that records a succeeded harmful outcome is refused
// by identity (400 suppression_scope_required, L2-1) and accepted with a
// narrow scope, and workspace B cannot name A's identity.
func TestB3SuppressionAdmitsEveryDetection(t *testing.T) {
	db := igaDB(t)
	a := p3NewGov(t, db, "b3-sup-a")
	b := p3NewGov(t, db, "b3-sup-b")
	p3Audit(t, db, a.ws, b.ws)
	api := p3NewOwnersAPI(t, db)
	r := arSetup(t, db)
	arGrantApprove(t, db, a.ws, a.author)
	arGrantApprove(t, db, a.ws, a.approver) // a second approver: requests wait (no break-glass)
	const role = "arn:aws:iam::111111111111:role/b3-sup-agent"
	id := uuid.New()
	r.set(a.ws, role, agentruntime.Subject{IdentityID: id, ConnectorID: a.conn, Label: agentruntime.LabelAgent, Name: "b3-sup-agent"})
	if err := agentruntime.Dispatch(context.Background(), a.ws, a.conn, arDenials("b3sup", role, time.Now().UTC().Add(-time.Hour), 10)); err != nil {
		t.Fatal(err)
	}
	tokA := api.token(a.ws, a.author, a.authorMember, arAll)
	tokB := api.token(b.ws, b.author, b.authorMember, arAll)

	rules := 0
	for _, d := range detect.All {
		body := map[string]any{"identity_id": id, "detection": string(d), "reason": "b3 suppression " + string(d), "days": 7}
		code, resp := arCall(t, api, http.MethodPost, "/suppressions", tokA, body)
		if detect.HarmfulOnSuccess(d) {
			// L2-1: never by identity; with a narrow scope it waits for a
			// second person like any other.
			if code != http.StatusBadRequest || digs(resp, "error", "code") != "suppression_scope_required" {
				t.Errorf("%s (harmful on success) by identity: %d %v, want 400 suppression_scope_required", d, code, resp)
			}
			code, resp = arCall(t, api, http.MethodPost, "/suppressions", tokA, map[string]any{"detection": string(d),
				"principal_pattern": role, "user_agent_product": "terraform", "reason": "b3 scoped " + string(d), "days": 7})
			if code != http.StatusAccepted || digs(resp, "data", "suppression", "state") != "proposed" {
				t.Errorf("%s (harmful on success) scoped: %d %v, want 202 proposed", d, code, resp)
			}
			continue
		}
		if code != http.StatusAccepted || digs(resp, "data", "suppression", "state") != "proposed" ||
			digs(resp, "data", "suppression", "detection") != string(d) {
			t.Errorf("%s: %d %v, want 202 proposed", d, code, resp)
			continue
		}
		if n := arCount(t, db, `SELECT count(*) FROM agent_alert_suppression WHERE workspace_id = ? AND identity_id = ? AND detection = ? AND state = 'proposed'`,
			a.ws, id, string(d)); n != 1 {
			t.Errorf("%s: %d proposed rows", d, n)
		}
		if len(d) > 2 && d[:2] == "R-" {
			rules++
		}
	}
	if rules == 0 {
		t.Fatal("no R-* rule was suppressed: detect.All has none that may be")
	}
	// Workspace B cannot name A's identity, for an R-* rule as for D5.
	if code, resp := arCall(t, api, http.MethodPost, "/suppressions", tokB, map[string]any{
		"identity_id": id, "detection": string(detect.RRefusedSweep), "reason": "x"}); code != http.StatusNotFound {
		t.Errorf("B names A's identity: %d %v", code, resp)
	}
	if n := arCount(t, db, `SELECT count(*) FROM agent_alert_suppression WHERE workspace_id = ?`, b.ws); n != 0 {
		t.Errorf("B wrote %d suppressions", n)
	}
}
