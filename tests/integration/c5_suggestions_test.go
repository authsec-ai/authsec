package integration

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/services"
)

// SecOps C5, §6.6 as revised: a MEDIUM tie never joins an alert to a case.
// It is a suggested link an operator accepts (the alert joins, medium,
// recorded as the operator's) or rejects (the alert stays out; the pair is
// never suggested again). Inputs enter through the real stream ingest.

// c5MediumWorld: the leaked key sweeps (refused) from one address, then the
// same user, from the same address, with no access key in the record, writes
// then deletes a test object. The second alert names no credential: a
// MEDIUM tie to the sweep's case (same identity, same address).
func c5MediumWorld(t *testing.T, db *gorm.DB, name string) (w *c4World, sweepCase uuid.UUID, wd c5AlertRow) {
	t.Helper()
	w = c4NewWorld(t, db, name)
	base := time.Now().UTC().Add(-40 * time.Minute).Truncate(time.Second)
	keyed := &c5Fixture{base: base, ident: c4Leaked(), ip: "198.51.100.77", ua: "aws-cli/2.15.0"}
	keyless := c4Leaked()
	delete(keyless, "accessKeyId")
	bare := &c5Fixture{base: base, ident: keyless, ip: "198.51.100.77", ua: "aws-cli/2.15.0"}
	deny := map[string]any{"errorCode": "AccessDenied"}
	var recs []map[string]any
	for i, c := range [][2]string{{"s3", "ListBuckets"}, {"secretsmanager", "ListSecrets"}, {"ssm", "DescribeParameters"},
		{"sns", "ListTopics"}, {"logs", "DescribeLogGroups"}, {"apigateway", "GetRestApis"}, {"ecr", "DescribeRepositories"},
		{"lambda", "ListFunctions20150331"}} {
		recs = append(recs, keyed.rec(i*10, c[0]+".amazonaws.com", c[1], deny))
	}
	c5Post(t, w, recs...)
	for _, x := range c5Alerts(t, db, w.g.ws) {
		if x.Detection == "R-REFUSED-SWEEP" && x.CaseID != nil {
			sweepCase = *x.CaseID
		}
	}
	if sweepCase == uuid.Nil {
		t.Fatalf("%s: the sweep is in no case: %+v", name, c5Alerts(t, db, w.g.ws))
	}
	obj := map[string]any{"bucketName": "acme-backups", "key": "probe/c5-medium.txt"}
	c5Post(t, w, bare.rec(300, "s3.amazonaws.com", "PutObject", map[string]any{"requestParameters": obj, "eventCategory": "Data"}),
		bare.rec(320, "s3.amazonaws.com", "DeleteObject", map[string]any{"requestParameters": obj, "eventCategory": "Data"}))
	for _, x := range c5Alerts(t, db, w.g.ws) {
		if x.Detection == "R-WRITE-DELETE" {
			wd = x
		}
	}
	if wd.ID == uuid.Nil || wd.CaseID == nil || wd.AccessKeyIDs != "{}" {
		t.Fatalf("%s: keyless write/delete alert: %+v (all %+v)", name, wd, c5Alerts(t, db, w.g.ws))
	}
	if *wd.CaseID == sweepCase {
		t.Fatalf("%s: a medium tie joined the case automatically", name)
	}
	return w, sweepCase, wd
}

func c5PendingSuggestion(t *testing.T, api *p3OwnersAPI, tok string, caseID, alertID uuid.UUID) string {
	t.Helper()
	code, body := arCall(t, api, http.MethodGet, "/cases/"+caseID.String()+"/suggestions?state=pending", tok, nil)
	if code != http.StatusOK {
		t.Fatalf("suggestions: %d %v", code, body)
	}
	for i := range digl(body, "data") {
		if digs(body, "data", i, "alert_id") == alertID.String() {
			if digs(body, "data", i, "direction") != "into_case" || digs(body, "data", i, "strength") != "medium" ||
				!strings.Contains(digs(body, "data", i, "reason"), "198.51.100.77") {
				t.Fatalf("suggestion: %v", dig(body, "data", i))
			}
			return digs(body, "data", i, "id")
		}
	}
	t.Fatalf("no pending suggestion of alert %s to case %s: %v", alertID, caseID, body)
	return ""
}

func TestC5MediumIsASuggestedLinkAcceptRejectIsolation(t *testing.T) {
	db := igaDB(t)
	c4Setup(t, db)
	if ok, reason := services.AgentCasesStatus(db); !ok {
		t.Skipf("case schema not present: %s", reason)
	}
	a, caseA, wdA := c5MediumWorld(t, db, "c5-medium-a")
	r, caseR, wdR := c5MediumWorld(t, db, "c5-medium-r")
	b := c4NewWorld(t, db, "c5-medium-b")
	p3Audit(t, db, a.g.ws, r.g.ws, b.g.ws)
	api := p3NewOwnersAPI(t, db)
	scope := "governance:read governance:enforce"
	tokA := api.token(a.g.ws, a.g.author, a.g.authorMember, scope)
	tokR := api.token(r.g.ws, r.g.author, r.g.authorMember, scope)
	tokB := api.token(b.g.ws, b.g.author, b.g.authorMember, scope)
	cA := caseA.String()

	// A suggestion, not a join: the case shows it pending and its confidence
	// stays strong; the alert's own case lists it from its side.
	sidA := c5PendingSuggestion(t, api, tokA, caseA, wdA.ID)
	code, body := arCall(t, api, http.MethodGet, "/cases/"+cA, tokA, nil)
	if code != http.StatusOK || num(body, "data", "pending_suggestions") < 1 || digs(body, "data", "confidence") != "strong" {
		t.Fatalf("case before the decision: %d pending %v confidence %q", code, dig(body, "data", "pending_suggestions"),
			digs(body, "data", "confidence"))
	}
	code, body = arCall(t, api, http.MethodGet, "/cases/"+wdA.CaseID.String()+"/suggestions", tokA, nil)
	if code != http.StatusOK || len(digl(body, "data")) == 0 || digs(body, "data", 0, "direction") != "from_case" {
		t.Fatalf("the alert's own case: %d %v", code, body)
	}
	// Each side counts its own decisions apart: those that add an alert to
	// the case, and those that move one of its alerts out.
	code, body = arCall(t, api, http.MethodGet, "/cases/"+wdA.CaseID.String(), tokA, nil)
	if code != http.StatusOK || num(body, "data", "pending_suggestions_from") != 1 || num(body, "data", "pending_suggestions") != 0 {
		t.Fatalf("the alert's own case counts: %d from %v into %v", code, dig(body, "data", "pending_suggestions_from"),
			dig(body, "data", "pending_suggestions"))
	}

	// Workspace B neither sees nor decides A's suggestions.
	for _, call := range []struct{ method, path string }{
		{http.MethodGet, "/cases/" + cA + "/suggestions"},
		{http.MethodPost, "/cases/" + cA + "/suggestions/" + sidA + "/accept"},
		{http.MethodPost, "/cases/" + cA + "/suggestions/" + sidA + "/reject"},
		{http.MethodPost, "/cases/" + uuid.NewString() + "/suggestions/" + sidA + "/accept"},
	} {
		if code, _ := arCall(t, api, call.method, call.path, tokB, nil); code != http.StatusNotFound {
			t.Errorf("B %s %s: %d, want 404", call.method, call.path, code)
		}
	}
	// A suggestion is decided through the case it suggests, not another.
	if code, _ := arCall(t, api, http.MethodPost, "/cases/"+wdA.CaseID.String()+"/suggestions/"+sidA+"/accept", tokA, nil); code != http.StatusNotFound {
		t.Errorf("accept through the wrong case: %d, want 404", code)
	}
	var still string
	db.Raw(`SELECT state FROM agent_case_suggestion WHERE id = ?`, sidA).Scan(&still)
	if still != "pending" {
		t.Fatalf("B's or the wrong case's calls decided it: %s", still)
	}

	// Accept: the alert joins with medium, recorded as the operator's; the
	// case it opened is closed as a duplicate; confidence and why follow.
	code, body = arCall(t, api, http.MethodPost, "/cases/"+cA+"/suggestions/"+sidA+"/accept", tokA, map[string]any{"reason": "same operator"})
	if code != http.StatusOK || digs(body, "data", "state") != "accepted" || digs(body, "data", "alert_case_id") != cA ||
		digs(body, "data", "decided_by") != a.g.author.String() {
		t.Fatalf("accept: %d %v", code, body)
	}
	var m struct {
		JoinStrength string
		AddedBy      string
	}
	db.Raw(`SELECT join_strength, added_by FROM agent_case_alert WHERE workspace_id = ? AND alert_id = ?`, a.g.ws, wdA.ID).Scan(&m)
	if m.JoinStrength != "medium" || m.AddedBy != a.g.author.String() {
		t.Fatalf("membership after accept: %+v", m)
	}
	var old struct {
		State, Outcome string
	}
	db.Raw(`SELECT state, outcome FROM agent_case WHERE id = ?`, *wdA.CaseID).Scan(&old)
	if old.State != "closed" || old.Outcome != "duplicate" {
		t.Fatalf("the emptied case: %+v", old)
	}
	code, body = arCall(t, api, http.MethodGet, "/cases/"+cA, tokA, nil)
	if code != http.StatusOK || digs(body, "data", "confidence") != "medium" || num(body, "data", "pending_suggestions") != 0 {
		t.Fatalf("case after accept: confidence %q pending %v", digs(body, "data", "confidence"), dig(body, "data", "pending_suggestions"))
	}
	found := false
	for i := range digl(body, "data", "alerts") {
		if digs(body, "data", "alerts", i, "id") == wdA.ID.String() {
			found = true
			if w := digs(body, "data", "alerts", i, "why"); !strings.Contains(w, "a person accepted") || !strings.Contains(w, "198.51.100.77") {
				t.Fatalf("why: %q", w)
			}
		}
	}
	if !found {
		t.Fatal("the accepted alert is not in the case")
	}
	if code, _ := arCall(t, api, http.MethodPost, "/cases/"+cA+"/suggestions/"+sidA+"/accept", tokA, nil); code != http.StatusConflict {
		t.Errorf("a second decision: %d, want 409", code)
	}

	// Reject (workspace R): the alert stays out; the pair is never suggested
	// again, even when the alert is placed again.
	sidR := c5PendingSuggestion(t, api, tokR, caseR, wdR.ID)
	code, body = arCall(t, api, http.MethodPost, "/cases/"+caseR.String()+"/suggestions/"+sidR+"/reject", tokR, nil)
	if code != http.StatusOK || digs(body, "data", "state") != "rejected" || digs(body, "data", "alert_case_id") != wdR.CaseID.String() {
		t.Fatalf("reject: %d %v", code, body)
	}
	var inCase int
	db.Raw(`SELECT count(*) FROM agent_case_alert WHERE workspace_id = ? AND case_id = ? AND alert_id = ?`, r.g.ws, caseR, wdR.ID).Scan(&inCase)
	if inCase != 0 {
		t.Fatal("a rejected alert joined the case")
	}
	// Place the alert again (as the cluster worker does for a case-less
	// alert): the medium tie is found again, but not suggested again.
	p3exec(t, db, `DELETE FROM agent_case_alert WHERE workspace_id = ? AND alert_id = ?`, r.g.ws, wdR.ID)
	if _, err := services.NewAgentCaseService(db).ClusterPending(context.Background(), r.g.ws); err != nil {
		t.Fatal(err)
	}
	var pairs []string
	db.Raw(`SELECT state FROM agent_case_suggestion WHERE workspace_id = ? AND case_id = ? AND alert_id = ?`, r.g.ws, caseR, wdR.ID).Scan(&pairs)
	if len(pairs) != 1 || pairs[0] != "rejected" {
		t.Fatalf("the rejected pair after placing again: %v", pairs)
	}
	db.Raw(`SELECT count(*) FROM agent_case_alert WHERE workspace_id = ? AND case_id = ? AND alert_id = ?`, r.g.ws, caseR, wdR.ID).Scan(&inCase)
	if inCase != 0 {
		t.Fatal("placing again joined the rejected alert")
	}
	if code, body := arCall(t, api, http.MethodGet, "/cases/"+caseR.String()+"/suggestions?state=pending", tokR, nil); code != http.StatusOK ||
		len(digl(body, "data")) != 0 {
		t.Fatalf("pending after reject: %d %v", code, body)
	}
	if code, _ := arCall(t, api, http.MethodGet, "/cases/"+caseR.String()+"/suggestions?state=maybe", tokR, nil); code != http.StatusBadRequest {
		t.Errorf("bad state filter: %d", code)
	}
}
