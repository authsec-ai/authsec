package integration

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/services"
)

// PR #114 review §2 (N3): correlation fixes.
//   - N3-1: the same role re-assumed from the same IP is a MEDIUM tie
//     between two different credentials -> a suggested link, never a join;
//     the CI session vs the attacker's (another session, address and tool)
//     stays weak.
//   - N3-2: the split rule reads each alert's outcome (evidence_result),
//     not its rule.
//   - N3-3: an operator's move / accepted suggestion shows in the case's
//     confidence and in each alert's why.

type n3AlertIn struct {
	identity uuid.UUID
	det      string
	key      string // access key id (the session's)
	session  string // C4 session key
	ip, ua   string
	result   string // evidence_result
	at       time.Time
}

func n3Alert(t *testing.T, db *gorm.DB, g *p3Gov, in n3AlertIn) uuid.UUID {
	t.Helper()
	wl, _ := json.Marshal([]uuid.UUID{})
	evID := "ev-" + uuid.NewString()[:12]
	ev, _ := json.Marshal([]map[string]any{{"event_id": evID, "time": in.at, "source": "sts.amazonaws.com", "name": "GetCallerIdentity", "result": in.result}})
	var ids []uuid.UUID
	if err := db.Raw(`INSERT INTO agent_alert (workspace_id, connector_id, identity_id, workload_ids, subject_label, subject_name, detection,
	                     severity, title, dedupe_key, first_seen, last_seen, event_count, evidence, state,
	                     access_key_id, access_key_ids, session_key, source_ip, source_ips, user_agent, evidence_result)
	                  VALUES (?, ?, ?, ?::jsonb, 'agent', 'n3-role', ?, 'high', ?, ?, ?, ?, 1, ?::jsonb, 'open',
	                          ?, ARRAY[?]::text[], ?, ?, ARRAY[?]::text[], ?, ?) RETURNING id`,
		g.ws, g.conn, in.identity, string(wl), in.det, in.det+": n3-role", in.identity.String()+"/"+in.det+"/"+evID, in.at, in.at, string(ev),
		in.key, in.key, in.session, in.ip, in.ip, in.ua, in.result).Scan(&ids).Error; err != nil || len(ids) != 1 {
		t.Fatal(err, ids)
	}
	return ids[0]
}

func n3Sess(role, name string, issued time.Time) string {
	return "sess:" + role + "/" + name + "@" + issued.UTC().Format(time.RFC3339)
}

func TestN3MediumSuggestionForReassumedRoleAndCIStaysWeak(t *testing.T) {
	db := igaDB(t)
	if ok, reason := services.AgentCasesStatus(db); !ok {
		t.Skipf("case schema not present: %s", reason)
	}
	g := p3NewGov(t, db, "n3-medium")
	ctx := context.Background()
	t0 := time.Now().UTC().Add(-3 * time.Hour).Truncate(time.Second)
	role := uuid.New()
	roleARN := "arn:aws:iam::111111111111:role/n3-app"

	// The attacker's first session from 203.0.113.66.
	a1 := n3Alert(t, db, g, n3AlertIn{identity: role, det: "R-SECRET-SWEEP", key: "ASIAN3ATTACKERONE001",
		session: n3Sess(roleARN, "attacker-1", t0.Add(-time.Minute)), ip: "203.0.113.66", ua: "python-requests/2.31", result: "succeeded", at: t0})
	acCluster(t, db, g.ws, t0)
	case1 := acCaseOf(t, db, g.ws, a1)
	// The same role re-assumed (another session, another key) from the SAME IP.
	a2 := n3Alert(t, db, g, n3AlertIn{identity: role, det: "R-WRITE-DELETE", key: "ASIAN3ATTACKERTWO002",
		session: n3Sess(roleARN, "attacker-2", t0.Add(20*time.Minute)), ip: "203.0.113.66", ua: "aws-cli/2.15.0", result: "succeeded",
		at: t0.Add(25 * time.Minute)})
	// A CI run of the same role: another session, address and tool.
	ci := n3Alert(t, db, g, n3AlertIn{identity: role, det: "R-WRITE-DELETE", key: "ASIAN3CIRUNSEVEN0001",
		session: n3Sess(roleARN, "ci-run-7", t0.Add(10*time.Minute)), ip: "198.51.100.20", ua: "Boto3/1.34 md/ci", result: "succeeded",
		at: t0.Add(30 * time.Minute)})
	acCluster(t, db, g.ws, t0)
	case2, caseCI := acCaseOf(t, db, g.ws, a2), acCaseOf(t, db, g.ws, ci)
	if case1 == uuid.Nil || case2 == uuid.Nil || caseCI == uuid.Nil || case2 == case1 || caseCI == case1 || caseCI == case2 {
		t.Fatalf("medium and weak never join: cases %s %s %s", case1, case2, caseCI)
	}
	// A suggestion stored in an earlier release's words reads in today's.
	if err := db.Exec(`UPDATE agent_case_suggestion SET reason = 'Accept to add the alert to this case, or reject.' WHERE workspace_id = ?`, g.ws).Error; err != nil {
		t.Fatal(err)
	}
	svc := services.NewAgentCaseService(db)
	sgs, err := svc.Suggestions(ctx, g.ws, case1, "")
	if err != nil {
		t.Fatal(err)
	}
	var sid uuid.UUID
	for _, s := range sgs {
		if s.AlertID == ci {
			t.Fatalf("the CI session was suggested into the attacker's case: %+v", s)
		}
		if s.AlertID == a2 && s.Direction == services.AgentCaseSuggestionInto {
			sid = s.ID
			ind := strings.Join(s.Indicators, ",")
			if s.Strength != "medium" || !strings.Contains(ind, "ip:203.0.113.66") || !strings.Contains(ind, "other_credential") ||
				!strings.Contains(s.Reason, "a different session or key") || strings.Contains(s.Reason, "this case") {
				t.Fatalf("the re-assumed role's suggestion: %+v", s)
			}
		}
	}
	if sid == uuid.Nil {
		t.Fatalf("no medium suggestion for the role re-assumed from the same IP: %+v", sgs)
	}
	var weak int
	db.Raw(`SELECT count(*) FROM agent_case_link WHERE workspace_id = ? AND case_id = ? AND other_case_id = ?
	          AND relation = 'related' AND reason = 'weak_indicator'`, g.ws, caseCI, case1).Scan(&weak)
	if weak != 1 {
		t.Fatalf("the CI session's case is not linked weak to the attacker's: %d", weak)
	}

	// N3-3: accepting is an operator's decision; the case reads medium and
	// the alert's why names the operator.
	if _, err := svc.AcceptSuggestion(ctx, g.ws, case1, sid, g.author, "same address"); err != nil {
		t.Fatal(err)
	}
	v, err := svc.Get(ctx, g.ws, case1)
	if err != nil {
		t.Fatal(err)
	}
	if v.Confidence != services.AgentCaseConfidenceMedium {
		t.Fatalf("confidence with an accepted suggestion: %q", v.Confidence)
	}
	for _, x := range v.Alerts {
		if x.ID == a2 && (!strings.Contains(x.Why, "operator accepted") || !strings.Contains(x.Why, g.author.String()) ||
			!strings.Contains(x.Why, "different credential")) {
			t.Fatalf("why of the accepted alert: %q", x.Why)
		}
	}

	// A plain move by an operator: confidence "operator", the why says so
	// and what the alert shares with the case.
	if _, err := svc.MoveAlerts(ctx, g.ws, case1, g.author, []uuid.UUID{ci}); err != nil {
		t.Fatal(err)
	}
	v, err = svc.Get(ctx, g.ws, case1)
	if err != nil {
		t.Fatal(err)
	}
	if v.Confidence != services.AgentCaseConfidenceOperator {
		t.Fatalf("confidence after a manual move: %q", v.Confidence)
	}
	for _, x := range v.Alerts {
		if x.ID == ci && (x.JoinStrength != "manual" || !strings.Contains(x.Why, "An operator put this alert") ||
			!strings.Contains(x.Why, "the same identity") || !strings.Contains(x.Why, g.author.String())) {
			t.Fatalf("why of the moved alert: %+v %q", x.Matched, x.Why)
		}
	}
	// Another workspace never sees the case.
	other := p3NewGov(t, db, "n3-medium-b")
	if _, err := svc.Get(ctx, other.ws, case1); err == nil {
		t.Fatal("another workspace read the case")
	}
}

func TestN3SuccessAfterAttemptsByOutcome(t *testing.T) {
	db := igaDB(t)
	if ok, reason := services.AgentCasesStatus(db); !ok {
		t.Skipf("case schema not present: %s", reason)
	}
	g := p3NewGov(t, db, "n3-split")
	t0 := time.Now().UTC().Add(-3 * time.Hour).Truncate(time.Second)
	user := uuid.New()
	key := "AKIAN3SPLITKEY000001"
	in := func(det, result string, at time.Time) n3AlertIn {
		return n3AlertIn{identity: user, det: det, key: key, session: "key:" + key, ip: "203.0.113.9", ua: "curl/8", result: result, at: at}
	}
	// A refused sweep, then a "success-class" rule whose calls were all
	// refused: an attempt by outcome, so it joins the attempts case.
	sweep := n3Alert(t, db, g, in("R-REFUSED-SWEEP", "attempted", t0))
	acCluster(t, db, g.ws, t0)
	tried := n3Alert(t, db, g, in("D1", "attempted", t0.Add(5*time.Minute)))
	acCluster(t, db, g.ws, t0)
	cAttempts := acCaseOf(t, db, g.ws, sweep)
	if cAttempts == uuid.Nil || acCaseOf(t, db, g.ws, tried) != cAttempts {
		t.Fatalf("a refused D1 is an attempt and joins the attempts case: %s vs %s", acCaseOf(t, db, g.ws, tried), cAttempts)
	}
	// A successful R-FAST-PIVOT (a signal by its rule) after attempts only:
	// a success by outcome, so it opens a new case linked success_after_attempts.
	pivot := n3Alert(t, db, g, in("R-FAST-PIVOT", "succeeded", t0.Add(10*time.Minute)))
	acCluster(t, db, g.ws, t0)
	cPivot := acCaseOf(t, db, g.ws, pivot)
	if cPivot == uuid.Nil || cPivot == cAttempts {
		t.Fatalf("a successful R-FAST-PIVOT joined an attempts-only case: %s", cPivot)
	}
	var reason string
	db.Raw(`SELECT reason FROM agent_case_link WHERE workspace_id = ? AND case_id = ? AND other_case_id = ? AND relation = 'related'`,
		g.ws, cPivot, cAttempts).Scan(&reason)
	if reason != "success_after_attempts" {
		t.Fatalf("link reason %q", reason)
	}
	v, err := services.NewAgentCaseService(db).Get(context.Background(), g.ws, cPivot)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Alerts) != 1 || v.Alerts[0].OutcomeClass != services.AgentAlertClassSuccess {
		t.Fatalf("the pivot's outcome class: %+v", v.Alerts)
	}
}
