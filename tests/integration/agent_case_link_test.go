package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/models"
	"github.com/authsec-ai/authsec/services"
)

// AS-506: two functions run as one role. An incident whose session carries one
// function's name is that function's; to the other, and when the session names
// nobody, only the shared role ties it. The agent's count, its split and the
// incident list always agree.
func TestAgentCasesSayWhatTiesThemToTheAgent(t *testing.T) {
	db := igaDB(t)
	a, b := arSeedWorld(t, db, "cla"), arSeedWorld(t, db, "clb")
	t.Cleanup(func() {
		for _, ws := range []uuid.UUID{a.ws, b.ws} {
			for _, tbl := range []string{"agent_case_alert", "agent_case", "agent_alert"} {
				db.Exec(`DELETE FROM `+tbl+` WHERE workspace_id = ?`, ws)
			}
		}
	})
	refunds := c2WorkloadID(t, db, a.ws, models.WorkloadLambdaFunction, "refunds-cla")
	orders := c2WorkloadID(t, db, a.ws, models.WorkloadLambdaFunction, "orders-cla")
	var roleARN string
	if err := db.Raw(`SELECT native_id FROM cloud_identity WHERE id = ?`, a.shared).Scan(&roleARN).Error; err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	number := 9100
	opened := func(state, session string, workloads []uuid.UUID) uuid.UUID {
		t.Helper()
		alert := acAlert(t, db, a.ws, a.conn, a.shared, workloads, "D5", "medium", now, now)
		if session != "" {
			arExec(t, db, `UPDATE agent_alert SET session_key = ? WHERE id = ?`,
				fmt.Sprintf("sess:%s/%s@%s", roleARN, session, now.Format(time.RFC3339)), alert)
		}
		return clCase(t, db, a.ws, &number, state, alert)
	}
	both := []uuid.UUID{refunds, orders}
	named := opened("open", "refunds-cla", both)
	unnamed := opened("open", "AWSCLI-Session-1", both)
	noWorkloads := opened("open", "", nil)
	closed := opened("closed", "orders-cla", both)

	type tie = services.AgentCaseTie
	role, own := tie{Basis: services.AgentCaseByRole}, tie{Basis: services.AgentCaseByWorkload}
	listed := func(ws, agent uuid.UUID, state string) map[uuid.UUID]tie {
		t.Helper()
		id := agent
		page, err := services.NewAgentCaseService(db).Page(context.Background(), ws, services.AgentCaseFilter{State: state, Agent: &id}, "", 50)
		if err != nil {
			t.Fatal(err)
		}
		out := map[uuid.UUID]tie{}
		for _, c := range page.Rows {
			if c.AgentLink == nil {
				t.Fatalf("case #%d is listed for an agent and doesn't say why", c.Number)
			}
			out[c.ID] = *c.AgentLink
		}
		if page.Total == nil || *page.Total != len(out) {
			t.Fatalf("total %v of %d", page.Total, len(out))
		}
		return out
	}
	same := func(what string, got, want map[uuid.UUID]tie) {
		t.Helper()
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%s: %v, want %v", what, got, want)
		}
	}
	same("the function the session names", listed(a.ws, refunds, "open"), map[uuid.UUID]tie{named: own, unnamed: role, noWorkloads: role})
	same("the other function of the role", listed(a.ws, orders, "open"),
		map[uuid.UUID]tie{named: {Basis: services.AgentCaseByRole, Names: "refunds-cla"}, unnamed: role, noWorkloads: role})
	same("its closed one", listed(a.ws, orders, "closed"), map[uuid.UUID]tie{closed: own})
	it := tie{Basis: services.AgentCaseByIdentity}
	same("the role itself", listed(a.ws, a.shared, "open"), map[uuid.UUID]tie{named: it, unnamed: it, noWorkloads: it})
	same("another role's function", listed(a.ws, c2WorkloadID(t, db, a.ws, models.WorkloadLambdaFunction, "support-bot-cla"), "open"), map[uuid.UUID]tie{})
	same("another workspace", listed(b.ws, refunds, ""), map[uuid.UUID]tie{})

	if _, err := services.NewAgentRuntimeService(db).RunAgentInference(context.Background(), a.ws, a.conn); err != nil {
		t.Fatal(err)
	}
	code, body := newAIAPI(t, db).as(a.ws, a.human, a.membership).do("GET", "/agent-identities?provider=aws&limit=200", nil)
	if code != 200 {
		t.Fatalf("agents: %d %v", code, body)
	}
	for name, want := range map[string]string{"refunds-cla": `{"role":2,"workload":1}`, "orders-cla": `{"role":3}`, "support-bot-cla": `{}`} {
		r := c2Find(c2Rows(t, body), "name", name)
		if r == nil {
			t.Fatalf("%s isn't listed", name)
		}
		if got, _ := json.Marshal(r["case_links"]); string(got) != want {
			t.Errorf("%s: case_links %s, want %s", name, got, want)
		}
		total := 0
		for _, n := range r["case_links"].(map[string]any) {
			total += int(n.(float64))
		}
		id := uuid.MustParse(r["id"].(string))
		if r["open_cases"] != float64(total) || total != len(listed(a.ws, id, "open")) {
			t.Errorf("%s: %v open, split %d, listed %d", name, r["open_cases"], total, len(listed(a.ws, id, "open")))
		}
	}
}

func clCase(t *testing.T, db *gorm.DB, ws uuid.UUID, number *int, state string, alert uuid.UUID) uuid.UUID {
	t.Helper()
	id := uuid.New()
	*number++
	arExec(t, db, `INSERT INTO agent_case (id, workspace_id, number, title, severity, opened_by) VALUES (?, ?, ?, 'x', 'medium', 'system')`, id, ws, *number)
	arExec(t, db, `INSERT INTO agent_case_alert (workspace_id, case_id, alert_id, added_by) VALUES (?, ?, ?, 'system')`, ws, id, alert)
	if state == "closed" {
		arExec(t, db, `UPDATE agent_case SET state = 'closed', outcome = 'benign', closed_at = now(), closed_by = ? WHERE id = ?`, uuid.New(), id)
	}
	return id
}
