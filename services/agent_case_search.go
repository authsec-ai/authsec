package services

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/igaread"
)

// GET /cases?q=: a case is found by its number, its title, its alerts'
// titles, or the calls its alerts cite. Only cited calls are searched, never
// another case's nor the rest of a session, so a hit is evidence of the case.

// AgentCaseQueryMin and AgentCaseQueryMax bound q, in characters.
const (
	AgentCaseQueryMin = 2
	AgentCaseQueryMax = 200
)

var agentCaseNumberQuery = regexp.MustCompile(`^#(\d{1,9})$`)

// agentCaseQueryNumber is the case number "#10" names.
func agentCaseQueryNumber(q string) (int, bool) {
	m := agentCaseNumberQuery.FindStringSubmatch(q)
	if m == nil {
		return 0, false
	}
	n, err := strconv.Atoi(m[1])
	return n, err == nil
}

func validateAgentCaseQuery(q string) error {
	if q == "" {
		return nil
	}
	if n := utf8.RuneCountInString(q); n < AgentCaseQueryMin || n > AgentCaseQueryMax || strings.ContainsRune(q, 0) {
		return GovBadParam("q", "q must be between 2 and 200 characters.")
	}
	return nil
}

// agentCaseCitedSQL is each case of a workspace with the events its alerts
// cite: the case's pins, which outlive trimming, and the alerts' current
// evidence. Two arguments, both the workspace.
const agentCaseCitedSQL = `SELECT p.case_id, p.event_id FROM agent_case_evidence p WHERE p.workspace_id = ?
	UNION
	SELECT ca.case_id, btrim(r.ref->>'event_id')
	  FROM agent_case_alert ca
	  JOIN agent_alert a ON a.workspace_id = ca.workspace_id AND a.id = ca.alert_id
	 CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(a.evidence) = 'array' THEN a.evidence ELSE '[]'::jsonb END) AS r(ref)
	 WHERE ca.workspace_id = ?`

// agentCaseRecordMatchSQL matches the values of a redacted record, never its
// field names or how it reached AuthSec. One argument, the pattern.
const agentCaseRecordMatchSQL = `EXISTS (SELECT 1
	  FROM jsonb_path_query(e.body - 'provenance' - 'target_basis' - 'target_reason', '$.**') AS v(val)
	 WHERE jsonb_typeof(v.val) = 'string' AND v.val #>> '{}' ILIKE ? ESCAPE '\')`

// agentCaseEventJoinSQL reads the cited events by their key
// (workspace_id, provider, event_id), one lookup for each. OFFSET 0 keeps it
// that way: a plain join let the planner, which can't tell how many events the
// alerts' JSON cites, read every event of the workspace instead (AS-454).
const agentCaseEventJoinSQL = ` JOIN LATERAL (SELECT * FROM agent_evidence_event k WHERE k.workspace_id = ?
	 AND k.provider IN ('aws', 'azure', 'gcp', 'k8s', 'gateway') AND k.event_id = cited.event_id OFFSET 0) e ON true`

func agentCaseLike(q string) string { return "%" + igaread.EscapeLike(q) + "%" }

// agentCaseQueryWhere is the condition on agent_case c for q ("" when none).
// Titles carry backticks around names, which nobody types.
func agentCaseQueryWhere(ws uuid.UUID, q string) (string, []any) {
	if q == "" {
		return "", nil
	}
	if n, ok := agentCaseQueryNumber(q); ok {
		return ` AND c.number = ?`, []any{n}
	}
	like := agentCaseLike(q)
	return ` AND (replace(c.title, '` + "`" + `', '') ILIKE ? ESCAPE '\'
		OR EXISTS (SELECT 1 FROM agent_case_alert qa JOIN agent_alert a ON a.workspace_id = qa.workspace_id AND a.id = qa.alert_id
		            WHERE qa.workspace_id = c.workspace_id AND qa.case_id = c.id
		              AND replace(a.title, '` + "`" + `', '') ILIKE ? ESCAPE '\')
		OR c.id IN (SELECT cited.case_id FROM (` + agentCaseCitedSQL + `) cited` + agentCaseEventJoinSQL + `
		             WHERE ` + agentCaseRecordMatchSQL + `))`,
		[]any{like, like, ws, ws, ws, like}
}

// setAgentCaseMatches names, on each found case, the first cited call q
// matched, so an answer says why the case is in it. A case found by its
// number or title alone names none.
func setAgentCaseMatches(tx *gorm.DB, ws uuid.UUID, q string, rows []AgentCase) error {
	if _, number := agentCaseQueryNumber(q); q == "" || number || len(rows) == 0 {
		return nil
	}
	var hits []agentCaseCitedRow
	if err := tx.Raw(`SELECT DISTINCT ON (cited.case_id) cited.case_id, e.*
	                    FROM (`+agentCaseCitedSQL+`) cited`+agentCaseEventJoinSQL+`
	                   WHERE cited.case_id IN ? AND `+agentCaseRecordMatchSQL+`
	                   ORDER BY cited.case_id, e.event_time, e.id`,
		ws, ws, ws, agentCaseIDs(rows), agentCaseLike(q)).Scan(&hits).Error; err != nil {
		return err
	}
	byCase := make(map[uuid.UUID]AgentCaseTimelineEntry, len(hits))
	for _, h := range hits {
		byCase[h.CaseID] = agentCaseTimelineEntry(h.AgentEvidenceEvent, nil)
	}
	for i := range rows {
		if e, ok := byCase[rows[i].ID]; ok {
			rows[i].Match = &e
		}
	}
	return nil
}

// AgentCaseCitedMax is how many cited calls a listed case carries at most.
const AgentCaseCitedMax = 10

type agentCaseCitedRow struct {
	CaseID uuid.UUID `gorm:"column:case_id"`
	AgentEvidenceEvent
}

func agentCaseIDs(rows []AgentCase) []uuid.UUID {
	ids := make([]uuid.UUID, len(rows))
	for i := range rows {
		ids[i] = rows[i].ID
	}
	return ids
}

// setAgentCaseCitedCalls puts on each listed case the calls its alerts cite,
// in one read, so a list can say what a case is about, not only which event
// opened it.
func setAgentCaseCitedCalls(tx *gorm.DB, ws uuid.UUID, rows []AgentCase) error {
	if len(rows) == 0 {
		return nil
	}
	var cited []agentCaseCitedRow
	if err := tx.Raw(`SELECT * FROM (
	                    SELECT cited.case_id, e.*, row_number() OVER (PARTITION BY cited.case_id ORDER BY e.event_time, e.id) AS n
	                      FROM (`+agentCaseCitedSQL+`) cited`+agentCaseEventJoinSQL+`
	                     WHERE cited.case_id IN ?) t
	                   WHERE t.n <= ? ORDER BY t.case_id, t.n`,
		ws, ws, ws, agentCaseIDs(rows), AgentCaseCitedMax+1).Scan(&cited).Error; err != nil {
		return err
	}
	byCase := map[uuid.UUID][]AgentCaseTimelineEntry{}
	for _, r := range cited {
		byCase[r.CaseID] = append(byCase[r.CaseID], agentCaseTimelineEntry(r.AgentEvidenceEvent, nil))
	}
	for i := range rows {
		if calls := byCase[rows[i].ID]; len(calls) <= AgentCaseCitedMax {
			rows[i].CitedCalls = calls
		}
	}
	return nil
}

// AgentCaseSecretsMax is how many secret names a listed case carries at most.
const AgentCaseSecretsMax = 20

// setAgentCaseSecretsRead names on each listed case the secrets its cited
// calls read. Every cited call counts, not only those setAgentCaseCitedCalls
// lists: a workload's grouped runs cite more than that.
func setAgentCaseSecretsRead(tx *gorm.DB, ws uuid.UUID, rows []AgentCase) error {
	if len(rows) == 0 {
		return nil
	}
	var read []struct {
		CaseID uuid.UUID `gorm:"column:case_id"`
		Secret string    `gorm:"column:secret"`
	}
	if err := tx.Raw(`SELECT cited.case_id, e.body->'facts'->>'`+agentruntime.FactSecretID+`' AS secret
	                    FROM (`+agentCaseCitedSQL+`) cited`+agentCaseEventJoinSQL+`
	                   WHERE cited.case_id IN ? AND e.outcome = 'success' AND e.event_source = 'secretsmanager.amazonaws.com'
	                     AND e.event_name IN ('GetSecretValue', 'BatchGetSecretValue')
	                     AND COALESCE(e.body->'facts'->>'`+agentruntime.FactSecretID+`', '') <> ''
	                   GROUP BY 1, 2 ORDER BY 1, min(e.event_time), 2`,
		ws, ws, ws, agentCaseIDs(rows)).Scan(&read).Error; err != nil {
		return err
	}
	byCase := map[uuid.UUID][]string{}
	for _, r := range read {
		for _, id := range strings.Split(r.Secret, ",") {
			name := agentTitleSecretName(strings.TrimSpace(id))
			if have := byCase[r.CaseID]; name != "" && len(have) < AgentCaseSecretsMax && !slices.Contains(have, name) {
				byCase[r.CaseID] = append(have, name)
			}
		}
	}
	for i := range rows {
		rows[i].SecretsRead = byCase[rows[i].ID]
	}
	return nil
}
