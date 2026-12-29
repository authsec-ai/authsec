package services

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

/* agent_case_activity.go: whose activity a case is about, told at read time
   from the calls its alerts cite, each checked by exact provenance
   (agent_own_activity.go). Nothing is stored: the case, its severity and its
   evidence stay as they were written. */

// AgentCaseActivity* are a case's activity_class.
const (
	AgentCaseActivityAuthSec    = "authsec_operational" // everything cited is a call, every call is AuthSec's own, verified
	AgentCaseActivityCustomer   = "customer"            // every cited call was checked and none is AuthSec's
	AgentCaseActivityMixed      = "mixed"               // some are AuthSec's, some are someone else's
	AgentCaseActivityUnresolved = "unresolved"          // at least one cited call couldn't be settled, or none is cited
)

// Why a case whose checked calls are all AuthSec's own still isn't called
// AuthSec's: it also rests on something no check covers.
const (
	ActivityDoubtNotACall = "not_an_api_call" // a finding, a usage record or a silent source
	ActivityDoubtNotCited = "not_cited"       // calls the rule matched past what the alert cites
)

// AgentCaseActivityClasses are the classes, in the order a list offers them.
var AgentCaseActivityClasses = []string{AgentCaseActivityCustomer, AgentCaseActivityMixed, AgentCaseActivityUnresolved, AgentCaseActivityAuthSec}

// AgentCaseActivityCount is how many cited calls one reason code covers.
type AgentCaseActivityCount struct {
	Code  string `json:"code"`
	Calls int    `json:"calls"`
}

// AgentCaseActivityBasis is what a case's activity_class rests on.
type AgentCaseActivityBasis struct {
	Cited   int `json:"cited"`   // the API calls the case's alerts cite
	Matched int `json:"matched"` // of those, verified as AuthSec's own
	// Checks: what the matched calls were matched as (OwnCall*).
	Checks []AgentCaseActivityCount `json:"checks"`
	// Unproven: why the calls that couldn't be settled couldn't (OwnDoubt*).
	Unproven []AgentCaseActivityCount `json:"unproven"`
	// TargetNotRecorded: matched refusals whose record doesn't say which
	// resource was asked about. Everything else about them matched.
	TargetNotRecorded int `json:"target_not_recorded"`
}

// AgentCaseCitedAnswers is how the provider answered every call a case's
// alerts cite. NoRecord are the cited calls AuthSec holds no record of, and
// NotCited the calls the rules matched past those the alerts cite: how either
// was answered isn't known, which never means they failed.
type AgentCaseCitedAnswers struct {
	Succeeded int `json:"succeeded"`
	Refused   int `json:"refused"`
	Failed    int `json:"failed"`
	NoRecord  int `json:"no_record"`
	NotCited  int `json:"not_cited"`
}

// agentCaseActivity is one case's class, its basis and its calls' answers.
type agentCaseActivity struct {
	class   string
	basis   AgentCaseActivityBasis
	answers AgentCaseCitedAnswers
}

// evidenceRank is how far the case's evidence goes, highest first: a cited
// call succeeded; whether one did isn't known; every one was refused or
// failed; all of it is AuthSec's own, verified. The severity stays the
// alerts': this only orders cases of one severity.
func (a agentCaseActivity) evidenceRank() int {
	switch {
	case a.class == AgentCaseActivityAuthSec:
		return 0
	case a.answers.Succeeded > 0:
		return 3
	case a.basis.Cited == 0 || a.answers.NoRecord+a.answers.NotCited > 0:
		return 2
	}
	return 1
}

// agentCaseTally counts one case's cited calls as they are read.
type agentCaseTally struct {
	cited, matched, other, noTarget int
	records, uncited                int // cited but not API calls; matched but not cited
	checks, unproven                map[string]int
	answers                         AgentCaseCitedAnswers
}

func (t *agentCaseTally) answer(r *agentCaseActivityRow) {
	if !r.Held {
		t.answers.NoRecord++
		return
	}
	switch agentCaseCallResult(r.Outcome, r.ErrorCode) {
	case "succeeded":
		t.answers.Succeeded++
	case "refused":
		t.answers.Refused++
	default:
		t.answers.Failed++
	}
}

func (t *agentCaseTally) add(env *agentDetectEnv, r agentCaseActivityRow) {
	t.cited++
	t.answer(&r)
	match, doubt := r.verdict(env)
	switch {
	case match != "":
		t.matched++
		t.checks[match]++
		if match == OwnCallSetupRefused && !r.statesTarget() {
			t.noTarget++
		}
	case doubt != "":
		t.unproven[doubt]++
	default:
		t.other++
	}
}

func (t *agentCaseTally) result() agentCaseActivity {
	class := AgentCaseActivityUnresolved
	switch {
	case t.cited == 0:
	case t.matched == t.cited && t.records+t.uncited > 0:
		if t.records > 0 {
			t.unproven[ActivityDoubtNotACall] = t.records
		}
		if t.uncited > 0 {
			t.unproven[ActivityDoubtNotCited] = t.uncited
		}
	case t.matched == t.cited:
		class = AgentCaseActivityAuthSec
	case t.matched > 0 && t.other > 0:
		class = AgentCaseActivityMixed
	case t.other == t.cited:
		class = AgentCaseActivityCustomer
	}
	return agentCaseActivity{class: class, answers: t.answers, basis: AgentCaseActivityBasis{Cited: t.cited, Matched: t.matched,
		Checks: activityCounts(t.checks), Unproven: activityCounts(t.unproven), TargetNotRecorded: t.noTarget}}
}

// activityCounts lists counts, largest first.
func activityCounts(m map[string]int) []AgentCaseActivityCount {
	out := make([]AgentCaseActivityCount, 0, len(m))
	for code, n := range m {
		out = append(out, AgentCaseActivityCount{Code: code, Calls: n})
	}
	slices.SortFunc(out, func(a, b AgentCaseActivityCount) int {
		if a.Calls != b.Calls {
			return b.Calls - a.Calls
		}
		return strings.Compare(a.Code, b.Code)
	})
	return out
}

// agentCaseActivityRow is one thing one case cites: a call, or a record that
// is not one (IsCall false).
type agentCaseActivityRow struct {
	CaseID      uuid.UUID       `gorm:"column:case_id"`
	IsCall      bool            `gorm:"column:is_call"`
	Held        bool            `gorm:"column:held"`
	Provider    string          `gorm:"column:provider"`
	Outcome     string          `gorm:"column:outcome"`
	ErrorCode   string          `gorm:"column:error_code"`
	ConnectorID *uuid.UUID      `gorm:"column:connector_id"`
	Body        json.RawMessage `gorm:"column:body"`
	event       agentruntime.Event
}

// verdict is ownCall for a stored call. env is its connector's (nil: not held).
func (r *agentCaseActivityRow) verdict(env *agentDetectEnv) (match, doubt string) {
	if !r.Held {
		return "", OwnDoubtNoRecord
	}
	if r.Provider != agentruntime.ProviderAWS {
		return "", OwnDoubtProvider
	}
	e, ok := agentEventFromRecord(r.Body)
	if !ok {
		return "", OwnDoubtNoRecord
	}
	r.event = e
	return env.ownCall(e)
}

// statesTarget reports whether the stored call names what it asked about;
// GetAccountSummary asks about the account and has nothing to name.
func (r *agentCaseActivityRow) statesTarget() bool {
	f := r.event.RequestFacts
	return r.event.EventName == "GetAccountSummary" || len(r.event.Resources) > 0 ||
		f[agentruntime.FactRoleName] != "" || f[agentruntime.FactRoleARN] != ""
}

// agentCaseActivities is the class of every case whose id caseSQL selects, in
// one read of their cited calls plus the workspace's provenance.
func agentCaseActivities(tx *gorm.DB, ws uuid.UUID, caseSQL string, caseArgs []any) (map[uuid.UUID]agentCaseActivity, error) {
	var ids []uuid.UUID
	if err := tx.Raw(caseSQL, caseArgs...).Scan(&ids).Error; err != nil {
		return nil, err
	}
	out := make(map[uuid.UUID]agentCaseActivity, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	envs, err := loadOwnProvenance(tx, ws, nil)
	if err != nil {
		return nil, err
	}
	tallies := make(map[uuid.UUID]*agentCaseTally, len(ids))
	for _, id := range ids {
		tallies[id] = &agentCaseTally{checks: map[string]int{}, unproven: map[string]int{}}
	}
	idArg := uuidStrings(ids)
	var past []struct {
		CaseID uuid.UUID `gorm:"column:case_id"`
		N      int       `gorm:"column:n"`
	}
	if err := tx.Raw(`SELECT ca.case_id, sum(a.event_count - jsonb_array_length(a.evidence)) AS n
	                    FROM agent_case_alert ca JOIN agent_alert a ON a.workspace_id = ca.workspace_id AND a.id = ca.alert_id
	                   WHERE ca.workspace_id = ? AND ca.case_id = ANY(?::uuid[]) AND jsonb_typeof(a.evidence) = 'array'
	                     AND a.event_count > jsonb_array_length(a.evidence)
	                   GROUP BY 1`, ws, idArg).Scan(&past).Error; err != nil {
		return nil, err
	}
	for _, p := range past {
		if t := tallies[p.CaseID]; t != nil {
			t.uncited, t.answers.NotCited = p.N, p.N
		}
	}
	rows, err := tx.Raw(`SELECT DISTINCT ON (cited.case_id, cited.event_id) cited.case_id, `+agentCaseCitedCallSQL+` AS is_call,
	                            e.id IS NOT NULL AS held, COALESCE(e.provider, '') AS provider, COALESCE(e.outcome, '') AS outcome,
	                            COALESCE(e.error_code, '') AS error_code, e.connector_id, e.body - 'provenance' AS body
	                       FROM (`+agentCaseCitedSQL+`) cited LEFT`+agentCaseEventJoinSQL+`
	                      WHERE cited.case_id = ANY(?::uuid[])
	                      ORDER BY cited.case_id, cited.event_id, e.provider`, ws, ws, ws, idArg).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r agentCaseActivityRow
		if err := tx.ScanRows(rows, &r); err != nil {
			return nil, err
		}
		t := tallies[r.CaseID]
		if t == nil {
			continue
		}
		if !r.IsCall {
			t.records++
			continue
		}
		var env *agentDetectEnv
		if r.ConnectorID != nil && *r.ConnectorID != uuid.Nil {
			env = envs[*r.ConnectorID]
		}
		t.add(env, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for id, t := range tallies {
		out[id] = t.result()
	}
	return out, nil
}

// setAgentCaseActivity puts each row's class, basis, answers and recurrence key
// on it.
// known holds classes already read; nil reads them for rows.
func setAgentCaseActivity(tx *gorm.DB, ws uuid.UUID, rows []AgentCase, known map[uuid.UUID]agentCaseActivity) error {
	if len(rows) == 0 {
		return nil
	}
	if known == nil {
		var err error
		if known, err = agentCaseActivities(tx, ws, `SELECT id FROM agent_case WHERE workspace_id = ? AND id IN ?`,
			[]any{ws, agentCaseIDs(rows)}); err != nil {
			return err
		}
	}
	var subjects []struct {
		CaseID     uuid.UUID `gorm:"column:case_id"`
		Detection  string    `gorm:"column:detection"`
		IdentityID uuid.UUID `gorm:"column:identity_id"`
	}
	if err := tx.Raw(`SELECT DISTINCT ca.case_id, a.detection, a.identity_id
	                    FROM agent_case_alert ca JOIN agent_alert a ON a.workspace_id = ca.workspace_id AND a.id = ca.alert_id
	                   WHERE ca.workspace_id = ? AND ca.case_id IN ?
	                   ORDER BY 1, 3, 2`, ws, agentCaseIDs(rows)).Scan(&subjects).Error; err != nil {
		return err
	}
	type subject struct {
		identities, detections []string
	}
	of := map[uuid.UUID]subject{}
	for _, s := range subjects {
		c := of[s.CaseID]
		if id := s.IdentityID.String(); !slices.Contains(c.identities, id) {
			c.identities = append(c.identities, id)
		}
		c.detections = append(c.detections, s.Detection)
		of[s.CaseID] = c
	}
	for i := range rows {
		r := &rows[i]
		if a, ok := known[r.ID]; ok {
			r.ActivityClass, r.ActivityBasis, r.CitedAnswers = a.class, &a.basis, &a.answers
		}
		if s := of[r.ID]; len(s.identities) == 1 && r.ActivityClass != "" {
			r.RecurrenceKey = recurrenceKey(strings.Join(s.detections, ","), s.identities[0], r.ActivityClass, r.Severity, r.State)
		}
	}
	return nil
}

// ownRoleSettled reports whether the case may be called AuthSec's own for the
// role that made its calls. The role alone isn't proof: a refused write or an
// unexpected call made with it stays unsettled. Get always sets the class;
// an unset one leaves the role's own checks to decide.
func (c *AgentCase) ownRoleSettled() bool {
	return c.ActivityClass == "" || c.ActivityClass == AgentCaseActivityAuthSec
}

// recurrenceKey is the same for cases of one identity and the same detections
// whose class, severity and state agree, so what a group's row says is true of
// every case in it. It is opaque: it groups rows and names nothing.
func recurrenceKey(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(sum[:8])
}

// agentCaseActivityFilter reads the activity_class parameter: one class or
// several, separated by commas.
func agentCaseActivityFilter(v string) ([]string, error) {
	if strings.TrimSpace(v) == "" {
		return nil, nil
	}
	var out []string
	for _, c := range strings.Split(v, ",") {
		c = strings.TrimSpace(c)
		if !slices.Contains(AgentCaseActivityClasses, c) {
			return nil, GovBadParam("activity_class", "activity_class must be one or more of "+strings.Join(AgentCaseActivityClasses, ", ")+".")
		}
		if !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	return out, nil
}
