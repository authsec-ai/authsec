package services

import (
	"encoding/json"
	"fmt"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	"github.com/authsec-ai/authsec/models"
)

// What ties an incident to an agent (AS-506). CloudTrail names the role that
// made a call, and one role can serve several workloads: an alert's
// workload_ids are the role's workloads, not proof of which one ran. So an
// agent's incidents say what each rests on:
//
//	workload  the evidence names the workload itself: the session carries the
//	          Lambda function's name, the alert was grouped as that workload's
//	          runs (AS-390), or its own traffic raised it (USAGE03);
//	role      only the execution role is known. Names is another workload of
//	          the same role, when that is the one the evidence names;
//	identity  the row is the identity itself, and it made the calls.
//
// None of them is a verified run: nothing AuthSec holds proves one
// (agent_tracking_link.go), and AWSAgentAttribution.ProvenRuns counts those.
// The list and the agent's count read the same answer, so they always agree.
const (
	AgentCaseByWorkload = "workload"
	AgentCaseByRole     = "role"
	AgentCaseByIdentity = "identity"
)

// AgentCaseTie is what ties one incident to the agent asked for.
type AgentCaseTie struct {
	Basis string `json:"basis"`
	Names string `json:"names,omitempty"`
}

func (l AgentCaseTie) rank() int {
	switch {
	case l.Basis == AgentCaseByWorkload || l.Basis == AgentCaseByIdentity:
		return 3
	case l.Basis == AgentCaseByRole && l.Names == "":
		return 2
	case l.Basis == AgentCaseByRole:
		return 1
	}
	return 0
}

// agentCaseSubject is an agent as incidents can name it: the identity it runs
// as and its workload, or an identity alone.
type agentCaseSubject struct {
	identity uuid.UUID
	workload uuid.UUID // Nil: the identity itself
}

// agentCaseSign is one alert in a case, or one call a person pinned to it.
type agentCaseSign struct {
	CaseID      uuid.UUID
	IdentityID  uuid.UUID
	WorkloadIDs string
	Grouped     *uuid.UUID
	SessionKey  string
	SessionName string
	Detection   string

	workloads []uuid.UUID
	named     uuid.UUID // the workload it names itself; Nil: none
	namedAs   string
}

// link is what sign says of subject; the zero link when it says nothing.
func (s agentCaseSign) link(of agentCaseSubject) AgentCaseTie {
	if of.workload == uuid.Nil {
		if s.IdentityID != of.identity {
			return AgentCaseTie{}
		}
		return AgentCaseTie{Basis: AgentCaseByIdentity}
	}
	if s.named == of.workload {
		return AgentCaseTie{Basis: AgentCaseByWorkload}
	}
	listed := len(s.workloads) == 0 && s.IdentityID == of.identity
	for _, w := range s.workloads {
		listed = listed || w == of.workload
	}
	if !listed {
		return AgentCaseTie{}
	}
	return AgentCaseTie{Basis: AgentCaseByRole, Names: s.namedAs}
}

// agentCaseTies is each case's strongest tie to any of subjects.
func agentCaseTies(subjects []agentCaseSubject, signs []agentCaseSign) map[uuid.UUID]AgentCaseTie {
	out := map[uuid.UUID]AgentCaseTie{}
	for _, s := range signs {
		for _, of := range subjects {
			if l := s.link(of); l.rank() > out[s.CaseID].rank() {
				out[s.CaseID] = l
			}
		}
	}
	return out
}

// readAgentCaseSigns reads what ties cases to these identities and workloads:
// the alerts they hold and the calls a person pinned to them.
func readAgentCaseSigns(tx *gorm.DB, ws uuid.UUID, identities, workloads []uuid.UUID, openOnly bool) ([]agentCaseSign, error) {
	if len(identities)+len(workloads) == 0 {
		return nil, nil
	}
	indicators := pq.StringArray{}
	for _, w := range workloads {
		indicators = append(indicators, agentCaseIndWorkload+w.String())
	}
	var signs []agentCaseSign
	if err := tx.Raw(`SELECT l.case_id, a.identity_id, a.workload_ids::text AS workload_ids, a.grouped_workload_id AS grouped, a.session_key, a.detection
	                    FROM agent_case_alert l
	                    JOIN agent_case c ON c.workspace_id = l.workspace_id AND c.id = l.case_id AND (c.state = 'open' OR NOT ?)
	                    JOIN agent_alert a ON a.workspace_id = l.workspace_id AND a.id = l.alert_id
	                   WHERE l.workspace_id = ? AND (a.identity_id = ANY(?::uuid[]) OR l.indicators && ?::text[])`,
		openOnly, ws, uuidStrings(identities), indicators).Scan(&signs).Error; err != nil {
		return nil, fmt.Errorf("read an agent's incidents: %w", err)
	}
	var pins []agentCaseSign
	if err := tx.Raw(`SELECT DISTINCT p.case_id, ci.id AS identity_id, COALESCE(e.session_name, '') AS session_name
	                    FROM `+agentCasePinCallerSQL+`
	                    JOIN agent_case c ON c.workspace_id = p.workspace_id AND c.id = p.case_id AND (c.state = 'open' OR NOT ?)
	                   WHERE p.workspace_id = ? AND ci.id = ANY(?::uuid[])`, openOnly, ws, uuidStrings(identities)).Scan(&pins).Error; err != nil {
		return nil, fmt.Errorf("read incidents opened from an agent's calls: %w", err)
	}
	signs = append(signs, pins...)
	return signs, nameAgentCaseSigns(tx, ws, signs)
}

// nameAgentCaseSigns sets the workload each sign names itself. Lambda names its
// execution session after the function; a name two functions of the role share
// names neither.
func nameAgentCaseSigns(tx *gorm.DB, ws uuid.UUID, signs []agentCaseSign) error {
	ids := map[uuid.UUID]bool{}
	for _, s := range signs {
		ids[s.IdentityID] = true
	}
	if len(ids) == 0 {
		return nil
	}
	list := make([]uuid.UUID, 0, len(ids))
	for id := range ids {
		list = append(list, id)
	}
	var wls []struct {
		ID          uuid.UUID
		IdentityID  uuid.UUID
		RuntimeKind string
		Name        string
	}
	if err := tx.Raw(`SELECT id, identity_id, runtime_kind, name FROM cloud_workload WHERE workspace_id = ? AND identity_id = ANY(?::uuid[])`,
		ws, uuidStrings(list)).Scan(&wls).Error; err != nil {
		return fmt.Errorf("read the workloads of an agent's role: %w", err)
	}
	type session struct {
		identity uuid.UUID
		name     string
	}
	names, sessions := map[uuid.UUID]string{}, map[session][]uuid.UUID{}
	for _, w := range wls {
		names[w.ID] = w.Name
		if w.RuntimeKind == models.WorkloadLambdaFunction && w.Name != "" {
			k := session{w.IdentityID, w.Name}
			sessions[k] = append(sessions[k], w.ID)
		}
	}
	for i := range signs {
		s := &signs[i]
		_ = json.Unmarshal([]byte(s.WorkloadIDs), &s.workloads)
		if s.SessionName == "" {
			_, s.SessionName, _, _ = ParseAgentCaseSession(s.SessionKey)
		}
		switch ran := sessions[session{s.IdentityID, s.SessionName}]; {
		case s.Grouped != nil:
			s.named = *s.Grouped
		case s.Detection == string(detect.USAGE03) && len(s.workloads) == 1:
			s.named = s.workloads[0]
		case len(ran) == 1:
			s.named = ran[0]
		}
		s.namedAs = names[s.named]
	}
	return nil
}

// agentCaseSubjectsOf is whom ?agent= means: an identity, a collected workload,
// or an agent and every workload it stands for.
func agentCaseSubjectsOf(tx *gorm.DB, ws, id uuid.UUID) ([]agentCaseSubject, error) {
	subjects := []agentCaseSubject{{identity: id}}
	q := tx.Table("cloud_workload").Select("id, COALESCE(identity_id, ?) AS identity_id", uuid.Nil).Where("workspace_id = ?", ws)
	where := tx.Where("id = ?", id)
	natives, err := agentWorkloadNatives(tx, ws, id)
	if err != nil {
		return nil, err
	}
	if len(natives) > 0 {
		where = where.Or("native_id IN ?", natives)
	}
	var wls []struct{ ID, IdentityID uuid.UUID }
	if err := q.Where(where).Scan(&wls).Error; err != nil {
		return nil, fmt.Errorf("read an agent's workloads: %w", err)
	}
	for _, w := range wls {
		subjects = append(subjects, agentCaseSubject{identity: w.IdentityID, workload: w.ID})
	}
	if len(wls) == 0 {
		// A workload no scan holds any more: its old alerts still list it.
		subjects = append(subjects, agentCaseSubject{workload: id})
	}
	return subjects, nil
}

// agentWorkloadNatives is the provider ids of the graph workloads agent id
// stands for; none when id is no agent's.
func agentWorkloadNatives(tx *gorm.DB, ws, id uuid.UUID) ([]string, error) {
	if ok, err := regclassExists(tx, "agent_alias"); err != nil || !ok {
		return nil, err
	}
	var graph []uuid.UUID
	if err := tx.Raw(`SELECT source_id::uuid FROM agent_alias WHERE workspace_id = ? AND agent_id = ? AND source_table = 'iga_workload'`,
		ws, id).Scan(&graph).Error; err != nil || len(graph) == 0 {
		return nil, err
	}
	// Through IGA's own model: incidents are SecOps code and name no IGA table
	// in SQL (scripts/ci-iga-isolation-check.sh).
	var keys []string
	if err := tx.Model(&models.IGAWorkload{}).Where("workspace_id = ? AND provider = ? AND id IN ?", ws, models.ProviderAWS, graph).
		Pluck("source_key", &keys).Error; err != nil {
		return nil, fmt.Errorf("read an agent's graph workloads: %w", err)
	}
	var out []string
	for _, k := range keys {
		out = append(out, sourceKeyNativeIDs(k)...)
	}
	return out, nil
}

// readAgentCaseTies is every case tied to agent id, and by what.
func readAgentCaseTies(tx *gorm.DB, ws, id uuid.UUID, openOnly bool) (map[uuid.UUID]AgentCaseTie, error) {
	subjects, err := agentCaseSubjectsOf(tx, ws, id)
	if err != nil {
		return nil, err
	}
	var identities, workloads []uuid.UUID
	for _, s := range subjects {
		if s.identity != uuid.Nil {
			identities = append(identities, s.identity)
		}
		if s.workload != uuid.Nil {
			workloads = append(workloads, s.workload)
		}
	}
	signs, err := readAgentCaseSigns(tx, ws, identities, workloads, openOnly)
	if err != nil {
		return nil, err
	}
	return agentCaseTies(subjects, signs), nil
}
