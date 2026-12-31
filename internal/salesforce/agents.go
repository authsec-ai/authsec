package salesforce

import (
	"context"
	"errors"
	"regexp"
	"sort"
	"strings"
)

// Agent is one Agentforce agent and what it may use, as Salesforce lists it.
// Never its instructions or conversations.
type Agent struct {
	ID            string `json:"id"`
	DeveloperName string `json:"developer_name"`
	Label         string `json:"label"`
	// Type and AgentType are Salesforce's own values, e.g. ExternalCopilot
	// (talks to customers) and InternalCopilot (helps employees).
	Type          string   `json:"type,omitempty"`
	AgentType     string   `json:"agent_type,omitempty"`
	ActiveVersion string   `json:"active_version,omitempty"`
	User          *RunAs   `json:"runs_as,omitempty"`
	Topics        []string `json:"topics,omitempty"`
	Actions       []Action `json:"actions,omitempty"`
}

// RunAs is the Salesforce user an agent runs as: what it can reach is what
// this user can reach. A nil pointer means Salesforce did not say: never read
// it as "no".
type RunAs struct {
	ID             string   `json:"id"`
	Username       string   `json:"username,omitempty"`
	Active         *bool    `json:"active,omitempty"`
	PermissionSets []string `json:"permission_sets,omitempty"`
	ModifyAllData  *bool    `json:"modify_all_data,omitempty"`
	ViewAllData    *bool    `json:"view_all_data,omitempty"`
}

// or is p with v added, for a right that any of several grants gives.
func or(p *bool, v bool) *bool {
	v = v || (p != nil && *p)
	return &v
}

// Action is something an agent can do: a flow, an Apex class, a prompt.
type Action struct {
	Name       string `json:"name"`
	TargetType string `json:"target_type,omitempty"`
	Target     string `json:"target,omitempty"`
	// Confirm says Salesforce asks the person before the action runs.
	Confirm bool `json:"asks_first"`
}

// Inventory is one read of an org.
type Inventory struct {
	Agents []Agent
	// ClassicBots counts Einstein Bots, which follow scripts and are not listed.
	ClassicBots int
	// VersionsRead says ActiveVersion is known for every agent.
	VersionsRead bool
	// Gaps says, in plain words, what could not be read. The list of agents is
	// complete whenever Agents returns no error.
	Gaps []string
}

// want is the fields asked for, when the org has them: they differ by edition
// and by what the user may see.
var want = []string{"Id", "DeveloperName", "MasterLabel", "Type", "AgentType", "BotUserId"}

type botRow struct {
	ID            string `json:"Id"`
	DeveloperName string `json:"DeveloperName"`
	MasterLabel   string `json:"MasterLabel"`
	Type          string `json:"Type"`
	AgentType     string `json:"AgentType"`
	BotUserID     string `json:"BotUserId"`
}

// Agents lists every agent of the org. An error means the list itself could
// not be read whole; anything less is a gap.
func (s *Session) Agents(ctx context.Context) (*Inventory, error) {
	have, err := s.fields(ctx, "BotDefinition")
	if err != nil {
		var ae *APIError
		if errors.As(err, &ae) && ae.Status == 404 {
			return nil, errors.New("this org has no agents to list, or the user may not see them: turn on Agentforce Agents, and give the app's run-as user View Setup and Configuration")
		}
		return nil, err
	}
	var cols []string
	for _, f := range want {
		if have[f] {
			cols = append(cols, f)
		}
	}
	if !have["Id"] || !have["DeveloperName"] {
		return nil, errors.New("salesforce: BotDefinition has no readable Id and DeveloperName")
	}
	var bots []botRow
	// TENANT-EXEMPT: SOQL, sent to Salesforce; not a query of our database.
	if err := query(ctx, s, "query", "SELECT "+strings.Join(cols, ", ")+" FROM BotDefinition ORDER BY Id", &bots); err != nil {
		return nil, err
	}

	inv := &Inventory{}
	if !have["Type"] {
		inv.Gaps = append(inv.Gaps, "classic Einstein Bots could not be told apart from agents")
	}
	for _, b := range bots {
		if b.Type == "Bot" && b.AgentType == "" {
			inv.ClassicBots++
			continue
		}
		a := Agent{ID: b.ID, DeveloperName: b.DeveloperName, Label: b.MasterLabel, Type: b.Type, AgentType: b.AgentType}
		if b.BotUserID != "" {
			a.User = &RunAs{ID: b.BotUserID}
		}
		inv.Agents = append(inv.Agents, a)
	}
	if len(inv.Agents) == 0 {
		return inv, nil
	}
	gap := func(what string, err error) {
		if err != nil {
			inv.Gaps = append(inv.Gaps, what+" could not be read: "+err.Error())
		}
	}
	verr := s.versions(ctx, inv.Agents)
	inv.VersionsRead = verr == nil
	gap("active versions", verr)
	gap("the users agents run as", s.users(ctx, inv.Agents))
	gap("topics and actions", s.plans(ctx, inv.Agents))
	return inv, nil
}

func (s *Session) versions(ctx context.Context, agents []Agent) error {
	var rows []struct {
		DeveloperName   string `json:"DeveloperName"`
		BotDefinitionID string `json:"BotDefinitionId"`
	}
	// TENANT-EXEMPT: SOQL, sent to Salesforce; not a query of our database.
	if err := query(ctx, s, "query", "SELECT DeveloperName, BotDefinitionId FROM BotVersion WHERE Status = 'Active' ORDER BY Id", &rows); err != nil {
		return err
	}
	active := map[string]string{}
	for _, r := range rows {
		active[r.BotDefinitionID] = r.DeveloperName
	}
	for i := range agents {
		agents[i].ActiveVersion = active[agents[i].ID]
	}
	return nil
}

func (s *Session) users(ctx context.Context, agents []Agent) error {
	byID := map[string][]*RunAs{}
	var ids []string
	for i := range agents {
		if u := agents[i].User; u != nil {
			if byID[u.ID] == nil {
				ids = append(ids, u.ID)
			}
			byID[u.ID] = append(byID[u.ID], u)
		}
	}
	for _, part := range chunks(ids) {
		in := inList(part)
		var users []struct {
			ID       string `json:"Id"`
			Username string `json:"Username"`
			IsActive bool   `json:"IsActive"`
		}
		// TENANT-EXEMPT: SOQL, sent to Salesforce; not a query of our database.
		if err := query(ctx, s, "query", "SELECT Id, Username, IsActive FROM User WHERE Id IN "+in, &users); err != nil {
			return err
		}
		for _, r := range users {
			for _, u := range byID[r.ID] {
				active := r.IsActive
				u.Username, u.Active = r.Username, &active
			}
		}
		var sets []struct {
			AssigneeID    string `json:"AssigneeId"`
			PermissionSet struct {
				Label          string `json:"Label"`
				OwnedByProfile bool   `json:"IsOwnedByProfile"`
				ModifyAll      bool   `json:"PermissionsModifyAllData"`
				ViewAll        bool   `json:"PermissionsViewAllData"`
			} `json:"PermissionSet"`
		}
		// A profile is a permission set too, so its rights are counted here.
		// TENANT-EXEMPT: SOQL, sent to Salesforce; not a query of our database.
		if err := query(ctx, s, "query", "SELECT AssigneeId, PermissionSet.Label, PermissionSet.IsOwnedByProfile, "+
			"PermissionSet.PermissionsModifyAllData, PermissionSet.PermissionsViewAllData "+
			"FROM PermissionSetAssignment WHERE AssigneeId IN "+in+" ORDER BY Id", &sets); err != nil {
			return err
		}
		for _, r := range sets {
			for _, u := range byID[r.AssigneeID] {
				if !r.PermissionSet.OwnedByProfile {
					u.PermissionSets = append(u.PermissionSets, r.PermissionSet.Label)
				}
				u.ModifyAllData = or(u.ModifyAllData, r.PermissionSet.ModifyAll)
				u.ViewAllData = or(u.ViewAllData, r.PermissionSet.ViewAll)
			}
		}
	}
	// Every user has a profile, so one without a single grant was not shown.
	var unread []string
	for _, id := range ids {
		if u := byID[id][0]; u.Active == nil || u.ModifyAllData == nil {
			unread = append(unread, id)
		}
	}
	if len(unread) > 0 {
		sort.Strings(unread)
		return errors.New("Salesforce does not show " + strings.Join(unread, ", ") + " or its permissions")
	}
	return nil
}

// plans reads what each active agent can do. Salesforce ties a plan to an
// agent only by name: <agent>_<version>.
func (s *Session) plans(ctx context.Context, agents []Agent) error {
	byName := map[string]*Agent{}
	for i := range agents {
		if v := agents[i].ActiveVersion; v != "" {
			byName[agents[i].DeveloperName+"_"+v] = &agents[i]
		}
	}
	if len(byName) == 0 {
		return nil
	}
	var planners []struct {
		ID            string `json:"Id"`
		DeveloperName string `json:"DeveloperName"`
	}
	// TENANT-EXEMPT: SOQL, sent to Salesforce; not a query of our database.
	if err := query(ctx, s, "tooling/query", "SELECT Id, DeveloperName FROM GenAiPlannerDefinition ORDER BY Id", &planners); err != nil {
		return err
	}
	owner := map[string]*Agent{}
	var ids []string
	for _, p := range planners {
		if a := byName[p.DeveloperName]; a != nil {
			owner[p.ID] = a
			ids = append(ids, p.ID)
		}
	}
	pluginOwner := map[string]*Agent{}
	var pluginIDs []string
	for _, part := range chunks(ids) {
		var topics []struct {
			ID            string `json:"Id"`
			DeveloperName string `json:"DeveloperName"`
			MasterLabel   string `json:"MasterLabel"`
			PlannerID     string `json:"PlannerId"`
		}
		// TENANT-EXEMPT: SOQL, sent to Salesforce; not a query of our database.
		if err := query(ctx, s, "tooling/query", "SELECT Id, DeveloperName, MasterLabel, PlannerId FROM GenAiPluginDefinition WHERE PlannerId IN "+inList(part)+" ORDER BY Id", &topics); err != nil {
			return err
		}
		for _, t := range topics {
			if a := owner[t.PlannerID]; a != nil {
				name := t.MasterLabel
				if name == "" {
					name = t.DeveloperName
				}
				a.Topics = append(a.Topics, name)
				pluginOwner[t.ID] = a
				pluginIDs = append(pluginIDs, t.ID)
			}
		}
	}
	for _, part := range chunks(pluginIDs) {
		var fns []struct {
			DeveloperName string `json:"DeveloperName"`
			MasterLabel   string `json:"MasterLabel"`
			TargetType    string `json:"InvocationTargetType"`
			Target        string `json:"InvocationTarget"`
			Confirm       bool   `json:"IsConfirmationRequired"`
			PluginID      string `json:"PluginId"`
		}
		// TENANT-EXEMPT: SOQL, sent to Salesforce; not a query of our database.
		if err := query(ctx, s, "tooling/query", "SELECT DeveloperName, MasterLabel, InvocationTargetType, InvocationTarget, IsConfirmationRequired, PluginId "+
			"FROM GenAiFunctionDefinition WHERE PluginId IN "+inList(part)+" ORDER BY Id", &fns); err != nil {
			return err
		}
		for _, f := range fns {
			if a := pluginOwner[f.PluginID]; a != nil {
				name := f.MasterLabel
				if name == "" {
					name = f.DeveloperName
				}
				a.Actions = append(a.Actions, Action{Name: name, TargetType: f.TargetType, Target: f.Target, Confirm: f.Confirm})
			}
		}
	}
	var missing []string
	for name, a := range byName {
		found := false
		for _, o := range owner {
			found = found || o == a
		}
		if !found {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return errors.New("no plan is listed for " + strings.Join(missing, ", "))
	}
	return nil
}

var recordID = regexp.MustCompile(`^[A-Za-z0-9]{15,18}$`)

// inList is a SOQL list of record ids. Anything that is not one is left out:
// ids come from Salesforce, and none is ever pasted into a query unchecked.
func inList(ids []string) string {
	var q []string
	for _, id := range ids {
		if recordID.MatchString(id) {
			q = append(q, "'"+id+"'")
		}
	}
	if len(q) == 0 {
		return "('000000000000000')"
	}
	return "(" + strings.Join(q, ",") + ")"
}

// chunks keeps a query's URL well below Salesforce's length limit.
func chunks(ids []string) [][]string {
	const size = 200
	var out [][]string
	for len(ids) > size {
		out = append(out, ids[:size])
		ids = ids[size:]
	}
	if len(ids) > 0 {
		out = append(out, ids)
	}
	return out
}
