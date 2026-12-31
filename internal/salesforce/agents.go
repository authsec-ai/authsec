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
	if !have["AgentType"] {
		inv.Gaps = append(inv.Gaps, "agent types could not be read (BotDefinition.AgentType is not readable), so classic Einstein Bots may be listed as agents")
	}
	if !have["BotUserId"] {
		inv.Gaps = append(inv.Gaps, "the users agents run as could not be read: BotDefinition.BotUserId is not readable")
	}
	for _, b := range bots {
		// Without AgentType an agent of type Bot looks like a classic bot: list it.
		if have["AgentType"] && b.Type == "Bot" && b.AgentType == "" {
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
	gap("topics and actions", s.plans(ctx, inv.Agents, gap))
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

// versionChain is what Salesforce appends to an agent's name to name the plan of
// a later version: _v3, or _v2_v3 when each version was made from the last.
var versionChain = regexp.MustCompile(`^(_v[0-9]+)+$`)

var versionName = regexp.MustCompile(`^v[0-9]+$`)

// planOf picks each active agent's plan. Salesforce ties a plan to an agent
// only by name: <agent>_<version>, else <agent> for v1, else a version chain
// ending in the version. A name that another, longer-named agent also explains
// is that agent's, and of two equally likely plans neither is picked.
func planOf(agents []Agent, planners []plannerRow) map[string]*Agent {
	claimed := map[string]string{} // plan id: the longest agent name it starts with
	for _, p := range planners {
		for i := range agents {
			d := agents[i].DeveloperName
			rest, ok := strings.CutPrefix(p.DeveloperName, d)
			if ok && (rest == "" || versionChain.MatchString(rest)) && len(d) > len(claimed[p.ID]) {
				claimed[p.ID] = d
			}
		}
	}
	owner := map[string]*Agent{}
	for i := range agents {
		d, v := agents[i].DeveloperName, agents[i].ActiveVersion
		if v == "" {
			continue
		}
		var exact, other []string
		for _, p := range planners {
			mine := claimed[p.ID] == d
			switch {
			case claimed[p.ID] != "" && !mine:
			case p.DeveloperName == d+"_"+v:
				exact = append(exact, p.ID)
			case mine && versionName.MatchString(v) && (strings.HasSuffix(p.DeveloperName, "_"+v) || v == "v1" && p.DeveloperName == d):
				other = append(other, p.ID)
			}
		}
		if len(exact) == 0 {
			exact = other
		}
		if len(exact) == 1 {
			owner[exact[0]] = &agents[i]
		}
	}
	return owner
}

type plannerRow struct {
	ID            string `json:"Id"`
	DeveloperName string `json:"DeveloperName"`
}

type topicRow struct {
	ID            string `json:"Id"`
	DeveloperName string `json:"DeveloperName"`
	MasterLabel   string `json:"MasterLabel"`
	PlannerID     string `json:"PlannerId"`
}

type actionRow struct {
	ID            string `json:"Id"`
	DeveloperName string `json:"DeveloperName"`
	MasterLabel   string `json:"MasterLabel"`
	TargetType    string `json:"InvocationTargetType"`
	Target        string `json:"InvocationTarget"`
	Confirm       bool   `json:"IsConfirmationRequired"`
	PluginID      string `json:"PluginId"`
}

const (
	// TENANT-EXEMPT: SOQL, sent to Salesforce; not a query of our database.
	topicSelect = "SELECT Id, DeveloperName, MasterLabel, PlannerId FROM GenAiPluginDefinition"
	// TENANT-EXEMPT: SOQL, sent to Salesforce; not a query of our database.
	actionSelect = "SELECT Id, DeveloperName, MasterLabel, InvocationTargetType, InvocationTarget, IsConfirmationRequired, PluginId FROM GenAiFunctionDefinition"
)

// link is one row of a junction: from a plan or topic to a library topic or
// action, which it names by id or by developer name.
type link struct{ from, to string }

// plans reads what each active agent can do. A topic or action belongs to one
// plan or topic (PlannerId, PluginId), or is a library one attached through a
// junction; each is listed once per agent. What cannot be read is told to gap,
// and the rest is still listed.
func (s *Session) plans(ctx context.Context, agents []Agent, gap func(string, error)) error {
	active := false
	for i := range agents {
		active = active || agents[i].ActiveVersion != ""
	}
	if !active {
		return nil
	}
	var planners []plannerRow
	// TENANT-EXEMPT: SOQL, sent to Salesforce; not a query of our database.
	if err := query(ctx, s, "tooling/query", "SELECT Id, DeveloperName FROM GenAiPlannerDefinition ORDER BY Id", &planners); err != nil {
		return err
	}
	owner := planOf(agents, planners)
	var ids []string
	for _, p := range planners {
		if owner[p.ID] != nil {
			ids = append(ids, p.ID)
		}
	}

	type held struct {
		a  *Agent
		id string
	}
	seen := map[held]bool{}
	topicOwners := map[string][]*Agent{}
	var topicIDs []string
	addTopic := func(a *Agent, t topicRow) {
		if seen[held{a, t.ID}] {
			return
		}
		seen[held{a, t.ID}] = true
		a.Topics = append(a.Topics, label(t.MasterLabel, t.DeveloperName))
		if topicOwners[t.ID] == nil {
			topicIDs = append(topicIDs, t.ID)
		}
		topicOwners[t.ID] = append(topicOwners[t.ID], a)
	}
	addAction := func(a *Agent, f actionRow) {
		if seen[held{a, f.ID}] {
			return
		}
		seen[held{a, f.ID}] = true
		a.Actions = append(a.Actions, Action{Name: label(f.MasterLabel, f.DeveloperName), TargetType: f.TargetType, Target: f.Target, Confirm: f.Confirm})
	}
	unlisted := map[string]bool{}

	var topics []topicRow
	err := queryIn(ctx, s, topicSelect, "PlannerId", ids, &topics)
	gap("the agents' own topics", err)
	for _, t := range topics {
		if a := owner[t.PlannerID]; a != nil {
			addTopic(a, t)
		}
	}

	// A plan's junction attaches library topics, and actions without a topic.
	var fromPlans []struct {
		From string `json:"PlannerId"`
		To   string `json:"Plugin"`
	}
	// TENANT-EXEMPT: SOQL, sent to Salesforce; not a query of our database.
	err = queryIn(ctx, s, "SELECT PlannerId, Plugin FROM GenAiPlannerFunctionDef", "PlannerId", ids, &fromPlans)
	gap("library topics and actions attached to agents", err)
	var links []link
	var refs []string
	for _, r := range fromPlans {
		if owner[r.From] != nil && r.To != "" {
			links, refs = append(links, link{r.From, r.To}), append(refs, r.To)
		}
	}
	library, err := byRef(ctx, s, topicSelect, refs, func(t topicRow) (string, string) { return t.ID, t.DeveloperName })
	gap("library topics", err)
	var rest []string
	for _, ref := range refs {
		if _, ok := library[ref]; !ok {
			rest = append(rest, ref)
		}
	}
	actionKey := func(f actionRow) (string, string) { return f.ID, f.DeveloperName }
	direct, err := byRef(ctx, s, actionSelect, rest, actionKey)
	gap("library actions attached to agents", err)
	for _, l := range links {
		a := owner[l.from]
		if t, ok := library[l.to]; ok {
			addTopic(a, t)
		} else if f, ok := direct[l.to]; ok {
			addAction(a, f)
		} else {
			unlisted[a.DeveloperName+": "+l.to] = true
		}
	}

	var fns []actionRow
	err = queryIn(ctx, s, actionSelect, "PluginId", topicIDs, &fns)
	gap("the topics' own actions", err)
	for _, f := range fns {
		for _, a := range topicOwners[f.PluginID] {
			addAction(a, f)
		}
	}
	var fromTopics []struct {
		From string `json:"PluginId"`
		To   string `json:"Function"`
	}
	// TENANT-EXEMPT: SOQL, sent to Salesforce; not a query of our database.
	err = queryIn(ctx, s, "SELECT PluginId, Function FROM GenAiPluginFunctionDef", "PluginId", topicIDs, &fromTopics)
	gap("library actions attached to topics", err)
	links, refs = nil, nil
	for _, r := range fromTopics {
		if topicOwners[r.From] != nil && r.To != "" {
			links, refs = append(links, link{r.From, r.To}), append(refs, r.To)
		}
	}
	shared, err := byRef(ctx, s, actionSelect, refs, actionKey)
	gap("library actions", err)
	for _, l := range links {
		for _, a := range topicOwners[l.from] {
			if f, ok := shared[l.to]; ok {
				addAction(a, f)
			} else {
				unlisted[a.DeveloperName+": "+l.to] = true
			}
		}
	}
	if len(unlisted) > 0 {
		gap("some attached topics or actions", errors.New("no definition of them was read, so they and their actions are not counted ("+
			strings.Join(sorted(unlisted), ", ")+")"))
	}

	var missing []string
	for i := range agents {
		a, found := &agents[i], false
		for _, o := range owner {
			found = found || o == a
		}
		if a.ActiveVersion != "" && !found {
			missing = append(missing, a.DeveloperName+"_"+a.ActiveVersion)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return errors.New("no plan is listed for " + strings.Join(missing, ", "))
	}
	return nil
}

func label(master, developer string) string {
	if master == "" {
		return developer
	}
	return master
}

func sorted(set map[string]bool) []string {
	var out []string
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// queryIn is a tooling query of the rows whose column is one of ids.
func queryIn[T any](ctx context.Context, s *Session, sel, column string, ids []string, rows *[]T) error {
	for _, part := range chunks(ids) {
		if err := query(ctx, s, "tooling/query", sel+" WHERE "+column+" IN "+inList(part)+" ORDER BY Id", rows); err != nil {
			return err
		}
	}
	return nil
}

// apiName is a developer name. It starts with a letter, a record id of a setup
// object with a digit, so the two are not confused.
var apiName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*$`)

// byRef finds the definitions that junction rows name, keyed by the name used.
// A developer name that several definitions share picks none of them.
func byRef[T any](ctx context.Context, s *Session, sel string, refs []string, key func(T) (id, name string)) (map[string]T, error) {
	var ids, names []string
	asked := map[string]bool{}
	for _, r := range refs {
		switch {
		case asked[r]:
		case r != "" && r[0] >= '0' && r[0] <= '9' && recordID.MatchString(r):
			ids = append(ids, r)
		case apiName.MatchString(r):
			names = append(names, r)
		}
		asked[r] = true
	}
	var rows []T
	err := queryIn(ctx, s, sel, "Id", ids, &rows)
	for _, part := range chunks(names) {
		if err != nil {
			break
		}
		// TENANT-EXEMPT: SOQL, sent to Salesforce; not a query of our database.
		err = query(ctx, s, "tooling/query", sel+" WHERE DeveloperName IN ('"+strings.Join(part, "','")+"') ORDER BY Id", &rows)
	}
	found, named := map[string]T{}, map[string]map[string]bool{}
	for _, row := range rows {
		id, name := key(row)
		for _, r := range ids {
			// A junction may hold the 15-character form of an 18-character id.
			if len(id) >= 15 && r[:15] == id[:15] {
				found[r] = row
			}
		}
		if named[name] == nil {
			named[name] = map[string]bool{}
		}
		named[name][id] = true
	}
	for _, row := range rows {
		if _, name := key(row); asked[name] && len(named[name]) == 1 {
			found[name] = row
		}
	}
	return found, err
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
