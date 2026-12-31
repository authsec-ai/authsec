package salesforce_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/authsec-ai/authsec/internal/salesforce"
	"github.com/authsec-ai/authsec/internal/salesforce/sftest"
)

func TestNormalizeDomain(t *testing.T) {
	for in, want := range map[string]string{
		"acme.my.salesforce.com":                     "acme.my.salesforce.com",
		" https://Acme.my.salesforce.com/ ":          "acme.my.salesforce.com",
		"acme--dev.sandbox.my.salesforce.com":        "acme--dev.sandbox.my.salesforce.com",
		"orgfarm-1-dev-ed.develop.my.salesforce.com": "orgfarm-1-dev-ed.develop.my.salesforce.com",
		"login.salesforce.com":                       "",
		"my.salesforce.com":                          "",
		"acme.my.salesforce.com.evil.test":           "",
		"evil.test/acme.my.salesforce.com":           "",
		"evil.test#.my.salesforce.com":               "",
		"user@acme.my.salesforce.com":                "",
		"acme.my.salesforce.com:8443":                "",
		"http://acme.my.salesforce.com":              "",
		"169.254.169.254":                            "",
		"acme.my.salesforce.com\n.evil.test":         "",
		"":                                           "",
	} {
		got, err := salesforce.NormalizeDomain(in)
		if got != want || (err == nil) != (want != "") {
			t.Errorf("%q: %q, %v; want %q", in, got, err, want)
		}
	}
}

func login(t *testing.T, o *sftest.Org) *salesforce.Session {
	t.Helper()
	s, err := salesforce.NewTestClient(o.URL).Login(context.Background(),
		salesforce.Credentials{Domain: "acme.my.salesforce.com", ClientID: o.ClientID, ClientSecret: o.ClientSecret})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestAgents(t *testing.T) {
	o := sftest.New()
	defer o.Close()
	s := login(t, o)
	if s.OrgID != o.OrgID {
		t.Fatalf("org %q", s.OrgID)
	}
	for _, page := range []int{0, 1} { // one page, and one row a page is not needed: two pages of two
		o.Set(func(o *sftest.Org) { o.PageSize = page * 2 })
		inv, err := s.Agents(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(inv.Agents) != 2 || inv.ClassicBots != 1 || len(inv.Gaps) != 0 || !inv.VersionsRead {
			t.Fatalf("inventory %+v", inv)
		}
		a := inv.Agents[0]
		if a.Label != "Service Agent" || a.ActiveVersion != "v2" || a.User == nil || a.User.Username != "agent@acme.test" ||
			a.User.Active == nil || !*a.User.Active || a.User.ModifyAllData == nil || !*a.User.ModifyAllData || strings.Join(a.User.PermissionSets, ",") != "Agent Access" ||
			strings.Join(a.Topics, ",") != "Refunds" || len(a.Actions) != 2 || a.Actions[0].Confirm || !a.Actions[1].Confirm {
			t.Errorf("agent %+v user %+v", a, a.User)
		}
		if b := inv.Agents[1]; b.ActiveVersion != "" || b.User != nil || b.Actions != nil {
			t.Errorf("draft agent %+v", b)
		}
	}
}

func TestAgents_PartOfTheOrgIsUnreadable(t *testing.T) {
	o := sftest.New()
	defer o.Close()
	s := login(t, o)
	o.Set(func(o *sftest.Org) { o.Refuse["BotVersion"], o.Refuse["User"] = true, true })
	inv, err := s.Agents(context.Background())
	if err != nil || len(inv.Agents) != 2 || len(inv.Gaps) != 2 || inv.VersionsRead {
		t.Fatalf("%+v %v", inv, err)
	}
	// What was not read is unknown, not "no".
	if u := inv.Agents[0].User; u == nil || u.Active != nil || u.ModifyAllData != nil || u.ViewAllData != nil {
		t.Errorf("unread user %+v", u)
	}
	o.Set(func(o *sftest.Org) { o.Refuse, o.Rows["PermissionSetAssignment"] = map[string]bool{}, nil })
	if inv, err = s.Agents(context.Background()); err != nil || len(inv.Gaps) != 1 || inv.Agents[0].User.ModifyAllData != nil {
		t.Fatalf("hidden permissions: %+v %v", inv, err)
	}
	// The list itself: refused, hidden, or cut short, there is no inventory.
	o.Set(func(o *sftest.Org) { o.Refuse["BotDefinition"] = true })
	if inv, err = s.Agents(context.Background()); err == nil {
		t.Fatalf("a refused list gave %+v", inv)
	}
	o.Set(func(o *sftest.Org) { o.Fields = nil })
	if _, err = s.Agents(context.Background()); err == nil || !strings.Contains(err.Error(), "View Setup") {
		t.Fatalf("hidden object: %v", err)
	}
}

func TestAgents_FieldsTheOrgLacks(t *testing.T) {
	o := sftest.New()
	defer o.Close()
	s := login(t, o)
	o.Set(func(o *sftest.Org) { o.Fields = []string{"Id", "DeveloperName", "MasterLabel"} })
	if _, err := s.Agents(context.Background()); err != nil {
		t.Fatal(err)
	}
	if q := o.Queries[0]; q != "SELECT Id, DeveloperName, MasterLabel FROM BotDefinition ORDER BY Id" {
		t.Errorf("asked for fields the org lacks: %s", q)
	}
}

func TestLogin_RefusedAndRedirected(t *testing.T) {
	o := sftest.New()
	defer o.Close()
	cred := salesforce.Credentials{Domain: "acme.my.salesforce.com", ClientID: "key", ClientSecret: "wrong-secret"}
	_, err := salesforce.NewTestClient(o.URL).Login(context.Background(), cred)
	var ae *salesforce.APIError
	if !errors.As(err, &ae) || ae.Status != 400 || strings.Contains(err.Error(), "wrong-secret") {
		t.Fatalf("refusal: %v", err)
	}
	// A long message is cut between characters: Postgres refuses half of one.
	long := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "x", "error_description": "x" + strings.Repeat("日本", 200)})
	}))
	defer long.Close()
	if _, err := salesforce.NewTestClient(long.URL).Login(context.Background(), cred); !errors.As(err, &ae) || !utf8.ValidString(ae.Message) || ae.Message == "" {
		t.Errorf("long refusal: %v", err)
	}
	// A redirect is not followed: the credential stays on the checked host.
	reached := false
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer other.Close()
	redir := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer redir.Close()
	if _, err := salesforce.NewTestClient(redir.URL).Login(context.Background(), cred); err == nil || reached {
		t.Fatalf("redirect: err %v, followed %t", err, reached)
	}
}

// library attaches to the active agent: a library topic by id and one by name,
// an action without a topic, and actions of topics through their junction.
func library(o *sftest.Org) {
	plan, own := "16j000000000001AAA", "179000000000001AAA"
	o.Rows["GenAiPluginDefinition"] = append(o.Rows["GenAiPluginDefinition"],
		sftest.Row{"Id": "179000000000002AAA", "DeveloperName": "Orders", "MasterLabel": "Orders"},
		sftest.Row{"Id": "179000000000003AAA", "DeveloperName": "AnswerQuestions", "MasterLabel": "Answers"},
		sftest.Row{"Id": "179000000000009AAA", "DeveloperName": "Unused", "MasterLabel": "Unused"})
	for i, n := range []string{"Track_Order", "Send_Mail", "Search", "Unused_Action"} {
		o.Rows["GenAiFunctionDefinition"] = append(o.Rows["GenAiFunctionDefinition"],
			sftest.Row{"Id": "17200000000001" + string(rune('0'+i)) + "AAA", "DeveloperName": n, "MasterLabel": n, "IsConfirmationRequired": false})
	}
	o.Rows["GenAiPlannerFunctionDef"] = []sftest.Row{
		{"PlannerId": plan, "Plugin": "179000000000002"}, // the 15-character form
		{"PlannerId": plan, "Plugin": "AnswerQuestions"},
		{"PlannerId": plan, "Plugin": own}, // also has a PlannerId
		{"PlannerId": plan, "Plugin": "172000000000011AAA"},
	}
	o.Rows["GenAiPluginFunctionDef"] = []sftest.Row{
		{"PluginId": "179000000000002AAA", "Function": "172000000000010AAA"},
		{"PluginId": "179000000000003AAA", "Function": "Search"},
		{"PluginId": "179000000000003AAA", "Function": "172000000000010AAA"}, // in two topics
		{"PluginId": own, "Function": "172000000000001AAA"},                  // also has a PluginId
	}
}

func names(actions []salesforce.Action) string {
	var out []string
	for _, a := range actions {
		out = append(out, a.Name)
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

func TestAgents_LibraryTopicsAndActions(t *testing.T) {
	o := sftest.New()
	defer o.Close()
	o.Set(library)
	s := login(t, o)
	for _, page := range []int{0, 2} {
		o.Set(func(o *sftest.Org) { o.PageSize = page })
		inv, err := s.Agents(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		a := inv.Agents[0]
		if got := strings.Join(a.Topics, ","); got != "Refunds,Orders,Answers" && page == 0 {
			t.Errorf("topics %s", got)
		}
		if got := names(a.Actions); page == 0 && (got != "Close Case,Issue Refund,Search,Send_Mail,Track_Order" || len(inv.Gaps) != 0) {
			t.Errorf("actions %s, gaps %q", got, inv.Gaps)
		}
	}
}

func TestAgents_AttachedWithoutADefinition(t *testing.T) {
	o := sftest.New()
	defer o.Close()
	o.Set(func(o *sftest.Org) {
		o.Rows["GenAiPlannerFunctionDef"] = []sftest.Row{{"PlannerId": "16j000000000001AAA", "Plugin": "Standard__Topic"}}
		o.Rows["GenAiPluginFunctionDef"] = []sftest.Row{{"PluginId": "179000000000001AAA", "Function": "x') OR Id != ('"}}
	})
	inv, err := login(t, o).Agents(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Gaps) != 1 || !strings.Contains(inv.Gaps[0], "Service_Agent: Standard__Topic") || len(inv.Agents[0].Actions) != 2 {
		t.Fatalf("gaps %q actions %+v", inv.Gaps, inv.Agents[0].Actions)
	}
	for _, q := range o.Queries {
		if strings.Contains(q, "OR Id") {
			t.Errorf("a junction value reached a query: %s", q)
		}
	}
}

func TestAgents_OrgWithoutTheJunctions(t *testing.T) {
	o := sftest.New()
	defer o.Close()
	o.Set(func(o *sftest.Org) {
		o.Missing["GenAiPlannerFunctionDef"], o.Missing["GenAiPluginFunctionDef"] = "INVALID_TYPE", "INVALID_FIELD"
	})
	inv, err := login(t, o).Agents(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(inv.Gaps, "|")
	if len(inv.Gaps) != 2 || !strings.Contains(all, "INVALID_TYPE") || !strings.Contains(all, "INVALID_FIELD") || len(inv.Agents[0].Actions) != 2 {
		t.Fatalf("gaps %q actions %+v", inv.Gaps, inv.Agents[0].Actions)
	}
}

func TestAgents_PlanNames(t *testing.T) {
	for _, c := range []struct {
		version, other string
		plans          []string
		want           string // the plan read; empty: a gap
	}{
		{"v2", "", []string{"Service_Agent_v2"}, "Service_Agent_v2"},
		{"v1", "", []string{"Service_Agent"}, "Service_Agent"},
		{"v1", "", []string{"Service_Agent", "Service_Agent_v1"}, "Service_Agent_v1"},
		{"v3", "", []string{"Service_Agent_v2_v3"}, "Service_Agent_v2_v3"},
		{"v3", "", []string{"Service_Agent_v2_v3", "Service_Agent_v3"}, "Service_Agent_v3"},
		{"v3", "", []string{"Service_Agent_v2_v3", "Service_Agent_v1_v3"}, ""},
		{"v2", "", []string{"Service_Agent"}, ""},
		{"v2", "", []string{"Service_Agent_Test_v2", "Service_Agents_v2"}, ""},
		{"v3", "Service_Agent_v2", []string{"Service_Agent_v2_v3"}, ""},
		{"v2", "Service_Agent_v2", []string{"Service_Agent_v2"}, ""},
		{"v2", "Service_Agent_EU", []string{"Service_Agent_EU_v2"}, ""},
	} {
		o := sftest.New()
		o.Set(func(o *sftest.Org) {
			o.Rows["BotVersion"] = []sftest.Row{{"DeveloperName": c.version, "BotDefinitionId": "0Xx000000000001AAA"}}
			if c.other != "" {
				o.Rows["BotDefinition"][1]["DeveloperName"] = c.other
			}
			o.Rows["GenAiPlannerDefinition"], o.Rows["GenAiPluginDefinition"] = nil, nil
			for i, p := range c.plans {
				id := "16j00000000000" + string(rune('1'+i)) + "AAA"
				o.Rows["GenAiPlannerDefinition"] = append(o.Rows["GenAiPlannerDefinition"], sftest.Row{"Id": id, "DeveloperName": p})
				o.Rows["GenAiPluginDefinition"] = append(o.Rows["GenAiPluginDefinition"],
					sftest.Row{"Id": "17900000000000" + string(rune('1'+i)) + "AAA", "DeveloperName": p, "MasterLabel": p, "PlannerId": id})
			}
		})
		inv, err := login(t, o).Agents(context.Background())
		o.Close()
		if err != nil {
			t.Fatal(err)
		}
		got, gap := strings.Join(inv.Agents[0].Topics, ","), strings.Contains(strings.Join(inv.Gaps, "|"), "no plan is listed for Service_Agent_"+c.version)
		if got != c.want || gap != (c.want == "") {
			t.Errorf("%+v: read %q, gaps %q", c, got, inv.Gaps)
		}
	}
}

func TestAgents_UnreadableUserAndType(t *testing.T) {
	o := sftest.New()
	defer o.Close()
	s := login(t, o)
	for field, word := range map[string]string{"BotUserId": "run as", "AgentType": "agent types"} {
		o.Set(func(o *sftest.Org) {
			o.Fields = nil
			for _, f := range []string{"Id", "DeveloperName", "MasterLabel", "Type", "AgentType", "BotUserId"} {
				if f != field {
					o.Fields = append(o.Fields, f)
				}
			}
		})
		inv, err := s.Agents(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(inv.Gaps) != 1 || !strings.Contains(inv.Gaps[0], word) {
			t.Errorf("without %s: gaps %q", field, inv.Gaps)
		}
	}
	// An agent of type Bot is not dropped as a classic bot when its AgentType is hidden.
	o.Set(func(o *sftest.Org) {
		o.Fields = []string{"Id", "DeveloperName", "MasterLabel", "Type", "BotUserId"}
		for _, b := range o.Rows["BotDefinition"] {
			delete(b, "AgentType")
		}
	})
	if inv, err := s.Agents(context.Background()); err != nil || len(inv.Agents) != 3 || inv.ClassicBots != 0 {
		t.Fatalf("%+v %v", inv, err)
	}
}
