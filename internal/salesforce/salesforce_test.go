package salesforce_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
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
