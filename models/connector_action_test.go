package models

import "testing"

// A search that the provider takes as a POST is still a read: a repeated one
// must ask the provider again.
func TestConnectorActionWrites(t *testing.T) {
	for _, c := range []struct {
		provider, action, method string
		want                     bool
	}{
		{"slack", "postMessage", "POST", true}, {"jira", "createIssue", "POST", true}, {"notion", "createPage", "POST", true},
		{"jira", "listSites", "GET", false}, {"jira", "searchIssues", "POST", false}, {"notion", "search", "POST", false},
		// Another provider's action of the same name is not that search.
		{"slack", "search", "POST", true},
	} {
		if got := (ConnectorAction{ProviderKey: c.provider, ActionKey: c.action, HTTPMethod: c.method}).Writes(); got != c.want {
			t.Errorf("%s.%s writes = %v", c.provider, c.action, got)
		}
	}
}
