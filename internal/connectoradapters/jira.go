package connectoradapters

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/google/uuid"
)

func init() { Register(&jiraAdapter{}) }

var jiraProjectKey = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{1,254}$`)

// jiraAdapter implements Jira Cloud actions. One Atlassian grant can cover
// several sites, so the caller names the site (cloud_id, from listSites).
type jiraAdapter struct{}

func (a *jiraAdapter) Key() string { return "jira" }

func (a *jiraAdapter) Execute(ctx context.Context, cred Credential, req Request) (*Result, error) {
	if req.ActionKey == "listSites" {
		return doJSON(ctx, http.MethodGet, "https://api.atlassian.com/oauth/token/accessible-resources", cred, nil)
	}
	if req.ActionKey != "createIssue" && req.ActionKey != "searchIssues" {
		return nil, fmt.Errorf("unknown jira action %q", req.ActionKey)
	}
	cloud, err := requiredString(req.Input, "cloud_id")
	if err != nil {
		return nil, err
	}
	site, err := uuid.Parse(cloud)
	if err != nil {
		return nil, inputErrorf("cloud_id must be a site id from listSites")
	}
	base := "https://api.atlassian.com/ex/jira/" + site.String() + "/rest/api/3/"
	if req.ActionKey == "searchIssues" {
		jql, err := requiredString(req.Input, "jql")
		if err != nil {
			return nil, err
		}
		n, err := optionalInt(req.Input, "max_results", 10, 50)
		if err != nil {
			return nil, err
		}
		return doJSON(ctx, http.MethodPost, base+"search/jql", cred, map[string]interface{}{
			"jql": jql, "maxResults": n, "fields": []string{"summary", "status", "assignee", "priority", "updated"}})
	}
	project, err := requiredString(req.Input, "project_key")
	if err != nil {
		return nil, err
	}
	if !jiraProjectKey.MatchString(project) {
		return nil, inputErrorf("project_key is not a Jira project key")
	}
	summary, err := requiredString(req.Input, "summary")
	if err != nil {
		return nil, err
	}
	if strings.ContainsAny(summary, "\r\n") {
		return nil, inputErrorf("summary must be one line")
	}
	issueType := optionalString(req.Input, "issue_type")
	if issueType == "" {
		issueType = "Task"
	}
	fields := map[string]interface{}{
		"project":   map[string]string{"key": project},
		"issuetype": map[string]string{"name": issueType},
		"summary":   summary,
	}
	if d := optionalString(req.Input, "description"); strings.TrimSpace(d) != "" {
		fields["description"] = atlassianDoc(d)
	}
	return doJSON(ctx, http.MethodPost, base+"issue", cred, map[string]interface{}{"fields": fields})
}

// atlassianDoc is plain text in Atlassian Document Format, a paragraph a line.
func atlassianDoc(text string) map[string]interface{} {
	content := []interface{}{}
	for _, l := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		p := map[string]interface{}{"type": "paragraph"}
		if l != "" { // an empty text node is not valid
			p["content"] = []interface{}{map[string]string{"type": "text", "text": l}}
		}
		content = append(content, p)
	}
	return map[string]interface{}{"type": "doc", "version": 1, "content": content}
}
