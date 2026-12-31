// Package sftest is a small Salesforce org for tests.
package sftest

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
)

// Row is a record as the REST API returns it.
type Row = map[string]any

// Org answers the calls agent discovery makes. Set the fields under Set.
type Org struct {
	*httptest.Server
	mu sync.Mutex

	OrgID, ClientID, ClientSecret string
	// Fields are BotDefinition's readable fields; nil hides the object.
	Fields []string
	// Rows are the answers by object. PageSize splits them (0: one page).
	Rows     map[string][]Row
	PageSize int
	// Refuse answers queries of an object with 403.
	Refuse map[string]bool
	// Missing answers queries of an object with this error code, as an org
	// without the object (INVALID_TYPE) or a field of it (INVALID_FIELD) does.
	Missing map[string]string
	// Queries is the SOQL received.
	Queries []string
}

// New is an org with one active agent, one inactive one and one classic bot.
func New() *Org {
	o := &Org{OrgID: "00Dxx0000000001AAA", ClientID: "key", ClientSecret: "sf-secret-value",
		Fields: []string{"Id", "DeveloperName", "MasterLabel", "Type", "AgentType", "BotUserId"},
		Refuse: map[string]bool{}, Missing: map[string]string{},
		Rows: map[string][]Row{
			"BotDefinition": {
				{"Id": "0Xx000000000001AAA", "DeveloperName": "Service_Agent", "MasterLabel": "Service Agent", "Type": "ExternalCopilot", "AgentType": "EinsteinServiceAgent", "BotUserId": "005000000000001AAA"},
				{"Id": "0Xx000000000002AAA", "DeveloperName": "Draft_Agent", "MasterLabel": "Draft Agent", "Type": "InternalCopilot", "AgentType": "Employee", "BotUserId": nil},
				{"Id": "0Xx000000000003AAA", "DeveloperName": "Old_Bot", "MasterLabel": "Old Bot", "Type": "Bot", "AgentType": nil},
			},
			"BotVersion":              {{"DeveloperName": "v2", "BotDefinitionId": "0Xx000000000001AAA"}},
			"User":                    {{"Id": "005000000000001AAA", "Username": "agent@acme.test", "IsActive": true}},
			"PermissionSetAssignment": {{"AssigneeId": "005000000000001AAA", "PermissionSet": Row{"Label": "Agent Access", "IsOwnedByProfile": false, "PermissionsModifyAllData": true, "PermissionsViewAllData": true}}},
			"GenAiPlannerDefinition":  {{"Id": "16j000000000001AAA", "DeveloperName": "Service_Agent_v2"}},
			"GenAiPluginDefinition":   {{"Id": "179000000000001AAA", "DeveloperName": "Refunds", "MasterLabel": "Refunds", "PlannerId": "16j000000000001AAA"}},
			"GenAiFunctionDefinition": {
				{"Id": "172000000000001AAA", "DeveloperName": "Issue_Refund", "MasterLabel": "Issue Refund", "InvocationTargetType": "flow", "InvocationTarget": "Refund_Flow", "IsConfirmationRequired": false, "PluginId": "179000000000001AAA"},
				{"Id": "172000000000002AAA", "DeveloperName": "Close_Case", "MasterLabel": "Close Case", "InvocationTargetType": "apex", "InvocationTarget": "CaseCloser", "IsConfirmationRequired": true, "PluginId": "179000000000001AAA"},
			},
		}}
	o.Server = httptest.NewServer(http.HandlerFunc(o.serve))
	return o
}

// Set changes the org while it serves.
func (o *Org) Set(fn func(*Org)) {
	o.mu.Lock()
	defer o.mu.Unlock()
	fn(o)
}

var from = regexp.MustCompile(` FROM (\w+)`)

var whereIn = regexp.MustCompile(` WHERE (\w+) IN \(([^)]*)\)`)

// matching is the rows a query's IN list selects.
func matching(q string, rows []Row) []Row {
	w := whereIn.FindStringSubmatch(q)
	if w == nil {
		return append([]Row{}, rows...)
	}
	out := []Row{}
	for _, row := range rows {
		v, _ := row[w[1]].(string)
		// Salesforce takes the 15-character form of an id too.
		if strings.Contains(w[2], "'"+v+"'") || len(v) == 18 && strings.Contains(w[2], "'"+v[:15]+"'") {
			out = append(out, row)
		}
	}
	return out
}

func (o *Org) serve(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	defer o.mu.Unlock()
	answer := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	if r.URL.Path == "/services/oauth2/token" {
		if r.PostFormValue("grant_type") != "client_credentials" || r.PostFormValue("client_id") != o.ClientID || r.PostFormValue("client_secret") != o.ClientSecret {
			answer(400, Row{"error": "invalid_client", "error_description": "invalid client credentials"})
			return
		}
		answer(200, Row{"access_token": "sf-token", "id": "https://login.salesforce.com/id/" + o.OrgID + "/005000000000009AAA"})
		return
	}
	if r.Header.Get("Authorization") != "Bearer sf-token" {
		answer(401, []Row{{"errorCode": "INVALID_SESSION_ID", "message": "Session expired or invalid"}})
		return
	}
	if strings.HasSuffix(r.URL.Path, "/sobjects/BotDefinition/describe") {
		if o.Fields == nil {
			answer(404, []Row{{"errorCode": "NOT_FOUND", "message": "The requested resource does not exist"}})
			return
		}
		var f []Row
		for _, n := range o.Fields {
			f = append(f, Row{"name": n})
		}
		answer(200, Row{"fields": f})
		return
	}
	q, start := r.URL.Query().Get("q"), 0
	if next := r.URL.Query().Get("more"); next != "" { // nextRecordsUrl
		q = next
		start = o.PageSize
	} else {
		o.Queries = append(o.Queries, q)
	}
	m := from.FindStringSubmatch(q)
	if m == nil {
		answer(404, []Row{{"errorCode": "NOT_FOUND", "message": r.URL.Path}})
		return
	}
	if o.Refuse[m[1]] {
		answer(403, []Row{{"errorCode": "INSUFFICIENT_ACCESS", "message": "no access to " + m[1]}})
		return
	}
	if code := o.Missing[m[1]]; code != "" {
		answer(400, []Row{{"errorCode": code, "message": "not supported: " + m[1]}})
		return
	}
	rows := matching(q, o.Rows[m[1]])
	out := Row{"done": true}
	if start > 0 {
		rows = rows[start:]
	} else if o.PageSize > 0 && len(rows) > o.PageSize {
		rows = rows[:o.PageSize]
		out["done"], out["nextRecordsUrl"] = false, "/services/data/v67.0/query/x?more="+url.QueryEscape(q)
	}
	out["records"] = rows
	answer(200, out)
}
