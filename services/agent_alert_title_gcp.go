package services

import (
	"strings"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
)

// Titles of alerts on Google Cloud events (agent_alert_title.go has the grammar).

// agentTitleGCPActions phrase the operations detect/gcp.go alerts on, by
// service and detect.GCPMethod: past tense, infinitive, and what was acted on.
var agentTitleGCPActions = map[string][3]string{
	"iam:createserviceaccountkey":            {"created", "create", "a service account key"},
	"iam:uploadserviceaccountkey":            {"uploaded", "upload", "a service account key"},
	"iam:createworkloadidentitypoolprovider": {"let an outside identity provider into", "let an outside identity provider into", "a workload identity pool"},
	"iam:updateworkloadidentitypoolprovider": {"changed", "change", "which outside identities a workload identity pool accepts"},
	"iam:createrole":                         {"created", "create", "a custom role"},
	"iam:updaterole":                         {"changed", "change", "a custom role"},
	"iam:createworkforcepoolprovider":        {"let an outside identity provider into", "let an outside identity provider into", "a workforce identity pool"},
	"iam:updateworkforcepoolprovider":        {"changed", "change", "which outside identities a workforce identity pool accepts"},
	"logging:createsink":                     {"created", "create", "a log export (sink)"},
	"logging:deletesink":                     {"deleted", "delete", "a log export (sink)"},
	"logging:updatesink":                     {"changed", "change", "a log export (sink)"},
	"logging:deletebucket":                   {"deleted", "delete", "a log bucket"},
	"logging:updatebucket":                   {"changed", "change", "a log bucket"},
	"logging:deletelog":                      {"deleted", "delete", "a log"},
	"logging:createexclusion":                {"excluded", "exclude", "entries from the logs"},
	"logging:updateexclusion":                {"changed", "change", "which entries the logs leave out"},
}

func agentTitleGCPService(e agentruntime.Event) string {
	return strings.TrimSuffix(strings.TrimPrefix(e.EventSource, "gcp:"), ".googleapis.com")
}

// agentTitleGCPAction is a Google Cloud event's phrase and what it acted on.
func agentTitleGCPAction(e agentruntime.Event) (agentTitleAction, string) {
	where := ""
	if e.AccountID != "" {
		where = "project " + agentTitleQuote(e.AccountID)
		if strings.Trim(e.AccountID, "0123456789") == "" {
			where = agentTitleQuote(e.AccountID) // an organization or folder, by number
		}
	}
	p, ok := agentTitleGCPActions[agentTitleGCPService(e)+":"+detect.GCPMethod(e.EventName)]
	if !ok && detect.GCPSetsAccess(e) {
		p, ok = [3]string{"changed", "change", "who has access to a resource"}, true
		switch e.RequestFacts[agentruntime.FactAccessChange] {
		case agentruntime.AccessPublic:
			p = [3]string{"gave", "give", "everyone access to a resource"}
		case agentruntime.AccessAdmin:
			p = [3]string{"gave", "give", "an administrative role on a resource"}
		}
	}
	if !ok {
		return agentTitleAction{generic: true}, where
	}
	if where != "" {
		p[2] += " in " + where
	}
	return agentTitleAction{past: p[0], inf: p[1]}, p[2]
}

// agentTitleGCPAuditReduced is D4's title for an access policy that also
// reduced audit logging.
func agentTitleGCPAuditReduced(e agentruntime.Event) string {
	_, res := agentTitleGCPAction(e)
	_, where, ok := strings.Cut(res, " in ")
	if ok {
		where = " in " + where
	}
	return "reduced audit logging" + where + " (" + agentTitleQuote(agentTitleAPI(e)) + ")"
}

// agentTitleGCPActor names a Google Cloud caller.
func agentTitleGCPActor(e agentruntime.Event, subj agentruntime.Subject) agentTitleActor {
	a := agentTitleActor{kind: agentActorPrincipal, name: firstNonEmpty(subj.Name, e.PrincipalID)}
	switch e.PrincipalType {
	case "User":
		a.kind, a.ident = agentActorUser, []string{"Google account"}
	case "ServiceAccount":
		a.ident = []string{"Google Cloud service account"}
	case "GoogleService":
		a.ident = []string{"Google service agent"}
	case "Federated":
		a.ident = []string{"outside identity"}
	}
	return a
}
