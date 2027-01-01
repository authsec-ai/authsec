package services

import (
	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
)

// Titles of alerts on Azure events (agent_alert_title.go has the grammar).

// agentTitleAzureActions phrase the operations detect/azure.go alerts on, by
// lower-case name with dashes made plain: past tense, infinitive, and what was
// acted on. The record doesn't say which role or permission, so neither does
// the phrase.
var agentTitleAzureActions = map[string][3]string{
	"microsoft.authorization/roleassignments/write":     {"assigned", "assign", "an Azure role"},
	"microsoft.authorization/roledefinitions/write":     {"created or changed", "create or change", "a custom Azure role"},
	"microsoft.authorization/elevateaccess/action":      {"took", "take", "access to every subscription in the tenant"},
	"microsoft.insights/diagnosticsettings/delete":      {"deleted", "delete", "a log export (diagnostic setting)"},
	"microsoft.aadiam/diagnosticsettings/delete":        {"deleted", "delete", "the directory's log export (diagnostic setting)"},
	"microsoft.operationalinsights/workspaces/delete":   {"deleted", "delete", "a Log Analytics workspace"},
	"microsoft.network/networkwatchers/flowlogs/delete": {"deleted", "delete", "a network flow log"},
	"microsoft.managedidentity/userassignedidentities/federatedidentitycredentials/write": {
		"let an outside identity sign in as", "let an outside identity sign in as", "a managed identity"},
	"add service principal credentials":                        {"added", "add", "credentials to a service principal"},
	"update application - certificates and secrets management": {"changed", "change", "the credentials of an app"},
	"add member to role":                                       {"added", "add", "a member to a directory role"},
	"add eligible member to role":                              {"made", "make", "a member eligible for a directory role"},
	"add member to role in pim completed (permanent)":          {"added", "add", "a permanent member to a directory role"},
	"add member to role in pim completed (timebound)":          {"added", "add", "a member to a directory role for a limited time"},
	"add eligible member to role in pim completed (permanent)": {"made", "make", "a member eligible for a directory role"},
	"add eligible member to role in pim completed (timebound)": {"made", "make", "a member eligible for a directory role for a limited time"},
	"add app role assignment to service principal":             {"granted", "grant", "an app permission to a service principal"},
	"set domain authentication":                                {"changed", "change", "how a domain signs in"},
	"set federation settings on domain":                        {"changed", "change", "a domain's federation settings"},
	"delete conditional access policy":                         {"deleted", "delete", "a Conditional Access policy"},
	"update conditional access policy":                         {"changed", "change", "a Conditional Access policy"},
	"add owner to application":                                 {"added", "add", "an owner to an app"},
	"add owner to service principal":                           {"added", "add", "an owner to a service principal"},
	"consent to application":                                   {"gave", "give", "an app consent to access data"},
	"add delegated permission grant":                           {"granted", "grant", "an app delegated permissions"},
}

// agentTitleAzureAction is an Azure event's phrase and what it acted on.
func agentTitleAzureAction(e agentruntime.Event) (agentTitleAction, string) {
	where := ""
	if e.EventType == "AzureActivity" && len(e.Resources) > 0 {
		// Not AccountID, which is the tenant when the record names it.
		if sub := agentruntime.AzureSubscription(e.Resources[0]); sub != "" {
			where = "subscription " + agentTitleQuote(sub)
		}
	}
	if p, ok := agentTitleAzureActions[detect.AzureOperation(e.EventName)]; ok {
		if where != "" {
			p[2] += " in " + where
		}
		return agentTitleAction{past: p[0], inf: p[1]}, p[2]
	}
	switch e.EventType {
	case "AzureSignIn":
		return agentTitleAction{past: "signed in", inf: "sign in"}, "to Microsoft Entra"
	case "AzureGraph":
		return agentTitleAction{generic: true}, "Microsoft Graph"
	}
	return agentTitleAction{generic: true}, where
}

// agentTitleAzureDid is agentTitleDid for a failed Entra sign-in and a
// Microsoft Graph request, which have no operation to name; "" for others.
func agentTitleAzureDid(e agentruntime.Event) string {
	failed := ""
	if e.ErrorCode != "" {
		failed = " and it failed (" + e.ErrorCode + ")"
	}
	switch {
	case e.EventType == "AzureSignIn" && failed != "" && !e.AuthorizationDenied:
		return "tried to sign in to Microsoft Entra" + failed
	case e.EventType == "AzureGraph":
		return "made a " + agentTitleQuote(e.EventName) + " to Microsoft Graph" + failed
	}
	return ""
}

// agentTitleLastingCredential names the kind of credential R-DORMANT-KEY is on.
func agentTitleLastingCredential(e agentruntime.Event) string {
	if e.Provider == agentruntime.ProviderAzure {
		return "a client secret or certificate"
	}
	if e.Provider == agentruntime.ProviderGCP {
		return "a service account key"
	}
	return "an access key"
}

// agentTitleShortCredential is the same for R-SESSION-TWO-PLACES.
func agentTitleShortCredential(e agentruntime.Event) string {
	if e.Provider == agentruntime.ProviderAzure {
		return "an access token"
	}
	return "temporary credentials"
}

// agentTitleAzureActor names an Azure caller.
func agentTitleAzureActor(e agentruntime.Event, subj agentruntime.Subject) agentTitleActor {
	a := agentTitleActor{kind: agentActorPrincipal, name: firstNonEmpty(subj.Name, e.PrincipalARN, e.PrincipalID)}
	switch e.PrincipalType {
	case "User":
		a.kind, a.ident = agentActorUser, []string{"Microsoft Entra user"}
	case "ServicePrincipal":
		a.ident = []string{"Microsoft Entra service principal"}
	case "ManagedIdentity":
		a.ident = []string{"Azure managed identity"}
	}
	return a
}
