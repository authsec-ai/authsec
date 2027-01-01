package detect

import (
	"strings"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

// D2, D3 and D4 for Azure: the activity log (Azure resources) and the Entra
// audit log (the directory), as agentruntime.ParseAzureRecord reads them. An
// operation raises a finding only when its record says it succeeded.
//
// The record names the operation, not what it granted: which role, which
// permission and to whom are in fields AuthSec does not read. Operations that
// are often harmless are therefore medium, and nothing here claims more than
// the operation's name.

// azureRule is the detection one operation raises.
type azureRule struct {
	id       ID
	severity string
}

// azureRoleAssignment is the one operation AuthSec's own app makes.
const azureRoleAssignment = "microsoft.authorization/roleassignments/write"

// azureActivityRules are activity-log operations (AzureOperation's form).
var azureActivityRules = map[string]azureRule{
	azureRoleAssignment:                                                                   {D3, SeverityMedium},
	"microsoft.authorization/roledefinitions/write":                                       {D3, SeverityHigh},
	"microsoft.authorization/elevateaccess/action":                                        {D3, SeverityHigh},
	"microsoft.insights/diagnosticsettings/delete":                                        {D4, SeverityHigh},
	"microsoft.aadiam/diagnosticsettings/delete":                                          {D4, SeverityHigh},
	"microsoft.operationalinsights/workspaces/delete":                                     {D4, SeverityHigh},
	"microsoft.network/networkwatchers/flowlogs/delete":                                   {D4, SeverityMedium},
	"microsoft.managedidentity/userassignedidentities/federatedidentitycredentials/write": {D2, SeverityHigh},
}

// azureAuditRules are Entra audit activities (AzureOperation's form).
var azureAuditRules = map[string]azureRule{
	"add service principal credentials":                        {D2, SeverityHigh},
	"update application - certificates and secrets management": {D2, SeverityHigh},
	"add member to role":                                       {D3, SeverityHigh},
	"add eligible member to role":                              {D3, SeverityHigh},
	"add member to role in pim completed (permanent)":          {D3, SeverityHigh},
	"add member to role in pim completed (timebound)":          {D3, SeverityHigh},
	"add eligible member to role in pim completed (permanent)": {D3, SeverityHigh},
	"add eligible member to role in pim completed (timebound)": {D3, SeverityHigh},
	"add app role assignment to service principal":             {D3, SeverityHigh},
	"set domain authentication":                                {D3, SeverityHigh},
	"set federation settings on domain":                        {D3, SeverityHigh},
	"delete conditional access policy":                         {D3, SeverityHigh},
	// Registering an app, and a person signing in to a new one, log these too.
	"add owner to application":         {D3, SeverityMedium},
	"add owner to service principal":   {D3, SeverityMedium},
	"consent to application":           {D3, SeverityMedium},
	"add delegated permission grant":   {D3, SeverityMedium},
	"update conditional access policy": {D3, SeverityMedium}, // the record's name doesn't say if it was weakened
}

// azurePIM is the name Entra's Privileged Identity Management acts under.
const azurePIM = "ms-pim"

// AzureOperation is an operation's name as the rules list it: the activity
// log writes names in upper case, and the audit log uses an en dash and
// trailing spaces.
func AzureOperation(name string) string {
	name = strings.NewReplacer("–", "-", "—", "-").Replace(strings.ToLower(name))
	return strings.Join(strings.Fields(name), " ")
}

// azureChange is the D2, D3 or D4 finding of one Azure event.
//
// Two are lowered, never hidden. A role assignment made with the app AuthSec
// is connected with (by its client id) is low: connecting a tenant makes one
// per subscription. Adding a member to a role under Privileged Identity
// Management's name is medium: it is what an activation looks like, but the
// record proves only the display name, which any app can take.
func azureChange(e agentruntime.Event, x EvalContext) (id ID, severity, detail string, ok bool) {
	if e.Provider != agentruntime.ProviderAzure || !e.Succeeded || e.ErrorCode != "" {
		return "", "", "", false
	}
	op := AzureOperation(e.EventName)
	var r azureRule
	switch e.EventType {
	case "AzureActivity":
		r, ok = azureActivityRules[op]
	case "AzureAudit":
		r, ok = azureAuditRules[op]
	}
	if !ok {
		return "", "", "", false
	}
	detail = strings.TrimSpace(e.EventName)
	switch {
	case op == "add member to role" && e.PrincipalType == "ServicePrincipal" && AzureOperation(e.PrincipalARN) == azurePIM:
		return r.id, SeverityMedium, detail + " by an app named MS-PIM, as Privileged Identity Management is", true
	case op == azureRoleAssignment && x.AzureOwnApp != nil && x.AzureOwnApp(e):
		return r.id, SeverityLow, detail + " with the app AuthSec is connected with", true
	}
	return r.id, r.severity, detail, true
}
