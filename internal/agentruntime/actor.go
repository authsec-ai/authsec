package agentruntime

import "strings"

// Who made a call, in one word that every reader shares. CloudTrail's
// userIdentity.type alone cannot say it: a caller that was not signed in and
// a caller from another account both arrive as "AWSAccount".
const (
	ActorAnonymous    = "anonymous"     // not signed in: there is no identity to act on
	ActorOtherAccount = "other_account" // a principal of another AWS account, by its twelve digits
	ActorThisAccount  = "this_account"  // a principal AWS names only by the resource's own account
	ActorAWSService   = "aws_service"   // an AWS service calling as itself
	ActorRoot         = "root"
	ActorUser         = "iam_user"
	ActorRoleSession  = "role_session"
	ActorFederated    = "federated_user"
	ActorIdentityCtr  = "identity_center_user"
	ActorWorkload     = "workload" // compute seen by its network traffic: no call, so no principal
	ActorUnknown      = "unknown"  // the record does not say; never read as any of the above
)

// ActorKindOf normalizes a caller from the record's own words: its type, its
// account (userIdentity.accountId), the service it came through
// (userIdentity.invokedBy) and the account the call was made in, which is
// never the caller's.
func ActorKindOf(principalType, principalAccount, invokedBy, resourceAccount string) string {
	switch principalType {
	case "Anonymous":
		return ActorAnonymous
	case "AWSAccount":
		// AWS writes a word where the account id would be.
		switch strings.ToLower(principalAccount) {
		case "anonymous", "anonymous_principal":
			return ActorAnonymous
		}
		switch {
		case !awsAccountID(principalAccount):
			return ActorUnknown
		case principalAccount == resourceAccount:
			return ActorThisAccount
		}
		return ActorOtherAccount
	case "AWSService":
		return ActorAWSService
	case "Root":
		return ActorRoot
	case "IAMUser":
		return ActorUser
	case "AssumedRole", "Role":
		return ActorRoleSession
	case "FederatedUser", "SAMLUser", "WebIdentityUser":
		return ActorFederated
	case "IdentityCenterUser":
		return ActorIdentityCtr
	case "":
		if invokedBy != "" {
			return ActorAWSService
		}
	}
	return ActorUnknown
}

// ActorKind is ActorKindOf for e.
func (e Event) ActorKind() string {
	return ActorKindOf(e.PrincipalType, e.PrincipalAccountID, e.InvokedBy, e.AccountID)
}

func awsAccountID(s string) bool {
	if len(s) != 12 {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
