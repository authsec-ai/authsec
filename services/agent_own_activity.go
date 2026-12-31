package services

import (
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	"github.com/authsec-ai/authsec/internal/awsactions"
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/igagov"
)

/* agent_own_activity.go: whether one AWS call is AuthSec's own, by the exact
   provenance this connector records (agentDetectEnv). It is one decision with
   three readers: detection asks it before raising a behavioural finding
   (evalContext), integration health counts the setup role's refusals, and
   the incident list labels a case by its cited calls.

   It adds no way of recognising AuthSec: each check is one of the matchers
   detection already has (discoveryAssume, connectorRoleAssume,
   ownSetupWrite, ownProvisioning, isOwn with detect.OwnExpected), and
   setupRefusal, which is built from the recorded setup role. A name or a tag
   never matches; a name can only make a call doubtful. */

// What a call was matched as (activity_basis.checks[].code).
const (
	OwnCallDiscoveryOpened = "discovery_role_opened" // AuthSec's principal opening the discovery role
	OwnCallRoleOpened      = "connector_role_opened" // ... the enforcement, self-test or remediation role
	OwnCallSetupRefused    = "setup_role_refused"    // AWS refusing AuthSec's setup role a read its policy lacks
	OwnCallSetup           = "setup_call"            // AuthSec's stack building what it records
	OwnCallByRole          = "authsec_role_call"     // one of AuthSec's own roles doing what it does by design
)

// Why a call is neither matched nor plainly someone else's
// (activity_basis.unproven[].code).
const (
	OwnDoubtNoRecord      = "record_not_held"          // no evidence record for the cited call
	OwnDoubtProvider      = "provider_not_checked"     // AuthSec can check AWS calls only
	OwnDoubtNoConnector   = "integration_not_held"     // the integration that read the call isn't held any more
	OwnDoubtNoCaller      = "caller_not_recorded"      // the record names no caller
	OwnDoubtPrincipal     = "authsec_caller_not_known" // AuthSec's own AWS caller isn't configured, or the record lacks its id
	OwnDoubtRoleOpened    = "authsec_role_opened"      // someone opened AuthSec's role and didn't match as AuthSec
	OwnDoubtRoleCall      = "authsec_role_unexpected"  // AuthSec's recorded role did something it isn't known to do
	OwnDoubtStackCall     = "stack_call_not_proven"    // a stack changed AuthSec's resource; the record can't prove whose change
	OwnDoubtNamedLikeOurs = "named_like_authsec"       // named like AuthSec's setup role, not recorded as it
)

// setupReads are the reads CloudFormation makes of the resource types
// AuthSec's event stream stack creates (roles, rules, alarms) that the setup
// role's policy has lacked. An action leaves the check by itself once the
// recorded template allows it (setupRefusal compares them); a new one is
// added here only after it is seen in a deployment.
var setupReads = map[string]bool{"iam:GetAccountSummary": true, "iam:ListAttachedRolePolicies": true, "iam:ListRolePolicies": true,
	"events:ListTagsForResource": true, "cloudwatch:ListTagsForResource": true}

// setupRole is the recorded setup role (the StackSet execution role of this
// connector's own stack) that CloudFormation made e with, nil otherwise. AWS
// sets invokedBy, and the role trusts only AuthSec's StackSet
// administration role.
func (env *agentDetectEnv) setupRole(e agentruntime.Event) *awsManagedResource {
	if env == nil || env.connectorAccount == "" || e.AccountID != env.connectorAccount || !byCloudFormation(e) ||
		(e.PrincipalAccountID != "" && e.PrincipalAccountID != env.connectorAccount) || e.SessionIssuerARN == "" {
		return nil
	}
	for i := range env.managed {
		r := &env.managed[i]
		if r.Kind == awsdiscovery.ManagedStackSetExecRole && r.AccountID == env.connectorAccount && r.PhysicalARN == e.SessionIssuerARN {
			return r
		}
	}
	return nil
}

// allows reports whether r's template gives it action: the stack's own
// version when the registry verifies it (a 2026-12-24 setup role lacked
// three reads 2026-12-31 grants, AS-513), else this build's.
func (r *awsManagedResource) allows(action string) bool {
	match := func(p string) bool { return awsactions.Matches(p, action) }
	if grants, err := awsdiscovery.ManagedRoleGrantsAt(r.TemplateVersion, r.LogicalID); err == nil {
		return slices.ContainsFunc(grants, func(g awsdiscovery.ManagedRoleGrant) bool { return slices.ContainsFunc(g.Actions, match) })
	}
	return slices.ContainsFunc(r.expected().PolicyActions, match)
}

// setupRefusal reports whether e is AWS refusing AuthSec's setup role a read
// its stack makes and its policy lacks: the recorded role, through
// CloudFormation, inside the create or update window of an active stack. A
// refused write, a read the policy does allow (something else refused it), a
// read setup never makes and a target that isn't AuthSec's are not.
func (env *agentDetectEnv) setupRefusal(e agentruntime.Event) bool {
	r := env.setupRole(e)
	if r == nil || !e.AuthorizationDenied || !e.IsAPICall() || (e.ReadOnly != nil && !*e.ReadOnly) ||
		!r.inWindow(e.EventTime) || !env.activeAt(r, e.EventTime) || len(r.expected().PolicyActions) == 0 {
		return false
	}
	action, ok := igagov.ActionForEvent(e.EventSource, e.EventName)
	return ok && setupReads[action] && !r.allows(action) && env.setupTargetOurs(e)
}

// setupTargetOurs reports whether every target e states (in its request, its
// resources or AWS's refusal) is one of this connector's. AWS often states
// none, which proves nothing either way.
func (env *agentDetectEnv) setupTargetOurs(e agentruntime.Event) bool {
	targets := append([]string{e.RequestFacts[agentruntime.FactRoleName], e.RequestFacts[agentruntime.FactRoleARN],
		refusedResource(e.ErrorMessage)}, e.Resources...)
	for _, t := range targets {
		if t = strings.TrimSpace(t); t != "" && !env.setupMade(t) {
			return false
		}
	}
	return true
}

// setupMade reports whether target (an ARN or a role's name) is recorded for
// this connector, or is a member stack's resource still being made and so not
// recorded yet: named as the template names it, in the connector's account.
// The name can only keep a call of the verified setup role matched; it never
// matches a call by itself.
func (env *agentDetectEnv) setupMade(target string) bool {
	for i := range env.managed {
		if arn := env.managed[i].PhysicalARN; arn == target || strings.HasSuffix(arn, ":role/"+target) {
			return true
		}
	}
	if a := agentruntime.AccountOfARN(target); strings.HasPrefix(target, "arn:") && a != env.connectorAccount {
		return false
	}
	name := arnName(target)
	if strings.HasPrefix(name, "StackSet-AuthSecEventStream-") {
		return true
	}
	for _, rule := range []string{"AuthSecAgentRuntime-", "AuthSecAgentRuntimeAll-", "AuthSecGuardDuty-"} {
		if env.connectorID != uuid.Nil && name == rule+env.connectorID.String() {
			return true
		}
	}
	return false
}

// refusedResource is what AWS's refusal names ("... on resource: role x
// because ..."): an ARN or a name, "" when it names none or everything.
func refusedResource(message string) string {
	_, rest, ok := strings.Cut(message, "on resource: ")
	if !ok {
		return ""
	}
	for _, end := range []string{" because ", " with an explicit deny"} {
		rest, _, _ = strings.Cut(rest, end)
	}
	if i := strings.LastIndexByte(strings.TrimSpace(rest), ' '); i >= 0 {
		rest = strings.TrimSpace(rest)[i+1:] // "role x", "policy path x"
	}
	if rest = strings.TrimSpace(rest); rest == "*" {
		return ""
	}
	return rest
}

// ownCall is what e was matched as (OwnCall*), else "" with why it can't be
// told (OwnDoubt*); both "" for a call that is plainly not AuthSec's.
func (env *agentDetectEnv) ownCall(e agentruntime.Event) (match, doubt string) {
	switch {
	case env == nil:
		return "", OwnDoubtNoConnector
	case env.discoveryAssume(e):
		return OwnCallDiscoveryOpened, ""
	case env.connectorRoleAssume(e):
		return OwnCallRoleOpened, ""
	case env.setupRefusal(e):
		return OwnCallSetupRefused, ""
	case env.ownProvisioning(e), env.ownSetupWrite(e):
		return OwnCallSetup, ""
	case env.isOwn(e):
		if detect.OwnExpected(e, env.isActuator(e)) {
			return OwnCallByRole, ""
		}
		return "", OwnDoubtRoleCall
	}
	return "", env.ownDoubt(e)
}

// ownDoubt is why an unmatched e could still be AuthSec's ("" when it
// couldn't).
func (env *agentDetectEnv) ownDoubt(e agentruntime.Event) string {
	if e.PrincipalARN == "" && e.PrincipalAccountID == "" && e.SessionIssuerARN == "" && e.InvokedBy == "" {
		return OwnDoubtNoCaller
	}
	if e.EventSource == "sts.amazonaws.com" && e.EventName == "AssumeRole" {
		role := strings.ToLower(strings.TrimSpace(e.RequestFacts[agentruntime.FactRoleARN]))
		remote := e.PrincipalType == "AWSAccount"
		switch {
		case remote && (env.principalAccount == "" || e.PrincipalAccountID == env.principalAccount) &&
			(env.principalID == "" || e.PrincipalID == ""):
			return OwnDoubtPrincipal
		case role != "" && (env.ownRoles[role] || env.connectorActuators[role] || role == strings.ToLower(env.discoveryRole)):
			return OwnDoubtRoleOpened
		}
	}
	if slices.ContainsFunc(env.managed, func(r awsManagedResource) bool {
		return awsdiscovery.IsManagedRoleKind(r.Kind) && e.SessionIssuerARN != "" && r.PhysicalARN == e.SessionIssuerARN
	}) {
		return OwnDoubtRoleCall
	}
	if byCloudFormation(e) {
		if len(env.rolesNamed(e.RequestFacts[agentruntime.FactRoleName])) > 0 || env.ownRoleNamed(e.RequestFacts[agentruntime.FactRoleName]) ||
			len(env.trailRows(strings.TrimSpace(e.RequestFacts[agentruntime.FactTrailName]), e.Region)) > 0 {
			return OwnDoubtStackCall
		}
		if looksLikeAuthSecStream(e.SessionIssuerARN) {
			return OwnDoubtNamedLikeOurs
		}
	}
	return ""
}

// setupRoleUnrecorded reports whether e is a refused setup read by a role
// named like AuthSec's setup role that provenance doesn't prove: a reason to
// read the connector's stacks once, never to match it.
func (env *agentDetectEnv) setupRoleUnrecorded(e agentruntime.Event) bool {
	if !e.AuthorizationDenied || !byCloudFormation(e) || !looksLikeAuthSecStream(e.SessionIssuerARN) {
		return false
	}
	action, ok := igagov.ActionForEvent(e.EventSource, e.EventName)
	return ok && setupReads[action] && !env.setupRefusal(e)
}

// lastWindow is the create or update window r's stack went through last.
func (r *awsManagedResource) lastWindow() (from, to time.Time) {
	at := r.StackCreatedAt
	if r.StackUpdatedAt != nil && r.StackUpdatedAt.After(at) {
		at = *r.StackUpdatedAt
	}
	return at.Add(-ownProvisioningBefore), at.Add(ownProvisioningAfter)
}
