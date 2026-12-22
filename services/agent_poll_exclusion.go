package services

import (
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
)

/* agent_poll_exclusion.go: the one event the scheduled CloudTrail poll may
   leave out (AS-369..372): EventBridge assuming AuthSec's OWN event stream
   invoke role to deliver an event. The 2026-12-21 template drops it from the
   stream at the source (AS-334); CloudTrail LookupEvents returns every
   management event, so the poll still read one per delivery.

   ownEventBridgeInvocation is true only when ALL hold:
     - sts.amazonaws.com AssumeRole, an AwsApiCall;
     - it succeeded: no error code and not an authorization denial;
     - EventBridge made it: userIdentity.type AWSService AND
       userIdentity.invokedBy events.amazonaws.com AND sourceIPAddress
       events.amazonaws.com (CloudTrail sets all three for a service's own
       AssumeRole; all are required);
     - requestParameters.roleArn is EXACTLY (byte for byte, path and account
       included) the physical ARN aws_managed_resource records as THIS
       connector's event_invoke_role (from its own stacks), in the event's
       own account;
     - the registration was active at the event's time: at or after the
       recorded stack's creation and not after a recorded DeleteStack of it;
     - the request carries nothing but roleArn, roleSessionName and
       durationSeconds (no session policy, policy ARNs, tags, transitive tag
       keys, source identity, external id or MFA): nothing that changes the
       session's trust or permissions.
   Never by a role name, a path or a prefix. Everything else is kept: denied
   or failed calls, trust and permission changes (any IAM write, also on the
   invoke role), other configuration writes, EventBridge assuming any other
   role (a customer rule's target), a role with the same name in another path
   or account (lookalike), anyone else assuming the invoke role, and
   independent activity. pollExclusionClass names which of these a kept
   event is, for the preview's proof. */

// PollExclusionOwnInvocation is the one exclusion reason (the metric label
// and the coverage field).
const PollExclusionOwnInvocation = "own_eventbridge_invocation"

// Why an event is kept (pollExclusionClass; the preview's kept classes).
const (
	PollKeptDenied           = "denied_or_failed"
	PollKeptTrustPermission  = "trust_or_permission_change"
	PollKeptConfiguration    = "configuration_change"
	PollKeptEventBridgeOther = "eventbridge_assumes_other_role"
	PollKeptLookalike        = "lookalike_role"
	PollKeptOtherActor       = "own_role_other_actor"
	PollKeptNotActive        = "registration_not_active"
	PollKeptRequestNotPlain  = "request_not_plain"
	PollKeptRequestUnknown   = "request_shape_unknown"
	PollKeptIndependent      = "independent"
)

// eventBridgeService is EventBridge's service principal.
const eventBridgeService = "events.amazonaws.com"

// plainAssumeRoleKeys are the only requestParameters an excluded AssumeRole
// may carry.
var plainAssumeRoleKeys = map[string]bool{"roleArn": true, "roleSessionName": true, "durationSeconds": true}

// ownInvokeRegistration is one recorded invoke role registration.
type ownInvokeRegistration struct {
	AccountID string
	From      time.Time
	Until     *time.Time // a recorded DeleteStack of its stack
}

// ownInvokeRoles is ONE connector's recorded invoke roles, by exact ARN.
type ownInvokeRoles struct {
	byARN map[string][]ownInvokeRegistration
	// names: the recorded roles' names, only to label a lookalike kept.
	names map[string]bool
}

// newOwnInvokeRoles indexes connectorID's event_invoke_role rows of
// aws_managed_resource (other connectors' and other kinds' rows are
// ignored).
func newOwnInvokeRoles(connectorID uuid.UUID, rows []awsManagedResource) ownInvokeRoles {
	own := ownInvokeRoles{byARN: map[string][]ownInvokeRegistration{}, names: map[string]bool{}}
	for _, r := range rows {
		if r.ConnectorID != connectorID || r.Kind != awsdiscovery.ManagedEventInvokeRole || r.PhysicalARN == "" ||
			r.StackCreatedAt.IsZero() {
			continue
		}
		own.byARN[r.PhysicalARN] = append(own.byARN[r.PhysicalARN],
			ownInvokeRegistration{AccountID: r.AccountID, From: r.StackCreatedAt.UTC(), Until: r.StackDeletedAt})
		own.names[strings.ToLower(arnName(r.PhysicalARN))] = true
	}
	return own
}

// empty reports whether nothing is recorded (nothing can be excluded).
func (o ownInvokeRoles) empty() bool { return len(o.byARN) == 0 }

// ownEventBridgeInvocation reports whether e is EventBridge's own successful
// AssumeRole of THIS connector's recorded invoke role (see the file
// comment). Pure: own is the connector's recorded invoke roles.
func ownEventBridgeInvocation(e agentruntime.Event, own ownInvokeRoles) bool {
	return pollExclusionClass(e, own, true) == PollExclusionOwnInvocation
}

// pollExclusionClass is PollExclusionOwnInvocation for an event the poll
// leaves out, else the kept class. checkRequest false is for stored records
// (the evidence record keeps no request keys): the request check is then
// not made, and the preview says so.
func pollExclusionClass(e agentruntime.Event, own ownInvokeRoles, checkRequest bool) string {
	if e.ErrorCode != "" || e.AuthorizationDenied {
		return PollKeptDenied
	}
	if e.EventSource != "sts.amazonaws.com" || e.EventName != "AssumeRole" {
		if e.ReadOnly == nil || !*e.ReadOnly {
			if e.EventSource == "iam.amazonaws.com" {
				return PollKeptTrustPermission
			}
			if e.ReadOnly != nil {
				return PollKeptConfiguration
			}
		}
		return PollKeptIndependent
	}
	role := e.RequestFacts[agentruntime.FactRoleARN]
	regs, recorded := own.byARN[role]
	byEventBridge := e.EventType == "AwsApiCall" && e.PrincipalType == "AWSService" &&
		e.InvokedBy == eventBridgeService && e.SourceIP == eventBridgeService
	if !recorded {
		if role != "" && own.names[strings.ToLower(arnName(role))] {
			return PollKeptLookalike
		}
		if e.InvokedBy == eventBridgeService {
			return PollKeptEventBridgeOther
		}
		return PollKeptIndependent
	}
	if !byEventBridge {
		return PollKeptOtherActor
	}
	active := false
	for _, r := range regs {
		if r.AccountID == e.AccountID && !e.EventTime.Before(r.From) && (r.Until == nil || !e.EventTime.After(*r.Until)) {
			active = true
			break
		}
	}
	if !active {
		return PollKeptNotActive
	}
	if checkRequest {
		if e.Shadow.RequestKeys == nil {
			return PollKeptRequestUnknown
		}
		for _, k := range e.Shadow.RequestKeys {
			if !plainAssumeRoleKeys[k] {
				return PollKeptRequestNotPlain
			}
		}
	}
	return PollExclusionOwnInvocation
}

/* ------------------------------------------------------------------------- */
/*                 Preview (GET /tracking/self-traffic)                       */
/* ------------------------------------------------------------------------- */

// PollExclusionPreview is the self-traffic report's poll_exclusion_preview:
// what the poll exclusion would leave out of the window's stored evidence,
// and proof by kept class that nothing else matches.
type PollExclusionPreview struct {
	Description string   `json:"description"`
	Conditions  []string `json:"conditions"`
	// RequestShape: stored records keep no request keys, so the request
	// check (only roleArn, roleSessionName, durationSeconds) is made at
	// ingest only; the preview counts without it.
	RequestShape string `json:"request_shape"`
	WouldExclude int    `json:"would_exclude"`
	// WouldExcludeByCategory: by self-traffic category. Anything outside
	// eventbridge_invoke_role_assume would be a classifier fault.
	WouldExcludeByCategory map[string]int `json:"would_exclude_by_category"`
	// WouldExcludeByPath: by every path that delivered the event (the
	// exclusion applies to the poll only; the stream filters at the source).
	WouldExcludeByPath map[string]int `json:"would_exclude_by_path"`
	WouldExcludeByAcct map[string]int `json:"would_exclude_by_account"`
	// Kept: the window's other events by kept class.
	Kept         map[string]int                  `json:"kept"`
	KeptExamples map[string][]SelfTrafficExample `json:"kept_examples"`
	// InvokeRoleCategoryKept: events the self-traffic report counts as
	// eventbridge_invoke_role_assume that the stricter classifier keeps.
	InvokeRoleCategoryKept int `json:"invoke_role_category_kept"`
}

func newPollExclusionPreview() PollExclusionPreview {
	return PollExclusionPreview{
		Description: "Leave out of the scheduled CloudTrail poll only EventBridge's own successful sts:AssumeRole of " +
			"the connector's recorded event stream invoke role (exact ARN). The stream already drops it at the source " +
			"(template 2026-12-21).",
		Conditions: []string{
			"sts.amazonaws.com AssumeRole, eventType AwsApiCall",
			"no errorCode and not an authorization denial",
			"userIdentity.type AWSService, userIdentity.invokedBy events.amazonaws.com, sourceIPAddress events.amazonaws.com",
			"requestParameters.roleArn exactly equal to an aws_managed_resource event_invoke_role ARN of THIS connector, in the event's account",
			"event time at or after the recorded stack's creation and not after a recorded DeleteStack of it",
			"requestParameters only roleArn, roleSessionName, durationSeconds (checked at ingest)",
		},
		RequestShape:           "checked_at_ingest_only",
		WouldExcludeByCategory: map[string]int{}, WouldExcludeByPath: map[string]int{}, WouldExcludeByAcct: map[string]int{},
		Kept: map[string]int{}, KeptExamples: map[string][]SelfTrafficExample{},
	}
}

// pollPreviewEvent rebuilds the fields the classifier reads from a stored
// record (no request keys: see RequestShape).
func pollPreviewEvent(r *selfTrafficRow) agentruntime.Event {
	e := agentruntime.Event{EventSource: r.EventSource, EventName: r.EventName, EventType: r.EventType.String,
		AccountID: r.AccountID, EventTime: r.EventTime.UTC(), PrincipalType: r.PrincipalType.String,
		InvokedBy: r.InvokedBy.String, SourceIP: r.SourceIP.String, ErrorCode: r.ErrorCode.String}
	switch r.ReadOnly.String {
	case "true", "false":
		ro := r.ReadOnly.String == "true"
		e.ReadOnly = &ro
	}
	if r.RoleARN.String != "" {
		e.RequestFacts = map[string]string{agentruntime.FactRoleARN: r.RoleARN.String}
	}
	return e
}

func (p *PollExclusionPreview) add(r *selfTrafficRow, cat string, paths []string, own map[uuid.UUID]ownInvokeRoles) {
	var o ownInvokeRoles
	if r.ConnectorID != nil {
		o = own[*r.ConnectorID]
	}
	class := pollExclusionClass(pollPreviewEvent(r), o, false)
	if class == PollExclusionOwnInvocation {
		p.WouldExclude++
		p.WouldExcludeByCategory[cat]++
		p.WouldExcludeByAcct[r.AccountID]++
		for _, path := range paths {
			p.WouldExcludeByPath[path]++
		}
		return
	}
	p.Kept[class]++
	if cat == SelfTrafficInvokeRoleAssume {
		p.InvokeRoleCategoryKept++
	}
	if class != PollKeptIndependent && len(p.KeptExamples[class]) < 3 {
		p.KeptExamples[class] = append(p.KeptExamples[class], SelfTrafficExample{EventID: r.EventID,
			EventTime: r.EventTime.UTC(), Operation: strings.TrimSuffix(r.EventSource, ".amazonaws.com") + ":" + r.EventName,
			InvokedBy: r.InvokedBy.String, Target: r.RoleARN.String})
	}
}
