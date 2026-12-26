package services

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
)

/* aws_own_provisioning.go: AuthSec's own event-stream setup, told by verified
   provenance (AS-260, SPEC-aws-unified-onboarding §8, design §8).

   ownProvisioning(e) is true only when ALL of these hold:
     1. the call succeeded, in the connector's own account;
     2. its target is a resource recorded in aws_managed_resource for THIS
        connector (read from the connector's own CloudFormation stacks; a
        name, a prefix or a tag never records one);
     3. the action is in that kind's expected set:
          - a role (invoke, StackSet administration and execution, region
            planner): CreateRole whose trust allows exactly the template's
            principals; PutRolePolicy of the template's policy name whose
            actions are all among the template's;
          - CreateStackSet / UpdateStackSet passing exactly the recorded
            administration role; CreateFunction of the recorded planner
            function passing exactly the recorded planner role;
          - PutEventSelectors on the recorded trail whose effect keeps or
            strengthens management events;
          - GetSecretValue of the recorded connection's own secret by the
            account's EventBridge API destinations service-linked role
            (invokedBy apidestinations.events.amazonaws.com);
     4. CloudFormation made it (invokedBy) inside the stack's create or
        update window (-5 min, +1 h) -- except the connection secret's
        reads, which EventBridge makes on every delivery from the stack's
        creation on, and only through its own service-linked role.
   It is applied to D1, D3 (IAM and widened) and D4 for exactly those calls.
   Everything else on these resources is evaluated as before: a trust
   change, another policy name or wider actions, AttachRolePolicy, a call
   not made by CloudFormation or outside the window, another connector's
   resource, a lookalike named like AuthSec's, a weakening of the trail.

   DECISION AS-260-1: the window is the stack's CreationTime and its
   LastUpdatedTime (DescribeStacks keeps only the last update): a replay of
   an earlier update's events alerts as before.
   DECISION AS-260-2: inline policy resources are not compared, only the
   actions (a subset of the template's): the template scopes them to the
   stack's own resources, and an attacker able to rewrite them through
   AuthSec's own stack inside its window already controls that stack. */

// ownProvisioningBefore / ownProvisioningAfter bound a stack's window.
const (
	ownProvisioningBefore = 5 * time.Minute
	ownProvisioningAfter  = time.Hour
)

// eventBridgeAPIDestinationsService is the service EventBridge's API
// destinations use to read the connection's secret.
const eventBridgeAPIDestinationsService = "apidestinations.events.amazonaws.com"

// awsManagedResource is one aws_managed_resource row.
type awsManagedResource struct {
	ConnectorID     uuid.UUID       `gorm:"column:connector_id"`
	AccountID       string          `gorm:"column:account_id"`
	Region          string          `gorm:"column:region"`
	Kind            string          `gorm:"column:kind"`
	PhysicalARN     string          `gorm:"column:physical_arn"`
	StackID         string          `gorm:"column:stack_id"`
	LogicalID       string          `gorm:"column:logical_id"`
	StackCreatedAt  time.Time       `gorm:"column:stack_created_at"`
	StackUpdatedAt  *time.Time      `gorm:"column:stack_updated_at"`
	TemplateVersion string          `gorm:"column:template_version"`
	Expected        json.RawMessage `gorm:"column:expected"`

	// StackDeletedAt: when a DeleteStack of this row's stack was seen
	// (480; nil before it or when none). Tracking shadow only (S12): no live
	// decision reads it.
	StackDeletedAt *time.Time `gorm:"column:stack_deleted_at"`
	// Source: how the row was recorded (a stack read or a registration).
	Source string `gorm:"column:source"`

	exp    awsdiscovery.ManagedExpected
	parsed bool
}

func (r *awsManagedResource) expected() awsdiscovery.ManagedExpected {
	if !r.parsed {
		_ = json.Unmarshal(r.Expected, &r.exp)
		r.parsed = true
	}
	return r.exp
}

// inWindow reports whether t is inside the stack's create or update window.
func (r *awsManagedResource) inWindow(t time.Time) bool {
	if t.IsZero() {
		return false
	}
	anchors := []time.Time{r.StackCreatedAt}
	if r.StackUpdatedAt != nil {
		anchors = append(anchors, *r.StackUpdatedAt)
	}
	for _, a := range anchors {
		if !a.IsZero() && !t.Before(a.Add(-ownProvisioningBefore)) && !t.After(a.Add(ownProvisioningAfter)) {
			return true
		}
	}
	return false
}

// arnName is the last path part of an ARN ("role/x" -> "x").
func arnName(arn string) string {
	if i := strings.LastIndexAny(arn, "/:"); i >= 0 {
		return arn[i+1:]
	}
	return arn
}

// connectionName is a connection ARN's name ("connection/<name>[/<uuid>]").
func connectionName(arn string) string {
	_, rest, ok := strings.Cut(arn, ":connection/")
	if !ok {
		return ""
	}
	name, _, _ := strings.Cut(rest, "/")
	return name
}

func byCloudFormation(e agentruntime.Event) bool {
	return strings.EqualFold(strings.TrimSpace(e.InvokedBy), "cloudformation.amazonaws.com")
}

func splitList(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func sameSet(a, b []string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	set := map[string]bool{}
	for _, x := range a {
		set[x] = true
	}
	for _, x := range b {
		if !set[x] {
			return false
		}
	}
	return len(set) == len(b)
}

// ownProvisioning reports whether e is AuthSec's own event-stream setup by
// verified provenance (see the file comment).
func (env *agentDetectEnv) ownProvisioning(e agentruntime.Event) bool {
	if env == nil || len(env.managed) == 0 || env.connectorAccount == "" || e.AccountID != env.connectorAccount ||
		e.ErrorCode != "" || e.AuthorizationDenied || !e.IsAPICall() {
		return false
	}
	switch e.EventSource {
	case "iam.amazonaws.com":
		return byCloudFormation(e) && env.provisionedRoleWrite(e)
	case "cloudformation.amazonaws.com":
		if e.EventName != "CreateStackSet" && e.EventName != "UpdateStackSet" {
			return false
		}
		return byCloudFormation(e) && env.passesOnly(e, awsdiscovery.ManagedStackSetAdminRole)
	case "lambda.amazonaws.com":
		if !strings.HasPrefix(e.EventName, "CreateFunction") || !byCloudFormation(e) {
			return false
		}
		fn := arnName(strings.TrimSpace(e.RequestFacts[agentruntime.FactFunction]))
		ok := false
		for i := range env.managed {
			r := &env.managed[i]
			if r.Kind == awsdiscovery.ManagedRegionPlanFunction && fn != "" && arnName(r.PhysicalARN) == fn && r.inWindow(e.EventTime) {
				ok = true
			}
		}
		return ok && env.passesOnly(e, awsdiscovery.ManagedRegionPlanRole)
	case "cloudtrail.amazonaws.com":
		return byCloudFormation(e) && env.provisionedTrailSelectors(e)
	case "secretsmanager.amazonaws.com":
		return env.connectionSecretRead(e)
	}
	return false
}

// rolesNamed are the recorded roles named name in the connector's account.
func (env *agentDetectEnv) rolesNamed(name string) []*awsManagedResource {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil
	}
	var out []*awsManagedResource
	for i := range env.managed {
		r := &env.managed[i]
		if awsdiscovery.IsManagedRoleKind(r.Kind) && r.AccountID == env.connectorAccount &&
			strings.HasSuffix(r.PhysicalARN, ":role/"+name) && agentruntime.AccountOfARN(r.PhysicalARN) == env.connectorAccount {
			out = append(out, r)
		}
	}
	return out
}

// provisionedRoleWrite: CreateRole with the template's trust, or
// PutRolePolicy of the template's policy with no action beyond it, on a
// recorded role inside its stack's window.
func (env *agentDetectEnv) provisionedRoleWrite(e agentruntime.Event) bool {
	for _, r := range env.rolesNamed(e.RequestFacts[agentruntime.FactRoleName]) {
		if !r.inWindow(e.EventTime) {
			continue
		}
		exp := r.expected()
		switch e.EventName {
		case "CreateRole":
			if sameSet(splitList(e.RequestFacts[agentruntime.FactTrustPrincipals]), exp.TrustPrincipals) {
				return true
			}
		case "PutRolePolicy":
			if exp.PolicyName == "" || strings.TrimSpace(e.RequestFacts[agentruntime.FactPolicyName]) != exp.PolicyName {
				continue
			}
			actions := splitList(e.RequestFacts[agentruntime.FactPolicyActions])
			if len(actions) == 0 {
				continue
			}
			allowed := map[string]bool{}
			for _, a := range exp.PolicyActions {
				allowed[a] = true
			}
			all := true
			for _, a := range actions {
				if !allowed[a] {
					all = false
				}
			}
			if all {
				return true
			}
		}
	}
	return false
}

// passesOnly: e passes one or more roles, and every one is a recorded role
// of kind inside its stack's window.
func (env *agentDetectEnv) passesOnly(e agentruntime.Event, kind string) bool {
	passed := splitList(e.RequestFacts[agentruntime.FactPassedRole])
	if len(passed) == 0 {
		return false
	}
	for _, p := range passed {
		ok := false
		for i := range env.managed {
			r := &env.managed[i]
			if r.Kind == kind && strings.EqualFold(r.PhysicalARN, p) && r.inWindow(e.EventTime) {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// provisionedTrailSelectors: the recorded trail's selectors set by its own
// stack, keeping or strengthening management events.
func (env *agentDetectEnv) provisionedTrailSelectors(e agentruntime.Event) bool {
	if e.EventName != "PutEventSelectors" && e.EventName != "PutAdvancedEventSelectors" {
		return false
	}
	switch e.RequestFacts[agentruntime.FactLoggingEffect] {
	case agentruntime.LoggingEffectKeepsManagement, agentruntime.LoggingEffectStrengthens:
	default:
		return false
	}
	trail := strings.TrimSpace(e.RequestFacts[agentruntime.FactTrailName])
	if trail == "" {
		return false
	}
	for i := range env.managed {
		r := &env.managed[i]
		if r.Kind != awsdiscovery.ManagedTrail || !r.inWindow(e.EventTime) {
			continue
		}
		if strings.EqualFold(trail, r.PhysicalARN) || (!strings.HasPrefix(trail, "arn:") && arnName(r.PhysicalARN) == trail &&
			r.Region == e.Region) {
			return true
		}
	}
	return false
}

// apiDestinationsRoleARN is the account's EventBridge API destinations
// service-linked role (only EventBridge can assume it).
func apiDestinationsRoleARN(region, account string) string {
	return "arn:" + awsdiscovery.PartitionForRegion(region) + ":iam::" + account +
		":role/aws-service-role/" + eventBridgeAPIDestinationsService + "/AWSServiceRoleForAmazonEventBridgeApiDestinations"
}

// connectionSecretRead: EventBridge's API destinations role reading the
// recorded connection's own secret (UberX, 2026-12-16: ~100 reads, bursts of
// 31 a minute, on ongoing delivery). The secret is EventBridge's managed
// secret "events!connection/<connection name>/<uuid>" in the connection's
// account and region; any other secret, any other reader, a read before the
// stack existed, or another connection's secret is evaluated as before.
func (env *agentDetectEnv) connectionSecretRead(e agentruntime.Event) bool {
	if e.EventName != "GetSecretValue" && e.EventName != "BatchGetSecretValue" {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(e.InvokedBy), eventBridgeAPIDestinationsService) ||
		!strings.EqualFold(e.SessionIssuerARN, apiDestinationsRoleARN(e.Region, env.connectorAccount)) {
		return false
	}
	ids := splitList(e.RequestFacts[agentruntime.FactSecretID])
	if len(ids) == 0 {
		return false
	}
	for _, id := range ids {
		region, name := e.Region, id
		if strings.HasPrefix(id, "arn:") {
			parts := strings.SplitN(id, ":", 7)
			if len(parts) < 7 || parts[2] != "secretsmanager" || parts[4] != env.connectorAccount || parts[5] != "secret" {
				return false
			}
			region, name = parts[3], parts[6]
		}
		ok := false
		for i := range env.managed {
			r := &env.managed[i]
			if r.Kind != awsdiscovery.ManagedEventConnection || r.Region != region || r.AccountID != env.connectorAccount {
				continue
			}
			conn := connectionName(r.PhysicalARN)
			if conn != "" && strings.HasPrefix(name, "events!connection/"+conn+"/") &&
				!e.EventTime.Before(r.StackCreatedAt.Add(-ownProvisioningBefore)) {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// ownProvisioningLookalikes are name parts of AuthSec's event-stream
// resources. They may only TRIGGER a provenance refresh (an event that would
// alert on something named like AuthSec's own setup, with no provenance
// yet); they never exempt anything.
var ownProvisioningLookalikes = []string{"AuthSecEventInvokeRole", "AuthSecStreamAdmin-", "AuthSecStreamExec-",
	"AuthSecStreamRegionPlan", "AuthSecAgentRuntime-", "AuthSec-EventStream", "StackSet-AuthSecEventStream-",
	"events!connection/"}

func looksLikeAuthSecStream(vs ...string) bool {
	for _, v := range vs {
		for _, p := range ownProvisioningLookalikes {
			if v != "" && strings.Contains(v, p) {
				return true
			}
		}
	}
	return false
}

// provenanceMiss reports whether an event of the batch would raise D1, D3 or
// D4 on something named like AuthSec's event-stream setup, or count towards D5
// as its setup role's refused read, that no recorded provenance covers: the
// trigger of one provenance refresh.
func (env *agentDetectEnv) provenanceMiss(events []agentruntime.Event) bool {
	if env == nil || env.connectorAccount == "" {
		return false
	}
	for _, e := range events {
		if e.AccountID == env.connectorAccount && env.setupRoleUnrecorded(e) {
			return true
		}
		if e.AccountID != env.connectorAccount || e.ErrorCode != "" || e.AuthorizationDenied {
			continue
		}
		f := e.RequestFacts
		var candidate bool
		switch e.EventSource {
		case "iam.amazonaws.com", "cloudformation.amazonaws.com", "lambda.amazonaws.com":
			candidate = byCloudFormation(e) && looksLikeAuthSecStream(f[agentruntime.FactRoleName], f[agentruntime.FactPassedRole])
		case "cloudtrail.amazonaws.com":
			candidate = byCloudFormation(e) && looksLikeAuthSecStream(f[agentruntime.FactTrailName])
		case "secretsmanager.amazonaws.com":
			candidate = strings.EqualFold(e.InvokedBy, eventBridgeAPIDestinationsService) && looksLikeAuthSecStream(f[agentruntime.FactSecretID])
		}
		if candidate && !env.ownProvisioning(e) {
			return true
		}
	}
	return false
}
