package services

import (
	"context"
	"log"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/tenancy"
)

/* agent_tracking_noise.go: the tracking shadow's two hooks (wt/BRIEF-
   tracking-parallel.md §2, §4; AS-311, AS-312). Shadow only: nothing here
   changes a detection, an alert, a severity, a suppression or a delivery.
   The decision writer (agent_tracking_hooks.go) calls them when set.

   TrackingExplains (precedence 4, S06 approved provisioning) explains a
   detection only when ALL hold for the event:
     - the verified actor: CloudFormation made the call (userIdentity.
       invokedBy, set by AWS) -- through the recorded StackSet execution role
       for a StackSet member stack -- or, for the connection secret, the
       account's EventBridge API destinations service-linked role;
     - an active registration: the resource is recorded in
       aws_managed_resource for THIS connector (from its own stacks), the
       stack had not been deleted and the integration not removed in AuthSec
       at the event's time (a retired one explains history only);
     - the expected operation of that kind, on the exact recorded resource;
     - inside the stack's create or update window (-5 min, +1 h);
     - the deployment's template version is a verified published version
       (awsdiscovery.ManagedTemplateState, round 2 Q8): unknown or
       unverifiable versions explain nothing;
     - for a trust or inline policy, the EXACT document of THAT version's
       template (awsdiscovery.ManagedRoleTrustShapeAt): every statement's
       effect, actions, resources, principals and conditions, resolved for
       the recorded stack (awsdiscovery.ManagedRoleTrustShape /
       ManagedRoleInlineShape). An action subset or a name is never enough;
       anything unresolved explains nothing.
   It explains D1, D3 and D4 only (the setup-only signals); every other
   finding of the event keeps its own entry. AttachRolePolicy, a trust or
   policy that differs in any way, another policy name, a call outside the
   window or by someone else, are never explained (S07 stays visible).

   TrackingIntegrity (precedence 3, S12) classifies a change to AuthSec's
   monitoring of the account (a recorded trail, rule, connection, API
   destination, detector, invoke role or stack, or a trail AuthSec reuses):
     - planned_teardown: ONLY AuthSec's own disconnection before it: the
       integration removed in AuthSec, or its event stream revoked in
       AuthSec (round 2 Q9, tracking/3);
     - unexpected_loss: a DeleteStack of a recorded stack while the
       integration is connected, even by the account owner; CloudFormation
       deleting a recorded resource as part of such a stack deletion (inside
       [deleted - 5 min, deleted + 1 h] of a recorded DeleteStack of its
       stack, or of the StackSet launcher for a member stack); a direct (not
       CloudFormation) change; a CloudFormation change with no recorded
       stack deletion; a weakening of a reused trail while connected; a
       trail named for this connector that no provenance records;
     - "": anything else (another trail, a failed or refused call).
   markStacksDeleted records stack_deleted_at (migration 480) for a
   DeleteStack of a recorded stack of a connected integration, before the
   batch is judged. It is a provenance fact: no live decision reads it.

   If promoted (not in this milestone): unexpected_loss would raise its own
   integrity alert (D4 high for a stack delete while connected, which today
   raises nothing), and a planned teardown's CloudFormation DeleteTrail would
   no longer raise today's D4 high. */

func init() {
	TrackingExplains = trackingExplains
	TrackingIntegrity = trackingIntegrity
}

// Integrity kinds (TrackingIntegrity).
const (
	TrackingPlannedTeardown = "planned_teardown"
	TrackingUnexpectedLoss  = "unexpected_loss"
)

// teardownBefore / teardownAfter bound a recorded stack deletion's window.
const (
	teardownBefore = 5 * time.Minute
	teardownAfter  = time.Hour
)

// stackNameOfID is a stack ARN's name ("arn:...:stack/<name>/<id>").
func stackNameOfID(stackID string) string {
	_, rest, ok := strings.Cut(stackID, ":stack/")
	if !ok {
		return ""
	}
	name, _, _ := strings.Cut(rest, "/")
	return name
}

// stackSetNameOf is a recorded StackSet ARN's name ("stackset/<name>:<id>").
func stackSetNameOf(arn string) string {
	_, rest, ok := strings.Cut(arn, ":stackset/")
	if !ok {
		return ""
	}
	name, _, _ := strings.Cut(rest, ":")
	return name
}

// removedBy reports whether the integration had been removed in AuthSec by t
// (a removal with no recorded time counts as before).
func (env *agentDetectEnv) removedBy(t time.Time) bool {
	return env.connectorRemoved && (env.connectorRevokedAt == nil || !t.Before(*env.connectorRevokedAt))
}

// activeAt reports whether r's registration was active at t: the stack not
// deleted and the integration not removed by then.
func (env *agentDetectEnv) activeAt(r *awsManagedResource, t time.Time) bool {
	if r.StackDeletedAt != nil && t.After(*r.StackDeletedAt) {
		return false
	}
	return !env.removedBy(t)
}

// execRole is the recorded StackSet execution role in the connector's
// account ("" when none).
func (env *agentDetectEnv) execRole() string {
	for i := range env.managed {
		r := &env.managed[i]
		if r.Kind == awsdiscovery.ManagedStackSetExecRole && r.AccountID == env.connectorAccount {
			return r.PhysicalARN
		}
	}
	return ""
}

// verifiedStackActor: CloudFormation made e, through the recorded execution
// role when r belongs to a StackSet member stack.
func (env *agentDetectEnv) verifiedStackActor(e agentruntime.Event, r *awsManagedResource) bool {
	if !byCloudFormation(e) {
		return false
	}
	if strings.HasPrefix(stackNameOfID(r.StackID), "StackSet-") {
		exec := env.execRole()
		return exec != "" && strings.EqualFold(e.SessionIssuerARN, exec)
	}
	return true
}

// shapeContext resolves r's template for its own stack.
func (env *agentDetectEnv) shapeContext(r *awsManagedResource) awsdiscovery.ManagedShapeContext {
	return awsdiscovery.ManagedShapeContext{
		Partition: awsdiscovery.PartitionForRegion(r.Region), Region: r.Region, AccountID: r.AccountID,
		StackName: stackNameOfID(r.StackID), Params: map[string]string{"ConnectorId": r.ConnectorID.String()},
		Arn: func(logical string) (string, bool, bool) {
			for i := range env.managed {
				o := &env.managed[i]
				if o.StackID == r.StackID && o.LogicalID == logical {
					return o.PhysicalARN, o.Kind == awsdiscovery.ManagedAPIDestination || o.Kind == awsdiscovery.ManagedEventConnection, true
				}
			}
			return "", false, false
		},
	}
}

// setupDetections are the setup-only signals an approved provisioning
// explains.
var setupDetections = map[detect.ID]bool{detect.D1: true, detect.D3: true, detect.D4: true}

// trackingExplains is TrackingExplains (see the file comment).
func trackingExplains(env *agentDetectEnv, e agentruntime.Event, findings []detect.Finding) ([]detect.ID, string) {
	if env == nil { // GuardDuty findings and events with no principal: no provenance to prove anything with
		return nil, ""
	}
	primary, reason := env.approvedProvisioning(e)
	if primary == "" {
		return nil, reason
	}
	set := map[detect.ID]bool{primary: true}
	for _, f := range findings {
		if setupDetections[f.Detection] {
			set[f.Detection] = true
		}
	}
	out := make([]detect.ID, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, reason
}

// approvedProvisioning is the detection a proven expected operation explains
// and why; "" with a reason when e touches a recorded resource but is not
// proven, "" and "" when it touches none.
func (env *agentDetectEnv) approvedProvisioning(e agentruntime.Event) (detect.ID, string) {
	if env == nil || len(env.managed) == 0 || env.connectorAccount == "" || e.AccountID != env.connectorAccount ||
		e.ErrorCode != "" || e.AuthorizationDenied || !e.IsAPICall() {
		return "", ""
	}
	at := e.EventTime
	common := func(r *awsManagedResource) string {
		state, _ := awsdiscovery.ManagedTemplateState(r.TemplateVersion, r.LogicalID)
		switch {
		case state != awsdiscovery.TemplateVerified:
			// Q8: an unknown or unverifiable version explains nothing.
			return "template_version_" + state
		case !r.inWindow(at):
			return "outside_deployment_window"
		case !env.activeAt(r, at):
			return "registration_not_active_at_event_time"
		case !env.verifiedStackActor(e, r):
			return "actor_not_verified"
		}
		return ""
	}
	why := ""
	note := func(r string) {
		if why == "" {
			why = r
		}
	}
	switch e.EventSource {
	case "iam.amazonaws.com":
		switch e.EventName {
		case "CreateRole", "UpdateAssumeRolePolicy", "PutRolePolicy":
		default:
			if len(env.rolesNamed(e.RequestFacts[agentruntime.FactRoleName])) > 0 {
				return "", "not_proven:operation_not_expected"
			}
			return "", ""
		}
		roles := env.rolesNamed(e.RequestFacts[agentruntime.FactRoleName])
		if len(roles) == 0 {
			return "", ""
		}
		for _, r := range roles {
			if w := common(r); w != "" {
				note(w)
				continue
			}
			// Q8: the deployment's own published version, never this build's;
			// an unknown or unverifiable version explains nothing.
			if state, _ := awsdiscovery.ManagedTemplateState(r.TemplateVersion, r.LogicalID); state != awsdiscovery.TemplateVerified {
				note("template_version_" + state)
				continue
			}
			ctx := env.shapeContext(r)
			if e.EventName == "PutRolePolicy" {
				name, want, err := awsdiscovery.ManagedRoleInlineShapeAt(r.TemplateVersion, r.LogicalID, ctx)
				if err != nil {
					note("template_shape_unresolved")
					continue
				}
				if strings.TrimSpace(e.RequestFacts[agentruntime.FactPolicyName]) != name {
					note("policy_name_not_the_template_s")
					continue
				}
				if !awsdiscovery.ShapeMatches(e.Shadow.PolicyShape, want) {
					note("policy_document_differs_from_template")
					continue
				}
				return detect.D3, "approved_provisioning:" + r.Kind + ":PutRolePolicy"
			}
			want, err := awsdiscovery.ManagedRoleTrustShapeAt(r.TemplateVersion, r.LogicalID, ctx)
			if err != nil {
				note("template_shape_unresolved")
				continue
			}
			if !awsdiscovery.ShapeMatches(e.Shadow.PolicyShape, want) {
				note("trust_document_differs_from_template")
				continue
			}
			return detect.D3, "approved_provisioning:" + r.Kind + ":" + e.EventName
		}
		return "", "not_proven:" + why
	case "cloudformation.amazonaws.com":
		if e.EventName != "CreateStackSet" && e.EventName != "UpdateStackSet" {
			return "", ""
		}
		name := e.Shadow.StackName
		for i := range env.managed {
			r := &env.managed[i]
			if r.Kind != awsdiscovery.ManagedStackSet || name == "" || stackSetNameOf(r.PhysicalARN) != name || r.Region != e.Region {
				continue
			}
			if w := common(r); w != "" {
				note(w)
				continue
			}
			if !env.passesOnly(e, awsdiscovery.ManagedStackSetAdminRole) {
				note("passed_role_not_the_recorded_admin_role")
				continue
			}
			return detect.D3, "approved_provisioning:stackset:" + e.EventName
		}
		if why != "" {
			return "", "not_proven:" + why
		}
		return "", ""
	case "lambda.amazonaws.com":
		if !strings.HasPrefix(e.EventName, "CreateFunction") {
			return "", ""
		}
		fn := arnName(strings.TrimSpace(e.RequestFacts[agentruntime.FactFunction]))
		for i := range env.managed {
			r := &env.managed[i]
			if r.Kind != awsdiscovery.ManagedRegionPlanFunction || fn == "" || arnName(r.PhysicalARN) != fn || r.Region != e.Region {
				continue
			}
			if w := common(r); w != "" {
				note(w)
				continue
			}
			if !env.passesOnly(e, awsdiscovery.ManagedRegionPlanRole) {
				note("passed_role_not_the_recorded_plan_role")
				continue
			}
			return detect.D3, "approved_provisioning:region_plan_function:" + e.EventName
		}
		if why != "" {
			return "", "not_proven:" + why
		}
		return "", ""
	case "cloudtrail.amazonaws.com":
		trail := strings.TrimSpace(e.RequestFacts[agentruntime.FactTrailName])
		rows := env.trailRows(trail, e.Region)
		if len(rows) == 0 {
			return "", ""
		}
		if e.EventName != "PutEventSelectors" && e.EventName != "PutAdvancedEventSelectors" {
			return "", "not_proven:operation_not_expected"
		}
		switch e.RequestFacts[agentruntime.FactLoggingEffect] {
		case agentruntime.LoggingEffectKeepsManagement, agentruntime.LoggingEffectStrengthens:
		default:
			return "", "not_proven:selectors_weaken_logging"
		}
		for _, r := range rows {
			if w := common(r); w != "" {
				note(w)
				continue
			}
			return detect.D4, "approved_provisioning:trail:" + e.EventName
		}
		return "", "not_proven:" + why
	case "secretsmanager.amazonaws.com":
		if e.EventName != "GetSecretValue" && e.EventName != "BatchGetSecretValue" {
			return "", ""
		}
		if !env.connectionSecretRead(e) {
			if strings.EqualFold(strings.TrimSpace(e.InvokedBy), eventBridgeAPIDestinationsService) {
				return "", "not_proven:not_the_recorded_connection_secret"
			}
			return "", ""
		}
		// connectionSecretRead has no upper bound: the connection must still
		// have been AuthSec's at the event's time.
		for i := range env.managed {
			r := &env.managed[i]
			if r.Kind == awsdiscovery.ManagedEventConnection && r.Region == e.Region && !env.activeAt(r, e.EventTime) {
				return "", "not_proven:registration_not_active_at_event_time"
			}
			if r.Kind == awsdiscovery.ManagedEventConnection && r.Region == e.Region {
				if state, _ := awsdiscovery.ManagedTemplateState(r.TemplateVersion, r.LogicalID); state != awsdiscovery.TemplateVerified {
					return "", "not_proven:template_version_" + state
				}
			}
		}
		return detect.D1, "approved_provisioning:event_connection_secret_read"
	}
	return "", ""
}

// trailRows are the recorded trails trail (a name or an ARN) names in region.
func (env *agentDetectEnv) trailRows(trail, region string) []*awsManagedResource {
	if trail == "" {
		return nil
	}
	var out []*awsManagedResource
	for i := range env.managed {
		r := &env.managed[i]
		if r.Kind != awsdiscovery.ManagedTrail {
			continue
		}
		if strings.EqualFold(trail, r.PhysicalARN) || (!strings.HasPrefix(trail, "arn:") && arnName(r.PhysicalARN) == trail && r.Region == region) {
			out = append(out, r)
		}
	}
	return out
}

// stackRows are the recorded rows of the stack name (a name or a stack ARN)
// names in region.
func (env *agentDetectEnv) stackRows(name, region string) []*awsManagedResource {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil
	}
	var out []*awsManagedResource
	for i := range env.managed {
		r := &env.managed[i]
		if r.AccountID != env.connectorAccount {
			continue
		}
		if (strings.HasPrefix(name, "arn:") && r.StackID == name) ||
			(!strings.HasPrefix(name, "arn:") && stackNameOfID(r.StackID) == name && r.Region == region) {
			out = append(out, r)
		}
	}
	return out
}

// monitoringRows are the recorded monitoring resources e changes, and
// whether e is a monitoring change at all.
func (env *agentDetectEnv) monitoringRows(e agentruntime.Event) []*awsManagedResource {
	byKind := func(name string, kinds ...string) []*awsManagedResource {
		if name == "" {
			return nil
		}
		var out []*awsManagedResource
		for i := range env.managed {
			r := &env.managed[i]
			for _, k := range kinds {
				if r.Kind == k && r.Region == e.Region && (arnName(r.PhysicalARN) == name || r.PhysicalARN == name ||
					connectionName(r.PhysicalARN) == name || strings.HasSuffix(r.PhysicalARN, "/"+name)) {
					out = append(out, r)
				}
			}
		}
		return out
	}
	switch e.EventSource {
	case "cloudtrail.amazonaws.com":
		if _, ok := detect.WeakensLogging(e); !ok {
			return nil
		}
		return env.trailRows(strings.TrimSpace(e.RequestFacts[agentruntime.FactTrailName]), e.Region)
	case "events.amazonaws.com":
		switch e.EventName {
		case "DeleteRule", "DisableRule", "RemoveTargets":
			return byKind(e.Shadow.ResourceName, awsdiscovery.ManagedEventRule, awsdiscovery.ManagedGuardDutyRule)
		case "DeleteConnection", "DeauthorizeConnection":
			return byKind(e.Shadow.ResourceName, awsdiscovery.ManagedEventConnection)
		case "DeleteApiDestination":
			return byKind(e.Shadow.ResourceName, awsdiscovery.ManagedAPIDestination)
		}
	case "guardduty.amazonaws.com":
		if e.EventName == "DeleteDetector" {
			return byKind(e.Shadow.ResourceName, awsdiscovery.ManagedGuardDutyDetector)
		}
	case "iam.amazonaws.com":
		if e.EventName == "DeleteRole" || e.EventName == "DeleteRolePolicy" {
			var out []*awsManagedResource
			for _, r := range env.rolesNamed(e.RequestFacts[agentruntime.FactRoleName]) {
				if r.Kind == awsdiscovery.ManagedEventInvokeRole {
					out = append(out, r)
				}
			}
			return out
		}
	case "cloudformation.amazonaws.com":
		switch e.EventName {
		case "DeleteStackSet", "DeleteStackInstances":
			var out []*awsManagedResource
			for i := range env.managed {
				r := &env.managed[i]
				if r.Kind == awsdiscovery.ManagedStackSet && e.Shadow.StackName != "" && stackSetNameOf(r.PhysicalARN) == e.Shadow.StackName {
					out = append(out, r)
				}
			}
			return out
		}
	}
	return nil
}

// trackingIntegrity is TrackingIntegrity (see the file comment).
func trackingIntegrity(env *agentDetectEnv, e agentruntime.Event) (string, string) {
	if env == nil || env.connectorAccount == "" || e.AccountID != env.connectorAccount || e.ErrorCode != "" ||
		e.AuthorizationDenied || !e.IsAPICall() {
		return "", ""
	}
	at := e.EventTime
	// A proven expected operation (selectors kept by the stack's own
	// update) is not a loss.
	if p, _ := env.approvedProvisioning(e); p != "" {
		return "", ""
	}
	// The stack itself.
	if e.EventSource == "cloudformation.amazonaws.com" && e.EventName == "DeleteStack" {
		if len(env.stackRows(e.Shadow.StackName, e.Region)) == 0 {
			return "", ""
		}
		if ok, why := env.disconnectedBy(at); ok {
			return TrackingPlannedTeardown, why
		}
		return TrackingUnexpectedLoss, "authsec_stack_deleted_while_connected"
	}
	rows := env.monitoringRows(e)
	if len(rows) == 0 {
		// A trail AuthSec's monitoring reuses (the customer's), or one named
		// for this connector that no provenance records.
		if e.EventSource == "cloudtrail.amazonaws.com" {
			if _, ok := detect.WeakensLogging(e); ok && !env.removedBy(at) {
				trail := strings.TrimSpace(e.RequestFacts[agentruntime.FactTrailName])
				for _, t := range env.reusedTrails {
					if trail != "" && (strings.EqualFold(trail, t) || (!strings.HasPrefix(trail, "arn:") && arnName(t) == trail)) {
						return TrackingUnexpectedLoss, "reused_trail_weakened"
					}
				}
				if env.connectorID != uuid.Nil && arnName(trail) == "AuthSecAgentRuntime-"+env.connectorID.String() {
					return TrackingUnexpectedLoss, "unrecorded_trail_named_for_this_connector"
				}
			}
		}
		return "", ""
	}
	if ok, why := env.disconnectedBy(at); ok {
		return TrackingPlannedTeardown, why
	}
	if !byCloudFormation(e) {
		return TrackingUnexpectedLoss, "direct_change_to_authsec_monitoring"
	}
	// Round 2 Q9: a stack deletion while the integration is expected to stay
	// connected is an unexpected loss, even by the account owner, and so is
	// every resource CloudFormation deletes with it. Only AuthSec's own
	// disconnection (above) makes it a planned teardown.
	for _, r := range rows {
		for _, del := range env.deletionsOf(r) {
			if !at.Before(del.Add(-teardownBefore)) && !at.After(del.Add(teardownAfter)) {
				return TrackingUnexpectedLoss, "part_of_stack_deletion_while_connected"
			}
		}
	}
	return TrackingUnexpectedLoss, "cloudformation_change_without_recorded_stack_deletion"
}

// deletionsOf are the recorded deletions that take r with them: its own
// stack's, and for a StackSet member stack the launcher's (its StackSet).
func (env *agentDetectEnv) deletionsOf(r *awsManagedResource) []time.Time {
	var out []time.Time
	if r.StackDeletedAt != nil {
		out = append(out, *r.StackDeletedAt)
	}
	if strings.HasPrefix(stackNameOfID(r.StackID), "StackSet-") {
		for i := range env.managed {
			o := &env.managed[i]
			if o.Kind == awsdiscovery.ManagedStackSet && o.AccountID == r.AccountID && o.StackDeletedAt != nil {
				out = append(out, *o.StackDeletedAt)
			}
		}
	}
	return out
}

// markStacksDeleted records stack_deleted_at for every successful DeleteStack
// of the batch that names a recorded stack of this connected connector, in
// the database and in env (before the batch is judged). A failure is logged
// with [tracking] and changes nothing else: no live decision reads it.
func (env *agentDetectEnv) markStacksDeleted(ctx context.Context, db *gorm.DB, ws, connectorID uuid.UUID, events []agentruntime.Event) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[tracking] stack deletion ws=%s connector=%s: panic: %v", ws, connectorID, r)
		}
	}()
	if env == nil || db == nil || connectorID == uuid.Nil || len(env.managed) == 0 || env.connectorRemoved {
		return
	}
	deleted := map[string]time.Time{} // stack id -> latest DeleteStack time
	for _, e := range events {
		if e.EventSource != "cloudformation.amazonaws.com" || e.EventName != "DeleteStack" || e.ErrorCode != "" ||
			e.AuthorizationDenied || e.AccountID != env.connectorAccount || e.EventTime.IsZero() {
			continue
		}
		for _, r := range env.stackRows(e.Shadow.StackName, e.Region) {
			if t, ok := deleted[r.StackID]; !ok || e.EventTime.After(t) {
				deleted[r.StackID] = e.EventTime.UTC()
			}
		}
	}
	if len(deleted) == 0 {
		return
	}
	err := tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
		if has, err := managedStackDeletedColumn(tx); err != nil || !has {
			return err
		}
		for stackID, t := range deleted {
			if err := tx.Exec(`UPDATE aws_managed_resource SET stack_deleted_at = GREATEST(COALESCE(stack_deleted_at, ?), ?)
			                    WHERE workspace_id = ? AND connector_id = ? AND stack_id = ?`, t, t, ws, connectorID, stackID).Error; err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		log.Printf("[tracking] stack deletion ws=%s connector=%s: %v", ws, connectorID, err)
		return
	}
	for i := range env.managed {
		r := &env.managed[i]
		if t, ok := deleted[r.StackID]; ok && (r.StackDeletedAt == nil || t.After(*r.StackDeletedAt)) {
			tt := t
			r.StackDeletedAt = &tt
		}
	}
}
