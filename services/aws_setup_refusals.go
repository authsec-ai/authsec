package services

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/awsactions"
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/igagov"
	"github.com/authsec-ai/authsec/internal/tenancy"
)

/* aws_setup_refusals.go: what AWS refused AuthSec's own setup role while
   CloudFormation last created or updated its stack, compared with what the
   role's policy allows. It is integration health, not an incident: the role
   and the stack are the recorded ones (setupRole), and the fix is AuthSec's
   template. AuthSec grants nothing here and offers nothing that would.

   The same comparison for one incident's own calls, which can be hours away
   from the stack's last window, is GET /agent-runtime/cases/:id/setup-comparison
   (agent_case_setup_comparison.go). Both judge an operation with
   setupComparisonOf, so neither says more than was compared. */

// How an operation compares with the setup role's policy.
const (
	SetupPermissionPresent    = "present"
	SetupPermissionMissing    = "missing"
	SetupPermissionUnverified = "unverified"
)

// Why an operation is unverified.
const (
	// SetupReasonPermissionUnknown: the IAM action this call needs isn't known.
	SetupReasonPermissionUnknown = "permission_unknown"
	// SetupReasonServiceAmbiguous: CloudTrail names one source for several IAM
	// services, and more than one of them has this operation.
	SetupReasonServiceAmbiguous = "service_ambiguous"
	// SetupReasonPolicyUnknown: no template policy is recorded for the role.
	SetupReasonPolicyUnknown = "policy_unknown"
	// SetupReasonVersionUnknown: the stack's template version isn't one whose
	// policy AuthSec can state, so there is nothing certain to compare with.
	SetupReasonVersionUnknown = "template_version_unknown"
	// SetupReasonScopeNotCompared: the policy names the action, for certain
	// resources or under a condition, and the call isn't compared with those.
	// The policy itself may be what refused it.
	SetupReasonScopeNotCompared = "scope_not_compared"
)

// SetupRefusedOperation is one operation AWS refused the setup role.
type SetupRefusedOperation struct {
	EventSource string `json:"event_source"` // the service CloudTrail names: a call's name alone isn't unique across services
	Operation   string `json:"operation"`    // the call's name in CloudTrail
	Permission  string `json:"permission"`   // the IAM action it needs ("" when not known)
	Calls       int    `json:"calls"`
	// InPolicy: the role's policy, in the stack's template version, names the
	// action, whatever limits it. Neither value is a cause: Comparison tells a
	// permission the policy gives on every resource, one it lacks, and one
	// that wasn't compared.
	InPolicy   bool   `json:"in_policy"`
	Comparison string `json:"comparison"` // present | missing | unverified
	Reason     string `json:"reason"`     // why it is unverified, else ""
}

// SetupComparisonTotals counts distinct operations, never calls.
type SetupComparisonTotals struct {
	Operations int `json:"operations"`
	Evaluated  int `json:"evaluated"`
	Present    int `json:"present"`
	Missing    int `json:"missing"`
	Unverified int `json:"unverified"`
}

func setupTotalsOf(ops []SetupRefusedOperation) SetupComparisonTotals {
	t := SetupComparisonTotals{Operations: len(ops)}
	for _, o := range ops {
		switch o.Comparison {
		case SetupPermissionPresent:
			t.Present++
		case SetupPermissionMissing:
			t.Missing++
		default:
			t.Unverified++
		}
	}
	t.Evaluated = t.Present + t.Missing
	return t
}

// applicationAutoScalingOnly are the operations only Application Auto Scaling
// has; sharedAutoScaling are the ones EC2 Auto Scaling has too. CloudTrail
// records both services as autoscaling.amazonaws.com, and IAM authorises them
// under different prefixes.
var (
	applicationAutoScalingOnly = map[string]bool{"RegisterScalableTarget": true, "DeregisterScalableTarget": true,
		"DescribeScalableTargets": true, "DescribeScalingPolicies": true, "DeleteScalingPolicy": true, "PutScheduledAction": true}
	sharedAutoScaling = map[string]bool{"PutScalingPolicy": true, "DescribeScalingActivities": true, "DescribeScheduledActions": true,
		"DeleteScheduledAction": true, "GetPredictiveScalingForecast": true}
)

// setupPermissionOf is the IAM action a refused call needs, or why it isn't known.
func setupPermissionOf(source, name string) (action, reason string) {
	if strings.EqualFold(source, "autoscaling.amazonaws.com") {
		switch {
		case sharedAutoScaling[name]:
			return "", SetupReasonServiceAmbiguous
		case applicationAutoScalingOnly[name]:
			return "application-autoscaling:" + name, ""
		}
	}
	action, ok := igagov.ActionForEventR1B(source, name)
	if !ok {
		return "", SetupReasonPermissionUnknown
	}
	return action, ""
}

// setupComparisonOf compares one refused call with the policy the stack's own
// template version gives r. A permission is present only where no resource or
// condition narrows it, and missing only when the action is one AWS lists: a
// CloudTrail name that is no IAM action would otherwise read as a gap in the
// policy.
func (r *awsManagedResource) setupComparisonOf(source, name string) SetupRefusedOperation {
	o := SetupRefusedOperation{EventSource: source, Operation: name, Comparison: SetupPermissionUnverified}
	o.Permission, o.Reason = setupPermissionOf(source, name)
	if o.Permission == "" {
		return o
	}
	if len(r.expected().PolicyActions) == 0 {
		o.Reason = SetupReasonPolicyUnknown
		return o
	}
	grants, err := awsdiscovery.ManagedRoleGrantsAt(r.TemplateVersion, r.LogicalID)
	if err != nil {
		o.Reason = SetupReasonVersionUnknown
		return o
	}
	everywhere := false
	for _, g := range grants {
		if slices.ContainsFunc(g.Actions, func(p string) bool { return awsactions.Matches(p, o.Permission) }) {
			o.InPolicy, everywhere = true, everywhere || !g.Narrowed
		}
	}
	switch {
	case everywhere:
		o.Comparison = SetupPermissionPresent
	case o.InPolicy:
		o.Reason = SetupReasonScopeNotCompared
	case awsactions.Classify(o.Permission).Matched > 0 || applicationAutoScalingOnly[name]:
		o.Comparison = SetupPermissionMissing
	default:
		o.Permission, o.Reason = "", SetupReasonPermissionUnknown
	}
	return o
}

// addSetupRefusal counts one refused call under its operation and service.
func addSetupRefusal(ops []SetupRefusedOperation, r *awsManagedResource, source, name string) []SetupRefusedOperation {
	i := slices.IndexFunc(ops, func(o SetupRefusedOperation) bool { return o.EventSource == source && o.Operation == name })
	if i < 0 {
		i, ops = len(ops), append(ops, r.setupComparisonOf(source, name))
	}
	ops[i].Calls++
	return ops
}

// sortSetupRefusals puts the operations refused most first.
func sortSetupRefusals(ops []SetupRefusedOperation) {
	slices.SortStableFunc(ops, func(a, b SetupRefusedOperation) int {
		if a.Calls != b.Calls {
			return b.Calls - a.Calls
		}
		return strings.Compare(a.Operation+a.EventSource, b.Operation+b.EventSource)
	})
}

// SetupPolicyPlace is where the setup role's permissions are written.
type SetupPolicyPlace struct {
	Template        string  `json:"template"`
	TemplateVersion *string `json:"template_version"`
	Role            string  `json:"role"`
	Policy          string  `json:"policy"`
	StackName       *string `json:"stack_name"`
	ConsoleURL      *string `json:"console_url"`
}

// SetupRefusals is the health answer's setup_refusals: absent when AWS
// refused the setup role nothing AuthSec holds a record of.
type SetupRefusals struct {
	RoleARN    string                  `json:"role_arn"`
	Calls      int                     `json:"calls"`
	FirstAt    time.Time               `json:"first_at"`
	LastAt     time.Time               `json:"last_at"`
	Operations []SetupRefusedOperation `json:"operations"`
	Totals     SetupComparisonTotals   `json:"totals"`
	DefinedIn  SetupPolicyPlace        `json:"defined_in"`
}

// setupPolicyPlaceOf is where r's permissions are written.
func setupPolicyPlaceOf(r *awsManagedResource) SetupPolicyPlace {
	name, region := stackNameRegion(r.StackID)
	p := SetupPolicyPlace{Template: awsdiscovery.AgentEventStreamStackSetTemplateFile, TemplateVersion: healthStr(r.TemplateVersion),
		Role: r.LogicalID, Policy: r.expected().PolicyName, StackName: healthStr(name)}
	if name != "" {
		p.ConsoleURL = healthStr(awsConsoleStack(partitionOfARN(r.StackID), region, r.StackID))
	}
	return p
}

// setupRefusals reads them for one connector, from the evidence of the
// stack's last create or update window.
func setupRefusals(ctx context.Context, db *gorm.DB, ws, connectorID uuid.UUID) (*SetupRefusals, error) {
	// TENANT-EXEMPT: the evidence schema check reads the Postgres catalog only.
	if ok, _ := AgentEvidenceStatus(db); !ok {
		return nil, nil
	}
	var out *SetupRefusals
	err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		envs, err := loadOwnProvenance(tx, ws, []uuid.UUID{connectorID})
		if err != nil {
			return err
		}
		env := envs[connectorID]
		if env == nil {
			return nil
		}
		for i := range env.managed {
			r := &env.managed[i]
			if r.Kind != awsdiscovery.ManagedStackSetExecRole || r.AccountID != env.connectorAccount {
				continue
			}
			from, to := r.lastWindow()
			var bodies []json.RawMessage
			if err := tx.Raw(`SELECT body - 'provenance' FROM agent_evidence_event
			                   WHERE workspace_id = ? AND connector_id = ? AND provider = 'aws' AND session_issuer = ?
			                     AND event_time BETWEEN ? AND ? AND outcome = 'denied' ORDER BY event_time, id`,
				ws, connectorID, r.PhysicalARN, from, to).Scan(&bodies).Error; err != nil {
				return err
			}
			if got := env.setupRefusalsOf(r, bodies); got != nil && (out == nil || got.LastAt.After(out.LastAt)) {
				out = got
			}
		}
		return nil
	})
	return out, err
}

// setupRefusalsOf totals the stored refusals of setup role r (nil: none).
func (env *agentDetectEnv) setupRefusalsOf(r *awsManagedResource, bodies []json.RawMessage) *SetupRefusals {
	out := &SetupRefusals{RoleARN: r.PhysicalARN, Operations: []SetupRefusedOperation{}}
	for _, b := range bodies {
		e, ok := agentEventFromRecord(b)
		if !ok || !e.AuthorizationDenied || env.setupRole(e) != r {
			continue
		}
		if out.Calls == 0 {
			out.FirstAt = e.EventTime.UTC()
		}
		out.Calls, out.LastAt = out.Calls+1, e.EventTime.UTC()
		out.Operations = addSetupRefusal(out.Operations, r, e.EventSource, e.EventName)
	}
	if out.Calls == 0 {
		return nil
	}
	sortSetupRefusals(out.Operations)
	out.Totals, out.DefinedIn = setupTotalsOf(out.Operations), setupPolicyPlaceOf(r)
	return out
}
