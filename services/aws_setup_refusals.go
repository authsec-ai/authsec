package services

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/igagov"
	"github.com/authsec-ai/authsec/internal/tenancy"
)

/* aws_setup_refusals.go: what AWS refused AuthSec's own setup role while
   CloudFormation last created or updated its stack, compared with what the
   role's policy allows. It is integration health, not an incident: the role
   and the stack are the recorded ones (setupRole), and the fix is AuthSec's
   template. AuthSec grants nothing here and offers nothing that would. */

// SetupRefusedOperation is one operation AWS refused the setup role.
type SetupRefusedOperation struct {
	Operation  string `json:"operation"`  // the call's name in CloudTrail
	Permission string `json:"permission"` // the IAM action it needs ("" when not known)
	Calls      int    `json:"calls"`
	// InPolicy: the role's policy, as AuthSec's template writes it, allows
	// the action, so something else refused it. False: the policy lacks it.
	InPolicy bool `json:"in_policy"`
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
	DefinedIn  SetupPolicyPlace        `json:"defined_in"`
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
		action, _ := igagov.ActionForEvent(e.EventSource, e.EventName)
		i := slices.IndexFunc(out.Operations, func(o SetupRefusedOperation) bool { return o.Operation == e.EventName && o.Permission == action })
		if i < 0 {
			i = len(out.Operations)
			out.Operations = append(out.Operations, SetupRefusedOperation{Operation: e.EventName, Permission: action,
				InPolicy: action != "" && r.allows(action)})
		}
		out.Operations[i].Calls++
	}
	if out.Calls == 0 {
		return nil
	}
	slices.SortStableFunc(out.Operations, func(a, b SetupRefusedOperation) int {
		if a.Calls != b.Calls {
			return b.Calls - a.Calls
		}
		return strings.Compare(a.Operation, b.Operation)
	})
	name, region := stackNameRegion(r.StackID)
	out.DefinedIn = SetupPolicyPlace{Template: awsdiscovery.AgentEventStreamStackSetTemplateFile, TemplateVersion: healthStr(r.TemplateVersion),
		Role: r.LogicalID, Policy: r.expected().PolicyName, StackName: healthStr(name)}
	if name != "" {
		out.DefinedIn.ConsoleURL = healthStr(awsConsoleStack(partitionOfARN(r.StackID), region, r.StackID))
	}
	return out
}
