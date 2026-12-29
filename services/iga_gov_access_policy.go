package services

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/awsenforce"
	"github.com/authsec-ai/authsec/internal/igagov"
	"github.com/authsec-ai/authsec/internal/igagraph"
	"github.com/authsec-ai/authsec/internal/k8sgraph"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
	repositories "github.com/authsec-ai/authsec/repository"
)

// Access policies (decision, Aditya, 2026-10-13; brief "access policies, and
// no ownership"): the workspace admin picks an S3 bucket and roles from
// Discovery, chooses Block or Allow and a time window, and presses Apply.
// There is no approver step and no ownership.
//
//	iga_gov_policy (family time_bound)  name, purpose = reason, lifecycle
//	  └ iga_gov_access_policy_version    immutable intent; one 'applied'
//	      └ iga_gov_temp_grant rows       one per role: an AuthSec-owned
//	                                      /authsec/AuthSecAccess-<RoleId>-
//	                                      <policy 8hex>-v<no> attached to it
//
// A deployment row starts approved (decided_by = the admin) and runs on the
// existing temp_grant job (r2AccessKind): create, attach, read back, verify
// every 10 minutes, re-apply when detached or deleted outside AuthSec,
// detach and delete at the end. Its aws:CurrentTime conditions make the
// policy inert outside the window even if AuthSec is down; a start time is
// therefore deployed at once, inert until it begins.
//
// Edit makes a new version whose rows deploy alongside the old ones; the old
// rows end (superseded) only once every new row is verified, so a block
// never has a gap. Pause removes the policy from AWS; Resume deploys the
// current version again; End removes it for good (lifecycle archived).

// Access-policy events.
const (
	GovEventAccessCreated   = "access_policy.created"
	GovEventAccessApplied   = "access_policy.applied"
	GovEventAccessConfirmed = "access_policy.confirmed"
	GovEventAccessEdited    = "access_policy.edited"
	GovEventAccessPaused    = "access_policy.paused"
	GovEventAccessResumed   = "access_policy.resumed"
	GovEventAccessEnded     = "access_policy.ended"
	GovEventAccessExpired   = "access_policy.expired"
	GovEventAccessRemoved   = "access_policy.removed"
	GovEventAccessDrifted   = "access_policy.drifted"
	GovEventAccessReapplied = "access_policy.reapplied"
	GovEventAccessFailed    = "access_policy.failed"
	GovEventAccessUnknown   = "access_policy.outcome_unknown"
)

// Access-policy error codes.
const (
	GovCodeAccessInvalid        = "access_policy_invalid"
	GovCodeRoleNotInAccount     = "role_not_in_account"
	GovCodeRolePolicyQuota      = "role_policy_quota"
	GovCodeResourceNotFound     = "resource_not_found"
	GovCodeResourceNotSupported = "resource_not_supported"
	GovCodeResourceOtherAccount = "resource_other_account"
	GovCodeResourceNotCurrent   = "resource_not_current"
	GovCodeBindingMissing       = "binding_missing"
	GovCodePolicyEnded          = "policy_ended"
	GovCodeNameTaken            = "name_taken"
	GovCodeAccessUnavailable    = "access_policies_unavailable"
	GovCodePolicyBusy           = "policy_busy"
	GovCodePolicyNotActive      = "policy_not_active"
	GovCodePolicyNotEnded       = "policy_not_ended"
	GovCodePolicyRemoving       = "policy_removing"
)

// Access-policy statuses (the UI's).
const (
	AccessStatusApplying  = "applying"
	AccessStatusFailed    = "failed"
	AccessStatusDrift     = "drift"
	AccessStatusScheduled = "scheduled"
	AccessStatusActive    = "active"
	AccessStatusPaused    = "paused"
	AccessStatusEnded     = "ended"
	// AccessStatusEnding: ended (End, or the end time passed) while AuthSec
	// is still taking it out of the cloud -- on Azure, putting back the role
	// assignments a block removed. "ended" only once every deployment has
	// finished.
	AccessStatusEnding = "ending"
)

const (
	accessEndPaused     = "paused"
	accessEndEnded      = "ended"
	accessEndSuperseded = "superseded"
	// Managed policies attached to a role: IAM's default quota, and the most
	// an account can raise it to. Between the two AuthSec cannot read the
	// account's own quota, so it warns; at the most, it refuses.
	accessAttachedQuota    = 10
	accessAttachedQuotaMax = 20
	accessMaxList          = 1000
)

/* ---------------------------------------------------------------------------- */
/*                                   Gate                                       */
/* ---------------------------------------------------------------------------- */

// accessSchema caches the 137 verification (re-tried at most every minute).
var accessSchema struct {
	sync.Mutex
	ok     bool
	reason string
	at     time.Time
}

// VerifyAccessPolicySchema checks the 137 objects access policies need.
func VerifyAccessPolicySchema(db *gorm.DB) error {
	var missing []string
	ok, err := repositories.HasRelation(db, "iga_gov_access_policy_version")
	if err != nil {
		return fmt.Errorf("access-policy schema verification could not run: %w", err)
	}
	if !ok {
		missing = append(missing, "iga_gov_access_policy_version")
	}
	// 138: deleting an ended policy hides it with this column. Without it the
	// policy queries would fail, so the feature reports itself unavailable
	// until the migration has run.
	hasDeleted, err := repositories.HasColumn(db, "iga_gov_policy", "deleted_at")
	if err != nil {
		return fmt.Errorf("access-policy schema verification could not run: %w", err)
	}
	if !hasDeleted {
		missing = append(missing, "iga_gov_policy.deleted_at")
	}
	want := []string{"iga_gov_temp_grant.iga_gov_tg_access_chk", "iga_gov_temp_grant.iga_gov_tg_effect_chk",
		"iga_gov_temp_grant.iga_gov_tg_version_fk"}
	have, err := repositories.ValidatedConstraints(db, want)
	if err != nil {
		return fmt.Errorf("access-policy schema verification could not run: %w", err)
	}
	missing = append(missing, absentNames(want, have, "constraint ")...)
	if len(missing) > 0 {
		return fmt.Errorf("access policies need migrations 137 and 138; missing: %s", strings.Join(missing, ", "))
	}
	return nil
}

// AccessPoliciesStatus is policy.access_policies of /capabilities: the R2
// gate and the 137 schema.
func AccessPoliciesStatus(db *gorm.DB) (bool, string) {
	if !PolicyR2On() {
		_, reason := PolicyR2GateState().Status()
		if reason == "" {
			reason = "R2 is not available"
		}
		return false, reason
	}
	accessSchema.Lock()
	defer accessSchema.Unlock()
	if !accessSchema.ok && time.Since(accessSchema.at) > time.Minute {
		accessSchema.at = time.Now()
		if err := VerifyAccessPolicySchema(db); err != nil {
			accessSchema.reason = err.Error()
		} else {
			accessSchema.ok, accessSchema.reason = true, ""
		}
	}
	return accessSchema.ok, accessSchema.reason
}

func (s *GovAccess) require() error {
	// TENANT-EXEMPT: the 137 schema check reads the Postgres catalog only.
	if ok, reason := AccessPoliciesStatus(s.db); !ok {
		return govErr(http.StatusServiceUnavailable, GovCodeAccessUnavailable, "Access policies are not available on this server.",
			map[string]any{"reason": reason})
	}
	return nil
}

/* ---------------------------------------------------------------------------- */
/*                                 Service                                      */
/* ---------------------------------------------------------------------------- */

// GovAccess is the access-policy service. Every statement runs in a
// transaction under row-level security for the token's workspace
// (tenancy.InWorkspace / InWorkspaceRead) or the job's (run.InTx).
type GovAccess struct {
	db  *gorm.DB
	r2  *GovR2
	now func() time.Time
	// attached counts the managed policies attached to a role (the quota
	// check); nil reads through the discovery role.
	attached func(ctx context.Context, ws, connector uuid.UUID, roleARN string) (int, error)
}

// NewGovAccess builds the service.
func NewGovAccess(db *gorm.DB) *GovAccess {
	return &GovAccess{db: db, r2: NewGovR2(db), now: time.Now}
}

// WithAttachedCounter replaces the quota read (tests).
func (s *GovAccess) WithAttachedCounter(f func(ctx context.Context, ws, connector uuid.UUID, roleARN string) (int, error)) *GovAccess {
	s.attached = f
	return s
}

// AccessPolicyRequest is POST / and POST /:id/versions.
type AccessPolicyRequest struct {
	igagov.AccessIntent
	Name          string `json:"name"`
	Reason        string `json:"reason"`
	BaseVersionNo int    `json:"base_version_no,omitempty"`
}

// AccessReasonRequest is pause / resume / end.
type AccessReasonRequest struct {
	Reason string `json:"reason"`
}

// Views.
type (
	AccessUserRef struct {
		ID   uuid.UUID `json:"id"`
		Name string    `json:"name"`
	}
	AccessWorkloadRef struct {
		ID   uuid.UUID `json:"id"`
		Name string    `json:"name"`
		Kind string    `json:"kind"`
	}
	// AccessResourceView: provider is aws or azure; resource_type is the
	// access type (s3_bucket, dynamodb_table, ... from igagov.AccessTypes, or
	// azure_resource), kind the Discovery row's kind. On Azure, arn is the ARM
	// resource id and account_id the subscription id; bucket and prefix are
	// S3's only. region is set when the ARN names one.
	AccessResourceView struct {
		ResourceID   string `json:"resource_id"`
		ARN          string `json:"arn"`
		Bucket       string `json:"bucket"`
		Prefix       string `json:"prefix"`
		AccountID    string `json:"account_id"`
		Provider     string `json:"provider"`
		Name         string `json:"name"`
		Kind         string `json:"kind"`
		ResourceType string `json:"resource_type"`
		Region       string `json:"region,omitempty"`
	}
	// AccessRoleView: kind is the Discovery identity kind (iam_role,
	// entra_service_principal, entra_managed_identity, ...). On Azure, arn is
	// empty and account_id the subscription id.
	AccessRoleView struct {
		IdentityAccountID uuid.UUID           `json:"identity_account_id"`
		Name              string              `json:"name"`
		ARN               string              `json:"arn"`
		AccountID         string              `json:"account_id"`
		Kind              string              `json:"kind"`
		UsedBy            []AccessWorkloadRef `json:"used_by"`
	}
	AccessDeploymentView struct {
		IdentityAccountID uuid.UUID `json:"identity_account_id"`
		RoleName          string    `json:"role_name"`
		VersionNo         int       `json:"version_no"`
		State             string    `json:"state"`
		AWSPolicyARN      string    `json:"aws_policy_arn"`
		// TargetRef is what the deployment changes: the AWS policy ARN, or
		// the ARM scope of the Azure resource.
		TargetRef      string     `json:"target_ref"`
		DocumentHash   string     `json:"document_hash"`
		DeployedAt     *time.Time `json:"deployed_at"`
		VerifiedAt     *time.Time `json:"verified_at"`
		LastReadbackAt *time.Time `json:"last_readback_at"`
		Drift          string     `json:"drift"`
		// Error is what went wrong; StateReason is why a row that is still
		// moving waits or is retried; Left is what a finished row's removal
		// left behind, "" for nothing (accessRowReasons, accessRowLeft).
		Error       string `json:"error"`
		StateReason string `json:"state_reason,omitempty"`
		Left        string `json:"left"`
		EndReason   string `json:"end_reason,omitempty"`
		// CreatedAt is shared by the rows deployed together.
		CreatedAt time.Time `json:"created_at"`
	}
	AccessDocumentView struct {
		IdentityAccountID uuid.UUID       `json:"identity_account_id"`
		RoleName          string          `json:"role_name,omitempty"`
		PolicyName        string          `json:"policy_name,omitempty"`
		Document          json.RawMessage `json:"document"`
	}
	AccessVersionView struct {
		VersionNo  int           `json:"version_no"`
		CreatedBy  AccessUserRef `json:"created_by"`
		CreatedAt  time.Time     `json:"created_at"`
		IntentHash string        `json:"intent_hash"`
		Status     string        `json:"status"`
	}
	// AccessPolicyView is the list item; the detail adds deployments,
	// documents and versions.
	AccessPolicyView struct {
		ID           uuid.UUID          `json:"id"`
		Name         string             `json:"name"`
		Reason       string             `json:"reason"`
		Effect       string             `json:"effect"`
		Access       []string           `json:"access"`
		StartsAt     *time.Time         `json:"starts_at"`
		EndsAt       *time.Time         `json:"ends_at"`
		Status       string             `json:"status"`
		StatusReason string             `json:"status_reason"`
		VersionNo    int                `json:"version_no"`
		Lifecycle    string             `json:"lifecycle"`
		CreatedBy    AccessUserRef      `json:"created_by"`
		CreatedAt    time.Time          `json:"created_at"`
		UpdatedAt    time.Time          `json:"updated_at"`
		EndedAt      *time.Time         `json:"ended_at"`
		EndReason    string             `json:"end_reason"`
		Resource     AccessResourceView `json:"resource"`
		Roles        []AccessRoleView   `json:"roles"`

		Deployments []AccessDeploymentView `json:"deployments,omitempty"`
		Documents   []AccessDocumentView   `json:"documents,omitempty"`
		Versions    []AccessVersionView    `json:"versions,omitempty"`
	}
	// AccessIssue is one preview warning or blocker.
	AccessIssue struct {
		Code    string `json:"code"`
		Message string `json:"message"`
		Field   string `json:"field,omitempty"`
		// Detail is the refusal's own detail besides the field, e.g. the role and
		// connector an agent may not change, so the console can say what to do.
		Detail map[string]any `json:"detail,omitempty"`
	}
	// AccessPreview is POST /preview: nothing is stored.
	AccessPreview struct {
		Sentence     string               `json:"sentence"`
		Documents    []AccessDocumentView `json:"documents"`
		AlsoAffected []AccessAlsoAffected `json:"also_affected"`
		Warnings     []AccessIssue        `json:"warnings"`
		Blockers     []AccessIssue        `json:"blockers"`
	}
	// AccessAlsoAffected is one identity the policy names and the workloads
	// that run as it. WorkloadsChecked says the graph was asked: an empty
	// list then means none is known, which is not proof that nothing uses it.
	AccessAlsoAffected struct {
		IdentityAccountID uuid.UUID           `json:"identity_account_id"`
		Workloads         []AccessWorkloadRef `json:"workloads"`
		WorkloadsChecked  bool                `json:"workloads_checked"`
	}
)

// accessPlan is a resolved intent.
type accessPlan struct {
	intent   igagov.AccessIntent
	hash     string
	target   igagov.AWSAccessTarget
	resource AccessResourceView
	roles    []*r2Role
	doc      []byte
	docHash  string
	actions  []string
	res      []string
	warnings []AccessIssue
	azure    *azurePlan // an Azure resource: role assignments, not an IAM policy
	k8s      *k8sPlan   // a Kubernetes role: binding subjects the agent removes
	// self is the policy being edited or resumed (nil on create): its own
	// rows are not a conflict with it.
	self *uuid.UUID
}

// nRoles is how many roles the plan changes.
func (p *accessPlan) nRoles() int {
	if p.azure != nil {
		return len(p.azure.principals)
	}
	if p.k8s != nil {
		return len(p.k8s.subjects)
	}
	return len(p.roles)
}

// accessTypeAzure is resource_type for an Azure resource.
const accessTypeAzure = "azure_resource"

// accessNotSupported refuses a Discovery row no access type reads.
func accessNotSupported(row models.IGAResource) error {
	msg := "Only S3 buckets, DynamoDB tables, Secrets Manager secrets, SSM parameters, Bedrock models and agents, and AgentCore runtimes are supported."
	switch {
	case strings.Contains(row.DisplayName, ":dynamodb:"):
		msg = "Pick one DynamoDB table; a pattern or a global-table ARN cannot be used."
	case strings.Contains(row.DisplayName, ":secretsmanager:"):
		msg = "Pick one secret: its full ARN, or <name>-??????. Other patterns and ARNs without the 6-character suffix cannot be used."
	case strings.Contains(row.DisplayName, ":ssm:"):
		msg = "Pick one SSM parameter by its full name; a pattern cannot be used."
	case strings.Contains(row.DisplayName, ":bedrock:") || strings.Contains(row.DisplayName, ":bedrock-agentcore:"):
		msg = "Pick one Bedrock model (or a cross-region inference profile of it), one agent or one AgentCore runtime; a pattern cannot be used."
	}
	return govUnprocessable(GovCodeResourceNotSupported, msg,
		map[string]any{"field": "resource.resource_id", "resource_kind": row.ResourceKind, "supported": igagov.AccessTypes()})
}

// accessWorkloadKinds are the discovered workloads an access policy can name
// by their workload id (step 6): Bedrock agents and AgentCore runtimes, which
// IAM policies seldom name one by one.
var accessWorkloadKinds = []string{models.WorkloadBedrockAgent, models.WorkloadBedrockAgentCoreRT}

// accessWorkloadRows reads the discovered workloads among ids as resource
// rows: the ARN is the workload's recognition key (igagraph.WorkloadKey).
func accessWorkloadRows(db *gorm.DB, ws uuid.UUID, ids []string) ([]models.IGAResource, error) {
	var valid []uuid.UUID
	for _, id := range ids {
		if u, err := uuid.Parse(id); err == nil {
			valid = append(valid, u)
		}
	}
	if len(valid) == 0 {
		return nil, nil
	}
	var wls []models.IGAWorkload
	if err := db.Where("workspace_id = ? AND id IN ? AND provider = ? AND runtime_kind IN ?", ws, valid, models.ProviderAWS, accessWorkloadKinds).
		Find(&wls).Error; err != nil {
		return nil, err
	}
	out := make([]models.IGAResource, 0, len(wls))
	for _, w := range wls {
		arn := strings.TrimPrefix(w.SourceKey, "aws"+igagraph.Sep)
		if !strings.HasPrefix(arn, "arn:") {
			continue
		}
		out = append(out, models.IGAResource{ID: w.ID, WorkspaceID: w.WorkspaceID, ResourceKind: w.RuntimeKind, DisplayName: arn,
			Provider: models.ProviderAWS, SourceKey: w.SourceKey})
	}
	return out, nil
}

// accessResourceOf is the view of an AWS target (bucket and prefix are S3's).
func accessResourceOf(id string, t igagov.AWSAccessTarget) AccessResourceView {
	v := AccessResourceView{ResourceID: id, ARN: t.ARN(), Name: t.Name(), AccountID: t.ARNAccount(), Region: t.ARNRegion(),
		ResourceType: t.Type(), Provider: models.ProviderAWS}
	if s, ok := t.(igagov.S3Target); ok {
		v.Bucket, v.Prefix = s.Bucket, s.Prefix
	}
	return v
}

func accessFieldErr(err error) error {
	var fe *igagov.AccessFieldError
	if errors.As(err, &fe) {
		return govUnprocessable(GovCodeAccessInvalid, fe.Message, map[string]any{"field": fe.Field})
	}
	return err
}

// plan resolves the intent in the token's workspace. strict: binding and
// quota refusals are errors (create, edit, resume); otherwise the caller
// turns them into preview blockers.
func (s *GovAccess) plan(ctx context.Context, ws uuid.UUID, in igagov.AccessIntent, now time.Time) (*accessPlan, error) {
	norm, err := igagov.NormalizeAccessIntent(in, now)
	if err != nil {
		return nil, accessFieldErr(err)
	}
	p := &accessPlan{intent: norm}
	if p.hash, err = igagov.AccessIntentHash(norm); err != nil {
		return nil, err
	}
	// The bucket: a Discovery resource of this workspace naming an S3
	// bucket, and the accounts whose scans name it (an S3 ARN names no
	// account).
	var rows []models.IGAResource
	var seenBy []uuid.UUID
	if err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(db *gorm.DB) error {
		if err := db.Where("workspace_id = ? AND id = ?", ws, norm.Resource.ResourceID).Limit(1).Find(&rows).Error; err != nil {
			return err
		}
		support := db.Table("iga_object_support").Where("workspace_id = ? AND state = ? AND connector_id IS NOT NULL", ws, "current")
		if len(rows) == 0 {
			// A discovered agent or agent runtime, named by its workload id.
			var err error
			if rows, err = accessWorkloadRows(db, ws, []string{norm.Resource.ResourceID}); err != nil {
				return err
			}
			support = support.Where("workload_id = ?", norm.Resource.ResourceID)
			if len(rows) == 0 {
				// A Kubernetes Role or ClusterRole, named by its graph id.
				if ok, _ := K8sAccessSchemaStatus(db); ok {
					if rows, err = accessK8sRoleRows(db, ws, []string{norm.Resource.ResourceID}); err != nil {
						return err
					}
				}
			}
		} else {
			support = support.Where("resource_id = ?", norm.Resource.ResourceID)
		}
		return support.Distinct().Pluck("connector_id", &seenBy).Error
	}); err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, govErr(http.StatusNotFound, GovCodeResourceNotFound, "No such resource in this workspace.",
			map[string]any{"field": "resource.resource_id"})
	}
	if rows[0].Provider == models.ProviderAzure {
		p.resource = AccessResourceView{ResourceID: norm.Resource.ResourceID, ARN: rows[0].DisplayName, ResourceType: accessTypeAzure}
		if err := s.planAzure(ctx, ws, p, rows[0]); err != nil {
			return nil, err
		}
		p.resource.ARN, p.resource.AccountID = p.azure.target.Scope, p.azure.target.SubscriptionID
		return p, nil
	}
	if rows[0].Provider == models.ProviderK8s {
		if err := s.planK8s(ctx, ws, p, rows[0]); err != nil {
			return nil, err
		}
		return p, nil
	}
	if rows[0].Provider != models.ProviderAWS {
		return nil, accessNotSupported(rows[0])
	}
	t, err := igagov.ParseAWSAccessTarget(rows[0].DisplayName, norm.Resource.Prefix)
	if errors.Is(err, igagov.ErrAccessNotSupported) {
		return nil, accessNotSupported(rows[0])
	}
	if err != nil {
		return nil, accessFieldErr(err)
	}
	p.target = t
	p.resource = accessResourceOf(norm.Resource.ResourceID, t)
	if k, _ := igagov.AccessKindOf(t.Type()); k.BlockOnly && norm.Effect == igagov.AccessEffectAllow {
		return nil, govUnprocessable(GovCodeAccessInvalid, "A "+t.Noun()+" can only be blocked in this release.",
			map[string]any{"field": "effect", "resource_type": t.Type()})
	}
	// An ARN that names its account (a table) is placed by it; one that
	// names none (a bucket) by the accounts whose scans saw it.
	if t.ARNAccount() != "" && len(seenBy) == 0 {
		return nil, govUnprocessable(GovCodeResourceNotCurrent, "AuthSec no longer sees this "+t.Noun()+" in a current scan.",
			map[string]any{"field": "resource.resource_id"})
	}
	var existence *AccessIssue
	if sec, ok := t.(igagov.SecretTarget); ok {
		if existence, err = s.secretListed(ctx, ws, seenBy, sec); err != nil {
			return nil, err
		}
	}
	if fn, ok := t.(igagov.LambdaTarget); ok && norm.Effect == igagov.AccessEffectBlock &&
		(slices.Contains(norm.Access, igagov.AccessRead) || slices.Contains(norm.Access, igagov.AccessAll)) {
		public, err := s.functionURLPublic(ctx, ws, seenBy, fn)
		if err != nil {
			return nil, err
		}
		if public {
			existence = &AccessIssue{Code: GovCodeFunctionURLPublic, Message: "This function has a function URL with auth type NONE: anyone with the URL can invoke it, and no IAM policy can stop that. Remove the URL or set its auth type to AWS_IAM."}
		}
	}

	seen := map[uuid.UUID]bool{}
	for _, c := range seenBy {
		seen[c] = true
	}
	for i, r := range norm.Roles {
		role, err := s.r2.resolveRole(ctx, ws, GovR2RoleKey{IdentityAccountID: r.IdentityAccountID})
		if err != nil {
			var ge *GovError
			if errors.As(err, &ge) {
				if ge.Detail == nil {
					ge.Detail = map[string]any{}
				}
				ge.Detail["field"] = fmt.Sprintf("roles[%d].identity_account_id", i)
			}
			return nil, err
		}
		if t.ARNAccount() != "" {
			// A Deny works on a table in any account; an Allow there would
			// also need the table's resource policy, which AuthSec does not
			// change.
			field := map[string]any{"field": fmt.Sprintf("roles[%d].identity_account_id", i), "account_id": role.Identity.AccountID,
				"resource_account_id": t.ARNAccount()}
			if arnPartition(role.Identity.ARN) != t.ARNPartition() {
				return nil, govUnprocessable(GovCodeResourceOtherAccount, "The "+t.Noun()+" is in another AWS partition than the role.", field)
			}
			if norm.Effect == igagov.AccessEffectAllow && role.Identity.AccountID != t.ARNAccount() {
				return nil, govUnprocessable(GovCodeResourceOtherAccount,
					"The "+t.Noun()+" is in AWS account "+t.ARNAccount()+", not the role's ("+role.Identity.AccountID+"); an allow works only in the same account.", field)
			}
		} else if !seen[role.Connector] {
			return nil, govUnprocessable(GovCodeRoleNotInAccount,
				"AuthSec has not seen this "+t.Noun()+" in the role's AWS account "+role.Identity.AccountID+".",
				map[string]any{"field": fmt.Sprintf("roles[%d].identity_account_id", i), "account_id": role.Identity.AccountID})
		}
		p.roles = append(p.roles, role)
	}
	if len(p.roles) > 0 && p.resource.AccountID == "" {
		p.resource.AccountID = p.roles[0].Identity.AccountID
	}

	end := norm.EndsAt
	if end == nil {
		end = &igagov.AccessNoEnd
	}
	p.doc, p.docHash, p.actions, p.res, err = igagov.AccessDocument(norm.Effect, norm.Access, t, norm.StartsAt, end)
	if err != nil {
		var fe *igagov.AccessFieldError
		if errors.As(err, &fe) {
			return nil, accessFieldErr(err)
		}
		return nil, govUnprocessable(GovCodeAccessInvalid, err.Error(), nil)
	}
	if norm.Effect == igagov.AccessEffectAllow {
		if esc := igagov.GrantEscalations(p.actions, p.res); len(esc) > 0 {
			return nil, govUnprocessable(GovCodeAccessInvalid, "These actions can escalate privilege.",
				map[string]any{"field": "access", "escalations": esc})
		}
	}
	for _, n := range t.Notes(norm.Effect, norm.Access) {
		p.warnings = append(p.warnings, AccessIssue{Code: n.Code, Message: n.Message})
	}
	if existence != nil {
		p.warnings = append(p.warnings, *existence)
	}
	p.warnings = append(p.warnings, AccessIssue{Code: "other_paths", Message: t.OtherPaths()})
	return p, nil
}

// completeScansOf is, per connector among seenBy that scans account, its
// latest published scan when that scan's resource-policy collection of form
// in region is complete.
func completeScansOf(db *gorm.DB, ws uuid.UUID, seenBy []uuid.UUID, account, form, region string) ([]uuid.UUID, error) {
	if len(seenBy) == 0 {
		return nil, nil
	}
	var conns []uuid.UUID
	if err := db.Table("cloud_connector").Where("workspace_id = ? AND id IN ? AND provider = ? AND scope_id = ?",
		ws, seenBy, models.ProviderAWS, account).Pluck("id", &conns).Error; err != nil {
		return nil, err
	}
	var out []uuid.UUID
	for _, c := range conns {
		var runs []uuid.UUID
		if err := db.Raw(`SELECT id FROM cloud_scan_run WHERE workspace_id = ? AND connector_id = ? AND status = 'published'
		                   ORDER BY generation DESC, published_at DESC LIMIT 1`, ws, c).Scan(&runs).Error; err != nil {
			return nil, err
		}
		if len(runs) == 0 {
			continue
		}
		var n int64
		if err := db.Table("cloud_resource_policy_coverage").Where("workspace_id = ? AND scan_run_id = ? AND resource_form = ? AND region = ? AND state = ?",
			ws, runs[0], form, region, "complete").Count(&n).Error; err != nil {
			return nil, err
		}
		if n > 0 {
			out = append(out, runs[0])
		}
	}
	return out, nil
}

// GovCodeFunctionURLPublic: the function has a function URL anyone can call.
const GovCodeFunctionURLPublic = "function_url_public"

// functionURLPublic reports whether the latest complete scan of the
// function's account read a resource policy letting anyone invoke its
// function URL (auth type NONE): no IAM policy reaches such a caller.
func (s *GovAccess) functionURLPublic(ctx context.Context, ws uuid.UUID, seenBy []uuid.UUID, t igagov.LambdaTarget) (bool, error) {
	public := false
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(db *gorm.DB) error {
		runs, err := completeScansOf(db, ws, seenBy, t.Account, igagov.AccessTypeLambdaFunction, t.Region)
		if err != nil || len(runs) == 0 {
			return err
		}
		var docs []json.RawMessage
		if err := db.Table("cloud_resource_policy_observation o").
			Joins("JOIN cloud_policy_document d ON d.workspace_id = o.workspace_id AND d.document_hash = o.document_hash").
			Where("o.workspace_id = ? AND o.scan_run_id IN ? AND o.resource_arn = ? AND o.policy_present", ws, runs, t.ARN()).
			Pluck("d.document", &docs).Error; err != nil {
			return err
		}
		for _, d := range docs {
			public = public || igagov.PublicFunctionURL(d)
		}
		return nil
	})
	return public, err
}

// GovCodeExistenceNotVerified: no complete scan says whether the secret
// exists.
const GovCodeExistenceNotVerified = "existence_not_verified"

// secretListed checks the secret against ListSecrets of the latest published
// scan of its own account: a partial ARN whose name ends in six characters
// ("prod/db-backup") reads as a shorter name, so a name no complete scan
// lists is refused. With no complete scan of the account and region it is a
// warning. ListSecrets leaves out a secret scheduled for deletion.
func (s *GovAccess) secretListed(ctx context.Context, ws uuid.UUID, seenBy []uuid.UUID, t igagov.SecretTarget) (*AccessIssue, error) {
	checked, found := false, false
	if err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(db *gorm.DB) error {
		runs, err := completeScansOf(db, ws, seenBy, t.Account, igagov.AccessTypeSecretsManagerSecret, t.Region)
		if err != nil {
			return err
		}
		prefix := "arn:" + t.Partition + ":secretsmanager:" + t.Region + ":" + t.Account + ":secret:"
		for _, run := range runs {
			checked = true
			var arns []string
			if err := db.Table("cloud_resource_policy_observation").Where("workspace_id = ? AND scan_run_id = ? AND resource_form = ? AND starts_with(resource_arn, ?)",
				ws, run, igagov.AccessTypeSecretsManagerSecret, prefix).Pluck("resource_arn", &arns).Error; err != nil {
				return err
			}
			for _, a := range arns {
				if o, ok := igagov.ParseSecretsManagerSecretARN(a); ok && o.Secret == t.Secret && (t.Suffix == "" || o.Suffix == t.Suffix) {
					found = true
					return nil
				}
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	switch {
	case found:
		return nil, nil
	case checked:
		return nil, govUnprocessable(GovCodeResourceNotCurrent,
			"AuthSec's last scan of account "+t.Account+" lists no secret named "+t.Secret+" in "+t.Region+" (a secret scheduled for deletion is not listed).",
			map[string]any{"field": "resource.resource_id"})
	}
	return &AccessIssue{Code: GovCodeExistenceNotVerified, Message: "AuthSec could not confirm from a complete scan that this secret exists; check the name."}, nil
}

// identityIDs are the identities the policy names, whichever cloud they are in.
func (p *accessPlan) identityIDs() []uuid.UUID {
	out := make([]uuid.UUID, 0, len(p.intent.Roles))
	for _, r := range p.roles {
		out = append(out, r.Identity.ID)
	}
	if p.azure != nil {
		for _, pr := range p.azure.principals {
			out = append(out, pr.IdentityID)
		}
	}
	if p.k8s != nil {
		for _, sp := range p.k8s.subjects {
			out = append(out, sp.identity)
		}
	}
	return out
}

// usedBy lists the workloads that run as each identity (Discovery's used-by):
// AWS roles, Azure principals and Kubernetes ServiceAccounts alike. A link the
// last scan could not re-read (stale) is not one that ended, so it counts.
func (s *GovAccess) usedBy(ctx context.Context, ws uuid.UUID, ids []uuid.UUID) (map[uuid.UUID][]AccessWorkloadRef, error) {
	var out map[uuid.UUID][]AccessWorkloadRef
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		var err error
		out, err = usedByTx(tx, ws, ids)
		return err
	})
	return out, err
}

func usedByTx(tx *gorm.DB, ws uuid.UUID, ids []uuid.UUID) (map[uuid.UUID][]AccessWorkloadRef, error) {
	out := map[uuid.UUID][]AccessWorkloadRef{}
	for _, id := range ids {
		out[id] = []AccessWorkloadRef{}
	}
	if len(ids) == 0 {
		return out, nil
	}
	var rows []struct {
		TargetIdentityAccountID uuid.UUID
		ID                      uuid.UUID
		DisplayName             string
		RuntimeKind             string
	}
	if err := tx.Table("iga_relationship AS r").
		Select("r.target_identity_account_id, w.id, w.display_name, w.runtime_kind").
		Joins("JOIN iga_workload AS w ON w.workspace_id = r.workspace_id AND w.id = r.source_workload_id").
		Where("r.workspace_id = ? AND r.target_identity_account_id IN ? AND r.relationship_type IN ? AND r.state <> ?",
			ws, ids, []string{models.RelTypeExecutesAs, models.RelTypeTaskExecutionRole}, models.RelEnded).
		Order("w.display_name").Scan(&rows).Error; err != nil {
		return nil, err
	}
	for _, r := range rows {
		out[r.TargetIdentityAccountID] = append(out[r.TargetIdentityAccountID], AccessWorkloadRef{ID: r.ID, Name: r.DisplayName, Kind: r.RuntimeKind})
	}
	return out, nil
}

// accessBindingErr maps the v2 binding refusals onto the access-policy codes.
func accessBindingErr(err error) error {
	var ge *GovError
	if !errors.As(err, &ge) {
		return err
	}
	code := ge.Code
	switch ge.Code {
	case GovCodeEnforcementNotEnabled:
		code = GovCodeBindingMissing
	case GovCodeBindingCapabilityGone:
		code = GovCodeBindingNotVerifiedR2
	}
	return govErr(ge.Status, code, ge.Message, ge.Detail)
}

// checks runs the binding (v2, verified, grants capability) and quota
// checks of every role; extra is the slots an edit needs beside the old
// version's policy (1 per role).
func (s *GovAccess) checks(ctx context.Context, ws uuid.UUID, p *accessPlan) []error {
	if p.azure != nil {
		return s.azureChecks(ctx, ws, p)
	}
	if p.k8s != nil {
		return s.k8sChecks(ctx, ws, p)
	}
	var errs []error
	done := map[uuid.UUID]bool{}
	for _, r := range p.roles {
		if !done[r.Connector] {
			done[r.Connector] = true
			if err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
				return RequireEnforcementV2(ctx, tx, ws, r.Connector, EnforcementFeatureGrants)
			}); err != nil {
				errs = append(errs, accessBindingErr(err))
			}
		}
	}
	for i, r := range p.roles {
		n, err := s.attachedCount(ctx, ws, r.Connector, r.Identity.ARN)
		if err != nil {
			p.warnings = append(p.warnings, AccessIssue{Code: "quota_unchecked",
				Message: "AuthSec could not read how many policies " + r.Identity.Name + " has attached: " + issueOf(err).Message})
			continue
		}
		switch {
		case n >= accessAttachedQuotaMax:
			errs = append(errs, govUnprocessable(GovCodeRolePolicyQuota,
				fmt.Sprintf("%s already has %d managed policies attached, the most IAM allows.", r.Identity.Name, n),
				map[string]any{"field": fmt.Sprintf("roles[%d].identity_account_id", i), "attached": n}))
		case n >= accessAttachedQuota:
			p.warnings = append(p.warnings, AccessIssue{Code: "quota_may_be_reached",
				Message: fmt.Sprintf("%s already has %d managed policies attached; IAM's default limit is %d. This works only if the account's quota was raised; otherwise AWS refuses it and AuthSec removes what it created.",
					r.Identity.Name, n, accessAttachedQuota)})
		}
	}
	return errs
}

func (s *GovAccess) attachedCount(ctx context.Context, ws, connector uuid.UUID, roleARN string) (int, error) {
	if s.attached != nil {
		return s.attached(ctx, ws, connector, roleARN)
	}
	env := r2Env()
	if env.AWS == nil {
		return 0, errors.New("AWS access is not configured")
	}
	disc, err := env.AWS.DiscoveryIAM(ctx, ws, connector)
	if err != nil {
		return 0, err
	}
	role, err := awsenforce.ReadRole(ctx, disc, roleNameOfARN(roleARN))
	if err != nil {
		return 0, err
	}
	if role == nil {
		return 0, errors.New("the role was not found in AWS")
	}
	return len(role.ManagedPolicies), nil
}

func issueOf(err error) AccessIssue {
	var ge *GovError
	if errors.As(err, &ge) {
		f, _ := ge.Detail["field"].(string)
		var detail map[string]any
		for k, v := range ge.Detail {
			if k != "field" {
				if detail == nil {
					detail = map[string]any{}
				}
				detail[k] = v
			}
		}
		return AccessIssue{Code: ge.Code, Message: ge.Message, Field: f, Detail: detail}
	}
	return AccessIssue{Code: "internal", Message: err.Error()}
}

// Preview is POST /preview: the sentence, the documents, the workloads each
// role runs, warnings and blockers. Nothing is stored.
func (s *GovAccess) Preview(ctx context.Context, ws uuid.UUID, in igagov.AccessIntent) (*AccessPreview, error) {
	if err := s.require(); err != nil {
		return nil, err
	}
	out := &AccessPreview{Documents: []AccessDocumentView{}, AlsoAffected: []AccessAlsoAffected{}, Warnings: []AccessIssue{}, Blockers: []AccessIssue{}}
	p, err := s.plan(ctx, ws, in, s.now())
	if err != nil {
		var ge *GovError
		if errors.As(err, &ge) && ge.Status < 500 {
			out.Blockers = append(out.Blockers, issueOf(err))
			return out, nil
		}
		return nil, err
	}
	for _, e := range s.checks(ctx, ws, p) {
		out.Blockers = append(out.Blockers, issueOf(e))
	}
	usedBy, err := s.usedBy(ctx, ws, p.identityIDs())
	if err != nil {
		return nil, err
	}
	if p.azure != nil {
		names := make([]string, 0, len(p.azure.principals))
		for _, pr := range p.azure.principals {
			names = append(names, pr.Name)
			out.Documents = append(out.Documents, AccessDocumentView{IdentityAccountID: pr.IdentityID, RoleName: pr.Name,
				PolicyName: "Azure role assignments", Document: p.doc})
			out.AlsoAffected = append(out.AlsoAffected, AccessAlsoAffected{IdentityAccountID: pr.IdentityID, Workloads: usedBy[pr.IdentityID], WorkloadsChecked: true})
		}
		out.Sentence = azureSentence(p.intent, p.azure.target, names)
		out.Warnings = append(out.Warnings, p.warnings...)
		return out, nil
	}
	if p.k8s != nil {
		names := make([]string, 0, len(p.k8s.subjects))
		for _, sp := range p.k8s.subjects {
			names = append(names, sp.name)
			out.Documents = append(out.Documents, AccessDocumentView{IdentityAccountID: sp.identity, RoleName: sp.name,
				PolicyName: "Kubernetes binding subjects", Document: p.doc})
			out.AlsoAffected = append(out.AlsoAffected, AccessAlsoAffected{IdentityAccountID: sp.identity, Workloads: usedBy[sp.identity], WorkloadsChecked: true})
		}
		out.Sentence = k8sSentence(p.intent, p.k8s, names)
		out.Warnings = append(out.Warnings, p.warnings...)
		return out, nil
	}
	names := make([]string, 0, len(p.roles))
	for _, r := range p.roles {
		names = append(names, r.Identity.Name)
		out.Documents = append(out.Documents, AccessDocumentView{IdentityAccountID: r.Identity.ID, RoleName: r.Identity.Name,
			PolicyName: igagov.AccessPolicyName(r.Identity.RoleID, "00000000-0000-0000-0000-000000000000", 1), Document: p.doc})
		out.AlsoAffected = append(out.AlsoAffected, AccessAlsoAffected{IdentityAccountID: r.Identity.ID, Workloads: usedBy[r.Identity.ID], WorkloadsChecked: true})
	}
	out.Sentence = igagov.AccessSentence(p.intent, p.target, names)
	out.Warnings = append(out.Warnings, p.warnings...)
	return out, nil
}

func accessNameReason(name, reason string) (string, string, error) {
	name, reason = strings.TrimSpace(name), strings.TrimSpace(reason)
	if name == "" || len([]rune(name)) > igagov.MaxAccessNameChars {
		return "", "", govUnprocessable(GovCodeAccessInvalid, "A name of 1 to 200 characters is required.", map[string]any{"field": "name"})
	}
	if reason == "" {
		return "", "", govUnprocessable(GovCodeAccessInvalid, "A reason is required.", map[string]any{"field": "reason"})
	}
	return name, reason, nil
}

// deployTx writes one approved deployment row per role of the version and
// queues its job.
func (s *GovAccess) deployTx(tx *gorm.DB, ws, actor, policyID uuid.UUID, v *models.IGAGovAccessPolicyVersion, p *accessPlan, reason string, now time.Time) error {
	if p.azure != nil {
		return s.deployAzureTx(tx, ws, actor, policyID, v, p, now)
	}
	if p.k8s != nil {
		return s.deployK8sTx(tx, ws, actor, policyID, v, p, now)
	}
	if err := archiveDocumentTx(tx, ws, string(p.doc), p.docHash); err != nil {
		return err
	}
	exp := igagov.AccessNoEnd
	if p.intent.EndsAt != nil {
		exp = *p.intent.EndsAt
	}
	effect := "allow"
	if p.intent.Effect == igagov.AccessEffectBlock {
		effect = "deny"
	}
	acts, _ := json.Marshal(p.actions)
	res, _ := json.Marshal(p.res)
	for _, r := range p.roles {
		name := igagov.AccessPolicyName(r.Identity.RoleID, policyID.String(), v.VersionNo)
		// A version deployed again (Resume) gets its own name: the earlier
		// deployment's policy may still exist, kept because it is attached
		// elsewhere, and is not this row's.
		var earlier int64
		if err := tx.Model(&models.IGAGovTempGrant{}).Where("workspace_id = ? AND (policy_name = ? OR policy_name LIKE ?)",
			ws, name, name+"-r%").Count(&earlier).Error; err != nil {
			return err
		}
		if earlier > 0 {
			name = fmt.Sprintf("%s-r%d", name, earlier+1)
		}
		h, err := igagov.AccessDeploymentHash(r.Identity.RoleID, r.Identity.AccountID, v.ID.String(), p.docHash)
		if err != nil {
			return err
		}
		pid, vid, decided := policyID, v.ID, actor
		row := models.IGAGovTempGrant{ID: uuid.New(), WorkspaceID: ws, ConnectorID: r.Connector, IdentityAccountID: r.Identity.ID,
			AccountID: r.Identity.AccountID, RoleID: r.Identity.RoleID, RoleARN: r.Identity.ARN, Actions: acts, Resources: res,
			Escalations: json.RawMessage(`[]`), Reason: reason, ExpiresAt: exp, PolicyName: name,
			PolicyARN: igagov.GrantPolicyARN(arnPartition(r.Identity.ARN), r.Identity.AccountID, name), DocumentHash: p.docHash,
			RequestHash: h, RequestKey: "access:" + v.ID.String() + ":" + r.Identity.RoleID, State: models.R2StateApproved,
			RequestedBy: actor, DecidedBy: &decided, DecidedAt: &now, DecisionReason: "applied by a workspace admin",
			ApprovedRequestHash: &h, Ops: json.RawMessage(`[]`), CreatedAt: now, UpdatedAt: now,
			Effect: effect, PolicyID: &pid, VersionID: &vid, StartsAt: p.intent.StartsAt}
		if err := tx.Create(&row).Error; err != nil {
			return err
		}
		if err := r2EnqueueTx(tx, ws, r2GrantKind, row.ID, now); err != nil {
			return err
		}
	}
	return nil
}

func (s *GovAccess) event(tx *gorm.DB, ws uuid.UUID, name string, actor uuid.UUID, policyID uuid.UUID, versionID *uuid.UUID, payload map[string]any) error {
	kind, id := userActor(actor)
	pid := policyID
	if err := nameAccessPolicyTx(tx, ws, &pid, payload); err != nil {
		return err
	}
	return appendGovEvent(tx, ws, name, kind, id, govEventRefs{PolicyID: &pid, VersionID: versionID}, payload)
}

// Create is POST / (governance:enforce): validate, resolve, check the
// binding and the quota, then write the policy, version 1 and its
// deployments, and queue them. The admin's apply is the decision.
func (s *GovAccess) Create(ctx context.Context, ws, actor uuid.UUID, req AccessPolicyRequest) (*AccessPolicyView, error) {
	if err := s.require(); err != nil {
		return nil, err
	}
	name, reason, err := accessNameReason(req.Name, req.Reason)
	if err != nil {
		return nil, err
	}
	now := s.now().UTC().Truncate(time.Second)
	p, err := s.plan(ctx, ws, req.AccessIntent, now)
	if err != nil {
		return nil, err
	}
	if errs := s.checks(ctx, ws, p); len(errs) > 0 {
		return nil, errs[0]
	}
	intent, _ := json.Marshal(p.intent)
	// provider is the policy family's (049 admits only aws); an access
	// policy's cloud is its resource's (views, ?provider=).
	pol := models.IGAGovPolicy{ID: uuid.New(), WorkspaceID: ws, Name: name, Purpose: reason, Family: "time_bound", Provider: "aws",
		Lifecycle: "active", CreatedBy: actor, CreatedAt: now, UpdatedAt: now}
	v := models.IGAGovAccessPolicyVersion{ID: uuid.New(), WorkspaceID: ws, PolicyID: pol.ID, VersionNo: 1, Intent: intent,
		IntentHash: p.hash, Status: models.AccessVersionApplied, CreatedBy: actor, CreatedAt: now, StatusChangedAt: now}
	err = tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		if err := tx.Create(&pol).Error; err != nil {
			if isUniqueViolation(err, "iga_gov_policy_workspace_id_name_key") {
				return govConflict(GovCodeNameTaken, "A policy with that name already exists.", map[string]any{"field": "name"})
			}
			return err
		}
		if err := tx.Create(&v).Error; err != nil {
			return err
		}
		if err := s.event(tx, ws, GovEventAccessCreated, actor, pol.ID, &v.ID, map[string]any{"name": name, "reason": reason,
			"intent": p.intent, "intent_hash": p.hash}); err != nil {
			return err
		}
		if err := s.deployTx(tx, ws, actor, pol.ID, &v, p, reason, now); err != nil {
			return err
		}
		return s.event(tx, ws, GovEventAccessApplied, actor, pol.ID, &v.ID, map[string]any{"version_no": 1, "roles": p.nRoles(),
			"document_hash": p.docHash})
	})
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, ws, pol.ID)
}

// loadPolicy is one access policy of ws (another workspace's, another
// family's or a missing one is 404).
func (s *GovAccess) loadPolicy(db *gorm.DB, ws, id uuid.UUID, lock bool) (*models.IGAGovPolicy, error) {
	q := db.Where("workspace_id = ? AND id = ? AND family = ? AND deleted_at IS NULL", ws, id, "time_bound")
	if lock {
		q = q.Clauses(lockForUpdate())
	}
	var rows []models.IGAGovPolicy
	if err := q.Limit(1).Find(&rows).Error; err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, GovNotFound()
	}
	return &rows[0], nil
}

// policy is loadPolicy in its own read-only workspace transaction.
func (s *GovAccess) policy(ctx context.Context, ws, id uuid.UUID) (*models.IGAGovPolicy, error) {
	var out *models.IGAGovPolicy
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		var err error
		out, err = s.loadPolicy(tx, ws, id, false)
		return err
	})
	return out, err
}

func (s *GovAccess) currentVersion(db *gorm.DB, ws, policyID uuid.UUID) (*models.IGAGovAccessPolicyVersion, error) {
	var rows []models.IGAGovAccessPolicyVersion
	if err := db.Where("workspace_id = ? AND policy_id = ? AND status = ?", ws, policyID, models.AccessVersionApplied).
		Limit(1).Find(&rows).Error; err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, GovNotFound()
	}
	return &rows[0], nil
}

// liveStates are a deployment row's states while its policy may be on AWS.
var accessLiveStates = []string{models.R2StateApproved, models.R2StateDeploying, models.R2StateActive,
	models.R2StateOutcomeUnknown, models.R2StateExpiring}

// endRowsTx ends every live deployment of the policy (all versions, or all
// but keep): approved rows end at once (never deployed), the others are
// detached and deleted by their job.
func endRowsTx(tx *gorm.DB, ws, policyID uuid.UUID, keep *uuid.UUID, reason string, actor *uuid.UUID, now time.Time) (int, error) {
	q := tx.Where("workspace_id = ? AND policy_id = ? AND state IN ?", ws, policyID, accessLiveStates)
	if keep != nil {
		q = q.Where("version_id <> ?", *keep)
	}
	var rows []models.IGAGovTempGrant
	if err := q.Clauses(lockForUpdate()).Find(&rows).Error; err != nil {
		return 0, err
	}
	n := 0
	for _, g := range rows {
		set := map[string]any{"end_reason": reason, "ended_by": actor, "updated_at": now}
		switch {
		case g.State == models.R2StateApproved:
			set["state"], set["ended_at"] = models.R2StateRevoked, now
		case g.State == models.R2StateExpiring, g.State == models.R2StateOutcomeUnknown && g.EndReason != "":
			continue // already ending; one that failed keeps why
		default:
			// The reason was about the apply; the removal writes its own.
			set["state"], set["state_reason"] = models.R2StateExpiring, ""
		}
		if err := tx.Model(&models.IGAGovTempGrant{}).Where("workspace_id = ? AND id = ? AND state = ?", ws, g.ID, g.State).
			Updates(set).Error; err != nil {
			return n, err
		}
		if set["state"] == models.R2StateExpiring {
			if err := r2EnqueueTx(tx, ws, r2GrantKind, g.ID, now); err != nil {
				return n, err
			}
		}
		n++
	}
	m, err := endAzureRowsTx(tx, ws, policyID, keep, reason, now)
	if err != nil {
		return n + m, err
	}
	k, err := endK8sRowsTx(tx, ws, policyID, keep, reason, now)
	return n + m + k, err
}

// accessAfterActiveTx runs when a deployment row turned active: once every
// row of the current version is active, the older versions' rows end
// (superseded). Called in the job's transaction.
func accessAfterActiveTx(tx *gorm.DB, ws, rowID uuid.UUID) error {
	var g models.IGAGovTempGrant
	if err := tx.Where("workspace_id = ? AND id = ?", ws, rowID).Take(&g).Error; err != nil {
		return err
	}
	if g.PolicyID == nil || g.VersionID == nil {
		return nil
	}
	var v []models.IGAGovAccessPolicyVersion
	if err := tx.Where("workspace_id = ? AND id = ? AND status = ?", ws, *g.VersionID, models.AccessVersionApplied).
		Limit(1).Find(&v).Error; err != nil || len(v) == 0 {
		return err
	}
	var pending int64
	if err := tx.Model(&models.IGAGovTempGrant{}).Where("workspace_id = ? AND policy_id = ? AND version_id = ? AND state <> ?",
		ws, *g.PolicyID, *g.VersionID, models.R2StateActive).Count(&pending).Error; err != nil {
		return err
	}
	if pending > 0 {
		return nil
	}
	_, err := endRowsTx(tx, ws, *g.PolicyID, g.VersionID, accessEndSuperseded, nil, time.Now().UTC())
	return err
}

// Edit is POST /:id/versions (governance:enforce): a new version, deployed
// beside the current one, which ends once the new one is verified.
func (s *GovAccess) Edit(ctx context.Context, ws, actor, id uuid.UUID, req AccessPolicyRequest) (*AccessPolicyView, error) {
	if err := s.require(); err != nil {
		return nil, err
	}
	name, reason, err := accessNameReason(req.Name, req.Reason)
	if err != nil {
		return nil, err
	}
	now := s.now().UTC().Truncate(time.Second)
	pol, err := s.policy(ctx, ws, id)
	if err != nil {
		return nil, err
	}
	if pol.Lifecycle == "archived" {
		return nil, govConflict(GovCodePolicyEnded, "This policy has ended; create a new one.", nil)
	}
	p, err := s.plan(ctx, ws, req.AccessIntent, now)
	if err != nil {
		return nil, err
	}
	p.self = &id
	if pol.Lifecycle == "active" {
		if errs := s.checks(ctx, ws, p); len(errs) > 0 {
			return nil, errs[0]
		}
	}
	intent, _ := json.Marshal(p.intent)
	err = tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		pol, err := s.loadPolicy(tx, ws, id, true)
		if err != nil {
			return err
		}
		if pol.Lifecycle == "archived" {
			return govConflict(GovCodePolicyEnded, "This policy has ended; create a new one.", nil)
		}
		cur, err := s.currentVersion(tx, ws, id)
		if err != nil {
			return err
		}
		if req.BaseVersionNo != cur.VersionNo {
			return govConflict(GovCodeVersionConflict, "The policy changed since you opened it.",
				map[string]any{"field": "base_version_no", "current_version_no": cur.VersionNo})
		}
		if err := tx.Model(&models.IGAGovAccessPolicyVersion{}).Where("workspace_id = ? AND id = ? AND status = ?", ws, cur.ID, models.AccessVersionApplied).
			Updates(map[string]any{"status": models.AccessVersionSuperseded, "status_changed_at": now}).Error; err != nil {
			return err
		}
		v := models.IGAGovAccessPolicyVersion{ID: uuid.New(), WorkspaceID: ws, PolicyID: id, VersionNo: cur.VersionNo + 1, Intent: intent,
			IntentHash: p.hash, Status: models.AccessVersionApplied, CreatedBy: actor, CreatedAt: now, StatusChangedAt: now}
		if err := tx.Create(&v).Error; err != nil {
			return err
		}
		if err := tx.Model(&models.IGAGovPolicy{}).Where("workspace_id = ? AND id = ?", ws, id).
			Updates(map[string]any{"name": name, "purpose": reason, "updated_at": now}).Error; err != nil {
			if isUniqueViolation(err, "iga_gov_policy_workspace_id_name_key") {
				return govConflict(GovCodeNameTaken, "A policy with that name already exists.", map[string]any{"field": "name"})
			}
			return err
		}
		if err := s.event(tx, ws, GovEventAccessEdited, actor, id, &v.ID, map[string]any{"from_version_no": cur.VersionNo,
			"version_no": v.VersionNo, "name": name, "reason": reason, "intent": p.intent, "intent_hash": p.hash}); err != nil {
			return err
		}
		if pol.Lifecycle != "active" {
			return nil // paused: Resume deploys the current version
		}
		if err := s.deployTx(tx, ws, actor, id, &v, p, reason, now); err != nil {
			return err
		}
		return s.event(tx, ws, GovEventAccessApplied, actor, id, &v.ID, map[string]any{"version_no": v.VersionNo, "roles": p.nRoles(),
			"document_hash": p.docHash})
	})
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, ws, id)
}

// Pause is POST /:id/pause: the policy is removed from AWS for every role.
func (s *GovAccess) Pause(ctx context.Context, ws, actor, id uuid.UUID, req AccessReasonRequest) (*AccessPolicyView, error) {
	return s.stop(ctx, ws, actor, id, req, "paused")
}

// End is POST /:id/end: removed from AWS for good; the record is kept.
func (s *GovAccess) End(ctx context.Context, ws, actor, id uuid.UUID, req AccessReasonRequest) (*AccessPolicyView, error) {
	return s.stop(ctx, ws, actor, id, req, "archived")
}

// Delete is DELETE /:id (governance:enforce): hides an ended policy. Only a
// policy that has ended and has nothing left in AWS can be deleted; the
// versions, deployments and history are kept, and the name is freed.
func (s *GovAccess) Delete(ctx context.Context, ws, actor, id uuid.UUID) error {
	if err := s.require(); err != nil {
		return err
	}
	now := s.now().UTC()
	return tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		pol, err := s.loadPolicy(tx, ws, id, true)
		if err != nil {
			return err
		}
		bundles, err := loadAccessBundles(tx, ws, []uuid.UUID{id}, "")
		if err != nil {
			return err
		}
		if len(bundles) == 0 {
			return GovNotFound()
		}
		if !accessEnded(bundles[0], now) {
			return govConflict(GovCodePolicyNotEnded, "End this policy before deleting it.", map[string]any{"lifecycle": pol.Lifecycle})
		}
		live, err := accessLiveCount(tx, ws, id)
		if err != nil {
			return err
		}
		if live > 0 {
			return govConflict(GovCodePolicyRemoving, "AuthSec has not finished taking this policy out of AWS, so it cannot be deleted yet.", nil)
		}
		name := pol.Name
		if r := []rune(name); len(r) > 100 {
			name = string(r[:100])
		}
		name = name + " [deleted " + id.String()[:8] + "]"
		return tx.Exec("UPDATE iga_gov_policy SET name = ?, deleted_at = ?, updated_at = ? WHERE workspace_id = ? AND id = ?",
			name, now, now, ws, id).Error
	})
}

func (s *GovAccess) stop(ctx context.Context, ws, actor, id uuid.UUID, req AccessReasonRequest, to string) (*AccessPolicyView, error) {
	if err := s.require(); err != nil {
		return nil, err
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		return nil, govUnprocessable(GovCodeAccessInvalid, "A reason is required.", map[string]any{"field": "reason"})
	}
	now := s.now().UTC()
	err := tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		pol, err := s.loadPolicy(tx, ws, id, true)
		if err != nil {
			return err
		}
		switch {
		case pol.Lifecycle == "archived":
			return govConflict(GovCodePolicyEnded, "This policy has already ended.", nil)
		case to == "paused" && pol.Lifecycle != "active":
			return govConflict(GovCodePolicyNotActive, "Only an active policy can be paused.", map[string]any{"lifecycle": pol.Lifecycle})
		}
		endReason, name := accessEndPaused, GovEventAccessPaused
		if to == "archived" {
			endReason, name = accessEndEnded, GovEventAccessEnded
		}
		n, err := endRowsTx(tx, ws, id, nil, endReason, &actor, now)
		if err != nil {
			return err
		}
		if err := tx.Model(&models.IGAGovPolicy{}).Where("workspace_id = ? AND id = ?", ws, id).
			Updates(map[string]any{"lifecycle": to, "updated_at": now}).Error; err != nil {
			return err
		}
		return s.event(tx, ws, name, actor, id, nil, map[string]any{"reason": reason, "deployments_ending": n})
	})
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, ws, id)
}

// Resume is POST /:id/resume: the current version is deployed again, once
// the paused policy is off AWS.
func (s *GovAccess) Resume(ctx context.Context, ws, actor, id uuid.UUID, req AccessReasonRequest) (*AccessPolicyView, error) {
	if err := s.require(); err != nil {
		return nil, err
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		return nil, govUnprocessable(GovCodeAccessInvalid, "A reason is required.", map[string]any{"field": "reason"})
	}
	now := s.now().UTC().Truncate(time.Second)
	pol, err := s.policy(ctx, ws, id)
	if err != nil {
		return nil, err
	}
	switch pol.Lifecycle {
	case "archived":
		return nil, govConflict(GovCodePolicyEnded, "This policy has ended; create a new one.", nil)
	case "active":
		return nil, govConflict(GovCodePolicyNotActive, "The policy is not paused.", map[string]any{"lifecycle": pol.Lifecycle})
	}
	var cur *models.IGAGovAccessPolicyVersion
	if err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		var err error
		cur, err = s.currentVersion(tx, ws, id)
		return err
	}); err != nil {
		return nil, err
	}
	var in igagov.AccessIntent
	if err := json.Unmarshal(cur.Intent, &in); err != nil {
		return nil, err
	}
	if in.EndsAt != nil && !in.EndsAt.After(now.Add(igagov.MinAccessWindow)) {
		return nil, govUnprocessable(GovCodeAccessInvalid, "The policy's window has ended; edit it to set a new one.", map[string]any{"field": "ends_at"})
	}
	if in.StartsAt != nil && in.StartsAt.Before(now) {
		in.StartsAt = nil // already started; NormalizeAccessIntent refuses a past start
	}
	p, err := s.plan(ctx, ws, in, now)
	if err != nil {
		return nil, err
	}
	p.self = &id
	if errs := s.checks(ctx, ws, p); len(errs) > 0 {
		return nil, errs[0]
	}
	err = tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		pol, err := s.loadPolicy(tx, ws, id, true)
		if err != nil {
			return err
		}
		if pol.Lifecycle != "paused" {
			return govConflict(GovCodePolicyNotActive, "The policy is not paused.", map[string]any{"lifecycle": pol.Lifecycle})
		}
		live, err := accessLiveCount(tx, ws, id)
		if err != nil {
			return err
		}
		if live > 0 {
			return govConflict(GovCodePolicyBusy, "AuthSec is still removing the paused policy from AWS; try again in a minute.", nil)
		}
		cur, err := s.currentVersion(tx, ws, id)
		if err != nil {
			return err
		}
		if err := tx.Model(&models.IGAGovPolicy{}).Where("workspace_id = ? AND id = ?", ws, id).
			Updates(map[string]any{"lifecycle": "active", "updated_at": now}).Error; err != nil {
			return err
		}
		if err := s.deployTx(tx, ws, actor, id, cur, p, pol.Purpose, now); err != nil {
			return err
		}
		return s.event(tx, ws, GovEventAccessResumed, actor, id, &cur.ID, map[string]any{"reason": reason, "version_no": cur.VersionNo})
	})
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, ws, id)
}

/* ---------------------------------------------------------------------------- */
/*                                   Reads                                      */
/* ---------------------------------------------------------------------------- */

// accessBundle is one policy's rows.
type accessBundle struct {
	pol      models.IGAGovPolicy
	versions []models.IGAGovAccessPolicyVersion
	rows     []models.IGAGovTempGrant
	// azureDocs: an Azure row's document, by its rows[] DocumentHash;
	// k8sRows: the Kubernetes rows behind rows[], by id.
	k8sRows map[uuid.UUID]models.IGAGovK8sAccess
	// azureRows: the Azure rows behind rows[], by id.
	azureDocs map[string]json.RawMessage
	azureRows map[uuid.UUID]models.IGAGovAzureAccess
}

func (s *GovAccess) bundles(ctx context.Context, ws uuid.UUID, ids []uuid.UUID, q string) ([]*accessBundle, error) {
	out := []*accessBundle{}
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(db *gorm.DB) error {
		var err error
		out, err = loadAccessBundles(db, ws, ids, q)
		return err
	})
	return out, err
}

// accessPolicyQuery is the workspace's live access policies matching q (name
// or reason).
func accessPolicyQuery(db *gorm.DB, ws uuid.UUID, q string) *gorm.DB {
	pq := db.Where("workspace_id = ? AND family = ? AND deleted_at IS NULL", ws, "time_bound")
	if q = strings.TrimSpace(q); q != "" {
		like := "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(q) + "%"
		pq = pq.Where("(name ILIKE ? OR purpose ILIKE ?)", like, like)
	}
	return pq
}

// loadAccessBundles reads the policies, versions and deployments (in the
// caller's workspace transaction).
func loadAccessBundles(db *gorm.DB, ws uuid.UUID, ids []uuid.UUID, q string) ([]*accessBundle, error) {
	pq := accessPolicyQuery(db, ws, q)
	if ids != nil {
		pq = pq.Where("id IN ?", ids)
	}
	var pols []models.IGAGovPolicy
	if err := pq.Order("created_at DESC, id DESC").Limit(accessMaxList).Find(&pols).Error; err != nil {
		return nil, err
	}
	out := make([]*accessBundle, 0, len(pols))
	if len(pols) == 0 {
		return out, nil
	}
	pids := make([]uuid.UUID, 0, len(pols))
	by := map[uuid.UUID]*accessBundle{}
	for _, p := range pols {
		b := &accessBundle{pol: p}
		out = append(out, b)
		by[p.ID] = b
		pids = append(pids, p.ID)
	}
	var vers []models.IGAGovAccessPolicyVersion
	if err := db.Where("workspace_id = ? AND policy_id IN ?", ws, pids).Order("version_no").Find(&vers).Error; err != nil {
		return nil, err
	}
	for _, v := range vers {
		by[v.PolicyID].versions = append(by[v.PolicyID].versions, v)
	}
	var rows []models.IGAGovTempGrant
	if err := db.Where("workspace_id = ? AND policy_id IN ?", ws, pids).Order("created_at").Find(&rows).Error; err != nil {
		return nil, err
	}
	for _, r := range rows {
		if accessTerminal(r.State) && accessDeleted(r) {
			r.Drift = "" // rows that ended before finish reset it kept an old code
		}
		by[*r.PolicyID].rows = append(by[*r.PolicyID].rows, r)
	}
	if ok, _ := K8sAccessSchemaStatus(db); ok {
		var ks []models.IGAGovK8sAccess
		if err := db.Where("workspace_id = ? AND policy_id IN ?", ws, pids).Order("created_at").Find(&ks).Error; err != nil {
			return nil, err
		}
		for _, a := range ks {
			b := by[a.PolicyID]
			b.rows = append(b.rows, k8sAsGrant(a))
			if b.azureDocs == nil {
				b.azureDocs = map[string]json.RawMessage{}
			}
			if b.k8sRows == nil {
				b.k8sRows = map[uuid.UUID]models.IGAGovK8sAccess{}
			}
			b.azureDocs["k8s:"+a.ID.String()] = k8sRowDocument(a)
			b.k8sRows[a.ID] = a
		}
	}
	// Without 144 there are no Azure rows, and AWS policies read as before.
	if ok, _ := AzureAccessSchemaStatus(db); !ok {
		return out, nil
	}
	var az []models.IGAGovAzureAccess
	if err := db.Where("workspace_id = ? AND policy_id IN ?", ws, pids).Order("created_at").Find(&az).Error; err != nil {
		return nil, err
	}
	for _, a := range az {
		b := by[a.PolicyID]
		b.rows = append(b.rows, azureAsGrant(a))
		if b.azureDocs == nil {
			b.azureDocs = map[string]json.RawMessage{}
		}
		if b.azureRows == nil {
			b.azureRows = map[uuid.UUID]models.IGAGovAzureAccess{}
		}
		b.azureDocs["azure:"+a.ID.String()] = azureRowDocument(a)
		b.azureRows[a.ID] = a
	}
	return out, nil
}

func (b *accessBundle) current() (*models.IGAGovAccessPolicyVersion, igagov.AccessIntent) {
	var in igagov.AccessIntent
	for i := len(b.versions) - 1; i >= 0; i-- {
		if b.versions[i].Status == models.AccessVersionApplied {
			_ = json.Unmarshal(b.versions[i].Intent, &in)
			return &b.versions[i], in
		}
	}
	return nil, in
}

// accessEnded is whether the console shows the policy as ended: End was
// pressed (lifecycle archived) or its end time has passed. Delete follows this
// status, not the stored lifecycle, because nothing archives a policy that
// expires on its own.
func accessEnded(b *accessBundle, now time.Time) bool {
	status, _, _, _ := accessStatus(b, now)
	return status == AccessStatusEnded || status == AccessStatusEnding
}

// accessDeleted is whether the row's own record says AuthSec deleted its AWS
// policy, which it does only when removing the row: nothing was left behind.
func accessDeleted(r models.IGAGovTempGrant) bool {
	var ops []struct {
		Op, Outcome string
		Read        struct {
			PolicyPresent bool `json:"policy_present"`
		}
	}
	_ = json.Unmarshal(r.Ops, &ops)
	for _, o := range ops {
		if o.Op == "DeletePolicy" && (o.Outcome == "ok" || o.Outcome == "resolved_by_read" && !o.Read.PolicyPresent) {
			return true
		}
	}
	return false
}

func accessTerminal(state string) bool {
	switch state {
	case models.R2StateExpired, models.R2StateRevoked, models.R2StateFailed, models.R2StateRejected, models.R2StateCancelled:
		return true
	}
	return false
}

// status works out the UI status from the lifecycle, the current version's
// deployments and the window.
// accessRemovingText is the status reason while a policy comes out of the
// cloud.
func accessRemovingText(b *accessBundle, in igagov.AccessIntent) string {
	if len(b.k8sRows) > 0 {
		return "putting ServiceAccounts back into their bindings"
	}
	if len(b.azureRows) == 0 {
		return "removing from AWS"
	}
	if in.Effect == igagov.AccessEffectBlock {
		return "restoring access in Azure"
	}
	return "removing from Azure"
}

func accessStatus(b *accessBundle, now time.Time) (status, reason, endReason string, endedAt *time.Time) {
	cur, in := b.current()
	latestEnd := func(rows []models.IGAGovTempGrant) *time.Time {
		var t *time.Time
		for _, r := range rows {
			if r.EndedAt != nil && (t == nil || r.EndedAt.After(*t)) {
				t = r.EndedAt
			}
		}
		return t
	}
	removing := false
	for _, r := range b.rows {
		if !accessTerminal(r.State) {
			removing = removing || r.EndReason != ""
		}
	}
	switch b.pol.Lifecycle {
	case "archived":
		// The later of End (nothing writes an archived policy again but
		// Delete) and the last removal: a pause or a failure before End had
		// already ended the rows.
		t := latestEnd(b.rows)
		if u := b.pol.UpdatedAt; t == nil || u.After(*t) {
			t = &u
		}
		if removing {
			return AccessStatusEnding, accessRemovingText(b, in), accessEndEnded, nil
		}
		return AccessStatusEnded, "", accessEndEnded, t
	case "paused":
		if removing {
			return AccessStatusPaused, accessRemovingText(b, in), "", nil
		}
		return AccessStatusPaused, "", "", nil
	}
	var rows []models.IGAGovTempGrant
	if cur != nil {
		for _, r := range b.rows {
			if r.VersionID != nil && *r.VersionID == cur.ID {
				rows = append(rows, r)
			}
		}
	}
	if len(rows) == 0 {
		return AccessStatusFailed, "no deployment exists for the current version", "", nil
	}
	// The newest generation of rows (a Resume deploys the version again). In
	// Kubernetes a role has a row per binding, all written at once.
	gen := map[string]models.IGAGovTempGrant{}
	var k8sNewest time.Time
	for _, r := range rows {
		if _, ok := b.k8sRows[r.ID]; ok && r.CreatedAt.After(k8sNewest) {
			k8sNewest = r.CreatedAt
		}
	}
	for _, r := range rows {
		key := r.RoleID
		if a, ok := b.k8sRows[r.ID]; ok {
			if r.CreatedAt.Before(k8sNewest) {
				continue
			}
			key += " " + k8sBindingRef(a)
		}
		gen[key] = r
	}
	ended := in.EndsAt != nil && !now.Before(*in.EndsAt)
	var failed, applying, drift []string
	allEnded, expired := true, true
	for _, r := range gen {
		state := r.State
		if r.EndReason == r2EndReasonFailed && !accessTerminal(state) {
			state = models.R2StateFailed // it failed; AuthSec is undoing it
		}
		switch state {
		case models.R2StateFailed:
			failed = append(failed, r.RoleARN+": "+r.StateReason)
		case models.R2StateApproved, models.R2StateDeploying, models.R2StateOutcomeUnknown:
			// An Azure or Kubernetes row waits approved until its start: that
			// is scheduled, not applying. An AWS row is put in place at once
			// (its document carries the start), so one still approved is
			// applying.
			_, az := b.azureRows[r.ID]
			_, k8s := b.k8sRows[r.ID]
			if (az || k8s) && r.State == models.R2StateApproved && r.StartsAt != nil && now.Before(*r.StartsAt) {
				break
			}
			applying = append(applying, r.RoleARN)
		case models.R2StateActive:
			if r.Drift != "" && r.Drift != R2ReasonAttachedElsewhere {
				drift = append(drift, r.RoleARN+": "+r.Drift)
			}
		}
		if !accessTerminal(r.State) {
			allEnded = false
		}
		if r.EndReason != r2EndReasonExpired && r.EndReason != r2EndReasonNeverDeployed {
			expired = false
		}
	}
	sort.Strings(failed)
	sort.Strings(applying)
	sort.Strings(drift)
	switch {
	case allEnded && (expired || ended):
		// Not before its window did: a row that failed earlier had already
		// ended by then.
		t := latestEnd(rows)
		if ended && (t == nil || t.Before(*in.EndsAt)) {
			t = in.EndsAt
		}
		return AccessStatusEnded, "", r2EndReasonExpired, t
	case ended:
		return AccessStatusEnding, accessRemovingText(b, in), r2EndReasonExpired, nil
	case len(failed) > 0:
		return AccessStatusFailed, strings.Join(failed, "; "), "", nil
	case len(applying) > 0:
		return AccessStatusApplying, "applying to " + strings.Join(applying, ", "), "", nil
	case len(drift) > 0:
		return AccessStatusDrift, strings.Join(drift, "; "), "", nil
	case in.StartsAt != nil && now.Before(*in.StartsAt):
		return AccessStatusScheduled, "", "", nil
	}
	return AccessStatusActive, "", "", nil
}

// accessRowReasons is what a deployment row's reason says: a problem (it
// failed, its write had no answer, it drifted, or it is being undone because
// it failed), or why a row that is still moving waits or is retried.
func accessRowReasons(r models.IGAGovTempGrant) (problem, waiting string) {
	switch r.State {
	case models.R2StateFailed, models.R2StateOutcomeUnknown:
		return r.StateReason, ""
	case models.R2StateActive:
		switch {
		case strings.HasPrefix(r.StateReason, k8sWaiting):
			return "", r.StateReason // the agent has yet to take the subject out again
		case r.Drift != "":
			return r.StateReason, ""
		}
	case models.R2StateExpiring:
		if r.EndReason == r2EndReasonFailed {
			return r.StateReason, ""
		}
		return "", r.StateReason
	case models.R2StateApproved, models.R2StateDeploying:
		return "", r.StateReason
	}
	return "", ""
}

// What a finished deployment's removal left behind.
const (
	// accessLeftBlocked: the agent could not put the ServiceAccount back.
	accessLeftBlocked = "still_blocked"
	// accessLeftElsewhere: the AWS policy is attached to another identity too,
	// so it was detached from this role only.
	accessLeftElsewhere = "attached_elsewhere"
	// accessLeftInCloud: the AWS policy's document was changed outside
	// AuthSec, so it was detached, not deleted.
	accessLeftInCloud = "left_in_cloud"
	// accessLeftAttached: the AWS policy lost or changed the tags that mark it
	// as AuthSec's, so it was not detached and the role still has it.
	accessLeftAttached = "still_attached"
)

// accessRowLeft is what a finished row's removal left behind, "" for nothing.
// A finished AWS row's drift is what its removal found.
func accessRowLeft(r models.IGAGovTempGrant) string {
	switch {
	case !accessTerminal(r.State):
	case r.EndReason == k8sEndRestoreFailed || strings.HasPrefix(r.StateReason, k8sNotPutBack):
		return accessLeftBlocked
	case r.Drift == R2ReasonAttachedElsewhere:
		return accessLeftElsewhere
	case r.Drift == R2ReasonDocumentChanged:
		return accessLeftInCloud
	case r.Drift == R2ReasonStillAttached:
		return accessLeftAttached
	}
	return ""
}

// views builds the views of bundles; detail adds deployments, documents and
// versions.
func (s *GovAccess) views(ctx context.Context, ws uuid.UUID, bs []*accessBundle, detail bool) ([]AccessPolicyView, error) {
	now := s.now().UTC()
	var out []AccessPolicyView
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(db *gorm.DB) error {
		var err error
		out, err = s.viewsTx(ctx, db, ws, bs, detail, now)
		return err
	})
	return out, err
}

func (s *GovAccess) viewsTx(ctx context.Context, db *gorm.DB, ws uuid.UUID, bs []*accessBundle, detail bool, now time.Time) ([]AccessPolicyView, error) {
	// Names: creators (a record keeps its author's after they leave) and role
	// identities.
	var users []uuid.UUID
	idents := map[uuid.UUID]bool{}
	for _, b := range bs {
		users = append(users, b.pol.CreatedBy)
		for _, v := range b.versions {
			users = append(users, v.CreatedBy)
		}
		_, in := b.current()
		for _, r := range in.Roles {
			if id, err := uuid.Parse(r.IdentityAccountID); err == nil {
				idents[id] = true
			}
		}
	}
	people, err := WorkspaceMemberDirectory{}.PeopleNamed(db, ws, users)
	if err != nil {
		return nil, err
	}
	nameOf := func(u uuid.UUID) AccessUserRef {
		m := people[u]
		n := strings.TrimSpace(m.Name) // sign-up once stored " " for no name
		if n == "" {
			n = m.Email
		}
		return AccessUserRef{ID: u, Name: n}
	}
	ids := make([]uuid.UUID, 0, len(idents))
	for id := range idents {
		ids = append(ids, id)
	}
	type identRow struct {
		ID          uuid.UUID
		DisplayName string
		AccountKind string
	}
	var irows []identRow
	if len(ids) > 0 {
		if err := db.Table("iga_identity_accounts").Select("id, display_name, account_kind").Where("workspace_id = ? AND id IN ?", ws, ids).
			Scan(&irows).Error; err != nil {
			return nil, err
		}
	}
	identName, identKind := map[uuid.UUID]string{}, map[uuid.UUID]string{}
	for _, r := range irows {
		identName[r.ID], identKind[r.ID] = r.DisplayName, r.AccountKind
	}
	usedBy, err := usedByTx(db, ws, ids)
	if err != nil {
		return nil, err
	}
	// Bucket ARNs of the resources.
	resIDs := map[string]bool{}
	for _, b := range bs {
		_, in := b.current()
		resIDs[in.Resource.ResourceID] = true
	}
	var rids []string
	for id := range resIDs {
		if id != "" {
			rids = append(rids, id)
		}
	}
	var resRows []models.IGAResource
	if len(rids) > 0 {
		if err := db.Where("workspace_id = ? AND id IN ?", ws, rids).Find(&resRows).Error; err != nil {
			return nil, err
		}
		if len(resRows) < len(rids) {
			// The rest may be discovered agents named by their workload id.
			found := map[string]bool{}
			for _, r := range resRows {
				found[r.ID.String()] = true
			}
			var rest []string
			for _, id := range rids {
				if !found[id] {
					rest = append(rest, id)
				}
			}
			wl, err := accessWorkloadRows(db, ws, rest)
			if err != nil {
				return nil, err
			}
			resRows = append(resRows, wl...)
			if ok, _ := K8sAccessSchemaStatus(db); ok && len(wl) < len(rest) {
				kr, err := accessK8sRoleRows(db, ws, rest)
				if err != nil {
					return nil, err
				}
				resRows = append(resRows, kr...)
			}
		}
	}
	resARN := map[string]string{}
	resRow := map[string]models.IGAResource{}
	for _, r := range resRows {
		resARN[r.ID.String()] = r.DisplayName
		resRow[r.ID.String()] = r
	}

	out := make([]AccessPolicyView, 0, len(bs))
	for _, b := range bs {
		cur, in := b.current()
		v := AccessPolicyView{ID: b.pol.ID, Name: b.pol.Name, Reason: b.pol.Purpose, Effect: in.Effect, Access: in.Access,
			StartsAt: in.StartsAt, EndsAt: in.EndsAt, Lifecycle: b.pol.Lifecycle, CreatedBy: nameOf(b.pol.CreatedBy),
			CreatedAt: b.pol.CreatedAt, UpdatedAt: b.pol.UpdatedAt, Roles: []AccessRoleView{}}
		if v.Access == nil {
			v.Access = []string{}
		}
		if cur != nil {
			v.VersionNo = cur.VersionNo
		}
		v.Status, v.StatusReason, v.EndReason, v.EndedAt = accessStatus(b, now)
		// Nothing archives a policy that expires on its own, so its stored
		// lifecycle stays "active". Report what the status says: it is ended.
		if v.Status == AccessStatusEnded && v.Lifecycle == "active" {
			v.Lifecycle = "archived"
		}
		t, terr := igagov.ParseAWSAccessTarget(resARN[in.Resource.ResourceID], in.Resource.Prefix)
		v.Resource = AccessResourceView{ResourceID: in.Resource.ResourceID, Prefix: in.Resource.Prefix, Provider: models.ProviderAWS}
		rr := resRow[in.Resource.ResourceID]
		v.Resource.Kind = rr.ResourceKind
		switch {
		case rr.Provider == models.ProviderK8s || len(b.k8sRows) > 0:
			v.Resource.Provider, v.Resource.ResourceType, v.Resource.Prefix = models.ProviderK8s, accessTypeK8sRole, ""
			v.Resource.ARN = rr.SourceKey
			if k, ok := k8sgraph.ParseKey(rr.SourceKey); ok {
				v.Resource.Name, v.Resource.AccountID = k8sRoleLabel(k), k.Cluster
			}
			for _, a := range b.k8sRows {
				if v.Resource.Name == "" {
					v.Resource.Name = a.RoleName
				}
				v.Resource.AccountID = a.Cluster
			}
		case rr.Provider == models.ProviderAzure || len(b.azureRows) > 0:
			v.Resource.Provider, v.Resource.Name, v.Resource.ResourceType = models.ProviderAzure, rr.DisplayName, accessTypeAzure
			v.Resource.Prefix = ""
			v.Resource.ARN = azureARMIDOfKey(rr.SourceKey)
			for _, a := range b.azureRows {
				if v.Resource.ARN == "" {
					v.Resource.ARN = a.Scope
				}
				v.Resource.AccountID = a.SubscriptionID
			}
		case terr == nil:
			kind := v.Resource.Kind
			v.Resource = accessResourceOf(in.Resource.ResourceID, t)
			v.Resource.Kind = kind
		default:
			v.Resource.ARN, v.Resource.Name = resARN[in.Resource.ResourceID], resARN[in.Resource.ResourceID]
		}
		// Roles: the intent's, with the ARN and account from its deployments.
		arnOf := map[uuid.UUID]models.IGAGovTempGrant{}
		for _, r := range b.rows {
			arnOf[r.IdentityAccountID] = r
		}
		for _, r := range in.Roles {
			id, _ := uuid.Parse(r.IdentityAccountID)
			rv := AccessRoleView{IdentityAccountID: id, Name: identName[id], Kind: identKind[id], UsedBy: usedBy[id]}
			if rv.UsedBy == nil {
				rv.UsedBy = []AccessWorkloadRef{}
			}
			if g, ok := arnOf[id]; ok {
				if a, ok := b.k8sRows[g.ID]; ok {
					rv.AccountID = a.Cluster
					if rv.Name == "" {
						rv.Name = k8sSubjectName(a)
					}
				} else if a, az := b.azureRows[g.ID]; az {
					rv.AccountID = a.SubscriptionID
					if rv.Name == "" {
						rv.Name = a.PrincipalName
					}
				} else {
					rv.ARN, rv.AccountID = g.RoleARN, g.AccountID
					if rv.Name == "" {
						rv.Name = roleNameOfARN(g.RoleARN)
					}
				}
			}
			if v.Resource.AccountID == "" {
				v.Resource.AccountID = rv.AccountID
			}
			v.Roles = append(v.Roles, rv)
		}
		if detail {
			verNo := map[uuid.UUID]int{}
			v.Versions = []AccessVersionView{}
			for i := len(b.versions) - 1; i >= 0; i-- {
				x := b.versions[i]
				verNo[x.ID] = x.VersionNo
				v.Versions = append(v.Versions, AccessVersionView{VersionNo: x.VersionNo, CreatedBy: nameOf(x.CreatedBy),
					CreatedAt: x.CreatedAt, IntentHash: x.IntentHash, Status: x.Status})
			}
			v.Deployments = []AccessDeploymentView{}
			v.Documents = []AccessDocumentView{}
			docs := map[string]json.RawMessage{}
			// Newest first: by ServiceAccount and binding, whether a newer row
			// shows it has been back since an older one couldn't put it back.
			wasBack := map[string]bool{}
			for i := len(b.rows) - 1; i >= 0; i-- {
				r := b.rows[i]
				name := identName[r.IdentityAccountID]
				if name == "" {
					name = roleNameOfARN(r.RoleARN)
				}
				problem, waiting := accessRowReasons(r)
				no := 0
				if r.VersionID != nil {
					no = verNo[*r.VersionID]
				}
				awsARN, target, left := r.PolicyARN, r.PolicyARN, accessRowLeft(r)
				if a, az := b.azureRows[r.ID]; az {
					awsARN, target = "", a.Scope
					if name == "" || name == r.RoleARN {
						name = a.PrincipalName
					}
				}
				if a, ok := b.k8sRows[r.ID]; ok {
					awsARN, target = "", k8sBindingRef(a)
					if name == "" || name == r.RoleARN {
						name = k8sSubjectName(a)
					}
					key := k8sSubjectName(a) + " " + target
					if left == accessLeftBlocked && wasBack[key] {
						left = ""
					}
					var rm k8sRemoved
					_ = json.Unmarshal(a.Removed, &rm)
					// The row took it out again, or put it back at its own end
					// (a finished row says why when it did not).
					putBack := accessTerminal(a.State) && a.State != models.R2StateFailed && rm.BindingUID != "" && a.StateReason == ""
					wasBack[key] = wasBack[key] || rm.Removed || putBack
				}
				v.Deployments = append(v.Deployments, AccessDeploymentView{IdentityAccountID: r.IdentityAccountID, RoleName: name,
					VersionNo: no, State: r.State, AWSPolicyARN: awsARN, TargetRef: target, DocumentHash: r.DocumentHash, DeployedAt: r.DeployedAt,
					VerifiedAt: r.VerifiedAt, LastReadbackAt: r.LastReadbackAt, Drift: r.Drift, Error: problem, StateReason: waiting,
					Left: left, EndReason: r.EndReason, CreatedAt: r.CreatedAt})
				if cur != nil && r.VersionID != nil && *r.VersionID == cur.ID {
					if d, ok := b.azureDocs[r.DocumentHash]; ok {
						docs[r.DocumentHash] = d
					}
					if _, ok := docs[r.DocumentHash]; !ok {
						text, err := r2Document(db, ws, r.DocumentHash)
						if err != nil {
							return nil, err
						}
						docs[r.DocumentHash] = json.RawMessage(text)
					}
					v.Documents = append(v.Documents, AccessDocumentView{IdentityAccountID: r.IdentityAccountID, RoleName: name,
						PolicyName: r.PolicyName, Document: docs[r.DocumentHash]})
				}
			}
			v.Documents = dedupeDocs(v.Documents)
		}
		out = append(out, v)
	}
	return out, nil
}

// dedupeDocs keeps one document per role (the newest generation first).
func dedupeDocs(in []AccessDocumentView) []AccessDocumentView {
	seen := map[uuid.UUID]bool{}
	out := make([]AccessDocumentView, 0, len(in))
	for _, d := range in {
		if !seen[d.IdentityAccountID] {
			seen[d.IdentityAccountID] = true
			out = append(out, d)
		}
	}
	return out
}

// Get is GET /:id (404 across workspaces and families).
func (s *GovAccess) Get(ctx context.Context, ws, id uuid.UUID) (*AccessPolicyView, error) {
	if _, err := s.policy(ctx, ws, id); err != nil {
		return nil, err
	}
	bs, err := s.bundles(ctx, ws, []uuid.UUID{id}, "")
	if err != nil {
		return nil, err
	}
	if len(bs) == 0 {
		return nil, GovNotFound()
	}
	vs, err := s.views(ctx, ws, bs, true)
	if err != nil {
		return nil, err
	}
	return &vs[0], nil
}

// AccessListQuery is GET /.
type AccessListQuery struct {
	Status, Effect, Q, ResourceID, IdentityAccountID, Cursor, Provider string
	Limit                                                              int
}

// AccessListPage is one page of the list. Truncated: the workspace has more
// than accessMaxList policies matching q, and only the newest were read
// (status is worked out per policy, so the filters run over those).
type AccessListPage struct {
	Policies  []AccessPolicyView
	Next      string
	Truncated bool
}

// List is GET / (newest first; filters on status, effect, q, resource and
// role; an opaque offset cursor).
func (s *GovAccess) List(ctx context.Context, ws uuid.UUID, q AccessListQuery) ([]AccessPolicyView, string, error) {
	pg, err := s.ListPage(ctx, ws, q)
	if err != nil {
		return nil, "", err
	}
	return pg.Policies, pg.Next, nil
}

// ListPage is List, saying whether the read stopped at accessMaxList.
func (s *GovAccess) ListPage(ctx context.Context, ws uuid.UUID, q AccessListQuery) (*AccessListPage, error) {
	if q.Limit <= 0 || q.Limit > MaxGovPage {
		q.Limit = 50
	}
	q.Provider = strings.ToLower(strings.TrimSpace(q.Provider))
	if q.Provider != "" && q.Provider != models.ProviderAWS && q.Provider != models.ProviderAzure && q.Provider != models.ProviderK8s {
		return nil, GovBadParam("provider", "provider is aws, azure or k8s.")
	}
	off := 0
	if q.Cursor != "" {
		raw, err := base64.RawURLEncoding.DecodeString(q.Cursor)
		if err == nil {
			off, err = strconv.Atoi(strings.TrimPrefix(string(raw), "o:"))
		}
		if err != nil || off < 0 {
			return nil, GovBadParam("cursor", "Malformed cursor.")
		}
	}
	bs, err := s.bundles(ctx, ws, nil, q.Q)
	if err != nil {
		return nil, err
	}
	truncated := false
	if len(bs) >= accessMaxList {
		var n int64
		if err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(db *gorm.DB) error {
			return accessPolicyQuery(db, ws, q.Q).Model(&models.IGAGovPolicy{}).Count(&n).Error
		}); err != nil {
			return nil, err
		}
		truncated = n > accessMaxList
	}
	vs, err := s.views(ctx, ws, bs, false)
	if err != nil {
		return nil, err
	}
	effect := strings.ToLower(strings.TrimSpace(q.Effect))
	filtered := make([]AccessPolicyView, 0, len(vs))
	for _, v := range vs {
		if q.Status != "" && v.Status != q.Status {
			continue
		}
		if q.Provider != "" && v.Resource.Provider != q.Provider {
			continue
		}
		if effect != "" && v.Effect != effect {
			continue
		}
		if q.ResourceID != "" && !strings.EqualFold(v.Resource.ResourceID, q.ResourceID) {
			continue
		}
		if q.IdentityAccountID != "" {
			hit := false
			for _, r := range v.Roles {
				hit = hit || strings.EqualFold(r.IdentityAccountID.String(), q.IdentityAccountID)
			}
			if !hit {
				continue
			}
		}
		filtered = append(filtered, v)
	}
	if off > len(filtered) {
		off = len(filtered)
	}
	end := off + q.Limit
	next := ""
	if end < len(filtered) {
		next = base64.RawURLEncoding.EncodeToString([]byte("o:" + strconv.Itoa(end)))
	} else {
		end = len(filtered)
	}
	return &AccessListPage{Policies: filtered[off:end], Next: next, Truncated: truncated}, nil
}

// AccessEventView is one history row.
type AccessEventView struct {
	ID         int64           `json:"id"`
	OccurredAt time.Time       `json:"occurred_at"`
	Event      string          `json:"event"`
	ActorKind  string          `json:"actor_kind"`
	ActorID    string          `json:"actor_id"`
	Payload    json.RawMessage `json:"payload"`
}

// Events is GET /:id/events (newest first, at most 500).
func (s *GovAccess) Events(ctx context.Context, ws, id uuid.UUID) ([]AccessEventView, error) {
	var rows []models.IGAGovEvent
	if err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(db *gorm.DB) error {
		if _, err := s.loadPolicy(db, ws, id, false); err != nil {
			return err
		}
		return db.Where("workspace_id = ? AND policy_id = ? AND event LIKE ?", ws, id, "access_policy.%").
			Order("id DESC").Limit(500).Find(&rows).Error
	}); err != nil {
		return nil, err
	}
	out := make([]AccessEventView, 0, len(rows))
	for _, r := range rows {
		out = append(out, AccessEventView{ID: r.ID, OccurredAt: r.OccurredAt, Event: r.Event, ActorKind: r.ActorKind,
			ActorID: r.ActorID, Payload: json.RawMessage(r.Payload)})
	}
	return out, nil
}

// accessRow is an access deployment row for the R2 engine.
func accessRow(g *models.IGAGovTempGrant) r2Row {
	row := grantRow(g)
	row.Kind = r2AccessKind
	row.Extra = map[string]string{}
	if g.PolicyID != nil {
		row.Extra[igagov.TagAccessPolicy] = g.PolicyID.String()
	}
	if g.VersionID != nil {
		row.Extra[igagov.TagAccessVersion] = g.VersionID.String()
	}
	return row
}
