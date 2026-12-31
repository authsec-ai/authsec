package services

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/awsremediate"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

// The fixes that close exposures (SPEC-authsec-iga-backend.md §7.2, §7.1
// Cognito row; SecOps batch 3, track c6), as W8 remediation kinds: planned,
// moded (write with a verified remediation role on template 2026-11-27 or
// later; prepared otherwise), applied at tier 4 with a second person, read
// back and proven exactly as the other kinds (agent_remediation*.go). Each
// step records the before-state, the readback and a prepared rollback.
//
//	cognito_disable_self_signup      user pool ARN; UpdateUserPool admin-only
//	                                 sign-up. Verified only when a SignUp
//	                                 attempt after the change is refused;
//	                                 otherwise applied and INCONCLUSIVE.
//	cognito_disable_unauthenticated  identity pool ARN; UpdateIdentityPool
//	                                 AllowUnauthenticatedIdentities=false.
//	cognito_set_identity_pool_roles  identity pool ARN, detail.roles
//	                                 {authenticated?, unauthenticated?}: the
//	                                 roles after the change (one left out is
//	                                 removed); role mappings are kept. ALWAYS
//	                                 a prepared change since template
//	                                 2026-12-01 (DECISION F3-3: it needs
//	                                 iam:PassRole, which IAM cannot limit to
//	                                 the pool's own roles).
//	s3_block_public_access           bucket ARN; every Block Public Access
//	                                 flag of the bucket on.
//	iam_delete_user                  IAM user ARN (a user an attacker
//	                                 created). ALWAYS a prepared change
//	                                 (DECISION C6-6): AuthSec never deletes a
//	                                 user. Its "apply" asks a second person
//	                                 holding governance:approve to approve
//	                                 the prepared change (pending change
//	                                 remediation.approve_prepared); it is
//	                                 proven only once approved, DeleteUser is
//	                                 in CloudTrail and a read shows the user
//	                                 gone.
//
// DECISION C6-9: the safe default for an identity pool that hands a role to
// guests is cognito_disable_unauthenticated (one flag, its roles stay
// mapped, the rollback restores exactly the previous setting);
// cognito_set_identity_pool_roles is offered as the alternative when guests
// are wanted but must get nothing (or a narrower role).

// Exposure-fix remediation kinds.
const (
	RemediationCognitoSignUp   = "cognito_disable_self_signup"
	RemediationCognitoUnauth   = "cognito_disable_unauthenticated"
	RemediationCognitoSetRoles = "cognito_set_identity_pool_roles"
	RemediationS3BlockPublic   = "s3_block_public_access"
	RemediationIAMDeleteUser   = "iam_delete_user"
)

// Mode reasons and codes of the exposure fixes.
const (
	RemReasonTemplateOutdated      = "remediation_template_outdated"
	RemReasonDeleteUserPrepared    = "delete_user_prepared_only"
	RemCodeNothingToFix            = "nothing_to_fix"
	PendingChangeKindPreparedApprv = "remediation.approve_prepared"
	exposureFixesHead              = "267"
)

var exposureFixKinds = []string{RemediationCognitoSignUp, RemediationCognitoUnauth, RemediationCognitoSetRoles,
	RemediationS3BlockPublic, RemediationIAMDeleteUser}

func init() {
	RemediationKinds = append(RemediationKinds, exposureFixKinds...)
	RemediationWriters["aws"] = RemediationWriters["aws"] + "; exposure fixes (Cognito sign-up off, identity pool guests off, S3 Block Public Access) " +
		"need remediation template " + awsdiscovery.ExposureFixTemplateVersion + "; changing an identity pool's roles is always a prepared change; " +
		"deleting an IAM user is always a prepared change approved by a second person"
	registerPendingChangeKind(PendingChangeKindPreparedApprv, applyPreparedApproval)
}

func isExposureFixKind(k string) bool { return oneOf(k, exposureFixKinds) }

// exposureFixesAvailable checks migration 267 (the kind CHECK admits the
// fixes).
func exposureFixesAvailable(tx *gorm.DB) bool {
	var def string
	// TENANT-EXEMPT: reads the Postgres catalog only (a CHECK constraint's text), no workspace data.
	_ = tx.Raw(`SELECT COALESCE(pg_get_constraintdef(oid), '') FROM pg_constraint WHERE conname = 'agent_remediation_kind_check'
	    AND conrelid = to_regclass('public.agent_remediation')`).Scan(&def).Error
	return strings.Contains(def, RemediationIAMDeleteUser)
}

func arnParts(arn string) []string { return strings.SplitN(arn, ":", 6) }

// planExposureFixDB validates the target, finds its account's connector and
// reads the stored inventory (used when the discovery role cannot be).
func (s *RemediationService) planExposureFixDB(tx *gorm.DB, ws uuid.UUID, p *remPlan) error {
	if !exposureFixesAvailable(tx) {
		return govErr(http.StatusServiceUnavailable, GovCodeRemediationUnavailable, "The exposure fixes need migration "+exposureFixesHead+".", nil)
	}
	if p.targetProvider != "aws" {
		return GovBadParam("target.provider", p.kind+" targets an AWS resource.")
	}
	parts := arnParts(p.targetRef)
	if len(parts) != 6 || parts[0] != "arn" {
		return GovBadParam("target.ref", "target.ref must be an AWS ARN.")
	}
	p.partition = parts[1]
	switch p.kind {
	case RemediationCognitoSignUp:
		if parts[2] != "cognito-idp" || !strings.HasPrefix(parts[5], "userpool/") {
			return GovBadParam("target.ref", "target.ref must be a Cognito user pool ARN.")
		}
		p.targetKind, p.account = "cognito_user_pool", parts[4]
		var rows []struct {
			SelfSignUp bool
		}
		if err := tx.Raw(`SELECT self_sign_up FROM cloud_cognito_user_pool WHERE workspace_id = ? AND arn = ?`, ws, p.targetRef).Scan(&rows).Error; err != nil {
			return err
		}
		if len(rows) > 0 {
			p.detail["_stored_admin_only"] = !rows[0].SelfSignUp
		}
		var linked []string
		if err := tx.Raw(`SELECT DISTINCT ip.arn FROM cloud_cognito_identity_pool ip, jsonb_array_elements(ip.providers) pr
		    WHERE ip.workspace_id = ? AND pr->>'user_pool_arn' = ? ORDER BY ip.arn`, ws, p.targetRef).Scan(&linked).Error; err != nil {
			return err
		}
		p.collateral.Loses = []string{"self sign-up"}
		p.collateral.Notes = append(p.collateral.Notes, "New users can no longer sign themselves up: administrators create them (AdminCreateUser). "+
			"Existing users, their sessions and their tokens are unchanged.")
		if len(linked) > 0 {
			p.collateral.Notes = append(p.collateral.Notes, "Identity pools fed by this user pool: "+strings.Join(linked, ", ")+".")
		}
	case RemediationCognitoUnauth, RemediationCognitoSetRoles:
		if parts[2] != "cognito-identity" || !strings.HasPrefix(parts[5], "identitypool/") {
			return GovBadParam("target.ref", "target.ref must be a Cognito identity pool ARN.")
		}
		p.targetKind, p.account = "cognito_identity_pool", parts[4]
		var rows []struct {
			Name                   string
			AllowUnauthenticated   bool
			AuthenticatedRoleARN   string
			UnauthenticatedRoleARN string
		}
		if err := tx.Raw(`SELECT name, allow_unauthenticated, authenticated_role_arn, unauthenticated_role_arn FROM cloud_cognito_identity_pool
		    WHERE workspace_id = ? AND arn = ?`, ws, p.targetRef).Scan(&rows).Error; err != nil {
			return err
		}
		if len(rows) > 0 {
			p.detail["_stored_name"], p.detail["_stored_guests"] = rows[0].Name, rows[0].AllowUnauthenticated
			p.detail["_stored_roles"] = map[string]any{}
			if rows[0].AuthenticatedRoleARN != "" {
				p.detail["_stored_roles"].(map[string]any)["authenticated"] = rows[0].AuthenticatedRoleARN
			}
			if rows[0].UnauthenticatedRoleARN != "" {
				p.detail["_stored_roles"].(map[string]any)["unauthenticated"] = rows[0].UnauthenticatedRoleARN
			}
		}
		if p.kind == RemediationCognitoUnauth {
			p.collateral.Loses = []string{"guests: anyone who uses the pool without signing in"}
			p.collateral.Notes = append(p.collateral.Notes, "Apps that use guest access stop getting AWS credentials. Signed-in users are unchanged; "+
				"the pool's roles stay mapped.")
			break
		}
		raw, ok := p.detail["roles"].(map[string]any)
		if !ok {
			return GovBadParam("target.detail.roles", "target.detail.roles is required: the roles after the change ({authenticated?, unauthenticated?}).")
		}
		for k, v := range raw {
			sv, _ := v.(string)
			if k != "authenticated" && k != "unauthenticated" {
				return GovBadParam("target.detail.roles", "roles may name only authenticated and unauthenticated.")
			}
			pr, err := awsremediate.PrincipalOf(sv)
			if sv != "" && (err != nil || pr.Kind != awsremediate.PrincipalRole) {
				return GovBadParam("target.detail.roles", "each role must be an IAM role ARN.")
			}
			if _, acct := awsremediate.ARNAccount(sv); sv != "" && acct != p.account {
				return GovBadParam("target.detail.roles", "each role must be in the identity pool's account.")
			}
		}
		p.collateral.Notes = append(p.collateral.Notes, "Users of the pool get the new roles from their next credentials; credentials already issued "+
			"stay valid until they expire. Role mappings are kept.")
	case RemediationS3BlockPublic:
		if parts[2] != "s3" || parts[3] != "" || parts[4] != "" || parts[5] == "" || strings.Contains(parts[5], "/") {
			return GovBadParam("target.ref", "target.ref must be an S3 bucket ARN (arn:aws:s3:::name).")
		}
		// target_kind admits [a-z_] only (230).
		p.targetKind = "storage_bucket"
		var rows []struct {
			AccountID   string
			Region      string
			BucketName  string
			BucketBlock string
		}
		if err := tx.Raw(`SELECT account_id, region, bucket_name, bucket_block::text AS bucket_block FROM cloud_s3_public_access
		    WHERE workspace_id = ? AND bucket_arn = ?`, ws, p.targetRef).Scan(&rows).Error; err != nil {
			return err
		}
		if len(rows) == 0 {
			// A bucket the exposure scan never read: not this workspace's to fix.
			return GovNotFound()
		}
		p.account = rows[0].AccountID
		p.detail["_bucket"], p.detail["_region"], p.detail["_stored_block"] = rows[0].BucketName, rows[0].Region, rows[0].BucketBlock
		p.collateral.Loses = []string{"public (anonymous) access through the bucket policy and ACLs"}
		p.collateral.Notes = append(p.collateral.Notes, "Anything relying on anonymous access breaks: a public website, public downloads, "+
			"pre-signed-free sharing. Access by named principals is unchanged.")
	case RemediationIAMDeleteUser:
		pr, err := awsremediate.PrincipalOf(p.targetRef)
		if err != nil || pr.Kind != awsremediate.PrincipalUser {
			return GovBadParam("target.ref", "target.ref must be an IAM user ARN.")
		}
		p.targetKind, p.account = "iam_user", parts[4]
		id, err := remIdentityByARN(tx, ws, p.targetRef)
		if err != nil {
			return err
		}
		if id == nil {
			return GovNotFound()
		}
		p.forcePrepared = RemReasonDeleteUserPrepared
		p.collateral.Principals = []CollateralPrincipal{{ARN: id.NativeID, Kind: id.Kind, Reason: "deleted"}}
		wls, agents, err := remWorkloadsOn(tx, ws, id.ID, id.NativeID)
		if err != nil {
			return err
		}
		p.collateral.Workloads, p.collateral.Agents = nonNilWL(wls), nonNilIDs(agents)
		p.collateral.Loses = []string{"*"}
		// Evidence that the attacker created it (DECISION C6-10: shown to the
		// second person, not required -- a CreateUser outside the evidence
		// window still deserves a deletion).
		var ev []struct {
			ID        uuid.UUID
			EventTime time.Time
			Principal string
		}
		if remHasRelation(tx, "agent_evidence_event") {
			if err := tx.Raw(`SELECT id, event_time, principal FROM agent_evidence_event WHERE workspace_id = ? AND event_source = 'iam.amazonaws.com'
			    AND event_name = 'CreateUser' AND outcome = 'success' AND account_id = ?
			    AND (body->'request_facts'->>'user_name' = ? OR strpos(body::text, ?) > 0) ORDER BY event_time DESC LIMIT 1`,
				ws, p.account, pr.Name, `"`+pr.Name+`"`).Scan(&ev).Error; err != nil {
				return err
			}
		}
		if len(ev) > 0 {
			p.detail["_created_by"] = map[string]any{"evidence_id": ev[0].ID, "event_time": ev[0].EventTime.UTC(), "principal": ev[0].Principal}
			p.collateral.Notes = append(p.collateral.Notes, "CreateUser by "+ev[0].Principal+" at "+ev[0].EventTime.UTC().Format(time.RFC3339)+" (evidence "+ev[0].ID.String()+").")
		} else {
			p.collateral.Notes = append(p.collateral.Notes, "No CreateUser record of this user is in the evidence store: the second person decides whether it is the attacker's.")
		}
		p.collateral.Notes = append(p.collateral.Notes, "AuthSec never deletes a user: a second person approves this prepared change, then a person runs it.")
	}
	conn, err := remConnectorForAccount(tx, ws, p.account)
	if err != nil {
		return err
	}
	if conn == nil {
		return GovNotFound()
	}
	p.connectorID = conn
	return nil
}

func detailBool(d map[string]any, k string) (bool, bool) {
	b, ok := d[k].(bool)
	return b, ok
}

// planExposureFixLive reads the target through the discovery role and
// builds the step; without the role it builds it from the stored
// inventory and the fix can only be prepared.
func (s *RemediationService) planExposureFixLive(ctx context.Context, r awsremediate.Reader, p *remPlan) error {
	p.awsSteps = true
	var x awsremediate.ExposureReader
	if r != nil {
		x, _ = r.(awsremediate.ExposureReader)
	}
	if x == nil && p.forcePrepared == "" {
		p.forcePrepared = RemReasonReaderMissing
	}
	readErr := func(err error) error {
		if awsremediate.IsNotFound(err) {
			return govErr(http.StatusNotFound, RemCodeTargetNotFound, "The target no longer exists in AWS.", nil)
		}
		return govErr(http.StatusBadGateway, EnfCodeDiscoveryUnavailable, "The target could not be read through the discovery role.", nil)
	}
	region, id := awsremediate.CognitoPoolID(p.targetRef)
	defer func() {
		for _, k := range []string{"_stored_admin_only", "_stored_name", "_stored_guests", "_stored_roles", "_bucket", "_region", "_stored_block"} {
			delete(p.detail, k)
		}
	}()
	switch p.kind {
	case RemediationCognitoSignUp:
		cfg := &awsremediate.UserPoolConfig{ARN: p.targetRef, ID: id, Region: region}
		if x != nil {
			c, err := x.DescribeUserPoolConfig(ctx, p.targetRef)
			if err != nil {
				return readErr(err)
			}
			cfg = c
		} else if v, ok := detailBool(p.detail, "_stored_admin_only"); ok {
			cfg.AdminCreateUserOnly = v
		}
		if cfg.AdminCreateUserOnly {
			return govConflict(RemCodeNothingToFix, "Self sign-up is already off on this user pool.", nil)
		}
		p.steps = append(p.steps, awsremediate.AdminOnlySignUpStep(*cfg))
		p.collateral.Summary = "User pool " + id + " stops accepting self sign-up."
	case RemediationCognitoUnauth, RemediationCognitoSetRoles:
		cfg := &awsremediate.IdentityPoolConfig{ARN: p.targetRef, ID: id, Region: region, Roles: map[string]string{}}
		if x != nil {
			c, err := x.DescribeIdentityPoolConfig(ctx, p.targetRef)
			if err != nil {
				return readErr(err)
			}
			cfg = c
		} else {
			cfg.Name = detailString(p.detail, "_stored_name")
			cfg.AllowUnauthenticated, _ = detailBool(p.detail, "_stored_guests")
			if m, ok := p.detail["_stored_roles"].(map[string]any); ok {
				for k, v := range m {
					cfg.Roles[k], _ = v.(string)
				}
			}
		}
		if p.kind == RemediationCognitoUnauth {
			if !cfg.AllowUnauthenticated {
				return govConflict(RemCodeNothingToFix, "The identity pool already refuses guest identities.", nil)
			}
			p.steps = append(p.steps, awsremediate.DisableUnauthenticatedStep(*cfg))
			p.collateral.Summary = "Identity pool " + id + " stops handing credentials to guests."
			break
		}
		want := map[string]string{}
		if m, ok := p.detail["roles"].(map[string]any); ok {
			for k, v := range m {
				if sv, _ := v.(string); sv != "" {
					want[k] = sv
				}
			}
		}
		if mapsEqual(want, cfg.Roles) {
			return govConflict(RemCodeNothingToFix, "The identity pool already hands out exactly these roles.", nil)
		}
		var lost []string
		for k, v := range cfg.Roles {
			if want[k] != v && v != "" {
				lost = append(lost, k+" role "+v)
			}
		}
		sort.Strings(lost)
		p.collateral.Loses = lost
		p.steps = append(p.steps, awsremediate.SetRolesStep(*cfg, want))
		p.collateral.Summary = fmt.Sprintf("Identity pool %s hands out %d role(s) instead of %d.", id, len(want), len(cfg.Roles))
	case RemediationS3BlockPublic:
		bucket, bregion := detailString(p.detail, "_bucket"), detailString(p.detail, "_region")
		before := &awsremediate.BucketBlock{Bucket: bucket, Region: bregion}
		if x != nil {
			b, err := x.GetBucketPublicAccessBlock(ctx, bucket, bregion)
			if err != nil {
				return readErr(err)
			}
			before = b
		} else {
			var stored awsdiscovery.PublicAccessBlock
			_ = json.Unmarshal([]byte(detailString(p.detail, "_stored_block")), &stored)
			before.Configured, before.BlockPublicAcls, before.IgnorePublicAcls = stored.Configured, stored.BlockPublicAcls, stored.IgnorePublicAcls
			before.BlockPublicPolicy, before.RestrictPublicBuckets = stored.BlockPublicPolicy, stored.RestrictPublicBuckets
		}
		if before.Configured && before.BlockPublicAcls && before.IgnorePublicAcls && before.BlockPublicPolicy && before.RestrictPublicBuckets {
			return govConflict(RemCodeNothingToFix, "Every Block Public Access setting is already on for this bucket.", nil)
		}
		p.steps = append(p.steps, awsremediate.BlockPublicAccessStep(p.targetRef, *before))
		p.collateral.Summary = "Bucket " + bucket + " blocks every public access."
	case RemediationIAMDeleteUser:
		pr, _ := awsremediate.PrincipalOf(p.targetRef)
		st := &awsremediate.IAMUserState{Name: pr.Name, Exists: true}
		if x != nil {
			u, err := x.DescribeIAMUser(ctx, pr.Name)
			if err != nil {
				return readErr(err)
			}
			if !u.Exists {
				return govErr(http.StatusNotFound, RemCodeTargetNotFound, "The user no longer exists in AWS.", nil)
			}
			st = u
		} else {
			p.notes = append(p.notes, "The discovery role could not be used: list the user's keys, policies, groups and MFA devices "+
				"(aws iam list-access-keys / list-attached-user-policies / list-user-policies / list-groups-for-user / list-mfa-devices) and remove them first.")
		}
		p.steps = append(p.steps, awsremediate.DeleteUserStep(pr, *st))
		p.collateral.Summary = "IAM user " + pr.Name + " is deleted with its keys, password, policies and group memberships (prepared; a second person approves)."
	}
	return nil
}

func mapsEqual(a, b map[string]string) bool {
	clean := func(m map[string]string) map[string]string {
		out := map[string]string{}
		for k, v := range m {
			if v != "" {
				out[k] = v
			}
		}
		return out
	}
	ca, cb := clean(a), clean(b)
	if len(ca) != len(cb) {
		return false
	}
	for k, v := range ca {
		if cb[k] != v {
			return false
		}
	}
	return true
}

// exposureFixMode refines a write: a binding on a remediation template
// older than the fixes' gets a prepared change (the role lacks the write).
func exposureFixMode(p *remPlan, b *RemediationBinding) {
	if isExposureFixKind(p.kind) && p.mode == RemediationModeWrite && b != nil && b.TemplateVersion < awsdiscovery.ExposureFixTemplateVersion {
		p.mode, p.modeReason = RemediationModePrepared, RemReasonTemplateOutdated
		p.notes = append(p.notes, "Update the remediation stack to template "+awsdiscovery.ExposureFixTemplateVersion+" to let AuthSec make this change.")
	}
}

/* ----------------------- approving a prepared deletion ---------------------- */

type preparedApprovalPayload struct {
	RemediationID uuid.UUID `json:"remediation_id"`
	PlanHash      string    `json:"plan_hash"`
}

// approvePreparedTx is "apply" of an iam_delete_user remediation: it asks a
// second person to approve the prepared change (or, when the caller is the
// workspace's only approver, records it approved alone as break-glass).
func approvePreparedTx(ctx context.Context, tx *gorm.DB, ws uuid.UUID, r *remediationRow, actor uuid.UUID, note string, now time.Time,
	res *RemediationApplyResult) error {
	if r.State != RemediationPrepared || r.ApprovedBy != nil || r.BreakGlass {
		return govConflict(RemCodeState, "Only a prepared deletion not yet approved can be sent for approval.", map[string]any{"state": r.State})
	}
	reason := note
	if reason == "" {
		reason = r.Reason
	}
	payload := preparedApprovalPayload{RemediationID: r.ID, PlanHash: r.PlanHash}
	target := "agent_remediation:" + r.ID.String()
	alone, err := BreakGlassAllowed(ctx, tx, ws, actor, ExcludingUsers(r.RequestedBy))
	if err != nil {
		return err
	}
	if alone && actor != r.RequestedBy {
		alone = false
	}
	if alone {
		pc, err := insertBreakGlassChangeTx(tx, ws, PendingChangeKindPreparedApprv, target, payload, reason, actor, now)
		if err != nil {
			return err
		}
		v := pc.view()
		res.PendingChange, res.BreakGlass = &v, true
		if err := tx.Exec(`UPDATE agent_remediation SET break_glass = true, pending_change_id = ?, apply_requested_at = ?,
		        state_reason = 'approved alone (break-glass, no second approver): run the prepared change', updated_at = now()
		    WHERE workspace_id = ? AND id = ?`, pc.ID, now, ws, r.ID).Error; err != nil {
			return err
		}
		return appendGovEvent(tx, ws, GovEventRemediationBreakGlass, models.GovActorUser, actor.String(), govEventRefs{},
			map[string]any{"remediation_id": r.ID, "pending_change_id": pc.ID, "review_due_at": pc.ReviewDueAt, "kind": r.Kind, "target_ref": r.TargetRef})
	}
	pc, err := insertPendingChangeTx(tx, ws, PendingChangeKindPreparedApprv, target, payload, reason, actor, now)
	if err != nil {
		return err
	}
	v := pc.view()
	res.PendingChange = &v
	if err := tx.Exec(`UPDATE agent_remediation SET state = 'awaiting_approval', pending_change_id = ?, apply_requested_at = ?, updated_at = now()
	    WHERE workspace_id = ? AND id = ?`, pc.ID, now, ws, r.ID).Error; err != nil {
		return err
	}
	return appendGovEvent(tx, ws, GovEventRemediationApplyRequested, models.GovActorUser, actor.String(), govEventRefs{},
		map[string]any{"remediation_id": r.ID, "pending_change_id": pc.ID, "kind": r.Kind, "target_ref": r.TargetRef, "prepared": true})
}

// applyPreparedApproval: a second person approved the prepared deletion.
func applyPreparedApproval(tx *gorm.DB, ws uuid.UUID, pc *pendingChangeRow) (func(), error) {
	var p preparedApprovalPayload
	if err := json.Unmarshal([]byte(pc.Payload), &p); err != nil {
		return nil, fmt.Errorf("pending change %s: payload: %w", pc.ID, err)
	}
	r, err := readRemediation(tx, ws, p.RemediationID, true)
	if err != nil {
		return nil, err
	}
	if r.State != RemediationAwaitingApproval || r.PendingChangeID == nil || *r.PendingChangeID != pc.ID || r.PlanHash != p.PlanHash {
		return nil, govConflict("change_stale", "The remediation no longer waits for this approval; reject it.", map[string]any{"state": r.State})
	}
	if pc.ApprovedBy == nil || *pc.ApprovedBy == r.RequestedBy {
		return nil, govErr(http.StatusForbidden, GovCodeSelfApproval, "You requested this remediation; another approver must decide.", nil)
	}
	if err := tx.Exec(`UPDATE agent_remediation SET state = 'prepared', approved_by = ?, state_reason = 'approved by a second person: run the prepared change',
	        updated_at = now() WHERE workspace_id = ? AND id = ?`, *pc.ApprovedBy, ws, r.ID).Error; err != nil {
		return nil, err
	}
	return nil, appendGovEvent(tx, ws, GovEventRemediationApproved, models.GovActorUser, pc.ApprovedBy.String(), govEventRefs{},
		map[string]any{"remediation_id": r.ID, "pending_change_id": pc.ID, "requested_by": pc.RequestedBy, "prepared": true})
}

/* ---------------------------------- proof ---------------------------------- */

// exposureProofMissing is what keeps a prepared deletion from being proven
// before a second person approved it.
func exposureProofMissing(r *remediationRow) string {
	if r.Kind == RemediationIAMDeleteUser && r.ApprovedBy == nil && !r.BreakGlass {
		return "approval: a second person has not approved the prepared deletion yet (POST /remediations/:id/apply asks for it)"
	}
	return ""
}

// verifySignUpOff is §7.1's Cognito row: "sign-up off" is verified only by
// a SignUp attempt on the pool, dated after the change plus the measured
// skew (remediationCutoffTx; an attempt dated before it never counts, even
// when it is delivered after), that was refused BECAUSE sign-up is off; a
// SignUp that succeeded after the cutoff means the fix did not hold; no such
// attempt is the normal case and leaves the proof INCONCLUSIVE (applied and
// read back, not verified).
//
// DECISION F2-2 (what refusal counts): only a refusal that self sign-up
// being off produces -- Cognito's NotAuthorizedException ("SignUp is not
// permitted for this user pool"; UNVERIFIED against a lab record, §5.2
// confirm row) or an authorization refusal. A SignUp that failed for another
// reason (InvalidPasswordException, UsernameExistsException,
// InvalidParameterException, CodeDeliveryFailureException ...) would have
// failed with sign-up open too and is set aside. "An action that succeeded
// before" (C7-4) is the step's before state, read from AWS when the fix was
// planned (AllowAdminCreateUserOnly false: the pool accepted sign-ups); and
// if the latest SignUp on the pool before the change was already refused
// with NotAuthorizedException, a refusal after it is "failing before" and
// never verifies the fix. The pool is matched by the record's typed
// user_pool_id fact (§5.1.3); a pre-v2 record by its body text.
func (s *RemediationService) verifySignUpOff(ctx context.Context, ws uuid.UUID, r *remediationRow, st awsremediate.Step,
	applied time.Time, account string, now time.Time) (map[string]any, error) {
	poolID := fmt.Sprint(st.Before["pool_id"])
	v := map[string]any{"rule": "a SignUp attempt on the pool after the change (plus the measured skew) is refused because sign-up is off",
		"applied_at": applied}
	if applied.IsZero() {
		v["state"], v["reason"] = "inconclusive", "the change time is not known"
		return v, nil
	}
	if closed, ok := st.Before["allow_admin_create_user_only"].(bool); ok && closed {
		v["state"], v["reason"] = "inconclusive", "the pool already refused self sign-up before the change"
		return v, nil
	}
	type row struct {
		ID        uuid.UUID
		EventID   string
		EventTime time.Time
		Outcome   string
		ErrorCode string
	}
	poolPred := `(body->'facts'->>'user_pool_id' = ? OR (record_version < 2 AND strpos(body::text, ?) > 0))`
	acct := ""
	if account != "" {
		acct = ` AND (account_id = ? OR account_id = '')`
	}
	var after []row
	var before []row
	var cut time.Time
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		var skew int64
		var err error
		if cut, skew, err = remediationCutoffTx(tx, ws, r, applied); err != nil {
			return err
		}
		v["cutoff_at"], v["skew_ms"] = cut, skew
		args := []any{ws, cut, poolID, poolID}
		if account != "" {
			args = append(args, account)
		}
		if err := tx.Raw(`SELECT id, event_id, event_time, outcome, error_code FROM agent_evidence_event WHERE workspace_id = ?
		    AND event_source = 'cognito-idp.amazonaws.com' AND event_name = 'SignUp' AND event_time > ? AND `+poolPred+acct+
			` ORDER BY event_time, id LIMIT 50`, args...).Scan(&after).Error; err != nil {
			return err
		}
		args = []any{ws, applied, poolID, poolID}
		if account != "" {
			args = append(args, account)
		}
		return tx.Raw(`SELECT id, event_id, event_time, outcome, error_code FROM agent_evidence_event WHERE workspace_id = ?
		    AND event_source = 'cognito-idp.amazonaws.com' AND event_name = 'SignUp' AND event_time < ? AND `+poolPred+acct+
			` ORDER BY event_time DESC, id DESC LIMIT 1`, args...).Scan(&before).Error
	})
	if err != nil {
		return nil, err
	}
	signUpOffRefusal := func(x row) bool {
		return x.Outcome == "denied" || x.ErrorCode == "NotAuthorizedException"
	}
	var refused, succeeded, aside []string
	for _, x := range after {
		switch {
		case x.Outcome == "success":
			succeeded = append(succeeded, x.ID.String())
		case signUpOffRefusal(x):
			refused = append(refused, x.ID.String())
		default:
			aside = append(aside, x.ID.String())
		}
	}
	if len(aside) > 0 {
		v["set_aside"] = map[string]any{"why": "refused for another reason than sign-up being off", "evidence_ids": aside}
	}
	failingBefore := len(before) == 1 && signUpOffRefusal(before[0])
	switch {
	case len(succeeded) > 0:
		v["state"], v["evidence_ids"] = "failed", succeeded
		v["reason"] = "a SignUp succeeded after the change"
	case len(refused) > 0 && failingBefore:
		v["state"], v["reason"] = "inconclusive", "SignUp was already refused on the pool before the change (failing before): a refusal after it is not proof"
		v["prior_event_id"] = before[0].EventID
	case len(refused) > 0:
		v["state"], v["evidence_ids"] = "verified", refused
	case !now.After(cut):
		v["state"], v["reason"] = "inconclusive", "the cutoff (the change plus the measured skew) has not passed yet"
	default:
		v["state"] = "inconclusive"
		v["reason"] = "no SignUp attempt refused for sign-up being off was observed since the change (the normal case)"
	}
	return v, nil
}
