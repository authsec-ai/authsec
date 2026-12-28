package services

import (
	"errors"
	"strings"
	"time"

	"github.com/aws/smithy-go"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/models"
	repositories "github.com/authsec-ai/authsec/repository"
)

// Per-object resource-policy reads (B2, AS-481, migration 570). The graph
// scan's resource_policies surface says, per run, how many reads failed and
// the first failing call. It cannot say which bucket or key a refusal was
// about, and it records nothing for an absent policy or a missing resource.
// So one bucket's page was diagnosed from the account's surface, and "no
// policy" read the same as "not read". Each read now leaves one row per run
// and object (cloud_resource_policy_read): the outcome, the cause, the call,
// AWS's error code and the policy type AWS's own denial phrase names. Never
// AWS's message, the document or a credential.

// RecordPolicyRead writes one read for the writer's run, fenced like every
// other write of the run. A reclaimed run that reads the object again replaces
// its row: the newer attempt is what the run found.
func (w *ObservationWriter) RecordPolicyRead(read models.CloudResourcePolicyRead) error {
	if w == nil {
		return nil
	}
	read.WorkspaceID, read.ConnectorID, read.ScanRunID = w.workspaceID, w.connectorID, w.runID
	if read.ReadAt.IsZero() {
		read.ReadAt = time.Now().UTC()
	}
	return repositories.RunFenced(w.db, w.fence, func(tx *gorm.DB) error {
		return tx.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "workspace_id"}, {Name: "scan_run_id"}, {Name: "resource_native_id"}},
			DoUpdates: clause.AssignmentColumns([]string{"api", "outcome", "cause", "error_code", "denied_by", "remedy", "read_at"}),
		}).Create(&read).Error
	})
}

// policyReadAnswered is a read AWS answered: a policy (parsed or not), no
// policy, or no such resource.
func policyReadAnswered(kind, nativeID string, policy awsdiscovery.ResourcePolicy) models.CloudResourcePolicyRead {
	r := models.CloudResourcePolicyRead{ResourceNativeID: nativeID, ResourceKind: kind,
		API: resourcePolicySourceAPI(kind), Outcome: models.PolicyReadRead, Remedy: models.RemedyNone}
	switch {
	case policy.Missing:
		r.Cause = models.PolicyCauseMissingResource
	case policy.Absent:
		r.Cause = models.PolicyCauseNoPolicy
	case policy.ParseFailed:
		r.Cause = models.PolicyCauseUnreadableDocument
	}
	return r
}

// policyReadSkipped is a read not made by design.
func policyReadSkipped(kind, nativeID, cause, remedy string) models.CloudResourcePolicyRead {
	return models.CloudResourcePolicyRead{ResourceNativeID: nativeID, ResourceKind: kind,
		API: resourcePolicySourceAPI(kind), Outcome: models.PolicyReadSkipped, Cause: cause, Remedy: remedy}
}

// policyReadFailed is a read whose call failed, with what AWS's answer
// evidences and nothing more:
//
//   - AccessDenied-family code: collector_permission_denied. grant_permission
//     only when AWS's documented phrase names the discovery role's own
//     identity policy or names nothing. An SCP, an RCP, a boundary, a
//     session policy or the resource's own policy refusing it is
//     setup_change: a grant on the role would not help. A refused assume-role
//     underneath the call is setup_change too (the integration's trust).
//   - Throttling, time-outs, expired credentials, server errors:
//     incomplete_scan, retry.
//   - Anything else: unknown, retry.
func policyReadFailed(kind, nativeID string, err error) models.CloudResourcePolicyRead {
	r := models.CloudResourcePolicyRead{ResourceNativeID: nativeID, ResourceKind: kind,
		API: resourcePolicySourceAPI(kind), Outcome: models.PolicyReadFailed}
	api, code := awsdiscovery.FailedCall(err)
	if strings.HasPrefix(api, "sts:") {
		r.API = api // the assume underneath failed, not the policy call
	}
	if l := awsdiscovery.ErrorCode(err); code == "" && l != "UnknownError" && l != "AccessDenied" {
		// A fixed label for an error AWS gave no code for (RequestTimeout,
		// Throttling ...). Never "AccessDenied": that label is ours, and a
		// refusal is only what AWS itself answered.
		code = l
	}
	r.ErrorCode = code
	switch {
	case models.IsAccessDeniedCode(code):
		r.Cause, r.Remedy = models.PolicyCauseCollectorDenied, models.RemedyGrantPermission
		var apiErr smithy.APIError
		if errors.As(err, &apiErr) {
			if by := awsdiscovery.ClassifyDenial(apiErr.ErrorMessage()); by != awsdiscovery.DenialUnknown {
				r.DeniedBy = by
			}
		}
		if (r.DeniedBy != "" && r.DeniedBy != awsdiscovery.DenialIdentityPolicy) || strings.HasPrefix(r.API, "sts:") {
			r.Remedy = models.RemedySetupChange
		}
	case models.IsRetryCode(code) || errors.Is(err, awsdiscovery.ErrThrottled):
		r.Cause, r.Remedy = models.PolicyCauseIncompleteScan, models.RemedyRetry
	default:
		r.Cause, r.Remedy = models.PolicyCauseUnknown, models.RemedyRetry
	}
	return r
}
