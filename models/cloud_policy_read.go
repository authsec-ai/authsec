package models

import (
	"strings"
	"time"

	"github.com/google/uuid"
)

// Why a policy is or is not known (B2, AS-481). One vocabulary for the
// per-object read below and for the account-level coverage notes the readers
// derive from a surface's stored state and code. A cause is what was
// OBSERVED, never a guess: a surface or a read that recorded nothing says
// unknown.
const (
	// AuthSec has no collector for this policy at all.
	PolicyCauseUnsupported = "unsupported"
	// Another AuthSec surface collects it; this view does not show it (an
	// object selector's bucket policy, an SQS queue's policy the access
	// policy pipeline reads).
	PolicyCauseExcludedByView = "excluded_by_view"
	// Collection is turned off or not set up (not_configured, no client).
	PolicyCauseDisabled = "disabled"
	// The region is outside the integration's selected scope.
	PolicyCauseOutsideSelectedRegion = "outside_selected_region"
	// AWS refused AuthSec's discovery role.
	PolicyCauseCollectorDenied = "collector_permission_denied"
	// The console viewer may not see it. Decided by the route's permission
	// (403 for the whole route), never stored; listed for completeness.
	PolicyCauseViewerDenied = "viewer_permission_denied"
	// AWS says the resource does not exist.
	PolicyCauseMissingResource = "missing_resource"
	// Read: the resource has no policy.
	PolicyCauseNoPolicy = "confirmed_no_policy"
	// The read stopped: throttled, timed out, credentials expired, a server
	// error, the run's budget.
	PolicyCauseIncompleteScan = "incomplete_scan"
	// Read, but the document could not be interpreted.
	PolicyCauseUnreadableDocument = "unreadable_document"
	// Read, but AuthSec failed to record what it read.
	PolicyCauseProcessingError = "processing_error"
	// Nothing recorded says why: a run before this change, or a cause this
	// build cannot name.
	PolicyCauseUnknown = "unknown"
)

// What can help (B2). grant_permission is only ever said for an AWS
// AccessDenied-family answer to the very call named beside it, and only when
// nothing in AWS's answer points at a policy outside the discovery role (an
// SCP, a resource policy, a boundary): then it is setup_change.
const (
	RemedyRetry           = "retry"
	RemedyGrantPermission = "grant_permission"
	RemedySetupChange     = "setup_change"
	RemedyNone            = "none"
)

// Outcomes of one resource-policy read.
const (
	// AWS answered: a policy, no policy, no such resource.
	PolicyReadRead = "read"
	// The call failed.
	PolicyReadFailed = "failed"
	// Not called, by design (another account's bucket or key, no client).
	PolicyReadSkipped = "skipped"
)

// CloudResourcePolicyRead is one graph-scan resource-policy read (migration
// 570): per scan run and object, what was attempted and what came of it.
// Only facts AWS stated or AuthSec decided -- the call, AWS's error code and
// the policy type AWS's documented denial phrase names (DeniedBy) -- never
// the provider's message, the document or a credential.
type CloudResourcePolicyRead struct {
	WorkspaceID      uuid.UUID `gorm:"type:uuid;primaryKey"`
	ConnectorID      uuid.UUID `gorm:"type:uuid;not null"`
	ScanRunID        uuid.UUID `gorm:"type:uuid;primaryKey"`
	ResourceNativeID string    `gorm:"column:resource_native_id;primaryKey"`
	ResourceKind     string    `gorm:"not null"`
	API              string    `gorm:"column:api;not null;default:''"`
	Outcome          string    `gorm:"not null"`
	Cause            string    `gorm:"not null;default:''"`
	ErrorCode        string    `gorm:"not null;default:''"`
	DeniedBy         string    `gorm:"not null;default:''"`
	Remedy           string    `gorm:"not null"`
	ReadAt           time.Time `gorm:"not null"`
}

func (CloudResourcePolicyRead) TableName() string { return "cloud_resource_policy_read" }

// accessDeniedCodes are AWS's refusal codes across the services AuthSec reads.
var accessDeniedCodes = map[string]bool{
	"AccessDenied": true, "AccessDeniedException": true, "AuthorizationError": true,
	"UnauthorizedOperation": true, "Forbidden": true,
}

// retryCodes are answers a later attempt may not get: throttling, time-outs,
// expired credentials and server errors (AWS's codes and the fixed labels
// awsdiscovery.ErrorCode gives errors without one).
var retryCodes = map[string]bool{
	"Throttling": true, "ThrottlingException": true, "RequestLimitExceeded": true,
	"TooManyRequestsException": true, "SlowDown": true, "RequestThrottled": true,
	"RequestTimeout": true, "RequestTimeoutException": true, "JobTimeout": true,
	"ExpiredToken": true, "ExpiredTokenException": true, "RequestExpired": true,
	"InternalError": true, "InternalFailure": true, "InternalServerError": true,
	"InternalServiceError": true, "ServiceUnavailable": true, "KMSInternalException": true,
}

// IsAccessDeniedCode reports whether an AWS error code is a refusal.
func IsAccessDeniedCode(code string) bool { return accessDeniedCodes[code] }

// IsRetryCode reports whether an AWS error code says a retry may succeed.
func IsRetryCode(code string) bool { return retryCodes[code] }

// SurfaceCause is the cause and remedy of a surface a scan did not reach,
// from its STORED state and AWS code (D-71). "" and "" for a reached surface.
// policy_documents is partial with no code when documents did not parse
// (their names are in the surface's items): unreadable_document.
// A refusal is grant_permission only with an AccessDenied-family code; the
// surface does not keep AWS's message, so an SCP's refusal cannot be told
// from a missing grant here (the per-object read can, DeniedBy).
func SurfaceCause(surface, state, api, code string) (cause, remedy string) {
	switch state {
	case CloudCoverageReached, "":
		return "", ""
	case CloudCoverageUnsupported:
		return PolicyCauseUnsupported, RemedyNone
	case CloudCoverageNotSelected:
		return PolicyCauseOutsideSelectedRegion, RemedySetupChange
	case CloudCoverageNotConfigured:
		return PolicyCauseDisabled, RemedySetupChange
	case CloudCoverageConstrained:
		// Refused by design (an org policy, a perimeter): a grant on the
		// discovery role is the wrong conversation.
		return PolicyCauseCollectorDenied, RemedySetupChange
	case CloudCoverageThrottled, CloudCoverageStale:
		return PolicyCauseIncompleteScan, RemedyRetry
	case CloudCoverageDenied, CloudCoveragePartial:
		switch {
		case IsAccessDeniedCode(code) && strings.HasPrefix(api, "sts:"):
			// The role could not be assumed: the integration's trust, not a
			// grant on the role, is what to fix.
			return PolicyCauseCollectorDenied, RemedySetupChange
		case IsAccessDeniedCode(code):
			return PolicyCauseCollectorDenied, RemedyGrantPermission
		case IsRetryCode(code):
			return PolicyCauseIncompleteScan, RemedyRetry
		case code == "" && surface == SurfacePolicyDocuments:
			return PolicyCauseUnreadableDocument, RemedyNone
		case state == CloudCoveragePartial && code == "":
			return PolicyCauseIncompleteScan, RemedyRetry
		}
	}
	return PolicyCauseUnknown, RemedyRetry
}
