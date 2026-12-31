package models

import (
	"encoding/json"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/integrationlifecycle"
)

// Cloud discovery providers. One connector row per onboarded scope, and the
// provider is a value in a column rather than a separate table per cloud — the
// whole point of the shared cross-cloud schema.
const (
	CloudProviderAWS   = "aws"
	CloudProviderGCP   = "gcp"
	CloudProviderAzure = "azure"
)

// What kind of scope was onboarded. AWS onboards an account; GCP may onboard an
// org, a folder or a project; Azure onboards a subscription with its tenant in
// ParentScopeID, plus one tenant row for the Entra directory itself (Microsoft
// Graph access belongs to the tenant, not to any subscription -- see 042).
const (
	CloudScopeAccount      = "account"
	CloudScopeProject      = "project"
	CloudScopeFolder       = "folder"
	CloudScopeOrg          = "org"
	CloudScopeSubscription = "subscription"
	CloudScopeTenant       = "tenant"
)

// GCP-specific scope kinds used in discovery bindings.
const (
	GCPScopeResource     = "resource"
	GCPScopeOrganization = "organization"
	GCPScopeFolder       = "folder"
	GCPScopeProject      = "project"
)

// Connector lifecycle.
//
//   - active  — assumable, and proven so at VerifiedAt
//   - error   — the last attempt to use it failed; LastError says how. NOT a
//     reason to delete anything the connector previously found: a broken
//     connection is "we cannot look right now", never "it is gone".
//   - revoked — the customer withdrew access, or an operator disconnected it
const (
	CloudConnectorActive  = "active"
	CloudConnectorRevoked = "revoked"
	CloudConnectorError   = "error"
)

// ValidCloudProviders returns the allowed providers.
func ValidCloudProviders() []string {
	return []string{CloudProviderAWS, CloudProviderGCP, CloudProviderAzure}
}

// ValidCloudScopeKinds returns the allowed scope kinds.
func ValidCloudScopeKinds() []string {
	return []string{
		CloudScopeAccount, CloudScopeProject, CloudScopeFolder,
		CloudScopeOrg, CloudScopeSubscription, CloudScopeTenant,
	}
}

// ValidCloudConnectorStatuses returns the allowed connector statuses.
func ValidCloudConnectorStatuses() []string {
	return []string{CloudConnectorActive, CloudConnectorRevoked, CloudConnectorError}
}

// CloudConnector is one onboarded cloud account, project or subscription.
// Every other cloud discovery row points at one of these, and reconciliation is
// driven by ScanGeneration.
//
// UNIQUE(workspace_id, provider, scope_id) makes re-onboarding an account an
// update rather than a second row. Two rows for one account would split its
// inventory in half and bill every scan twice.
//
// AuthRef is a HANDLE and nothing else. No column in the cloud discovery schema
// accepts a secret value; for AWS this is the secrets-store path holding the
// ExternalId, and the role ARN — which is not secret — lives in Attrs so it
// stays queryable without a round trip to the store.
type CloudConnector struct {
	ID          uuid.UUID `json:"id" gorm:"type:uuid;primaryKey;default:gen_random_uuid()"`
	WorkspaceID uuid.UUID `json:"workspace_id" gorm:"type:uuid;not null;index"`
	Provider    string    `json:"provider" gorm:"not null"`
	ScopeKind   string    `json:"scope_kind" gorm:"not null"`
	ScopeID     string    `json:"scope_id" gorm:"not null"`
	// ParentScopeID is a pointer, not a string, because the shared schema says
	// null. A connector writing '' where another writes NULL breaks IS NULL for
	// every reader of the shared table.
	ParentScopeID *string `json:"parent_scope_id,omitempty"`

	// AuthRef is json:"-" deliberately. It is not itself a secret, but it is the
	// address of one, and an API response is the wrong place to publish where a
	// workspace's credentials live.
	AuthRef string `json:"-" gorm:"not null;default:''"`

	Status         string          `json:"status" gorm:"not null;default:'active'"`
	ScanGeneration int             `json:"scan_generation" gorm:"not null;default:0"`
	Coverage       json.RawMessage `json:"coverage" gorm:"type:jsonb;not null;default:'{}'"`
	Attrs          json.RawMessage `json:"attrs" gorm:"type:jsonb;not null;default:'{}'"`

	// VerifiedAt is when the connection was last PROVEN — the role actually
	// assumed and the identity read back — as opposed to merely edited. Nil
	// means never proven, which is not the same as broken.
	VerifiedAt *time.Time `json:"verified_at,omitempty"`
	LastError  string     `json:"last_error" gorm:"not null;default:''"`

	// LastErrorCode is the stable class of LastError, stamped where the error
	// was understood so a reader never parses the prose back into a code. Empty
	// when the failure did not match a known sentinel. See ClassifyConnectorError.
	LastErrorCode string `json:"last_error_code" gorm:"not null;default:''"`

	// RevokedAt is when the integration was removed (migration 370); nil
	// while active, and on a connector removed before 370 recorded it.
	// PurgedAt is when its collected data was purged (nil: not purged). A
	// re-onboard clears both.
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	PurgedAt  *time.Time `json:"purged_at,omitempty"`
	// ArchivedAt is when the removal's archive committed (migration 420):
	// a revoked connector without it is still being removed. A re-onboard
	// clears it.
	ArchivedAt *time.Time `json:"archived_at,omitempty"`
	// PurgeStartedAt is when a purge of the removed integration started
	// (migration 435), committed before any secret is deleted: from then on
	// the connector reads "purging" and connect, setup, scans and credential
	// changes are refused until the purge deletes the row. A purge that
	// stopped is resumed by a retry or by the removal worker.
	// PurgeLastError / PurgeErrorCode say why the last attempt stopped.
	PurgeStartedAt *time.Time `json:"purge_started_at,omitempty"`
	PurgeLastError string     `json:"-" gorm:"column:purge_last_error;not null;default:''"`
	PurgeErrorCode string     `json:"-" gorm:"column:purge_last_error_code;not null;default:''"`
	// RemovalState is derived on every read (AfterFind): "" while the
	// connector is not removed; "removing" when revoked and its archive has
	// not committed (a repeat removal or the removal worker finishes it);
	// "removed" when archived; "purging" when a purge started, or an older
	// purge (before 2026-12-15) set purged_at and left the row: a retry of
	// the purge finishes it. A purged connector has no row.
	RemovalState string `json:"removal_state,omitempty" gorm:"-"`

	CreatedBy string    `json:"created_by" gorm:"not null;default:''"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// TableName pins the singular name. GORM would pluralise to cloud_connectors,
// but the name is a contract with the Azure and GCP connectors, which are not
// built in this repository and are writing against `cloud_connector`.
func (CloudConnector) TableName() string { return "cloud_connector" }

// Removal states (CloudConnector.RemovalState).
const (
	CloudConnectorRemoving = "removing"
	CloudConnectorRemoved  = "removed"
	CloudConnectorPurging  = "purging"
)

// DeriveRemovalState sets RemovalState from the stored columns.
func (c *CloudConnector) DeriveRemovalState() {
	switch {
	case c.PurgeStartedAt != nil || c.PurgedAt != nil:
		c.RemovalState = CloudConnectorPurging
	case c.Status != CloudConnectorRevoked:
		c.RemovalState = ""
	case c.ArchivedAt == nil:
		c.RemovalState = CloudConnectorRemoving
	default:
		c.RemovalState = CloudConnectorRemoved
	}
}

// AfterFind derives RemovalState on every read.
func (c *CloudConnector) AfterFind(*gorm.DB) error {
	c.DeriveRemovalState()
	return nil
}

// Lifecycle is the connector's lifecycle and capabilities
// (internal/integrationlifecycle: the one derivation). accessLost is the
// /connections access-lost rule's answer for it (false when not computed: a
// connector in status error reads access_lost by itself).
func (c *CloudConnector) Lifecycle(accessLost bool) integrationlifecycle.Lifecycle {
	return integrationlifecycle.Of(integrationlifecycle.Input{
		Status: c.Status, RevokedAt: c.RevokedAt, ArchivedAt: c.ArchivedAt, PurgedAt: c.PurgedAt,
		PurgeStartedAt: c.PurgeStartedAt, PurgeLastError: c.PurgeLastError, PurgeErrorCode: c.PurgeErrorCode,
		AccessLost: accessLost,
	})
}

// Per-surface coverage states, written into CloudConnector.Coverage.
//
// The whole reason this exists is that "could not read" and "found nothing" are
// different answers and neither one means "clean". A scan that was denied IAM
// and reports zero identities must never be rendered as an account with no
// identities.
const (
	CloudCoverageReached       = "reached"
	CloudCoverageDenied        = "denied"
	CloudCoverageThrottled     = "throttled"
	CloudCoverageNotConfigured = "not_configured"

	// CloudCoveragePartial: the surface was reached, but some of what it
	// returned could not be read -- a detail call that failed, a document that
	// would not parse. The rows we have are real; the set is not known to be
	// whole.
	//
	// It exists because "reached" is what licenses deletion. A surface that
	// half-succeeded must not authorise reconciliation to remove what this run
	// failed to see.
	CloudCoveragePartial = "partial"

	// CloudCoverageUnknown is a surface no scan has touched yet. It exists so
	// onboarding can pre-create the full surface list rather than leaving
	// coverage empty: an absent surface and a surface that returned nothing
	// look identical to a reader, and only one of them means the estate is
	// clean.
	CloudCoverageUnknown = "unknown"

	// CloudCoverageConstrained is a read that failed BY DESIGN -- an org policy
	// or a VPC Service Controls perimeter refused it. Distinct from denied,
	// which is a missing grant: denied is fixed by granting a role, constrained
	// is a deliberate decision by the customer, and asking them to grant
	// something would be the wrong conversation.
	CloudCoverageConstrained = "constrained"

	// CloudCoverageStale is data carried over from an earlier generation
	// because this scan could not refresh it. Present so a partial scan can
	// keep prior findings visible without claiming it re-confirmed them.
	CloudCoverageStale = "stale"

	// CloudCoverageUnsupported: nothing there is claimed, for one of two
	// reasons (§1.4) -- the service is not offered in that region (its regional
	// endpoint does not resolve; awsdiscovery.ErrServiceNotInRegion), or AuthSec
	// does not collect the surface at all (organizations: SCPs are not read).
	//
	// Distinct from denied and from not_configured, and the distinction is the
	// whole point: denied is the customer's to fix by granting a permission,
	// not_configured is their deliberate choice, and unsupported is neither --
	// nobody can fix it, because there is nothing to read. Collapsing them lets
	// a gap in our product, or in AWS's regional footprint, read as a gap in
	// their estate. NEVER inferred from AccessDenied: an SCP or a region opt-out
	// produces that too (§2.14.13), and a false unsupported licenses deletion.
	CloudCoverageUnsupported = "unsupported"

	// CloudCoverageNotSelected is a surface excluded from the scan's selected
	// scope -- a region the customer did not choose, for instance.
	//
	// Nobody looked, and nobody was meant to. It must never read as "looked and
	// found nothing", which is what an absent surface does.
	CloudCoverageNotSelected = "not_selected"
)

// SurfaceStates is every value CloudCoverage* may take, for validation and for
// the console's total Record. Ordered as a reader meets them: reached first,
// then the ways a read can fall short, then the two that mean nobody looked.
var SurfaceStates = []string{
	CloudCoverageReached,
	CloudCoveragePartial,
	CloudCoverageDenied,
	CloudCoverageThrottled,
	CloudCoverageConstrained,
	CloudCoverageStale,
	CloudCoverageNotConfigured,
	CloudCoverageNotSelected,
	CloudCoverageUnsupported,
	CloudCoverageUnknown,
}

// Authoritative reports whether a surface's state licenses reconciliation --
// that is, whether a row this scan did not see may be concluded to be gone.
//
// Only a complete read does. Everything else means the absence of a row is
// unexplained, and deleting on an unexplained absence is how a permissions
// outage becomes a cleanup.
func (s SurfaceCoverage) Authoritative() bool {
	return s.State == CloudCoverageReached
}

// Overall scan outcome.
//
//   - running  — in flight
//   - complete — every surface reached; this is the ONLY state in which
//     reconciliation may age a row out
//   - partial  — finished, but at least one surface was denied or throttled
//   - failed   — could not start, or died before any surface completed
const (
	ScanStatusRunning  = "running"
	ScanStatusComplete = "complete"
	ScanStatusPartial  = "partial"
	ScanStatusFailed   = "failed"
)

// The AWS surfaces ticket [1] reads. Named per (region, surface) elsewhere;
// IAM is global, so these carry no region.
// Where a sensitivity rating came from. The console must be able to show this:
// "High" with nothing behind it is an assertion a reader has to take on trust.
const (
	// SensitivityFromHeuristic is an AuthSec rule keyed on the ARN's service
	// segment. A guess, and labelled as one.
	SensitivityFromHeuristic = "heuristic_service"
	// SensitivityFromProvider is a fact the provider reported.
	SensitivityFromProvider = "provider_metadata"
	// SensitivityFromCustomer is the customer's own classification, which
	// outranks both.
	SensitivityFromCustomer = "customer_classification"
	// SensitivityFromAWSTag is the workspace's crown-jewel tag on the AWS
	// resource itself (migration 260, C3): crown_jewel true, sensitivity high.
	// A customer classification outranks it; a scan follows the tag.
	SensitivityFromAWSTag = "aws_tag"
	// SensitivityUnknown is a row collected before sources were recorded.
	SensitivityUnknown = "unknown"
)

const (
	SurfaceIAMRoles      = "iam_roles"
	SurfaceIAMUsers      = "iam_users"
	SurfaceIAMAccessKeys = "iam_access_keys"
	SurfaceIAMPolicies   = "iam_policies"
	// SurfaceIAMGroups is the groups-and-memberships read (035). Required by
	// the member_of partition and by every policy, statement, assignment and
	// grant partition (§4.10): a policy attached only to a group is seen only
	// when groups are read.
	SurfaceIAMGroups = "iam_groups"
	// SurfacePolicyDocuments covers parsing what those APIs returned, as
	// opposed to fetching it. A document can be fetched successfully and still
	// be unreadable.
	SurfacePolicyDocuments = "policy_documents"
)

// The two AWS surfaces ticket [2]'s permission scan reads independently of the
// IAM snapshot it is handed (trust-policy and policy-document parsing are pure
// local work over data ticket [1] already fetched, so they carry no surface of
// their own — a denied GetRolePolicy shows up as SurfaceIAMPolicies, not here).
// Both are global per connector, not per region: OIDCProviders is an
// account-wide list, and EKS clusters are enumerated per region internally but
// reported as one surface because a customer who runs no EKS at all must not
// see a per-region wall of denials for a service they never touched.
const (
	SurfaceOIDCProviders  = "oidc_providers"
	SurfaceEKSPodIdentity = "eks_pod_identity"
)

// SCANNER-LEVEL FAILURE MARKERS. These are not surfaces a scan reads; they are
// written by FinalizeCoverage ONLY when a scanner returned an error before
// producing a snapshot at all, standing in for every surface it never got to
// attempt.
//
// Their PRESENCE is therefore proof of failure, and their ABSENCE proves
// nothing -- which is the opposite of an ordinary surface, where absence means
// "did not look". Reconciliation keeps them in a separate veto list
// (Partition.RequiredScanners) for exactly that reason.
//
// Promoted from string literals in FinalizeCoverage and in the workload
// scanner so the partition table and the writer cannot drift by a typo.
const (
	SurfacePermissionScan = "permission_scan"
	SurfaceWorkloadScan   = "workload_scan"
	// SurfaceComputePrefix + region is the stand-in written when a region's
	// client config fails or the region was never selected. It is NOT a
	// success key: a clean regional read reports lambda:<region> and friends,
	// never this. Treating it as a required surface would mean no partition
	// could ever close.
	SurfaceComputePrefix = "compute:"
)

// SurfaceCompute names the per-region compute stand-in surface.
func SurfaceCompute(region string) string { return SurfaceComputePrefix + region }

// The rest of the coverage vocabulary (§1.4, §4.10: "the surface names are
// models.Surface* constants, not invented strings"). Promoted from literals in
// the scanners so a writer and a reader cannot drift by a typo.
const (
	// SurfaceActivity is Access Advisor (GenerateServiceLastAccessedDetails):
	// partial above the per-scan identity cap, throttled on throttle (T3.7).
	SurfaceActivity = "activity"
	// SurfaceIAMCredentialReport is the account credential report. Bonus
	// evidence, merged only at FinalizeCoverage.
	SurfaceIAMCredentialReport = "iam_credential_report"
	// SurfaceResourcePolicies is the per-resource GetBucketPolicy/GetKeyPolicy
	// read; per-resource failures are counted (T3.7), never silently reached.
	SurfaceResourcePolicies = "resource_policies"
	// SurfaceResourceTags is the per-region Resource Groups Tagging API read
	// of the workspace's crown-jewel tag (C3). Bonus evidence: it gates no
	// reconciliation, and only a complete read clears a tag's classification.
	SurfaceResourceTags = "resource_tags"
	// SurfaceSSMParameters is the per-region ssm:DescribeParameters listing
	// of the SSM parameter inventory (AS-306; metadata and tags, never a
	// value). Bonus evidence: it gates no reconciliation of other rows, and a
	// region it could not list keeps its parameters.
	SurfaceSSMParameters = "ssm_parameters"
	// SurfaceOrganizations is AWS Organizations and SCPs, which AuthSec does
	// not collect. Always reported unsupported (§1.2, §1.4, T3.8), so coverage
	// can say what that prevents instead of staying silent about it.
	SurfaceOrganizations = "organizations"
)

// Regional surface prefixes: each is reported as "<prefix>:<region>"
// (SurfaceRegional), one key per service per selected region (§1.4).
const (
	SurfaceLambdaPrefix                = "lambda"
	SurfaceECSPrefix                   = "ecs"
	SurfaceEC2Prefix                   = "ec2"
	SurfaceBedrockAgentsPrefix         = "bedrock-agents"
	SurfaceBedrockAgentCorePrefix      = "bedrock-agentcore"
	SurfaceAgentCoreGatewaysPrefix     = "agentcore-gateways"
	SurfaceAgentCoreIdentitiesPrefix   = "agentcore-workload-identities"
	SurfaceAgentCoreCredProviderPrefix = "agentcore-credential-providers"
	SurfaceCloudTrailEventsPrefix      = "cloudtrail-events"
	SurfaceCloudTrailStatusPrefix      = "cloudtrail-status"
	// SurfaceDNSQueryLogsPrefix is the read of Route 53 Resolver query logs
	// delivered to CloudWatch Logs, for model-endpoint lookups
	// (SPEC-agent-runtime-visibility.md §11). Bonus evidence: it gates no
	// reconciliation.
	SurfaceDNSQueryLogsPrefix = "dns-query-logs"
	// SurfaceDNSQueryLogsUnreadPrefix lists the region's query logging
	// configurations AuthSec does not read (S3 or Firehose destinations, a
	// log group in another account or region): always unsupported.
	SurfaceDNSQueryLogsUnreadPrefix = "dns-query-logs-unread"
)

// SurfaceDNSBlindSpots is the fixed entry an AWS scan that read DNS query logs
// reports: what DNS-based detection cannot see, whatever was read.
const SurfaceDNSBlindSpots = "dns_blind_spots"

// DNSBlindSpotsCoverage is SurfaceDNSBlindSpots' entry. unsupported, like
// OrganizationsCoverage: it gates nothing and states what is never claimed.
func DNSBlindSpotsCoverage() SurfaceCoverage {
	return SurfaceCoverage{
		State: CloudCoverageUnsupported,
		Error: "DNS-based detection of model-provider calls does not see Lambda functions that are not " +
			"attached to a VPC, workloads that use a resolver other than the Route 53 Resolver (a custom " +
			"DNS server, DNS over HTTPS in the application), VPCs without Resolver query logging to " +
			"CloudWatch Logs, or lookups answered from a cache; attribution by private address names " +
			"the network interface that holds the address at scan time",
	}
}

// SurfaceRegional names one service's surface in one region: "ecs:eu-west-1".
func SurfaceRegional(prefix, region string) string { return prefix + ":" + region }

// OrganizationsCoverage is the fixed entry every AWS scan reports for
// SurfaceOrganizations. unsupported, so ScanCoverage.Complete skips it and no
// reconciliation gate ever waits on it; the Error is AuthSec's own words
// because there are no provider words for a call never made.
func OrganizationsCoverage() SurfaceCoverage {
	return SurfaceCoverage{
		State: CloudCoverageUnsupported,
		Error: "AWS Organizations and service control policies (SCPs) are not collected by AuthSec",
	}
}

// SurfaceCoverage is what one scan managed against one surface.
type SurfaceCoverage struct {
	State string `json:"state"`
	// CappedAfter is set when a per-scan cap, not a failure, stopped the read
	// (activity above its identity cap, T3.7): the native id of the LAST item
	// read, in the surface's deterministic order -- byte order of the ARN
	// (D-86). An item that sorts after it was not read this run, so its
	// activity is "not collected", never "no attempt reported". Stamped by the
	// collector so no reader has to re-derive the sample from a later
	// inventory.
	CappedAfter string `json:"capped_after,omitempty"`
	// Prioritized is set, with CappedAfter, when the capped activity sample
	// read identities AHEAD of byte order (T3.03, SPEC-iga-phase3-policy.md
	// §2.6): the ARNs of every sampled identity that is bound to a workload or
	// under a live AuthSec control, sorted. They are read first, so the sample
	// is exactly these plus every ARN at or before CappedAfter -- which is the
	// last ARN of the REST, and empty when the prioritised ones alone filled
	// the cap. Absent when nothing was prioritised: the D-86 sample, unchanged.
	// ActivitySampled is the one reading of the pair.
	Prioritized []string `json:"prioritized,omitempty"`
	// Count is how many objects were read. A total when State is reached; a
	// FLOOR otherwise -- for partial, the rows that were read, with Error
	// naming how many were not (§1.4: "the report names how many"). One
	// exception, recorded in D-93: resource_policies counts its FAILED reads
	// whenever it is not reached.
	Count int `json:"count"`
	// Error says why State is not reached: the failed call and the provider's
	// error code, or for partial "N of M <items> could not be read: <call>
	// <code>". Never a guessed missing permission (§2.14.13).
	Error string `json:"error,omitempty"`

	// The structured half of Error (P2-DECISIONS D-71), stamped at collection
	// so a reader never parses the prose back into a code. All optional and
	// additive: a run collected before they existed decodes with them empty,
	// and the reader answers null.
	//
	// Stamped by whichever layer named the call: IAM through
	// awsdiscovery.APICallError, the workload and permission scanners through
	// awsdiscovery.CallName and AWSErrorCode (a named call), anything else
	// through awsdiscovery.FailedCall (the SDK's own operation error). For
	// partial, the FIRST failing call.
	//
	// API is the call that failed, as an operator would search for it
	// ("iam:GetAccountAuthorizationDetails (Groups)"); ErrorCode is the code
	// AWS returned ("AccessDenied"). Both empty unless the collector KNOWS
	// them -- never guessed from the message (§2.14.13: name the call, not a
	// guess at the fix).
	API       string `json:"api,omitempty"`
	ErrorCode string `json:"error_code,omitempty"`
	// Items names each unreadable document under policy_documents, at most
	// CoverageItemLimit of them; Truncated says more were unreadable than are
	// listed (the count is in Error).
	Items     []CoverageItem `json:"items,omitempty"`
	Truncated bool           `json:"truncated,omitempty"`
	// BacklogFrom/BacklogTo are set on a cloudtrail-events surface that is
	// partial because the poll is catching up (AS-400): [from, to) is not
	// read yet, and later scans continue with it. Absent otherwise.
	BacklogFrom *time.Time `json:"backlog_from,omitempty"`
	BacklogTo   *time.Time `json:"backlog_to,omitempty"`
}

// TrailWindowWhole reports whether a cloudtrail-events surface stands for
// the whole of [from, to]: reached, or partial only because the poll is
// catching up on a backlog that ends at or before from (AS-400). R1b and the
// canary gates read a scan's surface as its [scan - 48 h, scan].
func (c SurfaceCoverage) TrailWindowWhole(from time.Time) bool {
	if c.State == CloudCoverageReached {
		return true
	}
	return c.State == CloudCoveragePartial && c.BacklogTo != nil && !c.BacklogTo.After(from)
}

// ActivitySampled reports whether the activity read this coverage records
// attempted the identity with this ARN (D-86, T3.03). A read that was not
// capped -- no CappedAfter and nothing Prioritized -- attempted every
// identity it had; a capped one attempted the prioritised ARNs and every ARN
// at or before CappedAfter in byte order (Go's string order). Whether the
// attempt succeeded is a separate question: the run's usage rows answer it.
func (c SurfaceCoverage) ActivitySampled(arn string) bool {
	if c.CappedAfter == "" && len(c.Prioritized) == 0 {
		return true
	}
	if c.CappedAfter != "" && arn <= c.CappedAfter {
		return true
	}
	i := sort.SearchStrings(c.Prioritized, arn)
	return i < len(c.Prioritized) && c.Prioritized[i] == arn
}

// CoverageItem is one document policy_documents could not read (D-71):
// Policy names it as the operator knows it ("TicketRead", "ReadData (inline
// on SharedToolRole)", "trust policy of SharedToolRole"), Version is the
// managed policy's default version ("" for inline and trust documents), and
// Error is the reason recorded on its row (cloud_policy.document_error or
// cloud_identity.trust_parse_error) as collection wrote it.
type CoverageItem struct {
	Policy  string `json:"policy"`
	Version string `json:"version"`
	Error   string `json:"error"`
}

// CoverageItemLimit bounds SurfaceCoverage.Items (D-71): coverage lives in a
// jsonb column on every run, and an account with thousands of unreadable
// documents must not write a report that size each scan.
const CoverageItemLimit = 100

// ScanCoverage is the typed shape of CloudConnector.Coverage: the durable
// report of what a scan could and could not read.
//
// It lives in the connector's jsonb rather than a scan_runs table because the
// shared cross-cloud schema puts it there, and because the question it answers
// ("is the current inventory trustworthy?") is about the connector's present
// state, not about scan history.
type ScanCoverage struct {
	Generation int                        `json:"generation"`
	Status     string                     `json:"status"`
	Trigger    string                     `json:"trigger,omitempty"`
	StartedAt  *time.Time                 `json:"started_at,omitempty"`
	FinishedAt *time.Time                 `json:"finished_at,omitempty"`
	Surfaces   map[string]SurfaceCoverage `json:"surfaces,omitempty"`
	Counters   map[string]int             `json:"counters,omitempty"`
	// Error is set only when Status is failed.
	Error string `json:"error,omitempty"`
	// Regions is the region scope THIS run collected resource-policy
	// evidence under, frozen at scan time (SPEC-iga-phase3-policy.md §3.9,
	// review P1-6): the connector's selected regions as the run read them and
	// the regions enabled in the account as DescribeRegions listed them then.
	// The route analysis, the first-attachment proof, the evidence bundle and
	// readiness read it from the run, never from the connector's live attrs,
	// so a later region change cannot rewrite what an earlier scan covered.
	// nil on a run that collected no resource-policy evidence, or that was
	// collected before the scope was recorded.
	Regions *ScanRegionScope `json:"regions,omitempty"`
}

// ScanRegionScope is ScanCoverage.Regions.
type ScanRegionScope struct {
	// Selected are the connector's regions the run read.
	Selected []string `json:"selected"`
	// Enabled are the regions enabled in the account when the run read them
	// (empty when EnabledKnown is false).
	Enabled []string `json:"enabled"`
	// EnabledKnown is false when the enabled regions could not be listed (a
	// refused or failed DescribeRegions, or a connector on the older
	// discovery template, which is not asked): regions beyond Selected are
	// then not known to be covered.
	EnabledKnown bool `json:"enabled_known"`
}

// Complete reports whether every surface was reached. Reconciliation is gated
// on this: a scan that could not look everywhere has not earned the right to
// conclude that anything is gone.
// Complete reports whether every surface this scan INTENDED to read was read.
//
// Two states are not failures to read something we meant to read, and must not
// block reconciliation:
//
//   - not_selected -- the operator excluded it. Nobody looked and nobody was
//     meant to.
//   - unsupported  -- AuthSec has no collector. A gap in our product, recorded
//     so it is visible, but not evidence about the customer's account.
//
// Without this exemption, recording those states at all would make every scan
// incomplete forever and silently switch reconciliation off. Everything else --
// denied, throttled, partial, constrained, stale, unknown -- means a read we
// intended did not fully happen, and those do block.
func (c ScanCoverage) Complete() bool {
	if len(c.Surfaces) == 0 {
		return false
	}
	attempted := 0
	for _, s := range c.Surfaces {
		switch s.State {
		case CloudCoverageNotSelected, CloudCoverageUnsupported:
			continue // never attempted, by design
		case CloudCoverageReached:
			attempted++
		default:
			return false
		}
	}
	// A "scan" whose every surface was skipped has established nothing, and
	// must not license deleting what an earlier, real scan found.
	return attempted > 0
}

// IntendedIncomplete lists the surfaces a scan meant to read and did not, with
// the provider's reason. Empty when Complete is true.
//
// Exists so a caller can say WHICH read fell short rather than only that one
// did -- "denied eu-west-1" is actionable, "incomplete" is not.
func (c ScanCoverage) IntendedIncomplete() map[string]SurfaceCoverage {
	out := map[string]SurfaceCoverage{}
	for name, s := range c.Surfaces {
		switch s.State {
		case CloudCoverageNotSelected, CloudCoverageUnsupported, CloudCoverageReached:
			continue
		default:
			out[name] = s
		}
	}
	return out
}

// DecodeScanCoverage reads a connector's coverage blob. A malformed or absent
// blob decodes to a zero value rather than an error: coverage is a report, and
// an unreadable report must not stop a scan from producing a fresh one.
func DecodeScanCoverage(raw json.RawMessage) ScanCoverage {
	var c ScanCoverage
	if len(raw) == 0 {
		return c
	}
	_ = json.Unmarshal(raw, &c)
	return c
}

// Identity kinds. The real provider object name, never an AuthSec abstraction —
// an operator reading "iam_role" knows exactly what to go and look at.
const (
	CloudIdentityIAMRole = "iam_role"
	CloudIdentityIAMUser = "iam_user"
	// CloudIdentityIAMGroup is kind 'iam_group' (035). cloud_identity_kind_chk
	// only requires kind <> '', so no constraint change was needed.
	CloudIdentityIAMGroup = "iam_group"

	// GCP. Service accounts, scope identities, and member principals.
	CloudIdentityGCPServiceAccount = "gcp_service_account"
	CloudIdentityGCPProject        = "gcp_project"
	CloudIdentityGCPFolder         = "gcp_folder"
	CloudIdentityGCPOrganization   = "gcp_organization"
	CloudIdentityGCPUser           = "gcp_user"
	CloudIdentityGCPGroup          = "gcp_group"
	CloudIdentityGCPDomain         = "gcp_domain"
	CloudIdentityGCPPublic         = "gcp_public"
	CloudIdentityGCPDeleted        = "gcp_deleted"
	CloudIdentityGCPServiceAgent   = "gcp_service_agent"
	CloudIdentityGCPFederated      = "gcp_federated"
)

// Secret kinds.
const (
	CloudSecretAccessKey = "access_key"

	// GCP. A service-account key, keyed by its key id. Only user-managed keys
	// are recorded: a google-managed key is rotated by Google, never handled by
	// the customer, and is not a credential anyone can leak.
	CloudSecretGCPServiceAccountKey = "gcp_service_account_key"
	CloudSecretGCPHMACKey           = "gcp_hmac_key"
	CloudSecretGCPAPIKey            = "gcp_api_key"
)

// Secret status, in the provider's own words.
const (
	CloudSecretActive   = "active"
	CloudSecretInactive = "inactive"
)

// CloudIdentity is what code runs as: an IAM role, an IAM user, a GCP service
// account, an Azure service principal.
//
// It is the CANDIDATE POOL, not a list of agents — no cloud has a list-agents
// API. Nothing in this table asserts that anything is an agent; classification
// happens later and writes discovered_agents, which points here.
//
// UNIQUE(workspace_id, native_id) implements the shared schema's rule: one
// identity, one row, matched on native_id, so two connectors seeing the same
// principal update the same row rather than forking it.
type CloudIdentity struct {
	ID          uuid.UUID `json:"id" gorm:"type:uuid;primaryKey;default:gen_random_uuid()"`
	WorkspaceID uuid.UUID `json:"workspace_id" gorm:"type:uuid;not null;index"`
	ConnectorID uuid.UUID `json:"connector_id" gorm:"type:uuid;not null"`

	Kind     string `json:"kind" gorm:"not null"`
	NativeID string `json:"native_id" gorm:"not null"`
	Name     string `json:"name" gorm:"not null;default:''"`

	// ProviderCreatedAt maps to the column `created_at`, which by the shared
	// schema's definition holds the PROVIDER's creation time.
	//
	// The Go field is deliberately NOT named CreatedAt: GORM auto-populates a
	// field with that name using the insert time, which would overwrite the
	// provider's value with today's date on every write — turning "this role is
	// five years old" into "this role is new", the exact inversion of the
	// finding this column exists to support.
	ProviderCreatedAt *time.Time `json:"created_at,omitempty" gorm:"column:created_at"`

	// LastUsedAt nil means UNKNOWN, never "never used".
	LastUsedAt *time.Time      `json:"last_used_at,omitempty"`
	Enabled    bool            `json:"enabled" gorm:"not null;default:true"`
	Attrs      json.RawMessage `json:"attrs" gorm:"type:jsonb;not null;default:'{}'"`

	// The role's trust document, verbatim (035), so the projector parses Allow
	// AND Deny statements with their conditions. TrustParseError is non-empty
	// when the document could not be parsed: that role's trust edges go stale,
	// never ended (§4.10).
	TrustDocument     json.RawMessage `json:"trust_document,omitempty" gorm:"type:jsonb"`
	TrustDocumentHash string          `json:"trust_document_hash" gorm:"not null;default:''"`
	TrustParseError   string          `json:"trust_parse_error" gorm:"not null;default:''"`

	LastSeenGeneration int       `json:"last_seen_generation" gorm:"not null;default:0"`
	FirstSeenAt        time.Time `json:"first_seen_at" gorm:"not null;default:now()"`
	LastSeenAt         time.Time `json:"last_seen_at" gorm:"not null;default:now()"`
	RowUpdatedAt       time.Time `json:"row_updated_at" gorm:"not null;default:now()"`
}

func (CloudIdentity) TableName() string { return "cloud_identity" }

// AWSIdentityAttrs is the AWS shape of CloudIdentity.Attrs.
type AWSIdentityAttrs struct {
	// UniqueID is the AWS-assigned immutable id: AROA... for a role, AIDA... for
	// a user. Not the join key — every policy document and every other connector
	// refers to the ARN — but kept because a role deleted and recreated under
	// the same name has the SAME ARN and a DIFFERENT unique id. Without this
	// there is no way to notice the principal is not the one we saw last week.
	UniqueID string `json:"unique_id,omitempty"`
	// Path is the IAM path, e.g. "/service-role/".
	Path string `json:"path,omitempty"`
	// Description is the role description, where one is set.
	Description string `json:"description,omitempty"`
	// MaxSessionDuration is seconds, roles only.
	MaxSessionDuration int32 `json:"max_session_duration,omitempty"`
	// Tags carry ownership hints. Names AND values are kept here: unlike an
	// environment variable, an IAM tag is metadata by construction — it is what
	// the ownership question in the AWS plan's section 10 reads.
	Tags map[string]string `json:"tags,omitempty"`
	// PermissionsBoundaryARN is the managed policy capping this identity's
	// effective permissions, or "" when none. Presence alone changes how a
	// grant must be read: the statements are what the policies allow, and the
	// boundary is the ceiling those allowances are clipped to.
	PermissionsBoundaryARN string `json:"permissions_boundary_arn,omitempty"`
	// DetailIncomplete marks an identity whose detail read failed, so tags,
	// last-used and the permissions boundary here are UNKNOWN rather than
	// absent. Readers must not present a missing boundary on such a row as
	// evidence that no boundary exists.
	DetailIncomplete bool `json:"detail_incomplete,omitempty"`
	// HasTrustPolicy records that a role carried an AssumeRolePolicyDocument.
	// The document itself is parsed in the next ticket into cloud_assume_edge;
	// this is only the flag that says there is something to parse.
	HasTrustPolicy bool `json:"has_trust_policy,omitempty"`
	// InstanceProfiles are the instance profiles a role is in, from its
	// authorization-details entry (§1.4 l.209, P2-DECISIONS D-52), replaced on
	// every read. DESCRIPTIVE ONLY: not projected and not copied into
	// provider_attrs -- an EC2 instance's executes_as still resolves through
	// iam:GetInstanceProfile, which names the role the instance actually uses.
	InstanceProfiles []AWSInstanceProfile `json:"instance_profiles,omitempty"`
}

// AWSInstanceProfile is one instance profile a role belongs to.
type AWSInstanceProfile struct {
	ARN  string `json:"arn"`
	Name string `json:"name"`
}

// AWSAttrs decodes Attrs as the AWS shape.
func (i *CloudIdentity) AWSAttrs() AWSIdentityAttrs {
	var a AWSIdentityAttrs
	if len(i.Attrs) == 0 {
		return a
	}
	_ = json.Unmarshal(i.Attrs, &a)
	return a
}

// SetAWSAttrs encodes the AWS shape into Attrs.
func (i *CloudIdentity) SetAWSAttrs(a AWSIdentityAttrs) error {
	raw, err := json.Marshal(a)
	if err != nil {
		return err
	}
	i.Attrs = raw
	return nil
}

// CloudSecret is a long-lived secret that proves an identity. Metadata only —
// there is deliberately no column anywhere that accepts a value, so the
// guarantee is structural rather than a convention this code has to remember.
//
// NativeID holds a key IDENTIFIER (an AWS access key id), which appears in
// CloudTrail and in the credential report. It is not the key.
type CloudSecret struct {
	ID          uuid.UUID `json:"id" gorm:"type:uuid;primaryKey;default:gen_random_uuid()"`
	WorkspaceID uuid.UUID `json:"workspace_id" gorm:"type:uuid;not null;index"`
	ConnectorID uuid.UUID `json:"connector_id" gorm:"type:uuid;not null"`
	IdentityID  uuid.UUID `json:"identity_id" gorm:"type:uuid;not null"`

	Kind     string `json:"kind" gorm:"not null"`
	NativeID string `json:"native_id" gorm:"not null"`

	// ProviderCreatedAt maps to `created_at` — the provider's creation time.
	// Age is the finding. See CloudIdentity.ProviderCreatedAt for why the Go
	// field is not called CreatedAt.
	ProviderCreatedAt *time.Time `json:"created_at,omitempty" gorm:"column:created_at"`
	// ExpiresAt is nil where the provider has no expiry. Every AWS access key is
	// in that case, which is precisely why its age matters.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	// LastUsedAt nil means UNKNOWN. AWS reports a never-used key by omitting the
	// date, and the scanner must not turn that into a zero timestamp.
	LastUsedAt *time.Time      `json:"last_used_at,omitempty"`
	Status     string          `json:"status" gorm:"not null;default:'active'"`
	Attrs      json.RawMessage `json:"attrs" gorm:"type:jsonb;not null;default:'{}'"`

	LastSeenGeneration int       `json:"last_seen_generation" gorm:"not null;default:0"`
	FirstSeenAt        time.Time `json:"first_seen_at" gorm:"not null;default:now()"`
	LastSeenAt         time.Time `json:"last_seen_at" gorm:"not null;default:now()"`
	RowUpdatedAt       time.Time `json:"row_updated_at" gorm:"not null;default:now()"`
}

func (CloudSecret) TableName() string { return "cloud_secret" }

// AWSConnectorAttrs is the AWS shape of CloudConnector.Attrs.
//
// These are the three things AWS onboarding cannot work without and that the
// shared column list has nowhere for. Kept as a typed struct rather than loose
// map access so a misspelt key fails to compile instead of silently reading as
// empty on the next scan.
type AWSConnectorAttrs struct {
	// DisplayName is the operator's label for the account. Cosmetic; ScopeID is
	// the identity.
	DisplayName string `json:"display_name,omitempty"`

	// RoleARN is the read-only cross-account role AuthSec assumes. Not secret —
	// it is a public identifier printed in the CloudFormation output — so it is
	// stored here rather than behind AuthRef, where every scan would have to pay
	// a secrets-store read to learn which role to assume.
	RoleARN string `json:"role_arn,omitempty"`

	// StackID is the CloudFormation stack (its ARN: region and name) that
	// created RoleARN, as the Quick Create stack itself reported it. Empty for
	// the manual role-ARN path and for connectors onboarded before it was
	// recorded. Not secret. A purge names it so the account owner can delete
	// it (AuthSec's discovery role cannot).
	StackID string `json:"stack_id,omitempty"`

	// Partition is aws | aws-us-gov | aws-cn, taken from the role ARN. It decides
	// which endpoints and which managed-policy ARNs apply.
	Partition string `json:"partition,omitempty"`

	// Regions in scope, operator-selected. Scan cost grows with regions x
	// services, so the selection has to be recorded with the connector that made
	// it — and a later scan must report coverage against THIS list, not against
	// every region AWS happens to have enabled.
	Regions []string `json:"regions,omitempty"`

	// RegionsEverSelected is every region the selection has ever held -- the
	// onboarding selection and each PATCH .../connectors/:id since (D-54),
	// sorted -- maintained by the PATCH in the same UPDATE as Regions. Absent
	// on a connector whose selection never changed, which is every connector
	// onboarded before PATCH existed: its Regions are then the whole history.
	//
	// It is how a scan knows which regions it is NOT reading that an earlier
	// scan did: their earlier results are kept and marked stale (§2.14.13
	// l.1856-1859), never taken as gone. Nothing else records it -- a
	// deselected region's rows are the evidence that vanishes, and a region
	// that held nothing leaves no row at all. Read it through
	// DeselectedRegions.
	RegionsEverSelected []string `json:"regions_ever_selected,omitempty"`

	// CallerARN is what sts:GetCallerIdentity returned the last time the
	// connection was proven: the assumed-role ARN, not the role ARN. Evidence of
	// what we actually became, kept because it is the only thing that
	// distinguishes "the role exists" from "we can use it".
	CallerARN string `json:"caller_arn,omitempty"`

	// TemplateVersion is the CloudFormation template the customer deployed, as
	// last reported. When we add a permission for a new surface, this is how an
	// operator finds the accounts still on the older stack.
	TemplateVersion string `json:"template_version,omitempty"`

	// TemplateVersionSource is who said TemplateVersion: AWSTemplateVersionFromStack
	// when the customer's own stack reported it (the Quick Create registration
	// callback, and a stack Update), empty when AuthSec wrote it -- the manual
	// role-ARN path records the version THIS BUILD hands out, and every
	// connector recorded before the stack's version was kept has the build's
	// version too. Nothing on those rows tells the two apart, so an empty source
	// is "not verified", never "current": read the version through
	// StackReportedTemplateVersion wherever a decision rests on it.
	TemplateVersionSource string `json:"template_version_source,omitempty"`

	// RoleARNHistory is every discovery role ARN this connector has used,
	// RoleARN included, carried over every re-onboard (sorted, unique). It is
	// how detections still recognise AuthSec's own earlier role after a
	// reconnect moved to a new one (its activity is still in CloudTrail).
	RoleARNHistory []string `json:"role_arn_history,omitempty"`

	// MonitoringSince is when AuthSec started watching the account: the first
	// onboard, and again each time a removed (or purged) connector is
	// reconnected. Activity before it is history: an alert on it is marked
	// historical (context, never a fresh incident). Absent on connectors
	// onboarded before it existed (long past their first read): nothing of
	// theirs is history until they are reconnected.
	MonitoringSince *time.Time `json:"monitoring_since,omitempty"`

	// HistoryDays is the past activity the operator chose to import when
	// monitoring (re)started: one of AWSHistoryDayChoices (0: none). Set with
	// MonitoringSince and kept with it while the connector is watched; a
	// re-onboard of a watched connector does not change it (its CloudTrail
	// cursor is already past MonitoringSince, so a longer choice could not
	// take effect without rewriting what was read). Remove and reconnect to
	// choose again.
	HistoryDays *int `json:"history_days,omitempty"`

	// HistoryFrom is MonitoringSince less HistoryDays: the earliest event any
	// CloudTrail read of this connector takes (the floor). Events between it
	// and MonitoringSince are imported as history: they build baselines and
	// raise historical alerts. Nothing before it is read.
	HistoryFrom *time.Time `json:"history_from,omitempty"`

	// EventStreamTrails are the CloudTrail trails the connector's own event
	// stream stacks created (CreateTrail=true; the stack's TrailArn output),
	// with the S3 bucket each writes to. Recorded by the monitoring readiness
	// read (AWS unified onboarding P1) and carried over every re-onboard: the
	// bucket outlives the stack (DeletionPolicy Retain), so a purge names it
	// as chargeable and never deleted by AuthSec. A trail AuthSec did not
	// create is never recorded here.
	EventStreamTrails []AWSEventStreamTrail `json:"event_stream_trails,omitempty"`
	// TrailReading is the last read of the trails' data event selection.
	TrailReading *AWSTrailReading `json:"trail_reading,omitempty"`
	// ComponentStacks are Complete setup's trail-only and detector-only
	// stacks of this connector (AWS unified onboarding P3, DECISION U-1),
	// recorded from AuthSec's stack reads (never from a name or a tag) and
	// carried over every re-onboard: a purge names them, their trail's
	// retained bucket and the detector they made.
	ComponentStacks []AWSComponentStack `json:"component_stacks,omitempty"`
	// ReusedMonitoring are the trails and GuardDuty detectors AuthSec's
	// monitoring reads found in the account that AuthSec did NOT create:
	// a purge lists them as the customer's, left as they are. Never read as
	// provenance (aws_managed_resource is the only source of "AuthSec's own").
	ReusedMonitoring []AWSReusedMonitoring `json:"reused_monitoring,omitempty"`
}

// AWSComponentStack is one Complete setup stack (AuthSecComponent trail or
// guardduty).
type AWSComponentStack struct {
	Component  string    `json:"component"`
	StackName  string    `json:"stack_name"`
	StackID    string    `json:"stack_id"`
	Region     string    `json:"region"`
	TrailARN   string    `json:"trail_arn,omitempty"`
	Bucket     string    `json:"bucket,omitempty"`
	DetectorID string    `json:"detector_id,omitempty"`
	RecordedAt time.Time `json:"recorded_at"`
}

// AWSReusedMonitoring is a trail (TrailARN) or detector (DetectorID) of the
// customer's that AuthSec uses but did not create.
type AWSReusedMonitoring struct {
	Kind         string    `json:"kind"` // trail | guardduty_detector
	TrailARN     string    `json:"trail_arn,omitempty"`
	DetectorID   string    `json:"detector_id,omitempty"`
	Region       string    `json:"region"`
	Organization bool      `json:"organization,omitempty"` // an organization trail
	OrgManaged   bool      `json:"org_managed,omitempty"`  // a detector a delegated administrator manages
	RecordedAt   time.Time `json:"recorded_at"`
}

// AWSEventStreamTrail is one trail an event stream stack created.
type AWSEventStreamTrail struct {
	TrailARN   string    `json:"trail_arn"`
	Bucket     string    `json:"bucket,omitempty"`
	StackName  string    `json:"stack_name"`
	StackID    string    `json:"stack_id,omitempty"`
	Region     string    `json:"region"`
	RecordedAt time.Time `json:"recorded_at"`
}

// AWSHistoryDayChoices are the legal HistoryDays: none, a day, a week, 30
// days, or the 90 days CloudTrail's event history keeps.
var AWSHistoryDayChoices = []int{0, 1, 7, 30, 90}

// AWSHistoryDaysDefault is the choice when a request names none: the 90 days
// (the behaviour before the choice existed).
const AWSHistoryDaysDefault = 90

// ValidAWSHistoryDays reports whether d is one of AWSHistoryDayChoices.
func ValidAWSHistoryDays(d int) bool {
	for _, c := range AWSHistoryDayChoices {
		if c == d {
			return true
		}
	}
	return false
}

// AWSTemplateVersionFromStack is the TemplateVersionSource of a version the
// customer's stack reported itself.
const AWSTemplateVersionFromStack = "stack"

// StackReportedTemplateVersion is the discovery template version the stack
// itself reported, or "" (unknown, which every gate reads as older) when the
// recorded version is the build's own, or was recorded before provenance was.
func (a AWSConnectorAttrs) StackReportedTemplateVersion() string {
	if a.TemplateVersionSource != AWSTemplateVersionFromStack {
		return ""
	}
	return a.TemplateVersion
}

// AWSAttrs decodes Attrs as the AWS shape. A malformed or empty blob decodes to
// a zero struct rather than an error: Attrs is provider extras, and a connector
// must stay listable even if one key is unreadable.
func (c *CloudConnector) AWSAttrs() AWSConnectorAttrs {
	var a AWSConnectorAttrs
	if len(c.Attrs) == 0 {
		return a
	}
	_ = json.Unmarshal(c.Attrs, &a)
	return a
}

// DeselectedRegions lists, sorted, the regions the selection once held and no
// longer does: regions an earlier scan may have read and this one will not.
// Empty when the selection only ever grew.
func (a AWSConnectorAttrs) DeselectedRegions() []string {
	selected := make(map[string]bool, len(a.Regions))
	for _, r := range a.Regions {
		selected[r] = true
	}
	var out []string
	seen := map[string]bool{}
	for _, r := range a.RegionsEverSelected {
		if r == "" || selected[r] || seen[r] {
			continue
		}
		seen[r] = true
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

// SetAWSAttrs encodes the AWS shape into Attrs.
func (c *CloudConnector) SetAWSAttrs(a AWSConnectorAttrs) error {
	raw, err := json.Marshal(a)
	if err != nil {
		return err
	}
	c.Attrs = raw
	return nil
}

// Capability limits recorded on a GCP connector: things this connector will
// never be able to do, as opposed to things that merely failed once.
//
// They exist so discovery reports a shortfall as a KNOWN BOUNDARY rather than
// as an absence of data. Without GCPLimitOAuthProjectScopeOnly, a
// project-scoped connector that reports no organization bindings is
// indistinguishable from an organization that genuinely has none.
const (
	// GCPLimitOAuthProjectScopeOnly: onboarded through Google Authentication,
	// which can only offer projects because Google’s project search returns
	// projects and not organizations or folders. Nothing above this project
	// was ever in scope.
	GCPLimitOAuthProjectScopeOnly = "oauth_project_scope_only"

	// GCPLimitKeyedCredential: authenticates with a stored service-account
	// key rather than federation. No new connector can be created this way;
	// the flag marks the ones that already exist.
	GCPLimitKeyedCredential = "keyed_credential"

	// GCPLimitQuotaProjectUnusable: the reader cannot use the quota project
	// every Cloud Asset call bills against, so the CAI-backed surfaces will
	// fail regardless of how readable the scope itself is.
	GCPLimitQuotaProjectUnusable = "quota_project_unusable"
)

// How a GCP connector was onboarded. Recorded explicitly rather than inferred
// from auth method and provisioning provenance, which between them could
// express manual_wif only as "neither of the other two" — an absence rather
// than a value, and one that reads identically to a field nobody set.
const (
	GCPOnboardingPathOAuthDefault = "oauth_default"
	GCPOnboardingPathManualWIF    = "manual_wif"
	GCPOnboardingPathManualKey    = "manual_key"
)

// Whether this connector is ready for discovery to scan it.
const (
	// GCPReadinessReady: every P1 surface probed reachable, the P1 APIs are
	// on, and the quota project is usable.
	GCPReadinessReady = "ready"
	// GCPReadinessPartial: it will scan, but some surfaces are closed. Which
	// ones is in the reasons and in the capability profile.
	GCPReadinessPartial = "partial"
	// GCPReadinessBlocked: nothing can scan. The credential does not resolve,
	// the scope is unreadable, or the quota project every Cloud Asset call
	// bills against is unusable.
	GCPReadinessBlocked = "blocked"
)

// GCPOnboardingHints is customer-declared context no GCP API returns.
//
// Every field is optional and none of it affects what gets scanned. It matters
// afterwards: ownership resolution has to attribute a finding to a team, and a
// naming convention is often the only signal left when labels are absent.
// Captured at onboarding because that is the one moment somebody who knows the
// answer is present — asking later means guessing.
type GCPOnboardingHints struct {
	// Environment is the customer's own word for this scope: prod, staging,
	// sandbox. Their vocabulary rather than a fixed enum — an estate that
	// calls it "live" should not be made to say "prod".
	Environment string `json:"environment,omitempty"`
	// EnvironmentLabels are the resource label KEYS that carry the
	// environment, so ownership resolution knows which label to read instead
	// of guessing between "env", "environment" and "stage".
	EnvironmentLabels []string `json:"environment_labels,omitempty"`
	// NamingConvention is free text describing how they name things.
	NamingConvention string `json:"naming_convention,omitempty"`
	// OwningTeam is the team accountable for this scope, as the fallback when
	// nothing more specific resolves.
	OwningTeam string `json:"owning_team,omitempty"`
	// OwnerContact is how to reach them — a group address or a channel.
	OwnerContact string `json:"owner_contact,omitempty"`
}

// GCPSurfaceCapability is what a live permission probe found for ONE
// discovery surface, recorded on the connector so a scan knows before it
// starts which surfaces it can read.
//
// Can and Unknown are deliberately separate booleans rather than a single
// tri-state string, because the difference is load-bearing: Can=false means
// the probe ran and the reader provably lacks a permission, while
// Unknown=true means the probe could not answer at all. Collapsing the second
// into the first would render "we could not check" as "there is nothing
// there", which is the exact failure the coverage rules exist to prevent.
type GCPSurfaceCapability struct {
	// Can is true only when every permission the surface needs was held.
	Can bool `json:"can"`
	// Missing lists the permissions the reader did NOT hold. Meaningful only
	// when Unknown is false.
	Missing []string `json:"missing,omitempty"`
	// Unknown is set when the probe itself could not answer — the API refused
	// the check, or rejected a permission name it does not recognise at this
	// resource type. Never treat this as "no access".
	Unknown bool `json:"unknown,omitempty"`
	// Reason is a short, sanitized explanation when Unknown is set.
	Reason string `json:"reason,omitempty"`
}

// GCPConnectorAttrs is the GCP shape of CloudConnector.Attrs — the WIF analog
// of AWSConnectorAttrs, per prompt.md's GCP-D9 design. Everything here is
// non-secret: a project id, a service-account email, a GCP resource name, or
// AuthSec's own deterministic derivation of one. No column or field anywhere
// in this struct accepts key material — the json_key path's key bytes never
// reach this struct, only a reference to where they live in Vault
// (CloudConnector.AuthRef, not Attrs).
type GCPConnectorAttrs struct {
	// DisplayName is the operator's label for the connector. Cosmetic; ScopeID
	// is the identity.
	DisplayName string `json:"display_name,omitempty"`

	// AuthMethod is "json_key" or "wif" — see GCPAuthMethodJSONKey/
	// GCPAuthMethodWIF in services/gcp_auth_service.go. Recorded here (not just
	// inferable from AuthRef's prefix) so a reader never has to parse AuthRef
	// to answer "how is this connector authenticated".
	AuthMethod string `json:"auth_method,omitempty"`

	// ReaderProjectID is the reader service account's home project — distinct
	// from ScopeID, since a service account always has a home project even
	// when its IAM grants are at org/folder scope (GCP-D9, point 2).
	ReaderProjectID string `json:"reader_project_id,omitempty"`

	// ProjectID is the human-readable project ID when the scope is a project
	// (for org/folder scopes, this is empty). Derived from ScopeID.
	ProjectID string `json:"project_id,omitempty"`

	// ProjectNumber is the immutable project number when the scope is a project
	// (for org/folder scopes, this is empty).
	ProjectNumber string `json:"project_number,omitempty"`

	// ReaderSAEmail is the reader service account's email, as the customer
	// pasted it back (json_key: parsed from the uploaded key's client_email;
	// wif: the second of the two values GCP-D9's flow has the customer paste).
	ReaderSAEmail string `json:"reader_sa_email,omitempty"`

	// WIFProviderResource is the full WIF provider resource name the customer
	// pasted back. Empty for a json_key connector. The one fact AuthSec cannot
	// derive itself (it embeds the GCP project NUMBER) — see GCP-D9's naming/
	// pool-ownership note.
	WIFProviderResource string `json:"wif_provider_resource,omitempty"`

	// WIFSubject is the deterministic subject internal/gcp.DeriveWIFParams
	// computed for this (workspace, scope) pair — durable so every later
	// scan/verify call can re-derive the same value without re-deriving it
	// from scratch or storing it twice inconsistently.
	WIFSubject string `json:"wif_subject,omitempty"`

	// PoolID and ProviderID are internal/gcp.DeriveWIFParams's other two
	// outputs, stored for the same reason as WIFSubject: so a later read never
	// has to re-derive what was already derived once at CreateConnector time.
	PoolID     string `json:"pool_id,omitempty"`
	ProviderID string `json:"provider_id,omitempty"`

	// CAIQuotaProject is the project Cloud Asset Inventory calls bill against.
	// Per authsec/docs/gcp/feasibility-validation.md's STEP 4 finding, this is
	// ReaderProjectID by default — recorded explicitly rather than re-derived
	// by every later scan call, mirroring why WIFSubject/PoolID/ProviderID are
	// stored rather than recomputed.
	CAIQuotaProject string `json:"cai_quota_project,omitempty"`

	// RoleSetStatus records which reader role set this connector was set up
	// against: "confirmed" once GCP-01's feasibility ledger reaches COMPLETE,
	// "candidate_pending_GCP-01" until then (see internal/gcp.RoleSetStatus).
	// Recorded per connector so an operator can find connectors set up
	// against an earlier, still-candidate role set once GCP-01 closes.
	RoleSetStatus string `json:"role_set_status,omitempty"`

	// RoleSetVersion is the internal/gcp.ReaderRoleSetVersion this connector's
	// reader roles were granted from -- a stable hand-bumped label, not a
	// derived value. Distinct from RoleSetStatus, which says how confident we
	// are in the set, and from SetupScriptVersion, which versions the script
	// rather than the roles: two connectors can share a script version and
	// hold different roles if the script was re-rendered for a different scope
	// kind. This is the field that answers "which roles does this connector
	// actually have", which is what decides whether a discovery phase can run.
	RoleSetVersion string `json:"role_set_version,omitempty"`

	// CapabilityProfile is the per-surface result of the last live permission
	// probe, keyed by surface name. This is what E4.1/E4.2 ask for: what the
	// reader was PROVED to reach, rather than what the setup script was
	// supposed to grant. Empty means never probed — not "reaches nothing".
	CapabilityProfile map[string]GCPSurfaceCapability `json:"capability_profile,omitempty"`

	// ProbedPermissions is every permission the last probe found the reader
	// actually holds, flattened across surfaces. Kept alongside the profile
	// because the profile answers "can this phase run" while this answers
	// "what exactly is granted", and an operator investigating a surprise
	// needs the second.
	ProbedPermissions []string `json:"probed_permissions,omitempty"`

	// WritePermissionsHeld is the zero-write assurance, inverted: it must be
	// empty. Anything here means the reader identity holds a permission that
	// can change customer state, which is a finding, not a configuration
	// detail. Recorded rather than merely logged so it is auditable after the
	// fact.
	WritePermissionsHeld []string `json:"write_permissions_held,omitempty"`

	// APIEnablement is the state of every API discovery reads, keyed by API
	// host name: "enabled", "not_enabled" or "unknown". Recorded so coverage
	// accounting can start before the first call, and so "the API is off" is
	// distinguishable from "we were denied" — two different conversations to
	// have with a customer, only one of which is anybody's fault.
	//
	// "unknown" is a real value, not a gap to be tidied up: a reader without
	// serviceusage.services.list cannot tell, and recording that as
	// "not_enabled" would read identically to the truth while being invented.
	APIEnablement map[string]string `json:"api_enablement,omitempty"`

	// APIEnablementRepaired records whether this onboarding path was able to
	// ENABLE what was missing, or could only report it. The manual federation
	// path holds no credential that can write, so it always reports; the
	// Google Authentication path repairs. Without this, an operator cannot
	// tell "nothing needed fixing" from "we could not fix anything".
	APIEnablementRepaired bool `json:"api_enablement_repaired,omitempty"`

	// CapabilityLimits are the GCPLimit* constants that apply to this
	// connector — permanent boundaries, not transient failures. Discovery
	// reads these to describe a shortfall honestly instead of reporting an
	// empty result as an empty estate.
	CapabilityLimits []string `json:"capability_limits,omitempty"`

	// ScopeEnumeration is whether, and how, the reader can walk the tree
	// below the onboarded scope. Load-bearing for an org or folder connector:
	// one whose reader cannot enumerate can read exactly one resource, and a
	// scan on it would report a nearly empty estate with nothing actually
	// wrong. Shaped as internal/gcp.ScopeEnumeration.
	ScopeEnumeration json.RawMessage `json:"scope_enumeration,omitempty"`

	// ScopeTree is the cached hierarchy graph of orgs, folders, and projects
	// discovered during the last successful scope walk. Stored as raw JSON
	// encoding of internal/gcp.ScopeTree.
	ScopeTree json.RawMessage `json:"scope_tree,omitempty"`

	// OnboardingPath is one of the GCPOnboardingPath* constants. Reporting has
	// to tell the three apart: they differ in what they were able to
	// configure, and therefore in what a shortfall on this connector means.
	OnboardingPath string `json:"onboarding_path,omitempty"`

	// Hints are what the customer told us at onboarding that no API reports.
	Hints *GCPOnboardingHints `json:"hints,omitempty"`

	// DiscoveryReadiness is one of the GCPReadiness* constants, DERIVED from
	// the probe evidence above rather than maintained independently. It exists
	// so a scheduler can skip a blocked connector by reading one field, rather
	// than re-deriving the judgement from four others and possibly disagreeing
	// with the console about what it found.
	DiscoveryReadiness string `json:"discovery_readiness,omitempty"`

	// DiscoveryReadinessReasons names what pushed readiness below ready, and
	// is empty when ready. Without it the value is a verdict with no argument
	// attached, which gives an operator nothing to act on.
	DiscoveryReadinessReasons []string `json:"discovery_readiness_reasons,omitempty"`

	// ProbedAt is when the capability profile was last refreshed. Nil means
	// never probed. Distinct from VerifiedAt on the row, which says the
	// credential worked, not what it can reach.
	ProbedAt *time.Time `json:"probed_at,omitempty"`

	// SetupScriptVersion is the internal/gcp.Version the customer's script was
	// rendered from — the WIF/json_key analog of AWS's TemplateVersion, same
	// reason: lets an operator find connectors still on an older script once
	// the role set or binding shape changes.
	SetupScriptVersion string `json:"setup_script_version,omitempty"`

	// ProvisionedVia and ProvisionedBy are additive provenance metadata for
	// the Google Authentication onboarding option (services/gcp_oauth_
	// provision_service.go): they record HOW a WIF connector's GCP-side
	// resources were configured, never a second auth method — AuthMethod
	// above still reads "wif" for a connector provisioned this way, and its
	// persistent credential is still the ordinary ResolveWIFCredential path.
	// Both fields are omitted (empty string, indistinguishable from a
	// manually-onboarded connector on every other field) unless a connector
	// was actually created through that option. ProvisionedBy deliberately
	// reuses the same AuthSec actor identifier already recorded on
	// CloudConnector.CreatedBy — never a Google account email or any other
	// Google identity detail, per this option's minimum-necessary-
	// persistence design: the transient Google identity used for the
	// one-time OAuth consent lives only in a short-lived Redis session and
	// the audit trail, never here.
	ProvisionedVia string `json:"provisioned_via,omitempty"`
	ProvisionedBy  string `json:"provisioned_by,omitempty"`
}

// GCPAttrs decodes Attrs as the GCP shape. A malformed or empty blob decodes
// to a zero struct rather than an error, for the same reason AWSAttrs does:
// Attrs is provider extras, and a connector must stay listable even if one
// key is unreadable.
func (c *CloudConnector) GCPAttrs() GCPConnectorAttrs {
	var a GCPConnectorAttrs
	if len(c.Attrs) == 0 {
		return a
	}
	_ = json.Unmarshal(c.Attrs, &a)
	return a
}

// SetGCPAttrs encodes the GCP shape into Attrs.
func (c *CloudConnector) SetGCPAttrs(a GCPConnectorAttrs) error {
	raw, err := json.Marshal(a)
	if err != nil {
		return err
	}
	c.Attrs = raw
	return nil
}

/* ---------------------- GCP row attrs: identity, secret --------------------

   The same discipline AWSIdentityAttrs establishes: a fixed set of cross-cloud
   columns on the shared table, plus one typed provider struct serialized into
   the existing attrs jsonb. No GCP-specific column is added to any shared
   table, and no migration is needed for either of these. */

// GCPIdentityAttrs is the GCP shape of CloudIdentity.Attrs.
type GCPIdentityAttrs struct {
	// UniqueID is GCP's own immutable numeric id for the service account, and
	// it is the RECOGNITION KEY -- cloud_identity.native_id is built from it.
	//
	// Not the email. An email is an address: delete a service account and
	// create another at the same address and GCP gives it a new unique id,
	// while every "who is this" question asked by email would silently answer
	// with the old one's history. The email is a locator and lives below.
	UniqueID string `json:"unique_id,omitempty"`
	// Email is how every IAM binding, every workload attachment and every human
	// refers to this identity. Kept because it is the join key for policy data
	// and the only form anyone recognises -- but never the identity itself.
	Email string `json:"email,omitempty"`
	// ProjectID is the human-readable container id; ProjectNumber is the
	// immutable one. Both are kept for the same reason as Email and UniqueID: a
	// project id string can be reused after deletion, the number cannot.
	ProjectID     string `json:"project_id,omitempty"`
	ProjectNumber string `json:"project_number,omitempty"`
	// Description is the service account's own description field.
	Description string `json:"description,omitempty"`
	// OAuth2ClientID is the client id GCP assigns a service account, and is
	// what a Workspace domain-wide-delegation grant is keyed on. Recorded now
	// so the Workspace surface can join against it later without a re-scan.
	OAuth2ClientID string `json:"oauth2_client_id,omitempty"`
	// Disabled mirrors the provider's own disabled flag. CloudIdentity.Enabled
	// carries the same fact in the shared column; this keeps the provider's
	// word for it beside the rest of its evidence.
	Disabled bool `json:"disabled,omitempty"`
	// IdentityKind discriminates within GCP.
	IdentityKind string `json:"identity_kind,omitempty"`
	// SAClass is the service account classification (e.g. user_managed, default_compute, service_agent).
	SAClass string `json:"sa_class,omitempty"`
	// MemberType is the IAM member type (user, group, domain, serviceAccount, etc.).
	MemberType string `json:"member_type,omitempty"`
	// IsExternal indicates if the identity is outside the connector's scanned scope.
	IsExternal bool `json:"is_external,omitempty"`
	// Deleted indicates if the identity was deleted in GCP.
	Deleted bool `json:"deleted,omitempty"`
	// DeletedUID is the UID of the deleted principal, if available.
	DeletedUID string `json:"deleted_uid,omitempty"`
}

// GCPAttrs decodes Attrs as the GCP shape. Malformed or empty decodes to a zero
// struct rather than erroring, matching AWSAttrs.
func (i *CloudIdentity) GCPAttrs() GCPIdentityAttrs {
	var a GCPIdentityAttrs
	if len(i.Attrs) == 0 {
		return a
	}
	_ = json.Unmarshal(i.Attrs, &a)
	return a
}

// SetGCPAttrs encodes the GCP shape into Attrs.
func (i *CloudIdentity) SetGCPAttrs(a GCPIdentityAttrs) error {
	raw, err := json.Marshal(a)
	if err != nil {
		return err
	}
	i.Attrs = raw
	return nil
}

// Service-account key TYPE, in GCP's own spelling: who manages rotation.
//
// This is the distinction that decides whether a key is worth recording at all.
// A user-managed key is a credential a human created and can leak; a
// system-managed one is rotated by Google every few days and never leaves it.
// Only the first is a finding, and only the first is collected.
const (
	GCPKeyTypeUserManaged   = "USER_MANAGED"
	GCPKeyTypeSystemManaged = "SYSTEM_MANAGED"
)

// Service-account key ORIGIN, in GCP's own spelling: who generated the private
// key material.
//
// A SEPARATE FIELD from key type, and confirmed separate against the live API:
// a key can be USER_MANAGED (the customer's to rotate) and GOOGLE_PROVIDED
// (Google generated the material and handed it over) at the same time, which is
// what the console's "create key" flow produces. USER_PROVIDED means the
// customer uploaded their own public key and Google never held the private half.
// The two have different exposure stories, so they are recorded separately
// rather than collapsed.
const (
	GCPKeyOriginGoogleProvided = "GOOGLE_PROVIDED"
	GCPKeyOriginUserProvided   = "USER_PROVIDED"
)

// GCPSecretAttrs is the GCP shape of CloudSecret.Attrs.
type GCPSecretAttrs struct {
	// KeyOrigin is user_managed or google_managed, in GCP's own terms.
	KeyOrigin string `json:"key_origin,omitempty"`
	// KeyAlgorithm is e.g. "KEY_ALG_RSA_2048".
	KeyAlgorithm string `json:"key_algorithm,omitempty"`
	// KeyType is GCP's keyType field, e.g. "USER_MANAGED".
	KeyType string `json:"key_type,omitempty"`
	// DisableReason is GCP's own words for why a key is disabled, where it
	// gives any.
	DisableReason string `json:"disable_reason,omitempty"`
	// ServiceAccountEmail is the address the key belongs to. The row's
	// identity_id is the authoritative link; this is here so a key is
	// intelligible on its own in an export.
	ServiceAccountEmail string `json:"service_account_email,omitempty"`
	// ProjectID is the GCP project ID.
	ProjectID string `json:"project_id,omitempty"`
	// ProjectNumber is the GCP project number.
	ProjectNumber string `json:"project_number,omitempty"`
	// DisplayName is the cosmetic name of the key (API keys).
	DisplayName string `json:"display_name,omitempty"`
	// HMACState is the state of an HMAC key (ACTIVE, INACTIVE, DELETED).
	HMACState string `json:"hmac_state,omitempty"`
	// Restrictions holds API key usage restrictions.
	Restrictions *GCPAPIKeyRestrictions `json:"restrictions,omitempty"`
}

// GCPAttrs decodes Attrs as the GCP shape.
func (s *CloudSecret) GCPAttrs() GCPSecretAttrs {
	var a GCPSecretAttrs
	if len(s.Attrs) == 0 {
		return a
	}
	_ = json.Unmarshal(s.Attrs, &a)
	return a
}

// SetGCPAttrs encodes the GCP shape into Attrs.
func (s *CloudSecret) SetGCPAttrs(a GCPSecretAttrs) error {
	raw, err := json.Marshal(a)
	if err != nil {
		return err
	}
	s.Attrs = raw
	return nil
}

/* ============================================================================
   Ticket [2]: cloud_assume_edge, cloud_permission, cloud_resource.
   ========================================================================= */

// Who may assume an identity. These are the five values AWS writes today --
// the shared cross-cloud note splits "another account" into a SPECIFIC known
// principal (identity) and an unnamed one (external_account, including a bare
// account id, an account root ARN, or "*"), a distinction collapsed by ticket
// [2]'s own summary text but not by the schema it points at.
//
// NOT a closed set. cloud_assume_edge.subject_kind has no CHECK enumerating
// these -- see the migration's header -- because GCP and Azure both have
// federation and impersonation shapes that do not fit AWS's five. These
// constants exist so AWS's own code never hand-types the string, not to
// declare every value another connector may write.
const (
	AssumeSubjectCloudService = "cloud_service"
	AssumeSubjectIdentity     = "identity"
	AssumeSubjectK8sSA        = "k8s_service_account"
	AssumeSubjectCIPipeline   = "ci_pipeline"
	AssumeSubjectExternal     = "external_account"
)

// How the assumption happens, not who is assuming. Two come from a trust
// policy: a static principal (sts:AssumeRole), and a Federated principal
// (sts:AssumeRoleWithWebIdentity) -- which covers BOTH k8s_service_account and
// ci_pipeline, told apart by subject_kind and issuer rather than by mechanism.
//
// The third is not in any trust policy. EKS Pod Identity binds a service
// account to a role through an EKS association resource, and the role's trust
// policy names only the pods.eks.amazonaws.com service principal -- so the
// service account is invisible to a trust-policy read and the mechanism has to
// be recorded distinctly. See internal/awsdiscovery/eks.go.
//
// Also not a closed set -- see AssumeSubject* above. GCP service-account
// impersonation, for one, is none of these three.
const (
	AssumeMechanismSTSAssumeRole          = "sts_assume_role"
	AssumeMechanismOIDCFederation         = "oidc_federation"
	AssumeMechanismEKSPodIdentity         = "eks_pod_identity"
	AssumeMechanismGCPImpersonation       = "gcp_impersonation"
	AssumeMechanismGKEWorkloadIdentity    = "gke_workload_identity"
)

// KnownAWSAssumeSubjectKinds returns the subject kinds AWS's own scanner
// writes. Not an exhaustive list of legal values -- see the constants' own
// comment -- useful for a console filter or a validation warning, not for a
// database constraint.
func KnownAWSAssumeSubjectKinds() []string {
	return []string{
		AssumeSubjectCloudService, AssumeSubjectIdentity, AssumeSubjectK8sSA,
		AssumeSubjectCIPipeline, AssumeSubjectExternal,
	}
}

// CloudAssumeEdge is one principal in an identity's trust policy: who may
// become it, and how.
//
// UNIQUE(identity_id, subject_kind, subject) is the upsert's conflict target --
// a trust policy re-read on every scan updates the same row rather than
// duplicating a principal that has not changed.
type CloudAssumeEdge struct {
	ID          uuid.UUID `json:"id" gorm:"type:uuid;primaryKey;default:gen_random_uuid()"`
	WorkspaceID uuid.UUID `json:"workspace_id" gorm:"type:uuid;not null;index"`
	ConnectorID uuid.UUID `json:"connector_id" gorm:"type:uuid;not null"`
	IdentityID  uuid.UUID `json:"identity_id" gorm:"type:uuid;not null"`

	SubjectKind string `json:"subject_kind" gorm:"not null"`
	// Subject is the provider's own string, stored verbatim: a service
	// principal, a principal ARN, an account id/root ARN/"*", or an OIDC
	// subject claim.
	Subject string `json:"subject" gorm:"not null"`
	// Issuer is the OIDC issuer host, no scheme. Nil for an sts_assume_role
	// edge, which has no issuer.
	Issuer    *string `json:"issuer,omitempty"`
	Mechanism string  `json:"mechanism" gorm:"not null"`
	// K8sRef is set only for AssumeSubjectK8sSA, format
	// system:serviceaccount:<ns>:<sa> -- the exact string the Kubernetes
	// connector already records for the same pod.
	K8sRef *string         `json:"k8s_ref,omitempty"`
	Attrs  json.RawMessage `json:"attrs" gorm:"type:jsonb;not null;default:'{}'"`

	LastSeenGeneration int       `json:"last_seen_generation" gorm:"not null;default:0"`
	FirstSeenAt        time.Time `json:"first_seen_at" gorm:"not null;default:now()"`
	LastSeenAt         time.Time `json:"last_seen_at" gorm:"not null;default:now()"`
	RowUpdatedAt       time.Time `json:"row_updated_at" gorm:"not null;default:now()"`
}

func (CloudAssumeEdge) TableName() string { return "cloud_assume_edge" }

// GCPAssumeEdgeAttrs holds provider-specific attributes for a GCP assume edge.
type GCPAssumeEdgeAttrs struct {
	// ViaScope is the scope resource if the role was granted at scope level.
	ViaScope string `json:"via_scope,omitempty"`
	// Member is the IAM member string.
	Member string `json:"member,omitempty"`
	// SubjectIdentityID is the UUID string of the subject identity row.
	SubjectIdentityID string `json:"subject_identity_id,omitempty"`
	// External indicates if the subject identity is external to this project/scope.
	External bool `json:"external,omitempty"`
	// BasicRole indicates if the assume capability came from a basic role.
	BasicRole bool `json:"basic_role,omitempty"`
	// Roles are the GCP IAM roles enabling this edge.
	Roles []string `json:"roles,omitempty"`
	// Capabilities are the actions enabled (e.g. mint_token, act_as).
	Capabilities []string `json:"capabilities,omitempty"`
	// SourcePermissionIDs are the IDs of the permission rows generating this edge.
	SourcePermissionIDs []string `json:"source_permission_ids,omitempty"`
	// Conditional indicates if the edge is conditional.
	Conditional bool `json:"conditional,omitempty"`
	// ExpiresAt is when the edge expires (RFC3339).
	ExpiresAt string `json:"expires_at,omitempty"`
	// Pool is the workload identity pool identifier.
	Pool string `json:"pool,omitempty"`
	// Workforce indicates a workforce identity federation pool.
	Workforce bool `json:"workforce,omitempty"`
	// ProviderUnknown indicates if all providers in the pool are unknown/disabled.
	ProviderUnknown bool `json:"provider_unknown,omitempty"`
	// Providers lists the provider IDs in the pool.
	Providers []string `json:"providers,omitempty"`
	// Issuers lists the OIDC issuer hostnames.
	Issuers []string `json:"issuers,omitempty"`
	// Unconditioned indicates if the provider has no attribute condition.
	Unconditioned bool `json:"unconditioned,omitempty"`
	// AttributeCondition is the provider's attribute condition.
	AttributeCondition string `json:"attribute_condition,omitempty"`
	// AttributeMapping is the provider's attribute mapping.
	AttributeMapping map[string]string `json:"attribute_mapping,omitempty"`
}

// GCPAPIKeyRestrictions holds restrictions on a GCP API key.
type GCPAPIKeyRestrictions struct {
	// APITargets specifies the GCP API services this key is allowed to call.
	APITargets []string `json:"api_targets,omitempty"`
	// Referrers specifies allowed HTTP referrers.
	Referrers []string `json:"referrers,omitempty"`
	// IPs specifies allowed IP addresses.
	IPs []string `json:"ips,omitempty"`
	// Android specifies allowed Android application package names.
	Android []string `json:"android,omitempty"`
	// IOS specifies allowed iOS bundle IDs.
	IOS []string `json:"ios,omitempty"`
	// Unrestricted is true if the key has no restrictions.
	Unrestricted bool `json:"unrestricted,omitempty"`
}

// GCPPermissionAttrs holds provider-specific attributes for a GCP permission.
type GCPPermissionAttrs struct {
	// AttachedTo is the full resource name the binding is attached to.
	AttachedTo string `json:"attached_to,omitempty"`
	// GCPScopeKind is the kind of scope (resource, organization, folder, project).
	GCPScopeKind string `json:"gcp_scope_kind,omitempty"`
	// Ancestors are the resource hierarchy ancestors.
	Ancestors []string `json:"ancestors,omitempty"`
	// Project is the project the binding was found in.
	Project string `json:"project,omitempty"`
	// Member is the raw IAM member string.
	Member string `json:"member,omitempty"`
	// ReadTime is when the binding was read.
	ReadTime string `json:"read_time,omitempty"`
	// BindingRaw is the full binding as returned by Cloud Asset.
	BindingRaw json.RawMessage `json:"binding_raw,omitempty"`
	// RoleUnresolved is true if the role could not be resolved.
	RoleUnresolved bool `json:"role_unresolved,omitempty"`
	// BasicRole indicates if the role is a basic role (owner/editor/viewer).
	BasicRole bool `json:"basic_role,omitempty"`
	// RoleStage is the launch stage of the role (GA, BETA, ALPHA).
	RoleStage string `json:"role_stage,omitempty"`
	// RoleState is the state of the role (available, deleted, etc.).
	RoleState string `json:"role_state,omitempty"`
	// ExpiresAt is when the conditional binding expires (RFC3339).
	ExpiresAt string `json:"expires_at,omitempty"`
	// StartsAt is when the conditional binding starts (RFC3339).
	StartsAt string `json:"starts_at,omitempty"`
}

// Resource and permission sensitivity. A starting heuristic per the AWS plan's
// section 5: Secrets Manager, KMS and IAM are high; everything else is low.
// 'med' exists for a later ticket that refines this from tags or activity.
const (
	SensitivityLow    = "low"
	SensitivityMedium = "med"
	SensitivityHigh   = "high"
)

// CloudResource is the thing a grant points at. A row exists only because a
// cloud_permission statement named it -- nothing here scans an account for
// resources on its own.
type CloudResource struct {
	ID          uuid.UUID `json:"id" gorm:"type:uuid;primaryKey;default:gen_random_uuid()"`
	WorkspaceID uuid.UUID `json:"workspace_id" gorm:"type:uuid;not null;index"`
	ConnectorID uuid.UUID `json:"connector_id" gorm:"type:uuid;not null"`

	// Kind is typed by service, e.g. "s3_bucket", "dynamodb_table". Text, not an
	// enum -- a schema-wide enum of every AWS resource type would need a
	// migration for every new service AWS ships.
	Kind     string `json:"kind" gorm:"not null"`
	NativeID string `json:"native_id" gorm:"not null"`
	Name     string `json:"name" gorm:"not null;default:''"`

	// ResourceAccount is the account from the resource's OWN arn -- not the
	// connector that observed it. Empty where the ARN carries no account
	// segment, which is the normal case for an S3 bucket.
	ResourceAccount string `json:"resource_account" gorm:"not null;default:''"`
	// IsExternal marks a resource in some account other than the one scanned.
	//
	// A policy naming a cross-account ARN is a legitimate grant, and reporting
	// the scanned account for it made an external reference look local. Its
	// existence stays UNVERIFIED either way: a selector naming an ARN has never
	// been proof the thing is there.
	IsExternal bool `json:"is_external" gorm:"not null;default:false"`
	// ObjectKey is an S3 object's key, empty for a bucket and every other
	// service. A bucket and an object inside it are different grant targets.
	ObjectKey string `json:"object_key" gorm:"not null;default:''"`

	Sensitivity string `json:"sensitivity" gorm:"not null;default:'low'"`
	// SensitivitySource says where the rating came from, so a reader can weigh
	// it. Today everything AuthSec writes is heuristic_service; a customer
	// classification or a provider fact would be a different claim.
	SensitivitySource string `json:"sensitivity_source" gorm:"not null;default:'heuristic_service'"`
	// SensitivityReason is the rule in words, e.g. "kms is on the
	// high-sensitivity service list". Empty for low.
	SensitivityReason string `json:"sensitivity_reason" gorm:"not null;default:''"`

	// Classification beyond sensitivity (179): crown jewel, data category and
	// residency, from the resource's tags (provider_metadata) or a person
	// (customer_classification; ClassifiedBy/At are set only then).
	CrownJewel   bool       `json:"crown_jewel" gorm:"not null;default:false"`
	DataCategory string     `json:"data_category" gorm:"not null;default:''"`
	Residency    string     `json:"residency" gorm:"not null;default:''"`
	ClassifiedBy *uuid.UUID `json:"classified_by,omitempty" gorm:"type:uuid"`
	ClassifiedAt *time.Time `json:"classified_at,omitempty"`

	LastSeenGeneration int       `json:"last_seen_generation" gorm:"not null;default:0"`
	FirstSeenAt        time.Time `json:"first_seen_at" gorm:"not null;default:now()"`
	LastSeenAt         time.Time `json:"last_seen_at" gorm:"not null;default:now()"`
	RowUpdatedAt       time.Time `json:"row_updated_at" gorm:"not null;default:now()"`
}

func (CloudResource) TableName() string { return "cloud_resource" }

// Permission scope. Never expand a broad scope into the children it might
// cover -- scope_kind IS the record of the breadth, not an invitation to
// enumerate it.
const (
	PermissionScopeResource     = "resource"
	PermissionScopePrefix       = "prefix"
	PermissionScopeAccountWide  = "account_wide"
	PermissionEffectAllow       = "allow"
	PermissionEffectDeny        = "deny"
	PermissionPlaneCloud        = "cloud"
	PermissionPlaneAPI          = "api"
	PermissionDerivationGranted = "granted"
	// PermissionDerivationBoundary is a statement read from a permissions
	// BOUNDARY, not from a grant. It never adds access; it caps it. Kept as a
	// separate derivation so no query can mistake a ceiling for a grant.
	PermissionDerivationBoundary = "boundary"
	// PermissionDerivationEffective is not written by ticket [2]. Computing
	// effective access needs service control policies, permission boundaries
	// and session policies evaluated together, which the AWS plan's section 2
	// puts out of scope. The value exists so a later ticket can add effective
	// rows without a schema change.
	PermissionDerivationEffective = "effective"
)

// How constrained a recorded permission is. Discovery records constraints; it
// does not evaluate them, so every state below except "unconstrained" means the
// grant must not be rendered as plain access.
const (
	// ConstraintUnconstrained: no Condition, no NotAction, no NotResource, and
	// the identity carries no permissions boundary. What the statement says is
	// what it grants.
	ConstraintUnconstrained = "unconstrained"
	// ConstraintConditional: the statement carries a Condition we stored and
	// did not evaluate.
	ConstraintConditional = "conditional"
	// ConstraintNegated: the statement is written with NotAction or
	// NotResource. Its true extent depends on what else exists in the account.
	ConstraintNegated = "negated"
	// ConstraintBounded: the identity has a permissions boundary, so this grant
	// is capped by a separate document.
	ConstraintBounded = "bounded"
	// ConstraintUnknown: this row was collected before constraints were
	// recorded, so we do not know whether it was conditional or negated.
	//
	// It is the DEFAULT for a reason. "We never looked" must not be stored as
	// "we looked and found nothing" -- that is the same over-claim the
	// constraint columns exist to prevent, just moved into a backfill. A row
	// leaves this state when a scan that actually parses constraints rewrites
	// it.
	ConstraintUnknown = "unknown"
)

// CloudPermission is one grant: an identity may take these actions against
// that resource (or scope, when ResourceID is nil).
//
// UNIQUE(identity_id, native_id, resource_id) is the conflict target. NativeID
// already identifies the source statement; ResourceID completes the key for a
// statement naming more than one resource, which becomes one row per resource
// sharing the same NativeID.
type CloudPermission struct {
	ID          uuid.UUID `json:"id" gorm:"type:uuid;primaryKey;default:gen_random_uuid()"`
	WorkspaceID uuid.UUID `json:"workspace_id" gorm:"type:uuid;not null;index"`
	ConnectorID uuid.UUID `json:"connector_id" gorm:"type:uuid;not null"`
	IdentityID  uuid.UUID `json:"identity_id" gorm:"type:uuid;not null"`
	// ResourceID is nil on a wildcard or prefix grant. Never set to fill in a
	// resource that was not independently named.
	ResourceID *uuid.UUID `json:"resource_id,omitempty" gorm:"type:uuid"`

	Plane  string `json:"plane" gorm:"not null;default:'cloud'"`
	Effect string `json:"effect" gorm:"not null"`
	// RoleName is always nil for AWS. The shared schema names the column for
	// Azure's RBAC role assignments, which have one; an IAM policy statement
	// does not.
	RoleName *string        `json:"role_name,omitempty"`
	Actions  pq.StringArray `json:"actions" gorm:"type:text[];not null"`
	// NotActions is the statement's NotAction element: "every action except
	// these". Empty for an ordinary statement. A row with NotActions and no
	// Actions is not an empty grant -- it is a very broad one.
	NotActions pq.StringArray `json:"not_actions,omitempty" gorm:"type:text[]"`
	// NotResources is the statement's NotResource element, kept verbatim so a
	// bounded exclusion is never rendered as an unbounded "*".
	NotResources pq.StringArray `json:"not_resources,omitempty" gorm:"type:text[]"`
	// Condition is the statement's Condition block as AWS returned it, or nil
	// when the statement was unconditional. Stored, never evaluated -- see
	// ConstraintState.
	//
	// A pointer because the column is jsonb: an empty string is not valid JSON,
	// so "no condition" has to be NULL rather than ''.
	Condition *string `json:"condition,omitempty" gorm:"type:jsonb"`
	// ConstraintState says how far this row can be trusted as a statement of
	// access. It is the difference between "this identity has this permission"
	// and "this identity has this permission under conditions we recorded but
	// did not evaluate".
	ConstraintState string `json:"constraint_state" gorm:"not null;default:'unconstrained'"`
	ScopeKind       string `json:"scope_kind" gorm:"not null"`
	Derivation      string `json:"derivation" gorm:"not null;default:'granted'"`

	Sensitivity string `json:"sensitivity" gorm:"not null;default:'low'"`
	// LastExercisedAt is aggregated from cloud_usage by a later ticket. Always
	// nil as written by ticket [2].
	LastExercisedAt *time.Time `json:"last_exercised_at,omitempty"`
	// NativeID is where the grant came from: a managed policy ARN, or
	// "inline:<policy name>" for one defined on the identity directly, suffixed
	// with the statement's position so two statements in one document do not
	// collide.
	NativeID string `json:"native_id" gorm:"not null"`

	// Attrs is provider-specific attributes for permissions (GCP, Azure, etc.),
	// stored as JSON. Empty or nil when not applicable.
	Attrs json.RawMessage `json:"attrs,omitempty" gorm:"type:jsonb"`

	LastSeenGeneration int       `json:"last_seen_generation" gorm:"not null;default:0"`
	FirstSeenAt        time.Time `json:"first_seen_at" gorm:"not null;default:now()"`
	LastSeenAt         time.Time `json:"last_seen_at" gorm:"not null;default:now()"`
	RowUpdatedAt       time.Time `json:"row_updated_at" gorm:"not null;default:now()"`
}

func (CloudPermission) TableName() string { return "cloud_permission" }

/* ------------------------------ cloud_workload ---------------------------- */

// Runtime kinds AWS discovery writes. Text in the schema, not an enum -- see
// migration 015's header on why a new AWS compute service must not need a
// migration.
const (
	WorkloadLambdaFunction     = "lambda_function"
	WorkloadECSTaskDefinition  = "ecs_task_definition"
	WorkloadEC2Instance        = "ec2_instance"
	WorkloadBedrockAgent       = "bedrock_agent"
	WorkloadBedrockAgentCoreRT = "bedrock_agentcore_runtime"
	WorkloadBedrockAgentCoreGW = "bedrock_agentcore_gateway"
)

// CloudWorkload is compute that RUNS AS a cloud identity: a Lambda function, an
// ECS task definition, an EC2 instance, a Bedrock agent.
//
// It is not an identity and not an agent. It is the observation that this
// compute exists and runs as this role; whether it constitutes an agent is a
// later judgement, and migration 015's header explains why that judgement is
// deliberately not encoded here.
type CloudWorkload struct {
	ID          uuid.UUID `json:"id" gorm:"type:uuid;primaryKey;default:gen_random_uuid()"`
	WorkspaceID uuid.UUID `json:"workspace_id" gorm:"type:uuid;not null;index"`
	ConnectorID uuid.UUID `json:"connector_id" gorm:"type:uuid;not null"`

	// IdentityID is the role this compute runs as, nil when the workload could
	// not be attributed to a role this scan discovered. Nil is a finding --
	// compute nobody can tie to an identity -- not a broken row.
	IdentityID *uuid.UUID `json:"identity_id,omitempty" gorm:"type:uuid"`

	RuntimeKind string `json:"runtime_kind" gorm:"not null"`
	NativeID    string `json:"native_id" gorm:"not null"`
	Name        string `json:"name" gorm:"not null;default:''"`
	// Region matters here in a way it never did for IAM: every service in this
	// table is regional, and one name can be two workloads in two regions.
	Region string          `json:"region" gorm:"not null;default:''"`
	Attrs  json.RawMessage `json:"attrs" gorm:"type:jsonb;not null;default:'{}'"`

	LastSeenGeneration int       `json:"last_seen_generation" gorm:"not null;default:0"`
	FirstSeenAt        time.Time `json:"first_seen_at" gorm:"not null;default:now()"`
	LastSeenAt         time.Time `json:"last_seen_at" gorm:"not null;default:now()"`
	RowUpdatedAt       time.Time `json:"row_updated_at" gorm:"not null;default:now()"`
}

func (CloudWorkload) TableName() string { return "cloud_workload" }

// AWSWorkloadAttrs is the AWS shape of CloudWorkload.Attrs.
//
// Never holds a secret value. EnvVarNames exists because AWS returns Lambda
// environment variable VALUES with the function and offers no way to ask for
// names only -- the values are dropped at parse time and only the names reach
// this struct.
type AWSWorkloadAttrs struct {
	// ExecutionRoleARN is ECS's executionRoleArn or a Lambda's role as reported
	// by the service. For ECS this is deliberately NOT the identity: the task
	// role is what the application acts as, and attributing container
	// permissions to the execution role would report the wrong permissions.
	ExecutionRoleARN string `json:"execution_role_arn,omitempty"`
	// InstanceProfileARN is EC2 only. EC2 names an instance profile, a thin
	// wrapper holding exactly one role, so resolving it costs an extra call.
	InstanceProfileARN string `json:"instance_profile_arn,omitempty"`
	// EnvVarNames are Lambda environment variable names. NEVER values.
	EnvVarNames []string `json:"env_var_names,omitempty"`
	// EnvVarsUnread: AWS returned the function's environment as an error
	// (EnvironmentResponse.Error, e.g. Lambda could not decrypt the variables
	// with the function's KMS key) instead of its variables, so no names were
	// read -- EnvVarNames empty then means unknown, never "has none".
	EnvVarsUnread bool `json:"env_vars_unread,omitempty"`
	// VPCSubnetIDs and VPCSecurityGroupIDs are a Lambda's VPC settings: the
	// functions sharing a subnet and security-group combination share one
	// network interface (DNS attribution reads them).
	VPCSubnetIDs        []string `json:"vpc_subnet_ids,omitempty"`
	VPCSecurityGroupIDs []string `json:"vpc_security_group_ids,omitempty"`
	// FoundationModel is the Bedrock agent's model id.
	FoundationModel string `json:"foundation_model,omitempty"`
	// ArtifactDigest, ArtifactVersion and Deployer describe the running
	// version (awsdiscovery.Workload): agent instances are written from them.
	ArtifactDigest  string `json:"artifact_digest,omitempty"`
	ArtifactVersion string `json:"artifact_version,omitempty"`
	Deployer        string `json:"deployer,omitempty"`
	// Status is the provider's own lifecycle string, verbatim.
	Status string `json:"status,omitempty"`
	// UnresolvedRoleARN records a role the workload names that this scan could
	// not find in inventory, so an unattributed row still says which role it
	// was looking for.
	UnresolvedRoleARN string `json:"unresolved_role_arn,omitempty"`

	// DetailIncomplete: the workload was LISTED but its detail call failed
	// (GetAgent, DescribeTaskDefinition, GetAgentRuntime, GetGateway,
	// GetInstanceProfile). Its execution role is UNKNOWN this run -- not
	// absent -- so the repository keeps the previous row's attribution and
	// attrs instead of blanking them, and the projector leaves the execution
	// role state and edges as they were rather than writing "none" (D-53).
	// DetailError names the call and the AWS error code.
	DetailIncomplete bool   `json:"detail_incomplete,omitempty"`
	DetailError      string `json:"detail_error,omitempty"`

	// GatewayTargets are an AgentCore gateway's targets, which §1.4 makes
	// ATTRIBUTES of the gateway, not objects. TargetsIncomplete is set when
	// ListGatewayTargets failed; the previous list is then kept, never
	// replaced by an empty one.
	GatewayTargets    []AWSGatewayTarget `json:"gateway_targets,omitempty"`
	TargetsIncomplete bool               `json:"targets_incomplete,omitempty"`

	// Managed agent configuration (SecOps C2, SPEC-authsec-iga-backend.md
	// §6.2; awsdiscovery/bedrock_config.go). Bedrock agents: guardrail,
	// session TTL, orchestration, action groups (tools) and knowledge bases.
	// AgentConfigCollected: the action group and knowledge base lists were
	// read this run, so an absent list is "none", not unknown. A list whose
	// read failed is flagged *_incomplete and the previous list is kept
	// (workloadAttrsMerge). Never an instruction, a prompt or a schema body.
	AgentConfigCollected          bool                    `json:"agent_config_collected,omitempty"`
	AgentIdleSessionTTLSeconds    int32                   `json:"agent_idle_session_ttl_seconds,omitempty"`
	AgentGuardrailID              string                  `json:"agent_guardrail_id,omitempty"`
	AgentGuardrailVersion         string                  `json:"agent_guardrail_version,omitempty"`
	AgentOrchestrationType        string                  `json:"agent_orchestration_type,omitempty"`
	AgentCollaboration            string                  `json:"agent_collaboration,omitempty"`
	AgentActionGroups             []AWSAgentActionGroup   `json:"agent_action_groups,omitempty"`
	AgentActionGroupsIncomplete   bool                    `json:"agent_action_groups_incomplete,omitempty"`
	AgentKnowledgeBases           []AWSAgentKnowledgeBase `json:"agent_knowledge_bases,omitempty"`
	AgentKnowledgeBasesIncomplete bool                    `json:"agent_knowledge_bases_incomplete,omitempty"`
	// AgentConfigErrors are "<call> <AWS code>" per configuration call that
	// failed this run (DECISION C2-2: the agent's, never its surface's).
	AgentConfigErrors []string `json:"agent_config_errors,omitempty"`

	// AgentCore runtimes: network mode, protocol, inbound authorizer, the
	// workload identity, and the gateways the runtime's environment names
	// (ids only, DECISION C2-3).
	RuntimeConfigCollected     bool     `json:"runtime_config_collected,omitempty"`
	RuntimeNetworkMode         string   `json:"runtime_network_mode,omitempty"`
	RuntimeProtocol            string   `json:"runtime_protocol,omitempty"`
	RuntimeWorkloadIdentityARN string   `json:"runtime_workload_identity_arn,omitempty"`
	RuntimeInboundAuth         string   `json:"runtime_inbound_auth,omitempty"`
	RuntimeGatewayIDs          []string `json:"runtime_gateway_ids,omitempty"`
}

// AWSAgentActionGroup is one Bedrock agent action group: a tool. The schema's
// source kind and function names only, never its body.
type AWSAgentActionGroup struct {
	ID                string   `json:"id"`
	Name              string   `json:"name"`
	State             string   `json:"state"`
	Executor          string   `json:"executor"`
	ExecutorLambdaARN string   `json:"executor_lambda_arn"`
	SchemaSource      string   `json:"schema_source"`
	FunctionNames     []string `json:"function_names"`
	ParentSignature   string   `json:"parent_signature"`
	DetailError       string   `json:"detail_error"`
}

// AWSAgentKnowledgeBase is one knowledge base a Bedrock agent is associated
// with.
type AWSAgentKnowledgeBase struct {
	ID                   string   `json:"id"`
	AgentState           string   `json:"agent_state"`
	ARN                  string   `json:"arn"`
	Name                 string   `json:"name"`
	Status               string   `json:"status"`
	Type                 string   `json:"type"`
	StorageType          string   `json:"storage_type"`
	RoleARN              string   `json:"role_arn"`
	DataSourceTypes      []string `json:"data_source_types"`
	DataSourceCount      int      `json:"data_source_count"`
	DataSourcesTruncated bool     `json:"data_sources_truncated"`
	DataSourcesError     string   `json:"data_sources_error"`
	DetailError          string   `json:"detail_error"`
}

// AWSGatewayTarget is one AgentCore gateway target: id, name, status and type
// verbatim (§1.4). Its backing tool is not collected (§1.2).
//
// The JSON keys are exactly the workload detail's provider_attrs shape,
// gateway_targets [{id, name, status, type}] (D-85), so the projector copies
// the list as stored instead of renaming keys on the way through. All four
// keys on every target, "" when AWS returned none: the shape is the contract,
// and a key that comes and goes with the data is not a shape.
type AWSGatewayTarget struct {
	TargetID string `json:"id"`
	Name     string `json:"name"`
	Status   string `json:"status"`
	Type     string `json:"type"`
}

// AWSAttrs decodes the AWS attrs, returning the zero value on anything
// unparseable rather than failing a read.
func (w *CloudWorkload) AWSAttrs() AWSWorkloadAttrs {
	var a AWSWorkloadAttrs
	if len(w.Attrs) == 0 {
		return a
	}
	_ = json.Unmarshal(w.Attrs, &a)
	return a
}

// SetAWSAttrs encodes the AWS attrs.
func (w *CloudWorkload) SetAWSAttrs(a AWSWorkloadAttrs) error {
	raw, err := json.Marshal(a)
	if err != nil {
		return err
	}
	w.Attrs = raw
	return nil
}

/* -------------------------------- cloud_usage ----------------------------- */

// Where a usage row's evidence came from. The two support different claims:
// service-last-accessed is per service, CloudTrail is per call.
const (
	UsageSourceServiceLastAccessed = "service_last_accessed"
	UsageSourceCloudTrail          = "cloudtrail"
)

// CloudUsage is evidence that an identity actually exercised a service, as
// opposed to merely being permitted to.
//
// The grain is (identity, service, source) because that is the grain AWS
// reports -- see migration 016's header on why a per-action grain would be
// invented precision.
type CloudUsage struct {
	ID          uuid.UUID `json:"id" gorm:"type:uuid;primaryKey;default:gen_random_uuid()"`
	WorkspaceID uuid.UUID `json:"workspace_id" gorm:"type:uuid;not null;index"`
	ConnectorID uuid.UUID `json:"connector_id" gorm:"type:uuid;not null"`
	IdentityID  uuid.UUID `json:"identity_id" gorm:"type:uuid;not null"`

	// Service is the AWS namespace as AWS reports it: "s3", "dynamodb".
	Service string `json:"service" gorm:"not null"`
	// LastUsedAt nil means AWS reports the service was NEVER accessed in the
	// tracking window. That is the most actionable row in the table, not
	// missing data -- a service that could not be read produces no row at all.
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	Source     string     `json:"source" gorm:"not null;default:'service_last_accessed'"`
	// GeneratedAt is when AWS produced the report, which can be materially
	// older than the scan that stored it.
	GeneratedAt *time.Time      `json:"generated_at,omitempty"`
	Attrs       json.RawMessage `json:"attrs" gorm:"type:jsonb;not null;default:'{}'"`

	LastSeenGeneration int       `json:"last_seen_generation" gorm:"not null;default:0"`
	FirstSeenAt        time.Time `json:"first_seen_at" gorm:"not null;default:now()"`
	LastSeenAt         time.Time `json:"last_seen_at" gorm:"not null;default:now()"`
	RowUpdatedAt       time.Time `json:"row_updated_at" gorm:"not null;default:now()"`
}

func (CloudUsage) TableName() string { return "cloud_usage" }

/* --------------------------- cloud_scan_checkpoint ------------------------ */

// Resumable scan phases. Free text in the schema -- see migration 017's header
// on why an unrecognised phase must be inert rather than an error.
const (
	// ScanPhaseIdentityPolicies is the per-identity policy fetch: the phase
	// that costs roughly seven calls per identity and dominates a large scan.
	ScanPhaseIdentityPolicies = "identity_policies"
	// ScanPhaseActivity is the per-identity service-last-accessed report job.
	ScanPhaseActivity = "activity"
)

// ScanPhaseWorkloads names the per-region workload phase for one region.
func ScanPhaseWorkloads(region string) string { return "workloads:" + region }

// CloudScanCheckpoint records how far one phase of one scan attempt got, so an
// interrupted scan resumes instead of repeating thousands of AWS calls.
//
// Cursor is the last item the phase finished, in that phase's deterministic
// sort order. Resuming skips everything at or before it -- safe because those
// items' rows were already written and stamped with this same generation.
type CloudScanCheckpoint struct {
	WorkspaceID uuid.UUID `json:"workspace_id" gorm:"type:uuid;primaryKey"`
	ConnectorID uuid.UUID `json:"connector_id" gorm:"type:uuid;primaryKey"`
	Generation  int       `json:"generation" gorm:"primaryKey"`
	Phase       string    `json:"phase" gorm:"primaryKey"`

	Cursor    string    `json:"cursor" gorm:"not null;default:''"`
	DoneCount int       `json:"done_count" gorm:"not null;default:0"`
	UpdatedAt time.Time `json:"updated_at" gorm:"not null;default:now()"`
}

func (CloudScanCheckpoint) TableName() string { return "cloud_scan_checkpoint" }
