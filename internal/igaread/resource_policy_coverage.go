package igaread

// resource_policy_coverage on GET /resources/:id (B2, AS-481): why
// resource_policy says what it says, per integration that tried to read it.
//
// resource_policy keeps D-19's meaning: read is true only when a policy
// document was recorded. "Read, no policy", "no such bucket", "refused by an
// SCP" and "never tried" all leave it {read: false, has_deny: null}. This
// object tells them apart from the graph scan's per-object reads
// (cloud_resource_policy_read, migration 570) at the snapshot's revision: a
// read counts only when its run published at or below the revision, and
// before the revision's publication time (the same rule as D-19's
// candidates). Runs before 570 recorded nothing, so a reference with no read
// says unknown and never a guessed cause.

import (
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/models"
)

// ResourcePolicyCoverage is resource_policy_coverage. Cause and remedy are
// the reference's own: the reads' when there are reads (an integration that
// read the policy decides; otherwise the newest failed or skipped read),
// otherwise what this view knows of the reference's type. cause is null only
// when a read found and parsed a policy.
type ResourcePolicyCoverage struct {
	Cause  *string                `json:"cause"`
	Remedy string                 `json:"remedy"`
	Reads  []ResourcePolicyReadAt `json:"reads"`
}

// ResourcePolicyReadAt is one integration's newest read of the reference at
// the revision, and its newest read that AWS answered (last_reliable; the
// same read when the newest was answered, null when none was).
type ResourcePolicyReadAt struct {
	Integration string `json:"integration"`
	AccountID   string `json:"account_id"`
	// Attempted is false when the read was skipped by design (another
	// account's bucket or key, no client).
	Attempted bool    `json:"attempted"`
	Outcome   string  `json:"outcome"`
	Cause     *string `json:"cause"`
	// API is the call. ErrorCode is AWS's code, DeniedBy the policy type
	// AWS's documented denial phrase names (scp, resource_policy ...): null
	// when there was none. AWS's message is never kept.
	API          string                `json:"api"`
	ErrorCode    *string               `json:"error_code"`
	DeniedBy     *string               `json:"denied_by"`
	Remedy       string                `json:"remedy"`
	CollectedAt  any                   `json:"collected_at"`
	ScanRun      string                `json:"scan_run"`
	LastReliable *ResourcePolicyAnswer `json:"last_reliable"`
}

// ResourcePolicyAnswer is a read AWS answered: its cause (null when a policy
// was read and parsed), when, and by which run.
type ResourcePolicyAnswer struct {
	Cause       *string `json:"cause"`
	CollectedAt any     `json:"collected_at"`
	ScanRun     string  `json:"scan_run"`
}

// GovernanceCollectedTypes are the typed kinds (ResourceType) whose resource
// policy the access-policy pipeline collects by enumeration (056,
// awsdiscovery.CollectedForms) while this page does not read it: their cause
// here is excluded_by_view, never unsupported.
var GovernanceCollectedTypes = map[string]bool{
	"sqs_queue": true, "sns": true, "lambda_function": true, "lambda_layer": true,
	"secretsmanager_secret": true,
}

// resourcePolicyReadable is whether the graph scan reads this exact
// reference's own policy: a bucket or key, named exactly (a pattern names no
// one resource, and the scan never reads one).
func resourcePolicyReadable(text string) bool {
	return ResourcePolicyTypes[ResourceType(text)] && !strings.ContainsAny(text, "*?")
}

// resourcePolicyViewCause is the cause and remedy when no read is recorded.
func resourcePolicyViewCause(text string) (string, string) {
	kind := ResourceType(text)
	switch {
	case resourcePolicyReadable(text):
		// Supported, and nothing recorded at this revision: a run before 570,
		// or no run that named it published yet. The next scan records it.
		return models.PolicyCauseUnknown, models.RemedyRetry
	case ResourcePolicyTypes[kind], kind == "s3_object", GovernanceCollectedTypes[kind]:
		// A pattern or an object selector: the bucket's or key's own page
		// shows its policy. A type the access-policy pipeline collects.
		return models.PolicyCauseExcludedByView, models.RemedyNone
	}
	return models.PolicyCauseUnsupported, models.RemedyNone
}

type resourcePolicyReadRow struct {
	Which       string
	ConnectorID uuid.UUID
	ScanRunID   uuid.UUID
	API         string
	Outcome     string
	Cause       string
	ErrorCode   string
	DeniedBy    string
	Remedy      string
	ReadAt      time.Time
}

// ResourcePolicyCoverageOf reads resource_policy_coverage for a reference's
// text at the snapshot's revision. Integrations no longer current are not
// reported (as resourceCoverage does not report their runs).
func ResourcePolicyCoverageOf(q *Query, accts *Accounts, text string) (ResourcePolicyCoverage, error) {
	out := ResourcePolicyCoverage{Reads: []ResourcePolicyReadAt{}}
	var rows []resourcePolicyReadRow
	if q.Rev != nil && resourcePolicyReadable(text) {
		// Per connector: the newest read, and the newest answered read. Both
		// by a run published at or below the revision, read before its
		// publication. idx_cloud_rpr_subject serves both halves.
		pick := func(which, extra string) string {
			return `(SELECT DISTINCT ON (r.connector_id) '` + which + `' AS which, r.connector_id, r.scan_run_id,
			                r.api, r.outcome, r.cause, r.error_code, r.denied_by, r.remedy, r.read_at
			           FROM cloud_resource_policy_read r
			          WHERE r.workspace_id = @ws AND r.resource_native_id = @text AND r.read_at <= @at` + extra + `
			            AND EXISTS (SELECT 1 FROM iga_publication pb
			                         WHERE pb.workspace_id = r.workspace_id AND pb.scan_run_id = r.scan_run_id
			                           AND pb.rev <= @rev)
			          ORDER BY r.connector_id, r.read_at DESC, r.scan_run_id DESC)`
		}
		if err := q.DB().Raw(pick("latest", "")+` UNION ALL `+pick("reliable", ` AND r.outcome = 'read'`),
			map[string]any{"ws": q.WS, "text": text, "at": q.Rev.PublishedAt, "rev": q.Rev.Rev}).
			Scan(&rows).Error; err != nil {
			return out, err
		}
	}
	reliable := map[uuid.UUID]resourcePolicyReadRow{}
	for _, r := range rows {
		if r.Which == "reliable" {
			reliable[r.ConnectorID] = r
		}
	}
	readAt := map[string]time.Time{} // integration -> its newest read's time
	for _, r := range rows {
		conn := accts.CurrentConnector(r.ConnectorID)
		if r.Which != "latest" || conn == nil {
			continue
		}
		v := ResourcePolicyReadAt{
			Integration: R(RefConnector, r.ConnectorID), AccountID: conn.AccountID,
			Attempted: r.Outcome != models.PolicyReadSkipped, Outcome: r.Outcome,
			Cause: strPtr(r.Cause), API: r.API, ErrorCode: strPtr(r.ErrorCode), DeniedBy: strPtr(r.DeniedBy),
			Remedy: r.Remedy, CollectedAt: T(r.ReadAt), ScanRun: R(RefScanRun, r.ScanRunID),
		}
		if a, ok := reliable[r.ConnectorID]; ok {
			v.LastReliable = &ResourcePolicyAnswer{Cause: strPtr(a.Cause), CollectedAt: T(a.ReadAt),
				ScanRun: R(RefScanRun, a.ScanRunID)}
		}
		out.Reads = append(out.Reads, v)
		readAt[v.Integration] = r.ReadAt
	}
	sort.Slice(out.Reads, func(i, j int) bool {
		if out.Reads[i].AccountID != out.Reads[j].AccountID {
			return out.Reads[i].AccountID < out.Reads[j].AccountID
		}
		return out.Reads[i].Integration < out.Reads[j].Integration
	})

	if len(out.Reads) == 0 {
		cause, remedy := resourcePolicyViewCause(text)
		out.Cause, out.Remedy = &cause, remedy
		return out, nil
	}
	// An integration that read it decides; else the newest attempt.
	var pick *ResourcePolicyReadAt
	for i := range out.Reads {
		r := &out.Reads[i]
		if r.Outcome == models.PolicyReadRead {
			pick = r
			break
		}
		if pick == nil || readAt[r.Integration].After(readAt[pick.Integration]) {
			pick = r
		}
	}
	out.Cause, out.Remedy = pick.Cause, pick.Remedy
	return out, nil
}

// resourcePolicyRunOutcomes is, per run, the outcome of THIS reference's read
// in that run: what resourceCoverage needs to tell a refusal of this object
// from a refusal of another one in the same account.
func resourcePolicyRunOutcomes(q *Query, text string, runs []uuid.UUID) (map[uuid.UUID]string, error) {
	out := map[uuid.UUID]string{}
	if len(runs) == 0 || text == "" {
		return out, nil
	}
	var rows []struct {
		ScanRunID uuid.UUID
		Outcome   string
	}
	if err := q.DB().Raw(`SELECT scan_run_id, outcome FROM cloud_resource_policy_read
	                       WHERE workspace_id = ? AND resource_native_id = ? AND scan_run_id IN ?`,
		q.WS, text, runs).Scan(&rows).Error; err != nil {
		return nil, err
	}
	for _, r := range rows {
		out[r.ScanRunID] = r.Outcome
	}
	return out, nil
}
