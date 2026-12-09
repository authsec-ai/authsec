package igaread

// Access lost (connections.go, AWS): "deleted is not the same as can't see".
// A connection whose newest scans could not assume the role, or were denied
// on every surface they tried, has LOST ACCESS since the first of them. That
// is a state of the connection, never a reason to retire what it found:
// igagraph's canEnd refuses to end anything a failed or denied run did not
// see, and nothing here changes that.
//
//	newest terminal runs (published, failed; abandoned ones are skipped:
//	"gave up after N attempts" names no cause), newest first:
//	  failed, its error names sts:AssumeRole   -> lost (assume_role_failed)
//	  published, every surface it tried denied -> lost (all_surfaces_denied)
//	  anything else                            -> the streak ends
//	lost when the newest one is lost; since = when the OLDEST run of that
//	unbroken streak ended (within the last connAccessWindow runs).

import (
	"encoding/json"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/models"
)

// Access-lost reason codes (connection.reason_code), additive.
const (
	connLost                = "lost"
	connReasonAssumeFailed  = "assume_role_failed"
	connReasonAllDenied     = "all_surfaces_denied"
	connAccessWindow        = 20
	connAccessRunsStatement = `
	SELECT x.connector_id, x.status, x.last_error, x.coverage, x.updated_at, x.published_at
	  FROM cloud_connector c
	 CROSS JOIN LATERAL (
	        SELECT r.id, r.connector_id, r.status, r.last_error, r.coverage, r.requested_at, r.updated_at, r.published_at
	          FROM cloud_scan_run r
	         WHERE r.workspace_id = c.workspace_id AND r.connector_id = c.id AND r.status IN (?, ?, ?)
	         ORDER BY r.requested_at DESC, r.id DESC
	         LIMIT ?) x
	 WHERE c.workspace_id = ? AND c.provider = ? AND c.status <> ?
	 ORDER BY x.connector_id, x.requested_at DESC, x.id DESC`
)

// awsAPIErrorCode is the code the AWS SDK prints in an error's text
// ("api error AccessDenied: ..."): a run keeps only the text.
var awsAPIErrorCode = regexp.MustCompile(`api error ([A-Za-z][A-Za-z0-9.]*):`)

// accessRun is one terminal run, as the access rule reads it.
type accessRun struct {
	ConnectorID uuid.UUID
	Status      string
	LastError   string
	Coverage    json.RawMessage
	UpdatedAt   time.Time
	PublishedAt *time.Time
}

// accessLost is a lost connection's state.
type accessLost struct {
	Since     time.Time
	Reason    string
	ErrorCode *string
}

// connAccessLost reads every live AWS connector's newest terminal runs and
// returns the lost ones, by connector.
func connAccessLost(q *Query) (map[uuid.UUID]*accessLost, error) {
	var runs []accessRun
	if err := q.DB().Raw(connAccessRunsStatement,
		models.CloudScanRunPublished, models.CloudScanRunFailed, models.CloudScanRunAbandoned, connAccessWindow,
		q.WS, models.CloudProviderAWS, models.CloudConnectorRevoked).Scan(&runs).Error; err != nil {
		return nil, err
	}
	by := map[uuid.UUID][]accessRun{}
	for _, r := range runs {
		by[r.ConnectorID] = append(by[r.ConnectorID], r)
	}
	out := map[uuid.UUID]*accessLost{}
	for id, rs := range by {
		if l := accessLostOf(rs); l != nil {
			out[id] = l
		}
	}
	return out, nil
}

// accessLostOf applies the rule to one connector's runs, newest first.
func accessLostOf(runs []accessRun) *accessLost {
	var lost *accessLost
	for _, r := range runs {
		if r.Status == models.CloudScanRunAbandoned {
			continue
		}
		reason, code, at, ok := runLostAccess(r)
		if !ok {
			break
		}
		if lost == nil {
			lost = &accessLost{Reason: reason, ErrorCode: code}
		}
		lost.Since = at
	}
	return lost
}

// runLostAccess says whether one run shows the access lost, why, the AWS
// error code when the run recorded one, and when the run ended.
func runLostAccess(r accessRun) (reason string, code *string, at time.Time, ok bool) {
	switch r.Status {
	case models.CloudScanRunFailed:
		if !strings.Contains(r.LastError, "AssumeRole") {
			return "", nil, time.Time{}, false
		}
		if m := awsAPIErrorCode.FindStringSubmatch(r.LastError); m != nil {
			code = &m[1]
		}
		return connReasonAssumeFailed, code, r.UpdatedAt, true
	case models.CloudScanRunPublished:
		var cov models.ScanCoverage
		if len(r.Coverage) == 0 || json.Unmarshal(r.Coverage, &cov) != nil {
			return "", nil, time.Time{}, false
		}
		code, denied := allSurfacesDenied(cov)
		if !denied {
			return "", nil, time.Time{}, false
		}
		at = r.UpdatedAt
		if r.PublishedAt != nil {
			at = *r.PublishedAt
		}
		return connReasonAllDenied, code, at, true
	}
	return "", nil, time.Time{}, false
}

// allSurfacesDenied: at least one surface was tried and every surface tried
// was denied (unsupported, not selected, unknown and not configured were not
// tried). The code is the first denied surface's, by name, when recorded.
func allSurfacesDenied(cov models.ScanCoverage) (*string, bool) {
	tried, first := 0, ""
	var code *string
	for surface, s := range cov.Surfaces {
		switch s.State {
		case models.CloudCoverageUnsupported, models.CloudCoverageNotSelected,
			models.CloudCoverageUnknown, models.CloudCoverageNotConfigured:
			continue
		case models.CloudCoverageDenied:
			tried++
			if s.ErrorCode != "" && (first == "" || surface < first) {
				first, code = surface, &s.ErrorCode
			}
		default:
			return nil, false
		}
	}
	if tried == 0 {
		return nil, false
	}
	if code != nil {
		c := *code
		return &c, true
	}
	return nil, true
}
