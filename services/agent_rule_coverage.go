package services

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime/awsranges"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	"github.com/authsec-ai/authsec/internal/tenancy"
)

// Rule coverage (SPEC-authsec-iga-backend §5.2, SecOps C4): each detection
// rule's contract row (detect.TelemetryContract) with the workspace's state
// -- available, degraded or unavailable, and why -- computed from what has
// actually arrived: the AWS sources' states (CloudTrail by stream or scan,
// GuardDuty: secops_coverage.go, A2-2/A2-3), evidence of read-only calls, of
// CloudWatch Logs searches, of Cognito calls, of S3 data events and of model
// calls, AWS's IP ranges, the indicator feed's age and GuardDuty findings.
// It is shown in /capabilities (detection_rules) and on Coverage
// (GET /coverage/rules), and recorded on every alert when it opens
// (agent_alert.coverage_state). A rule whose source is missing is never
// silently quiet: it reads "unavailable" with the reason.
//
// DECISION C4-13: "not seen" stands in for "not logged" where AuthSec cannot
// read the trail's selectors: no CloudWatch Logs search (30 days), no Cognito
// call (30 days), no S3 data event (7 days) reads as unavailable with that
// reason; it may also mean nobody made such a call.

// RuleCoverage is one rule's contract row and state.
type RuleCoverage struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	State        string   `json:"state"`
	Reason       string   `json:"reason"`
	Producer     string   `json:"producer"`
	DetailType   string   `json:"detail_type"`
	Selectors    string   `json:"selectors"`
	Fields       []string `json:"fields"`
	MissingState string   `json:"missing_state"`
	Confirm      bool     `json:"confirm"`
	Verification string   `json:"verification"`
}

// MarshalJSON writes reason as null for an available rule (SecOps A2: every
// capabilities and coverage reason is a string or null, never "").
func (r RuleCoverage) MarshalJSON() ([]byte, error) {
	type plain RuleCoverage
	fields := r.Fields
	if fields == nil {
		fields = []string{}
	}
	p := plain(r)
	p.Fields = fields
	return json.Marshal(struct {
		plain
		Reason *string `json:"reason"`
	}{plain: p, Reason: strPtr(r.Reason)})
}

// Lookbacks of the coverage facts.
const (
	ruleCoverageTrailLookback = 8 * 24 * time.Hour
	ruleCoverageS3Lookback    = 7 * 24 * time.Hour
	ruleCoverageRareLookback  = 30 * 24 * time.Hour
	ruleCoverageCacheFor      = 5 * time.Minute
)

// ruleCoverageFacts are the needs' states for one workspace.
type ruleCoverageFacts map[string]struct{ state, reason string }

var ruleCoverageCache struct {
	sync.Mutex
	at  map[uuid.UUID]time.Time
	val map[uuid.UUID]map[detect.ID]RuleCoverage
}

func existsTx(tx *gorm.DB, q string, args ...any) (bool, error) {
	var n int64
	if err := tx.Raw(`SELECT count(*) FROM (`+q+` LIMIT 1) x`, args...).Scan(&n).Error; err != nil {
		return false, err
	}
	return n > 0, nil
}

// ruleCoverageNeeds computes each need's state on tx (under RLS for ws).
func ruleCoverageNeeds(tx *gorm.DB, ws uuid.UUID, now time.Time) (ruleCoverageFacts, error) {
	conns, _, err := readAWSSources(tx, ws, coverageMaxConnectors)
	if err != nil {
		return nil, err
	}
	return ruleCoverageNeedsWith(tx, ws, conns, now)
}

// ruleCoverageNeedsWith computes the needs from ws's AWS connections as read
// by readAWSSources (SecOps A2: the trail and GuardDuty needs follow the
// sources' states, DECISIONS A2-2 and A2-3).
func ruleCoverageNeedsWith(tx *gorm.DB, ws uuid.UUID, conns []awsSourceConnector, now time.Time) (ruleCoverageFacts, error) {
	f := ruleCoverageFacts{}
	set := func(need, state, reason string) { f[need] = struct{ state, reason string }{state, reason} }
	ts, tr := trailNeed(conns, now)
	set(detect.NeedTrail, ts, tr)
	evidence := func(need, q string, since time.Duration, missing, reason string, args ...any) error {
		ok, err := existsTx(tx, `SELECT 1 FROM agent_evidence_event WHERE workspace_id = ? AND event_time >= ? AND `+q,
			append([]any{ws, now.Add(-since)}, args...)...)
		if err != nil {
			return err
		}
		if ok {
			set(need, detect.CoverageAvailable, "")
		} else {
			set(need, missing, reason)
		}
		return nil
	}
	if err := evidence(detect.NeedReadOnly, `(event_name LIKE 'List%' OR event_name LIKE 'Describe%' OR event_name LIKE 'Get%')`,
		ruleCoverageTrailLookback, detect.CoverageDegraded, "No read-only management event received in the last 8 days."); err != nil {
		return nil, err
	}
	if err := evidence(detect.NeedLogSearch, `event_source = 'logs.amazonaws.com' AND event_name IN ('FilterLogEvents', 'StartQuery', 'GetLogEvents', 'StartLiveTail')`,
		ruleCoverageRareLookback, detect.CoverageUnavailable,
		"No CloudWatch Logs search recorded in the last 30 days (whether CloudTrail records these calls is unconfirmed)."); err != nil {
		return nil, err
	}
	if err := evidence(detect.NeedCognito, `event_source IN ('cognito-idp.amazonaws.com', 'cognito-identity.amazonaws.com')`,
		ruleCoverageRareLookback, detect.CoverageUnavailable,
		"No Cognito user-pool or identity call recorded in the last 30 days (how CloudTrail records them is unconfirmed)."); err != nil {
		return nil, err
	}
	if err := evidence(detect.NeedS3Data, `event_source = 's3.amazonaws.com' AND event_name IN ('GetObject', 'PutObject', 'DeleteObject', 'HeadObject')`,
		ruleCoverageS3Lookback, detect.CoverageUnavailable,
		"No S3 data event received in the last 7 days: the trail does not log S3 data events for the buckets in scope."); err != nil {
		return nil, err
	}
	if err := evidence(detect.NeedModelCalls, `event_source IN ('bedrock.amazonaws.com', 'bedrock-agentcore.amazonaws.com')
	                                           AND event_name IN ('InvokeModel', 'InvokeModelWithResponseStream', 'Converse', 'ConverseStream',
	                                                              'InvokeAgent', 'InvokeInlineAgent', 'RetrieveAndGenerate', 'InvokeFlow')`,
		ruleCoverageRareLookback, detect.CoverageDegraded, "No model call received in the last 30 days."); err != nil {
		return nil, err
	}
	gs, gr, err := guardDutyNeed(tx, ws, conns, now)
	if err != nil {
		return nil, err
	}
	set(detect.NeedGuardDuty, gs, gr)
	st, reason := awsranges.State(now)
	set(detect.NeedAWSRanges, st, reason)
	return f, nil
}

// ruleCoverageFrom combines the needs into each rule's state.
func ruleCoverageFrom(f ruleCoverageFacts, indicatorState, indicatorReason string) map[detect.ID]RuleCoverage {
	f[detect.NeedIndicators] = struct{ state, reason string }{indicatorState, indicatorReason}
	out := map[detect.ID]RuleCoverage{}
	for _, t := range detect.TelemetryContract {
		state, reason := detect.CoverageAvailable, ""
		for _, need := range t.Needs {
			n, ok := f[need]
			if !ok || n.state == detect.CoverageAvailable {
				continue
			}
			s := n.state
			degradeOnly := false
			for _, d := range t.Degrades {
				if d == need {
					degradeOnly = true
				}
			}
			if degradeOnly && s == detect.CoverageUnavailable {
				s = detect.CoverageDegraded
			}
			if coverageRank(s) > coverageRank(state) {
				state, reason = s, n.reason
			} else if s == state && reason == "" {
				reason = n.reason
			}
		}
		for _, id := range t.Rules {
			out[id] = RuleCoverage{ID: string(id), Name: detect.Name(id), State: state, Reason: reason, Producer: t.Producer,
				DetailType: t.DetailType, Selectors: t.Selectors, Fields: t.Fields, MissingState: t.MissingState,
				Confirm: t.Confirm, Verification: t.Verification}
		}
	}
	return out
}

// coverageRank orders coverage states (worse is higher).
func coverageRank(s string) int {
	switch s {
	case detect.CoverageUnavailable:
		return 2
	case detect.CoverageDegraded:
		return 1
	}
	return 0
}

// indicatorCoverage is the indicator feed's need state.
func indicatorCoverage(ctx context.Context, db *gorm.DB, now time.Time) (string, string, error) {
	feed, stale, err := readIndicatorFeed(ctx, db, now)
	if err != nil {
		return "", "", err
	}
	switch {
	case len(feed) == 0:
		return detect.CoverageDegraded, "The indicator list is empty.", nil
	case stale:
		return detect.CoverageDegraded, "Every indicator is older than its stated age.", nil
	}
	return detect.CoverageAvailable, "", nil
}

// ruleCoverageTx is ws's rule coverage, computed on tx (cached a few minutes
// per workspace). The indicator feed's state is taken from the cache's last
// full computation, else read as unknown-available.
func ruleCoverageTx(tx *gorm.DB, ws uuid.UUID, now time.Time) (map[detect.ID]RuleCoverage, error) {
	ruleCoverageCache.Lock()
	if at, ok := ruleCoverageCache.at[ws]; ok && now.Sub(at) < ruleCoverageCacheFor {
		v := ruleCoverageCache.val[ws]
		ruleCoverageCache.Unlock()
		return v, nil
	}
	ruleCoverageCache.Unlock()
	f, err := ruleCoverageNeeds(tx, ws, now)
	if err != nil {
		return nil, err
	}
	var n int64
	// The feed is platform data with no workspace column; it is read on tx only to count live rows.
	if err := tx.Raw(`SELECT count(*) FROM agent_indicator_feed WHERE retired_at IS NULL
	                    AND published_at + make_interval(days => max_age_days) > ?`, now).Scan(&n).Error; err != nil {
		return nil, err
	}
	is, ir := detect.CoverageAvailable, ""
	if n == 0 {
		is, ir = detect.CoverageDegraded, "No indicator within its stated age."
	}
	v := ruleCoverageFrom(f, is, ir)
	ruleCoverageCache.Lock()
	if ruleCoverageCache.at == nil {
		ruleCoverageCache.at, ruleCoverageCache.val = map[uuid.UUID]time.Time{}, map[uuid.UUID]map[detect.ID]RuleCoverage{}
	}
	ruleCoverageCache.at[ws], ruleCoverageCache.val[ws] = now, v
	ruleCoverageCache.Unlock()
	return v, nil
}

// ResetRuleCoverageCache empties the cache (tests).
func ResetRuleCoverageCache() {
	ruleCoverageCache.Lock()
	ruleCoverageCache.at, ruleCoverageCache.val = nil, nil
	ruleCoverageCache.Unlock()
}

// RuleCoverageList is GET /coverage/rules: every rule's contract row and
// state for ws, in detect.All order.
func RuleCoverageList(ctx context.Context, db *gorm.DB, ws uuid.UUID, now time.Time) ([]RuleCoverage, error) {
	var f ruleCoverageFacts
	if err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		var err error
		f, err = ruleCoverageNeeds(tx, ws, now)
		return err
	}); err != nil {
		return nil, err
	}
	is, ir, err := indicatorCoverage(ctx, db, now)
	if err != nil {
		return nil, err
	}
	return ruleCoverageOrdered(ruleCoverageFrom(f, is, ir)), nil
}

// DetectionRulesCapabilities is /capabilities' detection_rules block:
// {"available", "reason", "rules": [...]}, available once the alert and C4
// schema verifies.
func DetectionRulesCapabilities(ctx context.Context, db *gorm.DB, ws uuid.UUID) map[string]any {
	ok, reason := AgentAlertsStatus(db)
	// Rule states are computed from the evidence store (170): without it the
	// block is unavailable with that reason, never available with no rules
	// (SecOps A2).
	if evOK, evReason := AgentEvidenceStatus(db); ok && !evOK {
		ok, reason = false, evReason
	}
	out := map[string]any{"available": ok, "reason": nullable(reason), "rules": []RuleCoverage{}}
	if !ok || ws == uuid.Nil {
		return out
	}
	rules, err := RuleCoverageList(ctx, db, ws, time.Now().UTC())
	if err != nil {
		// Never available with no rules: a failed read reads unavailable.
		out["available"], out["reason"] = false, fmt.Sprintf("rule coverage could not be read: %v", err)
		return out
	}
	out["rules"] = rules
	return out
}
