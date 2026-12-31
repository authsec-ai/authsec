package services

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/awsranges"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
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
// SecOps N2 (PR #114 review §2): every rule also names the exact management
// events it reads (detect.Telemetry.Events), and a connection covers it only
// when a receiving feeder delivers them: the scan's CloudTrail read (event
// history), or the event stream when it forwards every management event or
// its selection names them (ForwardAllManagementEvents 'false'; DECISION
// N2-2). R-SECRET-SWEEP needs its own read-only calls (DECISION N2-1).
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

// needState is one need's state and why.
type needState struct{ state, reason string }

// ruleCoverageFacts are the needs' states for one workspace, and how each
// AWS connection's CloudTrail reaches AuthSec (the per-rule event check,
// SecOps N2).
type ruleCoverageFacts struct {
	needs map[string]needState
	feeds []trailFeed
}

// trailFeed is how one AWS connection's management events reach AuthSec.
type trailFeed struct {
	Account string
	// Stream: the event stream is receiving.
	Stream bool
	// ForwardAll: the stream forwards every management event
	// (ForwardAllManagementEvents 'true'), as observed (DECISION N2-2).
	ForwardAll bool
	// Poll: a scan read CloudTrail's event history within 8 days (every
	// management event, read-only included; no data event).
	Poll bool
}

func (f ruleCoverageFacts) set(need, state, reason string) {
	f.needs[need] = needState{state, reason}
}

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
		return ruleCoverageFacts{}, err
	}
	return ruleCoverageNeedsWith(tx, ws, conns, now)
}

// streamSelectionSQL is a predicate over agent_evidence_event that holds for
// every event the stream's selection could have forwarded (an event whose
// readOnly or invokedBy the record does not state is counted as possibly
// selected). An event delivered by the stream that fails it can only have
// come through the ForwardAllManagementEvents branch.
func streamSelectionSQL() (string, []any, bool) {
	sel, err := awsdiscovery.StreamSelection()
	if err != nil || len(sel) == 0 {
		return "", nil, false
	}
	keys := func(m map[string]bool) []string {
		out := make([]string, 0, len(m))
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	var parts []string
	var args []any
	for _, b := range sel {
		p := `(event_source IN ?`
		args = append(args, keys(b.Sources))
		if b.WritesOnly {
			p += ` AND COALESCE(body->>'read_only', 'false') = 'false'`
		}
		if b.Names != nil {
			p += ` AND event_name IN ?`
			args = append(args, keys(b.Names))
		}
		if b.ErrorCodes != nil {
			p += ` AND error_code IN ?`
			args = append(args, keys(b.ErrorCodes))
		}
		if b.CallerOnly {
			p += ` AND COALESCE(body->>'invoked_by', '') = ''`
		}
		if b.ExcludeInvokers != nil {
			// The pair's other half (CallerOnly) admits an unstated invokedBy.
			p += ` AND COALESCE(body->>'invoked_by', '') <> '' AND body->>'invoked_by' NOT IN ?`
			args = append(args, keys(b.ExcludeInvokers))
		}
		parts = append(parts, p+`)`)
	}
	return `(` + strings.Join(parts, ` OR `) + `)`, args, true
}

// trailFeeds reads how each connection's management events reach AuthSec.
//
// DECISION N2-2: this base cannot read the stack's ForwardAllManagementEvents
// parameter (no DescribeStacks; the stream row keeps no template parameters),
// so the forwarding is read from what the stream actually delivered: an
// event received through the stream in the last 8 days that the template's
// selection (awsdiscovery.StreamSelection, parsed from the embedded template)
// would not forward proves the stack forwards every management event.
// Without such an event the stream is taken to forward only its selection
// (fail closed): the rules reading other calls read degraded or unavailable
// unless a scan's CloudTrail read covers the connection.
func trailFeeds(tx *gorm.DB, ws uuid.UUID, conns []awsSourceConnector, now time.Time) ([]trailFeed, error) {
	out := make([]trailFeed, 0, len(conns))
	sel, selArgs, selOK := streamSelectionSQL()
	for i := range conns {
		c := &conns[i]
		f := trailFeed{Account: c.AccountID,
			Stream: c.streamSource(now).State == StreamRegionReceiving,
			Poll:   c.pollSource(now).State == StreamRegionReceiving}
		if f.Stream && selOK {
			ok, err := existsTx(tx, `SELECT 1 FROM agent_evidence_event WHERE workspace_id = ? AND connector_id = ? AND source = ?
			                           AND event_time >= ? AND NOT `+sel,
				append([]any{ws, c.ID, agentruntime.DeliveryAWSStream, now.Add(-ruleCoverageTrailLookback)}, selArgs...)...)
			if err != nil {
				return nil, err
			}
			f.ForwardAll = ok
		}
		out = append(out, f)
	}
	return out, nil
}

// ruleCoverageNeedsWith computes the needs from ws's AWS connections as read
// by readAWSSources (SecOps A2: the trail and GuardDuty needs follow the
// sources' states, DECISIONS A2-2 and A2-3).
func ruleCoverageNeedsWith(tx *gorm.DB, ws uuid.UUID, conns []awsSourceConnector, now time.Time) (ruleCoverageFacts, error) {
	f := ruleCoverageFacts{needs: map[string]needState{}}
	ts, tr := trailNeed(conns, now)
	f.set(detect.NeedTrail, ts, tr)
	feeds, err := trailFeeds(tx, ws, conns, now)
	if err != nil {
		return f, err
	}
	f.feeds = feeds
	evidence := func(need, q string, since time.Duration, missing, reason string, args ...any) error {
		// Only a current integration's evidence proves a rule's telemetry
		// (DECISION PV-3).
		ok, err := existsTx(tx, `SELECT 1 FROM agent_evidence_event WHERE workspace_id = ? AND event_time >= ? AND `+
			notRemovedConnectorSQL("agent_evidence_event", "connector_id")+` AND `+q,
			append([]any{ws, now.Add(-since)}, args...)...)
		if err != nil {
			return err
		}
		if ok {
			f.set(need, detect.CoverageAvailable, "")
		} else {
			f.set(need, missing, reason)
		}
		return nil
	}
	// Read-only management events: the record's readOnly flag; a record
	// that does not state it counts by its name (List*, Describe*, Get*).
	// R-REFUSED-SWEEP lists it in Degrades, so its absence only degrades it.
	if err := evidence(detect.NeedReadOnly, `(body->>'read_only' = 'true' OR (body->>'read_only' IS NULL
	      AND (event_name LIKE 'List%' OR event_name LIKE 'Describe%' OR event_name LIKE 'Get%')))`,
		ruleCoverageTrailLookback, detect.CoverageUnavailable, "No read-only management event received in the last 8 days."); err != nil {
		return f, err
	}
	// R-SECRET-SWEEP's own calls (DECISION N2-1): only a listing or a read of
	// secrets or parameters proves the trail logs, and the feeders deliver,
	// the read-only calls the rule reads; any other read-only event does not.
	if err := evidence(detect.NeedSecretReads, `((event_source = 'secretsmanager.amazonaws.com'
	                                               AND event_name IN ('ListSecrets', 'GetSecretValue', 'BatchGetSecretValue'))
	                                           OR (event_source = 'ssm.amazonaws.com'
	                                               AND event_name IN ('DescribeParameters', 'GetParameter', 'GetParameters', 'GetParametersByPath')))`,
		ruleCoverageRareLookback, detect.CoverageUnavailable,
		"No ListSecrets, GetSecretValue, DescribeParameters or GetParameter(s) call recorded in the last 30 days: the trail may not log "+
			"read-only management events (or nobody made such a call)."); err != nil {
		return f, err
	}
	if err := evidence(detect.NeedLogSearch, `event_source = 'logs.amazonaws.com' AND event_name IN ('FilterLogEvents', 'StartQuery', 'GetLogEvents', 'StartLiveTail')`,
		ruleCoverageRareLookback, detect.CoverageUnavailable,
		"No CloudWatch Logs search recorded in the last 30 days (whether CloudTrail records these calls is unconfirmed)."); err != nil {
		return f, err
	}
	if err := evidence(detect.NeedCognito, `event_source IN ('cognito-idp.amazonaws.com', 'cognito-identity.amazonaws.com')`,
		ruleCoverageRareLookback, detect.CoverageUnavailable,
		"No Cognito user-pool or identity call recorded in the last 30 days (how CloudTrail records them is unconfirmed)."); err != nil {
		return f, err
	}
	if err := evidence(detect.NeedS3Data, `event_source = 's3.amazonaws.com' AND event_name IN ('GetObject', 'PutObject', 'DeleteObject', 'HeadObject')`,
		ruleCoverageS3Lookback, detect.CoverageUnavailable,
		"No S3 data event received in the last 7 days: the trail may not log them for the buckets in scope (or nobody made such a call)."); err != nil {
		return f, err
	}
	if err := evidence(detect.NeedModelCalls, `event_source IN ('bedrock.amazonaws.com', 'bedrock-agentcore.amazonaws.com')
	                                           AND event_name IN ('InvokeModel', 'InvokeModelWithResponseStream', 'Converse', 'ConverseStream',
	                                                              'InvokeAgent', 'InvokeInlineAgent', 'RetrieveAndGenerate', 'InvokeFlow')`,
		ruleCoverageRareLookback, detect.CoverageDegraded, "No model call received in the last 30 days."); err != nil {
		return f, err
	}
	gs, gr, err := guardDutyNeed(tx, ws, conns, now)
	if err != nil {
		return f, err
	}
	f.set(detect.NeedGuardDuty, gs, gr)
	st, reason := awsranges.State(now)
	f.set(detect.NeedAWSRanges, st, reason)
	st, reason, err = historyNeed(tx, ws)
	if err != nil {
		return f, err
	}
	f.set(detect.NeedHistory, st, reason)
	return f, nil
}

// eventReaches reports whether ev reaches AuthSec from feed: a scan's read
// of the event history holds every management event; the stream holds them
// all when it forwards every management event, else only what its
// selection names.
func eventReaches(feed trailFeed, ev detect.EventNeed) bool {
	switch {
	case feed.Poll, feed.Stream && feed.ForwardAll:
		return true
	case !feed.Stream || ev.Source == detect.AnySource:
		return false
	case ev.Refusals:
		return awsdiscovery.StreamSelectedForwardsRefusal(ev.Source, "AccessDenied")
	}
	return awsdiscovery.StreamSelectedForwards(ev.Source, ev.Names, ev.Write)
}

// eventsCoverage is the state of t's exact events over the connections whose
// CloudTrail reaches AuthSec (a connection with no feeder is NeedTrail's).
// An event group missing from every fed connection is t.MissingState unless
// it only degrades the rule; missing from some is degraded.
func eventsCoverage(t detect.Telemetry, feeds []trailFeed) (string, string) {
	var fed []trailFeed
	for _, f := range feeds {
		if f.Stream || f.Poll {
			fed = append(fed, f)
		}
	}
	if len(fed) == 0 || len(t.Events) == 0 {
		return detect.CoverageAvailable, ""
	}
	state := detect.CoverageAvailable
	var whats []string
	accounts := map[string]bool{}
	for _, ev := range t.Events {
		var missing []string
		for _, f := range fed {
			if !eventReaches(f, ev) {
				missing = append(missing, f.Account)
			}
		}
		if len(missing) == 0 {
			continue
		}
		s := detect.CoverageDegraded
		if !ev.Degrade && len(missing) == len(fed) {
			s = t.MissingState
		}
		if coverageRank(s) > coverageRank(state) {
			state, whats = s, nil
		}
		if s == state {
			whats = append(whats, ev.What)
			for _, a := range missing {
				accounts[a] = true
			}
		}
	}
	if state == detect.CoverageAvailable {
		return state, ""
	}
	accts := make([]string, 0, len(accounts))
	for a := range accounts {
		accts = append(accts, a)
	}
	sort.Strings(accts)
	if len(accts) > 10 {
		accts = append(accts[:10], "...")
	}
	return state, "Not forwarded from account(s) " + strings.Join(accts, ", ") + ": " + strings.Join(whats, "; ") +
		". The event stream forwards only its selection (ForwardAllManagementEvents 'false', or no event outside the selection " +
		"received in the last 8 days) and no scan read CloudTrail in the last 8 days."
}

// ruleCoverageFrom combines the needs and the exact events into each rule's
// state.
func ruleCoverageFrom(f ruleCoverageFacts, indicatorState, indicatorReason string) map[detect.ID]RuleCoverage {
	if f.needs == nil {
		f.needs = map[string]needState{}
	}
	f.set(detect.NeedIndicators, indicatorState, indicatorReason)
	out := map[detect.ID]RuleCoverage{}
	for _, t := range detect.TelemetryContract {
		state, reason := detect.CoverageAvailable, ""
		worse := func(s, r string) {
			if coverageRank(s) > coverageRank(state) {
				state, reason = s, r
			} else if s == state && reason == "" {
				reason = r
			}
		}
		for _, need := range t.Needs {
			n, ok := f.needs[need]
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
			worse(s, n.reason)
		}
		if es, er := eventsCoverage(t, f.feeds); es != detect.CoverageAvailable {
			worse(es, er)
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
