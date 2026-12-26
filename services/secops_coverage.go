package services

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	"github.com/authsec-ai/authsec/internal/readscope"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

// Coverage report (SecOps A2, SPEC-authsec-iga-backend.md §7.4, §5.2, §8
// "Source coverage"): ONE read for the console of what delivers and what
// that makes of the detection rules -- per AWS connection, per region, per
// source (the event stream, the scan's CloudTrail read, GuardDuty) its state
// (receiving / silent / never_seen) and measured skew, and per rule its
// state (available / degraded / unavailable) with the reason. Coverage is a
// state, never a percentage.
//
// It extends W1's GET /coverage/sources (DECISION A2-1): `data` stays the
// heartbeat list, unchanged; `aws` and `rules` are added beside it. The
// graph's GET /coverage is the frozen §5 scan-surface contract, so the
// unified read cannot live there; C4's GET /coverage/rules stays and answers
// the same rule list.
//
// DECISION A2-2: a source feeds rules only while it is receiving, and the
// SAME judgement makes the source's state on Coverage and the rules' state:
// an AWS connection's CloudTrail reaches the rules through its event stream
// while the stream is active and received within its silent_after, else
// through the scan's CloudTrail read while a scan read within 8 days (C4's
// lookback; the poll is not continuous). Every connection fed: available;
// some: degraded (naming the accounts); none: unavailable. So turning a
// stream off (DELETE .../event-stream) makes its connection's stream silent
// at once and, when nothing else feeds CloudTrail, its rules unavailable;
// before A2 the rules stayed available for 8 days on the last heartbeat.
// A quiet REGION never degrades a rule (an unused region delivers nothing,
// C1's note); a silent STREAM does.
//
// DECISION A2-3: GuardDuty is its own source per connection and region,
// silent after 7 days without a finding (C1-6), and R-GUARDDUTY reads that
// state (C4 used 30 days): available while any connection's GuardDuty is
// receiving (or a finding arrived within 7 days), else unavailable. A
// healthy account with nothing found reads the same way; the reason says so.
//
// DECISION A2-8: GuardDuty findings reach AuthSec only through the event
// stream (C1: a separate EventBridge rule to the same endpoint and secret),
// so while a connection's stream is off its GuardDuty is silent too (from the
// revocation), at connection and region level, and R-GUARDDUTY counts only
// connections whose stream is on.

// Coverage source names.
const (
	CoverageSourceStream    = agentruntime.DeliveryAWSStream
	CoverageSourcePoll      = agentruntime.DeliveryCloudTrailPoll
	CoverageSourceGuardDuty = DeliveryAWSGuardDuty

	// Where the trail reaches the rules from (CoverageConnector.Trail).
	CoverageTrailStream = "stream"
	CoverageTrailPoll   = "poll"
	CoverageTrailNone   = "none"

	// coveragePollFresh is how long a scan's CloudTrail read keeps its
	// connection's trail rules fed (C4's lookback).
	coveragePollFresh = ruleCoverageTrailLookback
	// coverageMaxConnectors bounds the connections one read covers.
	coverageMaxConnectors = 500
)

// CoverageSourceStates and CoverageRuleStates are the §5.2 states.
var (
	CoverageSourceStates = []string{StreamRegionReceiving, StreamRegionSilent, StreamRegionNeverSeen}
	CoverageRuleStates   = []string{detect.CoverageAvailable, detect.CoverageDegraded, detect.CoverageUnavailable}
	CoverageSources      = []string{CoverageSourceStream, CoverageSourcePoll, CoverageSourceGuardDuty}
)

// CoverageSource is one source's state, for a connection or one region.
type CoverageSource struct {
	Source             string     `json:"source"`
	State              string     `json:"state"`
	LastReceivedAt     *time.Time `json:"last_received_at"`
	LastEventAt        *time.Time `json:"last_event_at"`
	SilentSince        *time.Time `json:"silent_since"`
	SilentAfterMinutes int        `json:"silent_after_minutes"`
	// SkewMS is the measured event-time-to-receipt delay (7 days); null
	// without samples, and always for GuardDuty (findings carry no event
	// time of the call).
	SkewMS *SkewStats `json:"skew_ms"`
}

// CoverageRegion is one region of a connection and each source's state there.
type CoverageRegion struct {
	Region   string           `json:"region"`
	Expected bool             `json:"expected"`
	Sources  []CoverageSource `json:"sources"`
}

// CoverageConnector is one AWS connection's sources.
type CoverageConnector struct {
	ConnectorID uuid.UUID `json:"connector_id"`
	AccountID   string    `json:"account_id"`
	Status      string    `json:"status"`
	// Stream is the event stream's setup: not_configured, active or revoked.
	Stream string `json:"stream"`
	// Step is the connect flow's stream step (C1): pending, partial, complete.
	Step string `json:"step"`
	// Trail says what feeds this connection's CloudTrail rules now: stream,
	// poll, or none (DECISION A2-2).
	Trail           string           `json:"trail"`
	Sources         []CoverageSource `json:"sources"`
	ExpectedRegions []string         `json:"expected_regions"`
	Regions         []CoverageRegion `json:"regions"`
	// ExcludedOwnEventBridgeInvocations: what the scheduled poll left out
	// (only EventBridge's own AssumeRole of the connection's recorded invoke
	// role, AS-370), with counts and times per region; null before 535.
	ExcludedOwnEventBridgeInvocations *PollExclusionHealth `json:"excluded_own_eventbridge_invocations"`
}

// AWSSourceCoverage is the report's `aws` block.
type AWSSourceCoverage struct {
	Available  bool                `json:"available"`
	Reason     *string             `json:"reason"`
	Connectors []CoverageConnector `json:"connectors"`
	Truncated  bool                `json:"truncated"`
	Note       string              `json:"note"`
}

// RuleSourceCoverage is the report's `rules` block.
type RuleSourceCoverage struct {
	Available bool           `json:"available"`
	Reason    *string        `json:"reason"`
	Rules     []RuleCoverage `json:"rules"`
}

// CoverageReport is GET /coverage/sources.
type CoverageReport struct {
	Heartbeats []SourceHeartbeat
	AWS        AWSSourceCoverage
	Rules      RuleSourceCoverage
}

func strPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

/* ------------------------------ source facts ------------------------------ */

type awsSourceHB struct {
	ConnectorID    uuid.UUID
	SourceKind     string
	SourceRef      string
	LastEventAt    *time.Time
	LastReceivedAt *time.Time
}

// awsSourceConnector is one AWS connection's delivering sources as read.
type awsSourceConnector struct {
	ID        uuid.UUID
	AccountID string
	Status    string
	Attrs     json.RawMessage

	stream   *agentEventStreamRow
	pollAt   *time.Time // newest receipt of the scan's CloudTrail read or a trail backfill
	gdAt     *time.Time // newest GuardDuty finding receipt (any region)
	regionHB []heartbeatRow
}

// readAWSSources reads ws's AWS connections (revoked ones left out) and
// their streams and heartbeats on tx (under RLS for ws). truncated: more
// than limit connections exist.
func readAWSSources(tx *gorm.DB, ws uuid.UUID, limit int) ([]awsSourceConnector, bool, error) {
	var rows []struct {
		ID        uuid.UUID
		AccountID string
		Status    string
		Attrs     json.RawMessage
	}
	if err := tx.Raw(`SELECT id, scope_id AS account_id, status, attrs FROM cloud_connector
	                   WHERE workspace_id = ? AND provider = ? AND `+readscope.ConnectorSQL(readscope.CurrentInventory, "")+`
	                   ORDER BY scope_id, id LIMIT ?`,
		ws, models.CloudProviderAWS, limit+1).Scan(&rows).Error; err != nil {
		return nil, false, err
	}
	truncated := len(rows) > limit
	if truncated {
		rows = rows[:limit]
	}
	conns := make([]awsSourceConnector, len(rows))
	for i, r := range rows {
		conns[i] = awsSourceConnector{ID: r.ID, AccountID: r.AccountID, Status: r.Status, Attrs: r.Attrs}
	}
	if len(conns) == 0 {
		return conns, false, nil
	}
	ids := make([]uuid.UUID, len(conns))
	at := map[uuid.UUID]int{}
	for i, c := range conns {
		ids[i], at[c.ID] = c.ID, i
	}
	if ok, err := relExists(tx, "agent_event_stream"); err != nil {
		return nil, false, err
	} else if ok {
		var rows []agentEventStreamRow
		if err := tx.Raw(`SELECT connector_id, workspace_id, secret_prefix, created_by, created_at, rotated_at,
		                         revoked_at, last_received_at, last_event_time, received_count, rejected_count,
		                         EXTRACT(EPOCH FROM silent_after)::bigint AS silent_after_seconds
		                    FROM agent_event_stream WHERE workspace_id = ? AND connector_id IN ?`, ws, ids).Scan(&rows).Error; err != nil {
			return nil, false, err
		}
		for i := range rows {
			if j, ok := at[rows[i].ConnectorID]; ok {
				r := rows[i]
				conns[j].stream = &r
			}
		}
	}
	var hbs []awsSourceHB
	if err := tx.Raw(`SELECT connector_id, source_kind, source_ref, last_event_at, last_received_at FROM source_heartbeat
	                   WHERE workspace_id = ? AND connector_id IN ? AND source_kind IN (?, ?, ?, ?)`,
		ws, ids, agentruntime.DeliveryAWSStream, DeliveryAWSGuardDuty, agentruntime.DeliveryCloudTrailPoll,
		agentruntime.DeliveryTrailBackfill).Scan(&hbs).Error; err != nil {
		return nil, false, err
	}
	newer := func(cur *time.Time, t *time.Time) *time.Time {
		if t != nil && (cur == nil || t.After(*cur)) {
			tt := t.UTC()
			return &tt
		}
		return cur
	}
	for _, h := range hbs {
		j, ok := at[h.ConnectorID]
		if !ok {
			continue
		}
		c := &conns[j]
		switch h.SourceKind {
		case agentruntime.DeliveryCloudTrailPoll, agentruntime.DeliveryTrailBackfill:
			c.pollAt = newer(c.pollAt, h.LastReceivedAt)
		case DeliveryAWSGuardDuty:
			c.gdAt = newer(c.gdAt, h.LastReceivedAt)
			c.regionHB = append(c.regionHB, heartbeatRow{SourceKind: h.SourceKind, SourceRef: h.SourceRef,
				LastEventAt: h.LastEventAt, LastReceivedAt: h.LastReceivedAt})
		case agentruntime.DeliveryAWSStream:
			if strings.Contains(h.SourceRef, "/region/") {
				c.regionHB = append(c.regionHB, heartbeatRow{SourceKind: h.SourceKind, SourceRef: h.SourceRef,
					LastEventAt: h.LastEventAt, LastReceivedAt: h.LastReceivedAt})
			}
		}
	}
	return conns, truncated, nil
}

// streamSetup is the stream's setup state.
func (c *awsSourceConnector) streamSetup() string {
	switch {
	case c.stream == nil:
		return AgentEventStreamNotConfigured
	case c.stream.RevokedAt != nil:
		return AgentEventStreamRevoked
	}
	return AgentEventStreamActive
}

func (c *awsSourceConnector) streamSilentAfter() time.Duration {
	if c.stream != nil && c.stream.SilentAfterSeconds > 0 {
		return time.Duration(c.stream.SilentAfterSeconds) * time.Second
	}
	return AgentEventDefaultSilentAfter
}

// streamSource is the connection-level stream source: receiving while active
// and received within its silent_after; a revoked stream is silent from its
// revocation (never_seen if it never delivered).
func (c *awsSourceConnector) streamSource(now time.Time) CoverageSource {
	after := c.streamSilentAfter()
	s := CoverageSource{Source: CoverageSourceStream, State: StreamRegionNeverSeen, SilentAfterMinutes: int(after / time.Minute)}
	if c.stream == nil {
		return s
	}
	s.LastReceivedAt, s.LastEventAt = utcPtr(c.stream.LastReceivedAt), utcPtr(c.stream.LastEventTime)
	if c.stream.RevokedAt != nil {
		if c.stream.LastReceivedAt != nil {
			s.State, s.SilentSince = StreamRegionSilent, utcPtr(c.stream.RevokedAt)
		}
		return s
	}
	s.State, s.SilentSince = regionState(c.stream.LastReceivedAt, after, now)
	return s
}

// pollSource is the connection-level scan read of CloudTrail.
func (c *awsSourceConnector) pollSource(now time.Time) CoverageSource {
	s := CoverageSource{Source: CoverageSourcePoll, LastReceivedAt: c.pollAt, SilentAfterMinutes: int(coveragePollFresh / time.Minute)}
	s.State, s.SilentSince = regionState(c.pollAt, coveragePollFresh, now)
	return s
}

// guardDutySource is the connection-level GuardDuty source (any region).
// Findings arrive only through the event stream (C1's separate EventBridge
// rule, same endpoint and secret), so a stream that is off makes GuardDuty
// silent too, from the stream's revocation (DECISION A2-8).
func (c *awsSourceConnector) guardDutySource(now time.Time) CoverageSource {
	s := CoverageSource{Source: CoverageSourceGuardDuty, LastReceivedAt: c.gdAt, SilentAfterMinutes: int(guardDutySilent / time.Minute)}
	s.State, s.SilentSince = regionState(c.gdAt, guardDutySilent, now)
	s.State, s.SilentSince = c.streamOff(s.State, s.SilentSince)
	return s
}

// streamOff turns a receiving state silent while the stream is not active
// (revoked, or never set up): nothing can arrive through it. since is the
// revocation when known.
func (c *awsSourceConnector) streamOff(state string, since *time.Time) (string, *time.Time) {
	if state != StreamRegionReceiving || c.streamSetup() == AgentEventStreamActive {
		return state, since
	}
	if c.stream != nil && c.stream.RevokedAt != nil {
		return StreamRegionSilent, utcPtr(c.stream.RevokedAt)
	}
	return StreamRegionSilent, since
}

// trail is what feeds the connection's CloudTrail rules (DECISION A2-2).
func (c *awsSourceConnector) trail(now time.Time) string {
	if c.streamSource(now).State == StreamRegionReceiving {
		return CoverageTrailStream
	}
	if c.pollSource(now).State == StreamRegionReceiving {
		return CoverageTrailPoll
	}
	return CoverageTrailNone
}

// trailNeed is NeedTrail's state from the connections (DECISION A2-2).
func trailNeed(conns []awsSourceConnector, now time.Time) (string, string) {
	if len(conns) == 0 {
		return detect.CoverageUnavailable, "No AWS connection delivers CloudTrail: connect an account and turn on its event stream."
	}
	var unfed []string
	for i := range conns {
		if conns[i].trail(now) == CoverageTrailNone {
			unfed = append(unfed, conns[i].AccountID)
		}
	}
	switch {
	case len(unfed) == 0:
		return detect.CoverageAvailable, ""
	case len(unfed) == len(conns):
		return detect.CoverageUnavailable, "No CloudTrail source is receiving: no event stream is receiving (off, silent or never delivered) " +
			"and no scan read CloudTrail in the last 8 days."
	}
	sort.Strings(unfed)
	if len(unfed) > 10 {
		unfed = append(unfed[:10], "...")
	}
	return detect.CoverageDegraded, "CloudTrail is not reaching AuthSec from account(s) " + strings.Join(unfed, ", ") +
		": no event stream receiving and no scan read in the last 8 days."
}

// guardDutyNeed is NeedGuardDuty's state (DECISION A2-3).
func guardDutyNeed(tx *gorm.DB, ws uuid.UUID, conns []awsSourceConnector, now time.Time) (string, string, error) {
	var live []uuid.UUID
	for i := range conns {
		if conns[i].guardDutySource(now).State == StreamRegionReceiving {
			return detect.CoverageAvailable, "", nil
		}
		if conns[i].streamSetup() == AgentEventStreamActive {
			live = append(live, conns[i].ID)
		}
	}
	// A finding recorded without a heartbeat (before 250) still counts, but
	// only from a connection whose stream is on (DECISION A2-8).
	if len(live) > 0 {
		ok, err := existsTx(tx, `SELECT 1 FROM agent_guardduty_finding WHERE workspace_id = ? AND received_at >= ? AND connector_id IN ?`,
			ws, now.Add(-guardDutySilent), live)
		if err != nil {
			return "", "", err
		}
		if ok {
			return detect.CoverageAvailable, "", nil
		}
	}
	return detect.CoverageUnavailable, "No GuardDuty finding received in the last 7 days: GuardDuty may be off or the aws.guardduty " +
		"EventBridge rule absent (an account where GuardDuty found nothing reads the same way).", nil
}

/* ---------------------------------- skew ---------------------------------- */

type coverageSkewRow struct {
	ConnectorID    uuid.UUID
	Source         string
	Region         *string
	P50            *float64
	P95            *float64
	Samples        int64
	LastReceivedAt *time.Time
}

// readCoverageSkew reads, per connection, source and region (and per
// connection and source), the last receipt over the trail lookback and the
// skew over C1's 7-day window. Bounded by the (workspace_id, source,
// event_time) index and the window.
func readCoverageSkew(tx *gorm.DB, ws uuid.UUID, ids []uuid.UUID, now time.Time) ([]coverageSkewRow, error) {
	var rows []coverageSkewRow
	if len(ids) == 0 {
		return rows, nil
	}
	skewFrom := now.Add(-streamSkewWindow)
	err := tx.Raw(`SELECT connector_id, source, region,
	                      percentile_cont(0.5)  WITHIN GROUP (ORDER BY skew_ms) FILTER (WHERE event_time >= ?) AS p50,
	                      percentile_cont(0.95) WITHIN GROUP (ORDER BY skew_ms) FILTER (WHERE event_time >= ?) AS p95,
	                      count(skew_ms) FILTER (WHERE event_time >= ?) AS samples,
	                      max(received_at) AS last_received_at
	                 FROM agent_evidence_event
	                WHERE workspace_id = ? AND source IN (?, ?) AND event_time >= ?
	                  AND provider = 'aws' AND connector_id IN ? AND region <> ''
	                GROUP BY GROUPING SETS ((connector_id, source, region), (connector_id, source))`,
		skewFrom, skewFrom, skewFrom, ws, agentruntime.DeliveryAWSStream, agentruntime.DeliveryCloudTrailPoll,
		now.Add(-coveragePollFresh), ids).Scan(&rows).Error
	return rows, err
}

func (r coverageSkewRow) stats() *SkewStats {
	if r.Samples == 0 || r.P50 == nil || r.P95 == nil {
		return nil
	}
	return &SkewStats{P50: int64(*r.P50), P95: int64(*r.P95), Samples: r.Samples, WindowHours: int(streamSkewWindow / time.Hour)}
}

/* --------------------------------- report --------------------------------- */

// buildCoverageConnector assembles one connection's report from its facts,
// C1's per-region delivery (buildStreamDelivery) and the skew rows.
func buildCoverageConnector(c awsSourceConnector, skews []coverageSkewRow, now time.Time) CoverageConnector {
	ingest := &AgentRuntimeIngestService{now: func() time.Time { return now }}
	view := ingest.view(awsConnectorRef{ID: c.ID, AccountID: c.AccountID, Status: c.Status}, c.stream)
	var cc models.CloudConnector
	cc.Attrs = c.Attrs
	var c1Skews []skewRow
	connSkew := map[string]*SkewStats{}
	pollAt := map[string]*time.Time{}
	for _, s := range skews {
		if s.Region == nil {
			connSkew[s.Source] = s.stats()
			continue
		}
		if s.Source == agentruntime.DeliveryCloudTrailPoll {
			pollAt[*s.Region] = utcPtr(s.LastReceivedAt)
		}
		if st := s.stats(); st != nil {
			c1Skews = append(c1Skews, skewRow{Source: s.Source, Region: *s.Region, P50: float64(st.P50), P95: float64(st.P95), Samples: st.Samples})
		}
	}
	d := buildStreamDelivery(view, cc.AWSAttrs().Regions, c.regionHB, c1Skews, now)
	stream, poll, gd := c.streamSource(now), c.pollSource(now), c.guardDutySource(now)
	stream.SkewMS, poll.SkewMS = connSkew[agentruntime.DeliveryAWSStream], connSkew[agentruntime.DeliveryCloudTrailPoll]
	for _, x := range []*CoverageSource{&stream, &poll, &gd} {
		x.LastReceivedAt, x.LastEventAt, x.SilentSince = utcPtr(x.LastReceivedAt), utcPtr(x.LastEventAt), utcPtr(x.SilentSince)
	}
	out := CoverageConnector{ConnectorID: c.ID, AccountID: c.AccountID, Status: c.Status, Stream: c.streamSetup(), Step: d.Step,
		Trail: c.trail(now), Sources: []CoverageSource{stream, poll, gd}, ExpectedRegions: d.ExpectedRegions, Regions: []CoverageRegion{}}

	byRegion := map[string]*CoverageRegion{}
	region := func(r string) *CoverageRegion {
		if x, ok := byRegion[r]; ok {
			return x
		}
		x := &CoverageRegion{Region: r}
		byRegion[r] = x
		return x
	}
	expected := map[string]bool{}
	for _, r := range d.ExpectedRegions {
		expected[r] = true
	}
	streamAt := map[string]StreamRegionState{}
	for _, r := range d.Regions {
		streamAt[r.Region] = r
		region(r.Region)
	}
	gdAt := map[string]StreamRegionState{}
	for _, r := range d.GuardDuty {
		gdAt[r.Region] = r
		region(r.Region)
	}
	for r := range pollAt {
		region(r)
	}
	names := make([]string, 0, len(byRegion))
	for r := range byRegion {
		names = append(names, r)
	}
	sort.Strings(names)
	for _, name := range names {
		reg := byRegion[name]
		reg.Expected = expected[name]
		s := CoverageSource{Source: CoverageSourceStream, State: StreamRegionNeverSeen, SilentAfterMinutes: d.SilentAfterMinutes}
		if r, ok := streamAt[name]; ok {
			s.State, s.LastReceivedAt, s.LastEventAt, s.SilentSince, s.SkewMS = r.State, r.LastReceivedAt, r.LastEventAt, r.SilentSince, r.SkewMS
			if s.State == StreamRegionSilent && s.SilentSince == nil && c.stream != nil && c.stream.RevokedAt != nil {
				// C1 reads a revoked stream's region silent; since its revocation.
				s.SilentSince = utcPtr(c.stream.RevokedAt)
			}
		}
		p := CoverageSource{Source: CoverageSourcePoll, State: StreamRegionNeverSeen, SilentAfterMinutes: int(coveragePollFresh / time.Minute)}
		if r, ok := streamAt[name]; ok {
			p.SkewMS = r.PollSkewMS
		}
		if at, ok := pollAt[name]; ok && at != nil {
			p.State, p.LastReceivedAt = StreamRegionReceiving, at
		} else if c.pollAt != nil {
			// The scan read CloudTrail, and nothing of this region in 8 days.
			p.State = StreamRegionSilent
		}
		g := CoverageSource{Source: CoverageSourceGuardDuty, State: StreamRegionNeverSeen, SilentAfterMinutes: int(guardDutySilent / time.Minute)}
		if r, ok := gdAt[name]; ok {
			g.State, g.LastReceivedAt, g.LastEventAt, g.SilentSince = r.State, r.LastReceivedAt, r.LastEventAt, r.SilentSince
			g.State, g.SilentSince = c.streamOff(g.State, g.SilentSince)
		}
		for _, x := range []*CoverageSource{&s, &p, &g} {
			x.LastReceivedAt, x.LastEventAt, x.SilentSince = utcPtr(x.LastReceivedAt), utcPtr(x.LastEventAt), utcPtr(x.SilentSince)
		}
		reg.Sources = []CoverageSource{s, p, g}
		out.Regions = append(out.Regions, *reg)
	}
	return out
}

// coverageNote is the report's statement of what it measures.
const coverageNote = "States are measured from what AuthSec received, never promised: a region with no API activity delivers nothing " +
	"and reads never_seen or silent; skew is event time to receipt over 7 days. A connection's CloudTrail rules are fed by its " +
	"event stream while it is receiving, else by a scan's CloudTrail read within 8 days."

// SourceCoverageReport is the unified coverage read for ws: W1's heartbeats,
// the AWS sources per connection and region, and every rule's state, in one
// workspace transaction. Parts whose schema is not verified read available
// false with the reason (the heartbeat list needs 170 and is checked by the
// route).
func SourceCoverageReport(ctx context.Context, db *gorm.DB, ws uuid.UUID, now time.Time) (*CoverageReport, error) {
	out := &CoverageReport{Heartbeats: []SourceHeartbeat{},
		AWS:   AWSSourceCoverage{Connectors: []CoverageConnector{}, Note: coverageNote},
		Rules: RuleSourceCoverage{Rules: []RuleCoverage{}}}
	// TENANT-EXEMPT: the schema checks read the Postgres catalog only.
	evOK, evReason := AgentEvidenceStatus(db)
	out.AWS.Available, out.AWS.Reason = evOK, strPtr(evReason)
	rulesOK, rulesReason := AgentAlertsStatus(db)
	if !evOK {
		rulesOK, rulesReason = false, evReason
	}
	out.Rules.Available, out.Rules.Reason = rulesOK, strPtr(rulesReason)
	if !evOK {
		return out, nil
	}
	var facts ruleCoverageFacts
	err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		hbs, err := readHeartbeats(tx, ws)
		if err != nil {
			return err
		}
		// UTC like every other time of the report (the contract's form; a
		// non-UTC database session would otherwise leak its offset).
		for i := range hbs {
			h := &hbs[i]
			h.LastEventAt, h.LastReceivedAt, h.SilentSince = utcPtr(h.LastEventAt), utcPtr(h.LastReceivedAt), utcPtr(h.SilentSince)
			h.CreatedAt, h.UpdatedAt = h.CreatedAt.UTC(), h.UpdatedAt.UTC()
		}
		out.Heartbeats = hbs
		conns, truncated, err := readAWSSources(tx, ws, coverageMaxConnectors)
		if err != nil {
			return err
		}
		out.AWS.Truncated = truncated
		ids := make([]uuid.UUID, len(conns))
		for i := range conns {
			ids[i] = conns[i].ID
		}
		skews, err := readCoverageSkew(tx, ws, ids, now)
		if err != nil {
			return err
		}
		by := map[uuid.UUID][]coverageSkewRow{}
		for _, s := range skews {
			by[s.ConnectorID] = append(by[s.ConnectorID], s)
		}
		excluded, err := readPollExclusions(tx, ws, ids)
		if err != nil {
			return err
		}
		for _, c := range conns {
			cc := buildCoverageConnector(c, by[c.ID], now)
			cc.ExcludedOwnEventBridgeInvocations = excluded[c.ID]
			out.AWS.Connectors = append(out.AWS.Connectors, cc)
		}
		if rulesOK {
			facts, err = ruleCoverageNeedsWith(tx, ws, conns, now)
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if rulesOK {
		// The indicator feed is platform data (no workspace), read outside.
		is, ir, err := indicatorCoverage(ctx, db, now)
		if err != nil {
			return nil, err
		}
		out.Rules.Rules = ruleCoverageOrdered(ruleCoverageFrom(facts, is, ir))
	}
	return out, nil
}

// ruleCoverageOrdered lists m in detect.All order.
func ruleCoverageOrdered(m map[detect.ID]RuleCoverage) []RuleCoverage {
	out := make([]RuleCoverage, 0, len(detect.All))
	for _, id := range detect.All {
		if c, ok := m[id]; ok {
			out = append(out, c)
		}
	}
	return out
}

// CoverageReportCapabilities is /capabilities' coverage block: the unified
// coverage read, available once the evidence schema (170) verifies; its rule
// part once the alert schema does too.
func CoverageReportCapabilities(db *gorm.DB) map[string]any {
	ok, reason := AgentEvidenceStatus(db)
	rulesOK, rulesReason := AgentAlertsStatus(db)
	if !ok {
		rulesOK, rulesReason = false, reason
	}
	return map[string]any{
		"available": ok, "reason": nullable(reason),
		"route":         "/api/iga/v1/coverage/sources",
		"rules":         map[string]any{"available": rulesOK, "reason": nullable(rulesReason)},
		"sources":       CoverageSources,
		"source_states": CoverageSourceStates,
		"rule_states":   CoverageRuleStates,
		"silent_after_minutes": map[string]int{
			CoverageSourcePoll:      int(coveragePollFresh / time.Minute),
			CoverageSourceGuardDuty: int(guardDutySilent / time.Minute),
		},
	}
}
