package services

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
	repositories "github.com/authsec-ai/authsec/repository"
)

// AWS Connect (SecOps C1, SPEC-authsec-iga-backend.md §6.1): what the
// connect flow's first step needs beyond the role.
//
//   - The event stream across every region from one launch: a Quick Create
//     link for the StackSet launcher and for the single-region stack, on the
//     EXISTING stream API (GET/POST .../event-stream, .../template).
//   - Per-region delivery state (receiving / silent / never_seen) from the
//     source heartbeats (W1, migration 170) the ingest writes per region,
//     with the measured skew (agent_evidence_event.skew_ms) per region.
//   - GuardDuty findings forwarded by the stream's separate rule: accepted
//     by the same ingest, recorded as their own source (kind aws_guardduty,
//     migration 250) and handed to the GuardDuty sink (the detection track
//     owns parsing; this file only delivers).
//   - Daily scheduled scans for NEW AWS connectors.
//   - Backfill progress per connector (migration 251).
//
// No switch: each part serves once its schema verifies and fails closed
// with the reason in /capabilities (aws_connect) until then.
//
// DECISION C1-1: the StackSet launcher plans its regions itself (a Lambda
// calling ec2:DescribeRegions at launch), so "every enabled region" needs no
// knowledge AuthSec does not have. A Regions parameter narrows it.
// DECISION C1-2: the one trail is created by the launcher in the launch
// region; every StackSet instance gets CreateTrail=false, so duplicate
// trails cannot come from the StackSet.
// DECISION C1-3: per-region delivery is a heartbeat per region
// (kind aws_stream / aws_guardduty, ref connector/<id>/region/<r>) with NO
// silence threshold of its own: a quiet region must not raise COV-01 (the
// connector-level stream heartbeat keeps that). The per-region state is
// judged at read time with the stream's silent_after.
// DECISION C1-4: the region of a delivery is the EventBridge envelope's
// region (the bus that forwarded it, i.e. the stack's region), not the
// CloudTrail record's awsRegion.
// DECISION C1-5: the regions the stream is expected in are the connector's
// scan regions plus us-east-1 (global-service events arrive only there).
// A region delivering outside that set is listed, not required.
// DECISION C1-6: a GuardDuty source is silent after 7 days without a
// finding (no findings is the normal state of a healthy account) and is
// never required for the step to be complete.
// DECISION C1-7: new connectors get the default schedule at connect time
// (every 6 hours since 2026-12-08; it was daily); an existing connector's
// schedule is never changed by a deploy or a reconnect
// (PUT .../schedule {"enabled": true, "interval_minutes": 360} turns it on).

// AWSConnectSchemaHead names the migrations this file needs.
const AWSConnectSchemaHead = "170, 250, 251"

// GovCodeAWSConnectUnavailable is the reason code when the schema is not
// verified.
const GovCodeAWSConnectUnavailable = "aws_connect_unavailable"

// Delivery states of one region.
const (
	StreamRegionReceiving = "receiving"
	StreamRegionSilent    = "silent"
	StreamRegionNeverSeen = "never_seen"
)

// Stream step of the connect flow.
const (
	StreamStepPending  = "pending"
	StreamStepPartial  = "partial"
	StreamStepComplete = "complete"
)

// Source kind of GuardDuty findings (migration 250).
const DeliveryAWSGuardDuty = "aws_guardduty"

// GuardDuty wire constants.
const (
	guardDutySilent     = 7 * 24 * time.Hour
	streamSkewWindow    = 7 * 24 * time.Hour
	streamMaxRegions    = 64
	globalEventsRegion  = "us-east-1"
	defaultLaunchRegion = "us-east-1"
	connectActor        = "system:connect"
)

/* ---------------------------------- gate ---------------------------------- */

var awsConnectGate = &agentSchemaGate{head: AWSConnectSchemaHead,
	relations: []string{"source_heartbeat", "agent_evidence_event", "agent_trail_backfill"},
	columns:   [][2]string{{"agent_trail_backfill", "units_total"}, {"agent_trail_backfill", "progress_ref"}},
}

var (
	gdKindMu sync.Mutex
	gdKindOK bool
	gdKindAt time.Time
)

// guardDutyKindAdmitted checks that source_heartbeat admits aws_guardduty
// (250 replaced the CHECK); a column check cannot prove it. Cached once true,
// retried at most once a minute until then.
func guardDutyKindAdmitted(db *gorm.DB) (bool, error) {
	gdKindMu.Lock()
	defer gdKindMu.Unlock()
	if gdKindOK || time.Since(gdKindAt) < time.Minute && !gdKindAt.IsZero() {
		return gdKindOK, nil
	}
	gdKindAt = time.Now()
	var n int64
	// TENANT-EXEMPT: Postgres catalog (pg_constraint), a schema precondition check.
	err := db.Raw(`SELECT count(*) FROM pg_constraint
	                WHERE conrelid = to_regclass('public.source_heartbeat')
	                  AND contype = 'c' AND pg_get_constraintdef(oid) LIKE '%aws_guardduty%'`).Scan(&n).Error
	if err != nil {
		return false, err
	}
	gdKindOK = n > 0
	return gdKindOK, nil
}

// AWSConnectStatus is whether the connect parts can run (170, 250, 251).
func AWSConnectStatus(db *gorm.DB) (bool, string) {
	ok, reason := awsConnectGate.status(db)
	if !ok {
		return false, reason
	}
	if ok, err := guardDutyKindAdmitted(db); err != nil {
		return false, "schema verification could not run: " + err.Error()
	} else if !ok {
		return false, "needs migration 250; source_heartbeat does not admit aws_guardduty"
	}
	return true, ""
}

// AWSConnectCapabilities is /capabilities' aws_connect block.
func AWSConnectCapabilities(db *gorm.DB) map[string]any {
	ok, reason := AWSConnectStatus(db)
	qc, qcReason := eventStreamQuickCreateAvailable()
	return map[string]any{
		"available": ok,
		"reason":    nullable(reason),
		// Quick Create needs the deployment's template base URL and a public
		// ingest URL; without them the templates are still downloadable.
		"event_stream_quick_create":     map[string]any{"available": qc, "reason": nullable(qcReason)},
		"event_stream_variants":         []string{awsdiscovery.EventStreamVariantStackSet, awsdiscovery.EventStreamVariantRegion},
		"guardduty_findings":            map[string]any{"available": ok, "reason": nullable(reason)},
		"default_scan_interval_minutes": models.ScanScheduleDefaultIntervalMinutes,
	}
}

/* -------------------------------- GuardDuty ------------------------------- */

// GuardDutyFinding is one GuardDuty finding the stream delivered, after the
// ingest checked it is for the connector's account. Finding is the typed
// finding (agentruntime.ParseGuardDutyFinding, SecOps C4). Raw is the
// EventBridge event as received; it is handed to the sink in memory and
// never stored by the ingest.
type GuardDutyFinding struct {
	// EventID is the seen mark: the finding's SeenID,
	// "guardduty:<finding id>:<updatedAt>". An EventBridge retry and a
	// re-sent copy of the same update are both duplicates; a later update
	// of the finding is a new delivery (integration decision, batch 3).
	EventID   string
	AccountID string
	Region    string // the EventBridge bus's region
	Time      time.Time
	Finding   agentruntime.GuardDutyFinding
	Raw       json.RawMessage
}

// GuardDutyFindingSink receives new (not yet dispatched) findings of one
// connector. It must be idempotent by EventID: EventBridge retries.
type GuardDutyFindingSink func(ctx context.Context, ws, connectorID uuid.UUID, findings []GuardDutyFinding) error

var (
	gdSinkMu sync.RWMutex
	gdSink   GuardDutyFindingSink
)

// SetGuardDutyFindingSink installs the consumer of GuardDuty findings (the
// detection track's NewGuardDutyFindingSink, installed once by cmd/main.go).
// nil removes it. Without one, findings are accepted, recorded as delivered
// (heartbeats) and not processed further.
func SetGuardDutyFindingSink(f GuardDutyFindingSink) {
	gdSinkMu.Lock()
	gdSink = f
	gdSinkMu.Unlock()
}

func guardDutySink() GuardDutyFindingSink {
	gdSinkMu.RLock()
	defer gdSinkMu.RUnlock()
	return gdSink
}

// classifyGuardDutyFinding reports whether raw is a GuardDuty finding event
// and, if it is, the finding and why it is refused ("" when accepted). Both
// the envelope's account and the finding's own accountId must be the
// connector's account: a delegated administrator account receives its
// members' findings, which belong to other connectors. A finding C4's parser
// cannot read (no id, type or updatedAt) is invalid.
func classifyGuardDutyFinding(raw json.RawMessage, accountID string) (GuardDutyFinding, string, bool) {
	var env agentruntime.EventBridgeEnvelope
	if err := json.Unmarshal(raw, &env); err != nil || !agentruntime.IsGuardDutyEnvelope(env) {
		return GuardDutyFinding{}, "", false
	}
	if len(raw) > AgentEventMaxEventBytes {
		return GuardDutyFinding{}, agentEventRejectOversize, true
	}
	f, err := agentruntime.ParseGuardDutyFinding(raw)
	if err != nil || len(f.SeenID()) > agentEventMaxIDLen || awsdiscovery.ValidateRegion(env.Region) != nil {
		return GuardDutyFinding{}, agentEventRejectInvalid, true
	}
	if env.Account != accountID || f.AccountID != accountID {
		return GuardDutyFinding{}, agentEventRejectAccount, true
	}
	return GuardDutyFinding{EventID: f.SeenID(), AccountID: env.Account, Region: env.Region, Time: f.UpdatedAt.UTC(),
		Finding: f, Raw: raw}, "", true
}

/* ------------------------------ heartbeats -------------------------------- */

// regionDelivery is what one request delivered from one region.
type regionDelivery struct {
	lastEvent *time.Time
}

func (r *regionDelivery) see(t time.Time) {
	if t.IsZero() {
		return
	}
	if r.lastEvent == nil || t.After(*r.lastEvent) {
		tt := t
		r.lastEvent = &tt
	}
}

// RegionHeartbeatRef is a connector's per-region source reference.
func RegionHeartbeatRef(connectorID uuid.UUID, region string) string {
	return HeartbeatRef(connectorID) + "/region/" + region
}

// touchRegionHeartbeats records, inside the ingest's transaction, that the
// connector's stream delivered from each region (DECISION C1-3: no silence
// threshold, so no COV-01 per region).
func touchRegionHeartbeats(tx *gorm.DB, ws, connectorID uuid.UUID, kind string, regions map[string]*regionDelivery, now time.Time) error {
	names := make([]string, 0, len(regions))
	for r := range regions {
		names = append(names, r)
	}
	sort.Strings(names)
	for _, r := range names {
		if err := tx.Exec(`INSERT INTO source_heartbeat (workspace_id, source_kind, source_ref, connector_id, last_event_at,
		                       last_received_at, silent_after_seconds, created_at, updated_at)
		                   VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?)
		                   ON CONFLICT (workspace_id, source_kind, source_ref) DO UPDATE SET
		                     last_event_at    = GREATEST(source_heartbeat.last_event_at, EXCLUDED.last_event_at),
		                     last_received_at = GREATEST(source_heartbeat.last_received_at, EXCLUDED.last_received_at),
		                     connector_id     = COALESCE(source_heartbeat.connector_id, EXCLUDED.connector_id),
		                     updated_at       = EXCLUDED.updated_at`,
			ws, kind, RegionHeartbeatRef(connectorID, r), connectorID, regions[r].lastEvent, now, now, now).Error; err != nil {
			return err
		}
	}
	return nil
}

/* ---------------------------- delivery state ------------------------------ */

// SkewStats is the measured delay between an event's time and AuthSec's
// receipt, in milliseconds, over the window. Measured, never promised.
type SkewStats struct {
	P50         int64 `json:"p50"`
	P95         int64 `json:"p95"`
	Samples     int64 `json:"samples"`
	WindowHours int   `json:"window_hours"`
}

// StreamRegionState is one region's delivery state.
type StreamRegionState struct {
	Region         string     `json:"region"`
	State          string     `json:"state"`
	Expected       bool       `json:"expected"`
	LastReceivedAt *time.Time `json:"last_received_at"`
	LastEventAt    *time.Time `json:"last_event_at"`
	SilentSince    *time.Time `json:"silent_since,omitempty"`
	// SkewMS is the stream's measured skew in the region (events the stream
	// delivered first); PollSkewMS the poller's. null without samples.
	SkewMS     *SkewStats `json:"skew_ms"`
	PollSkewMS *SkewStats `json:"poll_skew_ms"`
}

// StreamDelivery is the event stream's per-region delivery state.
type StreamDelivery struct {
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
	// Step is the connect flow's stream step: pending (no stream, or no
	// expected region receiving), partial (some expected regions receiving),
	// complete (every expected region receiving).
	Step            string              `json:"step"`
	ExpectedRegions []string            `json:"expected_regions"`
	Regions         []StreamRegionState `json:"regions"`
	// GuardDuty lists the regions GuardDuty findings arrived from (optional
	// source; never part of the step).
	GuardDuty          []StreamRegionState `json:"guardduty"`
	SilentAfterMinutes int                 `json:"silent_after_minutes"`
	Note               string              `json:"note"`
	// LastAttempt is the last delivery this replica answered and with which
	// status, as in the health view (null when it answered none): a refused
	// credential shows here while Regions still count earlier events.
	LastAttempt *IngestAttempt `json:"last_attempt"`
}

type heartbeatRow struct {
	SourceKind     string
	SourceRef      string
	LastEventAt    *time.Time
	LastReceivedAt *time.Time
}

type skewRow struct {
	Source  string
	Region  string
	P50     float64
	P95     float64
	Samples int64
}

// regionState judges one region by its last receipt.
func regionState(lastReceived *time.Time, silentAfter time.Duration, now time.Time) (string, *time.Time) {
	if lastReceived == nil {
		return StreamRegionNeverSeen, nil
	}
	if now.Sub(*lastReceived) >= silentAfter {
		s := lastReceived.UTC()
		return StreamRegionSilent, &s
	}
	return StreamRegionReceiving, nil
}

// expectedStreamRegions is DECISION C1-5: the scan regions plus us-east-1.
func expectedStreamRegions(scanRegions []string) []string {
	set := map[string]bool{globalEventsRegion: true}
	for _, r := range scanRegions {
		if r = strings.TrimSpace(r); r != "" {
			set[r] = true
		}
	}
	out := make([]string, 0, len(set))
	for r := range set {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

// streamStep is the connect flow's stream step.
func streamStep(streamState string, regions []StreamRegionState) string {
	if streamState != AgentEventStreamActive {
		return StreamStepPending
	}
	expected, receiving := 0, 0
	for _, r := range regions {
		if !r.Expected {
			continue
		}
		expected++
		if r.State == StreamRegionReceiving {
			receiving++
		}
	}
	switch {
	case receiving == 0:
		return StreamStepPending
	case receiving < expected:
		return StreamStepPartial
	default:
		return StreamStepComplete
	}
}

// buildStreamDelivery assembles the per-region view (pure; tests drive it).
func buildStreamDelivery(view AgentEventStreamView, scanRegions []string, hbs []heartbeatRow, skews []skewRow, now time.Time) StreamDelivery {
	silentAfter := time.Duration(view.SilentAfterMinutes) * time.Minute
	if silentAfter <= 0 {
		silentAfter = AgentEventDefaultSilentAfter
	}
	out := StreamDelivery{Available: true, ExpectedRegions: expectedStreamRegions(scanRegions),
		SilentAfterMinutes: int(silentAfter / time.Minute), Regions: []StreamRegionState{}, GuardDuty: []StreamRegionState{},
		Note: "Delivery is measured per region from what AuthSec received; skew is event time to receipt, measured, not promised. " +
			"A deployed region with no API activity delivers nothing and reads never_seen or silent."}
	skewOf := map[string]*SkewStats{}
	for _, s := range skews {
		skewOf[s.Source+"|"+s.Region] = &SkewStats{P50: int64(s.P50), P95: int64(s.P95), Samples: s.Samples,
			WindowHours: int(streamSkewWindow / time.Hour)}
	}
	prefix := func(ref string) string {
		if i := strings.LastIndex(ref, "/region/"); i >= 0 {
			return ref[i+len("/region/"):]
		}
		return ""
	}
	seen := map[string]heartbeatRow{}
	for _, h := range hbs {
		r := prefix(h.SourceRef)
		if r == "" {
			continue
		}
		switch h.SourceKind {
		case agentruntime.DeliveryAWSStream:
			seen[r] = h
		case DeliveryAWSGuardDuty:
			st, since := regionState(h.LastReceivedAt, guardDutySilent, now)
			out.GuardDuty = append(out.GuardDuty, StreamRegionState{Region: r, State: st, LastReceivedAt: h.LastReceivedAt,
				LastEventAt: h.LastEventAt, SilentSince: since})
		}
	}
	expected := map[string]bool{}
	for _, r := range out.ExpectedRegions {
		expected[r] = true
	}
	all := map[string]bool{}
	for r := range expected {
		all[r] = true
	}
	for r := range seen {
		all[r] = true
	}
	names := make([]string, 0, len(all))
	for r := range all {
		names = append(names, r)
	}
	sort.Strings(names)
	for _, r := range names {
		h, ok := seen[r]
		st := StreamRegionState{Region: r, Expected: expected[r], State: StreamRegionNeverSeen,
			SkewMS: skewOf[agentruntime.DeliveryAWSStream+"|"+r], PollSkewMS: skewOf[agentruntime.DeliveryCloudTrailPoll+"|"+r]}
		if ok {
			st.LastReceivedAt, st.LastEventAt = h.LastReceivedAt, h.LastEventAt
			st.State, st.SilentSince = regionState(h.LastReceivedAt, silentAfter, now)
		}
		if view.State != AgentEventStreamActive && st.State == StreamRegionReceiving {
			// A revoked stream receives nothing, whatever arrived before.
			st.State = StreamRegionSilent
		}
		out.Regions = append(out.Regions, st)
	}
	sort.Slice(out.GuardDuty, func(i, j int) bool { return out.GuardDuty[i].Region < out.GuardDuty[j].Region })
	out.Step = streamStep(view.State, out.Regions)
	return out
}

// Delivery returns the connector's per-region delivery state. Another
// workspace's connector is repositories.ErrCloudConnectorNotFound.
func (s *AgentRuntimeIngestService) Delivery(ctx context.Context, ws, connectorID uuid.UUID) (StreamDelivery, error) {
	view, err := s.Get(ctx, ws, connectorID)
	if err != nil {
		return StreamDelivery{}, err
	}
	// TENANT-EXEMPT: the 170/250/251 schema check reads the Postgres catalog only.
	if ok, reason := AWSConnectStatus(s.db); !ok {
		return StreamDelivery{Available: false, Reason: reason, Step: StreamStepPending,
			ExpectedRegions: []string{}, Regions: []StreamRegionState{}, GuardDuty: []StreamRegionState{}}, nil
	}
	var (
		scan  []string
		hbs   []heartbeatRow
		skews []skewRow
	)
	now := s.now().UTC()
	err = tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		var c models.CloudConnector
		if err := tx.Select("id", "workspace_id", "attrs").
			Where("workspace_id = ? AND id = ? AND provider = ?", ws, connectorID, models.CloudProviderAWS).
			Take(&c).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return repositories.ErrCloudConnectorNotFound
			}
			return err
		}
		scan = c.AWSAttrs().Regions
		if err := tx.Raw(`SELECT source_kind, source_ref, last_event_at, last_received_at FROM source_heartbeat
		                   WHERE workspace_id = ? AND connector_id = ? AND source_kind IN (?, ?)
		                     AND source_ref LIKE ?`,
			ws, connectorID, agentruntime.DeliveryAWSStream, DeliveryAWSGuardDuty,
			HeartbeatRef(connectorID)+"/region/%").Scan(&hbs).Error; err != nil {
			return err
		}
		return tx.Raw(`SELECT source, region,
		                      percentile_cont(0.5)  WITHIN GROUP (ORDER BY skew_ms) AS p50,
		                      percentile_cont(0.95) WITHIN GROUP (ORDER BY skew_ms) AS p95,
		                      count(*) AS samples
		                 FROM agent_evidence_event
		                WHERE workspace_id = ? AND connector_id = ? AND provider = 'aws'
		                  AND source IN (?, ?) AND event_time >= ? AND region <> ''
		                GROUP BY source, region`,
			ws, connectorID, agentruntime.DeliveryAWSStream, agentruntime.DeliveryCloudTrailPoll,
			now.Add(-streamSkewWindow)).Scan(&skews).Error
	})
	if err != nil {
		return StreamDelivery{}, err
	}
	return buildStreamDelivery(view, scan, hbs, skews, now), nil
}

/* --------------------------------- deploy --------------------------------- */

// EventStreamDeployOption is one way to deploy the stream.
type EventStreamDeployOption struct {
	Variant         string         `json:"variant"`
	Available       bool           `json:"available"`
	Reason          string         `json:"reason,omitempty"`
	TemplateVersion string         `json:"template_version"`
	FileName        string         `json:"file_name"`
	TemplateURL     string         `json:"template_url,omitempty"`
	DownloadURL     string         `json:"download_url"`
	QuickCreateURL  string         `json:"quick_create_url,omitempty"`
	StackName       string         `json:"stack_name"`
	Parameters      []CFNParameter `json:"parameters"`
}

// EventStreamDeploy is the deploy block of the stream API: the StackSet
// option (every region from one launch) and the single-region option.
type EventStreamDeploy struct {
	LaunchRegion string                  `json:"launch_region"`
	StackSet     EventStreamDeployOption `json:"stackset"`
	SingleRegion EventStreamDeployOption `json:"single_region"`
	Notes        []string                `json:"notes"`
	// Choices are what the links were built with (GET ?create_trail=,
	// ?forward_guardduty=; both off unless the console asks, after consent).
	Choices EventStreamDeployChoices `json:"choices"`
	// Trail and GuardDuty say whether the console should offer each choice,
	// what it creates and costs, and how to apply it to an existing stack
	// (AWS unified onboarding P1; wt/CONTRACT-aws-readiness.md §6).
	Trail     EventStreamDeployOffer `json:"trail"`
	GuardDuty EventStreamDeployOffer `json:"guardduty"`
}

// EventStreamDeployChoices are the opt-in parameters of the links.
type EventStreamDeployChoices struct {
	CreateTrail      bool `json:"create_trail"`
	ForwardGuardDuty bool `json:"forward_guardduty"`
}

// EventStreamDeployOffer is one opt-in the console may offer.
type EventStreamDeployOffer struct {
	Offered    bool    `json:"offered"`
	ReasonCode *string `json:"reason_code"`
	Parameter  string  `json:"parameter"`
	// Creates says what the trail choice creates (trail offer only).
	Creates       *TrailCreation     `json:"creates,omitempty"`
	Note          string             `json:"note,omitempty"`
	ExistingStack *ExistingStackHint `json:"existing_stack"`
}

// TrailCreation is what CreateTrail=true creates, for the console's consent.
type TrailCreation struct {
	TrailName        string `json:"trail_name"`
	MultiRegion      bool   `json:"multi_region"`
	ManagementEvents string `json:"management_events"`
	DataEvents       bool   `json:"data_events"`
	Bucket           string `json:"bucket"`
	BucketRetained   bool   `json:"bucket_retained"`
	LogExpiryDays    int    `json:"log_expiry_days"`
	Cost             string `json:"cost"`
}

// ExistingStackHint is the stack to UPDATE instead of launching a new one
// (a second stack of the connector would collide on the rule name).
type ExistingStackHint struct {
	Name       string `json:"name"`
	Region     string `json:"region"`
	ConsoleURL string `json:"console_url"`
	How        string `json:"how"`
}

// ErrLaunchRegion is a launch region the links cannot be built for.
var ErrLaunchRegion = errors.New("launch_region must be a commercial AWS region code (for example us-east-1)")

// NormalizeLaunchRegion validates a requested launch region ("" = us-east-1).
func NormalizeLaunchRegion(r string) (string, error) {
	r = strings.ToLower(strings.TrimSpace(r))
	if r == "" {
		return defaultLaunchRegion, nil
	}
	if awsdiscovery.ValidateRegion(r) != nil || awsdiscovery.PartitionForRegion(r) != awsdiscovery.PartitionAWS {
		return "", ErrLaunchRegion
	}
	return r, nil
}

// noPublishedTemplate is why a stack has no launch link: a customer reads it,
// so it names what to do, not the deployment setting (envAWSTemplateBaseURL).
const noPublishedTemplate = "this AuthSec deployment has not published its AWS templates; ask whoever runs it to publish them"

func eventStreamQuickCreateAvailable() (bool, string) {
	cfg, err := LoadAWSCallbackConfig()
	if err != nil {
		return false, "the template settings are invalid: " + err.Error()
	}
	if cfg.TemplateBaseURL == "" {
		return false, noPublishedTemplate
	}
	if AgentEventIngestURL() == "" {
		return false, "this AuthSec deployment has no public address for AWS to deliver events to; ask whoever runs it to set one"
	}
	return true, ""
}

// EventStreamStackSetParameters are the AuthSec-filled parameters of the
// StackSet launcher (the secret as a placeholder, never the secret).
func EventStreamStackSetParameters(endpointURL, memberURL, placeholder string, connectorID uuid.UUID) []CFNParameter {
	if placeholder == "" {
		placeholder = EventStreamSecretPlaceholder
	}
	return []CFNParameter{
		{ParameterKey: "EndpointUrl", ParameterValue: endpointURL},
		{ParameterKey: "EventSecret", ParameterValue: placeholder},
		{ParameterKey: "ConnectorId", ParameterValue: connectorID.String()},
		{ParameterKey: "MemberTemplateUrl", ParameterValue: memberURL},
		{ParameterKey: "CreateTrail", ParameterValue: "false"},
	}
}

func shortConnector(id uuid.UUID) string { return strings.ReplaceAll(id.String(), "-", "")[:8] }

// BuildEventStreamDeploy builds the deploy block for a connector and launch
// region. placeholder stands for the secret ("" = the stored-secret
// placeholder). Nothing secret is in it: the links carry only the endpoint,
// the connector id and the member template URL.
func BuildEventStreamDeploy(connectorID uuid.UUID, launchRegion, placeholder string) EventStreamDeploy {
	return BuildEventStreamDeployWith(connectorID, launchRegion, placeholder, EventStreamDeployChoices{})
}

// setParam sets key in a parameter list (appending it when absent).
func setParam(params []CFNParameter, key, value string) []CFNParameter {
	for i := range params {
		if params[i].ParameterKey == key {
			params[i].ParameterValue = value
			return params
		}
	}
	return append(params, CFNParameter{ParameterKey: key, ParameterValue: value})
}

// BuildEventStreamDeployWith builds the deploy block with the console's
// opt-in choices applied to both variants' parameters and links. The offers
// (Trail, GuardDuty) are filled by WithDeployOffers.
func BuildEventStreamDeployWith(connectorID uuid.UUID, launchRegion, placeholder string, choices EventStreamDeployChoices) EventStreamDeploy {
	base := "/authsec/discovery/aws/connectors/" + connectorID.String() + "/event-stream/template?format=yaml&variant="
	endpoint := AgentEventIngestURL()
	short := shortConnector(connectorID)
	d := EventStreamDeploy{
		Choices: choices,
		Trail:   EventStreamDeployOffer{Parameter: "CreateTrail", Creates: trailCreation(connectorID)},
		GuardDuty: EventStreamDeployOffer{Parameter: "ForwardGuardDutyFindings",
			Note: "Adds a second EventBridge rule forwarding this region's GuardDuty findings to AuthSec through the same destination (one invocation per finding). GuardDuty must be on in the region; GuardDuty's own charges apply. AuthSec does not turn GuardDuty on."},
		LaunchRegion: launchRegion,
		StackSet: EventStreamDeployOption{
			Variant: awsdiscovery.EventStreamVariantStackSet, TemplateVersion: awsdiscovery.AgentEventStreamTemplateVersion,
			FileName: awsdiscovery.AgentEventStreamStackSetTemplateFile, DownloadURL: base + awsdiscovery.EventStreamVariantStackSet,
			StackName: "AuthSec-EventStream-" + short,
		},
		SingleRegion: EventStreamDeployOption{
			Variant: awsdiscovery.EventStreamVariantRegion, TemplateVersion: awsdiscovery.AgentEventStreamTemplateVersion,
			FileName: awsdiscovery.AgentEventStreamTemplateFile, DownloadURL: base + awsdiscovery.EventStreamVariantRegion,
			StackName:  "AuthSec-EventStream-" + short + "-" + launchRegion,
			Parameters: EventStreamStackParameters(endpoint, placeholder, connectorID),
		},
		Notes: EventStreamDeployNotes(),
	}
	cfg, cfgErr := LoadAWSCallbackConfig()
	member := ""
	if cfgErr == nil {
		member = cfg.EventStreamTemplateURLFor(awsdiscovery.EventStreamVariantRegion)
	}
	d.StackSet.Parameters = EventStreamStackSetParameters(endpoint, member, placeholder, connectorID)
	opt := map[string]string{}
	if choices.CreateTrail {
		opt["CreateTrail"] = "true"
	}
	if choices.ForwardGuardDuty {
		opt["ForwardGuardDutyFindings"] = "true"
	}
	for k, v := range opt {
		d.StackSet.Parameters = setParam(d.StackSet.Parameters, k, v)
		d.SingleRegion.Parameters = setParam(d.SingleRegion.Parameters, k, v)
	}
	ok, reason := eventStreamQuickCreateAvailable()
	if !ok {
		d.StackSet.Reason, d.SingleRegion.Reason = reason, reason
		return d
	}
	d.StackSet.TemplateURL = cfg.EventStreamTemplateURLFor(awsdiscovery.EventStreamVariantStackSet)
	d.SingleRegion.TemplateURL = member
	common := map[string]string{"EndpointUrl": endpoint, "ConnectorId": connectorID.String()}
	for k, v := range opt {
		common[k] = v
	}
	ssParams := map[string]string{"MemberTemplateUrl": member}
	for k, v := range common {
		ssParams[k] = v
	}
	if u, err := awsdiscovery.EventStreamQuickCreateURL(awsdiscovery.EventStreamVariantStackSet, launchRegion,
		d.StackSet.TemplateURL, d.StackSet.StackName, ssParams); err != nil {
		d.StackSet.Reason = err.Error()
	} else {
		d.StackSet.QuickCreateURL, d.StackSet.Available = u, true
	}
	if u, err := awsdiscovery.EventStreamQuickCreateURL(awsdiscovery.EventStreamVariantRegion, launchRegion,
		d.SingleRegion.TemplateURL, d.SingleRegion.StackName, common); err != nil {
		d.SingleRegion.Reason = err.Error()
	} else {
		d.SingleRegion.QuickCreateURL, d.SingleRegion.Available = u, true
	}
	return d
}

// trailCreation is what CreateTrail=true creates (the templates' trail).
func trailCreation(connectorID uuid.UUID) *TrailCreation {
	return &TrailCreation{TrailName: "AuthSecAgentRuntime-" + connectorID.String(), MultiRegion: true,
		ManagementEvents: "read_and_write", DataEvents: false,
		Bucket:         "a new, encrypted, private S3 bucket for the trail's log files (they expire after 90 days)",
		BucketRetained: true, LogExpiryDays: 90,
		Cost: "CloudTrail does not charge for the first copy of management events in an account; a second trail logging them is charged. " +
			"S3 storage and requests for the log files are charged. The bucket is kept (DeletionPolicy Retain) when the stack is deleted, " +
			"and AuthSec never deletes it."}
}

// ErrTrailNotNeeded is create_trail=true while a compatible trail is
// verified in every expected region (no duplicate trails, spec §6).
var ErrTrailNotNeeded = errors.New("a CloudTrail trail already logs management events (read and write) in every region of this connector; AuthSec does not create a duplicate trail")

// TrailNotNeeded reports whether a compatible trail is verified in every
// expected region (create_trail=true is then refused).
func TrailNotNeeded(r MonitoringReadiness) bool {
	return r.Basis != basisNone && r.Components.CloudTrail.Status == CompReady && len(r.Components.CloudTrail.Regions) > 0
}

// WithDeployOffers fills the trail and GuardDuty offers from the readiness
// and the stack reads (nil: not read). The trail is offered only when no
// compatible trail is verified (missing, not covering a region, or not
// verifiable); never when a trail exists but is stopped or leaves out
// management events (the fix is to that trail). GuardDuty forwarding is
// offered only when an enabled detector exists in the launch region and
// nothing forwards its findings.
func WithDeployOffers(d EventStreamDeploy, r MonitoringReadiness, stacks map[string]stackRead) EventStreamDeploy {
	trail := r.Components.CloudTrail
	switch {
	case r.Basis == basisNone:
		d.Trail.Offered, d.Trail.ReasonCode = true, setupStr(RRNotRead)
	case trail.Status == CompReady:
	default:
		for _, reg := range trail.Regions {
			if reg.ReasonCode == nil {
				continue
			}
			code := *reg.ReasonCode
			switch code {
			case RRCloudTrailMissing, RRTrailNotCoveringRegion, RRInsufficientPermissions, RRReadFailed, RRNotRead:
				if !d.Trail.Offered || code == RRCloudTrailMissing || code == RRTrailNotCoveringRegion {
					d.Trail.ReasonCode = setupStr(code)
				}
				d.Trail.Offered = true
			}
		}
	}
	for _, g := range r.GuardDuty.Regions {
		if g.Region == d.LaunchRegion && g.State == GDForwardingMissing && g.ReasonCode != nil && *g.ReasonCode == RRForwardingMissing {
			d.GuardDuty.Offered, d.GuardDuty.ReasonCode = true, setupStr(RRForwardingMissing)
		}
	}
	// The stack to update instead of launching: the StackSet launcher when
	// there is one in the launch region (it creates the trail and passes
	// ForwardGuardDutyFindings to every region), else the launch region's
	// own stack.
	if sr, ok := stacks[d.LaunchRegion]; ok && sr.Err == nil {
		var st *awsdiscovery.StackStatus
		switch {
		case sr.Status.Launcher != nil && sr.Status.Launcher.State != awsdiscovery.StackNotFound:
			st = sr.Status.Launcher
		case sr.Status.State != awsdiscovery.StackNotFound:
			s := sr.Status
			st = &s
		}
		if st != nil {
			console := awsConsoleStackSearch("aws", d.LaunchRegion, st.StackName)
			if st.StackID != "" {
				console = awsConsoleStack(partitionOfARN(st.StackID), d.LaunchRegion, st.StackID)
			}
			hint := func(param string) *ExistingStackHint {
				return &ExistingStackHint{Name: st.StackName, Region: d.LaunchRegion, ConsoleURL: console,
					How: "Update this stack (Update stack, use the current template): set " + param +
						" to true and keep every other value, choosing \"Use existing value\" for EventSecret. Do not launch a second stack for this connector."}
			}
			if d.Trail.Offered {
				d.Trail.ExistingStack = hint("CreateTrail")
			}
			if d.GuardDuty.Offered {
				d.GuardDuty.ExistingStack = hint("ForwardGuardDutyFindings")
			}
		}
	}
	return d
}

// EventStreamDeployNotes is what a person deploying with the links must know.
func EventStreamDeployNotes() []string {
	return []string{
		"StackSet (recommended): launch once, in one region; it deploys the stream to every region enabled in the account (or the regions you list) and creates the trail, when you ask for one, once, in the launch region. Every region's stack gets CreateTrail=false.",
		"Single region: set CreateTrail=true in EXACTLY ONE region's stack, or keep your own trail; every other stack with CreateTrail=true creates a duplicate trail, each charged by CloudTrail.",
		"The launch link never carries the event secret: paste the aev_ secret AuthSec showed once into the EventSecret field in the CloudFormation console (it is NoEcho).",
		"A region where you already deployed the single-region stack for this connector conflicts with the StackSet's stack there (same rule name): delete the old stack first, or leave that region out with Regions.",
		"GuardDuty findings are optional (ForwardGuardDutyFindings): a separate rule forwards them to the same endpoint; GuardDuty must be enabled in the region.",
		"AuthSec reports each region as receiving, silent or never_seen from what actually arrives, with the measured skew; it states no expected delivery time.",
	}
}

/* --------------------------- default schedule ----------------------------- */

// EnableDefaultScanSchedule gives a NEW connector the default schedule
// (DECISION C1-7; every 6 hours since 2026-12-08, models.
// ScanScheduleDefaultIntervalMinutes). A connector that already has a schedule row, on or off,
// is left exactly as it is; changed reports whether a row was written. The
// first scheduled scan is one interval (plus the connector's jitter) after
// now, as when an administrator turns Auto-scan on.
func EnableDefaultScanSchedule(ctx context.Context, db *gorm.DB, ws, connectorID uuid.UUID, actor string) (*ScanScheduleView, bool, error) {
	if db == nil {
		return nil, false, errors.New("no database")
	}
	repo := repositories.NewCloudScanScheduleRepository(db)
	var (
		view    *ScanScheduleView
		changed bool
	)
	err := tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
		cur, gerr := repo.GetForUpdate(tx, ws, connectorID)
		if gerr == nil {
			view = scheduleViewOf(cur)
			return nil
		}
		if !errors.Is(gerr, repositories.ErrCloudScanScheduleNotFound) {
			return gerr
		}
		now := time.Now()
		interval := time.Duration(models.ScanScheduleDefaultIntervalMinutes) * time.Minute
		due := now.Add(interval + scheduleJitter(connectorID, interval))
		row := &models.CloudScanSchedule{
			ConnectorID: connectorID, WorkspaceID: ws, Enabled: true,
			IntervalMinutes: models.ScanScheduleDefaultIntervalMinutes, UpdatedBy: connectActor,
			Timezone: "UTC", NextDueAt: &due, StreakSince: &now,
		}
		if uerr := repo.Upsert(tx, row); uerr != nil {
			return uerr
		}
		view, changed = scheduleViewOf(row), true
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	if changed && config.AuditLogger != nil {
		config.AuditLogger.LogAdminAction(
			uuid.NewString(), ws.String(), connectActor, "enable_default_scan_schedule",
			"cloud_connector", connectorID.String(),
			"SYSTEM", "aws-connect", "", "authsec-connect",
			200, 0, nil, map[string]any{"enabled": true, "interval_minutes": view.IntervalMinutes,
				"next_due_at": view.NextDueAt, "connected_by": actor}, "",
		)
	}
	return view, changed, nil
}

/* ------------------------------ connect steps ----------------------------- */

// AWSConnectSteps is the connect flow's state after the role step: the
// schedule and the stream step, for the onboarding session and the
// connector-create responses.
type AWSConnectSteps struct {
	ScanSchedule     *ScanScheduleView `json:"scan_schedule"`
	ScansScheduled   bool              `json:"scans_scheduled"`
	ScanScheduleNote string            `json:"scan_schedule_note"`
	EventStream      struct {
		State    string          `json:"state"`
		Step     string          `json:"step"`
		Delivery *StreamDelivery `json:"delivery,omitempty"`
		Reason   string          `json:"reason,omitempty"`
		// Readiness is the monitoring readiness from the last AWS read
		// (cached; never read here). AWS unified onboarding P1.
		Readiness *ConnectReadiness `json:"readiness,omitempty"`
	} `json:"event_stream"`
}

// ConnectSteps reads the steps for one connector of ws. A part whose schema
// is not verified says why instead of failing the whole read.
func ConnectSteps(ctx context.Context, db *gorm.DB, ingest *AgentRuntimeIngestService, ws, connectorID uuid.UUID) AWSConnectSteps {
	var out AWSConnectSteps
	repo := repositories.NewCloudScanScheduleRepository(db)
	var cur *models.CloudScanSchedule
	err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		got, gerr := repo.Get(tx, ws, connectorID)
		if errors.Is(gerr, repositories.ErrCloudScanScheduleNotFound) {
			return nil
		}
		cur = got
		return gerr
	})
	if err != nil {
		out.ScanScheduleNote = "the schedule could not be read"
		log.Printf("[aws-connect] schedule read connector=%s: %v", connectorID, err)
	} else {
		out.ScanSchedule = scheduleViewOf(cur)
		out.ScansScheduled = out.ScanSchedule.Enabled && out.ScanSchedule.PausedReason == ""
		switch {
		case out.ScansScheduled && out.ScanSchedule.NextDueAt != nil:
			out.ScanScheduleNote = fmt.Sprintf("scans are scheduled every %d minutes; the next one is due at %s",
				out.ScanSchedule.IntervalMinutes, out.ScanSchedule.NextDueAt.UTC().Format(time.RFC3339))
		case out.ScansScheduled:
			out.ScanScheduleNote = "scans are scheduled"
		default:
			out.ScanScheduleNote = "scans are not scheduled; PUT /authsec/discovery/aws/connectors/" + connectorID.String() +
				`/schedule {"enabled": true, "interval_minutes": 360} turns on scans every 6 hours`
		}
	}
	if ingest == nil {
		ingest = NewAgentRuntimeIngestService(db)
	}
	out.EventStream.State, out.EventStream.Step = AgentEventStreamNotConfigured, StreamStepPending
	if ok, reason := ingest.Available(); !ok {
		out.EventStream.Reason = reason
		return out
	}
	v, verr := ingest.Get(ctx, ws, connectorID)
	if verr == nil {
		out.EventStream.State = v.State
	}
	d, err := ingest.Delivery(ctx, ws, connectorID)
	if err != nil {
		out.EventStream.Reason = "the stream's delivery could not be read"
		return out
	}
	out.EventStream.Delivery = &d
	out.EventStream.Step = d.Step
	if !d.Available {
		out.EventStream.Reason = d.Reason
	}
	if verr == nil {
		out.EventStream.Readiness = cachedConnectReadiness(ctx, ingest, ws, connectorID, v, d)
		if b := out.EventStream.Readiness.Blocker; b != nil && out.EventStream.Reason == "" && b.Message != nil &&
			out.EventStream.Step != StreamStepComplete {
			out.EventStream.Reason = *b.Message
		}
	}
	return out
}

// AWSSetupOptions reports deployment capabilities before the operator starts
// discovery. A choice never authorizes a write. Each optional stack still
// requires the verified connector and its own consent and verification.
type AWSSetupOptions struct {
	EventBridge bool `json:"eventbridge"`
	Enforcement bool `json:"enforcement"`
}

func AvailableAWSSetup() AWSSetupOptions {
	events, _ := eventStreamQuickCreateAvailable()
	return AWSSetupOptions{EventBridge: events, Enforcement: PolicyGateState().Available()}
}
