package services

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/internal/vault"
	"github.com/authsec-ai/authsec/models"
)

/* agent_event_stream_readiness.go: can live delivery work? (AWS unified
   onboarding P1, track B; wt/SPEC-aws-unified-onboarding.md §3.5, §6, §7;
   DESIGN §7; the console's contract is wt/CONTRACT-aws-readiness.md.)

   UberX (268257862962) had every stack CREATE_COMPLETE, the rule enabled,
   the destination active and the connection authorized -- and no trail, so
   EventBridge never received a CloudTrail event -- while AuthSec said "Wait
   for the first events". Readiness is now computed from what AWS says, read
   with the discovery role (awsdiscovery/monitoring_reads.go), never from
   the customer's choices:

     trail_logging      a trail covering the region is logging management
                        events, read and write (spec §6);
     rule_ready         the connector's rule exists, is enabled with all
                        CloudTrail management events, and targets an API
                        destination calling AuthSec's ingest URL;
     destination_ready  that destination is ACTIVE and its connection
                        AUTHORIZED;
     delivery_healthy   no failed invocations, nothing sent to or waiting in
                        the dead-letter queue over 24 hours (a wrong or
                        rotated secret is refused by AuthSec and lands there).

   DECISION P1B-1: events_received says "wait" (pending,
   awaiting_first_event) only when every prerequisite -- role_verified,
   stack_launched and the four stages above -- is done; otherwise it is
   "blocked" and names the first blocker. graph_published and first_scan do
   not block events (a deployment without the graph schema would block
   forever).
   DECISION P1B-2: a region that is receiving events counts as done for the
   four stages (the events prove the path, basis "delivery") unless AWS
   positively reports a fault there now (action_required). A read that could
   not be made (denied, throttled, not read) is never "done" on its own.
   DECISION P1B-3: a refused read is insufficient_permissions with the action
   update_discovery_stack (template 2026-12-17 names every read); older
   stacks keep working, SecurityAudit grants most reads.
   DECISION P1B-4: reads are cached per connector for five minutes; ?refresh=
   re-reads at most once a minute per connector; a completed scan refreshes
   in the background. The cache is per process: no table (no migration 455).
   DECISION P1B-5: GuardDuty has its own object (spec §7 states) and never
   blocks the setup: zero findings is no_findings_yet, a healthy state.
   DECISION P1B-6: the trails a connector's own stack created (CreateTrail=
   true, its TrailArn output) are recorded on the connector (attrs
   event_stream_trails) with their bucket, so a purge can name the retained,
   chargeable bucket. A trail AuthSec did not create is never recorded. */

// Monitoring stages (between stack_launched and events_received).
const (
	SetupStageTrailLogging     = "trail_logging"
	SetupStageRuleReady        = "rule_ready"
	SetupStageDestinationReady = "destination_ready"
	SetupStageDeliveryHealthy  = "delivery_healthy"
)

// SetupBlocked is events_received's state while a prerequisite is not done.
const SetupBlocked = "blocked"

// SetupStagesAll is every stage GET .../event-stream reports, in order.
var SetupStagesAll = []string{SetupStageRoleVerified, SetupStageFirstScan, SetupStageGraphPublished,
	SetupStageStackLaunched, SetupStageTrailLogging, SetupStageRuleReady, SetupStageDestinationReady,
	SetupStageDeliveryHealthy, SetupStageEventsReceived}

// eventsPrerequisites are the stages events_received waits on (DECISION P1B-1).
var eventsPrerequisites = []string{SetupStageRoleVerified, SetupStageStackLaunched, SetupStageTrailLogging,
	SetupStageRuleReady, SetupStageDestinationReady, SetupStageDeliveryHealthy}

// Reason codes (wt/CONTRACT-aws-readiness.md §3).
const (
	RRStreamNotEnabled          = "stream_not_enabled"
	RRStackMissing              = "stack_missing"
	RRStackFailed               = "stack_failed"
	RRStackInProgress           = "stack_in_progress"
	RRCloudTrailMissing         = "cloudtrail_missing"
	RRTrailNotCoveringRegion    = "trail_not_covering_region"
	RRCloudTrailStopped         = "cloudtrail_stopped"
	RRManagementEventsExcluded  = "management_events_excluded"
	RRRuleMissing               = "rule_missing"
	RRRuleDisabled              = "rule_disabled"
	RRRuleReadEventsOff         = "rule_read_events_off"
	RRWrongTarget               = "wrong_target"
	RRDestinationUnavailable    = "destination_unavailable"
	RRDeliveryFailing           = "delivery_failing"
	RRInsufficientPermissions   = "insufficient_permissions"
	RRReadFailed                = "read_failed"
	RRNotRead                   = "not_read"
	RRAwaitingFirstEvent        = "awaiting_first_event"
	RREventsSilent              = "events_silent"
	RRBlockedByPrerequisite     = "blocked_by_prerequisite"
	RRRoleNotVerified           = "role_not_verified"
	RRScanFailed                = "scan_failed"
	RRScanRunning               = "scan_running"
	RRScanPending               = "scan_pending"
	RRGraphPublishing           = "graph_publishing"
	RRGraphUnavailable          = "graph_unavailable"
	RRDetectorMissing           = "detector_missing"
	RRDetectorSuspended         = "detector_suspended"
	RRForwardingMissing         = "forwarding_missing"
	RRDeliveryUnavailable       = "delivery_state_unavailable"
	RRWarnMultipleTrails        = "multiple_trails"
	RRWarnSourcesExcluded       = "management_sources_excluded"
	RRWarnGlobalEventsExcluded  = "global_service_events_excluded"
	RRWarnOrganizationUnchecked = "organization_unverified"
)

// Actions.
const (
	RACreateEventSecret       = "create_event_secret"
	RALaunchEventStack        = "launch_event_stack"
	RAUpdateEventStack        = "update_event_stack"
	RAConfigureCloudTrail     = "configure_cloudtrail"
	RAStartLogging            = "start_logging"
	RAIncludeManagementEvents = "include_management_events"
	RAEnableRule              = "enable_rule"
	RACheckEventSecret        = "check_event_secret"
	RAUpdateDiscoveryStack    = "update_discovery_stack"
	RARetry                   = "retry"
	RAWaitForEvents           = "wait_for_events"
	RACheckDelivery           = "check_delivery"
	RACheckDiscoveryRole      = "check_discovery_role"
	RARunScan                 = "run_scan"
	RAEnableGuardDuty         = "enable_guardduty"
	RAForwardGuardDuty        = "forward_guardduty"
)

// Component statuses.
const (
	CompReady          = "ready"
	CompActionRequired = "action_required"
	CompUnable         = "unable_to_verify"
	CompPending        = "pending"
	CompNotSelected    = "not_selected"
)

// GuardDuty states (spec §7).
const (
	GDNotSelected          = "not_selected"
	GDNotEnabledInAWS      = "not_enabled_in_aws"
	GDForwardingMissing    = "enabled_forwarding_missing"
	GDForwardingConfigured = "forwarding_configured"
	GDNoFindingsYet        = "no_findings_yet"
	GDFindingsReceived     = "findings_received"
	GDDeliveryFailing      = "delivery_failing"
	GDUnableToVerify       = "unable_to_verify"
)

// Rule states EventBridge reports.
const (
	ruleStateAllManagement = "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"
	ruleStateEnabled       = "ENABLED"
	ruleStateDisabled      = "DISABLED"
)

/* ------------------------------- snapshot -------------------------------- */

// RegionMonitoringRead is one region's EventBridge and GuardDuty facts.
type RegionMonitoringRead struct {
	Rule             awsdiscovery.RuleFact     `json:"rule"`
	RuleMetrics      *awsdiscovery.MetricsFact `json:"rule_metrics"`
	GuardDutyRule    awsdiscovery.RuleFact     `json:"guardduty_rule"`
	GuardDutyMetrics *awsdiscovery.MetricsFact `json:"guardduty_metrics"`
	Detector         awsdiscovery.DetectorFact `json:"detector"`
}

// MonitoringSnapshot is one read of a connector's monitoring prerequisites.
type MonitoringSnapshot struct {
	ReadAt time.Time
	// Fault: the whole read could not start (no session for the role).
	Fault   *awsdiscovery.ReadFault
	Trails  map[string]awsdiscovery.TrailsFact
	Regions map[string]RegionMonitoringRead
	// Stacks are the stack reads the read was made with (the rule names
	// come from their outputs); connect steps reuse them without AWS.
	Stacks map[string]stackRead
}

// MonitoringReadInput is what a read needs.
type MonitoringReadInput struct {
	Account string
	Regions []string
	Stacks  map[string]stackRead
	Refresh bool
}

// MonitoringProbe reads a connector's monitoring prerequisites.
type MonitoringProbe interface {
	// Read returns the snapshot (cached unless Refresh, rate limited) and,
	// when a refresh was asked for and refused, why.
	Read(ctx context.Context, ws, connectorID uuid.UUID, in MonitoringReadInput) (*MonitoringSnapshot, string)
	// Cached returns the last snapshot without reading AWS.
	Cached(ws, connectorID uuid.UUID) *MonitoringSnapshot
}

var monitoringProbeDeps struct {
	sync.RWMutex
	probe MonitoringProbe
}

// SetMonitoringProbe installs the probe (nil: none) and returns the undo.
func SetMonitoringProbe(p MonitoringProbe) (restore func()) {
	monitoringProbeDeps.Lock()
	prev := monitoringProbeDeps.probe
	monitoringProbeDeps.probe = p
	monitoringProbeDeps.Unlock()
	return func() { SetMonitoringProbe(prev) }
}

func monitoringProbe() MonitoringProbe {
	monitoringProbeDeps.RLock()
	defer monitoringProbeDeps.RUnlock()
	return monitoringProbeDeps.probe
}

// InstallMonitoringProbe wires production: the discovery role through the
// onboarding service (ExternalIds in Vault). cmd/main.go calls it once.
func InstallMonitoringProbe(db *gorm.DB) {
	addr, tok := os.Getenv("VAULT_ADDR"), os.Getenv("VAULT_TOKEN")
	if addr == "" || tok == "" {
		log.Printf("[event-stream] VAULT_ADDR/VAULT_TOKEN not set: monitoring readiness is not read from AWS")
		return
	}
	vc, err := vault.NewClient(addr, tok)
	if err != nil {
		log.Printf("[event-stream] vault client: %v; monitoring readiness is not read from AWS", err)
		return
	}
	if monitoringProbe() == nil {
		onb := NewAWSOnboardingService(db, vc)
		SetMonitoringProbe(NewLiveMonitoringProbe(db, func(ctx context.Context, ws, id uuid.UUID) (awsdiscovery.MonitoringAPI, error) {
			cfg, _, err := onb.ConfigForConnector(ctx, ws, id, "")
			if err != nil {
				return nil, err
			}
			return awsdiscovery.NewLiveMonitoringAPI(cfg), nil
		}))
	}
}

// Cache timings (DECISION P1B-4).
const (
	monitoringTTL        = 5 * time.Minute
	monitoringRefreshMin = time.Minute
	monitoringFaultTTL   = time.Minute
	monitoringBudget     = 12 * time.Second
)

type monitoringEntry struct {
	snap *MonitoringSnapshot
	busy chan struct{}
}

// LiveMonitoringProbe reads through an API per connector, caches and
// records the trails the connector's own stacks created.
type LiveMonitoringProbe struct {
	db    *gorm.DB
	api   func(ctx context.Context, ws, id uuid.UUID) (awsdiscovery.MonitoringAPI, error)
	now   func() time.Time
	mu    sync.Mutex
	cache map[string]*monitoringEntry
}

// NewLiveMonitoringProbe builds a probe over api (tests pass a fake).
func NewLiveMonitoringProbe(db *gorm.DB, api func(ctx context.Context, ws, id uuid.UUID) (awsdiscovery.MonitoringAPI, error)) *LiveMonitoringProbe {
	return &LiveMonitoringProbe{db: db, api: api, now: time.Now, cache: map[string]*monitoringEntry{}}
}

// Cached implements MonitoringProbe.
func (p *LiveMonitoringProbe) Cached(ws, connectorID uuid.UUID) *MonitoringSnapshot {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e, ok := p.cache[ws.String()+"/"+connectorID.String()]; ok {
		return e.snap
	}
	return nil
}

// Read implements MonitoringProbe.
func (p *LiveMonitoringProbe) Read(ctx context.Context, ws, connectorID uuid.UUID, in MonitoringReadInput) (*MonitoringSnapshot, string) {
	key := ws.String() + "/" + connectorID.String()
	for {
		p.mu.Lock()
		e := p.cache[key]
		if e == nil {
			e = &monitoringEntry{}
			p.cache[key] = e
		}
		if e.busy != nil { // a read is running: wait for it
			busy := e.busy
			p.mu.Unlock()
			select {
			case <-busy:
				continue
			case <-ctx.Done():
				return p.Cached(ws, connectorID), ""
			}
		}
		refused := ""
		if e.snap != nil {
			age := p.now().Sub(e.snap.ReadAt)
			ttl := monitoringTTL
			if e.snap.Fault != nil {
				ttl = monitoringFaultTTL
			}
			switch {
			case in.Refresh && age < monitoringRefreshMin:
				refused = fmt.Sprintf("AWS was read %d seconds ago; a refresh is allowed once a minute", int(age.Seconds()))
				snap := e.snap
				p.mu.Unlock()
				return snap, refused
			case !in.Refresh && age < ttl:
				snap := e.snap
				p.mu.Unlock()
				return snap, ""
			}
		}
		busy := make(chan struct{})
		e.busy = busy
		p.mu.Unlock()

		snap := p.read(ctx, ws, connectorID, in)
		p.mu.Lock()
		if snap != nil {
			e.snap = snap
		}
		e.busy = nil
		close(busy)
		out := e.snap
		p.mu.Unlock()
		recordTrailReading(ctx, p.db, ws, connectorID, in, snap)
		if snap != nil && snap.Fault == nil && p.db != nil {
			if err := recordEventStreamTrails(ctx, p.db, ws, connectorID, in.Stacks, snap, p.now()); err != nil {
				log.Printf("[event-stream] record trails connector=%s: %v", connectorID, err)
			}
			// P3 (DECISION U-1): the customer's own trails and detectors, for the purge.
			if err := recordReusedMonitoring(ctx, p.db, ws, connectorID, in.Stacks, snap, p.now()); err != nil {
				log.Printf("[event-stream] record reused monitoring connector=%s: %v", connectorID, err)
			}
		}
		return out, ""
	}
}

// read makes one read; nil when the request was cut short (nothing cached).
func (p *LiveMonitoringProbe) read(ctx context.Context, ws, connectorID uuid.UUID, in MonitoringReadInput) *MonitoringSnapshot {
	rctx, cancel := context.WithTimeout(ctx, monitoringBudget)
	defer cancel()
	api, err := p.api(rctx, ws, connectorID)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		f := &awsdiscovery.ReadFault{Call: "sts:AssumeRole", Code: faultSession, Message: truncate(err.Error(), 300)}
		return &MonitoringSnapshot{ReadAt: p.now().UTC(), Fault: f}
	}
	snap := ReadMonitoring(rctx, api, connectorID, in)
	if ctx.Err() != nil {
		return nil
	}
	snap.ReadAt, snap.Stacks = p.now().UTC(), in.Stacks
	return snap
}

// ReadMonitoring reads every region's facts through api (pure over the API;
// tests drive it with a fake).
func ReadMonitoring(ctx context.Context, api awsdiscovery.MonitoringAPI, connectorID uuid.UUID, in MonitoringReadInput) *MonitoringSnapshot {
	snap := &MonitoringSnapshot{Regions: map[string]RegionMonitoringRead{}}
	regions := append([]string(nil), in.Regions...)
	sort.Strings(regions)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		snap.Trails = awsdiscovery.ReadTrails(ctx, api, in.Account, regions)
	}()
	var mu sync.Mutex
	sem := make(chan struct{}, 4)
	for _, region := range regions {
		wg.Add(1)
		go func(region string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ruleName, gdName := eventStreamRuleNames(connectorID, in.Stacks[region])
			var r RegionMonitoringRead
			r.Rule = awsdiscovery.ReadRule(ctx, api, region, ruleName)
			r.RuleMetrics = awsdiscovery.ReadRuleMetrics(ctx, api, region, r.Rule)
			r.GuardDutyRule = awsdiscovery.ReadRule(ctx, api, region, gdName)
			r.GuardDutyMetrics = awsdiscovery.ReadRuleMetrics(ctx, api, region, r.GuardDutyRule)
			r.Detector = awsdiscovery.ReadDetector(ctx, api, region)
			mu.Lock()
			snap.Regions[region] = r
			mu.Unlock()
		}(region)
	}
	wg.Wait()
	return snap
}

// eventStreamRuleNames are the connector's rule names in a region: the
// stack's outputs when read, else the names the templates give them.
func eventStreamRuleNames(connectorID uuid.UUID, st stackRead) (rule, guardDuty string) {
	rule, guardDuty = "AuthSecAgentRuntime-"+connectorID.String(), "AuthSecGuardDuty-"+connectorID.String()
	if st.Err == nil && st.Status.Outputs != nil {
		if n := awsdiscovery.ARNResourceName(st.Status.Outputs["RuleArn"], "rule/"); n != "" {
			rule = n
		}
		if n := awsdiscovery.ARNResourceName(st.Status.Outputs["GuardDutyRuleArn"], "rule/"); n != "" {
			guardDuty = n
		}
	}
	return rule, guardDuty
}

/* ------------------------- trails AuthSec created ------------------------ */

// createdTrails are the trails the read stacks say they created
// (CreateTrail=true and a TrailArn output), with their bucket when the
// trail read names it.
func createdTrails(stacks map[string]stackRead, snap *MonitoringSnapshot, now time.Time) []models.AWSEventStreamTrail {
	bucketOf := map[string]string{}
	if snap != nil {
		for _, f := range snap.Trails {
			for _, t := range f.Trails {
				if t.S3Bucket != "" {
					bucketOf[t.ARN] = t.S3Bucket
				}
			}
		}
	}
	var out []models.AWSEventStreamTrail
	seen := map[string]bool{}
	add := func(region string, st *awsdiscovery.StackStatus) {
		if st == nil || st.State == awsdiscovery.StackNotFound || !strings.EqualFold(st.Parameters["CreateTrail"], "true") {
			return
		}
		arn := st.Outputs["TrailArn"]
		if arn == "" || seen[arn] {
			return
		}
		seen[arn] = true
		out = append(out, models.AWSEventStreamTrail{TrailARN: arn, Bucket: bucketOf[arn], StackName: st.StackName,
			StackID: st.StackID, Region: region, RecordedAt: now.UTC()})
	}
	regions := make([]string, 0, len(stacks))
	for r := range stacks {
		regions = append(regions, r)
	}
	sort.Strings(regions)
	for _, r := range regions {
		sr := stacks[r]
		if sr.Err != nil {
			continue
		}
		st := sr.Status
		add(r, &st)
		add(r, st.Launcher)
	}
	return out
}

// mergeTrails adds found to have (by trail ARN; a newly learned bucket
// fills an old entry). Entries are never dropped: the bucket outlives the
// stack. changed reports whether anything was added or filled.
func mergeTrails(have, found []models.AWSEventStreamTrail) ([]models.AWSEventStreamTrail, bool) {
	out := append([]models.AWSEventStreamTrail(nil), have...)
	changed := false
	idx := map[string]int{}
	for i, t := range out {
		idx[t.TrailARN] = i
	}
	for _, f := range found {
		i, ok := idx[f.TrailARN]
		if !ok {
			idx[f.TrailARN] = len(out)
			out = append(out, f)
			changed = true
			continue
		}
		if out[i].Bucket == "" && f.Bucket != "" {
			out[i].Bucket = f.Bucket
			changed = true
		}
	}
	return out, changed
}

// recordEventStreamTrails writes the trails the connector's stacks created
// into its attrs (DECISION P1B-6), only when something is new.
func recordEventStreamTrails(ctx context.Context, db *gorm.DB, ws, connectorID uuid.UUID, stacks map[string]stackRead,
	snap *MonitoringSnapshot, now time.Time) error {
	found := createdTrails(stacks, snap, now)
	if len(found) == 0 {
		return nil
	}
	return tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
		var c models.CloudConnector
		if err := tx.Select("id", "workspace_id", "attrs").
			Where("workspace_id = ? AND id = ? AND provider = ?", ws, connectorID, models.CloudProviderAWS).
			Take(&c).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil
			}
			return err
		}
		merged, changed := mergeTrails(c.AWSAttrs().EventStreamTrails, found)
		if !changed {
			return nil
		}
		raw, err := json.Marshal(merged)
		if err != nil {
			return err
		}
		// One key only: every other attrs key is left exactly as it is.
		return tx.Exec(`UPDATE cloud_connector
		                   SET attrs = jsonb_set(COALESCE(attrs, '{}'::jsonb), '{event_stream_trails}', ?::jsonb, true)
		                 WHERE workspace_id = ? AND id = ? AND provider = ?`,
			string(raw), ws, connectorID, models.CloudProviderAWS).Error
	})
}

/* ------------------------------- decisions ------------------------------- */

// check is one prerequisite's verdict in one region.
type check struct {
	Status     string
	ReasonCode string
	Action     string
	Message    string
	Basis      string
}

func (c check) setupState() string {
	switch c.Status {
	case CompReady:
		return SetupDone
	case CompActionRequired:
		return SetupFailed
	case CompUnable:
		return SetupUnknown
	}
	return SetupPending
}

// faultSession is the code of a read that never started: the discovery role did
// not open.
const faultSession = "session"

func faultCheck(f *awsdiscovery.ReadFault, what, basis string) check {
	if f != nil && f.Denied {
		return check{Status: CompUnable, ReasonCode: RRInsufficientPermissions, Action: RAUpdateDiscoveryStack, Basis: basis,
			Message: "the discovery role may not call " + f.Call + " (" + what + "); update the discovery stack to template " +
				awsdiscovery.MonitoringReadsTemplateVersion}
	}
	msg := what + " could not be read"
	if f != nil && f.Code == faultSession {
		// Nothing was read at all: the role itself did not open.
		msg += ": AuthSec could not open its discovery role"
		if f.Message != "" {
			msg += ": " + f.Message
		}
	} else if f != nil {
		msg += ": " + f.Error()
	}
	return check{Status: CompUnable, ReasonCode: RRReadFailed, Action: RARetry, Basis: basis, Message: msg}
}

const (
	basisTrails   = "cloudtrail:DescribeTrails"
	basisRule     = "events:DescribeRule"
	basisDest     = "events:DescribeApiDestination"
	basisMetrics  = "cloudwatch:GetMetricData"
	basisDelivery = "delivery"
	basisNone     = "none"
)

// TrailView is one trail as the readiness shows it.
type TrailView struct {
	Name             string   `json:"name"`
	ARN              string   `json:"arn"`
	HomeRegion       string   `json:"home_region"`
	MultiRegion      bool     `json:"multi_region"`
	Organization     bool     `json:"organization"`
	Logging          *bool    `json:"logging"`
	ManagementRead   *bool    `json:"management_read"`
	ManagementWrite  *bool    `json:"management_write"`
	ExcludedSources  []string `json:"excluded_sources"`
	CreatedByAuthSec bool     `json:"created_by_authsec"`
}

// decideTrail is spec §6's table for one region. account is the connector's
// account; created the trail ARNs the connector's stacks made.
func decideTrail(region, account string, f awsdiscovery.TrailsFact, created map[string]bool) (check, []string, []TrailView) {
	views := []TrailView{}
	warnings := []string{}
	if f.Fault != nil {
		return faultCheck(f.Fault, "the trails", basisTrails), warnings, views
	}
	var covering []awsdiscovery.TrailFact
	orgUnverified := false
	for _, t := range f.Trails {
		v := TrailView{Name: t.Name, ARN: t.ARN, HomeRegion: t.HomeRegion, MultiRegion: t.MultiRegion, Organization: t.Organization,
			Logging: t.Logging, ExcludedSources: []string{}, CreatedByAuthSec: created[t.ARN]}
		if t.Selectors != nil {
			r, w := t.Selectors.ManagementRead, t.Selectors.ManagementWrite
			v.ManagementRead, v.ManagementWrite = &r, &w
			v.ExcludedSources = append(v.ExcludedSources, t.Selectors.ExcludedSources...)
		}
		views = append(views, v)
		if !t.Covers(region) {
			continue
		}
		// An organization trail of another account covers this one only when
		// it is the organization's management account's.
		if t.Organization && account != "" && t.Account != "" && t.Account != account {
			switch {
			case f.OrgFault != nil:
				orgUnverified = true
			case f.OrgManagementAccount != "" && f.OrgManagementAccount != t.Account:
				continue
			}
		}
		covering = append(covering, t)
	}
	if len(f.Trails) == 0 {
		return check{Status: CompActionRequired, ReasonCode: RRCloudTrailMissing, Action: RAConfigureCloudTrail, Basis: basisTrails,
			Message: "no CloudTrail trail exists for this account in " + region + "; EventBridge receives CloudTrail events only from a logging trail"}, warnings, views
	}
	if len(covering) == 0 {
		return check{Status: CompActionRequired, ReasonCode: RRTrailNotCoveringRegion, Action: RAConfigureCloudTrail, Basis: basisTrails,
			Message: "no trail covers " + region + " (the account's trails are single-region trails of other regions)"}, warnings, views
	}
	var logging []awsdiscovery.TrailFact
	statusUnknown := []*awsdiscovery.ReadFault{}
	for _, t := range covering {
		switch {
		case t.Logging == nil:
			statusUnknown = append(statusUnknown, t.StatusFault)
		case *t.Logging:
			logging = append(logging, t)
		}
	}
	if len(logging) == 0 {
		if len(statusUnknown) > 0 {
			return faultCheck(statusUnknown[0], "the trail status", basisTrails), warnings, views
		}
		return check{Status: CompActionRequired, ReasonCode: RRCloudTrailStopped, Action: RAStartLogging, Basis: basisTrails,
			Message: "the trail covering " + region + " (" + covering[0].Name + ") is not logging"}, warnings, views
	}
	var compatible []awsdiscovery.TrailFact
	selUnknown := []*awsdiscovery.ReadFault{}
	for _, t := range logging {
		switch {
		case t.Selectors == nil:
			selUnknown = append(selUnknown, t.SelectorsFault)
		case t.Selectors.ManagementRead && t.Selectors.ManagementWrite:
			compatible = append(compatible, t)
		}
	}
	if len(compatible) == 0 {
		if len(selUnknown) > 0 {
			return faultCheck(selUnknown[0], "the trail's event selectors", basisTrails), warnings, views
		}
		return check{Status: CompActionRequired, ReasonCode: RRManagementEventsExcluded, Action: RAIncludeManagementEvents, Basis: basisTrails,
			Message: "the logging trail covering " + region + " (" + logging[0].Name + ") does not log management events, read and write"}, warnings, views
	}
	if len(compatible) > 1 {
		warnings = append(warnings, RRWarnMultipleTrails)
	}
	allExclude, allNoGlobal := true, true
	for _, t := range compatible {
		if len(t.Selectors.ExcludedSources) == 0 && len(t.Selectors.OnlySources) == 0 {
			allExclude = false
		}
		if t.GlobalEvents || !t.MultiRegion && !strings.EqualFold(t.HomeRegion, globalEventsRegion) {
			allNoGlobal = false
		}
	}
	if allExclude {
		warnings = append(warnings, RRWarnSourcesExcluded)
	}
	if region == globalEventsRegion && allNoGlobal {
		warnings = append(warnings, RRWarnGlobalEventsExcluded)
	}
	if orgUnverified {
		warnings = append(warnings, RRWarnOrganizationUnchecked)
	}
	return check{Status: CompReady, Basis: basisTrails, Message: compatible[0].Name + " logs management events in " + region}, warnings, views
}

// RuleView is a rule as the readiness shows it.
type RuleView struct {
	Name     string `json:"name"`
	Found    bool   `json:"found"`
	State    string `json:"state"`
	TargetOK bool   `json:"target_ok"`
}

// DestinationView is an API destination as the readiness shows it.
type DestinationView struct {
	State           string `json:"state"`
	ConnectionState string `json:"connection_state"`
}

// endpointMatches: the destination calls AuthSec's ingest (the configured
// URL when there is one, else any URL ending in the ingest path).
func endpointMatches(got, want string) bool {
	norm := func(s string) string { return strings.TrimRight(strings.ToLower(strings.TrimSpace(s)), "/") }
	if want != "" {
		return norm(got) == norm(want)
	}
	return strings.HasSuffix(norm(got), "/authsec/ingest/aws/events")
}

// decideRule judges the connector's rule in a region.
func decideRule(st *stackRead, r awsdiscovery.RuleFact, endpoint string) check {
	if r.Fault != nil {
		return faultCheck(r.Fault, "the event stream's rule", basisRule)
	}
	stackFound := st != nil && st.Err == nil && st.Status.State == awsdiscovery.StackFound
	if !r.Found {
		switch {
		case stackFound:
			return check{Status: CompActionRequired, ReasonCode: RRRuleMissing, Action: RAUpdateEventStack, Basis: basisRule,
				Message: "the event stream stack exists but its rule " + r.Name + " does not"}
		case st != nil && st.Err == nil && st.Status.State == awsdiscovery.StackFailed:
			return check{Status: CompActionRequired, ReasonCode: RRStackFailed, Action: RAUpdateEventStack, Basis: basisRule,
				Message: "the event stream stack failed (" + st.Status.StackStatus + ")"}
		case st != nil && st.Err == nil && st.Status.State == awsdiscovery.StackInProgress:
			return check{Status: CompPending, ReasonCode: RRStackInProgress, Basis: basisRule, Message: "the event stream stack is being created or updated"}
		}
		return check{Status: CompPending, ReasonCode: RRStackMissing, Action: RALaunchEventStack, Basis: basisRule,
			Message: "no event stream rule of this connector (" + r.Name + ")"}
	}
	switch r.State {
	case ruleStateDisabled:
		return check{Status: CompActionRequired, ReasonCode: RRRuleDisabled, Action: RAEnableRule, Basis: basisRule,
			Message: "the rule " + r.Name + " is disabled"}
	case ruleStateEnabled:
		return check{Status: CompActionRequired, ReasonCode: RRRuleReadEventsOff, Action: RAUpdateEventStack, Basis: basisRule,
			Message: "the rule " + r.Name + " is ENABLED, not ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS: read-only calls are never forwarded"}
	}
	if r.TargetsFault != nil {
		return faultCheck(r.TargetsFault, "the rule's targets", basisRule)
	}
	if r.Destination == nil {
		return check{Status: CompActionRequired, ReasonCode: RRWrongTarget, Action: RAUpdateEventStack, Basis: basisRule,
			Message: "the rule " + r.Name + " has no API destination target"}
	}
	if r.Destination.Fault != nil {
		return faultCheck(r.Destination.Fault, "the rule's API destination", basisRule)
	}
	if !endpointMatches(r.Destination.Endpoint, endpoint) {
		return check{Status: CompActionRequired, ReasonCode: RRWrongTarget, Action: RAUpdateEventStack, Basis: basisRule,
			Message: "the rule's API destination does not call AuthSec's ingest endpoint"}
	}
	return check{Status: CompReady, Basis: basisRule}
}

// decideDestination judges the rule's API destination and connection.
func decideDestination(rule check, r awsdiscovery.RuleFact) check {
	if rule.Status != CompReady || r.Destination == nil {
		return check{Status: CompPending, ReasonCode: RRBlockedByPrerequisite, Basis: basisDest, Message: "the rule is not ready"}
	}
	d := r.Destination
	if !strings.EqualFold(d.State, "ACTIVE") {
		return check{Status: CompActionRequired, ReasonCode: RRDestinationUnavailable, Action: RAUpdateEventStack, Basis: basisDest,
			Message: "the API destination " + d.Name + " is " + strings.ToLower(nonEmpty(d.State, "in an unknown state"))}
	}
	if d.ConnectionFault != nil {
		return faultCheck(d.ConnectionFault, "the destination's connection", basisDest)
	}
	if !strings.EqualFold(d.ConnectionState, "AUTHORIZED") {
		return check{Status: CompActionRequired, ReasonCode: RRDestinationUnavailable, Action: RAUpdateEventStack, Basis: basisDest,
			Message: "the destination's connection is " + strings.ToLower(nonEmpty(d.ConnectionState, "in an unknown state"))}
	}
	return check{Status: CompReady, Basis: basisDest}
}

// decideDelivery judges the rule's counters: failures and dead letters mean
// events AuthSec did not get (usually a wrong or rotated secret).
func decideDelivery(r awsdiscovery.RuleFact, m *awsdiscovery.MetricsFact) check {
	if !r.Found {
		return check{Status: CompPending, ReasonCode: RRBlockedByPrerequisite, Basis: basisMetrics, Message: "no rule to measure"}
	}
	if m == nil {
		return check{Status: CompUnable, ReasonCode: RRReadFailed, Action: RARetry, Basis: basisMetrics, Message: "the rule's counters were not read"}
	}
	if m.Fault != nil {
		return faultCheck(m.Fault, "the rule's delivery counters", basisMetrics)
	}
	dlq := 0.0
	if m.DLQVisible != nil {
		dlq = *m.DLQVisible
	}
	if m.Failed > 0 || m.SentToDLQ > 0 || dlq > 0 {
		return check{Status: CompActionRequired, ReasonCode: RRDeliveryFailing, Action: RACheckEventSecret, Basis: basisMetrics,
			Message: fmt.Sprintf("in the last %d hours EventBridge failed %.0f deliveries and sent %.0f to the dead-letter queue (%.0f waiting there); "+
				"AuthSec refuses events signed with a wrong or rotated secret", m.WindowHours, m.Failed, m.SentToDLQ, dlq)}
	}
	return check{Status: CompReady, Basis: basisMetrics}
}

func nonEmpty(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

/* ------------------------------- GuardDuty -------------------------------- */

// GuardDutyRegion is GuardDuty in one region.
type GuardDutyRegion struct {
	Region     string  `json:"region"`
	State      string  `json:"state"`
	ReasonCode *string `json:"reason_code"`
	Action     *string `json:"action"`
	Detector   struct {
		Present              bool                           `json:"present"`
		ID                   *string                        `json:"id"`
		Status               *string                        `json:"status"`
		Features             []awsdiscovery.DetectorFeature `json:"features"`
		OrgManaged           bool                           `json:"org_managed"`
		AdministratorAccount *string                        `json:"administrator_account"`
	} `json:"detector"`
	Forwarding struct {
		Configured bool    `json:"configured"`
		Rule       *string `json:"rule"`
		RuleState  *string `json:"rule_state"`
		TargetOK   bool    `json:"target_ok"`
	} `json:"forwarding"`
	LastFindingAt        *time.Time `json:"last_finding_at"`
	FailedInvocations24h *float64   `json:"failed_invocations_24h"`
	// LastFindingTest: the region's newest stored finding is a GuardDuty
	// sample (labelled TEST; P3 health §H.6). Absent when none is stored.
	LastFindingTest *bool `json:"last_finding_test,omitempty"`
}

// GuardDutyReadiness is the GuardDuty object (spec §7).
type GuardDutyReadiness struct {
	State      string            `json:"state"`
	ReasonCode *string           `json:"reason_code"`
	Action     *string           `json:"action"`
	Regions    []GuardDutyRegion `json:"regions"`
}

var gdRank = map[string]int{GDDeliveryFailing: 7, GDNotEnabledInAWS: 6, GDForwardingMissing: 5, GDUnableToVerify: 4,
	GDForwardingConfigured: 3, GDFindingsReceived: 2, GDNoFindingsYet: 1, GDNotSelected: 0}

// decideGuardDuty is spec §7's table for one region. finding is the
// region's GuardDuty heartbeat (nil: none ever).
func decideGuardDuty(region string, r *RegionMonitoringRead, finding *StreamRegionState, endpoint string) GuardDutyRegion {
	out := GuardDutyRegion{Region: region}
	out.Detector.Features = []awsdiscovery.DetectorFeature{}
	set := func(state, reason, action string) {
		out.State, out.ReasonCode, out.Action = state, setupStr(reason), setupStr(action)
	}
	if finding != nil {
		out.LastFindingAt = finding.LastReceivedAt
	}
	if r == nil {
		set(GDUnableToVerify, RRNotRead, "")
		return out
	}
	d := r.Detector
	out.Detector.Present = d.Present
	out.Detector.ID, out.Detector.Status = setupStr(d.ID), setupStr(d.Status)
	if d.Features != nil {
		out.Detector.Features = d.Features
	}
	out.Detector.OrgManaged = d.AdminAccount != ""
	out.Detector.AdministratorAccount = setupStr(d.AdminAccount)
	g := r.GuardDutyRule
	if g.Found {
		out.Forwarding.Configured, out.Forwarding.Rule, out.Forwarding.RuleState = true, setupStr(g.Name), setupStr(g.State)
		out.Forwarding.TargetOK = g.Destination != nil && g.Destination.Fault == nil && endpointMatches(g.Destination.Endpoint, endpoint)
	}
	if m := r.GuardDutyMetrics; m != nil && m.Fault == nil {
		v := m.Failed + m.SentToDLQ
		out.FailedInvocations24h = &v
	}
	detectorOK := d.Fault == nil && d.Present && strings.EqualFold(d.Status, "ENABLED")
	detectorReason := RRDetectorMissing
	if d.Present && !strings.EqualFold(d.Status, "ENABLED") {
		detectorReason = RRDetectorSuspended
	}
	switch {
	case g.Fault != nil && d.Fault != nil:
		c := faultCheck(d.Fault, "GuardDuty", "")
		set(GDUnableToVerify, c.ReasonCode, c.Action)
	case !g.Found && g.Fault == nil:
		switch {
		case detectorOK:
			set(GDForwardingMissing, RRForwardingMissing, RAForwardGuardDuty)
		case d.Fault != nil:
			c := faultCheck(d.Fault, "GuardDuty", "")
			set(GDNotSelected, c.ReasonCode, c.Action)
		default:
			set(GDNotSelected, detectorReason, RAEnableGuardDuty)
		}
	case g.Fault != nil:
		c := faultCheck(g.Fault, "the GuardDuty forwarding rule", "")
		set(GDUnableToVerify, c.ReasonCode, c.Action)
	case g.State == ruleStateDisabled:
		set(GDForwardingMissing, RRRuleDisabled, RAEnableRule)
	case !out.Forwarding.TargetOK && (g.Destination == nil || g.Destination.Fault == nil):
		set(GDForwardingMissing, RRWrongTarget, RAUpdateEventStack)
	case d.Fault != nil:
		c := faultCheck(d.Fault, "GuardDuty", "")
		set(GDUnableToVerify, c.ReasonCode, c.Action)
	case !detectorOK:
		set(GDNotEnabledInAWS, detectorReason, RAEnableGuardDuty)
	case out.FailedInvocations24h != nil && *out.FailedInvocations24h > 0:
		set(GDDeliveryFailing, RRDeliveryFailing, RACheckEventSecret)
	case finding != nil && finding.LastReceivedAt != nil:
		set(GDFindingsReceived, "", "")
	case r.GuardDutyMetrics == nil || r.GuardDutyMetrics.Fault != nil:
		set(GDForwardingConfigured, "", "")
	default:
		set(GDNoFindingsYet, "", "")
	}
	return out
}

// rollupGuardDuty is the regions' worst state (not_selected only when every
// region is).
func rollupGuardDuty(regions []GuardDutyRegion) GuardDutyReadiness {
	out := GuardDutyReadiness{State: GDNotSelected, Regions: regions}
	best := -1
	for _, r := range regions {
		if r.State == GDNotSelected {
			continue
		}
		if gdRank[r.State] > best {
			best = gdRank[r.State]
			out.State, out.ReasonCode, out.Action = r.State, r.ReasonCode, r.Action
		}
	}
	if best < 0 && len(regions) == 0 {
		out.State = GDUnableToVerify
		out.ReasonCode = setupStr(RRNotRead)
	}
	return out
}

func gdComponentStatus(state string) string {
	switch state {
	case GDNotSelected:
		return CompNotSelected
	case GDFindingsReceived, GDNoFindingsYet, GDForwardingConfigured:
		return CompReady
	case GDUnableToVerify:
		return CompUnable
	}
	return CompActionRequired
}

/* ------------------------------- readiness -------------------------------- */

// ComponentRegion is one region of a component.
type ComponentRegion struct {
	Region      string                    `json:"region"`
	Status      string                    `json:"status"`
	ReasonCode  *string                   `json:"reason_code"`
	Action      *string                   `json:"action"`
	Message     *string                   `json:"message"`
	Basis       string                    `json:"basis"`
	Trails      []TrailView               `json:"trails,omitempty"`
	Warnings    []string                  `json:"warnings,omitempty"`
	Rule        *RuleView                 `json:"rule,omitempty"`
	Destination *DestinationView          `json:"destination,omitempty"`
	Metrics     *awsdiscovery.MetricsFact `json:"metrics,omitempty"`
}

// ComponentReadiness is one component (cloudtrail, eventbridge, guardduty).
type ComponentReadiness struct {
	Status     string            `json:"status"`
	ReasonCode *string           `json:"reason_code"`
	Action     *string           `json:"action"`
	Warnings   []string          `json:"warnings"`
	Regions    []ComponentRegion `json:"regions"`
}

// ReadinessNext is the first thing to do, by component.
type ReadinessNext struct {
	Component  string   `json:"component"`
	Stage      string   `json:"stage"`
	ReasonCode *string  `json:"reason_code"`
	Action     *string  `json:"action"`
	Regions    []string `json:"regions"`
}

// MonitoringReadiness is GET .../event-stream's readiness block.
type MonitoringReadiness struct {
	ReadAt         *time.Time `json:"read_at"`
	Basis          string     `json:"basis"` // aws | none
	Stale          bool       `json:"stale"`
	RefreshRefused *string    `json:"refresh_refused"`
	Components     struct {
		CloudTrail  ComponentReadiness `json:"cloudtrail"`
		EventBridge ComponentReadiness `json:"eventbridge"`
		GuardDuty   ComponentReadiness `json:"guardduty"`
	} `json:"components"`
	GuardDuty GuardDutyReadiness `json:"guardduty"`
	Next      *ReadinessNext     `json:"next"`
}

// regionChecks are one region's four stage checks.
type regionChecks struct {
	trail, rule, dest, delivery check
}

// monitoringAssessment is readiness plus the per-region checks the stages use.
type monitoringAssessment struct {
	readiness MonitoringReadiness
	checks    map[string]regionChecks
}

var compRank = map[string]int{CompActionRequired: 4, CompUnable: 3, CompPending: 2, CompReady: 1, CompNotSelected: 0}

// assessMonitoring decides every component and stage check from the
// snapshot (nil: not read), the stack reads and the delivery state (pure).
func assessMonitoring(view AgentEventStreamView, delivery StreamDelivery, stacks map[string]stackRead,
	snap *MonitoringSnapshot, created []models.AWSEventStreamTrail, endpoint string, now time.Time) monitoringAssessment {
	var a monitoringAssessment
	a.checks = map[string]regionChecks{}
	r := &a.readiness
	r.Basis = basisNone
	if snap != nil {
		r.Basis = "aws"
		at := snap.ReadAt.UTC()
		r.ReadAt = &at
		r.Stale = now.Sub(snap.ReadAt) > monitoringTTL
	}
	createdARN := map[string]bool{}
	for _, t := range created {
		createdARN[t.TrailARN] = true
	}
	for _, t := range createdTrails(stacks, snap, now) {
		createdARN[t.TrailARN] = true
	}
	stateOf := map[string]StreamRegionState{}
	for _, s := range delivery.Regions {
		stateOf[s.Region] = s
	}
	gdOf := map[string]*StreamRegionState{}
	for i := range delivery.GuardDuty {
		gdOf[delivery.GuardDuty[i].Region] = &delivery.GuardDuty[i]
	}
	regions := append([]string(nil), delivery.ExpectedRegions...)
	sort.Strings(regions)

	trailComp := ComponentReadiness{Warnings: []string{}, Regions: []ComponentRegion{}}
	ebComp := ComponentReadiness{Warnings: []string{}, Regions: []ComponentRegion{}}
	var gdRegions []GuardDutyRegion
	warnSeen := map[string]bool{}
	account := view.AccountID

	for _, region := range regions {
		var rc regionChecks
		var trailViews []TrailView
		var warnings []string
		var st *stackRead
		if s, ok := stacks[region]; ok {
			st = &s
		}
		var rm *RegionMonitoringRead
		switch {
		case snap == nil:
			nr := check{Status: CompUnable, ReasonCode: RRNotRead, Basis: basisNone,
				Message: "AuthSec has not read this account's monitoring setup (no access to the discovery role from this deployment, or not read yet)"}
			rc = regionChecks{trail: nr, rule: nr, dest: nr, delivery: nr}
		case snap.Fault != nil:
			f := faultCheck(snap.Fault, "a session with the discovery role", basisNone)
			rc = regionChecks{trail: f, rule: f, dest: f, delivery: f}
		default:
			tf, ok := snap.Trails[region]
			if ok {
				rc.trail, warnings, trailViews = decideTrail(region, account, tf, createdARN)
			} else {
				rc.trail = check{Status: CompUnable, ReasonCode: RRReadFailed, Action: RARetry, Basis: basisTrails, Message: "the trails were not read in time"}
			}
			if m, ok := snap.Regions[region]; ok {
				rm = &m
				rc.rule = decideRule(st, m.Rule, endpoint)
				rc.dest = decideDestination(rc.rule, m.Rule)
				rc.delivery = decideDelivery(m.Rule, m.RuleMetrics)
			} else {
				nr := check{Status: CompUnable, ReasonCode: RRReadFailed, Action: RARetry, Basis: basisRule, Message: "the region was not read in time"}
				rc.rule, rc.dest, rc.delivery = nr, nr, nr
			}
		}
		// The event stream is not on: nothing can be delivered whatever AWS has.
		if view.State != AgentEventStreamActive {
			off := check{Status: CompPending, ReasonCode: RRStreamNotEnabled, Action: RACreateEventSecret, Basis: basisNone,
				Message: "the event stream is not enabled"}
			rc.rule, rc.dest, rc.delivery = off, off, off
		}
		// DECISION P1B-2: a receiving region proves the path unless AWS
		// reports a fault there now.
		if s, ok := stateOf[region]; ok && s.State == StreamRegionReceiving && view.State == AgentEventStreamActive {
			for _, c := range []*check{&rc.trail, &rc.rule, &rc.dest, &rc.delivery} {
				if c.Status == CompUnable || c.Status == CompPending {
					*c = check{Status: CompReady, Basis: basisDelivery, Message: "events from " + region + " are arriving"}
				}
			}
		}
		a.checks[region] = rc

		tr := ComponentRegion{Region: region, Status: rc.trail.Status, ReasonCode: setupStr(rc.trail.ReasonCode),
			Action: setupStr(rc.trail.Action), Message: setupStr(rc.trail.Message), Basis: rc.trail.Basis, Trails: trailViews, Warnings: warnings}
		trailComp.Regions = append(trailComp.Regions, tr)
		for _, w := range warnings {
			if !warnSeen[w] {
				warnSeen[w] = true
				trailComp.Warnings = append(trailComp.Warnings, w)
			}
		}
		worst := rc.rule
		for _, c := range []check{rc.dest, rc.delivery} {
			if compRank[c.Status] > compRank[worst.Status] && !(c.ReasonCode == RRBlockedByPrerequisite) {
				worst = c
			}
		}
		eb := ComponentRegion{Region: region, Status: worst.Status, ReasonCode: setupStr(worst.ReasonCode), Action: setupStr(worst.Action),
			Message: setupStr(worst.Message), Basis: worst.Basis}
		if rm != nil {
			eb.Rule = &RuleView{Name: rm.Rule.Name, Found: rm.Rule.Found, State: rm.Rule.State, TargetOK: rc.rule.Status == CompReady}
			if d := rm.Rule.Destination; d != nil && d.Fault == nil {
				eb.Destination = &DestinationView{State: d.State, ConnectionState: d.ConnectionState}
			}
			if m := rm.RuleMetrics; m != nil && m.Fault == nil {
				eb.Metrics = m
			}
		}
		ebComp.Regions = append(ebComp.Regions, eb)

		if snap != nil && snap.Fault == nil {
			gdRegions = append(gdRegions, decideGuardDuty(region, rm, gdOf[region], endpoint))
		} else {
			g := decideGuardDuty(region, nil, gdOf[region], endpoint)
			if snap != nil && snap.Fault != nil {
				c := faultCheck(snap.Fault, "a session with the discovery role", "")
				g.ReasonCode, g.Action = setupStr(c.ReasonCode), setupStr(c.Action)
			}
			gdRegions = append(gdRegions, g)
		}
	}
	rollup := func(c *ComponentReadiness) {
		c.Status = CompPending
		best := -1
		for _, reg := range c.Regions {
			if compRank[reg.Status] > best {
				best = compRank[reg.Status]
				c.Status, c.ReasonCode, c.Action = reg.Status, reg.ReasonCode, reg.Action
			}
		}
		if best < 0 {
			c.Status, c.ReasonCode = CompUnable, setupStr(RRDeliveryUnavailable)
		}
	}
	rollup(&trailComp)
	rollup(&ebComp)
	r.Components.CloudTrail, r.Components.EventBridge = trailComp, ebComp
	if gdRegions == nil {
		gdRegions = []GuardDutyRegion{}
	}
	r.GuardDuty = rollupGuardDuty(gdRegions)
	gdComp := ComponentReadiness{Status: gdComponentStatus(r.GuardDuty.State), ReasonCode: r.GuardDuty.ReasonCode,
		Action: r.GuardDuty.Action, Warnings: []string{}, Regions: []ComponentRegion{}}
	for _, g := range gdRegions {
		gdComp.Regions = append(gdComp.Regions, ComponentRegion{Region: g.Region, Status: gdComponentStatus(g.State),
			ReasonCode: g.ReasonCode, Action: g.Action, Basis: "guardduty:GetDetector"})
	}
	r.Components.GuardDuty = gdComp
	return a
}

// withMonitoringStages inserts the four monitoring stages before
// events_received, re-decides events_received (DECISION P1B-1), gives every
// stage its reason code and action, and sets next and blocker.
func withMonitoringStages(setup EventStreamSetup, view AgentEventStreamView, delivery StreamDelivery, a monitoringAssessment) EventStreamSetup {
	stages := make([]EventStreamSetupStage, 0, len(SetupStagesAll))
	var events *EventStreamSetupStage
	for _, st := range setup.Stages {
		st := st
		switch st.Stage {
		case SetupStageEventsReceived:
			events = &st
			continue
		}
		annotateBaseStage(&st, view)
		stages = append(stages, st)
		if st.Stage == SetupStageStackLaunched {
			for _, m := range []struct {
				stage, basis string
				pick         func(regionChecks) check
			}{
				{SetupStageTrailLogging, basisTrails, func(c regionChecks) check { return c.trail }},
				{SetupStageRuleReady, basisRule, func(c regionChecks) check { return c.rule }},
				{SetupStageDestinationReady, basisDest, func(c regionChecks) check { return c.dest }},
				{SetupStageDeliveryHealthy, basisMetrics, func(c regionChecks) check { return c.delivery }},
			} {
				stages = append(stages, monitoringStage(m.stage, m.basis, delivery, a, m.pick))
			}
		}
	}
	if events != nil {
		decideEventsStage(events, stages, delivery, a)
		stages = append(stages, *events)
	}
	setup.Stages = stages
	setup.Next, setup.Blocker = "", nil
	for _, st := range stages {
		if st.State == SetupDone {
			continue
		}
		setup.Next = st.Stage
		b := &SetupBlocker{Stage: st.Stage, State: st.State, ReasonCode: st.ReasonCode, Action: st.Action, Regions: []string{}, Message: st.Reason}
		for _, r := range st.Regions {
			if r.Expected && r.State != SetupDone {
				b.Regions = append(b.Regions, r.Region)
			}
		}
		if st.State == SetupBlocked {
			// The blocker is the prerequisite, which is earlier and so is Next
			// already; this only happens when it is not (it cannot).
			b.ReasonCode = setupStr(RRBlockedByPrerequisite)
		}
		setup.Blocker = b
		break
	}
	return setup
}

// annotateBaseStage gives the existing stages their reason code and action.
func annotateBaseStage(st *EventStreamSetupStage, view AgentEventStreamView) {
	set := func(reason, action string) { st.ReasonCode, st.Action = setupStr(reason), setupStr(action) }
	switch st.Stage {
	case SetupStageRoleVerified:
		switch st.State {
		case SetupFailed:
			set(RRRoleNotVerified, RACheckDiscoveryRole)
		case SetupPending:
			set(RRRoleNotVerified, "")
		}
	case SetupStageFirstScan:
		switch st.State {
		case SetupFailed:
			set(RRScanFailed, RARunScan)
		case SetupInProgress:
			set(RRScanRunning, "")
		case SetupPending:
			set(RRScanPending, RARunScan)
		}
	case SetupStageGraphPublished:
		switch st.State {
		case SetupUnknown:
			set(RRGraphUnavailable, "")
		case SetupInProgress, SetupPending:
			set(RRGraphPublishing, "")
		}
	case SetupStageStackLaunched:
		switch {
		case view.State != AgentEventStreamActive:
			set(RRStreamNotEnabled, RACreateEventSecret)
		case st.State == SetupFailed:
			set(RRStackFailed, RAUpdateEventStack)
		case st.State == SetupInProgress:
			set(RRStackInProgress, "")
		case st.State == SetupPending || st.State == SetupPartial:
			set(RRStackMissing, RALaunchEventStack)
		case st.State == SetupUnknown && st.Reason != nil && strings.Contains(*st.Reason, "may not call"):
			set(RRInsufficientPermissions, RAUpdateDiscoveryStack)
		case st.State == SetupUnknown:
			set(RRStackMissing, RALaunchEventStack)
		}
		for i := range st.Regions {
			r := &st.Regions[i]
			switch r.State {
			case SetupPending:
				r.ReasonCode, r.Action = setupStr(RRStackMissing), setupStr(RALaunchEventStack)
			case SetupFailed:
				r.ReasonCode, r.Action = setupStr(RRStackFailed), setupStr(RAUpdateEventStack)
			}
		}
	}
}

// monitoringStage builds one region-scoped stage from the checks.
func monitoringStage(name, basis string, delivery StreamDelivery, a monitoringAssessment, pick func(regionChecks) check) EventStreamSetupStage {
	st := EventStreamSetupStage{Stage: name, Scope: "region", Basis: basis, Regions: []EventStreamSetupRegion{}}
	expected := map[string]bool{}
	for _, r := range delivery.ExpectedRegions {
		expected[r] = true
	}
	regions := append([]string(nil), delivery.ExpectedRegions...)
	sort.Strings(regions)
	var worst *check
	var worstRegions []string
	done, total := 0, 0
	allDelivery := true
	for _, region := range regions {
		c, ok := a.checks[region]
		if !ok {
			continue
		}
		ch := pick(c)
		total++
		if ch.Status == CompReady {
			done++
		}
		if ch.Basis != basisDelivery {
			allDelivery = false
		}
		st.Regions = append(st.Regions, EventStreamSetupRegion{Region: region, Expected: expected[region], State: ch.setupState(),
			ReasonCode: setupStr(ch.ReasonCode), Action: setupStr(ch.Action)})
		if ch.Status == CompReady {
			continue
		}
		switch {
		case worst == nil || compRank[ch.Status] > compRank[worst.Status]:
			cc := ch
			worst, worstRegions = &cc, []string{region}
		case ch.Status == worst.Status && ch.ReasonCode == worst.ReasonCode:
			worstRegions = append(worstRegions, region)
		}
	}
	switch {
	case total == 0:
		st.State = SetupUnknown
		st.ReasonCode = setupStr(RRDeliveryUnavailable)
		st.Reason = setupStr(nonEmpty(delivery.Reason, "no region is expected yet"))
		return st
	case done == total:
		st.State = SetupDone
		if allDelivery {
			st.Basis = basisDelivery
		}
		return st
	}
	st.State = worst.setupState()
	if worst.Status == CompPending && done > 0 {
		st.State = SetupPartial
	}
	st.ReasonCode, st.Action = setupStr(worst.ReasonCode), setupStr(worst.Action)
	msg := worst.Message
	if len(worstRegions) > 1 || !strings.Contains(msg, worstRegions[0]) {
		msg += " (" + strings.Join(worstRegions, ", ") + ")"
	}
	st.Reason = setupStr(msg)
	if worst.Basis != "" {
		st.Basis = worst.Basis
	}
	return st
}

// decideEventsStage applies DECISION P1B-1 to events_received.
func decideEventsStage(ev *EventStreamSetupStage, stages []EventStreamSetupStage, delivery StreamDelivery, a monitoringAssessment) {
	var blocker *EventStreamSetupStage
	for _, want := range eventsPrerequisites {
		for i := range stages {
			if stages[i].Stage == want && stages[i].State != SetupDone && blocker == nil {
				blocker = &stages[i]
			}
		}
	}
	// Per region: a region not receiving whose own prerequisites are not
	// all ready is blocked.
	for i := range ev.Regions {
		r := &ev.Regions[i]
		if r.State == SetupDone {
			continue
		}
		c, ok := a.checks[r.Region]
		if !ok {
			continue
		}
		for _, ch := range []check{c.trail, c.rule, c.dest, c.delivery} {
			if ch.Status != CompReady {
				r.State, r.ReasonCode, r.Action = SetupBlocked, setupStr(RRBlockedByPrerequisite), setupStr(ch.Action)
				break
			}
		}
		if r.State == SetupPending {
			r.ReasonCode, r.Action = setupStr(RRAwaitingFirstEvent), setupStr(RAWaitForEvents)
		}
		if r.State == SetupSilent {
			r.ReasonCode, r.Action = setupStr(RREventsSilent), setupStr(RACheckDelivery)
		}
	}
	if ev.State == SetupDone {
		return
	}
	if blocker != nil {
		ev.State = SetupBlocked
		ev.ReasonCode, ev.Action = setupStr(RRBlockedByPrerequisite), blocker.Action
		msg := "live events cannot arrive until " + strings.ReplaceAll(blocker.Stage, "_", " ") + " is done"
		if blocker.Reason != nil {
			msg += ": " + *blocker.Reason
		}
		ev.Reason = setupStr(msg)
		return
	}
	switch ev.State {
	case SetupSilent:
		ev.ReasonCode, ev.Action = setupStr(RREventsSilent), setupStr(RACheckDelivery)
	case SetupUnknown:
		ev.ReasonCode = setupStr(RRDeliveryUnavailable)
	default:
		ev.ReasonCode, ev.Action = setupStr(RRAwaitingFirstEvent), setupStr(RAWaitForEvents)
		if ev.Reason == nil {
			ev.Reason = setupStr("every prerequisite is verified; no event has arrived yet (one arrives after the next API call in the account)")
		}
	}
}

// stageComponent maps a setup stage to its readiness component.
func stageComponent(stage string) string {
	switch stage {
	case SetupStageTrailLogging:
		return "cloudtrail"
	case SetupStageStackLaunched, SetupStageRuleReady, SetupStageDestinationReady, SetupStageDeliveryHealthy, SetupStageEventsReceived:
		return "eventbridge"
	case SetupStageRoleVerified:
		return "aws_access"
	}
	return "discovery"
}

/* --------------------------------- entry ---------------------------------- */

// SetupAndReadiness is Setup plus the monitoring readiness: it reads AWS
// through the monitoring probe (cached; refresh re-reads at most once a
// minute) and decides the monitoring stages.
func (s *AgentRuntimeIngestService) SetupAndReadiness(ctx context.Context, ws, connectorID uuid.UUID, view AgentEventStreamView,
	delivery StreamDelivery, refresh bool) (EventStreamSetup, MonitoringReadiness, map[string]stackRead, error) {
	base, stacks, err := s.setupBase(ctx, ws, connectorID, view, delivery)
	if err != nil {
		return EventStreamSetup{}, MonitoringReadiness{}, nil, err
	}
	var snap *MonitoringSnapshot
	refused := ""
	if p := monitoringProbe(); p != nil && delivery.Available {
		snap, refused = p.Read(ctx, ws, connectorID, MonitoringReadInput{Account: view.AccountID,
			Regions: delivery.ExpectedRegions, Stacks: stacks, Refresh: refresh})
	}
	created := s.recordedTrails(ctx, ws, connectorID)
	a := assessMonitoring(view, delivery, stacks, snap, created, AgentEventIngestURL(), s.now())
	a.readiness.RefreshRefused = setupStr(refused)
	s.annotateGuardDutyTests(ctx, ws, connectorID, &a.readiness)
	setup := withMonitoringStages(base, view, delivery, a)
	a.readiness.Next = readinessNext(setup)
	return setup, a.readiness, stacks, nil
}

// readinessNext is the setup blocker as a component.
func readinessNext(setup EventStreamSetup) *ReadinessNext {
	if setup.Blocker == nil {
		return nil
	}
	b := setup.Blocker
	return &ReadinessNext{Component: stageComponent(b.Stage), Stage: b.Stage, ReasonCode: b.ReasonCode, Action: b.Action, Regions: b.Regions}
}

// recordedTrails are the connector's recorded event stream trails (none on
// a read error).
func (s *AgentRuntimeIngestService) recordedTrails(ctx context.Context, ws, connectorID uuid.UUID) []models.AWSEventStreamTrail {
	var c models.CloudConnector
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		return tx.Select("id", "workspace_id", "attrs").
			Where("workspace_id = ? AND id = ? AND provider = ?", ws, connectorID, models.CloudProviderAWS).Take(&c).Error
	})
	if err != nil {
		return nil
	}
	return c.AWSAttrs().EventStreamTrails
}

// ConnectReadiness is connect_steps.event_stream.readiness: the cached read
// only (never AWS).
type ConnectReadiness struct {
	State   string        `json:"state"` // ready | action_required | unable_to_verify | pending | not_read
	ReadAt  *time.Time    `json:"read_at"`
	Blocker *SetupBlocker `json:"blocker"`
}

// cachedConnectReadiness decides the readiness from the cached snapshot.
func cachedConnectReadiness(ctx context.Context, s *AgentRuntimeIngestService, ws, connectorID uuid.UUID, view AgentEventStreamView,
	delivery StreamDelivery) *ConnectReadiness {
	p := monitoringProbe()
	if p == nil || !delivery.Available {
		return &ConnectReadiness{State: RRNotRead}
	}
	snap := p.Cached(ws, connectorID)
	if snap == nil {
		return &ConnectReadiness{State: RRNotRead}
	}
	// Only the delivery path is judged here: the account stages are taken
	// as done (the connect flow shows them itself).
	base := buildEventStreamSetup(setupConnRow{Status: models.CloudConnectorActive, VerifiedAt: &snap.ReadAt}, setupScanRow{FirstPublishedAt: &snap.ReadAt},
		setupGraphRow{PublishedAt: &snap.ReadAt}, true, view, delivery)
	base = withStackReads(base, view, delivery, snap.Stacks)
	a := assessMonitoring(view, delivery, snap.Stacks, snap, s.recordedTrails(ctx, ws, connectorID), AgentEventIngestURL(), s.now())
	setup := withMonitoringStages(base, view, delivery, a)
	at := snap.ReadAt
	out := &ConnectReadiness{ReadAt: &at, Blocker: setup.Blocker}
	switch {
	case setup.Blocker == nil:
		out.State = CompReady
	case setup.Blocker.State == SetupFailed:
		out.State = CompActionRequired
	case setup.Blocker.State == SetupUnknown:
		out.State = CompUnable
	default:
		out.State = CompPending
	}
	return out
}

/* --------------------------------- scans ---------------------------------- */

// RefreshMonitoringReadinessAfterScan re-reads a connector's monitoring
// prerequisites after a scan (DECISION P1B-4), in the background, bounded.
// Nothing happens without a probe, for a non-AWS connector or without
// delivery state.
func RefreshMonitoringReadinessAfterScan(db *gorm.DB, ws, connectorID uuid.UUID) {
	p := monitoringProbe()
	if p == nil || db == nil {
		return
	}
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[event-stream] readiness refresh connector=%s panicked: %v", connectorID, r)
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		s := NewAgentRuntimeIngestService(db)
		if ok, _ := s.Available(); !ok {
			return
		}
		view, err := s.Get(ctx, ws, connectorID)
		if err != nil {
			return // not an AWS connector of ws, or gone
		}
		delivery, err := s.Delivery(ctx, ws, connectorID)
		if err != nil || !delivery.Available {
			return
		}
		stacks := readEventStreamStacks(ctx, ws, connectorID, view, delivery)
		p.Read(ctx, ws, connectorID, MonitoringReadInput{Account: view.AccountID, Regions: delivery.ExpectedRegions,
			Stacks: stacks, Refresh: true})
	}()
}
