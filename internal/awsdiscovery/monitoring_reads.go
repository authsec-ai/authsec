package awsdiscovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
)

/* monitoring_reads.go: can live delivery work? (AWS unified onboarding P1,
   wt/SPEC-aws-unified-onboarding.md §3.5, §6, §7; DESIGN §7.)

   The reads behind the event stream's readiness, all with the connector's
   discovery role, all reads (statement MonitoringReadiness, template
   2026-12-17; SecurityAudit grants most of them, so an older stack usually
   has them):

     trails      cloudtrail:DescribeTrails (with shadow trails) per region,
                 then GetTrailStatus and GetEventSelectors once per trail, in
                 the trail's home region; organizations:DescribeOrganization
                 when an organization trail belongs to another account.
     rules       events:DescribeRule, ListTargetsByRule, DescribeApiDestination,
                 DescribeConnection for the connector's own rules.
     metrics     cloudwatch:GetMetricData: the rule's Invocations,
                 FailedInvocations and InvocationsSentToDlq over 24 hours, and
                 its dead-letter queue's visible messages.
     GuardDuty   guardduty:ListDetectors, GetDetector, GetAdministratorAccount.

   The facts are returned as they are; deciding what they mean is the
   services layer's (agent_event_stream_readiness.go). A refused read is a
   ReadFault with Denied set, never an absent resource. The SDK modules of
   EventBridge, GuardDuty, CloudWatch and Organizations are not dependencies
   of this build, so those calls are signed by hand with SigV4, like
   DescribeStacks (cfn_stacks.go); CloudTrail uses the SDK. */

// ReadFault is why a read failed. Denied: AWS refused it (AccessDenied);
// the discovery stack lacks the permission.
type ReadFault struct {
	Call    string `json:"call"`
	Code    string `json:"code"`
	Denied  bool   `json:"denied"`
	Message string `json:"message"`
}

// Error makes a ReadFault an error.
func (f *ReadFault) Error() string {
	if f == nil {
		return ""
	}
	if f.Message != "" {
		return f.Call + ": " + f.Code + ": " + f.Message
	}
	return f.Call + ": " + f.Code
}

// faultOf turns an error into a ReadFault (nil for nil).
func faultOf(call string, err error) *ReadFault {
	if err == nil {
		return nil
	}
	var rf *ReadFault
	if errors.As(err, &rf) {
		return rf
	}
	_, code := FailedCall(err)
	if code == "" {
		code = "error"
	}
	msg := err.Error()
	if len(msg) > 300 {
		msg = msg[:300]
	}
	return &ReadFault{Call: call, Code: code, Denied: isAccessDeniedCode(code), Message: msg}
}

/* --------------------------------- facts --------------------------------- */

// SelectorFacts is what a trail's event selectors log: management events, and
// which data events (Data; data_selectors.go).
type SelectorFacts struct {
	ManagementRead  bool `json:"management_read"`
	ManagementWrite bool `json:"management_write"`
	// ExcludedSources are management event sources the selectors leave out
	// (kms.amazonaws.com, rdsdata.amazonaws.com ...); OnlySources, when set,
	// are the only sources logged.
	ExcludedSources []string `json:"excluded_sources"`
	OnlySources     []string `json:"only_sources,omitempty"`
	// Data are the data events the selectors record; empty: none.
	Data []DataSelection `json:"data,omitempty"`
}

// TrailFact is one trail that applies to a region (its own, a multi-region
// trail of another home region, or an organization trail).
type TrailFact struct {
	ARN          string `json:"arn"`
	Name         string `json:"name"`
	HomeRegion   string `json:"home_region"`
	Account      string `json:"account"`
	MultiRegion  bool   `json:"multi_region"`
	Organization bool   `json:"organization"`
	GlobalEvents bool   `json:"global_service_events"`
	S3Bucket     string `json:"-"`
	// Logging is nil when GetTrailStatus failed (StatusFault says why).
	Logging     *bool      `json:"logging"`
	StatusFault *ReadFault `json:"status_fault,omitempty"`
	// Selectors is nil when GetEventSelectors failed.
	Selectors      *SelectorFacts `json:"selectors"`
	SelectorsFault *ReadFault     `json:"selectors_fault,omitempty"`
}

// Covers reports whether the trail records events of region.
func (t TrailFact) Covers(region string) bool {
	return t.MultiRegion || strings.EqualFold(t.HomeRegion, region)
}

// TrailsFact is one region's trails.
type TrailsFact struct {
	Region string      `json:"region"`
	Fault  *ReadFault  `json:"fault,omitempty"`
	Trails []TrailFact `json:"trails"`
	// OrgManagementAccount is the organization's management account, read
	// only when an organization trail belongs to another account; OrgFault
	// when that read failed.
	OrgManagementAccount string     `json:"org_management_account,omitempty"`
	OrgFault             *ReadFault `json:"org_fault,omitempty"`
}

// RuleTarget is one target of a rule.
type RuleTarget struct {
	ID     string `json:"id"`
	ARN    string `json:"arn"`
	DLQArn string `json:"dlq_arn,omitempty"`
}

// DestinationFact is an API destination and its connection.
type DestinationFact struct {
	Name            string     `json:"name"`
	State           string     `json:"state"`
	Endpoint        string     `json:"endpoint"`
	ConnectionName  string     `json:"connection_name"`
	ConnectionState string     `json:"connection_state"`
	Fault           *ReadFault `json:"fault,omitempty"`
	ConnectionFault *ReadFault `json:"connection_fault,omitempty"`
}

// RuleFact is one EventBridge rule of the connector.
type RuleFact struct {
	Name         string           `json:"name"`
	Fault        *ReadFault       `json:"fault,omitempty"`
	Found        bool             `json:"found"`
	State        string           `json:"state"`
	Targets      []RuleTarget     `json:"targets"`
	TargetsFault *ReadFault       `json:"targets_fault,omitempty"`
	Destination  *DestinationFact `json:"destination,omitempty"`
}

// MetricsFact is a rule's delivery counters over WindowHours.
type MetricsFact struct {
	Fault       *ReadFault `json:"fault,omitempty"`
	WindowHours int        `json:"window_hours"`
	Invocations float64    `json:"invocations"`
	Failed      float64    `json:"failed_invocations"`
	SentToDLQ   float64    `json:"sent_to_dlq"`
	// DLQVisible is the dead-letter queue's most visible messages over the
	// last hours (nil: no queue named, or no datapoint).
	DLQVisible *float64 `json:"dlq_visible"`
}

// DetectorFeature is one GuardDuty feature (protection plan) and its status.
type DetectorFeature struct {
	Name   string `json:"name"`
	Status string `json:"status"`
}

// DetectorFact is GuardDuty in one region.
type DetectorFact struct {
	Fault    *ReadFault        `json:"fault,omitempty"`
	Present  bool              `json:"present"`
	ID       string            `json:"id,omitempty"`
	Status   string            `json:"status,omitempty"` // ENABLED | DISABLED (suspended)
	Features []DetectorFeature `json:"features"`
	// AdminAccount is the delegated administrator managing this account's
	// GuardDuty ("" when none).
	AdminAccount string     `json:"administrator_account,omitempty"`
	AdminStatus  string     `json:"administrator_relationship,omitempty"`
	AdminFault   *ReadFault `json:"administrator_fault,omitempty"`
}

/* ---------------------------------- API ---------------------------------- */

// ErrRuleNotFound is DescribeRule's ResourceNotFoundException.
var ErrRuleNotFound = errors.New("rule not found")

// MonitoringAPI is every read of this file, one method per AWS call (tests
// fake it).
type MonitoringAPI interface {
	DescribeTrails(ctx context.Context, region string) ([]TrailFact, error)
	GetTrailStatus(ctx context.Context, region, trailARN string) (bool, error)
	GetEventSelectors(ctx context.Context, region, trailARN string) (SelectorFacts, error)
	DescribeOrganization(ctx context.Context) (string, error)
	DescribeRule(ctx context.Context, region, name string) (string, error)
	ListTargetsByRule(ctx context.Context, region, name string) ([]RuleTarget, error)
	DescribeAPIDestination(ctx context.Context, region, name string) (DestinationFact, error)
	DescribeConnection(ctx context.Context, region, name string) (string, error)
	RuleMetrics(ctx context.Context, region, rule, dlqName string, window time.Duration) (MetricsFact, error)
	ListDetectors(ctx context.Context, region string) ([]string, error)
	GetDetector(ctx context.Context, region, id string) (string, []DetectorFeature, error)
	GetAdministratorAccount(ctx context.Context, region, id string) (string, string, error)
}

/* ------------------------------ orchestration ----------------------------- */

// ReadTrails reads the trails of every region: DescribeTrails per region,
// then each distinct trail's status and selectors once (in its home
// region), and the organization once when an organization trail belongs to
// another account than account.
func ReadTrails(ctx context.Context, api MonitoringAPI, account string, regions []string) map[string]TrailsFact {
	out := make(map[string]TrailsFact, len(regions))
	type trailExtra struct {
		logging   *bool
		statusF   *ReadFault
		selectors *SelectorFacts
		selF      *ReadFault
	}
	var mu sync.Mutex
	parallel(regions, 4, func(region string) {
		f := TrailsFact{Region: region, Trails: []TrailFact{}}
		trails, err := api.DescribeTrails(ctx, region)
		if err != nil {
			f.Fault = faultOf("cloudtrail:DescribeTrails", err)
		} else {
			f.Trails = trails
		}
		mu.Lock()
		out[region] = f
		mu.Unlock()
	})
	// Each trail once.
	byARN := map[string]TrailFact{}
	for _, f := range out {
		for _, t := range f.Trails {
			if t.ARN != "" {
				byARN[t.ARN] = t
			}
		}
	}
	arns := make([]string, 0, len(byARN))
	for a := range byARN {
		arns = append(arns, a)
	}
	sort.Strings(arns)
	extra := map[string]trailExtra{}
	parallel(arns, 4, func(arn string) {
		t := byARN[arn]
		home := t.HomeRegion
		if home == "" {
			home = regionOfARN(arn)
		}
		var x trailExtra
		if logging, err := api.GetTrailStatus(ctx, home, arn); err != nil {
			x.statusF = faultOf("cloudtrail:GetTrailStatus", err)
		} else {
			x.logging = &logging
		}
		if sel, err := api.GetEventSelectors(ctx, home, arn); err != nil {
			x.selF = faultOf("cloudtrail:GetEventSelectors", err)
		} else {
			x.selectors = &sel
		}
		mu.Lock()
		extra[arn] = x
		mu.Unlock()
	})
	needOrg := false
	for _, t := range byARN {
		if t.Organization && account != "" && t.Account != "" && t.Account != account {
			needOrg = true
		}
	}
	var orgMgmt string
	var orgF *ReadFault
	if needOrg {
		m, err := api.DescribeOrganization(ctx)
		orgMgmt, orgF = m, faultOf("organizations:DescribeOrganization", err)
	}
	for r, f := range out {
		for i := range f.Trails {
			x := extra[f.Trails[i].ARN]
			f.Trails[i].Logging, f.Trails[i].StatusFault = x.logging, x.statusF
			f.Trails[i].Selectors, f.Trails[i].SelectorsFault = x.selectors, x.selF
		}
		if needOrg {
			f.OrgManagementAccount, f.OrgFault = orgMgmt, orgF
		}
		out[r] = f
	}
	return out
}

// ReadRule reads one rule of the connector: its state, targets, and the
// first API destination target with its connection. A missing rule is
// Found=false without a fault.
func ReadRule(ctx context.Context, api MonitoringAPI, region, name string) RuleFact {
	f := RuleFact{Name: name, Targets: []RuleTarget{}}
	state, err := api.DescribeRule(ctx, region, name)
	switch {
	case errors.Is(err, ErrRuleNotFound):
		return f
	case err != nil:
		f.Fault = faultOf("events:DescribeRule", err)
		return f
	}
	f.Found, f.State = true, state
	targets, err := api.ListTargetsByRule(ctx, region, name)
	if err != nil {
		f.TargetsFault = faultOf("events:ListTargetsByRule", err)
		return f
	}
	f.Targets = targets
	for _, t := range targets {
		dn := arnResourceName(t.ARN, "api-destination/")
		if dn == "" {
			continue
		}
		d, err := api.DescribeAPIDestination(ctx, region, dn)
		if err != nil {
			f.Destination = &DestinationFact{Name: dn, Fault: faultOf("events:DescribeApiDestination", err)}
			break
		}
		d.Name = dn
		if d.ConnectionName != "" {
			cs, err := api.DescribeConnection(ctx, region, d.ConnectionName)
			if err != nil {
				d.ConnectionFault = faultOf("events:DescribeConnection", err)
			} else {
				d.ConnectionState = cs
			}
		}
		f.Destination = &d
		break
	}
	return f
}

// MetricsWindow is how far back delivery counters are read.
const MetricsWindow = 24 * time.Hour

// ReadRuleMetrics reads a found rule's counters (nil when the rule was not
// found). The dead-letter queue is the rule's first target's.
func ReadRuleMetrics(ctx context.Context, api MonitoringAPI, region string, rule RuleFact) *MetricsFact {
	if !rule.Found {
		return nil
	}
	dlq := ""
	for _, t := range rule.Targets {
		if t.DLQArn != "" {
			dlq = arnLastSegment(t.DLQArn)
			break
		}
	}
	m, err := api.RuleMetrics(ctx, region, rule.Name, dlq, MetricsWindow)
	if err != nil {
		return &MetricsFact{Fault: faultOf("cloudwatch:GetMetricData", err), WindowHours: int(MetricsWindow / time.Hour)}
	}
	m.WindowHours = int(MetricsWindow / time.Hour)
	return &m
}

// ReadDetector reads GuardDuty in a region.
func ReadDetector(ctx context.Context, api MonitoringAPI, region string) DetectorFact {
	f := DetectorFact{Features: []DetectorFeature{}}
	ids, err := api.ListDetectors(ctx, region)
	if err != nil {
		f.Fault = faultOf("guardduty:ListDetectors", err)
		return f
	}
	if len(ids) == 0 {
		return f
	}
	f.Present, f.ID = true, ids[0]
	status, features, err := api.GetDetector(ctx, region, f.ID)
	if err != nil {
		f.Fault = faultOf("guardduty:GetDetector", err)
		return f
	}
	f.Status = status
	if features != nil {
		f.Features = features
	}
	admin, rel, err := api.GetAdministratorAccount(ctx, region, f.ID)
	if err != nil {
		f.AdminFault = faultOf("guardduty:GetAdministratorAccount", err)
	} else {
		f.AdminAccount, f.AdminStatus = admin, rel
	}
	return f
}

func parallel(items []string, n int, fn func(string)) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, n)
	for _, it := range items {
		wg.Add(1)
		go func(it string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			fn(it)
		}(it)
	}
	wg.Wait()
}

// regionOfARN is an ARN's region field ("" when not an ARN).
func regionOfARN(arn string) string {
	p := strings.SplitN(arn, ":", 6)
	if len(p) < 6 {
		return ""
	}
	return p[3]
}

// accountOfARN is an ARN's account field.
func accountOfARN(arn string) string {
	p := strings.SplitN(arn, ":", 6)
	if len(p) < 6 {
		return ""
	}
	return p[4]
}

// arnResourceName is the name after kind in an ARN's resource
// (api-destination/<name>/<uuid> -> <name>); "" when the ARN is not of kind.
func arnResourceName(arn, kind string) string {
	p := strings.SplitN(arn, ":", 6)
	if len(p) < 6 || !strings.HasPrefix(p[5], kind) {
		return ""
	}
	rest := p[5][len(kind):]
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		rest = rest[:i]
	}
	return rest
}

func arnLastSegment(arn string) string {
	if i := strings.LastIndexAny(arn, ":/"); i >= 0 {
		return arn[i+1:]
	}
	return arn
}

/* ------------------------------- selectors -------------------------------- */

// SelectorsFrom decides what a trail's selectors log.
// No selector at all is CloudTrail's default (management events, read and
// write).
func SelectorsFrom(basic []cttypes.EventSelector, advanced []cttypes.AdvancedEventSelector) SelectorFacts {
	out := SelectorFacts{ExcludedSources: []string{}, Data: dataSelections(basic, advanced)}
	if len(basic) == 0 && len(advanced) == 0 {
		out.ManagementRead, out.ManagementWrite = true, true
		return out
	}
	// A source is excluded only when every selector that logs management
	// events excludes it; one selector logging every source clears it.
	var excludeSets [][]string
	var only []string
	unrestricted := false
	for _, s := range basic {
		if !aws.ToBool(s.IncludeManagementEvents) {
			continue
		}
		switch s.ReadWriteType {
		case cttypes.ReadWriteTypeReadOnly:
			out.ManagementRead = true
		case cttypes.ReadWriteTypeWriteOnly:
			out.ManagementWrite = true
		default:
			out.ManagementRead, out.ManagementWrite = true, true
		}
		if len(s.ExcludeManagementEventSources) == 0 {
			unrestricted = true
		} else {
			excludeSets = append(excludeSets, s.ExcludeManagementEventSources)
		}
	}
	for _, s := range advanced {
		mgmt := false
		readOnly := ""
		var notSources, eqSources []string
		for _, f := range s.FieldSelectors {
			switch aws.ToString(f.Field) {
			case "eventCategory":
				for _, v := range f.Equals {
					if strings.EqualFold(v, "Management") {
						mgmt = true
					}
				}
			case "readOnly":
				if len(f.Equals) == 1 {
					readOnly = strings.ToLower(f.Equals[0])
				}
			case "eventSource":
				notSources = append(notSources, f.NotEquals...)
				eqSources = append(eqSources, f.Equals...)
			}
		}
		if !mgmt {
			continue
		}
		switch readOnly {
		case "true":
			out.ManagementRead = true
		case "false":
			out.ManagementWrite = true
		default:
			out.ManagementRead, out.ManagementWrite = true, true
		}
		switch {
		case len(eqSources) > 0:
			only = append(only, eqSources...)
		case len(notSources) > 0:
			excludeSets = append(excludeSets, notSources)
		default:
			unrestricted = true
		}
	}
	if len(only) > 0 && !unrestricted && len(excludeSets) == 0 {
		out.OnlySources = uniqSorted(only)
		return out
	}
	if unrestricted || len(only) > 0 || len(excludeSets) == 0 {
		return out
	}
	count := map[string]int{}
	for _, set := range excludeSets {
		for _, s := range uniqSorted(set) {
			count[s]++
		}
	}
	for s, n := range count {
		if n == len(excludeSets) {
			out.ExcludedSources = append(out.ExcludedSources, s)
		}
	}
	sort.Strings(out.ExcludedSources)
	return out
}

func uniqSorted(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

/* ---------------------------------- live ---------------------------------- */

// MonitoringEndpoint is a service's regional endpoint (tests replace it).
// service is the endpoint prefix: events, guardduty, monitoring,
// organizations.
var MonitoringEndpoint = func(service, region string) string {
	host := service + "." + region + ".amazonaws.com"
	if PartitionForRegion(region) == PartitionChina {
		host += ".cn"
	}
	return "https://" + host
}

// LiveMonitoringAPI reads with cfg (the connector's discovery role).
type LiveMonitoringAPI struct {
	cfg    aws.Config
	client aws.HTTPClient
	// trail is the CloudTrail client per region (tests: nil uses the SDK).
	trail func(region string) cloudTrailReads
}

type cloudTrailReads interface {
	DescribeTrails(ctx context.Context, in *cloudtrail.DescribeTrailsInput, optFns ...func(*cloudtrail.Options)) (*cloudtrail.DescribeTrailsOutput, error)
	GetTrailStatus(ctx context.Context, in *cloudtrail.GetTrailStatusInput, optFns ...func(*cloudtrail.Options)) (*cloudtrail.GetTrailStatusOutput, error)
	GetEventSelectors(ctx context.Context, in *cloudtrail.GetEventSelectorsInput, optFns ...func(*cloudtrail.Options)) (*cloudtrail.GetEventSelectorsOutput, error)
}

// NewLiveMonitoringAPI reads with cfg.
func NewLiveMonitoringAPI(cfg aws.Config) *LiveMonitoringAPI {
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &LiveMonitoringAPI{cfg: cfg, client: client}
}

func (a *LiveMonitoringAPI) ct(region string) cloudTrailReads {
	if a.trail != nil {
		return a.trail(region)
	}
	return cloudtrail.NewFromConfig(a.cfg, func(o *cloudtrail.Options) { o.Region = region })
}

// DescribeTrails lists the trails that apply to region (shadow trails too).
func (a *LiveMonitoringAPI) DescribeTrails(ctx context.Context, region string) ([]TrailFact, error) {
	out, err := a.ct(region).DescribeTrails(ctx, &cloudtrail.DescribeTrailsInput{IncludeShadowTrails: aws.Bool(true)})
	if err != nil {
		return nil, err
	}
	trails := make([]TrailFact, 0, len(out.TrailList))
	for _, t := range out.TrailList {
		arn := aws.ToString(t.TrailARN)
		trails = append(trails, TrailFact{ARN: arn, Name: aws.ToString(t.Name), HomeRegion: aws.ToString(t.HomeRegion),
			Account: accountOfARN(arn), MultiRegion: aws.ToBool(t.IsMultiRegionTrail), Organization: aws.ToBool(t.IsOrganizationTrail),
			GlobalEvents: aws.ToBool(t.IncludeGlobalServiceEvents), S3Bucket: aws.ToString(t.S3BucketName)})
	}
	return trails, nil
}

// GetTrailStatus reports whether the trail is logging.
func (a *LiveMonitoringAPI) GetTrailStatus(ctx context.Context, region, arn string) (bool, error) {
	out, err := a.ct(region).GetTrailStatus(ctx, &cloudtrail.GetTrailStatusInput{Name: aws.String(arn)})
	if err != nil {
		return false, err
	}
	return aws.ToBool(out.IsLogging), nil
}

// GetEventSelectors reads the trail's selectors.
func (a *LiveMonitoringAPI) GetEventSelectors(ctx context.Context, region, arn string) (SelectorFacts, error) {
	out, err := a.ct(region).GetEventSelectors(ctx, &cloudtrail.GetEventSelectorsInput{TrailName: aws.String(arn)})
	if err != nil {
		return SelectorFacts{}, err
	}
	return SelectorsFrom(out.EventSelectors, out.AdvancedEventSelectors), nil
}

// DescribeOrganization returns the organization's management account.
func (a *LiveMonitoringAPI) DescribeOrganization(ctx context.Context) (string, error) {
	region := "us-east-1"
	switch PartitionForRegion(a.cfg.Region) {
	case PartitionChina:
		region = "cn-northwest-1"
	case PartitionGovUS:
		region = "us-gov-west-1"
	}
	var out struct {
		Organization struct {
			MasterAccountID string `json:"MasterAccountId"`
		} `json:"Organization"`
	}
	if err := a.jsonCall(ctx, "organizations", region, "AWSOrganizationsV20161128.DescribeOrganization", map[string]any{}, &out); err != nil {
		return "", err
	}
	return out.Organization.MasterAccountID, nil
}

// DescribeRule returns the rule's state (ErrRuleNotFound when absent).
func (a *LiveMonitoringAPI) DescribeRule(ctx context.Context, region, name string) (string, error) {
	var out struct {
		State string `json:"State"`
	}
	if err := a.jsonCall(ctx, "events", region, "AWSEvents.DescribeRule", map[string]any{"Name": name}, &out); err != nil {
		var rf *ReadFault
		if errors.As(err, &rf) && rf.Code == "ResourceNotFoundException" {
			return "", ErrRuleNotFound
		}
		return "", err
	}
	return out.State, nil
}

// ListTargetsByRule lists the rule's targets.
func (a *LiveMonitoringAPI) ListTargetsByRule(ctx context.Context, region, name string) ([]RuleTarget, error) {
	var out struct {
		Targets []struct {
			ID               string `json:"Id"`
			Arn              string `json:"Arn"`
			DeadLetterConfig *struct {
				Arn string `json:"Arn"`
			} `json:"DeadLetterConfig"`
		} `json:"Targets"`
	}
	if err := a.jsonCall(ctx, "events", region, "AWSEvents.ListTargetsByRule", map[string]any{"Rule": name}, &out); err != nil {
		return nil, err
	}
	targets := make([]RuleTarget, 0, len(out.Targets))
	for _, t := range out.Targets {
		rt := RuleTarget{ID: t.ID, ARN: t.Arn}
		if t.DeadLetterConfig != nil {
			rt.DLQArn = t.DeadLetterConfig.Arn
		}
		targets = append(targets, rt)
	}
	return targets, nil
}

// DescribeAPIDestination reads an API destination.
func (a *LiveMonitoringAPI) DescribeAPIDestination(ctx context.Context, region, name string) (DestinationFact, error) {
	var out struct {
		State         string `json:"ApiDestinationState"`
		ConnectionArn string `json:"ConnectionArn"`
		Endpoint      string `json:"InvocationEndpoint"`
	}
	if err := a.jsonCall(ctx, "events", region, "AWSEvents.DescribeApiDestination", map[string]any{"Name": name}, &out); err != nil {
		return DestinationFact{}, err
	}
	return DestinationFact{Name: name, State: out.State, Endpoint: out.Endpoint,
		ConnectionName: arnResourceName(out.ConnectionArn, "connection/")}, nil
}

// DescribeConnection returns a connection's state.
func (a *LiveMonitoringAPI) DescribeConnection(ctx context.Context, region, name string) (string, error) {
	var out struct {
		State string `json:"ConnectionState"`
	}
	if err := a.jsonCall(ctx, "events", region, "AWSEvents.DescribeConnection", map[string]any{"Name": name}, &out); err != nil {
		return "", err
	}
	return out.State, nil
}

// ListDetectors lists GuardDuty detector ids.
func (a *LiveMonitoringAPI) ListDetectors(ctx context.Context, region string) ([]string, error) {
	var out struct {
		DetectorIDs []string `json:"detectorIds"`
	}
	if err := a.restGet(ctx, "guardduty", region, "/detector", &out); err != nil {
		return nil, err
	}
	return out.DetectorIDs, nil
}

// GetDetector returns a detector's status and features.
func (a *LiveMonitoringAPI) GetDetector(ctx context.Context, region, id string) (string, []DetectorFeature, error) {
	var out struct {
		Status   string `json:"status"`
		Features []struct {
			Name   string `json:"name"`
			Status string `json:"status"`
		} `json:"features"`
	}
	if err := a.restGet(ctx, "guardduty", region, "/detector/"+url.PathEscape(id), &out); err != nil {
		return "", nil, err
	}
	fs := make([]DetectorFeature, 0, len(out.Features))
	for _, f := range out.Features {
		fs = append(fs, DetectorFeature{Name: f.Name, Status: f.Status})
	}
	return out.Status, fs, nil
}

// GetAdministratorAccount returns the delegated administrator ("" when none).
func (a *LiveMonitoringAPI) GetAdministratorAccount(ctx context.Context, region, id string) (string, string, error) {
	var out struct {
		Administrator *struct {
			AccountID          string `json:"accountId"`
			RelationshipStatus string `json:"relationshipStatus"`
		} `json:"administrator"`
	}
	if err := a.restGet(ctx, "guardduty", region, "/detector/"+url.PathEscape(id)+"/administrator", &out); err != nil {
		return "", "", err
	}
	if out.Administrator == nil {
		return "", "", nil
	}
	return out.Administrator.AccountID, out.Administrator.RelationshipStatus, nil
}

type metricResult struct {
	ID     string    `xml:"Id"`
	Values []float64 `xml:"Values>member"`
}

type getMetricDataResponse struct {
	Results []metricResult `xml:"GetMetricDataResult>MetricDataResults>member"`
}

// RuleMetrics reads the rule's counters over window and the dead-letter
// queue's visible messages over the last 3 hours.
func (a *LiveMonitoringAPI) RuleMetrics(ctx context.Context, region, rule, dlqName string, window time.Duration) (MetricsFact, error) {
	end := time.Now().UTC().Truncate(time.Minute)
	start := end.Add(-window)
	form := url.Values{"Action": {"GetMetricData"}, "Version": {"2010-08-01"},
		"StartTime": {start.Format(time.RFC3339)}, "EndTime": {end.Format(time.RFC3339)}}
	n := 0
	add := func(id, ns, metric, dim, val, stat string, period int) {
		n++
		p := "MetricDataQueries.member." + strconv.Itoa(n) + "."
		form.Set(p+"Id", id)
		form.Set(p+"MetricStat.Metric.Namespace", ns)
		form.Set(p+"MetricStat.Metric.MetricName", metric)
		form.Set(p+"MetricStat.Metric.Dimensions.member.1.Name", dim)
		form.Set(p+"MetricStat.Metric.Dimensions.member.1.Value", val)
		form.Set(p+"MetricStat.Period", strconv.Itoa(period))
		form.Set(p+"MetricStat.Stat", stat)
		form.Set(p+"ReturnData", "true")
	}
	period := int(window / time.Second)
	add("inv", "AWS/Events", "Invocations", "RuleName", rule, "Sum", period)
	add("failed", "AWS/Events", "FailedInvocations", "RuleName", rule, "Sum", period)
	add("dlq", "AWS/Events", "InvocationsSentToDlq", "RuleName", rule, "Sum", period)
	if dlqName != "" {
		add("visible", "AWS/SQS", "ApproximateNumberOfMessagesVisible", "QueueName", dlqName, "Maximum", 3600)
	}
	raw, err := a.signed(ctx, http.MethodPost, "monitoring", region, "/", "application/x-www-form-urlencoded; charset=utf-8",
		nil, []byte(form.Encode()), "cloudwatch:GetMetricData")
	if err != nil {
		return MetricsFact{}, err
	}
	var resp getMetricDataResponse
	if err := xml.Unmarshal(raw, &resp); err != nil {
		return MetricsFact{}, &ReadFault{Call: "cloudwatch:GetMetricData", Code: "unreadable", Message: err.Error()}
	}
	var m MetricsFact
	for _, r := range resp.Results {
		sum, max := 0.0, 0.0
		for _, v := range r.Values {
			sum += v
			if v > max {
				max = v
			}
		}
		switch r.ID {
		case "inv":
			m.Invocations = sum
		case "failed":
			m.Failed = sum
		case "dlq":
			m.SentToDLQ = sum
		case "visible":
			if len(r.Values) > 0 {
				v := max
				m.DLQVisible = &v
			}
		}
	}
	return m, nil
}

func (a *LiveMonitoringAPI) jsonCall(ctx context.Context, service, region, target string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	call := strings.ToLower(service) + ":" + target[strings.LastIndexByte(target, '.')+1:]
	raw, err := a.signed(ctx, http.MethodPost, service, region, "/", "application/x-amz-json-1.1",
		map[string]string{"X-Amz-Target": target}, body, call)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return &ReadFault{Call: call, Code: "unreadable", Message: err.Error()}
	}
	return nil
}

func (a *LiveMonitoringAPI) restGet(ctx context.Context, service, region, path string, out any) error {
	call := service + ":" + path
	raw, err := a.signed(ctx, http.MethodGet, service, region, path, "", nil, nil, call)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return &ReadFault{Call: call, Code: "unreadable", Message: err.Error()}
	}
	return nil
}

// signed sends one SigV4-signed request and returns the body of a 200, or a
// ReadFault with AWS's error code.
func (a *LiveMonitoringAPI) signed(ctx context.Context, method, service, region, path, contentType string,
	headers map[string]string, body []byte, call string) ([]byte, error) {
	if err := ValidateRegion(region); err != nil {
		return nil, err
	}
	if a.cfg.Credentials == nil {
		return nil, errors.New("no AWS credentials")
	}
	creds, err := a.cfg.Credentials.Retrieve(ctx)
	if err != nil {
		return nil, err
	}
	var rd io.Reader
	if body != nil {
		rd = strings.NewReader(string(body))
	}
	req, err := http.NewRequestWithContext(ctx, method, MonitoringEndpoint(service, region)+path, rd)
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	sum := sha256.Sum256(body)
	// The endpoint prefix is the signing name for all four services
	// (CloudWatch's is "monitoring").
	if err := v4.NewSigner().SignHTTP(ctx, creds, req, hex.EncodeToString(sum[:]), service, region, time.Now().UTC()); err != nil {
		return nil, err
	}
	res, err := a.client.Do(req)
	if err != nil {
		return nil, &ReadFault{Call: call, Code: "unreachable", Message: err.Error()}
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if res.StatusCode/100 == 2 {
		return raw, nil
	}
	return nil, awsErrorFault(call, res, raw)
}

// awsErrorFault reads AWS's error code from a JSON (__type, x-amzn-ErrorType)
// or Query (XML Error>Code) error answer.
func awsErrorFault(call string, res *http.Response, raw []byte) *ReadFault {
	code, msg := "", ""
	if h := res.Header.Get("X-Amzn-Errortype"); h != "" {
		code = h
	}
	var j struct {
		Type     string `json:"__type"`
		Code     string `json:"code"`
		Message  string `json:"message"`
		Message2 string `json:"Message"`
	}
	if json.Unmarshal(raw, &j) == nil {
		if code == "" {
			code = j.Type
		}
		if code == "" {
			code = j.Code
		}
		msg = j.Message + j.Message2
	}
	if code == "" {
		var x struct {
			Code    string `xml:"Error>Code"`
			Message string `xml:"Error>Message"`
		}
		if xml.Unmarshal(raw, &x) == nil {
			code, msg = x.Code, x.Message
		}
	}
	if i := strings.IndexByte(code, ':'); i >= 0 {
		code = code[:i]
	}
	if i := strings.LastIndexByte(code, '#'); i >= 0 {
		code = code[i+1:]
	}
	if code == "" {
		code = res.Status
	}
	if res.StatusCode == http.StatusForbidden && !isAccessDeniedCode(code) && code == res.Status {
		code = "AccessDeniedException"
	}
	if len(msg) > 300 {
		msg = msg[:300]
	}
	return &ReadFault{Call: call, Code: code, Denied: isAccessDeniedCode(code), Message: msg}
}

// String for logs.
func (f TrailsFact) String() string { return fmt.Sprintf("%s: %d trails", f.Region, len(f.Trails)) }

// ARNResourceName is the name after kind in an ARN's resource
// (rule/<name> -> <name>; api-destination/<name>/<uuid> -> <name>).
func ARNResourceName(arn, kind string) string { return arnResourceName(arn, kind) }
