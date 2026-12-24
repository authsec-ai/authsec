package services

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

/* aws_complete_setup.go: "Complete setup" for an AWS integration that is
   already connected (AWS unified onboarding P3; design §9, spec §11;
   wt/CONTRACT-aws-health.md Part U).

   It never moves an integration: the connector id, the event secret, the
   bindings, scans and graph all stay. It reads what P1's readiness already
   reads (trails, rules, GuardDuty, the event stream stacks) plus the
   connector's Complete setup stacks, and names each missing piece with the
   smallest targeted fix:

   - no compatible trail: the trail-only stack (authsec-aws-trail.yaml);
   - GuardDuty forwarding off but a detector exists: an update of the existing
     event stream stack (ForwardGuardDutyFindings=true, EventSecret kept);
   - no detector (with consent): the detector-only stack;
   - an event stream stack on a template before 2026-12-21 (EventBridge's own
     secret reads looped back into the stream): an update to the current one;
   - enforcement or remediation missing: the existing flows.

   No duplicates: a trail is never offered while a compatible one is
   verified, while an event stream stack already creates one or while a trail
   stack of the connector exists; a detector never where one exists; never a
   second rule or event stream.

   DECISION U-1 (provenance): recorded by stack read. The component stacks
   declare ConnectorId, so the existing provenance refresh (DescribeStack-
   Resources of every stack of the connector) records their trail and
   detector as AuthSec's own; Complete setup records the stacks on the
   connector (attrs.component_stacks, and the trail in event_stream_trails)
   for the purge. No new custom resource, no callback. */

// Complete setup action ids.
const (
	CSCreateTrail       = "create_trail"
	CSUpdateTemplate    = "update_event_stream_template"
	CSForwardGuardDuty  = "forward_guardduty"
	CSEnableGuardDuty   = "enable_guardduty"
	CSEnableEventStream = "enable_event_stream"
	CSLaunchEventStream = "launch_event_stream"
	CSSetUpEnforcement  = "set_up_enforcement"
	CSSetUpRemediation  = "set_up_remediation"
	// CSSetDNSQueryLogGroups sets the integration stack's DnsQueryLogGroupArns (AS-411).
	CSSetDNSQueryLogGroups = "set_dns_query_log_groups"
)

// Complete setup action kinds.
const (
	CSKindQuickCreate  = "quick_create"
	CSKindStackUpdate  = "stack_update"
	CSKindExistingFlow = "existing_flow"
	CSKindAWSConsole   = "aws_console"
)

// Reasons Complete setup adds to P1's.
const (
	CSReasonTemplateOutdated   = "template_outdated"
	CSReasonEnforcementMissing = "enforcement_missing"
	CSReasonRemediationMissing = "remediation_missing"
	CSReasonDNSQueryLogGroups  = "dns_query_log_groups_requested"
)

// Error codes of the routes.
const (
	CSCodeTrailNotNeeded    = "trail_not_needed"
	CSCodeDetectorNotNeeded = "detector_not_needed"
	// CSCodeDNSNeedsIntegration: DNS query log groups were given for a
	// connection without the integration stack (AS-411).
	CSCodeDNSNeedsIntegration = "dns_query_log_groups_need_integration_stack"
	// CSCodeInvalidParameter: a body value failed validation.
	CSCodeInvalidParameter = "invalid_parameter"
)

// EventStreamLoopFixVersion is the first event stream template that leaves
// out all of EventBridge's own delivery activity: its reads of the connection
// secret (2026-12-17, AS-270) and its AssumeRole of the stack's own invoke
// role, matched by exact ARN (2026-12-21, AS-334). A stack before it feeds
// every delivery back into the stream, so Complete setup offers the update.
const EventStreamLoopFixVersion = "2026-12-21"

// CompleteSetupConsent is what the person agreed to (chargeable stacks).
type CompleteSetupConsent struct {
	CreateTrail     bool `json:"create_trail"`
	EnableGuardDuty bool `json:"enable_guardduty"`
}

// CompleteSetupInput is one read's options.
type CompleteSetupInput struct {
	Refresh      bool
	LaunchRegion string
	Consent      CompleteSetupConsent
	// DNSQueryLogGroups (optional, AS-411): set DnsQueryLogGroupArns on the
	// integration stack (ValidateDNSQueryLogGroupARNs, the connector's account).
	DNSQueryLogGroups []string
}

// CompleteSetupRead says how fresh the AWS read is.
type CompleteSetupRead struct {
	ReadAt         *time.Time `json:"read_at"`
	Basis          string     `json:"basis"`
	Stale          bool       `json:"stale"`
	RefreshRefused *string    `json:"refresh_refused"`
}

// CompleteSetupStack is one AuthSec stack of the connector AuthSec read.
type CompleteSetupStack struct {
	Component       string `json:"component"` // event_stream | event_stream_launcher | trail | guardduty
	Name            string `json:"name"`
	Region          string `json:"region"`
	Status          string `json:"status"`
	TemplateVersion string `json:"template_version"`
	CurrentVersion  string `json:"current_version"`
	Outdated        bool   `json:"outdated"`
	StackID         string `json:"stack_id"`
	ConsoleURL      string `json:"console_url"`
}

// CSQuickCreateLink is one stack to launch.
type CSQuickCreateLink struct {
	Region    string  `json:"region"`
	StackName string  `json:"stack_name"`
	URL       *string `json:"url"`
}

// CSQuickCreate is a quick_create action's block.
type CSQuickCreate struct {
	TemplateURL     string              `json:"template_url"`
	TemplateVersion string              `json:"template_version"`
	Reason          *string             `json:"reason"`
	Creates         string              `json:"creates"`
	Links           []CSQuickCreateLink `json:"links"`
}

// CSStackParam is one parameter of a stack update.
type CSStackParam struct {
	Name             string `json:"name"`
	Value            string `json:"value,omitempty"`
	UsePreviousValue bool   `json:"use_previous_value,omitempty"`
}

// CSStackUpdate is a stack_update action's block.
type CSStackUpdate struct {
	StackName   string         `json:"stack_name"`
	StackID     string         `json:"stack_id"`
	Region      string         `json:"region"`
	Variant     string         `json:"variant"` // region | stackset
	ConsoleURL  string         `json:"console_url"`
	UpdateURL   string         `json:"update_url"`
	TemplateURL *string        `json:"template_url"`
	Parameters  []CSStackParam `json:"parameters"`
	Steps       []string       `json:"steps"`
}

// CSFlow is an existing AuthSec flow to follow.
type CSFlow struct {
	Method string `json:"method"`
	Path   string `json:"path"`
}

// CompleteSetupAction is one thing to do.
type CompleteSetupAction struct {
	ID              string         `json:"id"`
	Component       string         `json:"component"`
	Reason          string         `json:"reason"`
	Message         string         `json:"message"`
	Regions         []string       `json:"regions"`
	Chargeable      bool           `json:"chargeable"`
	ConsentRequired bool           `json:"consent_required"`
	Consented       bool           `json:"consented"`
	Kind            string         `json:"kind"`
	QuickCreate     *CSQuickCreate `json:"quick_create"`
	StackUpdate     *CSStackUpdate `json:"stack_update"`
	Flow            *CSFlow        `json:"flow"`
	ConsoleURL      *string        `json:"console_url"`
}

// CompleteSetupPlan is GET/POST .../complete-setup.
type CompleteSetupPlan struct {
	ConnectorID  uuid.UUID             `json:"connector_id"`
	AccountID    string                `json:"account_id"`
	Layout       string                `json:"layout"` // integration | separate
	Read         CompleteSetupRead     `json:"read"`
	LaunchRegion string                `json:"launch_region"`
	NothingToDo  bool                  `json:"nothing_to_do"`
	Undecided    []string              `json:"undecided"`
	Actions      []CompleteSetupAction `json:"actions"`
	Optional     []CompleteSetupAction `json:"optional"`
	Stacks       []CompleteSetupStack  `json:"stacks"`
}

/* ------------------------------- stack reads ------------------------------ */

// AWSComponentStackReader lists a region's stacks through a connector's
// discovery role (Complete setup's own stacks are filtered by the caller).
type AWSComponentStackReader interface {
	RegionStacks(ctx context.Context, ws, connectorID uuid.UUID, region string) ([]awsdiscovery.AuthSecStack, error)
}

var componentStackDeps struct {
	sync.RWMutex
	r AWSComponentStackReader
}

// SetAWSComponentStackReader installs the reader (nil: none) and returns the undo.
func SetAWSComponentStackReader(r AWSComponentStackReader) (restore func()) {
	componentStackDeps.Lock()
	prev := componentStackDeps.r
	componentStackDeps.r = r
	componentStackDeps.Unlock()
	return func() { SetAWSComponentStackReader(prev) }
}

func awsComponentStackReader() AWSComponentStackReader {
	componentStackDeps.RLock()
	defer componentStackDeps.RUnlock()
	return componentStackDeps.r
}

type liveComponentStackReader struct{ onboarding *AWSOnboardingService }

func (l *liveComponentStackReader) RegionStacks(ctx context.Context, ws, connectorID uuid.UUID, region string) ([]awsdiscovery.AuthSecStack, error) {
	cfg, _, err := l.onboarding.ConfigForConnector(ctx, ws, connectorID, region)
	if err != nil {
		return nil, err
	}
	return awsdiscovery.DescribeRegionStacks(ctx, cfg, region)
}

const componentReadBudget = 8 * time.Second

// readComponentStacks reads the connector's Complete setup stacks in the
// regions (ok false when no region could be read).
func readComponentStacks(ctx context.Context, ws, connectorID uuid.UUID, regions []string) ([]awsdiscovery.AuthSecStack, bool) {
	reader := awsComponentStackReader()
	if reader == nil || len(regions) == 0 {
		return nil, false
	}
	ctx, cancel := context.WithTimeout(ctx, componentReadBudget)
	defer cancel()
	var (
		mu    sync.Mutex
		wg    sync.WaitGroup
		out   []awsdiscovery.AuthSecStack
		reads int
		sem   = make(chan struct{}, 4)
	)
	want := connectorID.String()
	for _, region := range regions {
		wg.Add(1)
		go func(region string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			stacks, err := reader.RegionStacks(ctx, ws, connectorID, region)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				log.Printf("[complete-setup] connector=%s region=%s stacks: %v", connectorID, region, err)
				return
			}
			reads++
			for _, s := range stacks {
				if s.ConnectorID == want && s.Component != "" && !s.Deleting() {
					out = append(out, s)
				}
			}
		}(region)
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool { return out[i].Region+out[i].StackName < out[j].Region+out[j].StackName })
	return out, reads > 0
}

/* --------------------------------- service -------------------------------- */

// completeSetupBindings are the connector's enforcement and remediation
// binding states.
type completeSetupBindings struct {
	Enforcement []string
	Remediation []string
}

// CompleteSetup reads the connector and decides its plan. A connector of
// another workspace or none is repositories.ErrCloudConnectorNotFound; a
// removed one ErrAWSConnectorRevoked. Consent for a chargeable stack that is
// not needed is a *GovError 409 (trail_not_needed / detector_not_needed).
func (s *AgentRuntimeIngestService) CompleteSetup(ctx context.Context, ws, connectorID uuid.UUID, in CompleteSetupInput) (CompleteSetupPlan, error) {
	var (
		conn     models.CloudConnector
		bindings completeSetupBindings
		rootID   string
	)
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		if err := tx.Select("id", "workspace_id", "provider", "scope_id", "status", "attrs").
			Where("workspace_id = ? AND id = ? AND provider = ?", ws, connectorID, models.CloudProviderAWS).
			Take(&conn).Error; err != nil {
			return err
		}
		// TENANT-EXEMPT: inside tenancy.InWorkspaceRead (RLS); ws and the connector bound.
		if err := tx.Raw(`SELECT state FROM cloud_enforcement_binding WHERE workspace_id = ? AND connector_id = ? AND state <> 'revoked'`,
			ws, connectorID).Scan(&bindings.Enforcement).Error; err != nil {
			return err
		}
		// TENANT-EXEMPT: inside tenancy.InWorkspaceRead (RLS); ws and the connector bound.
		if err := tx.Raw(`SELECT state FROM cloud_remediation_binding WHERE workspace_id = ? AND connector_id = ? AND state <> 'revoked'`,
			ws, connectorID).Scan(&bindings.Remediation).Error; err != nil {
			return err
		}
		var ready bool
		if err := tx.Raw(`SELECT to_regclass('public.aws_onboarding_request') IS NOT NULL`).Scan(&ready).Error; err != nil || !ready {
			return err
		}
		var roots []string
		// TENANT-EXEMPT: inside tenancy.InWorkspaceRead (RLS); ws and the connector bound.
		if err := tx.Raw(`SELECT root_stack_id FROM aws_onboarding_request
		                   WHERE workspace_id = ? AND connector_id = ? AND root_stack_id IS NOT NULL
		                   ORDER BY created_at DESC LIMIT 1`, ws, connectorID).Scan(&roots).Error; err != nil {
			return err
		}
		if len(roots) > 0 {
			rootID = roots[0]
		}
		return nil
	})
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return CompleteSetupPlan{}, errCompleteSetupNotFound
	}
	if err != nil {
		return CompleteSetupPlan{}, err
	}
	if conn.Status == models.CloudConnectorRevoked {
		return CompleteSetupPlan{}, ErrAWSConnectorRevoked
	}
	dnsGroups, derr := awsdiscovery.ValidateDNSQueryLogGroupARNs(in.DNSQueryLogGroups, conn.ScopeID)
	if derr != nil {
		return CompleteSetupPlan{}, govErr(http.StatusUnprocessableEntity, CSCodeInvalidParameter, derr.Error(),
			map[string]any{"parameter": "dns_query_log_group_arns"})
	}
	if len(dnsGroups) > 0 && rootID == "" {
		return CompleteSetupPlan{}, govErr(http.StatusConflict, CSCodeDNSNeedsIntegration,
			"This connection was not set up with the AuthSec integration stack: set DnsQueryLogGroupArns on its discovery stack in CloudFormation instead.",
			map[string]any{"parameter": "dns_query_log_group_arns"})
	}
	view, err := s.Get(ctx, ws, connectorID)
	if err != nil {
		return CompleteSetupPlan{}, err
	}
	delivery, err := s.Delivery(ctx, ws, connectorID)
	if err != nil {
		return CompleteSetupPlan{}, err
	}
	_, readiness, stacks, err := s.SetupAndReadiness(ctx, ws, connectorID, view, delivery, in.Refresh)
	if err != nil {
		return CompleteSetupPlan{}, err
	}
	attrs := conn.AWSAttrs()
	launch := completeSetupLaunchRegion(in.LaunchRegion, stacks, delivery.ExpectedRegions, attrs.Regions)
	regions := append([]string(nil), delivery.ExpectedRegions...)
	if !containsFold(regions, launch) {
		regions = append(regions, launch)
	}
	comps, compsRead := readComponentStacks(ctx, ws, connectorID, regions)
	if len(comps) > 0 {
		if err := recordComponentStacks(ctx, s.db, ws, connectorID, comps, s.now()); err != nil {
			log.Printf("[complete-setup] record component stacks connector=%s: %v", connectorID, err)
		}
		refreshManagedInBackground(s.db, ws, connectorID)
	}
	cfg, _ := LoadAWSCallbackConfig()
	p := planInput{
		ConnectorID: connectorID, Account: conn.ScopeID, StreamActive: view.State == AgentEventStreamActive,
		Readiness: readiness, Stacks: stacks, Components: comps, ComponentsRead: compsRead,
		Bindings: bindings, IntegrationRoot: rootID, LaunchRegion: launch, Consent: in.Consent,
		Config: cfg, Now: s.now(), DNSQueryLogGroups: dnsGroups,
	}
	plan := planCompleteSetup(p)
	if err := completeSetupConsentError(plan, in.Consent); err != nil {
		return plan, err
	}
	return plan, nil
}

// completeSetupConsentError refuses consent to a chargeable stack the plan
// does not offer (no duplicates): 409 trail_not_needed / detector_not_needed.
func completeSetupConsentError(plan CompleteSetupPlan, c CompleteSetupConsent) error {
	if c.CreateTrail && !plan.has(CSCreateTrail) {
		return govErr(http.StatusConflict, CSCodeTrailNotNeeded,
			"AuthSec does not offer a trail for this integration: a compatible trail is verified, an AuthSec stack already creates one, or AuthSec could not decide.",
			map[string]any{"parameter": "create_trail"})
	}
	if c.EnableGuardDuty && !plan.hasQuickCreate(CSEnableGuardDuty) {
		return govErr(http.StatusConflict, CSCodeDetectorNotNeeded,
			"No region of this integration is missing a GuardDuty detector that AuthSec may create.",
			map[string]any{"parameter": "enable_guardduty"})
	}
	return nil
}

var errCompleteSetupNotFound = errors.New("connector not found")

// IsCompleteSetupNotFound reports a 404 answer.
func IsCompleteSetupNotFound(err error) bool { return errors.Is(err, errCompleteSetupNotFound) }

// refreshManagedInBackground records the component stacks' resources as
// AuthSec's own (DECISION U-1), bounded, off the request.
func refreshManagedInBackground(db *gorm.DB, ws, connectorID uuid.UUID) {
	if awsManagedStackReader() == nil || db == nil {
		return
	}
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[complete-setup] provenance refresh connector=%s panicked: %v", connectorID, r)
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := RefreshAWSManagedResources(ctx, db, ws, connectorID); err != nil {
			log.Printf("[complete-setup] provenance refresh connector=%s: %v", connectorID, err)
		}
	}()
}

// completeSetupLaunchRegion: the asked region when valid, else the StackSet
// launcher's region, else the first expected region with the connector's
// stack, else the connector's first region, else us-east-1.
func completeSetupLaunchRegion(asked string, stacks map[string]stackRead, expected, regions []string) string {
	if r, err := NormalizeLaunchRegion(asked); err == nil && strings.TrimSpace(asked) != "" {
		return r
	}
	keys := make([]string, 0, len(stacks))
	for r := range stacks {
		keys = append(keys, r)
	}
	sort.Strings(keys)
	for _, r := range keys {
		if sr := stacks[r]; sr.Err == nil && sr.Status.Launcher != nil && sr.Status.Launcher.State != awsdiscovery.StackNotFound {
			return r
		}
	}
	for _, r := range keys {
		if sr := stacks[r]; sr.Err == nil && sr.Status.State != awsdiscovery.StackNotFound {
			return r
		}
	}
	if len(regions) > 0 {
		return regions[0]
	}
	if len(expected) > 0 {
		return expected[0]
	}
	return defaultLaunchRegion
}

/* ---------------------------------- plan ---------------------------------- */

// planInput is everything the plan is decided from (pure; tests build it).
type planInput struct {
	ConnectorID     uuid.UUID
	Account         string
	StreamActive    bool
	Readiness       MonitoringReadiness
	Stacks          map[string]stackRead
	Components      []awsdiscovery.AuthSecStack
	ComponentsRead  bool
	Bindings        completeSetupBindings
	IntegrationRoot string
	LaunchRegion    string
	Consent         CompleteSetupConsent
	Config          awsdiscovery.CallbackConfig
	Now             time.Time
	// DNSQueryLogGroups: validated, to set on the integration stack.
	DNSQueryLogGroups []string
}

func (p CompleteSetupPlan) hasQuickCreate(id string) bool {
	for _, a := range append(append([]CompleteSetupAction{}, p.Actions...), p.Optional...) {
		if a.ID == id && a.Kind == CSKindQuickCreate {
			return true
		}
	}
	return false
}

func (p CompleteSetupPlan) has(id string) bool {
	for _, a := range append(append([]CompleteSetupAction{}, p.Actions...), p.Optional...) {
		if a.ID == id {
			return true
		}
	}
	return false
}

// esStack is one event stream stack read (member or launcher).
type esStack struct {
	st       awsdiscovery.StackStatus
	region   string
	launcher bool
}

func planCompleteSetup(p planInput) CompleteSetupPlan {
	plan := CompleteSetupPlan{ConnectorID: p.ConnectorID, AccountID: p.Account, Layout: "separate", LaunchRegion: p.LaunchRegion,
		Undecided: []string{}, Actions: []CompleteSetupAction{}, Optional: []CompleteSetupAction{}, Stacks: []CompleteSetupStack{}}
	if p.IntegrationRoot != "" {
		plan.Layout = "integration"
	}
	r := p.Readiness
	plan.Read = CompleteSetupRead{ReadAt: r.ReadAt, Basis: r.Basis, Stale: r.Stale, RefreshRefused: r.RefreshRefused}
	if plan.Read.Basis == "" {
		plan.Read.Basis = basisNone
	}
	short := shortConnector(p.ConnectorID)
	base := "/authsec/discovery/aws/connectors/" + p.ConnectorID.String()

	// The event stream stacks AuthSec read (members and launchers).
	var es []esStack
	seen := map[string]bool{}
	regions := make([]string, 0, len(p.Stacks))
	readFailed := false
	for reg := range p.Stacks {
		regions = append(regions, reg)
	}
	sort.Strings(regions)
	for _, reg := range regions {
		sr := p.Stacks[reg]
		if sr.Err != nil {
			readFailed = true
			continue
		}
		if l := sr.Status.Launcher; l != nil && l.State != awsdiscovery.StackNotFound && !seen[l.StackID+l.StackName] {
			seen[l.StackID+l.StackName] = true
			es = append(es, esStack{st: *l, region: reg, launcher: true})
		}
		if sr.Status.State != awsdiscovery.StackNotFound && !seen[sr.Status.StackID+sr.Status.StackName] {
			seen[sr.Status.StackID+sr.Status.StackName] = true
			es = append(es, esStack{st: sr.Status, region: reg})
		}
	}
	var launcher *esStack
	for i := range es {
		if es[i].launcher && (launcher == nil || es[i].region == p.LaunchRegion) {
			launcher = &es[i]
		}
	}
	for _, e := range es {
		comp := "event_stream"
		if e.launcher {
			comp = "event_stream_launcher"
		}
		v := e.st.Outputs["TemplateVersion"]
		plan.Stacks = append(plan.Stacks, CompleteSetupStack{Component: comp, Name: e.st.StackName, Region: e.region,
			Status: e.st.StackStatus, TemplateVersion: v, CurrentVersion: awsdiscovery.AgentEventStreamTemplateVersion,
			Outdated: eventStreamOutdated(v), StackID: e.st.StackID, ConsoleURL: stackConsoleURL(e.region, e.st.StackName, e.st.StackID)})
	}
	trailStackExists, gdStackRegions := false, map[string]bool{}
	for _, c := range p.Components {
		plan.Stacks = append(plan.Stacks, CompleteSetupStack{Component: c.Component, Name: c.StackName, Region: c.Region,
			Status: c.StackStatus, TemplateVersion: c.TemplateVersion, CurrentVersion: awsdiscovery.ComponentTemplateVersion,
			Outdated: c.TemplateVersion < awsdiscovery.ComponentTemplateVersion, StackID: c.StackID,
			ConsoleURL: stackConsoleURL(c.Region, c.StackName, c.StackID)})
		switch c.Component {
		case awsdiscovery.ComponentTrail:
			trailStackExists = true
		case awsdiscovery.ComponentGuardDuty:
			gdStackRegions[c.Region] = true
		}
	}

	// The stream itself.
	if !p.StreamActive {
		plan.Optional = append(plan.Optional, CompleteSetupAction{ID: CSEnableEventStream, Component: "eventbridge",
			Reason: RRStreamNotEnabled, Regions: []string{},
			Message: "Live activity monitoring is not on: turn the event stream on to receive CloudTrail events and GuardDuty findings as they happen.",
			Kind:    CSKindExistingFlow, Flow: &CSFlow{Method: http.MethodPost, Path: base + "/event-stream/enable"}})
		plan.Optional = append(plan.Optional, bindingActions(base, p.Bindings)...)
		plan.NothingToDo = len(plan.Actions) == 0 && len(plan.Undecided) == 0
		return plan
	}
	if sr, ok := p.Stacks[p.LaunchRegion]; ok && sr.Err == nil && sr.Status.State == awsdiscovery.StackNotFound && launcher == nil {
		plan.Actions = append(plan.Actions, CompleteSetupAction{ID: CSLaunchEventStream, Component: "eventbridge",
			Reason: RRStackMissing, Regions: []string{p.LaunchRegion},
			Message: "The event stream is on but no event stream stack of this integration exists in " + p.LaunchRegion + ": launch it from the event stream's deploy links.",
			Kind:    CSKindExistingFlow, Flow: &CSFlow{Method: http.MethodGet, Path: base + "/event-stream"}})
	}

	// 1. Old event stream template: one update per stack (the launcher
	//    covers its StackSet's members).
	if p.Stacks == nil || readFailed && len(es) == 0 {
		plan.Undecided = append(plan.Undecided, "event_stream_template")
	}
	updated := map[string]bool{}
	for _, e := range es {
		if !eventStreamOutdated(e.st.Outputs["TemplateVersion"]) {
			continue
		}
		target := e
		if !e.launcher && strings.HasPrefix(e.st.StackName, "StackSet-") && launcher != nil {
			target = *launcher
		}
		key := target.st.StackID + target.st.StackName
		if updated[key] {
			continue
		}
		updated[key] = true
		plan.Actions = append(plan.Actions, templateUpdateAction(p, target))
	}

	// 2. CloudTrail.
	trailCreated := false
	for _, e := range es {
		if strings.EqualFold(e.st.Parameters["CreateTrail"], "true") {
			trailCreated = true
		}
	}
	switch {
	case r.Basis == basisNone || r.Basis == "":
		plan.Undecided = append(plan.Undecided, "cloudtrail")
	case r.Components.CloudTrail.Status == CompReady || trailStackExists || trailCreated:
	default:
		var missing []string
		reason := ""
		for _, reg := range r.Components.CloudTrail.Regions {
			if reg.ReasonCode == nil {
				continue
			}
			switch code := *reg.ReasonCode; code {
			case RRCloudTrailMissing, RRTrailNotCoveringRegion, RRInsufficientPermissions, RRReadFailed:
				missing = append(missing, reg.Region)
				if reason == "" || code == RRCloudTrailMissing || code == RRTrailNotCoveringRegion {
					reason = code
				}
			}
		}
		if len(missing) > 0 {
			plan.Actions = append(plan.Actions, trailAction(p, short, reason, missing))
		}
	}

	// 3. GuardDuty.
	gdUnread := r.Basis == basisNone || r.Basis == "" || len(r.GuardDuty.Regions) == 0
	if gdUnread {
		plan.Undecided = append(plan.Undecided, "guardduty")
	} else {
		var forwardIn, missingFwd, missingOpt, suspendedFwd, suspendedOpt []string
		for _, g := range r.GuardDuty.Regions {
			code := ""
			if g.ReasonCode != nil {
				code = *g.ReasonCode
			}
			forwarded := g.State == GDNotEnabledInAWS
			switch {
			case g.State == GDForwardingMissing && code == RRForwardingMissing:
				forwardIn = append(forwardIn, g.Region)
			case code == RRDetectorMissing && !g.Detector.OrgManaged && !gdStackRegions[g.Region]:
				if forwarded {
					missingFwd = append(missingFwd, g.Region)
				} else {
					missingOpt = append(missingOpt, g.Region)
				}
			case code == RRDetectorSuspended && !g.Detector.OrgManaged:
				if forwarded {
					suspendedFwd = append(suspendedFwd, g.Region)
				} else {
					suspendedOpt = append(suspendedOpt, g.Region)
				}
			}
		}
		if len(forwardIn) > 0 {
			plan.Optional = append(plan.Optional, forwardActions(p, es, launcher, forwardIn)...)
		}
		if len(missingFwd) > 0 {
			plan.Actions = append(plan.Actions, detectorAction(p, short, missingFwd, true))
		}
		if len(missingOpt) > 0 {
			plan.Optional = append(plan.Optional, detectorAction(p, short, missingOpt, false))
		}
		if len(suspendedFwd) > 0 {
			plan.Actions = append(plan.Actions, suspendedAction(suspendedFwd))
		}
		if len(suspendedOpt) > 0 {
			plan.Optional = append(plan.Optional, suspendedAction(suspendedOpt))
		}
	}

	// 3b. DNS query log groups the person named (AS-411).
	withDNSQueryLogGroups(&plan, p)

	// 4. Enforcement and remediation: the existing flows.
	plan.Optional = append(plan.Optional, bindingActions(base, p.Bindings)...)
	plan.NothingToDo = len(plan.Actions) == 0 && len(plan.Undecided) == 0
	return plan
}

// eventStreamOutdated: a version before the loop fix, or none at all.
func eventStreamOutdated(v string) bool {
	v = strings.TrimSpace(v)
	return v == "" || v < EventStreamLoopFixVersion
}

func stackConsoleURL(region, name, stackID string) string {
	if stackID != "" {
		return awsConsoleStack(partitionOfARN(stackID), region, stackID)
	}
	return awsConsoleStackSearch("aws", region, name)
}

// stackUpdateURL opens the stack's Update page in the CloudFormation console.
func stackUpdateURL(region, stackID string) string {
	return awsConsoleHost(partitionOfARN(stackID), region) + "/cloudformation/home?region=" + url.QueryEscape(region) +
		"#/stacks/update/template?stackId=" + url.QueryEscape(stackID)
}

func templateUpdateAction(p planInput, e esStack) CompleteSetupAction {
	// The integration layout nests the event stream launcher in the parent
	// integration stack: the parent is updated, never the nested stack
	// (CloudFormation reverts a nested stack's own update at the parent's
	// next update, and the parent pins the child template versions).
	if p.IntegrationRoot != "" && e.launcher {
		return integrationTemplateUpdateAction(p, e)
	}
	variant := awsdiscovery.EventStreamVariantRegion
	if e.launcher {
		variant = awsdiscovery.EventStreamVariantStackSet
	}
	var tplURL *string
	if u := p.Config.EventStreamTemplateURLFor(variant); u != "" {
		tplURL = &u
	}
	tplText := "the current AuthSec template (download it from AuthSec: GET .../event-stream/template?format=yaml&variant=" + variant + ")"
	if tplURL != nil {
		tplText = *tplURL
	}
	params := []CSStackParam{{Name: "EventSecret", UsePreviousValue: true}}
	steps := []string{
		"Open the stack's Update page in the CloudFormation console (update_url) and choose Update stack.",
		"Choose \"Replace existing template\" and enter the Amazon S3 URL " + tplText + ".",
	}
	if e.launcher {
		member := p.Config.EventStreamTemplateURLFor(awsdiscovery.EventStreamVariantRegion)
		if member != "" {
			params = append(params, CSStackParam{Name: "MemberTemplateUrl", Value: member})
			steps = append(steps, "Set MemberTemplateUrl to "+member+".")
		}
	}
	steps = append(steps,
		"Keep every other parameter as it is (\"Use existing value\"); for EventSecret keep the existing value -- do not paste a new secret.",
		"Acknowledge the IAM capabilities and submit. The connector id, the event secret and everything AuthSec collected stay as they are.")
	if e.launcher {
		steps = append(steps, "The StackSet then updates every region's stack: do not update the region stacks one by one.")
	}
	v := e.st.Outputs["TemplateVersion"]
	if v == "" {
		v = "unknown"
	}
	return CompleteSetupAction{ID: CSUpdateTemplate, Component: "eventbridge", Reason: CSReasonTemplateOutdated,
		Regions: []string{e.region}, Kind: CSKindStackUpdate,
		Message: fmt.Sprintf("The event stream stack %s uses template %s, which forwards EventBridge's own delivery activity (its role assumptions and its reads of the connection secret) back to AuthSec on every delivery: update it to template %s.",
			e.st.StackName, v, awsdiscovery.AgentEventStreamTemplateVersion),
		StackUpdate: &CSStackUpdate{StackName: e.st.StackName, StackID: e.st.StackID, Region: e.region, Variant: variant,
			ConsoleURL: stackConsoleURL(e.region, e.st.StackName, e.st.StackID), UpdateURL: stackUpdateURL(e.region, e.st.StackID),
			TemplateURL: tplURL, Parameters: params, Steps: steps}}
}

// integrationTemplateUpdateAction is update_event_stream_template for the
// integration layout: update the parent integration stack to the current
// parent template (which pins the current event stream templates), keeping
// every parameter's existing value.
func integrationTemplateUpdateAction(p planInput, e esStack) CompleteSetupAction {
	root := p.IntegrationRoot
	name, region := integrationRootNameRegion(root, e.region)
	var tplURL *string
	if u := p.Config.IntegrationTemplateURL(); u != "" {
		tplURL = &u
	}
	tplText := "the current AuthSec integration template"
	if tplURL != nil {
		tplText = *tplURL
	}
	steps := []string{
		"Open the integration stack's Update page in the CloudFormation console (update_url) and choose Update stack.",
		"Choose \"Replace existing template\" and enter the Amazon S3 URL " + tplText + ".",
		"Keep every parameter as it is (\"Use existing value\"); for EventSecret and every External ID keep the existing value -- do not paste new ones.",
		"Acknowledge the IAM capabilities and CAPABILITY_AUTO_EXPAND, and submit. The parent updates its nested stacks; the StackSet then updates every region's stack.",
		"Do not update the nested event stream stack " + e.st.StackName + " on its own: CloudFormation would revert it at the parent's next update.",
	}
	v := e.st.Outputs["TemplateVersion"]
	if v == "" {
		v = "unknown"
	}
	return CompleteSetupAction{ID: CSUpdateTemplate, Component: "eventbridge", Reason: CSReasonTemplateOutdated,
		Regions: []string{e.region}, Kind: CSKindStackUpdate,
		Message: fmt.Sprintf("The event stream (nested stack %s of the integration stack %s) uses template %s, which forwards EventBridge's own delivery activity (its role assumptions and its reads of the connection secret) back to AuthSec on every delivery: update the integration stack to template %s.",
			e.st.StackName, name, v, awsdiscovery.IntegrationTemplateVersion),
		StackUpdate: &CSStackUpdate{StackName: name, StackID: root, Region: region, Variant: awsdiscovery.EventStreamVariantStackSet,
			ConsoleURL: stackConsoleURL(region, name, root), UpdateURL: stackUpdateURL(region, root),
			TemplateURL: tplURL, Parameters: []CSStackParam{}, Steps: steps}}
}

// integrationRootNameRegion reads the parent stack's name and region from
// its stack id (the region falls back to fallback).
func integrationRootNameRegion(root, fallback string) (name, region string) {
	region = fallback
	if parts := strings.Split(root, ":"); len(parts) > 3 && parts[3] != "" {
		region = parts[3]
	}
	name = root
	if i := strings.Index(root, ":stack/"); i >= 0 {
		rest := root[i+len(":stack/"):]
		if j := strings.Index(rest, "/"); j > 0 {
			name = rest[:j]
		}
	}
	return name, region
}

// dnsQueryLogGroupsParam is the parent stack update parameter that sets
// DnsQueryLogGroupArns (AS-411).
func dnsQueryLogGroupsParam(groups []string) CSStackParam {
	return CSStackParam{Name: awsdiscovery.IntegrationParamDnsQueryLogGroupArns, Value: strings.Join(groups, ",")}
}

// dnsQueryLogGroupsStep tells the person what to type for it.
func dnsQueryLogGroupsStep(groups []string) string {
	return "Set DnsQueryLogGroupArns to " + strings.Join(groups, ",") +
		" (the CloudWatch Logs log groups your Route 53 Resolver query logging writes to)."
}

// withDNSQueryLogGroups sets DnsQueryLogGroupArns on the integration stack
// (AS-411): on the parent update the plan already holds, else as its own
// update of the parent to the current template, every other parameter kept.
func withDNSQueryLogGroups(plan *CompleteSetupPlan, p planInput) {
	if len(p.DNSQueryLogGroups) == 0 || p.IntegrationRoot == "" {
		return
	}
	for i := range plan.Actions {
		a := &plan.Actions[i]
		if a.ID == CSUpdateTemplate && a.StackUpdate != nil && a.StackUpdate.StackID == p.IntegrationRoot {
			a.StackUpdate.Parameters = append(a.StackUpdate.Parameters, dnsQueryLogGroupsParam(p.DNSQueryLogGroups))
			steps := append([]string{}, a.StackUpdate.Steps[:2]...)
			steps = append(steps, dnsQueryLogGroupsStep(p.DNSQueryLogGroups))
			a.StackUpdate.Steps = append(steps, a.StackUpdate.Steps[2:]...)
			return
		}
	}
	root := p.IntegrationRoot
	name, region := integrationRootNameRegion(root, p.LaunchRegion)
	var tplURL *string
	if u := p.Config.IntegrationTemplateURL(); u != "" {
		tplURL = &u
	}
	tplText := "the current AuthSec integration template"
	if tplURL != nil {
		tplText = *tplURL
	}
	steps := []string{
		"Open the integration stack's Update page in the CloudFormation console (update_url) and choose Update stack.",
		"Choose \"Replace existing template\" and enter the Amazon S3 URL " + tplText + ".",
		dnsQueryLogGroupsStep(p.DNSQueryLogGroups),
		"Keep every other parameter as it is (\"Use existing value\"); for EventSecret and every External ID keep the existing value -- do not paste new ones.",
		"Acknowledge the IAM capabilities and CAPABILITY_AUTO_EXPAND, and submit. The discovery role may then run Logs Insights on these log groups only.",
	}
	plan.Actions = append(plan.Actions, CompleteSetupAction{ID: CSSetDNSQueryLogGroups, Component: "dns_query_logs",
		Reason: CSReasonDNSQueryLogGroups, Regions: []string{region}, Kind: CSKindStackUpdate,
		Message: fmt.Sprintf("Update the integration stack %s to template %s with DnsQueryLogGroupArns set, so AuthSec can read the Route 53 Resolver query logs in %d log group(s).",
			name, awsdiscovery.IntegrationTemplateVersion, len(p.DNSQueryLogGroups)),
		StackUpdate: &CSStackUpdate{StackName: name, StackID: root, Region: region, Variant: awsdiscovery.EventStreamVariantStackSet,
			ConsoleURL: stackConsoleURL(region, name, root), UpdateURL: stackUpdateURL(region, root),
			TemplateURL: tplURL, Parameters: []CSStackParam{dnsQueryLogGroupsParam(p.DNSQueryLogGroups)}, Steps: steps}})
}

func trailAction(p planInput, short, reason string, regions []string) CompleteSetupAction {
	sort.Strings(regions)
	a := CompleteSetupAction{ID: CSCreateTrail, Component: "cloudtrail", Reason: reason, Regions: regions,
		Chargeable: true, ConsentRequired: true, Consented: p.Consent.CreateTrail, Kind: CSKindQuickCreate,
		Message: "No CloudTrail trail logs management events in " + strings.Join(regions, ", ") +
			", so EventBridge has nothing to forward: launch AuthSec's trail-only stack (one multi-region trail and its bucket; no second event stream)."}
	if reason == RRInsufficientPermissions || reason == RRReadFailed {
		a.Message = "AuthSec could not check the trails in " + strings.Join(regions, ", ") +
			"; if no trail logs management events (read and write) there, launch AuthSec's trail-only stack."
	}
	tc := trailCreation(p.ConnectorID)
	qc := &CSQuickCreate{TemplateVersion: awsdiscovery.ComponentTemplateVersion,
		Creates: "A multi-region CloudTrail trail " + tc.TrailName + " logging management events (read and write, no data events) and " +
			tc.Bucket + ". " + tc.Cost}
	name := awsdiscovery.TrailStackName(short)
	link := CSQuickCreateLink{Region: p.LaunchRegion, StackName: name}
	qc.TemplateURL = p.Config.ComponentTemplateURL(awsdiscovery.TrailTemplateFile)
	switch {
	case qc.TemplateURL == "":
		qc.Reason = setupStr("no published template location is configured (" + envAWSTemplateBaseURL + ")")
	case p.Consent.CreateTrail:
		u, err := awsdiscovery.ComponentQuickCreateURL(awsdiscovery.TrailTemplateFile, p.LaunchRegion, qc.TemplateURL, name,
			map[string]string{"ConnectorId": p.ConnectorID.String()})
		if err != nil {
			qc.Reason = setupStr(err.Error())
		} else {
			link.URL = &u
		}
	}
	qc.Links = []CSQuickCreateLink{link}
	a.QuickCreate = qc
	return a
}

func detectorAction(p planInput, short string, regions []string, required bool) CompleteSetupAction {
	sort.Strings(regions)
	a := CompleteSetupAction{ID: CSEnableGuardDuty, Component: "guardduty", Reason: RRDetectorMissing, Regions: regions,
		Chargeable: true, ConsentRequired: true, Consented: p.Consent.EnableGuardDuty, Kind: CSKindQuickCreate}
	if required {
		a.Message = "GuardDuty findings are forwarded from " + strings.Join(regions, ", ") +
			" but GuardDuty is off there: launch AuthSec's detector stack in each region (GuardDuty charges apply)."
	} else {
		a.Message = "GuardDuty is off in " + strings.Join(regions, ", ") +
			". To receive GuardDuty findings, launch AuthSec's detector stack in each region (GuardDuty charges apply) and forward the findings."
	}
	qc := &CSQuickCreate{TemplateVersion: awsdiscovery.ComponentTemplateVersion,
		Creates: "One GuardDuty detector per region with every optional protection plan off (" +
			strings.Join(awsdiscovery.GuardDutyDetectorDisabledFeatures, ", ") +
			"). GuardDuty charges for its foundational detection from the moment the detector exists; deleting the stack deletes the detector.",
		Links: []CSQuickCreateLink{}}
	qc.TemplateURL = p.Config.ComponentTemplateURL(awsdiscovery.GuardDutyTemplateFile)
	if qc.TemplateURL == "" {
		qc.Reason = setupStr("no published template location is configured (" + envAWSTemplateBaseURL + ")")
	}
	for _, reg := range regions {
		name := awsdiscovery.GuardDutyStackName(short, reg)
		link := CSQuickCreateLink{Region: reg, StackName: name}
		if qc.TemplateURL != "" && p.Consent.EnableGuardDuty {
			u, err := awsdiscovery.ComponentQuickCreateURL(awsdiscovery.GuardDutyTemplateFile, reg, qc.TemplateURL, name,
				map[string]string{"ConnectorId": p.ConnectorID.String()})
			if err != nil {
				qc.Reason = setupStr(err.Error())
			} else {
				link.URL = &u
			}
		}
		qc.Links = append(qc.Links, link)
	}
	a.QuickCreate = qc
	return a
}

func suspendedAction(regions []string) CompleteSetupAction {
	sort.Strings(regions)
	u := awsConsoleHost("aws", regions[0]) + "/guardduty/home?region=" + url.QueryEscape(regions[0]) + "#/settings"
	return CompleteSetupAction{ID: CSEnableGuardDuty, Component: "guardduty", Reason: RRDetectorSuspended, Regions: regions,
		Chargeable: true, Kind: CSKindAWSConsole, ConsoleURL: &u,
		Message: "GuardDuty is suspended in " + strings.Join(regions, ", ") +
			": re-enable the existing detector in the GuardDuty console (Settings). AuthSec never creates a second detector."}
}

func forwardActions(p planInput, es []esStack, launcher *esStack, regions []string) []CompleteSetupAction {
	sort.Strings(regions)
	mk := func(e esStack, regs []string) CompleteSetupAction {
		variant := awsdiscovery.EventStreamVariantRegion
		if e.launcher {
			variant = awsdiscovery.EventStreamVariantStackSet
		}
		steps := []string{
			"Open the stack's Update page in the CloudFormation console (update_url) and choose Update stack.",
			"Choose \"Use existing template\".",
			"Set ForwardGuardDutyFindings to true and keep every other parameter (\"Use existing value\"); for EventSecret keep the existing value -- do not paste a new secret.",
			"Acknowledge the IAM capabilities and submit. A second EventBridge rule then forwards this region's GuardDuty findings to AuthSec.",
		}
		if eventStreamOutdated(e.st.Outputs["TemplateVersion"]) {
			steps[1] = "This stack also needs the current template (see update_event_stream_template): choose \"Replace existing template\" with that URL and make both changes in one update."
		}
		if e.launcher {
			steps = append(steps, "The StackSet passes the value to every region's stack: do not update the region stacks one by one.")
		}
		return CompleteSetupAction{ID: CSForwardGuardDuty, Component: "guardduty", Reason: RRForwardingMissing, Regions: regs,
			Kind: CSKindStackUpdate,
			Message: "GuardDuty is on in " + strings.Join(regs, ", ") + " but its findings are not forwarded to AuthSec: update the event stream stack " +
				e.st.StackName + " with ForwardGuardDutyFindings=true (one EventBridge invocation per finding).",
			StackUpdate: &CSStackUpdate{StackName: e.st.StackName, StackID: e.st.StackID, Region: e.region, Variant: variant,
				ConsoleURL: stackConsoleURL(e.region, e.st.StackName, e.st.StackID), UpdateURL: stackUpdateURL(e.region, e.st.StackID),
				Parameters: []CSStackParam{{Name: "ForwardGuardDutyFindings", Value: "true"}, {Name: "EventSecret", UsePreviousValue: true}},
				Steps:      steps}}
	}
	if launcher != nil {
		return []CompleteSetupAction{mk(*launcher, regions)}
	}
	var out []CompleteSetupAction
	for _, reg := range regions {
		for _, e := range es {
			if !e.launcher && e.region == reg {
				out = append(out, mk(e, []string{reg}))
				break
			}
		}
	}
	return out
}

func bindingActions(base string, b completeSetupBindings) []CompleteSetupAction {
	var out []CompleteSetupAction
	enforcementOn := false
	for _, s := range b.Enforcement {
		if s == "verified" || s == "partial" || s == "verifying" {
			enforcementOn = true
		}
	}
	if !enforcementOn {
		out = append(out, CompleteSetupAction{ID: CSSetUpEnforcement, Component: "enforcement", Reason: CSReasonEnforcementMissing,
			Regions: []string{}, Kind: CSKindExistingFlow, Flow: &CSFlow{Method: http.MethodPost, Path: base + "/enforcement/sessions"},
			Message: "Policy enforcement is not set up: launch AuthSec's enforcement stack from the enforcement flow."})
	}
	remediationOn := false
	for _, s := range b.Remediation {
		if s == "verified" {
			remediationOn = true
		}
	}
	if !remediationOn {
		out = append(out, CompleteSetupAction{ID: CSSetUpRemediation, Component: "remediation", Reason: CSReasonRemediationMissing,
			Regions: []string{}, Kind: CSKindExistingFlow, Flow: &CSFlow{Method: http.MethodPost, Path: "/api/iga/v1/remediations/bindings"},
			Message: "Automated remediation is not set up: set up the remediation role from the remediation flow."})
	}
	return out
}
