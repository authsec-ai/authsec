package services

import (
	"context"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

/* aws_integration_health.go: GET /authsec/discovery/aws/connectors/:id/health
   (P3 health, AS-290; wt/CONTRACT-aws-health.md §H.2-§H.4).

   DECISION P3H-5: health is computed from evidence the other tracks already
   decide, never re-decided here: P1's setup stages and monitoring readiness
   (SetupAndReadiness: the same cached, rate-limited AWS read as GET
   .../event-stream), P2's onboarding request (capability_state as stored),
   the enforcement binding view and the remediation binding. This file only
   maps them to the seven components, adds the one-sentence impact and the
   action's target, and gathers the diagnostics. No credentials, secrets,
   ExternalIds or event payloads appear in it. */

// Health components, in display order.
const (
	HealthAWSAccess   = "aws_access"
	HealthDiscovery   = "discovery"
	HealthCloudTrail  = "cloudtrail"
	HealthEventBridge = "eventbridge"
	HealthGuardDuty   = "guardduty"
	HealthEnforcement = "enforcement"
	HealthRemediation = "remediation"
)

// HealthOrder is the components' display order.
var HealthOrder = []string{HealthAWSAccess, HealthDiscovery, HealthCloudTrail, HealthEventBridge, HealthGuardDuty,
	HealthEnforcement, HealthRemediation}

// Overall health.
const (
	HealthHealthy        = "healthy"
	HealthActionRequired = "action_required"
	HealthUnable         = "unable_to_verify"
	HealthPending        = "pending"
)

// Health-only reasons and actions (P1's vocabulary otherwise).
const (
	RRAssumeFailed           = "assume_failed"
	RRConnectorRemoved       = "connector_removed"
	RRWaitingForStack        = "waiting_for_stack"
	RRBindingVerifying       = "binding_verifying"
	RRSelfTestPartial        = "self_test_partial"
	RRBindingFailed          = "binding_failed"
	RRAssumeDenied           = "assume_denied"
	RALaunchEnforcementStack = "launch_enforcement_stack"
	RACheckEnforcementStack  = "check_enforcement_stack"
	RALaunchRemediationStack = "launch_remediation_stack"
	RACheckRemediationStack  = "check_remediation_stack"
)

// HealthActionTarget is what an action applies to.
type HealthActionTarget struct {
	Kind       string  `json:"kind"` // stack | event_stream_update | aws_console | api | none
	StackName  *string `json:"stack_name"`
	Region     *string `json:"region"`
	Parameter  *string `json:"parameter"`
	ConsoleURL *string `json:"console_url"`
	API        *string `json:"api"`
}

// HealthComponent is one component's verdict.
type HealthComponent struct {
	Status       string              `json:"status"`
	Reason       *string             `json:"reason"`
	Impact       string              `json:"impact"`
	Action       *string             `json:"action"`
	ActionTarget *HealthActionTarget `json:"action_target"`
	Message      *string             `json:"message"`
	Regions      []string            `json:"regions"`
	// GuardDuty only: P1's state, and whether every finding so far was a
	// GuardDuty sample (§H.6).
	GuardDutyState   *string `json:"guardduty_state,omitempty"`
	TestFindingsOnly *bool   `json:"test_findings_only,omitempty"`
}

// HealthNext is the first thing to do.
type HealthNext struct {
	Component    string              `json:"component"`
	Status       string              `json:"status"`
	Reason       *string             `json:"reason"`
	Action       *string             `json:"action"`
	ActionTarget *HealthActionTarget `json:"action_target"`
}

// HealthRead says how fresh the AWS read is.
type HealthRead struct {
	ReadAt         *time.Time `json:"read_at"`
	Basis          string     `json:"basis"`
	Stale          bool       `json:"stale"`
	RefreshRefused *string    `json:"refresh_refused"`
}

// HealthRequest is the connector's P2 onboarding request, as stored.
type HealthRequest struct {
	ID               uuid.UUID                  `json:"id"`
	Status           string                     `json:"status"`
	StackName        string                     `json:"stack_name"`
	RootStackID      *string                    `json:"root_stack_id"`
	TemplateVersion  string                     `json:"template_version"`
	DeploymentRegion string                     `json:"deployment_region"`
	CapabilityState  map[string]*AWSReqCapState `json:"capability_state"`
}

// HealthStack is one AuthSec stack of the connector.
type HealthStack struct {
	Kind            string  `json:"kind"`
	Name            string  `json:"name"`
	Region          *string `json:"region"`
	Status          *string `json:"status"`
	TemplateVersion *string `json:"template_version"`
	StackID         *string `json:"stack_id"`
	ConsoleURL      *string `json:"console_url"`
}

// HealthLastFinding is a region's newest GuardDuty finding: time and type only.
type HealthLastFinding struct {
	At   time.Time `json:"at"`
	Type string    `json:"type"`
	Test bool      `json:"test"`
}

// HealthRegionGuardDuty is GuardDuty's diagnostics in a region.
type HealthRegionGuardDuty struct {
	State               string             `json:"state"`
	DetectorPresent     bool               `json:"detector_present"`
	DetectorStatus      *string            `json:"detector_status"`
	OrgManaged          bool               `json:"org_managed"`
	ForwardingRuleState *string            `json:"forwarding_rule_state"`
	LastFinding         *HealthLastFinding `json:"last_finding"`
}

// HealthRegionTrail is the trail diagnostics in a region.
type HealthRegionTrail struct {
	Logging *bool    `json:"logging"`
	Trails  []string `json:"trails"`
	Status  string   `json:"status"`
	Reason  *string  `json:"reason"`
}

// HealthRegion is one expected region's diagnostics.
type HealthRegion struct {
	Region                 string                    `json:"region"`
	Trail                  HealthRegionTrail         `json:"trail"`
	Rule                   *RuleView                 `json:"rule"`
	Destination            *DestinationView          `json:"destination"`
	Metrics                *awsdiscovery.MetricsFact `json:"metrics"`
	FailedDeliveryCount24h *float64                  `json:"failed_delivery_count_24h"`
	DLQDepth               *float64                  `json:"dlq_depth"`
	LastReceivedAt         *time.Time                `json:"last_received_at"`
	DeliveryState          *string                   `json:"delivery_state"`
	GuardDuty              HealthRegionGuardDuty     `json:"guardduty"`
}

// HealthStream is the event stream's counters.
type HealthStream struct {
	State               string         `json:"state"`
	LastReceivedAt      *time.Time     `json:"last_received_at"`
	LastEventTime       *time.Time     `json:"last_event_time"`
	ReceivedCount       int64          `json:"received_count"`
	RejectedCount       int64          `json:"rejected_count"`
	LastDeliveryAttempt *IngestAttempt `json:"last_delivery_attempt"`
}

// HealthBinding is a writer binding's verification.
type HealthBinding struct {
	State           string     `json:"state"`
	TemplateVersion *string    `json:"template_version"`
	VerifiedAt      *time.Time `json:"verified_at"`
	LastSelfTestAt  *time.Time `json:"last_self_test_at,omitempty"`
	Failing         []string   `json:"failing,omitempty"`
}

// HealthDiagnostics are the expandable details (§H.4).
type HealthDiagnostics struct {
	Layout      string         `json:"layout"` // integration | separate
	Stacks      []HealthStack  `json:"stacks"`
	Regions     []HealthRegion `json:"regions"`
	Stream      HealthStream   `json:"stream"`
	Enforcement HealthBinding  `json:"enforcement"`
	Remediation HealthBinding  `json:"remediation"`
}

// AWSIntegrationHealth is GET .../health.
type AWSIntegrationHealth struct {
	ConnectorID uuid.UUID                  `json:"connector_id"`
	AccountID   string                     `json:"account_id"`
	Overall     string                     `json:"overall"`
	Read        HealthRead                 `json:"read"`
	Components  map[string]HealthComponent `json:"components"`
	Order       []string                   `json:"order"`
	Next        *HealthNext                `json:"next"`
	Diagnostics HealthDiagnostics          `json:"diagnostics"`
	Request     *HealthRequest             `json:"request"`
	LastTest    *ConnectionTestView        `json:"last_test"`
	// SetupRefusals: what AWS refused AuthSec's setup role during the
	// stack's last operation. It changes no component: they say what works.
	SetupRefusals *SetupRefusals `json:"setup_refusals,omitempty"`
}

// healthFacts is everything the decision reads (filled from the database
// and P1; pure from here on, so tests can drive it).
type healthFacts struct {
	view        AgentEventStreamView
	delivery    StreamDelivery
	setup       EventStreamSetup
	readiness   MonitoringReadiness
	stacks      map[string]stackRead
	fault       *awsdiscovery.ReadFault
	conn        models.CloudConnector
	enforcement EnforcementBindingView
	remediation *RemediationBinding
	request     *awsOnbRequest
	gdLast      map[string]HealthLastFinding
	gdReal      bool
	gdAny       bool
	deploy      EventStreamDeploy
	attempt     *IngestAttempt
}

// Health is GET .../health.
func (s *AgentRuntimeIngestService) Health(ctx context.Context, ws, connectorID uuid.UUID, refresh bool) (*AWSIntegrationHealth, error) {
	var f healthFacts
	var err error
	if f.view, err = s.Get(ctx, ws, connectorID); err != nil {
		return nil, err
	}
	if f.delivery, err = s.Delivery(ctx, ws, connectorID); err != nil {
		return nil, err
	}
	if f.setup, f.readiness, f.stacks, err = s.SetupAndReadiness(ctx, ws, connectorID, f.view, f.delivery, refresh); err != nil {
		return nil, err
	}
	if p := monitoringProbe(); p != nil {
		if snap := p.Cached(ws, connectorID); snap != nil {
			f.fault = snap.Fault
		}
	}
	err = tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		if err := tx.Select("id", "workspace_id", "provider", "scope_id", "status", "attrs").
			Where("workspace_id = ? AND id = ? AND provider = ?", ws, connectorID, models.CloudProviderAWS).Take(&f.conn).Error; err != nil {
			return err
		}
		b, err := (&EnforcementBindingService{}).liveBinding(tx, ws, connectorID, false)
		if err != nil {
			return err
		}
		f.enforcement = viewOf(&f.conn, b)
		// TENANT-EXEMPT: the 450 schema check reads the Postgres catalog only.
		if ok, _ := AWSUnifiedOnboardingSchema(s.db); ok {
			var reqs []awsOnbRequest
			if err := tx.Where("workspace_id = ? AND connector_id = ?", ws, connectorID).Order("created_at DESC").Limit(1).
				Find(&reqs).Error; err != nil {
				return err
			}
			if len(reqs) == 1 {
				f.request = &reqs[0]
			}
		}
		return s.guardDutyFacts(tx, ws, connectorID, &f)
	})
	if err != nil {
		return nil, err
	}
	if f.remediation, err = liveRemediationBinding(ctx, s.db, ws, connectorID); err != nil {
		return nil, err
	}
	launch := defaultLaunchRegion
	if f.request != nil && f.request.DeploymentRegion != "" {
		launch = f.request.DeploymentRegion
	}
	f.deploy = WithDeployOffers(BuildEventStreamDeployWith(connectorID, launch, "", EventStreamDeployChoices{}), f.readiness, f.stacks)
	f.attempt = s.LastIngestAttempt(connectorID.String())
	h := decideHealth(f)
	if h.SetupRefusals, err = setupRefusals(ctx, s.db, ws, connectorID); err != nil {
		return nil, err
	}
	// TENANT-EXEMPT: the 455 schema check reads the Postgres catalog only.
	if ok, _ := ConnectionTestStatus(s.db); ok {
		rows, err := s.recentConnTests(ctx, ws, connectorID, 1)
		if err != nil {
			return nil, err
		}
		if len(rows) == 1 {
			v := rows[0].view()
			h.LastTest = &v
		}
	}
	return h, nil
}

// guardDutyFacts reads each region's newest finding and whether any real
// (not sample) finding arrived.
func (s *AgentRuntimeIngestService) guardDutyFacts(tx *gorm.DB, ws, connectorID uuid.UUID, f *healthFacts) error {
	f.gdLast = map[string]HealthLastFinding{}
	// TENANT-EXEMPT: the 271-272 schema check reads the Postgres catalog only.
	if ok, _ := AgentAlertsStatus(s.db); !ok {
		return nil
	}
	sampleCol := "false"
	if guardDutySampleColumn(s.db) {
		sampleCol = "sample"
	}
	var rows []struct {
		Region       string
		FindingType  string
		AWSUpdatedAt time.Time
		Sample       bool
	}
	// TENANT-EXEMPT: runs inside the caller's tenancy.InWorkspace/InWorkspaceRead transaction (RLS, app.workspace_id set); workspace_id and connector bound.
	if err := tx.Raw(`SELECT DISTINCT ON (region) region, finding_type, aws_updated_at, `+sampleCol+` AS sample
	                    FROM agent_guardduty_finding WHERE workspace_id = ? AND connector_id = ?
	                   ORDER BY region, aws_updated_at DESC`, ws, connectorID).Scan(&rows).Error; err != nil {
		return err
	}
	for _, r := range rows {
		f.gdAny = true
		f.gdLast[r.Region] = HealthLastFinding{At: r.AWSUpdatedAt.UTC(), Type: r.FindingType, Test: r.Sample}
	}
	var real []int
	// TENANT-EXEMPT: runs inside the caller's tenancy.InWorkspace/InWorkspaceRead transaction (RLS, app.workspace_id set); workspace_id and connector bound.
	if err := tx.Raw(`SELECT 1 FROM agent_guardduty_finding WHERE workspace_id = ? AND connector_id = ? AND NOT `+sampleCol+` LIMIT 1`,
		ws, connectorID).Scan(&real).Error; err != nil {
		return err
	}
	f.gdReal = len(real) > 0
	return nil
}

/* -------------------------------- decision -------------------------------- */

func healthStr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func stageOf(setup EventStreamSetup, name string) *EventStreamSetupStage {
	for i := range setup.Stages {
		if setup.Stages[i].Stage == name {
			return &setup.Stages[i]
		}
	}
	return nil
}

// healthImpacts: one sentence per component and status.
var healthImpacts = map[string]map[string]string{
	HealthAWSAccess: {
		CompReady:          "AuthSec can sign in to this account with the discovery role.",
		CompActionRequired: "AuthSec cannot sign in to this account, so inventory, scans and monitoring checks stop.",
		CompPending:        "AuthSec has not verified the discovery role yet, so nothing is read from this account.",
		CompUnable:         "AuthSec cannot confirm that it can sign in to this account.",
	},
	HealthDiscovery: {
		CompReady:          "The account's identities, resources and permissions are inventoried.",
		CompActionRequired: "The inventory is missing or out of date, so identities and access paths may be missing.",
		CompPending:        "The first inventory is not complete yet, so identities and access paths are still missing.",
		CompUnable:         "AuthSec cannot confirm that the inventory is current.",
	},
	HealthCloudTrail: {
		CompReady:          "CloudTrail records this account's management events for AuthSec.",
		CompActionRequired: "Without a trail logging management events, no API activity reaches AuthSec: no live detections and no proof that a stop worked.",
		CompPending:        "CloudTrail coverage is being set up; API activity may not reach AuthSec yet.",
		CompUnable:         "AuthSec cannot confirm that CloudTrail records management events, so live detections may be missing.",
		CompNotSelected:    "Live monitoring is not set up, so AuthSec sees no API activity in real time.",
	},
	HealthEventBridge: {
		CompReady:          "API activity is delivered to AuthSec in real time.",
		CompActionRequired: "Events do not reach AuthSec, so detections and proof that a stop worked are delayed or missing.",
		CompPending:        "Delivery is being set up; no events reach AuthSec yet.",
		CompUnable:         "AuthSec cannot confirm that events are delivered to it.",
		CompNotSelected:    "Live monitoring is not set up, so AuthSec sees no API activity in real time.",
	},
	HealthGuardDuty: {
		CompReady:          "GuardDuty findings reach AuthSec and raise alerts.",
		CompActionRequired: "GuardDuty findings do not reach AuthSec, so its threat detections raise no alerts here.",
		CompPending:        "GuardDuty forwarding is being set up.",
		CompUnable:         "AuthSec cannot confirm GuardDuty's state in this account.",
		CompNotSelected:    "GuardDuty findings are not forwarded; AuthSec relies on its own detections.",
	},
	HealthEnforcement: {
		CompReady:          "AuthSec can apply access policies and stops in this account.",
		CompActionRequired: "Access policies and stops cannot be applied, or only partly, in this account.",
		CompPending:        "Enforcement is being set up; access policies and stops cannot be applied yet.",
		CompUnable:         "AuthSec cannot confirm that enforcement works in this account.",
		CompNotSelected:    "Enforcement is off: AuthSec can recommend access policies and stops but not apply them.",
	},
	HealthRemediation: {
		CompReady:          "AuthSec can apply approved fixes that remove access.",
		CompActionRequired: "Approved fixes cannot be applied; they are prepared as changes for you to apply.",
		CompPending:        "Remediation is being set up; fixes are prepared as changes until it is verified.",
		CompUnable:         "AuthSec cannot confirm that remediation works in this account.",
		CompNotSelected:    "Remediation is off: fixes are prepared as changes for you to apply.",
	},
}

func component(name, status, reason, action, message string, regions []string) HealthComponent {
	c := HealthComponent{Status: status, Reason: healthStr(reason), Action: healthStr(action), Message: healthStr(message),
		Regions: regions, Impact: healthImpacts[name][status]}
	if c.Regions == nil {
		c.Regions = []string{}
	}
	if c.Impact == "" {
		c.Impact = healthImpacts[name][CompActionRequired]
	}
	return c
}

// stageStatus maps a setup stage state to a component status.
func stageStatus(state string) string {
	switch state {
	case SetupDone:
		return CompReady
	case SetupFailed, SetupSilent:
		return CompActionRequired
	case SetupUnknown:
		return CompUnable
	case SetupInProgress:
		return CompPending
	}
	return CompPending
}

func notReadyRegions(regs []ComponentRegion) []string {
	out := []string{}
	for _, r := range regs {
		if r.Status != CompReady && r.Status != CompNotSelected {
			out = append(out, r.Region)
		}
	}
	return out
}

func decideHealth(f healthFacts) *AWSIntegrationHealth {
	h := &AWSIntegrationHealth{ConnectorID: f.view.ConnectorID, AccountID: f.view.AccountID, Order: HealthOrder,
		Components: map[string]HealthComponent{}}
	r := f.readiness
	h.Read = HealthRead{ReadAt: r.ReadAt, Basis: r.Basis, Stale: r.Stale, RefreshRefused: r.RefreshRefused}
	streamOn := f.view.State == AgentEventStreamActive
	attrs := f.conn.AWSAttrs()

	// AWS access.
	switch st := stageOf(f.setup, SetupStageRoleVerified); {
	case f.conn.Status == models.CloudConnectorRevoked:
		h.Components[HealthAWSAccess] = component(HealthAWSAccess, CompActionRequired, RRConnectorRemoved, "",
			"The integration was removed; AuthSec no longer reads this account.", nil)
	case f.fault != nil && f.fault.Call == "sts:AssumeRole":
		h.Components[HealthAWSAccess] = component(HealthAWSAccess, CompActionRequired, RRAssumeFailed, RACheckDiscoveryRole,
			"AuthSec could not open a session with the discovery role on its last read.", nil)
	case st == nil || st.State == SetupDone:
		h.Components[HealthAWSAccess] = component(HealthAWSAccess, CompReady, "", "", "", nil)
	case st.State == SetupFailed:
		h.Components[HealthAWSAccess] = component(HealthAWSAccess, CompActionRequired, RRRoleNotVerified, RACheckDiscoveryRole, derefStr(st.Reason), nil)
	default:
		h.Components[HealthAWSAccess] = component(HealthAWSAccess, stageStatus(st.State), RRRoleNotVerified, "", derefStr(st.Reason), nil)
	}

	// Discovery.
	{
		st := stageOf(f.setup, SetupStageFirstScan)
		c := component(HealthDiscovery, CompReady, "", "", "", nil)
		if st != nil && st.State != SetupDone {
			c = component(HealthDiscovery, stageStatus(st.State), derefStr(st.ReasonCode), derefStr(st.Action), derefStr(st.Reason), nil)
			if st.State == SetupPending {
				c.Status, c.Impact = CompPending, healthImpacts[HealthDiscovery][CompPending]
			}
		}
		if c.Status == CompReady {
			var denied []string
			for _, comp := range []ComponentReadiness{r.Components.CloudTrail, r.Components.EventBridge, r.Components.GuardDuty} {
				for _, reg := range comp.Regions {
					if derefStr(reg.ReasonCode) == RRInsufficientPermissions {
						denied = append(denied, reg.Region)
					}
				}
			}
			if len(denied) > 0 {
				c = component(HealthDiscovery, CompActionRequired, RRInsufficientPermissions, RAUpdateDiscoveryStack,
					"The discovery role may not read the monitoring setup; update the discovery stack to template "+
						awsdiscovery.MonitoringReadsTemplateVersion+" or later.", uniqueSorted(denied))
				c.Impact = "AuthSec cannot check the monitoring setup (trails, EventBridge, GuardDuty) until the discovery stack is updated."
			}
		}
		h.Components[HealthDiscovery] = c
	}

	// CloudTrail.
	if !streamOn {
		h.Components[HealthCloudTrail] = component(HealthCloudTrail, CompNotSelected, RRStreamNotEnabled, "", "", nil)
	} else {
		ct := r.Components.CloudTrail
		h.Components[HealthCloudTrail] = component(HealthCloudTrail, ct.Status, derefStr(ct.ReasonCode), derefStr(ct.Action),
			firstRegionMessage(ct.Regions), notReadyRegions(ct.Regions))
	}

	// EventBridge.
	{
		var c HealthComponent
		sl := stageOf(f.setup, SetupStageStackLaunched)
		ev := stageOf(f.setup, SetupStageEventsReceived)
		eb := r.Components.EventBridge
		switch {
		case !streamOn:
			c = component(HealthEventBridge, CompNotSelected, RRStreamNotEnabled, RACreateEventSecret,
				"The event stream is not enabled for this integration.", nil)
		case sl != nil && sl.State != SetupDone:
			status := stageStatus(sl.State)
			if sl.State == SetupPending || sl.State == SetupPartial {
				status = CompActionRequired
			}
			regs := []string{}
			for _, reg := range sl.Regions {
				if reg.Expected && reg.State != SetupDone {
					regs = append(regs, reg.Region)
				}
			}
			c = component(HealthEventBridge, status, derefStr(sl.ReasonCode), derefStr(sl.Action), derefStr(sl.Reason), regs)
		case eb.Status != CompReady:
			c = component(HealthEventBridge, eb.Status, derefStr(eb.ReasonCode), derefStr(eb.Action), firstRegionMessage(eb.Regions),
				notReadyRegions(eb.Regions))
		case ev != nil && ev.State == SetupSilent:
			c = component(HealthEventBridge, CompActionRequired, RREventsSilent, RACheckDelivery, derefStr(ev.Reason), nil)
		case ev != nil && ev.State != SetupDone && derefStr(ev.ReasonCode) == RRAwaitingFirstEvent:
			c = component(HealthEventBridge, CompReady, RRAwaitingFirstEvent, RAWaitForEvents, derefStr(ev.Reason), nil)
			c.Impact = "Everything is in place; the first event arrives after the next API call in the account."
		default:
			c = component(HealthEventBridge, CompReady, "", "", "", nil)
		}
		h.Components[HealthEventBridge] = c
	}

	// GuardDuty.
	{
		gd := r.GuardDuty
		status := gdComponentStatus(gd.State)
		if !streamOn {
			status = CompNotSelected
		}
		regs := []string{}
		for _, reg := range gd.Regions {
			if s := gdComponentStatus(reg.State); s != CompReady && s != CompNotSelected {
				regs = append(regs, reg.Region)
			}
		}
		c := component(HealthGuardDuty, status, derefStr(gd.ReasonCode), derefStr(gd.Action), "", regs)
		c.GuardDutyState = healthStr(gd.State)
		if f.gdAny && !f.gdReal {
			t := true
			c.TestFindingsOnly = &t
			if status == CompReady {
				c.Impact = "Only GuardDuty sample findings (labelled TEST) have arrived; real findings will raise alerts."
			}
		} else if f.gdAny {
			t := false
			c.TestFindingsOnly = &t
		}
		h.Components[HealthGuardDuty] = c
	}

	// Enforcement.
	{
		e := f.enforcement
		var c HealthComponent
		switch e.State {
		case "off", models.EnforcementBindingRevoked:
			c = component(HealthEnforcement, CompNotSelected, "", "", "", nil)
		case models.EnforcementBindingPending:
			c = component(HealthEnforcement, CompPending, RRWaitingForStack, RALaunchEnforcementStack,
				"Waiting for the enforcement stack to report back.", nil)
		case models.EnforcementBindingVerifying:
			c = component(HealthEnforcement, CompPending, RRBindingVerifying, "", "The enforcement role is being verified.", nil)
		case models.EnforcementBindingVerified:
			c = component(HealthEnforcement, CompReady, "", "", "", nil)
		case models.EnforcementBindingPartial:
			c = component(HealthEnforcement, CompActionRequired, RRSelfTestPartial, RACheckEnforcementStack,
				"The enforcement self-test failed for: "+strings.Join(e.Failing, ", ")+".", nil)
		default:
			c = component(HealthEnforcement, CompActionRequired, RRBindingFailed, RACheckEnforcementStack, e.LastError, nil)
		}
		h.Components[HealthEnforcement] = c
	}

	// Remediation.
	{
		b := f.remediation
		var c HealthComponent
		switch {
		case b == nil || b.State == RemediationBindingRevoked:
			c = component(HealthRemediation, CompNotSelected, "", "", "", nil)
		case b.State == RemediationBindingVerified:
			c = component(HealthRemediation, CompReady, "", "", "", nil)
		case b.State == RemediationBindingError:
			c = component(HealthRemediation, CompActionRequired, RRAssumeDenied, RACheckRemediationStack, b.LastError, nil)
		default:
			c = component(HealthRemediation, CompPending, RRWaitingForStack, RALaunchRemediationStack,
				"Waiting for the remediation stack to report back.", nil)
		}
		h.Components[HealthRemediation] = c
	}

	// Action targets.
	for name, c := range h.Components {
		if c.Action != nil {
			c.ActionTarget = healthTarget(*c.Action, name, c.Regions, f, attrs)
			h.Components[name] = c
		}
	}

	// Overall and next.
	rank := map[string]int{CompActionRequired: 3, CompUnable: 2, CompPending: 1}
	best := 0
	for _, name := range HealthOrder {
		c := h.Components[name]
		if rank[c.Status] > best {
			best = rank[c.Status]
			h.Next = &HealthNext{Component: name, Status: c.Status, Reason: c.Reason, Action: c.Action, ActionTarget: c.ActionTarget}
		}
	}
	switch best {
	case 3:
		h.Overall = HealthActionRequired
	case 2:
		h.Overall = HealthUnable
	case 1:
		h.Overall = HealthPending
	default:
		h.Overall = HealthHealthy
	}

	h.Diagnostics = healthDiagnostics(f, attrs)
	if f.request != nil {
		h.Request = &HealthRequest{ID: f.request.ID, Status: f.request.Status, StackName: f.request.StackName,
			RootStackID: f.request.RootStackID, TemplateVersion: f.request.TemplateVersion,
			DeploymentRegion: f.request.DeploymentRegion, CapabilityState: f.request.capStates()}
	}
	return h
}

func firstRegionMessage(regs []ComponentRegion) string {
	for _, r := range regs {
		if r.Status != CompReady && r.Message != nil {
			return *r.Message
		}
	}
	return ""
}

func uniqueSorted(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// stackNameRegion reads a stack ARN's name and region.
func stackNameRegion(stackID string) (name, region string) {
	p := strings.Split(stackID, ":")
	if len(p) >= 6 && p[0] == "arn" {
		region = p[3]
		if rest := strings.TrimPrefix(p[5], "stack/"); rest != p[5] {
			name, _, _ = strings.Cut(rest, "/")
		}
	}
	return name, region
}

func stackTarget(name, region, stackID string) *HealthActionTarget {
	t := &HealthActionTarget{Kind: "stack", StackName: healthStr(name), Region: healthStr(region)}
	switch {
	case stackID != "":
		t.ConsoleURL = healthStr(awsConsoleStack(partitionOfARN(stackID), region, stackID))
	case name != "" && region != "":
		t.ConsoleURL = healthStr(awsConsoleStackSearch("aws", region, name))
	}
	return t
}

// eventStackOf is the event stream stack (launcher first) of a region.
func eventStackOf(f healthFacts, region string) *awsdiscovery.StackStatus {
	sr, ok := f.stacks[region]
	if !ok || sr.Err != nil {
		return nil
	}
	if sr.Status.Launcher != nil && sr.Status.Launcher.State != awsdiscovery.StackNotFound {
		return sr.Status.Launcher
	}
	if sr.Status.State != awsdiscovery.StackNotFound {
		s := sr.Status
		return &s
	}
	return nil
}

func healthTarget(action, component string, regions []string, f healthFacts, attrs models.AWSConnectorAttrs) *HealthActionTarget {
	base := "/authsec/discovery/aws/connectors/" + f.view.ConnectorID.String()
	region := ""
	if len(regions) > 0 {
		region = regions[0]
	}
	switch action {
	case RAConfigureCloudTrail:
		if es := f.deploy.Trail.ExistingStack; es != nil {
			return &HealthActionTarget{Kind: "event_stream_update", StackName: healthStr(es.Name), Region: healthStr(es.Region),
				Parameter: healthStr("CreateTrail"), ConsoleURL: healthStr(es.ConsoleURL), API: healthStr(base + "/event-stream?create_trail=true")}
		}
		return &HealthActionTarget{Kind: "api", Parameter: healthStr("CreateTrail"), API: healthStr(base + "/event-stream?create_trail=true")}
	case RAForwardGuardDuty:
		t := &HealthActionTarget{Kind: "api", Parameter: healthStr("ForwardGuardDutyFindings"), API: healthStr(base + "/event-stream?forward_guardduty=true")}
		if es := f.deploy.GuardDuty.ExistingStack; es != nil {
			t.Kind, t.StackName, t.Region, t.ConsoleURL = "event_stream_update", healthStr(es.Name), healthStr(es.Region), healthStr(es.ConsoleURL)
		}
		return t
	case RAEnableGuardDuty:
		if region == "" {
			region = defaultLaunchRegion
		}
		return &HealthActionTarget{Kind: "aws_console", Region: healthStr(region),
			ConsoleURL: healthStr(awsConsoleHost("aws", region) + "/guardduty/home?region=" + url.QueryEscape(region))}
	case RAStartLogging, RAIncludeManagementEvents:
		if region == "" {
			region = defaultLaunchRegion
		}
		return &HealthActionTarget{Kind: "aws_console", Region: healthStr(region),
			ConsoleURL: healthStr(awsConsoleHost("aws", region) + "/cloudtrail/home?region=" + url.QueryEscape(region) + "#/trails")}
	case RAUpdateEventStack, RACheckEventSecret, RAEnableRule, RACheckDelivery:
		if region == "" {
			for _, r := range f.delivery.ExpectedRegions {
				if eventStackOf(f, r) != nil {
					region = r
					break
				}
			}
		}
		if st := eventStackOf(f, region); st != nil {
			return stackTarget(st.StackName, region, st.StackID)
		}
		return &HealthActionTarget{Kind: "api", Region: healthStr(region), API: healthStr(base + "/event-stream")}
	case RAUpdateDiscoveryStack, RACheckDiscoveryRole:
		if attrs.StackID != "" {
			name, reg := stackNameRegion(attrs.StackID)
			return stackTarget(name, reg, attrs.StackID)
		}
		return &HealthActionTarget{Kind: "none"}
	case RARunScan:
		return &HealthActionTarget{Kind: "api", API: healthStr(base + "/scan")}
	case RACreateEventSecret, RALaunchEventStack:
		return &HealthActionTarget{Kind: "api", Region: healthStr(region), API: healthStr(base + "/event-stream")}
	case RAWaitForEvents:
		return &HealthActionTarget{Kind: "none"}
	}
	return &HealthActionTarget{Kind: "none"}
}

func healthDiagnostics(f healthFacts, attrs models.AWSConnectorAttrs) HealthDiagnostics {
	d := HealthDiagnostics{Layout: "separate", Stacks: []HealthStack{}, Regions: []HealthRegion{}}
	if f.request != nil && f.request.RootStackID != nil && *f.request.RootStackID != "" {
		d.Layout = "integration"
		name, region := stackNameRegion(*f.request.RootStackID)
		if name == "" {
			name = f.request.StackName
		}
		d.Stacks = append(d.Stacks, HealthStack{Kind: "integration", Name: name, Region: healthStr(region),
			TemplateVersion: healthStr(f.request.TemplateVersion), StackID: f.request.RootStackID,
			ConsoleURL: healthStr(awsConsoleStack(partitionOfARN(*f.request.RootStackID), region, *f.request.RootStackID))})
	}
	if attrs.StackID != "" {
		name, region := stackNameRegion(attrs.StackID)
		d.Stacks = append(d.Stacks, HealthStack{Kind: "discovery", Name: name, Region: healthStr(region),
			TemplateVersion: healthStr(attrs.TemplateVersion), StackID: healthStr(attrs.StackID),
			ConsoleURL: healthStr(awsConsoleStack(partitionOfARN(attrs.StackID), region, attrs.StackID))})
	}
	seen := map[string]bool{}
	addStack := func(kind, region string, st awsdiscovery.StackStatus) {
		if st.State == awsdiscovery.StackNotFound || st.StackName == "" || seen[st.StackName+"/"+region] {
			return
		}
		seen[st.StackName+"/"+region] = true
		hs := HealthStack{Kind: kind, Name: st.StackName, Region: healthStr(region), Status: healthStr(st.StackStatus),
			TemplateVersion: healthStr(st.Outputs["TemplateVersion"]), StackID: healthStr(st.StackID)}
		if st.StackID != "" {
			hs.ConsoleURL = healthStr(awsConsoleStack(partitionOfARN(st.StackID), region, st.StackID))
		} else {
			hs.ConsoleURL = healthStr(awsConsoleStackSearch("aws", region, st.StackName))
		}
		d.Stacks = append(d.Stacks, hs)
	}
	regions := append([]string(nil), f.delivery.ExpectedRegions...)
	sort.Strings(regions)
	for _, region := range regions {
		if sr, ok := f.stacks[region]; ok && sr.Err == nil {
			if sr.Status.Launcher != nil {
				addStack("event_stream_launcher", region, *sr.Status.Launcher)
			}
			addStack("event_stream", region, sr.Status)
		}
	}
	if e := f.enforcement; e.BindingID != nil {
		d.Stacks = append(d.Stacks, HealthStack{Kind: "enforcement", Name: e.StackName, TemplateVersion: healthStr(e.TemplateVersion)})
	}
	if b := f.remediation; b != nil {
		d.Stacks = append(d.Stacks, HealthStack{Kind: "remediation", Name: awsdiscovery.RemediationStackName(RemediationSuffix(b.ID)),
			TemplateVersion: healthStr(b.TemplateVersion)})
	}

	trailOf := map[string]ComponentRegion{}
	for _, r := range f.readiness.Components.CloudTrail.Regions {
		trailOf[r.Region] = r
	}
	ebOf := map[string]ComponentRegion{}
	for _, r := range f.readiness.Components.EventBridge.Regions {
		ebOf[r.Region] = r
	}
	gdOf := map[string]GuardDutyRegion{}
	for _, r := range f.readiness.GuardDuty.Regions {
		gdOf[r.Region] = r
	}
	delOf := map[string]StreamRegionState{}
	for _, r := range f.delivery.Regions {
		delOf[r.Region] = r
	}
	for _, region := range regions {
		hr := HealthRegion{Region: region}
		if t, ok := trailOf[region]; ok {
			hr.Trail = HealthRegionTrail{Status: t.Status, Reason: t.ReasonCode, Trails: []string{}}
			if len(t.Trails) > 0 {
				logging := false
				for _, tv := range t.Trails {
					hr.Trail.Trails = append(hr.Trail.Trails, tv.Name)
					logging = logging || (tv.Logging != nil && *tv.Logging)
				}
				hr.Trail.Logging = &logging
			} else if derefStr(t.ReasonCode) == RRCloudTrailMissing {
				no := false
				hr.Trail.Logging = &no
			}
		} else {
			hr.Trail = HealthRegionTrail{Status: CompUnable, Trails: []string{}}
		}
		if e, ok := ebOf[region]; ok {
			hr.Rule, hr.Destination, hr.Metrics = e.Rule, e.Destination, e.Metrics
			if m := e.Metrics; m != nil {
				failed := m.Failed + m.SentToDLQ
				hr.FailedDeliveryCount24h = &failed
				hr.DLQDepth = m.DLQVisible
			}
		}
		if s, ok := delOf[region]; ok {
			hr.LastReceivedAt, hr.DeliveryState = s.LastReceivedAt, healthStr(s.State)
		}
		if g, ok := gdOf[region]; ok {
			hr.GuardDuty = HealthRegionGuardDuty{State: g.State, DetectorPresent: g.Detector.Present, DetectorStatus: g.Detector.Status,
				OrgManaged: g.Detector.OrgManaged, ForwardingRuleState: g.Forwarding.RuleState}
		}
		if lf, ok := f.gdLast[region]; ok {
			l := lf
			hr.GuardDuty.LastFinding = &l
		}
		d.Regions = append(d.Regions, hr)
	}
	v := f.view
	d.Stream = HealthStream{State: v.State, LastReceivedAt: v.LastReceivedAt, LastEventTime: v.LastEventTime,
		ReceivedCount: v.ReceivedCount, RejectedCount: v.RejectedCount, LastDeliveryAttempt: f.attempt}
	e := f.enforcement
	d.Enforcement = HealthBinding{State: e.State, TemplateVersion: healthStr(e.TemplateVersion), VerifiedAt: e.VerifiedAt,
		LastSelfTestAt: e.LastSelfTestAt, Failing: e.Failing}
	d.Remediation = HealthBinding{State: "off"}
	if b := f.remediation; b != nil {
		d.Remediation = HealthBinding{State: b.State, TemplateVersion: healthStr(b.TemplateVersion), VerifiedAt: b.VerifiedAt}
	}
	return d
}

// annotateGuardDutyTests marks each readiness GuardDuty region whose newest
// stored finding is a sample (P3 health §H.6). Best effort: nothing is
// marked on a read error or without migration 456.
func (s *AgentRuntimeIngestService) annotateGuardDutyTests(ctx context.Context, ws, connectorID uuid.UUID, r *MonitoringReadiness) {
	if len(r.GuardDuty.Regions) == 0 || s.db == nil || !guardDutySampleColumn(s.db) {
		return
	}
	var f healthFacts
	if err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		return s.guardDutyFacts(tx, ws, connectorID, &f)
	}); err != nil {
		return
	}
	for i := range r.GuardDuty.Regions {
		if lf, ok := f.gdLast[r.GuardDuty.Regions[i].Region]; ok {
			t := lf.Test
			r.GuardDuty.Regions[i].LastFindingTest = &t
		}
	}
}

// AWSHealthCapabilities is /capabilities aws_health: health serves wherever
// the event stream API does; the test needs migration 455.
func AWSHealthCapabilities(db *gorm.DB) map[string]any {
	ok, reason := NewAgentRuntimeIngestService(db).Available()
	tok, treason := ConnectionTestStatus(db)
	return map[string]any{"available": ok, "reason": nullable(reason),
		"connection_test": map[string]any{"available": ok && tok, "reason": nullable(treason)}}
}
