package services

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/internal/vault"
	"github.com/authsec-ai/authsec/models"
)

/* aws_onboarding_request.go: the AWS unified onboarding request (P2 core,
   AS-275..AS-284; wt/DESIGN-aws-unified-onboarding.md §2-§6,
   wt/CONTRACT-aws-unified.md).

   One durable request per "Connect AWS": the capabilities chosen and the
   consents, a reserved connector id (the connector is inserted with it), the
   reserved enforcement and remediation binding ids (the children's
   NameSuffixes derive from them, so the existing role-name checks hold), three
   ExternalIds in Vault, and -- when live monitoring is chosen -- the pending
   event secret as a hash and prefix. ONE Quick Create link launches the parent
   stack; each child's registration names the request (RequestId) and moves it
   (aws_onboarding_callback.go); the reconcile job settles it
   (aws_onboarding_reconcile.go).

   Secrets:
     - ExternalIds: Vault <ws>/aws-onboarding/<request>/{discovery,enforcement,
       remediation}; the row keeps external_id_ref and a keyed hash of each
       (callback lookup). Only the creator's view carries the launch link.
     - The pending event secret is shown once (create, regenerate) and kept as
       sha256 + prefix on this row only. The ingest reads agent_event_stream
       only, so it authenticates nothing until the discovery callback promotes
       it in the transaction that inserts the connector. Never in a URL, a log
       line, an audit payload, a view or an idempotency replay.
     - Expiry, cancel and failure clear the pending hash and destroy the
       ExternalIds no binding adopted. */

// Request states (contract §A.4).
const (
	AWSReqDraft                 = "draft"
	AWSReqAwaiting              = "awaiting_aws_deployment"
	AWSReqDeploying             = "deploying"
	AWSReqVerifyingAccount      = "verifying_account"
	AWSReqProvisioning          = "provisioning"
	AWSReqVerifyingCapabilities = "verifying_capabilities"
	AWSReqReady                 = "ready"
	AWSReqPartiallyReady        = "partially_ready"
	AWSReqActionRequired        = "action_required"
	AWSReqFailed                = "failed"
	AWSReqExpired               = "expired"
	AWSReqCancelled             = "cancelled"
)

// Capability statuses (contract §A.5).
const (
	CapNotSelected    = "not_selected"
	CapPending        = "pending"
	CapProvisioning   = "provisioning"
	CapReady          = "ready"
	CapActionRequired = "action_required"
	CapFailed         = "failed"
	CapUnable         = "unable_to_verify"
)

// Capability names.
const (
	CapDiscovery      = "discovery"
	CapLiveMonitoring = "live_monitoring"
	CapCloudTrail     = "cloudtrail"
	CapGuardDuty      = "guardduty"
	CapEnforcement    = "enforcement"
	CapRemediation    = "remediation"
)

var awsReqCapabilityOrder = []string{CapDiscovery, CapLiveMonitoring, CapCloudTrail, CapGuardDuty, CapEnforcement, CapRemediation}

// Error codes of the request routes and callbacks (contract §A.1, §A.2, §B.8).
const (
	AWSReqCodeUnavailable           = "aws_unified_onboarding_unavailable"
	AWSReqCodeDiscoveryRequired     = "discovery_required"
	AWSReqCodeEnforcementUnavail    = "enforcement_unavailable"
	AWSReqCodeRemediationUnavail    = "remediation_unavailable"
	AWSReqCodeIdempotencyConflict   = "idempotency_conflict"
	AWSReqCodeNotCreator            = "not_request_creator"
	AWSReqCodeSecretNotRegenerable  = "secret_not_regenerable"
	AWSReqCodeMonitoringNotSelected = "monitoring_not_requested"
	AWSReqCodeNotCancellable        = "request_not_cancellable"
	AWSReqCodeTerminal              = "request_terminal"
	AWSReqCodeExpired               = "request_expired"
	AWSReqCodeCancelled             = "request_cancelled"
	AWSReqCodeFailed                = "request_failed"
	AWSReqCodeRolledBack            = "rolled_back"
	AWSReqCodeStackFailed           = "stack_failed"
	AWSReqCodeInvalidBody           = "invalid_request"
)

// Timing.
const (
	// awsReqDraftTTL: a draft or awaiting request expires after a day; once a
	// stack reported back the clock never expires it (the reconcile decides).
	awsReqDraftTTL = 24 * time.Hour
	// awsReqClaimStale releases a discovery verification whose worker died.
	awsReqClaimStale = 5 * time.Minute
	// awsReqSettledWatch: a settled request is reconciled hourly this long.
	awsReqSettledWatch = 7 * 24 * time.Hour
	awsReqOpenEvery    = time.Minute
	awsReqSettledEvery = time.Hour
)

// AWSReqCapabilities is what a request asks for (contract §A.2).
type AWSReqCapabilities struct {
	Discovery      bool `json:"discovery"`
	LiveMonitoring bool `json:"live_monitoring"`
	CloudTrail     struct {
		CreateIfMissing bool `json:"create_if_missing"`
	} `json:"cloudtrail"`
	GuardDuty struct {
		Forward         bool `json:"forward"`
		EnableIfMissing bool `json:"enable_if_missing"`
	} `json:"guardduty"`
	Enforcement bool `json:"enforcement"`
	Remediation bool `json:"remediation"`
}

// normalise drops consents that cannot apply.
func (c *AWSReqCapabilities) normalise() {
	if !c.LiveMonitoring {
		c.CloudTrail.CreateIfMissing = false
		c.GuardDuty.Forward, c.GuardDuty.EnableIfMissing = false, false
	}
	if !c.GuardDuty.Forward {
		c.GuardDuty.EnableIfMissing = false
	}
}

func (c AWSReqCapabilities) requested(name string) bool {
	switch name {
	case CapDiscovery:
		return true
	case CapLiveMonitoring, CapCloudTrail:
		return c.LiveMonitoring
	case CapGuardDuty:
		return c.GuardDuty.Forward
	case CapEnforcement:
		return c.Enforcement
	case CapRemediation:
		return c.Remediation
	}
	return false
}

// AWSReqCapState is one capability's state (contract §A.3).
type AWSReqCapState struct {
	Requested      bool      `json:"requested"`
	Status         string    `json:"status"`
	Reason         *string   `json:"reason"`
	Action         *string   `json:"action"`
	At             time.Time `json:"at"`
	Decision       *string   `json:"decision,omitempty"`
	GuardDutyState *string   `json:"guardduty_state,omitempty"`
	Regions        []string  `json:"regions,omitempty"`
	Message        string    `json:"message,omitempty"`
}

// awsReqStoredResult is one CloudFormation request's answer, replayed on a
// duplicate delivery.
type awsReqStoredResult struct {
	Status string            `json:"status"`
	Reason string            `json:"reason,omitempty"`
	Data   map[string]string `json:"data,omitempty"`
}

// awsOnbRequest is the aws_onboarding_request row.
type awsOnbRequest struct {
	ID                        uuid.UUID       `gorm:"column:id;primaryKey"`
	WorkspaceID               uuid.UUID       `gorm:"column:workspace_id"`
	CreatedBy                 string          `gorm:"column:created_by"`
	CreatorUserID             *uuid.UUID      `gorm:"column:creator_user_id"`
	IdempotencyKey            *string         `gorm:"column:idempotency_key"`
	RequestHash               *string         `gorm:"column:request_hash"`
	Status                    string          `gorm:"column:status"`
	Capabilities              json.RawMessage `gorm:"column:capabilities;type:jsonb"`
	CapabilityState           json.RawMessage `gorm:"column:capability_state;type:jsonb"`
	Regions                   pq.StringArray  `gorm:"column:regions;type:text[]"`
	DeploymentRegion          string          `gorm:"column:deployment_region"`
	HistoryDays               int             `gorm:"column:history_days"`
	DisplayName               string          `gorm:"column:display_name"`
	Suffix                    string          `gorm:"column:suffix"`
	StackName                 string          `gorm:"column:stack_name"`
	TemplateVersion           string          `gorm:"column:template_version"`
	ReservedConnectorID       uuid.UUID       `gorm:"column:reserved_connector_id"`
	EnforcementBindingID      *uuid.UUID      `gorm:"column:enforcement_binding_id"`
	RemediationBindingID      *uuid.UUID      `gorm:"column:remediation_binding_id"`
	AccountID                 *string         `gorm:"column:account_id"`
	ConnectorID               *uuid.UUID      `gorm:"column:connector_id"`
	RootStackID               *string         `gorm:"column:root_stack_id"`
	DiscoveryStackID          *string         `gorm:"column:discovery_stack_id"`
	ExternalIDRef             string          `gorm:"column:external_id_ref"`
	DiscoveryExternalIDHash   string          `gorm:"column:discovery_external_id_hash"`
	EnforcementExternalIDHash *string         `gorm:"column:enforcement_external_id_hash"`
	RemediationExternalIDHash *string         `gorm:"column:remediation_external_id_hash"`
	PendingSecretHash         *string         `gorm:"column:pending_secret_hash"`
	PendingSecretPrefix       *string         `gorm:"column:pending_secret_prefix"`
	PendingSecretIssuedAt     *time.Time      `gorm:"column:pending_secret_issued_at"`
	SecretPromotedAt          *time.Time      `gorm:"column:secret_promoted_at"`
	CallbackResults           json.RawMessage `gorm:"column:callback_results;type:jsonb"`
	CallbackAttempts          int             `gorm:"column:callback_attempts"`
	DiscoveryData             json.RawMessage `gorm:"column:discovery_data;type:jsonb"`
	LastErrorCode             string          `gorm:"column:last_error_code"`
	LastError                 string          `gorm:"column:last_error"`
	LastErrorDetail           json.RawMessage `gorm:"column:last_error_detail;type:jsonb"`
	ExpiresAt                 *time.Time      `gorm:"column:expires_at"`
	TerminalAt                *time.Time      `gorm:"column:terminal_at"`
	StackCompletedAt          *time.Time      `gorm:"column:stack_completed_at"`
	LastReconciledAt          *time.Time      `gorm:"column:last_reconciled_at"`
	NextReconcileAt           *time.Time      `gorm:"column:next_reconcile_at"`
	SecretsDestroyedAt        *time.Time      `gorm:"column:secrets_destroyed_at"`
	Version                   int             `gorm:"column:version"`
	CreatedAt                 time.Time       `gorm:"column:created_at"`
	UpdatedAt                 time.Time       `gorm:"column:updated_at"`
}

func (awsOnbRequest) TableName() string { return "aws_onboarding_request" }

func (r *awsOnbRequest) caps() AWSReqCapabilities {
	var c AWSReqCapabilities
	_ = json.Unmarshal(r.Capabilities, &c)
	c.Discovery = true
	return c
}

// awsReqStoredCaps is the capabilities column: the capabilities and,
// beside them, the discovery stack's DNS query log groups (AS-411; no
// column of their own).
type awsReqStoredCaps struct {
	AWSReqCapabilities
	DNSQueryLogGroupArns []string `json:"dns_query_log_group_arns,omitempty"`
}

// dnsQueryLogGroupArns are the log groups the request hands to Discovery.
func (r *awsOnbRequest) dnsQueryLogGroupArns() []string {
	var c awsReqStoredCaps
	_ = json.Unmarshal(r.Capabilities, &c)
	if c.DNSQueryLogGroupArns == nil {
		return []string{}
	}
	return c.DNSQueryLogGroupArns
}

func (r *awsOnbRequest) capStates() map[string]*AWSReqCapState {
	out := map[string]*AWSReqCapState{}
	_ = json.Unmarshal(r.CapabilityState, &out)
	return out
}

func (r *awsOnbRequest) setCapStates(m map[string]*AWSReqCapState) {
	raw, _ := json.Marshal(m)
	r.CapabilityState = raw
}

func (r *awsOnbRequest) results() map[string]awsReqStoredResult {
	out := map[string]awsReqStoredResult{}
	_ = json.Unmarshal(r.CallbackResults, &out)
	return out
}

func (r *awsOnbRequest) discoveryData() map[string]string {
	out := map[string]string{}
	_ = json.Unmarshal(r.DiscoveryData, &out)
	return out
}

func (r *awsOnbRequest) ref() string { return r.Suffix }

func (r *awsOnbRequest) createdByUser(userID string) bool {
	return r.CreatorUserID != nil && userID != "" && r.CreatorUserID.String() == userID
}

// AWSReqOpenStates are the states GET ?state=open lists.
var AWSReqOpenStates = []string{AWSReqDraft, AWSReqAwaiting, AWSReqDeploying, AWSReqVerifyingAccount,
	AWSReqProvisioning, AWSReqVerifyingCapabilities}

func awsReqOpen(status string) bool {
	for _, s := range AWSReqOpenStates {
		if s == status {
			return true
		}
	}
	return false
}

func awsReqSettled(status string) bool {
	return status == AWSReqReady || status == AWSReqPartiallyReady || status == AWSReqActionRequired
}

func awsReqDead(status string) bool {
	return status == AWSReqFailed || status == AWSReqExpired || status == AWSReqCancelled
}

/* --------------------------------- secrets -------------------------------- */

const (
	awsReqExtDiscovery   = "discovery"
	awsReqExtEnforcement = "enforcement"
	awsReqExtRemediation = "remediation"
)

// awsReqExternalIDRef is the Vault base path of a request's ExternalIds.
func awsReqExternalIDRef(ws, id uuid.UUID) string {
	return fmt.Sprintf("kv/data/secret/workspaces/%s/aws-onboarding/%s", ws, id)
}

// AWSReqExternalIDHash is the keyed lookup hash of an ExternalId (the row
// keeps it; a callback finds its request by it).
func AWSReqExternalIDHash(externalID string) string {
	mac := hmac.New(sha256.New, cloudDiscoveryHMACKey())
	mac.Write([]byte("aws-onboarding-external-id"))
	mac.Write([]byte(externalIDSeparator))
	mac.Write([]byte(externalID))
	return hex.EncodeToString(mac.Sum(nil))
}

func awsReqHashEqual(a string, b *string) bool {
	return b != nil && hmac.Equal([]byte(a), []byte(*b))
}

/* --------------------------------- service -------------------------------- */

// AWSOnboardingStackReader reads the request's root stack through the
// discovery role (the reconcile job; tests fake it).
type AWSOnboardingStackReader interface {
	// RootStack is the root stack and its resources (the child stacks).
	RootStack(ctx context.Context, ws, connectorID uuid.UUID, region, stackID string) (awsdiscovery.StackStatus, []awsdiscovery.StackResource, error)
}

// AWSOnboardingRequestService owns the requests, their callbacks and their
// reconcile.
type AWSOnboardingRequestService struct {
	db         *gorm.DB
	vault      vault.VaultClient
	cfg        awsdiscovery.CallbackConfig
	principal  string
	onboarding *AWSOnboardingService
	http       *http.Client
	now        func() time.Time
	sleep      func(ctx context.Context, d time.Duration) error

	templateCheck func(ctx context.Context, templateURL string) error
	endpointURL   func() string
	// monitoringAPI reads CloudTrail and GuardDuty through the connector's
	// new discovery role inside the discovery callback (P1's readers).
	monitoringAPI func(ctx context.Context, ws, connectorID uuid.UUID) (awsdiscovery.MonitoringAPI, error)
	stacks        AWSOnboardingStackReader
	enforcementOK func() (bool, string)
	remediationOK func() (bool, string)
}

// NewAWSOnboardingRequestService builds the service. onboarding carries the
// AWS boundary (its Verifier) and the database.
func NewAWSOnboardingRequestService(db *gorm.DB, vc vault.VaultClient, cfg awsdiscovery.CallbackConfig, principal string,
	onboarding *AWSOnboardingService) *AWSOnboardingRequestService {
	s := &AWSOnboardingRequestService{
		db: db, vault: vc, cfg: cfg, principal: strings.TrimSpace(principal), onboarding: onboarding,
		http: awsdiscovery.NewCFNResponseClient(), now: time.Now, sleep: sleepCtx,
		endpointURL: AgentEventIngestURL,
	}
	s.templateCheck = newTemplateChecker(s.now)
	if onboarding != nil {
		s.monitoringAPI = func(ctx context.Context, ws, id uuid.UUID) (awsdiscovery.MonitoringAPI, error) {
			cfg, _, err := onboarding.ConfigForConnector(ctx, ws, id, "")
			if err != nil {
				return nil, err
			}
			return awsdiscovery.NewLiveMonitoringAPI(cfg), nil
		}
		s.stacks = &liveOnboardingStackReader{onboarding: onboarding}
	}
	s.enforcementOK = func() (bool, string) {
		state, reason, _ := PolicyGateState().Status()
		return state == PolicyOn, reason
	}
	s.remediationOK = func() (bool, string) { return RemediationStatus(db) }
	return s
}

// Test seams.
func (s *AWSOnboardingRequestService) WithHTTPClient(c *http.Client) *AWSOnboardingRequestService {
	s.http = c
	return s
}
func (s *AWSOnboardingRequestService) WithClock(now func() time.Time) *AWSOnboardingRequestService {
	s.now = now
	return s
}
func (s *AWSOnboardingRequestService) WithSleep(f func(ctx context.Context, d time.Duration) error) *AWSOnboardingRequestService {
	s.sleep = f
	return s
}
func (s *AWSOnboardingRequestService) WithTemplateCheck(f func(ctx context.Context, templateURL string) error) *AWSOnboardingRequestService {
	s.templateCheck = f
	return s
}
func (s *AWSOnboardingRequestService) WithEndpointURL(f func() string) *AWSOnboardingRequestService {
	s.endpointURL = f
	return s
}
func (s *AWSOnboardingRequestService) WithMonitoringAPI(f func(ctx context.Context, ws, connectorID uuid.UUID) (awsdiscovery.MonitoringAPI, error)) *AWSOnboardingRequestService {
	s.monitoringAPI = f
	return s
}
func (s *AWSOnboardingRequestService) WithStackReader(r AWSOnboardingStackReader) *AWSOnboardingRequestService {
	s.stacks = r
	return s
}
func (s *AWSOnboardingRequestService) WithAvailability(enforcement, remediation func() (bool, string)) *AWSOnboardingRequestService {
	if enforcement != nil {
		s.enforcementOK = enforcement
	}
	if remediation != nil {
		s.remediationOK = remediation
	}
	return s
}

// process-wide instance (cmd/main.go installs it; the controller and the
// callback worker read it).
var awsReqDeps struct {
	sync.RWMutex
	svc *AWSOnboardingRequestService
}

// SetAWSOnboardingRequests installs the service (nil: none); returns the undo.
func SetAWSOnboardingRequests(s *AWSOnboardingRequestService) (restore func()) {
	awsReqDeps.Lock()
	prev := awsReqDeps.svc
	awsReqDeps.svc = s
	awsReqDeps.Unlock()
	return func() { SetAWSOnboardingRequests(prev) }
}

// AWSOnboardingRequests is the installed service, or nil.
func AWSOnboardingRequests() *AWSOnboardingRequestService {
	awsReqDeps.RLock()
	defer awsReqDeps.RUnlock()
	return awsReqDeps.svc
}

// InstallAWSOnboardingRequests wires production from the environment (Vault,
// callback configuration, AuthSec's principal). Without them the service is
// still installed, and /capabilities says why it is not available.
func InstallAWSOnboardingRequests(db *gorm.DB) *AWSOnboardingRequestService {
	cfg, err := LoadAWSCallbackConfig()
	if err != nil {
		log.Printf("[aws-req] callback configuration invalid: %v", err)
	}
	var vc vault.VaultClient
	if addr, tok := os.Getenv("VAULT_ADDR"), os.Getenv("VAULT_TOKEN"); addr != "" && tok != "" {
		if c, verr := vault.NewClient(addr, tok); verr == nil {
			vc = c
		} else {
			log.Printf("[aws-req] vault client: %v", verr)
		}
	}
	var onb *AWSOnboardingService
	if vc != nil {
		onb = NewAWSOnboardingService(db, vc)
	}
	s := NewAWSOnboardingRequestService(db, vc, cfg, os.Getenv("AUTHSEC_AWS_DISCOVERY_PRINCIPAL_ARN"), onb)
	SetAWSOnboardingRequests(s)
	return s
}

/* ------------------------------ availability ------------------------------ */

var awsReqSchema struct {
	sync.Mutex
	ok      bool
	checked time.Time
	reason  string
}

// AWSUnifiedOnboardingSchema reports whether migrations 450 and 452 are in
// place (cached a minute; a verified schema stays verified).
func AWSUnifiedOnboardingSchema(db *gorm.DB) (bool, string) {
	awsReqSchema.Lock()
	defer awsReqSchema.Unlock()
	if awsReqSchema.ok || (time.Since(awsReqSchema.checked) < time.Minute && !awsReqSchema.checked.IsZero()) {
		return awsReqSchema.ok, awsReqSchema.reason
	}
	awsReqSchema.checked = time.Now()
	if db == nil {
		awsReqSchema.reason = "no database"
		return false, awsReqSchema.reason
	}
	var row struct {
		Req bool
		Reg bool
	}
	// TENANT-EXEMPT: Postgres catalog only (to_regclass, pg_constraint), no workspace rows.
	err := db.Raw(`SELECT to_regclass('public.aws_onboarding_request') IS NOT NULL AS req,
	       EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'aws_managed_resource_source_chk'
	                 AND pg_get_constraintdef(oid) LIKE '%registration%') AS reg`).Scan(&row).Error
	switch {
	case err != nil:
		awsReqSchema.reason = "the schema could not be read: " + err.Error()
	case !row.Req:
		awsReqSchema.reason = "migration 450 (aws_onboarding_request) is not applied"
	case !row.Reg:
		awsReqSchema.reason = "migration 452 (registration provenance) is not applied"
	default:
		awsReqSchema.ok, awsReqSchema.reason = true, ""
	}
	return awsReqSchema.ok, awsReqSchema.reason
}

// resetAWSReqSchemaCache is for tests.
func resetAWSReqSchemaCache() {
	awsReqSchema.Lock()
	awsReqSchema.ok, awsReqSchema.checked, awsReqSchema.reason = false, time.Time{}, ""
	awsReqSchema.Unlock()
}

// Status reports whether requests can be created now, and why not.
func (s *AWSOnboardingRequestService) Status() (bool, string) {
	if s == nil {
		return false, "automatic AWS onboarding is not configured on this deployment"
	}
	// TENANT-EXEMPT: not a statement here: the schema check reads the Postgres catalog only.
	if ok, reason := AWSUnifiedOnboardingSchema(s.db); !ok {
		return false, reason
	}
	switch {
	case !s.cfg.Enabled():
		return false, "automatic AWS onboarding is not configured (callback topics, queue, template base URL)"
	case s.principal == "":
		return false, "no AWS principal is configured for customer roles to trust"
	case s.vault == nil:
		return false, "the secrets store is not configured; ExternalIds cannot be kept"
	case s.onboarding == nil:
		return false, "the onboarding service is not configured"
	}
	return true, ""
}

// AWSUnifiedOnboardingCapabilities is /capabilities aws_unified_onboarding.
func AWSUnifiedOnboardingCapabilities() map[string]any {
	s := AWSOnboardingRequests()
	ok, reason := s.Status()
	out := map[string]any{"available": ok, "reason": nullable(reason), "template_version": awsdiscovery.IntegrationTemplateVersion}
	enf, enfReason, rem, remReason := false, "not configured", false, "not configured"
	if s != nil {
		enf, enfReason = s.enforcementOK()
		rem, remReason = s.remediationOK()
	}
	out["enforcement"] = map[string]any{"available": enf, "reason": nullable(enfReason)}
	out["remediation"] = map[string]any{"available": rem, "reason": nullable(remReason)}
	return out
}

/* --------------------------------- create --------------------------------- */

// AWSReqCreateInput is the create body (contract §A.2).
type AWSReqCreateInput struct {
	Regions          []string           `json:"regions"`
	DeploymentRegion string             `json:"deployment_region"`
	HistoryDays      *int               `json:"history_days"`
	DisplayName      string             `json:"display_name"`
	Capabilities     AWSReqCapabilities `json:"capabilities"`
	// DNSQueryLogGroupArns (optional, AS-411): the CloudWatch Logs log
	// groups Route 53 Resolver query logging writes to, handed to the
	// discovery stack's DnsQueryLogGroupArns (ValidateDNSQueryLogGroupARNs:
	// log-group ARNs, one account).
	DNSQueryLogGroupArns []string `json:"dns_query_log_group_arns,omitempty"`
}

// AWSReqActor is who acts on a request.
type AWSReqActor struct {
	Actor  string // the token's actor (may be a workspace-level client id)
	UserID string // the signed-in user's id ("" for an automation identity)
}

// AWSReqCreateResult is the create answer.
type AWSReqCreateResult struct {
	View     AWSReqView
	Secret   string // shown once; "" on a replay or without monitoring
	Replayed bool
}

func reqErr(status int, code, msg string, detail map[string]any) *GovError {
	return govErr(status, code, msg, detail)
}

// canonicalCreateHash is the idempotency hash of a create body.
func canonicalCreateHash(in AWSReqCreateInput) string {
	raw, _ := json.Marshal(in)
	return sha256Hex(string(raw))
}

// resolveRegions validates the regions as the sessions route does and picks
// the deployment region (one with a callback topic).
func (s *AWSOnboardingRequestService) resolveRegions(regions []string, deploymentRegion string) ([]string, string, error) {
	regs, err := normalizeRegions(regions)
	if err != nil {
		return nil, "", onbErr(AWSOnbCodeInvalidRegions, "%v", err)
	}
	for _, r := range regs {
		if p := awsdiscovery.PartitionForRegion(r); p != awsdiscovery.PartitionAWS {
			return nil, "", onbErr(AWSOnbCodeInvalidRegions,
				"%s is a GovCloud or China region, which cannot be onboarded automatically; use manual setup", r)
		}
		if !s.cfg.ScanRegionSupported(r) {
			return nil, "", onbErr(AWSOnbCodeInvalidRegions, "%s is an opt-in region AuthSec cannot scan on this deployment yet", r)
		}
	}
	dr := strings.ToLower(strings.TrimSpace(deploymentRegion))
	if dr != "" {
		if _, ok := s.cfg.TopicFor(dr); !ok {
			return nil, "", onbErr(AWSOnbCodeInvalidRegions, "the stack cannot be created in %s; choose one of %s", dr,
				strings.Join(s.cfg.SupportedDeploymentRegions(), ", "))
		}
	} else {
		for _, r := range regs {
			if _, ok := s.cfg.TopicFor(r); ok {
				dr = r
				break
			}
		}
		if dr == "" {
			dr = s.cfg.SupportedDeploymentRegions()[0]
		}
	}
	for i, r := range regs {
		if r == dr && i > 0 {
			regs = append([]string{dr}, append(regs[:i:i], regs[i+1:]...)...)
			break
		}
	}
	if awsdiscovery.IsOptInRegion(regs[0]) {
		for i, r := range regs {
			if !awsdiscovery.IsOptInRegion(r) {
				regs = append([]string{r}, append(regs[:i:i], regs[i+1:]...)...)
				break
			}
		}
	}
	return regs, dr, nil
}

// Create opens a request (contract §A.1). key is the Idempotency-Key ("" for none).
func (s *AWSOnboardingRequestService) Create(ctx context.Context, ws uuid.UUID, who AWSReqActor, key string, in AWSReqCreateInput) (*AWSReqCreateResult, error) {
	if ok, reason := s.Status(); !ok {
		code := AWSOnbCodeNotConfigured
		// TENANT-EXEMPT: not a statement here: the schema check reads the Postgres catalog only.
		if sok, _ := AWSUnifiedOnboardingSchema(s.db); !sok {
			code = AWSReqCodeUnavailable
		}
		return nil, reqErr(http.StatusServiceUnavailable, code, "Automatic AWS onboarding is not available: "+reason, map[string]any{"reason": reason})
	}
	in.DisplayName = strings.TrimSpace(in.DisplayName)
	if len(in.DisplayName) > 200 {
		return nil, GovBadParam("display_name", "display_name is at most 200 characters.")
	}
	if !in.Capabilities.Discovery {
		return nil, reqErr(http.StatusUnprocessableEntity, AWSReqCodeDiscoveryRequired, "Resource discovery is required.", nil)
	}
	in.Capabilities.normalise()
	historyDays := models.AWSHistoryDaysDefault
	if in.HistoryDays != nil {
		historyDays = *in.HistoryDays
	}
	if !models.ValidAWSHistoryDays(historyDays) {
		return nil, onbErr(AWSOnbCodeInvalidHistory, "history_days must be 0, 1, 7, 30 or 90")
	}
	in.HistoryDays = &historyDays
	// The account is not known before the stack reports it: the ARNs must
	// all name one account; the DNS read never queries a log group in
	// another account than the connector's (planDNSDestinations).
	dnsGroups, derr := awsdiscovery.ValidateDNSQueryLogGroupARNs(in.DNSQueryLogGroupArns, "")
	if derr != nil {
		return nil, GovBadParam("dns_query_log_group_arns", derr.Error())
	}
	in.DNSQueryLogGroupArns = nil
	if len(dnsGroups) > 0 {
		in.DNSQueryLogGroupArns = dnsGroups
	}
	regs, dr, err := s.resolveRegions(in.Regions, in.DeploymentRegion)
	if err != nil {
		return nil, err
	}
	in.Regions, in.DeploymentRegion = regs, dr
	hash := canonicalCreateHash(in)

	// The replay comes first: a repeat answers what the first did, whatever
	// changed in the deployment since.
	if key != "" {
		if !ValidOperationKey(key) {
			return nil, GovBadParam("Idempotency-Key", "Idempotency-Key must be 1..255 printable ASCII characters without spaces.")
		}
		if prev, err := s.byIdempotencyKey(ctx, ws, who.Actor, key); err != nil {
			return nil, err
		} else if prev != nil {
			if prev.RequestHash == nil || *prev.RequestHash != hash {
				return nil, reqErr(http.StatusConflict, AWSReqCodeIdempotencyConflict,
					"This Idempotency-Key was used for a different request.", map[string]any{"request_id": prev.ID})
			}
			return &AWSReqCreateResult{View: s.view(prev, who.UserID), Replayed: true}, nil
		}
	}

	if (in.Capabilities.Enforcement || in.Capabilities.Remediation) && who.UserID == "" {
		// The bindings record the person who consented to the write roles.
		return nil, reqErr(http.StatusUnprocessableEntity, "consent_requires_user",
			"Enforcement and remediation are consented to by a signed-in person.", nil)
	}
	if in.Capabilities.Enforcement {
		if ok, reason := s.enforcementOK(); !ok {
			return nil, reqErr(http.StatusUnprocessableEntity, AWSReqCodeEnforcementUnavail,
				"Policy enforcement is not available on this AuthSec server.", map[string]any{"reason": reason})
		}
	}
	if in.Capabilities.Remediation {
		if ok, reason := s.remediationOK(); !ok {
			return nil, reqErr(http.StatusUnprocessableEntity, AWSReqCodeRemediationUnavail,
				"Automated remediation is not available on this AuthSec server.", map[string]any{"reason": reason})
		}
	}
	if in.Capabilities.LiveMonitoring && s.endpointURL() == "" {
		return nil, reqErr(http.StatusServiceUnavailable, AWSOnbCodeNotConfigured,
			"Live monitoring cannot be set up: no public ingest URL is configured.", nil)
	}
	if tu := s.cfg.IntegrationTemplateURL(); tu == "" {
		return nil, onbErr(AWSOnbCodeNotConfigured, "no published template location is configured")
	} else if err := s.templateCheck(ctx, tu); err != nil {
		log.Printf("[aws-req] ALERT stage=create code=%s template=%s err=%v", AWSOnbCodeTemplateMissing, tu, err)
		return nil, onbErr(AWSOnbCodeTemplateMissing, "the AuthSec template for this release is not available right now; use manual setup")
	}

	now := s.now().UTC()
	id := uuid.New()
	suffix, err := newSuffix()
	if err != nil {
		return nil, err
	}
	ref := awsReqExternalIDRef(ws, id)
	discoveryExt, err := MintExternalID(ws)
	if err != nil {
		return nil, err
	}
	row := &awsOnbRequest{
		ID: id, WorkspaceID: ws, CreatedBy: who.Actor, Status: AWSReqDraft,
		Regions: pq.StringArray(regs), DeploymentRegion: dr, HistoryDays: historyDays, DisplayName: in.DisplayName,
		Suffix: suffix, StackName: awsdiscovery.IntegrationStackName(suffix), TemplateVersion: awsdiscovery.IntegrationTemplateVersion,
		ReservedConnectorID: uuid.New(), ExternalIDRef: ref, DiscoveryExternalIDHash: AWSReqExternalIDHash(discoveryExt),
		CallbackResults: json.RawMessage(`{}`), DiscoveryData: json.RawMessage(`{}`), LastErrorDetail: json.RawMessage(`{}`), Version: 1,
		CreatedAt: now, UpdatedAt: now,
	}
	if uid, err := uuid.Parse(who.UserID); err == nil {
		row.CreatorUserID = &uid
	}
	if key != "" {
		row.IdempotencyKey, row.RequestHash = &key, &hash
	}
	exp := now.Add(awsReqDraftTTL)
	row.ExpiresAt = &exp
	next := now.Add(awsReqDraftTTL)
	row.NextReconcileAt = &next
	secrets := map[string]string{awsReqExtDiscovery: discoveryExt}
	if in.Capabilities.Enforcement {
		ext, err := MintEnforcementExternalID(ws)
		if err != nil {
			return nil, err
		}
		bid := uuid.New()
		h := AWSReqExternalIDHash(ext)
		row.EnforcementBindingID, row.EnforcementExternalIDHash = &bid, &h
		secrets[awsReqExtEnforcement] = ext
	}
	if in.Capabilities.Remediation {
		ext, err := MintRemediationExternalID(ws)
		if err != nil {
			return nil, err
		}
		bid := uuid.New()
		h := AWSReqExternalIDHash(ext)
		row.RemediationBindingID, row.RemediationExternalIDHash = &bid, &h
		secrets[awsReqExtRemediation] = ext
	}
	secret := ""
	if in.Capabilities.LiveMonitoring {
		if secret, err = GenerateAgentEventSecret(); err != nil {
			return nil, err
		}
		h, p := HashAgentEventSecret(secret), secret[:agentEventSecretShown]
		row.PendingSecretHash, row.PendingSecretPrefix, row.PendingSecretIssuedAt = &h, &p, &now
	}
	capsRaw, _ := json.Marshal(awsReqStoredCaps{AWSReqCapabilities: in.Capabilities, DNSQueryLogGroupArns: in.DNSQueryLogGroupArns})
	row.Capabilities = capsRaw
	states := map[string]*AWSReqCapState{}
	for _, name := range awsReqCapabilityOrder {
		st := &AWSReqCapState{Requested: in.Capabilities.requested(name), Status: CapPending, At: now}
		if !st.Requested {
			st.Status = CapNotSelected
		}
		states[name] = st
	}
	row.setCapStates(states)

	// ExternalIds first: a row never names a secret that is not stored.
	for kind, ext := range secrets {
		if err := s.vault.WriteSecret(ref+"/"+kind, map[string]interface{}{"external_id": ext}); err != nil {
			log.Printf("[aws-req] workspace %s request %s: storing the %s external id failed (%T)", ws, id, kind, err)
			s.destroySecrets(row)
			return nil, onbErr(AWSOnbCodeStoreUnavailable, "automatic setup is temporarily unavailable (the secrets store)")
		}
	}
	err = tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error { return tx.Create(row).Error })
	if err != nil {
		s.destroySecrets(row)
		if key != "" && isUniqueViolation(err, "uq_aws_onboarding_request_idempotency") {
			// A concurrent create with the same key won: answer as its replay.
			prev, perr := s.byIdempotencyKey(ctx, ws, who.Actor, key)
			if perr == nil && prev != nil && prev.RequestHash != nil && *prev.RequestHash == hash {
				return &AWSReqCreateResult{View: s.view(prev, who.UserID), Replayed: true}, nil
			}
			return nil, reqErr(http.StatusConflict, AWSReqCodeIdempotencyConflict, "This Idempotency-Key was used for a different request.", nil)
		}
		return nil, err
	}
	log.Printf("[aws-req] stage=create outcome=ok request=%s ref=%s region=%s monitoring=%v enforcement=%v remediation=%v",
		id, suffix, dr, in.Capabilities.LiveMonitoring, in.Capabilities.Enforcement, in.Capabilities.Remediation)
	return &AWSReqCreateResult{View: s.view(row, who.UserID), Secret: secret}, nil
}

func (s *AWSOnboardingRequestService) byIdempotencyKey(ctx context.Context, ws uuid.UUID, actor, key string) (*awsOnbRequest, error) {
	var rows []awsOnbRequest
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		return tx.Where("workspace_id = ? AND created_by = ? AND idempotency_key = ?", ws, actor, key).Limit(1).Find(&rows).Error
	})
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return &rows[0], nil
}

// destroySecrets deletes the request's ExternalIds no binding adopted.
func (s *AWSOnboardingRequestService) destroySecrets(r *awsOnbRequest) {
	if s.vault == nil {
		return
	}
	for _, kind := range []string{awsReqExtDiscovery, awsReqExtEnforcement, awsReqExtRemediation} {
		_ = secretDestroy(s.vault, r.ExternalIDRef+"/"+kind)
	}
}

/* ---------------------------------- reads --------------------------------- */

// load reads one request of ws (404 when absent or another workspace's).
func (s *AWSOnboardingRequestService) load(ctx context.Context, ws, id uuid.UUID) (*awsOnbRequest, error) {
	var rows []awsOnbRequest
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		return tx.Where("workspace_id = ? AND id = ?", ws, id).Limit(1).Find(&rows).Error
	})
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, GovNotFound()
	}
	return &rows[0], nil
}

// Get is GET /onboarding/requests/:id.
func (s *AWSOnboardingRequestService) Get(ctx context.Context, ws, id uuid.UUID, userID string) (*AWSReqView, error) {
	r, err := s.load(ctx, ws, id)
	if err != nil {
		return nil, err
	}
	v := s.view(r, userID)
	return &v, nil
}

// List is GET /onboarding/requests (state open|all).
func (s *AWSOnboardingRequestService) List(ctx context.Context, ws uuid.UUID, state string, limit int, userID string) ([]AWSReqView, error) {
	if limit <= 0 || limit > 50 {
		limit = 20
	}
	var rows []awsOnbRequest
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		q := tx.Where("workspace_id = ?", ws)
		if state != "all" {
			q = q.Where("status IN ?", AWSReqOpenStates)
		}
		return q.Order("created_at DESC").Limit(limit).Find(&rows).Error
	})
	if err != nil {
		return nil, err
	}
	out := make([]AWSReqView, 0, len(rows))
	for i := range rows {
		out = append(out, s.view(&rows[i], userID))
	}
	return out, nil
}

/* --------------------------------- writes --------------------------------- */

// mutate runs fn on the request under its row lock (the per-request lock
// every transition takes) and saves what it changed.
func (s *AWSOnboardingRequestService) mutate(ctx context.Context, ws, id uuid.UUID, fn func(r *awsOnbRequest) error) (*awsOnbRequest, error) {
	var out awsOnbRequest
	err := tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		var rows []awsOnbRequest
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("workspace_id = ? AND id = ?", ws, id).
			Limit(1).Find(&rows).Error; err != nil {
			return err
		}
		if len(rows) == 0 {
			return GovNotFound()
		}
		r := &rows[0]
		before := r.Version
		if err := fn(r); err != nil {
			return err
		}
		if r.Version != before {
			r.UpdatedAt = s.now().UTC()
			if err := tx.Save(r).Error; err != nil {
				return err
			}
		}
		out = *r
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// transition moves r to status (bumping the version) and keeps the dates.
func (s *AWSOnboardingRequestService) transition(r *awsOnbRequest, status string) {
	if r.Status == status {
		return
	}
	now := s.now().UTC()
	r.Status = status
	r.Version++
	switch {
	case awsReqDead(status):
		if r.TerminalAt == nil {
			r.TerminalAt = &now
		}
		r.PendingSecretHash = nil
		r.NextReconcileAt = nil
		r.ExpiresAt = nil
	case awsReqSettled(status):
		if r.TerminalAt == nil {
			r.TerminalAt = &now
		}
		next := now.Add(awsReqSettledEvery)
		r.NextReconcileAt = &next
	case status == AWSReqDraft || status == AWSReqAwaiting:
	default:
		// A stack reported back: the clock no longer expires it.
		r.ExpiresAt = nil
		next := now.Add(awsReqOpenEvery)
		r.NextReconcileAt = &next
	}
}

// fail marks r failed with a code and message.
func (s *AWSOnboardingRequestService) fail(r *awsOnbRequest, code, msg string) {
	s.failDetail(r, code, msg, nil)
}

// failDetail is fail with the error's detail (contract §A.3 error.detail).
func (s *AWSOnboardingRequestService) failDetail(r *awsOnbRequest, code, msg string, detail map[string]any) {
	s.transition(r, AWSReqFailed)
	r.LastErrorCode, r.LastError = code, truncate(msg, 1900)
	if detail == nil {
		detail = map[string]any{}
	}
	raw, _ := json.Marshal(detail)
	r.LastErrorDetail = raw
	r.Version++
}

// Launch is POST /:id/launch: draft -> awaiting_aws_deployment; creator only.
func (s *AWSOnboardingRequestService) Launch(ctx context.Context, ws, id uuid.UUID, userID string) (*AWSReqView, error) {
	r, err := s.mutate(ctx, ws, id, func(r *awsOnbRequest) error {
		if !r.createdByUser(userID) {
			return reqErr(http.StatusForbidden, AWSReqCodeNotCreator, "Only the person who started this setup can open its launch link.", nil)
		}
		if r.Status == AWSReqDraft {
			if r.ExpiresAt != nil && s.now().After(*r.ExpiresAt) {
				s.expire(r)
				return nil
			}
			s.transition(r, AWSReqAwaiting)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if r.Status == AWSReqExpired {
		s.destroySecretsOnce(ctx, r)
	}
	v := s.view(r, userID)
	return &v, nil
}

// expire marks a draft/awaiting request expired.
func (s *AWSOnboardingRequestService) expire(r *awsOnbRequest) {
	s.transition(r, AWSReqExpired)
	r.LastErrorCode, r.LastError = AWSReqCodeExpired, "The onboarding request expired before a stack reported back."
	r.Version++
}

// RegenerateSecret is POST /:id/secret.
func (s *AWSOnboardingRequestService) RegenerateSecret(ctx context.Context, ws, id uuid.UUID, userID string) (*AWSReqView, string, error) {
	secret, err := GenerateAgentEventSecret()
	if err != nil {
		return nil, "", err
	}
	r, err := s.mutate(ctx, ws, id, func(r *awsOnbRequest) error {
		if !r.caps().LiveMonitoring {
			return reqErr(http.StatusUnprocessableEntity, AWSReqCodeMonitoringNotSelected, "Live monitoring was not requested; there is no event secret.", nil)
		}
		if r.Status != AWSReqDraft && r.Status != AWSReqAwaiting {
			return reqErr(http.StatusConflict, AWSReqCodeSecretNotRegenerable,
				"The event secret can be regenerated only before the stack is launched.", map[string]any{"status": r.Status})
		}
		if r.ExpiresAt != nil && s.now().After(*r.ExpiresAt) {
			return reqErr(http.StatusConflict, AWSReqCodeSecretNotRegenerable, "The onboarding request expired.",
				map[string]any{"status": AWSReqExpired})
		}
		now := s.now().UTC()
		h, p := HashAgentEventSecret(secret), secret[:agentEventSecretShown]
		r.PendingSecretHash, r.PendingSecretPrefix, r.PendingSecretIssuedAt = &h, &p, &now
		r.Version++
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	v := s.view(r, userID)
	return &v, secret, nil
}

// Cancel is POST /:id/cancel.
func (s *AWSOnboardingRequestService) Cancel(ctx context.Context, ws, id uuid.UUID, userID string) (*AWSReqView, error) {
	r, err := s.mutate(ctx, ws, id, func(r *awsOnbRequest) error {
		switch r.Status {
		case AWSReqDraft, AWSReqAwaiting, AWSReqDeploying:
			s.transition(r, AWSReqCancelled)
			r.LastErrorCode, r.LastError = AWSReqCodeCancelled, "The onboarding request was cancelled."
			r.Version++
			return nil
		case AWSReqFailed, AWSReqExpired, AWSReqCancelled, AWSReqReady, AWSReqPartiallyReady, AWSReqActionRequired:
			return reqErr(http.StatusConflict, AWSReqCodeTerminal, "This onboarding request is already finished.", map[string]any{"status": r.Status})
		default:
			return reqErr(http.StatusConflict, AWSReqCodeNotCancellable,
				"The account is being connected; remove the integration instead of cancelling.", map[string]any{"status": r.Status})
		}
	})
	if err != nil {
		return nil, err
	}
	s.destroySecretsOnce(ctx, r)
	v := s.view(r, userID)
	return &v, nil
}

// destroySecretsOnce destroys a dead request's ExternalIds that no binding
// adopted (an adopted enforcement or remediation path is the binding's own)
// and records it.
func (s *AWSOnboardingRequestService) destroySecretsOnce(ctx context.Context, r *awsOnbRequest) {
	if r.SecretsDestroyedAt != nil || s.vault == nil {
		return
	}
	kinds := []string{awsReqExtDiscovery}
	if r.ConnectorID == nil {
		// No connector: no binding can have adopted anything.
		kinds = append(kinds, awsReqExtEnforcement, awsReqExtRemediation)
	}
	for _, kind := range kinds {
		if err := secretDestroy(s.vault, r.ExternalIDRef+"/"+kind); err != nil {
			log.Printf("[aws-req] request %s: destroying the %s external id failed (%T)", r.ID, kind, err)
			return
		}
	}
	now := s.now().UTC()
	_ = tenancy.InWorkspace(ctx, s.db, r.WorkspaceID, func(tx *gorm.DB) error {
		return tx.Model(&awsOnbRequest{}).Where("workspace_id = ? AND id = ?", r.WorkspaceID, r.ID).
			Update("secrets_destroyed_at", now).Error
	})
	r.SecretsDestroyedAt = &now
}

/* ---------------------------------- view ---------------------------------- */

// AWSReqError is a failed or blocked request's reason.
type AWSReqError struct {
	Code    string         `json:"code"`
	Message string         `json:"message"`
	Detail  map[string]any `json:"detail,omitempty"`
}

// AWSReqNext is the console's next step.
type AWSReqNext struct {
	Action  string `json:"action"`
	Message string `json:"message"`
}

// AWSReqView is a request as the API shows it (contract §A.3). Never a secret.
type AWSReqView struct {
	ID               uuid.UUID                  `json:"id"`
	Status           string                     `json:"status"`
	CreatedAt        time.Time                  `json:"created_at"`
	UpdatedAt        time.Time                  `json:"updated_at"`
	ExpiresAt        *time.Time                 `json:"expires_at"`
	TerminalAt       *time.Time                 `json:"terminal_at"`
	Regions          []string                   `json:"regions"`
	DeploymentRegion string                     `json:"deployment_region"`
	HistoryDays      int                        `json:"history_days"`
	DisplayName      string                     `json:"display_name"`
	Capabilities     AWSReqCapabilities         `json:"capabilities"`
	CapabilityState  map[string]*AWSReqCapState `json:"capability_state"`
	ConnectorID      uuid.UUID                  `json:"connector_id"`
	Connected        bool                       `json:"connected"`
	AccountID        *string                    `json:"account_id"`
	StackName        string                     `json:"stack_name"`
	RootStackID      *string                    `json:"root_stack_id"`
	TemplateVersion  string                     `json:"template_version"`
	QuickCreateURL   *string                    `json:"quick_create_url"`
	SecretIssued     bool                       `json:"secret_issued"`
	SecretPrefix     *string                    `json:"secret_prefix"`
	SecretIssuedAt   *time.Time                 `json:"secret_issued_at"`
	SecretPromoted   bool                       `json:"secret_promoted"`
	Error            *AWSReqError               `json:"error"`
	Next             AWSReqNext                 `json:"next"`
	Version          int                        `json:"version"`
	// DNSQueryLogGroupArns: the log groups handed to the discovery stack's
	// DnsQueryLogGroupArns (AS-411); [] for none.
	DNSQueryLogGroupArns []string `json:"dns_query_log_group_arns"`
}

func (s *AWSOnboardingRequestService) view(r *awsOnbRequest, userID string) AWSReqView {
	v := AWSReqView{
		DNSQueryLogGroupArns: r.dnsQueryLogGroupArns(),
		ID:                   r.ID, Status: r.Status, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt, ExpiresAt: r.ExpiresAt, TerminalAt: r.TerminalAt,
		Regions: []string(r.Regions), DeploymentRegion: r.DeploymentRegion, HistoryDays: r.HistoryDays, DisplayName: r.DisplayName,
		Capabilities: r.caps(), CapabilityState: r.capStates(), ConnectorID: r.ReservedConnectorID,
		Connected: r.ConnectorID != nil && r.SecretPromotedOrNoMonitoring(), AccountID: r.AccountID,
		StackName: r.StackName, RootStackID: r.RootStackID, TemplateVersion: r.TemplateVersion,
		SecretIssued: r.PendingSecretIssuedAt != nil, SecretPrefix: r.PendingSecretPrefix, SecretIssuedAt: r.PendingSecretIssuedAt,
		SecretPromoted: r.SecretPromotedAt != nil, Version: r.Version,
	}
	if r.ConnectorID != nil {
		v.ConnectorID = *r.ConnectorID
	}
	if r.LastErrorCode != "" {
		v.Error = &AWSReqError{Code: r.LastErrorCode, Message: r.LastError}
		var d map[string]any
		if json.Unmarshal(r.LastErrorDetail, &d) == nil && len(d) > 0 {
			v.Error.Detail = d
		}
	}
	if r.createdByUser(userID) && (r.Status == AWSReqDraft || r.Status == AWSReqAwaiting) {
		if link, err := s.quickCreateURL(r); err == nil && link != "" {
			v.QuickCreateURL = &link
		} else if err != nil {
			log.Printf("[aws-req] request %s: launch link: %v", r.ID, err)
		}
	}
	v.Next = awsReqNext(r, v.CapabilityState)
	return v
}

// SecretPromotedOrNoMonitoring: the connector exists and, when monitoring
// was asked for, its stream is live.
func (r *awsOnbRequest) SecretPromotedOrNoMonitoring() bool {
	return !r.caps().LiveMonitoring || r.SecretPromotedAt != nil
}

func awsReqNext(r *awsOnbRequest, states map[string]*AWSReqCapState) AWSReqNext {
	switch {
	case r.Status == AWSReqDraft || r.Status == AWSReqAwaiting:
		msg := "Launch the AWS CloudFormation stack."
		if r.caps().LiveMonitoring {
			msg = "Launch the AWS CloudFormation stack and paste the event secret into EventSecret."
		}
		return AWSReqNext{Action: "launch_stack", Message: msg}
	case awsReqOpen(r.Status):
		return AWSReqNext{Action: "wait", Message: "AuthSec is verifying the account and setting up what you chose."}
	case awsReqDead(r.Status):
		return AWSReqNext{Action: "start_again", Message: "Start a new AWS connection."}
	}
	if r.Status != AWSReqReady {
		for _, name := range awsReqCapabilityOrder {
			if st := states[name]; st != nil && st.Requested && (st.Status == CapActionRequired || st.Status == CapFailed) && st.Action != nil {
				return AWSReqNext{Action: *st.Action, Message: st.Message}
			}
		}
	}
	return AWSReqNext{Action: "open_integration", Message: "Open the AWS integration."}
}

// quickCreateURL builds the parent's launch link (contract §B.1): every
// non-secret parameter, the ExternalIds read back from Vault.
func (s *AWSOnboardingRequestService) quickCreateURL(r *awsOnbRequest) (string, error) {
	if s.vault == nil {
		return "", errors.New("no secrets store")
	}
	read := func(kind string) (string, error) {
		sec, err := s.vault.ReadSecret(r.ExternalIDRef + "/" + kind)
		if err != nil {
			return "", fmt.Errorf("reading the %s external id: %T", kind, err)
		}
		ext, _ := sec["external_id"].(string)
		if ext == "" {
			return "", fmt.Errorf("the %s external id is missing", kind)
		}
		return ext, nil
	}
	caps := r.caps()
	topic, ok := s.cfg.TopicFor(r.DeploymentRegion)
	if !ok {
		return "", fmt.Errorf("no callback topic in %s", r.DeploymentRegion)
	}
	disc, err := read(awsReqExtDiscovery)
	if err != nil {
		return "", err
	}
	b := func(v bool) string { return strconv.FormatBool(v) }
	params := map[string]string{
		"AuthSecPrincipalArn": s.principal, "CallbackTopicArn": topic, "TemplateBaseUrl": s.cfg.TemplateBaseURL,
		"RequestId": r.ID.String(), "ConnectorId": r.ReservedConnectorID.String(), "NameSuffix": r.Suffix,
		"DiscoveryExternalId": disc, "EnforcementExternalId": "", "RemediationExternalId": "",
		"EnforcementNameSuffix": "", "RemediationNameSuffix": "",
		"EnableMonitoring": b(caps.LiveMonitoring), "MonitoringRegions": strings.Join(r.Regions, ","),
		"CreateTrailIfMissing": b(caps.CloudTrail.CreateIfMissing), "ForwardGuardDuty": b(caps.GuardDuty.Forward),
		"EnableGuardDutyIfMissing": b(caps.GuardDuty.EnableIfMissing),
		"EnableEnforcement":        b(caps.Enforcement), "EnableRemediation": b(caps.Remediation),
		"HistoryDays": strconv.Itoa(r.HistoryDays), "EndpointUrl": "",
	}
	if caps.LiveMonitoring {
		params["EndpointUrl"] = s.endpointURL()
	}
	if groups := r.dnsQueryLogGroupArns(); len(groups) > 0 {
		params[awsdiscovery.IntegrationParamDnsQueryLogGroupArns] = strings.Join(groups, ",")
	}
	if caps.Enforcement && r.EnforcementBindingID != nil {
		if params["EnforcementExternalId"], err = read(awsReqExtEnforcement); err != nil {
			return "", err
		}
		params["EnforcementNameSuffix"] = EnforcementSuffix(*r.EnforcementBindingID)
	}
	if caps.Remediation && r.RemediationBindingID != nil {
		if params["RemediationExternalId"], err = read(awsReqExtRemediation); err != nil {
			return "", err
		}
		params["RemediationNameSuffix"] = RemediationSuffix(*r.RemediationBindingID)
	}
	return awsdiscovery.IntegrationQuickCreateURL(r.DeploymentRegion, s.cfg.IntegrationTemplateURL(), r.StackName, params)
}

/* ------------------------------ capabilities ------------------------------ */

// setCap updates one capability's state on r (bumping the version when it
// changed).
func (s *AWSOnboardingRequestService) setCap(r *awsOnbRequest, name, status, reason, action, message string, mod func(st *AWSReqCapState)) {
	states := r.capStates()
	st := states[name]
	if st == nil {
		st = &AWSReqCapState{Requested: r.caps().requested(name)}
		states[name] = st
	}
	if !st.Requested {
		return
	}
	before, _ := json.Marshal(st)
	st.Status, st.Message = status, message
	st.Reason, st.Action = nil, nil
	if reason != "" {
		st.Reason = &reason
	}
	if action != "" {
		st.Action = &action
	}
	if mod != nil {
		mod(st)
	}
	after, _ := json.Marshal(st)
	if string(before) == string(after) {
		return
	}
	st.At = s.now().UTC()
	r.setCapStates(states)
	r.Version++
}

// sortedStrings returns a sorted copy.
func sortedStrings(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}
