package services

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/integrationlifecycle"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/internal/vault"
	"github.com/authsec-ai/authsec/models"
	repositories "github.com/authsec-ai/authsec/repository"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// AWS onboarding: connect a customer's AWS account read-only, prove the
// connection works, and record it as the cloud_connector row every later AWS
// scan resolves against.
//
// The shape of the flow, and why it is two steps rather than one:
//
//  1. The console asks for an onboarding package. AuthSec mints an ExternalId
//     and hands back the CloudFormation template.
//  2. The customer deploys the stack in their own account. It creates one
//     read-only IAM role and nothing else.
//  3. The console posts the role ARN back with that ExternalId. AuthSec assumes
//     the role, reads the account id out of the session, and persists it.
//
// Nothing AuthSec stores can be used by anyone else: the ExternalId is useless
// without the role, and the role is useless to anyone who is not AuthSec's own
// AWS principal. No customer access key ever exists.

// externalIDSeparator splits the nonce from its signature. '.' is inside AWS's
// permitted ExternalId charset.
const externalIDSeparator = "."

// awsOnboardingTimeout bounds one assume-role probe. Generous enough for the
// SDK's retries under throttling, short enough that a wedged onboarding request
// does not hold a connection open until a proxy kills it.
const awsOnboardingTimeout = 45 * time.Second

// maxRegionsPerConnector caps the operator's region selection.
//
// Scan cost grows with regions x services, and every regional surface is a
// separate set of paginated calls. The cap is a guard against an accidental
// "select all" turning one scan into hundreds of thousands of API calls, not a
// technical limit; it is well above the number of regions any real estate uses.
const maxRegionsPerConnector = 32

// ErrExternalIDNotIssued means the submitted ExternalId does not carry this
// workspace's signature. See mintExternalID for why that check exists.
var ErrExternalIDNotIssued = errors.New("this external id was not issued to this workspace")

// ErrExternalIDUnreadable means the connector's stored ExternalId could not be
// read back from the secrets store. Deliberately carries no detail: the store's
// own error names the secret's path, which includes the workspace id and the
// account, and this error travels into scan runs and API responses that the
// console shows to users. The underlying error is logged where it happens.
var ErrExternalIDUnreadable = errors.New("AuthSec could not read the external ID for this role; try again shortly, and reconnect the account if it persists")

// ErrAWSProbeTimeout means the assume-role probe did not finish inside
// awsOnboardingTimeout. Distinct from the request context dying (the client
// went away — the controller answers that itself) and from AWS refusing the
// assume (ErrNotAssumable): this is "AWS never answered", a 504, not a 400.
var ErrAWSProbeTimeout = errors.New("the AWS connection probe timed out before AWS answered")

// ErrAWSInvalidHistory: the onboarding body's history is not a known mode
// (caller input: 400).
var ErrAWSInvalidHistory = errors.New("invalid history")

// AWSOnboardingService owns the policy around connecting an AWS account:
// validation, proving the connection, where the ExternalId is stored, and the
// connector row. AWS itself is reached only through the Verifier.
type AWSOnboardingService struct {
	db       *gorm.DB
	repo     repositories.CloudConnectorRepository
	vault    vault.VaultClient
	verifier awsdiscovery.Verifier

	// regionsAPI, when set, answers ec2:DescribeRegions without assuming the
	// role. The test seam for EnabledRegions, like the scanners' With*API.
	regionsAPI awsdiscovery.RegionsAPI

	// pinned is the connector row a scan run was claimed with (ForRun). Every
	// scanner of that run reads the connector through Connector, so they all
	// see ONE region list, however the connector changes mid-run.
	pinned *models.CloudConnector
}

// NewAWSOnboardingService constructs the service against real AWS.
//
// A vault client is REQUIRED. The ExternalId is a shared secret between AuthSec
// and the customer's trust policy; a deployment with nowhere safe to put it
// must fail at construction rather than quietly write it into a database column
// where a backup would carry it.
func NewAWSOnboardingService(db *gorm.DB, vc vault.VaultClient) *AWSOnboardingService {
	return &AWSOnboardingService{
		db:       db,
		repo:     repositories.NewCloudConnectorRepository(db),
		vault:    vc,
		verifier: awsdiscovery.NewLiveVerifier(),
	}
}

// WithVerifier swaps the AWS boundary. The seam that lets onboarding be
// exercised without an AWS account.
func (s *AWSOnboardingService) WithVerifier(v awsdiscovery.Verifier) *AWSOnboardingService {
	s.verifier = v
	return s
}

// WithRegionsAPI installs an EC2 client for DescribeRegions, bypassing
// assume-role. Tests use it; production builds one from the connector's role.
func (s *AWSOnboardingService) WithRegionsAPI(api awsdiscovery.RegionsAPI) *AWSOnboardingService {
	s.regionsAPI = api
	return s
}

/* ------------------------------ the ExternalId ---------------------------- */

// cloudDiscoveryHMACKey returns the key used to bind an ExternalId to the
// workspace it was issued to. Resolution mirrors oidcStateHMACKey:
//
//  1. AUTHSEC_CLOUD_DISCOVERY_HMAC_KEY
//  2. config.AppConfig.JWTSecret (so a local deployment works out of the box)
//  3. a development constant
//
// Rotating the key invalidates ExternalIds that have been issued but not yet
// used. It does NOT affect connectors already onboarded — their ExternalId
// lives in the secrets store and is never re-verified against this key.
func cloudDiscoveryHMACKey() []byte {
	if v := os.Getenv("AUTHSEC_CLOUD_DISCOVERY_HMAC_KEY"); v != "" {
		return []byte(v)
	}
	if config.AppConfig != nil && config.AppConfig.JWTSecret != "" {
		return []byte(config.AppConfig.JWTSecret)
	}
	return []byte("authsec-cloud-discovery-dev-key")
}

// MintExternalID issues an ExternalId for a workspace.
//
// The value is `<nonce>.<signature>`, where the signature is an HMAC over the
// workspace id and the nonce. That makes it self-authenticating, and it closes
// a real hole in the plain-random version of this flow:
//
// Without the binding, any workspace that learned another customer's role ARN
// and ExternalId — both of which travel through consoles, tickets and
// screenshots — could submit them and onboard someone else's AWS account into
// their own inventory. With it, an ExternalId issued to workspace A fails
// verification under workspace B, so the pair is worthless outside the tenant
// it was issued to. No server-side state is needed to achieve that.
func MintExternalID(workspaceID uuid.UUID) (string, error) {
	nonceBytes := make([]byte, 12)
	if _, err := rand.Read(nonceBytes); err != nil {
		return "", fmt.Errorf("external id nonce: %w", err)
	}
	nonce := hex.EncodeToString(nonceBytes)
	return nonce + externalIDSeparator + signExternalID(workspaceID, nonce), nil
}

// signExternalID computes the workspace-bound half of an ExternalId. Truncated
// to 32 base64url characters — 192 bits, far beyond guessing, and it keeps the
// whole value short enough to read off a screen without wrapping.
func signExternalID(workspaceID uuid.UUID, nonce string) string {
	mac := hmac.New(sha256.New, cloudDiscoveryHMACKey())
	mac.Write([]byte(workspaceID.String()))
	mac.Write([]byte(externalIDSeparator))
	mac.Write([]byte(nonce))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))[:32]
}

// VerifyExternalIDBinding checks that an ExternalId was issued to this
// workspace.
func VerifyExternalIDBinding(workspaceID uuid.UUID, externalID string) error {
	nonce, sig, ok := strings.Cut(externalID, externalIDSeparator)
	if !ok || nonce == "" || sig == "" {
		return ErrExternalIDNotIssued
	}
	// Constant time: the comparison is against a secret-derived value, and a
	// length-or-prefix leak here would let a caller grind out a valid signature.
	if !hmac.Equal([]byte(sig), []byte(signExternalID(workspaceID, nonce))) {
		return ErrExternalIDNotIssued
	}
	return nil
}

/* -------------------------------- onboarding ------------------------------ */

// AWSOnboardInput is what the console posts once the customer's stack exists.
type AWSOnboardInput struct {
	RoleARN     string   `json:"role_arn"`
	ExternalID  string   `json:"external_id"`
	Regions     []string `json:"regions"`
	DisplayName string   `json:"display_name"`
	// HistoryDays is how much past activity to import when AuthSec starts
	// (or restarts) watching the account: 0 (none: start now), 1, 7, 30 or
	// 90 (what CloudTrail keeps; the default). Imported activity builds
	// baselines and raises historical alerts (context: no case, no Slack or
	// SIEM). Ignored on a re-onboard of a connector that is still being
	// watched (nothing restarts; AWSMonitoringNoticeFor says so).
	HistoryDays *int `json:"history_days"`
	// History is the earlier two-value form, still accepted: "import" is 90
	// days, "none" is 0. A request naming both must agree.
	History string `json:"history"`
	// StackTemplateVersion is the template version the customer's stack
	// itself reported (the registration custom resource's TemplateVersion
	// property, Quick Create callback). Never bound from a request body.
	//
	// nil: no stack reported one (the manual role-ARN path) and the version
	// this build hands out is recorded, as before. Non-nil: exactly what the
	// stack sent is recorded (review P2: an old stack must look old), and a
	// missing or malformed value is recorded as unknown, which every gate
	// reads as older (awsdiscovery.GrantsResourcePolicyCollection).
	StackTemplateVersion *string `json:"-"`
	// StackID is the ARN of the stack that reported the role (Quick Create
	// callback); never bound from a request body.
	StackID string `json:"-"`

	// The AWS unified onboarding (wt/CONTRACT-aws-unified.md §A.7, §B.3);
	// never bound from a request body.
	//
	// PreferredID is the id a NEW connector is inserted with (the request's
	// reserved connector id); an update keeps the existing row's id.
	PreferredID uuid.UUID `json:"-"`
	// RefuseExisting refuses an account that already has a connector in the
	// workspace (any lifecycle state) with 409 account_already_connected,
	// checked before AWS is called and again under the row's lock, so the
	// reserved id can never silently change.
	RefuseExisting bool `json:"-"`
	// AfterWrite runs inside the transaction that wrote the connector (the
	// event secret's promotion); an error rolls the connector back.
	AfterWrite func(tx *gorm.DB, stored *models.CloudConnector) error `json:"-"`
	// BeforeWrite runs once the role is proven and before anything is
	// written (the unified flow's reconnect guard, P3): config opens a
	// session with the role being onboarded in a region. An error refuses
	// the connection.
	BeforeWrite func(ctx context.Context, accountID string, config func(region string) (aws.Config, error)) error `json:"-"`
}

// AWSOnbCodeAccountAlreadyConnected: the unified onboarding refuses an
// account the workspace already has a connector for (contract §B.8).
const AWSOnbCodeAccountAlreadyConnected = "account_already_connected"

// The detail names the workspace's OWN connector of the account (the row was
// read in this workspace), never another workspace's; none when unknown.
func accountAlreadyConnectedErr(id uuid.UUID) *GovError {
	var detail map[string]any
	if id != uuid.Nil {
		detail = map[string]any{"connector_id": id}
	}
	return govErr(http.StatusConflict, AWSOnbCodeAccountAlreadyConnected,
		"This AWS account is already connected to this workspace; use Complete setup on its integration instead.",
		detail)
}

// Onboard proves the connection and records it. Reports whether the connector
// was newly created, so the caller can answer 201 rather than 200 and an
// operator can tell a new connection from a re-connection.
//
// Order matters here. AWS is called BEFORE anything is written: an account that
// cannot be assumed must leave no row and no stored secret behind, because a
// connector that has never worked is indistinguishable in the console from one
// that has stopped working, and the second is an incident while the first is a
// typo.
func (s *AWSOnboardingService) Onboard(
	ctx context.Context, workspaceID uuid.UUID, in AWSOnboardInput, actor string,
) (*models.CloudConnector, bool, error) {
	c, t, err := s.OnboardWithTransition(ctx, workspaceID, in, actor)
	return c, t == AWSTransitionConnected, err
}

// Lifecycle transitions of a connect (wt/CONTRACT-lifecycle.md §4).
const (
	// AWSTransitionConnected: no row existed (never connected, or its purge
	// completed): a NEW connector with the default schedule.
	AWSTransitionConnected = "connected"
	// AWSTransitionUpdated: a connected (or access-lost) connector was
	// updated in place: same id, history and schedule kept.
	AWSTransitionUpdated = "updated"
	// AWSTransitionReconnected: a removed connector was reconnected on the
	// same id (explicit recovery): monitoring restarts, the schedule is on
	// again, what the removal closed stays closed.
	AWSTransitionReconnected = "reconnected"
)

// OnboardWithTransition is Onboard answering which lifecycle transition the
// connect made. A connector being removed or purged is refused (409
// integration_removing / purge_incomplete) and never reactivated; the check
// is made again under the row's lock, so a purge starting concurrently
// (which takes the same lock) and this connect are serialised.
func (s *AWSOnboardingService) OnboardWithTransition(
	ctx context.Context, workspaceID uuid.UUID, in AWSOnboardInput, actor string,
) (*models.CloudConnector, string, error) {

	if s.vault == nil {
		return nil, "", errors.New("secrets store not configured; the external id cannot be stored")
	}

	roleARN := strings.TrimSpace(in.RoleARN)
	externalID := strings.TrimSpace(in.ExternalID)

	if err := VerifyExternalIDBinding(workspaceID, externalID); err != nil {
		return nil, "", err
	}
	partition, arnAccount, err := awsdiscovery.ParseRoleARN(roleARN)
	if err != nil {
		return nil, "", err
	}
	regions, err := normalizeRegions(in.Regions)
	if err != nil {
		return nil, "", err
	}
	historyDays, err := ResolveAWSHistoryDays(in.HistoryDays, in.History)
	if err != nil {
		return nil, "", err
	}

	sessionName, err := onboardingSessionName()
	if err != nil {
		return nil, "", err
	}

	probeCtx, cancel := context.WithTimeout(ctx, awsOnboardingTimeout)
	defer cancel()

	identity, err := s.verifier.Verify(probeCtx, awsdiscovery.AssumeRequest{
		RoleARN: roleARN, ExternalID: externalID,
		// STS is reached regionally; the first selected region is as good as any
		// and keeps the probe inside the estate the operator chose.
		Region: regions[0], SessionName: sessionName,
	})
	if err != nil {
		// probeCtx derives from the request context, so its own deadline
		// firing (rather than the client going away) means AWS never
		// answered in time. Name it explicitly: the controller's generic
		// 400 fall-through must never claim a timeout was bad input.
		if probeCtx.Err() == context.DeadlineExceeded {
			return nil, "", fmt.Errorf("%w: %v", ErrAWSProbeTimeout, err)
		}
		return nil, "", err
	}

	// The account the session landed in must be the account the ARN names. These
	// cannot differ in any normal case; if they ever do, something is wrong
	// enough that recording it as a working connection would be the wrong answer.
	if identity.AccountID != arnAccount {
		return nil, "", fmt.Errorf(
			"the role resolved to account %s but its ARN names %s; refusing to onboard",
			identity.AccountID, arnAccount)
	}

	// The row of the same account, read before the write: its lifecycle
	// decides whether this is a connect, an update or a reconnect, and a
	// connector being removed or purged is refused before anything is
	// written (checked again under the lock below).
	existing, err := s.repo.GetByScope(workspaceID, models.CloudProviderAWS, identity.AccountID)
	if err != nil && !errors.Is(err, repositories.ErrCloudConnectorNotFound) {
		return nil, "", err
	}
	if existing != nil {
		if in.RefuseExisting {
			return nil, "", accountAlreadyConnectedErr(existing.ID)
		}
		if ge := LifecycleRefusal(existing.Lifecycle(false), integrationlifecycle.ActionReconnect, existing.ID); ge != nil {
			return nil, "", ge
		}
	}
	if in.BeforeWrite != nil {
		config := func(region string) (aws.Config, error) {
			provider, ok := s.verifier.(awsdiscovery.ConfigProvider)
			if !ok {
				return aws.Config{}, errors.New("this AWS verifier cannot produce a session config")
			}
			return provider.Config(ctx, awsdiscovery.AssumeRequest{RoleARN: roleARN, ExternalID: externalID, Region: region,
				SessionName: sessionName})
		}
		if err := in.BeforeWrite(ctx, identity.AccountID, config); err != nil {
			return nil, "", err
		}
	}

	// A path of its own for every write (review of PR #124, P0 #6): the
	// ExternalId of THIS connection lives where no earlier connection's
	// cleanup (a removal's owed deletion, a purge reading the account's
	// paths) can reach it, and an older secret is never overwritten in place.
	// The account-keyed path of earlier releases is still read (auth_ref) and
	// deleted when the connection moves off it.
	secretPath, err := newAWSExternalIDPath(workspaceID, identity.AccountID)
	if err != nil {
		return nil, "", err
	}
	if err := s.vault.WriteSecret(secretPath, map[string]interface{}{
		"external_id": externalID,
	}); err != nil {
		return nil, "", fmt.Errorf("failed to store the external id: %w", err)
	}

	now := time.Now()
	connector := &models.CloudConnector{
		WorkspaceID: workspaceID,
		Provider:    models.CloudProviderAWS,
		ScopeKind:   models.CloudScopeAccount,
		ScopeID:     identity.AccountID,
		// Organizations support is deferred; when it arrives the org id lands
		// here and nothing else about this row changes.
		ParentScopeID: nil,
		AuthRef:       secretPath,
		Status:        models.CloudConnectorActive,
		VerifiedAt:    &now,
		CreatedBy:     actor,
		// Set explicitly rather than left to the column default. GORM omits a
		// zero-valued field so the default applies, but a NOT NULL jsonb column
		// is the wrong place to rely on that inference — and this is the column
		// that later records what each scan could and could not read.
		Coverage: json.RawMessage("{}"),
	}
	attrs := models.AWSConnectorAttrs{
		DisplayName:     strings.TrimSpace(in.DisplayName),
		RoleARN:         roleARN,
		Partition:       partition,
		Regions:         regions,
		CallerARN:       identity.ARN,
		TemplateVersion: recordedTemplateVersion(in.StackTemplateVersion),
		StackID:         in.StackID,
	}
	if in.StackTemplateVersion != nil {
		attrs.TemplateVersionSource = models.AWSTemplateVersionFromStack
	}

	// The write, under the row's lock: the lifecycle is read again, so a
	// purge or removal that started after the read above wins and this
	// connect is refused.
	var (
		stored     *models.CloudConnector
		transition string
		oldRef     string
	)
	write := func(repo repositories.CloudConnectorRepository, cur *models.CloudConnector) error {
		if cur != nil {
			if in.RefuseExisting {
				return accountAlreadyConnectedErr(cur.ID)
			}
			if ge := LifecycleRefusal(cur.Lifecycle(false), integrationlifecycle.ActionReconnect, cur.ID); ge != nil {
				return ge
			}
			oldRef = cur.AuthRef
		}
		if cur == nil && in.PreferredID != uuid.Nil {
			connector.ID = in.PreferredID
		}
		carryAWSMonitoringAttrs(&attrs, cur, roleARN, historyDays, now)
		if err := connector.SetAWSAttrs(attrs); err != nil {
			return err
		}
		var created bool
		var err error
		stored, created, err = repo.Upsert(connector)
		if errors.Is(err, repositories.ErrCloudConnectorNotReconnectable) {
			return govErr(http.StatusConflict, IntegrationCodePurgeIncomplete,
				"The account's earlier integration is being removed or purged; it cannot be reconnected until that finishes.", nil)
		}
		if err != nil {
			return fmt.Errorf("failed to record the connector: %w", err)
		}
		if in.RefuseExisting && !created {
			return accountAlreadyConnectedErr(stored.ID)
		}
		switch {
		case created:
			transition = AWSTransitionConnected
		case cur != nil && cur.Lifecycle(false).State == integrationlifecycle.Removed:
			transition = AWSTransitionReconnected
		default:
			transition = AWSTransitionUpdated
		}
		return nil
	}
	if s.db != nil {
		err = tenancy.InWorkspace(ctx, s.db, workspaceID, func(tx *gorm.DB) error {
			var rows []models.CloudConnector
			if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
				Where("workspace_id = ? AND provider = ? AND scope_id = ?", workspaceID, models.CloudProviderAWS, identity.AccountID).
				Find(&rows).Error; err != nil {
				return err
			}
			var cur *models.CloudConnector
			if len(rows) > 0 {
				rows[0].DeriveRemovalState()
				cur = &rows[0]
			}
			if err := write(repositories.NewCloudConnectorRepository(tx), cur); err != nil {
				return err
			}
			if in.AfterWrite != nil {
				return in.AfterWrite(tx, stored)
			}
			return nil
		})
	} else {
		err = write(s.repo, existing)
	}
	if err != nil {
		// The secret was written at a path of its own: nothing else names it,
		// so it is always safe to delete.
		_ = secretDestroy(s.vault, secretPath)
		return nil, "", err
	}

	// The ExternalId this connection used before (an older path) is
	// destroyed now, and stays owed to the removal worker if that fails.
	if oldRef != "" && oldRef != secretPath && s.db != nil {
		retireSecretPath(ctx, s.db, workspaceID, stored.ID, oldRef, secretKindDiscovery, s.vault)
	}
	if s.db != nil {
		switch transition {
		case AWSTransitionConnected:
			// SecOps C1 (DECISION C1-7): a NEW connector is scanned on the
			// default schedule from the start. Not fatal: the connection is
			// proven and recorded; the console can turn scans on.
			if _, _, serr := EnableDefaultScanSchedule(ctx, s.db, workspaceID, stored.ID, actor); serr != nil {
				log.Printf("[aws-sched] could not enable the default schedule of new connector=%s: %v", stored.ID, serr)
			}
		case AWSTransitionReconnected:
			// A removed connector reconnected: its schedule (turned off by the
			// removal) is on again.
			if _, serr := ReEnableScanSchedule(ctx, s.db, workspaceID, stored.ID, actor); serr != nil {
				log.Printf("[aws-sched] could not re-enable the schedule of reconnected connector=%s: %v", stored.ID, serr)
			}
		}
	}
	return stored, transition, nil
}

// carryAWSMonitoringAttrs fills the attrs Onboard writes with what must
// survive a re-onboard (the upsert replaces the whole attrs document):
//   - RoleARNHistory: every discovery role the connector has used, so
//     AuthSec's own earlier role is still recognised as its own after a
//     reconnect onto a new role;
//   - MonitoringSince, HistoryDays and HistoryFrom: kept while the connector
//     is being watched (the choice in the request is then not applied);
//     restarted (now, and the days asked for) for a new connector and for
//     one that was removed or purged, whose activity since the removal is
//     history.
func carryAWSMonitoringAttrs(attrs *models.AWSConnectorAttrs, existing *models.CloudConnector, roleARN string, historyDays int, now time.Time) {
	seen := map[string]bool{}
	add := func(arn string) {
		arn = strings.TrimSpace(arn)
		if arn != "" && !seen[strings.ToLower(arn)] {
			seen[strings.ToLower(arn)] = true
			attrs.RoleARNHistory = append(attrs.RoleARNHistory, arn)
		}
	}
	restart := true
	if existing != nil {
		prev := existing.AWSAttrs()
		// The trails a stack made outlive any role change (their buckets are
		// retained): always carried.
		attrs.EventStreamTrails = prev.EventStreamTrails
		// So do Complete setup's stacks and what AuthSec found reused (P3).
		attrs.ComponentStacks, attrs.ReusedMonitoring = prev.ComponentStacks, prev.ReusedMonitoring
		for _, a := range prev.RoleARNHistory {
			add(a)
		}
		add(prev.RoleARN)
		// The same role again (a manual reconnect onto the Quick Create role):
		// the stack that made it is still the one to name.
		if attrs.StackID == "" && strings.EqualFold(prev.RoleARN, roleARN) {
			attrs.StackID = prev.StackID
		}
		watched := existing.RevokedAt == nil && existing.PurgedAt == nil && existing.Status != models.CloudConnectorRevoked
		if watched {
			restart = false
			attrs.MonitoringSince, attrs.HistoryDays, attrs.HistoryFrom = prev.MonitoringSince, prev.HistoryDays, prev.HistoryFrom
		}
	}
	add(roleARN)
	sort.Strings(attrs.RoleARNHistory)
	if restart {
		// Microseconds: what verified_at keeps once Postgres has it, so the
		// notice can tell a restart by the two being equal.
		t := now.UTC().Truncate(time.Microsecond)
		from := t.Add(-time.Duration(historyDays) * 24 * time.Hour)
		days := historyDays
		attrs.MonitoringSince, attrs.HistoryDays, attrs.HistoryFrom = &t, &days, &from
	}
}

// ResolveAWSHistoryDays is the history choice of an onboarding request:
// history_days when given (one of models.AWSHistoryDayChoices), else the
// legacy history string ("import" is 90 days, "none" 0), else the default
// (90). A request naming both must agree. A bad value is
// ErrAWSInvalidHistory (caller input: 400).
func ResolveAWSHistoryDays(days *int, legacy string) (int, error) {
	legacy = strings.ToLower(strings.TrimSpace(legacy))
	fromLegacy := -1
	switch legacy {
	case "":
	case "import":
		fromLegacy = models.AWSHistoryDaysDefault
	case "none":
		fromLegacy = 0
	default:
		return 0, fmt.Errorf(`%w: history must be "import" or "none" (or use history_days)`, ErrAWSInvalidHistory)
	}
	switch {
	case days != nil && !models.ValidAWSHistoryDays(*days):
		return 0, fmt.Errorf("%w: history_days must be 0, 1, 7, 30 or 90", ErrAWSInvalidHistory)
	case days != nil && fromLegacy >= 0 && *days != fromLegacy:
		return 0, fmt.Errorf("%w: history and history_days disagree; send history_days only", ErrAWSInvalidHistory)
	case days != nil:
		return *days, nil
	case fromLegacy >= 0:
		return fromLegacy, nil
	}
	return models.AWSHistoryDaysDefault, nil
}

// AWSMonitoringNotice is what onboarding tells the console about history:
// whether this call (re)started monitoring, from when, and from when the
// CloudTrail reads take past activity.
type AWSMonitoringNotice struct {
	Restarted       bool       `json:"restarted"`
	Reconnected     bool       `json:"reconnected"`
	MonitoringSince *time.Time `json:"monitoring_since"`
	HistoryDays     *int       `json:"history_days"`
	HistoryFrom     *time.Time `json:"history_from"`
	Message         string     `json:"message"`
}

// AWSMonitoringNoticeFor reads the notice off a connector Onboard just
// recorded: Onboard stamps verified_at and, on a (re)start, monitoring_since
// with the same instant. Nil when the connector has no recorded monitoring
// start (connected before it was recorded and never removed since).
func AWSMonitoringNoticeFor(c *models.CloudConnector, created bool) *AWSMonitoringNotice {
	if c == nil {
		return nil
	}
	a := c.AWSAttrs()
	if a.MonitoringSince == nil || c.VerifiedAt == nil {
		return nil
	}
	n := &AWSMonitoringNotice{Reconnected: !created, MonitoringSince: a.MonitoringSince, HistoryDays: a.HistoryDays,
		HistoryFrom: a.HistoryFrom}
	if d := a.MonitoringSince.Sub(c.VerifiedAt.UTC()); d > time.Millisecond || d < -time.Millisecond {
		n.Reconnected = false
		n.Message = "Monitoring continues from " + a.MonitoringSince.UTC().Format(time.RFC3339) + ". The choice of past " +
			"activity applies only when monitoring starts: to choose again, remove the integration and connect it again."
		return n
	}
	n.Restarted = true
	if a.HistoryDays == nil || *a.HistoryDays == 0 {
		n.Message = "Monitoring starts now. Earlier CloudTrail activity is not read."
	} else {
		n.Message = fmt.Sprintf("The first scan imports up to %d day(s) of past CloudTrail activity as history: it builds "+
			"baselines and inventory evidence, and an alert on activity before now is marked historical (no case, no Slack "+
			"or SIEM). Only activity after you connect opens incidents.", *a.HistoryDays)
	}
	if !created {
		n.Message = "This account was connected before and was removed. Monitoring restarts now. " + n.Message
	}
	return n
}

// VerifyConnector re-proves an existing connection and records the verdict on
// the row.
//
// A failure is recorded, not raised and forgotten: status becomes 'error' with
// the reason, and verified_at is deliberately left alone so the console can
// still show when the connection last genuinely worked. It never deletes
// anything the connector previously discovered — "we cannot look right now" is
// not "it is gone".
func (s *AWSOnboardingService) VerifyConnector(
	ctx context.Context, workspaceID, id uuid.UUID,
) (*models.CloudConnector, error) {

	_, req, err := s.assumeRequestFor(workspaceID, id)
	if err != nil {
		return nil, err
	}

	probeCtx, cancel := context.WithTimeout(ctx, awsOnboardingTimeout)
	defer cancel()

	identity, verr := s.verifier.Verify(probeCtx, req)
	if verr != nil {
		// Same distinction as Onboard: our own probe budget firing is a
		// timeout to report, not caller input. Recorded on the row as-is,
		// so the console shows what actually happened.
		if probeCtx.Err() == context.DeadlineExceeded {
			verr = fmt.Errorf("%w: %v", ErrAWSProbeTimeout, verr)
		}
		updated, uerr := s.repo.MarkError(workspaceID, id, verr.Error(), ClassifyConnectorError(verr))
		if uerr != nil {
			return nil, uerr
		}
		return updated, verr
	}

	// ONE FIELD, WRITTEN IN PLACE. caller_arn is the only attr a verification
	// learns. Writing back the whole attrs blob read before the probe -- which
	// takes seconds, under retries -- silently undid a region change (PATCH
	// .../connectors/:id) that committed while AWS was answering. jsonb_set
	// touches caller_arn alone; MarkVerified with no attrs leaves the rest.
	if err := s.db.Exec(`UPDATE cloud_connector
		   SET attrs = jsonb_set(attrs, '{caller_arn}', to_jsonb(?::text), true)
		 WHERE workspace_id = ? AND id = ? AND provider = ?`,
		identity.ARN, workspaceID, id, models.CloudProviderAWS).Error; err != nil {
		return nil, err
	}
	return s.repo.MarkVerified(workspaceID, id, nil)
}

// ConfigForConnector returns an AWS config authenticated as a connector's
// discovery role. This is the entry point for every later AWS scan surface —
// IAM identities, access keys, policies, Bedrock, CloudTrail — so that the
// assume-role path, its retry policy and its session naming exist once.
//
// The session name carries the connector's short id, which means the customer
// can see in their own CloudTrail exactly which AuthSec connection made each
// call.
func (s *AWSOnboardingService) ConfigForConnector(
	ctx context.Context, workspaceID, id uuid.UUID, region string,
) (aws.Config, *models.CloudConnector, error) {

	c, req, err := s.assumeRequestFor(workspaceID, id)
	if err != nil {
		return aws.Config{}, nil, err
	}
	if region != "" {
		if err := awsdiscovery.ValidateRegion(region); err != nil {
			return aws.Config{}, nil, err
		}
		req.Region = region
	}

	// Asserted to the narrow ConfigProvider interface rather than to
	// *LiveVerifier, so a test double can supply a config too. A Verifier that
	// cannot produce one is a legitimate thing to have — proving a connection and
	// authenticating a scan are different jobs — so this is an assertion, not an
	// extra method on Verifier.
	provider, ok := s.verifier.(awsdiscovery.ConfigProvider)
	if !ok {
		return aws.Config{}, nil, errors.New("this AWS verifier cannot produce a session config")
	}
	cfg, err := provider.Config(ctx, req)
	if err != nil {
		return aws.Config{}, nil, err
	}
	return cfg, c, nil
}

// RevokeConnector revokes a connector and purges its stored ExternalId. The
// connector row and everything it discovered stay in place -- see
// CloudConnectorRepository.Revoke for why this is not a delete; the removal
// route then archives that data out of the screens (ArchiveAWSIntegration).
//
// The row goes first. A purge that fails leaves an unreferenced secret, which
// is untidy; a revoke that fails after the purge would leave a connector that
// looks usable and is not, and every scan against it would fail confusingly.
func (s *AWSOnboardingService) RevokeConnector(workspaceID, id uuid.UUID) error {
	authRef, err := s.repo.Revoke(workspaceID, id)
	if err != nil {
		return err
	}
	// Destroyed now; a failure (or no store) stays owed to the removal
	// worker and the purge (integration_secret_deletion), never forgotten.
	if authRef != "" && s.db != nil {
		retireSecretPath(context.Background(), s.db, workspaceID, id, authRef, secretKindDiscovery, s.SecretStore())
	} else if authRef != "" && s.vault != nil {
		_ = secretDestroy(s.vault, authRef)
	}
	// Turn its automatic-rescan schedule off. Re-onboarding the same account
	// reactivates this same connector row, and an old schedule must not
	// silently resume with it. Not fatal: the scheduler also skips revoked
	// connectors, so a failure here only matters after a re-onboard.
	if s.db != nil {
		if derr := NewAWSScanScheduleService(s.db, s).DisableForConnector(context.Background(), workspaceID, id); derr != nil {
			log.Printf("[aws-sched] could not disable the schedule of revoked connector=%s: %v", id, derr)
		}
	}
	return nil
}

// SecretStore is the service's secrets store as a SecretDeleter, for the
// removal's archive (nil when the service has none).
func (s *AWSOnboardingService) SecretStore() SecretDeleter {
	if s.vault == nil {
		return nil
	}
	return s.vault
}

// Connectors lists the workspace's AWS connectors.
func (s *AWSOnboardingService) Connectors(workspaceID uuid.UUID) ([]models.CloudConnector, error) {
	return s.repo.List(workspaceID, models.CloudProviderAWS)
}

// Connector reads one. On a service pinned to a run (ForRun) it answers that
// run's connector from the pinned row, so every scanner of the run sees the
// scope the run was claimed with.
func (s *AWSOnboardingService) Connector(workspaceID, id uuid.UUID) (*models.CloudConnector, error) {
	if p := s.pinned; p != nil && p.WorkspaceID == workspaceID && p.ID == id {
		cp := *p
		return &cp, nil
	}
	return s.repo.Get(workspaceID, id)
}

// ForRun returns a copy of the service pinned to the connector row as it is
// NOW, for one scan run.
//
// A REGION CHANGE APPLIES FROM THE NEXT SCAN (§5.3 PATCH, D-54: a run keeps
// the regions it was claimed with). The permission scanner's EKS pass and the
// workload scanner each read the connector's regions, minutes apart; without
// the pin, a PATCH landing between them changed the run already in flight --
// EKS read the old regions, compute the new ones, and the run's coverage
// described neither selection. The worker pins right after the claim.
func (s *AWSOnboardingService) ForRun(workspaceID, connectorID uuid.UUID) (*AWSOnboardingService, error) {
	c, err := s.repo.Get(workspaceID, connectorID)
	if err != nil {
		return nil, err
	}
	cp := *s
	cp.pinned = c
	return &cp, nil
}

/* ----------------------------- region selection --------------------------- */

// ErrAWSConnectorRevoked refuses an operation on a revoked connection: its
// ExternalId is purged, so AWS cannot be asked anything through it, and a
// configuration change would apply to scans that can never run.
var ErrAWSConnectorRevoked = errors.New("this connection was revoked; re-onboard the account first")

// InvalidRegionsError names the regions a selection cannot contain (§5.3:
// "422 invalid_region names the offender"): malformed codes, or regions not
// enabled in the account. An EMPTY selection is one too, with no region to
// name (D-90): it is not a region list the account could be scanned under.
type InvalidRegionsError struct {
	Regions []string
	Reason  string
}

func (e *InvalidRegionsError) Error() string {
	if len(e.Regions) == 0 {
		return e.Reason
	}
	return fmt.Sprintf("%s: %s", e.Reason, strings.Join(e.Regions, ", "))
}

// RegionSelectionError is a selection longer than the cap: 400 on the
// parameter, not 422 -- no region in it is at fault.
type RegionSelectionError struct{ Msg string }

func (e *RegionSelectionError) Error() string { return e.Msg }

// RegionsUnavailableError means the account's ENABLED regions could not be
// read from AWS: ec2:DescribeRegions was refused or throttled, the role could
// not be assumed underneath it, or AWS did not answer in time. Err keeps the
// SDK error chain, so awsdiscovery.FailedCall still names the call and the
// code AWS returned.
//
// It is distinct from every AuthSec-side failure (no secrets store, no base
// credentials, a connector with no role recorded), which never reach AWS and
// are 500s: GET .../regions answers THIS one with the selection it holds and
// the failure stated (200), and PATCH refuses with 422 regions_unavailable,
// because a selection is never accepted unvalidated (D-90).
type RegionsUnavailableError struct{ Err error }

func (e *RegionsUnavailableError) Error() string { return e.Err.Error() }
func (e *RegionsUnavailableError) Unwrap() error { return e.Err }

// EnabledRegions lists the regions enabled in the connector's account
// (ec2:DescribeRegions through the discovery role; §5.3 GET .../regions), with
// the connector as it was read.
//
// The client is signed for the region assumeRequestFor gives STS
// (awsdiscovery.SigningRegion): a selected region the account cannot disable
// when there is one. DescribeRegions is answered from any enabled region, but
// a selected OPT-IN region may since have been disabled -- the very case this
// route must be able to show (enabled: false) and a PATCH must be able to
// remove.
func (s *AWSOnboardingService) EnabledRegions(
	ctx context.Context, workspaceID, id uuid.UUID,
) ([]awsdiscovery.Region, *models.CloudConnector, error) {
	c, err := s.awsConnector(workspaceID, id)
	if err != nil {
		return nil, nil, err
	}
	if c.Status == models.CloudConnectorRevoked {
		return nil, c, ErrAWSConnectorRevoked
	}

	probeCtx, cancel := context.WithTimeout(ctx, awsOnboardingTimeout)
	defer cancel()

	api := s.regionsAPI
	if api == nil {
		cfg, _, cerr := s.ConfigForConnector(probeCtx, workspaceID, id, "")
		if cerr != nil {
			return nil, c, cerr
		}
		api = awsdiscovery.NewRegionsClient(cfg)
	}
	regions, err := awsdiscovery.EnabledRegions(probeCtx, api)
	if err != nil {
		if ctx.Err() != nil {
			// The CLIENT went away: nothing to report to AWS's account of it.
			return nil, c, err
		}
		// Our own probe budget firing is a timeout to report as one, never as
		// a denial or bad input.
		if probeCtx.Err() == context.DeadlineExceeded {
			err = fmt.Errorf("%w: %w", ErrAWSProbeTimeout, err)
		}
		return nil, c, &RegionsUnavailableError{Err: err}
	}
	return regions, c, nil
}

// UpdateRegions replaces the connector's region selection (§5.3 PATCH
// .../connectors/:id). Returns the updated connector and the selection it
// replaced.
//
// Validated in two steps, cheapest first: the codes' shape (no AWS call), then
// membership of the account's ENABLED regions, read live. Every offender is
// named. Nothing is written unless the whole selection is valid, and an
// enabled list that cannot be read refuses the change (RegionsUnavailableError)
// -- a selection is never accepted unvalidated (D-90). Stored de-duplicated
// and sorted.
//
// Applies from the NEXT scan: a run in flight reads its pinned row (ForRun).
func (s *AWSOnboardingService) UpdateRegions(
	ctx context.Context, workspaceID, id uuid.UUID, requested []string,
) (*models.CloudConnector, []string, error) {
	c, err := s.awsConnector(workspaceID, id)
	if err != nil {
		return nil, nil, err
	}
	if c.Status == models.CloudConnectorRevoked {
		return nil, nil, ErrAWSConnectorRevoked
	}
	before := c.AWSAttrs().Regions

	selection, err := normalizeRegionSelection(requested)
	if err != nil {
		return nil, before, err
	}

	enabled, _, err := s.EnabledRegions(ctx, workspaceID, id)
	if err != nil {
		return nil, before, err
	}
	on := make(map[string]bool, len(enabled))
	for _, r := range enabled {
		on[r.Name] = true
	}
	var offenders []string
	for _, r := range selection {
		if !on[r] {
			offenders = append(offenders, r)
		}
	}
	if len(offenders) > 0 {
		return nil, before, &InvalidRegionsError{Regions: offenders,
			Reason: "not enabled in this AWS account"}
	}

	updated, err := s.writeRegions(workspaceID, id, selection)
	if err != nil {
		return nil, before, err
	}
	return updated, before, nil
}

// writeRegions sets attrs.regions IN PLACE, atomically, on a live connector.
//
// jsonb_set rather than a read-modify-write of the whole blob: two writers of
// different attrs (a verify recording caller_arn, this) must not undo each
// other. The status predicate refuses a connector revoked since it was read.
//
// attrs.regions_ever_selected grows IN THE SAME STATEMENT, from the row as it
// is at the write -- its recorded history and the selection being replaced (a
// connector onboarded before PATCH existed has no history recorded: it never
// changed its selection, so its regions are its whole history) -- plus the new
// selection, sorted. Computed from the
// row, never from what the handler read before asking AWS: a second PATCH
// committing meanwhile must not drop a region from the history, or a later
// scan would treat that region's earlier results as gone rather than kept and
// stale (§2.14.13).
func (s *AWSOnboardingService) writeRegions(
	workspaceID, id uuid.UUID, regions []string,
) (*models.CloudConnector, error) {
	raw, err := json.Marshal(regions)
	if err != nil {
		return nil, err
	}
	var rows []models.CloudConnector
	if err := s.db.Raw(`UPDATE cloud_connector
		   SET attrs = jsonb_set(
		           jsonb_set(attrs, '{regions}', ?::jsonb, true),
		           '{regions_ever_selected}',
		           (SELECT COALESCE(jsonb_agg(u.region ORDER BY u.region), '[]'::jsonb)
		              FROM (SELECT jsonb_array_elements_text(CASE
		                             WHEN jsonb_typeof(attrs->'regions_ever_selected') = 'array'
		                             THEN attrs->'regions_ever_selected' ELSE '[]'::jsonb END) AS region
		                    UNION
		                    SELECT jsonb_array_elements_text(CASE
		                             WHEN jsonb_typeof(attrs->'regions') = 'array'
		                             THEN attrs->'regions' ELSE '[]'::jsonb END)
		                    UNION
		                    SELECT jsonb_array_elements_text(?::jsonb)) u
		             WHERE u.region <> ''),
		           true),
		       updated_at = now()
		 WHERE workspace_id = ? AND id = ? AND provider = ? AND status <> ?
		RETURNING *`,
		string(raw), string(raw), workspaceID, id, models.CloudProviderAWS, models.CloudConnectorRevoked,
	).Scan(&rows).Error; err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		// Revoked (or removed) between the read and the write.
		if _, gerr := s.awsConnector(workspaceID, id); gerr != nil {
			return nil, gerr
		}
		return nil, ErrAWSConnectorRevoked
	}
	return &rows[0], nil
}

// awsConnector reads a connector of this workspace that is an AWS connector;
// anything else is not found (a GCP connector id on an AWS route is absent,
// not a type error that confirms the id exists).
func (s *AWSOnboardingService) awsConnector(workspaceID, id uuid.UUID) (*models.CloudConnector, error) {
	c, err := s.repo.Get(workspaceID, id)
	if err != nil {
		return nil, err
	}
	if c.Provider != models.CloudProviderAWS {
		return nil, repositories.ErrCloudConnectorNotFound
	}
	return c, nil
}

/* --------------------------------- helpers -------------------------------- */

// assumeRequestFor rebuilds everything needed to become a connector's role:
// the non-secret half from the row, the ExternalId from the secrets store.
func (s *AWSOnboardingService) assumeRequestFor(
	workspaceID, id uuid.UUID,
) (*models.CloudConnector, awsdiscovery.AssumeRequest, error) {

	c, err := s.repo.Get(workspaceID, id)
	if err != nil {
		return nil, awsdiscovery.AssumeRequest{}, err
	}
	return s.assumeRequestForConnector(workspaceID, c)
}

// assumeRequestForConnector is assumeRequestFor for a connector row already
// read (the runtime broker reads it in a workspace transaction under RLS
// and calls the secrets store after that transaction, never inside it).
func (s *AWSOnboardingService) assumeRequestForConnector(
	workspaceID uuid.UUID, c *models.CloudConnector,
) (*models.CloudConnector, awsdiscovery.AssumeRequest, error) {

	var empty awsdiscovery.AssumeRequest
	id := c.ID
	if c.Provider != models.CloudProviderAWS {
		return nil, empty, fmt.Errorf("connector %s is a %s connector", id, c.Provider)
	}
	if s.vault == nil {
		return nil, empty, errors.New("secrets store not configured; the external id cannot be read")
	}

	attrs := c.AWSAttrs()
	if attrs.RoleARN == "" {
		return nil, empty, errors.New("connector has no role arn recorded; re-run onboarding")
	}
	// Signed for a selected region the account cannot disable, when there is
	// one -- never merely the first of a SORTED selection (D-90), which an
	// opt-in region the account later disabled would make unanswerable.
	region := awsdiscovery.SigningRegion(attrs.Regions)
	if region == "" {
		return nil, empty, errors.New("connector has no regions in scope; re-run onboarding")
	}

	secret, err := s.vault.ReadSecret(c.AuthRef)
	if err != nil {
		// Logged, not returned: the store's error names where the secret lives.
		log.Printf("aws connector %s (workspace %s): reading the external id failed: %v", id, workspaceID, err)
		return nil, empty, ErrExternalIDUnreadable
	}
	externalID, _ := secret["external_id"].(string)
	if externalID == "" {
		return nil, empty, errors.New("no external id stored for this connector; re-run onboarding")
	}

	return c, awsdiscovery.AssumeRequest{
		RoleARN:     attrs.RoleARN,
		ExternalID:  externalID,
		Region:      region,
		SessionName: scanSessionName(c.ID),
	}, nil
}

// recordedTemplateVersion is the template version Onboard records: what the
// stack reported when it reported one (normalised; "" when malformed), else
// this build's version (the manual path, which has no stack report).
//
// DECISION (P2-tv1). The manual role-ARN path keeps recording the build's
// version: no stack speaks there, and the console's manual instructions hand
// out this build's template. A manual connector on an older stack is caught
// the way it was before (the scan's AccessDenied names the missing call);
// connectors created by the stack callback, and every stack Update, record
// the stack's own version AND say so (AWSConnectorAttrs.TemplateVersionSource):
// a version without that provenance is the build's, so isolation and the
// "update available" fact treat it as unverified, never as current.
func recordedTemplateVersion(reported *string) string {
	if reported == nil {
		return awsdiscovery.TemplateVersion
	}
	return awsdiscovery.NormalizeTemplateVersion(*reported)
}

// RecordStackTemplateVersion records the template version a discovery
// stack's UPDATE reports (a template upgrade, or the rollback of one) on the
// connector the stack serves. A stack proves which connector it serves the
// way the create callback does: its role ARN is the connector's, its account
// the connector's scope, and its ExternalId equals the one AuthSec stored for
// that connector (constant-time compare). Anything else changes nothing. It
// returns how many connectors were updated (one per workspace that connected
// this role with this ExternalId; normally one).
func (s *AWSOnboardingService) RecordStackTemplateVersion(
	ctx context.Context, accountID, roleARN, externalID, reported string,
) (int, error) {
	if s.vault == nil || accountID == "" || roleARN == "" || externalID == "" {
		return 0, nil
	}
	var candidates []models.CloudConnector
	// TENANT-EXEMPT: a stack UPDATE callback names no workspace; its connector is found by account + role and proven by its ExternalId below.
	if err := s.db.WithContext(ctx).Where("provider = ? AND scope_id = ? AND status <> ? AND attrs->>'role_arn' = ?",
		models.CloudProviderAWS, accountID, models.CloudConnectorRevoked, roleARN).
		Order("id").Find(&candidates).Error; err != nil {
		return 0, err
	}
	version := awsdiscovery.NormalizeTemplateVersion(reported)
	updated := 0
	for _, c := range candidates {
		secret, err := s.vault.ReadSecret(c.AuthRef)
		if err != nil {
			log.Printf("aws connector %s: template version update: reading the external id failed: %v", c.ID, err)
			continue
		}
		stored, _ := secret["external_id"].(string)
		if stored == "" || subtle.ConstantTimeCompare([]byte(stored), []byte(externalID)) != 1 {
			continue
		}
		raw, err := json.Marshal(version)
		if err != nil {
			return updated, err
		}
		// The ExternalId proved the connector, and so its workspace: the
		// update runs under row-level security for that workspace alone.
		var n int64
		if err := tenancy.InWorkspace(ctx, s.db, c.WorkspaceID, func(tx *gorm.DB) error {
			res := tx.Exec(`UPDATE cloud_connector
			       SET attrs = jsonb_set(jsonb_set(attrs, '{template_version}', ?::jsonb, true),
			                             '{template_version_source}', to_jsonb(?::text), true), updated_at = now()
			     WHERE workspace_id = ? AND id = ? AND status <> ?`, string(raw), models.AWSTemplateVersionFromStack,
				c.WorkspaceID, c.ID, models.CloudConnectorRevoked)
			n = res.RowsAffected
			return res.Error
		}); err != nil {
			return updated, err
		}
		updated += int(n)
	}
	return updated, nil
}

// newAWSExternalIDPath is a fresh Vault path for one connection's
// ExternalId: the account's path of earlier releases (awsExternalIDPath)
// plus a random generation, so no other connection's cleanup can name it.
func newAWSExternalIDPath(workspaceID uuid.UUID, accountID string) (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return awsExternalIDPath(workspaceID, accountID) + "/g-" + hex.EncodeToString(b[:]), nil
}

// awsExternalIDPath is where a workspace's ExternalId for one account lived
// before connection-bound paths (newAWSExternalIDPath); still read through
// auth_ref, and deleted by removal and purge.
func awsExternalIDPath(workspaceID uuid.UUID, accountID string) string {
	return fmt.Sprintf("kv/data/secret/workspaces/%s/cloud-discovery/aws/%s",
		workspaceID.String(), accountID)
}

// onboardingSessionName names the probe session. Random, because at this point
// there is no connector id to name it after.
func onboardingSessionName() (string, error) {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("session name: %w", err)
	}
	return "authsec-onboarding-" + hex.EncodeToString(b), nil
}

// scanSessionName names a working session after its connector, so the calls
// AuthSec makes are attributable in the customer's own CloudTrail.
func scanSessionName(connectorID uuid.UUID) string {
	return "authsec-discovery-" + strings.ReplaceAll(connectorID.String(), "-", "")[:16]
}

// normalizeRegions lowercases, trims, de-duplicates and validates the operator's
// region selection, preserving the order given.
//
// At least one region is required rather than defaulted. IAM is global and
// would scan fine with none, but every regional surface after it — Lambda, ECS,
// EC2, Bedrock, AgentCore, EKS — would silently find nothing, and "we scanned
// and found no agents" is the most damaging wrong answer this connector can
// give. Making the operator choose keeps the cost decision visible.
func normalizeRegions(in []string) ([]string, error) {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, r := range in {
		r = strings.ToLower(strings.TrimSpace(r))
		if r == "" {
			continue
		}
		if err := awsdiscovery.ValidateRegion(r); err != nil {
			return nil, err
		}
		if _, dup := seen[r]; dup {
			continue
		}
		seen[r] = struct{}{}
		out = append(out, r)
	}
	if len(out) == 0 {
		return nil, errors.New("select at least one AWS region to scan")
	}
	if len(out) > maxRegionsPerConnector {
		return nil, fmt.Errorf("at most %d regions may be selected", maxRegionsPerConnector)
	}
	return out, nil
}

// normalizeRegionSelection is normalizeRegions for a region CHANGE (PATCH
// .../connectors/:id, D-90), where the caller must be told every malformed
// code at once (422 invalid_region names the offenders), not just the first.
// Duplicates are removed and the result is SORTED: a selection is a set, and
// storing it in one canonical order keeps the audit's before/after comparable.
// An empty selection is 422 invalid_region too -- no scan scope at all -- and
// only a selection over the cap is a 400.
func normalizeRegionSelection(in []string) ([]string, error) {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	var malformed []string
	for _, r := range in {
		r = strings.ToLower(strings.TrimSpace(r))
		if r == "" {
			continue
		}
		if _, dup := seen[r]; dup {
			continue
		}
		seen[r] = struct{}{}
		if err := awsdiscovery.ValidateRegion(r); err != nil {
			malformed = append(malformed, r)
			continue
		}
		out = append(out, r)
	}
	if len(malformed) > 0 {
		sort.Strings(malformed)
		return nil, &InvalidRegionsError{Regions: malformed, Reason: "not AWS region codes"}
	}
	if len(out) == 0 {
		return nil, &InvalidRegionsError{Regions: []string{}, Reason: "select at least one AWS region to scan"}
	}
	if len(out) > maxRegionsPerConnector {
		return nil, &RegionSelectionError{Msg: fmt.Sprintf("at most %d regions may be selected", maxRegionsPerConnector)}
	}
	sort.Strings(out)
	return out, nil
}
