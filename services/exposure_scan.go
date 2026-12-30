package services

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/internal/vault"
	"github.com/authsec-ai/authsec/models"
)

// The exposure scan (SPEC-authsec-iga-backend.md §6.3; SecOps batch 3,
// track c6): per AWS connector, through its DISCOVERY role, the Cognito
// inventory and every bucket's public posture, stored as inventory
// (cloud_cognito_*, cloud_s3_public_access, 265-266), then the workspace's
// exposures re-evaluated (exposure.go).
//
// DECISION C6-1: the scan is its own worker, not a step of the IAM scan
// pipeline (AWSScanWorker.execute): it needs no barrier, no projection and
// no generation, and an exposure scan that fails must never fail or delay an
// inventory scan. One replica at a time per connector (a lease on
// exposure_scan_state); every ExposureScanInterval, or at once when someone
// asks (POST /exposures/scan). AUTHSEC_DISABLE_EXPOSURE_WORKER=true stops
// the worker on a replica (a kill switch, not a feature switch: the routes
// and the evaluation serve regardless).
//
// DECISION C6-2: a surface whose read was partial, denied or failed in a
// region keeps that region's previous rows (nothing is removed on a guess);
// only a complete read replaces them. Exposures are evaluated from the
// stored inventory, so a denied read never "fixes" an exposure.

// Exposure scan timing.
const (
	ExposureScanInterval  = 6 * time.Hour
	exposureScanLease     = 30 * time.Minute
	exposureWorkerTick    = 5 * time.Minute
	exposureScanBudget    = 20 * time.Minute
	exposureSurfaceCog    = "cognito"
	exposureSurfaceS3     = "s3_public"
	exposureReasonOldTpl  = "discovery template update needed"
	exposureLeaseHolderID = "exposure-scan"
)

// ExposureScanClients opens a connector's discovery role per region (tests
// install fakes).
type ExposureScanClients interface {
	Cognito(ctx context.Context, ws, connectorID uuid.UUID, region string) (awsdiscovery.CognitoClients, error)
	S3Public(ctx context.Context, ws, connectorID uuid.UUID, region string) (awsdiscovery.S3PublicClients, error)
}

var exposureDeps = struct {
	sync.RWMutex
	clients ExposureScanClients
	db      *gorm.DB
	kick    func(ws, connectorID uuid.UUID)
	// reassess replaces the background run of a queued reassessment (tests).
	reassess func(ws, exposureID uuid.UUID)
}{}

// SetExposureScanClients installs the AWS access of the exposure scan (nil:
// none). It returns the undo.
func SetExposureScanClients(c ExposureScanClients) (restore func()) {
	exposureDeps.Lock()
	prev := exposureDeps.clients
	exposureDeps.clients = c
	exposureDeps.Unlock()
	return func() { SetExposureScanClients(prev) }
}

// SetExposureScanKick replaces what POST /exposures/scan runs (tests: run
// synchronously). nil restores a background run. It returns the undo.
func SetExposureScanKick(f func(ws, connectorID uuid.UUID)) (restore func()) {
	exposureDeps.Lock()
	prev := exposureDeps.kick
	exposureDeps.kick = f
	exposureDeps.Unlock()
	return func() { SetExposureScanKick(prev) }
}

func exposureScanClients() ExposureScanClients {
	exposureDeps.RLock()
	defer exposureDeps.RUnlock()
	return exposureDeps.clients
}

// InstallExposures wires production: the discovery role through the
// onboarding service (ExternalIds in Vault). cmd/main.go calls it once.
func InstallExposures(db *gorm.DB) {
	exposureDeps.Lock()
	// TENANT-EXEMPT: not a statement: the process handle the background scan opens workspace transactions on.
	exposureDeps.db = db
	exposureDeps.Unlock()
	addr, tok := os.Getenv("VAULT_ADDR"), os.Getenv("VAULT_TOKEN")
	if addr == "" || tok == "" {
		log.Printf("[exposures] VAULT_ADDR/VAULT_TOKEN not set: no connector can be read; exposures come from stored inventory only")
		return
	}
	vc, err := vault.NewClient(addr, tok)
	if err != nil {
		log.Printf("[exposures] vault client: %v; no connector can be read", err)
		return
	}
	if exposureScanClients() == nil {
		SetExposureScanClients(liveExposureClients{onboarding: NewAWSOnboardingService(db, vc)})
	}
}

type liveExposureClients struct{ onboarding *AWSOnboardingService }

func (l liveExposureClients) Cognito(ctx context.Context, ws, conn uuid.UUID, region string) (awsdiscovery.CognitoClients, error) {
	cfg, _, err := l.onboarding.ConfigForConnector(ctx, ws, conn, region)
	if err != nil {
		return awsdiscovery.CognitoClients{}, err
	}
	return awsdiscovery.NewCognitoClients(cfg), nil
}

func (l liveExposureClients) S3Public(ctx context.Context, ws, conn uuid.UUID, region string) (awsdiscovery.S3PublicClients, error) {
	cfg, _, err := l.onboarding.ConfigForConnector(ctx, ws, conn, region)
	if err != nil {
		return awsdiscovery.S3PublicClients{}, err
	}
	return awsdiscovery.NewS3PublicClients(cfg), nil
}

// ExposureScanCoverage is what one scan of a connector could read.
type ExposureScanCoverage struct {
	TemplateVersion string                         `json:"template_version"`
	Cognito         []awsdiscovery.SurfaceCoverage `json:"cognito"`
	S3Public        awsdiscovery.SurfaceCoverage   `json:"s3_public"`
}

// ExposureScanResult reports one scan.
type ExposureScanResult struct {
	ConnectorID   uuid.UUID              `json:"connector_id"`
	Ran           bool                   `json:"ran"`
	Coverage      ExposureScanCoverage   `json:"coverage"`
	UserPools     int                    `json:"user_pools"`
	IdentityPools int                    `json:"identity_pools"`
	Buckets       int                    `json:"buckets"`
	Refresh       *ExposureRefreshResult `json:"refresh,omitempty"`
}

type exposureConnector struct {
	ID      uuid.UUID
	Account string
	Attrs   models.AWSConnectorAttrs
}

func readExposureConnector(tx *gorm.DB, ws, id uuid.UUID) (*exposureConnector, error) {
	var cs []models.CloudConnector
	if err := tx.Where("workspace_id = ? AND id = ? AND provider = ? AND status = ?", ws, id, models.CloudProviderAWS,
		models.CloudConnectorActive).Limit(1).Find(&cs).Error; err != nil {
		return nil, err
	}
	if len(cs) == 0 {
		return nil, GovNotFound()
	}
	return &exposureConnector{ID: cs[0].ID, Account: cs[0].ScopeID, Attrs: cs[0].AWSAttrs()}, nil
}

// ScanExposures runs one exposure scan of a connector of ws (when no other
// replica holds it), stores the inventory and re-evaluates the workspace's
// exposures. A connector of another workspace is 404.
func ScanExposures(ctx context.Context, db *gorm.DB, ws, connectorID uuid.UUID, now time.Time) (*ExposureScanResult, error) {
	if err := RequireExposures(db); err != nil {
		return nil, err
	}
	res := &ExposureScanResult{ConnectorID: connectorID}
	var conn *exposureConnector
	claimed := false
	holder := fmt.Sprintf("%s-%d", exposureLeaseHolderID, os.Getpid())
	if err := tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
		c, err := readExposureConnector(tx, ws, connectorID)
		if err != nil {
			return err
		}
		conn = c
		var got []uuid.UUID
		if err := tx.Raw(`INSERT INTO exposure_scan_state (workspace_id, connector_id, lease_until, lease_holder, last_started_at, updated_at)
		        VALUES (?, ?, ?, ?, ?, now())
		    ON CONFLICT (workspace_id, connector_id) DO UPDATE SET lease_until = EXCLUDED.lease_until, lease_holder = EXCLUDED.lease_holder,
		        last_started_at = EXCLUDED.last_started_at, updated_at = now()
		      WHERE exposure_scan_state.lease_until IS NULL OR exposure_scan_state.lease_until < ?
		    RETURNING connector_id`, ws, connectorID, now.Add(exposureScanLease), holder, now, now).Scan(&got).Error; err != nil {
			return err
		}
		claimed = len(got) > 0
		return nil
	}); err != nil {
		return nil, err
	}
	if !claimed {
		return res, nil
	}
	res.Ran = true
	cov, ups, buckets, scanErr := collectExposureInventory(ctx, ws, conn)
	res.Coverage = cov
	res.UserPools, res.IdentityPools, res.Buckets = len(ups.UserPools), len(ups.IdentityPools), len(buckets.Buckets)
	errText := ""
	if scanErr != nil {
		errText = truncate(scanErr.Error(), 2000)
	}
	covJSON, _ := json.Marshal(cov)
	if err := tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
		if scanErr == nil {
			if err := storeCognitoInventory(tx, ws, conn, ups, now); err != nil {
				return err
			}
			if err := storeS3PublicInventory(tx, ws, conn, buckets, now); err != nil {
				return err
			}
		}
		return tx.Exec(`UPDATE exposure_scan_state SET lease_until = NULL, lease_holder = '', last_finished_at = ?, coverage = ?::jsonb,
		        error = ?, updated_at = now() WHERE workspace_id = ? AND connector_id = ?`, now, string(covJSON), errText, ws, connectorID).Error
	}); err != nil {
		return nil, err
	}
	r, err := RefreshExposures(ctx, db, ws, now)
	if err != nil {
		return nil, err
	}
	res.Refresh = r
	return res, nil
}

// collectExposureInventory reads the connector through its discovery role.
// A connector whose template predates the exposure reads is recorded
// not_collected and nothing is called.
func collectExposureInventory(ctx context.Context, ws uuid.UUID, c *exposureConnector) (ExposureScanCoverage, awsdiscovery.CognitoInventory,
	awsdiscovery.S3PublicInventory, error) {
	cov := ExposureScanCoverage{TemplateVersion: c.Attrs.StackReportedTemplateVersion(), Cognito: []awsdiscovery.SurfaceCoverage{}}
	regions := append([]string(nil), c.Attrs.Regions...)
	sort.Strings(regions)
	if !awsdiscovery.GrantsExposureReads(cov.TemplateVersion) {
		reason := fmt.Sprintf("%s: template %q predates %s", exposureReasonOldTpl, cov.TemplateVersion, awsdiscovery.ExposureReadsTemplateVersion)
		for _, r := range regions {
			cov.Cognito = append(cov.Cognito,
				awsdiscovery.SurfaceCoverage{Surface: "cognito_user_pools", Region: r, State: awsdiscovery.CoverageNotCollected, Reason: reason},
				awsdiscovery.SurfaceCoverage{Surface: "cognito_identity_pools", Region: r, State: awsdiscovery.CoverageNotCollected, Reason: reason})
		}
		cov.S3Public = awsdiscovery.SurfaceCoverage{Surface: "s3_public", State: awsdiscovery.CoverageNotCollected, Reason: reason}
		return cov, awsdiscovery.CognitoInventory{}, awsdiscovery.S3PublicInventory{}, nil
	}
	clients := exposureScanClients()
	if clients == nil {
		return cov, awsdiscovery.CognitoInventory{}, awsdiscovery.S3PublicInventory{}, errors.New("AWS access for the exposure scan is not configured on this server")
	}
	sctx, cancel := context.WithTimeout(ctx, exposureScanBudget)
	defer cancel()
	partition := c.Attrs.Partition
	if partition == "" {
		partition = awsdiscovery.PartitionOf(c.Attrs.RoleARN)
	}
	cog := awsdiscovery.CollectCognito(sctx, partition, c.Account, regions, func(ctx context.Context, region string) (awsdiscovery.CognitoClients, error) {
		return clients.Cognito(ctx, ws, c.ID, region)
	}, awsdiscovery.CognitoOptions{})
	cov.Cognito = cog.Coverage
	home := awsdiscovery.SigningRegion(regions)
	if home == "" {
		home = "us-east-1"
	}
	s3inv := awsdiscovery.CollectS3Public(sctx, partition, c.Account, home, func(ctx context.Context, region string) (awsdiscovery.S3PublicClients, error) {
		return clients.S3Public(ctx, ws, c.ID, region)
	}, 0)
	cov.S3Public = s3inv.Coverage
	return cov, cog, s3inv, nil
}

// regionComplete is the set of regions whose surface read completely.
func regionComplete(cov []awsdiscovery.SurfaceCoverage, surface string) map[string]bool {
	out := map[string]bool{}
	for _, c := range cov {
		if c.Surface == surface && c.State == awsdiscovery.CoverageComplete {
			out[c.Region] = true
		}
	}
	return out
}

func jsonOf(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "null"
	}
	return string(b)
}

// A reading never replaces a newer one: a finding's own resource is read again
// on its own (exposure_reassess.go) while an account's scan may still be
// running, and the scan's rows are dated by its start.

// storeCognitoInventory writes one connector's Cognito inventory (DECISION
// C6-2) and the identity pool -> role links with their audience.
func storeCognitoInventory(tx *gorm.DB, ws uuid.UUID, c *exposureConnector, inv awsdiscovery.CognitoInventory, now time.Time) error {
	upDone := regionComplete(inv.Coverage, "cognito_user_pools")
	ipDone := regionComplete(inv.Coverage, "cognito_identity_pools")
	seenUP := map[string][]string{}
	for _, p := range inv.UserPools {
		seenUP[p.Region] = append(seenUP[p.Region], p.ARN)
		attrs := map[string]any{"auto_verified_attributes": nonNilStrings(p.AutoVerified), "username_attributes": nonNilStrings(p.UsernameAttributes),
			"pre_sign_up_trigger": p.PreSignUpTrigger, "status": p.Status}
		if err := tx.Exec(`INSERT INTO cloud_cognito_user_pool (workspace_id, connector_id, account_id, region, pool_id, arn, name, self_sign_up,
		        mfa_configuration, estimated_users, deletion_protection, attrs, first_seen_at, last_seen_at)
		    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?::jsonb, ?, ?)
		    ON CONFLICT (workspace_id, arn) DO UPDATE SET connector_id = EXCLUDED.connector_id, name = EXCLUDED.name,
		        self_sign_up = EXCLUDED.self_sign_up, mfa_configuration = EXCLUDED.mfa_configuration, estimated_users = EXCLUDED.estimated_users,
		        deletion_protection = EXCLUDED.deletion_protection, attrs = EXCLUDED.attrs, last_seen_at = EXCLUDED.last_seen_at
		      WHERE cloud_cognito_user_pool.last_seen_at <= EXCLUDED.last_seen_at`,
			ws, c.ID, c.Account, p.Region, p.ID, p.ARN, truncate(p.Name, 256), p.SelfSignUp, mfaValue(p.MFA), p.EstimatedUsers,
			truncate(p.DeletionProtection, 32), jsonOf(attrs), now, now).Error; err != nil {
			return err
		}
	}
	for region := range upDone {
		q := `DELETE FROM cloud_cognito_user_pool WHERE workspace_id = ? AND connector_id = ? AND region = ?`
		args := []any{ws, c.ID, region}
		if l := seenUP[region]; len(l) > 0 {
			q += ` AND arn NOT IN ?`
			args = append(args, l)
		}
		if err := tx.Exec(q, args...).Error; err != nil {
			return err
		}
	}
	// Self sign-up of every user pool of the workspace (a pool may be linked
	// from another connector's identity pool).
	var pools []struct {
		ARN        string
		SelfSignUp bool
	}
	if err := tx.Raw(`SELECT arn, self_sign_up FROM cloud_cognito_user_pool WHERE workspace_id = ?`, ws).Scan(&pools).Error; err != nil {
		return err
	}
	selfSignUp := map[string]bool{}
	for _, p := range pools {
		selfSignUp[p.ARN] = p.SelfSignUp
	}
	seenIP := map[string][]string{}
	for _, p := range inv.IdentityPools {
		seenIP[p.Region] = append(seenIP[p.Region], p.ARN)
		var rowIDs []uuid.UUID
		if err := tx.Raw(`INSERT INTO cloud_cognito_identity_pool (workspace_id, connector_id, account_id, region, pool_id, arn, name,
		        allow_unauthenticated, allow_classic_flow, authenticated_role_arn, unauthenticated_role_arn, providers, role_mappings,
		        roles_error, first_seen_at, last_seen_at)
		    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?::jsonb, ?::jsonb, ?, ?, ?)
		    ON CONFLICT (workspace_id, arn) DO UPDATE SET connector_id = EXCLUDED.connector_id, name = EXCLUDED.name,
		        allow_unauthenticated = EXCLUDED.allow_unauthenticated, allow_classic_flow = EXCLUDED.allow_classic_flow,
		        authenticated_role_arn = EXCLUDED.authenticated_role_arn, unauthenticated_role_arn = EXCLUDED.unauthenticated_role_arn,
		        providers = EXCLUDED.providers, role_mappings = EXCLUDED.role_mappings, roles_error = EXCLUDED.roles_error,
		        last_seen_at = EXCLUDED.last_seen_at
		      WHERE cloud_cognito_identity_pool.last_seen_at <= EXCLUDED.last_seen_at
		    RETURNING id`, ws, c.ID, c.Account, p.Region, p.ID, p.ARN, truncate(p.Name, 256), p.AllowUnauthenticated, p.AllowClassicFlow,
			p.AuthenticatedRoleARN, p.UnauthenticatedRoleARN, jsonOf(p.Providers), jsonOf(p.RoleMappings), truncate(p.RolesError, 512), now, now).
			Scan(&rowIDs).Error; err != nil {
			return err
		}
		if len(rowIDs) == 0 {
			continue // read again since this reading began: that one stands
		}
		rowID := rowIDs[0]
		if p.RolesError != "" {
			// Roles unknown this time: keep the links last read.
			continue
		}
		var via []string
		for _, pr := range p.Providers {
			if pr.UserPoolARN != "" && selfSignUp[pr.UserPoolARN] {
				via = append(via, pr.UserPoolARN)
			}
		}
		sort.Strings(via)
		authAudience := "authenticated_users"
		if len(via) > 0 {
			authAudience = "self_signup_users"
		}
		type link struct{ kind, arn, audience string }
		var links []link
		if p.AllowUnauthenticated && p.UnauthenticatedRoleARN != "" {
			links = append(links, link{"unauthenticated", p.UnauthenticatedRoleARN, "anonymous_internet"})
		}
		if p.AuthenticatedRoleARN != "" {
			links = append(links, link{"authenticated", p.AuthenticatedRoleARN, authAudience})
		}
		for _, rm := range p.RoleMappings {
			for _, r := range rm.RoleARNs {
				links = append(links, link{"rule", r, authAudience})
			}
		}
		if err := tx.Exec(`DELETE FROM cloud_cognito_identity_pool_role WHERE workspace_id = ? AND identity_pool_row_id = ?`, ws, rowID).Error; err != nil {
			return err
		}
		seen := map[string]bool{}
		for _, l := range links {
			if seen[l.kind+"|"+l.arn] {
				continue
			}
			seen[l.kind+"|"+l.arn] = true
			if err := tx.Exec(`INSERT INTO cloud_cognito_identity_pool_role (workspace_id, connector_id, identity_pool_row_id, role_kind, role_arn,
			        audience, via_user_pools, identity_id, first_seen_at, last_seen_at)
			    SELECT ?, ?, ?, ?, ?, ?, ?::jsonb,
			        (SELECT ci.id FROM cloud_identity ci WHERE ci.workspace_id = ? AND ci.connector_id = ? AND ci.native_id = ? LIMIT 1), ?, ?`,
				// Only this connector's identity (migration 296's integration-
				// qualified key); the readers re-resolve a NULL link by ARN.
				ws, c.ID, rowID, l.kind, l.arn, l.audience, jsonOf(nonNilStrings(via)), ws, c.ID, l.arn, now, now).Error; err != nil {
				return err
			}
		}
	}
	for region := range ipDone {
		q := `DELETE FROM cloud_cognito_identity_pool WHERE workspace_id = ? AND connector_id = ? AND region = ?`
		args := []any{ws, c.ID, region}
		if l := seenIP[region]; len(l) > 0 {
			q += ` AND arn NOT IN ?`
			args = append(args, l)
		}
		if err := tx.Exec(q, args...).Error; err != nil {
			return err
		}
	}
	return nil
}

func mfaValue(m string) string {
	switch m {
	case "OFF", "ON", "OPTIONAL":
		return m
	}
	return ""
}

// storeS3PublicInventory writes one connector's bucket postures (DECISION
// C6-2: rows are removed only after a complete read).
func storeS3PublicInventory(tx *gorm.DB, ws uuid.UUID, c *exposureConnector, inv awsdiscovery.S3PublicInventory, now time.Time) error {
	var seen []string
	for _, b := range inv.Buckets {
		seen = append(seen, b.ARN)
		access := b.Access
		if access != "read" && access != "write" {
			access = ""
		}
		if err := tx.Exec(`INSERT INTO cloud_s3_public_access (workspace_id, connector_id, account_id, region, bucket_name, bucket_arn,
		        account_block, bucket_block, policy_public, acl_public_read, acl_public_write, public_policy_actions, public_statements,
		        effective_public, public_via, access, read_errors, first_seen_at, last_seen_at)
		    VALUES (?, ?, ?, ?, ?, ?, ?::jsonb, ?::jsonb, ?, ?, ?, ?::jsonb, ?::jsonb, ?, ?::jsonb, ?, ?::jsonb, ?, ?)
		    ON CONFLICT (workspace_id, bucket_arn) DO UPDATE SET connector_id = EXCLUDED.connector_id, region = EXCLUDED.region,
		        account_block = EXCLUDED.account_block, bucket_block = EXCLUDED.bucket_block, policy_public = EXCLUDED.policy_public,
		        acl_public_read = EXCLUDED.acl_public_read, acl_public_write = EXCLUDED.acl_public_write,
		        public_policy_actions = EXCLUDED.public_policy_actions, public_statements = EXCLUDED.public_statements,
		        effective_public = EXCLUDED.effective_public, public_via = EXCLUDED.public_via, access = EXCLUDED.access,
		        read_errors = EXCLUDED.read_errors, last_seen_at = EXCLUDED.last_seen_at
		      WHERE cloud_s3_public_access.last_seen_at <= EXCLUDED.last_seen_at`,
			ws, c.ID, c.Account, truncate(b.Region, 32), b.Name, b.ARN, jsonOf(b.Account), jsonOf(b.Bucket), b.PolicyPublic, b.ACLPublicRead,
			b.ACLPublicWrite, jsonOf(nonNilStrings(b.PublicPolicyActions)), jsonOf(append([]awsdiscovery.PublicStatement{}, b.PublicStatements...)),
			b.EffectivePublic, jsonOf(nonNilStrings(b.PublicVia)), access,
			jsonOf(nonNilStrings(b.ReadErrors)), now, now).Error; err != nil {
			return err
		}
	}
	if inv.Coverage.State == awsdiscovery.CoverageComplete {
		q := `DELETE FROM cloud_s3_public_access WHERE workspace_id = ? AND connector_id = ?`
		args := []any{ws, c.ID}
		if len(seen) > 0 {
			q += ` AND bucket_arn NOT IN ?`
			args = append(args, seen)
		}
		return tx.Exec(q, args...).Error
	}
	return nil
}

/* ---------------------------------- worker --------------------------------- */

// RequestExposureScan is POST /exposures/scan: it marks the connector due
// and starts its scan (in the background; tests run it synchronously).
func RequestExposureScan(ctx context.Context, db *gorm.DB, ws, connectorID uuid.UUID, now time.Time) error {
	if err := RequireExposures(db); err != nil {
		return err
	}
	if err := tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
		if _, err := readExposureConnector(tx, ws, connectorID); err != nil {
			return err
		}
		return tx.Exec(`INSERT INTO exposure_scan_state (workspace_id, connector_id, requested_at, updated_at) VALUES (?, ?, ?, now())
		    ON CONFLICT (workspace_id, connector_id) DO UPDATE SET requested_at = EXCLUDED.requested_at, updated_at = now()`,
			ws, connectorID, now).Error
	}); err != nil {
		return err
	}
	exposureDeps.RLock()
	// TENANT-EXEMPT: not a statement: the process handle the background scan opens its workspace transactions on.
	kick, pdb := exposureDeps.kick, exposureDeps.db
	exposureDeps.RUnlock()
	if kick != nil {
		kick(ws, connectorID)
		return nil
	}
	if pdb == nil {
		// TENANT-EXEMPT: not a statement: the handle the background scan opens its workspace transactions on.
		pdb = db
	}
	go func() {
		if _, err := ScanExposures(context.Background(), pdb, ws, connectorID, time.Now().UTC()); err != nil {
			log.Printf("[exposures] workspace %s connector %s: scan: %v", ws, connectorID, err)
		}
	}()
	return nil
}

// ExposureSweep finishes the workspace's waiting reassessments, scans its due
// connectors and re-evaluates its exposures (old keys and log searches move
// without a scan).
func ExposureSweep(ctx context.Context, db *gorm.DB, ws uuid.UUID, now time.Time) error {
	if err := runDueReassessments(ctx, db, ws, now); err != nil {
		log.Printf("[exposures] workspace %s: reassessments: %v", ws, err)
	}
	var due []uuid.UUID
	if err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		return tx.Raw(`SELECT c.id FROM cloud_connector c
		    LEFT JOIN exposure_scan_state s ON s.workspace_id = c.workspace_id AND s.connector_id = c.id
		   WHERE c.workspace_id = ? AND c.provider = 'aws' AND c.scope_kind = 'account' AND c.status = 'active'
		     AND (s.last_finished_at IS NULL OR s.last_finished_at < ? OR (s.requested_at IS NOT NULL AND s.requested_at > COALESCE(s.last_started_at, '-infinity')))
		   ORDER BY s.last_finished_at NULLS FIRST, c.id LIMIT 20`, ws, now.Add(-ExposureScanInterval)).Scan(&due).Error
	}); err != nil {
		return err
	}
	for _, id := range due {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if _, err := ScanExposures(ctx, db, ws, id, now); err != nil {
			log.Printf("[exposures] workspace %s connector %s: %v", ws, id, err)
		}
	}
	_, err := RefreshExposures(ctx, db, ws, now)
	return err
}

// RunExposureWorker sweeps every workspace each tick
// (AUTHSEC_DISABLE_EXPOSURE_WORKER=true stops it on this replica).
func RunExposureWorker(ctx context.Context, db *gorm.DB) {
	if os.Getenv("AUTHSEC_DISABLE_EXPOSURE_WORKER") == "true" {
		log.Printf("[exposures] worker not started: AUTHSEC_DISABLE_EXPOSURE_WORKER=true")
		return
	}
	for {
		if ok, _ := ExposuresStatus(db); ok {
			wss, err := listWorkspaceIDs(ctx, db)
			if err != nil && ctx.Err() == nil {
				log.Printf("[exposures] list workspaces: %v", err)
			}
			for _, ws := range wss {
				if ctx.Err() != nil {
					return
				}
				if err := ExposureSweep(ctx, db, ws, time.Now().UTC()); err != nil {
					log.Printf("[exposures] sweep workspace %s: %v", ws, err)
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(exposureWorkerTick):
		}
	}
}
