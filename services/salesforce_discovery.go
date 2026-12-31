package services

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/authsec-ai/authsec/internal/salesforce"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/internal/vault"
	"github.com/authsec-ai/authsec/models"
	repositories "github.com/authsec-ai/authsec/repository"
)

/* salesforce_discovery.go lists the Agentforce agents of connected Salesforce
   orgs in the agent inventory.

   An org is a discovery source of kind salesforce, its instance_id the org's
   id. Its credential is in Vault only. A sync reads the org, then records what
   it read in one transaction. An agent missing from a complete listing is
   gone; an empty listing proves less (the user may have lost sight of them),
   so its agents become unknown. */

const (
	// SalesforceDiscoveryIntervalEnv is how often a connected org is read again
	// (a duration; "0" turns the schedule off).
	SalesforceDiscoveryIntervalEnv     = "SALESFORCE_DISCOVERY_INTERVAL"
	salesforceDefaultDiscoveryInterval = 12 * time.Hour
	salesforceSchedulerStartDelay      = 2 * time.Minute
	salesforceSchedulerTick            = 15 * time.Minute
	// salesforceRetryAfter is how long a failed org waits for its next try.
	salesforceRetryAfter  = time.Hour
	salesforceSyncTimeout = 3 * time.Minute

	salesforceInstancePrefix = "salesforce:"
)

var (
	// ErrSalesforceInput: what the admin typed cannot be used.
	ErrSalesforceInput = errors.New("invalid Salesforce connection")
	// ErrSalesforceVault: there is nowhere to keep the credential.
	ErrSalesforceVault = errors.New("Vault is not available")
	// ErrSalesforceNameTaken: another org of the workspace has the name.
	ErrSalesforceNameTaken = errors.New("another Salesforce connection has this display name")
	// ErrSalesforceBusy: someone else is connecting the same org right now.
	ErrSalesforceBusy = errors.New("this org is being connected by someone else; try again")
	// ErrSalesforceStore: the database refused. The cause is in the log only.
	ErrSalesforceStore = errors.New("what was read from Salesforce could not be saved")
	// ErrSalesforcePaused: the source is turned off.
	ErrSalesforcePaused = errors.New("this Salesforce connection is turned off")
)

// SalesforceDiscovery connects Salesforce orgs and reads their agents.
type SalesforceDiscovery struct {
	db     *gorm.DB
	vault  vault.VaultClient
	client *salesforce.Client
}

// NewSalesforceDiscovery reads Salesforce itself; vc may be nil when Vault is
// not configured, and then nothing can be connected or read.
func NewSalesforceDiscovery(db *gorm.DB, vc vault.VaultClient) *SalesforceDiscovery {
	return &SalesforceDiscovery{db: db, vault: vc, client: salesforce.NewClient()}
}

// WithClient replaces the Salesforce client (tests).
func (s *SalesforceDiscovery) WithClient(c *salesforce.Client) *SalesforceDiscovery {
	s.client = c
	return s
}

// SalesforceConnectInput is what an admin enters.
type SalesforceConnectInput struct {
	DisplayName  string
	MyDomain     string
	ClientID     string
	ClientSecret string
}

// SalesforceSyncResult is what one read of an org found.
type SalesforceSyncResult struct {
	Agents      int      `json:"agents"`
	New         int      `json:"new"`
	NotListed   int      `json:"no_longer_listed"`
	ClassicBots int      `json:"classic_bots_not_listed"`
	Gaps        []string `json:"gaps"`
}

// Connect checks the credential against Salesforce, keeps it in Vault and
// records the org as a source. Connecting an org again replaces its credential.
func (s *SalesforceDiscovery) Connect(ctx context.Context, ws uuid.UUID, actor string, in SalesforceConnectInput) (*models.DiscoverySource, bool, error) {
	domain, err := salesforce.NormalizeDomain(in.MyDomain)
	if err != nil {
		return nil, false, fmt.Errorf("%w: %s", ErrSalesforceInput, err)
	}
	cred := salesforce.Credentials{Domain: domain, ClientID: strings.TrimSpace(in.ClientID), ClientSecret: strings.TrimSpace(in.ClientSecret)}
	if cred.ClientID == "" || cred.ClientSecret == "" {
		return nil, false, fmt.Errorf("%w: client_id and client_secret are required", ErrSalesforceInput)
	}
	if s.vault == nil {
		return nil, false, ErrSalesforceVault
	}
	session, err := s.client.Login(ctx, cred)
	if err != nil {
		return nil, false, err
	}

	config, err := json.Marshal(map[string]string{"my_domain": domain, "org_id": session.OrgID})
	if err != nil {
		return nil, false, err
	}
	instance := salesforceInstancePrefix + session.OrgID
	name := strings.TrimSpace(in.DisplayName)
	var src models.DiscoverySource
	created := false
	wrote := ""
	err = tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		res := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
			Where("workspace_id = ? AND kind = ? AND instance_id = ?", ws, models.DiscoverySourceSalesforce, instance).
			Limit(1).Find(&src)
		if res.Error != nil {
			return res.Error
		}
		if created = res.RowsAffected == 0; created {
			src = models.DiscoverySource{ID: uuid.New(), WorkspaceID: ws, Kind: models.DiscoverySourceSalesforce,
				DisplayName: name, Config: config, Enabled: true, InstanceID: instance, CreatedBy: actor}
			if src.DisplayName == "" {
				src.DisplayName = domain
			}
			if err := tx.Create(&src).Error; err != nil {
				return err
			}
		} else {
			if name == "" {
				name = src.DisplayName
			}
			if err := tx.Model(&src).Where("workspace_id = ?", ws).Updates(map[string]interface{}{
				"display_name": name, "config": gorm.Expr("?::jsonb", string(config)), "enabled": true}).Error; err != nil {
				return err
			}
		}
		// Last, so a refused row leaves no secret behind and a failed write no row.
		path := models.SalesforceSecretPath(ws, src.ID)
		if err := s.vault.WriteSecret(path, map[string]interface{}{
			"my_domain": domain, "client_id": cred.ClientID, "client_secret": cred.ClientSecret}); err != nil {
			log.Printf("[salesforce] credential of source %s not stored: %v", src.ID, err)
			return ErrSalesforceVault
		}
		wrote = path
		return nil
	})
	if err != nil {
		if created && wrote != "" { // the commit failed
			if perr := PurgeDiscoverySecret(s.vault, wrote); perr != nil {
				log.Printf("[salesforce] credential at %s not removed: %v", wrote, perr)
			}
		}
		switch {
		case errors.Is(err, ErrSalesforceVault):
			return nil, false, err
		case isUniqueViolation(err, "discovery_sources_workspace_kind_name_key"):
			return nil, false, ErrSalesforceNameTaken
		case isUniqueViolation(err, "discovery_sources_instance_key"):
			return nil, false, ErrSalesforceBusy
		}
		log.Printf("[salesforce] connection of org %s not saved: %v", session.OrgID, err)
		return nil, false, ErrSalesforceStore
	}
	return &src, created, nil
}

// PurgeDiscoverySecret removes a deleted source's secret for good where Vault
// allows it, and otherwise its current version.
func PurgeDiscoverySecret(vc vault.VaultClient, path string) error {
	if _, err := vault.Destroy(vc, path); err != nil {
		return vc.DeleteSecret(path)
	}
	return nil
}

// Sync reads an org's agents into the inventory. A failure is also recorded on
// the source.
func (s *SalesforceDiscovery) Sync(ctx context.Context, ws, id uuid.UUID) (*SalesforceSyncResult, error) {
	ctx, cancel := context.WithTimeout(ctx, salesforceSyncTimeout)
	defer cancel()
	var src models.DiscoverySource
	if err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		return tx.First(&src, "workspace_id = ? AND id = ? AND kind = ?", ws, id, models.DiscoverySourceSalesforce).Error
	}); err != nil {
		return nil, err
	}
	if !src.Enabled {
		return nil, ErrSalesforcePaused
	}

	started := time.Now()
	inv, err := s.read(ctx, &src)
	var out *SalesforceSyncResult
	if err == nil {
		if out, err = s.record(ctx, &src, inv, started); err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			log.Printf("[salesforce] agents of source %s not saved: %v", id, err)
			err = ErrSalesforceStore
		}
	}
	if err != nil {
		// The read may have used up ctx.
		mctx, mcancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer mcancel()
		if merr := tenancy.InWorkspace(mctx, s.db, ws, func(tx *gorm.DB) error {
			return tx.Model(&models.DiscoverySource{}).Where("workspace_id = ? AND id = ?", ws, id).
				Updates(map[string]interface{}{"last_status": "error", "last_error": err.Error()}).Error
		}); merr != nil {
			log.Printf("[salesforce] failure of source %s not recorded: %v", id, merr)
		}
		return nil, err
	}
	return out, nil
}

// read signs in to the org and lists its agents.
func (s *SalesforceDiscovery) read(ctx context.Context, src *models.DiscoverySource) (*salesforce.Inventory, error) {
	if s.vault == nil {
		return nil, ErrSalesforceVault
	}
	secret, err := s.vault.ReadSecret(models.SalesforceSecretPath(src.WorkspaceID, src.ID))
	if err != nil {
		log.Printf("[salesforce] credential of source %s not read: %v", src.ID, err)
		return nil, fmt.Errorf("%w: the stored credential could not be read", ErrSalesforceVault)
	}
	// The domain is read with the credential, not from config: whoever edits
	// config must not choose where the credential goes.
	get := func(k string) string { v, _ := secret[k].(string); return v }
	cred := salesforce.Credentials{Domain: get("my_domain"), ClientID: get("client_id"), ClientSecret: get("client_secret")}
	if cred.ClientID == "" || cred.ClientSecret == "" {
		return nil, errors.New("this connection has no stored credential: connect the org again")
	}
	session, err := s.client.Login(ctx, cred)
	if err != nil {
		return nil, err
	}
	if salesforceInstancePrefix+session.OrgID != src.InstanceID {
		// A refreshed sandbox is a new org with new agent ids.
		return nil, errors.New("this address now belongs to another org (a refreshed sandbox gets a new id): connect it again")
	}
	return session.Agents(ctx)
}

// record stores one read of an org: all of it, or on an error nothing.
func (s *SalesforceDiscovery) record(ctx context.Context, src *models.DiscoverySource, inv *salesforce.Inventory, started time.Time) (*SalesforceSyncResult, error) {
	out := &SalesforceSyncResult{Agents: len(inv.Agents), ClassicBots: inv.ClassicBots, Gaps: append([]string{}, inv.Gaps...)}
	ws := src.WorkspaceID
	var stored []*models.DiscoveredAgent
	var isNew []bool
	err := tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		// One sync of a source records at a time, and none after its deletion.
		var held models.DiscoverySource
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
			First(&held, "workspace_id = ? AND id = ?", ws, src.ID).Error; err != nil {
			return err
		}
		repo := repositories.NewDiscoveryRepository(tx)
		listed := make([]string, 0, len(inv.Agents))
		for i := range inv.Agents {
			a, err := salesforceSighting(src, &inv.Agents[i], inv.VersionsRead, started)
			if err != nil {
				return err
			}
			listed = append(listed, a.Fingerprint)
			row, created, err := repo.UpsertSighting(a)
			if err != nil {
				return err
			}
			stored, isNew = append(stored, row), append(isNew, created)
			if created {
				out.New++
			}
		}

		status, reason := models.RuntimeStatusGone, "no longer listed by Salesforce"
		if len(listed) == 0 {
			status, reason = models.RuntimeStatusUnknown, "Salesforce listed no agents: they were deleted, or the app's user can no longer see them"
		}
		q := tx.Where("workspace_id = ? AND source = ? AND discovery_source_id = ?", ws, models.DiscoverySourceSalesforce, src.ID).
			Where("runtime_status NOT IN ?", []string{models.RuntimeStatusGone, status}).
			// A read that started later knows better.
			Where("runtime_observed_at IS NULL OR runtime_observed_at <= ?", started)
		if len(listed) > 0 {
			q = q.Where("NOT (fingerprint = ANY(?))", pq.Array(listed))
		}
		var missing []models.DiscoveredAgent
		if err := q.Find(&missing).Error; err != nil {
			return err
		}
		for _, a := range missing {
			if _, err := repo.ApplyLifecycleEvent(&models.DiscoveredAgentEvent{
				WorkspaceID: ws, Source: a.Source, DiscoverySourceID: &src.ID, Fingerprint: a.Fingerprint,
				Event: models.AgentEventAbsent, RuntimeStatus: status, Reason: reason,
				Channel: models.DiscoveryChannelControlPlane, ObservedAt: started,
			}); err != nil {
				return err
			}
		}
		out.NotListed = len(missing)

		last := map[string]interface{}{"last_sync_at": time.Now(), "last_status": "ok", "last_error": ""}
		if len(inv.Gaps) > 0 {
			last["last_status"], last["last_error"] = "partial", strings.Join(inv.Gaps, "; ")
		}
		return tx.Model(&models.DiscoverySource{}).Where("workspace_id = ? AND id = ?", ws, src.ID).Updates(last).Error
	})
	if err != nil {
		return nil, err
	}
	// As for any sighting (ReportSighting): best effort, the inventory is saved.
	for i, a := range stored {
		if isNew[i] {
			if _, err := NewIGABridgeManager(s.db).ProposeForAgent(ws, a.ID); err != nil {
				log.Printf("[salesforce] no correlation proposed for agent %s: %v", a.ID, err)
			}
		}
		if err := RecordSightingInstance(ctx, s.db, a); err != nil {
			log.Printf("[salesforce] agent %s not linked to its agent id: %v", a.ID, err)
		}
	}
	return out, nil
}

// salesforceSighting is an agent as an inventory row. Salesforce declares the
// agent; that it ran was not seen, so it is never "running".
func salesforceSighting(src *models.DiscoverySource, a *salesforce.Agent, versionsRead bool, at time.Time) (*models.DiscoveredAgent, error) {
	org := strings.TrimPrefix(src.InstanceID, salesforceInstancePrefix)
	signals := []string{"listed by Salesforce Agentforce"}
	status, reason := models.RuntimeStatusUnknown, "active in Salesforce; whether it ran is not known"
	switch {
	case a.ActiveVersion != "":
		signals = append(signals, "active version "+a.ActiveVersion)
	case !versionsRead:
		reason = "listed by Salesforce; its active version could not be read"
	default:
		status, reason = models.RuntimeStatusStopped, "no active version in Salesforce"
	}
	if u := a.User; u != nil {
		switch {
		case u.ModifyAllData == nil || u.ViewAllData == nil:
			signals = append(signals, "what its user can reach could not be read")
		case *u.ModifyAllData:
			signals = append(signals, "its user can change all data in the org")
		case *u.ViewAllData:
			signals = append(signals, "its user can read all data in the org")
		}
	}
	unasked := 0
	for _, x := range a.Actions {
		if !x.Confirm {
			unasked++
		}
	}
	if unasked > 0 {
		signals = append(signals, fmt.Sprintf("%d of %d actions run without asking a person", unasked, len(a.Actions)))
	}
	archetype := ""
	if a.User != nil { // it acts as a user of its own
		archetype = models.AgentArchetypeAutonomous
	}
	name := a.Label
	if name == "" {
		name = a.DeveloperName
	}
	meta, err := json.Marshal(map[string]interface{}{
		"provider": "salesforce", "platform": "Agentforce", "org_id": org, "agent": a, "signals": signals})
	if err != nil {
		return nil, err
	}
	return &models.DiscoveredAgent{
		ID: uuid.New(), WorkspaceID: src.WorkspaceID, Source: models.DiscoverySourceSalesforce, DiscoverySourceID: &src.ID,
		Fingerprint: salesforceInstancePrefix + org + ":" + a.ID, DisplayName: name, Metadata: meta,
		DeploymentOrigin: models.DeploymentOriginUnknown, EvidenceMode: models.EvidenceDeclared, Archetype: archetype,
		Status: models.DiscoveredAgentUnregistered, RuntimeStatus: status, RuntimeReason: reason, RuntimeObservedAt: &at,
		FirstSeenAt: at, LastSeenAt: at, SightingCount: 1, CreatedBy: "salesforce-discovery",
	}, nil
}

/* ------------------------------- schedule ------------------------------- */

// SalesforceDiscoveryIntervalFromEnv reads SALESFORCE_DISCOVERY_INTERVAL.
func SalesforceDiscoveryIntervalFromEnv() time.Duration {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(SalesforceDiscoveryIntervalEnv)))
	switch v {
	case "":
		return salesforceDefaultDiscoveryInterval
	case "0", "off", "false":
		return 0
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		log.Printf("[salesforce] %s=%q is not a duration; using %s", SalesforceDiscoveryIntervalEnv, v, salesforceDefaultDiscoveryInterval)
		return salesforceDefaultDiscoveryInterval
	}
	return d
}

// RunScheduler reads every org that is due, on one replica at a time, until ctx
// ends.
func (s *SalesforceDiscovery) RunScheduler(ctx context.Context, interval time.Duration) {
	if interval <= 0 || s.vault == nil {
		log.Printf("[salesforce] scheduled discovery is off (interval %s, Vault configured: %t)", interval, s.vault != nil)
		return
	}
	timer := time.NewTimer(salesforceSchedulerStartDelay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		RunAsLeader(ctx, s.db, "salesforce-discovery", func() { s.SyncDue(ctx, interval) }) // TENANT-EXEMPT: an advisory lock, no tenant rows
		timer.Reset(salesforceSchedulerTick)
	}
}

// SyncDue reads every connected org not read within interval. One that failed
// is tried again after salesforceRetryAfter. Returns how many were read.
func (s *SalesforceDiscovery) SyncDue(ctx context.Context, interval time.Duration) int {
	now := time.Now()
	var due []struct{ ID, WorkspaceID uuid.UUID }
	// TENANT-EXEMPT: the schedule covers every workspace; it reads ids only, and
	// each org is then read inside its own workspace.
	if err := s.db.WithContext(ctx).Model(&models.DiscoverySource{}).Select("id", "workspace_id").
		Where("kind = ? AND enabled AND instance_id LIKE ?", models.DiscoverySourceSalesforce, salesforceInstancePrefix+"%").
		Where("last_sync_at IS NULL OR last_sync_at < ?", now.Add(-interval)).
		Where("last_status <> 'error' OR updated_at < ?", now.Add(-min(salesforceRetryAfter, interval))).
		Order("last_sync_at NULLS FIRST").Scan(&due).Error; err != nil {
		log.Printf("[salesforce] scheduled discovery: could not list due orgs: %v", err)
		return 0
	}
	n := 0
	for _, d := range due {
		if ctx.Err() != nil {
			return n
		}
		if _, err := s.Sync(ctx, d.WorkspaceID, d.ID); err != nil {
			log.Printf("[salesforce] scheduled discovery of source %s failed: %v", d.ID, err)
			continue
		}
		n++
	}
	return n
}
