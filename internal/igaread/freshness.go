package igaread

// Inventory freshness (REVIEW-pr124 P1 #8, wt/CONTRACT-lifecycle.md
// "Inventory state and freshness"). meta.published_at is the time of the
// newest graph revision, which a purge keeps (DECISION PD-4): read alone it
// said "As of 4 days ago" for a workspace with no account connected. Every
// graph meta therefore also says, from CURRENT integrations only
// (readscope.CurrentInventory):
//
//	inventory_state      no_accounts | waiting_first_scan | discovering |
//	                     ready | incomplete
//	as_of                the oldest of the current accounts' newest completed
//	                     readings (null for no_accounts, waiting_first_scan,
//	                     discovering): the whole inventory is at least this fresh
//	incomplete_accounts  when incomplete: each account that is not ready, with
//	                     why (waiting_first_scan, discovering, scan_incomplete,
//	                     access_lost)
//	inventory            the same three per provider: aws (graph publications)
//	                     and azure (published discovery runs; Azure has no
//	                     publication)
//
// The top-level fields are AWS's: the graph lists and details are AWS's by
// contract (D-6, D-75). A removing, removed, purging or purged account never
// counts: no state, no as_of, no incomplete entry.
//
//	per current account     newest completed reading   latest run / access
//	  waiting_first_scan    none                        none, failed, abandoned
//	  discovering           none                        queued, running, or
//	                                                    published and projecting
//	  access_lost           some                        status error, or the
//	                                                    rule of connections_access.go
//	  scan_incomplete       some, coverage incomplete   -
//	  ready                 some, coverage complete     -
//
//	workspace: no current account -> no_accounts; none has a reading ->
//	discovering if any is discovering, else waiting_first_scan; every one
//	ready -> ready; else incomplete.

import (
	"encoding/json"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/readscope"
	"github.com/authsec-ai/authsec/models"
)

// Inventory states (meta.inventory_state).
const (
	InventoryNoAccounts       = "no_accounts"
	InventoryWaitingFirstScan = "waiting_first_scan"
	InventoryDiscovering      = "discovering"
	InventoryReady            = "ready"
	InventoryIncomplete       = "incomplete"
)

// Why an account is not ready (incomplete_accounts[].reason).
const (
	InventoryReasonWaiting    = "waiting_first_scan"
	InventoryReasonDiscover   = "discovering"
	InventoryReasonIncomplete = "scan_incomplete"
	InventoryReasonAccessLost = "access_lost"
)

// IncompleteAccount is one current account that is not ready.
type IncompleteAccount struct {
	Integration string `json:"integration"`
	AccountID   string `json:"account_id"`
	Label       string `json:"label"`
	Reason      string `json:"reason"`
	// AsOf is this account's newest completed reading, null before its first.
	AsOf any `json:"as_of"`
}

// ProviderInventory is one provider's inventory state.
type ProviderInventory struct {
	State              string              `json:"inventory_state"`
	AsOf               any                 `json:"as_of"`
	IncompleteAccounts []IncompleteAccount `json:"incomplete_accounts,omitempty"`
}

// InventoryFreshness is embedded in every graph meta (ListMeta, DetailMeta,
// the unified inventory's meta). The top-level fields are AWS's.
type InventoryFreshness struct {
	InventoryState     string                        `json:"inventory_state,omitempty"`
	AsOf               any                           `json:"as_of"`
	IncompleteAccounts []IncompleteAccount           `json:"incomplete_accounts,omitempty"`
	Inventory          map[string]*ProviderInventory `json:"inventory,omitempty"`
}

// freshnessProviders are the providers an inventory state is given for:
// those whose discovery runs are cloud_scan_run rows.
var freshnessProviders = []string{models.CloudProviderAWS, models.CloudProviderAzure}

// freshnessMeta is the request's InventoryFreshness, computed once per
// snapshot. A database error is kept on the query and fails the request when
// fn returns (Read); the meta is then empty.
func (q *Query) freshnessMeta() InventoryFreshness {
	if q == nil || q.tx == nil {
		return InventoryFreshness{}
	}
	if q.fresh == nil && q.freshErr == nil {
		f, err := q.Freshness()
		if err != nil {
			q.freshErr = err
			return InventoryFreshness{}
		}
		q.fresh = f
	}
	if q.fresh == nil {
		return InventoryFreshness{}
	}
	return *q.fresh
}

// Freshness computes the inventory state of every provider in the snapshot.
func (q *Query) Freshness() (*InventoryFreshness, error) {
	out := &InventoryFreshness{Inventory: map[string]*ProviderInventory{}}
	for _, p := range freshnessProviders {
		pi, err := q.providerInventory(p)
		if err != nil {
			return nil, err
		}
		out.Inventory[p] = pi
	}
	aws := out.Inventory[models.CloudProviderAWS]
	out.InventoryState, out.AsOf, out.IncompleteAccounts = aws.State, aws.AsOf, aws.IncompleteAccounts
	return out, nil
}

// freshReading is a connector's newest completed reading.
type freshReading struct {
	ConnectorID uuid.UUID
	At          time.Time
	Coverage    json.RawMessage
}

func (q *Query) providerInventory(provider string) (*ProviderInventory, error) {
	tx := q.DB()
	var conns []models.CloudConnector
	scope := tx.Where("workspace_id = ? AND provider = ?", q.WS, provider).
		Scopes(readscope.Connectors(readscope.CurrentInventory))
	if provider == models.CloudProviderAzure {
		// The tenant is the connection; its subscriptions are inside it.
		scope = scope.Where("scope_kind <> ?", models.CloudScopeSubscription)
	}
	if err := scope.Order("created_at, id").Find(&conns).Error; err != nil {
		return nil, err
	}
	if len(conns) == 0 {
		return &ProviderInventory{State: InventoryNoAccounts, AsOf: nil}, nil
	}
	ids := make([]uuid.UUID, 0, len(conns))
	for i := range conns {
		ids = append(ids, conns[i].ID)
	}

	// Each connector's latest run (live first), the statement /pipeline reads.
	var latest []pipelineRun
	if err := tx.Raw(PipelineLatestRunsSQL, models.CloudScanRunQueued, models.CloudScanRunRunning,
		q.WS, provider).Scan(&latest).Error; err != nil {
		return nil, err
	}
	latestBy := map[uuid.UUID]*pipelineRun{}
	for i := range latest {
		latestBy[latest[i].ConnectorID] = &latest[i]
	}

	// Each connector's newest completed reading: AWS's newest graph
	// publication of its runs; Azure's newest published run.
	var readings []freshReading
	var err error
	if provider == models.CloudProviderAWS {
		err = tx.Raw(`SELECT DISTINCT ON (r.connector_id) r.connector_id, p.published_at AS at, r.coverage
		                FROM iga_publication p
		                JOIN cloud_scan_run r ON r.workspace_id = p.workspace_id AND r.id = p.scan_run_id
		               WHERE p.workspace_id = ? AND r.connector_id IN ?
		               ORDER BY r.connector_id, p.rev DESC`, q.WS, ids).Scan(&readings).Error
	} else {
		err = tx.Raw(`SELECT DISTINCT ON (r.connector_id) r.connector_id, r.published_at AS at, r.coverage
		                FROM cloud_scan_run r
		               WHERE r.workspace_id = ? AND r.connector_id IN ? AND r.status = ? AND r.published_at IS NOT NULL
		               ORDER BY r.connector_id, r.published_at DESC, r.id DESC`,
			q.WS, ids, models.CloudScanRunPublished).Scan(&readings).Error
	}
	if err != nil {
		return nil, err
	}
	readingOf := map[uuid.UUID]*freshReading{}
	for i := range readings {
		readingOf[readings[i].ConnectorID] = &readings[i]
	}
	lost := map[uuid.UUID]*accessLost{}
	if provider == models.CloudProviderAWS {
		if lost, err = q.accessLost(); err != nil {
			return nil, err
		}
	}

	var (
		oldest                  *time.Time
		anyReading, discovering bool
		notReady                []IncompleteAccount
	)
	for i := range conns {
		c := &conns[i]
		label, account := c.ScopeID, c.ScopeID
		if provider == models.CloudProviderAWS {
			label = connectorLabel(c.Attrs, c.ScopeID)
		} else if n := c.AzureTenantAttrs().TenantDisplayName; n != "" {
			label = n
		}
		reading := readingOf[c.ID]
		entry := IncompleteAccount{Integration: R(RefConnector, c.ID), AccountID: account, Label: label}
		if reading == nil {
			entry.Reason = InventoryReasonWaiting
			if run := latestBy[c.ID]; run != nil && freshDiscovering(provider, c.Status, run) {
				entry.Reason = InventoryReasonDiscover
				discovering = true
			}
			notReady = append(notReady, entry)
			continue
		}
		anyReading = true
		at := reading.At
		if oldest == nil || at.Before(*oldest) {
			oldest = &at
		}
		entry.AsOf = T(at)
		switch {
		case lost[c.ID] != nil || c.Status == models.CloudConnectorError:
			entry.Reason = InventoryReasonAccessLost
		case !models.DecodeScanCoverage(reading.Coverage).Complete():
			entry.Reason = InventoryReasonIncomplete
		default:
			continue // ready
		}
		notReady = append(notReady, entry)
	}

	pi := &ProviderInventory{AsOf: nil}
	switch {
	case !anyReading && discovering:
		pi.State = InventoryDiscovering
	case !anyReading:
		pi.State = InventoryWaitingFirstScan
	case len(notReady) == 0:
		pi.State, pi.AsOf = InventoryReady, T(*oldest)
	default:
		pi.State, pi.AsOf = InventoryIncomplete, T(*oldest)
		sort.SliceStable(notReady, func(i, j int) bool {
			if a, b := strings.ToLower(notReady[i].Label), strings.ToLower(notReady[j].Label); a != b {
				return a < b
			}
			return notReady[i].Integration < notReady[j].Integration
		})
		pi.IncompleteAccounts = notReady
	}
	return pi, nil
}

// freshDiscovering: the connector's latest run is still on its way to a
// first reading -- queued, collecting, or (AWS) collected and projecting or
// waiting for its first publication (/pipeline's states).
func freshDiscovering(provider, status string, run *pipelineRun) bool {
	if provider != models.CloudProviderAWS {
		return run.Live()
	}
	switch accountState(status, run, run.EverPublished) {
	case PipelineQueued, PipelineCollecting, PipelineProjecting, PipelineFirstPublication:
		return true
	}
	return false
}

// accessLost is connAccessLost, read once per snapshot.
func (q *Query) accessLost() (map[uuid.UUID]*accessLost, error) {
	if q.lost != nil {
		return q.lost, nil
	}
	lost, err := connAccessLost(q)
	if err != nil {
		return nil, err
	}
	if lost == nil {
		lost = map[uuid.UUID]*accessLost{}
	}
	q.lost = lost
	return lost, nil
}
