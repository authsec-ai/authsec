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

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

/* aws_managed_resource.go: recording the provenance of AuthSec's own
   event-stream resources (AS-260, migration 451) and reading it back.

   RefreshAWSManagedResources reads, with the connector's discovery role,
   every event stream stack of the connector in its expected regions
   (DescribeStacks: the single-region stack, each StackSet member, the
   StackSet launcher) and each stack's resources (DescribeStackResources),
   and records the ones whose logical id and type are AuthSec's template's,
   with the template's expected trust and inline policy. It runs after each
   projected scan (RefreshAWSManagedResourcesAfterScan) and, at most once per
   connector every five minutes with a ten-second budget, from the alert path
   when an event would alert on something named like AuthSec's setup with no
   provenance yet (refreshAWSManagedOnMiss). A failed refresh changes nothing:
   the alert is raised as before. Evidence is stored by its own sink either
   way. */

// AWSManagedSourceDescribeStackResources: rows read from a stack
// (cloudformation:DescribeStackResources through the discovery role).
const AWSManagedSourceDescribeStackResources = "cloudformation:DescribeStackResources"

// AWSManagedSourceRegistration: rows the unified onboarding's
// Custom::AuthSecEventStreamRegistration reported (migration 452); a stack
// read of the same ARN replaces them with its exact window.
const AWSManagedSourceRegistration = "registration"

// AWSManagedStackReader reads a connector's event stream stacks and their
// resources (the discovery role in production; a fake in tests).
type AWSManagedStackReader interface {
	EventStreamStacks(ctx context.Context, ws, connectorID uuid.UUID, region string) ([]awsdiscovery.EventStreamStack, error)
	StackResources(ctx context.Context, ws, connectorID uuid.UUID, region, stackID string) ([]awsdiscovery.StackResource, error)
}

var managedReaderDeps struct {
	sync.RWMutex
	reader AWSManagedStackReader
}

// SetAWSManagedStackReader installs the reader (nil: none) and returns the undo.
func SetAWSManagedStackReader(r AWSManagedStackReader) (restore func()) {
	managedReaderDeps.Lock()
	prev := managedReaderDeps.reader
	managedReaderDeps.reader = r
	managedReaderDeps.Unlock()
	return func() { SetAWSManagedStackReader(prev) }
}

func awsManagedStackReader() AWSManagedStackReader {
	managedReaderDeps.RLock()
	defer managedReaderDeps.RUnlock()
	return managedReaderDeps.reader
}

// liveManagedStackReader reads through the onboarding service's discovery
// role (installed with the event stream stack probe).
type liveManagedStackReader struct{ onboarding *AWSOnboardingService }

func (l *liveManagedStackReader) EventStreamStacks(ctx context.Context, ws, connectorID uuid.UUID, region string) ([]awsdiscovery.EventStreamStack, error) {
	cfg, _, err := l.onboarding.ConfigForConnector(ctx, ws, connectorID, region)
	if err != nil {
		return nil, err
	}
	return awsdiscovery.DescribeEventStreamStacks(ctx, cfg, region, connectorID.String())
}

func (l *liveManagedStackReader) StackResources(ctx context.Context, ws, connectorID uuid.UUID, region, stackID string) ([]awsdiscovery.StackResource, error) {
	cfg, _, err := l.onboarding.ConfigForConnector(ctx, ws, connectorID, region)
	if err != nil {
		return nil, err
	}
	return awsdiscovery.DescribeStackResources(ctx, cfg, region, stackID)
}

// ErrNoManagedStackReader: no reader is installed (no Vault).
var ErrNoManagedStackReader = errors.New("aws provenance: no stack reader installed")

// AWSManagedRefreshResult is what one refresh read and recorded.
type AWSManagedRefreshResult struct {
	Regions  int
	Stacks   int
	Recorded int
	// Failed: regions whose stacks could not be read, with the reason.
	Failed map[string]string
}

// RefreshAWSManagedResources records the provenance of connectorID's event
// stream resources (see the file comment). It errs when nothing could be
// read; a partial read records what it read.
func RefreshAWSManagedResources(ctx context.Context, db *gorm.DB, ws, connectorID uuid.UUID) (AWSManagedRefreshResult, error) {
	res := AWSManagedRefreshResult{Failed: map[string]string{}}
	reader := awsManagedStackReader()
	if reader == nil {
		return res, ErrNoManagedStackReader
	}
	if db == nil || ws == uuid.Nil || connectorID == uuid.Nil {
		return res, errors.New("aws provenance: workspace and connector are required")
	}
	var account string
	var regions []string
	ready := false
	if err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		if err := tx.Raw(`SELECT to_regclass('public.aws_managed_resource') IS NOT NULL`).Scan(&ready).Error; err != nil || !ready {
			return err
		}
		var c models.CloudConnector
		err := tx.Select("id", "workspace_id", "provider", "scope_id", "status", "attrs").
			Where("workspace_id = ? AND id = ? AND provider = ? AND status <> 'revoked'", ws, connectorID, models.CloudProviderAWS).
			Take(&c).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		account, regions = c.ScopeID, expectedStreamRegions(c.AWSAttrs().Regions)
		return nil
	}); err != nil {
		return res, err
	}
	if !ready || account == "" {
		return res, nil // no schema yet, or not a live AWS connector: nothing to record
	}
	res.Regions = len(regions)
	type found struct {
		st  awsdiscovery.EventStreamStack
		res []awsdiscovery.StackResource
	}
	var (
		mu    sync.Mutex
		all   []found
		wg    sync.WaitGroup
		sem   = make(chan struct{}, 4)
		reads int
	)
	for _, region := range regions {
		wg.Add(1)
		go func(region string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			stacks, err := reader.EventStreamStacks(ctx, ws, connectorID, region)
			var got []found
			for _, st := range stacks {
				if err != nil {
					break
				}
				var rs []awsdiscovery.StackResource
				rs, err = reader.StackResources(ctx, ws, connectorID, region, st.StackID)
				got = append(got, found{st: st, res: rs})
			}
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				res.Failed[region] = err.Error()
			} else {
				reads++
			}
			all = append(all, got...) // what was read is recorded even when a later read failed
		}(region)
	}
	wg.Wait()
	if reads == 0 && len(res.Failed) > 0 {
		return res, fmt.Errorf("aws provenance: no region could be read (%d failed)", len(res.Failed))
	}
	var rows []awsManagedResource
	for _, f := range all {
		res.Stacks++
		rows = append(rows, managedRowsOf(connectorID, account, f.st, f.res)...)
	}
	if len(rows) == 0 {
		return res, nil
	}
	err := tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
		now := time.Now().UTC()
		// 480: a row recorded again for ANOTHER stack (the resource made again
		// by a new stack) is no longer the deleted stack's.
		clearDeleted := ""
		if has, err := managedStackDeletedColumn(tx); err != nil {
			return err
		} else if has {
			clearDeleted = `, stack_deleted_at = CASE WHEN aws_managed_resource.stack_id = EXCLUDED.stack_id
			                     THEN aws_managed_resource.stack_deleted_at END`
		}
		for _, r := range rows {
			// Never another connector's row: the same ARN recorded for one
			// connector is not re-assigned by another's stacks.
			out := tx.Exec(`INSERT INTO aws_managed_resource (workspace_id, connector_id, account_id, region, kind, physical_arn,
			                    stack_id, logical_id, stack_created_at, stack_updated_at, template_version, expected,
			                    created_by_authsec, source, recorded_at)
			                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?::jsonb, true, ?, ?)
			                ON CONFLICT (workspace_id, physical_arn) DO UPDATE SET
			                    region = EXCLUDED.region, kind = EXCLUDED.kind, stack_id = EXCLUDED.stack_id,
			                    logical_id = EXCLUDED.logical_id, stack_created_at = EXCLUDED.stack_created_at,
			                    stack_updated_at = EXCLUDED.stack_updated_at, template_version = EXCLUDED.template_version,
			                    expected = EXCLUDED.expected, source = EXCLUDED.source, recorded_at = EXCLUDED.recorded_at`+clearDeleted+`
			                 WHERE aws_managed_resource.connector_id = EXCLUDED.connector_id`,
				ws, connectorID, r.AccountID, r.Region, r.Kind, r.PhysicalARN, r.StackID, r.LogicalID, r.StackCreatedAt,
				r.StackUpdatedAt, r.TemplateVersion, string(r.Expected), AWSManagedSourceDescribeStackResources, now)
			if out.Error != nil {
				return out.Error
			}
			res.Recorded += int(out.RowsAffected)
		}
		return nil
	})
	return res, err
}

// managedRowsOf are the rows a stack's resources give: only logical ids and
// types of AuthSec's templates, with a physical id, in the stack's own
// account; a role's expectation from the template, a trust that names
// another resource of the stack resolved to that resource's ARN.
func managedRowsOf(connectorID uuid.UUID, account string, st awsdiscovery.EventStreamStack, resources []awsdiscovery.StackResource) []awsManagedResource {
	if agentruntime.AccountOfARN(st.StackID) != account || st.CreatedAt.IsZero() {
		return nil
	}
	arnOfLogical := map[string]string{}
	type item struct {
		kind string
		r    awsdiscovery.StackResource
		arn  string
	}
	var items []item
	for _, r := range resources {
		kind, ok := awsdiscovery.ManagedKindOf(r.LogicalID, r.Type)
		if !ok || strings.TrimSpace(r.PhysicalID) == "" {
			continue
		}
		arn := awsdiscovery.ManagedPhysicalARN(kind, st.Region, account, r.PhysicalID)
		if arn == "" || (agentruntime.AccountOfARN(arn) != "" && agentruntime.AccountOfARN(arn) != account) {
			continue
		}
		arnOfLogical[r.LogicalID] = arn
		items = append(items, item{kind: kind, r: r, arn: arn})
	}
	var out []awsManagedResource
	for _, it := range items {
		exp, err := awsdiscovery.ManagedExpectedFor(it.kind)
		if err != nil {
			log.Printf("aws provenance: %v", err)
			continue
		}
		trust := make([]string, 0, len(exp.TrustPrincipals))
		for _, p := range exp.TrustPrincipals {
			if ref, ok := strings.CutPrefix(p, awsdiscovery.ManagedTrustRefPrefix); ok {
				if a := arnOfLogical[ref]; a != "" {
					p = "aws:" + a
				}
			}
			trust = append(trust, p)
		}
		sort.Strings(trust)
		exp.TrustPrincipals = trust
		raw, _ := json.Marshal(exp)
		row := awsManagedResource{ConnectorID: connectorID, AccountID: account, Region: st.Region, Kind: it.kind,
			PhysicalARN: it.arn, StackID: st.StackID, LogicalID: it.r.LogicalID, StackCreatedAt: st.CreatedAt.UTC(),
			StackUpdatedAt: st.UpdatedAt, TemplateVersion: st.TemplateVersion, Expected: raw}
		out = append(out, row)
	}
	return out
}

// loadAWSManagedResources reads the connectors' recorded resources, every
// connector's of ws when none is named (nil when migration 451 is absent).
func loadAWSManagedResources(tx *gorm.DB, ws uuid.UUID, connectors ...uuid.UUID) ([]awsManagedResource, error) {
	var ready bool
	if err := tx.Raw(`SELECT to_regclass('public.aws_managed_resource') IS NOT NULL`).Scan(&ready).Error; err != nil || !ready {
		return nil, err
	}
	var rows []awsManagedResource
	// 480: stack_deleted_at when present (NULL before it).
	deleted := "NULL::timestamptz"
	if has, err := managedStackDeletedColumn(tx); err != nil {
		return nil, err
	} else if has {
		deleted = "stack_deleted_at"
	}
	q := `SELECT connector_id, account_id, region, kind, physical_arn, stack_id, logical_id, stack_created_at,
	             stack_updated_at, ` + deleted + ` AS stack_deleted_at, source, template_version, expected
	        FROM aws_managed_resource WHERE workspace_id = ?`
	args := []any{ws}
	if len(connectors) > 0 {
		q += ` AND connector_id IN ?`
		args = append(args, connectors)
	}
	err := tx.Raw(q+` ORDER BY physical_arn`, args...).Scan(&rows).Error
	return rows, err
}

// managedStackDeletedColumn reports whether migration 480's
// aws_managed_resource.stack_deleted_at exists (a catalog read).
func managedStackDeletedColumn(tx *gorm.DB) (bool, error) {
	var has bool
	err := tx.Raw(`SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public'
	                AND table_name = 'aws_managed_resource' AND column_name = 'stack_deleted_at')`).Scan(&has).Error
	return has, err
}

// Provenance-miss refresh budget (AS-260): at most once per connector every
// five minutes, ten seconds each.
const (
	managedMissInterval = 5 * time.Minute
	managedMissBudget   = 10 * time.Second
)

var managedMiss struct {
	sync.Mutex
	last map[string]time.Time
}

// refreshAWSManagedOnMiss refreshes connectorID's provenance once when it
// may (the throttle), and reports whether a refresh recorded anything new
// to read back.
func refreshAWSManagedOnMiss(ctx context.Context, db *gorm.DB, ws, connectorID uuid.UUID) bool {
	key := ws.String() + "/" + connectorID.String()
	now := time.Now()
	managedMiss.Lock()
	if managedMiss.last == nil {
		managedMiss.last = map[string]time.Time{}
	}
	if t, ok := managedMiss.last[key]; ok && now.Sub(t) < managedMissInterval {
		managedMiss.Unlock()
		return false
	}
	managedMiss.last[key] = now
	managedMiss.Unlock()
	ctx, cancel := context.WithTimeout(ctx, managedMissBudget)
	defer cancel()
	res, err := RefreshAWSManagedResources(ctx, db, ws, connectorID)
	if err != nil {
		if !errors.Is(err, ErrNoManagedStackReader) {
			log.Printf("aws provenance: refresh on miss ws=%s connector=%s: %v", ws, connectorID, err)
		}
		return false
	}
	return res.Recorded > 0
}

// resetManagedMissThrottle forgets every throttle entry (tests).
func resetManagedMissThrottle() {
	managedMiss.Lock()
	managedMiss.last = nil
	managedMiss.Unlock()
}

// RefreshAWSManagedResourcesAfterScan is the projection worker's hook: it
// records the connector's provenance after a scan, logs the outcome, and
// never fails or panics the scan.
func RefreshAWSManagedResourcesAfterScan(ctx context.Context, db *gorm.DB, ws, connectorID uuid.UUID) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("aws provenance: ws=%s connector=%s: panic: %v", ws, connectorID, r)
		}
	}()
	if awsManagedStackReader() == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	res, err := RefreshAWSManagedResources(ctx, db, ws, connectorID)
	if err != nil {
		log.Printf("aws provenance: ws=%s connector=%s: %v", ws, connectorID, err)
		return
	}
	if res.Stacks > 0 || len(res.Failed) > 0 {
		log.Printf("aws provenance: ws=%s connector=%s: %d stacks in %d regions, %d resources recorded, %d regions unread",
			ws, connectorID, res.Stacks, res.Regions, res.Recorded, len(res.Failed))
	}
}

/* ------------------------- existing incidents (AS-263) ------------------------- */

// AWSOwnSetupReviewItem is one alert raised before provenance existed whose
// evidence names one of the connector's recorded AuthSec resources: for a
// person to review and, when it is AuthSec's own setup, resolve as benign.
type AWSOwnSetupReviewItem struct {
	AlertID   uuid.UUID `json:"alert_id"`
	Detection string    `json:"detection"`
	State     string    `json:"state"`
	Title     string    `json:"title"`
	FirstSeen time.Time `json:"first_seen"`
	// Resources are the recorded resources the alert's evidence names.
	Resources []string `json:"resources"`
	EventIDs  []string `json:"event_ids"`
}

// ListAWSOwnSetupAlertsForReview lists connectorID's D1, D3 and D4 alerts
// whose stored evidence names a recorded AuthSec resource (a role by name or
// as a passed role, the trail, or EventBridge's API destinations role reading
// a connection secret). Read only: it never changes an alert or evidence.
func ListAWSOwnSetupAlertsForReview(ctx context.Context, db *gorm.DB, ws, connectorID uuid.UUID) ([]AWSOwnSetupReviewItem, error) {
	out := []AWSOwnSetupReviewItem{}
	err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		managed, err := loadAWSManagedResources(tx, ws, connectorID)
		if err != nil || len(managed) == 0 {
			return err
		}
		var alerts []struct {
			ID        uuid.UUID
			Detection string
			State     string
			Title     string
			FirstSeen time.Time
			Evidence  json.RawMessage
		}
		if err := tx.Raw(`SELECT id, detection, state, title, first_seen, evidence FROM agent_alert
		                   WHERE workspace_id = ? AND connector_id = ? AND detection IN ('D1', 'D3', 'D4')
		                   ORDER BY first_seen, id`, ws, connectorID).Scan(&alerts).Error; err != nil {
			return err
		}
		for _, a := range alerts {
			var refs []AgentAlertEventRef
			if json.Unmarshal(a.Evidence, &refs) != nil || len(refs) == 0 {
				continue
			}
			ids := make([]string, 0, len(refs))
			for _, r := range refs {
				ids = append(ids, r.EventID)
			}
			var evs []struct {
				EventID   string
				Principal string
				Body      json.RawMessage
			}
			if err := tx.Raw(`SELECT event_id, principal, body FROM agent_evidence_event
			                   WHERE workspace_id = ? AND provider = 'aws' AND event_id IN ?`, ws, ids).Scan(&evs).Error; err != nil {
				return err
			}
			named := map[string]bool{}
			var matched []string
			for _, ev := range evs {
				var rec agentruntime.EvidenceRecord
				if json.Unmarshal(ev.Body, &rec) != nil {
					continue
				}
				hit := false
				for _, m := range managed {
					switch {
					case awsdiscovery.IsManagedRoleKind(m.Kind):
						name := arnName(m.PhysicalARN)
						if rec.Facts[agentruntime.FactRoleName] == name ||
							strings.Contains(","+rec.Facts[agentruntime.FactPassedRole]+",", ","+m.PhysicalARN+",") {
							named[m.PhysicalARN], hit = true, true
						}
					case m.Kind == awsdiscovery.ManagedTrail:
						t := rec.Facts[agentruntime.FactTrailName]
						if t != "" && (t == m.PhysicalARN || t == arnName(m.PhysicalARN)) {
							named[m.PhysicalARN], hit = true, true
						}
					case m.Kind == awsdiscovery.ManagedEventConnection:
						if rec.EventSource == "secretsmanager.amazonaws.com" &&
							strings.EqualFold(ev.Principal, apiDestinationsRoleARN(m.Region, m.AccountID)) {
							named[m.PhysicalARN], hit = true, true
						}
					}
				}
				if hit {
					matched = append(matched, ev.EventID)
				}
			}
			if len(matched) == 0 {
				continue
			}
			res := make([]string, 0, len(named))
			for k := range named {
				res = append(res, k)
			}
			sort.Strings(res)
			sort.Strings(matched)
			out = append(out, AWSOwnSetupReviewItem{AlertID: a.ID, Detection: a.Detection, State: a.State, Title: a.Title,
				FirstSeen: a.FirstSeen, Resources: res, EventIDs: matched})
		}
		return nil
	})
	return out, err
}
