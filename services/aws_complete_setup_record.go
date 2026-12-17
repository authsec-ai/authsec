package services

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

/* aws_complete_setup_record.go: what Complete setup and the monitoring reads
   record on the connector for the purge (DECISION U-1).

   - attrs.component_stacks: the connector's trail-only and detector-only
     stacks, from AuthSec's own stack read (ConnectorId and AuthSecComponent
     parameters, never a name or a tag), with their outputs; the trail also
     joins attrs.event_stream_trails (P1), so readiness reads it as AuthSec's
     and the purge names its retained bucket.
   - attrs.reused_monitoring: the trails and detectors the monitoring read
     found that AuthSec did not create (the customer's own; a purge lists them
     as left as is). Never provenance: detection reads only
     aws_managed_resource as AuthSec's own.

   Both lists only grow (merged by stack id / ARN / detector id): a stack or
   bucket that outlives the connection is still named by a later purge. */

// componentStacksOf turns component stack reads into attrs entries.
func componentStacksOf(comps []awsdiscovery.AuthSecStack, now time.Time) []models.AWSComponentStack {
	var out []models.AWSComponentStack
	for _, c := range comps {
		e := models.AWSComponentStack{Component: c.Component, StackName: c.StackName, StackID: c.StackID, Region: c.Region,
			RecordedAt: now.UTC()}
		switch c.Component {
		case awsdiscovery.ComponentTrail:
			e.TrailARN, e.Bucket = strings.TrimSpace(c.Outputs["TrailArn"]), strings.TrimSpace(c.Outputs["BucketName"])
		case awsdiscovery.ComponentGuardDuty:
			e.DetectorID = strings.TrimSpace(c.Outputs["DetectorId"])
		default:
			continue
		}
		out = append(out, e)
	}
	return out
}

// mergeComponentStacks adds found to have by stack id (outputs learned later
// fill an older entry).
func mergeComponentStacks(have, found []models.AWSComponentStack) ([]models.AWSComponentStack, bool) {
	out := append([]models.AWSComponentStack(nil), have...)
	idx := map[string]int{}
	for i, c := range out {
		idx[c.StackID] = i
	}
	changed := false
	for _, f := range found {
		i, ok := idx[f.StackID]
		if !ok {
			idx[f.StackID] = len(out)
			out = append(out, f)
			changed = true
			continue
		}
		o := &out[i]
		for _, p := range []struct {
			dst *string
			v   string
		}{{&o.TrailARN, f.TrailARN}, {&o.Bucket, f.Bucket}, {&o.DetectorID, f.DetectorID}} {
			if *p.dst == "" && p.v != "" {
				*p.dst = p.v
				changed = true
			}
		}
	}
	return out, changed
}

// recordComponentStacks writes the component stacks (and their trail) into
// the connector's attrs, only when something is new.
func recordComponentStacks(ctx context.Context, db *gorm.DB, ws, connectorID uuid.UUID, comps []awsdiscovery.AuthSecStack, now time.Time) error {
	found := componentStacksOf(comps, now)
	if len(found) == 0 || db == nil {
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
		a := c.AWSAttrs()
		stacks, changedStacks := mergeComponentStacks(a.ComponentStacks, found)
		var trails []models.AWSEventStreamTrail
		for _, f := range found {
			if f.TrailARN != "" {
				trails = append(trails, models.AWSEventStreamTrail{TrailARN: f.TrailARN, Bucket: f.Bucket, StackName: f.StackName,
					StackID: f.StackID, Region: f.Region, RecordedAt: f.RecordedAt})
			}
		}
		mergedTrails, changedTrails := mergeTrails(a.EventStreamTrails, trails)
		if changedStacks {
			raw, err := json.Marshal(stacks)
			if err != nil {
				return err
			}
			// TENANT-EXEMPT: runs inside the caller's tenancy.InWorkspace/InWorkspaceRead transaction (RLS, app.workspace_id set); workspace_id and connector bound.
			if err := tx.Exec(`UPDATE cloud_connector
			                      SET attrs = jsonb_set(COALESCE(attrs, '{}'::jsonb), '{component_stacks}', ?::jsonb, true)
			                    WHERE workspace_id = ? AND id = ? AND provider = ?`,
				string(raw), ws, connectorID, models.CloudProviderAWS).Error; err != nil {
				return err
			}
		}
		if changedTrails {
			raw, err := json.Marshal(mergedTrails)
			if err != nil {
				return err
			}
			// TENANT-EXEMPT: runs inside the caller's tenancy.InWorkspace/InWorkspaceRead transaction (RLS, app.workspace_id set); workspace_id and connector bound.
			if err := tx.Exec(`UPDATE cloud_connector
			                      SET attrs = jsonb_set(COALESCE(attrs, '{}'::jsonb), '{event_stream_trails}', ?::jsonb, true)
			                    WHERE workspace_id = ? AND id = ? AND provider = ?`,
				string(raw), ws, connectorID, models.CloudProviderAWS).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

// reusedMonitoringOf: the snapshot's trails and enabled-or-suspended
// detectors that are not in created (trail ARNs and detector ids AuthSec's
// stacks made).
func reusedMonitoringOf(snap *MonitoringSnapshot, created map[string]bool, now time.Time) []models.AWSReusedMonitoring {
	if snap == nil || snap.Fault != nil {
		return nil
	}
	var out []models.AWSReusedMonitoring
	seen := map[string]bool{}
	regions := make([]string, 0, len(snap.Trails))
	for r := range snap.Trails {
		regions = append(regions, r)
	}
	sort.Strings(regions)
	for _, r := range regions {
		for _, t := range snap.Trails[r].Trails {
			if t.ARN == "" || created[t.ARN] || seen[t.ARN] {
				continue
			}
			seen[t.ARN] = true
			home := t.HomeRegion
			if home == "" {
				home = regionOfARNField(t.ARN)
			}
			out = append(out, models.AWSReusedMonitoring{Kind: "trail", TrailARN: t.ARN, Region: home,
				Organization: t.Organization, RecordedAt: now.UTC()})
		}
	}
	regions = regions[:0]
	for r := range snap.Regions {
		regions = append(regions, r)
	}
	sort.Strings(regions)
	for _, r := range regions {
		d := snap.Regions[r].Detector
		if d.Fault != nil || !d.Present || d.ID == "" || created[d.ID] || seen[r+"/"+d.ID] {
			continue
		}
		seen[r+"/"+d.ID] = true
		out = append(out, models.AWSReusedMonitoring{Kind: "guardduty_detector", DetectorID: d.ID, Region: r,
			OrgManaged: d.AdminAccount != "", RecordedAt: now.UTC()})
	}
	return out
}

// mergeReused adds found to have (by trail ARN or region + detector id).
func mergeReused(have, found []models.AWSReusedMonitoring) ([]models.AWSReusedMonitoring, bool) {
	key := func(m models.AWSReusedMonitoring) string {
		if m.Kind == "trail" {
			return "t:" + m.TrailARN
		}
		return "d:" + m.Region + "/" + m.DetectorID
	}
	out := append([]models.AWSReusedMonitoring(nil), have...)
	idx := map[string]bool{}
	for _, m := range out {
		idx[key(m)] = true
	}
	changed := false
	for _, f := range found {
		if !idx[key(f)] {
			idx[key(f)] = true
			out = append(out, f)
			changed = true
		}
	}
	return out, changed
}

// recordReusedMonitoring records the customer's own trails and detectors the
// monitoring read found (run after every successful read; cheap when nothing
// is new).
func recordReusedMonitoring(ctx context.Context, db *gorm.DB, ws, connectorID uuid.UUID, stacks map[string]stackRead,
	snap *MonitoringSnapshot, now time.Time) error {
	if db == nil || snap == nil || snap.Fault != nil {
		return nil
	}
	created := map[string]bool{}
	for _, t := range createdTrails(stacks, snap, now) {
		created[t.TrailARN] = true
	}
	for _, sr := range stacks {
		if sr.Err != nil {
			continue
		}
		for _, st := range []*awsdiscovery.StackStatus{&sr.Status, sr.Status.Launcher} {
			if st != nil && st.Outputs["DetectorId"] != "" {
				created[st.Outputs["DetectorId"]] = true
			}
		}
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
		a := c.AWSAttrs()
		for _, t := range a.EventStreamTrails {
			created[t.TrailARN] = true
		}
		for _, cs := range a.ComponentStacks {
			if cs.DetectorID != "" {
				created[cs.DetectorID] = true
			}
		}
		for _, id := range createdDetectorIDs(tx, ws, connectorID) {
			created[id] = true
		}
		merged, changed := mergeReused(a.ReusedMonitoring, reusedMonitoringOf(snap, created, now))
		if !changed {
			return nil
		}
		raw, err := json.Marshal(merged)
		if err != nil {
			return err
		}
		// TENANT-EXEMPT: runs inside the caller's tenancy.InWorkspace/InWorkspaceRead transaction (RLS, app.workspace_id set); workspace_id and connector bound.
		return tx.Exec(`UPDATE cloud_connector
		                   SET attrs = jsonb_set(COALESCE(attrs, '{}'::jsonb), '{reused_monitoring}', ?::jsonb, true)
		                 WHERE workspace_id = ? AND id = ? AND provider = ?`,
			string(raw), ws, connectorID, models.CloudProviderAWS).Error
	})
}

// createdDetectorIDs are the detector ids aws_managed_resource records as
// AuthSec's for the connector (registration or stack read); none when the
// table is absent or the read fails.
func createdDetectorIDs(tx *gorm.DB, ws, connectorID uuid.UUID) []string {
	var ready bool
	if err := tx.Raw(`SELECT to_regclass('public.aws_managed_resource') IS NOT NULL`).Scan(&ready).Error; err != nil || !ready {
		return nil
	}
	var arns []string
	// TENANT-EXEMPT: inside the caller's workspace transaction (tenancy.InWorkspace); ws and the connector bound.
	if err := tx.Raw(`SELECT physical_arn FROM aws_managed_resource WHERE workspace_id = ? AND connector_id = ? AND kind = ?`,
		ws, connectorID, awsdiscovery.ManagedGuardDutyDetector).Scan(&arns).Error; err != nil {
		return nil
	}
	out := make([]string, 0, len(arns))
	for _, a := range arns {
		if i := strings.LastIndex(a, ":detector/"); i >= 0 {
			out = append(out, a[i+len(":detector/"):])
		}
	}
	return out
}
