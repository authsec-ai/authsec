package services

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

// The monitoring read already asks each trail for its event selectors. What
// they say about data events is kept on the connector (models.AWSTrailReading)
// for coverage capability C2: the read itself is cached per process only.

const (
	trailReadingMaxSelections = 10
	trailReadingMaxBuckets    = 5
	// An unchanged reading is written again after this long, for its date.
	trailReadingRewriteAfter = 15 * time.Minute
)

// trailReadingOf sums up a snapshot's trails. nil when it asked nothing. Pure.
func trailReadingOf(account string, snap *MonitoringSnapshot) *models.AWSTrailReading {
	at := snap.ReadAt.UTC()
	if snap.Fault != nil {
		return &models.AWSTrailReading{FailedAt: &at, Denied: snap.Fault.Denied}
	}
	if len(snap.Trails) == 0 {
		return nil
	}
	out := &models.AWSTrailReading{ReadAt: &at, Regions: len(snap.Trails)}
	denied := false
	seen := map[string]bool{}
	var data []awsdiscovery.DataSelection
	for region, f := range snap.Trails {
		if f.Fault != nil {
			out.RegionsFailed++
			denied = denied || f.Fault.Denied
			continue
		}
		for _, t := range f.Trails {
			if seen[t.ARN] || !t.Covers(region) {
				continue
			}
			seen[t.ARN] = true
			foreign := t.Organization && t.Account != "" && account != "" && t.Account != account
			if foreign && f.OrgFault == nil && f.OrgManagementAccount != "" && f.OrgManagementAccount != t.Account {
				continue // another organization's trail: not this account's calls
			}
			switch {
			case foreign && f.OrgFault != nil, t.Logging == nil:
				out.Unread++
				continue
			case !*t.Logging:
				continue
			}
			out.Logging++
			if t.Selectors == nil {
				out.Unread++
				continue
			}
			data = append(data, t.Selectors.Data...)
			addS3Selections(out, t, t.Selectors.Data)
		}
	}
	if out.RegionsFailed == out.Regions {
		return &models.AWSTrailReading{FailedAt: &at, Denied: denied}
	}
	out.OtherTypes = awsdiscovery.OtherDataTypes(data)
	finishS3Selections(out)
	return out
}

func addS3Selections(out *models.AWSTrailReading, t awsdiscovery.TrailFact, data []awsdiscovery.DataSelection) {
	region := ""
	if !t.MultiRegion {
		region = t.HomeRegion
	}
	for _, d := range data {
		if d.Type != awsdiscovery.S3ObjectDataType {
			continue
		}
		s := models.AWSS3DataSelection{Read: d.Read, Write: d.Write, Region: region, All: d.All, Narrowed: d.Narrowed}
		if !d.All {
			s.Buckets = slices.Clone(d.Buckets)
		}
		i := slices.IndexFunc(out.S3, func(x models.AWSS3DataSelection) bool {
			return x.Read == s.Read && x.Write == s.Write && x.Region == s.Region && x.All == s.All && x.Narrowed == s.Narrowed
		})
		if i < 0 {
			out.S3 = append(out.S3, s)
			continue
		}
		out.S3[i].Buckets = append(out.S3[i].Buckets, s.Buckets...)
	}
}

// finishS3Selections orders the selections (the widest first), so an unchanged
// setup reads the same every time, and caps what is kept.
func finishS3Selections(out *models.AWSTrailReading) {
	for i := range out.S3 {
		slices.Sort(out.S3[i].Buckets)
		out.S3[i].Buckets = slices.Compact(out.S3[i].Buckets)
		out.S3[i].BucketCount = len(out.S3[i].Buckets)
		if out.S3[i].BucketCount > trailReadingMaxBuckets {
			out.S3[i].Buckets = out.S3[i].Buckets[:trailReadingMaxBuckets]
		}
	}
	rank := func(s models.AWSS3DataSelection) int {
		n := 0
		for i, b := range []bool{s.Narrowed, s.Region != "", !s.Read || !s.Write, !s.All} {
			if b {
				n |= 1 << i
			}
		}
		return n
	}
	slices.SortStableFunc(out.S3, func(a, b models.AWSS3DataSelection) int {
		if d := rank(a) - rank(b); d != 0 {
			return d
		}
		if a.Read != b.Read {
			if a.Read {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Region, b.Region)
	})
	if len(out.S3) > trailReadingMaxSelections {
		out.S3More = len(out.S3) - trailReadingMaxSelections
		out.S3 = out.S3[:trailReadingMaxSelections]
	}
}

// mergeTrailReading is what to store after next: a failed read keeps the last
// good one's facts beside its failure. changed is false when storing it would
// only repeat a recent one. Pure.
func mergeTrailReading(have, next *models.AWSTrailReading) (out *models.AWSTrailReading, changed bool) {
	if next.FailedAt == nil {
		if have == nil || have.ReadAt == nil || have.FailedAt != nil {
			return next, true
		}
		same := *have
		same.ReadAt = next.ReadAt
		return next, !reflect.DeepEqual(same, *next) || next.ReadAt.Sub(*have.ReadAt) >= trailReadingRewriteAfter
	}
	if have == nil {
		return next, true
	}
	merged := *have
	merged.FailedAt, merged.Denied = next.FailedAt, next.Denied
	return &merged, have.FailedAt == nil || have.Denied != next.Denied || next.FailedAt.Sub(*have.FailedAt) >= trailReadingRewriteAfter
}

// recordTrailReading keeps snap's reading of the trails on the connector.
func recordTrailReading(ctx context.Context, db *gorm.DB, ws, connectorID uuid.UUID, in MonitoringReadInput, snap *MonitoringSnapshot) {
	if db == nil || snap == nil {
		return
	}
	next := trailReadingOf(in.Account, snap)
	if next == nil {
		return
	}
	err := tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
		var c models.CloudConnector
		if err := tx.Select("id", "workspace_id", "attrs").
			Where("workspace_id = ? AND id = ? AND provider = ?", ws, connectorID, models.CloudProviderAWS).
			Take(&c).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil
			}
			return err
		}
		reading, changed := mergeTrailReading(c.AWSAttrs().TrailReading, next)
		if !changed {
			return nil
		}
		raw, err := json.Marshal(reading)
		if err != nil {
			return err
		}
		// One key only: every other attrs key is left exactly as it is.
		return tx.Exec(`UPDATE cloud_connector
		                   SET attrs = jsonb_set(COALESCE(attrs, '{}'::jsonb), '{trail_reading}', ?::jsonb, true)
		                 WHERE workspace_id = ? AND id = ? AND provider = ?`,
			string(raw), ws, connectorID, models.CloudProviderAWS).Error
	})
	if err != nil {
		log.Printf("[event-stream] record trail reading connector=%s: %v", connectorID, err)
	}
}
