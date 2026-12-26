package repositories

import (
	"encoding/json"
	"errors"
	"reflect"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/authsec-ai/authsec/models"
)

// InventoryResourceApply is one regional listing of one resource kind (the
// SSM parameter inventory, AS-306, migration 496):
//
//   - every Row is created when missing (stamped with this connector and
//     generation; a row of another connector is left to it), and this
//     connector's rows among them are seen at this generation, with the
//     listing's region, modification time and metadata;
//   - a Row with Classify carries what the resource's tags say now: it
//     becomes the row's classification unless a person classified it
//     (customer_classification is never stamped over). A Row without
//     Classify (its tags could not be read) keeps the stored classification;
//   - a deletion mark older than ReadStarted is cleared: the listing saw the
//     resource after the deletion it recorded (a later re-creation);
//   - Keep (the listing failed or stopped early): this connector's rows of
//     Kind in Region the listing did not return are re-stamped with the
//     generation, so reconciliation keeps what could not be confirmed --
//     "could not look" is never "gone". Without Keep (a complete listing)
//     they are left unstamped, and the scan's reconciliation removes them
//     unless a policy statement still names them (that row is re-stamped by
//     the permission upsert, as for every other kind).
//
// Nothing here reads or stores a resource's content.
type InventoryResourceApply struct {
	WorkspaceID, ConnectorID uuid.UUID
	Generation               int
	Kind, Region             string
	Rows                     []InventoryResourceRow
	Keep                     bool
	ReadStarted              time.Time
}

// InventoryResourceRow is one listed resource. Resource carries kind, native
// id, name, account and the classification to create it with (and to apply
// with Classify).
type InventoryResourceRow struct {
	Resource   models.CloudResource
	ModifiedAt *time.Time
	Attrs      []byte // a JSON object; "{}" when empty
	Classify   bool
}

// InventoryResourceApplied counts what ApplyInventoryResources changed.
type InventoryResourceApplied struct {
	Created, Updated, Classified, Restored, Kept int
}

type inventoryStoredRow struct {
	ID                uuid.UUID  `gorm:"column:id"`
	NativeID          string     `gorm:"column:native_id"`
	Name              string     `gorm:"column:name"`
	Kind              string     `gorm:"column:kind"`
	Region            string     `gorm:"column:inventory_region"`
	ModifiedAt        *time.Time `gorm:"column:inventory_modified_at"`
	Attrs             []byte     `gorm:"column:inventory_attrs"`
	Sensitivity       string     `gorm:"column:sensitivity"`
	SensitivitySource string     `gorm:"column:sensitivity_source"`
	SensitivityReason string     `gorm:"column:sensitivity_reason"`
	CrownJewel        bool       `gorm:"column:crown_jewel"`
	DataCategory      string     `gorm:"column:data_category"`
	Residency         string     `gorm:"column:residency"`
}

func (r *cloudPermissionRepository) ApplyInventoryResources(in InventoryResourceApply) (InventoryResourceApplied, error) {
	var out InventoryResourceApplied
	if in.WorkspaceID == uuid.Nil || in.ConnectorID == uuid.Nil {
		return out, errors.New("workspace_id and connector_id are required")
	}
	if in.Kind == "" || in.Region == "" {
		return out, errors.New("kind and region are required")
	}
	natives := make([]string, 0, len(in.Rows))
	byNative := make(map[string]*InventoryResourceRow, len(in.Rows))
	for i := range in.Rows {
		n := in.Rows[i].Resource.NativeID
		if n == "" || byNative[n] != nil {
			continue
		}
		natives = append(natives, n)
		byNative[n] = &in.Rows[i]
	}
	now := time.Now()
	err := runFencedTx(r.db, r.fence, func(tx *gorm.DB) error {
		for start := 0; start < len(natives); start += 500 {
			end := start + 500
			if end > len(natives) {
				end = len(natives)
			}
			chunk := natives[start:end]

			// 1. Rows nothing named yet.
			rows := make([]models.CloudResource, 0, len(chunk))
			for _, n := range chunk {
				res := byNative[n].Resource
				res.WorkspaceID, res.ConnectorID, res.LastSeenGeneration = in.WorkspaceID, in.ConnectorID, in.Generation
				res.Kind = in.Kind
				if res.ID == uuid.Nil {
					res.ID = uuid.New()
				}
				rows = append(rows, res)
			}
			ins := tx.Clauses(clause.OnConflict{
				Columns:   []clause.Column{{Name: "workspace_id"}, {Name: "native_id"}},
				DoNothing: true,
			}).CreateInBatches(&rows, 200)
			if ins.Error != nil {
				return ins.Error
			}
			out.Created += int(ins.RowsAffected)

			// 2. This connector's rows among them are seen at this generation.
			if err := tx.Model(&models.CloudResource{}).
				Where("workspace_id = ? AND connector_id = ? AND native_id IN ?", in.WorkspaceID, in.ConnectorID, chunk).
				Updates(map[string]any{"last_seen_generation": in.Generation, "last_seen_at": now}).Error; err != nil {
				return err
			}

			// 3. A deletion the listing has since outlived.
			if !in.ReadStarted.IsZero() {
				res := tx.Model(&models.CloudResource{}).
					Where("workspace_id = ? AND connector_id = ? AND native_id IN ? AND deleted_at IS NOT NULL AND deleted_at < ?",
						in.WorkspaceID, in.ConnectorID, chunk, in.ReadStarted).
					Updates(map[string]any{"deleted_at": nil, "deleted_by_event": "", "row_updated_at": now})
				if res.Error != nil {
					return res.Error
				}
				out.Restored += int(res.RowsAffected)
			}

			// 4. Metadata and classification, only where they changed.
			var stored []inventoryStoredRow
			if err := tx.Model(&models.CloudResource{}).
				Select("id, native_id, name, kind, inventory_region, inventory_modified_at, inventory_attrs, sensitivity, "+
					"sensitivity_source, sensitivity_reason, crown_jewel, data_category, residency").
				Where("workspace_id = ? AND connector_id = ? AND native_id IN ?", in.WorkspaceID, in.ConnectorID, chunk).
				Scan(&stored).Error; err != nil {
				return err
			}
			for _, s := range stored {
				row := byNative[s.NativeID]
				if row == nil {
					continue
				}
				attrs := row.Attrs
				if len(attrs) == 0 {
					attrs = []byte("{}")
				}
				upd := map[string]any{}
				if s.Kind != in.Kind {
					upd["kind"] = in.Kind
				}
				if s.Name != row.Resource.Name {
					upd["name"] = row.Resource.Name
				}
				if s.Region != in.Region {
					upd["inventory_region"] = in.Region
				}
				if !sameTime(s.ModifiedAt, row.ModifiedAt) {
					upd["inventory_modified_at"] = row.ModifiedAt
				}
				if !jsonEqual(s.Attrs, attrs) {
					upd["inventory_attrs"] = string(attrs)
				}
				c := row.Resource
				if row.Classify && s.SensitivitySource != models.SensitivityFromCustomer &&
					(s.Sensitivity != c.Sensitivity || s.SensitivitySource != c.SensitivitySource ||
						s.SensitivityReason != c.SensitivityReason || s.CrownJewel != c.CrownJewel ||
						s.DataCategory != c.DataCategory || s.Residency != c.Residency) {
					upd["sensitivity"], upd["sensitivity_source"], upd["sensitivity_reason"] = c.Sensitivity, c.SensitivitySource, c.SensitivityReason
					upd["crown_jewel"], upd["data_category"], upd["residency"] = c.CrownJewel, c.DataCategory, c.Residency
					out.Classified++
				}
				if len(upd) == 0 {
					continue
				}
				upd["row_updated_at"] = now
				q := tx.Model(&models.CloudResource{}).Where("workspace_id = ? AND id = ?", in.WorkspaceID, s.ID)
				if _, ok := upd["sensitivity"]; ok {
					// A person's classification made since the read above wins.
					q = q.Where("sensitivity_source <> ?", models.SensitivityFromCustomer)
				}
				if err := q.Updates(upd).Error; err != nil {
					return err
				}
				out.Updated++
			}
		}

		// 5. What a failed or partial listing could not confirm is kept.
		if in.Keep {
			q := tx.Model(&models.CloudResource{}).
				Where("workspace_id = ? AND connector_id = ? AND kind = ? AND inventory_region = ? AND last_seen_generation < ?",
					in.WorkspaceID, in.ConnectorID, in.Kind, in.Region, in.Generation)
			if len(natives) > 0 {
				q = q.Where("native_id NOT IN ?", natives)
			}
			res := q.Update("last_seen_generation", in.Generation)
			if res.Error != nil {
				return res.Error
			}
			out.Kept = int(res.RowsAffected)
		}
		return nil
	})
	return out, err
}

func sameTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Equal(*b)
}

// jsonEqual reports whether two JSON documents hold the same value (jsonb
// returns keys in its own order and spacing).
func jsonEqual(a, b []byte) bool {
	var va, vb any
	if json.Unmarshal(a, &va) != nil || json.Unmarshal(b, &vb) != nil {
		return false
	}
	return reflect.DeepEqual(va, vb)
}
