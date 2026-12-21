package repositories

import (
	"errors"
	"time"

	"github.com/authsec-ai/authsec/models"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// CloudPermissionRepository stores who may assume an identity, what it is
// granted, and what those grants point at: cloud_assume_edge, cloud_permission
// and cloud_resource.
//
// Every method is workspace-scoped, same as CloudIdentityRepository and for the
// same reason.
type CloudPermissionRepository interface {
	// UpsertAssumeEdge records one principal, keyed on
	// (identity_id, subject_kind, subject). A repeat scan of an unchanged trust
	// policy updates the same row.
	UpsertAssumeEdge(e *models.CloudAssumeEdge) (stored *models.CloudAssumeEdge, created bool, err error)

	// UpsertResource records one resource, keyed on (workspace_id, native_id).
	// Called only when a permission statement actually names an ARN -- never
	// speculatively.
	UpsertResource(r *models.CloudResource) (stored *models.CloudResource, created bool, err error)

	// UpsertPermission records one grant, keyed on
	// (identity_id, native_id, resource_id).
	UpsertPermission(p *models.CloudPermission) (stored *models.CloudPermission, created bool, err error)

	ListAssumeEdges(workspaceID uuid.UUID, f CloudPermissionFilter) ([]models.CloudAssumeEdge, int64, error)
	ListPermissions(workspaceID uuid.UUID, f CloudPermissionFilter) ([]models.CloudPermission, int64, error)
	// ListResources honors f.ConnectorID and pagination; f.IdentityID is not
	// applicable here (a resource is reached through cloud_permission, not
	// owned by one identity) and is ignored rather than rejected, so a caller
	// that reuses the same filter value across these three calls does not need
	// a special case for this one.
	ListResources(workspaceID uuid.UUID, f CloudPermissionFilter) ([]models.CloudResource, int64, error)

	// CountsForConnector reports how many rows of each kind a connector
	// currently holds, for the scan report.
	CountsForConnector(workspaceID, connectorID uuid.UUID) (edges, permissions, resources int64, err error)

	// ReconcileGeneration removes rows this connector did NOT see in the given
	// generation. Same contract as CloudIdentityRepository.ReconcileGeneration:
	// the caller must only invoke this after a scan in which every surface this
	// table depends on was reached.
	ReconcileGeneration(workspaceID, connectorID uuid.UUID, generation int) (edgesRemoved, permissionsRemoved, resourcesRemoved int64, err error)

	// ReconcileGenerationKeeping is ReconcileGeneration with named assume
	// edges exempt: rows the scan did not see because it did not LOOK where
	// they live (an EKS Pod Identity binding in a region deselected since),
	// which must be kept and marked stale, never deleted as gone (§2.14.13).
	ReconcileGenerationKeeping(workspaceID, connectorID uuid.UUID, generation int, keepEdges []uuid.UUID) (edgesRemoved, permissionsRemoved, resourcesRemoved int64, err error)

	// HeldOverAssumeEdges lists this connector's assume edges of one
	// mechanism that the given generation has NOT seen (yet): the rows
	// reconciliation would delete.
	HeldOverAssumeEdges(workspaceID, connectorID uuid.UUID, generation int, mechanism string) ([]models.CloudAssumeEdge, error)

	// ApplyCrownJewelTags applies one scan's crown-jewel tag read (C3,
	// migration 260): see CrownJewelTagApply.
	ApplyCrownJewelTags(in CrownJewelTagApply) (CrownJewelTagApplied, error)

	// ApplyInventoryResources applies one regional listing of one resource
	// kind (the SSM parameter inventory, AS-306, migration 496): see
	// InventoryResourceApply.
	ApplyInventoryResources(in InventoryResourceApply) (InventoryResourceApplied, error)

	// Fenced returns a view whose mutations refuse to commit unless the
	// given run is still owned by the caller (§2.10A). Reads are unaffected.
	Fenced(f ScanFence) CloudPermissionRepository
}

// CloudPermissionFilter narrows an assume-edge, permission, or resource
// listing. ConnectorID scopes to one connected AWS account; without it a
// workspace with several connectors gets every account's rows mixed together,
// which is the gap this filter exists to close. Limit/Offset follow
// CloudIdentityFilter's own convention: <=0 or >500 falls back to 100.
type CloudPermissionFilter struct {
	IdentityID  *uuid.UUID
	ConnectorID *uuid.UUID
	Limit       int
	Offset      int
}

type cloudPermissionRepository struct {
	db    *gorm.DB
	fence *ScanFence
}

// NewCloudPermissionRepository constructs the repository.
func NewCloudPermissionRepository(db *gorm.DB) CloudPermissionRepository {
	return &cloudPermissionRepository{db: db}
}

func (r *cloudPermissionRepository) Fenced(f ScanFence) CloudPermissionRepository {
	copy := *r
	copy.fence = &f
	return &copy
}

func (r *cloudPermissionRepository) UpsertAssumeEdge(e *models.CloudAssumeEdge) (*models.CloudAssumeEdge, bool, error) {
	if e.WorkspaceID == uuid.Nil || e.ConnectorID == uuid.Nil || e.IdentityID == uuid.Nil {
		return nil, false, errors.New("workspace_id, connector_id and identity_id are required")
	}
	if e.SubjectKind == "" || e.Subject == "" {
		return nil, false, errors.New("subject_kind and subject are required")
	}
	if e.ID == uuid.Nil {
		e.ID = uuid.New()
	}
	normaliseAttrs(&e.Attrs)
	proposed := e.ID
	now := time.Now()

	err := runFenced(r.db, r.fence, func(tx *gorm.DB) error {
		return tx.Clauses(
			clause.OnConflict{
				Columns: []clause.Column{{Name: "identity_id"}, {Name: "subject_kind"}, {Name: "subject"}},
				DoUpdates: clause.Assignments(map[string]interface{}{
					"connector_id":         e.ConnectorID,
					"issuer":               e.Issuer,
					"mechanism":            e.Mechanism,
					"k8s_ref":              e.K8sRef,
					"attrs":                e.Attrs,
					"last_seen_generation": e.LastSeenGeneration,
					"last_seen_at":         now,
					"row_updated_at":       now,
				}),
				DoNothing: false,
			},
			clause.Returning{},
		).Create(e).Error
	})
	if err != nil {
		return nil, false, err
	}
	return e, e.ID == proposed, nil
}

func (r *cloudPermissionRepository) HeldOverAssumeEdges(
	workspaceID, connectorID uuid.UUID, generation int, mechanism string,
) ([]models.CloudAssumeEdge, error) {
	var rows []models.CloudAssumeEdge
	err := r.db.Where(`workspace_id = ? AND connector_id = ? AND mechanism = ? AND last_seen_generation < ?`,
		workspaceID, connectorID, mechanism, generation).
		Order("id").Find(&rows).Error
	return rows, err
}

func (r *cloudPermissionRepository) UpsertResource(res *models.CloudResource) (*models.CloudResource, bool, error) {
	if res.WorkspaceID == uuid.Nil || res.ConnectorID == uuid.Nil {
		return nil, false, errors.New("workspace_id and connector_id are required")
	}
	if res.NativeID == "" || res.Kind == "" {
		return nil, false, errors.New("native_id and kind are required")
	}
	if res.ID == uuid.Nil {
		res.ID = uuid.New()
	}
	proposed := res.ID
	now := time.Now()

	err := runFenced(r.db, r.fence, func(tx *gorm.DB) error {
		return tx.Clauses(
			clause.OnConflict{
				Columns: []clause.Column{{Name: "workspace_id"}, {Name: "native_id"}},
				DoUpdates: clause.Assignments(map[string]interface{}{
					"connector_id": res.ConnectorID,
					"kind":         res.Kind,
					// name IS refreshed: a resource renamed in place (e.g. an S3
					// bucket's ARN never changes, but the plan may later type a
					// service where it can) should not keep showing a stale label.
					"name": res.Name,
					// The three ARN-derived columns ARE refreshed. 021 added them with
					// NOT NULL defaults and a comment saying the next scan would fill
					// them in; it did not, because only the Create path wrote them and
					// every pre-021 row takes this branch forever. `is_external=false`
					// is not "unknown" -- it is a positive claim of locality about what
					// may be a cross-account ARN, and idx_cloud_resource_external is
					// built to query exactly that column.
					//
					// Safe to refresh: all three are functions of the ARN, which is
					// native_id, i.e. the conflict key -- so a repeat scan derives the
					// same values. They move together because 021's CHECKs couple them
					// to each other and to `kind` (already refreshed above):
					// (NOT is_external OR resource_account <> '') and
					// (object_key = '' OR kind = 's3_object'). Updating a subset can
					// violate one of those and fail the upsert.
					"resource_account": res.ResourceAccount,
					"is_external":      res.IsExternal,
					"object_key":       res.ObjectKey,
					// sensitivity is NOT refreshed here deliberately -- see
					// UpsertPermission's identical note. A later ticket may raise it
					// from tags or activity, and this scan must not stamp it back
					// down to the rule-based default on every repeat run.
					//
					// sensitivity_source and sensitivity_reason stay out for the same
					// reason: they explain `sensitivity`, so refreshing them while the
					// verdict stays pinned would leave a row whose stated reason
					// contradicts its own value.
					"last_seen_generation": res.LastSeenGeneration,
					"last_seen_at":         now,
					"row_updated_at":       now,
				}),
			},
			clause.Returning{},
		).Create(res).Error
	})
	if err != nil {
		return nil, false, err
	}
	return res, res.ID == proposed, nil
}

func (r *cloudPermissionRepository) UpsertPermission(p *models.CloudPermission) (*models.CloudPermission, bool, error) {
	if p.WorkspaceID == uuid.Nil || p.ConnectorID == uuid.Nil || p.IdentityID == uuid.Nil {
		return nil, false, errors.New("workspace_id, connector_id and identity_id are required")
	}
	if p.NativeID == "" || p.Effect == "" || p.ScopeKind == "" {
		return nil, false, errors.New("native_id, effect and scope_kind are required")
	}
	// A statement must say which actions it is about -- through Action or
	// NotAction. Requiring Actions alone rejected every NotAction statement,
	// which is how a Deny written that way was lost between the parser and the
	// database even after the parser learned to keep it.
	if len(p.Actions) == 0 && len(p.NotActions) == 0 {
		return nil, false, errors.New("one of actions or not_actions is required")
	}
	if p.ID == uuid.Nil {
		p.ID = uuid.New()
	}
	// actions is NOT NULL, and a nil slice writes NULL rather than '{}'. A
	// NotAction statement legitimately has no actions, so normalise here: the
	// empty array is the honest value and satisfies the column.
	if p.Actions == nil {
		p.Actions = pq.StringArray{}
	}
	proposed := p.ID
	now := time.Now()

	err := runFenced(r.db, r.fence, func(tx *gorm.DB) error {
		return tx.Clauses(
			clause.OnConflict{
				// Matches uq_cloud_permission_grant, whose NULLS NOT DISTINCT is
				// what lets two account_wide/prefix grants from the same statement
				// (both resource_id NULL) collide as one conflict target instead of
				// duplicating on every scan.
				Columns: []clause.Column{{Name: "identity_id"}, {Name: "native_id"}, {Name: "resource_id"}},
				DoUpdates: clause.Assignments(map[string]interface{}{
					"connector_id": p.ConnectorID,
					"plane":        p.Plane,
					"effect":       p.Effect,
					"role_name":    p.RoleName,
					"actions":      p.Actions,
					"scope_kind":   p.ScopeKind,
					"derivation":   p.Derivation,
					// The constraint columns MUST refresh on conflict. A statement
					// that gains a Condition in AWS between two scans would
					// otherwise keep its old unconditional row, and the console
					// would keep showing access that is now gated.
					"not_actions":      p.NotActions,
					"not_resources":    p.NotResources,
					"condition":        p.Condition,
					"constraint_state": p.ConstraintState,
					// sensitivity is NOT refreshed on conflict. It starts as the
					// rule-based default this scan computed, but a reviewer may have
					// since raised it by hand (once that exists), and a re-scan of
					// an unchanged statement must not silently revert that call.
					"last_seen_generation": p.LastSeenGeneration,
					"last_seen_at":         now,
					"row_updated_at":       now,
				}),
			},
			clause.Returning{},
		).Create(p).Error
	})
	if err != nil {
		return nil, false, err
	}
	return p, p.ID == proposed, nil
}

func (r *cloudPermissionRepository) ListAssumeEdges(workspaceID uuid.UUID, f CloudPermissionFilter) ([]models.CloudAssumeEdge, int64, error) {
	q := r.db.Model(&models.CloudAssumeEdge{}).Where("workspace_id = ?", workspaceID).Where(liveConnectorSQL("cloud_assume_edge"))
	if f.IdentityID != nil {
		q = q.Where("identity_id = ?", *f.IdentityID)
	}
	if f.ConnectorID != nil {
		q = q.Where("connector_id = ?", *f.ConnectorID)
	}
	var total int64
	if err := q.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	var out []models.CloudAssumeEdge
	if err := q.Order("subject_kind, subject, id").Limit(clampLimit(f.Limit)).Offset(f.Offset).Find(&out).Error; err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

func (r *cloudPermissionRepository) ListPermissions(workspaceID uuid.UUID, f CloudPermissionFilter) ([]models.CloudPermission, int64, error) {
	q := r.db.Model(&models.CloudPermission{}).Where("workspace_id = ?", workspaceID).Where(liveConnectorSQL("cloud_permission"))
	if f.IdentityID != nil {
		q = q.Where("identity_id = ?", *f.IdentityID)
	}
	if f.ConnectorID != nil {
		q = q.Where("connector_id = ?", *f.ConnectorID)
	}
	var total int64
	if err := q.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	var out []models.CloudPermission
	if err := q.Order("native_id, id").Limit(clampLimit(f.Limit)).Offset(f.Offset).Find(&out).Error; err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

func (r *cloudPermissionRepository) ListResources(workspaceID uuid.UUID, f CloudPermissionFilter) ([]models.CloudResource, int64, error) {
	// Azure writes its subscription inventory to cloud_resource too, under a
	// different rule (every resource the Reader assignment reaches, not only
	// those a permission statement names -- see services/azure_discovery.go).
	// This list is the grant-target list, so it leaves those rows out; Azure's
	// are listed by CloudAzureRepository.ListResources.
	azureConnectors := r.db.Model(&models.CloudConnector{}).Select("id").
		Where("workspace_id = ? AND provider = ?", workspaceID, models.CloudProviderAzure)
	q := r.db.Model(&models.CloudResource{}).
		Where("workspace_id = ? AND connector_id NOT IN (?)", workspaceID, azureConnectors).Where(liveConnectorSQL("cloud_resource")).
		Where("deleted_at IS NULL") // deleted in AWS (migration 430, DECISION PV-8)
	if f.ConnectorID != nil {
		q = q.Where("connector_id = ?", *f.ConnectorID)
	}
	var total int64
	if err := q.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	var out []models.CloudResource
	if err := q.Order("kind, name, id").Limit(clampLimit(f.Limit)).Offset(f.Offset).Find(&out).Error; err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

func (r *cloudPermissionRepository) CountsForConnector(workspaceID, connectorID uuid.UUID) (int64, int64, int64, error) {
	var edges, permissions, resources int64
	if err := r.db.Model(&models.CloudAssumeEdge{}).
		Where("workspace_id = ? AND connector_id = ?", workspaceID, connectorID).
		Count(&edges).Error; err != nil {
		return 0, 0, 0, err
	}
	if err := r.db.Model(&models.CloudPermission{}).
		Where("workspace_id = ? AND connector_id = ?", workspaceID, connectorID).
		Count(&permissions).Error; err != nil {
		return 0, 0, 0, err
	}
	if err := r.db.Model(&models.CloudResource{}).
		Where("workspace_id = ? AND connector_id = ?", workspaceID, connectorID).
		Count(&resources).Error; err != nil {
		return 0, 0, 0, err
	}
	return edges, permissions, resources, nil
}

// ReconcileGeneration removes what this connector did not see, in the order
// that respects the foreign keys: permissions before the resources they may
// point at, then edges. Resources are deleted explicitly rather than left to
// no cascade -- a resource can be shared by permissions from more than one
// identity, so it is only removed once nothing this connector currently holds
// still names it.
func (r *cloudPermissionRepository) ReconcileGeneration(
	workspaceID, connectorID uuid.UUID, generation int,
) (int64, int64, int64, error) {
	return r.ReconcileGenerationKeeping(workspaceID, connectorID, generation, nil)
}

func (r *cloudPermissionRepository) ReconcileGenerationKeeping(
	workspaceID, connectorID uuid.UUID, generation int, keepEdges []uuid.UUID,
) (int64, int64, int64, error) {

	var edgesRemoved, permissionsRemoved, resourcesRemoved int64
	err := runFencedTx(r.db, r.fence, func(tx *gorm.DB) error {
		edges := tx.Where(`workspace_id = ? AND connector_id = ? AND last_seen_generation < ?`,
			workspaceID, connectorID, generation)
		if len(keepEdges) > 0 {
			edges = edges.Where("id NOT IN ?", keepEdges)
		}
		res := edges.Delete(&models.CloudAssumeEdge{})
		if res.Error != nil {
			return res.Error
		}
		edgesRemoved = res.RowsAffected

		res = tx.Where(`workspace_id = ? AND connector_id = ? AND last_seen_generation < ?`,
			workspaceID, connectorID, generation).Delete(&models.CloudPermission{})
		if res.Error != nil {
			return res.Error
		}
		permissionsRemoved = res.RowsAffected

		// A resource this connector still uses was just re-stamped to the
		// current generation by the permission upsert that ran before
		// reconciliation, so this delete only catches resources nothing
		// references any more.
		res = tx.Where(`workspace_id = ? AND connector_id = ? AND last_seen_generation < ?`,
			workspaceID, connectorID, generation).Delete(&models.CloudResource{})
		if res.Error != nil {
			return res.Error
		}
		resourcesRemoved = res.RowsAffected
		return nil
	})
	return edgesRemoved, permissionsRemoved, resourcesRemoved, err
}

// CrownJewelTagApply is one scan's crown-jewel tag read (C3, migration 260):
//
//   - every Tagged row is created when missing (stamped with this connector
//     and generation; a row of another connector is left to it) and, unless
//     a person classified it (customer_classification), becomes crown_jewel,
//     sensitivity high, source aws_tag, with Reason;
//   - Complete (every selected region read): this connector's aws_tag rows
//     the read did not return go back to Heuristic's rating, crown_jewel off;
//   - not Complete: this connector's aws_tag rows are re-stamped with the
//     generation, so reconciliation keeps what the read could not confirm;
//   - always: this connector's rows a person classified are re-stamped too
//     (DECISION C3-8): a scan never drops a person's classification, not by
//     stamping over it and not by deleting the row when no statement names
//     the resource any more.
type CrownJewelTagApply struct {
	WorkspaceID, ConnectorID uuid.UUID
	Generation               int
	Tagged                   []models.CloudResource
	Reason                   string
	Complete                 bool
	// Heuristic is AuthSec's rule for a resource (sensitivity, reason).
	Heuristic func(nativeID string) (string, string)
}

// CrownJewelTagApplied counts what ApplyCrownJewelTags changed.
type CrownJewelTagApplied struct {
	Created, Marked, Cleared int
}

func (r *cloudPermissionRepository) ApplyCrownJewelTags(in CrownJewelTagApply) (CrownJewelTagApplied, error) {
	var out CrownJewelTagApplied
	if in.WorkspaceID == uuid.Nil || in.ConnectorID == uuid.Nil {
		return out, errors.New("workspace_id and connector_id are required")
	}
	natives := make([]string, 0, len(in.Tagged))
	for i := range in.Tagged {
		natives = append(natives, in.Tagged[i].NativeID)
	}
	now := time.Now()
	err := runFencedTx(r.db, r.fence, func(tx *gorm.DB) error {
		// 1. Rows the read found and no statement named yet.
		if len(in.Tagged) > 0 {
			rows := make([]models.CloudResource, len(in.Tagged))
			copy(rows, in.Tagged)
			for i := range rows {
				rows[i].WorkspaceID, rows[i].ConnectorID, rows[i].LastSeenGeneration = in.WorkspaceID, in.ConnectorID, in.Generation
				if rows[i].ID == uuid.Nil {
					rows[i].ID = uuid.New()
				}
			}
			res := tx.Clauses(clause.OnConflict{
				Columns:   []clause.Column{{Name: "workspace_id"}, {Name: "native_id"}},
				DoNothing: true,
			}).CreateInBatches(&rows, 200)
			if res.Error != nil {
				return res.Error
			}
			out.Created = int(res.RowsAffected)
			// This connector's rows among them are seen at this generation.
			if err := tx.Model(&models.CloudResource{}).
				Where("workspace_id = ? AND connector_id = ? AND native_id IN ?", in.WorkspaceID, in.ConnectorID, natives).
				Updates(map[string]any{"last_seen_generation": in.Generation, "last_seen_at": now}).Error; err != nil {
				return err
			}
			// 2. The tag classifies; a person's classification wins.
			res = tx.Model(&models.CloudResource{}).
				Where("workspace_id = ? AND native_id IN ? AND sensitivity_source <> ?",
					in.WorkspaceID, natives, models.SensitivityFromCustomer).
				Updates(map[string]any{"crown_jewel": true, "sensitivity": models.SensitivityHigh,
					"sensitivity_source": models.SensitivityFromAWSTag, "sensitivity_reason": in.Reason, "row_updated_at": now})
			if res.Error != nil {
				return res.Error
			}
			out.Marked = int(res.RowsAffected)
		}
		// 3. This connector's tag-classified rows the read did not return.
		q := tx.Model(&models.CloudResource{}).Where("workspace_id = ? AND connector_id = ? AND sensitivity_source = ?",
			in.WorkspaceID, in.ConnectorID, models.SensitivityFromAWSTag)
		if len(natives) > 0 {
			q = q.Where("native_id NOT IN ?", natives)
		}
		var gone []models.CloudResource
		if err := q.Select("id, native_id").Find(&gone).Error; err != nil {
			return err
		}
		for _, g := range gone {
			upd := map[string]any{"last_seen_generation": in.Generation}
			if in.Complete {
				sens, reason := models.SensitivityLow, ""
				if in.Heuristic != nil {
					sens, reason = in.Heuristic(g.NativeID)
				}
				upd = map[string]any{"crown_jewel": false, "sensitivity": sens,
					"sensitivity_source": models.SensitivityFromHeuristic, "sensitivity_reason": reason, "row_updated_at": now}
			}
			if err := tx.Model(&models.CloudResource{}).
				Where("workspace_id = ? AND id = ? AND sensitivity_source = ?", in.WorkspaceID, g.ID, models.SensitivityFromAWSTag).
				Updates(upd).Error; err != nil {
				return err
			}
			if in.Complete {
				out.Cleared++
			}
		}
		// 4. A person's classification outlives the reference that created
		// the row (C3-8).
		return tx.Model(&models.CloudResource{}).
			Where("workspace_id = ? AND connector_id = ? AND sensitivity_source = ?",
				in.WorkspaceID, in.ConnectorID, models.SensitivityFromCustomer).
			Update("last_seen_generation", in.Generation).Error
	})
	return out, err
}
