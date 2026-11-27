package services

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

// Crown jewels from AWS tags (SPEC-authsec-iga-backend.md §6.3, C3; migration
// 260). A resource carrying the workspace's crown-jewel tag -- default
// authsec:crown-jewel = true -- is crown_jewel with sensitivity_source
// aws_tag after the next AWS scan (cloud_aws_resource_tags.go). A person's
// classification always wins.
//
// The tag is configurable per workspace (crown_jewel_tag_setting; no row =
// the default). Changing it is LOOSENING: every resource carrying the old tag
// loses crown_jewel at the next scan. So a change is tier 3 (DECISION C3-6):
// it waits in agent_pending_change (kind crown_jewel_tag_change, subject the
// workspace) for a second person holding governance:approve, through the
// existing /agent-changes/:id/approve|reject|withdraw routes; break-glass
// only for the workspace's only approver (createPendingChange). Setting the
// tag the workspace already uses changes nothing and needs no one.

// Default crown-jewel tag.
const (
	DefaultCrownJewelTagKey   = "authsec:crown-jewel"
	DefaultCrownJewelTagValue = "true"
)

// PendingCrownJewelTagChange is the agent_pending_change kind of a tag change.
const PendingCrownJewelTagChange = "crown_jewel_tag_change"

// GovEventCrownJewelTagSet is the iga_gov_event of an applied tag change.
const GovEventCrownJewelTagSet = "resource.crown_jewel_tag_set"

// CrownJewelTag is the workspace's crown-jewel tag.
type CrownJewelTag struct {
	Key   string `json:"key"`
	Value string `json:"value"`
	// Default is true when the workspace never set one.
	Default         bool       `json:"default"`
	UpdatedBy       *uuid.UUID `json:"updated_by"`
	UpdatedAt       *time.Time `json:"updated_at"`
	PendingChangeID *uuid.UUID `json:"pending_change_id"`
}

// CrownJewelTagResult is a PUT's outcome: the tag in force, and the pending
// change when the new one waits for a second person.
type CrownJewelTagResult struct {
	Tag           CrownJewelTag       `json:"tag"`
	PendingChange *AgentPendingChange `json:"pending_change,omitempty"`
}

// ErrCrownJewelTagUnavailable: migration 260 is not in this database.
var ErrCrownJewelTagUnavailable = errors.New("crown-jewel tag schema (migration 260) is not in this database")

// CrownJewelTagStatus reports whether 260 is present: the setting table and
// the aws_tag source value. Fails closed with the reason.
func CrownJewelTagStatus(db *gorm.DB) (bool, string) {
	if db == nil {
		return false, "no database"
	}
	var n int64
	// TENANT-EXEMPT: catalog read (pg_catalog), no workspace rows.
	if err := db.Raw(`SELECT count(*) FROM pg_constraint
	        WHERE conname = 'cloud_resource_sensitivity_source_chk' AND pg_get_constraintdef(oid) LIKE '%aws_tag%'
	          AND to_regclass('public.crown_jewel_tag_setting') IS NOT NULL`).Scan(&n).Error; err != nil {
		return false, "schema check failed: " + err.Error()
	}
	if n == 0 {
		return false, ErrCrownJewelTagUnavailable.Error()
	}
	return true, ""
}

// CrownJewelTagCapabilities is the /capabilities block's crown_jewel_tag.
func CrownJewelTagCapabilities(db *gorm.DB) map[string]any {
	ok, reason := CrownJewelTagStatus(db)
	return map[string]any{"available": ok, "reason": nullable(reason),
		"default": DefaultCrownJewelTagKey + "=" + DefaultCrownJewelTagValue, "source": models.SensitivityFromAWSTag}
}

// crownJewelTagIn reads the workspace's tag inside its transaction.
func crownJewelTagIn(tx *gorm.DB, ws uuid.UUID) (CrownJewelTag, error) {
	var rows []struct {
		TagKey          string
		TagValue        string
		UpdatedBy       uuid.UUID
		UpdatedAt       time.Time
		PendingChangeID *uuid.UUID
	}
	if err := tx.Raw(`SELECT tag_key, tag_value, updated_by, updated_at, pending_change_id
	        FROM crown_jewel_tag_setting WHERE workspace_id = ?`, ws).Scan(&rows).Error; err != nil {
		return CrownJewelTag{}, err
	}
	if len(rows) == 0 {
		return CrownJewelTag{Key: DefaultCrownJewelTagKey, Value: DefaultCrownJewelTagValue, Default: true}, nil
	}
	r := rows[0]
	return CrownJewelTag{Key: r.TagKey, Value: r.TagValue, UpdatedBy: &r.UpdatedBy, UpdatedAt: &r.UpdatedAt,
		PendingChangeID: r.PendingChangeID}, nil
}

// CrownJewelTagFor is the workspace's tag, read in its own workspace
// transaction (the AWS scan's tag pass).
func CrownJewelTagFor(ctx context.Context, db *gorm.DB, ws uuid.UUID) (CrownJewelTag, error) {
	var out CrownJewelTag
	err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		var err error
		out, err = crownJewelTagIn(tx, ws)
		return err
	})
	return out, err
}

// CrownJewelTagService serves GET/PUT /classification/crown-jewel-tag.
type CrownJewelTagService struct{ db *gorm.DB }

// NewCrownJewelTagService builds the service.
func NewCrownJewelTagService(db *gorm.DB) *CrownJewelTagService { return &CrownJewelTagService{db: db} }

func (s *CrownJewelTagService) available() error {
	// TENANT-EXEMPT: catalog read (CrownJewelTagStatus reads pg_constraint only).
	if ok, _ := CrownJewelTagStatus(s.db); !ok {
		return govErr(http.StatusServiceUnavailable, "crown_jewel_tag_unavailable", ErrCrownJewelTagUnavailable.Error(), nil)
	}
	return nil
}

// Get returns the workspace's tag.
func (s *CrownJewelTagService) Get(ctx context.Context, ws uuid.UUID) (*CrownJewelTag, error) {
	if err := s.available(); err != nil {
		return nil, err
	}
	var t CrownJewelTag
	if err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		var err error
		t, err = crownJewelTagIn(tx, ws)
		return err
	}); err != nil {
		return nil, err
	}
	return &t, nil
}

// ValidateCrownJewelTag checks an AWS tag key and value: AWS's lengths, no
// control characters, and not the reserved aws: prefix.
func ValidateCrownJewelTag(key, value string) (string, string, error) {
	key = strings.TrimSpace(key)
	switch {
	case key == "" || utf8.RuneCountInString(key) > 128:
		return "", "", GovBadParam("key", "key must be 1 to 128 characters (an AWS tag key).")
	case strings.HasPrefix(strings.ToLower(key), "aws:"):
		return "", "", GovBadParam("key", "keys starting with aws: are reserved by AWS.")
	case utf8.RuneCountInString(value) > 256:
		return "", "", GovBadParam("value", "value must be at most 256 characters (an AWS tag value).")
	}
	for _, r := range key + value {
		if r < 0x20 || r == 0x7f {
			return "", "", GovBadParam("key", "key and value must not contain control characters.")
		}
	}
	return key, value, nil
}

// Set changes the workspace's tag: a no-op when unchanged, else a tier-3
// pending change (applied at once only as break-glass).
func (s *CrownJewelTagService) Set(ctx context.Context, ws, actor uuid.UUID, key, value, reason string) (*CrownJewelTagResult, error) {
	if err := s.available(); err != nil {
		return nil, err
	}
	reason, err := checkReason("reason", reason, maxAgentReason)
	if err != nil {
		return nil, err
	}
	if key, value, err = ValidateCrownJewelTag(key, value); err != nil {
		return nil, err
	}
	var out CrownJewelTagResult
	err = tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		cur, err := crownJewelTagIn(tx, ws)
		if err != nil {
			return err
		}
		if cur.Key == key && cur.Value == value {
			out.Tag = cur
			return nil
		}
		pc, err := createPendingChange(ctx, tx, ws, PendingCrownJewelTagChange, ws, actor, reason, map[string]any{
			"key": key, "value": value, "previous": map[string]any{"key": cur.Key, "value": cur.Value, "default": cur.Default},
		})
		if err != nil {
			return err
		}
		out.PendingChange = pc
		out.Tag, err = crownJewelTagIn(tx, ws)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// applyCrownJewelTagChange writes an approved (or break-glass) tag change.
func applyCrownJewelTagChange(tx *gorm.DB, ws uuid.UUID, pc AgentPendingChange, approver *uuid.UUID) error {
	var p struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	}
	if err := json.Unmarshal(pc.Payload, &p); err != nil {
		return err
	}
	key, value, err := ValidateCrownJewelTag(p.Key, p.Value)
	if err != nil {
		return err
	}
	if err := tx.Exec(`INSERT INTO crown_jewel_tag_setting (workspace_id, tag_key, tag_value, updated_by, updated_at, pending_change_id)
	        VALUES (?, ?, ?, ?, now(), ?)
	        ON CONFLICT (workspace_id) DO UPDATE SET tag_key = EXCLUDED.tag_key, tag_value = EXCLUDED.tag_value,
	            updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at, pending_change_id = EXCLUDED.pending_change_id`,
		ws, key, value, pc.RequestedBy, pc.ID).Error; err != nil {
		return err
	}
	payload := map[string]any{"key": key, "value": value, "requested_by": pc.RequestedBy, "pending_change_id": pc.ID, "reason": pc.Reason}
	actor := pc.RequestedBy
	if approver != nil {
		payload["approved_by"] = *approver
		actor = *approver
	}
	return appendGovEvent(tx, ws, GovEventCrownJewelTagSet, models.GovActorUser, actor.String(), govEventRefs{}, payload)
}
