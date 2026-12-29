package services

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

// A workspace's own R-INDICATOR entries (SecOps N1, PR #114 review §2:
// "R-INDICATOR has no write route"; SPEC-authsec-iga-backend §6.5.3 "stored
// as data and updated without a deploy"; migration 350).
//
// DECISION N1-8:
//   - The platform feed (agent_indicator_feed, 272) holds no workspace_id and
//     AuthSec has no platform realm yet (ADR-0001 §4.4; CLAUDE.md rule 12:
//     platform access is explicit, separately authorized and audited). No
//     workspace token writes it: its rows change by migration only, until the
//     realm exists. A workspace adds its own entries here instead; its
//     detections match the platform feed plus its own live entries
//     (loadAgentDetectEnv). A workspace entry never silences a platform one.
//   - Adding an entry only tightens detection: tier 1 (governance:enforce),
//     applied at once. Expiring one early loosens it: tier 3, a second person
//     through pending_change (kind agent_indicator.expire), break-glass when
//     the requester is the workspace's only approver. Every entry also ends on
//     its own (expires_at, at most 365 days).
//   - ARTEX user agents: neither the spec nor the review publishes the
//     strings (§3 names "ARTEX user-agent strings" without values), so none
//     are seeded; the platform feed keeps the one published address.
//
// Every statement runs in a transaction under row-level security for the
// token's workspace (tenancy.InWorkspace / InWorkspaceRead); another
// workspace's entry is 404.

// PendingChangeKindIndicatorExpire is an early expiry of a workspace
// indicator entry awaiting a second person.
const PendingChangeKindIndicatorExpire = "agent_indicator.expire"

// Indicator entry limits.
const (
	AgentIndicatorMaxDays     = 365
	AgentIndicatorDefaultDays = 90
	agentIndicatorMaxReason   = 2000
)

// Gov events of workspace indicator entries.
const (
	GovEventAgentIndicatorAdded           = "agent_indicator.added"
	GovEventAgentIndicatorExpireRequested = "agent_indicator.expire_requested"
	GovEventAgentIndicatorExpired         = "agent_indicator.expired"
)

func init() {
	registerPendingChangeKind(PendingChangeKindIndicatorExpire, applyAgentIndicatorExpire)
}

// AgentIndicatorEntry is one workspace indicator entry.
type AgentIndicatorEntry struct {
	ID           uuid.UUID  `json:"id" gorm:"column:id"`
	Kind         string     `json:"kind" gorm:"column:kind"`
	Value        string     `json:"value" gorm:"column:value"`
	Source       string     `json:"source" gorm:"column:source"`
	AddedBy      uuid.UUID  `json:"added_by" gorm:"column:added_by"`
	AddedAt      time.Time  `json:"added_at" gorm:"column:added_at"`
	ExpiresAt    time.Time  `json:"expires_at" gorm:"column:expires_at"`
	RetiredAt    *time.Time `json:"retired_at" gorm:"column:retired_at"`
	RetiredBy    *uuid.UUID `json:"retired_by" gorm:"column:retired_by"`
	RetireReason string     `json:"retire_reason" gorm:"column:retire_reason"`
	// Scope is "workspace" (this table) or "platform" (agent_indicator_feed)
	// in the combined list.
	Scope string `json:"scope" gorm:"-"`
	// Live: not retired and not past expires_at.
	Live bool `json:"live" gorm:"-"`
}

const agentIndicatorEntryCols = `id, kind, value, source, added_by, added_at, expires_at, retired_at, retired_by, retire_reason`

// AgentIndicatorEntryRequest is POST /agent-runtime/indicators.
type AgentIndicatorEntryRequest struct {
	Kind   string `json:"kind"`
	Value  string `json:"value"`
	Source string `json:"source"`
	// Days until the entry ends (1..365; default 90).
	Days int `json:"days"`
}

// AgentIndicatorExpireResult is POST /agent-runtime/indicators/:id/expire.
type AgentIndicatorExpireResult struct {
	Entry         AgentIndicatorEntry `json:"entry"`
	Applied       bool                `json:"applied"`
	Pending       bool                `json:"pending"`
	BreakGlass    bool                `json:"break_glass"`
	PendingChange *PendingChangeView  `json:"pending_change"`
}

// PendingRef implements PendingAnswer.
func (r AgentIndicatorExpireResult) PendingRef() (string, uuid.UUID, bool) {
	if r.Pending && r.PendingChange != nil && r.PendingChange.State == pendingState {
		return ApprovalKindPendingChange, r.PendingChange.ID, true
	}
	return "", uuid.Nil, false
}

// normaliseIndicator checks kind and value: an IP or CIDR (stored masked),
// or a user-agent substring of 3..256 printable characters.
func normaliseIndicator(kind, value string) (string, error) {
	value = strings.TrimSpace(value)
	switch kind {
	case "ip":
		if p, err := netip.ParsePrefix(value); err == nil {
			if p.Bits() < 8 {
				return "", GovBadParam("value", "A CIDR must be /8 or narrower.")
			}
			return p.Masked().String(), nil
		}
		a, err := netip.ParseAddr(value)
		if err != nil {
			return "", GovBadParam("value", "value must be an IP address or CIDR.")
		}
		return a.Unmap().String(), nil
	case "user_agent":
		if len(value) < 3 || len(value) > 256 {
			return "", GovBadParam("value", "A user-agent pattern is 3 to 256 characters.")
		}
		for _, r := range value {
			if r < 0x20 || r == 0x7f {
				return "", GovBadParam("value", "A user-agent pattern holds printable characters only.")
			}
		}
		return value, nil
	}
	return "", GovBadParam("kind", "kind must be ip or user_agent.")
}

// AgentIndicatorService serves the indicator routes.
type AgentIndicatorService struct {
	db  *gorm.DB
	now func() time.Time
}

// NewAgentIndicatorService builds the service.
func NewAgentIndicatorService(db *gorm.DB) *AgentIndicatorService {
	return &AgentIndicatorService{db: db, now: time.Now}
}

// WithClock replaces the clock (tests).
func (s *AgentIndicatorService) WithClock(now func() time.Time) *AgentIndicatorService {
	s.now = now
	return s
}

// List is the platform feed (scope "platform") and the workspace's entries
// (scope "workspace"; retired and expired ones only with all).
func (s *AgentIndicatorService) List(ctx context.Context, ws uuid.UUID, all bool) ([]AgentIndicatorEntry, error) {
	now := s.now().UTC()
	// TENANT-EXEMPT: agent_indicator_feed is platform-wide threat data with no workspace_id (readIndicatorFeed).
	feed, _, err := readIndicatorFeed(ctx, s.db, now)
	if err != nil {
		return nil, err
	}
	out := make([]AgentIndicatorEntry, 0, len(feed))
	for _, f := range feed {
		out = append(out, AgentIndicatorEntry{ID: f.ID, Kind: f.Kind, Value: f.Value, Source: f.Source, AddedAt: f.PublishedAt.UTC(),
			ExpiresAt: f.PublishedAt.UTC().Add(time.Duration(f.MaxAgeDays) * 24 * time.Hour), Scope: "platform", Live: !f.Stale})
	}
	var rows []AgentIndicatorEntry
	if err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		q := `SELECT ` + agentIndicatorEntryCols + ` FROM agent_indicator_entry WHERE workspace_id = ?`
		if !all {
			q += ` AND retired_at IS NULL AND expires_at > ?`
			return tx.Raw(q+` ORDER BY kind, value`, ws, now).Scan(&rows).Error
		}
		return tx.Raw(q+` ORDER BY added_at DESC LIMIT 500`, ws).Scan(&rows).Error
	}); err != nil {
		return nil, err
	}
	for _, r := range rows {
		r.Scope, r.Live = "workspace", r.RetiredAt == nil && r.ExpiresAt.After(now)
		out = append(out, r.utc())
	}
	return out, nil
}

func (r AgentIndicatorEntry) utc() AgentIndicatorEntry {
	r.AddedAt, r.ExpiresAt, r.RetiredAt = r.AddedAt.UTC(), r.ExpiresAt.UTC(), utcPtr(r.RetiredAt)
	return r
}

// Add records a workspace entry (tier 1: it only tightens detection). A live
// entry of the same kind and value is 409 indicator_exists; one past its
// expiry is retired first.
func (s *AgentIndicatorService) Add(ctx context.Context, ws, actor uuid.UUID, req AgentIndicatorEntryRequest) (AgentIndicatorEntry, error) {
	value, err := normaliseIndicator(req.Kind, req.Value)
	if err != nil {
		return AgentIndicatorEntry{}, err
	}
	source := strings.TrimSpace(req.Source)
	if source == "" || len(source) > 300 {
		return AgentIndicatorEntry{}, GovBadParam("source", "source (1 to 300 characters) says where the indicator comes from.")
	}
	days := req.Days
	if days == 0 {
		days = AgentIndicatorDefaultDays
	}
	if days < 1 || days > AgentIndicatorMaxDays {
		return AgentIndicatorEntry{}, GovBadParam("days", fmt.Sprintf("days must be between 1 and %d.", AgentIndicatorMaxDays))
	}
	now := s.now().UTC()
	var out AgentIndicatorEntry
	err = tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		// An entry past its expiry no longer blocks the same value.
		if err := tx.Exec(`UPDATE agent_indicator_entry SET retired_at = expires_at, retire_reason = 'expired'
		                    WHERE workspace_id = ? AND kind = ? AND lower(value) = lower(?) AND retired_at IS NULL AND expires_at <= ?`,
			ws, req.Kind, value, now).Error; err != nil {
			return err
		}
		var live int64
		if err := tx.Raw(`SELECT count(*) FROM agent_indicator_entry
		                   WHERE workspace_id = ? AND kind = ? AND lower(value) = lower(?) AND retired_at IS NULL`,
			ws, req.Kind, value).Scan(&live).Error; err != nil {
			return err
		}
		if live > 0 {
			return govConflict("indicator_exists", "This workspace already has a live entry for this indicator.", nil)
		}
		var rows []AgentIndicatorEntry
		if err := tx.Raw(`INSERT INTO agent_indicator_entry (workspace_id, kind, value, source, added_by, added_at, expires_at)
		                   VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING `+agentIndicatorEntryCols,
			ws, req.Kind, value, source, actor, now, now.Add(time.Duration(days)*24*time.Hour)).Scan(&rows).Error; err != nil {
			return err
		}
		if len(rows) != 1 {
			return fmt.Errorf("agent indicator insert returned %d rows", len(rows))
		}
		out = rows[0]
		return appendGovEvent(tx, ws, GovEventAgentIndicatorAdded, models.GovActorUser, actor.String(), govEventRefs{},
			map[string]any{"indicator_id": out.ID, "kind": out.Kind, "value": out.Value, "source": out.Source, "expires_at": out.ExpiresAt.UTC()})
	})
	if err != nil {
		return AgentIndicatorEntry{}, err
	}
	out.Scope, out.Live = "workspace", true
	return out.utc(), nil
}

func readAgentIndicatorEntry(tx *gorm.DB, ws, id uuid.UUID, lock bool) (*AgentIndicatorEntry, error) {
	q := `SELECT ` + agentIndicatorEntryCols + ` FROM agent_indicator_entry WHERE workspace_id = ? AND id = ?`
	if lock {
		q += ` FOR UPDATE`
	}
	var rows []AgentIndicatorEntry
	if err := tx.Raw(q, ws, id).Scan(&rows).Error; err != nil {
		return nil, err
	}
	if len(rows) != 1 {
		return nil, GovNotFound()
	}
	return &rows[0], nil
}

// agentIndicatorExpirePayload is the pending change's payload.
type agentIndicatorExpirePayload struct {
	IndicatorID uuid.UUID `json:"indicator_id"`
	Kind        string    `json:"kind"`
	Value       string    `json:"value"`
}

// Expire requests an early expiry (tier 3): it waits for a second person, or
// applies at once as break-glass when the requester is the only approver. An
// entry already retired or past its expiry is 409 indicator_not_live.
func (s *AgentIndicatorService) Expire(ctx context.Context, ws, id, actor uuid.UUID, reason string) (AgentIndicatorExpireResult, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" || len(reason) > agentIndicatorMaxReason {
		return AgentIndicatorExpireResult{}, GovBadParam("reason", "A reason (1 to 2000 characters) is required.")
	}
	if err := CheckTier3Requester(ctx); err != nil {
		return AgentIndicatorExpireResult{}, err
	}
	now := s.now().UTC()
	var res AgentIndicatorExpireResult
	err := tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		cur, err := readAgentIndicatorEntry(tx, ws, id, true)
		if err != nil {
			return err
		}
		if cur.RetiredAt != nil || !cur.ExpiresAt.After(now) {
			return govConflict("indicator_not_live", "This indicator entry has already ended.", nil)
		}
		payload := agentIndicatorExpirePayload{IndicatorID: id, Kind: cur.Kind, Value: cur.Value}
		breakGlass, err := BreakGlassAllowed(ctx, tx, ws, actor)
		if err != nil {
			return err
		}
		target := "agent_indicator:" + id.String()
		if !breakGlass {
			pc, err := insertPendingChangeTx(tx, ws, PendingChangeKindIndicatorExpire, target, payload, reason, actor, now)
			if err != nil {
				return err
			}
			v := pc.view()
			res.PendingChange, res.Pending, res.Entry = &v, true, *cur
			return appendGovEvent(tx, ws, GovEventAgentIndicatorExpireRequested, models.GovActorUser, actor.String(), govEventRefs{},
				map[string]any{"indicator_id": id, "pending_change_id": pc.ID, "reason": reason})
		}
		if err := retireAgentIndicator(tx, ws, id, actor, reason, now); err != nil {
			return err
		}
		pc, err := insertBreakGlassChangeTx(tx, ws, PendingChangeKindIndicatorExpire, target, payload, reason, actor, now)
		if err != nil {
			return err
		}
		v := pc.view()
		res.PendingChange, res.BreakGlass, res.Applied = &v, true, true
		after, err := readAgentIndicatorEntry(tx, ws, id, false)
		if err != nil {
			return err
		}
		res.Entry = *after
		return nil
	})
	if err != nil {
		return AgentIndicatorExpireResult{}, err
	}
	res.Entry.Scope = "workspace"
	res.Entry.Live = res.Entry.RetiredAt == nil && res.Entry.ExpiresAt.After(now)
	res.Entry = res.Entry.utc()
	return res, nil
}

// retireAgentIndicator ends a live entry now.
func retireAgentIndicator(tx *gorm.DB, ws, id, actor uuid.UUID, reason string, now time.Time) error {
	r := tx.Exec(`UPDATE agent_indicator_entry SET retired_at = ?, retired_by = ?, retire_reason = ?
	               WHERE workspace_id = ? AND id = ? AND retired_at IS NULL`, now, actor, truncate(reason, agentIndicatorMaxReason), ws, id)
	if r.Error != nil {
		return r.Error
	}
	if r.RowsAffected != 1 {
		return govConflict("indicator_not_live", "This indicator entry has already ended.", nil)
	}
	return appendGovEvent(tx, ws, GovEventAgentIndicatorExpired, models.GovActorUser, actor.String(), govEventRefs{},
		map[string]any{"indicator_id": id, "reason": reason})
}

// applyAgentIndicatorExpire applies an approved early expiry (the approving
// transaction, under RLS for ws).
func applyAgentIndicatorExpire(tx *gorm.DB, ws uuid.UUID, pc *pendingChangeRow) (func(), error) {
	var p agentIndicatorExpirePayload
	if err := json.Unmarshal([]byte(pc.Payload), &p); err != nil {
		return nil, fmt.Errorf("pending change %s: payload: %w", pc.ID, err)
	}
	if _, err := readAgentIndicatorEntry(tx, ws, p.IndicatorID, true); err != nil {
		return nil, err
	}
	return nil, retireAgentIndicator(tx, ws, p.IndicatorID, pc.RequestedBy, pc.Reason, time.Now().UTC())
}

// readWorkspaceIndicators is the workspace's live entries as detect
// indicators (tx under RLS for ws). Without migration 350 it reads none.
func readWorkspaceIndicators(tx *gorm.DB, ws uuid.UUID, now time.Time) ([]detect.Indicator, error) {
	var present bool
	if err := tx.Raw(`SELECT to_regclass('public.agent_indicator_entry') IS NOT NULL`).Scan(&present).Error; err != nil || !present {
		return nil, err
	}
	var rows []AgentIndicatorEntry
	if err := tx.Raw(`SELECT `+agentIndicatorEntryCols+` FROM agent_indicator_entry
	                   WHERE workspace_id = ? AND retired_at IS NULL AND expires_at > ? ORDER BY kind, value LIMIT 1000`,
		ws, now).Scan(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]detect.Indicator, 0, len(rows))
	for _, r := range rows {
		out = append(out, detect.Indicator{Kind: r.Kind, Value: r.Value, Source: "workspace: " + r.Source})
	}
	return out, nil
}
