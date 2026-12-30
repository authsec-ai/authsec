package services

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

// What happened to a finding, in one list (GET /exposures/:id/history,
// AS-512): when it was found, every fix planned for it with its request, its
// change, its verification and its later checks, every time its resource was
// read again, and the recorded changes between a verified fix and its return.
// Each entry comes from its own record; none is inferred from another's time.

// The kinds of entry.
const (
	HistoryFound           = "found"
	HistoryFoundAgain      = "found_again"
	HistoryGone            = "no_longer_found"
	HistoryClosed          = "closed"
	HistoryAcceptAsked     = "accept_requested"
	HistoryAccepted        = "accepted"
	HistoryReopened        = "reopened"
	HistoryFixPlanned      = "fix_planned"
	HistoryFixRequested    = "fix_requested"
	HistoryFixDecided      = "fix_decided"
	HistoryFixApplied      = "fix_applied"
	HistoryFixVerified     = "fix_verified"
	HistoryFixCancelled    = "fix_cancelled"
	HistoryFixChecked      = "fix_checked"
	HistoryReassessed      = "reassessed"
	HistorySettingChanged  = "setting_changed"
	exposureHistoryShown   = 200
	exposureHistoryRecords = 100
)

// ExposureHistoryEntry is one thing that happened. Until is the last of
// several equal checks; the other fields say what the kind needs.
type ExposureHistoryEntry struct {
	At            time.Time  `json:"at"`
	Until         *time.Time `json:"until,omitempty"`
	Kind          string     `json:"kind"`
	ActorID       *uuid.UUID `json:"actor_id"` // null: AuthSec did it by itself
	RemediationID *uuid.UUID `json:"remediation_id,omitempty"`
	FixKind       string     `json:"fix_kind,omitempty"`
	// Outcome: a decision's state, a check's settings or a reassessment's outcome.
	Outcome string `json:"outcome,omitempty"`
	Reason  string `json:"reason,omitempty"`
	Trigger string `json:"trigger,omitempty"`
	Count   int    `json:"count,omitempty"`
	// Event, Caller and EvidenceID are the recorded AWS change.
	Event      string     `json:"event,omitempty"`
	Caller     string     `json:"caller,omitempty"`
	EvidenceID *uuid.UUID `json:"evidence_id,omitempty"`
}

// ExposureHistory is the list, newest first. Complete false: older entries
// were left out.
type ExposureHistory struct {
	Entries  []ExposureHistoryEntry `json:"entries"`
	Complete bool                   `json:"complete"`
}

// GetExposureHistory reads it; another workspace's finding is 404.
func GetExposureHistory(ctx context.Context, db *gorm.DB, ws, id uuid.UUID) (*ExposureHistory, error) {
	if err := RequireExposures(db); err != nil {
		return nil, err
	}
	h := &ExposureHistory{Entries: []ExposureHistoryEntry{}, Complete: true}
	err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		v, err := readExposure(tx, ws, id, false)
		if err != nil {
			return err
		}
		h.add(ExposureHistoryEntry{At: v.FirstSeenAt, Kind: HistoryFound})
		if err := h.addEvents(tx, ws, v); err != nil {
			return err
		}
		if err := h.addFixes(tx, ws, v); err != nil {
			return err
		}
		if err := h.addReassessments(tx, ws, v); err != nil {
			return err
		}
		return h.addChanges(tx, ws, v)
	})
	if err != nil {
		return nil, err
	}
	sort.SliceStable(h.Entries, func(i, j int) bool { return h.Entries[i].At.After(h.Entries[j].At) })
	if len(h.Entries) > exposureHistoryShown {
		h.Entries, h.Complete = h.Entries[:exposureHistoryShown], false
	}
	return h, nil
}

func (h *ExposureHistory) add(e ExposureHistoryEntry) {
	e.At = e.At.UTC()
	h.Entries = append(h.Entries, e)
}

var exposureEventHistory = map[string]string{
	GovEventExposureOpened: HistoryFoundAgain, GovEventExposureFixed: HistoryGone, GovEventExposureClosed: HistoryClosed,
	GovEventExposureAcceptAsked: HistoryAcceptAsked, GovEventExposureAccepted: HistoryAccepted, GovEventExposureReopened: HistoryReopened,
}

// addEvents adds what the finding itself went through, from the change log.
func (h *ExposureHistory) addEvents(tx *gorm.DB, ws uuid.UUID, v *ExposureView) error {
	names := make([]string, 0, len(exposureEventHistory))
	for n := range exposureEventHistory {
		names = append(names, n)
	}
	sort.Strings(names)
	var evs []models.IGAGovEvent
	// IGA's change log through its own model: exposures are SecOps code and
	// name no IGA table in SQL (ci-iga-isolation-check.sh).
	if err := tx.Where("workspace_id = ? AND policy_id IS NULL AND event IN ? AND payload->>'exposure_id' = ?", ws, names, v.ID.String()).
		Order("occurred_at DESC, id DESC").Limit(exposureHistoryRecords + 1).Find(&evs).Error; err != nil {
		return fmt.Errorf("read a finding's events: %w", err)
	}
	if len(evs) > exposureHistoryRecords {
		evs, h.Complete = evs[:exposureHistoryRecords], false
	}
	for _, ev := range evs {
		var p struct {
			Reopened bool   `json:"reopened"`
			Reason   string `json:"reason"`
		}
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return fmt.Errorf("event %d: payload: %w", ev.ID, err)
		}
		if ev.Event == GovEventExposureOpened && !p.Reopened {
			continue // the first finding, already there with the time of its evidence
		}
		e := ExposureHistoryEntry{At: ev.OccurredAt, Kind: exposureEventHistory[ev.Event], Reason: p.Reason}
		if ev.ActorKind == models.GovActorUser {
			if by, err := uuid.Parse(ev.ActorID); err == nil {
				e.ActorID = &by
			}
		}
		h.add(e)
	}
	return nil
}

func (h *ExposureHistory) addFixes(tx *gorm.DB, ws uuid.UUID, v *ExposureView) error {
	all, err := readExposureFixes(tx, ws, []uuid.UUID{v.ID})
	if err != nil {
		return err
	}
	for _, f := range all[v.ID] {
		var who []struct{ RequestedBy, ApprovedBy *uuid.UUID }
		if err := tx.Raw(`SELECT requested_by, approved_by FROM agent_remediation WHERE workspace_id = ? AND id = ?`, ws, f.ID).Scan(&who).Error; err != nil {
			return fmt.Errorf("read who asked for a fix: %w", err)
		}
		if len(who) == 0 {
			continue
		}
		on := func(at time.Time, kind string, by *uuid.UUID) ExposureHistoryEntry {
			return ExposureHistoryEntry{At: at, Kind: kind, ActorID: by, RemediationID: &f.ID, FixKind: f.Kind}
		}
		h.add(on(f.CreatedAt, HistoryFixPlanned, who[0].RequestedBy))
		if a := f.Approval; a != nil {
			h.add(on(a.RequestedAt, HistoryFixRequested, nil))
			if a.DecidedAt != nil {
				e := on(*a.DecidedAt, HistoryFixDecided, who[0].ApprovedBy)
				e.Outcome, e.Reason = a.State, a.Reason
				h.add(e)
			}
		}
		if f.AppliedAt != nil {
			h.add(on(*f.AppliedAt, HistoryFixApplied, nil))
		}
		if f.ProvenAt != nil {
			h.add(on(*f.ProvenAt, HistoryFixVerified, nil))
		}
		if f.CancelledAt != nil {
			e := on(*f.CancelledAt, HistoryFixCancelled, nil)
			e.Reason = f.StateReason
			h.add(e)
		}
		checks, err := readRemediationChecks(tx, ws, f.ID)
		if err != nil {
			return err
		}
		for _, c := range checks {
			if c.CheckedBy == nil && c.Proven {
				continue // its verification says it
			}
			e := on(c.FirstCheckedAt, HistoryFixChecked, c.CheckedBy)
			e.Outcome, e.Count = c.Settings, c.Count
			if c.CheckedAt.After(c.FirstCheckedAt) {
				e.Until = &c.CheckedAt
			}
			h.add(e)
		}
	}
	return nil
}

func (h *ExposureHistory) addReassessments(tx *gorm.DB, ws uuid.UUID, v *ExposureView) error {
	var rows []ExposureReassessment
	if err := tx.Raw(`SELECT `+reassessmentCols+` FROM exposure_reassessment WHERE workspace_id = ? AND exposure_id = ? AND finished_at IS NOT NULL
	    ORDER BY requested_at DESC, id LIMIT ?`, ws, v.ID, exposureHistoryRecords).Scan(&rows).Error; err != nil {
		return fmt.Errorf("read a finding's reassessments: %w", err)
	}
	for _, r := range rows {
		h.add(ExposureHistoryEntry{At: *r.FinishedAt, Kind: HistoryReassessed, ActorID: r.RequestedBy, RemediationID: r.RemediationID,
			Outcome: r.Outcome, Reason: r.Reason, Trigger: r.Trigger})
	}
	return nil
}

// addChanges adds what CloudTrail recorded between the last verified fix and
// the finding's return.
func (h *ExposureHistory) addChanges(tx *gorm.DB, ws uuid.UUID, v *ExposureView) error {
	one := []ExposureView{*v}
	if err := setExposureResolutions(tx, ws, one); err != nil {
		return err
	}
	after, err := readExposureAfterFix(tx, ws, &one[0])
	if err != nil || after == nil {
		return err
	}
	for _, c := range after.Changes {
		h.add(ExposureHistoryEntry{At: c.EventTime, Kind: HistorySettingChanged, Event: c.EventName, Caller: c.Caller, EvidenceID: &c.EvidenceID})
	}
	return nil
}
