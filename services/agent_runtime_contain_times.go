package services

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentcontain"
	"github.com/authsec-ai/authsec/internal/awsenforce"
	"github.com/authsec-ai/authsec/models"
)

// When a stop's work happened, each moment apart: when it was asked for, when
// the first provider call was about to be sent, when the provider had answered
// and the change was read back, the provider's own time for it, and when the
// whole stop or release was done.
//
// The start of a restore, and that its restored_at is a confirmation, are kept
// in the step's intent (jsonb, migration 342) under "restore". A step restored
// before this was recorded has no such mark: its restored_at is when the
// release run started its work, taken before AWS was called. It is returned
// unchanged and labelled work_started.

// restored_at_basis values.
const (
	// RestoredAtConfirmed: read after the provider answered and the change was
	// read back.
	RestoredAtConfirmed = "provider_confirmed"
	// RestoredAtWorkStarted: an older record; the release run's start, before
	// the provider was called.
	RestoredAtWorkStarted = "work_started"
	// RestoredAtNothingSent: AuthSec sent the provider no change for this step
	// (it was never applied, or it is an access key, which is never
	// reactivated).
	RestoredAtNothingSent = "nothing_sent"
)

// containStepIntent is the part of agent_containment_step.intent read here.
type containStepIntent struct {
	StartedAt *time.Time           `json:"started_at,omitempty"`
	Restore   *containRestoreTimes `json:"restore,omitempty"`
}

// containRestoreTimes is intent.restore.
type containRestoreTimes struct {
	// StartedAt is the first attempt's start; a retry keeps it.
	StartedAt *time.Time `json:"started_at,omitempty"`
	Basis     string     `json:"basis,omitempty"`
}

func (s AgentContainmentStep) intentTimes() containStepIntent {
	var in containStepIntent
	_ = json.Unmarshal(s.Intent, &in)
	return in
}

// restoreMark is the update of a step's intent that keeps t.
func restoreMark(t containRestoreTimes) any {
	raw, _ := json.Marshal(map[string]any{"restore": t})
	return gorm.Expr("intent || ?::jsonb", string(raw))
}

// restoreBasis is what a step's restored_at stands for when the restore has
// just returned.
func restoreBasis(s AgentContainmentStep, cleanup bool) string {
	if !cleanup && (s.Kind == agentcontain.StepAccessKey || len(s.engineStep().Before) == 0) {
		return RestoredAtNothingSent
	}
	return RestoredAtConfirmed
}

// StopProviderEvent is the provider's own record of a step's change.
type StopProviderEvent struct {
	EventID   string    `json:"event_id"`
	EventName string    `json:"event_name"`
	EventTime time.Time `json:"event_time"`
}

// StopWorkTimes are the moments of a stop, or of its release. A moment that
// was not recorded, or has not come, is null.
type StopWorkTimes struct {
	RequestedAt *time.Time `json:"requested_at"`
	// StartedAt: the first change was about to be sent to the provider.
	StartedAt *time.Time `json:"started_at"`
	// ProviderConfirmedAt: the provider had answered for the last change and
	// AuthSec had read it back. Null while a change is outstanding, or when an
	// older record holds no confirmation.
	ProviderConfirmedAt *time.Time `json:"provider_confirmed_at"`
	// ProviderEventAt: the provider's own time for the last change, from the
	// audit events AuthSec received. Null when it received none.
	ProviderEventAt *time.Time `json:"provider_event_at"`
	CompletedAt     *time.Time `json:"completed_at"`
}

// StopTimes are the moments of a stop and, once one is asked for, its release.
type StopTimes struct {
	Apply   StopWorkTimes  `json:"apply"`
	Release *StopWorkTimes `json:"release"`
}

// decorateContainTimes sets each step's times and the containment's (pure).
func decorateContainTimes(v *AgentContainmentView) {
	for i := range v.Steps {
		s := &v.Steps[i]
		in := s.intentTimes()
		s.ApplyStartedAt = utcPtr(in.StartedAt)
		if in.Restore != nil {
			s.RestoreStartedAt = utcPtr(in.Restore.StartedAt)
		}
		if s.RestoredAt == nil {
			continue
		}
		basis := RestoredAtWorkStarted
		if in.Restore != nil && in.Restore.Basis != "" {
			basis = in.Restore.Basis
		} else if s.Kind == agentcontain.StepAccessKey {
			basis = RestoredAtNothingSent // a key is never reactivated
		}
		s.RestoredAtBasis = &basis
	}
	v.Times = &StopTimes{Apply: applyTimes(v)}
	if v.ReleaseRequestedAt != nil {
		r := releaseTimes(v)
		v.Times.Release = &r
	}
}

func applyTimes(v *AgentContainmentView) StopWorkTimes {
	t := StopWorkTimes{RequestedAt: utcPtr(&v.CreatedAt), CompletedAt: utcPtr(v.ContainedAt)}
	outstanding := false
	for _, s := range v.Steps {
		t.StartedAt = earliest(t.StartedAt, s.ApplyStartedAt)
		t.ProviderConfirmedAt = latest(t.ProviderConfirmedAt, s.AppliedAt)
		if s.ApplyEvent != nil {
			t.ProviderEventAt = latest(t.ProviderEventAt, &s.ApplyEvent.EventTime)
		}
		outstanding = outstanding || s.State == agentcontain.StepPending
	}
	if outstanding {
		t.ProviderConfirmedAt = nil
	}
	return t
}

// releaseTimes leaves out a session revocation kept past the release: it is
// removed at its own time, which its step says.
func releaseTimes(v *AgentContainmentView) StopWorkTimes {
	t := StopWorkTimes{RequestedAt: utcPtr(v.ReleaseRequestedAt), CompletedAt: utcPtr(v.ReleasedAt)}
	known := v.ReleasedAt != nil
	for _, s := range v.Steps {
		if s.RestoredAt == nil || (v.ReleasedAt != nil && s.RestoredAt.After(*v.ReleasedAt)) {
			continue
		}
		t.StartedAt = earliest(t.StartedAt, s.RestoreStartedAt)
		if s.RestoreEvent != nil {
			t.ProviderEventAt = latest(t.ProviderEventAt, &s.RestoreEvent.EventTime)
		}
		switch *s.RestoredAtBasis {
		case RestoredAtConfirmed:
			t.ProviderConfirmedAt = latest(t.ProviderConfirmedAt, s.RestoredAt)
		case RestoredAtWorkStarted:
			known = false
		}
	}
	if !known {
		t.ProviderConfirmedAt = nil
	}
	return t
}

func earliest(a, b *time.Time) *time.Time {
	if a == nil || (b != nil && b.Before(*a)) {
		return utcPtr(b)
	}
	return a
}

// containPolicyEvents are the CloudTrail names of the calls that put a stop's
// policy on an identity (true) and take it off (false).
var containPolicyEvents = map[string]bool{
	"AttachRolePolicy": true, "AttachUserPolicy": true,
	"DetachRolePolicy": false, "DetachUserPolicy": false,
}

// loadContainProviderEvents reads AWS's own record of each policy step's
// attach and detach, when AuthSec received it. A call counts only when AWS
// says it succeeded, was made by the account's enforcement role in this
// stop's own session, and names the step's policy by ARN. Other kinds of
// step have none.
func loadContainProviderEvents(tx *gorm.DB, ws uuid.UUID, v *AgentContainmentView) error {
	byPolicy := map[string]int{}
	for i, s := range v.Steps {
		switch s.Kind {
		case agentcontain.StepIAMPolicy, agentcontain.StepSessionRevoke, agentcontain.StepAssumerPolicy:
			byPolicy[strings.ToLower(s.Target)] = i // the policy's ARN
		}
	}
	if len(byPolicy) == 0 {
		return nil
	}
	names := make([]string, 0, len(containPolicyEvents))
	for n := range containPolicyEvents {
		names = append(names, n)
	}
	var rows []struct {
		EventID, EventName, PolicyARN string
		EventTime                     time.Time
	}
	if err := tx.Raw(`SELECT e.event_id, e.event_name, e.event_time, COALESCE(e.body->'facts'->>'policy_arn', '') AS policy_arn
	                    FROM agent_evidence_event e
	                   WHERE e.workspace_id = ? AND e.provider = 'aws' AND e.outcome = 'success' AND e.event_source = 'iam.amazonaws.com'
	                     AND e.event_name IN ? AND e.session_name = ?
	                     AND e.session_issuer IN (SELECT b.role_arn FROM cloud_enforcement_binding b
	                                               WHERE b.workspace_id = ? AND b.connector_id = ? AND b.role_arn <> '')
	                   ORDER BY e.event_time, e.id`,
		ws, names, awsenforce.DeploymentSessionName(v.ID), ws, v.ConnectorID).Scan(&rows).Error; err != nil {
		return err
	}
	for _, r := range rows {
		i, ok := byPolicy[strings.ToLower(r.PolicyARN)]
		if !ok {
			continue
		}
		// The first success in each direction is the change; a re-application
		// after drift has its own event in the stop's log.
		at := &v.Steps[i].RestoreEvent
		if containPolicyEvents[r.EventName] {
			at = &v.Steps[i].ApplyEvent
		}
		if *at == nil {
			*at = &StopProviderEvent{EventID: r.EventID, EventName: r.EventName, EventTime: r.EventTime.UTC()}
		}
	}
	return nil
}

// nameStop puts what a stop acts on into one of its events, so the event that
// ends it names the same thing as the one that made it. Keys the event sets
// itself stay (a step's target is the step's).
func nameStop(payload map[string]any, row *AgentContainment) map[string]any {
	for k, v := range map[string]any{"identity_id": row.IdentityID, "identity_arn": row.IdentityARN, "level": row.Level, "target": row.Target} {
		if _, set := payload[k]; !set {
			payload[k] = v
		}
	}
	return payload
}

// nameStopTx is nameStop for a writer that holds only the stop's id.
func nameStopTx(tx *gorm.DB, ws, id uuid.UUID, payload map[string]any) (map[string]any, error) {
	var rows []AgentContainment
	if err := tx.Select("identity_id", "identity_arn", "level", "target").Where("workspace_id = ? AND id = ?", ws, id).Limit(1).Find(&rows).Error; err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return payload, nil
	}
	return nameStop(payload, &rows[0]), nil
}

// nameAccessPolicyTx puts an access policy's name into one of its events that
// does not carry it, so its end is as readable as its creation.
func nameAccessPolicyTx(tx *gorm.DB, ws uuid.UUID, policyID *uuid.UUID, payload map[string]any) error {
	if _, set := payload["name"]; set || payload == nil || policyID == nil {
		return nil
	}
	var names []string
	if err := tx.Model(&models.IGAGovPolicy{}).Where("workspace_id = ? AND id = ?", ws, *policyID).Limit(1).Pluck("name", &names).Error; err != nil {
		return err
	}
	if len(names) > 0 {
		payload["name"] = names[0]
	}
	return nil
}
