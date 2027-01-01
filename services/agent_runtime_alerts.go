package services

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/awsranges"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

// Agent runtime alerts (SPEC-agent-runtime-visibility.md §5.7, with review
// 2's decisions in §10: Q3 tables plus log entries, D1 without kms:Decrypt
// made by Secrets Manager or SSM, Q7 thresholds).
//
// The "agent_alerts" EventSink receives every normalised CloudTrail event of
// a connector (the scan poller and the event-stream ingest both dispatch to
// it). Per event:
//
//   - the principal is resolved through agentruntime.Resolver() (installed by
//     inference). SecOps C4 (SPEC-authsec-iga-backend §6.5.1): detections run
//     for EVERY principal; the label (AI workload, suggested agent, agent, or
//     none) is context on the alert, not a filter. A principal the inventory
//     does not hold (an unknown access key, a principal of another account,
//     the root user, an anonymous caller) is alerted on under a stable id
//     derived from its key (agent_runtime_detect_context.go); only an AWS
//     service's own events (no principal) are skipped;
//   - an event already processed (by EventID, from either path) is skipped
//     (agent_alert_event_seen), so the sink is idempotent;
//   - the detections run over the identity's baseline (detect.Evaluate) in
//     event-time order, and the baseline is saved;
//   - a finding opens an alert, or extends the alert of the same (workspace,
//     identity, detection) that is not resolved and whose activity is within
//     the dedupe window (default 1 h) of the event: last_seen, event_count
//     and capped evidence references are updated instead of a new row.
//
// A new alert writes "agent_alert.opened" into iga_gov_event (Logs) and queues
// its deliveries: Slack through the governance notification outbox
// (iga_gov_notify.go, GovChannelSlack, the workspace's approvals channel)
// and every enabled SIEM endpoint (agent_runtime_alert_delivery.go). A new
// alert matched by an active suppression (agent_runtime_alert_suppression.go)
// is stored with suppressed_by set and queues no delivery. Since L2 a scoped
// suppression may cover any detection (harmful ones with a narrow scope and
// a second person), a hit only extends an alert of the same suppression and
// declaration (so a hit outside a suppression's scope is never swallowed by
// a suppressed alert), and the daily cap applies to every rule.
//
// Lifecycle (SecOps F8, migration 165): open -> acknowledged -> resolved,
// resolved -> reopened -> acknowledged | resolved. Each transition records
// its actor on the alert (acknowledged_by, resolved_by, reopened_by) and a
// row of agent_alert_transition, and writes "agent_alert.acknowledged",
// "agent_alert.resolved" or "agent_alert.reopened". A resolution carries an
// outcome code (true_positive | benign | false_positive | duplicate, or
// not_recorded when the request named none: migration 280); a reopen carries
// a reason.
//
// The detections read the workspace's ACTIVE detection rule version
// (agent_runtime_alert_rules.go, migration 164).
//
// Everything a workspace's alerts touch runs in one transaction under
// row-level security for that workspace (tenancy.InWorkspace).
//
// DECISIONS (P2b):
//   - Events older than agentAlertMaxEventAge (7 days) teach the baseline but
//     raise no alert: a first scan reading 90 days of history must not open
//     an alert for every secret read of the last quarter. 7 days keeps a
//     weekly connector's window alertable. Since migration 390 the exception
//     is history the operator chose to import (before the connector's
//     monitoring_since, agentDetectEnv.historical): it raises historical
//     alerts at any age -- one per identity and rule, context only (no case,
//     no Slack or SIEM), so a quarter of history is a bounded list.
//   - Backfill (lab 2026-11-05): a finding on an event older than
//     agentAlertBackfillAge (24 h) is history arriving in one batch (a scan's
//     window, a replay), not a live incident. All such findings of one batch
//     for the same (identity, detection) go into ONE alert: the first is
//     deduplicated as usual (it extends an alert within the window or opens
//     one), every later one extends that same alert whatever the gap. Recent
//     events keep the per-window dedupe.
//   - One finding per detection per event: when D6 matches twice on one
//     event (a new model during a spike) the details are joined.
//   - An acknowledged alert is still extended (the same incident); a
//     resolved one never is: the next finding opens a new alert.
//   - Severity of an extended alert rises to the highest finding seen.
//   - AS-390 (migration 555): a recognised workload execution session (a
//     scheduled Lambda's or ECS task's run, a new credential every time)
//     extends the open alert of the same workload, detection, call and target
//     inside the window instead of opening one per credential
//     (agent_alert_workload_grouping.go).

// Sink and alert states.
const (
	AgentAlertSinkName = "agent_alerts"

	AgentAlertOpen         = "open"
	AgentAlertAcknowledged = "acknowledged"
	AgentAlertResolved     = "resolved"
	AgentAlertReopened     = "reopened"
)

// AgentAlertActiveStates are the states of an alert that needs attention
// (not acknowledged, not resolved).
var AgentAlertActiveStates = []string{AgentAlertOpen, AgentAlertReopened}

// Resolution outcome codes (agent_alert.outcome).
const (
	AgentAlertOutcomeTruePositive  = "true_positive"
	AgentAlertOutcomeBenign        = "benign"
	AgentAlertOutcomeFalsePositive = "false_positive"
	AgentAlertOutcomeDuplicate     = "duplicate"

	// AgentAlertOutcomeNotRecorded is recorded when a resolve names no
	// outcome (today's console sends {reason} only; SPEC-authsec-iga-backend.md
	// §5.0, DECISION A1-1, migration 280). It means "not said", is never
	// inferred, is not a code a client may send, and every outcome metric
	// excludes it. The fallback goes in a later contract release.
	AgentAlertOutcomeNotRecorded = "not_recorded"
)

// AgentAlertOutcomes lists the outcome codes.
var AgentAlertOutcomes = []string{AgentAlertOutcomeTruePositive, AgentAlertOutcomeBenign, AgentAlertOutcomeFalsePositive,
	AgentAlertOutcomeDuplicate}

// ValidAgentAlertOutcome reports whether o is an outcome code.
func ValidAgentAlertOutcome(o string) bool {
	for _, x := range AgentAlertOutcomes {
		if x == o {
			return true
		}
	}
	return false
}

// iga_gov_event names (iga_gov_event_vocabulary.go) and the notice subject.
const (
	GovEventAgentAlertOpened       = "agent_alert.opened"
	GovEventAgentAlertAcknowledged = "agent_alert.acknowledged"
	GovEventAgentAlertResolved     = "agent_alert.resolved"
	GovEventAgentAlertReopened     = "agent_alert.reopened"
	// SIEM delivery outcomes that end a delivery (not each retry).
	GovEventAgentAlertSIEMDelivered = "agent_alert.siem_delivered"
	GovEventAgentAlertSIEMFailed    = "agent_alert.siem_failed"

	GovNoticeAgentAlert = "agent_alert"
)

// Defaults and limits.
const (
	DefaultAgentAlertDedupeMinutes = 60
	DefaultAgentAlertRetentionDays = 90

	agentAlertMaxEventAge = 7 * 24 * time.Hour
	// agentAlertBackfillAge: older findings are grouped per batch (DECISIONS).
	agentAlertBackfillAge = 24 * time.Hour
	// Evidence keeps the first agentAlertEvidenceHead references and the
	// latest agentAlertEvidenceTail (N1-3: 50 in all, so a finding's cited
	// events, at most detect.MaxCites, fit on a new alert).
	agentAlertEvidenceHead = 25
	agentAlertEvidenceTail = 25
)

// AgentAlertLabels are the AI labels: a subject with one is "AI" for the
// AI-only detections (D1, D6, D8) and on the alert (subject_ai). Since C4 they
// no longer decide who is evaluated. A possible AI workload rests on
// configuration hints only and is not AI here.
var AgentAlertLabels = map[string]bool{
	agentruntime.LabelAIWorkload: true, agentruntime.LabelSuggestedAgent: true, agentruntime.LabelAgent: true,
}

/* ------------------------------------------------------------------------- */
/*                                   Rows                                     */
/* ------------------------------------------------------------------------- */

// AgentAlert is one agent_alert row.
type AgentAlert struct {
	ID           uuid.UUID       `json:"id" gorm:"column:id"`
	WorkspaceID  uuid.UUID       `json:"workspace_id" gorm:"column:workspace_id"`
	ConnectorID  uuid.UUID       `json:"connector_id" gorm:"column:connector_id"`
	IdentityID   uuid.UUID       `json:"identity_id" gorm:"column:identity_id"`
	WorkloadIDs  json.RawMessage `json:"workload_ids" gorm:"column:workload_ids"`
	SubjectLabel string          `json:"subject_label" gorm:"column:subject_label"`
	SubjectName  string          `json:"subject_name" gorm:"column:subject_name"`
	Detection    string          `json:"detection" gorm:"column:detection"`
	Severity     string          `json:"severity" gorm:"column:severity"`
	Title        string          `json:"title" gorm:"column:title"`
	// DisplayTitle and TitleSource: agent_display_title.go. Set by the reads the
	// console uses, never by a delivery.
	DisplayTitle string `json:"display_title,omitempty" gorm:"-"`
	TitleSource  string `json:"title_source,omitempty" gorm:"-"`
	// ActorKind is who that was, where principal_type cannot say
	// (agentruntime.ActorKindOf). Set by the same reads.
	ActorKind string `json:"actor_kind,omitempty" gorm:"-"`

	DedupeKey      string          `json:"dedupe_key" gorm:"column:dedupe_key"`
	FirstSeen      time.Time       `json:"first_seen" gorm:"column:first_seen"`
	LastSeen       time.Time       `json:"last_seen" gorm:"column:last_seen"`
	EventCount     int             `json:"event_count" gorm:"column:event_count"`
	Evidence       json.RawMessage `json:"evidence" gorm:"column:evidence"`
	State          string          `json:"state" gorm:"column:state"`
	StateChangedBy *uuid.UUID      `json:"state_changed_by" gorm:"column:state_changed_by"`
	StateChangedAt *time.Time      `json:"state_changed_at" gorm:"column:state_changed_at"`
	Reason         string          `json:"reason" gorm:"column:reason"`
	CreatedAt      time.Time       `json:"created_at" gorm:"column:created_at"`
	// Per-transition actors (migration 165): the latest of each.
	AcknowledgedBy *uuid.UUID `json:"acknowledged_by" gorm:"column:acknowledged_by"`
	AcknowledgedAt *time.Time `json:"acknowledged_at" gorm:"column:acknowledged_at"`
	ResolvedBy     *uuid.UUID `json:"resolved_by" gorm:"column:resolved_by"`
	ResolvedAt     *time.Time `json:"resolved_at" gorm:"column:resolved_at"`
	Outcome        *string    `json:"outcome" gorm:"column:outcome"`
	ReopenedBy     *uuid.UUID `json:"reopened_by" gorm:"column:reopened_by"`
	ReopenedAt     *time.Time `json:"reopened_at" gorm:"column:reopened_at"`
	ReopenCount    int        `json:"reopen_count" gorm:"column:reopen_count"`
	// SuppressedBy is the suppression that kept the alert from Slack and
	// SIEM (migration 166).
	SuppressedBy *uuid.UUID `json:"suppressed_by" gorm:"column:suppressed_by"`
	// L2 (migration 336): findings past the daily cap counted on this alert
	// ("N more"), the automation the first cited record names (context), and
	// the automation declaration that lowered it.
	OverCapCount int        `json:"over_cap_count" gorm:"column:over_cap_count"`
	Automation   string     `json:"automation" gorm:"column:automation"`
	AutomationID *uuid.UUID `json:"automation_id" gorm:"column:automation_id"`
	// The §6.5.4 payload (migration 271): whether the subject is AI-labelled,
	// who made the cited calls (principal, the first call's access key and
	// every key cited, the session, source IPs, user agent), whether the cited
	// evidence succeeded or was attempted ("reported" for GuardDuty), and the
	// rule's coverage state when the alert opened. access_key_ids is what
	// grouping by attacker key reads.
	SubjectAI      bool           `json:"subject_ai" gorm:"column:subject_ai"`
	PrincipalType  string         `json:"principal_type" gorm:"column:principal_type"`
	PrincipalARN   string         `json:"principal_arn" gorm:"column:principal_arn"`
	AccessKeyID    string         `json:"access_key_id" gorm:"column:access_key_id"`
	AccessKeyIDs   pq.StringArray `json:"access_key_ids" gorm:"column:access_key_ids;type:text[]"`
	SessionKey     string         `json:"session_key" gorm:"column:session_key"`
	SourceIP       string         `json:"source_ip" gorm:"column:source_ip"`
	SourceIPs      pq.StringArray `json:"source_ips" gorm:"column:source_ips;type:text[]"`
	UserAgent      string         `json:"user_agent" gorm:"column:user_agent"`
	EvidenceResult string         `json:"evidence_result" gorm:"column:evidence_result"`
	CoverageState  string         `json:"coverage_state" gorm:"column:coverage_state"`
	CoverageReason string         `json:"coverage_reason" gorm:"column:coverage_reason"`
	// Migration 390. Historical: the activity happened before AuthSec started
	// watching the account (a first read's 90 days, a reconnect): context,
	// never in a case, never delivered. RecurrenceCount: later runs of the
	// same recurring pattern counted here instead of new alerts.
	Historical      bool `json:"historical" gorm:"column:historical"`
	RecurrenceCount int  `json:"recurrence_count" gorm:"column:recurrence_count"`
	// Migration 555 (AS-390). GroupedBy: why runs share this alert --
	// "workload_pattern" (a recognised workload's repeated runs of the same
	// detection on the same target) or "" (one credential's alert).
	// GroupedWorkloadID: that workload (cloud_workload id); GroupedRuns: how
	// many runs (credentials) the alert gathers.
	GroupedBy         string     `json:"grouped_by" gorm:"column:grouped_by"`
	GroupedWorkloadID *uuid.UUID `json:"grouped_workload_id" gorm:"column:grouped_workload_id"`
	GroupedRuns       int        `json:"grouped_runs" gorm:"column:grouped_runs"`
}

// AgentAlertTransition is one agent_alert_transition row.
type AgentAlertTransition struct {
	ID        uuid.UUID `json:"id" gorm:"column:id"`
	FromState string    `json:"from_state" gorm:"column:from_state"`
	ToState   string    `json:"to_state" gorm:"column:to_state"`
	// ActorID is the person; null for a resolution by the system (a case
	// that closed itself, migration 385).
	ActorID *uuid.UUID `json:"actor_id" gorm:"column:actor_id"`
	Outcome *string    `json:"outcome" gorm:"column:outcome"`
	Reason  string     `json:"reason" gorm:"column:reason"`
	At      time.Time  `json:"at" gorm:"column:at"`
}

// AgentAlertEventRef is one sanitised event reference in an alert's
// evidence: never a request or response body, never a secret value or name.
type AgentAlertEventRef struct {
	EventID string    `json:"event_id"`
	Time    time.Time `json:"time"`
	Source  string    `json:"source"`
	Name    string    `json:"name"`
	IP      string    `json:"ip,omitempty"`
	Region  string    `json:"region,omitempty"`
	Error   string    `json:"error,omitempty"`
	// Detail is the detection's finding detail (detect.Finding.Detail).
	Detail string `json:"detail,omitempty"`
	// C4: the call's access key and outcome (succeeded / attempted).
	AccessKeyID string `json:"access_key_id,omitempty"`
	Result      string `json:"result,omitempty"`
}

// AgentAlertDelivery is one agent_alert_delivery row.
type AgentAlertDelivery struct {
	ID            uuid.UUID  `json:"id" gorm:"column:id"`
	AlertID       uuid.UUID  `json:"alert_id" gorm:"column:alert_id"`
	Channel       string     `json:"channel" gorm:"column:channel"`
	EndpointID    *uuid.UUID `json:"endpoint_id" gorm:"column:endpoint_id"`
	Attempt       int        `json:"attempt" gorm:"column:attempt"`
	Status        string     `json:"status" gorm:"column:status"`
	NextAttemptAt time.Time  `json:"next_attempt_at" gorm:"column:next_attempt_at"`
	LastError     string     `json:"last_error" gorm:"column:last_error"`
	SentAt        *time.Time `json:"sent_at" gorm:"column:sent_at"`
	CreatedAt     time.Time  `json:"created_at" gorm:"column:created_at"`
}

// AgentAlertView is GET /alerts/:id: the alert and its deliveries.
type AgentAlertView struct {
	AgentAlert
	DetectionName string                 `json:"detection_name"`
	Deliveries    []AgentAlertDelivery   `json:"deliveries,omitempty"`
	Transitions   []AgentAlertTransition `json:"transitions"`
	// Attribution: the subject, correlation, window, the window's coverage
	// and the subject's call counts (detail only; agent_alert_attribution.go,
	// SPEC-authsec-iga-backend §5.4 item 6). Additive.
	Attribution *AgentAlertAttribution `json:"attribution,omitempty"`
}

/* ------------------------------------------------------------------------- */
/*                                 Settings                                   */
/* ------------------------------------------------------------------------- */

// AgentAlertDetectionSetting is one detection's switch and thresholds (N and
// Minutes for D5 and the C4 rules that take them, K for D6;
// detect.ParamSpecs), and its severity when the workspace sets one ("" = the
// severity the detection raises).
type AgentAlertDetectionSetting struct {
	Enabled  bool    `json:"enabled"`
	N        int     `json:"n,omitempty"`
	Minutes  int     `json:"minutes,omitempty"`
	K        float64 `json:"k,omitempty"`
	Severity string  `json:"severity,omitempty"`
}

// effectiveSeverity is the highest severity the detection raises under d.
func (d AgentAlertDetectionSetting) effectiveSeverity(id detect.ID) string {
	if d.Severity != "" {
		return d.Severity
	}
	return detect.DefaultSeverity(id)
}

// AgentAlertSettings is a workspace's alert configuration (absent row = the
// defaults).
type AgentAlertSettings struct {
	Detections          map[string]AgentAlertDetectionSetting `json:"detections"`
	SlackEnabled        bool                                  `json:"slack_enabled"`
	DedupeWindowMinutes int                                   `json:"dedupe_window_minutes"`
	RetentionDays       int                                   `json:"retention_days"`
	Saved               bool                                  `json:"saved"`
	UpdatedAt           *time.Time                            `json:"updated_at,omitempty"`
	// Version is the active detection rule version (0: none saved, the
	// defaults); PendingVersionID is the proposal waiting for approval.
	Version          int        `json:"version"`
	VersionID        *uuid.UUID `json:"version_id,omitempty"`
	PendingVersionID *uuid.UUID `json:"pending_version_id,omitempty"`
}

// applySeverity sets each finding's severity to the workspace's severity for
// its detection, when one is set.
func (s AgentAlertSettings) applySeverity(fs []detect.Finding) []detect.Finding {
	for i := range fs {
		if d, ok := s.Detections[string(fs[i].Detection)]; ok && d.Severity != "" {
			fs[i].Severity = d.Severity
		}
	}
	return fs
}

// DefaultAgentAlertSettings is every detection on with spec §10's
// thresholds, Slack on, a 1 h dedupe window and 90-day retention.
func DefaultAgentAlertSettings() AgentAlertSettings {
	s := AgentAlertSettings{Detections: map[string]AgentAlertDetectionSetting{}, SlackEnabled: true,
		DedupeWindowMinutes: DefaultAgentAlertDedupeMinutes, RetentionDays: DefaultAgentAlertRetentionDays}
	for _, id := range detect.All {
		d := AgentAlertDetectionSetting{Enabled: true}
		if spec, ok := detect.ParamSpecs[id]; ok {
			d.N, d.Minutes, d.K = spec.DefN, spec.DefMinutes, spec.DefK
		}
		s.Detections[string(id)] = d
	}
	return s
}

// DetectConfig is the settings as detect.Config.
func (s AgentAlertSettings) DetectConfig() detect.Config {
	cfg := detect.DefaultConfig()
	for _, id := range detect.All {
		d, ok := s.Detections[string(id)]
		if !ok {
			continue
		}
		if !d.Enabled {
			cfg.Disabled[id] = true
		}
		switch id {
		case detect.D5:
			if d.N > 0 {
				cfg.DenialBurst = d.N
			}
			if d.Minutes > 0 {
				cfg.DenialWindow = time.Duration(d.Minutes) * time.Minute
			}
		case detect.D6:
			if d.K > 0 {
				cfg.SpikeFactor = d.K
			}
		default:
			if _, ok := detect.ParamSpecs[id]; ok {
				if cfg.Thresholds == nil {
					cfg.Thresholds = map[detect.ID]detect.Threshold{}
				}
				cfg.Thresholds[id] = detect.Threshold{N: d.N, Minutes: d.Minutes}
			}
		}
	}
	return cfg
}

// AgentAlertDetectionUpdate changes one detection (nil = unchanged;
// Severity "" = the detection's own severity).
type AgentAlertDetectionUpdate struct {
	Enabled  *bool    `json:"enabled"`
	N        *int     `json:"n"`
	Minutes  *int     `json:"minutes"`
	K        *float64 `json:"k"`
	Severity *string  `json:"severity"`
}

// AgentAlertSettingsUpdate is PUT /alert-settings: omitted fields keep
// their value.
type AgentAlertSettingsUpdate struct {
	Detections          map[string]*AgentAlertDetectionUpdate `json:"detections"`
	SlackEnabled        *bool                                 `json:"slack_enabled"`
	DedupeWindowMinutes *int                                  `json:"dedupe_window_minutes"`
	RetentionDays       *int                                  `json:"retention_days"`
	// Reason is recorded on the rule version (optional, at most 1000
	// characters).
	Reason string `json:"reason"`
}

// settingsFromStored is the defaults overlaid with a stored version's values.
func settingsFromStored(ws uuid.UUID, detections json.RawMessage, slack bool, dedupe, retention int) AgentAlertSettings {
	out := DefaultAgentAlertSettings()
	stored := map[string]AgentAlertDetectionSetting{}
	if len(detections) > 0 {
		if err := json.Unmarshal(detections, &stored); err != nil {
			log.Printf("[agent-alerts] workspace %s: unreadable detection settings, using defaults: %v", ws, err)
		}
	}
	for k, v := range stored {
		if detect.Valid(detect.ID(k)) {
			def := out.Detections[k]
			if v.N == 0 {
				v.N = def.N
			}
			if v.Minutes == 0 {
				v.Minutes = def.Minutes
			}
			if v.K == 0 {
				v.K = def.K
			}
			if v.Severity != "" && !detect.ValidSeverity(v.Severity) {
				v.Severity = ""
			}
			out.Detections[k] = v
		}
	}
	out.SlackEnabled = slack
	if dedupe > 0 {
		out.DedupeWindowMinutes = dedupe
	}
	if retention > 0 {
		out.RetentionDays = retention
	}
	return out
}

// readAgentAlertSettings reads ws's ACTIVE detection rule version on tx
// (under RLS for ws); without one, the defaults.
func readAgentAlertSettings(tx *gorm.DB, ws uuid.UUID) (AgentAlertSettings, error) {
	v, err := activeAgentRuleVersion(tx, ws, false)
	if err != nil || v == nil {
		return DefaultAgentAlertSettings(), err
	}
	return v.settings(ws), nil
}

// apply merges u onto s, validating every value; s itself is not changed.
func (u AgentAlertSettingsUpdate) apply(s AgentAlertSettings) (AgentAlertSettings, error) {
	det := make(map[string]AgentAlertDetectionSetting, len(s.Detections))
	for k, v := range s.Detections {
		det[k] = v
	}
	s.Detections = det
	if len(u.Reason) > 1000 {
		return s, GovBadParam("reason", "reason must be at most 1000 characters.")
	}
	for k, d := range u.Detections {
		if !detect.Valid(detect.ID(k)) {
			return s, GovBadParam("detections", fmt.Sprintf("Unknown detection %q (%s).", k, agentAlertDetectionList()))
		}
		if d == nil {
			continue
		}
		cur := s.Detections[k]
		if d.Enabled != nil {
			cur.Enabled = *d.Enabled
		}
		spec := detect.ParamSpecs[detect.ID(k)]
		if d.N != nil && !spec.N {
			return s, GovBadParam("detections."+k, k+" takes no n.")
		}
		if d.Minutes != nil && !spec.Minutes {
			return s, GovBadParam("detections."+k, k+" takes no minutes.")
		}
		if d.K != nil && !spec.K {
			return s, GovBadParam("detections."+k, k+" takes no k.")
		}
		if d.N != nil {
			if *d.N < 1 || *d.N > spec.MaxN {
				return s, GovBadParam("detections."+k+".n", fmt.Sprintf("n must be between 1 and %d.", spec.MaxN))
			}
			cur.N = *d.N
		}
		if d.Minutes != nil {
			if *d.Minutes < 1 || *d.Minutes > spec.MaxMinutes {
				return s, GovBadParam("detections."+k+".minutes", fmt.Sprintf("minutes must be between 1 and %d.", spec.MaxMinutes))
			}
			cur.Minutes = *d.Minutes
		}
		if d.K != nil {
			if *d.K < 1 || *d.K > 100 {
				return s, GovBadParam("detections.D6.k", "k must be between 1 and 100.")
			}
			cur.K = *d.K
		}
		if d.Severity != nil {
			if *d.Severity != "" && !detect.ValidSeverity(*d.Severity) {
				return s, GovBadParam("detections."+k+".severity", `severity must be high, medium, low or "" (the detection's own).`)
			}
			cur.Severity = *d.Severity
		}
		s.Detections[k] = cur
	}
	if u.SlackEnabled != nil {
		s.SlackEnabled = *u.SlackEnabled
	}
	if u.DedupeWindowMinutes != nil {
		if *u.DedupeWindowMinutes < 5 || *u.DedupeWindowMinutes > 1440 {
			return s, GovBadParam("dedupe_window_minutes", "dedupe_window_minutes must be between 5 and 1440.")
		}
		s.DedupeWindowMinutes = *u.DedupeWindowMinutes
	}
	if u.RetentionDays != nil {
		if *u.RetentionDays < 7 || *u.RetentionDays > 3650 {
			return s, GovBadParam("retention_days", "retention_days must be between 7 and 3650.")
		}
		s.RetentionDays = *u.RetentionDays
	}
	return s, nil
}

/* ------------------------------------------------------------------------- */
/*                                  The sink                                  */
/* ------------------------------------------------------------------------- */

// AgentAlertSink is the "agent_alerts" agentruntime.EventSink.
type AgentAlertSink struct {
	db  *gorm.DB
	now func() time.Time
}

// NewAgentAlertSink builds the sink over db.
func NewAgentAlertSink(db *gorm.DB) *AgentAlertSink { return &AgentAlertSink{db: db, now: time.Now} }

// WithClock replaces the wall clock (tests).
func (s *AgentAlertSink) WithClock(now func() time.Time) *AgentAlertSink {
	s.now = now
	return s
}

// Name implements agentruntime.EventSink.
func (s *AgentAlertSink) Name() string { return AgentAlertSinkName }

// Process implements agentruntime.EventSink.
func (s *AgentAlertSink) Process(ctx context.Context, workspaceID, connectorID uuid.UUID, events []agentruntime.Event) error {
	r := agentruntime.Resolver()
	if r == nil || workspaceID == uuid.Nil || len(events) == 0 {
		return nil
	}
	// Without migration 150 the sink is absent, not failing: events are not
	// alerted on, and the ingest must not treat that as a dispatch failure.
	// TENANT-EXEMPT: the 150 schema check below reads the Postgres catalog only.
	if s.db == nil {
		// no database to gate (tests); nothing below reads one before resolving
	} else if ok, reason := AgentAlertsStatus(s.db); !ok { // TENANT-EXEMPT: catalog-only schema check
		agentAlertsGate.logWait("alert sink", reason)
		return nil
	}
	// Group by principal: the attribution when the record has one, else the
	// unresolved principal's key (root, anonymous, a bare access key).
	type group struct {
		a      agentruntime.Attribution
		key    string
		name   string
		events []agentruntime.Event
	}
	groups := map[string]*group{}
	var order []string
	// Events with no principal at all (an AWS service's own events, and
	// Cognito's unauthenticated SignUp / GetId / GetCredentialsForIdentity
	// calls) raise nothing, but feed the chain (L2-6).
	var orphans []agentruntime.Event
	for _, e := range events {
		if e.EventID == "" {
			continue
		}
		a := alertSubjectAttribution(e)
		gk := a.How + "|" + a.ARN + "|" + a.UniqueID
		var key, name string
		if a.How == "" {
			var ok bool
			if key, name, ok = unresolvedPrincipalKey(e); !ok {
				orphans = append(orphans, e)
				continue
			}
			gk = "unresolved|" + key
		}
		g, ok := groups[gk]
		if !ok {
			g = &group{a: a, key: key, name: name}
			groups[gk] = g
			order = append(order, gk)
		}
		g.events = append(g.events, e)
	}
	if len(order) == 0 && len(orphans) == 0 {
		return nil
	}
	var targets []agentAlertTarget
	byIdentity := map[uuid.UUID]int{} // index in targets
	// The events of a principal that could not be judged: the others are done.
	var bad agentruntime.UnfinishedError
	for _, gk := range order {
		g := groups[gk]
		var subj agentruntime.Subject
		if g.a.How != "" {
			var err error
			subj, err = r.Resolve(ctx, workspaceID, connectorID, g.a)
			if err != nil {
				bad.Add(fmt.Errorf("agent alerts: resolve %s: %w", g.a.ARN, err), g.events)
				continue
			}
			if subj.IdentityID == uuid.Nil {
				key, name, ok := unresolvedPrincipalKey(g.events[0])
				if !ok {
					// Nobody to alert about, but received all the same:
					// tracked with the events that have no principal.
					orphans = append(orphans, g.events...)
					continue
				}
				subj = unresolvedSubject(workspaceID, connectorID, key, name)
			}
		} else {
			subj = unresolvedSubject(workspaceID, connectorID, g.key, g.name)
		}
		if subj.ConnectorID == uuid.Nil {
			subj.ConnectorID = connectorID
		}
		// Attributions that resolve to one identity (the same role named with
		// and without its RoleId) are one identity's batch.
		if i, ok := byIdentity[subj.IdentityID]; ok {
			targets[i].events = append(targets[i].events, g.events...)
			continue
		}
		byIdentity[subj.IdentityID] = len(targets)
		targets = append(targets, agentAlertTarget{subj: subj, events: g.events})
	}
	// TENANT-EXEMPT: no statement: without a database (unit tests) there is nothing to write.
	if (len(targets) == 0 && len(orphans) == 0) || s.db == nil {
		return bad.OrNil()
	}
	var settings AgentAlertSettings
	if err := tenancy.InWorkspaceRead(ctx, s.db, workspaceID, func(tx *gorm.DB) error {
		var err error
		settings, err = readAgentAlertSettings(tx, workspaceID)
		return err
	}); err != nil {
		return fmt.Errorf("agent alerts: settings: %w", err)
	}
	now := s.now().UTC()
	// TENANT-EXEMPT: not a statement here: loadAgentDetectEnv reads in its own workspace transaction (the indicator feed is platform data).
	env, err := loadAgentDetectEnv(ctx, s.db, workspaceID, connectorID, now)
	if err != nil {
		return fmt.Errorf("agent alerts: detection context: %w", err)
	}
	// Roles this batch shows AuthSec's own principal assuming are AuthSec's
	// (a reconnect's earlier role included), before anyone is judged own.
	env.learnOwnAssumes(events)
	env.markStacksDeleted(ctx, s.db, workspaceID, connectorID, events) // TENANT-EXEMPT: not a statement here: markStacksDeleted writes in its own workspace transaction (tracking shadow S12, AS-312; a provenance fact, no live decision reads it)
	// AS-260: an event that would alert on something named like AuthSec's
	// event-stream setup, with no provenance recorded for it yet, refreshes
	// the connector's provenance once (throttled, ten seconds) before it is
	// judged. The name only triggers the read; provenance alone exempts.
	// TENANT-EXEMPT: not a statement here: the refresh reads and writes in its own workspace transactions.
	if connectorID != uuid.Nil && env.provenanceMiss(events) && refreshAWSManagedOnMiss(ctx, s.db, workspaceID, connectorID) {
		if err := tenancy.InWorkspaceRead(ctx, s.db, workspaceID, func(tx *gorm.DB) error {
			var err error
			env.managed, err = loadAWSManagedResources(tx, workspaceID, connectorID)
			return err
		}); err != nil {
			return fmt.Errorf("agent alerts: provenance: %w", err)
		}
	}
	for i := range targets {
		targets[i].own = len(targets[i].events) > 0 && env.isOwn(targets[i].events[0])
	}
	// TENANT-EXEMPT: not a statement here: loadInstanceProfileRoles reads in its own workspace transaction.
	if env.profileRoles, err = loadInstanceProfileRoles(ctx, s.db, workspaceID, targets); err != nil {
		return fmt.Errorf("agent alerts: instance profiles: %w", err)
	}
	chainTargets := targets
	if len(orphans) > 0 {
		chainTargets = append(append([]agentAlertTarget(nil), targets...), agentAlertTarget{events: orphans})
	}
	// TENANT-EXEMPT: not a statement here: recordAgentChain writes in its own workspace transaction.
	if env.chain, err = recordAgentChain(ctx, s.db, workspaceID, chainTargets, now); err != nil {
		return fmt.Errorf("agent alerts: chain: %w", err)
	}
	for _, t := range targets {
		if err := s.processIdentity(ctx, workspaceID, t.subj, settings, t.events, env, t.own); err != nil {
			bad.Add(fmt.Errorf("agent alerts: identity %s: %w", t.subj.IdentityID, err), t.events)
		}
	}
	s.trackingOrphans(ctx, workspaceID, connectorID, orphans, env, settings.DetectConfig()) // shadow; never fails the batch
	return bad.OrNil()
}

// agentAlertTarget is one principal's events in a batch.
type agentAlertTarget struct {
	subj   agentruntime.Subject
	events []agentruntime.Event
	own    bool // one of AuthSec's own roles
}

// agentAlertHit is one finding of one event, with the suppression in force
// it falls under and the automation declaration that lowered it (nil: none).
type agentAlertHit struct {
	f    detect.Finding
	e    agentruntime.Event
	sup  *uuid.UUID
	auto *uuid.UUID
	// historical: the event happened before AuthSec started watching the
	// account (agentDetectEnv.historical).
	historical bool
	// wl and groupKey: the event is a run of the identity's one workload and
	// the finding names one call on one target (AS-390,
	// agent_alert_workload_grouping.go); "" groupKey: one credential's alert.
	wl       *agentAlertWorkload
	groupKey string
	// sharedRun: the event is a run of one of the workloads sharing the
	// identity (AS-445, agent_alert_moved.go).
	sharedRun bool
}

func (s *AgentAlertSink) processIdentity(ctx context.Context, ws uuid.UUID, subj agentruntime.Subject, st AgentAlertSettings,
	events []agentruntime.Event, env *agentDetectEnv, own bool) error {
	sort.SliceStable(events, func(i, j int) bool { return events[i].EventTime.Before(events[j].EventTime) })
	now := s.now().UTC()
	window := time.Duration(st.DedupeWindowMinutes) * time.Minute
	cfg := st.DetectConfig()
	// Shadow tracking decisions (agent_tracking_decisions.go): captured in
	// memory here, written after this transaction commits, never read back.
	// What a late decision needs is captured in the transaction (migration
	// 556); the stream state it reads is loaded once, before it.
	// TENANT-EXEMPT: not a statement here: loadTrackingStreamState reads in its own workspace transaction.
	loadTrackingStreamState(ctx, s.db, ws, env)
	trk := newTrackingBatch(subj)
	trk.recoverable = trackingRecoverable(s.db) // TENANT-EXEMPT: catalog-only schema checks
	// TENANT-EXEMPT: the 558 schema check reads the Postgres catalog only.
	federatedOpeners, reason := federatedOpenersGate.status(s.db)
	if !federatedOpeners {
		federatedOpenersGate.logWait("alerts on administrator roles opened through an identity provider are", reason)
	}
	err := tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		// One writer per identity at a time: the stream and the poller can
		// deliver its events concurrently, and both the baseline and the
		// dedupe decision read before they write.
		if err := tx.Exec(`SELECT pg_advisory_xact_lock(hashtext(?))`, "agent_alert:"+ws.String()+":"+subj.IdentityID.String()).Error; err != nil {
			return err
		}
		fresh, err := agentAlertFreshEvents(tx, ws, subj.IdentityID, events, now)
		if err != nil || len(fresh) == 0 {
			return err
		}
		b, err := loadAgentAlertBaseline(tx, ws, subj.IdentityID, fresh[0].EventTime, now)
		if err != nil {
			return err
		}
		if err := loadAgentDetectWindows(tx, ws, subj.IdentityID, b, now); err != nil {
			return err
		}
		x := env.evalContext(subj, own, own && len(events) > 0 && env.isActuator(events[0]))
		x.AzureSignInsRead = azureSignInsRead(tx, ws, subj.ConnectorID, now)
		x.GCPKeyUseRead = gcpKeyUseRead(tx, ws, now)
		// AS-447: which roles its events open for the first time are administrators.
		if b.Learning(cfg, now) {
			if x.AdminRole, err = openedAdminRoles(tx, ws, env, b, fresh); err != nil {
				return err
			}
		}
		// AS-458: which of its sign-ins opened an administrator role for the first time.
		if federatedOpeners {
			if x.FederatedAdmin, err = federatedAdminOpenings(tx, ws, env, fresh); err != nil {
				return err
			}
		}
		// AS-390, AS-445: the workloads this identity's sessions may be runs of.
		wls, err := loadAgentAlertWorkloads(tx, ws, subj)
		if err != nil {
			return err
		}
		var hits []agentAlertHit
		// Hits kept from delivery: per suppression, and quiet per automation
		// declaration (counted, never dropped silently).
		type tally struct {
			n    int
			last time.Time
		}
		supHits, quietHits := map[uuid.UUID]*tally{}, map[uuid.UUID]*tally{}
		bump := func(m map[uuid.UUID]*tally, id uuid.UUID, at time.Time) {
			t, ok := m[id]
			if !ok {
				t = &tally{}
				m[id] = t
			}
			t.n++
			if at.After(t.last) {
				t.last = at
			}
		}
		for _, e := range fresh {
			pre := trackingPreOf(cfg, b, e, now)                   // before evaluation teaches the baseline
			fv := trackingObserveAWSEvent(e, b, x, subj, cfg, now) // aws_event/1 features 0-49, before evaluation (shadow)
			fs := st.applySeverity(mergeAgentAlertFindings(detect.EvaluateCtx(cfg, b, e, now, x)))
			trk.add(e, pre, fs, now.Sub(e.EventTime) > agentAlertMaxEventAge && !env.historical(e), env.historical(e))
			trk.trackingCompleteAWSEvent(fv, e, fs, env, subj.IdentityID) // 50-64, after evaluation (shadow, in memory)
			if len(fs) == 0 || (now.Sub(e.EventTime) > agentAlertMaxEventAge && !env.historical(e)) {
				continue
			}
			for _, f := range fs {
				h := agentAlertHit{f: f, e: e}
				if f.DeclaredBy != "" {
					if id, err := uuid.Parse(f.DeclaredBy); err == nil {
						h.auto = &id
					}
				}
				if f.Quiet {
					if h.auto != nil {
						bump(quietHits, *h.auto, e.EventTime.UTC())
					}
					continue
				}
				if env != nil {
					h.sup = env.suppressions.match(subj.IdentityID, f.Detection, e)
				}
				if h.sup != nil {
					bump(supHits, *h.sup, e.EventTime.UTC())
				}
				trk.suppressed(e.EventID, f.Detection, h.sup)
				hits = append(hits, h)
			}
		}
		for id, t := range supHits {
			if err := countAgentSuppressionHits(tx, ws, id, t.n, t.last); err != nil {
				return err
			}
		}
		for id, t := range quietHits {
			if err := countAgentAutomationHits(tx, ws, id, t.n, t.last); err != nil {
				return err
			}
		}
		if err := saveAgentAlertBaseline(tx, ws, subj.IdentityID, b, now); err != nil {
			return err
		}
		if err := saveAgentDetectWindows(tx, ws, subj.IdentityID, b, now); err != nil {
			return err
		}
		if len(hits) > 0 && env != nil && env.coverage == nil {
			cov, err := ruleCoverageTx(tx, ws, now)
			if err != nil {
				return err
			}
			env.coverage = cov
		}
		// Backfill: one alert per detection for this batch's old findings.
		// C5-1: one per detection and session.
		backfill := map[string]uuid.UUID{}
		for _, h := range hits {
			// Activity before AuthSec started watching the account (the
			// 90 days a first read takes): history, not a fresh incident.
			h.historical = env.historical(h.e)
			placeAgentAlertRun(&h, subj, wls)
			old := now.Sub(h.e.EventTime) > agentAlertBackfillAge || h.historical
			bk := string(h.f.Detection) + "|" + detect.SessionKey(h.e)
			if h.groupKey != "" {
				// A workload pattern's runs: one alert per pattern (AS-390).
				bk = string(h.f.Detection) + "|" + h.groupKey
			}
			if h.historical {
				// One historical alert per detection for the batch.
				bk = string(h.f.Detection) + "|historical"
			}
			var into *uuid.UUID
			if id, ok := backfill[bk]; old && ok {
				into = &id
			}
			id, err := upsertAgentAlert(tx, ws, subj, st, h, window, now, into, env.coverageOf(h.f.Detection))
			if err != nil {
				return err
			}
			trk.alerted(h.e.EventID, h.f.Detection, id)
			if old {
				backfill[bk] = id
			}
		}
		// Last: with the alerts, never against them (a savepoint).
		prepareTracking(ws, env, trk)
		enqueueTrackingWork(tx, ws, subj.ConnectorID, trk, now)
		return nil
	})
	if err == nil {
		// TENANT-EXEMPT: not a statement here: the decisions are written in their own workspace transaction.
		writeTrackingDecisions(ctx, s.db, ws, subj.ConnectorID, env, trk, now)
	}
	return err
}

// agentAlertFreshEvents records each event as seen and returns those not
// seen before (by EventID, per workspace).
func agentAlertFreshEvents(tx *gorm.DB, ws, identity uuid.UUID, events []agentruntime.Event, now time.Time) ([]agentruntime.Event, error) {
	var out []agentruntime.Event
	seen := map[string]bool{}
	for _, e := range events {
		if seen[e.EventID] {
			continue
		}
		seen[e.EventID] = true
		res := tx.Exec(`INSERT INTO agent_alert_event_seen (workspace_id, event_id, identity_id, event_time, seen_at)
		                VALUES (?, ?, ?, ?, ?) ON CONFLICT (workspace_id, event_id) DO NOTHING`,
			ws, truncate(e.EventID, 128), identity, e.EventTime.UTC(), now)
		if res.Error != nil {
			return nil, res.Error
		}
		if res.RowsAffected == 1 {
			out = append(out, e)
		}
	}
	return out, nil
}

type agentAlertBaselineRow struct {
	Kind      string
	Key       string
	FirstSeen time.Time
	LastSeen  time.Time
	Count     int
}

// loadAgentAlertBaseline reads the identity's baseline: every seen key, the
// hourly buckets D6 needs before the earliest event, the minute buckets D5
// needs, and when the identity was first observed.
func loadAgentAlertBaseline(tx *gorm.DB, ws, identity uuid.UUID, earliest, now time.Time) (*detect.Baseline, error) {
	var rows []agentAlertBaselineRow
	hourlySince := earliest.Add(-time.Duration(detect.BaselineHours+1) * time.Hour)
	deniedSince := earliest.Add(-25 * time.Hour)
	if err := tx.Raw(`SELECT kind, key, first_seen, last_seen, count FROM agent_alert_baseline
	                   WHERE workspace_id = ? AND identity_id = ?
	                     AND (kind IN ('model', 'role', 'ip', 'region', 'observed', 'action', 'resource', 'dest', 'ip_any',
	                                   'net', 'ua', 'key_net', 'key_ua', 'key_observed', 'xacct', 'passrole')
	                          OR (kind = 'hourly' AND last_seen >= ?)
	                          OR (kind = 'denied' AND last_seen >= ?))`,
		ws, identity, hourlySince, deniedSince).Scan(&rows).Error; err != nil {
		return nil, err
	}
	observed := now
	for _, r := range rows {
		if r.Kind == detect.KindObserved {
			observed = r.FirstSeen
		}
	}
	b := detect.NewBaseline(observed)
	for _, r := range rows {
		switch r.Kind {
		case detect.KindHourly, detect.KindDenied:
			b.LoadBucket(r.Kind, r.Key, r.Count)
		case detect.KindObserved:
		case detect.KindKeyNet, detect.KindKeyUA, detect.KindKeyObserved:
			b.KnowKeyRow(r.Kind, r.Key, r.FirstSeen, r.LastSeen)
		default:
			b.Know(r.Kind, r.Key)
		}
	}
	return b, nil
}

// saveAgentAlertBaseline upserts the baseline's changes and the identity's
// observed row (kept at its first value).
func saveAgentAlertBaseline(tx *gorm.DB, ws, identity uuid.UUID, b *detect.Baseline, now time.Time) error {
	changes := append(b.Changes(), detect.Change{Kind: detect.KindObserved, Key: "", First: b.ObservedSince, Last: now, Delta: 0})
	for _, c := range changes {
		if err := tx.Exec(`INSERT INTO agent_alert_baseline (workspace_id, identity_id, kind, key, first_seen, last_seen, count)
		                   VALUES (?, ?, ?, ?, ?, ?, ?)
		                   ON CONFLICT (workspace_id, identity_id, kind, key) DO UPDATE SET
		                     first_seen = LEAST(agent_alert_baseline.first_seen, EXCLUDED.first_seen),
		                     last_seen  = GREATEST(agent_alert_baseline.last_seen, EXCLUDED.last_seen),
		                     count      = agent_alert_baseline.count + EXCLUDED.count`,
			ws, identity, c.Kind, truncate(c.Key, 512), c.First.UTC(), c.Last.UTC(), c.Delta).Error; err != nil {
			return err
		}
	}
	return nil
}

// mergeAgentAlertFindings keeps one finding per detection: the highest
// severity, details joined.
func mergeAgentAlertFindings(fs []detect.Finding) []detect.Finding {
	if len(fs) < 2 {
		return fs
	}
	idx := map[detect.ID]int{}
	var out []detect.Finding
	for _, f := range fs {
		i, ok := idx[f.Detection]
		if !ok {
			idx[f.Detection] = len(out)
			out = append(out, f)
			continue
		}
		if detect.SeverityRank(f.Severity) > detect.SeverityRank(out[i].Severity) {
			out[i].Severity = f.Severity
		}
		if f.Detail != "" {
			out[i].Detail = strings.TrimPrefix(out[i].Detail+"; "+f.Detail, "; ")
		}
		out[i].Cites = append(out[i].Cites, f.Cites...)
	}
	return out
}

// AgentAlertDedupeKey is an alert's dedupe key: identity and detection
// (the workspace is the row's).
func AgentAlertDedupeKey(identity uuid.UUID, d detect.ID) string {
	return identity.String() + "/" + string(d)
}

func agentAlertRef(h agentAlertHit) AgentAlertEventRef {
	e := h.e
	return AgentAlertEventRef{EventID: e.EventID, Time: e.EventTime.UTC(), Source: e.EventSource, Name: e.EventName,
		IP: e.SourceIP, Region: e.Region, Error: e.ErrorCode, Detail: truncate(h.f.Detail, 300),
		AccessKeyID: e.AccessKeyID, Result: agentEvidenceResult(e)}
}

// appendAgentAlertEvidence appends ref to raw, keeping the first
// agentAlertEvidenceHead and the latest agentAlertEvidenceTail references.
func appendAgentAlertEvidence(raw json.RawMessage, ref AgentAlertEventRef) (json.RawMessage, error) {
	var refs []AgentAlertEventRef
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &refs); err != nil {
			refs = nil // unreadable evidence is replaced, never fatal
		}
	}
	refs = append(refs, ref)
	if max := agentAlertEvidenceHead + agentAlertEvidenceTail; len(refs) > max {
		refs = append(refs[:agentAlertEvidenceHead:agentAlertEvidenceHead], refs[len(refs)-agentAlertEvidenceTail:]...)
	}
	return json.Marshal(refs)
}

// agentEvidenceResult is what a cited call shows: "attempted" (refused or
// failed) or "succeeded"; a GuardDuty finding is "reported".
func agentEvidenceResult(e agentruntime.Event) string {
	if e.EventType == "GuardDutyFinding" {
		return "reported"
	}
	if e.ErrorCode != "" || e.AuthorizationDenied {
		return "attempted"
	}
	return "succeeded"
}

type agentAlertOpenRow struct {
	ID           uuid.UUID
	Severity     string
	Evidence     json.RawMessage
	SuppressedBy *uuid.UUID
	SessionKey   string
}

// agentAlertStrongSessionSQL is AgentCaseStrongSession over
// agent_alert.session_key (C5-3): a key, or a session with a name and an
// issue time.
const agentAlertStrongSessionSQL = `(session_key LIKE 'key:_%' OR session_key ~ '^sess:.+/[^/]+@[^@]+$')`

// agentAlertSameClassSQL selects alerts of the hit's own suppression and
// automation declaration (two parameters: the hit's sup, auto; NULL = none).
const agentAlertSameClassSQL = `(suppressed_by IS NOT DISTINCT FROM ?::uuid AND automation_id IS NOT DISTINCT FROM ?::uuid)`

// agentAlertDailyCap is the rate cap per (identity, rule) (DECISION C4-12):
// once this many alerts of one dedupe key (and the same suppression and
// declaration) opened in the last 24 hours, a further finding extends the
// latest alert of the key that is not resolved, whatever the gap, instead of
// opening another, and counts on it as over_cap_count ("N more"). The dedupe
// window still applies first.
//
// DECISION L2-2 (PR #114 review §1.3, "keep the cap for every rule"): the
// cap applies to EVERY rule, including those that record a harmful outcome
// that succeeded (they used to skip it, and so opened an alert per session
// on every Terraform run or hourly secret sync). One alert per credential
// (C5-1) below the cap is not a harmful-rule exemption and stays for every
// rule: it is what keeps an attacker's key out of an automation's alert, so
// case correlation by key (C5) links the right alerts. Past the cap, a hit of
// another session is counted on the newest alert without adding its key or
// address to it (C5-1), its evidence reference still naming the key.
const agentAlertDailyCap = 6

// agentAlertRecurWindow is how far back a recurring pattern finds the open
// alert it extends: a daily or weekly job's next run still lands on it.
// agentAlertRecurMinGap is how long after that alert's last activity a hit
// must come to be a later run of the pattern: within a day the per-session
// alerts and the daily cap apply as before (C5-1, L2-2), so two sessions of
// one run, or an attacker's session beside the job's, stay apart.
const (
	agentAlertRecurWindow = 8 * 24 * time.Hour
	agentAlertRecurMinGap = 12 * time.Hour
)

// agentAlertRecurring are the rules whose finding is one call on one object
// (a secret read, a key created, an IAM or logging change, a role assumed):
// a later run of exactly that call is the same thing again. Behavioural rules
// (sweeps, chains, new places, rhythms) never fold: the same shape on another
// day may be someone else. The one exception is agentAlertMovedKey.
var agentAlertRecurring = map[detect.ID]bool{detect.D1: true, detect.D2: true, detect.D3: true, detect.D4: true, detect.D7: true}

// agentAlertRecurObjectFacts are the request facts that name what a call acted
// on: two runs are the same only when these match.
var agentAlertRecurObjectFacts = []string{agentruntime.FactSecretID, agentruntime.FactParameter, agentruntime.FactRoleARN,
	agentruntime.FactRoleName, agentruntime.FactUserName, agentruntime.FactPolicyARN, agentruntime.FactTrailName,
	agentruntime.FactKeyID, agentruntime.FactFunction, agentruntime.FactBucket, agentruntime.FactLogGroup,
	agentruntime.FactPassedRole, agentruntime.FactTargetAccount, agentruntime.FactLoggingEffect}

// agentAlertRecurrenceKey is the fingerprint of a hit's recurring pattern:
// the rule, the call, the object facts, the user agent and the place (the
// source address, or "aws" for any address inside AWS: a scheduled Lambda or
// ECS task changes address between runs). "" when the rule never folds or
// the hit has no user agent to tell a job by. alike: the caller is told as far
// as the record can (agent_alert_moved.go), so its next run counts at once.
func agentAlertRecurrenceKey(h agentAlertHit) (key string, alike bool) {
	if h.f.Detection == detect.D8 {
		return agentAlertMovedKey(h), true
	}
	if key := agentAlertSharedRunKey(h); key != "" {
		return key, true
	}
	ua := agentAlertClient(h.e.UserAgent)
	if !agentAlertRecurring[h.f.Detection] || ua == "" || h.e.EventSource == "" || h.e.EventName == "" {
		return "", false
	}
	place := strings.TrimSpace(h.e.SourceIP)
	if set := awsranges.Current(); set != nil && place != "" {
		if in, ok := awsranges.InsideAWSOrPrivate(set, place); ok && in {
			place = "aws"
		}
	}
	var b strings.Builder
	b.WriteString(string(h.f.Detection) + "\n" + h.e.EventSource + "\n" + h.e.EventName + "\n" + ua + "\n" + place)
	for _, k := range agentAlertRecurObjectFacts {
		b.WriteString("\n" + k + "=" + h.e.RequestFacts[k])
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:]), false
}

// agentAlertRecurrence finds the open alert a recurring pattern extends
// (recurrence_count): the same identity and rule (dedupe key), the same
// fingerprint (agentAlertRecurrenceKey: call, object, user agent, place), a
// later run (its last activity between agentAlertRecurWindow and
// agentAlertRecurMinGap before the hit), not resolved, of the hit's class. A
// daily job then counts on one alert (and its case) instead of opening a new
// alert and case every day. Anything that differs -- another user agent,
// another place, another secret or API -- still opens its own alert, so an
// attacker reusing the identity is not folded into the job's alert. A
// resolved alert is never extended: once an analyst closed it, the next run
// opens a new one (a suppression or an automation declaration is how to
// quiet it for good).
func agentAlertRecurrence(tx *gorm.DB, ws uuid.UUID, key, recurKey string, alike bool, h agentAlertHit, at time.Time) ([]agentAlertOpenRow, error) {
	if recurKey == "" {
		return nil, nil
	}
	latest := at.Add(-agentAlertRecurMinGap)
	if alike {
		latest = at.Add(agentAlertRecurWindow) // the next run is minutes away, and may arrive first
	}
	var open []agentAlertOpenRow
	if err := tx.Raw(`SELECT id, severity, evidence, suppressed_by, session_key FROM agent_alert
	                   WHERE workspace_id = ? AND dedupe_key = ? AND state <> 'resolved' AND NOT historical
	                     AND recurrence_key = ? AND last_seen >= ? AND last_seen <= ?
	                     AND `+agentAlertSameClassSQL+`
	                   ORDER BY last_seen DESC LIMIT 1 FOR UPDATE`,
		ws, key, recurKey, at.Add(-agentAlertRecurWindow), latest, h.sup, h.auto).Scan(&open).Error; err != nil {
		return nil, err
	}
	return open, nil
}

// agentAlertCoverage is a rule's coverage state when an alert opens.
type agentAlertCoverage struct {
	State, Reason string
}

// coverageOf is id's coverage at the time (empty when not computed).
func (env *agentDetectEnv) coverageOf(id detect.ID) agentAlertCoverage {
	if env == nil || env.coverage == nil {
		return agentAlertCoverage{}
	}
	c, ok := env.coverage[id]
	if !ok {
		return agentAlertCoverage{}
	}
	return agentAlertCoverage{State: c.State, Reason: truncate(c.Reason, 1000)}
}

// upsertAgentAlert extends the open alert of (identity, detection) whose
// activity is within window of the event, or opens one, and returns the
// alert's id. into, when set, is the alert this batch's backfill already
// wrote for the detection: it is extended whatever the gap (unless it was
// resolved meanwhile, when the usual rule applies). cov is the rule's
// coverage state now (recorded on a new alert).
func upsertAgentAlert(tx *gorm.DB, ws uuid.UUID, subj agentruntime.Subject, st AgentAlertSettings, h agentAlertHit, window time.Duration,
	now time.Time, into *uuid.UUID, cov agentAlertCoverage) (uuid.UUID, error) {
	key := AgentAlertDedupeKey(subj.IdentityID, h.f.Detection)
	at := h.e.EventTime.UTC()
	workloads := subj.WorkloadIDs
	if workloads == nil {
		workloads = []uuid.UUID{}
	}
	wl, err := json.Marshal(workloads)
	if err != nil {
		return uuid.Nil, err
	}
	label := storedSubjectLabel(subj.Label)
	// A refused read the AWS console makes by itself while a person browses
	// is low (agent_alert_title.go); the title says so.
	f, background, err := agentAlertConsoleBackground(tx, ws, h)
	if err != nil {
		return uuid.Nil, err
	}
	h.f = f
	result := agentEvidenceResult(h.e)
	keyID, ip := truncate(h.e.AccessKeyID, 128), truncate(strings.TrimSpace(h.e.SourceIP), 512)
	// C5-1: an alert is one credential's. An event of a complete session
	// extends only an alert of that session (or one naming no credential).
	sessKey := truncate(detect.SessionKey(h.e), 2600)
	evStrong := AgentCaseStrongSession(sessKey)
	var open []agentAlertOpenRow
	// grouped: the alert extended is the hit's workload pattern's (AS-390).
	grouped := false
	if into != nil && h.groupKey != "" && !h.historical {
		// The batch's backfill alert of this workload pattern.
		if err := tx.Raw(`SELECT id, severity, evidence, suppressed_by, session_key FROM agent_alert
		                   WHERE workspace_id = ? AND id = ? AND dedupe_key = ? AND group_key = ?
		                     AND state <> 'resolved' AND NOT historical
		                     AND `+agentAlertSameClassSQL+`
		                   FOR UPDATE`, ws, *into, key, h.groupKey, h.sup, h.auto).Scan(&open).Error; err != nil {
			return uuid.Nil, err
		}
		grouped = len(open) == 1
	} else if into != nil {
		if err := tx.Raw(`SELECT id, severity, evidence, suppressed_by, session_key FROM agent_alert
		                   WHERE workspace_id = ? AND id = ? AND dedupe_key = ? AND state <> 'resolved' AND historical = ?
		                     AND (? OR NOT ? OR session_key = ? OR NOT `+agentAlertStrongSessionSQL+`)
		                     AND `+agentAlertSameClassSQL+`
		                   FOR UPDATE`, ws, *into, key, h.historical, h.historical, evStrong, sessKey, h.sup, h.auto).
			Scan(&open).Error; err != nil {
			return uuid.Nil, err
		}
	}
	if len(open) == 0 && h.historical {
		// History is context, not an incident: one open historical alert per
		// identity and rule (and class) gathers every pre-monitoring finding,
		// whatever the gap or the session. It never caps, clusters or
		// delivers.
		if err := tx.Raw(`SELECT id, severity, evidence, suppressed_by, session_key FROM agent_alert
		                   WHERE workspace_id = ? AND dedupe_key = ? AND state <> 'resolved' AND historical
		                     AND `+agentAlertSameClassSQL+`
		                   ORDER BY last_seen DESC LIMIT 1 FOR UPDATE`,
			ws, key, h.sup, h.auto).Scan(&open).Error; err != nil {
			return uuid.Nil, err
		}
	}
	// A workload run's hit is the pattern's (below), never another target's
	// alert of the same session (AS-390: a different target is a new alert).
	if len(open) == 0 && !h.historical && h.groupKey == "" {
		if err := tx.Raw(`SELECT id, severity, evidence, suppressed_by, session_key FROM agent_alert
		                   WHERE workspace_id = ? AND dedupe_key = ? AND state <> 'resolved' AND NOT historical
		                     AND last_seen >= ? AND first_seen <= ?
		                     AND (NOT ? OR session_key = ? OR NOT `+agentAlertStrongSessionSQL+`)
		                     AND `+agentAlertSameClassSQL+`
		                   ORDER BY last_seen DESC LIMIT 1 FOR UPDATE`,
			ws, key, at.Add(-window), at.Add(window), evStrong, sessKey, h.sup, h.auto).Scan(&open).Error; err != nil {
			return uuid.Nil, err
		}
	}
	if len(open) == 0 && !h.historical && h.groupKey != "" {
		// AS-390: a later run of the same workload firing the same detection
		// on the same target, inside the dedupe window, extends the pattern's
		// open alert (of the hit's own class) whatever its credential.
		if err := tx.Raw(`SELECT id, severity, evidence, suppressed_by, session_key FROM agent_alert
		                   WHERE workspace_id = ? AND connector_id = ? AND dedupe_key = ? AND group_key = ?
		                     AND grouped_by = ? AND grouped_workload_id = ?
		                     AND state <> 'resolved' AND NOT historical
		                     AND last_seen >= ? AND first_seen <= ?
		                     AND `+agentAlertSameClassSQL+`
		                   ORDER BY last_seen DESC LIMIT 1 FOR UPDATE`,
			ws, subj.ConnectorID, key, h.groupKey, agentAlertGroupedByWorkload, h.wl.ID,
			at.Add(-window), at.Add(window), h.sup, h.auto).Scan(&open).Error; err != nil {
			return uuid.Nil, err
		}
		grouped = len(open) == 1
	}
	recurring := false
	recurKey, alike := "", false
	if !h.historical {
		recurKey, alike = agentAlertRecurrenceKey(h)
	}
	if len(open) == 0 && !h.historical {
		var err error
		if open, err = agentAlertRecurrence(tx, ws, key, recurKey, alike, h, at); err != nil {
			return uuid.Nil, err
		}
		recurring = len(open) == 1
	}
	moved := recurring && alike
	overCap := false
	if len(open) == 0 && !h.historical {
		// The rate cap, for every rule (DECISION L2-2), counted within the
		// hit's class: a suppressed or declared alert never caps a delivered one.
		var recent int64
		if err := tx.Raw(`SELECT count(*) FROM agent_alert WHERE workspace_id = ? AND dedupe_key = ? AND created_at >= ?
		                     AND NOT historical AND `+agentAlertSameClassSQL, ws, key, now.Add(-24*time.Hour), h.sup, h.auto).Scan(&recent).Error; err != nil {
			return uuid.Nil, err
		}
		if recent >= agentAlertDailyCap {
			// The same session's alert first (C5-1).
			if err := tx.Raw(`SELECT id, severity, evidence, suppressed_by, session_key FROM agent_alert
			                   WHERE workspace_id = ? AND dedupe_key = ? AND state <> 'resolved' AND NOT historical
			                     AND `+agentAlertSameClassSQL+`
			                   ORDER BY (session_key = ?) DESC, last_seen DESC LIMIT 1 FOR UPDATE`, ws, key, h.sup, h.auto, sessKey).
				Scan(&open).Error; err != nil {
				return uuid.Nil, err
			}
			overCap = len(open) == 1
		}
	}
	if len(open) == 1 {
		cur := open[0]
		// Over the cap, another session's event is counted on the newest
		// alert without adding its key or address to the alert (C5-1).
		// A caller that only moved within AWS keeps its address: the alert says where it called from.
		if !grouped && evStrong && AgentCaseStrongSession(cur.SessionKey) && cur.SessionKey != sessKey {
			keyID = ""
			if !moved {
				ip = ""
			}
		}
		// A grouped run's credential: counted as a run when the alert does not
		// hold it yet, and kept among the newest agentAlertGroupedKeyCap keys.
		cred := keyID
		if cred == "" {
			cred = sessKey
		}
		refs, err := agentAlertCitedRefs(tx, ws, h)
		if err != nil {
			return uuid.Nil, err
		}
		ev, err := appendAgentAlertEvidenceRefs(cur.Evidence, refs)
		if err != nil {
			return uuid.Nil, err
		}
		sev := cur.Severity
		if detect.SeverityRank(h.f.Severity) > detect.SeverityRank(sev) {
			sev = h.f.Severity
		}
		capInc, recurInc := 0, 0
		if overCap {
			capInc = 1
		}
		if recurring && !moved {
			recurInc = 1
		}
		if err := tx.Exec(`UPDATE agent_alert SET last_seen = GREATEST(last_seen, ?), first_seen = LEAST(first_seen, ?),
		                       event_count = event_count + 1, over_cap_count = over_cap_count + ?,
		                       recurrence_count = recurrence_count + ?, severity = ?, evidence = ?::jsonb,
		                       grouped_runs = grouped_runs + CASE WHEN ?::bool AND NOT (?::text = ANY(access_key_ids))
		                                                          AND session_key <> ?::text THEN 1 ELSE 0 END,
		                       workload_ids = ?::jsonb,
		                       subject_label = ?, subject_name = ?, subject_ai = ?,
		                       access_key_ids = CASE WHEN ? = '' OR ? = ANY(access_key_ids) THEN access_key_ids
		                                             WHEN cardinality(access_key_ids) < 50 THEN array_append(access_key_ids, ?::text)
		                                             WHEN ?::bool THEN array_append(access_key_ids[cardinality(access_key_ids) - ?::int + 2:cardinality(access_key_ids)], ?::text)
		                                             ELSE access_key_ids END,
		                       source_ips = CASE WHEN ? = '' OR ? = ANY(source_ips) OR cardinality(source_ips) >= 50
		                                         THEN source_ips ELSE array_append(source_ips, ?::text) END,
		                       evidence_result = CASE WHEN evidence_result = 'succeeded' OR ? = 'succeeded' THEN 'succeeded'
		                                              WHEN evidence_result = '' THEN ? ELSE evidence_result END,
		                       title = CASE WHEN ? = 'succeeded' AND evidence_result <> 'succeeded' THEN ? ELSE title END
		                 WHERE workspace_id = ? AND id = ?`,
			at, at, capInc, recurInc, sev, string(ev), grouped, cred, sessKey, string(wl), label, truncate(subj.Name, 300), AgentAlertLabels[subj.Label],
			keyID, keyID, keyID, grouped, agentAlertGroupedKeyCap, keyID, ip, ip, ip, result, result, result, agentAlertTitleFor(tx, ws, subj, h, background), ws, cur.ID).Error; err != nil {
			return uuid.Nil, err
		}
		// The alert extended is of the hit's own suppression and declaration
		// (agentAlertSameClassSQL): a suppressed alert is only ever extended by
		// hits its suppression covers, so nothing is unsuppressed here (the
		// pre-L2 "unsuppress on a harmful success" path is gone: a harmful
		// detection is suppressed only by a scoped, second-person suppression
		// that covers exactly that hit).
		return cur.ID, nil
	}
	refs, err := agentAlertCitedRefs(tx, ws, h)
	if err != nil {
		return uuid.Nil, err
	}
	ev, err := appendAgentAlertEvidenceRefs(nil, refs)
	if err != nil {
		return uuid.Nil, err
	}
	suppressedBy := h.sup
	keys, ips := []string{}, []string{}
	if keyID != "" {
		keys = append(keys, keyID)
	}
	if ip != "" {
		ips = append(ips, ip)
	}
	principalARN := h.e.Attribution().ARN
	if principalARN == "" {
		principalARN = h.e.PrincipalARN
	}
	// AS-390: the first run of a workload pattern opens its grouped alert.
	groupedBy, groupedRuns := "", 0
	var groupedWorkload *uuid.UUID
	if h.groupKey != "" && !h.historical {
		groupedBy, groupedRuns, groupedWorkload = agentAlertGroupedByWorkload, 1, &h.wl.ID
	} else {
		h.groupKey = ""
	}
	var ids []uuid.UUID
	if err := tx.Raw(`INSERT INTO agent_alert (workspace_id, connector_id, identity_id, workload_ids, subject_label, subject_name,
	                         detection, severity, title, dedupe_key, first_seen, last_seen, event_count, evidence, state, created_at,
	                         suppressed_by, subject_ai, principal_type, principal_arn, access_key_id, access_key_ids, session_key,
	                         source_ip, source_ips, user_agent, evidence_result, coverage_state, coverage_reason, automation, automation_id,
	                         historical, recurrence_key, grouped_by, grouped_workload_id, group_key, grouped_runs)
	                  VALUES (?, ?, ?, ?::jsonb, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?::jsonb, 'open', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
	                          ?, ?, ?, ?)
	                  RETURNING id`,
		ws, subj.ConnectorID, subj.IdentityID, string(wl), label, truncate(subj.Name, 300),
		string(h.f.Detection), h.f.Severity, agentAlertTitleFor(tx, ws, subj, h, background), key, at, at, string(ev), now,
		suppressedBy, AgentAlertLabels[subj.Label], truncate(h.e.PrincipalType, 64),
		truncate(agentruntime.RedactPrincipalARN(principalARN), 2048), keyID, pq.StringArray(keys),
		sessKey, ip, pq.StringArray(ips), truncate(agentruntime.RedactFree(h.e.UserAgent), 512),
		result, cov.State, cov.Reason, truncate(h.f.Automation, 64), h.auto, h.historical, recurKey,
		groupedBy, groupedWorkload, h.groupKey, groupedRuns).Scan(&ids).Error; err != nil {
		return uuid.Nil, err
	}
	if len(ids) != 1 {
		return uuid.Nil, errors.New("agent alert insert returned no id")
	}
	id := ids[0]
	payload := map[string]any{"alert_id": id, "detection": string(h.f.Detection), "severity": h.f.Severity,
		"identity_id": subj.IdentityID, "connector_id": subj.ConnectorID, "subject_label": label,
		"subject_ai": AgentAlertLabels[subj.Label], "first_event_id": h.e.EventID, "access_key_id": keyID,
		"evidence_result": result, "coverage_state": cov.State}
	if suppressedBy != nil {
		payload["suppressed_by"] = *suppressedBy
	}
	if h.auto != nil {
		payload["automation_id"] = *h.auto
	}
	if h.f.Automation != "" {
		payload["automation"] = h.f.Automation
	}
	if h.historical {
		payload["historical"] = true
	}
	if groupedBy != "" {
		payload["grouped_by"], payload["grouped_workload_id"] = groupedBy, *groupedWorkload
	}
	if err := appendGovEvent(tx, ws, GovEventAgentAlertOpened, models.GovActorSystem, AgentAlertSinkName, govEventRefs{}, payload); err != nil {
		return uuid.Nil, err
	}
	if suppressedBy != nil || h.historical {
		// Stored, never delivered to Slack or SIEM. A historical alert (the
		// activity predates monitoring) is context: it joins no case either.
		return id, nil
	}
	clusterNewAgentAlert(tx, ws, id, now) // agent_runtime_cases.go: the alert joins or opens a case
	return id, enqueueAgentAlertDeliveries(tx, ws, id, st)
}

/* ------------------------------------------------------------------------- */
/*                               Reads and writes                             */
/* ------------------------------------------------------------------------- */

// AgentAlertService serves the alert, settings and SIEM endpoint APIs.
type AgentAlertService struct {
	db  *gorm.DB
	now func() time.Time
}

// NewAgentAlertService builds the service over db.
func NewAgentAlertService(db *gorm.DB) *AgentAlertService {
	return &AgentAlertService{db: db, now: time.Now}
}

// WithClock replaces the wall clock (tests).
func (s *AgentAlertService) WithClock(now func() time.Time) *AgentAlertService {
	s.now = now
	return s
}

// AgentAlertFilter filters GET /alerts. Suppressed: nil = every alert, true =
// only alerts a suppression kept from delivery, false = only the others.
type AgentAlertFilter struct {
	State, Severity, Detection string
	IdentityID                 *uuid.UUID
	Suppressed                 *bool
	// Historical: nil = every alert, false = only alerts on activity since
	// monitoring started (the incident queue), true = only history.
	Historical *bool
	// AccessKeyID matches alerts citing the key (any of access_key_ids);
	// SessionKey the alerts of one key or session (C4).
	AccessKeyID, SessionKey string
}

func errAgentAlertNotFound() error {
	return govErr(http.StatusNotFound, "not_found", "Not found.", nil)
}

// Validate checks the filter's values.
func (f AgentAlertFilter) Validate() error {
	switch f.State {
	case "", AgentAlertOpen, AgentAlertAcknowledged, AgentAlertResolved, AgentAlertReopened:
	default:
		return GovBadParam("state", "state must be open, acknowledged, resolved or reopened.")
	}
	if f.Severity != "" && !detect.ValidSeverity(f.Severity) {
		return GovBadParam("severity", "severity must be high, medium or low.")
	}
	if f.Detection != "" && !detect.Valid(detect.ID(f.Detection)) {
		return GovBadParam("detection", "detection must be one of "+agentAlertDetectionList()+".")
	}
	if len(f.AccessKeyID) > 128 {
		return GovBadParam("access_key_id", "access_key_id is too long.")
	}
	if len(f.SessionKey) > 2600 {
		return GovBadParam("session_key", "session_key is too long.")
	}
	return nil
}

// agentAlertDetectionList names the detections, for error messages.
func agentAlertDetectionList() string {
	ids := make([]string, 0, len(detect.All))
	for _, id := range detect.All {
		ids = append(ids, string(id))
	}
	return strings.Join(ids, ", ")
}

func encodeAgentAlertCursor(t time.Time, id uuid.UUID) string {
	return base64.RawURLEncoding.EncodeToString([]byte(t.UTC().Format(time.RFC3339Nano) + "|" + id.String()))
}

func decodeAgentAlertCursor(c string) (time.Time, uuid.UUID, error) {
	raw, err := base64.RawURLEncoding.DecodeString(c)
	if err != nil {
		return time.Time{}, uuid.Nil, err
	}
	ts, idStr, ok := strings.Cut(string(raw), "|")
	if !ok {
		return time.Time{}, uuid.Nil, errors.New("malformed cursor")
	}
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return time.Time{}, uuid.Nil, err
	}
	id, err := uuid.Parse(idStr)
	return t, id, err
}

const agentAlertColumns = `id, workspace_id, connector_id, identity_id, workload_ids, subject_label, subject_name, detection,
	severity, title, dedupe_key, first_seen, last_seen, event_count, evidence, state, state_changed_by, state_changed_at,
	reason, created_at, acknowledged_by, acknowledged_at, resolved_by, resolved_at, outcome, reopened_by, reopened_at,
	reopen_count, suppressed_by, subject_ai, principal_type, principal_arn, access_key_id, access_key_ids, session_key,
	source_ip, source_ips, user_agent, evidence_result, coverage_state, coverage_reason, over_cap_count, automation, automation_id,
	historical, recurrence_count, grouped_by, grouped_workload_id, grouped_runs`

// List is GET /alerts: newest first (created_at, id), limit 1..200.
func (s *AgentAlertService) List(ctx context.Context, ws uuid.UUID, f AgentAlertFilter, cursor string, limit int) ([]AgentAlert, string, error) {
	if err := f.Validate(); err != nil {
		return nil, "", err
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	q := `SELECT ` + agentAlertColumns + ` FROM agent_alert WHERE workspace_id = ?`
	args := []any{ws}
	if f.State != "" {
		q += ` AND state = ?`
		args = append(args, f.State)
	}
	// DECISION PV-4: a removed integration's alerts are history. Only a
	// read of resolved alerts lists them (until the purge deletes them);
	// the default list and the open states never do.
	if f.State == AgentAlertResolved {
		q += ` AND ` + notPurgedConnectorSQL("agent_alert", "connector_id")
	} else {
		q += ` AND ` + notRemovedConnectorSQL("agent_alert", "connector_id")
	}
	if f.Severity != "" {
		q += ` AND severity = ?`
		args = append(args, f.Severity)
	}
	if f.Detection != "" {
		q += ` AND detection = ?`
		args = append(args, f.Detection)
	}
	if f.IdentityID != nil {
		q += ` AND identity_id = ?`
		args = append(args, *f.IdentityID)
	}
	if f.AccessKeyID != "" {
		q += ` AND access_key_ids @> ARRAY[?]::text[]`
		args = append(args, f.AccessKeyID)
	}
	if f.SessionKey != "" {
		q += ` AND session_key = ?`
		args = append(args, f.SessionKey)
	}
	if f.Suppressed != nil {
		if *f.Suppressed {
			q += ` AND suppressed_by IS NOT NULL`
		} else {
			q += ` AND suppressed_by IS NULL`
		}
	}
	if f.Historical != nil {
		q += ` AND historical = ?`
		args = append(args, *f.Historical)
	}
	if cursor != "" {
		t, id, err := decodeAgentAlertCursor(cursor)
		if err != nil {
			return nil, "", GovBadParam("cursor", "The cursor is not valid.")
		}
		q += ` AND (created_at, id) < (?, ?)`
		args = append(args, t, id)
	}
	q += ` ORDER BY created_at DESC, id DESC LIMIT ?`
	args = append(args, limit+1)
	var rows []AgentAlert
	if err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		if err := tx.Raw(q, args...).Scan(&rows).Error; err != nil {
			return err
		}
		if err := setAgentAlertActorKinds(tx, ws, agentAlertPtrs(rows)); err != nil {
			return err
		}
		return setAgentAlertDisplayTitles(tx, ws, agentAlertPtrs(rows), true)
	}); err != nil {
		return nil, "", err
	}
	next := ""
	if len(rows) > limit {
		rows = rows[:limit]
		last := rows[len(rows)-1]
		next = encodeAgentAlertCursor(last.CreatedAt, last.ID)
	}
	if rows == nil {
		rows = []AgentAlert{}
	}
	return rows, next, nil
}

// AgentAlertCase is the case an alert is in, as the alerts list names it.
type AgentAlertCase struct {
	ID       uuid.UUID `json:"id" gorm:"column:id"`
	Number   int       `json:"number" gorm:"column:number"`
	Title    string    `json:"title" gorm:"column:title"`
	Severity string    `json:"severity" gorm:"column:severity"`
	State    string    `json:"state" gorm:"column:state"`
	// As AgentCase's.
	DisplayTitle string `json:"display_title,omitempty" gorm:"-"`
	TitleSource  string `json:"title_source,omitempty" gorm:"-"`
}

// AgentAlertListItem is one row of GET /alerts. Case is null when the alert is
// in no case (an alert is in one at most), and left out when cases can't be
// read here, so "none" is never said of what isn't known.
type AgentAlertListItem struct {
	AgentAlert
	Case **AgentAlertCase `json:"case,omitempty"`
}

// ListWithCases is List with each alert's case, read once for the page.
func (s *AgentAlertService) ListWithCases(ctx context.Context, ws uuid.UUID, f AgentAlertFilter, cursor string, limit int) ([]AgentAlertListItem, string, error) {
	rows, next, err := s.List(ctx, ws, f, cursor, limit)
	if err != nil || len(rows) == 0 {
		return []AgentAlertListItem{}, next, err
	}
	ids, out := make([]uuid.UUID, len(rows)), make([]AgentAlertListItem, len(rows))
	for i, r := range rows {
		ids[i], out[i].AgentAlert = r.ID, r
	}
	// TENANT-EXEMPT: the case schema check reads the Postgres catalog only.
	if ok, _ := agentCasesGate.status(s.db); !ok {
		return out, next, nil
	}
	var found []struct {
		AlertID  uuid.UUID `gorm:"column:alert_id"`
		OpenedBy string    `gorm:"column:opened_by"`
		AgentAlertCase
	}
	if err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		if err := tx.Raw(`SELECT ca.alert_id, c.id, c.number, c.title, c.severity, c.state, c.opened_by
			FROM agent_case_alert ca JOIN agent_case c ON c.workspace_id = ca.workspace_id AND c.id = ca.case_id
			WHERE ca.workspace_id = ? AND ca.alert_id IN ?`, ws, ids).Scan(&found).Error; err != nil {
			return err
		}
		cases := make([]AgentCase, len(found))
		for i, c := range found {
			cases[i] = AgentCase{ID: c.ID, Title: c.Title, OpenedBy: c.OpenedBy}
		}
		if _, err := setAgentCaseTitles(tx, ws, cases, true); err != nil {
			return err
		}
		for i, c := range cases {
			found[i].DisplayTitle, found[i].TitleSource = c.DisplayTitle, c.TitleSource
		}
		return nil
	}); err != nil {
		return nil, "", err
	}
	in := make(map[uuid.UUID]*AgentAlertCase, len(found))
	for i := range found {
		in[found[i].AlertID] = &found[i].AgentAlertCase
	}
	for i := range out {
		c := in[out[i].ID]
		out[i].Case = &c
	}
	return out, next, nil
}

// Get is GET /alerts/:id with its deliveries and transitions. Another
// workspace's alert is not found.
func (s *AgentAlertService) Get(ctx context.Context, ws, id uuid.UUID) (*AgentAlertView, error) {
	var out *AgentAlertView
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		var rows []AgentAlert
		// A purged integration's alert is gone (404); a removed one's stays
		// readable as history (DECISION PV-4).
		if err := tx.Raw(`SELECT `+agentAlertColumns+` FROM agent_alert WHERE workspace_id = ? AND id = ? AND `+
			notPurgedConnectorSQL("agent_alert", "connector_id"), ws, id).Scan(&rows).Error; err != nil {
			return err
		}
		if len(rows) == 0 {
			return errAgentAlertNotFound()
		}
		if err := setAgentAlertActorKinds(tx, ws, agentAlertPtrs(rows)); err != nil {
			return err
		}
		if err := setAgentAlertDisplayTitles(tx, ws, agentAlertPtrs(rows), true); err != nil {
			return err
		}
		v := &AgentAlertView{AgentAlert: rows[0], DetectionName: detect.Name(detect.ID(rows[0].Detection))}
		if err := tx.Raw(`SELECT id, alert_id, channel, endpoint_id, attempt, status, next_attempt_at, last_error, sent_at, created_at
		                    FROM agent_alert_delivery WHERE workspace_id = ? AND alert_id = ? ORDER BY created_at, id`, ws, id).
			Scan(&v.Deliveries).Error; err != nil {
			return err
		}
		if err := tx.Raw(`SELECT id, from_state, to_state, actor_id, outcome, reason, at
		                    FROM agent_alert_transition WHERE workspace_id = ? AND alert_id = ? ORDER BY at, id`, ws, id).
			Scan(&v.Transitions).Error; err != nil {
			return err
		}
		if v.Transitions == nil {
			v.Transitions = []AgentAlertTransition{}
		}
		// TENANT-EXEMPT: not a statement here: s.db only feeds the schema gates (Postgres catalog); every read is on tx (RLS, ws).
		att, err := alertAttribution(tx, s.db, ws, v.AgentAlert, s.now())
		if err != nil {
			return err
		}
		v.Attribution = att
		out = v
		return nil
	})
	return out, err
}

// Acknowledge is POST /alerts/:id/acknowledge: open or reopened ->
// acknowledged (acknowledging an acknowledged alert changes nothing), with
// an "agent_alert.acknowledged" log entry.
func (s *AgentAlertService) Acknowledge(ctx context.Context, ws, id, actor uuid.UUID, reason string) (*AgentAlert, error) {
	return s.transition(ctx, ws, id, actor, AgentAlertAcknowledged, "", reason)
}

// Resolve is POST /alerts/:id/resolve: open, acknowledged or reopened ->
// resolved with an outcome code and an optional reason, with an
// "agent_alert.resolved" log entry. Who acknowledged stays recorded. A
// resolve without an outcome (today's console) records "not_recorded"
// (AgentAlertOutcomeNotRecorded); a named outcome must be one of the four
// codes.
func (s *AgentAlertService) Resolve(ctx context.Context, ws, id, actor uuid.UUID, outcome, reason string) (*AgentAlert, error) {
	outcome = strings.TrimSpace(outcome)
	if outcome == "" {
		return s.transition(ctx, ws, id, actor, AgentAlertResolved, AgentAlertOutcomeNotRecorded, reason)
	}
	if !ValidAgentAlertOutcome(outcome) {
		return nil, GovBadParam("outcome", "outcome must be true_positive, benign, false_positive or duplicate.")
	}
	return s.transition(ctx, ws, id, actor, AgentAlertResolved, outcome, reason)
}

// Reopen is POST /alerts/:id/reopen: resolved -> reopened, with a reason
// (required) and an "agent_alert.reopened" log entry. A reopened alert is
// extended by new findings like an open one.
func (s *AgentAlertService) Reopen(ctx context.Context, ws, id, actor uuid.UUID, reason string) (*AgentAlert, error) {
	if strings.TrimSpace(reason) == "" {
		return nil, GovBadParam("reason", "reason is required to reopen an alert.")
	}
	return s.transition(ctx, ws, id, actor, AgentAlertReopened, "", reason)
}

// agentAlertTransitionAllowed reports whether from -> to is a transition
// (same == true: to equals from and nothing changes).
func agentAlertTransitionAllowed(from, to string) (ok, same bool) {
	switch to {
	case AgentAlertAcknowledged:
		if from == AgentAlertAcknowledged {
			return true, true
		}
		return from == AgentAlertOpen || from == AgentAlertReopened, false
	case AgentAlertResolved:
		return from == AgentAlertOpen || from == AgentAlertAcknowledged || from == AgentAlertReopened, false
	case AgentAlertReopened:
		return from == AgentAlertResolved, false
	}
	return false, false
}

func (s *AgentAlertService) transition(ctx context.Context, ws, id, actor uuid.UUID, to, outcome, reason string) (*AgentAlert, error) {
	reason = strings.TrimSpace(reason)
	if len(reason) > 1000 {
		return nil, GovBadParam("reason", "reason must be at most 1000 characters.")
	}
	var out *AgentAlert
	err := tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		a, err := transitionAgentAlertTx(tx, ws, id, agentCaseUserActor(actor), to, outcome, reason, s.now().UTC(), nil)
		out = a
		return err
	})
	return out, err
}

// transitionAgentAlertTx moves alert id of ws to state to on tx (a
// transaction under RLS for ws), locking the alert row: the transition row,
// the alert's columns and the iga_gov_event entry. extra is merged into the
// event's payload (the case close rule names its case). reason must already
// be trimmed and at most 1000 bytes.
//
// actor is a person, or the system for one transition only: a resolution
// with outcome not_recorded when a case closes itself (migration 385; its
// *_by columns and the transition's actor_id stay NULL, the log entry names
// the system actor).
func transitionAgentAlertTx(tx *gorm.DB, ws, id uuid.UUID, actor agentCaseActor, to, outcome, reason string, now time.Time, extra map[string]any) (*AgentAlert, error) {
	who := actor.user
	if who == nil && (to != AgentAlertResolved || (outcome != AgentAlertOutcomeNotRecorded && outcome != AgentAlertOutcomeIntegrationRemoved)) {
		return nil, errors.New("an alert is acknowledged, reopened or classified by a person")
	}
	var rows []AgentAlert
	if err := tx.Raw(`SELECT `+agentAlertColumns+` FROM agent_alert WHERE workspace_id = ? AND id = ? FOR UPDATE`, ws, id).Scan(&rows).Error; err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, errAgentAlertNotFound()
	}
	a := rows[0]
	ok, same := agentAlertTransitionAllowed(a.State, to)
	if same {
		return &a, nil
	}
	if !ok {
		msg := fmt.Sprintf("An alert in state %s cannot be %s.", a.State, to)
		if a.State == AgentAlertResolved {
			msg = "The alert is already resolved."
		}
		return nil, govErr(http.StatusConflict, "invalid_state", msg, map[string]any{"state": a.State})
	}
	var (
		set   string
		event string
		oc    *string
	)
	args := []any{to, who, now, reason, who, now}
	switch to {
	case AgentAlertAcknowledged:
		set, event = `acknowledged_by = ?, acknowledged_at = ?`, GovEventAgentAlertAcknowledged
		a.AcknowledgedBy, a.AcknowledgedAt = who, &now
	case AgentAlertResolved:
		oc = &outcome
		set, event = `resolved_by = ?, resolved_at = ?, outcome = ?`, GovEventAgentAlertResolved
		args = append(args, outcome)
		a.ResolvedBy, a.ResolvedAt, a.Outcome = who, &now, oc
	case AgentAlertReopened:
		// The previous resolution stays in agent_alert_transition.
		set, event = `reopened_by = ?, reopened_at = ?, reopen_count = reopen_count + 1,
		              resolved_by = NULL, resolved_at = NULL, outcome = NULL`, GovEventAgentAlertReopened
		a.ReopenedBy, a.ReopenedAt, a.ReopenCount = who, &now, a.ReopenCount+1
		a.ResolvedBy, a.ResolvedAt, a.Outcome = nil, nil, nil
	}
	args = append(args, ws, id)
	if err := tx.Exec(`UPDATE agent_alert SET state = ?, state_changed_by = ?, state_changed_at = ?, reason = ?, `+set+`
	                    WHERE workspace_id = ? AND id = ?`, args...).Error; err != nil {
		return nil, err
	}
	if err := tx.Exec(`INSERT INTO agent_alert_transition (workspace_id, alert_id, from_state, to_state, actor_id, outcome, reason, at)
	                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, ws, id, a.State, to, who, oc, reason, now).Error; err != nil {
		return nil, err
	}
	payload := map[string]any{"alert_id": id, "detection": a.Detection, "identity_id": a.IdentityID, "from": a.State,
		"reason": reason, "event_count": a.EventCount}
	if oc != nil {
		payload["outcome"] = *oc
	}
	for k, v := range extra {
		payload[k] = v
	}
	if err := appendGovEvent(tx, ws, event, actor.kind, actor.id, govEventRefs{}, payload); err != nil {
		return nil, err
	}
	a.State, a.StateChangedBy, a.StateChangedAt, a.Reason = to, who, &now, reason
	return &a, nil
}

// Settings is GET /alert-settings: the active detection rule version (or
// the defaults) and the pending proposal's id.
func (s *AgentAlertService) Settings(ctx context.Context, ws uuid.UUID) (AgentAlertSettings, error) {
	var out AgentAlertSettings
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		var err error
		out, err = readAgentAlertSettingsWithPending(tx, ws)
		return err
	})
	return out, err
}
