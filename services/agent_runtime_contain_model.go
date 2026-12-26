package services

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentcontain"
	repositories "github.com/authsec-ai/authsec/repository"
)

// Agent containment (SPEC-agent-runtime-visibility.md §5.8, §10; phase P3):
// the rows (migration 151), the event vocabulary it writes, and the schema
// check its routes and /capabilities report. The flow is
// agent_runtime_contain.go (API), agent_runtime_contain_job.go (the
// agent_contain job), agent_runtime_contain_aws.go (the account's AWS
// clients) and agent_runtime_contain_verify.go (behavioural verification).

// AgentContainment is one row of agent_containment.
type AgentContainment struct {
	ID                 uuid.UUID       `json:"id" gorm:"type:uuid;primaryKey;default:gen_random_uuid()"`
	WorkspaceID        uuid.UUID       `json:"-" gorm:"type:uuid;not null"`
	ConnectorID        uuid.UUID       `json:"connector_id" gorm:"type:uuid;not null"`
	IdentityID         uuid.UUID       `json:"identity_id" gorm:"type:uuid;not null"`
	IdentityKind       string          `json:"identity_kind" gorm:"not null"`
	IdentityARN        string          `json:"identity_arn" gorm:"column:identity_arn;not null"`
	UniqueID           string          `json:"unique_id" gorm:"column:unique_id;not null;default:''"`
	WorkloadIDs        pq.StringArray  `json:"workload_ids" gorm:"column:workload_ids;type:uuid[];not null;default:'{}'"`
	Level              string          `json:"level" gorm:"not null"`
	State              string          `json:"state" gorm:"not null;default:'previewed'"`
	StateReason        string          `json:"state_reason" gorm:"not null;default:''"`
	Reason             string          `json:"reason" gorm:"not null"`
	ReleaseReason      string          `json:"release_reason" gorm:"not null;default:''"`
	Effective          *bool           `json:"effective"`
	Verification       json.RawMessage `json:"verification" gorm:"type:jsonb;not null;default:'{}'"`
	CreatedBy          uuid.UUID       `json:"created_by" gorm:"type:uuid;not null"`
	ContainedAt        *time.Time      `json:"contained_at"`
	VerifiedAt         *time.Time      `json:"verified_at"`
	ReleaseRequestedAt *time.Time      `json:"release_requested_at"`
	ReleasedAt         *time.Time      `json:"released_at"`
	ReleasedBy         *uuid.UUID      `json:"released_by" gorm:"type:uuid"`
	PendingRestoreAt   *time.Time      `json:"pending_restore_at"`
	Preview            json.RawMessage `json:"preview" gorm:"type:jsonb;not null;default:'{}'"`
	CreatedAt          time.Time       `json:"created_at" gorm:"not null;default:now()"`
	UpdatedAt          time.Time       `json:"updated_at" gorm:"not null;default:now()"`
	// Write safety (L3, 342): a step's outcome could not be decided; the job
	// writes nothing more until a person releases it (DECISION L3-6).
	NeedsAttentionAt *time.Time      `json:"needs_attention_at"`
	Attention        json.RawMessage `json:"attention" gorm:"type:jsonb;not null;default:'{}'"`
	// Proof (migration 193, SecOps P4): requested -> applied -> proven |
	// unproven | cannot_verify -> kept (agentcontain.ProofStateOf).
	ProofState      string  `json:"proof_state" gorm:"not null;default:'requested'"`
	ProvenByEventID *string `json:"proven_by_event_id"`
	// SkewMs is how late the proving event reached AuthSec (received minus
	// event time), in milliseconds.
	SkewMs *int64 `json:"skew_ms"`
	// TokenExpiryAt is the latest time a credential issued before the stop
	// can still be live (agentcontain.TokenExpiryAt).
	TokenExpiryAt *time.Time `json:"token_expiry_at"`
	// Target is what the stop names within the identity (key id, agent,
	// gateway subject); "" for the identity-wide levels.
	Target string `json:"target" gorm:"not null;default:''"`
	// NarrowedFrom is the wider containment this one replaces.
	NarrowedFrom *uuid.UUID `json:"narrowed_from" gorm:"type:uuid"`
	// Scoped proof (migration 290, SecOps C7, spec §7.1): the cutoff (the
	// applied time plus the measured skew) and the skew it took, the key
	// read-back window's start, when an unproven stop is declared
	// inconclusive, how it was proven and the evidence the proof cites.
	ProofCutoffAt     *time.Time     `json:"proof_cutoff_at"`
	ProofSkewMs       *int64         `json:"proof_skew_ms"`
	ProofWindowFrom   *time.Time     `json:"proof_window_from"`
	ProofWindowEndsAt *time.Time     `json:"proof_window_ends_at"`
	ProofBasis        string         `json:"proof_basis" gorm:"not null;default:''"`
	ProofEvidenceIDs  pq.StringArray `json:"proof_evidence_ids" gorm:"column:proof_evidence_ids;type:text[];not null;default:'{}'"`
	// Rollback of an identity stop: verified by a permitted call that
	// succeeds after release ("" when not applicable).
	RollbackState       string         `json:"rollback_state" gorm:"not null;default:''"`
	RollbackEvidenceIDs pq.StringArray `json:"rollback_evidence_ids" gorm:"column:rollback_evidence_ids;type:text[];not null;default:'{}'"`
	RollbackDecidedAt   *time.Time     `json:"rollback_decided_at"`
	// The alert or case the stop was started from (§7.3).
	OriginAlertID *uuid.UUID `json:"origin_alert_id" gorm:"type:uuid"`
	OriginCaseID  *uuid.UUID `json:"origin_case_id" gorm:"type:uuid"`
}

// TableName pins agent_containment.
func (AgentContainment) TableName() string { return "agent_containment" }

// AgentContainmentStep is one row of agent_containment_step.
type AgentContainmentStep struct {
	ID            uuid.UUID       `json:"id" gorm:"type:uuid;primaryKey;default:gen_random_uuid()"`
	WorkspaceID   uuid.UUID       `json:"-" gorm:"type:uuid;not null"`
	ContainmentID uuid.UUID       `json:"containment_id" gorm:"type:uuid;not null"`
	Seq           int             `json:"seq" gorm:"not null"`
	Kind          string          `json:"kind" gorm:"not null"`
	Target        string          `json:"target" gorm:"not null"`
	Region        string          `json:"region" gorm:"not null;default:''"`
	Before        json.RawMessage `json:"before" gorm:"column:before;type:jsonb;not null;default:'{}'"`
	After         json.RawMessage `json:"after" gorm:"column:after;type:jsonb;not null;default:'{}'"`
	State         string          `json:"state" gorm:"not null;default:'pending'"`
	Error         string          `json:"error" gorm:"not null;default:''"`
	RestoreAfter  *time.Time      `json:"restore_after"`
	AppliedAt     *time.Time      `json:"applied_at"`
	RestoredAt    *time.Time      `json:"restored_at"`
	CreatedAt     time.Time       `json:"created_at" gorm:"not null;default:now()"`
	UpdatedAt     time.Time       `json:"updated_at" gorm:"not null;default:now()"`
	// Write safety (L3, 342): set with the intent BEFORE the step's write is
	// sent; a step found in flight is reconciled before anything else.
	InFlightAt *time.Time      `json:"in_flight_at"`
	Intent     json.RawMessage `json:"intent" gorm:"type:jsonb;not null;default:'{}'"`
	Attempts   int             `json:"attempts" gorm:"not null;default:0"`
	Reconcile  json.RawMessage `json:"reconcile" gorm:"type:jsonb;not null;default:'{}'"`
	// Retry: when the step is tried next, and whether at all (N4-8,
	// step_retry.go; reads only, null for a finished step).
	Retry *StepRetry `json:"retry" gorm:"-"`
	// Times (reads only, agent_runtime_contain_times.go): when the first
	// write of each direction was about to be sent, what restored_at stands
	// for, and the provider's own record of the change.
	ApplyStartedAt   *time.Time         `json:"apply_started_at" gorm:"-"`
	RestoreStartedAt *time.Time         `json:"restore_started_at" gorm:"-"`
	RestoredAtBasis  *string            `json:"restored_at_basis" gorm:"-"`
	ApplyEvent       *StopProviderEvent `json:"apply_event" gorm:"-"`
	RestoreEvent     *StopProviderEvent `json:"restore_event" gorm:"-"`
}

// TableName pins agent_containment_step.
func (AgentContainmentStep) TableName() string { return "agent_containment_step" }

// engineStep is the row as the engine sees it.
func (s AgentContainmentStep) engineStep() agentcontain.Step {
	st := agentcontain.Step{ID: s.ID, Seq: s.Seq, Kind: s.Kind, Target: s.Target, Region: s.Region, State: s.State, Error: s.Error,
		RestoreAfter: s.RestoreAfter, AppliedAt: s.AppliedAt, RestoredAt: s.RestoredAt}
	if len(s.Before) > 0 && string(s.Before) != "{}" {
		st.Before = append(json.RawMessage(nil), s.Before...)
		var b agentcontain.ECSBefore
		if s.Kind == agentcontain.StepECSDesired && json.Unmarshal(s.Before, &b) == nil {
			st.Cluster = b.ClusterARN
		}
	}
	if len(s.After) > 0 && string(s.After) != "{}" {
		st.After = append(json.RawMessage(nil), s.After...)
	}
	return st
}

// GovJobAgentContain is the policy job kind that runs a containment (151
// widens iga_gov_job_kind_check; repositories.GovJobKinds lists it).
const GovJobAgentContain = repositories.GovJobAgentContain

// Event names (iga_gov_event), category agent_containment. Dotted
// <object>.<verb> as T3.20 decided for new names.
const (
	GovEventContainmentRequested       = "containment.requested"
	GovEventContainmentStarted         = "containment.started"
	GovEventContainmentStepApplied     = "containment.step_applied"
	GovEventContainmentStepFailed      = "containment.step_failed"
	GovEventContainmentContained       = "containment.contained"
	GovEventContainmentPartial         = "containment.partially_contained"
	GovEventContainmentFailed          = "containment.failed"
	GovEventContainmentVerified        = "containment.verified"
	GovEventContainmentNotEffective    = "containment.not_effective"
	GovEventContainmentUnverifiable    = "containment.unverifiable"
	GovEventContainmentDrifted         = "containment.drifted"
	GovEventContainmentReleaseReq      = "containment.release_requested"
	GovEventContainmentStepRestored    = "containment.step_restored"
	GovEventContainmentReleased        = "containment.released"
	GovEventContainmentRevocationEnded = "containment.revocation_removed"
	// A released access-key step: the key was left as it was (never
	// reactivated, DECISION P3-4a) and a new key must be issued.
	GovEventContainmentKeyRotation   = "containment.access_key_rotation_required"
	GovEventContainmentReapplied     = "containment.reapplied"
	GovEventContainmentReapplyPaused = "containment.reapply_paused"
)

// GovCatAgentContainment is the Logs category of containment events.
const GovCatAgentContainment = "agent_containment"

// GovObjContainment is the events API object kind (payload containment_id).
const GovObjContainment = "agent_containment"

// The vocabulary entries are appended here rather than in
// iga_gov_event_vocabulary.go so the parallel agent-runtime packages do not
// edit one shared literal; the vocabulary test reads the slice at run time.
func init() {
	GovEventVocabulary = append(GovEventVocabulary,
		GovEventKind{GovEventContainmentRequested, GovCatAgentContainment, GovObjContainment, "An agent containment was requested (identity, level, reason, blast-radius preview); no approval (spec §10 Q6)."},
		GovEventKind{GovEventContainmentStarted, GovCatAgentContainment, GovObjContainment, "AuthSec started applying a containment through the account's enforcement role."},
		GovEventKind{GovEventContainmentStepApplied, GovCatAgentContainment, GovObjContainment, "One containment change was applied and read back (its before-state recorded first)."},
		GovEventKind{GovEventContainmentStepFailed, GovCatAgentContainment, GovObjContainment, "AWS refused one containment change; nothing was changed by it."},
		GovEventKind{GovEventContainmentContained, GovCatAgentContainment, GovObjContainment, "Every containment change is in place and read back."},
		GovEventKind{GovEventContainmentPartial, GovCatAgentContainment, GovObjContainment, "Some containment changes are in place; others were refused."},
		GovEventKind{GovEventContainmentFailed, GovCatAgentContainment, GovObjContainment, "No containment change could be applied."},
		GovEventKind{GovEventContainmentVerified, GovCatAgentContainment, GovObjContainment, "AWS refused a call by the contained identity after the grace period with a message naming the containment's policy (the proving event is attached). Absence of calls never verifies."},
		GovEventKind{GovEventContainmentUnverifiable, GovCatAgentContainment, GovObjContainment, "The containment's effect cannot be confirmed from CloudTrail (no refused call naming its policy within a day, no events received since it, or a level no refusal can prove); it is neither verified nor not effective."},
		GovEventKind{GovEventContainmentNotEffective, GovCatAgentContainment, GovObjContainment, "A successful call by the contained identity after the grace period: the containment is not effective (events attached)."},
		GovEventKind{GovEventContainmentDrifted, GovCatAgentContainment, GovObjContainment, "A containment change was undone outside AuthSec (read back while contained)."},
		GovEventKind{GovEventContainmentReapplied, GovCatAgentContainment, GovObjContainment, "A containment change undone outside AuthSec was re-applied (read back while contained)."},
		GovEventKind{GovEventContainmentReapplyPaused, GovCatAgentContainment, GovObjContainment, "Re-applying a containment was paused: it was undone outside AuthSec again after repeated re-applications within an hour; a person needs to look."},
		GovEventKind{GovEventContainmentReleaseReq, GovCatAgentContainment, GovObjContainment, "Release of a containment was requested (with a reason)."},
		GovEventKind{GovEventContainmentStepRestored, GovCatAgentContainment, GovObjContainment, "One containment change was restored to its recorded before-state."},
		GovEventKind{GovEventContainmentReleased, GovCatAgentContainment, GovObjContainment, "Every containment change was restored (a session revocation may stay until its time)."},
		GovEventKind{GovEventContainmentRevocationEnded, GovCatAgentContainment, GovObjContainment, "The session revocation kept after release was removed at its time."},
		GovEventKind{GovEventContainmentKeyRotation, GovCatAgentContainment, GovObjContainment, "Release left an access key the containment deactivated as it was (never reactivated: it may have leaked); issue a new key for the user and delete the old one."},
	)
	govEventObjectFilters[GovObjContainment] = struct{ column, payloadKey string }{payloadKey: "containment_id"}
}

// AgentContainSchemaHead is the migration containment needs.
const AgentContainSchemaHead = "342"

var agentContainSchema struct {
	sync.Mutex
	ok     bool
	reason string
	at     time.Time
}

// VerifyAgentContainSchema checks 151's objects and 159's index.
func VerifyAgentContainSchema(db *gorm.DB) error {
	var missing []string
	for _, rel := range []string{"agent_containment", "agent_containment_step", "uq_agent_containment_live", "uq_agent_containment_step_live_target",
		"agent_containment_hold", "agent_containment_release_request", "uq_agent_containment_hold_active"} {
		ok, err := repositories.HasRelation(db, rel)
		if err != nil {
			return fmt.Errorf("agent containment schema verification could not run: %w", err)
		}
		if !ok {
			missing = append(missing, rel)
		}
	}
	ok, err := repositories.ConstraintAdmits(db, "iga_gov_job", "iga_gov_job_kind_check", GovJobAgentContain)
	if err != nil {
		return fmt.Errorf("agent containment schema verification could not run: %w", err)
	}
	if !ok {
		missing = append(missing, "constraint iga_gov_job.iga_gov_job_kind_check admitting "+GovJobAgentContain)
	}
	// 193: the W2 levels and the proof columns.
	for _, c := range []struct{ con, v string }{{"agent_containment_level_check", agentcontain.LevelPlatform},
		{"agent_containment_proof_state_check", agentcontain.ProofKept}, {"agent_containment_step_kind_check", agentcontain.StepK8sBindingSubject}} {
		tbl := "agent_containment"
		if c.con == "agent_containment_step_kind_check" {
			tbl = "agent_containment_step"
		}
		ok, err := repositories.ConstraintAdmits(db, tbl, c.con, c.v)
		if err != nil {
			return fmt.Errorf("agent containment schema verification could not run: %w", err)
		}
		if !ok {
			missing = append(missing, "constraint "+tbl+"."+c.con+" admitting "+c.v)
		}
	}
	// 290 (C7): the scoped proof, rollback and origin columns; 342 (L3):
	// steps in flight and a containment that needs attention.
	for _, col := range []string{"proof_cutoff_at", "proof_basis", "proof_evidence_ids", "rollback_state", "origin_alert_id", "origin_case_id",
		"needs_attention_at", "attention"} {
		ok, err := repositories.HasColumn(db, "agent_containment", col)
		if err != nil {
			return fmt.Errorf("agent containment schema verification could not run: %w", err)
		}
		if !ok {
			missing = append(missing, "column agent_containment."+col)
		}
	}
	for _, col := range []string{"in_flight_at", "intent", "attempts", "reconcile"} {
		ok, err := repositories.HasColumn(db, "agent_containment_step", col)
		if err != nil {
			return fmt.Errorf("agent containment schema verification could not run: %w", err)
		}
		if !ok {
			missing = append(missing, "column agent_containment_step."+col)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("agent containment needs migration %s; missing: %s", AgentContainSchemaHead, strings.Join(missing, ", "))
	}
	return nil
}

// agentContainSchemaStatus is the cached 151 verification (re-tried at most
// every minute until it passes).
func agentContainSchemaStatus(db *gorm.DB) (bool, string) {
	agentContainSchema.Lock()
	defer agentContainSchema.Unlock()
	if !agentContainSchema.ok && time.Since(agentContainSchema.at) > time.Minute {
		agentContainSchema.at = time.Now()
		if err := VerifyAgentContainSchema(db); err != nil {
			agentContainSchema.reason = err.Error()
		} else {
			agentContainSchema.ok, agentContainSchema.reason = true, ""
		}
	}
	if !agentContainSchema.ok && agentContainSchema.reason == "" {
		return false, "the agent containment schema (" + AgentContainSchemaHead + ") has not been verified yet"
	}
	return agentContainSchema.ok, agentContainSchema.reason
}

// AgentContainStatus is whether containment can run on this server: R2 (its
// session revocation and template v2 bindings, which also needs the policy
// gate the job worker runs under), the deployment environment (AWS access
// through the enforcement role) and migration 151.
func AgentContainStatus(db *gorm.DB) (bool, string) {
	if !PolicyR2On() {
		_, reason := PolicyR2GateState().Status()
		if reason == "" {
			reason = "R2 is not available"
		}
		return false, "agent containment runs on the policy job worker and R2: " + reason
	}
	if ok, why := GovEnforcementAvailable(); !ok && agentContainAccessInstalled() == nil {
		return false, why
	}
	return agentContainSchemaStatus(db)
}

// GovCodeContainUnavailable is the 503 every containment route answers
// while AgentContainStatus is false.
const GovCodeContainUnavailable = "agent_containment_unavailable"

// RequireAgentContain is nil while containment can run, else the 503.
func RequireAgentContain(db *gorm.DB) error {
	if ok, reason := AgentContainStatus(db); !ok {
		return govErr(http.StatusServiceUnavailable, GovCodeContainUnavailable, "Agent containment is not available on this server.",
			map[string]any{"reason": reason})
	}
	return nil
}
