package services

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/models"
)

// What GET /agent-identities/:id says about an identity's model calls: how
// they ended, over which period, and who may have been behind them. The actor
// CloudTrail records is the role (or user), never the agent or the run.

// AWSAgentOutcomes are model-call attempts by how they ended. Every attempt is
// in exactly one of successful, denied, throttled, other_errors and
// errors_unsplit.
type AWSAgentOutcomes struct {
	Attempts   int `json:"attempts"`
	Successful int `json:"successful"`
	// Denied are the attempts AWS refused for authorization.
	Denied int `json:"denied"`
	// Throttled and OtherErrors are null when no error counted can be divided.
	// With errors_unsplit above zero they are the least there were.
	Throttled   *int `json:"throttled"`
	OtherErrors *int `json:"other_errors"`
	// ErrorsUnsplit are errors counted before throttles were counted apart:
	// how many of them were throttles is not known.
	ErrorsUnsplit int `json:"errors_unsplit"`
	// SplitKnown: every error is divided.
	SplitKnown bool `json:"split_known"`
}

func awsAgentOutcomes(b modelCallDayBucket) AWSAgentOutcomes {
	throttled, unsplit := b.errorSplit.of(b.Errors)
	out := AWSAgentOutcomes{Attempts: b.attempts(), Successful: b.Calls, Denied: b.Denied,
		ErrorsUnsplit: unsplit, SplitKnown: unsplit == 0}
	if unsplit == 0 || unsplit < b.Errors {
		other := b.Errors - throttled - unsplit
		out.Throttled, out.OtherErrors = &throttled, &other
	}
	return out
}

// AWSAgentUsageWindow is the evidence of the last Days UTC days, today
// included.
type AWSAgentUsageWindow struct {
	Days     int       `json:"days"`
	From     time.Time `json:"from"`
	To       time.Time `json:"to"`
	TimeZone string    `json:"time_zone"`
	AWSAgentOutcomes
	// CountState: as_recorded; corrected (the stored days held
	// stored_attempts, more than were ever recorded, and the total was used);
	// may_be_high (by up to may_be_high_by attempts: which days hold too many
	// is not known); at_least (only the newest call is dated).
	CountState     string `json:"count_state"`
	StoredAttempts int    `json:"stored_attempts"`
	MayBeHighBy    int    `json:"may_be_high_by"`
}

func awsAgentUsageWindow(doc modelCallDoc, now time.Time) *AWSAgentUsageWindow {
	w := doc.windowCounts(now)
	out := &AWSAgentUsageWindow{Days: AgentRuntimeWindowDays, From: w.From, To: w.To, TimeZone: "UTC",
		AWSAgentOutcomes: awsAgentOutcomes(w.Counts), CountState: w.State, StoredAttempts: w.Stored}
	if w.State == usageMayBeHigh {
		out.MayBeHighBy = min(w.Excess, out.Attempts)
	}
	return out
}

func awsAgentUsage(r *arUsage, now time.Time) *AWSAgentUsage {
	u, doc := r.usage, r.doc
	doc.ModelCallUsage = u
	return &AWSAgentUsage{Calls: u.Calls, Errors: u.Errors, AWSAgentOutcomes: awsAgentOutcomes(doc.totals()),
		Window: awsAgentUsageWindow(doc, now), Tokens: u.Tokens, Endpoints: arNonNil(u.Endpoints),
		OtherServices: arNonNil(u.OtherServices), FirstCallAt: u.FirstCallAt, LastCallAt: u.LastCallAt,
		Coverage: AICoverage{From: u.CoveredFrom, To: u.CoveredTo, Partial: u.Partial},
		Live:     AILiveEvidence{Calls: u.LiveCalls, Denied: u.LiveDenied, LastCallAt: u.LiveLastCallAt, Models: arNonNil(u.LiveModels)}}
}

// Why AWSAgentAttribution.ProvenRuns is zero or null.
const (
	// AttributionNoExecutionID: no call carries an execution id AuthSec can
	// trust, so no call is proven to belong to one run.
	AttributionNoExecutionID = "no_execution_id"
	// AttributionNotRecorded: this deployment keeps no run links.
	AttributionNotRecorded = "not_recorded"
)

// AWSAgentAttribution says who the recorded actor is and who may have used it.
// Being set to run as a role, or trusted by it, makes a workload or principal
// a candidate. Only an execution link proves a run.
type AWSAgentAttribution struct {
	Actor    string `json:"actor"` // role | user
	ActorARN string `json:"actor_arn"`
	// CandidateWorkloads are the workloads found in AWS that are set to run as
	// the actor.
	CandidateWorkloads int64 `json:"candidate_workloads"`
	// TrustedServices are AWS services the role's trust policy names. Trust
	// does not say that anything runs there.
	TrustedServices int64 `json:"trusted_services"`
	// TrustedOthers are its other entries: users, roles, service accounts,
	// pipelines, sign-in providers and other accounts.
	TrustedOthers int64 `json:"trusted_others"`
	// ProvenRuns counts runs an execution link proves over the last
	// AgentRuntimeWindowDays days; null when no links are kept.
	ProvenRuns       *int64  `json:"proven_runs"`
	ProvenRunsReason *string `json:"proven_runs_reason"`
}

// withAttribution fills v's attribution. A row with no resolved identity has
// none.
func (s *AgentIdentityService) withAttribution(ctx context.Context, ws uuid.UUID, v *AWSAgentView) error {
	if v.identityID == nil || v.ExecutionRole == nil {
		return nil
	}
	out := &AWSAgentAttribution{Actor: "role", ActorARN: v.ExecutionRole.ARN}
	if v.ExecutionRole.Kind == models.CloudIdentityIAMUser {
		out.Actor = "user"
	}
	err := s.readWS(ctx, ws, func(tx *gorm.DB) error {
		if err := tx.Raw(`SELECT count(*) FROM cloud_workload WHERE workspace_id = ? AND identity_id = ?`,
			ws, *v.identityID).Scan(&out.CandidateWorkloads).Error; err != nil {
			return fmt.Errorf("count workloads: %w", err)
		}
		var trust struct{ TrustedServices, TrustedOthers int64 }
		if err := tx.Raw(`SELECT count(DISTINCT subject) FILTER (WHERE subject_kind = ?) AS trusted_services,
		                         count(DISTINCT (subject_kind, subject)) FILTER (WHERE subject_kind <> ?) AS trusted_others
		                    FROM cloud_assume_edge WHERE workspace_id = ? AND identity_id = ?`,
			models.AssumeSubjectCloudService, models.AssumeSubjectCloudService, ws, *v.identityID).Scan(&trust).Error; err != nil {
			return fmt.Errorf("count trust entries: %w", err)
		}
		out.TrustedServices, out.TrustedOthers = trust.TrustedServices, trust.TrustedOthers
		return loadProvenRuns(tx, ws, *v.identityID, out, time.Now().UTC())
	})
	if err != nil {
		return err
	}
	v.Attribution = out
	return nil
}

// loadProvenRuns counts the runs a strong link (agent_tracking_link.go) ties
// one of the identity's calls to.
func loadProvenRuns(tx *gorm.DB, ws, identity uuid.UUID, out *AWSAgentAttribution, now time.Time) error {
	reason := AttributionNotRecorded
	out.ProvenRunsReason = &reason
	ok, err := relExists(tx, "agent_tracking_decision")
	if err != nil || !ok {
		return err
	}
	var n int64
	if err := tx.Raw(`SELECT count(DISTINCT context->>'run_ref') FROM agent_tracking_decision
	                   WHERE workspace_id = ? AND identity_id = ? AND event_time >= ? AND NOT test
	                     AND context->>'link_strength' = ?`,
		ws, identity, now.AddDate(0, 0, -AgentRuntimeWindowDays), TrackingLinkStrong).Scan(&n).Error; err != nil {
		return fmt.Errorf("count proven runs: %w", err)
	}
	out.ProvenRuns, out.ProvenRunsReason = &n, nil
	if n == 0 {
		reason = AttributionNoExecutionID
		out.ProvenRunsReason = &reason
	}
	return nil
}
