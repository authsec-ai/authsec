package services

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentcontain"
)

// Stop state has three parts (SPEC-authsec-iga-backend.md §5.4 item 7,
// SecOps batch 3 track a4-console, second pass). Every containment in the
// list and the detail carries "stop_state" (additive; the existing fields
// stay):
//
//	effect    the provider effect: requested | applying | applied | partial |
//	          failed | releasing | released (from the containment's state)
//	proof     the proof, by the operation's own rule (C7's scope block, §7.1):
//	          requested | applied | verified_for_scope | inconclusive |
//	          failed | kept, with the rule, the cited evidence ids, the
//	          window and the basis. A stop outside §7.1's three operations
//	          (workload, model, chain ...) says scoped false and keeps its
//	          level's own proof state; it is never a generic "refused call"
//	approval  the release's second person: none | pending | approved |
//	          rejected | withdrawn, from the newest release request, with
//	          its id (the approvals inbox's), break-glass and review due
//
// DECISION A4-16: each part has its own status and none is derived from
// another: a stop can be applied with its proof inconclusive and its
// release pending at once. The approval is the newest release request's
// (an older rejected one stays in the detail's release_requests).

// Stop effect statuses.
const (
	StopEffectRequested = "requested"
	StopEffectApplying  = "applying"
	StopEffectApplied   = "applied"
	StopEffectPartial   = "partial"
	StopEffectFailed    = "failed"
	StopEffectReleasing = "releasing"
	StopEffectReleased  = "released"
	// StopEffectEnded: AuthSec can no longer act on the stop (its
	// integration was removed); what is in AWS was not changed by the end.
	StopEffectEnded = "ended"
)

// StopApprovalNone: no release was requested.
const StopApprovalNone = "none"

// StopState is the three-part state.
type StopState struct {
	Effect   StopEffect   `json:"effect"`
	Proof    StopProof    `json:"proof"`
	Approval StopApproval `json:"approval"`
	// Summary says the effect and the proof apart in plain words (AS-405),
	// e.g. "Applied and confirmed in AWS. No refusal observable for this
	// scope. Not proven by activity." It never calls an unproven stop
	// proven.
	Summary string `json:"summary"`
}

// StopEffect is the provider effect.
type StopEffect struct {
	Status string     `json:"status"`
	Reason *string    `json:"reason"`
	At     *time.Time `json:"at"`
	// ConfirmedInAWS: every step was applied and read back, and the latest
	// read-back found nothing changed (AS-405). It is the effect only,
	// never proof by activity.
	ConfirmedInAWS bool       `json:"confirmed_in_aws"`
	ConfirmedAt    *time.Time `json:"confirmed_at"`
}

// StopProof is the proof by the operation's rule.
type StopProof struct {
	Status string `json:"status"`
	// Scoped: one of §7.1's operations (key, sessions_before, identity),
	// proved by its scope's rule (Rule).
	Scoped       bool       `json:"scoped"`
	Operation    *string    `json:"operation"`
	Rule         *string    `json:"rule"`
	EvidenceIDs  []string   `json:"evidence_ids"`
	WindowEndsAt *time.Time `json:"window_ends_at"`
	Basis        *string    `json:"basis"`
	At           *time.Time `json:"at"`
	// ProofState is the row's proof_state (requested, applied, proven,
	// unproven, cannot_verify, kept); Status above is the scope result.
	ProofState string `json:"proof_state"`
	// ReasonCode says why an unproven stop is not proven, when known:
	// scope_activity_not_observable (cannot_verify: no action of the
	// scope can be observed as a refusal, AS-405).
	ReasonCode *string `json:"reason_code"`
	// Observability is verification.scope_observability when the scope
	// was judged not observable: the actions, what would make it
	// verifiable and the explanation (nil otherwise).
	Observability *agentcontain.ScopeObservability `json:"observability"`
}

// StopApproval is the release's approval.
type StopApproval struct {
	Status           string     `json:"status"`
	ReleaseRequestID *uuid.UUID `json:"release_request_id"`
	RequestedAt      *time.Time `json:"requested_at"`
	DecidedAt        *time.Time `json:"decided_at"`
	BreakGlass       bool       `json:"break_glass"`
	ReviewDueAt      *time.Time `json:"review_due_at"`
}

// stopEffectOf maps the containment's state (pure).
func stopEffectOf(r AgentContainment) StopEffect {
	e := StopEffect{Reason: setupStr(r.StateReason)}
	switch r.State {
	case agentcontain.StateContaining:
		e.Status = StopEffectApplying
	case agentcontain.StateContained:
		e.Status, e.At = StopEffectApplied, utcPtr(r.ContainedAt)
	case agentcontain.StatePartial:
		e.Status, e.At = StopEffectPartial, utcPtr(r.ContainedAt)
	case agentcontain.StateFailed:
		e.Status = StopEffectFailed
	case agentcontain.StateReleasing:
		e.Status = StopEffectReleasing
	case agentcontain.StateReleased:
		e.Status, e.At = StopEffectReleased, utcPtr(r.ReleasedAt)
	case agentcontain.StateEnded:
		e.Status = StopEffectEnded
	default: // previewed, requested
		e.Status = StopEffectRequested
	}
	if r.State == agentcontain.StateContained {
		// Every step was applied and read back (Engine.Apply); the periodic
		// read-back keeps verification.drift empty while nothing changed.
		v := stopVerificationOf(r)
		if len(v.Drift) == 0 {
			e.ConfirmedInAWS, e.ConfirmedAt = true, utcPtr(r.ContainedAt)
			if v.ReadBackAt != nil {
				e.ConfirmedAt = utcPtr(v.ReadBackAt)
			}
		}
	}
	return e
}

// stopVerification is the part of agent_containment.verification the stop
// state reads.
type stopVerification struct {
	ReadBackAt   *time.Time        `json:"read_back_at"`
	Drift        []json.RawMessage `json:"drift"`
	Unverifiable *struct {
		Final      bool   `json:"final"`
		ReasonCode string `json:"reason_code"`
	} `json:"unverifiable"`
	Observability *agentcontain.ScopeObservability `json:"scope_observability"`
}

func stopVerificationOf(r AgentContainment) stopVerification {
	var v stopVerification
	_ = json.Unmarshal(r.Verification, &v)
	return v
}

// stopProofOf is the proof part (pure): the scope block's result and rule
// for §7.1's operations, the level's proof state otherwise.
func stopProofOf(r AgentContainment, scope *StopScopeView) StopProof {
	p := StopProof{EvidenceIDs: append([]string{}, r.ProofEvidenceIDs...), WindowEndsAt: utcPtr(r.ProofWindowEndsAt),
		Basis: setupStr(r.ProofBasis), At: utcPtr(r.VerifiedAt), ProofState: r.ProofState}
	if r.ProofState != agentcontain.ProofProven && r.VerifiedAt == nil {
		v := stopVerificationOf(r)
		if v.Unverifiable != nil && v.Unverifiable.ReasonCode != "" {
			p.ReasonCode = setupStr(v.Unverifiable.ReasonCode)
			if v.Unverifiable.ReasonCode == agentcontain.ReasonScopeNotObservable && v.Observability != nil && !v.Observability.Observable {
				p.Observability = v.Observability
			}
		}
	}
	if scope != nil {
		p.Scoped, p.Status = true, scope.Result
		p.Operation, p.Rule = setupStr(scope.Operation), setupStr(scope.VerifiedWhen)
		return p
	}
	switch r.ProofState {
	case agentcontain.ProofRequested:
		p.Status = ScopeRequested
	case agentcontain.ProofApplied:
		p.Status = ScopeApplied
	case agentcontain.ProofProven:
		p.Status = ScopeVerified
	case agentcontain.ProofKept:
		p.Status = ScopeKept
	default:
		p.Status = ScopeInconclusive
		if r.Effective != nil && !*r.Effective {
			p.Status = ScopeFailed
		}
	}
	return p
}

// stopApprovalOf is the approval part (pure); rr is the newest release
// request, nil when none.
func stopApprovalOf(rr *AgentContainmentReleaseRequest) StopApproval {
	if rr == nil {
		return StopApproval{Status: StopApprovalNone}
	}
	id := rr.ID
	at := rr.RequestedAt.UTC()
	return StopApproval{Status: rr.State, ReleaseRequestID: &id, RequestedAt: &at, DecidedAt: utcPtr(rr.DecidedAt),
		BreakGlass: rr.BreakGlass, ReviewDueAt: utcPtr(rr.ReviewDueAt)}
}

// stopStateOf builds the three parts.
func stopStateOf(r AgentContainment, scope *StopScopeView, newest *AgentContainmentReleaseRequest) *StopState {
	st := &StopState{Effect: stopEffectOf(r), Proof: stopProofOf(r, scope), Approval: stopApprovalOf(newest)}
	st.Summary = stopSummaryOf(r, st.Effect, st.Proof)
	return st
}

// Plain words of the stop summary (AS-405): the effect and the proof are
// said apart, and an unproven stop is never called proven.
const (
	StopTextConfirmed     = "Applied and confirmed in AWS."
	StopTextNotObservable = "No refusal observable for this scope."
	StopTextNotProven     = "Not proven by activity."
	StopTextProven        = "Proven by activity: AWS refused a call in the stop's scope naming its policy."
	StopTextWaiting       = "Not proven by activity yet: waiting for a refusal in the stop's scope."
	StopTextFailed        = "A call in the stop's scope succeeded after it: not effective."

	// A release says nothing about whether the stop worked: each is its own
	// sentence.
	StopTextReleased          = "Released."
	StopTextReleasedProven    = "Effectiveness proven while it was in place."
	StopTextReleasedUnproven  = "Effectiveness unproven."
	StopTextReleasedFailed    = "Not effective: a call in its scope succeeded while it was in place."
	StopTextNewerSessionsMoot = "Calls from sessions issued after the cutoff neither prove nor disprove it."
)

// releasedSummaryOf is the summary of a released stop: that it was released,
// then whether it was shown to work (effective, never the release).
func releasedSummaryOf(r AgentContainment) string {
	switch {
	case r.Effective == nil && r.Level == agentcontain.LevelSessionsBefore:
		return StopTextReleased + " " + StopTextReleasedUnproven + " " + StopTextNewerSessionsMoot
	case r.Effective == nil:
		return StopTextReleased + " " + StopTextReleasedUnproven
	case *r.Effective:
		return StopTextReleased + " " + StopTextReleasedProven
	}
	return StopTextReleased + " " + StopTextReleasedFailed
}

// stopSummaryOf is StopState.Summary (pure).
func stopSummaryOf(r AgentContainment, e StopEffect, p StopProof) string {
	if e.Status == StopEffectReleased {
		return releasedSummaryOf(r)
	}
	var parts []string
	switch {
	case e.ConfirmedInAWS:
		parts = append(parts, StopTextConfirmed)
	case e.Status == StopEffectApplied:
		parts = append(parts, "Applied; the latest read-back found it changed in AWS.")
	case e.Status == StopEffectPartial:
		parts = append(parts, "Partly applied in AWS.")
	default:
		return ""
	}
	switch {
	case r.Effective != nil && !*r.Effective:
		parts = append(parts, StopTextFailed)
	case r.ProofState == agentcontain.ProofProven:
		parts = append(parts, StopTextProven)
	case p.ReasonCode != nil && *p.ReasonCode == agentcontain.ReasonScopeNotObservable:
		parts = append(parts, StopTextNotObservable, StopTextNotProven)
	case r.ProofState == agentcontain.ProofApplied:
		parts = append(parts, StopTextWaiting)
	default:
		parts = append(parts, StopTextNotProven)
	}
	out := parts[0]
	for _, x := range parts[1:] {
		out += " " + x
	}
	return out
}

// newestReleaseRequests reads each containment's newest release request.
func newestReleaseRequests(tx *gorm.DB, ws uuid.UUID, ids []uuid.UUID) (map[uuid.UUID]*AgentContainmentReleaseRequest, error) {
	out := map[uuid.UUID]*AgentContainmentReleaseRequest{}
	if len(ids) == 0 {
		return out, nil
	}
	var rows []AgentContainmentReleaseRequest
	if err := tx.Raw(`SELECT DISTINCT ON (containment_id) * FROM agent_containment_release_request
		WHERE workspace_id = ? AND containment_id IN ? ORDER BY containment_id, requested_at DESC, id DESC`, ws, ids).
		Scan(&rows).Error; err != nil {
		return nil, err
	}
	for i := range rows {
		out[rows[i].ContainmentID] = &rows[i]
	}
	return out, nil
}
