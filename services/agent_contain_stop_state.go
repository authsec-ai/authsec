package services

import (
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
}

// StopEffect is the provider effect.
type StopEffect struct {
	Status string     `json:"status"`
	Reason *string    `json:"reason"`
	At     *time.Time `json:"at"`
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
	return e
}

// stopProofOf is the proof part (pure): the scope block's result and rule
// for §7.1's operations, the level's proof state otherwise.
func stopProofOf(r AgentContainment, scope *StopScopeView) StopProof {
	p := StopProof{EvidenceIDs: append([]string{}, r.ProofEvidenceIDs...), WindowEndsAt: utcPtr(r.ProofWindowEndsAt),
		Basis: setupStr(r.ProofBasis), At: utcPtr(r.VerifiedAt)}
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
	return &StopState{Effect: stopEffectOf(r), Proof: stopProofOf(r, scope), Approval: stopApprovalOf(newest)}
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
