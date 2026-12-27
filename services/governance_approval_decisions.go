package services

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// ApprovalDecision is what one person may do with a pending request or a
// break-glass review, by the rule its own route applies (CheckApprover, and a
// fix's planner never approving its own plan). It is advice for the list: the
// route decides again.
type ApprovalDecision struct {
	CanApprove bool `json:"can_approve"`
	// Code is why they can't, as the approve route would answer it; "" when
	// they can.
	Code string `json:"code"`
	// Yours: they requested it, or planned the fix it applies.
	Yours bool `json:"yours"`
	// OtherApprovers is how many other people hold governance:approve and
	// neither requested nor planned it.
	OtherApprovers int `json:"other_approvers"`
}

// pendingChangePlanner is who planned the fix a pending change applies, for
// the two kinds whose approval refuses the planner (applyRemediationChange,
// applyPreparedApproval).
const pendingChangePlanner = `CASE WHEN kind IN ('` + PendingChangeKindRemediation + `', '` + PendingChangeKindPreparedApprv + `') THEN
	    (SELECT f.requested_by FROM agent_remediation f WHERE f.workspace_id = pending_change.workspace_id AND f.id = ` + pendingFixID + `) END`

// releaseConcernsIdentity is the identity a containment release request is about.
const releaseConcernsIdentity = `(SELECT s.identity_id FROM agent_containment s
	    WHERE s.workspace_id = agent_containment_release_request.workspace_id AND s.id = agent_containment_release_request.containment_id)`

// secondPerson is what CheckApprover is told about the request.
func (r approvalRow) secondPerson() []SecondPersonOption {
	opts := []SecondPersonOption{ConcerningCases(uuidOrNil(r.CaseID)), ConcerningIdentities(uuidOrNil(r.ConcernsIdentity))}
	if r.Kind == ApprovalKindAuditChange {
		opts = append(opts, auditChangeSubjects(&AuditChangeView{Kind: r.Subkind, Target: r.Target})...)
	}
	return opts
}

// approvalDecisions is viewer's decision on each row, in the rows' order; nil
// for every row when the caller is not a person.
func approvalDecisions(ctx context.Context, tx *gorm.DB, ws, viewer uuid.UUID, rows []approvalRow) ([]*ApprovalDecision, error) {
	out := make([]*ApprovalDecision, len(rows))
	if viewer == uuid.Nil || len(rows) == 0 {
		return out, nil
	}
	holders, err := WorkspaceUsersHoldingPermission(tx, ws, "governance", "approve")
	if err != nil {
		return nil, err
	}
	for i, r := range rows {
		requester, planner := uuidOrNil(r.RequestedBy), uuidOrNil(r.PlannedBy)
		opts := r.secondPerson()
		d := &ApprovalDecision{Yours: viewer == requester || viewer == planner}
		about := secondPersonOptions(opts)
		for _, h := range holders {
			if h != viewer && h != requester && h != planner && !about.excluded(h) {
				d.OtherApprovers++
			}
		}
		if d.Yours {
			d.Code = GovCodeSelfApproval
		} else if err := CheckApprover(ctx, tx, ws, requester, viewer, opts...); err != nil {
			var refused *GovError
			if !errors.As(err, &refused) {
				return nil, err
			}
			d.Code = refused.Code
		}
		d.CanApprove = d.Code == ""
		out[i] = d
	}
	return out, nil
}
