package services

import (
	"context"
	"net/http"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// The built-in reconcilers of write recovery (N4, DECISION N4-4;
// iga_operations_reserve.go holds the rules): they read the containment or
// fix record a needs_reconciliation operation's write changes, in a read
// transaction of the operation's workspace.

// Route patterns of the built-in reconcilers (DECISION N4-4).
const (
	opRouteContainmentRelease = "/api/iga/v1/agent-runtime/containments/:id/release"
	opRouteRemediationApply   = "/api/iga/v1/remediations/:id/apply"
)

func init() {
	RegisterOperationReconciler(http.MethodPost, opRouteContainmentRelease, reconcileContainmentRelease)
	RegisterOperationReconciler(http.MethodPost, opRouteRemediationApply, reconcileRemediationApply)
}

// reconcileContainmentRelease: the release applied when the actor's release
// request, or the containment's own release, dates from the operation's
// start. The request is accepted in one transaction (the restore runs in the
// agent_contain job), so neither means it did not apply.
func reconcileContainmentRelease(_ context.Context, tx *gorm.DB, ws uuid.UUID, op *Operation, params map[string]string) (OperationReconcileResult, error) {
	id, err := uuid.Parse(params["id"])
	actor, aerr := uuid.Parse(op.Actor)
	if err != nil || aerr != nil {
		return OperationReconcileResult{Outcome: OperationReconcileUnknown, Detail: "the containment or the actor is not a uuid"}, nil
	}
	since := op.StartedAt.Add(-time.Second)
	var n int64
	if err := tx.Raw(`SELECT count(*) FROM agent_containment_release_request
		WHERE workspace_id = ? AND containment_id = ? AND requested_by = ? AND requested_at >= ?`, ws, id, actor, since).Scan(&n).Error; err != nil {
		return OperationReconcileResult{}, err
	}
	if n == 0 {
		if err := tx.Raw(`SELECT count(*) FROM agent_containment
			WHERE workspace_id = ? AND id = ? AND release_requested_at >= ?`, ws, id, since).Scan(&n).Error; err != nil {
			return OperationReconcileResult{}, err
		}
	}
	if n > 0 {
		return OperationReconcileResult{Outcome: OperationReconcileApplied, Detail: "a release was requested on the containment after the write started"}, nil
	}
	return OperationReconcileResult{Outcome: OperationReconcileNotApplied, Detail: "no release was requested on the containment after the write started"}, nil
}

// reconcileRemediationApply: applied when the fix's apply_requested_at dates
// from the operation's start; not applied only for a write-mode fix still
// draft, failed or needs_attention and unchanged since the start (its apply
// is one transaction; the run is kicked after it). Anything else -- a pull
// request mode fix, whose apply opens the pull request outside the
// transaction -- cannot be decided from the record.
func reconcileRemediationApply(_ context.Context, tx *gorm.DB, ws uuid.UUID, op *Operation, params map[string]string) (OperationReconcileResult, error) {
	id, err := uuid.Parse(params["id"])
	if err != nil {
		return OperationReconcileResult{Outcome: OperationReconcileUnknown, Detail: "the remediation id is not a uuid"}, nil
	}
	var rows []struct {
		Mode             string
		State            string
		ApplyRequestedAt *time.Time
		UpdatedAt        time.Time
	}
	if err := tx.Raw(`SELECT mode, state, apply_requested_at, updated_at FROM agent_remediation WHERE workspace_id = ? AND id = ?`,
		ws, id).Scan(&rows).Error; err != nil {
		return OperationReconcileResult{}, err
	}
	if len(rows) == 0 {
		return OperationReconcileResult{Outcome: OperationReconcileUnknown, Detail: "the remediation is gone"}, nil
	}
	r, since := rows[0], op.StartedAt.Add(-time.Second)
	switch {
	case r.ApplyRequestedAt != nil && !r.ApplyRequestedAt.Before(since):
		return OperationReconcileResult{Outcome: OperationReconcileApplied, Detail: "the remediation's apply was requested after the write started"}, nil
	case r.Mode == RemediationModeWrite && r.UpdatedAt.Before(since) &&
		(r.State == RemediationDraft || r.State == RemediationFailed || r.State == RemediationNeedsAttention):
		return OperationReconcileResult{Outcome: OperationReconcileNotApplied, Detail: "the remediation is unchanged since the write started"}, nil
	}
	return OperationReconcileResult{Outcome: OperationReconcileUnknown,
		Detail: "the remediation (mode " + r.Mode + ", state " + r.State + ") does not show whether this apply took effect"}, nil
}
