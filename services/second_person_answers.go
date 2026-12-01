package services

import (
	"net/http"
	"strings"

	"github.com/google/uuid"
)

// Second-person answers are explicit (SPEC-authsec-iga-backend.md §5.4 item
// 3, SecOps batch 3 track a4-console).
//
// DECISION A4-9: every route that can leave a change waiting for a second
// person answers, beside its existing body, two top-level fields:
//
//	pending_change_id  the waiting object's id (uuid string), or null when
//	                   nothing waits (applied at once, or break-glass)
//	pending_kind       its approvals-inbox kind (GET /api/iga/v1/approvals
//	                   ?kind=), or null with pending_change_id
//
// The id is the one the approvals inbox lists and the route's own decision
// routes take. The routes keep their statuses (202 where they answered 202;
// the 200 routes keep 200 -- today's console reads them, §5.0) and every
// field they had: the legacy place of the id (LegacyAt) stays. The table
// below is the enumeration; controllers/platform/second_person_contract_test.go
// pins it against the tier map and every 202 written in the tree.

// SecondPersonAnswer is one second-person route.
type SecondPersonAnswer struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	// Kind is the approvals-inbox kind of the waiting object.
	Kind string `json:"kind"`
	// PendingStatus is the answer's status while it waits.
	PendingStatus int `json:"pending_status"`
	// LegacyAt is where the id also is (kept for today's console).
	LegacyAt string `json:"legacy_at"`
}

// SecondPersonAnswers enumerates every route that can answer "waiting for a
// second person".
var SecondPersonAnswers = []SecondPersonAnswer{
	{"PUT", arV1 + "/alert-settings", ApprovalKindRuleVersion, http.StatusAccepted, "pending_version.id"},
	{"POST", arV1 + "/suppressions", ApprovalKindSuppression, http.StatusAccepted, "data.suppression.id"},
	{"POST", arV1 + "/suppressions/:id/renew", ApprovalKindSuppression, http.StatusAccepted, "data.suppression.id"},
	{"PUT", arV1 + "/gateways/:id/runtime", ApprovalKindPendingChange, http.StatusAccepted, "data.pending_change.id"},
	{"PUT", igaV1 + "/coverage/capabilities/:id/declare", ApprovalKindCoverageDeclare, http.StatusAccepted, "data.declaration.id"},
	{"PUT", igaV1 + "/audit/retention", ApprovalKindAuditChange, http.StatusAccepted, "data.change.id"},
	{"POST", igaV1 + "/audit/legal-holds/:id/release", ApprovalKindAuditChange, http.StatusAccepted, "data.change.id"},
	{"POST", "/authsec/admin/operators/:id/unsuspend", ApprovalKindAuditChange, http.StatusAccepted, "data.change.id"},
	{"POST", igaV1 + "/snapshots/holds/:id/release", ApprovalKindHistoryChange, http.StatusAccepted, "data.id"},
	{"POST", igaV1 + "/snapshots/:id/redact", ApprovalKindHistoryChange, http.StatusAccepted, "data.id"},
	{"POST", igaV1 + "/exports", ApprovalKindHistoryChange, http.StatusAccepted, "data.id"},
	{"POST", arV1 + "/containments/:id/release", ApprovalKindContainmentRelease, http.StatusOK, "release_request.id"},
	{"POST", arV1 + "/containments/:id/holds/:case/release", ApprovalKindContainmentRelease, http.StatusOK, "data.release_request.id"},
	{"PUT", igaV1 + "/agent-identities/:id/risk-class", ApprovalKindAgentChange, http.StatusOK, "data.pending_change.id"},
	{"PUT", igaV1 + "/resources/:id/classification", ApprovalKindAgentChange, http.StatusOK, "data.pending_change.id"},
	{"PUT", igaV1 + "/classification/crown-jewel-tag", ApprovalKindAgentChange, http.StatusOK, "data.pending_change.id"},
	{"PUT", arV1 + "/asks/policy", ApprovalKindPendingChange, http.StatusOK, "data.pending_change.id"},
	{"POST", igaV1 + "/exposures/:id/accept", ApprovalKindPendingChange, http.StatusOK, "data.pending_change.id"},
	{"POST", igaV1 + "/remediations/:id/apply", ApprovalKindPendingChange, http.StatusOK, "data.pending_change.id"},
	// SecOps F1: deleting an old key always waits for a second person; a
	// leaked key's rotation is a remediation apply.
	{"POST", igaV1 + "/remediations/:id/old-key/delete", ApprovalKindPendingChange, http.StatusOK, "data.pending_change.id"},
	{"POST", arV1 + "/leaked-keys/:id/rotate/apply", ApprovalKindPendingChange, http.StatusOK, "data.pending_change.id"},
	{"POST", arV1 + "/leaked-keys/:id/delete-old-key", ApprovalKindPendingChange, http.StatusOK, "data.pending_change.id"},
	{"POST", arV1 + "/indicators/:id/expire", ApprovalKindPendingChange, http.StatusAccepted, "data.pending_change.id"},
}

// SecondPersonRoute returns a route's entry (gin's full path).
func SecondPersonRoute(method, fullPath string) (SecondPersonAnswer, bool) {
	for _, a := range SecondPersonAnswers {
		if strings.EqualFold(a.Method, method) && a.Path == fullPath {
			return a, true
		}
	}
	return SecondPersonAnswer{}, false
}

// PendingAnswer is a result that may leave a change waiting for a second
// person: kind and id of the waiting object, ok false when nothing waits.
type PendingAnswer interface {
	PendingRef() (kind string, id uuid.UUID, ok bool)
}

const pendingState = "pending"

// PendingRef implements PendingAnswer.
func (r AgentAlertSettingsChange) PendingRef() (string, uuid.UUID, bool) {
	if r.Pending && r.Version != nil {
		return ApprovalKindRuleVersion, r.Version.ID, true
	}
	return "", uuid.Nil, false
}

// PendingRef implements PendingAnswer.
func (r AgentAlertSuppressionResult) PendingRef() (string, uuid.UUID, bool) {
	if r.Pending && r.Suppression != nil {
		return ApprovalKindSuppression, r.Suppression.ID, true
	}
	return "", uuid.Nil, false
}

// PendingRef implements PendingAnswer.
func (r AgentGatewayRuntimeResult) PendingRef() (string, uuid.UUID, bool) {
	if !r.Applied && r.PendingChange != nil && r.PendingChange.State == pendingState {
		return ApprovalKindPendingChange, r.PendingChange.ID, true
	}
	return "", uuid.Nil, false
}

// PendingRef implements PendingAnswer.
func (r DeclareResult) PendingRef() (string, uuid.UUID, bool) {
	if r.Declaration.State == pendingState {
		return ApprovalKindCoverageDeclare, r.Declaration.ID, true
	}
	return "", uuid.Nil, false
}

// PendingRef implements PendingAnswer.
func (r AuditChangeResult) PendingRef() (string, uuid.UUID, bool) {
	if !r.Applied && r.Change != nil {
		return ApprovalKindAuditChange, r.Change.ID, true
	}
	return "", uuid.Nil, false
}

// PendingRef implements PendingAnswer.
func (r HistoryApproval) PendingRef() (string, uuid.UUID, bool) {
	if r.State == pendingState {
		return ApprovalKindHistoryChange, r.ID, true
	}
	return "", uuid.Nil, false
}

// PendingRef implements PendingAnswer.
func (r AgentContainReleaseOutcome) PendingRef() (string, uuid.UUID, bool) {
	if !r.Applied && r.Request.State == pendingState {
		return ApprovalKindContainmentRelease, r.Request.ID, true
	}
	return "", uuid.Nil, false
}

func agentChangeRef(p *AgentPendingChange) (string, uuid.UUID, bool) {
	if p != nil && p.State == pendingState {
		return ApprovalKindAgentChange, p.ID, true
	}
	return "", uuid.Nil, false
}

// PendingRef implements PendingAnswer.
func (r RiskClassResult) PendingRef() (string, uuid.UUID, bool) {
	return agentChangeRef(r.PendingChange)
}

// PendingRef implements PendingAnswer.
func (r ResourceClassificationResult) PendingRef() (string, uuid.UUID, bool) {
	return agentChangeRef(r.PendingChange)
}

// PendingRef implements PendingAnswer.
func (r CrownJewelTagResult) PendingRef() (string, uuid.UUID, bool) {
	return agentChangeRef(r.PendingChange)
}

func pendingChangeRef(p *PendingChangeView) (string, uuid.UUID, bool) {
	if p != nil && p.State == pendingState {
		return ApprovalKindPendingChange, p.ID, true
	}
	return "", uuid.Nil, false
}

// PendingRef implements PendingAnswer.
func (r AgentAskPolicyResult) PendingRef() (string, uuid.UUID, bool) {
	return pendingChangeRef(r.PendingChange)
}

// PendingRef implements PendingAnswer.
func (r ExposureAcceptResult) PendingRef() (string, uuid.UUID, bool) {
	return pendingChangeRef(r.PendingChange)
}

// PendingRef implements PendingAnswer.
func (r RemediationApplyResult) PendingRef() (string, uuid.UUID, bool) {
	return pendingChangeRef(r.PendingChange)
}
