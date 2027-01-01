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
// DECISION L1-1 (PR #114 review): those answers go only to a client that
// names itself in X-AuthSec-Client (iga-console/<version>). Any other client
// -- today's console treats every 2xx as saved -- gets 409
// second_person_required with a sentence (NotApplied) and the id in
// error.detail; the waiting request is still created
// (controllers/platform answerPending).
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
	// NotApplied is the first sentence of the 409 second_person_required a
	// client without X-AuthSec-Client gets while the change waits (DECISION
	// L1-1, controllers/platform answerPending): what did NOT change.
	NotApplied string `json:"-"`
}

// SecondPersonAnswers enumerates every route that can answer "waiting for a
// second person".
var SecondPersonAnswers = []SecondPersonAnswer{
	{"PUT", arV1 + "/alert-settings", ApprovalKindRuleVersion, http.StatusAccepted, "pending_version.id",
		"The alert settings were not changed: loosening them needs a second person's approval."},
	{"POST", arV1 + "/suppressions", ApprovalKindSuppression, http.StatusAccepted, "data.suppression.id",
		"The suppression is not in force: it needs a second person's approval."},
	{"POST", arV1 + "/suppressions/:id/renew", ApprovalKindSuppression, http.StatusAccepted, "data.suppression.id",
		"The suppression was not renewed: renewing it needs a second person's approval."},
	{"POST", arV1 + "/automation-identities", ApprovalKindPendingChange, http.StatusAccepted, "data.pending_change.id",
		"The automation identity was not declared: declaring it needs a second person's approval."},
	{"PUT", arV1 + "/gateways/:id/runtime", ApprovalKindPendingChange, http.StatusAccepted, "data.pending_change.id",
		"The gateway settings were not changed: loosening them needs a second person's approval."},
	{"PUT", igaV1 + "/coverage/capabilities/:id/declare", ApprovalKindCoverageDeclare, http.StatusAccepted, "data.declaration.id",
		"The coverage gap was not declared: declaring it needs a second person's approval."},
	{"PUT", igaV1 + "/audit/retention", ApprovalKindAuditChange, http.StatusAccepted, "data.change.id",
		"The audit retention was not changed: this change needs a second person's approval."},
	{"POST", igaV1 + "/audit/legal-holds/:id/release", ApprovalKindAuditChange, http.StatusAccepted, "data.change.id",
		"The legal hold is still in place: releasing it needs a second person's approval."},
	{"POST", "/authsec/admin/operators/:id/unsuspend", ApprovalKindAuditChange, http.StatusAccepted, "data.change.id",
		"The operator is still suspended: lifting the suspension needs a second person's approval."},
	{"POST", igaV1 + "/snapshots/holds/:id/release", ApprovalKindHistoryChange, http.StatusAccepted, "data.id",
		"The snapshot hold is still in place: releasing it needs a second person's approval."},
	{"POST", igaV1 + "/snapshots/:id/redact", ApprovalKindHistoryChange, http.StatusAccepted, "data.id",
		"The snapshot was not redacted: redacting it needs a second person's approval."},
	{"POST", igaV1 + "/exports", ApprovalKindHistoryChange, http.StatusAccepted, "data.id",
		"The export was not started: a bulk export needs a second person's approval."},
	{"POST", arV1 + "/containments/:id/release", ApprovalKindContainmentRelease, http.StatusOK, "release_request.id",
		"The stop is still in place: releasing it needs a second person's approval."},
	{"POST", arV1 + "/containments/:id/holds/:case/release", ApprovalKindContainmentRelease, http.StatusOK, "data.release_request.id",
		"The case's hold on this stop is still in place: releasing it needs a second person's approval."},
	{"PUT", igaV1 + "/agent-identities/:id/risk-class", ApprovalKindAgentChange, http.StatusOK, "data.pending_change.id",
		"The risk class was not changed: this change needs a second person's approval."},
	{"PUT", igaV1 + "/resources/:id/classification", ApprovalKindAgentChange, http.StatusOK, "data.pending_change.id",
		"The classification was not changed: this change needs a second person's approval."},
	{"PUT", igaV1 + "/classification/crown-jewel-tag", ApprovalKindAgentChange, http.StatusOK, "data.pending_change.id",
		"The crown-jewel tag was not changed: this change needs a second person's approval."},
	{"PUT", arV1 + "/asks/policy", ApprovalKindPendingChange, http.StatusOK, "data.pending_change.id",
		"The ask policy was not changed: loosening it needs a second person's approval."},
	{"POST", igaV1 + "/exposures/:id/accept", ApprovalKindPendingChange, http.StatusOK, "data.pending_change.id",
		"The exposure was not accepted: accepting it needs a second person's approval."},
	{"POST", igaV1 + "/remediations/:id/apply", ApprovalKindPendingChange, http.StatusOK, "data.pending_change.id",
		"The fix was not applied: applying it needs a second person's approval."},
	// SecOps F1: deleting an old key always waits for a second person; a
	// leaked key's rotation is a remediation apply.
	{"POST", igaV1 + "/remediations/:id/old-key/delete", ApprovalKindPendingChange, http.StatusOK, "data.pending_change.id",
		"The old key was not deleted: deleting it needs a second person's approval."},
	{"POST", arV1 + "/leaked-keys/:id/rotate/apply", ApprovalKindPendingChange, http.StatusOK, "data.pending_change.id",
		"The new key was not issued: applying the rotation needs a second person's approval."},
	{"POST", arV1 + "/leaked-keys/:id/delete-old-key", ApprovalKindPendingChange, http.StatusOK, "data.pending_change.id",
		"The old key was not deleted: deleting it needs a second person's approval."},
	// Migration 390: an AI-label correction that hides the AI-only detections.
	{"PUT", arV1 + "/ai-workloads/:id/label-override", ApprovalKindPendingChange, http.StatusOK, "data.pending_change.id",
		"The AI label was not changed: marking an identity not an AI workload needs a second person's approval."},
	{"DELETE", arV1 + "/ai-workloads/:id/label-override", ApprovalKindPendingChange, http.StatusOK, "data.pending_change.id",
		"The AI label was not changed: removing an AI-workload label needs a second person's approval."},
	// Migration 584: a declared policy that allows more, or none.
	{"PUT", arV1 + "/declared-policies/:id", ApprovalKindPendingChange, http.StatusOK, "data.pending_change.id",
		"The declared policy was not changed: allowing more needs a second person's approval."},
	{"POST", arV1 + "/declared-policies/:id/end", ApprovalKindPendingChange, http.StatusOK, "data.pending_change.id",
		"The declared policy is still in force: ending it needs a second person's approval."},
	// SecOps N1: expiring a workspace indicator entry early.
	{"POST", arV1 + "/indicators/:id/expire", ApprovalKindPendingChange, http.StatusAccepted, "data.pending_change.id",
		"The indicator entry was not expired: expiring it needs a second person's approval."},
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
func (r AgentAutomationRequestResult) PendingRef() (string, uuid.UUID, bool) {
	if r.Pending && r.PendingChange.State == pendingState {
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
