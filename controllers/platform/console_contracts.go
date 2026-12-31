package platform

import (
	"net/http"
	"reflect"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/middlewares"
	"github.com/authsec-ai/authsec/services"
)

// Contracts the new IGA console relies on (SPEC-authsec-iga-backend.md §5.4,
// SecOps batch 3 track a4-console). /capabilities' "console" block declares
// each one, so the console can tell "this server does not do it yet" from a
// failure:
//
//	write_recovery      item 1: Idempotency-Key on every tiered write and
//	                    GET /api/iga/v1/operations/:key (migration 300)
//	pending_answers     item 3: pending_change_id / pending_kind on every
//	                    second-person route (the enumeration)
//	links               item 4: console links' origin (IGA_UI_ORIGIN, else
//	                    BASE_URL) and the ws parameter
//	event_stream_setup  item 5: enable / rotate routes and GET's setup stages
//	alert_attribution   item 6: the alert detail's attribution block
//	fix_progress        item 8: step status, readback errors, recovery
//	preview_revision    item 2: stop and fix previews carry a revision;
//	                    apply with a stale one is 409 preview_stale
//	stop_state          item 7: effect, proof and approval, each with its status
//
// pending_contracts lists what is not served yet (empty since the second
// pass).
func consoleCapabilities(db *gorm.DB) gin.H {
	return gin.H{
		"write_recovery": services.OperationsCapabilities(db),
		"pending_answers": gin.H{"fields": []string{"pending_change_id", "pending_kind"},
			"inbox": "/api/iga/v1/approvals", "routes": services.SecondPersonAnswers,
			// DECISION L1-1: these answers go only to a client that names
			// itself; any other client gets 409 second_person_required.
			"client_header": middlewares.AuthSecClientHeader,
			"client_values": []string{middlewares.ClientIGAConsole + "/<version>"},
			"without_header": gin.H{"status": http.StatusConflict, "code": services.GovCodeSecondPersonRequired,
				"detail": []string{"pending_change_id", "pending_kind", "inbox"}}},
		"links": services.ConsoleLinksCapabilities(),
		"event_stream_setup": gin.H{
			"enable": "POST /authsec/discovery/aws/connectors/{id}/event-stream/enable",
			"rotate": "POST /authsec/discovery/aws/connectors/{id}/event-stream/rotate",
			"legacy": "POST /authsec/discovery/aws/connectors/{id}/event-stream (enables or rotates; deprecated)",
			"stages": services.SetupStages,
		},
		"alert_attribution": gin.H{"field": "attribution",
			"subject_kinds": []string{services.AlertSubjectAccessKey, services.AlertSubjectSession, services.AlertSubjectPrincipal, services.AlertSubjectUnknown},
			"counts":        []string{"succeeded", "refused", "failed"}},
		"fix_progress": gin.H{"step_statuses": []string{services.RemStepAppliedConfirmed, services.RemStepAppliedNotConfirmed, services.RemStepFailed},
			"recovery": services.RemediationRecoveryOps()},
		"preview_revision": gin.H{"available": services.PreviewRevisionsAvailable(),
			"ttl_seconds": int(services.PreviewRevisionTTL.Seconds()), "required": false,
			// N4 (DECISION N4-7): required from a client naming itself
			// X-AuthSec-Client: iga-console/<v>; optional for today's console.
			"required_for": []string{"iga-console"}, "missing": services.GovCodePreviewRevisionRequired,
			"previews": []string{"POST /api/iga/v1/agent-runtime/containments/preview", "POST /api/iga/v1/remediations", "GET /api/iga/v1/remediations/{id}"},
			"applies":  []string{"POST /api/iga/v1/agent-runtime/containments", "POST /api/iga/v1/remediations/{id}/apply"},
			"stale":    services.GovCodePreviewStale},
		"stop_state": gin.H{"field": "stop_state", "parts": []string{"effect", "proof", "approval"},
			"effect": []string{services.StopEffectRequested, services.StopEffectApplying, services.StopEffectApplied, services.StopEffectPartial,
				services.StopEffectFailed, services.StopEffectReleasing, services.StopEffectReleased},
			"proof": []string{services.ScopeRequested, services.ScopeApplied, services.ScopeVerified, services.ScopeInconclusive,
				services.ScopeFailed, services.ScopeKept},
			"approval": []string{services.StopApprovalNone, "pending", "approved", "rejected", "withdrawn"}},
		"pending_contracts": []string{},
	}
}

// answerPending writes the answer of a route that may leave a change waiting
// for a second person (services.SecondPersonAnswers). It is the only place
// such an answer is written.
//
// DECISION L1-1 (PR #114 review item 1; SPEC-authsec-iga-backend.md §5.0,
// §5.4 item 3): a client that does not name itself in X-AuthSec-Client
// (today's console, which treats any 2xx as saved) is never answered 2xx for
// a change that waits. It gets
//
//	409 {"error": {"code": "second_person_required", "message": <a sentence
//	     saying what did not change and that the request waits>,
//	     "detail": {"pending_change_id", "pending_kind", "inbox"}}}
//
// The waiting request is still created: it is real, it is in the approvals
// inbox, and a second person can approve or reject it there (or the
// requester withdraw it). The 409 says the change did not apply; it does not
// undo the request. A client that names itself (iga-console/<version>) keeps
// A4's answers: the route's status (202 or 200) with pending_change_id and
// pending_kind. An answer where nothing waits (applied, break-glass) is the
// same for every client.
func answerPending(c *gin.Context, status int, body gin.H, data any) {
	body = withPending(c, body, data)
	id, _ := body["pending_change_id"].(string)
	if id == "" || middlewares.GetAuthSecClient(c).ReadsPendingAnswers() {
		c.JSON(status, body)
		return
	}
	route, _ := services.SecondPersonRoute(c.Request.Method, c.FullPath())
	kind, _ := body["pending_kind"].(string)
	c.AbortWithStatusJSON(http.StatusConflict, SecondPersonRequiredError(route, id, kind).Body())
}

// SecondPersonRequiredError is the 409 a client without X-AuthSec-Client
// gets when its change waits for a second person (DECISION L1-1).
func SecondPersonRequiredError(route services.SecondPersonAnswer, id, kind string) *services.GovError {
	msg := route.NotApplied
	if msg == "" {
		msg = "This change was not applied: it needs a second person's approval."
	}
	msg += " Your request is recorded and waits for another person to approve it in the approvals inbox."
	return &services.GovError{Status: http.StatusConflict, Code: services.GovCodeSecondPersonRequired, Message: msg,
		Detail: map[string]any{"pending_change_id": id, "pending_kind": kind, "inbox": "/api/iga/v1/approvals"}}
}

// withPending adds the explicit second-person fields (DECISION A4-9,
// services/second_person_answers.go) to the answer of a second-person route:
// pending_change_id and pending_kind, from data when it is a
// services.PendingAnswer, null when nothing waits. Other routes' answers are
// unchanged.
func withPending(c *gin.Context, body gin.H, data any) gin.H {
	if _, ok := services.SecondPersonRoute(c.Request.Method, c.FullPath()); !ok {
		return body
	}
	body["pending_change_id"], body["pending_kind"] = nil, nil
	if rv := reflect.ValueOf(data); !rv.IsValid() || (rv.Kind() == reflect.Pointer && rv.IsNil()) {
		return body
	}
	if p, ok := data.(services.PendingAnswer); ok {
		if kind, id, waits := p.PendingRef(); waits && id != uuid.Nil {
			body["pending_change_id"], body["pending_kind"] = id.String(), kind
		}
	}
	return body
}
