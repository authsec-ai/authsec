package platform

import (
	"reflect"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"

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
			"inbox": "/api/iga/v1/approvals", "routes": services.SecondPersonAnswers},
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
