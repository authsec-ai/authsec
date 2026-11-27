package platform

import (
	"github.com/gin-gonic/gin"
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
//
// Not yet (second pass, after C7): preview revisions (item 2) and the
// three-part stop state (item 7); listed under "pending_contracts".
func consoleCapabilities(db *gorm.DB) gin.H {
	return gin.H{
		"write_recovery": services.OperationsCapabilities(db),
		"links":          services.ConsoleLinksCapabilities(),
		"event_stream_setup": gin.H{
			"enable": "POST /authsec/discovery/aws/connectors/{id}/event-stream/enable",
			"rotate": "POST /authsec/discovery/aws/connectors/{id}/event-stream/rotate",
			"legacy": "POST /authsec/discovery/aws/connectors/{id}/event-stream (enables or rotates; deprecated)",
			"stages": services.SetupStages,
		},
		"fix_progress": gin.H{"step_statuses": []string{services.RemStepAppliedConfirmed, services.RemStepAppliedNotConfirmed, services.RemStepFailed},
			"recovery": services.RemediationRecoveryOps()},
		"pending_contracts": []string{"preview_revision", "stop_state_three_part"},
	}
}
