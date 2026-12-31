package platform

import (
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/authsec-ai/authsec/services"
)

// selfTrafficMaxRange bounds one self-traffic report.
const selfTrafficMaxRange = 90 * 24 * time.Hour

// GetSelfTraffic handles GET /agent-runtime/tracking/self-traffic
// (discovery:read): how much of the workspace's stored AWS evidence in
// [from, to) is AuthSec's own traffic, by exact ARN (AS-310). Read only.
// from / to are RFC 3339 (default: the last 24 hours; at most 90 days).
func (ctl *AgentEvidenceController) GetSelfTraffic(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	from, ok := optionalTime(c, "from")
	if !ok {
		return
	}
	to, ok := optionalTime(c, "to")
	if !ok {
		return
	}
	end := time.Now().UTC()
	if to != nil {
		end = to.UTC()
	}
	start := end.Add(-24 * time.Hour)
	if from != nil {
		start = from.UTC()
	}
	if !end.After(start) || end.Sub(start) > selfTrafficMaxRange {
		govErrorOut(c, services.GovBadParam("from", "from must be before to, at most 90 days apart."))
		return
	}
	rep, err := services.SelfTrafficReport(c.Request.Context(), ctl.db(), ws, start, end)
	if err != nil {
		govErrorOut(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": rep, "meta": gin.H{"mode": "shadow", "read_only": true}})
}
