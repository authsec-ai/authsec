package platform

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/authsec-ai/authsec/services"
)

// Complete setup (AWS unified onboarding P3; wt/CONTRACT-aws-health.md
// Part U): GET reads the plan; POST takes the person's consent to the
// chargeable stacks and fills their Quick Create links. Neither changes the
// integration: the links are for the customer to launch.

// completeSetupBody is POST .../complete-setup's body (all optional).
type completeSetupBody struct {
	Consent      services.CompleteSetupConsent `json:"consent"`
	LaunchRegion string                        `json:"launch_region"`
	// DNSQueryLogGroupArns (AS-396): set DnsQueryLogGroupArns on the
	// integration stack (log-group ARNs in the connector's account).
	DNSQueryLogGroupArns []string `json:"dns_query_log_group_arns"`
}

// GetCompleteSetup handles GET .../aws/connectors/:id/complete-setup.
func (ctl *AgentRuntimeIngestController) GetCompleteSetup(c *gin.Context) {
	ctl.completeSetup(c, services.CompleteSetupInput{Refresh: queryTrue(c, "refresh"), LaunchRegion: c.Query("launch_region")}, false)
}

// PostCompleteSetup handles POST .../aws/connectors/:id/complete-setup.
func (ctl *AgentRuntimeIngestController) PostCompleteSetup(c *gin.Context) {
	var body completeSetupBody
	if c.Request.ContentLength != 0 {
		if err := c.ShouldBindJSON(&body); err != nil {
			awsP2Error(c, http.StatusBadRequest, "invalid_body", "the body must be {\"consent\": {\"create_trail\": bool, \"enable_guardduty\": bool}, \"launch_region\": string, \"dns_query_log_group_arns\": [string]}", nil)
			return
		}
	}
	ctl.completeSetup(c, services.CompleteSetupInput{Refresh: queryTrue(c, "refresh"), LaunchRegion: body.LaunchRegion, Consent: body.Consent,
		DNSQueryLogGroups: body.DNSQueryLogGroupArns}, true)
}

func (ctl *AgentRuntimeIngestController) completeSetup(c *gin.Context, in services.CompleteSetupInput, audit bool) {
	ws, id, _, ok := ctl.eventStreamTarget(c)
	if !ok {
		return
	}
	if strings.TrimSpace(in.LaunchRegion) != "" {
		if _, err := services.NormalizeLaunchRegion(in.LaunchRegion); err != nil {
			awsP2Error(c, http.StatusUnprocessableEntity, "invalid_parameter", err.Error(), gin.H{"parameter": "launch_region"})
			return
		}
	}
	plan, err := ctl.svc.CompleteSetup(c.Request.Context(), ws, id, in)
	if err != nil {
		var ge *services.GovError
		switch {
		case services.IsCompleteSetupNotFound(err):
			awsP2Error(c, http.StatusNotFound, "not_found", "connector not found", nil)
		case errors.As(err, &ge) && (ge.Code == services.CSCodeTrailNotNeeded || ge.Code == services.CSCodeDetectorNotNeeded ||
			ge.Code == services.CSCodeDNSNeedsIntegration || ge.Code == services.CSCodeInvalidParameter):
			awsP2Error(c, ge.Status, ge.Code, ge.Message, gin.H(ge.Detail))
		default:
			eventStreamError(c, err)
		}
		return
	}
	if audit {
		// What was handed out: the consented links (no secret is in any).
		auditAdminMutation(c, ws.String(), "aws_complete_setup_links", "cloud_connector", id.String(), http.StatusOK, nil,
			gin.H{"consent": in.Consent, "launch_region": plan.LaunchRegion, "actions": actionIDs(plan),
				"dns_query_log_groups": len(in.DNSQueryLogGroups)})
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"success": true, "data": plan, "meta": gin.H{"as_of": time.Now().UTC()}})
}

func actionIDs(p services.CompleteSetupPlan) []string {
	out := []string{}
	for _, a := range append(append([]services.CompleteSetupAction{}, p.Actions...), p.Optional...) {
		out = append(out, a.ID)
	}
	return out
}
