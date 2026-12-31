package platform

import (
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/authsec-ai/authsec/services"
)

// Watch and detect reads (SPEC-authsec-iga-backend §5.2, §6.4, §6.5; SecOps
// C4), under /api/iga/v1, all read-only (governance:read or discovery:read):
//
//	GET /agent-runtime/access-keys?days=&kind=&principal=&source_ip=&cursor=&limit=
//	GET /agent-runtime/access-keys/:key?days=
//	GET /agent-runtime/evidence/calls?access_key_id= | session_issuer=&session_name=, &from=&to=&cursor=&limit=
//	GET /agent-runtime/guardduty-findings?access_key_id=&limit=
//	GET /agent-runtime/indicators?all=  (the platform feed and the workspace's entries, N1)
//	GET /coverage/rules
//
// The workspace is the token's; another workspace's key, session or finding
// is simply absent (a key with nothing in this workspace is 404).

// RegisterAgentDetectRoutes adds the routes to the evidence route table's
// groups (RegisterAgentEvidenceRoutes calls it).
func RegisterAgentDetectRoutes(ar, cov gin.IRoutes, ctl *AgentEvidenceController, read gin.HandlerFunc) {
	ar.GET("/access-keys", read, ctl.requireSchema, ctl.requireAlerts, ctl.ListAccessKeys)
	ar.GET("/access-keys/:key", read, ctl.requireSchema, ctl.requireAlerts, ctl.GetAccessKey)
	ar.GET("/evidence/calls", read, ctl.requireSchema, ctl.ListEvidenceCalls)
	ar.GET("/guardduty-findings", read, ctl.requireSchema, ctl.requireAlerts, ctl.ListGuardDutyFindings)
	ar.GET("/indicators", read, ctl.requireSchema, ctl.requireAlerts, ctl.ListIndicators)
	cov.GET("/rules", read, ctl.requireSchema, ctl.requireAlerts, ctl.ListRuleCoverage)
}

// requireAlerts answers 503 until the alert schema (150, 164-166, 271-272)
// verifies.
func (ctl *AgentEvidenceController) requireAlerts(c *gin.Context) {
	// TENANT-EXEMPT: the alert schema check reads the Postgres catalog only.
	if err := services.RequireAgentAlerts(ctl.db()); err != nil {
		govErrorOut(c, err)
	}
}

func queryInt(c *gin.Context, name string, lo, hi int) (int, bool) {
	v := c.Query(name)
	if v == "" {
		return 0, true
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < lo || n > hi {
		govErrorOut(c, services.GovBadParam(name, name+" must be between "+strconv.Itoa(lo)+" and "+strconv.Itoa(hi)+"."))
		return 0, false
	}
	return n, true
}

// ListAccessKeys handles GET /agent-runtime/access-keys.
func (ctl *AgentEvidenceController) ListAccessKeys(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	days, ok := queryInt(c, "days", 1, 90)
	if !ok {
		return
	}
	limit, ok := queryInt(c, "limit", 1, 200)
	if !ok {
		return
	}
	f := services.AccessKeyFilter{Days: days, Kind: c.Query("kind"), Principal: c.Query("principal"), SourceIP: c.Query("source_ip")}
	rows, next, err := services.ListAccessKeys(c.Request.Context(), ctl.db(), ws, f, c.Query("cursor"), limit)
	if err != nil {
		govErrorOut(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": rows, "meta": gin.H{"next_cursor": next}})
}

// GetAccessKey handles GET /agent-runtime/access-keys/:key.
func (ctl *AgentEvidenceController) GetAccessKey(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	days, ok := queryInt(c, "days", 1, 90)
	if !ok {
		return
	}
	d, err := services.GetAccessKey(c.Request.Context(), ctl.db(), ws, c.Param("key"), days)
	if err != nil {
		govErrorOut(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": d})
}

// ListEvidenceCalls handles GET /agent-runtime/evidence/calls.
func (ctl *AgentEvidenceController) ListEvidenceCalls(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	f := services.EvidenceCallsFilter{AccessKeyID: c.Query("access_key_id"), SessionIssuer: c.Query("session_issuer"),
		SessionName: c.Query("session_name")}
	var from, to *time.Time
	if from, ok = optionalTime(c, "from"); !ok {
		return
	}
	if to, ok = optionalTime(c, "to"); !ok {
		return
	}
	f.From, f.To = from, to
	limit, ok := queryInt(c, "limit", 1, 500)
	if !ok {
		return
	}
	rows, next, err := services.NewAgentEvidenceService(ctl.db()).ListEvidenceCalls(c.Request.Context(), ws, f, c.Query("cursor"), limit)
	if err != nil {
		govErrorOut(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": rows, "meta": gin.H{"next_cursor": next}})
}

// ListGuardDutyFindings handles GET /agent-runtime/guardduty-findings.
func (ctl *AgentEvidenceController) ListGuardDutyFindings(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	limit, ok := queryInt(c, "limit", 1, 200)
	if !ok {
		return
	}
	rows, err := services.ListGuardDutyFindings(c.Request.Context(), ctl.db(), ws, c.Query("access_key_id"), limit)
	if err != nil {
		govErrorOut(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": rows})
}

// ListIndicators handles GET /agent-runtime/indicators: what R-INDICATOR
// matches for this workspace -- the platform feed (scope "platform") and the
// workspace's own live entries (scope "workspace"; ?all=true adds the ended
// ones). N1-8.
func (ctl *AgentEvidenceController) ListIndicators(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	rows, err := ctl.indicators().List(c.Request.Context(), ws, c.Query("all") == "true")
	if err != nil {
		govErrorOut(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": rows})
}

// ListRuleCoverage handles GET /coverage/rules: each rule's coverage, and in
// runs when each last ran and last matched. A run is known for
// meta.runs_kept_hours.
func (ctl *AgentEvidenceController) ListRuleCoverage(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	now := time.Now().UTC()
	rows, err := services.RuleCoverageList(c.Request.Context(), ctl.db(), ws, now)
	if err != nil {
		govErrorOut(c, err)
		return
	}
	runs, err := services.RuleRuns(c.Request.Context(), ctl.db(), ws, now)
	if err != nil {
		govErrorOut(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": rows, "runs": runs, "meta": gin.H{"runs_kept_hours": int(services.RuleRunsKept.Hours())}})
}
