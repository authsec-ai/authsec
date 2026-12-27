package platform

import (
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/authz"
	"github.com/authsec-ai/authsec/middlewares"
	"github.com/authsec-ai/authsec/services"
)

// Overview (SecOps A2, SPEC-authsec-iga-backend.md §7.4), under /api/iga/v1:
//
//	GET /overview   governance:read or discovery:read
//
// What needs a person now: open cases by severity and confidence,
// inconclusive stops, pending approvals, new exposures, silent sources and
// unavailable rules (services/secops_overview.go). Read-only, so no tier
// entry. The workspace is the token's; nothing in the request names one.
// Each part fails closed on its own ({available: false, reason, code});
// the route answers 503 overview_unavailable only when no part is available.

// OverviewController serves the route above.
type OverviewController struct {
	db  func() *gorm.DB
	now func() time.Time
}

// NewOverviewControllerFor builds the controller over the graph controller's
// database.
func NewOverviewControllerFor(g *IGAGraphReadController) *OverviewController {
	return &OverviewController{db: g.db, now: time.Now}
}

// NewOverviewControllerWith builds a controller over db (tests).
func NewOverviewControllerWith(db *gorm.DB) *OverviewController {
	return &OverviewController{db: func() *gorm.DB { return db }, now: time.Now}
}

// MountOverviewRoutes mounts GET /overview on g (the authenticated
// /api/iga/v1 group).
func MountOverviewRoutes(g gin.IRouter, ctl *OverviewController) {
	read := middlewares.RequireAny(authz.Need{Resource: "governance", Action: "read"}, authz.Need{Resource: "discovery", Action: "read"})
	RegisterOverviewRoutes(g, ctl, read)
}

// RegisterOverviewRoutes is the route table (tests mount the same one).
func RegisterOverviewRoutes(g gin.IRouter, ctl *OverviewController, read gin.HandlerFunc) {
	g.GET("/overview", read, ctl.Get)
}

// Get handles GET /overview.
func (ctl *OverviewController) Get(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	if len(c.Request.URL.Query()) > 0 {
		govErrorOut(c, services.GovBadParam("query", "GET /overview takes no parameters."))
		return
	}
	// TENANT-EXEMPT: not a statement: the overview runs every statement in the token workspace's RLS transaction.
	view, down, err := services.Overview(c.Request.Context(), ctl.db(), ws, viewerID(c), ctl.now())
	if err != nil {
		govErrorOut(c, err)
		return
	}
	if down {
		govErrorOut(c, services.ErrOverviewUnavailable(view))
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": view})
}
