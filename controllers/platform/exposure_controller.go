package platform

import (
	"errors"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/services"
)

// Exposures (SPEC-authsec-iga-backend.md §6.3; SecOps batch 3, track c6).
// On /api/iga/v1, behind auth, with the §5.2 envelope and the tier guard:
//
//	GET  /exposures?class=&kind=&account=&severity=&status=&limit=  iga:read
//	GET  /exposures?queue=&class=&kind=&account=&severity=&limit=   iga:read (one queue; meta counts every queue)
//	GET  /exposures/cognito                                  iga:read (user and identity pools, the roles they hand out and to whom)
//	GET  /exposures/scans                                    iga:read (each connector's last exposure scan and its coverage)
//	GET  /exposures/:id                                      iga:read (with where it and its fix stand)
//	GET  /exposures/:id/incidents                            iga:read (the incidents that cite a call on its resource)
//	GET  /exposures/:id/history                              iga:read (what happened to it, newest first)
//	POST /exposures/:id/reassess                             iga:admin, tier 1 (read its resource again now)
//	POST /exposures/scan {connector_id}                      iga:admin, tier 1 (scan now through the discovery role)
//	POST /exposures/:id/accept {reason, until?}              governance:author, tier 3 (a second person approves)
//	POST /exposures/:id/reopen {reason?}                     governance:author, tier 1
//
// The fix of each exposure is a remediation (POST /remediations with the
// exposure's fix.remediation_kind and fix.target). The workspace is the
// token's only; another workspace's id is 404.

// ExposureController serves the routes above.
type ExposureController struct{ db func() *gorm.DB }

// NewExposureControllerFor uses the graph controller's database.
func NewExposureControllerFor(g *IGAGraphReadController) *ExposureController {
	return &ExposureController{db: g.db}
}

// NewExposureControllerWith builds the controller over db (tests).
func NewExposureControllerWith(db *gorm.DB) *ExposureController {
	return &ExposureController{db: func() *gorm.DB { return db }}
}

// NewExposureController reads the process database on every request.
func NewExposureController() *ExposureController {
	// TENANT-EXEMPT: not a statement: the handle every service below opens its workspace transaction on.
	return &ExposureController{db: func() *gorm.DB { return config.DB }}
}

// MountExposureRoutes mounts the routes on /api/iga/v1 behind auth.
func MountExposureRoutes(r gin.IRouter, ctl *ExposureController, auth gin.HandlerFunc, require func(resource, action string) gin.HandlerFunc) {
	g := r.Group("/api/iga/v1")
	g.Use(GraphEnvelope(auth), TierGuard())
	RegisterExposureRoutes(g, ctl, GraphRequire(require))
}

// RegisterExposureRoutes is the route table (tests mount the same one).
func RegisterExposureRoutes(g gin.IRoutes, ctl *ExposureController, require func(resource, action string) gin.HandlerFunc) {
	read := require("iga", "read")
	admin := require("iga", "admin")
	author := require("governance", "author")
	g.GET("/exposures", read, ctl.List)
	g.GET("/exposures/cognito", read, ctl.Cognito)
	g.GET("/exposures/scans", read, ctl.Scans)
	g.POST("/exposures/scan", admin, ctl.Scan)
	g.GET("/exposures/:id", read, ctl.Get)
	g.GET("/exposures/:id/incidents", read, ctl.Incidents)
	g.GET("/exposures/:id/history", read, ctl.History)
	g.POST("/exposures/:id/reassess", admin, ctl.Reassess)
	g.POST("/exposures/:id/accept", author, ctl.Accept)
	g.POST("/exposures/:id/reopen", author, ctl.Reopen)
}

func (ctl *ExposureController) actor(c *gin.Context, ws uuid.UUID) (uuid.UUID, error) {
	// TENANT-EXEMPT: humanActor runs its one statement through tenancy.QueryRowContext.
	uid, err := humanActor(c, ctl.db(), ws)
	if err != nil {
		if errors.Is(err, errNotWorkspaceHuman) {
			return uuid.Nil, services.GovForbidden("An exposure decision requires a verified workspace member session.")
		}
		return uuid.Nil, err
	}
	return uuid.Parse(uid)
}

// List handles GET /exposures.
func (ctl *ExposureController) List(c *gin.Context) {
	arCall(c, func(ws uuid.UUID) (any, any, error) {
		if err := arOnlyParams(c, "class", "queue", "kind", "account", "severity", "status", "limit"); err != nil {
			return nil, nil, err
		}
		limit, err := limitParam(c)
		if err != nil {
			return nil, nil, err
		}
		f := services.ExposureFilter{Class: c.Query("class"), Queue: c.Query("queue"), Kind: c.Query("kind"), Account: c.Query("account"),
			Severity: c.Query("severity"), Status: c.Query("status"), Limit: limit}
		if f.Queue != "" {
			// TENANT-EXEMPT: not a statement: the service runs its statements in a workspace transaction under row-level security.
			page, err := services.ListExposureQueue(c.Request.Context(), ctl.db(), ws, f)
			if err != nil {
				return nil, nil, err
			}
			return page.Rows, page.Meta, nil
		}
		// TENANT-EXEMPT: not a statement: the service runs its statements in a workspace transaction under row-level security.
		rows, err := services.ListExposures(c.Request.Context(), ctl.db(), ws, f)
		return rows, nil, err
	})
}

// Get handles GET /exposures/:id.
func (ctl *ExposureController) Get(c *gin.Context) {
	arCall(c, func(ws uuid.UUID) (any, any, error) {
		id, err := aidPathID(c, "id")
		if err != nil {
			return nil, nil, err
		}
		// TENANT-EXEMPT: not a statement: the service runs its statements in a workspace transaction under row-level security.
		v, err := services.GetExposure(c.Request.Context(), ctl.db(), ws, id)
		return v, nil, err
	})
}

// Incidents handles GET /exposures/:id/incidents.
func (ctl *ExposureController) Incidents(c *gin.Context) {
	arCall(c, func(ws uuid.UUID) (any, any, error) {
		id, err := aidPathID(c, "id")
		if err != nil {
			return nil, nil, err
		}
		// TENANT-EXEMPT: not a statement: the service runs its statements in a workspace transaction under row-level security.
		v, err := services.GetExposureIncidents(c.Request.Context(), ctl.db(), ws, id)
		return v, nil, err
	})
}

// History handles GET /exposures/:id/history.
func (ctl *ExposureController) History(c *gin.Context) {
	arCall(c, func(ws uuid.UUID) (any, any, error) {
		id, err := aidPathID(c, "id")
		if err != nil {
			return nil, nil, err
		}
		// TENANT-EXEMPT: not a statement: the service runs its statements in a workspace transaction under row-level security.
		v, err := services.GetExposureHistory(c.Request.Context(), ctl.db(), ws, id)
		return v, nil, err
	})
}

// Reassess handles POST /exposures/:id/reassess.
func (ctl *ExposureController) Reassess(c *gin.Context) {
	arCall(c, func(ws uuid.UUID) (any, any, error) {
		id, err := aidPathID(c, "id")
		if err != nil {
			return nil, nil, err
		}
		actor, err := ctl.actor(c, ws)
		if err != nil {
			return nil, nil, err
		}
		// TENANT-EXEMPT: not a statement: the service runs its statements in a workspace transaction under row-level security.
		v, err := services.RequestExposureReassessment(c.Request.Context(), ctl.db(), ws, id, actor)
		if err != nil {
			return nil, nil, err
		}
		auditAdminMutation(c, ws.String(), "exposure.reassess", "exposure", id.String(), http.StatusOK, nil, map[string]any{"status": v.Status})
		return v, nil, nil
	})
}

// Cognito handles GET /exposures/cognito.
func (ctl *ExposureController) Cognito(c *gin.Context) {
	arCall(c, func(ws uuid.UUID) (any, any, error) {
		if err := arOnlyParams(c); err != nil {
			return nil, nil, err
		}
		// TENANT-EXEMPT: not a statement: the service runs its statements in a workspace transaction under row-level security.
		v, err := services.GetCognitoInventory(c.Request.Context(), ctl.db(), ws)
		return v, nil, err
	})
}

// Scans handles GET /exposures/scans.
func (ctl *ExposureController) Scans(c *gin.Context) {
	arCall(c, func(ws uuid.UUID) (any, any, error) {
		if err := arOnlyParams(c); err != nil {
			return nil, nil, err
		}
		// TENANT-EXEMPT: not a statement: the service runs its statements in a workspace transaction under row-level security.
		v, err := services.ListExposureScanStates(c.Request.Context(), ctl.db(), ws)
		return v, nil, err
	})
}

// Scan handles POST /exposures/scan.
func (ctl *ExposureController) Scan(c *gin.Context) {
	arCall(c, func(ws uuid.UUID) (any, any, error) {
		var b struct {
			ConnectorID *string `json:"connector_id"`
		}
		if err := decodeARBody(c, &b, "connector_id"); err != nil {
			return nil, nil, err
		}
		if b.ConnectorID == nil {
			return nil, nil, services.GovBadParam("connector_id", "connector_id is required.")
		}
		id, err := uuid.Parse(*b.ConnectorID)
		if err != nil {
			return nil, nil, services.GovNotFound()
		}
		// TENANT-EXEMPT: not a statement: the service runs its statements in a workspace transaction under row-level security.
		if err := services.RequestExposureScan(c.Request.Context(), ctl.db(), ws, id, time.Now().UTC()); err != nil {
			return nil, nil, err
		}
		auditAdminMutation(c, ws.String(), "exposure.scan", "cloud_connector", id.String(), http.StatusAccepted, nil, map[string]any{"connector_id": id})
		return map[string]any{"connector_id": id, "requested": true}, nil, nil
	})
}

// Accept handles POST /exposures/:id/accept.
func (ctl *ExposureController) Accept(c *gin.Context) {
	arCall(c, func(ws uuid.UUID) (any, any, error) {
		id, err := aidPathID(c, "id")
		if err != nil {
			return nil, nil, err
		}
		actor, err := ctl.actor(c, ws)
		if err != nil {
			return nil, nil, err
		}
		var b struct {
			Reason *string `json:"reason"`
			Until  *string `json:"until"`
		}
		if err := decodeARBody(c, &b, "reason", "until"); err != nil {
			return nil, nil, err
		}
		reason := ""
		if b.Reason != nil {
			reason = *b.Reason
		}
		var until *time.Time
		if b.Until != nil && *b.Until != "" {
			t, err := time.Parse(time.RFC3339, *b.Until)
			if err != nil {
				return nil, nil, services.GovBadParam("until", "until must be an RFC 3339 time.")
			}
			until = &t
		}
		// TENANT-EXEMPT: not a statement: the service runs its statements in a workspace transaction under row-level security.
		res, err := services.AcceptExposure(c.Request.Context(), ctl.db(), ws, id, actor, reason, until, time.Now().UTC())
		if err != nil {
			return nil, nil, err
		}
		// The pending change's id ties this row to its approval's (SecOps A2).
		var pcID any
		if res.PendingChange != nil {
			pcID = res.PendingChange.ID
		}
		auditAdminMutation(c, ws.String(), "exposure.accept", "exposure", id.String(), http.StatusOK, nil,
			map[string]any{"status": res.Exposure.Status, "break_glass": res.BreakGlass, "until": until, "pending_change_id": pcID})
		return res, nil, nil
	})
}

// Reopen handles POST /exposures/:id/reopen.
func (ctl *ExposureController) Reopen(c *gin.Context) {
	arCall(c, func(ws uuid.UUID) (any, any, error) {
		id, err := aidPathID(c, "id")
		if err != nil {
			return nil, nil, err
		}
		actor, err := ctl.actor(c, ws)
		if err != nil {
			return nil, nil, err
		}
		reason := ""
		if c.Request.ContentLength != 0 {
			var b struct {
				Reason *string `json:"reason"`
			}
			if err := decodeARBody(c, &b, "reason"); err != nil {
				return nil, nil, err
			}
			if b.Reason != nil {
				reason = *b.Reason
			}
		}
		// TENANT-EXEMPT: not a statement: the service runs its statements in a workspace transaction under row-level security.
		v, err := services.ReopenExposure(c.Request.Context(), ctl.db(), ws, id, actor, reason)
		if err != nil {
			return nil, nil, err
		}
		auditAdminMutation(c, ws.String(), "exposure.reopen", "exposure", id.String(), http.StatusOK, nil, map[string]any{"status": v.Status})
		return v, nil, nil
	})
}
