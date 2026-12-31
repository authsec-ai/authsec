package platform

import (
	"context"
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/salesforce"
	"github.com/authsec-ai/authsec/internal/vault"
	"github.com/authsec-ai/authsec/services"
)

// salesforceDiscoveryOverride replaces the service in tests.
var salesforceDiscoveryOverride *services.SalesforceDiscovery

// SetSalesforceDiscovery replaces the Salesforce service (tests; nil restores it).
func SetSalesforceDiscovery(s *services.SalesforceDiscovery) { salesforceDiscoveryOverride = s }

// MountSalesforceDiscoveryRoutes registers the routes on an AUTHENTICATED
// discovery group.
func MountSalesforceDiscoveryRoutes(g gin.IRouter, ctl *DiscoveryController, require func(resource, action string) gin.HandlerFunc) {
	g.POST("/salesforce/orgs", require("discovery", "admin"), ctl.ConnectSalesforceOrg)
	g.POST("/salesforce/orgs/:id/sync", require("discovery", "admin"), ctl.SyncSalesforceOrg)
}

func (ctl *DiscoveryController) salesforce() *services.SalesforceDiscovery {
	if salesforceDiscoveryOverride != nil {
		return salesforceDiscoveryOverride
	}
	var vc vault.VaultClient
	if v, err := ctl.vaultClient(); err == nil {
		vc = v
	}
	return services.NewSalesforceDiscovery(ctl.db, vc)
}

// SalesforceConnectRequest is the body for POST /authsec/discovery/salesforce/orgs.
type SalesforceConnectRequest struct {
	DisplayName  string `json:"display_name,omitempty"`
	MyDomain     string `json:"my_domain" binding:"required"`
	ClientID     string `json:"client_id" binding:"required"`
	ClientSecret string `json:"client_secret" binding:"required"`
}

// ConnectSalesforceOrg handles POST /authsec/discovery/salesforce/orgs: checks
// the credential, records the org and reads its agents once. A failed first
// read leaves the org connected and is returned as sync_error.
func (ctl *DiscoveryController) ConnectSalesforceOrg(c *gin.Context) {
	ws, principal, err := ctl.workspace(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	var req SalesforceConnectRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "my_domain, client_id and client_secret are required"})
		return
	}
	svc := ctl.salesforce()
	src, created, err := svc.Connect(c.Request.Context(), ws, principal, services.SalesforceConnectInput{
		DisplayName: req.DisplayName, MyDomain: req.MyDomain, ClientID: req.ClientID, ClientSecret: req.ClientSecret})
	if err != nil {
		salesforceError(c, err)
		return
	}
	status, action := http.StatusOK, "update"
	if created {
		status, action = http.StatusCreated, "create"
	}
	auditAdminMutation(c, ws.String(), action, "discovery_source", src.ID.String(), status, nil,
		gin.H{"kind": src.Kind, "display_name": src.DisplayName, "instance_id": src.InstanceID})

	body := gin.H{"created": created}
	// A closed browser must not cut the first read short.
	if res, serr := svc.Sync(context.WithoutCancel(c.Request.Context()), ws, src.ID); serr != nil {
		body["sync_error"] = serr.Error()
	} else {
		body["sync"] = res
	}
	if now, gerr := ctl.manager().GetSource(ws, src.ID); gerr == nil {
		src = now
	}
	body["source"] = src
	c.JSON(status, body)
}

// SyncSalesforceOrg handles POST /authsec/discovery/salesforce/orgs/:id/sync.
func (ctl *DiscoveryController) SyncSalesforceOrg(c *gin.Context) {
	ws, _, err := ctl.workspace(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	id, err := pathID(c)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	res, err := ctl.salesforce().Sync(context.WithoutCancel(c.Request.Context()), ws, id)
	if err != nil {
		salesforceError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"sync": res})
}

func salesforceError(c *gin.Context, err error) {
	var refused *salesforce.APIError
	status := http.StatusBadGateway
	switch {
	case errors.Is(err, gorm.ErrRecordNotFound):
		status, err = http.StatusNotFound, errors.New("not found")
	case errors.Is(err, services.ErrSalesforceStore):
		status = http.StatusInternalServerError
	case errors.Is(err, services.ErrSalesforceInput):
		status = http.StatusBadRequest
	case errors.Is(err, services.ErrSalesforceVault):
		status = http.StatusServiceUnavailable
	case errors.Is(err, services.ErrSalesforceNameTaken), errors.Is(err, services.ErrSalesforcePaused),
		errors.Is(err, services.ErrSalesforceBusy):
		status = http.StatusConflict
	case errors.As(err, &refused) && refused.Status >= 400 && refused.Status < 500:
		// Not 401 or 403: those would say the caller's own session is refused.
		status = http.StatusUnprocessableEntity
	}
	c.JSON(status, gin.H{"error": err.Error()})
}
