package platform

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/middlewares"
	"github.com/authsec-ai/authsec/services"
)

// AWSOnboardingRequestController serves the AWS unified onboarding requests
// (wt/CONTRACT-aws-unified.md Part A) under /authsec/discovery/aws.
//
// The event secret appears only in the create and regenerate answers, which
// are sent with Cache-Control: no-store and never audited with it; a replay of
// the same Idempotency-Key answers the view with secret null.
type AWSOnboardingRequestController struct {
	svc func() *services.AWSOnboardingRequestService
}

// NewAWSOnboardingRequestController reads the process-wide service
// (services.InstallAWSOnboardingRequests) on every request.
func NewAWSOnboardingRequestController() *AWSOnboardingRequestController {
	return &AWSOnboardingRequestController{svc: services.AWSOnboardingRequests}
}

func reqFail(c *gin.Context, err error) {
	var ge *services.GovError
	if errors.As(err, &ge) {
		body := gin.H{"success": false, "error": ge.Message, "code": ge.Code}
		if ge.Detail != nil {
			body["detail"] = ge.Detail
		}
		c.JSON(ge.Status, body)
		return
	}
	var oe *services.AWSOnbError
	if errors.As(err, &oe) {
		status := http.StatusServiceUnavailable
		if oe.Code == services.AWSOnbCodeInvalidRegions || oe.Code == services.AWSOnbCodeInvalidHistory {
			status = http.StatusUnprocessableEntity
		}
		c.JSON(status, gin.H{"success": false, "error": oe.Message, "code": oe.Code})
		return
	}
	c.JSON(http.StatusInternalServerError, gin.H{"success": false, "error": "internal error", "code": "internal_error"})
}

// who is the request's actor: the signed-in user when there is one (an
// Idempotency-Key belongs to a person, not to a shared client id).
func (ctl *AWSOnboardingRequestController) who(c *gin.Context) (uuid.UUID, services.AWSReqActor, bool) {
	ws, actor, err := workspaceAndActorFrom(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"success": false, "error": err.Error(), "code": "unauthorized"})
		return uuid.Nil, services.AWSReqActor{}, false
	}
	userID, _ := middlewares.ResolveUserID(c)
	if userID != "" {
		actor = userID
	}
	return ws, services.AWSReqActor{Actor: actor, UserID: userID}, true
}

func (ctl *AWSOnboardingRequestController) service(c *gin.Context) *services.AWSOnboardingRequestService {
	s := ctl.svc()
	if s == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"success": false, "code": services.AWSOnbCodeNotConfigured,
			"error": "automatic AWS onboarding is not configured on this deployment"})
	}
	return s
}

func requestID(c *gin.Context) (uuid.UUID, bool) {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		// A malformed id names no request of this workspace.
		c.JSON(http.StatusNotFound, gin.H{"success": false, "error": "Not found.", "code": "not_found"})
		return uuid.Nil, false
	}
	return id, true
}

// Create handles POST /authsec/discovery/aws/onboarding/requests.
func (ctl *AWSOnboardingRequestController) Create(c *gin.Context) {
	ws, who, ok := ctl.who(c)
	if !ok {
		return
	}
	s := ctl.service(c)
	if s == nil {
		return
	}
	var in services.AWSReqCreateInput
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": "invalid request body: " + err.Error(), "code": services.AWSReqCodeInvalidBody})
		return
	}
	key := strings.TrimSpace(c.GetHeader("Idempotency-Key"))
	res, err := s.Create(c.Request.Context(), ws, who, key, in)
	if err != nil {
		reqFail(c, err)
		return
	}
	c.Header("Cache-Control", "no-store")
	data := gin.H{}
	status := http.StatusCreated
	if res.Replayed {
		status = http.StatusOK
		data["secret"], data["secret_issued"] = nil, res.View.SecretIssued
	} else {
		auditAdminMutation(c, ws.String(), "create_onboarding_request", "aws_onboarding_request", res.View.ID.String(),
			http.StatusCreated, nil, gin.H{"regions": res.View.Regions, "deployment_region": res.View.DeploymentRegion,
				"capabilities": res.View.Capabilities, "history_days": res.View.HistoryDays, "stack_name": res.View.StackName,
				"connector_id": res.View.ConnectorID, "secret_issued": res.View.SecretIssued})
		if res.Secret != "" {
			data["secret"] = res.Secret
		} else {
			data["secret"] = nil
		}
		data["secret_issued"] = res.View.SecretIssued
	}
	c.JSON(status, gin.H{"success": true, "data": flatten(res.View, data), "meta": gin.H{"as_of": time.Now().UTC(), "replayed": res.Replayed}})
}

// flatten returns the view's fields plus secret / secret_issued at the same
// level (contract §A.1: data = view + secret).
func flatten(v services.AWSReqView, extra gin.H) gin.H {
	out := gin.H{}
	b, _ := json.Marshal(v)
	_ = json.Unmarshal(b, &out)
	for k, val := range extra {
		out[k] = val
	}
	return out
}

// Get handles GET /authsec/discovery/aws/onboarding/requests/:id.
func (ctl *AWSOnboardingRequestController) Get(c *gin.Context) {
	ws, who, ok := ctl.who(c)
	if !ok {
		return
	}
	id, ok := requestID(c)
	if !ok {
		return
	}
	s := ctl.service(c)
	if s == nil {
		return
	}
	v, err := s.Get(c.Request.Context(), ws, id, who.UserID)
	if err != nil {
		reqFail(c, err)
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"success": true, "data": v, "meta": gin.H{"as_of": time.Now().UTC()}})
}

// List handles GET /authsec/discovery/aws/onboarding/requests.
func (ctl *AWSOnboardingRequestController) List(c *gin.Context) {
	ws, who, ok := ctl.who(c)
	if !ok {
		return
	}
	s := ctl.service(c)
	if s == nil {
		return
	}
	state := c.DefaultQuery("state", "open")
	if state != "open" && state != "all" {
		c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": "state must be open or all", "code": "invalid_parameter"})
		return
	}
	limit := 20
	if l := c.Query("limit"); l != "" {
		n, err := strconv.Atoi(l)
		if err != nil || n < 1 || n > 50 {
			c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": "limit must be 1..50", "code": "invalid_parameter"})
			return
		}
		limit = n
	}
	views, err := s.List(c.Request.Context(), ws, state, limit, who.UserID)
	if err != nil {
		reqFail(c, err)
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"success": true, "data": views, "meta": gin.H{"as_of": time.Now().UTC(), "state": state}})
}

// Launch handles POST /authsec/discovery/aws/onboarding/requests/:id/launch.
func (ctl *AWSOnboardingRequestController) Launch(c *gin.Context) {
	ws, who, ok := ctl.who(c)
	if !ok {
		return
	}
	id, ok := requestID(c)
	if !ok {
		return
	}
	s := ctl.service(c)
	if s == nil {
		return
	}
	v, err := s.Launch(c.Request.Context(), ws, id, who.UserID)
	if err != nil {
		reqFail(c, err)
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"success": true, "data": v, "meta": gin.H{"as_of": time.Now().UTC()}})
}

// RegenerateSecret handles POST /authsec/discovery/aws/onboarding/requests/:id/secret.
func (ctl *AWSOnboardingRequestController) RegenerateSecret(c *gin.Context) {
	ws, who, ok := ctl.who(c)
	if !ok {
		return
	}
	id, ok := requestID(c)
	if !ok {
		return
	}
	s := ctl.service(c)
	if s == nil {
		return
	}
	v, secret, err := s.RegenerateSecret(c.Request.Context(), ws, id, who.UserID)
	if err != nil {
		reqFail(c, err)
		return
	}
	auditAdminMutation(c, ws.String(), "regenerate_onboarding_secret", "aws_onboarding_request", id.String(),
		http.StatusOK, nil, gin.H{"secret_issued": true})
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"success": true, "data": flatten(*v, gin.H{"secret": secret, "secret_issued": true}),
		"meta": gin.H{"as_of": time.Now().UTC()}})
}

// Cancel handles POST /authsec/discovery/aws/onboarding/requests/:id/cancel.
func (ctl *AWSOnboardingRequestController) Cancel(c *gin.Context) {
	ws, who, ok := ctl.who(c)
	if !ok {
		return
	}
	id, ok := requestID(c)
	if !ok {
		return
	}
	s := ctl.service(c)
	if s == nil {
		return
	}
	v, err := s.Cancel(c.Request.Context(), ws, id, who.UserID)
	if err != nil {
		reqFail(c, err)
		return
	}
	auditAdminMutation(c, ws.String(), "cancel_onboarding_request", "aws_onboarding_request", id.String(),
		http.StatusOK, nil, gin.H{"status": v.Status})
	c.JSON(http.StatusOK, gin.H{"success": true, "data": v, "meta": gin.H{"as_of": time.Now().UTC()}})
}
