package platform

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/igaread"
	"github.com/authsec-ai/authsec/internal/integrationlifecycle"
	"github.com/authsec-ai/authsec/internal/vault"
	"github.com/authsec-ai/authsec/middlewares"
	"github.com/authsec-ai/authsec/models"
	repositories "github.com/authsec-ai/authsec/repository"
	"github.com/authsec-ai/authsec/services"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

// CloudAWSController is AWS onboarding: the first step of AWS cloud discovery
// and the only one that touches a customer credential.
//
// It lives under /authsec/discovery/aws/* alongside the Kubernetes and GitHub
// channels, not under /connectors. The connector broker is the action
// framework; discovery must not depend on it, which is the same boundary the
// GitHub channel already keeps.
//
// Nothing here discovers anything. It establishes the read-only connection and
// records the cloud_connector row that IAM identity discovery, permissions,
// Bedrock, activity and classification all resolve against.
type CloudAWSController struct {
	db *gorm.DB

	// svc, when set, is the onboarding service every handler uses instead of
	// one built from VAULT_ADDR/VAULT_TOKEN -- the seam that lets the routes be
	// driven through gin with fake AWS and a memory vault.
	svc *services.AWSOnboardingService

	// cursors signs the run-history cursor (IGA_CURSOR_SECRET, as the graph
	// lists do), built on first use.
	cursorsOnce sync.Once
	cursors     *igaread.Reader

	// The Quick Create service is built once: its settings come from the
	// environment and do not change at runtime, and building it per request
	// would throw away the template check's cache on every launch.
	qcOnce sync.Once
	qc     *services.AWSQuickCreateService
	qcErr  error
}

// NewCloudAWSController constructs the controller.
func NewCloudAWSController(db *gorm.DB) *CloudAWSController {
	return &CloudAWSController{db: db}
}

// WithOnboardingService makes every handler use svc. Tests use it; production
// builds the service per request from the environment.
func (ctl *CloudAWSController) WithOnboardingService(svc *services.AWSOnboardingService) *CloudAWSController {
	ctl.svc = svc
	return ctl
}

// authsecPrincipalEnv names the AuthSec AWS principal a customer's trust policy
// must allow. Deployment configuration, not per-workspace: one AuthSec identity
// assumes every customer role, and the ExternalId is what separates them.
const authsecPrincipalEnv = "AUTHSEC_AWS_DISCOVERY_PRINCIPAL_ARN"

// service builds the onboarding service, or explains why it cannot.
func (ctl *CloudAWSController) service() (*services.AWSOnboardingService, error) {
	if ctl.svc != nil {
		return ctl.svc, nil
	}
	addr, token := os.Getenv("VAULT_ADDR"), os.Getenv("VAULT_TOKEN")
	if addr == "" || token == "" {
		// The ExternalId is a shared secret with the customer's trust policy.
		// Without somewhere safe to put it, refuse plainly here rather than fail
		// later with a confusing 500.
		return nil, errors.New("VAULT_ADDR/VAULT_TOKEN not configured; the AWS external id cannot be stored")
	}
	vc, err := vault.NewClient(addr, token)
	if err != nil {
		return nil, err
	}
	return services.NewAWSOnboardingService(ctl.db, vc), nil
}

/* ------------------------------ onboarding kit ---------------------------- */

// GetOnboardingPackage handles GET /authsec/discovery/aws/onboarding.
//
// Returns everything the customer needs to create the read-only role: a freshly
// minted ExternalId, the AuthSec principal their trust policy must name, the
// CloudFormation template itself, and the permission list in a form a security
// reviewer can evaluate.
//
// The ExternalId is minted per call and is NOT stored here. It carries a
// signature over the workspace it was issued to, so it is only usable by this
// tenant, and it becomes real only when it comes back with a role ARN that can
// actually be assumed. A console must therefore hold the value it displayed and
// post that same one back — re-fetching this endpoint mid-flow issues a
// different id and the stack the customer just deployed will not match.
//
// "Not configured" is a 200 with configured:false, not an error: the caller has
// to tell a missing deployment setting apart from a failure, and they lead to
// opposite UI.
func (ctl *CloudAWSController) GetOnboardingPackage(c *gin.Context) {
	workspaceID, _, err := ctl.workspaceAndActor(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}

	principal := strings.TrimSpace(os.Getenv(authsecPrincipalEnv))
	if principal == "" {
		c.JSON(http.StatusOK, gin.H{
			"configured": false,
			"error": "this AuthSec deployment has no AWS discovery principal configured; " +
				"set " + authsecPrincipalEnv + " to the AuthSec IAM principal customers should trust",
		})
		return
	}

	externalID, err := services.MintExternalID(workspaceID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"configured": true,
		"data": gin.H{
			"external_id":           externalID,
			"authsec_principal_arn": principal,
			"template_format":       "cloudformation-yaml",
			"template_version":      awsdiscovery.TemplateVersion,
			"template":              awsdiscovery.CloudFormationTemplate,
			"stack_parameters": gin.H{
				"AuthSecPrincipalArn": principal,
				"ExternalId":          externalID,
			},
			"baseline_managed_policy": awsdiscovery.BaselineManagedPolicy,
			"additional_permissions":  awsdiscovery.AdditionalPermissions(),
			"hard_denies":             awsdiscovery.HardDenies(),
		},
		"automatic":     ctl.automaticBlock(),
		"setup_options": services.AvailableAWSSetup(),
		"meta": gin.H{
			"as_of": time.Now().UTC(),
			"next":  "POST /authsec/discovery/aws/connectors with the stack's RoleArn output and this external_id",
			"note": "the external id is minted per request; display the one returned here " +
				"and post that same value back, do not re-fetch between the two steps",
			"read_only": "the stack creates one IAM role and nothing else; no software is installed in the account",
		},
	})
}

/* ------------------------------ quick create ------------------------------ */

// quickCreate builds the Quick Create service for session requests. Starting
// or reading a session never assumes a role, so no Vault client is needed
// here; the callback worker, which does connect accounts, builds its own.
func (ctl *CloudAWSController) quickCreate() (*services.AWSQuickCreateService, error) {
	ctl.qcOnce.Do(func() {
		cfg, err := services.LoadAWSCallbackConfig()
		if err != nil {
			// Logged once here, not on every GET /aws/onboarding.
			log.Printf("[aws-onb] ALERT automatic AWS onboarding misconfigured: %v", err)
			ctl.qcErr = err
			return
		}
		ctl.qc = services.NewAWSQuickCreateService(nil, config.GetRedisClient(), cfg,
			os.Getenv(authsecPrincipalEnv))
	})
	return ctl.qc, ctl.qcErr
}

// automaticBlock tells the console whether to offer "Launch in AWS", and with
// which regions. enabled:false is not an error: the console shows the manual
// flow.
func (ctl *CloudAWSController) automaticBlock() gin.H {
	qc, err := ctl.quickCreate()
	if err != nil {
		return gin.H{"enabled": false}
	}
	if !qc.Available() {
		return gin.H{"enabled": false}
	}
	cfg := qc.Config()
	regions := cfg.SupportedDeploymentRegions()
	def := regions[0]
	for _, r := range regions {
		if r == "us-east-1" {
			def = r
		}
	}
	return gin.H{
		"enabled":                      true,
		"supported_deployment_regions": regions,
		"default_deployment_region":    def,
		"optin_scan_regions":           cfg.OptInScanRegionList(),
	}
}

// StartOnboardingSession handles POST /authsec/discovery/aws/onboarding/sessions.
//
// Body: {"regions": [...], "deployment_region": "...", "history_days": N}.
// regions are the AWS Regions to scan; deployment_region (optional) is where
// the one stack is created; history_days (optional: 0, 1, 7, 30 or 90, the
// default; the older "history": "import" | "none" is still read) is the past
// activity to import when the stack reports back. Returns the session with
// its Quick Create link. The link carries a fresh ExternalId and is usable
// once, for one hour.
func (ctl *CloudAWSController) StartOnboardingSession(c *gin.Context) {
	workspaceID, actor, err := ctl.workspaceAndActor(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	var in struct {
		Regions          []string `json:"regions"`
		DeploymentRegion string   `json:"deployment_region"`
		HistoryDays      *int     `json:"history_days"`
		History          string   `json:"history"`
	}
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body: " + err.Error()})
		return
	}
	historyDays, err := services.ResolveAWSHistoryDays(in.HistoryDays, in.History)
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error(), "code": services.AWSOnbCodeInvalidHistory})
		return
	}
	qc, err := ctl.quickCreate()
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": err.Error(), "code": services.AWSOnbCodeNotConfigured})
		return
	}
	userID, _ := middlewares.ResolveUserID(c)
	sess, err := qc.StartSessionFor(c.Request.Context(), workspaceID, actor, userID, in.Regions, in.DeploymentRegion, historyDays)
	if err != nil {
		status, body := mapAWSQuickCreateError(err)
		c.JSON(status, body)
		return
	}
	auditAdminMutation(c, workspaceID.String(), "start_onboarding", "aws_onboarding_session",
		sess.ID.String(), http.StatusCreated, nil, gin.H{
			"regions": sess.Regions, "deployment_region": sess.DeploymentRegion, "stack_name": sess.StackName,
			"history_days": historyDays,
		})
	c.JSON(http.StatusCreated, gin.H{
		"success": true,
		"data":    sess.View(),
		"meta": gin.H{
			"as_of": time.Now().UTC(),
			"next":  "open quick_create_url, then poll GET /authsec/discovery/aws/onboarding/sessions/" + sess.ID.String(),
			"note": "the link is single-use and expires at expires_at. If the stack does not report back, " +
				"POST /authsec/discovery/aws/connectors with the stack's RoleArn and this external_id still works",
		},
	})
}

// GetOnboardingSession handles GET /authsec/discovery/aws/onboarding/sessions/:id.
func (ctl *CloudAWSController) GetOnboardingSession(c *gin.Context) {
	workspaceID, actor, err := ctl.workspaceAndActor(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid session id"})
		return
	}
	qc, err := ctl.quickCreate()
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": err.Error(), "code": services.AWSOnbCodeNotConfigured})
		return
	}
	sess, err := qc.GetSession(c.Request.Context(), workspaceID, id)
	if err != nil {
		status, body := mapAWSQuickCreateError(err)
		c.JSON(status, body)
		return
	}
	view := sess.View()
	// The launch link and its ExternalId let whoever opens them connect an AWS
	// account to this workspace — an admin action. This route is readable with
	// discovery:read, so only the user who started the session gets them back;
	// anyone else sees the status and the result. Compared on the user id, not
	// the actor, which can be a workspace-level client id shared by every user.
	userID, _ := middlewares.ResolveUserID(c)
	if !sess.StartedBy(userID, actor) {
		view.QuickCreateURL, view.ExternalID = "", ""
	}
	meta := gin.H{"as_of": time.Now().UTC(), "terminal": sess.Status == services.AWSOnbConnected ||
		sess.Status == services.AWSOnbFailed}
	// SecOps C1: once connected, the next steps of the connect flow -- the
	// scan schedule and the event stream's per-region state -- read live for
	// the session's connector (in the token's workspace only).
	if sess.Status == services.AWSOnbConnected && sess.ConnectorID != nil {
		meta["connect_steps"] = services.ConnectSteps(c.Request.Context(), ctl.db, nil, workspaceID, *sess.ConnectorID)
	}
	c.JSON(http.StatusOK, gin.H{"data": view, "meta": meta})
}

// mapAWSQuickCreateError maps a session error to a status. The code travels
// with every response so the console can show the matching copy.
func mapAWSQuickCreateError(err error) (int, gin.H) {
	if errors.Is(err, services.ErrAWSOnbSessionNotFound) {
		return http.StatusNotFound, gin.H{"error": "onboarding session not found or expired"}
	}
	var oe *services.AWSOnbError
	if errors.As(err, &oe) {
		status := http.StatusServiceUnavailable
		if oe.Code == services.AWSOnbCodeInvalidRegions || oe.Code == services.AWSOnbCodeInvalidHistory {
			status = http.StatusUnprocessableEntity
		}
		return status, gin.H{"error": oe.Message, "code": oe.Code}
	}
	return http.StatusInternalServerError, gin.H{"error": err.Error()}
}

/* -------------------------------- connectors ------------------------------ */

// CreateConnector handles POST /authsec/discovery/aws/connectors.
//
// Assumes the role, reads the account id out of the resulting session, and
// records it. The account is taken from AWS rather than from the request body
// on purpose: it is the connector's identity, and a caller-supplied one could
// disagree with the role it actually points at.
func (ctl *CloudAWSController) CreateConnector(c *gin.Context) {
	workspaceID, actor, err := ctl.workspaceAndActor(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}

	var in services.AWSOnboardInput
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body: " + err.Error()})
		return
	}

	svc, err := ctl.service()
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": err.Error()})
		return
	}

	connector, transition, err := svc.OnboardWithTransition(c.Request.Context(), workspaceID, in, actor)
	created := transition == services.AWSTransitionConnected
	if err != nil {
		// A connector being removed or purged is never reactivated
		// (wt/CONTRACT-lifecycle.md section 4).
		if ge, ok := services.IsLifecycleRefusal(err); ok {
			c.JSON(ge.Status, gin.H{"error": ge.Message, "code": ge.Code, "detail": ge.Detail})
			return
		}
		// The client went away before the probe finished (browser fetch
		// timeout, closed tab). Answering 400 here would log a misleading
		// client error for a request AuthSec failed to finish in time; 499
		// marks it as aborted. The response is usually undeliverable — this
		// status exists so the access log tells aborts apart from real 400s.
		if c.Request.Context().Err() != nil {
			c.JSON(499, gin.H{
				"error":   "request aborted by the client before the AWS probe completed",
				"aborted": true,
			})
			return
		}
		status, body := mapAWSOnboardingError(err)
		c.JSON(status, body)
		return
	}

	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	auditAdminMutation(c, workspaceID.String(), "onboard", "cloud_connector",
		connector.ID.String(), status, nil, connector)

	var reconnect any
	if transition == services.AWSTransitionReconnected {
		reconnect = gin.H{
			"from_state":       "removed",
			"schedule_enabled": true,
			"history": "Monitoring restarts now. What the removal retired comes back only when the next scan sees it again; " +
				"findings, exposures, alerts and cases the removal closed stay closed. The event stream and the enforcement " +
				"and remediation roles stay revoked: set them up again.",
		}
	}
	c.JSON(status, gin.H{
		"success": true,
		"message": awsOnboardMessageFor(transition),
		"data":    newAWSConnectorView(*connector, false),
		"meta": gin.H{
			// connected (a new connector), updated (same id, history and
			// schedule kept) or reconnected (a removed one, same id, explicit
			// recovery): wt/CONTRACT-lifecycle.md section 4.
			"lifecycle_transition": transition,
			"reconnect":            reconnect,
			"as_of":                time.Now().UTC(),
			"verified":             connector.VerifiedAt,
			"note": "the connection is proven but nothing has been discovered yet; " +
				"IAM identity discovery runs as a separate step",
			// SecOps C1: whether scans are scheduled (daily for a new
			// connector) and the event stream step.
			"connect_steps": services.ConnectSteps(c.Request.Context(), ctl.db, nil, workspaceID, connector.ID),
			// Whether monitoring (re)started with this call, from when, and
			// from when past activity is imported (history_days); a
			// re-onboard of a watched connector keeps its start.
			"monitoring": services.AWSMonitoringNoticeFor(connector, created),
		},
	})
}

func awsOnboardMessageFor(transition string) string {
	switch transition {
	case services.AWSTransitionConnected:
		return "AWS account connected"
	case services.AWSTransitionReconnected:
		return "AWS account reconnected: the removed integration is watched again on the same connector"
	}
	// Re-onboarding an account already connected updates the same row. Say so,
	// so an operator who expected a second connector is not left wondering.
	return "AWS account reconnected; the existing connector was updated in place"
}

// ListConnectors handles GET /authsec/discovery/aws/connectors.
func (ctl *CloudAWSController) ListConnectors(c *gin.Context) {
	workspaceID, _, err := ctl.workspaceAndActor(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	rows, err := repositories.NewCloudConnectorRepository(ctl.db).
		List(workspaceID, models.CloudProviderAWS)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	lost := ctl.accessLost(c)
	views := make([]awsConnectorView, 0, len(rows))
	for i := range rows {
		views = append(views, newAWSConnectorView(rows[i], lost[rows[i].ID]))
	}
	c.JSON(http.StatusOK, gin.H{
		"data": views,
		"meta": gin.H{"as_of": time.Now().UTC(), "count": len(views)},
	})
}

// awsConnectorView is a connector as the AWS connector routes answer it
// (DECISION PV-1): Lifecycle is its lifecycle and capabilities, computed
// once (internal/integrationlifecycle; wt/CONTRACT-lifecycle.md). Kept for
// compatibility: State is the connector's RemovalState ("removing",
// "removed", "purging") for a removed connector, else its status, and
// PurgeAvailable is Lifecycle's purge yes/retry. A removed one carries no
// coverage (nothing it read is current). A purged connector has no row (404).
type awsConnectorView struct {
	models.CloudConnector
	State          string                         `json:"state"`
	PurgeAvailable bool                           `json:"purge_available"`
	Lifecycle      integrationlifecycle.Lifecycle `json:"lifecycle"`
}

func newAWSConnectorView(row models.CloudConnector, accessLost bool) awsConnectorView {
	row.DeriveRemovalState()
	l := services.IntegrationLifecycle(&row, accessLost)
	v := awsConnectorView{CloudConnector: row, State: row.Status, Lifecycle: l, PurgeAvailable: l.PurgeAvailable()}
	if row.RemovalState != "" {
		v.State = row.RemovalState
		v.Coverage = json.RawMessage(`{}`)
	}
	return v
}

// accessLost is the /connections access-lost rule for the workspace's AWS
// connectors (best effort: a failed read leaves the status alone to decide).
func (ctl *CloudAWSController) accessLost(c *gin.Context) map[uuid.UUID]bool {
	lost, err := igaread.NewReader(ctl.db, nil).AWSAccessLost(c.Request.Context())
	if err != nil {
		return map[uuid.UUID]bool{}
	}
	return lost
}

// lifecycleGuard refuses action on connector id when its lifecycle does not
// allow it (409 with the lifecycle's code, or 404), answering the request;
// it reports whether the handler may go on.
func (ctl *CloudAWSController) lifecycleGuard(c *gin.Context, ws, id uuid.UUID, action integrationlifecycle.Action) bool {
	_, err := services.RequireAWSIntegration(c.Request.Context(), ctl.db, ws, id, action)
	if err == nil {
		return true
	}
	status, body := mapAWSOnboardingError(err)
	c.JSON(status, body)
	return false
}

// p2LifecycleGuard is lifecycleGuard in the section 5.2 error envelope.
func (ctl *CloudAWSController) p2LifecycleGuard(c *gin.Context, ws, id uuid.UUID, action integrationlifecycle.Action) bool {
	return lifecycleGuardP2(c, ctl.db, ws, id, action)
}

// lifecycleGuardP2 answers a lifecycle refusal in the section 5.2 envelope.
func lifecycleGuardP2(c *gin.Context, db *gorm.DB, ws, id uuid.UUID, action integrationlifecycle.Action) bool {
	_, err := services.RequireAWSIntegration(c.Request.Context(), db, ws, id, action)
	var ge *services.GovError
	switch {
	case err == nil:
		return true
	case errors.Is(err, repositories.ErrCloudConnectorNotFound):
		awsP2Error(c, http.StatusNotFound, "not_found", "connector not found", nil)
	case errors.As(err, &ge):
		awsP2Error(c, ge.Status, ge.Code, ge.Message, gin.H(ge.Detail))
	default:
		awsP2Error(c, http.StatusInternalServerError, "internal_error", "the connector could not be read", nil)
	}
	return false
}

// GetConnector handles GET /authsec/discovery/aws/connectors/:id.
func (ctl *CloudAWSController) GetConnector(c *gin.Context) {
	workspaceID, _, err := ctl.workspaceAndActor(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid connector id"})
		return
	}
	row, err := repositories.NewCloudConnectorRepository(ctl.db).Get(workspaceID, id)
	if err == nil && row.Provider != models.CloudProviderAWS {
		err = repositories.ErrCloudConnectorNotFound
	}
	if err != nil {
		status, body := mapAWSOnboardingError(err)
		c.JSON(status, body)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"data": newAWSConnectorView(*row, ctl.accessLost(c)[row.ID]),
		"meta": gin.H{"as_of": time.Now().UTC()},
	})
}

// VerifyConnector handles POST /authsec/discovery/aws/connectors/:id/verify.
//
// Re-proves an existing connection. A failure is recorded on the row and
// returned; it never removes anything the connector previously discovered,
// because a connection that cannot be used right now says nothing about whether
// what it found still exists.
func (ctl *CloudAWSController) VerifyConnector(c *gin.Context) {
	workspaceID, _, err := ctl.workspaceAndActor(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid connector id"})
		return
	}
	if !ctl.lifecycleGuard(c, workspaceID, id, integrationlifecycle.ActionSetup) {
		return
	}
	svc, err := ctl.service()
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": err.Error()})
		return
	}

	connector, verr := svc.VerifyConnector(c.Request.Context(), workspaceID, id)
	if verr != nil {
		if c.Request.Context().Err() != nil {
			// Same abort distinction as CreateConnector: never log a client
			// going away as a 400 against the connector.
			c.JSON(499, gin.H{
				"error":   "request aborted by the client before the AWS probe completed",
				"aborted": true,
			})
			return
		}
		status, body := mapAWSOnboardingError(verr)
		// The row, when we have it, travels with the error: the console needs to
		// render the connector's new error state, not just a toast.
		if connector != nil {
			body["data"] = connector
		}
		c.JSON(status, body)
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "connection verified",
		"data":    connector,
		"meta":    gin.H{"as_of": time.Now().UTC()},
	})
}

// RevokeConnector handles DELETE /authsec/discovery/aws/connectors/:id:
// remove the integration.
//
// Named for what it does, not for the HTTP verb it answers to: this revokes
// the connection (status revoked, ExternalId purged, schedule off) and then
// ARCHIVES what it discovered (services.ArchiveAWSIntegration: graph retired,
// findings resolved, exposures closed, its cases closed, stream and bindings
// revoked in AuthSec's records). Nothing is deleted -- that is
// POST .../purge -- and nothing in AWS is called. Repeating it is safe: the
// archive of an archived integration changes nothing.
func (ctl *CloudAWSController) RevokeConnector(c *gin.Context) {
	workspaceID, _, err := ctl.workspaceAndActor(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid connector id"})
		return
	}
	// A purging integration is not removed again: its purge finishes it.
	if row, gerr := repositories.NewCloudConnectorRepository(ctl.db).Get(workspaceID, id); gerr == nil &&
		row.RemovalState == models.CloudConnectorPurging {
		if ge := services.LifecycleRefusal(services.IntegrationLifecycle(row, false), integrationlifecycle.ActionSetup, id); ge != nil {
			c.JSON(ge.Status, gin.H{"error": ge.Message, "code": ge.Code, "detail": ge.Detail})
			return
		}
	}
	svc, err := ctl.service()
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": err.Error()})
		return
	}
	// Revoking an already revoked connector changes nothing, so a repeat
	// DELETE goes on to finish a removal whose archive did not commit (the
	// connector reads "removing" until it does; the removal worker also
	// finishes it).
	if err := svc.RevokeConnector(workspaceID, id); err != nil {
		status, body := mapAWSOnboardingError(err)
		c.JSON(status, body)
		return
	}
	// The archive closes everything as the system whoever removed it; the
	// person, when one did, is named on the governance entry.
	archive, aerr := services.ArchiveAWSIntegration(c.Request.Context(), ctl.db, workspaceID, id, requestUserID(c), svc.SecretStore())
	if aerr != nil {
		auditAdminMutation(c, workspaceID.String(), "revoke", "cloud_connector",
			id.String(), http.StatusInternalServerError, nil, gin.H{"archive_error": aerr.Error()})
		log.Printf("[integration] connector %s revoked; archiving failed: %v", id, aerr)
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": "Collection stopped, but closing what the integration found did not finish. It reads \"removing\" until it does; remove it again, or AuthSec finishes it within 15 minutes.",
			"code":  "archive_failed",
		})
		return
	}
	auditAdminMutation(c, workspaceID.String(), "revoke", "cloud_connector",
		id.String(), http.StatusOK, nil, archive)

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "AWS integration removed: collection stopped and what it found was archived",
		"data":    archive,
		"meta": gin.H{
			"as_of": time.Now().UTC(),
			"note": "the read-only role still exists in the customer account; " +
				"deleting the CloudFormation stack is the customer's step. " +
				"What this integration found is archived out of the screens, not deleted: " +
				"the audit log keeps everything, and POST .../purge deletes the collected data. " +
				"Reconnecting the same account before a purge reactivates this same connector; after a purge it is a new one.",
		},
	})
}

// PurgeConnector handles POST /authsec/discovery/aws/connectors/:id/purge:
// delete EVERY row a REMOVED integration collected or derived, its Vault
// secrets and the connector itself; or resume a purge that stopped (state
// purging, also one an older release left unfinished). The body names the
// account id ({"confirm": "<account id>"}); the answer is the purge's
// receipt (wt/CONTRACT-lifecycle.md section 3), which never depends on the
// deleted row. The purge writes its own audit event (connector id, account
// id, actor, counts) in its transaction: the only record that stays.
func (ctl *CloudAWSController) PurgeConnector(c *gin.Context) {
	workspaceID, _, err := ctl.workspaceAndActor(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid connector id"})
		return
	}
	var body struct {
		Confirm string `json:"confirm"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || strings.TrimSpace(body.Confirm) == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "Type the integration's AWS account id as confirm to purge its data.",
			"code":  services.IntegrationCodeConfirmMismatch,
		})
		return
	}
	// No secret store (VAULT_ADDR/VAULT_TOKEN unset, or the client cannot be
	// built): the purge decides. It refuses (503 secret_store_unavailable,
	// state purging) while secrets of the integration are owed, and goes on
	// when none is (a deployment that never had Vault). Never skipped.
	var secrets services.SecretDeleter
	if svc, serr := ctl.service(); serr == nil {
		secrets = svc.SecretStore()
	} else {
		log.Printf("[integration] purge of connector %s: no secret store: %v", id, serr)
	}
	audit := services.AuditActor{RequestID: c.GetString("request_id"), Method: c.Request.Method, Path: c.Request.URL.Path,
		ClientIP: c.ClientIP(), UserAgent: c.GetHeader("User-Agent")}
	res, err := services.PurgeAWSIntegration(c.Request.Context(), ctl.db, workspaceID, id, services.IntegrationPurgeOptions{
		Actor: requestUserID(c), Confirm: body.Confirm, Secrets: secrets, Audit: audit})
	if err != nil {
		var ge *services.GovError
		switch {
		case errors.Is(err, repositories.ErrCloudConnectorNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": "connector not found", "code": "not_found"})
		case errors.As(err, &ge):
			c.JSON(ge.Status, gin.H{"error": ge.Message, "code": ge.Code, "detail": ge.Detail})
		default:
			log.Printf("[integration] purge of connector %s failed: %v", id, err)
			c.JSON(http.StatusInternalServerError, gin.H{
				"error":  "The purge did not finish; it reads purging. Try again, or AuthSec finishes it within 15 minutes.",
				"code":   services.IntegrationCodePurgeFailed,
				"detail": gin.H{"connector_id": id}})
		}
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true, "data": res, "meta": gin.H{"as_of": time.Now().UTC()}})
}

// requestUserID is the signed-in person making the request, or nil for an
// automation client (no user id that is a uuid).
func requestUserID(c *gin.Context) *uuid.UUID {
	s, err := middlewares.ResolveUserID(c)
	if err != nil {
		return nil
	}
	u, err := uuid.Parse(s)
	if err != nil {
		return nil
	}
	return &u
}

/* ------------------------------ identity scan ----------------------------- */

// ScanIAM handles POST /authsec/discovery/aws/connectors/:id/scan.
//
// Reads the IAM identity foundation — roles, users, access keys and the policy
// documents attached to each — and writes cloud_identity and cloud_secret.
//
// The scan runs in the background and this returns 202. A full IAM read on a
// large account is thousands of calls under a retrying client, which outlives
// any sensible proxy timeout; running it inline is the mistake migration 007
// documents fixing for the GitHub channel, and there is no reason to repeat it
// here.
//
// The durable record is the connector's own coverage blob, written as the scan
// proceeds — so the report survives a page refresh, and poll is just a GET of
// the connector.
func (ctl *CloudAWSController) ScanIAM(c *gin.Context) {
	workspaceID, actor, err := ctl.workspaceAndActor(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid connector id"})
		return
	}
	svc, err := ctl.service()
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": err.Error()})
		return
	}

	// Validate up front what can be validated, so an unusable connector is a
	// 4xx here rather than a failed scan someone has to go and find.
	connector, err := svc.Connector(workspaceID, id)
	if err != nil {
		status, body := mapAWSOnboardingError(err)
		c.JSON(status, body)
		return
	}
	if ge := services.LifecycleRefusal(services.IntegrationLifecycle(connector, false), integrationlifecycle.ActionScan, id); ge != nil {
		c.JSON(ge.Status, gin.H{"error": ge.Message, "code": ge.Code, "detail": ge.Detail})
		return
	}

	// ENQUEUE, do not execute.
	//
	// This used to start a `go func()` and return 202. Three things followed,
	// all customer-visible: a backend restart lost the run with nothing
	// recording it had been in flight; two requests raced and whichever
	// finished last reconciled away the other's rows; and a worker everyone had
	// given up on could still publish results older than the run replacing it.
	//
	// A row in cloud_scan_run fixes all three, because it gives the scan an
	// owner, a lease and a fence token. The worker picks it up.
	run, err := repositories.NewCloudScanRunRepository(ctl.db).
		Enqueue(workspaceID, id, "manual")
	if err != nil {
		if errors.Is(err, repositories.ErrScanAlreadyLive) {
			// Not an error the operator caused, and not something a retry
			// improves: report the run already in flight so the console can
			// follow it instead of queueing a duplicate.
			live, _ := repositories.NewCloudScanRunRepository(ctl.db).Latest(workspaceID, id)
			body := gin.H{
				"error": "a scan is already queued or running for this connection",
			}
			if live != nil {
				body["meta"] = gin.H{"run_id": live.ID, "status": live.Status,
					"requested_at": live.RequestedAt}
			}
			c.JSON(http.StatusConflict, body)
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	auditAdminMutation(c, workspaceID.String(), "scan", "cloud_connector",
		id.String(), http.StatusAccepted, nil, gin.H{"surface": "iam", "actor": actor})

	c.JSON(http.StatusAccepted, gin.H{
		"success": true,
		"message": "scan queued",
		"meta": gin.H{
			"as_of":  time.Now().UTC(),
			"run_id": run.ID,
			"status": run.Status,
			"poll":   "/authsec/discovery/aws/scan-runs/" + run.ID.String(),
			"note": "the scan is QUEUED, not finished. Poll the run and wait for " +
				"status 'published' -- that is the only state in which the " +
				"inventory reflects this pass. A connector whose coverage.status " +
				"stops saying 'running' has not necessarily finished: coverage is " +
				"written after publication. 'partial' coverage means at least one " +
				"surface was denied or throttled and the inventory is not an " +
				"all-clear.",
			"writes": []string{
				"cloud_identity", "cloud_secret",
				"cloud_assume_edge", "cloud_permission", "cloud_resource",
				"cloud_workload", "cloud_usage",
			},
		},
	})
}

// ListIdentities handles GET /authsec/discovery/aws/identities.
func (ctl *CloudAWSController) ListIdentities(c *gin.Context) {
	workspaceID, _, err := ctl.workspaceAndActor(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	filter := repositories.CloudIdentityFilter{
		Kind:   c.Query("kind"),
		Limit:  atoiDefault(c.Query("limit"), 100),
		Offset: atoiDefault(c.Query("offset"), 0),
	}
	if raw := c.Query("connector_id"); raw != "" {
		cid, err := uuid.Parse(raw)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid connector_id"})
			return
		}
		filter.ConnectorID = &cid
	}

	rows, total, err := repositories.NewCloudIdentityRepository(ctl.db).
		ListIdentities(workspaceID, filter)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"data": rows,
		"meta": gin.H{
			"as_of": time.Now().UTC(), "total": total,
			"limit": filter.Limit, "offset": filter.Offset,
			"note": "these are candidate identities, not agents. Nothing here asserts " +
				"that an identity belongs to an AI agent; classification is a later step",
		},
	})
}

// ListSecrets handles GET /authsec/discovery/aws/secrets.
//
// Metadata only. There is no column behind this endpoint that could hold a
// secret value, so there is nothing here to redact.
func (ctl *CloudAWSController) ListSecrets(c *gin.Context) {
	workspaceID, _, err := ctl.workspaceAndActor(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	identityID, err := parseOptionalUUID(c.Query("identity_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid identity_id"})
		return
	}
	connectorID, err := parseOptionalUUID(c.Query("connector_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid connector_id"})
		return
	}
	filter := repositories.CloudSecretFilter{
		IdentityID:  identityID,
		ConnectorID: connectorID,
		Limit:       atoiDefault(c.Query("limit"), 100),
		Offset:      atoiDefault(c.Query("offset"), 0),
	}

	rows, total, err := repositories.NewCloudIdentityRepository(ctl.db).ListSecrets(workspaceID, filter)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"data": rows,
		"meta": gin.H{
			"as_of": time.Now().UTC(), "total": total,
			"limit": filter.Limit, "offset": filter.Offset,
			"ordering": "oldest first — age is the finding",
			"note":     "key identifiers and dates only; no secret value is read or stored",
		},
	})
}

/* ------------------------- permissions and resources ----------------------- */

// ListAssumeEdges handles GET /authsec/discovery/aws/assume-edges.
//
// Optionally scoped to one identity_id, which is the console's actual use
// case: "who may become this role" rendered on the identity's own detail page.
func (ctl *CloudAWSController) ListAssumeEdges(c *gin.Context) {
	workspaceID, _, err := ctl.workspaceAndActor(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	identityID, err := parseOptionalUUID(c.Query("identity_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid identity_id"})
		return
	}
	connectorID, err := parseOptionalUUID(c.Query("connector_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid connector_id"})
		return
	}
	filter := repositories.CloudPermissionFilter{
		IdentityID:  identityID,
		ConnectorID: connectorID,
		Limit:       atoiDefault(c.Query("limit"), 100),
		Offset:      atoiDefault(c.Query("offset"), 0),
	}
	rows, total, err := repositories.NewCloudPermissionRepository(ctl.db).ListAssumeEdges(workspaceID, filter)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"data": rows,
		"meta": gin.H{
			"as_of": time.Now().UTC(), "total": total,
			"limit": filter.Limit, "offset": filter.Offset,
			"note": "who may assume this identity, and how. subject_kind=identity or " +
				"external_account means this role can be assumed from outside AuthSec's own view",
		},
	})
}

// ListPermissions handles GET /authsec/discovery/aws/permissions.
func (ctl *CloudAWSController) ListPermissions(c *gin.Context) {
	workspaceID, _, err := ctl.workspaceAndActor(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	identityID, err := parseOptionalUUID(c.Query("identity_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid identity_id"})
		return
	}
	connectorID, err := parseOptionalUUID(c.Query("connector_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid connector_id"})
		return
	}
	filter := repositories.CloudPermissionFilter{
		IdentityID:  identityID,
		ConnectorID: connectorID,
		Limit:       atoiDefault(c.Query("limit"), 100),
		Offset:      atoiDefault(c.Query("offset"), 0),
	}
	rows, total, err := repositories.NewCloudPermissionRepository(ctl.db).ListPermissions(workspaceID, filter)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"data": rows,
		"meta": gin.H{
			"as_of": time.Now().UTC(), "total": total,
			"limit": filter.Limit, "offset": filter.Offset,
			"note": "derivation=granted only -- these are policy statements, not computed " +
				"effective access. scope_kind=account_wide or prefix means resource_id is " +
				"deliberately null, not missing",
		},
	})
}

// ListResources handles GET /authsec/discovery/aws/resources.
func (ctl *CloudAWSController) ListResources(c *gin.Context) {
	workspaceID, _, err := ctl.workspaceAndActor(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	connectorID, err := parseOptionalUUID(c.Query("connector_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid connector_id"})
		return
	}
	filter := repositories.CloudPermissionFilter{
		ConnectorID: connectorID,
		Limit:       atoiDefault(c.Query("limit"), 100),
		Offset:      atoiDefault(c.Query("offset"), 0),
	}
	rows, total, err := repositories.NewCloudPermissionRepository(ctl.db).ListResources(workspaceID, filter)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"data": rows,
		"meta": gin.H{
			"as_of": time.Now().UTC(), "total": total,
			"limit": filter.Limit, "offset": filter.Offset,
			"note": "a resource exists here only because a permission statement named it; " +
				"this is not an inventory of everything in the account",
		},
	})
}

// ListWorkloads handles GET /authsec/discovery/aws/workloads.
//
// The compute that runs as a discovered identity. Filterable by identity so a
// console can answer "what actually runs as this role", which is the question
// that makes a role's permissions actionable.
func (ctl *CloudAWSController) ListWorkloads(c *gin.Context) {
	workspaceID, _, err := ctl.workspaceAndActor(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	identityID, err := parseOptionalUUID(c.Query("identity_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid identity_id"})
		return
	}
	connectorID, err := parseOptionalUUID(c.Query("connector_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid connector_id"})
		return
	}
	filter := repositories.CloudWorkloadFilter{
		IdentityID:  identityID,
		ConnectorID: connectorID,
		Limit:       atoiDefault(c.Query("limit"), 100),
		Offset:      atoiDefault(c.Query("offset"), 0),
	}
	rows, total, err := repositories.NewCloudWorkloadRepository(ctl.db).ListWorkloads(workspaceID, filter)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	// Unattributed compute is the finding a console should surface, so it is
	// counted here rather than left for the caller to derive. Counted over
	// THIS page only -- with total now paginated, a caller wanting the
	// unattributed count across every workload must page through and sum, the
	// same as any other cross-page aggregate.
	unattributed := 0
	byKind := map[string]int{}
	for _, w := range rows {
		byKind[w.RuntimeKind]++
		if w.IdentityID == nil {
			unattributed++
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"data": rows,
		"meta": gin.H{
			"as_of": time.Now().UTC(), "total": total,
			"limit": filter.Limit, "offset": filter.Offset,
			"by_runtime_kind": byKind,
			"unattributed":    unattributed,
			"note": "a workload is compute that RUNS AS an identity, not an identity itself. " +
				"identity_id null means the role it names was not discovered -- compute " +
				"nobody can attribute, which is a finding rather than missing data. " +
				"Whether a workload is an agent is a separate judgement this table does not make. " +
				"by_runtime_kind and unattributed are counted over this page only, not the total.",
		},
	})
}

// ListUsageSummary handles GET /authsec/discovery/aws/usage/summary.
//
// One row per identity: how many services it is reported against, and how many
// of those it has never used. The inventory's "which identities have unused
// access" question, answered where the rows already are.
//
// Separate from ListUsage rather than a mode of it, because it answers a
// different question at a different grain. ListUsage is the per-identity drill
// -down and stays paged; this is the whole-account aggregate and is NOT paged:
// it returns one row per identity, so its size tracks the identity count (102
// in the lab account) rather than the usage count (~9,500 there). Paging it
// would reintroduce the client-side page walk this replaces, which is what
// made the inventory report floors instead of totals.
func (ctl *CloudAWSController) ListUsageSummary(c *gin.Context) {
	workspaceID, _, err := ctl.workspaceAndActor(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	connectorID, err := parseOptionalUUID(c.Query("connector_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid connector_id"})
		return
	}
	rows, err := repositories.NewCloudWorkloadRepository(ctl.db).UsageSummary(workspaceID, connectorID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"data": rows,
		"meta": gin.H{
			"as_of": time.Now().UTC(), "identities": len(rows),
			"note": "one row per identity that has ANY usage row; an identity absent " +
				"here had none reported, which is not the same as having used " +
				"everything. never_used counts services AWS reports were never " +
				"accessed in its tracking window. Unpaged by design: the row count " +
				"is the identity count, not the usage count.",
		},
	})
}

// ListUsage handles GET /authsec/discovery/aws/usage.
//
// Whether an identity actually exercised a service, as opposed to merely being
// permitted to.
func (ctl *CloudAWSController) ListUsage(c *gin.Context) {
	workspaceID, _, err := ctl.workspaceAndActor(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	identityID, err := parseOptionalUUID(c.Query("identity_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid identity_id"})
		return
	}
	connectorID, err := parseOptionalUUID(c.Query("connector_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid connector_id"})
		return
	}
	filter := repositories.CloudWorkloadFilter{
		IdentityID:  identityID,
		ConnectorID: connectorID,
		Limit:       atoiDefault(c.Query("limit"), 100),
		Offset:      atoiDefault(c.Query("offset"), 0),
	}
	rows, total, err := repositories.NewCloudWorkloadRepository(ctl.db).ListUsage(workspaceID, filter)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	// A null last_used_at is the actionable row -- the service this identity is
	// permitted to use and never has. Counted over this page only, same
	// caveat as ListWorkloads' unattributed count.
	neverUsed := 0
	for _, u := range rows {
		if u.LastUsedAt == nil {
			neverUsed++
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"data": rows,
		"meta": gin.H{
			"as_of": time.Now().UTC(), "total": total,
			"limit": filter.Limit, "offset": filter.Offset,
			"never_accessed": neverUsed,
			"note": "the grain is one row per (identity, service) because that is the grain " +
				"AWS reports -- it can say 'never touched S3', not 'used GetObject but " +
				"never PutObject'. last_used_at null means AWS reports the service was " +
				"never accessed in its tracking window; a service that could not be read " +
				"produces no row at all",
		},
	})
}

// ListObservations handles GET /authsec/discovery/aws/observations.
//
// The read path for evidence: why a cloud_* row exists, or -- for a
// subject-less fact like an AgentCore Workload Identity -- what was observed
// even though nothing in inventory names it. Filterable by exactly one
// subject (identity_id, permission_id, resource_id or workload_id) and by
// source_api, which is how CloudTrail activity, credential-report facts and
// resource-policy denies are told apart from each other and from everything
// else a scan recorded against the same subject.
//
// No connector_id filter: an observation already carries connector_id, but a
// caller asking "why do I believe this identity/resource/workload" has
// already picked the row and therefore already knows which connector it
// came from. Adding the filter would duplicate what the subject filter
// already narrows to.
func (ctl *CloudAWSController) ListObservations(c *gin.Context) {
	workspaceID, _, err := ctl.workspaceAndActor(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	identityID, err := parseOptionalUUID(c.Query("identity_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid identity_id"})
		return
	}
	permissionID, err := parseOptionalUUID(c.Query("permission_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid permission_id"})
		return
	}
	resourceID, err := parseOptionalUUID(c.Query("resource_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid resource_id"})
		return
	}
	workloadID, err := parseOptionalUUID(c.Query("workload_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid workload_id"})
		return
	}
	filter := repositories.CloudObservationFilter{
		IdentityID:   identityID,
		PermissionID: permissionID,
		ResourceID:   resourceID,
		WorkloadID:   workloadID,
		SourceAPI:    c.Query("source_api"),
		Limit:        atoiDefault(c.Query("limit"), 100),
		Offset:       atoiDefault(c.Query("offset"), 0),
	}
	rows, total, err := repositories.NewCloudObservationRepository(ctl.db).ListObservations(workspaceID, filter)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"data": rows,
		"meta": gin.H{
			"as_of": time.Now().UTC(), "total": total,
			"limit": filter.Limit, "offset": filter.Offset,
			"note": "sanitized_facts is what AWS said, after redaction -- never a raw " +
				"response, and never a secret value. A row with every subject column " +
				"null is not an error: it is evidence with no inventory row to attach " +
				"to, such as an AgentCore Workload Identity.",
		},
	})
}

func parseOptionalUUID(raw string) (*uuid.UUID, error) {
	if raw == "" {
		return nil, nil
	}
	id, err := uuid.Parse(raw)
	if err != nil {
		return nil, err
	}
	return &id, nil
}

func atoiDefault(raw string, def int) int {
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return def
	}
	return n
}

func (ctl *CloudAWSController) workspaceAndActor(c *gin.Context) (uuid.UUID, string, error) {
	return workspaceAndActorFrom(c)
}

/* ------------------------------ error mapping ----------------------------- */

// mapAWSOnboardingError turns a service error into a status and a body that
// tells the operator whose problem it is.
//
// The distinction is the point. "AWS refused the assume" is something the
// customer fixes in their own account and must not read as an AuthSec outage;
// "AuthSec has no AWS credentials" is the opposite and must not be shown to a
// customer as a mistake they made.
func mapAWSOnboardingError(err error) (int, gin.H) {
	var ge *services.GovError
	switch {
	case errors.As(err, &ge):
		return ge.Status, gin.H{"error": ge.Message, "code": ge.Code, "detail": ge.Detail}

	case errors.Is(err, repositories.ErrCloudConnectorNotFound):
		return http.StatusNotFound, gin.H{"error": "connector not found"}

	case errors.Is(err, services.ErrExternalIDUnreadable):
		// AuthSec's own secrets store, not the caller's input: never a 400.
		return http.StatusInternalServerError, gin.H{
			"error":      err.Error(),
			"error_code": services.ConnErrExternalIDUnreadable,
			"fault":      "authsec",
		}

	case errors.Is(err, services.ErrExternalIDNotIssued):
		return http.StatusBadRequest, gin.H{
			"error": err.Error(),
			"hint": "start onboarding again from this workspace and use the external id it returns; " +
				"an external id issued to another workspace cannot be used here",
		}

	case errors.Is(err, services.ErrAWSProbeTimeout):
		return http.StatusGatewayTimeout, gin.H{
			"error": err.Error(),
			"hint": "AuthSec's assume-role probe got no answer from AWS in time; " +
				"try again, and if it persists check that this deployment's network path to STS is healthy",
			"fault": "aws",
		}

	case errors.Is(err, awsdiscovery.ErrNotAssumable):
		return http.StatusBadRequest, gin.H{
			"error": err.Error(),
			"hint": "check three things in the customer account: the stack finished creating, " +
				"the ExternalId in the trust policy matches the one issued, and the trust policy " +
				"names the AuthSec principal shown during onboarding",
			"fault": "customer_account",
		}

	case errors.Is(err, awsdiscovery.ErrThrottled):
		return http.StatusTooManyRequests, gin.H{
			"error": err.Error(),
			"hint":  "AWS throttled the request after retries; try again shortly",
			"fault": "aws",
		}

	case errors.Is(err, awsdiscovery.ErrNoBaseCredentials):
		return http.StatusInternalServerError, gin.H{
			"error": err.Error(),
			"hint": "this is an AuthSec deployment problem, not a customer one: the backend has no " +
				"AWS identity to assume the customer role with",
			"fault": "authsec",
		}
	}
	// Everything left is caller-supplied input the service refused — a malformed
	// role ARN, an unknown region, an empty region list. 400 with the message as
	// written: those messages already name the field.
	return http.StatusBadRequest, gin.H{"error": err.Error()}
}

// GetScanRun handles GET /authsec/discovery/aws/scan-runs/:id.
//
// The console needs one authoritative answer to "is my scan finished?", and the
// connector's coverage is not it: coverage is written AFTER publication, so a
// reader watching coverage sees the previous pass until the moment the new one
// lands. Worse, the old handler returned 202 and the UI treated that as the
// work being underway, then stopped watching when coverage stopped saying
// "running" -- which the premature IAM commit made happen early.
//
// This endpoint reports the run itself. `status = published` is the only state
// in which the inventory reflects the pass.
func (ctl *CloudAWSController) GetScanRun(c *gin.Context) {
	workspaceID, _, err := ctl.workspaceAndActor(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	runID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "run id must be a uuid"})
		return
	}

	// The workspace comes from the authenticated context, never the URL: a run
	// id from another workspace must read as absent, not as forbidden, so the
	// endpoint cannot be used to test whether an id exists. The read is
	// workspace-qualified, so such a run is simply not found.
	//
	// The run gains projection: {status, rev} (§5.3): what became of its
	// projection job, and the revision it published -- null when the run has
	// no job (it ran without the graph schema, or it never published). Read in the SAME
	// statement as the run, so the two cannot straddle the projection's commit.
	rec, err := repositories.NewCloudScanRunRepository(ctl.db).GetWithProjection(workspaceID, runID)
	if err != nil {
		if errors.Is(err, repositories.ErrCloudScanRunNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "scan run not found"})
			return
		}
		log.Printf("[discovery] scan run %s: %v", runID, err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not read the scan run"})
		return
	}
	run := &rec.Run

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data": scanRunWithProjection{
			CloudScanRun: *run,
			Projection:   projectionView(rec.Projection),
		},
		"meta": gin.H{
			"as_of":    time.Now().UTC(),
			"terminal": run.Terminal(),
			"note": "status 'published' is the only state in which the inventory " +
				"reflects this pass. 'failed' and 'abandoned' are finished too, but " +
				"the inventory still shows the previous pass. Refresh inventory " +
				"views on 'published', not on the 202 that queued the scan.",
		},
	})
}
