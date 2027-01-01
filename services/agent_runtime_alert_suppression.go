package services

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

// Alert suppressions (SecOps P6; migration 166).
//
// A suppression names one agent identity (the alert's identity_id), one
// detection and, optionally, one instance digest, and keeps the matching NEW
// alerts from Slack and SIEM for at most 90 days. The alerts are still
// stored, with suppressed_by set (GET /alerts?suppressed=true lists them);
// they are not shown as open on the graph.
//
// Requesting and renewing are tier 3 (as rule changes,
// agent_runtime_alert_rules.go): a different member holding
// governance:approve approves; the workspace's only governance:approve
// holder applies alone as break-glass (review due within 24 hours). Ending
// a suppression early only tightens and applies at once.
//
// Renewals are counted per agent x rule: a suppression's renewals is the
// number of earlier suppressions of the same identity and detection that
// came into force, however they were requested (a new request does not
// reset the count).
//
// Scoped suppressions (L2, PR #114 review §1.3, migration 336). Instead of
// an identity a suppression may name a SCOPE: a principal pattern (glob over
// the role or user ARN, detect.Scope), optionally narrowed by a session-name
// pattern, a user-agent product and an OIDC provider ("the terraform-ci role,
// from Terraform"). The two forms are exclusive (a CHECK), so a previous
// backend, which matches by identity only, never widens a scoped row.
//
// DECISION L2-1 (replaces P6's "never silence a succeeded harmful outcome",
// which left the rules that now run for every principal with no remedy but
// switching them off): every detection may be suppressed, including the
// HarmfulOnSuccess ones (D1-D4, D7, R-SECRET-SWEEP, R-XACCOUNT,
// R-MODEL-THEN-ACT, R-COGNITO-CHAIN), but for those only with a scope whose
// principal pattern names a literal account and that is narrowed by at least
// one of session name, user-agent product or OIDC provider (400
// suppression_scope_required), for at most AgentSuppressionHarmfulMaxDays,
// and always approved by a second person: the break-glass path (the only
// approver applying alone) is refused for them. A suppressed hit is never
// dropped: the alert is stored with suppressed_by set, extended and counted,
// and the suppression's hit_count / last_hit_at count every hit it kept from
// delivery. A hit outside the scope never extends a suppressed alert (it
// opens or extends a delivered one), so a suppression cannot swallow an
// attacker using the same role from another client.
//
// Azure and Google Cloud callers (migration 583) have no ARN. Their scope names
// one caller exactly, by the id the cloud states (detect.CloudPrincipal), and is
// narrowed by the operation instead: a harmful detection needs one. Session
// name, user agent and OIDC provider don't apply to them, and a Google Cloud
// grant to everyone is never suppressed.
//
// The instance digest narrows a suppression to one agent instance (P12).
// Alerts carry no instance digest in this build, so a suppression naming
// one matches nothing yet: it never widens.

// Suppression states (agent_alert_suppression.state).
const (
	AgentSuppressionProposed = "proposed"
	AgentSuppressionActive   = "active"
	AgentSuppressionRejected = "rejected"
	AgentSuppressionEnded    = "ended"
	AgentSuppressionExpired  = "expired"

	// AgentSuppressionMaxDays caps a suppression; AgentSuppressionDefaultDays
	// applies when a request names none.
	AgentSuppressionMaxDays     = 90
	AgentSuppressionDefaultDays = 30
	// AgentSuppressionHarmfulMaxDays caps a suppression of a detection that
	// records a harmful outcome that succeeded (DECISION L2-1).
	AgentSuppressionHarmfulMaxDays = 30
)

// iga_gov_event names of suppressions (iga_gov_event_vocabulary.go).
const (
	GovEventAgentAlertSuppressionRequested  = "agent_alert.suppression_requested"
	GovEventAgentAlertSuppressionApproved   = "agent_alert.suppression_approved"
	GovEventAgentAlertSuppressionRejected   = "agent_alert.suppression_rejected"
	GovEventAgentAlertSuppressionBreakGlass = "agent_alert.suppression_break_glass"
	GovEventAgentAlertSuppressionEnded      = "agent_alert.suppression_ended"
	GovEventAgentAlertSuppressionExpired    = "agent_alert.suppression_expired"
)

// Suppression error codes.
const (
	GovCodeSuppressionNotAllowed = "suppression_not_allowed"
	GovCodeSuppressionPending    = "suppression_pending"
	GovCodeSuppressionExists     = "suppression_exists"
	// GovCodeSuppressionScopeRequired: a harmful detection's suppression
	// needs a narrow scope (DECISION L2-1).
	GovCodeSuppressionScopeRequired = "suppression_scope_required"
)

var (
	// A harmful detection's principal pattern names a literal account.
	agentSuppressionLiteralAccountRe = regexp.MustCompile(`^arn:aws[a-z-]*:(iam|sts)::[0-9]{12}:`)
	agentScopePatternRe              = regexp.MustCompile(`^[\x21-\x7e]{1,512}$`)
	agentUAProductRe                 = regexp.MustCompile(`^[a-z0-9][a-z0-9._+-]{0,63}$`)
	// An Azure caller's object id, or a Google Cloud caller's address or
	// federated subject.
	agentCloudPrincipalRe = regexp.MustCompile(`^(azure:[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}|gcp:[^\s@*:/]+@[a-z0-9.-]+|gcp:principal://[\x21-\x29\x2b-\x7e]{1,480})$`)
	agentAzureOperationRe = regexp.MustCompile(`^[a-z0-9][\x20-\x29\x2b-\x7e]{0,255}$`)
	agentGCPOperationRe   = regexp.MustCompile(`^[a-z0-9.-]+\.googleapis\.com:[a-z0-9_./-]{1,200}$`)
	agentOIDCProviderRe   = regexp.MustCompile(`^[A-Za-z0-9.:/_-]{1,256}$`)
)

var agentInstanceDigestRe = regexp.MustCompile(`^[A-Za-z0-9._:/+=-]{1,200}$`)

// AgentAlertSuppression is one agent_alert_suppression row. State reads
// "expired" once ends_at has passed, before the next write records it.
type AgentAlertSuppression struct {
	ID          uuid.UUID `json:"id" gorm:"column:id"`
	WorkspaceID uuid.UUID `json:"workspace_id" gorm:"column:workspace_id"`
	// IdentityID is the identity of an identity suppression; nil for a
	// scoped one (the scope fields below).
	IdentityID         *uuid.UUID `json:"identity_id" gorm:"column:identity_id"`
	Detection          string     `json:"detection" gorm:"column:detection"`
	InstanceDigest     string     `json:"instance_digest" gorm:"column:instance_digest"`
	PrincipalPattern   string     `json:"principal_pattern" gorm:"column:principal_pattern"`
	SessionNamePattern string     `json:"session_name_pattern" gorm:"column:session_name_pattern"`
	UserAgentProduct   string     `json:"user_agent_product" gorm:"column:user_agent_product"`
	OIDCProvider       string     `json:"oidc_provider" gorm:"column:oidc_provider"`
	// Operation narrows an Azure or Google Cloud scope.
	Operation string `json:"operation" gorm:"column:operation"`
	// HitCount / LastHitAt: the findings this suppression kept from delivery.
	HitCount     int64      `json:"hit_count" gorm:"column:hit_count"`
	LastHitAt    *time.Time `json:"last_hit_at" gorm:"column:last_hit_at"`
	Reason       string     `json:"reason" gorm:"column:reason"`
	DurationDays int        `json:"duration_days" gorm:"column:duration_days"`
	State        string     `json:"state" gorm:"column:state"`
	RenewalOf    *uuid.UUID `json:"renewal_of" gorm:"column:renewal_of"`
	Renewals     int        `json:"renewals" gorm:"column:renewals"`
	RequestedBy  uuid.UUID  `json:"requested_by" gorm:"column:requested_by"`
	RequestedAt  time.Time  `json:"requested_at" gorm:"column:requested_at"`
	ApprovedBy   *uuid.UUID `json:"approved_by" gorm:"column:approved_by"`
	ApprovedAt   *time.Time `json:"approved_at" gorm:"column:approved_at"`
	RejectedBy   *uuid.UUID `json:"rejected_by" gorm:"column:rejected_by"`
	RejectedAt   *time.Time `json:"rejected_at" gorm:"column:rejected_at"`
	StartsAt     *time.Time `json:"starts_at" gorm:"column:starts_at"`
	EndsAt       *time.Time `json:"ends_at" gorm:"column:ends_at"`
	EndedBy      *uuid.UUID `json:"ended_by" gorm:"column:ended_by"`
	EndedAt      *time.Time `json:"ended_at" gorm:"column:ended_at"`
	EndReason    string     `json:"end_reason" gorm:"column:end_reason"`
	BreakGlass   bool       `json:"break_glass" gorm:"column:break_glass"`
	ReviewDueAt  *time.Time `json:"review_due_at" gorm:"column:review_due_at"`
}

const agentSuppressionColumns = `id, workspace_id, identity_id, detection, instance_digest, reason, duration_days, state, renewal_of,
	renewals, requested_by, requested_at, approved_by, approved_at, rejected_by, rejected_at, starts_at, ends_at, ended_by, ended_at,
	end_reason, break_glass, review_due_at, principal_pattern, session_name_pattern, user_agent_product, oidc_provider, operation,
	hit_count, last_hit_at`

// Scope is the suppression's scope (empty PrincipalPattern for an identity
// suppression).
func (s *AgentAlertSuppression) Scope() detect.Scope {
	return detect.Scope{PrincipalPattern: s.PrincipalPattern, SessionNamePattern: s.SessionNamePattern,
		UserAgentProduct: s.UserAgentProduct, OIDCProvider: s.OIDCProvider, Operation: s.Operation}
}

// request is the suppression's scope and terms as a request (renewals).
func (s *AgentAlertSuppression) request(reason string, days int) AgentAlertSuppressionRequest {
	r := AgentAlertSuppressionRequest{Detection: s.Detection, InstanceDigest: s.InstanceDigest, PrincipalPattern: s.PrincipalPattern,
		SessionNamePattern: s.SessionNamePattern, UserAgentProduct: s.UserAgentProduct, OIDCProvider: s.OIDCProvider,
		Operation: s.Operation, Reason: reason, Days: days}
	if s.IdentityID != nil {
		r.IdentityID = *s.IdentityID
	}
	return r
}

func (s *AgentAlertSuppression) normalise(now time.Time) {
	if s.State == AgentSuppressionActive && s.EndsAt != nil && !now.Before(*s.EndsAt) {
		s.State = AgentSuppressionExpired
	}
}

// AgentAlertSuppressionRequest is POST /suppressions and, without the
// scope, POST /suppressions/:id/renew. It names either an identity
// (identity_id, optionally instance_digest) or a scope (principal_pattern,
// optionally session_name_pattern, user_agent_product, oidc_provider; for an
// Azure or Google Cloud caller, operation).
type AgentAlertSuppressionRequest struct {
	IdentityID         uuid.UUID `json:"identity_id"`
	Detection          string    `json:"detection"`
	InstanceDigest     string    `json:"instance_digest"`
	PrincipalPattern   string    `json:"principal_pattern"`
	SessionNamePattern string    `json:"session_name_pattern"`
	UserAgentProduct   string    `json:"user_agent_product"`
	OIDCProvider       string    `json:"oidc_provider"`
	Operation          string    `json:"operation"`
	Reason             string    `json:"reason"`
	// Days is the suppression's length once in force (1..90, default 30).
	Days int `json:"days"`
}

// AgentAlertSuppressionResult is a write's answer: the row and whether it is
// in force (applied) or waits for a second person (pending).
type AgentAlertSuppressionResult struct {
	Suppression *AgentAlertSuppression `json:"suppression"`
	Applied     bool                   `json:"applied"`
	Pending     bool                   `json:"pending"`
	BreakGlass  bool                   `json:"break_glass"`
}

func validateSuppressionTerms(reason string, days int) (string, int, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return "", 0, GovBadParam("reason", "reason is required.")
	}
	if len(reason) > 1000 {
		return "", 0, GovBadParam("reason", "reason must be at most 1000 characters.")
	}
	if days == 0 {
		days = AgentSuppressionDefaultDays
	}
	if days < 1 || days > AgentSuppressionMaxDays {
		return "", 0, GovBadParam("days", "days must be between 1 and 90.")
	}
	return reason, days, nil
}

// scoped reports whether the request names a scope (not an identity).
func (r *AgentAlertSuppressionRequest) scoped() bool {
	return r.PrincipalPattern != "" || r.SessionNamePattern != "" || r.UserAgentProduct != "" || r.OIDCProvider != "" || r.Operation != ""
}

// cloudScope reports whether the request's scope names an Azure or Google Cloud
// caller.
func (r *AgentAlertSuppressionRequest) cloudScope() bool {
	return strings.HasPrefix(r.PrincipalPattern, "azure:") || strings.HasPrefix(r.PrincipalPattern, "gcp:")
}

// validateCloudScope checks and normalises an Azure or Google Cloud scope.
func (r *AgentAlertSuppressionRequest) validateCloudScope() error {
	if r.PrincipalPattern = detect.NormalCloudPrincipal(r.PrincipalPattern); len(r.PrincipalPattern) > 512 || !agentCloudPrincipalRe.MatchString(r.PrincipalPattern) {
		return GovBadParam("principal_pattern", `principal_pattern must name one caller, without "*": azure:<object id>, gcp:<service account or user address> or gcp:principal://<federated subject>.`)
	}
	if r.SessionNamePattern != "" || r.UserAgentProduct != "" || r.OIDCProvider != "" {
		return GovBadParam("operation", "An Azure or Google Cloud scope is narrowed by operation only.")
	}
	if r.InstanceDigest != "" {
		return GovBadParam("instance_digest", "instance_digest narrows an identity suppression only.")
	}
	if r.Operation == "" {
		return nil
	}
	if strings.HasPrefix(r.PrincipalPattern, "azure:") {
		if r.Operation = detect.AzureOperation(r.Operation); !agentAzureOperationRe.MatchString(r.Operation) {
			return GovBadParam("operation", `operation must be one operation as Azure's log names it ("Microsoft.Authorization/roleAssignments/write").`)
		}
		return nil
	}
	if r.Operation = strings.ToLower(r.Operation); !agentGCPOperationRe.MatchString(r.Operation) {
		return GovBadParam("operation", `operation must be one service and method as the audit log names them ("cloudresourcemanager.googleapis.com:SetIamPolicy").`)
	}
	return nil
}

// scopeSQL is the WHERE fragment that selects the suppressions of the
// request's exact scope (identity form or scoped form).
func (r *AgentAlertSuppressionRequest) scopeSQL() (string, []any) {
	if !r.scoped() {
		return `identity_id = ? AND instance_digest = ?`, []any{r.IdentityID, r.InstanceDigest}
	}
	return `identity_id IS NULL AND principal_pattern = ? AND session_name_pattern = ? AND user_agent_product = ? AND oidc_provider = ?
	                AND operation = ?`,
		[]any{r.PrincipalPattern, r.SessionNamePattern, r.UserAgentProduct, r.OIDCProvider, r.Operation}
}

// lockKey names the request's scope for the advisory lock.
func (r *AgentAlertSuppressionRequest) lockKey() string {
	if !r.scoped() {
		return r.IdentityID.String() + ":" + r.Detection
	}
	return "scope:" + r.Detection + ":" + r.PrincipalPattern + "|" + r.SessionNamePattern + "|" + r.UserAgentProduct + "|" + r.OIDCProvider + "|" + r.Operation
}

// validate checks the request's scope and terms.
func (r *AgentAlertSuppressionRequest) validate() error {
	if !detect.Valid(detect.ID(r.Detection)) {
		return GovBadParam("detection", "detection must be one of "+agentAlertDetectionList()+".")
	}
	r.PrincipalPattern = strings.TrimSpace(r.PrincipalPattern)
	r.SessionNamePattern = strings.TrimSpace(r.SessionNamePattern)
	r.UserAgentProduct = strings.ToLower(strings.TrimSpace(r.UserAgentProduct))
	r.OIDCProvider = strings.TrimSpace(r.OIDCProvider)
	r.InstanceDigest = strings.TrimSpace(r.InstanceDigest)
	r.Operation = strings.TrimSpace(r.Operation)
	harmful := detect.HarmfulOnSuccess(detect.ID(r.Detection))
	switch {
	case r.IdentityID != uuid.Nil && r.scoped():
		return GovBadParam("identity_id", "Name either identity_id or a scope (principal_pattern and its narrowing), not both.")
	case r.IdentityID == uuid.Nil && r.PrincipalPattern == "":
		return GovBadParam("principal_pattern", "identity_id or principal_pattern is required.")
	}
	switch {
	case r.cloudScope():
		if err := r.validateCloudScope(); err != nil {
			return err
		}
		// Its alert is about many services' calls, and a scope sees only one.
		if r.Operation != "" && r.Detection == string(detect.RSlowSpread) {
			return GovBadParam("operation", "R-SLOW-SPREAD covers many operations, so it can't be narrowed to one.")
		}
	case r.scoped():
		if r.Operation != "" {
			return GovBadParam("operation", "operation narrows an Azure or Google Cloud scope only.")
		}
		if !strings.HasPrefix(r.PrincipalPattern, "arn:") || !agentScopePatternRe.MatchString(r.PrincipalPattern) {
			return GovBadParam("principal_pattern", `principal_pattern must be a role or user ARN, "*" matching any run of characters (at most 512 printable characters), or one Azure or Google Cloud caller (azure:<object id>, gcp:<address>).`)
		}
		if r.SessionNamePattern != "" && (len(r.SessionNamePattern) > 256 || !agentScopePatternRe.MatchString(r.SessionNamePattern)) {
			return GovBadParam("session_name_pattern", "session_name_pattern must be at most 256 printable characters.")
		}
		if r.UserAgentProduct != "" && !agentUAProductRe.MatchString(r.UserAgentProduct) {
			return GovBadParam("user_agent_product", `user_agent_product must be one user-agent product name ("terraform", "aws-cdk", "external-secrets").`)
		}
		if r.OIDCProvider != "" && !agentOIDCProviderRe.MatchString(r.OIDCProvider) {
			return GovBadParam("oidc_provider", "oidc_provider must be an OIDC provider host or ARN.")
		}
		if r.InstanceDigest != "" {
			return GovBadParam("instance_digest", "instance_digest narrows an identity suppression only.")
		}
	}
	if harmful {
		narrow := agentSuppressionLiteralAccountRe.MatchString(r.PrincipalPattern) &&
			(r.SessionNamePattern != "" || r.UserAgentProduct != "" || r.OIDCProvider != "")
		if r.cloudScope() {
			narrow = r.Operation != ""
		}
		if !narrow {
			return govErr(http.StatusBadRequest, GovCodeSuppressionScopeRequired,
				"This detection records a harmful call that succeeded (a secret read, credentials created, IAM changed, logging weakened, a new role assumed, secrets swept, cross-account access, a sensitive action after a model call, or a Cognito sign-up's credentials used). It can be suppressed only for a scope: a principal_pattern naming a literal account (arn:aws:iam::<account>:...) narrowed by a session_name_pattern, a user_agent_product or an oidc_provider, or an Azure or Google Cloud caller (azure:<object id>, gcp:<address>) narrowed by an operation, for at most 30 days, approved by a second person.",
				map[string]any{"detection": r.Detection})
		}
		if r.Days == 0 {
			r.Days = AgentSuppressionHarmfulMaxDays
		}
		if r.Days > AgentSuppressionHarmfulMaxDays {
			return GovBadParam("days", "days must be between 1 and 30 for this detection.")
		}
	}
	if r.InstanceDigest != "" && !agentInstanceDigestRe.MatchString(r.InstanceDigest) {
		return GovBadParam("instance_digest", "instance_digest must be at most 200 characters of letters, digits and ._:/+=-.")
	}
	var err error
	r.Reason, r.Days, err = validateSuppressionTerms(r.Reason, r.Days)
	return err
}

/* ------------------------------------------------------------------------- */
/*                                  The sink                                  */
/* ------------------------------------------------------------------------- */

// agentSuppressionSet is a workspace's suppressions in force at one time
// (loaded once per batch).
type agentSuppressionSet []AgentAlertSuppression

// loadAgentSuppressions reads ws's suppressions in force at now, latest end
// first.
func loadAgentSuppressions(tx *gorm.DB, ws uuid.UUID, now time.Time) (agentSuppressionSet, error) {
	var rows []AgentAlertSuppression
	if err := tx.Raw(`SELECT `+agentSuppressionColumns+` FROM agent_alert_suppression
	                   WHERE workspace_id = ? AND state = 'active' AND starts_at <= ? AND ends_at > ?
	                   ORDER BY ends_at DESC, id`, ws, now, now).Scan(&rows).Error; err != nil {
		return nil, err
	}
	return rows, nil
}

// match is the suppression in force that a finding of detection d on event
// e of identity falls under (nil: none). An identity suppression matches the
// identity's findings of d; it never matches a detection that records a
// succeeded harmful outcome (only a scoped one may, DECISION L2-1), nor names
// an instance digest (alerts carry none yet). A scoped suppression matches
// when e falls in its scope.
func (set agentSuppressionSet) match(identity uuid.UUID, d detect.ID, e agentruntime.Event) *uuid.UUID {
	for i := range set {
		s := &set[i]
		if s.Detection != string(d) {
			continue
		}
		if s.IdentityID != nil {
			if *s.IdentityID == identity && s.InstanceDigest == "" && !detect.HarmfulOnSuccess(d) {
				return &s.ID
			}
			continue
		}
		if s.Scope().Matches(e) {
			return &s.ID
		}
	}
	return nil
}

// countAgentSuppressionHits adds n hits (the latest at last) to suppression
// id's counters.
func countAgentSuppressionHits(tx *gorm.DB, ws, id uuid.UUID, n int, last time.Time) error {
	return tx.Exec(`UPDATE agent_alert_suppression SET hit_count = hit_count + ?, last_hit_at = GREATEST(last_hit_at, ?)
	                WHERE workspace_id = ? AND id = ?`, n, last, ws, id).Error
}

/* ------------------------------------------------------------------------- */
/*                                   Service                                  */
/* ------------------------------------------------------------------------- */

// expireAgentSuppressions records every active suppression of ws past its
// end as expired, with a log entry each.
func expireAgentSuppressions(tx *gorm.DB, ws uuid.UUID, now time.Time) error {
	var rows []AgentAlertSuppression
	if err := tx.Raw(`UPDATE agent_alert_suppression SET state = 'expired'
	                   WHERE workspace_id = ? AND state = 'active' AND ends_at <= ?
	                   RETURNING `+agentSuppressionColumns, ws, now).Scan(&rows).Error; err != nil {
		return err
	}
	for _, r := range rows {
		if err := appendGovEvent(tx, ws, GovEventAgentAlertSuppressionExpired, models.GovActorSystem, AgentAlertSinkName, govEventRefs{},
			map[string]any{"suppression_id": r.ID, "identity_id": r.IdentityID, "detection": r.Detection, "ends_at": r.EndsAt}); err != nil {
			return err
		}
	}
	return nil
}

func lockedAgentSuppression(tx *gorm.DB, ws, id uuid.UUID) (*AgentAlertSuppression, error) {
	var rows []AgentAlertSuppression
	if err := tx.Raw(`SELECT `+agentSuppressionColumns+` FROM agent_alert_suppression WHERE workspace_id = ? AND id = ? FOR UPDATE`,
		ws, id).Scan(&rows).Error; err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, GovNotFound()
	}
	return &rows[0], nil
}

func lockAgentSuppressionScope(tx *gorm.DB, ws uuid.UUID, r AgentAlertSuppressionRequest) error {
	return tx.Exec(`SELECT pg_advisory_xact_lock(hashtext(?))`, "agent_alert_suppression:"+ws.String()+":"+r.lockKey()).Error
}

// ListSuppressions is GET /suppressions: newest first, optionally one state
// (an "expired" filter also lists active rows past their end), limit
// 1..200 (default 50).
func (s *AgentAlertService) ListSuppressions(ctx context.Context, ws uuid.UUID, state string, identity *uuid.UUID, limit int) ([]AgentAlertSuppression, error) {
	switch state {
	case "", AgentSuppressionProposed, AgentSuppressionActive, AgentSuppressionRejected, AgentSuppressionEnded, AgentSuppressionExpired:
	default:
		return nil, GovBadParam("state", "state must be proposed, active, rejected, ended or expired.")
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	now := s.now().UTC()
	q := `SELECT ` + agentSuppressionColumns + ` FROM agent_alert_suppression WHERE workspace_id = ?`
	args := []any{ws}
	// DECISION PV-3: a suppression of an identity a removed integration
	// collected is not current (proposed or active); ended, rejected and
	// expired ones are history.
	switch state {
	case "", AgentSuppressionProposed, AgentSuppressionActive:
		q += ` AND ` + suppressionCurrentSQL
	}
	switch state {
	case "":
	case AgentSuppressionActive:
		q += ` AND state = 'active' AND ends_at > ?`
		args = append(args, now)
	case AgentSuppressionExpired:
		q += ` AND (state = 'expired' OR (state = 'active' AND ends_at <= ?))`
		args = append(args, now)
	default:
		q += ` AND state = ?`
		args = append(args, state)
	}
	if identity != nil {
		q += ` AND identity_id = ?`
		args = append(args, *identity)
	}
	q += ` ORDER BY requested_at DESC, id DESC LIMIT ?`
	args = append(args, limit)
	var rows []AgentAlertSuppression
	if err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		return tx.Raw(q, args...).Scan(&rows).Error
	}); err != nil {
		return nil, err
	}
	for i := range rows {
		rows[i].normalise(now)
	}
	if rows == nil {
		rows = []AgentAlertSuppression{}
	}
	return rows, nil
}

// GetSuppression is one suppression; another workspace's is not found.
func (s *AgentAlertService) GetSuppression(ctx context.Context, ws, id uuid.UUID) (*AgentAlertSuppression, error) {
	var out *AgentAlertSuppression
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		var rows []AgentAlertSuppression
		if err := tx.Raw(`SELECT `+agentSuppressionColumns+` FROM agent_alert_suppression WHERE workspace_id = ? AND id = ?`, ws, id).
			Scan(&rows).Error; err != nil {
			return err
		}
		if len(rows) == 0 {
			return GovNotFound()
		}
		out = &rows[0]
		out.normalise(s.now().UTC())
		return nil
	})
	return out, err
}

// RequestSuppression is POST /suppressions (tier 3).
func (s *AgentAlertService) RequestSuppression(ctx context.Context, ws, actor uuid.UUID, req AgentAlertSuppressionRequest) (*AgentAlertSuppressionResult, error) {
	if err := req.validate(); err != nil {
		return nil, err
	}
	var out *AgentAlertSuppressionResult
	err := tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		if err := lockAgentSuppressionScope(tx, ws, req); err != nil {
			return err
		}
		now := s.now().UTC()
		if err := expireAgentSuppressions(tx, ws, now); err != nil {
			return err
		}
		if !req.scoped() {
			// The identity must be this workspace's: an inventory identity
			// or one its alerts name. Another workspace's id is not found.
			var known bool
			if err := tx.Raw(`SELECT EXISTS (SELECT 1 FROM cloud_identity WHERE workspace_id = ? AND id = ?)
			                       OR EXISTS (SELECT 1 FROM agent_alert WHERE workspace_id = ? AND identity_id = ?)`,
				ws, req.IdentityID, ws, req.IdentityID).Scan(&known).Error; err != nil {
				return err
			}
			if !known {
				return GovNotFound()
			}
		}
		where, args := req.scopeSQL()
		var active []uuid.UUID
		if err := tx.Raw(`SELECT id FROM agent_alert_suppression WHERE workspace_id = ? AND detection = ? AND `+where+` AND state = 'active'`,
			append([]any{ws, req.Detection}, args...)...).Scan(&active).Error; err != nil {
			return err
		}
		if len(active) > 0 {
			return govErr(http.StatusConflict, GovCodeSuppressionExists,
				"A suppression of this scope is in force: renew it instead.", map[string]any{"suppression_id": active[0]})
		}
		var err error
		out, err = s.requestSuppressionTx(ctx, tx, ws, actor, req, nil, now)
		return err
	})
	return out, err
}

// requestSuppressionTx writes a request (renewalOf: the suppression it
// renews) and, when actor may apply it alone (break-glass), brings it into
// force.
func (s *AgentAlertService) requestSuppressionTx(ctx context.Context, tx *gorm.DB, ws, actor uuid.UUID, req AgentAlertSuppressionRequest, renewalOf *uuid.UUID, now time.Time) (*AgentAlertSuppressionResult, error) {
	if err := CheckTier3Requester(ctx); err != nil {
		return nil, err
	}
	where, args := req.scopeSQL()
	var pending []uuid.UUID
	if err := tx.Raw(`SELECT id FROM agent_alert_suppression WHERE workspace_id = ? AND detection = ? AND `+where+` AND state = 'proposed'`,
		append([]any{ws, req.Detection}, args...)...).Scan(&pending).Error; err != nil {
		return nil, err
	}
	if len(pending) > 0 {
		return nil, govErr(http.StatusConflict, GovCodeSuppressionPending,
			"A request for this scope is already waiting for approval.", map[string]any{"suppression_id": pending[0]})
	}
	var renewals int64
	if err := tx.Raw(`SELECT count(*) FROM agent_alert_suppression WHERE workspace_id = ? AND detection = ? AND `+where+`
	                     AND starts_at IS NOT NULL`, append([]any{ws, req.Detection}, args...)...).Scan(&renewals).Error; err != nil {
		return nil, err
	}
	var identity *uuid.UUID
	if !req.scoped() {
		identity = &req.IdentityID
	}
	var rows []AgentAlertSuppression
	if err := tx.Raw(`INSERT INTO agent_alert_suppression (workspace_id, identity_id, detection, instance_digest, reason, duration_days,
	                         state, renewal_of, renewals, requested_by, requested_at, principal_pattern, session_name_pattern,
	                         user_agent_product, oidc_provider, operation)
	                  VALUES (?, ?, ?, ?, ?, ?, 'proposed', ?, ?, ?, ?, ?, ?, ?, ?, ?)
	                  RETURNING `+agentSuppressionColumns,
		ws, identity, req.Detection, req.InstanceDigest, req.Reason, req.Days, renewalOf, renewals, actor, now,
		req.PrincipalPattern, req.SessionNamePattern, req.UserAgentProduct, req.OIDCProvider, req.Operation).Scan(&rows).Error; err != nil {
		return nil, err
	}
	sup := &rows[0]
	payload := map[string]any{"suppression_id": sup.ID, "identity_id": sup.IdentityID, "detection": sup.Detection,
		"instance_digest": sup.InstanceDigest, "days": sup.DurationDays, "renewals": sup.Renewals, "reason": sup.Reason}
	if req.scoped() {
		payload["scope"] = sup.Scope()
	}
	if renewalOf != nil {
		payload["renewal_of"] = *renewalOf
	}
	// DECISION L2-1: a suppression of a detection that records a harmful
	// outcome that succeeded always waits for a second person. So does one of a
	// declared policy's alerts: ending the policy needs two people as well.
	breakGlass := false
	if id := detect.ID(req.Detection); !detect.HarmfulOnSuccess(id) && id != detect.ROutsidePolicy {
		var err error
		if breakGlass, err = BreakGlassAllowed(ctx, tx, ws, actor); err != nil {
			return nil, err
		}
	}
	if !breakGlass {
		if err := appendGovEvent(tx, ws, GovEventAgentAlertSuppressionRequested, models.GovActorUser, actor.String(), govEventRefs{}, payload); err != nil {
			return nil, err
		}
		return &AgentAlertSuppressionResult{Suppression: sup, Pending: true}, nil
	}
	if err := activateAgentSuppression(tx, ws, sup, actor, nil, now, true); err != nil {
		return nil, err
	}
	payload["starts_at"], payload["ends_at"], payload["review_due_at"] = sup.StartsAt, sup.EndsAt, sup.ReviewDueAt
	if err := appendGovEvent(tx, ws, GovEventAgentAlertSuppressionBreakGlass, models.GovActorUser, actor.String(), govEventRefs{}, payload); err != nil {
		return nil, err
	}
	return &AgentAlertSuppressionResult{Suppression: sup, Applied: true, BreakGlass: true}, nil
}

// activateAgentSuppression brings sup into force from now for its
// duration: the suppression of the same scope in force (the one it renews)
// ends first. approver is nil for break-glass.
func activateAgentSuppression(tx *gorm.DB, ws uuid.UUID, sup *AgentAlertSuppression, actor uuid.UUID, approver *uuid.UUID, now time.Time, breakGlass bool) error {
	scope := sup.request("", 0)
	where, args := scope.scopeSQL()
	var replaced []uuid.UUID
	if err := tx.Raw(`UPDATE agent_alert_suppression SET state = 'ended', ended_by = ?, ended_at = ?, end_reason = ?
	                   WHERE workspace_id = ? AND detection = ? AND `+where+` AND state = 'active' AND id <> ?
	                   RETURNING id`, append(append([]any{actor, now, "replaced by " + sup.ID.String(), ws, sup.Detection}, args...), sup.ID)...).
		Scan(&replaced).Error; err != nil {
		return err
	}
	for _, id := range replaced {
		if err := appendGovEvent(tx, ws, GovEventAgentAlertSuppressionEnded, models.GovActorUser, actor.String(), govEventRefs{},
			map[string]any{"suppression_id": id, "identity_id": sup.IdentityID, "detection": sup.Detection,
				"reason": "replaced by its renewal", "replaced_by": sup.ID}); err != nil {
			return err
		}
	}
	ends := now.AddDate(0, 0, sup.DurationDays)
	var reviewDue *time.Time
	if breakGlass {
		d := ReviewDue(now)
		reviewDue = &d
	}
	var approvedAt *time.Time
	if approver != nil {
		approvedAt = &now
	}
	if err := tx.Exec(`UPDATE agent_alert_suppression SET state = 'active', approved_by = ?, approved_at = ?, starts_at = ?, ends_at = ?,
	                       break_glass = ?, review_due_at = ?
	                    WHERE workspace_id = ? AND id = ?`, approver, approvedAt, now, ends, breakGlass, reviewDue, ws, sup.ID).Error; err != nil {
		return err
	}
	sup.State, sup.ApprovedBy, sup.ApprovedAt, sup.StartsAt, sup.EndsAt = AgentSuppressionActive, approver, approvedAt, &now, &ends
	sup.BreakGlass, sup.ReviewDueAt = breakGlass, reviewDue
	return nil
}

// ApproveSuppression is POST /suppressions/:id/approve: a second person
// holding governance:approve brings a request into force.
func (s *AgentAlertService) ApproveSuppression(ctx context.Context, ws, id, actor uuid.UUID, reason string) (*AgentAlertSuppressionResult, error) {
	reason = strings.TrimSpace(reason)
	if len(reason) > 1000 {
		return nil, GovBadParam("reason", "reason must be at most 1000 characters.")
	}
	var out *AgentAlertSuppressionResult
	err := tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		sup, err := lockedAgentSuppression(tx, ws, id)
		if err != nil {
			return err
		}
		if err := lockAgentSuppressionScope(tx, ws, sup.request("", 0)); err != nil {
			return err
		}
		if sup.State != AgentSuppressionProposed {
			return govErr(http.StatusConflict, "invalid_state", "Only a requested suppression can be approved.", map[string]any{"state": sup.State})
		}
		requester := sup.RequestedBy
		// The suppression concerns every open case whose alerts name its
		// identity: a subject of one of them never approves it.
		var concerning []uuid.UUID
		if sup.IdentityID != nil {
			concerning = append(concerning, *sup.IdentityID)
		}
		if err := CheckApprover(ctx, tx, ws, requester, actor, ConcerningIdentities(concerning...)); err != nil {
			return err
		}
		now := s.now().UTC()
		if err := expireAgentSuppressions(tx, ws, now); err != nil {
			return err
		}
		if err := activateAgentSuppression(tx, ws, sup, actor, &actor, now, false); err != nil {
			return err
		}
		if err := appendGovEvent(tx, ws, GovEventAgentAlertSuppressionApproved, models.GovActorUser, actor.String(), govEventRefs{},
			map[string]any{"suppression_id": sup.ID, "identity_id": sup.IdentityID, "detection": sup.Detection,
				"requested_by": sup.RequestedBy, "starts_at": sup.StartsAt, "ends_at": sup.EndsAt, "renewals": sup.Renewals,
				"reason": reason}); err != nil {
			return err
		}
		out = &AgentAlertSuppressionResult{Suppression: sup, Applied: true}
		return nil
	})
	return out, err
}

// RejectSuppression is POST /suppressions/:id/reject: the requester
// (withdrawing) or a holder of governance:approve, with a reason.
func (s *AgentAlertService) RejectSuppression(ctx context.Context, ws, id, actor uuid.UUID, reason string) (*AgentAlertSuppression, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return nil, GovBadParam("reason", "reason is required to reject a suppression.")
	}
	if len(reason) > 1000 {
		return nil, GovBadParam("reason", "reason must be at most 1000 characters.")
	}
	var out *AgentAlertSuppression
	err := tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		sup, err := lockedAgentSuppression(tx, ws, id)
		if err != nil {
			return err
		}
		if sup.State != AgentSuppressionProposed {
			return govErr(http.StatusConflict, "invalid_state", "Only a requested suppression can be rejected.", map[string]any{"state": sup.State})
		}
		requester := sup.RequestedBy
		if err := CheckRejecter(ctx, tx, ws, requester, actor); err != nil {
			return err
		}
		now := s.now().UTC()
		if err := tx.Exec(`UPDATE agent_alert_suppression SET state = 'rejected', rejected_by = ?, rejected_at = ?, end_reason = ?
		                    WHERE workspace_id = ? AND id = ?`, actor, now, reason, ws, id).Error; err != nil {
			return err
		}
		sup.State, sup.RejectedBy, sup.RejectedAt, sup.EndReason = AgentSuppressionRejected, &actor, &now, reason
		if err := appendGovEvent(tx, ws, GovEventAgentAlertSuppressionRejected, models.GovActorUser, actor.String(), govEventRefs{},
			map[string]any{"suppression_id": sup.ID, "identity_id": sup.IdentityID, "detection": sup.Detection,
				"requested_by": sup.RequestedBy, "reason": reason}); err != nil {
			return err
		}
		out = sup
		return nil
	})
	return out, err
}

// RenewSuppression is POST /suppressions/:id/renew: a new request (tier 3)
// for the same scope, of a suppression in force or expired. It comes into
// force on approval and replaces the one it renews.
func (s *AgentAlertService) RenewSuppression(ctx context.Context, ws, id, actor uuid.UUID, reason string, days int) (*AgentAlertSuppressionResult, error) {
	reason, days, err := validateSuppressionTerms(reason, days)
	if err != nil {
		return nil, err
	}
	var out *AgentAlertSuppressionResult
	err = tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		prev, err := lockedAgentSuppression(tx, ws, id)
		if err != nil {
			return err
		}
		if err := lockAgentSuppressionScope(tx, ws, prev.request("", 0)); err != nil {
			return err
		}
		now := s.now().UTC()
		if err := expireAgentSuppressions(tx, ws, now); err != nil {
			return err
		}
		prev.normalise(now)
		if prev.State != AgentSuppressionActive && prev.State != AgentSuppressionExpired {
			return govErr(http.StatusConflict, "invalid_state", "Only a suppression in force or expired can be renewed.", map[string]any{"state": prev.State})
		}
		// A renewal meets today's rules for its scope (an identity
		// suppression of a harmful detection is not renewed: L2-1).
		req := prev.request(reason, days)
		if err := req.validate(); err != nil {
			return err
		}
		prevID := prev.ID
		out, err = s.requestSuppressionTx(ctx, tx, ws, actor, req, &prevID, now)
		return err
	})
	return out, err
}

// EndSuppression is POST /suppressions/:id/end: a suppression in force ends
// now (tightening: applies at once), with a reason.
func (s *AgentAlertService) EndSuppression(ctx context.Context, ws, id, actor uuid.UUID, reason string) (*AgentAlertSuppression, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return nil, GovBadParam("reason", "reason is required to end a suppression.")
	}
	if len(reason) > 1000 {
		return nil, GovBadParam("reason", "reason must be at most 1000 characters.")
	}
	var out *AgentAlertSuppression
	err := tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		sup, err := lockedAgentSuppression(tx, ws, id)
		if err != nil {
			return err
		}
		now := s.now().UTC()
		if err := expireAgentSuppressions(tx, ws, now); err != nil {
			return err
		}
		sup.normalise(now)
		if sup.State != AgentSuppressionActive {
			return govErr(http.StatusConflict, "invalid_state", "Only a suppression in force can be ended.", map[string]any{"state": sup.State})
		}
		if err := tx.Exec(`UPDATE agent_alert_suppression SET state = 'ended', ended_by = ?, ended_at = ?, end_reason = ?
		                    WHERE workspace_id = ? AND id = ?`, actor, now, reason, ws, id).Error; err != nil {
			return err
		}
		sup.State, sup.EndedBy, sup.EndedAt, sup.EndReason = AgentSuppressionEnded, &actor, &now, reason
		if err := appendGovEvent(tx, ws, GovEventAgentAlertSuppressionEnded, models.GovActorUser, actor.String(), govEventRefs{},
			map[string]any{"suppression_id": sup.ID, "identity_id": sup.IdentityID, "detection": sup.Detection, "reason": reason}); err != nil {
			return err
		}
		out = sup
		return nil
	})
	return out, err
}
