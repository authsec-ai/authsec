package services

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/awsranges"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

// What the alert sink knows around one batch (SecOps C4,
// SPEC-authsec-iga-backend §6.4, §6.5): who the principals are when the
// inventory does not hold them, AuthSec's own roles, the connected account,
// the indicator list, AWS's ranges and the workspace chain (credentials
// issued, Cognito sign-ups), and each identity's rule windows.
//
// Every statement runs in a transaction under row-level security for the
// batch's workspace (tenancy.InWorkspace / InWorkspaceRead), except the read
// of the platform-wide indicator feed, which holds no workspace data.

// Subject labels stored on alerts besides the AI labels (271).
const (
	// AgentAlertLabelIdentity: an inventory identity with no AI label.
	AgentAlertLabelIdentity = "identity"
	// AgentAlertLabelUnresolved: a principal the inventory does not hold.
	AgentAlertLabelUnresolved = "unresolved"
)

// agentUnresolvedNS is the namespace of the stable ids of unresolved
// principals (uuid v5 over workspace and principal key).
var agentUnresolvedNS = uuid.MustParse("6f0c4c2a-7d1e-5b9a-9c4e-c4de7ec70001")

// detectStateTTL is how long rule windows and chain rows are kept.
const detectStateTTL = 25 * time.Hour

// detectTokenTTL is how long an app token's window is kept until it raises an
// alert: long enough for two calls within SessionPlacesWindow to arrive apart.
const detectTokenTTL = 2 * time.Hour

// unresolvedPrincipalKey is the key an unresolved principal is alerted under
// (§6.5.1: by access key or session) and its display name; ok false for an
// event with no principal at all (an AWS service's own event).
//
// DECISION C4-11: the attribution ARN (the session issuer or the IAM user)
// when the record names one -- the same role from another account, or a
// role not scanned yet, is one subject across its sessions; else the root
// user, the anonymous caller of the account, the access key, the caller's
// ARN, or the caller's account and principal id.
func unresolvedPrincipalKey(e agentruntime.Event) (key, name string, ok bool) {
	a := e.Attribution()
	switch {
	case e.Provider == agentruntime.ProviderAzure && e.PrincipalID != "":
		// The directory object id: names and sign-in names change.
		return "azure:" + strings.ToLower(e.PrincipalID), firstNonEmpty(e.PrincipalARN, e.PrincipalID), true
	case e.Provider == agentruntime.ProviderGCP:
		return "gcp:" + strings.ToLower(e.PrincipalID), e.PrincipalID, e.PrincipalID != ""
	case e.PrincipalType == "AWSService":
		return "", "", false
	case a.ARN != "":
		return "arn:" + a.ARN, a.ARN, true
	case detect.IsAnonymous(e):
		return "anonymous:" + e.AccountID, "anonymous caller (account " + e.AccountID + ")", true
	case e.PrincipalType == "Root":
		acct := e.PrincipalAccountID
		if acct == "" {
			acct = agentruntime.AccountOfARN(e.PrincipalARN)
		}
		return "root:" + acct, "root user of account " + acct, true
	case e.AccessKeyID != "":
		return "key:" + e.AccessKeyID, "access key " + e.AccessKeyID, true
	case e.PrincipalARN != "":
		return "arn:" + e.PrincipalARN, e.PrincipalARN, true
	case e.UserName != "" && (e.PrincipalType == "SAMLUser" || e.PrincipalType == "WebIdentityUser"):
		// Signed in through an identity provider: AWS names no account.
		return "account:" + e.PrincipalAccountID + ":" + e.PrincipalID, agentruntime.RedactFree(federatedPerson(e)), true
	case e.PrincipalAccountID != "" || e.PrincipalID != "":
		return "account:" + e.PrincipalAccountID + ":" + e.PrincipalID, "principal " + e.PrincipalID + " of account " + e.PrincipalAccountID, true
	}
	return "", "", false
}

// attributionAzureObject: an Azure caller, by directory object id, which is
// the native id its inventory identity is stored under (lower case).
const attributionAzureObject = "azure_object"

// attributionGCPEmail: a Google Cloud service account, by the email address its
// records name it by. Its inventory identity is stored under its unique id and
// keeps the email in attrs.
const attributionGCPEmail = "gcp_email"

// alertSubjectAttribution is the key an event's principal is looked up by for alerts:
// Event.Attribution, and the directory object id of an Azure caller, which
// Event.Attribution (an AWS ARN) leaves out.
func alertSubjectAttribution(e agentruntime.Event) agentruntime.Attribution {
	if e.Provider == agentruntime.ProviderAzure {
		if e.PrincipalID == "" {
			return agentruntime.Attribution{}
		}
		return agentruntime.Attribution{How: attributionAzureObject, ARN: strings.ToLower(e.PrincipalID)}
	}
	if e.Provider == agentruntime.ProviderGCP {
		if e.PrincipalType != "ServiceAccount" {
			return agentruntime.Attribution{}
		}
		return agentruntime.Attribution{How: attributionGCPEmail, ARN: strings.ToLower(e.PrincipalID)}
	}
	return e.Attribution()
}

// unresolvedSubject is the subject of an unresolved principal: a stable id
// derived from the workspace and the principal key, label "unresolved".
func unresolvedSubject(ws, connector uuid.UUID, key, name string) agentruntime.Subject {
	return agentruntime.Subject{IdentityID: uuid.NewSHA1(agentUnresolvedNS, []byte(ws.String()+"|"+key)),
		ConnectorID: connector, Label: AgentAlertLabelUnresolved, Name: name}
}

// storedSubjectLabel is the subject_label an alert stores: the AI labels as
// they are, "unresolved", and "identity" for any other inventory identity
// (including a possible AI workload, which the title says).
func storedSubjectLabel(label string) string {
	switch label {
	case agentruntime.LabelAIWorkload, agentruntime.LabelSuggestedAgent, agentruntime.LabelAgent, AgentAlertLabelUnresolved:
		return label
	}
	return AgentAlertLabelIdentity
}

// agentDetectEnv is what one batch's evaluation shares.
type agentDetectEnv struct {
	connectorAccount                string
	discoveryRole, discoverySession string
	// ownRoles are AuthSec's own roles (lower-cased ARNs); actuatorRoles the
	// subset AuthSec writes with (enforcement, self-test, remediation). Every
	// other own role -- the discovery roles and the roles learned from trust
	// or from AuthSec's principal assuming them -- is read-only by design.
	ownRoles      map[string]bool
	actuatorRoles map[string]bool
	// connectorActuators: the enforcement, self-test and remediation role
	// ARNs (lower-cased) of the batch's connector's own bindings only
	// (connectorRoleAssume, AS-385).
	connectorActuators map[string]bool
	indicators         *detect.Indicators
	chain              *detect.Chain
	coverage           map[detect.ID]RuleCoverage
	// profileRoles: EC2 instance profile -> role ARNs, from the inventory
	// (instanceProfileKey); only the profiles the batch attaches.
	profileRoles map[string][]string
	// L2: the workspace's connected AWS accounts, its automation
	// declarations and its suppressions in force.
	ownAccounts map[string]bool
	// azureApps: the client ids (lower case) of the apps the workspace's
	// Azure connections sign in with.
	azureApps    map[string]bool
	automations  []detect.Automation
	suppressions agentSuppressionSet
	// policies: the declared policy in force, by identity.
	policies map[uuid.UUID][]detect.DeclaredPolicy
	// monitoringSince is when AuthSec started watching the batch's account
	// (the connector's attrs.monitoring_since; zero before it existed): an
	// alert on activity before it is historical. Zero: unknown (nothing is
	// historical).
	monitoringSince time.Time
	// trailReads are the connector's CloudTrail read marks, one per region
	// (R-DORMANT-KEY; loaded with the batch's env alone).
	trailReads []agentTrailRead
	// principalARN / principalAccount: AuthSec's own AWS principal (the one
	// every customer's discovery role trusts), from
	// AUTHSEC_AWS_DISCOVERY_PRINCIPAL_ARN; "" when not configured.
	principalARN, principalAccount string
	// principalID: the principal's unique id (AUTHSEC_AWS_DISCOVERY_PRINCIPAL_ID,
	// optional), what cross-account CloudTrail records name it by.
	principalID string
	// managed: the connector's resources AuthSec's own event-stream stacks
	// created (aws_managed_resource, AS-260): ownProvisioning's provenance.
	managed []awsManagedResource
	// Tracking shadow only (AS-310..312; nothing live reads these): the
	// batch's connector, whether it was removed in AuthSec and when, and the
	// customer's trails AuthSec's monitoring reuses (attrs.reused_monitoring).
	connectorID        uuid.UUID
	connectorRemoved   bool
	connectorRevokedAt *time.Time
	reusedTrails       []string
	// Tracking shadow only (round 2 Q9, agent_tracking_policy3.go): when the
	// connector's event stream was revoked in AuthSec, read by the decision
	// writer after the alert transaction, never by a live decision.
	trackingStreamRevokedAt *time.Time
	trackingStreamLoaded    bool
}

// authsecAWSPrincipal is AuthSec's AWS principal ARN, its account and its
// unique id ("" when not configured).
func authsecAWSPrincipal() (arn, account, id string) {
	arn = strings.TrimSpace(os.Getenv("AUTHSEC_AWS_DISCOVERY_PRINCIPAL_ARN"))
	id = strings.TrimSpace(os.Getenv("AUTHSEC_AWS_DISCOVERY_PRINCIPAL_ID"))
	return arn, agentruntime.AccountOfARN(arn), id
}

// principalIDOf is the unique-id part of a CloudTrail principalId ("AIDA..."
// for a user, "AROA...:session" for a role session).
func principalIDOf(pid string) string {
	if i := strings.IndexByte(pid, ':'); i >= 0 {
		return pid[:i]
	}
	return pid
}

// isOwn reports whether e was made by one of AuthSec's own roles.
func (env *agentDetectEnv) isOwn(e agentruntime.Event) bool {
	return env.ownRoleIn(e, env.ownRoles)
}

// isActuator reports whether e was made by one of the own roles AuthSec
// writes with (enforcement, self-test, remediation).
func (env *agentDetectEnv) isActuator(e agentruntime.Event) bool {
	return env.ownRoleIn(e, env.actuatorRoles)
}

func (env *agentDetectEnv) ownRoleIn(e agentruntime.Event, set map[string]bool) bool {
	if env == nil || len(set) == 0 {
		return false
	}
	for _, arn := range []string{e.SessionIssuerARN, e.PrincipalARN} {
		if arn != "" && set[strings.ToLower(arn)] {
			return true
		}
	}
	return false
}

// assumedByAuthSec reports the role a successful sts:AssumeRole by AuthSec's
// own principal assumed ("" otherwise). In the same account CloudTrail names
// the caller's ARN. Cross-account it names only the caller's account and
// unique id (type AWSAccount): the account alone is not enough -- anyone in
// AuthSec's platform account would pass -- so the unique id must equal
// AUTHSEC_AWS_DISCOVERY_PRINCIPAL_ID (the principal's AIDA.../AROA... id),
// and without it cross-account assumptions teach nothing.
func (env *agentDetectEnv) assumedByAuthSec(e agentruntime.Event) string {
	if env == nil || env.principalARN == "" || e.EventSource != "sts.amazonaws.com" || e.EventName != "AssumeRole" ||
		e.ErrorCode != "" {
		return ""
	}
	byAuthSec := strings.EqualFold(e.PrincipalARN, env.principalARN) ||
		(e.PrincipalType == "AWSAccount" && env.principalAccount != "" && e.PrincipalAccountID == env.principalAccount &&
			env.principalID != "" && principalIDOf(e.PrincipalID) == env.principalID)
	if !byAuthSec {
		return ""
	}
	return strings.TrimSpace(e.RequestFacts[agentruntime.FactRoleARN])
}

// discoveryAssume deliberately excludes learned and historical roles. CloudTrail
// in the recipient account identifies the remote caller by its unique ID.
// Session names are supplemental evidence only, never proof of identity.
func (env *agentDetectEnv) discoveryAssume(e agentruntime.Event) bool {
	if env == nil || env.discoveryRole == "" || env.connectorAccount == "" ||
		env.principalAccount == "" || env.principalID == "" || e.PrincipalType != "AWSAccount" ||
		e.PrincipalAccountID != env.principalAccount || principalIDOf(e.PrincipalID) != env.principalID ||
		(e.PrincipalARN != "" && e.PrincipalARN != env.principalARN) ||
		e.AccountID != env.connectorAccount || e.RequestFacts[agentruntime.FactTargetAccount] != env.connectorAccount ||
		agentruntime.AccountOfARN(env.discoveryRole) != env.connectorAccount || env.assumedByAuthSec(e) != env.discoveryRole {
		return false
	}
	session := e.RequestFacts[agentruntime.FactRoleSessionName]
	if session != "" && session == env.discoverySession {
		return true
	}
	suffix, ok := strings.CutPrefix(session, "authsec-onboarding-")
	return ok && len(suffix) == 8 && strings.Trim(suffix, "0123456789abcdef") == ""
}

// connectorRoleAssume reports whether e is AuthSec's own principal
// (assumedByAuthSec: the exact ARN, or cross-account its account AND its
// unique id) opening one of the roles THIS connector's bindings record:
// the enforcement role, the self-test role or the remediation role
// (AS-385). The self-test runs right after connect, before any scan records
// provenance, so the binding rows are the source; the role is matched by its
// exact ARN in the connector's own account, never by a name, path, prefix or
// tag. Any other role AuthSec's principal opens is still R-XACCOUNT.
func (env *agentDetectEnv) connectorRoleAssume(e agentruntime.Event) bool {
	if env == nil || len(env.connectorActuators) == 0 || env.connectorAccount == "" ||
		e.AccountID != env.connectorAccount || e.RequestFacts[agentruntime.FactTargetAccount] != env.connectorAccount {
		return false
	}
	role := env.assumedByAuthSec(e)
	return role != "" && agentruntime.AccountOfARN(role) == env.connectorAccount && env.connectorActuators[strings.ToLower(role)]
}

// authsecTemplatePolicies are the inline policies AuthSec's role templates
// (discovery, enforcement v1/v2, remediation) put on their own roles.
var authsecTemplatePolicies = map[string]bool{
	"AuthSecCloudDiscoveryAdditionalReads": true, "AuthSecCloudDiscoveryHardDenies": true,
	"AuthSecEnforcementBoundaryWrites": true, "AuthSecSelfTestGrantsNothing": true, "AuthSecRemediationWrites": true,
}

// ownSetupWrite reports whether e is CloudFormation building one of the
// connector's own AuthSec roles from AuthSec's template: the account owner
// deploying the Quick Create, enforcement or remediation stack, which makes
// the role (CreateRole), its template's inline policies (PutRolePolicy by
// name) and its managed policies (SecurityAudit, or AuthSec's own under
// /authsec/). Anything else on those roles -- a trust change, a policy of
// another name, a call not made by CloudFormation, a role that is not this
// integration's -- is D3 as before. The document is not compared: a stack
// that rewrites a template policy under its own name is the owner's own
// stack update of AuthSec's role.
func (env *agentDetectEnv) ownSetupWrite(e agentruntime.Event) bool {
	if env == nil || env.connectorAccount == "" || e.EventSource != "iam.amazonaws.com" || e.ErrorCode != "" ||
		e.AuthorizationDenied || !strings.EqualFold(e.InvokedBy, "cloudformation.amazonaws.com") || e.AccountID != env.connectorAccount {
		return false
	}
	if !env.ownRoleNamed(e.RequestFacts[agentruntime.FactRoleName]) {
		return false
	}
	switch e.EventName {
	case "CreateRole":
		return true
	case "PutRolePolicy":
		return authsecTemplatePolicies[strings.TrimSpace(e.RequestFacts[agentruntime.FactPolicyName])]
	case "AttachRolePolicy":
		p := strings.TrimSpace(e.RequestFacts[agentruntime.FactPolicyARN])
		return strings.HasSuffix(p, ":iam::aws:policy/SecurityAudit") ||
			strings.Contains(p, ":iam::"+env.connectorAccount+":policy/authsec/")
	}
	return false
}

// ownRoleNamed reports whether name is one of the own roles in the
// connector's account (own roles are kept by ARN; IAM writes name the role).
func (env *agentDetectEnv) ownRoleNamed(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return false
	}
	acct := ":iam::" + env.connectorAccount + ":role/"
	for arn := range env.ownRoles {
		if strings.Contains(arn, acct) && strings.HasSuffix(arn, "/"+name) {
			return true
		}
	}
	return false
}

// learnOwnAssumes adds to the own roles every role the batch shows AuthSec's
// principal assuming (assumedByAuthSec): the stable signal that survives a
// reconnect onto a new role, a purge, and a role renamed by its stack.
func (env *agentDetectEnv) learnOwnAssumes(events []agentruntime.Event) {
	if env == nil {
		return
	}
	for _, e := range events {
		if r := env.assumedByAuthSec(e); r != "" {
			env.ownRoles[strings.ToLower(r)] = true
		}
	}
}

// agentHistoryGrace: activity in the hour before monitoring started is still
// current -- what a person did while connecting (or just before, to try the
// product) is what they expect to see, and clocks and CloudTrail delivery
// are not exact. Older activity is history.
const agentHistoryGrace = time.Hour

// historical reports whether an event happened before AuthSec started
// watching the account (less agentHistoryGrace).
func (env *agentDetectEnv) historical(e agentruntime.Event) bool {
	return env != nil && !env.monitoringSince.IsZero() && !e.EventTime.IsZero() &&
		e.EventTime.Before(env.monitoringSince.Add(-agentHistoryGrace))
}

// agentTrailRead is one region's general cloud_trail_cursor row (147):
// CloudTrail up to ReadTo was asked for, and a partial read left what is
// before CoveredFrom unread.
type agentTrailRead struct {
	CoveredFrom, ReadTo time.Time
	Partial             bool
}

func loadAgentTrailReads(tx *gorm.DB, ws, connector uuid.UUID) (out []agentTrailRead, err error) {
	if ok, err := relExists(tx, "cloud_trail_cursor"); err != nil || !ok {
		return nil, err
	}
	err = tx.Raw(`SELECT covered_from, read_to, partial FROM cloud_trail_cursor
	               WHERE workspace_id = ? AND connector_id = ? AND stream = 'general'`, ws, connector).Scan(&out).Error
	return out, err
}

// unread reports whether part of CloudTrail since from is known not to have
// been read for the connector: a read is still behind or was cut short after
// from, or a region was last read before from. A connector with no mark (no
// scan has read it) says nothing either way.
func (env *agentDetectEnv) unread(from time.Time) bool {
	for _, r := range env.trailReads {
		if r.ReadTo.Before(from) || (r.Partial && r.CoveredFrom.After(from)) {
			return true
		}
	}
	return false
}

// evalContext is the detect context for one subject.
func (env *agentDetectEnv) evalContext(subj agentruntime.Subject, own, actuator bool) detect.EvalContext {
	x := detect.EvalContext{AI: AgentAlertLabels[subj.Label] || subj.DormantAI, Compute: len(subj.WorkloadIDs) > 0, AuthSecOwn: own,
		AuthSecActuator: own && actuator,
		Unresolved:      subj.Label == AgentAlertLabelUnresolved, VendorApp: subj.VendorApp}
	if env == nil {
		return x
	}
	x.DiscoveryAssume, x.Unread = env.discoveryAssume, env.unread
	if len(env.connectorActuators) > 0 {
		x.ConnectorRoleAssume = env.connectorRoleAssume
	}
	x.OwnSetupWrite, x.AzureOwnApp = env.ownSetupWrite, env.azureOwnApp
	if len(env.managed) > 0 {
		x.OwnProvisioning, x.OwnSetupRefusal = env.ownProvisioning, env.setupRefusal
	}
	x.ConnectorAccount, x.Indicators, x.Chain = env.connectorAccount, env.indicators, env.chain
	if len(env.profileRoles) > 0 {
		m := env.profileRoles
		x.ProfileRoles = func(account, profile string) []string { return m[instanceProfileKey(account, profile)] }
	}
	x.OwnAccounts, x.Automations = env.ownAccounts, env.automations
	x.Policies = env.policies[subj.IdentityID]
	if set := awsranges.Current(); set != nil {
		x.Outside = func(ip string) (bool, bool) {
			inside, ok := awsranges.InsideAWSOrPrivate(set, ip)
			return !inside, ok
		}
	}
	return x
}

// loadOwnProvenance is what a call is matched against as AuthSec's own, per
// AWS connector of ws (only those in connectors; nil: every one), in a fixed
// number of statements. The uuid.Nil entry holds what is the workspace's and
// no connector's: AuthSec's own roles and principal.
func loadOwnProvenance(tx *gorm.DB, ws uuid.UUID, connectors []uuid.UUID) (map[uuid.UUID]*agentDetectEnv, error) {
	base := agentDetectEnv{ownRoles: map[string]bool{}, actuatorRoles: map[string]bool{}}
	base.principalARN, base.principalAccount, base.principalID = authsecAWSPrincipal()
	if err := loadOwnRoles(tx, ws, &base); err != nil {
		return nil, err
	}
	out := map[uuid.UUID]*agentDetectEnv{uuid.Nil: &base}
	var conns []struct {
		ID        uuid.UUID
		ScopeID   string
		Attrs     json.RawMessage
		Status    string
		RevokedAt *time.Time
	}
	q, args := `SELECT id, scope_id, attrs, status, revoked_at FROM cloud_connector WHERE workspace_id = ? AND provider = 'aws'`, []any{ws}
	if connectors != nil {
		q, args = q+` AND id IN ?`, append(args, connectors)
	}
	if err := tx.Raw(q, args...).Scan(&conns).Error; err != nil {
		return nil, err
	}
	for _, c := range conns {
		env := base
		env.connectorAccount, env.connectorID = c.ScopeID, c.ID
		// Tracking shadow (S12): an integration removed in AuthSec expects
		// its stacks to be deleted.
		env.connectorRemoved, env.connectorRevokedAt = c.Status == models.CloudConnectorRevoked, c.RevokedAt
		cc := models.CloudConnector{Attrs: c.Attrs}
		attrs := cc.AWSAttrs()
		for _, m := range attrs.ReusedMonitoring {
			if m.TrailARN != "" {
				env.reusedTrails = append(env.reusedTrails, m.TrailARN)
			}
		}
		env.discoveryRole, env.discoverySession = attrs.RoleARN, scanSessionName(c.ID)
		// Only a connector onboarded since monitoring_since exists has one.
		// An older connector has long finished its first read, so nothing it
		// delivers now is history.
		if attrs.MonitoringSince != nil {
			env.monitoringSince = attrs.MonitoringSince.UTC()
		}
		out[c.ID] = &env
	}
	managed, err := loadAWSManagedResources(tx, ws, connectors...)
	if err != nil {
		return nil, err
	}
	for _, m := range managed {
		if env := out[m.ConnectorID]; env != nil && m.ConnectorID != uuid.Nil {
			env.managed = append(env.managed, m)
		}
	}
	// AS-385: the roles each connector's bindings record (they exist from
	// connect, before the first scan), whatever their state: a late
	// CloudTrail record of an assumption made before a revoke is still
	// AuthSec's own.
	var roles []struct {
		ConnectorID uuid.UUID
		RoleARN     string
	}
	if err := tx.Raw(`SELECT connector_id, role_arn FROM cloud_enforcement_binding WHERE workspace_id = ? AND role_arn <> ''
	                  UNION SELECT connector_id, selftest_role_arn FROM cloud_enforcement_binding WHERE workspace_id = ? AND selftest_role_arn <> ''
	                  UNION SELECT connector_id, role_arn FROM cloud_remediation_binding WHERE workspace_id = ? AND provider = 'aws' AND role_arn <> ''`,
		ws, ws, ws).Scan(&roles).Error; err != nil {
		return nil, err
	}
	for _, r := range roles {
		env, arn := out[r.ConnectorID], strings.ToLower(strings.TrimSpace(r.RoleARN))
		if env == nil || r.ConnectorID == uuid.Nil || arn == "" {
			continue
		}
		if env.connectorActuators == nil {
			env.connectorActuators = map[string]bool{}
		}
		env.connectorActuators[arn] = true
	}
	return out, nil
}

// loadOwnRoles reads AuthSec's own roles in ws into env, by what is stable
// about them:
//   - the discovery role of every AWS connector, and every discovery role it
//     used before (attrs.role_arn_history: a reconnect onto a new role leaves
//     the old one's activity in CloudTrail);
//   - the enforcement and self-test roles, the remediation role: the roles
//     AuthSec writes with (stops, access policies, fixes), whose writes are
//     recorded with intent in AuthSec and proven by CloudTrail;
//   - every role whose trust policy lets AuthSec's own principal, and no one
//     else, assume it (the inventory's trust edges). A role another principal
//     may also assume is not AuthSec's alone, and its activity is still
//     evaluated.
//
// Roles a batch shows AuthSec's principal assuming are added per batch
// (learnOwnAssumes).
func loadOwnRoles(tx *gorm.DB, ws uuid.UUID, env *agentDetectEnv) error {
	var arns []string
	if err := tx.Raw(`SELECT attrs->>'role_arn' FROM cloud_connector WHERE workspace_id = ? AND provider = 'aws'
	                    AND COALESCE(attrs->>'role_arn', '') <> ''
	                  UNION SELECT jsonb_array_elements_text(attrs->'role_arn_history') FROM cloud_connector
	                   WHERE workspace_id = ? AND provider = 'aws' AND jsonb_typeof(attrs->'role_arn_history') = 'array'`,
		ws, ws).Scan(&arns).Error; err != nil {
		return err
	}
	var actuators []string
	if err := tx.Raw(`SELECT role_arn FROM cloud_enforcement_binding WHERE workspace_id = ? AND role_arn <> ''
	                  UNION SELECT selftest_role_arn FROM cloud_enforcement_binding WHERE workspace_id = ? AND selftest_role_arn <> ''
	                  UNION SELECT role_arn FROM cloud_remediation_binding WHERE workspace_id = ? AND role_arn <> ''`,
		ws, ws, ws).Scan(&actuators).Error; err != nil {
		return err
	}
	for _, a := range actuators {
		a = strings.ToLower(strings.TrimSpace(a))
		env.ownRoles[a], env.actuatorRoles[a] = true, true
	}
	if env.principalARN != "" {
		var trusted []string
		if err := tx.Raw(`SELECT ci.native_id FROM cloud_identity ci
		                   WHERE ci.workspace_id = ? AND ci.kind = ?
		                     AND EXISTS (SELECT 1 FROM cloud_assume_edge e
		                                  WHERE e.workspace_id = ci.workspace_id AND e.identity_id = ci.id
		                                    AND lower(e.subject) = lower(?))
		                     AND NOT EXISTS (SELECT 1 FROM cloud_assume_edge e
		                                      WHERE e.workspace_id = ci.workspace_id AND e.identity_id = ci.id
		                                        AND lower(e.subject) <> lower(?) AND e.subject_kind <> ?)`,
			ws, models.CloudIdentityIAMRole, env.principalARN, env.principalARN, models.AssumeSubjectCloudService).
			Scan(&trusted).Error; err != nil {
			return err
		}
		arns = append(arns, trusted...)
	}
	for _, a := range arns {
		env.ownRoles[strings.ToLower(strings.TrimSpace(a))] = true
	}
	return nil
}

// loadAgentDetectEnv reads the connected account, AuthSec's own roles and
// the indicator list for ws.
func loadAgentDetectEnv(ctx context.Context, db *gorm.DB, ws, connectorID uuid.UUID, now time.Time) (*agentDetectEnv, error) {
	var env *agentDetectEnv
	var feed []agentIndicatorRow
	err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		envs, err := loadOwnProvenance(tx, ws, []uuid.UUID{connectorID})
		if err != nil {
			return err
		}
		if env = envs[connectorID]; env == nil {
			env = envs[uuid.Nil]
		}
		env.ownAccounts = map[string]bool{}
		// L2: every connected AWS account of the workspace is its own for
		// R-XACCOUNT.
		var accts []string
		if err := tx.Raw(`SELECT scope_id FROM cloud_connector WHERE workspace_id = ? AND provider = 'aws' AND scope_id <> ''`,
			ws).Scan(&accts).Error; err != nil {
			return err
		}
		for _, a := range accts {
			env.ownAccounts[strings.TrimSpace(a)] = true
		}
		if env.azureApps, err = loadAzureApps(tx, ws); err != nil {
			return err
		}
		if env.automations, err = loadAgentAutomations(tx, ws); err != nil {
			return err
		}
		if env.suppressions, err = loadAgentSuppressions(tx, ws, now); err != nil {
			return err
		}
		if env.policies, err = loadAgentDeclaredPolicies(tx, ws); err != nil {
			return err
		}
		env.trailReads, err = loadAgentTrailReads(tx, ws, connectorID)
		return err
	})
	if err != nil {
		return nil, err
	}
	feed, _, err = readIndicatorFeed(ctx, db, now)
	if err != nil {
		return nil, err
	}
	list := make([]detect.Indicator, 0, len(feed))
	for _, f := range feed {
		// Past its stated age an entry no longer matches, as a workspace's own
		// stops at its expiry: an address changes hands, and coverage already
		// counts only entries within their age.
		if f.Stale {
			continue
		}
		list = append(list, detect.Indicator{Kind: f.Kind, Value: f.Value, Source: f.Source})
	}
	// N1-8: the workspace's own live entries (agent_indicator_entries.go).
	if err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		own, err := readWorkspaceIndicators(tx, ws, now)
		list = append(list, own...)
		return err
	}); err != nil {
		return nil, err
	}
	env.indicators = detect.NewIndicators(list)
	return env, nil
}

// loadAzureApps reads the client ids of the apps ws's Azure connections use
// (cloud_connector.auth_ref "azure-app:<client id>").
func loadAzureApps(tx *gorm.DB, ws uuid.UUID) (map[string]bool, error) {
	var refs []string
	if err := tx.Raw(`SELECT DISTINCT auth_ref FROM cloud_connector
	                   WHERE workspace_id = ? AND provider = ? AND auth_ref LIKE 'azure-app:_%'`,
		ws, models.CloudProviderAzure).Scan(&refs).Error; err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, r := range refs {
		out[strings.ToLower(strings.TrimPrefix(r, "azure-app:"))] = true
	}
	return out, nil
}

// azureOwnApp reports whether e was made with one of those apps.
func (env *agentDetectEnv) azureOwnApp(e agentruntime.Event) bool {
	id := strings.ToLower(strings.TrimSpace(e.RequestFacts[agentruntime.FactAppID]))
	return e.Provider == agentruntime.ProviderAzure && id != "" && env.azureApps[id]
}

// instanceProfileKey keys an instance profile reference: a profile ARN by
// itself (lower case), a bare name with the account it was attached in.
func instanceProfileKey(account, profile string) string {
	profile = strings.TrimSpace(profile)
	if strings.HasPrefix(profile, "arn:") {
		return "arn:" + strings.ToLower(profile)
	}
	return "name:" + account + "|" + profile
}

// loadInstanceProfileRoles resolves the EC2 instance profiles the batch's
// events attach (agentruntime.FactInstanceProfile, with no role named) to the
// role(s) they hold, from the IAM scan's inventory: each iam_role identity
// keeps the instance profiles it is in (attrs.instance_profiles, D-52). A
// name resolves only to roles of the account the call was made in. Nil when
// no event attaches a profile; one statement under RLS for ws otherwise.
func loadInstanceProfileRoles(ctx context.Context, db *gorm.DB, ws uuid.UUID, targets []agentAlertTarget) (map[string][]string, error) {
	want := map[string]bool{}
	var arns, names []string
	for _, t := range targets {
		for _, e := range t.events {
			p := strings.TrimSpace(e.RequestFacts[agentruntime.FactInstanceProfile])
			if p == "" || e.RequestFacts[agentruntime.FactPassedRole] != "" {
				continue
			}
			k := instanceProfileKey(e.AccountID, p)
			if want[k] {
				continue
			}
			want[k] = true
			if strings.HasPrefix(k, "arn:") {
				arns = append(arns, strings.ToLower(p))
			} else {
				names = append(names, p)
			}
		}
	}
	if len(want) == 0 {
		return nil, nil
	}
	if arns == nil {
		arns = []string{""}
	}
	if names == nil {
		names = []string{""}
	}
	var rows []struct {
		RoleARN    string
		ProfileARN string
		Name       string
	}
	if err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		return tx.Raw(`SELECT ci.native_id AS role_arn, COALESCE(p->>'arn', '') AS profile_arn, COALESCE(p->>'name', '') AS name
		                 FROM cloud_identity ci
		                 CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(ci.attrs->'instance_profiles') = 'array'
		                                                              THEN ci.attrs->'instance_profiles' ELSE '[]'::jsonb END) p
		                WHERE ci.workspace_id = ? AND ci.kind = ?
		                  AND (lower(p->>'arn') IN ? OR p->>'name' IN ?)
		                ORDER BY ci.native_id`, ws, models.CloudIdentityIAMRole, arns, names).Scan(&rows).Error
	}); err != nil {
		return nil, err
	}
	out := map[string][]string{}
	add := func(k, role string) {
		if !want[k] {
			return
		}
		for _, r := range out[k] {
			if r == role {
				return
			}
		}
		out[k] = append(out[k], role)
	}
	for _, r := range rows {
		if r.ProfileARN != "" {
			add(instanceProfileKey("", r.ProfileARN), r.RoleARN)
		}
		if r.Name != "" {
			add(instanceProfileKey(agentruntime.AccountOfARN(r.RoleARN), r.Name), r.RoleARN)
		}
	}
	return out, nil
}

/* ------------------------------------------------------------------------- */
/*                               Indicator feed                               */
/* ------------------------------------------------------------------------- */

type agentIndicatorRow struct {
	ID          uuid.UUID `json:"id" gorm:"column:id"`
	Kind        string    `json:"kind" gorm:"column:kind"`
	Value       string    `json:"value" gorm:"column:value"`
	Source      string    `json:"source" gorm:"column:source"`
	PublishedAt time.Time `json:"published_at" gorm:"column:published_at"`
	MaxAgeDays  int       `json:"max_age_days" gorm:"column:max_age_days"`
	Stale       bool      `json:"stale" gorm:"-"`
}

// AgentIndicator is one effective R-INDICATOR entry as the API lists it.
type AgentIndicator = agentIndicatorRow

// readIndicatorFeed is the live (not retired) indicator feed and whether
// every entry is past its stated age (the rule is then degraded).
func readIndicatorFeed(ctx context.Context, db *gorm.DB, now time.Time) ([]agentIndicatorRow, bool, error) {
	var rows []agentIndicatorRow
	// TENANT-EXEMPT: agent_indicator_feed is platform-wide threat data (published attacker user agents and IPs), not a workspace's rows; it has no workspace_id.
	if err := db.WithContext(ctx).Raw(`SELECT id, kind, value, source, published_at, max_age_days FROM agent_indicator_feed
	                                    WHERE retired_at IS NULL ORDER BY kind, value`).Scan(&rows).Error; err != nil {
		return nil, false, err
	}
	allStale := len(rows) > 0
	for i := range rows {
		rows[i].Stale = now.Sub(rows[i].PublishedAt) > time.Duration(rows[i].MaxAgeDays)*24*time.Hour
		if !rows[i].Stale {
			allStale = false
		}
	}
	if rows == nil {
		rows = []agentIndicatorRow{}
	}
	return rows, allStale, nil
}

// ListAgentIndicators is GET /agent-runtime/indicators: the live feed with
// each entry's staleness.
func ListAgentIndicators(ctx context.Context, db *gorm.DB) ([]AgentIndicator, error) {
	rows, _, err := readIndicatorFeed(ctx, db, time.Now().UTC())
	return rows, err
}

/* ------------------------------------------------------------------------- */
/*                                  The chain                                 */
/* ------------------------------------------------------------------------- */

type chainIssued struct {
	EventID   string    `json:"event_id,omitempty"` // N1-3: the issuing call, cited by R-FAST-PIVOT
	At        time.Time `json:"at"`
	Issuer    string    `json:"issuer"`
	Via       string    `json:"via"`
	IssueIP   string    `json:"ip,omitempty"`
	IssueUA   string    `json:"ua,omitempty"`
	IssuerIPs []string  `json:"issuer_ips,omitempty"`
	IssuerUAs []string  `json:"issuer_uas,omitempty"`
	// Cognito issuance: the identity id and the user pools its logins named.
	CognitoIdentity string   `json:"cognito_identity,omitempty"`
	UserPools       []string `json:"user_pools,omitempty"`
}

// chainSignUp is one successful SignUp (L2-6: keyed by its user pool).
type chainSignUp struct {
	At      time.Time `json:"at"`
	Account string    `json:"account"`
	Pool    string    `json:"pool,omitempty"`
}

// chainCognitoID is the first sighting of a Cognito identity id (kind
// 'cognito_id', kept cognitoIDTTL so an existing user is not taken for a
// new one).
type chainCognitoID struct {
	FirstSeen    time.Time `json:"first_seen"`
	IdentityPool string    `json:"identity_pool,omitempty"`
	UserPools    []string  `json:"user_pools,omitempty"`
}

// cognitoIDTTL is how long a Cognito identity's first sighting is kept.
const cognitoIDTTL = 30 * 24 * time.Hour

func splitPools(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

type detectStateRow struct {
	ScopeID uuid.UUID
	Kind    string
	Key     string
	State   json.RawMessage
}

// recordAgentChain writes the batch's credential issuances (with their
// issuer's known places) and Cognito sign-ups into the workspace chain, then
// loads the chain entries this batch's calls may need: the issuances of the
// keys it uses and the sign-ups of its accounts. Rows are inserted ON
// CONFLICT DO NOTHING (the first delivery of an issuance wins), so poll and
// stream deliveries of the same events change nothing.
//
// L2-6: Cognito sign-ups are keyed by their user pool (a sign-up whose
// record names no pool cannot be linked and is not recorded), and every
// cognito-identity call that names an identity id records the identity's
// first sighting with its pools (kind 'cognito_id'). Calls with no principal
// (Cognito's unauthenticated APIs) arrive as targets without a subject: they
// feed the chain only.
func recordAgentChain(ctx context.Context, db *gorm.DB, ws uuid.UUID, targets []agentAlertTarget, now time.Time) (*detect.Chain, error) {
	chain := detect.NewChain()
	keys := map[string]bool{}
	err := tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
		for _, t := range targets {
			var places struct {
				ips, uas map[string]bool
				loaded   bool
			}
			for _, e := range t.events {
				if e.AccessKeyID != "" {
					keys[e.AccessKeyID] = true
				}
				if detect.IsCognitoSignUp(e) {
					if pool := e.RequestFacts[agentruntime.FactUserPoolID]; pool != "" {
						st, _ := json.Marshal(chainSignUp{At: e.EventTime.UTC(), Account: e.AccountID, Pool: pool})
						if err := upsertDetectState(tx, ws, uuid.Nil, "signup", pool+"|"+e.EventID, st, now, true); err != nil {
							return err
						}
					}
					continue
				}
				if e.EventSource == "cognito-identity.amazonaws.com" && e.ErrorCode == "" {
					if id := e.RequestFacts[agentruntime.FactCognitoIdentityID]; id != "" {
						st, _ := json.Marshal(chainCognitoID{FirstSeen: e.EventTime.UTC(), IdentityPool: e.RequestFacts[agentruntime.FactIdentityPoolID],
							UserPools: splitPools(e.RequestFacts[agentruntime.FactCognitoLoginPools])})
						if err := upsertDetectStateTTL(tx, ws, uuid.Nil, "cognito_id", id, st, now, true, cognitoIDTTL); err != nil {
							return err
						}
					}
				}
				via, ok := detect.IsIssuance(e)
				if !ok || e.InvokedBy != "" || t.own {
					continue
				}
				if !places.loaded {
					places.ips, places.uas, places.loaded = map[string]bool{}, map[string]bool{}, true
					var rows []struct{ Kind, Key string }
					if err := tx.Raw(`SELECT kind, key FROM agent_alert_baseline WHERE workspace_id = ? AND identity_id = ?
					                    AND kind IN ('ip_any', 'ua') ORDER BY last_seen DESC LIMIT 200`, ws, t.subj.IdentityID).
						Scan(&rows).Error; err != nil {
						return err
					}
					for _, r := range rows {
						if r.Kind == detect.KindIPAny {
							places.ips[r.Key] = true
						} else {
							places.uas[r.Key] = true
						}
					}
				}
				c := chainIssued{At: e.EventTime.UTC(), Issuer: issuerName(e), Via: via, IssueIP: strings.TrimSpace(e.SourceIP),
					IssueUA: detect.UAFamily(e.UserAgent)}
				if via == "cognito" {
					c.CognitoIdentity = e.RequestFacts[agentruntime.FactCognitoIdentityID]
					c.UserPools = splitPools(e.RequestFacts[agentruntime.FactCognitoLoginPools])
				}
				for ip := range places.ips {
					c.IssuerIPs = append(c.IssuerIPs, ip)
				}
				for ua := range places.uas {
					c.IssuerUAs = append(c.IssuerUAs, ua)
				}
				c.EventID = e.EventID
				st, _ := json.Marshal(c)
				if err := upsertDetectState(tx, ws, uuid.Nil, "issued", e.RequestFacts[agentruntime.FactIssuedKeyID], st, now, true); err != nil {
					return err
				}
			}
		}
		if len(keys) == 0 {
			return nil
		}
		var rows []detectStateRow
		var keyList []string
		for k := range keys {
			keyList = append(keyList, k)
		}
		if err := tx.Raw(`SELECT scope_id, kind, key, state FROM agent_detect_state
		                   WHERE workspace_id = ? AND scope_id = ? AND expires_at > ? AND kind = 'issued' AND key = ANY(?)`,
			ws, uuid.Nil, now, pq.StringArray(keyList)).Scan(&rows).Error; err != nil {
			return err
		}
		// The Cognito identities those keys were issued for, then the
		// sign-ups of their user pools.
		ids, pools := map[string]bool{}, map[string]bool{}
		for _, r := range rows {
			var c chainIssued
			if json.Unmarshal(r.State, &c) == nil && c.Via == "cognito" && c.CognitoIdentity != "" {
				ids[c.CognitoIdentity] = true
				for _, p := range c.UserPools {
					pools[p] = true
				}
			}
		}
		if len(ids) > 0 {
			var idList []string
			for id := range ids {
				idList = append(idList, id)
			}
			var idRows []detectStateRow
			if err := tx.Raw(`SELECT scope_id, kind, key, state FROM agent_detect_state
			                   WHERE workspace_id = ? AND scope_id = ? AND expires_at > ? AND kind = 'cognito_id' AND key = ANY(?)`,
				ws, uuid.Nil, now, pq.StringArray(idList)).Scan(&idRows).Error; err != nil {
				return err
			}
			for _, r := range idRows {
				var c chainCognitoID
				if json.Unmarshal(r.State, &c) == nil {
					for _, p := range c.UserPools {
						pools[p] = true
					}
				}
			}
			rows = append(rows, idRows...)
		}
		if len(pools) > 0 {
			var poolList []string
			for p := range pools {
				poolList = append(poolList, strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(p)+"|%")
			}
			var suRows []detectStateRow
			if err := tx.Raw(`SELECT scope_id, kind, key, state FROM agent_detect_state
			                   WHERE workspace_id = ? AND scope_id = ? AND expires_at > ? AND kind = 'signup' AND key LIKE ANY(?)`,
				ws, uuid.Nil, now, pq.StringArray(poolList)).Scan(&suRows).Error; err != nil {
				return err
			}
			rows = append(rows, suRows...)
		}
		for _, r := range rows {
			switch r.Kind {
			case "issued":
				var c chainIssued
				if json.Unmarshal(r.State, &c) != nil {
					continue
				}
				is := detect.Issued{At: c.At, Issuer: c.Issuer, Via: c.Via, IssueIP: c.IssueIP, IssueUA: c.IssueUA,
					IssuerIPs: map[string]bool{}, IssuerUAs: map[string]bool{}, CognitoIdentity: c.CognitoIdentity, UserPools: c.UserPools}
				for _, ip := range c.IssuerIPs {
					is.IssuerIPs[ip] = true
				}
				for _, ua := range c.IssuerUAs {
					is.IssuerUAs[ua] = true
				}
				is.EventID = c.EventID
				chain.Issued[r.Key] = is
			case "signup":
				// Rows written before L2 are keyed by account and name no
				// pool: they link nothing (and expire within 25 hours).
				var c chainSignUp
				if json.Unmarshal(r.State, &c) == nil && c.Pool != "" {
					chain.SignUps[c.Pool] = append(chain.SignUps[c.Pool], c.At)
				}
			case "cognito_id":
				var c chainCognitoID
				if json.Unmarshal(r.State, &c) == nil {
					chain.CognitoIDs[r.Key] = detect.CognitoIdentity{FirstSeen: c.FirstSeen, IdentityPool: c.IdentityPool, UserPools: c.UserPools}
				}
			}
		}
		return nil
	})
	return chain, err
}

// issuerName is the issuing principal as an alert names it.
func issuerName(e agentruntime.Event) string {
	if a := e.Attribution(); a.ARN != "" {
		return a.ARN
	}
	if e.PrincipalARN != "" {
		return e.PrincipalARN
	}
	return "access key " + e.AccessKeyID
}

// upsertDetectState writes one agent_detect_state row; keepFirst leaves an
// existing row unchanged (chain rows), else the state is replaced.
func upsertDetectState(tx *gorm.DB, ws, scope uuid.UUID, kind, key string, state json.RawMessage, now time.Time, keepFirst bool) error {
	return upsertDetectStateTTL(tx, ws, scope, kind, key, state, now, keepFirst, detectStateTTL)
}

// upsertDetectStateTTL is upsertDetectState with the row's own lifetime.
func upsertDetectStateTTL(tx *gorm.DB, ws, scope uuid.UUID, kind, key string, state json.RawMessage, now time.Time, keepFirst bool,
	ttl time.Duration) error {
	if key == "" {
		return nil
	}
	conflict := `DO UPDATE SET state = EXCLUDED.state, updated_at = EXCLUDED.updated_at, expires_at = EXCLUDED.expires_at`
	if keepFirst {
		conflict = `DO NOTHING`
	}
	return tx.Exec(`INSERT INTO agent_detect_state (workspace_id, scope_id, kind, key, state, updated_at, expires_at)
	                VALUES (?, ?, ?, ?, ?::jsonb, ?, ?)
	                ON CONFLICT (workspace_id, scope_id, kind, key) `+conflict,
		ws, scope, kind, truncate(key, 2600), string(state), now, now.Add(ttl)).Error
}

// loadAgentDetectWindows installs the identity's live rule windows into b.
func loadAgentDetectWindows(tx *gorm.DB, ws, identity uuid.UUID, b *detect.Baseline, now time.Time) error {
	var rows []detectStateRow
	if err := tx.Raw(`SELECT scope_id, kind, key, state FROM agent_detect_state
	                   WHERE workspace_id = ? AND scope_id = ? AND kind = 'window' AND expires_at > ?`,
		ws, identity, now).Scan(&rows).Error; err != nil {
		return err
	}
	for _, r := range rows {
		var w detect.Window
		if json.Unmarshal(r.State, &w) == nil {
			b.LoadWindow(r.Key, &w)
		}
	}
	return nil
}

// saveAgentDetectWindows persists the windows the evaluation changed.
func saveAgentDetectWindows(tx *gorm.DB, ws, identity uuid.UUID, b *detect.Baseline, now time.Time) error {
	for key, w := range b.DirtyWindows() {
		w.Prune(now, 24*time.Hour)
		// DECISION N1-2: a window past the row's bound drops its oldest
		// entries, never the whole window (review §2: windows over 15 KB were
		// wiped, so a long sweep lost what it had counted).
		w.Bound(detect.WindowBudget)
		st, err := json.Marshal(w)
		if err != nil {
			return err
		}
		ttl := detectStateTTL
		if strings.HasPrefix(key, detect.TokenWindow) && len(w.Fired) == 0 {
			ttl = detectTokenTTL
		}
		if err := upsertDetectStateTTL(tx, ws, identity, "window", key, st, now, false, ttl); err != nil {
			return err
		}
	}
	return nil
}
