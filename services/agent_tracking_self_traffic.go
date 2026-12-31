package services

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/tenancy"
)

/* agent_tracking_self_traffic.go: how much of a workspace's stored AWS
   evidence is AuthSec's own traffic (tracking shadow, brief §2 "Narrow
   filters", AS-310). Read only: it reads agent_evidence_event,
   aws_managed_resource and the connectors' own roles under RLS for the
   workspace and writes nothing.

   Self traffic is recognised by EXACT ARN only, never by a name:
     - eventbridge_invoke_role_assume: sts:AssumeRole by events.amazonaws.com
       (invokedBy) of a role aws_managed_resource records as a connector's
       event_invoke_role (the event stream stack's own invoke role);
     - apidestinations_role_assume: sts:AssumeRole by
       apidestinations.events.amazonaws.com of the account's API destinations
       service-linked role, in an account with a recorded AuthSec connection
       (the role is AWS's and shared by every connection of the account:
       counted, never attributed to AuthSec alone);
     - apidestinations_connection_secret_read: GetSecretValue by that role of
       a recorded connection's own secret (AS-270);
     - authsec_discovery_role / authsec_actuator_role: calls by a
       connector's discovery role (attrs.role_arn and its history) or by an
       enforcement, self-test or remediation role;
     - authsec_role_assume: AuthSec's own principal opening one of those
       roles, as detection proves it (assumedByAuthSec: the exact ARN, or
       cross-account its account AND unique id; records written before the id
       was kept stay independent, AS-422);
     - authsec_stack_provisioning: CloudFormation (invokedBy) acting on a
       recorded role or trail, or AWS refusing the recorded setup role a read
       the stack makes (setupRefusal, as detection proves it).
   Everything else is independent. An event that only LOOKS like AuthSec's
   (an "AuthSec" name with no exact recorded ARN) is counted independent and
   listed under lookalikes.

   The proposed template change (not applied; no version bump, no publish):
   in AuthSecEventRule's two ForwardAll branches, add events.amazonaws.com
   to the invokedBy anything-but list and add one branch that admits
   events.amazonaws.com calls except an AssumeRole of the stack's own invoke
   role (requestParameters.roleArn anything-but [!GetAtt
   AuthSecEventInvokeRole.Arn]). ProposedFilter counts what that would drop
   from the stream and what independent EventBridge activity it keeps. */

// Self-traffic categories.
const (
	SelfTrafficInvokeRoleAssume = "eventbridge_invoke_role_assume"
	SelfTrafficSLRAssume        = "apidestinations_role_assume"
	SelfTrafficSecretRead       = "apidestinations_connection_secret_read"
	SelfTrafficDiscovery        = "authsec_discovery_role"
	SelfTrafficActuator         = "authsec_actuator_role"
	SelfTrafficRoleAssume       = "authsec_role_assume"
	SelfTrafficProvisioning     = "authsec_stack_provisioning"
	SelfTrafficIndependent      = "independent"
)

// selfTrafficMaxRows bounds one report's read (Truncated says when hit).
const selfTrafficMaxRows = 200000

// SelfTrafficCount is a total with its self-traffic part.
type SelfTrafficCount struct {
	Total int `json:"total"`
	Self  int `json:"self"`
}

// SelfTrafficBucket is one category's events.
type SelfTrafficBucket struct {
	Count int `json:"count"`
	// BySource: the path that delivered the event first.
	BySource map[string]int `json:"by_source"`
	// StreamOnly / PollOnly / Both: by every path that delivered it (the
	// stream; the CloudTrail poll or a trail backfill).
	StreamOnly        int            `json:"stream_only"`
	PollOnly          int            `json:"poll_only"`
	Both              int            `json:"both"`
	ByOperation       map[string]int `json:"by_operation"`
	ByAccount         map[string]int `json:"by_account"`
	ByTemplateVersion map[string]int `json:"by_template_version,omitempty"`
	FirstEvent        *time.Time     `json:"first_event,omitempty"`
	LastEvent         *time.Time     `json:"last_event,omitempty"`
}

// SelfTrafficExample is one event shown as an example (no payload).
type SelfTrafficExample struct {
	EventID   string    `json:"event_id"`
	EventTime time.Time `json:"event_time"`
	Operation string    `json:"operation"`
	InvokedBy string    `json:"invoked_by,omitempty"`
	Target    string    `json:"target,omitempty"`
	Reason    string    `json:"reason,omitempty"`
}

// SelfTrafficFilter is the proposed narrow stream filter's effect.
type SelfTrafficFilter struct {
	Description string `json:"description"`
	// StreamBefore / StreamAfter: the stream-delivered events now, and with
	// the filter (the denominator the stream would send).
	StreamBefore int `json:"stream_before"`
	StreamAfter  int `json:"stream_after"`
	Dropped      int `json:"dropped"`
	// AlreadyExcluded: stream events of the API destinations role that the
	// 2026-12-17 template already excludes (an older stack sent them).
	AlreadyExcluded int `json:"already_excluded"`
	// RetainedEventBridge: independent events EventBridge made on the
	// account's behalf (invokedBy events.amazonaws.com, not AuthSec's invoke
	// role) that the narrow filter keeps and a blanket invokedBy exclusion
	// would lose.
	RetainedEventBridge         int                  `json:"retained_eventbridge"`
	RetainedEventBridgeExamples []SelfTrafficExample `json:"retained_eventbridge_examples"`
	RetainedExamples            []SelfTrafficExample `json:"retained_examples"`
}

// SelfTrafficReportResult is SelfTrafficReport's answer.
type SelfTrafficReportResult struct {
	From        time.Time                     `json:"from"`
	To          time.Time                     `json:"to"`
	Total       int                           `json:"total"`
	Self        int                           `json:"self"`
	Independent int                           `json:"independent"`
	Categories  map[string]*SelfTrafficBucket `json:"categories"`
	BySource    map[string]*SelfTrafficCount  `json:"by_source"`
	ByAccount   map[string]*SelfTrafficCount  `json:"by_account"`
	// Recorded: what the exact-ARN check had to match against.
	Recorded struct {
		InvokeRoles   int  `json:"invoke_roles"`
		Connections   int  `json:"connections"`
		Discovery     int  `json:"discovery_roles"`
		Actuators     int  `json:"actuator_roles"`
		ManagedRows   int  `json:"managed_rows"`
		ProvenanceSet bool `json:"provenance_available"`
	} `json:"recorded"`
	Lookalikes        int                  `json:"lookalikes"`
	LookalikeExamples []SelfTrafficExample `json:"lookalike_examples"`
	ProposedFilter    SelfTrafficFilter    `json:"proposed_filter"`
	Truncated         bool                 `json:"truncated"`
	// OwnSetupShadow (round 2 Q7, tracking/3): the live own-provisioning
	// quiet decision against the exact-template check, from the persisted
	// decisions of the window. Shadow only.
	OwnSetupShadow *SelfTrafficOwnSetup `json:"own_setup_shadow"`
	// PollExclusionPreview (AS-369): what the scheduled poll's exclusion of
	// EventBridge's own invoke-role AssumeRole would leave out of this
	// window, with every other event counted by why it is kept.
	PollExclusionPreview PollExclusionPreview `json:"poll_exclusion_preview"`
}

type selfTrafficRow struct {
	EventID       string
	Source        string
	Paths         string // comma-joined delivery_paths
	AccountID     string
	Region        string
	EventSource   string
	EventName     string
	Principal     string
	SessionIssuer string
	EventTime     time.Time
	InvokedBy     sql.NullString
	RoleARN       sql.NullString
	RoleName      sql.NullString
	SecretID      sql.NullString
	TrailName     sql.NullString
	PassedRole    sql.NullString
	// The poll exclusion preview's inputs (AS-369).
	ConnectorID   *uuid.UUID
	EventType     sql.NullString
	PrincipalType sql.NullString
	PrincipalARN  sql.NullString
	PrincipalAcct sql.NullString
	PrincipalID   sql.NullString
	SourceIP      sql.NullString
	ErrorCode     sql.NullString
	ReadOnly      sql.NullString
	Outcome       string
}

// event is what assumedByAuthSec and setupRefusal read of the row.
func (r *selfTrafficRow) event() agentruntime.Event {
	e := agentruntime.Event{EventTime: r.EventTime, EventType: r.EventType.String, EventSource: r.EventSource, EventName: r.EventName,
		ErrorCode: r.ErrorCode.String, AuthorizationDenied: r.Outcome == "denied", AccountID: r.AccountID, Region: r.Region,
		PrincipalType: r.PrincipalType.String, PrincipalARN: r.PrincipalARN.String, PrincipalAccountID: r.PrincipalAcct.String,
		PrincipalID: r.PrincipalID.String, SessionIssuerARN: r.SessionIssuer, InvokedBy: r.InvokedBy.String,
		RequestFacts: map[string]string{agentruntime.FactRoleARN: r.RoleARN.String, agentruntime.FactRoleName: r.RoleName.String}}
	if r.ReadOnly.Valid {
		read := r.ReadOnly.String == "true"
		e.ReadOnly = &read
	}
	return e
}

// selfTrafficRowOf is the stored event ev as classify reads it.
func selfTrafficRowOf(ev AgentEvidenceEvent, rec agentruntime.EvidenceRecord) *selfTrafficRow {
	str := func(s string) sql.NullString { return sql.NullString{String: s, Valid: s != ""} }
	return &selfTrafficRow{EventID: ev.EventID, Source: ev.Source, AccountID: ev.AccountID, Region: ev.Region,
		EventSource: ev.EventSource, EventName: ev.EventName, Principal: ev.Principal, SessionIssuer: ev.SessionIssuer,
		EventTime: ev.EventTime, InvokedBy: str(rec.InvokedBy), RoleARN: str(rec.Facts[agentruntime.FactRoleARN]),
		RoleName: str(rec.Facts[agentruntime.FactRoleName]), SecretID: str(rec.Facts[agentruntime.FactSecretID]),
		TrailName: str(rec.Facts[agentruntime.FactTrailName]), PassedRole: str(rec.Facts[agentruntime.FactPassedRole]),
		PrincipalType: str(rec.PrincipalType), PrincipalARN: str(rec.PrincipalARN), PrincipalAcct: str(rec.PrincipalAccountID), PrincipalID: str(rec.PrincipalID),
		ErrorCode: str(ev.ErrorCode), EventType: str(rec.EventType), Outcome: ev.Outcome, ConnectorID: ev.ConnectorID}
}

type selfTrafficIndex struct {
	invokeRoles map[string]string   // lower ARN -> template version
	connections map[string][]string // account|region -> connection names
	slrAccounts map[string]bool     // accounts with a recorded connection
	roles       map[string]string   // account|role name -> template version (recorded roles)
	trails      map[string]string   // lower ARN and account|region|name -> template version
	discovery   map[string]bool     // lower ARN
	actuators   map[string]bool     // lower ARN
	principal   agentDetectEnv      // AuthSec's own AWS principal only
	setup       map[uuid.UUID]*agentDetectEnv
}

// setupRefused reports whether r is detection's setupRefusal for its connector.
func (idx *selfTrafficIndex) setupRefused(r *selfTrafficRow) bool {
	return r.ConnectorID != nil && idx.setup[*r.ConnectorID].setupRefusal(r.event())
}

// loadSelfTrafficIndex reads what ws's own traffic is matched against: the
// resources AuthSec's stacks created, its connectors' roles, and AuthSec's
// AWS principal.
func loadSelfTrafficIndex(tx *gorm.DB, ws uuid.UUID) (*selfTrafficIndex, []awsManagedResource, bool, error) {
	idx := &selfTrafficIndex{invokeRoles: map[string]string{}, connections: map[string][]string{}, slrAccounts: map[string]bool{},
		roles: map[string]string{}, trails: map[string]string{}, discovery: map[string]bool{}, actuators: map[string]bool{}}
	idx.principal.principalARN, idx.principal.principalAccount, idx.principal.principalID = authsecAWSPrincipal()
	var managed []awsManagedResource
	var hasManaged bool
	if err := tx.Raw(`SELECT to_regclass('public.aws_managed_resource') IS NOT NULL`).Scan(&hasManaged).Error; err != nil {
		return nil, nil, false, err
	}
	if hasManaged {
		if err := tx.Raw(`SELECT connector_id, account_id, region, kind, physical_arn, stack_id, logical_id, stack_created_at,
		                         stack_updated_at, stack_deleted_at, source, template_version, expected
		                    FROM aws_managed_resource WHERE workspace_id = ? ORDER BY physical_arn`, ws).Scan(&managed).Error; err != nil {
			return nil, nil, false, err
		}
	}
	for _, m := range managed {
		switch {
		case m.Kind == awsdiscovery.ManagedEventInvokeRole:
			idx.invokeRoles[strings.ToLower(m.PhysicalARN)] = m.TemplateVersion
		case m.Kind == awsdiscovery.ManagedEventConnection:
			if c := connectionName(m.PhysicalARN); c != "" {
				k := m.AccountID + "|" + m.Region
				idx.connections[k] = append(idx.connections[k], c)
				idx.slrAccounts[m.AccountID] = true
			}
		case m.Kind == awsdiscovery.ManagedTrail:
			idx.trails[strings.ToLower(m.PhysicalARN)] = m.TemplateVersion
			idx.trails[m.AccountID+"|"+m.Region+"|"+arnName(m.PhysicalARN)] = m.TemplateVersion
		}
		if awsdiscovery.IsManagedRoleKind(m.Kind) {
			idx.roles[m.AccountID+"|"+arnName(m.PhysicalARN)] = m.TemplateVersion
		}
	}
	arns := func(into map[string]bool, sql string, args ...any) error {
		var found []string
		if err := tx.Raw(sql, args...).Scan(&found).Error; err != nil {
			return err
		}
		for _, a := range found {
			if a = strings.ToLower(strings.TrimSpace(a)); a != "" {
				into[a] = true
			}
		}
		return nil
	}
	if err := arns(idx.discovery, `SELECT attrs->>'role_arn' FROM cloud_connector WHERE workspace_id = ? AND provider = 'aws'
	                    AND COALESCE(attrs->>'role_arn', '') <> ''
	                  UNION SELECT jsonb_array_elements_text(attrs->'role_arn_history') FROM cloud_connector
	                   WHERE workspace_id = ? AND provider = 'aws' AND jsonb_typeof(attrs->'role_arn_history') = 'array'`, ws, ws); err != nil {
		return nil, nil, false, err
	}
	if err := arns(idx.actuators, `SELECT role_arn FROM cloud_enforcement_binding WHERE workspace_id = ? AND role_arn <> ''
	                  UNION SELECT selftest_role_arn FROM cloud_enforcement_binding WHERE workspace_id = ? AND selftest_role_arn <> ''
	                  UNION SELECT role_arn FROM cloud_remediation_binding WHERE workspace_id = ? AND role_arn <> ''`, ws, ws, ws); err != nil {
		return nil, nil, false, err
	}
	var err error
	if idx.setup, err = loadOwnProvenance(tx, ws, nil); err != nil {
		return nil, nil, false, err
	}
	return idx, managed, hasManaged, nil
}

// SelfTrafficReport counts ws's stored AWS evidence with event times in
// [from, to) by self-traffic category (see the file comment). Read only.
func SelfTrafficReport(ctx context.Context, db *gorm.DB, ws uuid.UUID, from, to time.Time) (*SelfTrafficReportResult, error) {
	if db == nil || ws == uuid.Nil {
		return nil, errors.New("self traffic: workspace is required")
	}
	if !to.After(from) {
		return nil, GovBadParam("to", "to must be after from.")
	}
	res := &SelfTrafficReportResult{From: from.UTC(), To: to.UTC(), Categories: map[string]*SelfTrafficBucket{},
		BySource: map[string]*SelfTrafficCount{}, ByAccount: map[string]*SelfTrafficCount{},
		LookalikeExamples: []SelfTrafficExample{}}
	res.ProposedFilter.RetainedEventBridgeExamples = []SelfTrafficExample{}
	res.ProposedFilter.RetainedExamples = []SelfTrafficExample{}
	res.PollExclusionPreview = newPollExclusionPreview()
	ownByConnector := map[uuid.UUID]ownInvokeRoles{}
	res.ProposedFilter.Description = "AuthSecEventRule: add events.amazonaws.com to the ForwardAll branches' invokedBy anything-but " +
		"list, and add a branch admitting invokedBy events.amazonaws.com except sts:AssumeRole of the stack's own invoke role " +
		"(requestParameters.roleArn anything-but [!GetAtt AuthSecEventInvokeRole.Arn]). Proposed only."
	var index *selfTrafficIndex
	var rows []selfTrafficRow
	err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		idx, managed, hasManaged, err := loadSelfTrafficIndex(tx, ws)
		if err != nil {
			return err
		}
		index = idx
		res.Recorded.ProvenanceSet, res.Recorded.ManagedRows = hasManaged, len(managed)
		for _, m := range managed {
			if _, ok := ownByConnector[m.ConnectorID]; !ok {
				ownByConnector[m.ConnectorID] = newOwnInvokeRoles(m.ConnectorID, managed)
			}
		}
		res.Recorded.InvokeRoles, res.Recorded.Connections = len(idx.invokeRoles), 0
		for _, cs := range idx.connections {
			res.Recorded.Connections += len(cs)
		}
		res.Recorded.Discovery, res.Recorded.Actuators = len(idx.discovery), len(idx.actuators)
		var hasPaths bool
		if err := tx.Raw(`SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public'
		                    AND table_name = 'agent_evidence_event' AND column_name = 'delivery_paths')`).Scan(&hasPaths).Error; err != nil {
			return err
		}
		if res.OwnSetupShadow, err = selfTrafficOwnSetup(tx, ws, from, to); err != nil {
			return err
		}
		paths := "''"
		if hasPaths {
			paths = "array_to_string(delivery_paths, ',')"
		}
		return tx.Raw(`SELECT event_id, source, `+paths+` AS paths, account_id, region, event_source, event_name, principal,
		                      session_issuer, event_time, body->>'invoked_by' AS invoked_by, body->'facts'->>'role_arn' AS role_arn,
		                      body->'facts'->>'role_name' AS role_name, body->'facts'->>'secret_id' AS secret_id,
		                      body->'facts'->>'trail_name' AS trail_name, body->'facts'->>'passed_role_arn' AS passed_role,
		                      connector_id, body->>'event_type' AS event_type, body->>'principal_type' AS principal_type,
		                      body->>'principal_arn' AS principal_arn, body->>'principal_account_id' AS principal_acct, body->>'principal_id' AS principal_id,
		                      body->>'source_ip' AS source_ip, NULLIF(error_code, '') AS error_code, body->>'read_only' AS read_only, outcome
		                 FROM agent_evidence_event
		                WHERE workspace_id = ? AND provider = 'aws' AND event_time >= ? AND event_time < ?
		                ORDER BY event_time, id LIMIT ?`, ws, from.UTC(), to.UTC(), selfTrafficMaxRows+1).Scan(&rows).Error
	})
	if err != nil {
		return nil, err
	}
	if len(rows) > selfTrafficMaxRows {
		rows, res.Truncated = rows[:selfTrafficMaxRows], true
	}
	for i := range rows {
		res.add(&rows[i], index, ownByConnector)
	}
	res.ProposedFilter.StreamAfter = res.ProposedFilter.StreamBefore - res.ProposedFilter.Dropped
	return res, nil
}

func (res *SelfTrafficReportResult) add(r *selfTrafficRow, idx *selfTrafficIndex, own map[uuid.UUID]ownInvokeRoles) {
	cat, version, lookalike := idx.classify(r)
	op := strings.TrimSuffix(r.EventSource, ".amazonaws.com") + ":" + r.EventName
	stream, poll := r.Source == "aws_stream", r.Source == "cloudtrail_poll" || r.Source == "trail_backfill"
	for _, p := range splitList(r.Paths) {
		switch p {
		case "aws_stream":
			stream = true
		case "cloudtrail_poll", "trail_backfill":
			poll = true
		}
	}
	res.Total++
	var paths []string
	if stream {
		paths = append(paths, "aws_stream")
	}
	if poll {
		paths = append(paths, "cloudtrail_poll")
	}
	res.PollExclusionPreview.add(r, cat, paths, own)
	self := cat != SelfTrafficIndependent
	count := func(m map[string]*SelfTrafficCount, k string) {
		c := m[k]
		if c == nil {
			c = &SelfTrafficCount{}
			m[k] = c
		}
		c.Total++
		if self {
			c.Self++
		}
	}
	count(res.BySource, r.Source)
	count(res.ByAccount, r.AccountID)
	if self {
		res.Self++
	} else {
		res.Independent++
	}
	b := res.Categories[cat]
	if b == nil {
		b = &SelfTrafficBucket{BySource: map[string]int{}, ByOperation: map[string]int{}, ByAccount: map[string]int{},
			ByTemplateVersion: map[string]int{}}
		res.Categories[cat] = b
	}
	b.Count++
	b.BySource[r.Source]++
	b.ByOperation[op]++
	b.ByAccount[r.AccountID]++
	if version != "" {
		b.ByTemplateVersion[version]++
	}
	switch {
	case stream && poll:
		b.Both++
	case stream:
		b.StreamOnly++
	default:
		b.PollOnly++
	}
	t := r.EventTime.UTC()
	if b.FirstEvent == nil || t.Before(*b.FirstEvent) {
		b.FirstEvent = &t
	}
	if b.LastEvent == nil || t.After(*b.LastEvent) {
		tt := t
		b.LastEvent = &tt
	}
	ex := SelfTrafficExample{EventID: r.EventID, EventTime: t, Operation: op, InvokedBy: r.InvokedBy.String}
	if lookalike != "" {
		res.Lookalikes++
		if len(res.LookalikeExamples) < 5 {
			ex.Reason = lookalike
			res.LookalikeExamples = append(res.LookalikeExamples, ex)
		}
	}
	if !stream {
		return
	}
	f := &res.ProposedFilter
	f.StreamBefore++
	switch cat {
	case SelfTrafficInvokeRoleAssume:
		f.Dropped++
	case SelfTrafficSLRAssume, SelfTrafficSecretRead:
		f.AlreadyExcluded++
	case SelfTrafficIndependent:
		if strings.EqualFold(r.InvokedBy.String, "events.amazonaws.com") {
			f.RetainedEventBridge++
			if len(f.RetainedEventBridgeExamples) < 5 {
				ex.Target = r.RoleARN.String
				f.RetainedEventBridgeExamples = append(f.RetainedEventBridgeExamples, ex)
			}
		} else if len(f.RetainedExamples) < 5 {
			f.RetainedExamples = append(f.RetainedExamples, ex)
		}
	}
}

// routineReads are the reads AuthSec's code makes with its own roles, by the
// service and name CloudTrail records. The role may be in someone else's
// hands, so the list is exact: nothing is trusted for being called List or
// Describe, some of which return secrets. A read missing here is only listed
// when it need not be. Some are missing on purpose, because the record doesn't
// say what they were asked about: log searches, launch template versions, an
// event rule's targets and API destinations.
var routineReads = map[string][]string{
	"application-autoscaling": {"DescribeScalableTargets"},
	"autoscaling":             {"DescribeAutoScalingGroups"},
	"bedrock": {"GetAgent", "GetAgentActionGroup", "GetDataSource", "GetKnowledgeBase",
		"ListAgentActionGroups", "ListAgentKnowledgeBases", "ListAgents", "ListDataSources"},
	"bedrock-agentcore": {"GetAgentRuntime", "GetGateway", "ListAgentRuntimes", "ListApiKeyCredentialProviders",
		"ListGateways", "ListGatewayTargets", "ListOauth2CredentialProviders", "ListWorkloadIdentities"},
	"cloudformation":   {"DescribeStackResources", "DescribeStacks"},
	"cloudtrail":       {"DescribeTrails", "GetEventSelectors", "GetTrailStatus", "LookupEvents"},
	"cognito-identity": {"DescribeIdentityPool", "GetIdentityPoolRoles", "ListIdentityPools"},
	"cognito-idp":      {"DescribeUserPool", "ListUserPools"},
	"ec2": {"DescribeIamInstanceProfileAssociations", "DescribeInstances", "DescribeNetworkInterfaces",
		"DescribeRegions"},
	"ecs": {"DescribeServices", "DescribeTaskDefinition", "DescribeTasks", "ListClusters", "ListServices",
		"ListTaskDefinitions", "ListTasks"},
	"eks":       {"DescribeCluster", "DescribePodIdentityAssociation", "ListClusters", "ListPodIdentityAssociations"},
	"events":    {"DescribeConnection", "DescribeRule"},
	"guardduty": {"GetAdministratorAccount", "GetDetector", "ListDetectors"},
	"iam": {"GenerateCredentialReport", "GenerateServiceLastAccessedDetails", "GetAccessKeyLastUsed",
		"GetAccountAuthorizationDetails", "GetAccountSummary", "GetCredentialReport", "GetInstanceProfile", "GetLoginProfile",
		"GetPolicy", "GetPolicyVersion", "GetRole", "GetRolePolicy", "GetServiceLastAccessedDetails", "GetUser", "GetUserPolicy",
		"ListAccessKeys", "ListAttachedRolePolicies", "ListAttachedUserPolicies", "ListEntitiesForPolicy", "ListGroupsForUser",
		"ListMFADevices", "ListOpenIDConnectProviders", "ListPolicyVersions", "ListRolePolicies", "ListUserPolicies"},
	"kms": {"GetKeyPolicy", "ListKeys"},
	"lambda": {"GetFunctionConcurrency", "GetFunctionConfiguration", "GetLayerVersionPolicy", "GetPolicy", "ListAliases",
		"ListEventSourceMappings", "ListFunctions", "ListLayers", "ListLayerVersions", "ListTags", "ListVersionsByFunction"},
	"logs":            {"DescribeLogGroups"},
	"monitoring":      {"GetMetricData"},
	"organizations":   {"DescribeOrganization"},
	"route53resolver": {"ListResolverQueryLogConfigAssociations", "ListResolverQueryLogConfigs"},
	"s3": {"GetAccessPointPolicy", "GetAccessPointPolicyForObjectLambda", "GetAccountPublicAccessBlock", "GetBucketAcl",
		"GetBucketLocation", "GetBucketPolicy", "GetBucketPolicyStatus", "GetBucketPublicAccessBlock",
		"GetMultiRegionAccessPointPolicy", "ListAccessPoints", "ListAccessPointsForObjectLambda", "ListBuckets",
		"ListMultiRegionAccessPoints"},
	"s3express":      {"GetBucketPolicy", "ListDirectoryBuckets"},
	"secretsmanager": {"DescribeSecret", "GetResourcePolicy", "ListSecrets"},
	"sns":            {"GetTopicAttributes", "ListTopics"},
	"sqs":            {"GetQueueAttributes", "ListQueues"},
	"ssm":            {"DescribeParameters"},
	"sts":            {"GetCallerIdentity"},
	"tagging":        {"GetResources"},
}

// lambdaAPIDate is what CloudTrail adds to a Lambda call's name (GetPolicy20150331v2).
var lambdaAPIDate = regexp.MustCompile(`\d{8}(v\d+)?$`)

// routineRead reports whether e, made by one of AuthSec's own roles, is a read
// AuthSec makes with them, allowed or refused.
func routineRead(e agentruntime.Event) bool {
	if !e.IsAPICall() || e.EventCategory == "Data" || (e.ReadOnly != nil && !*e.ReadOnly) {
		return false
	}
	svc, name := strings.TrimSuffix(e.EventSource, ".amazonaws.com"), e.EventName
	switch svc {
	case "lambda":
		name = lambdaAPIDate.ReplaceAllString(name, "")
	case "kms":
		// Lambda tries to decrypt a function's settings for whoever lists it,
		// and AWS refuses that for AuthSec.
		if name == "Decrypt" {
			return e.InvokedBy == "lambda.amazonaws.com" && e.AuthorizationDenied
		}
	}
	return slices.Contains(routineReads[svc], name)
}

// trackingOwnActivity is what each of rows was proven to be when it is
// AuthSec's own call (ownCall, as the incident list and detection decide it),
// by row id. idx is the page's index when it was already read; without it the
// provenance of the page's integrations is read once.
func trackingOwnActivity(tx *gorm.DB, ws uuid.UUID, rows []trackingRow, idx *selfTrafficIndex) (map[uuid.UUID]string, error) {
	var connectors []uuid.UUID
	for i := range rows {
		if c := rows[i].ConnectorID; rows[i].Provider == agentruntime.ProviderAWS && c != nil && *c != uuid.Nil && !slices.Contains(connectors, *c) {
			connectors = append(connectors, *c)
		}
	}
	if len(connectors) == 0 {
		return nil, nil
	}
	var envs map[uuid.UUID]*agentDetectEnv
	if idx != nil {
		envs = idx.setup
	} else {
		var err error
		if envs, err = loadOwnProvenance(tx, ws, connectors); err != nil {
			return nil, err
		}
	}
	out := map[uuid.UUID]string{}
	for i := range rows {
		c := rows[i].ConnectorID
		if rows[i].Provider != agentruntime.ProviderAWS || c == nil || envs[*c] == nil {
			continue
		}
		if e, ok := agentEventFromRecord(rows[i].Body); ok {
			if match, _ := envs[*c].ownCall(e); match != "" {
				out[rows[i].ID] = match
			}
		}
	}
	return out, nil
}

// routine reports whether the stored event ev is AuthSec at its everyday work:
// a routineRead by one of its roles, its principal opening one, or event
// delivery through the resources its stack made. It leaves a call out of a
// list a person investigates with, so it is narrower than classify, which also
// counts any other call by AuthSec's roles, what a stack does to AuthSec's
// resources (the caller's doing), and the API destinations role (shared by
// every connection of the account).
func (idx *selfTrafficIndex) routine(ev AgentEvidenceEvent) bool {
	if ev.Provider != agentruntime.ProviderAWS {
		return false
	}
	switch cat, _, _ := idx.classify(selfTrafficRowOf(ev, recordTarget(ev.Body))); cat {
	case SelfTrafficDiscovery, SelfTrafficActuator:
		e, ok := agentEventFromRecord(ev.Body)
		return ok && routineRead(e)
	case SelfTrafficRoleAssume, SelfTrafficInvokeRoleAssume, SelfTrafficSecretRead:
		return ev.Outcome == "success"
	}
	return false
}

// classify is r's category, the recorded resource's template version, and
// a lookalike reason when r only looks like AuthSec's.
func (idx *selfTrafficIndex) classify(r *selfTrafficRow) (cat, version, lookalike string) {
	invoked := strings.ToLower(strings.TrimSpace(r.InvokedBy.String))
	role := strings.TrimSpace(r.RoleARN.String)
	looks := func(vs ...string) bool {
		for _, v := range vs {
			if strings.Contains(strings.ToLower(v), "authsec") {
				return true
			}
		}
		return false
	}
	if r.EventSource == "sts.amazonaws.com" && r.EventName == "AssumeRole" {
		if opened := strings.ToLower(idx.principal.assumedByAuthSec(r.event())); idx.discovery[opened] || idx.actuators[opened] {
			return SelfTrafficRoleAssume, "", ""
		}
		switch invoked {
		case "events.amazonaws.com":
			if v, ok := idx.invokeRoles[strings.ToLower(role)]; ok {
				return SelfTrafficInvokeRoleAssume, v, ""
			}
		case eventBridgeAPIDestinationsService:
			acct := agentruntime.AccountOfARN(role)
			if idx.slrAccounts[acct] && strings.EqualFold(role, apiDestinationsRoleARN(r.Region, acct)) {
				return SelfTrafficSLRAssume, "", ""
			}
		}
		if invoked != "" && looks(role) {
			return SelfTrafficIndependent, "", "assume_role_named_like_authsec_not_recorded"
		}
	}
	if r.EventSource == "secretsmanager.amazonaws.com" && (r.EventName == "GetSecretValue" || r.EventName == "BatchGetSecretValue") &&
		invoked == eventBridgeAPIDestinationsService {
		if idx.slrAccounts[r.AccountID] && strings.EqualFold(r.SessionIssuer, apiDestinationsRoleARN(r.Region, r.AccountID)) {
			ok := r.SecretID.String != ""
			for _, id := range splitList(r.SecretID.String) {
				name := id
				if strings.HasPrefix(id, "arn:") {
					parts := strings.SplitN(id, ":", 7)
					if len(parts) < 7 {
						ok = false
						break
					}
					name = parts[6]
				}
				hit := false
				for _, c := range idx.connections[r.AccountID+"|"+r.Region] {
					if strings.HasPrefix(name, "events!connection/"+c+"/") {
						hit = true
					}
				}
				ok = ok && hit
			}
			if ok {
				return SelfTrafficSecretRead, "", ""
			}
		}
		if looks(r.SecretID.String) {
			return SelfTrafficIndependent, "", "connection_secret_named_like_authsec_not_recorded"
		}
	}
	who := []string{r.SessionIssuer}
	switch r.PrincipalType.String {
	case "", "AssumedRole", "Role":
		// Any other caller's principal may be a name it chose: a federated
		// sign-in is stored under its userName.
		who = append(who, r.Principal)
	}
	for _, p := range who {
		if p = strings.ToLower(strings.TrimSpace(p)); p == "" {
			continue
		}
		if idx.discovery[p] {
			return SelfTrafficDiscovery, "", ""
		}
		if idx.actuators[p] {
			return SelfTrafficActuator, "", ""
		}
	}
	if invoked == "cloudformation.amazonaws.com" {
		if idx.setupRefused(r) {
			return SelfTrafficProvisioning, idx.roles[r.AccountID+"|"+arnName(r.SessionIssuer)], ""
		}
		if v, ok := idx.roles[r.AccountID+"|"+strings.TrimSpace(r.RoleName.String)]; ok && r.RoleName.String != "" {
			return SelfTrafficProvisioning, v, ""
		}
		trail := strings.TrimSpace(r.TrailName.String)
		if v, ok := idx.trails[strings.ToLower(trail)]; ok && trail != "" {
			return SelfTrafficProvisioning, v, ""
		}
		if v, ok := idx.trails[r.AccountID+"|"+r.Region+"|"+trail]; ok && trail != "" {
			return SelfTrafficProvisioning, v, ""
		}
		if looks(r.RoleName.String, trail, r.PassedRole.String) {
			return SelfTrafficIndependent, "", "cloudformation_on_resource_named_like_authsec_not_recorded"
		}
	}
	return SelfTrafficIndependent, "", ""
}
