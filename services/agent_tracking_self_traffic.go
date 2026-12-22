package services

import (
	"context"
	"database/sql"
	"errors"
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
     - authsec_stack_provisioning: CloudFormation (invokedBy) acting on a
       recorded role or trail.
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
	SourceIP      sql.NullString
	ErrorCode     sql.NullString
	ReadOnly      sql.NullString
}

type selfTrafficIndex struct {
	invokeRoles map[string]string   // lower ARN -> template version
	connections map[string][]string // account|region -> connection names
	slrAccounts map[string]bool     // accounts with a recorded connection
	roles       map[string]string   // account|role name -> template version (recorded roles)
	trails      map[string]string   // lower ARN and account|region|name -> template version
	discovery   map[string]bool     // lower ARN
	actuators   map[string]bool     // lower ARN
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
	idx := selfTrafficIndex{invokeRoles: map[string]string{}, connections: map[string][]string{}, slrAccounts: map[string]bool{},
		roles: map[string]string{}, trails: map[string]string{}, discovery: map[string]bool{}, actuators: map[string]bool{}}
	var rows []selfTrafficRow
	err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		var managed []awsManagedResource
		var hasManaged bool
		if err := tx.Raw(`SELECT to_regclass('public.aws_managed_resource') IS NOT NULL`).Scan(&hasManaged).Error; err != nil {
			return err
		}
		if hasManaged {
			if err := tx.Raw(`SELECT connector_id, account_id, region, kind, physical_arn, stack_id, logical_id, stack_created_at,
			                         stack_updated_at, stack_deleted_at, source, template_version, expected
			                    FROM aws_managed_resource WHERE workspace_id = ? ORDER BY physical_arn`, ws).Scan(&managed).Error; err != nil {
				return err
			}
		}
		res.Recorded.ProvenanceSet, res.Recorded.ManagedRows = hasManaged, len(managed)
		for _, m := range managed {
			if _, ok := ownByConnector[m.ConnectorID]; !ok {
				ownByConnector[m.ConnectorID] = newOwnInvokeRoles(m.ConnectorID, managed)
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
		res.Recorded.InvokeRoles, res.Recorded.Connections = len(idx.invokeRoles), 0
		for _, cs := range idx.connections {
			res.Recorded.Connections += len(cs)
		}
		var disc []string
		if err := tx.Raw(`SELECT attrs->>'role_arn' FROM cloud_connector WHERE workspace_id = ? AND provider = 'aws'
		                    AND COALESCE(attrs->>'role_arn', '') <> ''
		                  UNION SELECT jsonb_array_elements_text(attrs->'role_arn_history') FROM cloud_connector
		                   WHERE workspace_id = ? AND provider = 'aws' AND jsonb_typeof(attrs->'role_arn_history') = 'array'`,
			ws, ws).Scan(&disc).Error; err != nil {
			return err
		}
		for _, a := range disc {
			if a = strings.ToLower(strings.TrimSpace(a)); a != "" {
				idx.discovery[a] = true
			}
		}
		var acts []string
		if err := tx.Raw(`SELECT role_arn FROM cloud_enforcement_binding WHERE workspace_id = ? AND role_arn <> ''
		                  UNION SELECT selftest_role_arn FROM cloud_enforcement_binding WHERE workspace_id = ? AND selftest_role_arn <> ''
		                  UNION SELECT role_arn FROM cloud_remediation_binding WHERE workspace_id = ? AND role_arn <> ''`,
			ws, ws, ws).Scan(&acts).Error; err != nil {
			return err
		}
		for _, a := range acts {
			if a = strings.ToLower(strings.TrimSpace(a)); a != "" {
				idx.actuators[a] = true
			}
		}
		res.Recorded.Discovery, res.Recorded.Actuators = len(idx.discovery), len(idx.actuators)
		var hasPaths bool
		if err := tx.Raw(`SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public'
		                    AND table_name = 'agent_evidence_event' AND column_name = 'delivery_paths')`).Scan(&hasPaths).Error; err != nil {
			return err
		}
		var err error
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
		                      body->>'source_ip' AS source_ip, NULLIF(error_code, '') AS error_code, body->>'read_only' AS read_only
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
		res.add(&rows[i], &idx, ownByConnector)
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
	for _, p := range []string{r.SessionIssuer, r.Principal} {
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
