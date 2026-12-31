package awsdiscovery

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"gopkg.in/yaml.v3"
)

/* managed_resources.go: what AuthSec's own event-stream stacks created in a
   customer account, read from CloudFormation (AS-260, SPEC-aws-unified-
   onboarding §8, design §8).

   An event counts as AuthSec's own setup only when its target is a resource
   one of the connector's own stacks reports (DescribeStackResources), with
   the trust, inline policy and actions AuthSec's template gives that logical
   resource. Names and tags never decide it.

   The stacks are the ones DescribeEventStreamStack already finds: every live
   stack of a region whose ConnectorId parameter is the connector -- the
   single-region stack, each StackSet member stack, and the StackSet launcher
   (it carries MemberTemplateUrl). DescribeStackResources is in
   SecurityAudit's cloudformation:DescribeStack*; the discovery template's
   StackStatusRead statement is asked to name it too (track B). */

// Managed resource kinds (aws_managed_resource.kind).
const (
	ManagedEventInvokeRole    = "event_invoke_role"
	ManagedStackSetAdminRole  = "stackset_admin_role"
	ManagedStackSetExecRole   = "stackset_exec_role"
	ManagedRegionPlanRole     = "region_plan_role"
	ManagedRegionPlanFunction = "region_plan_function"
	ManagedTrail              = "trail"
	ManagedEventRule          = "event_rule"
	ManagedGuardDutyRule      = "guardduty_rule"
	ManagedEventConnection    = "event_connection"
	ManagedAPIDestination     = "api_destination"
	ManagedStackSet           = "stackset"
	// ManagedGuardDutyDetector is a detector the unified onboarding's
	// monitoring stack created (migration 452; recorded from the
	// registration, never from a name or a tag).
	ManagedGuardDutyDetector = "guardduty_detector"
)

// managedLogical maps the templates' logical ids to a kind and the resource
// type the logical id must have. A logical id of another type is not
// AuthSec's resource.
var managedLogical = map[string]struct{ kind, typ string }{
	"AuthSecEventInvokeRole":            {ManagedEventInvokeRole, "AWS::IAM::Role"},
	"AuthSecStackSetAdministrationRole": {ManagedStackSetAdminRole, "AWS::IAM::Role"},
	"AuthSecStackSetExecutionRole":      {ManagedStackSetExecRole, "AWS::IAM::Role"},
	"AuthSecStreamRegionPlanRole":       {ManagedRegionPlanRole, "AWS::IAM::Role"},
	"AuthSecStreamRegionPlanFunction":   {ManagedRegionPlanFunction, "AWS::Lambda::Function"},
	"AuthSecTrail":                      {ManagedTrail, "AWS::CloudTrail::Trail"},
	"AuthSecEventRule":                  {ManagedEventRule, "AWS::Events::Rule"},
	"AuthSecEventRuleAll":               {ManagedEventRule, "AWS::Events::Rule"},
	"AuthSecGuardDutyRule":              {ManagedGuardDutyRule, "AWS::Events::Rule"},
	"AuthSecEventConnection":            {ManagedEventConnection, "AWS::Events::Connection"},
	"AuthSecEventApiDestination":        {ManagedAPIDestination, "AWS::Events::ApiDestination"},
	"AuthSecEventStreamStackSet":        {ManagedStackSet, "AWS::CloudFormation::StackSet"},
	// The detector an event stream stack (2026-12-18) or Complete setup's
	// detector-only stack (2026-12-19) created (P3, DECISION U-1).
	"AuthSecGuardDutyDetector": {ManagedGuardDutyDetector, "AWS::GuardDuty::Detector"},
}

// ManagedKindOf is the kind of a stack resource, ok false when the logical
// id is not one of the templates' or its type differs.
func ManagedKindOf(logicalID, resourceType string) (string, bool) {
	m, ok := managedLogical[logicalID]
	if !ok || m.typ != resourceType {
		return "", false
	}
	return m.kind, true
}

// IsManagedRoleKind reports whether kind is one of the IAM roles.
func IsManagedRoleKind(kind string) bool {
	switch kind {
	case ManagedEventInvokeRole, ManagedStackSetAdminRole, ManagedStackSetExecRole, ManagedRegionPlanRole:
		return true
	}
	return false
}

// ManagedExpected is what AuthSec's template gives one logical resource:
// the principals its trust allows, its inline policy's name and the actions
// that policy allows (lower case). A principal "aws:@<LogicalId>" is another
// resource of the same stack, resolved to its ARN when recorded.
type ManagedExpected struct {
	TrustPrincipals []string `json:"trust_principals,omitempty"`
	PolicyName      string   `json:"policy_name,omitempty"`
	PolicyActions   []string `json:"policy_actions,omitempty"`
}

// ManagedTrustRefPrefix marks a trust principal that names another resource
// of the stack ("aws:@AuthSecStackSetAdministrationRole").
const ManagedTrustRefPrefix = "aws:@"

var managedExpected struct {
	once sync.Once
	m    map[string]ManagedExpected
	err  error
}

// ManagedExpectedFor is the template's expectation for kind (zero for a
// kind with no trust or inline policy). It is read once from the embedded
// templates, so it is always this build's.
func ManagedExpectedFor(kind string) (ManagedExpected, error) {
	managedExpected.once.Do(func() {
		managedExpected.m, managedExpected.err = readManagedExpected(AgentEventStreamTemplate, AgentEventStreamStackSetTemplate)
	})
	if managedExpected.err != nil {
		return ManagedExpected{}, managedExpected.err
	}
	return managedExpected.m[kind], nil
}

// readManagedExpected reads every managed role's trust and inline policy
// from the templates.
func readManagedExpected(templates ...string) (map[string]ManagedExpected, error) {
	out := map[string]ManagedExpected{}
	for _, tpl := range templates {
		var doc yaml.Node
		if err := yaml.Unmarshal([]byte(tpl), &doc); err != nil {
			return nil, fmt.Errorf("event stream template: %w", err)
		}
		res := yamlChild(yamlChild(&doc, ""), "Resources")
		if res == nil {
			return nil, errors.New("event stream template: no Resources")
		}
		for i := 0; i+1 < len(res.Content); i += 2 {
			logical, node := res.Content[i].Value, res.Content[i+1]
			m, ok := managedLogical[logical]
			if !ok || m.typ != "AWS::IAM::Role" {
				continue
			}
			props := yamlChild(node, "Properties")
			var exp ManagedExpected
			trust := map[string]bool{}
			for _, st := range yamlSeq(yamlChild(yamlChild(props, "AssumeRolePolicyDocument"), "Statement")) {
				if yamlValue(yamlChild(st, "Effect")) != "Allow" {
					continue
				}
				p := yamlChild(st, "Principal")
				for j := 0; p != nil && j+1 < len(p.Content); j += 2 {
					k := strings.ToLower(p.Content[j].Value)
					for _, v := range yamlScalars(p.Content[j+1]) {
						trust[k+":"+v] = true
					}
				}
			}
			exp.TrustPrincipals = sortedKeys(trust)
			pols := yamlSeq(yamlChild(props, "Policies"))
			if len(pols) != 1 {
				return nil, fmt.Errorf("event stream template: %s has %d inline policies, the provenance check expects one", logical, len(pols))
			}
			exp.PolicyName = yamlValue(yamlChild(pols[0], "PolicyName"))
			actions := map[string]bool{}
			for _, st := range yamlSeq(yamlChild(yamlChild(pols[0], "PolicyDocument"), "Statement")) {
				if yamlValue(yamlChild(st, "Effect")) != "Allow" {
					continue
				}
				for _, a := range yamlScalars(yamlChild(st, "Action")) {
					actions[strings.ToLower(a)] = true
				}
			}
			exp.PolicyActions = sortedKeys(actions)
			if exp.PolicyName == "" || len(exp.TrustPrincipals) == 0 || len(exp.PolicyActions) == 0 {
				return nil, fmt.Errorf("event stream template: %s: trust or inline policy unreadable", logical)
			}
			out[m.kind] = exp
		}
	}
	return out, nil
}

// yamlChild is the value of key in a mapping node (the document's root for
// key ""); nil when absent.
func yamlChild(n *yaml.Node, key string) *yaml.Node {
	if n == nil {
		return nil
	}
	if n.Kind == yaml.DocumentNode {
		if len(n.Content) == 0 {
			return nil
		}
		if key == "" {
			return n.Content[0]
		}
		n = n.Content[0]
	}
	if n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

// yamlValue is a scalar node's value ("" for nil).
func yamlValue(n *yaml.Node) string {
	if n == nil {
		return ""
	}
	return n.Value
}

func yamlSeq(n *yaml.Node) []*yaml.Node {
	if n == nil {
		return nil
	}
	if n.Kind == yaml.SequenceNode {
		return n.Content
	}
	return []*yaml.Node{n}
}

// yamlScalars are a scalar or a list of scalars. "!GetAtt X.Arn" is
// "@X" (another resource of the stack); any other tagged value (a !Sub) is
// kept as written.
func yamlScalars(n *yaml.Node) []string {
	var out []string
	for _, v := range yamlSeq(n) {
		if v.Kind != yaml.ScalarNode {
			continue
		}
		if v.Tag == "!GetAtt" && strings.HasSuffix(v.Value, ".Arn") {
			out = append(out, "@"+strings.TrimSuffix(v.Value, ".Arn"))
			continue
		}
		out = append(out, v.Value)
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ManagedPhysicalARN is the ARN of a stack resource from its physical id (a
// name for every kind here; an ARN is kept as it is).
func ManagedPhysicalARN(kind, region, account, physicalID string) string {
	physicalID = strings.TrimSpace(physicalID)
	if physicalID == "" || strings.HasPrefix(physicalID, "arn:") {
		return physicalID
	}
	p := PartitionForRegion(region)
	switch kind {
	case ManagedEventInvokeRole, ManagedStackSetAdminRole, ManagedStackSetExecRole, ManagedRegionPlanRole:
		return "arn:" + p + ":iam::" + account + ":role/" + physicalID
	case ManagedRegionPlanFunction:
		return "arn:" + p + ":lambda:" + region + ":" + account + ":function:" + physicalID
	case ManagedTrail:
		return "arn:" + p + ":cloudtrail:" + region + ":" + account + ":trail/" + physicalID
	case ManagedEventRule, ManagedGuardDutyRule:
		if i := strings.LastIndexByte(physicalID, '|'); i >= 0 { // "bus|rule"
			physicalID = physicalID[i+1:]
		}
		return "arn:" + p + ":events:" + region + ":" + account + ":rule/" + physicalID
	case ManagedEventConnection:
		return "arn:" + p + ":events:" + region + ":" + account + ":connection/" + physicalID
	case ManagedAPIDestination:
		return "arn:" + p + ":events:" + region + ":" + account + ":api-destination/" + physicalID
	case ManagedStackSet:
		return "arn:" + p + ":cloudformation:" + region + ":" + account + ":stackset/" + physicalID
	case ManagedGuardDutyDetector:
		return "arn:" + p + ":guardduty:" + region + ":" + account + ":detector/" + physicalID
	}
	return ""
}

/* ----------------------------- CloudFormation ----------------------------- */

// EventStreamStack is one of a connector's event stream stacks in a region:
// the single-region stack, a StackSet member, or the StackSet launcher.
type EventStreamStack struct {
	Region          string
	StackID         string
	StackName       string
	StackStatus     string
	Launcher        bool
	CreatedAt       time.Time
	UpdatedAt       *time.Time
	TemplateVersion string
}

// StackResource is one resource a stack reports.
type StackResource struct {
	LogicalID  string
	PhysicalID string
	Type       string
	Status     string
	Timestamp  time.Time
}

// ErrStackResourcesReadDenied is DescribeStackResources refused to the
// discovery role.
var ErrStackResourcesReadDenied = errors.New("the discovery role may not call cloudformation:DescribeStackResources")

// DescribeEventStreamStacks lists every live stack of connectorID in region
// (its ConnectorId parameter), the StackSet launcher included, with cfg (the
// connector's discovery role).
func DescribeEventStreamStacks(ctx context.Context, cfg aws.Config, region, connectorID string) ([]EventStreamStack, error) {
	if err := ValidateRegion(region); err != nil {
		return nil, err
	}
	if cfg.Credentials == nil {
		return nil, errors.New("no AWS credentials")
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	var out []EventStreamStack
	token := ""
	for page := 0; page < describeStacksMaxPages; page++ {
		form := url.Values{"Action": {"DescribeStacks"}, "Version": {"2010-05-15"}}
		if token != "" {
			form.Set("NextToken", token)
		}
		resp, err := describeStacksPage(ctx, cfg, client, region, form.Encode())
		if err != nil {
			return nil, err
		}
		for _, st := range resp.Stacks {
			match, launcher := false, false
			for _, p := range st.Parameters {
				switch p.Key {
				case "ConnectorId":
					match = strings.EqualFold(strings.TrimSpace(p.Value), connectorID)
				case "MemberTemplateUrl":
					launcher = true
				}
			}
			created, err := time.Parse(time.RFC3339, st.CreationTime)
			if !match || st.StackID == "" || err != nil || isIntegrationParent(st) {
				continue
			}
			s := EventStreamStack{Region: region, StackID: st.StackID, StackName: st.StackName, StackStatus: st.StackStatus,
				Launcher: launcher, CreatedAt: created.UTC()}
			if t, err := time.Parse(time.RFC3339, st.LastUpdatedTime); err == nil {
				t = t.UTC()
				s.UpdatedAt = &t
			}
			for _, o := range st.Outputs {
				if o.Key == "TemplateVersion" {
					s.TemplateVersion = strings.TrimSpace(o.Value)
				}
			}
			out = append(out, s)
		}
		if resp.NextToken == "" {
			break
		}
		token = resp.NextToken
	}
	return out, nil
}

type describeStackResourcesResponse struct {
	Resources []struct {
		LogicalID  string `xml:"LogicalResourceId"`
		PhysicalID string `xml:"PhysicalResourceId"`
		Type       string `xml:"ResourceType"`
		Status     string `xml:"ResourceStatus"`
		Timestamp  string `xml:"Timestamp"`
	} `xml:"DescribeStackResourcesResult>StackResources>member"`
}

// DescribeStackResources lists a stack's resources (DescribeStackResources:
// at most 100, more than any AuthSec stack has).
func DescribeStackResources(ctx context.Context, cfg aws.Config, region, stackID string) ([]StackResource, error) {
	if err := ValidateRegion(region); err != nil {
		return nil, err
	}
	if cfg.Credentials == nil {
		return nil, errors.New("no AWS credentials")
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	form := url.Values{"Action": {"DescribeStackResources"}, "Version": {"2010-05-15"}, "StackName": {stackID}}
	raw, err := cfnQuery(ctx, cfg, client, region, form.Encode(), "DescribeStackResources", ErrStackResourcesReadDenied)
	if err != nil {
		return nil, err
	}
	var resp describeStackResourcesResponse
	if err := xml.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("cloudformation DescribeStackResources in %s: unreadable answer: %v", region, err)
	}
	out := make([]StackResource, 0, len(resp.Resources))
	for _, r := range resp.Resources {
		sr := StackResource{LogicalID: r.LogicalID, PhysicalID: r.PhysicalID, Type: r.Type, Status: r.Status}
		if t, err := time.Parse(time.RFC3339, r.Timestamp); err == nil {
			sr.Timestamp = t.UTC()
		}
		out = append(out, sr)
	}
	return out, nil
}
