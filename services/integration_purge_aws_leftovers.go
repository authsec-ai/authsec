package services

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/models"
)

// The setup a purge leaves in the customer's AWS account: the stacks (and the
// roles they made) the account owner deployed so AuthSec could read, enforce,
// remediate or receive events. AuthSec's roles there can never delete them
// (discovery only reads; the others act on IAM, never on CloudFormation), so
// the purge answer names each one with a link to it in the AWS console, and
// the console shows them to the person who purged. They are computed from the
// rows the purge is about to delete and are never stored: the audit row keeps
// only how many there were.

// Item kinds of the setup (IntegrationLeftInAWS.Kind for an item without an
// AuthSec write).
const (
	LeftInAWSDiscoveryStack   = "discovery_stack"
	LeftInAWSDiscoveryRole    = "discovery_role"
	LeftInAWSEnforcementStack = "enforcement_stack"
	LeftInAWSRemediationStack = "remediation_stack"
	LeftInAWSEventStreamStack = "event_stream_stacks"
	// The trail an event stream stack created (CreateTrail=true) and the S3
	// bucket it writes to, which the stack retains when deleted (AWS
	// unified onboarding P1). Chargeable; AuthSec never deletes either.
	LeftInAWSCloudTrailTrail  = "cloudtrail_trail"
	LeftInAWSCloudTrailBucket = "cloudtrail_bucket"
)

const (
	leftResourceStack  = "cloudformation_stack"
	leftResourceRole   = "iam_role"
	leftResourceTrail  = "cloudtrail_trail"
	leftResourceBucket = "s3_bucket"
)

// leftSetupItem is a setup item: no AuthSec write, a kind of its own.
type leftSetupItem struct {
	Kind, Resource, Name, Region, ConsoleURL, HowToRemove, AccountID string
	// Chargeable: AWS keeps charging for it until the owner deletes it.
	Chargeable bool
}

func (i leftSetupItem) receipt() IntegrationLeftInAWS {
	return IntegrationLeftInAWS{Resource: i.Resource, Name: i.Name, Region: i.Region, ConsoleURL: i.ConsoleURL,
		HowToRemove: i.HowToRemove, setupKind: i.Kind, setupAccount: i.AccountID, chargeable: i.Chargeable}
}

// awsSetupLeftovers lists the integration's setup stacks and roles (above),
// discovery first. It reads the connector, its enforcement and remediation
// bindings and its event stream in the purge's own transaction (ws bound).
func awsSetupLeftovers(tx *gorm.DB, ws, connectorID uuid.UUID, account string) ([]IntegrationLeftInAWS, error) {
	var conns []models.CloudConnector
	if err := tx.Where("workspace_id = ? AND id = ?", ws, connectorID).Limit(1).Find(&conns).Error; err != nil {
		return nil, fmt.Errorf("read the connector's setup: %w", err)
	}
	if len(conns) == 0 {
		return []IntegrationLeftInAWS{}, nil
	}
	a := conns[0].AWSAttrs()
	partition := a.Partition
	home := "us-east-1"
	if len(a.Regions) > 0 {
		home = a.Regions[0]
	}
	var items []leftSetupItem

	// Discovery: every role the integration used (a reconnect onto a new
	// Quick Create stack leaves the earlier one), the stack that made each.
	stackRegion, stackName, stackID := stackOf(a.StackID)
	roles := append([]string{a.RoleARN}, a.RoleARNHistory...)
	seen := map[string]bool{}
	for _, r := range roles {
		r = strings.TrimSpace(r)
		if r == "" || seen[strings.ToLower(r)] {
			continue
		}
		seen[strings.ToLower(r)] = true
		role := roleNameOf(r)
		suffix, ok := strings.CutPrefix(role, "AuthSecCloudDiscovery-")
		if !ok || suffix == "" {
			// The manual path: a role the owner created their own way.
			items = append(items, leftSetupItem{Kind: LeftInAWSDiscoveryRole, Resource: leftResourceRole, Name: role,
				ConsoleURL: awsConsoleIAMRole(r), AccountID: account,
				HowToRemove: fmt.Sprintf("In AWS account %s, delete the role %s AuthSec read the account with (or the stack or template you created it with).",
					account, role)})
			continue
		}
		name := awsOnbStackName(suffix)
		it := leftSetupItem{Kind: LeftInAWSDiscoveryStack, Resource: leftResourceStack, Name: name, AccountID: account}
		if stackName == name {
			it.Region, it.ConsoleURL = stackRegion, awsConsoleStack(partition, stackRegion, stackID)
			it.HowToRemove = fmt.Sprintf("In AWS account %s, delete the CloudFormation stack %s (%s). It deletes the role %s with it.",
				account, name, stackRegion, role)
		} else {
			it.ConsoleURL = awsConsoleStackSearch(partition, home, name)
			it.HowToRemove = fmt.Sprintf("In AWS account %s, delete the CloudFormation stack %s, in the region you launched it from (stacks are regional; "+
				"the link opens %s). It deletes the role %s with it.", account, name, home, role)
		}
		items = append(items, it)
	}

	// Enforcement and remediation: one stack per binding, named after the
	// role it made.
	for _, b := range []struct {
		table, prefix, kind, what string
		stack                     func(string) string
	}{
		{"cloud_enforcement_binding", "AuthSecEnforcement-", LeftInAWSEnforcementStack, "enforcement", awsdiscovery.EnforcementStackName},
		{"cloud_remediation_binding", "AuthSecRemediation-", LeftInAWSRemediationStack, "remediation", awsdiscovery.RemediationStackName},
	} {
		var arns []string
		// TENANT-EXEMPT: the purge's own workspace transaction (tenancy.InWorkspace); ws and the connector bound.
		if err := tx.Raw(`SELECT role_arn FROM `+b.table+` WHERE workspace_id = ? AND connector_id = ? AND role_arn <> '' ORDER BY created_at`,
			ws, connectorID).Scan(&arns).Error; err != nil {
			return nil, fmt.Errorf("read the %s setup: %w", b.what, err)
		}
		done := map[string]bool{}
		for _, r := range arns {
			role := roleNameOf(r)
			suffix, ok := strings.CutPrefix(role, b.prefix)
			if !ok || suffix == "" || done[role] {
				continue
			}
			done[role] = true
			name := b.stack(suffix)
			items = append(items, leftSetupItem{Kind: b.kind, Resource: leftResourceStack, Name: name, AccountID: account,
				ConsoleURL: awsConsoleStackSearch(partition, home, name),
				HowToRemove: fmt.Sprintf("In AWS account %s, delete the CloudFormation stack %s (AuthSec's %s role %s), in the region you launched it from "+
					"(the link opens %s).", account, name, b.what, role, home)})
		}
	}

	// The event stream: the launcher stack and one stack per region, all
	// named AuthSec-EventStream-<connector>[-<region>] (BuildEventStreamDeploy).
	var streams int64
	// TENANT-EXEMPT: the purge's own workspace transaction (tenancy.InWorkspace); ws and the connector bound.
	if err := tx.Raw(`SELECT count(*) FROM agent_event_stream WHERE workspace_id = ? AND connector_id = ?`, ws, connectorID).
		Scan(&streams).Error; err != nil {
		return nil, fmt.Errorf("read the event stream setup: %w", err)
	}
	if streams > 0 {
		prefix := "AuthSec-EventStream-" + shortConnector(connectorID)
		regions := append([]string{}, a.Regions...)
		if !containsFold(regions, "us-east-1") {
			regions = append(regions, "us-east-1")
		}
		sort.Strings(regions)
		for _, r := range regions {
			items = append(items, leftSetupItem{Kind: LeftInAWSEventStreamStack, Resource: leftResourceStack, Name: prefix, Region: r,
				AccountID: account, ConsoleURL: awsConsoleStackSearch(partition, r, prefix),
				HowToRemove: fmt.Sprintf("In AWS account %s, region %s, delete the CloudFormation stacks named %s… (the event stream). "+
					"With the StackSet launcher, delete its stack instances, then the StackSet, then the launcher stack.", account, r, prefix)})
		}
	}

	items = append(items, eventStreamTrailLeftovers(a, account)...)

	out := make([]IntegrationLeftInAWS, 0, len(items))
	for _, i := range items {
		out = append(out, i.receipt())
	}
	return out, nil
}

// eventStreamTrailLeftovers names the trails the connector's event stream
// stacks created and their buckets, as recorded by the readiness read
// (attrs event_stream_trails). A trail AuthSec did not create is never
// recorded, so never listed.
func eventStreamTrailLeftovers(a models.AWSConnectorAttrs, account string) []leftSetupItem {
	var items []leftSetupItem
	seenBucket := map[string]bool{}
	for _, t := range a.EventStreamTrails {
		region := regionOfARNField(t.TrailARN)
		if region == "" {
			region = t.Region
		}
		partition := partitionOfARN(t.TrailARN)
		name := t.TrailARN
		if i := strings.Index(name, ":trail/"); i >= 0 {
			name = name[i+len(":trail/"):]
		}
		items = append(items, leftSetupItem{Kind: LeftInAWSCloudTrailTrail, Resource: leftResourceTrail, Name: name, Region: region,
			AccountID: account, Chargeable: true,
			ConsoleURL: awsConsoleHost(partition, region) + "/cloudtrail/home?region=" + url.QueryEscape(region) + "#/trails/" + url.PathEscape(t.TrailARN),
			HowToRemove: fmt.Sprintf("In AWS account %s, the event stream stack %s created the CloudTrail trail %s. It is deleted with that stack; "+
				"if you keep the stack, delete or keep the trail yourself. A second trail logging management events is charged by CloudTrail. "+
				"AuthSec never deletes it.", account, t.StackName, name)})
		if t.Bucket == "" || seenBucket[t.Bucket] {
			continue
		}
		seenBucket[t.Bucket] = true
		items = append(items, leftSetupItem{Kind: LeftInAWSCloudTrailBucket, Resource: leftResourceBucket, Name: t.Bucket, Region: region,
			AccountID: account, Chargeable: true,
			ConsoleURL: awsConsoleHost(partition, "") + "/s3/buckets/" + url.PathEscape(t.Bucket) + "?region=" + url.QueryEscape(region),
			HowToRemove: fmt.Sprintf("In AWS account %s, the S3 bucket %s holds the trail's log files. The stack keeps it when deleted "+
				"(DeletionPolicy Retain), so it stays, and S3 storage is charged, until you empty and delete it. AuthSec never deletes it.",
				account, t.Bucket)})
	}
	return items
}

// regionOfARNField is an ARN's region field.
func regionOfARNField(arn string) string {
	p := strings.SplitN(arn, ":", 6)
	if len(p) < 6 {
		return ""
	}
	return p[3]
}

// stackOf is a stack ARN's region and name, and the ARN ("" each when the
// ARN is empty or not one).
func stackOf(arn string) (region, name, id string) {
	ref, err := awsdiscovery.ParseStackID(arn)
	if err != nil {
		return "", "", ""
	}
	// arn:<p>:cloudformation:<region>:<account>:stack/<name>/<uuid>
	rest := arn[strings.Index(arn, ":stack/")+len(":stack/"):]
	if i := strings.IndexByte(rest, '/'); i > 0 {
		rest = rest[:i]
	}
	return ref.Region, rest, arn
}


func containsFold(list []string, v string) bool {
	for _, x := range list {
		if strings.EqualFold(x, v) {
			return true
		}
	}
	return false
}

// awsConsoleHost is the console's host for a partition and region ("" for
// the global one IAM uses).
func awsConsoleHost(partition, region string) string {
	domain := "console.aws.amazon.com"
	switch partition {
	case "aws-us-gov":
		domain = "console.amazonaws-us-gov.com"
	case "aws-cn":
		domain = "console.amazonaws.cn"
	}
	if region == "" {
		return "https://" + domain
	}
	return "https://" + region + "." + domain
}

func partitionOfARN(arn string) string {
	if p := strings.SplitN(arn, ":", 3); len(p) == 3 && p[0] == "arn" {
		return p[1]
	}
	return ""
}

// awsConsoleStack opens one stack by its ARN.
func awsConsoleStack(partition, region, stackID string) string {
	return awsConsoleHost(partition, region) + "/cloudformation/home?region=" + url.QueryEscape(region) +
		"#/stacks/stackinfo?stackId=" + url.QueryEscape(stackID)
}

// awsConsoleStackSearch opens the region's active stacks filtered by name.
func awsConsoleStackSearch(partition, region, name string) string {
	return awsConsoleHost(partition, region) + "/cloudformation/home?region=" + url.QueryEscape(region) +
		"#/stacks?filteringText=" + url.QueryEscape(name) + "&filteringStatus=active&viewNested=true"
}

// awsConsoleIAMRole opens a role.
func awsConsoleIAMRole(roleARN string) string {
	if roleARN == "" {
		return ""
	}
	return awsConsoleHost(partitionOfARN(roleARN), "") + "/iam/home#/roles/details/" + url.PathEscape(roleNameOf(roleARN))
}

// awsConsoleIAMPolicy opens a managed policy.
func awsConsoleIAMPolicy(policyARN string) string {
	if policyARN == "" {
		return ""
	}
	return awsConsoleHost(partitionOfARN(policyARN), "") + "/iam/home#/policies/details/" + url.QueryEscape(policyARN)
}

// MarshalJSON writes the item flat: the AuthSec write's fields when it is one
// (kind, policy, role, state ...), else the setup kind and account, then what
// to delete and how.
func (l IntegrationLeftInAWS) MarshalJSON() ([]byte, error) {
	m := map[string]any{}
	if l.AWSWrite != nil {
		b, err := json.Marshal(l.AWSWrite)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(b, &m); err != nil {
			return nil, err
		}
	} else {
		m["kind"], m["account_id"] = l.setupKind, l.setupAccount
	}
	if l.chargeable {
		m["chargeable"] = true
	}
	m["resource"], m["name"], m["console_url"], m["how_to_remove"] = l.Resource, l.Name, l.ConsoleURL, l.HowToRemove
	if l.Region != "" {
		m["region"] = l.Region
	}
	return json.Marshal(m)
}
