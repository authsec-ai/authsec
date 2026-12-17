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
	// AWS unified onboarding P3 (wt/CONTRACT-aws-health.md §U.4): the
	// integration stack of a unified onboarding (deleting it deletes its
	// children), Complete setup's trail-only and detector-only stacks, a
	// detector AuthSec created (chargeable), and the trails and detectors
	// AuthSec used but did not create (the customer's own, left as is).
	LeftInAWSIntegrationStack = "integration_stack"
	LeftInAWSTrailStack       = "trail_stack"
	LeftInAWSGuardDutyStack   = "guardduty_stack"
	LeftInAWSGuardDutyDet     = "guardduty_detector"
	LeftInAWSReusedTrail      = "reused_trail"
	LeftInAWSReusedDetector   = "reused_detector"
)

const (
	leftResourceStack  = "cloudformation_stack"
	leftResourceRole   = "iam_role"
	leftResourceTrail  = "cloudtrail_trail"
	leftResourceBucket = "s3_bucket"
	leftResourceDet    = "guardduty_detector"
)

// leftSetupItem is a setup item: no AuthSec write, a kind of its own.
type leftSetupItem struct {
	Kind, Resource, Name, Region, ConsoleURL, HowToRemove, AccountID string
	// Chargeable: AWS keeps charging for it until the owner deletes it.
	Chargeable bool
	// LeftAsIs: the customer's own; AuthSec says so and never suggests
	// deleting it.
	LeftAsIs bool
}

func (i leftSetupItem) receipt() IntegrationLeftInAWS {
	return IntegrationLeftInAWS{Resource: i.Resource, Name: i.Name, Region: i.Region, ConsoleURL: i.ConsoleURL,
		HowToRemove: i.HowToRemove, setupKind: i.Kind, setupAccount: i.AccountID, chargeable: i.Chargeable, leftAsIs: i.LeftAsIs}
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

	// A unified onboarding's integration stack (P3): one item for the parent;
	// its discovery, monitoring, enforcement and remediation children go
	// with it and are not listed one by one.
	parent, err := integrationParentOf(tx, ws, connectorID)
	if err != nil {
		return nil, err
	}
	if parent != nil {
		items = append(items, parent.item(account, partition))
	}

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
		if parent != nil && role == awsdiscovery.IntegrationDiscoveryRoleName(parent.Suffix) {
			continue // the integration stack's Discovery child
		}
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
		var rows []struct {
			ID      uuid.UUID
			RoleARN string
		}
		// TENANT-EXEMPT: the purge's own workspace transaction (tenancy.InWorkspace); ws and the connector bound.
		if err := tx.Raw(`SELECT id, role_arn FROM `+b.table+` WHERE workspace_id = ? AND connector_id = ? AND role_arn <> '' ORDER BY created_at`,
			ws, connectorID).Scan(&rows).Error; err != nil {
			return nil, fmt.Errorf("read the %s setup: %w", b.what, err)
		}
		done := map[string]bool{}
		for _, row := range rows {
			if parent != nil && parent.childBinding(row.ID) {
				continue // the integration stack's Enforcement / Remediation child
			}
			role := roleNameOf(row.RoleARN)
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
	if streams > 0 && (parent == nil || !parent.Monitoring) {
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
	more, err := monitoringLeftovers(tx, ws, connectorID, a, account)
	if err != nil {
		return nil, err
	}
	items = append(items, more...)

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
			HowToRemove: fmt.Sprintf("In AWS account %s, the AuthSec stack %s created the CloudTrail trail %s. It is deleted with that stack; "+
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
	if l.leftAsIs {
		m["left_as_is"] = true
	}
	m["resource"], m["name"], m["console_url"], m["how_to_remove"] = l.Resource, l.Name, l.ConsoleURL, l.HowToRemove
	if l.Region != "" {
		m["region"] = l.Region
	}
	return json.Marshal(m)
}

/* ------------------------- P3: integration and monitoring ------------------------- */

// integrationParent is the unified onboarding request that made a connector,
// when it reached AWS (root stack recorded).
type integrationParent struct {
	Suffix, StackName, RootStackID string
	EnforcementID, RemediationID   *uuid.UUID
	Monitoring                     bool
}

func (p *integrationParent) childBinding(id uuid.UUID) bool {
	return (p.EnforcementID != nil && *p.EnforcementID == id) || (p.RemediationID != nil && *p.RemediationID == id)
}

func (p *integrationParent) item(account, partition string) leftSetupItem {
	region, _, _ := stackOf(p.RootStackID)
	return leftSetupItem{Kind: LeftInAWSIntegrationStack, Resource: leftResourceStack, Name: p.StackName, Region: region,
		AccountID: account, ConsoleURL: awsConsoleStack(partition, region, p.RootStackID),
		HowToRemove: fmt.Sprintf("In AWS account %s, region %s, delete the CloudFormation stack %s (AuthSec's integration stack). "+
			"Deleting it deletes its nested stacks with it: the discovery role and, when you chose them, the event stream "+
			"(StackSet and every region's stack), the enforcement and the remediation roles. A trail bucket it made is kept (listed below).",
			account, region, p.StackName)}
}

// integrationParentOf reads the newest request that made the connector and
// reached AWS (nil when none, or before migration 450).
func integrationParentOf(tx *gorm.DB, ws, connectorID uuid.UUID) (*integrationParent, error) {
	var ready bool
	if err := tx.Raw(`SELECT to_regclass('public.aws_onboarding_request') IS NOT NULL`).Scan(&ready).Error; err != nil || !ready {
		return nil, err
	}
	var rows []struct {
		Suffix               string
		StackName            string
		RootStackID          string
		EnforcementBindingID *uuid.UUID
		RemediationBindingID *uuid.UUID
		Monitoring           bool
	}
	// TENANT-EXEMPT: the purge's own workspace transaction (tenancy.InWorkspace); ws and the connector bound.
	if err := tx.Raw(`SELECT suffix, stack_name, root_stack_id, enforcement_binding_id, remediation_binding_id,
	                         COALESCE((capabilities->>'live_monitoring')::boolean, false) AS monitoring
	                    FROM aws_onboarding_request
	                   WHERE workspace_id = ? AND (connector_id = ? OR reserved_connector_id = ?)
	                     AND root_stack_id IS NOT NULL AND root_stack_id <> ''
	                   ORDER BY created_at DESC LIMIT 1`, ws, connectorID, connectorID).Scan(&rows).Error; err != nil {
		return nil, fmt.Errorf("read the integration stack: %w", err)
	}
	if len(rows) == 0 {
		return nil, nil
	}
	r := rows[0]
	name := r.StackName
	if _, n, _ := stackOf(r.RootStackID); n != "" {
		name = n
	}
	return &integrationParent{Suffix: r.Suffix, StackName: name, RootStackID: r.RootStackID,
		EnforcementID: r.EnforcementBindingID, RemediationID: r.RemediationBindingID, Monitoring: r.Monitoring}, nil
}

// monitoringLeftovers are Complete setup's stacks, the detectors AuthSec
// created (chargeable) and the trails and detectors it used but did not
// create (the customer's own, left as is). Never a suggestion to delete a
// trail, logs or a detector AuthSec did not create.
func monitoringLeftovers(tx *gorm.DB, ws, connectorID uuid.UUID, a models.AWSConnectorAttrs, account string) ([]leftSetupItem, error) {
	var rows []managedDetectorRow
	var ready bool
	if err := tx.Raw(`SELECT to_regclass('public.aws_managed_resource') IS NOT NULL`).Scan(&ready).Error; err != nil {
		return nil, fmt.Errorf("read the detectors AuthSec created: %w", err)
	}
	if ready {
		// TENANT-EXEMPT: the purge's own workspace transaction (tenancy.InWorkspace); ws and the connector bound.
		if err := tx.Raw(`SELECT region, physical_arn, stack_id FROM aws_managed_resource
		                   WHERE workspace_id = ? AND connector_id = ? AND kind = ? AND created_by_authsec`,
			ws, connectorID, awsdiscovery.ManagedGuardDutyDetector).Scan(&rows).Error; err != nil {
			return nil, fmt.Errorf("read the detectors AuthSec created: %w", err)
		}
	}
	return monitoringLeftoversFrom(a, account, rows), nil
}

// managedDetectorRow is a detector aws_managed_resource records as AuthSec's.
type managedDetectorRow struct {
	Region, PhysicalARN, StackID string
}

// monitoringLeftoversFrom is monitoringLeftovers over what was read (pure).
func monitoringLeftoversFrom(a models.AWSConnectorAttrs, account string, rows []managedDetectorRow) []leftSetupItem {
	var items []leftSetupItem
	type det struct{ region, id, stack string }
	created := map[string]det{} // region/id
	for _, c := range a.ComponentStacks {
		switch c.Component {
		case awsdiscovery.ComponentTrail:
			items = append(items, leftSetupItem{Kind: LeftInAWSTrailStack, Resource: leftResourceStack, Name: c.StackName, Region: c.Region,
				AccountID: account, ConsoleURL: stackConsoleURL(c.Region, c.StackName, c.StackID),
				HowToRemove: fmt.Sprintf("In AWS account %s, region %s, delete the CloudFormation stack %s (the trail AuthSec's Complete setup added). "+
					"It deletes the trail; its S3 bucket is kept (listed below).", account, c.Region, c.StackName)})
		case awsdiscovery.ComponentGuardDuty:
			items = append(items, leftSetupItem{Kind: LeftInAWSGuardDutyStack, Resource: leftResourceStack, Name: c.StackName, Region: c.Region,
				AccountID: account, ConsoleURL: stackConsoleURL(c.Region, c.StackName, c.StackID),
				HowToRemove: fmt.Sprintf("In AWS account %s, region %s, delete the CloudFormation stack %s (the GuardDuty detector AuthSec's Complete setup added). "+
					"It deletes the detector, and GuardDuty stops charging for it.", account, c.Region, c.StackName)})
			if c.DetectorID != "" {
				created[c.Region+"/"+c.DetectorID] = det{region: c.Region, id: c.DetectorID, stack: c.StackName}
			}
		}
	}
	{
		for _, r := range rows {
			i := strings.LastIndex(r.PhysicalARN, ":detector/")
			if i < 0 {
				continue
			}
			id, region := r.PhysicalARN[i+len(":detector/"):], r.Region
			if region == "" {
				region = regionOfARNField(r.PhysicalARN)
			}
			if _, ok := created[region+"/"+id]; !ok {
				_, name, _ := stackOf(r.StackID)
				created[region+"/"+id] = det{region: region, id: id, stack: name}
			}
		}
	}
	keys := make([]string, 0, len(created))
	for k := range created {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		d := created[k]
		stack := d.stack
		if stack == "" {
			stack = "AuthSec's stack"
		}
		items = append(items, leftSetupItem{Kind: LeftInAWSGuardDutyDet, Resource: leftResourceDet, Name: d.id, Region: d.region,
			AccountID: account, Chargeable: true,
			ConsoleURL: awsConsoleHost("aws", d.region) + "/guardduty/home?region=" + url.QueryEscape(d.region) + "#/settings",
			HowToRemove: fmt.Sprintf("In AWS account %s, region %s, the stack %s created this GuardDuty detector. GuardDuty charges for it until it is "+
				"deleted: delete that stack (it deletes the detector) unless you want to keep GuardDuty on. AuthSec never deletes it.",
				account, d.region, stack)})
	}

	// The customer's own trails and detectors AuthSec used: never to delete.
	ownTrail := map[string]bool{}
	for _, t := range a.EventStreamTrails {
		ownTrail[t.TrailARN] = true
	}
	for _, m := range a.ReusedMonitoring {
		switch m.Kind {
		case "trail":
			if m.TrailARN == "" || ownTrail[m.TrailARN] {
				continue
			}
			name := m.TrailARN
			if i := strings.Index(name, ":trail/"); i >= 0 {
				name = name[i+len(":trail/"):]
			}
			what := "your CloudTrail trail"
			if m.Organization {
				what = "your organization's CloudTrail trail"
			}
			items = append(items, leftSetupItem{Kind: LeftInAWSReusedTrail, Resource: leftResourceTrail, Name: name, Region: m.Region,
				AccountID: account, LeftAsIs: true,
				ConsoleURL: awsConsoleHost(partitionOfARN(m.TrailARN), m.Region) + "/cloudtrail/home?region=" + url.QueryEscape(m.Region) +
					"#/trails/" + url.PathEscape(m.TrailARN),
				HowToRemove: fmt.Sprintf("Nothing to remove: %s %s was there before AuthSec, which only read the events it logs. AuthSec leaves it, and its logs, as they are.",
					what, name)})
		case "guardduty_detector":
			if m.DetectorID == "" {
				continue
			}
			if _, ok := created[m.Region+"/"+m.DetectorID]; ok {
				continue
			}
			what := "your GuardDuty detector"
			if m.OrgManaged {
				what = "the GuardDuty detector your organization's delegated administrator manages"
			}
			items = append(items, leftSetupItem{Kind: LeftInAWSReusedDetector, Resource: leftResourceDet, Name: m.DetectorID, Region: m.Region,
				AccountID: account, LeftAsIs: true,
				ConsoleURL: awsConsoleHost("aws", m.Region) + "/guardduty/home?region=" + url.QueryEscape(m.Region) + "#/settings",
				HowToRemove: fmt.Sprintf("Nothing to remove: %s in %s was not created by AuthSec, which only received its findings. AuthSec leaves it as it is.",
					what, m.Region)})
		}
	}
	return items
}
