package services

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/models"
	repositories "github.com/authsec-ai/authsec/repository"
)

// SSM parameter inventory (AS-306; tracking Q9,
// wt/DECISIONS-tracking-aditya-2026-12-21.md): the AWS permission scan's
// parameter pass. Until this, an SSM parameter was a cloud_resource row only
// when a policy statement named its ARN, so a denied read of a classified
// parameter could not be judged (tracking sensitivity "not_inventoried").
//
// Per selected region: ssm:DescribeParameters (name, type, tier, data type,
// last modification; NEVER a value: no GetParameter* call exists here and the
// discovery role denies them) and the parameters' tags from the Tagging API
// (tag:GetResources, resource type ssm:parameter). Each parameter becomes a
// cloud_resource row of kind ssm_parameter:
//
//   - native_id is the ARN exactly as target recovery builds it
//     (agentruntime.SSMParameterARN) and redacted as the evidence record
//     redacts it (agentruntime.RedactResource, DECISION L1-3), so a tracked
//     event's target joins the row; name is the parameter name redacted the
//     same way (RedactFree);
//   - inventory_region, inventory_modified_at and inventory_attrs (496) keep
//     the region, AWS's last modification time and {parameter_type, tier,
//     data_type, tags} (tags redacted with RedactFree); discovery time is
//     first_seen_at, the account resource_account;
//   - classification from the tags: the authsec:* classification tags
//     (ApplyTagClassification, provider_metadata) and the workspace's
//     crown-jewel tag (CrownJewelTagFor; crown jewel, high, aws_tag, as the
//     tag pass marks it). A person's classification is never stamped over.
//     When the region's tags could not be read the stored classification is
//     kept (a new row gets AuthSec's heuristic rating).
//
// Deletion: a region read completely leaves the parameters it no longer
// lists unstamped, and the scan's reconciliation removes them (unless a
// policy statement still names the ARN, as for every kind). A region whose
// listing failed, was refused or stopped early keeps its rows (re-stamped):
// could not look is never gone. A row the listing sees again after a
// recorded deletion is current again.
//
// Bonus evidence like resource tags: its surface (ssm_parameters) never makes
// the permission scan non-authoritative, and a refusal is reported there
// (denied, with the call and AWS's code), never as a failed scan. The
// discovery template does not name ssm:DescribeParameters; SecurityAudit is
// expected to grant it (unverified), see the AS-323 template proposal.

// SSMParametersClientFunc returns the SSM client for one region.
type SSMParametersClientFunc func(ctx context.Context, workspaceID, connectorID uuid.UUID, region string) (awsdiscovery.SSMParametersAPI, error)

// SSMParameterKind is the cloud_resource kind of an SSM parameter (the kind
// TypeResourceARN gives a parameter ARN a policy statement names).
const SSMParameterKind = "ssm_parameter"

// WithSSMParameters installs the parameter pass's client source. Nil turns
// the pass off (it is not run and reports no surface).
func (s *AWSPermissionScanner) WithSSMParameters(f SSMParametersClientFunc) *AWSPermissionScanner {
	s.ssmParams = f
	return s
}

// WithConnectorSSMParameters is the production source: a client per region
// from the connector's assumed discovery role.
func (s *AWSPermissionScanner) WithConnectorSSMParameters() *AWSPermissionScanner {
	return s.WithSSMParameters(func(ctx context.Context, ws, connectorID uuid.UUID, region string) (awsdiscovery.SSMParametersAPI, error) {
		if s.onboarding == nil {
			return nil, errors.New("no onboarding service to assume a role with")
		}
		cfg, _, err := s.onboarding.ConfigForConnector(ctx, ws, connectorID, region)
		if err != nil {
			return nil, err
		}
		return awsdiscovery.NewSSMParametersClient(cfg), nil
	})
}

// SSMParametersResult is what one parameter pass did.
type SSMParametersResult struct {
	Listed     int // parameters listed across regions
	Created    int // rows the pass created
	Classified int // rows whose classification the pass changed
	Kept       int // rows of unread regions kept
	Complete   bool
	TagsRead   bool // every region's tags were read
	// NoClient: no region produced an SSM client (the role could not be
	// assumed, or a test double offers no session): the pass called nothing
	// and reports no surface -- the scanners that assume the role report that.
	NoClient bool
}

// ssmParameterTagsLimit bounds the tags kept per parameter (AWS allows 50).
const ssmParameterTagsLimit = 50

// scanSSMParameters runs the parameter pass for the snapshot's connector.
func (s *AWSPermissionScanner) scanSSMParameters(
	ctx context.Context, workspaceID uuid.UUID, snapshot *IAMSnapshot,
) (*SSMParametersResult, error) {
	tag, err := CrownJewelTagFor(ctx, s.db, workspaceID)
	if err != nil {
		return nil, fmt.Errorf("read the crown-jewel tag: %w", err)
	}
	connector, err := s.onboardingConnector(workspaceID, snapshot.ConnectorID)
	if err != nil {
		return nil, err
	}
	account := snapshot.AccountID
	if account == "" {
		account = connector.ScopeID
	}
	regions := connector.AWSAttrs().Regions
	res := &SSMParametersResult{TagsRead: s.tagging != nil}
	reads := awsdiscovery.NewItemFailures("regions' SSM parameters could not be read", false)
	var noClient []string
	var noClientErr error
	for _, region := range regions {
		reads.Attempt()
		started := time.Now().UTC()
		var params []awsdiscovery.SSMParameter
		api, lerr := s.ssmParams(ctx, workspaceID, snapshot.ConnectorID, region)
		if lerr != nil {
			// No client: nothing was asked; the region's rows are kept.
			noClient, noClientErr = append(noClient, region), lerr
			log.Printf("aws permission scan: ssm parameters in %s: no client: %v", region, lerr)
		} else {
			params, lerr = awsdiscovery.ListSSMParameters(ctx, api, 0)
		}
		if lerr != nil && api != nil {
			log.Printf("aws permission scan: ssm parameters in %s: %v", region, lerr)
			reads.Fail(region, "ssm:DescribeParameters", lerr)
		}
		res.Listed += len(params)

		// Tags: one listing for the region; unread tags classify nothing.
		var tags map[string]map[string]string
		tagsOK := false
		if s.tagging != nil && len(params) > 0 {
			tapi, terr := s.tagging(ctx, workspaceID, snapshot.ConnectorID, region)
			if terr == nil {
				tags, terr = awsdiscovery.SSMParameterTags(ctx, tapi, 0)
			}
			if terr != nil {
				log.Printf("aws permission scan: ssm parameter tags in %s: %v", region, terr)
				res.TagsRead = false
			} else {
				tagsOK = true
			}
		}

		rows := make([]repositories.InventoryResourceRow, 0, len(params))
		for _, p := range params {
			raw := agentruntime.SSMParameterARN(region, account, p.Name)
			row := ssmParameterRow(workspaceID, snapshot, account, region, p, raw, tag, tags[raw], tagsOK)
			rows = append(rows, row)
		}
		applied, aerr := s.grants.ApplyInventoryResources(repositories.InventoryResourceApply{
			WorkspaceID: workspaceID, ConnectorID: snapshot.ConnectorID, Generation: snapshot.Generation,
			Kind: SSMParameterKind, Region: region, Rows: rows, Keep: lerr != nil, ReadStarted: started,
		})
		if aerr != nil {
			return res, aerr
		}
		res.Created += applied.Created
		res.Classified += applied.Classified
		res.Kept += applied.Kept
	}
	if len(regions) > 0 && len(noClient) == len(regions) {
		res.NoClient = true
		return res, nil
	}
	// Some regions had a client and some not: those are not read.
	for _, region := range noClient {
		reads.Fail(region, "ssm:DescribeParameters", noClientErr)
	}
	res.Complete = len(regions) > 0 && reads.Failed == 0
	return res, reads.Err(nil)
}

// ssmParameterRow is one listed parameter's row: redacted ARN and name, the
// listing's metadata, and the tags' classification (tagsOK: the region's
// tags were read, so the row's classification is what they say now).
func ssmParameterRow(workspaceID uuid.UUID, snapshot *IAMSnapshot, account, region string,
	p awsdiscovery.SSMParameter, rawARN string, cj CrownJewelTag, tags map[string]string, tagsOK bool,
) repositories.InventoryResourceRow {
	sensitivity, reason := resourceSensitivityWithReason("ssm")
	r := models.CloudResource{
		WorkspaceID: workspaceID, ConnectorID: snapshot.ConnectorID, Kind: SSMParameterKind,
		NativeID: agentruntime.RedactResource(rawARN), Name: agentruntime.RedactFree(p.Name),
		ResourceAccount: account,
		Sensitivity:     sensitivity, SensitivitySource: models.SensitivityFromHeuristic, SensitivityReason: reason,
		LastSeenGeneration: snapshot.Generation,
	}
	if tagsOK {
		ApplyTagClassification(&r, tags)
		if r.SensitivitySource == models.SensitivityFromHeuristic && (r.CrownJewel || r.DataCategory != "" || r.Residency != "") {
			// The classification tags named no sensitivity: a crown jewel is
			// high (DECISION C3-7), and the row's classification is the tags'.
			tc, _ := ClassificationFromTags(tags)
			r.SensitivitySource, r.SensitivityReason = models.SensitivityFromProvider, tc.Reason
			if r.CrownJewel {
				r.Sensitivity = models.SensitivityHigh
			}
		}
		if v, ok := tags[cj.Key]; ok && v == cj.Value {
			r.CrownJewel, r.Sensitivity = true, models.SensitivityHigh
			r.SensitivitySource, r.SensitivityReason = models.SensitivityFromAWSTag, "AWS tag "+cj.Key+"="+cj.Value
		}
	}
	attrs := map[string]any{}
	if p.Type != "" {
		attrs["parameter_type"] = p.Type
	}
	if p.Tier != "" {
		attrs["tier"] = p.Tier
	}
	if p.DataType != "" {
		attrs["data_type"] = agentruntime.RedactMarkers(p.DataType)
	}
	if tagsOK {
		kept := map[string]string{}
		for k, v := range tags {
			if len(kept) >= ssmParameterTagsLimit {
				break
			}
			kept[clip(agentruntime.RedactFree(k), 128)] = clip(agentruntime.RedactFree(v), 256)
		}
		attrs["tags"] = kept
	}
	b, _ := json.Marshal(attrs)
	var modified *time.Time
	if p.LastModified != nil {
		t := p.LastModified.UTC()
		modified = &t
	}
	return repositories.InventoryResourceRow{Resource: r, ModifiedAt: modified, Attrs: b, Classify: tagsOK}
}

// ssmParametersCoverage is the ssm_parameters surface: reached when every
// selected region was listed, partial or denied (per region, with the call
// and AWS's code) otherwise. Unread tags are noted, not failed: the rows are
// real, only their classification was not refreshed.
func ssmParametersCoverage(res *SSMParametersResult, err error) models.SurfaceCoverage {
	n := 0
	if res != nil {
		n = res.Listed
	}
	var items *awsdiscovery.ItemFailures
	var cov models.SurfaceCoverage
	if err != nil && !errors.As(err, &items) {
		cov = surfaceResult(n, err)
	} else {
		cov = resourcePolicyCoverage(n, err)
		if err == nil {
			cov.Count = n
		}
	}
	if res != nil && !res.TagsRead && cov.State == models.CloudCoverageReached {
		cov.Error = "parameters listed; their tags could not be read in every region, so those parameters keep their earlier classification"
	}
	return cov
}
