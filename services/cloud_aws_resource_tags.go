package services

import (
	"context"
	"errors"
	"fmt"
	"log"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/models"
	repositories "github.com/authsec-ai/authsec/repository"
)

// Crown jewels from AWS tags (SPEC-authsec-iga-backend.md §6.3, C3): the AWS
// permission scan's tag pass. Until this, AWS resources carried no tags in
// the inventory and only Azure read its resources' classification tags
// (resource_classification.go ApplyTagClassification).
//
// Per selected region, one Resource Groups Tagging API listing filtered by
// the workspace's crown-jewel tag (CrownJewelTagFor; default
// authsec:crown-jewel=true). Each ARN it returns becomes crown_jewel = true,
// sensitivity high, sensitivity_source aws_tag (DECISION C3-7: a crown jewel
// is high sensitivity) -- on the existing cloud_resource row, or on a new row
// when no statement named the resource yet, so a crown jewel reached only
// through a selector (arn:aws:s3:::*) is known to reach. A customer
// classification is never stamped over (the same rule as Azure's upsert).
//
// A tag removed is followed (as Azure follows its tags) only after a COMPLETE
// read of every selected region: then this connector's aws_tag rows the read
// no longer returned go back to the heuristic rule. A partial read clears
// nothing and keeps those rows through reconciliation -- "could not look" is
// never "gone".
//
// The pass is bonus evidence, like resource policies: its surface
// (resource_tags) never makes the permission scan non-authoritative. It runs
// only when the scanner was given a tag source (the scan worker gives the
// connector's assumed role; tests a fake).

// TaggingClientFunc returns the Tagging API client for one region.
type TaggingClientFunc func(ctx context.Context, workspaceID, connectorID uuid.UUID, region string) (awsdiscovery.TaggingAPI, error)

// WithResourceTagging installs the tag pass's client source. Nil turns the
// pass off (it is not run and reports no surface).
func (s *AWSPermissionScanner) WithResourceTagging(f TaggingClientFunc) *AWSPermissionScanner {
	s.tagging = f
	return s
}

// WithConnectorResourceTagging is the production tag source: a client per
// region from the connector's assumed discovery role.
func (s *AWSPermissionScanner) WithConnectorResourceTagging() *AWSPermissionScanner {
	return s.WithResourceTagging(func(ctx context.Context, ws, connectorID uuid.UUID, region string) (awsdiscovery.TaggingAPI, error) {
		if s.onboarding == nil {
			return nil, errors.New("no onboarding service to assume a role with")
		}
		cfg, _, err := s.onboarding.ConfigForConnector(ctx, ws, connectorID, region)
		if err != nil {
			return nil, err
		}
		return awsdiscovery.NewTaggingClient(cfg), nil
	})
}

// ResourceTagsResult is what one tag pass did.
type ResourceTagsResult struct {
	Tag      CrownJewelTag
	Tagged   int // distinct ARNs carrying the tag
	Marked   int // rows now crown jewel from the tag
	Created  int // rows the pass created (no statement named the resource)
	Cleared  int // aws_tag rows whose tag is gone (complete reads only)
	Complete bool
}

// scanResourceTags runs the tag pass for the snapshot's connector.
func (s *AWSPermissionScanner) scanResourceTags(
	ctx context.Context, workspaceID uuid.UUID, snapshot *IAMSnapshot,
) (*ResourceTagsResult, error) {
	tag, err := CrownJewelTagFor(ctx, s.db, workspaceID)
	if err != nil {
		return nil, fmt.Errorf("read the crown-jewel tag: %w", err)
	}
	connector, err := s.onboardingConnector(workspaceID, snapshot.ConnectorID)
	if err != nil {
		return nil, err
	}
	regions := connector.AWSAttrs().Regions
	res := &ResourceTagsResult{Tag: tag}
	reads := awsdiscovery.NewItemFailures("regions' resource tags could not be read", false)
	seen := map[string]bool{}
	var arns []string
	for _, region := range regions {
		reads.Attempt()
		api, err := s.tagging(ctx, workspaceID, snapshot.ConnectorID, region)
		if err != nil {
			reads.Fail(region, "tag:GetResources", err)
			continue
		}
		got, err := awsdiscovery.TaggedResourceARNs(ctx, api, tag.Key, tag.Value, 0)
		for _, a := range got {
			if !seen[a] {
				seen[a] = true
				arns = append(arns, a)
			}
		}
		if err != nil {
			log.Printf("aws permission scan: resource tags in %s: %v", region, err)
			reads.Fail(region, "tag:GetResources", err)
		}
	}
	res.Complete = len(regions) > 0 && reads.Failed == 0
	res.Tagged = len(arns)

	rows := make([]models.CloudResource, 0, len(arns))
	for _, arn := range arns {
		typed := awsdiscovery.TypeResourceARN(arn)
		if typed == nil || typed.NativeID == "" || typed.Kind == "" {
			continue
		}
		sensitivity, reason := resourceSensitivityWithReason(typed.Service)
		external := typed.Account != "" && snapshot.AccountID != "" && typed.Account != snapshot.AccountID
		rows = append(rows, models.CloudResource{
			WorkspaceID: workspaceID, ConnectorID: snapshot.ConnectorID,
			Kind: typed.Kind, NativeID: typed.NativeID, Name: typed.Name,
			ResourceAccount: typed.Account, IsExternal: external, ObjectKey: typed.ObjectKey,
			Sensitivity: sensitivity, SensitivitySource: models.SensitivityFromHeuristic, SensitivityReason: reason,
			LastSeenGeneration: snapshot.Generation,
		})
	}
	applied, err := s.grants.ApplyCrownJewelTags(repositories.CrownJewelTagApply{
		WorkspaceID: workspaceID, ConnectorID: snapshot.ConnectorID, Generation: snapshot.Generation,
		Tagged: rows, Reason: "AWS tag " + tag.Key + "=" + tag.Value, Complete: res.Complete,
		Heuristic: func(arn string) (string, string) {
			return resourceSensitivityWithReason(awsdiscovery.TypeResourceARN(arn).Service)
		},
	})
	if err != nil {
		return res, err
	}
	res.Marked, res.Created, res.Cleared = applied.Marked, applied.Created, applied.Cleared
	return res, reads.Err(nil)
}

// resourceTagsCoverage is the resource_tags surface: reached when every
// selected region was read, partial or denied (per region, with the call and
// AWS's code) otherwise.
func resourceTagsCoverage(res *ResourceTagsResult, err error) models.SurfaceCoverage {
	n := 0
	if res != nil {
		n = res.Tagged
	}
	var items *awsdiscovery.ItemFailures
	if err != nil && !errors.As(err, &items) {
		return surfaceResult(n, err)
	}
	return resourcePolicyCoverage(n, err)
}
