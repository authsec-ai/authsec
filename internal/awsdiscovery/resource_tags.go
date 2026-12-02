package awsdiscovery

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/resourcegroupstaggingapi"
	taggingtypes "github.com/aws/aws-sdk-go-v2/service/resourcegroupstaggingapi/types"
)

// Crown jewels from AWS tags (SPEC-authsec-iga-backend.md §6.3, C3). The
// Resource Groups Tagging API lists, per region, every resource carrying a
// tag -- one paginated call per region, filtered server side by the
// workspace's crown-jewel tag (key and value, matched exactly as AWS matches
// them: case-sensitive). It reads tags only; nothing about the resource's
// content. The discovery role grants tag:GetResources (template 2026-11-27,
// ResourceTagsTemplateVersion).

// TaggingAPI is the one Tagging API call AuthSec makes.
type TaggingAPI interface {
	GetResources(ctx context.Context, in *resourcegroupstaggingapi.GetResourcesInput,
		opts ...func(*resourcegroupstaggingapi.Options)) (*resourcegroupstaggingapi.GetResourcesOutput, error)
}

// NewTaggingClient builds a real Tagging API client for one region (cfg's).
func NewTaggingClient(cfg aws.Config) TaggingAPI { return resourcegroupstaggingapi.NewFromConfig(cfg) }

// MaxTagPages bounds one region's read: 100 resources a page, so 50 000
// tagged resources. A read that reaches it is partial (ErrTooManyPages), and
// a partial read never clears a tag's classification.
const MaxTagPages = 500

// TaggedResourceARNs lists the ARNs of the region's resources carrying
// key = value. The error names the call (FailedCall) on failure; a read
// stopped by MaxTagPages returns what it read with ErrTooManyPages.
func TaggedResourceARNs(ctx context.Context, api TaggingAPI, key, value string, maxPages int) ([]string, error) {
	if api == nil {
		return nil, fmt.Errorf("tag:GetResources: no client")
	}
	if maxPages <= 0 {
		maxPages = MaxTagPages
	}
	in := &resourcegroupstaggingapi.GetResourcesInput{
		TagFilters:       []taggingtypes.TagFilter{{Key: aws.String(key), Values: []string{value}}},
		ResourcesPerPage: aws.Int32(100),
	}
	var out []string
	for page := 0; ; page++ {
		if page >= maxPages {
			return out, fmt.Errorf("tag:GetResources: %w", ErrTooManyPages)
		}
		resp, err := api.GetResources(ctx, in)
		if err != nil {
			return out, classify(err)
		}
		for _, m := range resp.ResourceTagMappingList {
			// The filter already matched; the mapping is re-checked so a
			// fake or a service quirk cannot classify an untagged resource.
			if hasTag(m.Tags, key, value) && aws.ToString(m.ResourceARN) != "" {
				out = append(out, aws.ToString(m.ResourceARN))
			}
		}
		tok := aws.ToString(resp.PaginationToken)
		if tok == "" {
			return out, nil
		}
		in.PaginationToken = aws.String(tok)
	}
}

func hasTag(tags []taggingtypes.Tag, key, value string) bool {
	for _, t := range tags {
		if aws.ToString(t.Key) == key && aws.ToString(t.Value) == value {
			return true
		}
	}
	return false
}
