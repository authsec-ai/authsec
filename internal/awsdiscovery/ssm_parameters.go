package awsdiscovery

import (
	"context"
	"fmt"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/resourcegroupstaggingapi"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
)

// SSM parameter inventory (AS-306; tracking Q9,
// wt/DECISIONS-tracking-aditya-2026-12-21.md). Per selected region, one
// paginated ssm:DescribeParameters listing: each parameter's name, type,
// tier, data type and last modification time. METADATA ONLY. Nothing here
// calls GetParameter, GetParameters, GetParametersByPath or
// GetParameterHistory, and the discovery role denies all four
// (NeverReadSecretValues); the description, allowed pattern, KMS key id,
// policies and last modifying user the listing also returns are dropped
// here, before any caller sees them.
//
// Tags come from the Resource Groups Tagging API (tag:GetResources filtered
// to resource type ssm:parameter, one paginated listing per region), which
// the discovery role already grants for the crown-jewel tag pass (template
// 2026-11-27), instead of one ssm:ListTagsForResource call per parameter.
//
// ssm:DescribeParameters is named in the discovery template since 2026-12-21
// (SsmParameterInventory, AS-335); older stacks rely on SecurityAudit
// granting it, which is unverified against a live policy, so a refusal is
// reported as the surface's own coverage state (denied, with the call and
// AWS's code), never as a failed scan.

// SSMParametersAPI is the one SSM call the inventory makes.
type SSMParametersAPI interface {
	DescribeParameters(ctx context.Context, in *ssm.DescribeParametersInput,
		opts ...func(*ssm.Options)) (*ssm.DescribeParametersOutput, error)
}

// NewSSMParametersClient builds a real SSM client for one region (cfg's).
func NewSSMParametersClient(cfg aws.Config) SSMParametersAPI { return ssm.NewFromConfig(cfg) }

// SSMParameter is one listed parameter's metadata (never its value). Name is
// as AWS returns it, unredacted: the caller redacts before storing.
type SSMParameter struct {
	Name         string
	Type         string // String, StringList, SecureString
	Tier         string // Standard, Advanced, Intelligent-Tiering
	DataType     string // text, aws:ec2:image, aws:ssm:integration
	LastModified *time.Time
}

// MaxSSMParameterPages bounds one region's listing: 50 parameters a page, so
// 50 000 parameters. A listing that reaches it is partial (ErrTooManyPages),
// and a partial listing removes nothing.
const MaxSSMParameterPages = 1000

// ListSSMParameters lists the region's parameters (the account's own, not
// those shared with it). On failure it returns what it read with the error
// naming the call; a listing stopped by maxPages returns ErrTooManyPages.
func ListSSMParameters(ctx context.Context, api SSMParametersAPI, maxPages int) ([]SSMParameter, error) {
	if api == nil {
		return nil, fmt.Errorf("ssm:DescribeParameters: no client")
	}
	if maxPages <= 0 {
		maxPages = MaxSSMParameterPages
	}
	in := &ssm.DescribeParametersInput{MaxResults: aws.Int32(50)}
	var out []SSMParameter
	for page := 0; ; page++ {
		if page >= maxPages {
			return out, fmt.Errorf("ssm:DescribeParameters: %w", ErrTooManyPages)
		}
		resp, err := api.DescribeParameters(ctx, in)
		if err != nil {
			return out, listErr("ssm:DescribeParameters", err)
		}
		for _, p := range resp.Parameters {
			name := aws.ToString(p.Name)
			if name == "" {
				continue
			}
			out = append(out, SSMParameter{
				Name: name, Type: string(p.Type), Tier: string(p.Tier),
				DataType: aws.ToString(p.DataType), LastModified: p.LastModifiedDate,
			})
		}
		tok := aws.ToString(resp.NextToken)
		if tok == "" {
			return out, nil
		}
		in.NextToken = aws.String(tok)
	}
}

// SSMParameterTags lists the tags of the region's tagged SSM parameters, by
// parameter ARN as AWS writes it. A parameter missing from the map has no
// tags. The error names the call; a partial listing returns what it read.
func SSMParameterTags(ctx context.Context, api TaggingAPI, maxPages int) (map[string]map[string]string, error) {
	if api == nil {
		return nil, fmt.Errorf("tag:GetResources: no client")
	}
	if maxPages <= 0 {
		maxPages = MaxTagPages
	}
	in := &resourcegroupstaggingapi.GetResourcesInput{
		ResourceTypeFilters: []string{"ssm:parameter"},
		ResourcesPerPage:    aws.Int32(100),
	}
	out := map[string]map[string]string{}
	for page := 0; ; page++ {
		if page >= maxPages {
			return out, fmt.Errorf("tag:GetResources: %w", ErrTooManyPages)
		}
		resp, err := api.GetResources(ctx, in)
		if err != nil {
			return out, classify(err)
		}
		for _, m := range resp.ResourceTagMappingList {
			arn := aws.ToString(m.ResourceARN)
			if arn == "" {
				continue
			}
			tags := make(map[string]string, len(m.Tags))
			for _, t := range m.Tags {
				if k := aws.ToString(t.Key); k != "" {
					tags[k] = aws.ToString(t.Value)
				}
			}
			out[arn] = tags
		}
		tok := aws.ToString(resp.PaginationToken)
		if tok == "" {
			return out, nil
		}
		in.PaginationToken = aws.String(tok)
	}
}
