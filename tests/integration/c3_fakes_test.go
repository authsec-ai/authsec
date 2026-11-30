package integration

import (
	"context"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/resourcegroupstaggingapi"
	taggingtypes "github.com/aws/aws-sdk-go-v2/service/resourcegroupstaggingapi/types"
	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
)

// fakeTagging answers tag:GetResources (C3): per region, the ARNs carrying
// each tag ("key=value"). A region in fail answers that error. It honours the
// request's TagFilters as AWS does and pages two mappings at a time, so the
// reader's pagination runs.
type fakeTagging struct {
	mu     sync.Mutex
	tagged map[string]map[string][]string // region -> "key=value" -> ARNs
	fail   map[string]error
	calls  int
}

func newFakeTagging() *fakeTagging {
	return &fakeTagging{tagged: map[string]map[string][]string{}, fail: map[string]error{}}
}

func (f *fakeTagging) tag(region, key, value string, arns ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.tagged[region] == nil {
		f.tagged[region] = map[string][]string{}
	}
	f.tagged[region][key+"="+value] = arns
}

type fakeTaggingRegion struct {
	f      *fakeTagging
	region string
}

func (r fakeTaggingRegion) GetResources(_ context.Context, in *resourcegroupstaggingapi.GetResourcesInput,
	_ ...func(*resourcegroupstaggingapi.Options)) (*resourcegroupstaggingapi.GetResourcesOutput, error) {
	r.f.mu.Lock()
	defer r.f.mu.Unlock()
	r.f.calls++
	if err := r.f.fail[r.region]; err != nil {
		return nil, err
	}
	var key, value string
	if len(in.TagFilters) == 1 && len(in.TagFilters[0].Values) == 1 {
		key, value = aws.ToString(in.TagFilters[0].Key), in.TagFilters[0].Values[0]
	}
	arns := r.f.tagged[r.region][key+"="+value]
	start := 0
	if tok := aws.ToString(in.PaginationToken); tok != "" {
		for i := range arns {
			if arns[i] == tok {
				start = i
			}
		}
	}
	end := start + 2
	if end > len(arns) {
		end = len(arns)
	}
	out := &resourcegroupstaggingapi.GetResourcesOutput{}
	for _, a := range arns[start:end] {
		out.ResourceTagMappingList = append(out.ResourceTagMappingList, taggingtypes.ResourceTagMapping{
			ResourceARN: aws.String(a),
			Tags:        []taggingtypes.Tag{{Key: aws.String(key), Value: aws.String(value)}},
		})
	}
	if end < len(arns) {
		out.PaginationToken = aws.String(arns[end])
	}
	return out, nil
}

// taggingClient is the lab account's tag source for the permission scanner.
func (a *p2Account) taggingClient(_ context.Context, _, _ uuid.UUID, region string) (awsdiscovery.TaggingAPI, error) {
	if a.tagging == nil {
		a.tagging = newFakeTagging()
	}
	return fakeTaggingRegion{f: a.tagging, region: region}, nil
}
