package awsdiscovery

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/resourcegroupstaggingapi"
	taggingtypes "github.com/aws/aws-sdk-go-v2/service/resourcegroupstaggingapi/types"
)

type pagedTagging struct {
	pages [][]taggingtypes.ResourceTagMapping
	seen  []*resourcegroupstaggingapi.GetResourcesInput
	err   error
}

func (p *pagedTagging) GetResources(_ context.Context, in *resourcegroupstaggingapi.GetResourcesInput,
	_ ...func(*resourcegroupstaggingapi.Options)) (*resourcegroupstaggingapi.GetResourcesOutput, error) {
	cp := *in
	p.seen = append(p.seen, &cp)
	if p.err != nil {
		return nil, p.err
	}
	i := 0
	if in.PaginationToken != nil {
		fmt.Sscanf(*in.PaginationToken, "page-%d", &i)
	}
	out := &resourcegroupstaggingapi.GetResourcesOutput{ResourceTagMappingList: p.pages[i]}
	if i+1 < len(p.pages) {
		out.PaginationToken = aws.String(fmt.Sprintf("page-%d", i+1))
	}
	return out, nil
}

func mapping(arn, key, value string) taggingtypes.ResourceTagMapping {
	return taggingtypes.ResourceTagMapping{ResourceARN: aws.String(arn),
		Tags: []taggingtypes.Tag{{Key: aws.String(key), Value: aws.String(value)}}}
}

func TestTaggedResourceARNs(t *testing.T) {
	api := &pagedTagging{pages: [][]taggingtypes.ResourceTagMapping{
		{mapping("arn:aws:s3:::a", "authsec:crown-jewel", "true"), mapping("arn:aws:s3:::b", "authsec:crown-jewel", "false")},
		{mapping("arn:aws:dynamodb:us-east-1:111122223333:table/t", "authsec:crown-jewel", "true")},
	}}
	got, err := TaggedResourceARNs(context.Background(), api, "authsec:crown-jewel", "true", 0)
	if err != nil || len(got) != 2 || got[0] != "arn:aws:s3:::a" || got[1] != "arn:aws:dynamodb:us-east-1:111122223333:table/t" {
		t.Fatalf("got %v %v (a mapping without the exact tag value is never returned)", got, err)
	}
	if len(api.seen) != 2 || len(api.seen[0].TagFilters) != 1 || aws.ToString(api.seen[0].TagFilters[0].Key) != "authsec:crown-jewel" ||
		api.seen[0].TagFilters[0].Values[0] != "true" {
		t.Fatalf("the request must filter by the tag server side: %+v", api.seen)
	}
	// The page cap makes the read partial, never silently whole.
	got, err = TaggedResourceARNs(context.Background(), api, "authsec:crown-jewel", "true", 1)
	if !errors.Is(err, ErrTooManyPages) || len(got) != 1 {
		t.Fatalf("page cap: %v %v", got, err)
	}
	if _, err := TaggedResourceARNs(context.Background(), &pagedTagging{err: errors.New("boom")}, "k", "v", 0); err == nil {
		t.Fatal("a failed call must be an error")
	}
	if _, err := TaggedResourceARNs(context.Background(), nil, "k", "v", 0); err == nil {
		t.Fatal("no client must be an error")
	}
}
