package awsdiscovery

import (
	"context"
	"net/url"
	"testing"
)

// P3: the region's stacks as Complete setup and the reconnect guard read
// them; a component stack is never the event stream member.

const p3Stacks = `<DescribeStacksResponse><DescribeStacksResult><Stacks>
 <member><StackId>arn:aws:cloudformation:us-east-1:111111111111:stack/AuthSec-Trail-abcd/1</StackId><StackName>AuthSec-Trail-abcd</StackName>
  <StackStatus>CREATE_COMPLETE</StackStatus><CreationTime>2026-12-19T10:00:00Z</CreationTime>
  <Parameters><member><ParameterKey>ConnectorId</ParameterKey><ParameterValue>conn-1</ParameterValue></member>
   <member><ParameterKey>AuthSecComponent</ParameterKey><ParameterValue>trail</ParameterValue></member></Parameters>
  <Outputs><member><OutputKey>TemplateVersion</OutputKey><OutputValue>2026-12-19</OutputValue></member>
   <member><OutputKey>BucketName</OutputKey><OutputValue>bkt</OutputValue></member></Outputs></member>
 <member><StackId>arn:aws:cloudformation:us-east-1:111111111111:stack/AuthSec-Integration-x-Discovery-1/2</StackId><StackName>AuthSec-Integration-x-Discovery-1</StackName>
  <StackStatus>CREATE_COMPLETE</StackStatus><RootId>arn:root</RootId><ParentId>arn:root</ParentId></member>
 <member><StackId>arn:aws:cloudformation:us-east-1:111111111111:stack/AuthSec-EventStream-abcd-us-east-1/3</StackId><StackName>AuthSec-EventStream-abcd-us-east-1</StackName>
  <StackStatus>CREATE_COMPLETE</StackStatus>
  <Parameters><member><ParameterKey>ConnectorId</ParameterKey><ParameterValue>conn-1</ParameterValue></member></Parameters></member>
</Stacks></DescribeStacksResult></DescribeStacksResponse>`

func TestP3DescribeRegionStacks(t *testing.T) {
	cfnServer(t, func(url.Values, string) (int, string) { return 200, p3Stacks })
	stacks, err := DescribeRegionStacks(context.Background(), cfnConfig(), "us-east-1")
	if err != nil || len(stacks) != 3 {
		t.Fatalf("%v %v", stacks, err)
	}
	tr := stacks[0]
	if tr.Component != ComponentTrail || tr.ConnectorID != "conn-1" || tr.TemplateVersion != "2026-12-19" || tr.Outputs["BucketName"] != "bkt" ||
		!tr.HasAuthSecName() || tr.Nested() || tr.CreatedAt.IsZero() {
		t.Errorf("trail stack %+v", tr)
	}
	if !stacks[1].Nested() || stacks[1].RootID != "arn:root" {
		t.Errorf("nested %+v", stacks[1])
	}
	// The member read skips the component stack and finds the event stream.
	st, err := DescribeEventStreamStack(context.Background(), cfnConfig(), "us-east-1", "conn-1")
	if err != nil || st.StackName != "AuthSec-EventStream-abcd-us-east-1" {
		t.Fatalf("member %+v %v", st, err)
	}
}
