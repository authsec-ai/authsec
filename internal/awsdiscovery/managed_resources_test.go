package awsdiscovery

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
)

// The provenance check's expectations come from the embedded templates: the
// invoke role trusts EventBridge and may only invoke the API destination,
// and so on. A template change that moves any of them changes these.
func TestManagedExpectedFromTemplates(t *testing.T) {
	want := map[string]ManagedExpected{
		ManagedEventInvokeRole: {TrustPrincipals: []string{"service:events.amazonaws.com"}, PolicyName: "InvokeAuthSecApiDestination",
			PolicyActions: []string{"events:invokeapidestination"}},
		ManagedStackSetAdminRole: {TrustPrincipals: []string{"service:cloudformation.amazonaws.com"}, PolicyName: "AssumeAuthSecStreamExecution",
			PolicyActions: []string{"sts:assumerole"}},
		ManagedRegionPlanRole: {TrustPrincipals: []string{"service:lambda.amazonaws.com"}, PolicyName: "ListEnabledRegions",
			PolicyActions: []string{"ec2:describeregions", "logs:createloggroup", "logs:createlogstream", "logs:putlogevents"}},
	}
	for kind, w := range want {
		got, err := ManagedExpectedFor(kind)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got.TrustPrincipals, w.TrustPrincipals) || got.PolicyName != w.PolicyName || !slices.Equal(got.PolicyActions, w.PolicyActions) {
			t.Errorf("%s: got %+v, want %+v", kind, got, w)
		}
	}
	exec, err := ManagedExpectedFor(ManagedStackSetExecRole)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(exec.TrustPrincipals, []string{ManagedTrustRefPrefix + "AuthSecStackSetAdministrationRole"}) ||
		exec.PolicyName != "AuthSecEventStreamResources" {
		t.Errorf("exec role: %+v", exec)
	}
	for _, a := range []string{"iam:createrole", "iam:putrolepolicy", "events:createconnection", "iam:createservicelinkedrole"} {
		if !slices.Contains(exec.PolicyActions, a) {
			t.Errorf("exec role actions miss %s: %v", a, exec.PolicyActions)
		}
	}
	if slices.Contains(exec.PolicyActions, "iam:attachrolepolicy") {
		t.Error("exec role actions hold iam:AttachRolePolicy, which the template does not grant")
	}
}

func TestManagedKindAndARN(t *testing.T) {
	if k, ok := ManagedKindOf("AuthSecEventInvokeRole", "AWS::IAM::Role"); !ok || k != ManagedEventInvokeRole {
		t.Errorf("invoke role: %q %v", k, ok)
	}
	if _, ok := ManagedKindOf("AuthSecEventInvokeRole", "AWS::Lambda::Function"); ok {
		t.Error("a logical id of another type was taken")
	}
	if _, ok := ManagedKindOf("SomethingElse", "AWS::IAM::Role"); ok {
		t.Error("an unknown logical id was taken")
	}
	cases := map[string][2]string{
		ManagedEventInvokeRole:    {"R1", "arn:aws:iam::111122223333:role/R1"},
		ManagedTrail:              {"T", "arn:aws:cloudtrail:us-east-1:111122223333:trail/T"},
		ManagedEventRule:          {"default|Rl", "arn:aws:events:us-east-1:111122223333:rule/Rl"},
		ManagedEventConnection:    {"C", "arn:aws:events:us-east-1:111122223333:connection/C"},
		ManagedRegionPlanFunction: {"F", "arn:aws:lambda:us-east-1:111122223333:function:F"},
	}
	for kind, c := range cases {
		if got := ManagedPhysicalARN(kind, "us-east-1", "111122223333", c[0]); got != c[1] {
			t.Errorf("%s: %s, want %s", kind, got, c[1])
		}
	}
}

// DescribeEventStreamStacks finds the launcher and the member by their
// ConnectorId; DescribeStackResources reads a stack's resources.
func TestDescribeEventStreamStacksAndResources(t *testing.T) {
	const conn = "3c2f4e87-6c23-478b-ab22-1a1b5ad09395"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(b))
		switch form.Get("Action") {
		case "DescribeStacks":
			_, _ = io.WriteString(w, `<DescribeStacksResponse><DescribeStacksResult><Stacks>
<member><StackId>arn:aws:cloudformation:us-east-1:111122223333:stack/AuthSec-EventStream-3c2f4e87/abc</StackId>
<StackName>AuthSec-EventStream-3c2f4e87</StackName><StackStatus>CREATE_COMPLETE</StackStatus>
<CreationTime>2026-12-16T11:46:50Z</CreationTime>
<Parameters><member><ParameterKey>ConnectorId</ParameterKey><ParameterValue>`+conn+`</ParameterValue></member></Parameters>
<Outputs><member><OutputKey>TemplateVersion</OutputKey><OutputValue>2026-12-16</OutputValue></member></Outputs></member>
<member><StackId>arn:aws:cloudformation:us-east-1:111122223333:stack/Other/def</StackId><StackName>Other</StackName>
<StackStatus>CREATE_COMPLETE</StackStatus><CreationTime>2026-12-16T11:46:50Z</CreationTime>
<Parameters><member><ParameterKey>ConnectorId</ParameterKey><ParameterValue>someone-else</ParameterValue></member></Parameters></member>
<member><StackId>arn:aws:cloudformation:us-east-1:111122223333:stack/Launcher/ghi</StackId><StackName>Launcher</StackName>
<StackStatus>UPDATE_COMPLETE</StackStatus><CreationTime>2026-12-16T10:00:00Z</CreationTime><LastUpdatedTime>2026-12-16T12:00:00Z</LastUpdatedTime>
<Parameters><member><ParameterKey>ConnectorId</ParameterKey><ParameterValue>`+conn+`</ParameterValue></member>
<member><ParameterKey>MemberTemplateUrl</ParameterKey><ParameterValue>https://x</ParameterValue></member></Parameters></member>
</Stacks></DescribeStacksResult></DescribeStacksResponse>`)
		case "DescribeStackResources":
			if !strings.Contains(form.Get("StackName"), "AuthSec-EventStream-3c2f4e87") {
				t.Errorf("stack name %q", form.Get("StackName"))
			}
			_, _ = io.WriteString(w, `<DescribeStackResourcesResponse><DescribeStackResourcesResult><StackResources>
<member><LogicalResourceId>AuthSecEventInvokeRole</LogicalResourceId><PhysicalResourceId>AuthSec-EventStream-3c2f4e87-AuthSecEventInvokeRole-bF5doi589GxS</PhysicalResourceId>
<ResourceType>AWS::IAM::Role</ResourceType><ResourceStatus>CREATE_COMPLETE</ResourceStatus><Timestamp>2026-12-16T11:47:30Z</Timestamp></member>
</StackResources></DescribeStackResourcesResult></DescribeStackResourcesResponse>`)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()
	prev := CloudFormationEndpoint
	CloudFormationEndpoint = func(string) string { return srv.URL + "/" }
	defer func() { CloudFormationEndpoint = prev }()
	cfg := aws.Config{Credentials: credentials.NewStaticCredentialsProvider("AKID", "SECRET", ""), HTTPClient: srv.Client()}

	stacks, err := DescribeEventStreamStacks(context.Background(), cfg, "us-east-1", conn)
	if err != nil {
		t.Fatal(err)
	}
	if len(stacks) != 2 || stacks[0].Launcher || !stacks[1].Launcher || stacks[0].TemplateVersion != "2026-12-16" ||
		stacks[1].UpdatedAt == nil || stacks[0].CreatedAt.IsZero() {
		t.Fatalf("stacks: %+v", stacks)
	}
	res, err := DescribeStackResources(context.Background(), cfg, "us-east-1", stacks[0].StackID)
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 1 || res[0].LogicalID != "AuthSecEventInvokeRole" || res[0].Timestamp.IsZero() {
		t.Fatalf("resources: %+v", res)
	}
}
