package awsdiscovery

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
)

func TestP1SelectorsFrom(t *testing.T) {
	mgmt := func(extra ...cttypes.AdvancedFieldSelector) cttypes.AdvancedEventSelector {
		fs := append([]cttypes.AdvancedFieldSelector{{Field: aws.String("eventCategory"), Equals: []string{"Management"}}}, extra...)
		return cttypes.AdvancedEventSelector{FieldSelectors: fs}
	}
	for _, tc := range []struct {
		name        string
		basic       []cttypes.EventSelector
		adv         []cttypes.AdvancedEventSelector
		read, write bool
		excluded    string
		only        string
	}{
		{"default", nil, nil, true, true, "", ""},
		{"basic all", []cttypes.EventSelector{{IncludeManagementEvents: aws.Bool(true), ReadWriteType: cttypes.ReadWriteTypeAll}}, nil, true, true, "", ""},
		{"basic write only", []cttypes.EventSelector{{IncludeManagementEvents: aws.Bool(true), ReadWriteType: cttypes.ReadWriteTypeWriteOnly}}, nil, false, true, "", ""},
		{"basic none", []cttypes.EventSelector{{IncludeManagementEvents: aws.Bool(false), ReadWriteType: cttypes.ReadWriteTypeAll}}, nil, false, false, "", ""},
		{"basic excludes kms", []cttypes.EventSelector{{IncludeManagementEvents: aws.Bool(true), ReadWriteType: cttypes.ReadWriteTypeAll,
			ExcludeManagementEventSources: []string{"kms.amazonaws.com"}}}, nil, true, true, "kms.amazonaws.com", ""},
		{"advanced all", nil, []cttypes.AdvancedEventSelector{mgmt()}, true, true, "", ""},
		{"advanced read only", nil, []cttypes.AdvancedEventSelector{mgmt(cttypes.AdvancedFieldSelector{Field: aws.String("readOnly"), Equals: []string{"true"}})}, true, false, "", ""},
		{"advanced data only", nil, []cttypes.AdvancedEventSelector{{FieldSelectors: []cttypes.AdvancedFieldSelector{{Field: aws.String("eventCategory"), Equals: []string{"Data"}}}}}, false, false, "", ""},
		{"advanced excludes", nil, []cttypes.AdvancedEventSelector{mgmt(cttypes.AdvancedFieldSelector{Field: aws.String("eventSource"), NotEquals: []string{"kms.amazonaws.com", "rdsdata.amazonaws.com"}})},
			true, true, "kms.amazonaws.com,rdsdata.amazonaws.com", ""},
		{"exclusion cleared by an unrestricted selector", nil, []cttypes.AdvancedEventSelector{
			mgmt(cttypes.AdvancedFieldSelector{Field: aws.String("eventSource"), NotEquals: []string{"kms.amazonaws.com"}}), mgmt()}, true, true, "", ""},
		{"advanced only iam", nil, []cttypes.AdvancedEventSelector{mgmt(cttypes.AdvancedFieldSelector{Field: aws.String("eventSource"), Equals: []string{"iam.amazonaws.com"}})},
			true, true, "", "iam.amazonaws.com"},
	} {
		got := SelectorsFrom(tc.basic, tc.adv)
		if got.ManagementRead != tc.read || got.ManagementWrite != tc.write || strings.Join(got.ExcludedSources, ",") != tc.excluded ||
			strings.Join(got.OnlySources, ",") != tc.only {
			t.Errorf("%s: %+v", tc.name, got)
		}
	}
}

// fakeTrailsAPI answers the trail reads and counts them.
type fakeTrailsAPI struct {
	MonitoringAPI
	mu       sync.Mutex
	status   map[string]int
	org      int
	byRegion map[string][]TrailFact
}

func (f *fakeTrailsAPI) DescribeTrails(_ context.Context, region string) ([]TrailFact, error) {
	return f.byRegion[region], nil
}
func (f *fakeTrailsAPI) GetTrailStatus(_ context.Context, region, arn string) (bool, error) {
	f.mu.Lock()
	f.status[arn+"@"+region]++
	f.mu.Unlock()
	return true, nil
}
func (f *fakeTrailsAPI) GetEventSelectors(context.Context, string, string) (SelectorFacts, error) {
	return SelectorFacts{ManagementRead: true, ManagementWrite: true}, nil
}
func (f *fakeTrailsAPI) DescribeOrganization(context.Context) (string, error) {
	f.mu.Lock()
	f.org++
	f.mu.Unlock()
	return "111111111111", nil
}

// Each trail is read once, in its home region; the organization only for an
// organization trail of another account.
func TestP1ReadTrailsOncePerTrail(t *testing.T) {
	multi := TrailFact{ARN: "arn:aws:cloudtrail:eu-west-1:222222222222:trail/m", Name: "m", HomeRegion: "eu-west-1", Account: "222222222222", MultiRegion: true}
	org := TrailFact{ARN: "arn:aws:cloudtrail:us-east-1:111111111111:trail/o", Name: "o", HomeRegion: "us-east-1", Account: "111111111111",
		MultiRegion: true, Organization: true}
	api := &fakeTrailsAPI{status: map[string]int{}, byRegion: map[string][]TrailFact{
		"us-east-1": {multi, org}, "eu-west-1": {multi, org}, "ap-south-1": {multi, org}}}
	got := ReadTrails(context.Background(), api, "222222222222", []string{"us-east-1", "eu-west-1", "ap-south-1"})
	if len(api.status) != 2 || api.status[multi.ARN+"@eu-west-1"] != 1 || api.status[org.ARN+"@us-east-1"] != 1 || api.org != 1 {
		t.Fatalf("reads %v org %d", api.status, api.org)
	}
	for r, f := range got {
		if len(f.Trails) != 2 || f.Trails[0].Logging == nil || !*f.Trails[0].Logging || f.Trails[0].Selectors == nil || f.OrgManagementAccount != "111111111111" {
			t.Fatalf("%s: %+v", r, f)
		}
	}
}

// The signed EventBridge, GuardDuty and CloudWatch calls and their answers.
func TestP1LiveMonitoringAPI(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/") {
			t.Errorf("unsigned %s %s", r.Method, r.URL.Path)
		}
		switch target := r.Header.Get("X-Amz-Target"); {
		case target == "AWSEvents.DescribeRule":
			var in map[string]string
			_ = json.Unmarshal(body, &in)
			if in["Name"] == "missing" {
				w.WriteHeader(400)
				_, _ = w.Write([]byte(`{"__type":"ResourceNotFoundException","message":"Rule missing does not exist."}`))
				return
			}
			if in["Name"] == "denied" {
				w.WriteHeader(400)
				_, _ = w.Write([]byte(`{"__type":"AccessDeniedException","Message":"no"}`))
				return
			}
			_, _ = w.Write([]byte(`{"Name":"r","State":"ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"}`))
		case target == "AWSEvents.ListTargetsByRule":
			_, _ = w.Write([]byte(`{"Targets":[{"Id":"AuthSecIngest","Arn":"arn:aws:events:us-east-1:123456789012:api-destination/dest/u1","DeadLetterConfig":{"Arn":"arn:aws:sqs:us-east-1:123456789012:the-dlq"}}]}`))
		case target == "AWSEvents.DescribeApiDestination":
			_, _ = w.Write([]byte(`{"ApiDestinationState":"ACTIVE","ConnectionArn":"arn:aws:events:us-east-1:123456789012:connection/conn/u2","InvocationEndpoint":"https://x/authsec/ingest/aws/events"}`))
		case target == "AWSEvents.DescribeConnection":
			_, _ = w.Write([]byte(`{"ConnectionState":"AUTHORIZED"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/detector":
			_, _ = w.Write([]byte(`{"detectorIds":["det1"]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det1":
			_, _ = w.Write([]byte(`{"status":"ENABLED","features":[{"name":"S3_DATA_EVENTS","status":"DISABLED"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det1/administrator":
			_, _ = w.Write([]byte(`{"administrator":{"accountId":"999999999999","relationshipStatus":"Enabled"}}`))
		default:
			form, _ := url.ParseQuery(string(body))
			if form.Get("Action") != "GetMetricData" || form.Get("MetricDataQueries.member.4.MetricStat.Metric.Dimensions.member.1.Value") != "the-dlq" {
				t.Errorf("metric form %v", form)
			}
			_, _ = w.Write([]byte(`<GetMetricDataResponse><GetMetricDataResult><MetricDataResults>
<member><Id>inv</Id><Values><member>5</member><member>2</member></Values></member>
<member><Id>failed</Id><Values><member>3</member></Values></member>
<member><Id>dlq</Id><Values><member>3</member></Values></member>
<member><Id>visible</Id><Values><member>1</member><member>3</member></Values></member>
</MetricDataResults></GetMetricDataResult></GetMetricDataResponse>`))
		}
	}))
	defer srv.Close()
	prev := MonitoringEndpoint
	MonitoringEndpoint = func(string, string) string { return srv.URL }
	defer func() { MonitoringEndpoint = prev }()
	api := NewLiveMonitoringAPI(cfnConfig())
	ctx := context.Background()

	r := ReadRule(ctx, api, "us-east-1", "r")
	if !r.Found || r.State != "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS" || r.Destination == nil || r.Destination.State != "ACTIVE" ||
		r.Destination.ConnectionName != "conn" || r.Destination.ConnectionState != "AUTHORIZED" || r.Targets[0].DLQArn == "" {
		t.Fatalf("rule %+v %+v", r, r.Destination)
	}
	if m := ReadRuleMetrics(ctx, api, "us-east-1", r); m == nil || m.Fault != nil || m.Invocations != 7 || m.Failed != 3 ||
		m.SentToDLQ != 3 || m.DLQVisible == nil || *m.DLQVisible != 3 || m.WindowHours != 24 {
		t.Fatalf("metrics %+v", m)
	}
	if r := ReadRule(ctx, api, "us-east-1", "missing"); r.Found || r.Fault != nil {
		t.Fatalf("missing %+v", r)
	}
	if r := ReadRule(ctx, api, "us-east-1", "denied"); r.Fault == nil || !r.Fault.Denied {
		t.Fatalf("denied %+v", r)
	}
	d := ReadDetector(ctx, api, "us-east-1")
	if !d.Present || d.ID != "det1" || d.Status != "ENABLED" || len(d.Features) != 1 || d.AdminAccount != "999999999999" {
		t.Fatalf("detector %+v", d)
	}
}

// The stack read keeps choices and outputs, never EventSecret, and finds the launcher.
func TestP1StackReadKeepsOutputsAndLauncher(t *testing.T) {
	cfnServer(t, func(url.Values, string) (int, string) {
		return 200, `<DescribeStacksResponse><DescribeStacksResult><Stacks>
 <member><StackId>arn:aws:cloudformation:us-east-1:1:stack/AuthSec-EventStream-abcd/x</StackId><StackName>AuthSec-EventStream-abcd</StackName><StackStatus>CREATE_COMPLETE</StackStatus>
  <Parameters><member><ParameterKey>ConnectorId</ParameterKey><ParameterValue>conn-1</ParameterValue></member>
   <member><ParameterKey>MemberTemplateUrl</ParameterKey><ParameterValue>https://x</ParameterValue></member>
   <member><ParameterKey>CreateTrail</ParameterKey><ParameterValue>true</ParameterValue></member></Parameters>
  <Outputs><member><OutputKey>TrailArn</OutputKey><OutputValue>arn:aws:cloudtrail:us-east-1:1:trail/t</OutputValue></member></Outputs></member>
 <member><StackName>StackSet-member</StackName><StackStatus>CREATE_COMPLETE</StackStatus><CreationTime>2026-12-16T11:47:00Z</CreationTime>
  <Parameters><member><ParameterKey>ConnectorId</ParameterKey><ParameterValue>conn-1</ParameterValue></member>
   <member><ParameterKey>EventSecret</ParameterKey><ParameterValue>****</ParameterValue></member>
   <member><ParameterKey>CreateTrail</ParameterKey><ParameterValue>false</ParameterValue></member></Parameters>
  <Outputs><member><OutputKey>RuleArn</OutputKey><OutputValue>arn:aws:events:us-east-1:1:rule/AuthSecAgentRuntime-conn-1</OutputValue></member></Outputs></member>
</Stacks></DescribeStacksResult></DescribeStacksResponse>`
	})
	st, err := DescribeEventStreamStack(context.Background(), cfnConfig(), "us-east-1", "conn-1")
	if err != nil {
		t.Fatal(err)
	}
	if st.StackName != "StackSet-member" || st.Parameters["CreateTrail"] != "false" || st.Parameters["EventSecret"] != "" ||
		ARNResourceName(st.Outputs["RuleArn"], "rule/") != "AuthSecAgentRuntime-conn-1" || st.At == nil || !st.At.Equal(time.Date(2026, 12, 16, 11, 47, 0, 0, time.UTC)) {
		t.Fatalf("member %+v", st)
	}
	if st.Launcher == nil || st.Launcher.Parameters["CreateTrail"] != "true" || st.Launcher.Outputs["TrailArn"] == "" || st.Launcher.StackID == "" {
		t.Fatalf("launcher %+v", st.Launcher)
	}
}
