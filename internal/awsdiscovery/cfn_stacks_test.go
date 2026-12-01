package awsdiscovery

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
)

// SecOps review fix F4: the event stream stack is read with DescribeStacks.

const cfnPage1 = `<DescribeStacksResponse><DescribeStacksResult><Stacks>
 <member><StackName>other</StackName><StackStatus>CREATE_COMPLETE</StackStatus>
  <Parameters><member><ParameterKey>ConnectorId</ParameterKey><ParameterValue>someone-else</ParameterValue></member></Parameters></member>
 <member><StackName>AuthSec-EventStream-abcd</StackName><StackStatus>CREATE_COMPLETE</StackStatus>
  <Parameters><member><ParameterKey>ConnectorId</ParameterKey><ParameterValue>CONN-1</ParameterValue></member>
   <member><ParameterKey>MemberTemplateUrl</ParameterKey><ParameterValue>https://x</ParameterValue></member></Parameters></member>
</Stacks><NextToken>page2</NextToken></DescribeStacksResult></DescribeStacksResponse>`

const cfnPage2 = `<DescribeStacksResponse><DescribeStacksResult><Stacks>
 <member><StackName>StackSet-AuthSec-EventStream-abcd-1234</StackName><StackStatus>UPDATE_COMPLETE</StackStatus>
  <CreationTime>2026-11-30T10:00:00Z</CreationTime><LastUpdatedTime>2026-12-01T09:00:00.123Z</LastUpdatedTime>
  <Parameters><member><ParameterKey>ConnectorId</ParameterKey><ParameterValue>conn-1</ParameterValue></member></Parameters></member>
</Stacks></DescribeStacksResult></DescribeStacksResponse>`

func cfnServer(t *testing.T, handler func(form url.Values, auth string) (int, string)) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(b))
		code, body := handler(form, r.Header.Get("Authorization"))
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	prev := CloudFormationEndpoint
	CloudFormationEndpoint = func(string) string { return srv.URL + "/" }
	t.Cleanup(func() { CloudFormationEndpoint = prev })
}

func cfnConfig() aws.Config {
	return aws.Config{Region: "us-east-1", Credentials: credentials.NewStaticCredentialsProvider("AKIDEXAMPLE", "secret", "")}
}

func TestF4DescribeEventStreamStack(t *testing.T) {
	cfnServer(t, func(form url.Values, auth string) (int, string) {
		if form.Get("Action") != "DescribeStacks" || form.Get("Version") != "2010-05-15" {
			t.Errorf("form %v", form)
		}
		if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/") || !strings.Contains(auth, "/us-east-1/cloudformation/aws4_request") {
			t.Errorf("not SigV4 signed for cloudformation: %q", auth)
		}
		if form.Get("NextToken") == "page2" {
			return 200, cfnPage2
		}
		return 200, cfnPage1
	})
	st, err := DescribeEventStreamStack(context.Background(), cfnConfig(), "us-east-1", "conn-1")
	if err != nil {
		t.Fatal(err)
	}
	// The launcher (MemberTemplateUrl) is skipped; the StackSet instance on
	// page 2 is the member, whatever its name.
	if st.State != StackFound || st.StackName != "StackSet-AuthSec-EventStream-abcd-1234" || st.At == nil || st.At.Day() != 1 {
		t.Fatalf("%+v", st)
	}
	st, err = DescribeEventStreamStack(context.Background(), cfnConfig(), "us-east-1", "conn-2")
	if err != nil || st.State != StackNotFound {
		t.Fatalf("absent: %+v %v", st, err)
	}
}

func TestF4DescribeEventStreamStackDenied(t *testing.T) {
	cfnServer(t, func(url.Values, string) (int, string) {
		return 403, `<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>no</Message></Error></ErrorResponse>`
	})
	if _, err := DescribeEventStreamStack(context.Background(), cfnConfig(), "us-east-1", "conn-1"); err != ErrStackReadDenied {
		t.Fatalf("denied: %v", err)
	}
	if _, err := DescribeEventStreamStack(context.Background(), cfnConfig(), "not a region", "conn-1"); err == nil {
		t.Fatal("bad region accepted")
	}
}

func TestF4StackStateFor(t *testing.T) {
	for status, want := range map[string]string{"CREATE_COMPLETE": StackFound, "UPDATE_ROLLBACK_COMPLETE": StackFound,
		"CREATE_IN_PROGRESS": StackInProgress, "ROLLBACK_COMPLETE": StackFailed, "CREATE_FAILED": StackFailed,
		"DELETE_IN_PROGRESS": StackFailed, "DELETE_COMPLETE": StackNotFound} {
		if got := StackStateFor(status); got != want {
			t.Errorf("%s: %s, want %s", status, got, want)
		}
	}
	if !strings.Contains(CloudFormationEndpoint("cn-north-1"), ".amazonaws.com.cn") {
		t.Error("China endpoint")
	}
}

// The discovery role names the read, and the list agrees.
func TestF4DiscoveryRoleGrantsDescribeStacks(t *testing.T) {
	if !strings.Contains(CloudFormationTemplate, "cloudformation:DescribeStacks") || !strings.Contains(CloudFormationTemplate, "Sid: StackStatusRead") {
		t.Fatal("template lacks StackStatusRead")
	}
	found := false
	for _, p := range AdditionalPermissions() {
		for _, a := range p.Actions {
			found = found || a == "cloudformation:DescribeStacks"
		}
	}
	if !found || TemplateVersion < StackStatusTemplateVersion {
		t.Fatalf("permission list %v, template %s", found, TemplateVersion)
	}
}
