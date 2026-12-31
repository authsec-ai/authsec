package services

import (
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
)

// TestOwnEventBridgeInvocation: the poll exclusion (AS-369) leaves out only
// EventBridge's own successful AssumeRole of THIS connector's recorded
// invoke role; every lookalike, denial, change and other actor is kept. The
// records are CloudTrail's shape for a service's AssumeRole
// (internal/awsdiscovery/event_stream_pattern_test.go ebAssumeRoleFmt).
func TestOwnEventBridgeInvocation(t *testing.T) {
	const acct = "268257862962"
	ownARN := "arn:aws:iam::" + acct + ":role/AuthSec-Stream-AuthSecEventInvokeRole-1A2B3C4D5E6F"
	conn, other := uuid.New(), uuid.New()
	created := time.Date(2026, 12, 21, 19, 0, 0, 0, time.UTC)
	deleted := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	rows := []awsManagedResource{
		{ConnectorID: conn, AccountID: acct, Region: "us-east-1", Kind: awsdiscovery.ManagedEventInvokeRole, PhysicalARN: ownARN,
			StackCreatedAt: created, StackDeletedAt: &deleted},
		// Another connector's invoke role in the same account: not THIS one's.
		{ConnectorID: other, AccountID: acct, Region: "eu-west-1", Kind: awsdiscovery.ManagedEventInvokeRole,
			PhysicalARN: "arn:aws:iam::" + acct + ":role/AuthSec-Stream-AuthSecEventInvokeRole-OTHER", StackCreatedAt: created},
		// A recorded discovery-stack role of this connector: not an invoke role.
		{ConnectorID: conn, AccountID: acct, Kind: awsdiscovery.ManagedStackSetExecRole,
			PhysicalARN: "arn:aws:iam::" + acct + ":role/AuthSecStackSetExec", StackCreatedAt: created},
	}
	own := newOwnInvokeRoles(conn, rows)
	at := "2026-12-21T20:00:00Z"
	assume := func(identity, sourceIP, extra, role, when string) string {
		return fmt.Sprintf(`{"eventVersion":"1.08","eventID":"e-1","eventTime":%q,"eventType":"AwsApiCall",
		  "eventSource":"sts.amazonaws.com","eventName":"AssumeRole","awsRegion":"us-east-1","recipientAccountId":%q,
		  "sourceIPAddress":%q,"userAgent":"events.amazonaws.com","readOnly":true,"eventCategory":"Management",
		  "userIdentity":%s,
		  "requestParameters":{"roleArn":%q,"roleSessionName":"a1b2c3d4"%s},
		  "resources":[{"ARN":%q,"accountId":%q,"type":"AWS::IAM::Role"}]}`, when, acct, sourceIP, identity, role, extra, role, acct)
	}
	eb := `{"type":"AWSService","invokedBy":"events.amazonaws.com"}`
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{"own invoke role, EventBridge", assume(eb, "events.amazonaws.com", "", ownARN, at), PollExclusionOwnInvocation},
		{"with durationSeconds", assume(eb, "events.amazonaws.com", `,"durationSeconds":900`, ownARN, at), PollExclusionOwnInvocation},
		{"same name, another path", assume(eb, "events.amazonaws.com", "",
			"arn:aws:iam::"+acct+":role/copy/AuthSec-Stream-AuthSecEventInvokeRole-1A2B3C4D5E6F", at), PollKeptLookalike},
		{"same name, another account", assume(eb, "events.amazonaws.com", "",
			"arn:aws:iam::111122223333:role/AuthSec-Stream-AuthSecEventInvokeRole-1A2B3C4D5E6F", at), PollKeptLookalike},
		{"case differs", assume(eb, "events.amazonaws.com", "",
			"arn:aws:iam::"+acct+":role/authsec-stream-authseceventinvokerole-1a2b3c4d5e6f", at), PollKeptLookalike},
		{"another connector's invoke role", assume(eb, "events.amazonaws.com", "",
			"arn:aws:iam::"+acct+":role/AuthSec-Stream-AuthSecEventInvokeRole-OTHER", at), PollKeptEventBridgeOther},
		{"customer rule target role", assume(eb, "events.amazonaws.com", "",
			"arn:aws:iam::"+acct+":role/orders-rule-target", at), PollKeptEventBridgeOther},
		{"a person assumes the invoke role", assume(`{"type":"IAMUser","arn":"arn:aws:iam::`+acct+`:user/mallory","accountId":"`+acct+`"}`,
			"203.0.113.7", "", ownARN, at), PollKeptOtherActor},
		{"invokedBy events but source IP not", assume(eb, "203.0.113.7", "", ownARN, at), PollKeptOtherActor},
		{"AWSService but another service", assume(`{"type":"AWSService","invokedBy":"scheduler.amazonaws.com"}`,
			"events.amazonaws.com", "", ownARN, at), PollKeptOtherActor},
		{"before the stack existed", assume(eb, "events.amazonaws.com", "", ownARN, "2026-12-21T18:59:59Z"), PollKeptNotActive},
		{"after a recorded DeleteStack", assume(eb, "events.amazonaws.com", "", ownARN, "2026-12-22T12:00:01Z"), PollKeptNotActive},
		{"session policy", assume(eb, "events.amazonaws.com", `,"policy":"{}"`, ownARN, at), PollKeptRequestNotPlain},
		{"session tags", assume(eb, "events.amazonaws.com", `,"tags":[{"key":"a","value":"b"}]`, ownARN, at), PollKeptRequestNotPlain},
		{"source identity", assume(eb, "events.amazonaws.com", `,"sourceIdentity":"x"`, ownARN, at), PollKeptRequestNotPlain},
		{"denied", `{"eventID":"e-2","eventTime":"2026-12-21T20:00:00Z","eventType":"AwsApiCall","eventSource":"sts.amazonaws.com",
		  "eventName":"AssumeRole","recipientAccountId":"` + acct + `","sourceIPAddress":"events.amazonaws.com","errorCode":"AccessDenied",
		  "userIdentity":{"type":"AWSService","invokedBy":"events.amazonaws.com"},"requestParameters":{"roleArn":"` + ownARN + `","roleSessionName":"x"}}`,
			PollKeptDenied},
		{"trust change on the invoke role", `{"eventID":"e-3","eventTime":"2026-12-21T20:00:00Z","eventType":"AwsApiCall",
		  "eventSource":"iam.amazonaws.com","eventName":"UpdateAssumeRolePolicy","recipientAccountId":"` + acct + `","readOnly":false,
		  "userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::` + acct + `:user/alice"},
		  "requestParameters":{"roleName":"AuthSec-Stream-AuthSecEventInvokeRole-1A2B3C4D5E6F","policyDocument":"{}"}}`,
			PollKeptTrustPermission},
		{"permission change by EventBridge's identity", `{"eventID":"e-4","eventTime":"2026-12-21T20:00:00Z","eventType":"AwsApiCall",
		  "eventSource":"iam.amazonaws.com","eventName":"PutRolePolicy","recipientAccountId":"` + acct + `","readOnly":false,
		  "sourceIPAddress":"events.amazonaws.com","userIdentity":{"type":"AWSService","invokedBy":"events.amazonaws.com"},
		  "requestParameters":{"roleName":"x","policyName":"p","policyDocument":"{}"}}`, PollKeptTrustPermission},
		{"configuration change", `{"eventID":"e-5","eventTime":"2026-12-21T20:00:00Z","eventType":"AwsApiCall",
		  "eventSource":"events.amazonaws.com","eventName":"PutRule","recipientAccountId":"` + acct + `","readOnly":false,
		  "userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::` + acct + `:user/alice"},"requestParameters":{"name":"r"}}`,
			PollKeptConfiguration},
		{"independent read", `{"eventID":"e-6","eventTime":"2026-12-21T20:00:00Z","eventType":"AwsApiCall",
		  "eventSource":"s3.amazonaws.com","eventName":"ListBuckets","recipientAccountId":"` + acct + `","readOnly":true,
		  "userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::` + acct + `:user/alice"}}`, PollKeptIndependent},
	}
	for _, tc := range cases {
		e, err := agentruntime.ParseCloudTrailRecord([]byte(tc.raw))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := pollExclusionClass(e, own, true); got != tc.want {
			t.Errorf("%s: class %q, want %q", tc.name, got, tc.want)
		}
		if got := ownEventBridgeInvocation(e, own); got != (tc.want == PollExclusionOwnInvocation) {
			t.Errorf("%s: ownEventBridgeInvocation %v", tc.name, got)
		}
		// Another connector's index never excludes this connector's role.
		if tc.want == PollExclusionOwnInvocation && ownEventBridgeInvocation(e, newOwnInvokeRoles(other, rows)) {
			t.Errorf("%s: excluded under another connector's recorded roles", tc.name)
		}
		// Nothing recorded: nothing is excluded.
		if ownEventBridgeInvocation(e, newOwnInvokeRoles(uuid.New(), rows)) {
			t.Errorf("%s: excluded with nothing recorded", tc.name)
		}
	}
	// A stored record (no request keys) is never excluded at ingest.
	e, _ := agentruntime.ParseCloudTrailRecord([]byte(cases[0].raw))
	e.Shadow.RequestKeys = nil
	if got := pollExclusionClass(e, own, true); got != PollKeptRequestUnknown {
		t.Errorf("no request keys: class %q, want %q", got, PollKeptRequestUnknown)
	}
}
