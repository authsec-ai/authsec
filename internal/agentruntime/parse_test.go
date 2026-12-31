package agentruntime

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

const converseRecord = `{
 "eventVersion":"1.10","eventID":"e-1","eventTime":"2026-11-05T10:00:00Z",
 "eventSource":"bedrock.amazonaws.com","eventName":"Converse","eventType":"AwsApiCall",
 "eventCategory":"Management","readOnly":true,"recipientAccountId":"220171243705",
 "awsRegion":"us-east-1","sourceIPAddress":"203.0.113.9","userAgent":"Boto3/1.35",
 "userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::220171243705:assumed-role/order-agent/order-fn",
  "principalId":"AROAEXAMPLE:order-fn",
  "sessionContext":{"sessionIssuer":{"type":"Role","arn":"arn:aws:iam::220171243705:role/order-agent","principalId":"AROAEXAMPLE"}}},
 "requestParameters":{"modelId":"anthropic.claude-sonnet","messages":[{"role":"user"}]},
 "resources":[{"ARN":"arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude-sonnet"}]
}`

func TestParseCloudTrailRecord(t *testing.T) {
	e, err := ParseCloudTrailRecord([]byte(converseRecord))
	if err != nil {
		t.Fatal(err)
	}
	if e.EventID != "e-1" || e.EventName != "Converse" || e.AccountID != "220171243705" || e.Region != "us-east-1" ||
		e.EventTime.IsZero() || e.SessionName != "order-fn" || e.ReadOnly == nil || !*e.ReadOnly {
		t.Fatalf("fields: %+v", e)
	}
	if got := e.RequestFacts[FactModelID]; got != "anthropic.claude-sonnet" {
		t.Fatalf("model fact %q", got)
	}
	if _, ok := e.RequestFacts["messages"]; ok {
		t.Fatal("a body field was kept")
	}
	if a := e.Attribution(); a.How != AttributionSessionIssuer || a.ARN != "arn:aws:iam::220171243705:role/order-agent" || a.UniqueID != "AROAEXAMPLE" {
		t.Fatalf("attribution %+v", a)
	}
	if !e.IsModelCall() || len(e.Resources) != 1 {
		t.Fatalf("model call %v resources %v", e.IsModelCall(), e.Resources)
	}
}

func TestStreamCompletionIsNotAModelCall(t *testing.T) {
	e := Event{EventSource: SourceBedrock, EventName: "ConverseStream", EventType: "AwsServiceEvent"}
	if e.IsModelCall() || e.IsAPICall() {
		t.Fatal("a stream-completion record counted as a call")
	}
	e.EventType = "AwsApiCall"
	if !e.IsModelCall() {
		t.Fatal("the call itself is a model call")
	}
	if (Event{EventSource: SourceBedrock, EventName: "ListFoundationModels", EventType: "AwsApiCall"}).IsModelCall() {
		t.Fatal("a control-plane call counted as a model call")
	}
	if !(Event{EventSource: SourceBedrockMantle, EventName: "CreateChatCompletion", EventType: "AwsApiCall"}).IsModelCall() {
		t.Fatal("a mantle call is a model call")
	}
}

func TestAttributionNeverByName(t *testing.T) {
	user := Event{PrincipalType: "IAMUser", PrincipalARN: "arn:aws:iam::1:user/bob", PrincipalID: "AIDA1", UserName: "bob"}
	if a := user.Attribution(); a.How != AttributionPrincipalARN || a.UniqueID != "AIDA1" {
		t.Fatalf("user %+v", a)
	}
	for _, e := range []Event{
		{PrincipalType: "Root", PrincipalARN: "arn:aws:iam::1:root"},
		{PrincipalType: "AWSService", InvokedBy: "lambda.amazonaws.com"},
		{PrincipalType: "AssumedRole", PrincipalARN: "arn:aws:sts::1:assumed-role/r/s"}, // issuer omitted
		{UserName: "bob"},
	} {
		if a := e.Attribution(); a.How != "" {
			t.Fatalf("%+v attributed: %+v", e, a)
		}
	}
}

func TestParseEventBridge(t *testing.T) {
	env := `{"id":"x","detail-type":"AWS API Call via CloudTrail","source":"aws.bedrock","account":"220171243705","region":"us-east-1","detail":` + converseRecord + `}`
	e, err := ParseEventBridge([]byte(env))
	if err != nil || e.EventID != "e-1" {
		t.Fatalf("%+v %v", e, err)
	}
	if _, err := ParseEventBridge([]byte(`{"detail-type":"EC2 Instance State-change Notification","detail":{}}`)); err == nil {
		t.Fatal("a non-CloudTrail event was accepted")
	}
	if _, err := ParseCloudTrailRecord([]byte(`{"eventName":"X"}`)); err == nil {
		t.Fatal("a record without eventID was accepted")
	}
}

// AS-412: a DynamoDB data event as EventBridge delivers it (template
// 2026-12-24 forwards them): parsed like an S3 GetObject data event, with
// its category, caller and table, and never the item's key or values.
const dynamoGetItemEvent = `{"version":"0","id":"d-1","detail-type":"AWS API Call via CloudTrail","source":"aws.dynamodb",
 "account":"220171243705","region":"us-east-1","detail":{
 "eventVersion":"1.09","eventID":"ddb-e-1","eventTime":"2026-12-24T09:30:00Z",
 "eventSource":"dynamodb.amazonaws.com","eventName":"GetItem","eventType":"AwsApiCall",
 "eventCategory":"Data","readOnly":true,"managementEvent":false,"recipientAccountId":"220171243705",
 "awsRegion":"us-east-1","sourceIPAddress":"10.0.1.5","userAgent":"Boto3/1.35",
 "userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::220171243705:assumed-role/order-agent/order-fn",
  "principalId":"AROAEXAMPLE:order-fn","accessKeyId":"ASIAEXAMPLE",
  "sessionContext":{"sessionIssuer":{"type":"Role","arn":"arn:aws:iam::220171243705:role/order-agent","principalId":"AROAEXAMPLE"}}},
 "errorCode":"AccessDeniedException",
 "requestParameters":{"tableName":"orders","key":{"customer_id":{"S":"cust-4242-secret"}},"consistentRead":false},
 "resources":[{"accountId":"220171243705","type":"AWS::DynamoDB::Table","ARN":"arn:aws:dynamodb:us-east-1:220171243705:table/orders"}]}}`

func TestParseDynamoDBDataEvent(t *testing.T) {
	e, err := ParseEventBridge([]byte(dynamoGetItemEvent))
	if err != nil {
		t.Fatal(err)
	}
	if e.EventID != "ddb-e-1" || e.EventSource != "dynamodb.amazonaws.com" || e.EventName != "GetItem" ||
		e.EventCategory != "Data" || e.AccountID != "220171243705" || e.Region != "us-east-1" {
		t.Errorf("event %+v", e)
	}
	if e.SessionIssuerARN != "arn:aws:iam::220171243705:role/order-agent" || e.AccessKeyID != "ASIAEXAMPLE" || e.SessionName != "order-fn" {
		t.Errorf("caller %+v", e)
	}
	if !e.AuthorizationDenied || e.ErrorCode != "AccessDeniedException" {
		t.Errorf("a refused data event must read as an authorization denial: %+v", e)
	}
	if len(e.Resources) != 1 || e.Resources[0] != "arn:aws:dynamodb:us-east-1:220171243705:table/orders" {
		t.Errorf("resources %v", e.Resources)
	}
	for k, v := range e.RequestFacts {
		if strings.Contains(v, "cust-4242") {
			t.Errorf("the item key reached request fact %s: %q", k, v)
		}
	}
	rec := NewEvidenceRecord(e, "stream", uuid.New(), time.Date(2026, 12, 24, 9, 31, 0, 0, time.UTC))
	if rec.EventCategory != "Data" {
		t.Errorf("the evidence record must keep the category: %+v", rec)
	}
	if b, _ := json.Marshal(rec); strings.Contains(string(b), "cust-4242") {
		t.Errorf("the item key reached the evidence record: %s", b)
	}
}

func TestTrailNameFactOnlyForCloudTrail(t *testing.T) {
	e, _ := ParseCloudTrailRecord([]byte(`{"eventID":"1","eventName":"StopLogging","eventSource":"cloudtrail.amazonaws.com","requestParameters":{"name":"main"}}`))
	if e.RequestFacts[FactTrailName] != "main" || e.RequestFacts[FactParameter] != "" {
		t.Fatalf("cloudtrail name: %v", e.RequestFacts)
	}
	e, _ = ParseCloudTrailRecord([]byte(`{"eventID":"2","eventName":"GetParameter","eventSource":"ssm.amazonaws.com","requestParameters":{"name":"/db/pass","withDecryption":true}}`))
	if e.RequestFacts[FactParameter] != "/db/pass" || e.RequestFacts[FactWithDecryption] != "true" {
		t.Fatalf("ssm name: %v", e.RequestFacts)
	}
}

// withDecryption is a JSON bool: kept as "true" / "false", absent when the
// record does not state it.
func TestParseWithDecryption(t *testing.T) {
	for _, c := range []struct{ param, want string }{
		{`,"withDecryption":true`, "true"},
		{`,"withDecryption":false`, "false"},
		{``, ""},
	} {
		raw := `{"eventID":"wd","eventName":"GetParameter","eventSource":"ssm.amazonaws.com","requestParameters":{"name":"/db/pass"` + c.param + `}}`
		e, err := ParseCloudTrailRecord([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		got, ok := e.RequestFacts[FactWithDecryption]
		if got != c.want || ok != (c.want != "") {
			t.Fatalf("%s: with_decryption=%q (present %v), want %q", c.param, got, ok, c.want)
		}
		if e.RequestFacts[FactParameter] != "/db/pass" {
			t.Fatalf("parameter fact: %v", e.RequestFacts)
		}
	}
}

type sinkFunc struct {
	name string
	fn   func([]Event) error
}

func (s sinkFunc) Name() string { return s.name }
func (s sinkFunc) Process(_ context.Context, _, _ uuid.UUID, ev []Event) error {
	return s.fn(ev)
}

func TestDispatchRunsEverySinkOnce(t *testing.T) {
	ResetSinks()
	defer ResetSinks()
	var a, b int
	RegisterSink(sinkFunc{"a", func(ev []Event) error { a += len(ev); return errors.New("a failed") }})
	RegisterSink(sinkFunc{"b", func(ev []Event) error { b += len(ev); return nil }})
	RegisterSink(sinkFunc{"a", func(ev []Event) error { a += 100; return nil }}) // same name: ignored
	err := Dispatch(context.Background(), uuid.New(), uuid.New(), []Event{{EventID: "1"}, {EventID: "2"}})
	if err == nil || a != 2 || b != 2 {
		t.Fatalf("a=%d b=%d err=%v", a, b, err)
	}
	if err := Dispatch(context.Background(), uuid.New(), uuid.New(), nil); err != nil {
		t.Fatal(err)
	}
}

// AS-482: a failed dispatch names what each sink left, once.
func TestDispatchNamesWhatWasLeft(t *testing.T) {
	ResetSinks()
	defer ResetSinks()
	events := []Event{{EventID: "1"}, {EventID: "2"}, {EventID: "3"}}
	down := errors.New("down")
	left := func(ids ...int) func([]Event) error {
		return func(ev []Event) error {
			var u UnfinishedError
			for _, i := range ids {
				u.Add(down, ev[i:i+1])
			}
			return u.OrNil()
		}
	}
	check := func(want string, msg string) {
		t.Helper()
		err := Dispatch(context.Background(), uuid.New(), uuid.New(), events)
		got := ""
		for _, e := range Unfinished(err, events) {
			got += e.EventID
		}
		if got != want || (msg == "") != (err == nil) || err != nil && (err.Error() != msg || !errors.Is(err, down)) {
			t.Errorf("left %q, %v; want %q, %q", got, err, want, msg)
		}
	}
	check("", "")
	RegisterSink(sinkFunc{"a", left()})
	check("", "")
	RegisterSink(sinkFunc{"b", left(2)})
	RegisterSink(sinkFunc{"c", left(0, 2)})
	check("13", "sink b: down")
	RegisterSink(sinkFunc{"d", func([]Event) error { return down }}) // names none: all of them
	check("123", "sink b: down")
}
