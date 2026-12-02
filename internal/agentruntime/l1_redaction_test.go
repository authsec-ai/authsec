package agentruntime

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// SecOps L1 (PR #114 review item 4; DECISION L1-3): the parser redacts SSM
// parameter names, Secrets Manager secret ids, every other request fact and
// every resource ARN by the evidence record's rules, so no sink sees a
// planted credential; ordinary names and ARNs are unchanged.

const (
	l1GHToken   = "ghp_L1plantedMarker0123456789abcdefABCDEF"
	l1SecretKey = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
)

func l1Markers() []string { return []string{l1GHToken, l1SecretKey, "L1plantedMarker", "bPxRfiCY"} }

func l1Record(t *testing.T, source, name string, req map[string]any, resources ...string) Event {
	t.Helper()
	rec := map[string]any{"eventVersion": "1.09", "eventID": uuid.NewString(), "eventTime": time.Now().UTC().Format(time.RFC3339),
		"eventSource": source, "eventName": name, "eventType": "AwsApiCall", "recipientAccountId": "111111111111", "awsRegion": "us-east-1",
		"userIdentity":      map[string]any{"type": "AssumedRole", "arn": "arn:aws:sts::111111111111:assumed-role/agent/s1"},
		"requestParameters": req}
	var res []map[string]any
	for _, r := range resources {
		res = append(res, map[string]any{"ARN": r})
	}
	if len(res) > 0 {
		rec["resources"] = res
	}
	raw, _ := json.Marshal(rec)
	e, err := ParseCloudTrailRecord(raw)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func l1Clean(t *testing.T, what string, v any) {
	t.Helper()
	raw, _ := json.Marshal(v)
	for _, m := range l1Markers() {
		if strings.Contains(string(raw), m) {
			t.Errorf("%s keeps %q: %s", what, m, raw)
		}
	}
}

func TestL1ParserRedactsParameterAndSecretNames(t *testing.T) {
	secretARN := "arn:aws:secretsmanager:us-east-1:111111111111:secret:prod/" + l1SecretKey + "-AbCdEf"
	paramARN := "arn:aws:ssm:us-east-1:111111111111:parameter/app/token=" + l1GHToken
	cases := []Event{
		l1Record(t, "ssm.amazonaws.com", "GetParameter", map[string]any{"name": "/app/token=" + l1GHToken, "withDecryption": true}, paramARN),
		l1Record(t, "ssm.amazonaws.com", "GetParameters", map[string]any{"names": []string{"/ok/name", "/app/" + l1SecretKey}}),
		l1Record(t, "ssm.amazonaws.com", "GetParametersByPath", map[string]any{"path": "/app/api_key=" + l1GHToken}),
		l1Record(t, "secretsmanager.amazonaws.com", "GetSecretValue", map[string]any{"secretId": secretARN}, secretARN),
		l1Record(t, "secretsmanager.amazonaws.com", "GetSecretValue", map[string]any{"secretId": "prod/" + l1GHToken}),
		l1Record(t, "secretsmanager.amazonaws.com", "BatchGetSecretValue", map[string]any{"secretIdList": []string{"prod/db", "x/" + l1SecretKey}}),
		l1Record(t, "iam.amazonaws.com", "GetRole", map[string]any{"roleName": "password=" + l1GHToken}),
	}
	for i, e := range cases {
		l1Clean(t, e.EventName, e.RequestFacts)
		l1Clean(t, e.EventName, e.Resources)
		rec := NewEvidenceRecord(e, "test", uuid.Nil, time.Now())
		l1Clean(t, "record", rec)
		// The record and the parser agree: the record's redaction of an
		// already-redacted value changes nothing.
		for k, v := range e.RequestFacts {
			if recordFacts[k] && rec.Facts[k] != clipRecord(v) {
				t.Errorf("case %d fact %s: parser %q, record %q", i, k, v, rec.Facts[k])
			}
		}
		for j, r := range e.Resources {
			if rec.Resources[j] != r {
				t.Errorf("case %d resource: parser %q, record %q", i, r, rec.Resources[j])
			}
		}
	}
	// The kept form: the path and prefix stay, the credential is [redacted].
	if got := cases[0].RequestFacts[FactParameter]; got != "/app/token=[redacted]" {
		t.Errorf("parameter name: %q", got)
	}
	if got := cases[0].Resources[0]; got != "arn:aws:ssm:us-east-1:111111111111:parameter/app/token=[redacted]" {
		t.Errorf("parameter ARN: %q", got)
	}
	if got := cases[1].RequestFacts[FactParameter]; got != "/ok/name,/app/[redacted]" {
		t.Errorf("parameter names: %q", got)
	}
	if got := cases[3].Resources[0]; got != "arn:aws:secretsmanager:us-east-1:111111111111:secret:prod/[redacted]-AbCdEf" {
		t.Errorf("secret ARN: %q", got)
	}
	if got := cases[5].RequestFacts[FactSecretID]; got != "prod/db,x/[redacted]" {
		t.Errorf("secret id list: %q", got)
	}
}

func TestL1OrdinaryNamesAndARNsUnchanged(t *testing.T) {
	for _, arn := range []string{
		"arn:aws:secretsmanager:us-east-1:111111111111:secret:prod/stripe-AbCdEf",
		"arn:aws:ssm:us-east-1:111111111111:parameter/app/db/host",
		"arn:aws:iam::111111111111:role/service-role/AmazonBedrockExecutionRoleForAgents_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789ab",
		"arn:aws:s3:::acme-backups/probe/report.txt",
		"arn:aws:lambda:us-east-1:111111111111:function:book-flight",
	} {
		if got := RedactResource(arn); got != arn {
			t.Errorf("RedactResource(%q) = %q", arn, got)
		}
	}
	for k, v := range map[string]string{FactParameter: "/app/db/host", FactSecretID: "prod/stripe", FactRoleARN: "arn:aws:iam::111111111111:role/x",
		FactModelID: "anthropic.claude-3-haiku-20240307-v1:0", FactTargetAccount: "222222222222"} {
		if got := RedactFact(k, v); got != v {
			t.Errorf("RedactFact(%s, %q) = %q", k, v, got)
		}
	}
}

// RedactEvent copies: the caller's facts and resources are not changed.
func TestL1RedactEventCopies(t *testing.T) {
	e := Event{EventID: "x", RequestFacts: map[string]string{FactParameter: "/a/" + l1SecretKey},
		Resources: []string{"arn:aws:ssm:us-east-1:111111111111:parameter/a/" + l1SecretKey}, UserAgent: "ua " + l1GHToken}
	r := RedactEvent(e)
	l1Clean(t, "RedactEvent", r)
	if e.RequestFacts[FactParameter] != "/a/"+l1SecretKey || !strings.HasSuffix(e.Resources[0], l1SecretKey) {
		t.Errorf("the caller's event was changed in place: %+v", e)
	}
}
