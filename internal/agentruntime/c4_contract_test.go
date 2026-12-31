package agentruntime

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// SecOps C4: the evidence contract (SPEC-authsec-iga-backend §5.1) -- typed
// facts, redaction before hashing, the allowlisted record -- and the
// GuardDuty parser.

// Sanitized test values only: the AWS documentation's example key pair and
// documentation addresses.
const (
	markerSecretKey = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	markerPassword  = "hunter2-c4-marker"
)

func ctRecord(t *testing.T, m map[string]any) []byte {
	t.Helper()
	base := map[string]any{"eventVersion": "1.09", "eventID": "ev-" + uuid.NewString(), "eventTime": "2026-11-26T10:00:00Z",
		"eventType": "AwsApiCall", "recipientAccountId": "111111111111", "awsRegion": "us-east-1",
		"sourceIPAddress": "198.51.100.7", "userAgent": "aws-cli/2.15.0",
		"userIdentity": map[string]any{"type": "IAMUser", "arn": "arn:aws:iam::111111111111:user/ci", "principalId": "AIDAEXAMPLE",
			"accountId": "111111111111", "accessKeyId": "AKIAIOSFODNN7EXAMPLE", "userName": "ci"}}
	for k, v := range m {
		base[k] = v
	}
	raw, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestC4LogSearchKeepsClassNeverPattern(t *testing.T) {
	cases := []struct {
		name, pattern, class string
	}{
		{"FilterLogEvents", `"AKIA" ` + markerSecretKey, QueryClassCredential},
		{"FilterLogEvents", `?password ?passwd`, QueryClassPassword},
		{"FilterLogEvents", `"credit card"`, QueryClassFinancial},
		{"FilterLogEvents", `ERROR timeout`, QueryClassOther},
		{"FilterLogEvents", ``, QueryClassOther},
	}
	for _, c := range cases {
		raw := ctRecord(t, map[string]any{"eventSource": "logs.amazonaws.com", "eventName": c.name,
			"requestParameters": map[string]any{"logGroupName": "/aws/lambda/app", "filterPattern": c.pattern, "limit": 1000}})
		e, err := ParseCloudTrailRecord(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := e.RequestFacts[FactQueryClass]; got != c.class {
			t.Errorf("pattern %q: class %q, want %q", c.pattern, got, c.class)
		}
		if e.RequestFacts[FactLimit] != "1000" || e.RequestFacts[FactLogGroup] != "/aws/lambda/app" {
			t.Errorf("facts %v", e.RequestFacts)
		}
		rec := NewEvidenceRecord(e, DeliveryAWSStream, uuid.Nil, time.Now())
		body := string(rec.Canonical())
		if c.pattern != "" && (strings.Contains(body, c.pattern) || strings.Contains(body, "AKIA\\\"") || strings.Contains(body, markerSecretKey)) {
			t.Errorf("record keeps the search pattern: %s", body)
		}
	}
	// StartQuery: the query string is classified the same way.
	raw := ctRecord(t, map[string]any{"eventSource": "logs.amazonaws.com", "eventName": "StartQuery",
		"requestParameters": map[string]any{"logGroupNames": []string{"a", "b"}, "queryString": "fields @message | filter @message like /secret_access_key/"}})
	e, _ := ParseCloudTrailRecord(raw)
	if e.RequestFacts[FactQueryClass] != QueryClassCredential || e.RequestFacts[FactLogGroup] != "a,b" {
		t.Errorf("StartQuery facts %v", e.RequestFacts)
	}
}

func TestC4TypedFactsPerService(t *testing.T) {
	parse := func(m map[string]any) Event {
		e, err := ParseCloudTrailRecord(ctRecord(t, m))
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	// STS: target account, session name, the issued key id; never the secret.
	e := parse(map[string]any{"eventSource": "sts.amazonaws.com", "eventName": "AssumeRole",
		"requestParameters": map[string]any{"roleArn": "arn:aws:iam::222222222222:role/deploy", "roleSessionName": "s1"},
		"responseElements": map[string]any{"credentials": map[string]any{"accessKeyId": "ASIAEXAMPLEISSUED1",
			"secretAccessKey": markerSecretKey, "sessionToken": "FwoGZXIvYXdzEXAMPLE"}}})
	if e.RequestFacts[FactTargetAccount] != "222222222222" || e.RequestFacts[FactIssuedKeyID] != "ASIAEXAMPLEISSUED1" ||
		e.RequestFacts[FactRoleSessionName] != "s1" {
		t.Errorf("sts facts %v", e.RequestFacts)
	}
	if b := string(NewEvidenceRecord(e, DeliveryAWSStream, uuid.Nil, time.Now()).Canonical()); strings.Contains(b, markerSecretKey) || strings.Contains(b, "FwoGZX") {
		t.Errorf("record keeps credentials: %s", b)
	}
	// Cognito identity: unauthenticated vs authenticated, the issued key.
	e = parse(map[string]any{"eventSource": "cognito-identity.amazonaws.com", "eventName": "GetCredentialsForIdentity",
		"userIdentity":      map[string]any{"type": "Unknown"},
		"requestParameters": map[string]any{"identityId": "us-east-1:0000-1111"},
		"responseElements":  map[string]any{"credentials": map[string]any{"accessKeyId": "ASIACOGNITOEXAMPLE", "secretKey": markerSecretKey}}})
	// L2: a record without logins states nothing (no fact): only an empty
	// logins map is "false" (positively unauthenticated).
	if _, ok := e.RequestFacts[FactCognitoLogins]; ok || e.RequestFacts[FactCognitoIdentityID] != "us-east-1:0000-1111" ||
		e.RequestFacts[FactIssuedKeyID] != "ASIACOGNITOEXAMPLE" {
		t.Errorf("cognito facts %v", e.RequestFacts)
	}
	e = parse(map[string]any{"eventSource": "cognito-identity.amazonaws.com", "eventName": "GetCredentialsForIdentity",
		"requestParameters": map[string]any{"identityId": "x", "logins": map[string]any{"cognito-idp": "HIDDEN_DUE_TO_SECURITY_REASONS"}}})
	if e.RequestFacts[FactCognitoLogins] != "true" {
		t.Errorf("authenticated identity: %v", e.RequestFacts)
	}
	e = parse(map[string]any{"eventSource": "cognito-identity.amazonaws.com", "eventName": "GetCredentialsForIdentity",
		"requestParameters": map[string]any{"identityId": "x", "logins": map[string]any{}}})
	if e.RequestFacts[FactCognitoLogins] != "false" {
		t.Errorf("an empty logins map is unauthenticated: %v", e.RequestFacts)
	}
	// The user pools the logins name (keys only).
	e = parse(map[string]any{"eventSource": "cognito-identity.amazonaws.com", "eventName": "GetId",
		"requestParameters": map[string]any{"identityPoolId": "us-east-1:pool", "logins": map[string]any{
			"cognito-idp.us-east-1.amazonaws.com/us-east-1_open": "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJlc2ln"}},
		"responseElements": map[string]any{"identityId": "us-east-1:new"}})
	if e.RequestFacts[FactCognitoLoginPools] != "us-east-1_open" || e.RequestFacts[FactCognitoIdentityID] != "us-east-1:new" ||
		strings.Contains(fmt.Sprint(e.RequestFacts), "eyJ") {
		t.Errorf("login pools %v", e.RequestFacts)
	}
	// SignUp names the client; the pool comes from the record's resource.
	e = parse(map[string]any{"eventSource": "cognito-idp.amazonaws.com", "eventName": "SignUp",
		"requestParameters": map[string]any{"clientId": "abc"},
		"resources":         []any{map[string]any{"ARN": "arn:aws:cognito-idp:us-east-1:111111111111:userpool/us-east-1_open"}}})
	if e.RequestFacts[FactUserPoolID] != "us-east-1_open" || e.RequestFacts[FactClientID] != "abc" {
		t.Errorf("sign-up pool %v", e.RequestFacts)
	}
	e = parse(map[string]any{"eventSource": "cognito-idp.amazonaws.com", "eventName": "SignUp",
		"requestParameters": map[string]any{"clientId": "abc"}, "additionalEventData": map[string]any{"userPoolId": "us-east-1_ad"}})
	if e.RequestFacts[FactUserPoolID] != "us-east-1_ad" {
		t.Errorf("sign-up pool from additionalEventData %v", e.RequestFacts)
	}
	// Lambda: what changed, by field name; the role passed; never env values.
	e = parse(map[string]any{"eventSource": "lambda.amazonaws.com", "eventName": "UpdateFunctionConfiguration20150331v2",
		"requestParameters": map[string]any{"functionName": "fn", "role": "arn:aws:iam::111111111111:role/x",
			"environment": map[string]any{"variables": map[string]any{"DB_PASSWORD": markerPassword}}}})
	if e.RequestFacts[FactLambdaChange] != "role,environment" || e.RequestFacts[FactPassedRole] != "arn:aws:iam::111111111111:role/x" {
		t.Errorf("lambda facts %v", e.RequestFacts)
	}
	if b := string(NewEvidenceRecord(e, DeliveryAWSStream, uuid.Nil, time.Now()).Canonical()); strings.Contains(b, markerPassword) {
		t.Errorf("record keeps an environment value: %s", b)
	}
	// EC2: the instance profile passed.
	e = parse(map[string]any{"eventSource": "ec2.amazonaws.com", "eventName": "RunInstances",
		"requestParameters": map[string]any{"iamInstanceProfile": map[string]any{"arn": "arn:aws:iam::111111111111:instance-profile/p"}}})
	if e.RequestFacts[FactInstanceProfile] != "arn:aws:iam::111111111111:instance-profile/p" {
		t.Errorf("ec2 facts %v", e.RequestFacts)
	}
	// Sharing: the accounts named.
	e = parse(map[string]any{"eventSource": "ec2.amazonaws.com", "eventName": "ModifySnapshotAttribute",
		"requestParameters": map[string]any{"createVolumePermission": map[string]any{"add": map[string]any{"items": []any{map[string]any{"userId": "333333333333"}}}}}})
	if e.RequestFacts[FactSharedAccounts] != "333333333333" {
		t.Errorf("sharing facts %v", e.RequestFacts)
	}
	// L2: only account fields count. A CreateRole whose trust policy names
	// a 12-digit ExternalId and a service principal shares with no one; a
	// principal of another account is a share.
	trust := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},` +
		`"Action":"sts:AssumeRole","Condition":{"StringEquals":{"sts:ExternalId":"123456789012"}}}]}`
	e = parse(map[string]any{"eventSource": "iam.amazonaws.com", "eventName": "CreateRole",
		"requestParameters": map[string]any{"roleName": "fn-exec", "description": "build 444444444444", "assumeRolePolicyDocument": trust}})
	if v, ok := e.RequestFacts[FactSharedAccounts]; ok && v != "" {
		t.Errorf("a 12-digit number in a policy taken for an account: %q", v)
	}
	trust = `{"Statement":[{"Effect":"Allow","Principal":{"AWS":["arn:aws:iam::555555555555:root","666666666666"]},"Action":"sts:AssumeRole"},` +
		`{"Effect":"Deny","Principal":{"AWS":"777777777777"},"Action":"*"}]}`
	e = parse(map[string]any{"eventSource": "iam.amazonaws.com", "eventName": "UpdateAssumeRolePolicy",
		"requestParameters": map[string]any{"roleName": "x", "policyDocument": url.QueryEscape(trust)}})
	if e.RequestFacts[FactSharedAccounts] != "555555555555,666666666666" {
		t.Errorf("trust principals %v", e.RequestFacts)
	}
	e = parse(map[string]any{"eventSource": "lambda.amazonaws.com", "eventName": "AddPermission20150331v2",
		"requestParameters": map[string]any{"functionName": "f", "principal": "s3.amazonaws.com", "sourceAccount": "888888888888"}})
	if v := e.RequestFacts[FactSharedAccounts]; v != "" {
		t.Errorf("a service principal with a source account: %q", v)
	}
	// S3: the object key, redacted.
	e = parse(map[string]any{"eventSource": "s3.amazonaws.com", "eventName": "PutObject",
		"requestParameters": map[string]any{"bucketName": "b", "key": "drop/" + markerSecretKey + ".txt"}})
	if e.RequestFacts[FactBucket] != "b" || strings.Contains(e.RequestFacts[FactObjectKey], markerSecretKey) ||
		!strings.Contains(e.RequestFacts[FactObjectKey], Redacted) {
		t.Errorf("s3 facts %v", e.RequestFacts)
	}
	// "name" is ssm's only: a lambda alias name is not a parameter.
	e = parse(map[string]any{"eventSource": "lambda.amazonaws.com", "eventName": "CreateAlias20150331",
		"requestParameters": map[string]any{"name": "live"}})
	if _, ok := e.RequestFacts[FactParameter]; ok {
		t.Errorf("a lambda name read as an ssm parameter: %v", e.RequestFacts)
	}
	// How an s3 object call was signed.
	e = parse(map[string]any{"eventSource": "s3.amazonaws.com", "eventName": "GetObject", "eventCategory": "Data",
		"additionalEventData": map[string]any{"AuthenticationMethod": "QueryString", "bytesTransferredOut": 12}})
	if e.RequestFacts[FactAuthMethod] != "QueryString" {
		t.Errorf("s3 signing: %v", e.RequestFacts)
	}
	// Anonymous S3 caller.
	e = parse(map[string]any{"eventSource": "s3.amazonaws.com", "eventName": "GetObject",
		"userIdentity": map[string]any{"type": "AWSAccount", "principalId": "", "accountId": "anonymous"}})
	if e.PrincipalAccountID != "anonymous" {
		t.Errorf("anonymous caller account %q", e.PrincipalAccountID)
	}
}

func TestC4RecordRedactsThenHashes(t *testing.T) {
	raw := ctRecord(t, map[string]any{"eventSource": "s3.amazonaws.com", "eventName": "GetObject",
		"userAgent":    "python-requests/2.31 token=" + markerPassword + " " + markerSecretKey,
		"errorCode":    "AccessDenied",
		"errorMessage": "denied reading " + markerPassword,
		"userIdentity": map[string]any{"type": "AssumedRole", "arn": "arn:aws:sts::111111111111:assumed-role/app/password=" + markerPassword,
			"accessKeyId": "ASIAEXAMPLESESSION", "accountId": "111111111111",
			"sessionContext": map[string]any{"sessionIssuer": map[string]any{"type": "Role", "arn": "arn:aws:iam::111111111111:role/app", "principalId": "AROAEXAMPLE"},
				"attributes": map[string]any{"creationDate": "2026-11-26T09:59:00Z"}}},
		"requestParameters": map[string]any{"bucketName": "b", "key": "k/password=" + markerPassword},
	})
	e, err := ParseCloudTrailRecord(raw)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 26, 10, 0, 5, 0, time.UTC)
	rec := NewEvidenceRecord(e, DeliveryAWSStream, uuid.MustParse("11111111-1111-1111-1111-111111111111"), now)
	body := rec.Canonical()
	for _, m := range []string{markerSecretKey, markerPassword, "denied reading"} {
		if strings.Contains(string(body), m) {
			t.Errorf("record keeps %q: %s", m, body)
		}
	}
	if rec.Outcome != "denied" || rec.AccessKeyID != "ASIAEXAMPLESESSION" || rec.SessionIssuer != "arn:aws:iam::111111111111:role/app" ||
		rec.Provenance.Producer != DeliveryAWSStream || rec.Provenance.SkewMS != 5000 || rec.V != EvidenceRecordVersion {
		t.Errorf("record %+v", rec)
	}
	// The hash is over the redacted record, and survives a jsonb round trip
	// (keys reordered).
	if rec.Hash() != RawHash(body) || rec.Hash() == e.RawHash {
		t.Errorf("hash %s raw %s", rec.Hash(), e.RawHash)
	}
	var m map[string]any
	_ = json.Unmarshal(body, &m)
	reordered, _ := json.Marshal(m)
	if !VerifyRecordHash(reordered, rec.Hash()) || VerifyRecordHash(reordered, RawHash([]byte("x"))) {
		t.Error("VerifyRecordHash")
	}
}

func TestC4RedactKeepsARNs(t *testing.T) {
	keep := []string{"arn:aws:secretsmanager:us-east-1:111111111111:secret:prod/db-AbCdEf",
		"arn:aws:iam::111111111111:role/MyVeryLongRoleNameWithoutDashes1234567X", "AKIAIOSFODNN7EXAMPLE"}
	for _, s := range keep {
		if got := RedactMarkers(s); got != s {
			t.Errorf("RedactMarkers(%q) = %q", s, got)
		}
	}
	for _, s := range []string{"password=" + markerPassword, `"token": "abc` + markerPassword + `"`,
		"-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----", "eyJhbGciOiJIUzI1.eyJzdWIiOiIxMjM0.SflKxwRJSMeKKF2QT4",
		"sk-ant-api03-abcdefghijklmnopqrst"} {
		if got := RedactMarkers(s); !strings.Contains(got, Redacted) {
			t.Errorf("RedactMarkers(%q) = %q", s, got)
		}
	}
	if got := RedactFree("ua " + markerSecretKey); strings.Contains(got, markerSecretKey) {
		t.Errorf("RedactFree kept the secret key: %q", got)
	}
}

func TestC4GuardDutyFinding(t *testing.T) {
	raw := []byte(`{"version":"0","id":"e1","detail-type":"GuardDuty Finding","source":"aws.guardduty","account":"111111111111",
	  "region":"us-east-1","detail":{"schemaVersion":"2.0","accountId":"111111111111","region":"us-east-1","id":"f-1",
	  "arn":"arn:aws:guardduty:us-east-1:111111111111:detector/d/finding/f-1",
	  "type":"UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS","severity":8,
	  "title":"Credentials for instance role used from an external IP","description":"long text ` + markerPassword + `",
	  "createdAt":"2026-11-26T10:00:00.000Z","updatedAt":"2026-11-26T10:05:00.000Z",
	  "resource":{"resourceType":"AccessKey","accessKeyDetails":{"accessKeyId":"ASIAGDEXAMPLE","principalId":"AROAEXAMPLE:i-0abc",
	    "userName":"app","userType":"AssumedRole"}},
	  "service":{"archived":false,"count":3,"action":{"actionType":"AWS_API_CALL","awsApiCallAction":{"api":"ListBuckets",
	    "serviceName":"s3.amazonaws.com","remoteIpDetails":{"ipAddressV4":"198.51.100.9","organization":{"asn":"64500","asnOrg":"Example"}}}}}}}`)
	f, err := ParseGuardDutyFinding(raw)
	if err != nil {
		t.Fatal(err)
	}
	if f.ID != "f-1" || f.AccessKeyID != "ASIAGDEXAMPLE" || f.PrincipalID != "AROAEXAMPLE:i-0abc" || f.API != "ListBuckets" ||
		f.RemoteIP != "198.51.100.9" || f.Count != 3 || f.SeverityLabel() != "high" ||
		f.SeenID() != "guardduty:f-1:2026-11-26T10:05:00Z" {
		t.Errorf("finding %+v seen %s", f, f.SeenID())
	}
	if _, err := ParseGuardDutyFinding([]byte(`{"detail-type":"AWS API Call via CloudTrail","source":"aws.s3","detail":{}}`)); err == nil {
		t.Error("a CloudTrail event parsed as a finding")
	}
	for sev, want := range map[float64]string{9: "high", 7: "high", 5.5: "medium", 2: "low"} {
		if got := (GuardDutyFinding{Severity: sev}).SeverityLabel(); got != want {
			t.Errorf("severity %v: %s", sev, got)
		}
	}
}
