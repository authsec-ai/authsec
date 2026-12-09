package agentruntime

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// F2 (review of PR #114, §2 Detection): the log-search classifier matches
// whole tokens, not substrings (DECISION F2-6).
func TestF2ClassifyLogQueryTokensNotSubstrings(t *testing.T) {
	cases := []struct {
		q, want string
	}{
		// True positives: credential_like.
		{`"AKIA"`, QueryClassCredential},
		{`AKIA*`, QueryClassCredential},
		{`%AKIA[A-Z0-9]{16}%`, QueryClassCredential},
		{`AKIAIOSFODNN7EXAMPLE`, QueryClassCredential},
		{`"ASIA"`, QueryClassCredential},
		{`akia`, QueryClassCredential},
		{`secret_key`, QueryClassCredential},
		{`aws_secret_access_key`, QueryClassCredential},
		{`{ $.secretAccessKey = * }`, QueryClassCredential},
		{`"BEGIN PRIVATE KEY"`, QueryClassCredential},
		{`-----BEGIN RSA PRIVATE KEY-----`, QueryClassCredential},
		{`?"api_key" ?"apikey"`, QueryClassCredential},
		{`x-api-key`, QueryClassCredential},
		{`client_secret`, QueryClassCredential},
		{`clientSecret`, QueryClassCredential},
		{`"secret"`, QueryClassCredential},
		{`credentials`, QueryClassCredential},
		{`access_token`, QueryClassCredential},
		{`Authorization: Bearer`, QueryClassCredential},
		{`"sk-proj"`, QueryClassCredential},
		{`sk_live_`, QueryClassCredential},
		{`ghp_`, QueryClassCredential},
		{`xoxb-`, QueryClassCredential},
		{`ssh-rsa`, QueryClassCredential},
		{`fields @message | filter @message like /secret_access_key/`, QueryClassCredential},
		// password_like.
		{`password`, QueryClassPassword},
		{`?password ?passwd`, QueryClassPassword},
		{`"PASSWORD"`, QueryClassPassword},
		{`db_password`, QueryClassPassword},
		{`dbPassword`, QueryClassPassword},
		{`pass=`, QueryClassPassword},
		{`passphrase`, QueryClassPassword},
		// financial_like.
		{`"credit card"`, QueryClassFinancial},
		{`card_number`, QueryClassFinancial},
		{`cardNumber`, QueryClassFinancial},
		{`iban`, QueryClassFinancial},
		{`"IBAN"`, QueryClassFinancial},
		{`ssn`, QueryClassFinancial},
		{`social security`, QueryClassFinancial},
		{`cvv`, QueryClassFinancial},
		{`account_number`, QueryClassFinancial},
		{`4111 1111 1111 1111`, QueryClassFinancial},
		{`4111-1111-1111-1111`, QueryClassFinancial},
		{`4111111111111111`, QueryClassFinancial},
		{`/\d{16}/`, QueryClassFinancial},
		{`[0-9]{16}`, QueryClassFinancial},
		{`123-45-6789`, QueryClassFinancial},
		// False positives: ordinary words that only CONTAIN a term.
		{`task-1`, QueryClassOther},
		{`"task-runner" ERROR`, QueryClassOther},
		{`discard`, QueryClassOther},
		{`discarded frames`, QueryClassOther},
		{`tokenizer`, QueryClassOther},
		{`token expired`, QueryClassOther},
		{`payment succeeded`, QueryClassOther},
		{`card`, QueryClassOther},
		{`bank holiday`, QueryClassOther},
		{`authorization failed`, QueryClassOther},
		{`passwordless`, QueryClassOther},
		{`password-less login`, QueryClassOther},
		{`credentials-free`, QueryClassOther},
		{`secretary`, QueryClassOther},
		{`compass`, QueryClassOther},
		{`bypass`, QueryClassOther},
		{`asian`, QueryClassOther},
		{`asia-east1`, QueryClassOther},
		{`akiak`, QueryClassOther},
		{`{ $.eventName = "GetSecretValue" }`, QueryClassOther},
		{`desk-3`, QueryClassOther},
		{`risk-score`, QueryClassOther},
		{`2026-12-01T10:00:00Z`, QueryClassOther},
		{`request 1234567890123456`, QueryClassOther}, // not Luhn-valid
		{`ERROR timeout`, QueryClassOther},
		{``, QueryClassOther},
		{`   `, QueryClassOther},
	}
	for _, c := range cases {
		if got := ClassifyLogQuery(c.q); got != c.want {
			t.Errorf("ClassifyLogQuery(%q) = %q, want %q", c.q, got, c.want)
		}
	}
}

// The class is kept, the pattern never (§5.1): through the parser and the
// evidence record, for a true positive and a false positive alike.
func TestF2LogSearchRecordKeepsClassNeverPattern(t *testing.T) {
	for _, c := range []struct{ pattern, class string }{
		{`"task-runner" discard`, QueryClassOther},
		{`?"sk-live-f2marker" ?"secret_key"`, QueryClassCredential},
	} {
		raw := ctRecord(t, map[string]any{"eventSource": "logs.amazonaws.com", "eventName": "FilterLogEvents",
			"requestParameters": map[string]any{"logGroupName": "/aws/lambda/app", "filterPattern": c.pattern, "limit": 1000}})
		e, err := ParseCloudTrailRecord(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := e.RequestFacts[FactQueryClass]; got != c.class {
			t.Errorf("%q: class %q, want %q", c.pattern, got, c.class)
		}
		body := string(NewEvidenceRecord(e, DeliveryAWSStream, uuid.Nil, time.Now()).Canonical())
		for _, frag := range []string{"task-runner", "f2marker", "secret_key"} {
			if strings.Contains(body, frag) {
				t.Errorf("the record keeps the pattern text %q: %s", frag, body)
			}
		}
	}
}
