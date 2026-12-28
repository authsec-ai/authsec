package services

import (
	"fmt"
	"testing"
	"time"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
)

// B3 (docs/b3-reconciliation.md): how a day's model "errors" relate to its
// "throttled". Throttled is a subset of errors, by construction: an error is
// any failed model call whose code is not an authorization refusal, and
// throttled counts those whose code is a throttle code. Every other Bedrock
// runtime code is an "other" error; refusals are counted apart. So errors
// minus throttled is exactly the other codes plus the errors stored before
// the split was kept (errors_unsplit) -- never a lost or a double count.
func TestB3DayErrorsAreThrottlesPlusOtherCodesPlusUnsplit(t *testing.T) {
	now := time.Now().UTC()
	at := now.AddDate(0, 0, -1)
	codes := map[string]string{
		"ThrottlingException":           "throttled",
		"ServiceQuotaExceededException": "other", // a quota's answer, but not a throttle code (see the doc)
		"ModelNotReadyException":        "other",
		"ServiceUnavailableException":   "other",
		"ModelTimeoutException":         "other",
		"ModelErrorException":           "other",
		"InternalServerException":       "other",
		"ValidationException":           "other",
		"ResourceNotFoundException":     "other",
		"AccessDeniedException":         "denied",
	}
	seen := map[string]bool{}
	want := map[string]int{}
	var batch []string
	for code, class := range codes {
		batch = append(batch, code)
		want[class]++
	}
	var recs []awsdiscovery.TrailRecord
	for i, code := range batch {
		recs = append(recs, bedrockCall(fmt.Sprintf("e%d", i), at, code))
	}
	d := usageBatch(t, now, seen, recs...)
	// An older day stored before the split: 4 errors nobody can divide.
	old := now.AddDate(0, 0, -3)
	prev := modelCallDoc{IdentityUniqueID: mcRoleID, Days: map[string]*modelCallDayBucket{modelCallDayKey(old): {Errors: 4}}}
	prev.Errors, prev.FirstCallAt, prev.LastCallAt = 4, &old, &old
	doc := mergeModelCallDoc(prev, d, "us-east-1", nil)

	var errs, throttled, unsplit, denied int
	for _, b := range doc.Days {
		th, un := b.errorSplit.of(b.Errors)
		errs, throttled, unsplit, denied = errs+b.Errors, throttled+th, unsplit+un, denied+b.Denied
	}
	other := errs - throttled - unsplit
	if throttled != want["throttled"] || other != want["other"] || unsplit != 4 || denied != want["denied"] {
		t.Fatalf("days: errors %d = throttled %d + other %d + unsplit %d; denied %d; want throttled %d, other %d, unsplit 4, denied %d",
			errs, throttled, other, unsplit, denied, want["throttled"], want["other"], want["denied"])
	}
	if errs != doc.Errors {
		t.Fatalf("the days hold %d errors, the total %d", errs, doc.Errors)
	}
}
