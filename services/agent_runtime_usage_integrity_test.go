package services

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/models"
)

// The per-day counts of an identity's model calls must add up to its totals:
// every record is counted once, on the UTC day it happened.

// daySums adds up a stored document's day buckets.
func daySums(d modelCallDoc) (out modelCallDayBucket) {
	for _, b := range d.Days {
		out.Calls += b.Calls
		out.Errors += b.Errors
		out.Denied += b.Denied
		out.Interactive += b.Interactive
		out.OffAWS += b.OffAWS
		out.Models = mergeModelCallCounts(out.Models, b.Models)
		out.OtherServices = mergeModelCallCounts(out.OtherServices, b.OtherServices)
	}
	return out
}

func wantDaysEqualTotals(t *testing.T, d modelCallDoc) {
	t.Helper()
	s := daySums(d)
	if s.Calls != d.Calls || s.Errors != d.Errors || s.Denied != d.Denied || s.Interactive != d.Interactive || s.OffAWS != d.OffAWS {
		t.Fatalf("days hold calls=%d errors=%d denied=%d interactive=%d; the totals are calls=%d errors=%d denied=%d interactive=%d",
			s.Calls, s.Errors, s.Denied, s.Interactive, d.Calls, d.Errors, d.Denied, d.Interactive)
	}
	for k, n := range d.Models {
		if s.Models[k] != n {
			t.Fatalf("days hold %d calls of model %s, the total is %d", s.Models[k], k, n)
		}
	}
	for k, n := range d.OtherServices {
		if s.OtherServices[k] != n {
			t.Fatalf("days hold %d calls of %s, the total is %d", s.OtherServices[k], k, n)
		}
	}
}

// usageBatch reads records as one scan does and returns the role's evidence.
func usageBatch(t *testing.T, now time.Time, seen map[string]bool, records ...awsdiscovery.TrailRecord) *modelCallDelta {
	t.Helper()
	identity := mcIdentity(t, mcRoleID)
	general := settled(awsdiscovery.TrailStreamGeneral, now.AddDate(0, 0, -89), now)
	bedrock := settled(awsdiscovery.TrailStreamBedrock, now.AddDate(0, 0, -89), now)
	fresh := unseenRecords(records, seen)
	d := aggregateModelCalls(general, bedrock, fresh, mcResolver(t, identity, records))[identity.ID]
	for _, r := range fresh {
		seen[r.Event.EventID] = true
	}
	return d
}

func bedrockCall(id string, at time.Time, errorCode string) awsdiscovery.TrailRecord {
	extra := map[string]any{"requestParameters": map[string]any{"modelId": "example.model"}}
	if errorCode != "" {
		extra["errorCode"] = errorCode
	}
	return mcRecord(id, agentruntime.SourceBedrock, "Converse", "AwsApiCall", at, mcRoleID, extra)
}

// The first records an identity ever produces are counted once in the days.
func TestFirstUsageBatchIsCountedOnceInTheDays(t *testing.T) {
	now := time.Now().UTC()
	seen := map[string]bool{}
	d := usageBatch(t, now, seen,
		bedrockCall("a", now.AddDate(0, 0, -3), ""),
		bedrockCall("b", now.AddDate(0, 0, -3), "ThrottlingException"),
		bedrockCall("c", now.AddDate(0, 0, -2), "AccessDeniedException"),
		mcRecord("s3", "s3.amazonaws.com", "GetObject", "AwsApiCall", now.AddDate(0, 0, -2), mcRoleID, nil))
	doc := mergeModelCallDoc(modelCallDoc{}, d, "us-east-1", nil)
	if doc.Calls != 1 || doc.Errors != 1 || doc.Denied != 1 {
		t.Fatalf("totals %+v", doc.ModelCallUsage)
	}
	wantDaysEqualTotals(t, doc)

	// The second batch adds to it, once.
	doc = mergeModelCallDoc(doc, usageBatch(t, now, seen, bedrockCall("d", now.AddDate(0, 0, -1), "")), "us-east-1", nil)
	if doc.Calls != 2 {
		t.Fatalf("totals %+v", doc.ModelCallUsage)
	}
	wantDaysEqualTotals(t, doc)
}

// A role recreated under the same name starts its days afresh too.
func TestRecreatedIdentityCountsItsFirstBatchOnce(t *testing.T) {
	now := time.Now().UTC()
	at := now.AddDate(0, 0, -1)
	old := modelCallDoc{IdentityUniqueID: "AROAPREVIOUS", ModelCallUsage: agentruntime.ModelCallUsage{Calls: 40, FirstCallAt: &at, LastCallAt: &at},
		Days: map[string]*modelCallDayBucket{modelCallDayKey(at): {Calls: 40}}}
	doc := mergeModelCallDoc(old, usageBatch(t, now, map[string]bool{}, bedrockCall("a", at, "")), "us-east-1", nil)
	if doc.Calls != 1 || doc.IdentityUniqueID != mcRoleID {
		t.Fatalf("the previous role's calls were kept: %+v", doc)
	}
	wantDaysEqualTotals(t, doc)
}

// A document from before the days existed is converted from what it held
// BEFORE the new records, not after they were added.
func TestLegacyUsageIsConvertedBeforeNewRecordsAreAdded(t *testing.T) {
	now := time.Now().UTC()
	first, last := now.AddDate(0, 0, -10), now.AddDate(0, 0, -5)
	legacy := modelCallDoc{IdentityUniqueID: mcRoleID, ModelCallUsage: agentruntime.ModelCallUsage{Calls: 5, Errors: 2, Denied: 1,
		Interactive: 3, OffAWS: 1, Models: map[string]int{"example.model": 5},
		OtherServices: map[string]int{"s3.amazonaws.com": 4}, FirstCallAt: &first, LastCallAt: &last}}
	doc := mergeModelCallDoc(legacy, usageBatch(t, now, map[string]bool{}, bedrockCall("a", now.AddDate(0, 0, -1), "")), "us-east-1", nil)
	if doc.Calls != 6 {
		t.Fatalf("totals %+v", doc.ModelCallUsage)
	}
	wantDaysEqualTotals(t, doc)

	// First call before the window: only "one call by the last day" is known
	// of the old counts, and the new record is added to it once.
	old := now.AddDate(0, 0, -60)
	legacy.FirstCallAt = &old
	doc = mergeModelCallDoc(legacy, usageBatch(t, now, map[string]bool{}, bedrockCall("a", now.AddDate(0, 0, -1), "")), "us-east-1", nil)
	if s := daySums(doc); s.Calls != 2 || s.Errors != 0 || s.Denied != 0 || doc.Days[modelCallDayKey(last)].Calls != 1 {
		t.Fatalf("days %+v; want the one call known of the old counts and the new one", s)
	}
}

// The same page read twice, an overlapping read and a retry after a failed
// write each count a record once.
func TestRepeatedReadsCountEachRecordOnce(t *testing.T) {
	now := time.Now().UTC()
	seen := map[string]bool{}
	page := []awsdiscovery.TrailRecord{bedrockCall("a", now.Add(-50*time.Hour), ""), bedrockCall("b", now.Add(-49*time.Hour), "ThrottlingException")}
	doc := mergeModelCallDoc(modelCallDoc{}, usageBatch(t, now, seen, page...), "us-east-1", nil)
	if d := usageBatch(t, now, seen, page...); d != nil {
		t.Fatalf("the same page gave new evidence: %+v", d.Usage)
	}
	// An overlapping read: one record already counted, one new.
	doc = mergeModelCallDoc(doc, usageBatch(t, now, seen, page[1], bedrockCall("c", now.Add(-26*time.Hour), "")), "us-east-1", nil)
	if doc.Calls != 2 || doc.Errors != 1 {
		t.Fatalf("totals %+v", doc.ModelCallUsage)
	}
	wantDaysEqualTotals(t, doc)
	// A retry reads from the document as stored: the attempt that was never
	// stored must not have changed it.
	retry := func() modelCallDoc {
		return mergeModelCallDoc(doc, usageBatch(t, now, map[string]bool{}, bedrockCall("d", now.Add(-2*time.Hour), "")), "us-east-1", nil)
	}
	_ = retry()
	again := retry()
	if again.Calls != 3 || doc.Calls != 2 {
		t.Fatalf("after a retry: %d calls (stored %d)", again.Calls, doc.Calls)
	}
	wantDaysEqualTotals(t, again)
	wantDaysEqualTotals(t, doc)
}

// A day is a UTC day.
func TestUsageDaysAreUTC(t *testing.T) {
	now := time.Now().UTC()
	midnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, -2)
	east := time.FixedZone("UTC+5:30", 5*3600+1800)
	doc := mergeModelCallDoc(modelCallDoc{}, usageBatch(t, now, map[string]bool{},
		bedrockCall("before", midnight.Add(-time.Second).In(east), ""), bedrockCall("after", midnight.In(east), "")), "us-east-1", nil)
	if b, a := doc.Days[modelCallDayKey(midnight.Add(-time.Second))], doc.Days[modelCallDayKey(midnight)]; b == nil || a == nil || b.Calls != 1 || a.Calls != 1 {
		t.Fatalf("days %s", fmt.Sprint(doc.Days))
	}
	wantDaysEqualTotals(t, doc)
}

func storedUsage(first, last time.Time, days map[string]*modelCallDayBucket) modelCallDoc {
	return modelCallDoc{IdentityUniqueID: mcRoleID, Days: days,
		ModelCallUsage: agentruntime.ModelCallUsage{FirstCallAt: &first, LastCallAt: &last}}
}

// Throttles are counted apart from other failures, only where AWS's code says
// so, in the totals, the days and the window.
func TestThrottledCallsAreCountedApart(t *testing.T) {
	now := time.Now().UTC()
	at := now.AddDate(0, 0, -1)
	d := usageBatch(t, now, map[string]bool{}, bedrockCall("ok", at, ""), bedrockCall("t1", at, "ThrottlingException"),
		bedrockCall("t2", at, "ThrottlingException"), bedrockCall("bad", at, "ValidationException"),
		// Both are answered with a retryable status, and neither is a throttle.
		bedrockCall("busy", at, "ServiceUnavailableException"), bedrockCall("cold", at, "ModelNotReadyException"),
		bedrockCall("no", at, "AccessDeniedException"))
	doc := mergeModelCallDoc(modelCallDoc{}, d, "us-east-1", nil)
	if doc.Calls != 1 || doc.Errors != 5 || doc.Denied != 1 {
		t.Fatalf("totals %+v", doc.ModelCallUsage)
	}
	day, win := doc.Days[modelCallDayKey(at)], doc.windowCounts(now)
	for name, got := range map[string]struct {
		s      errorSplit
		errors int
	}{"totals": {doc.errorSplit, doc.Errors}, "day": {day.errorSplit, day.Errors}, "window": {win.Counts.errorSplit, win.Counts.Errors}} {
		if throttled, unsplit := got.s.of(got.errors); throttled != 2 || unsplit != 0 || got.errors != 5 {
			t.Errorf("%s: %d errors, %d throttled, %d not divided; want 5, 2, 0", name, got.errors, throttled, unsplit)
		}
	}
}

// Errors stored before throttles were counted apart stay "not divided", also
// after new records are added and after a round trip through the database.
func TestOldErrorsAreNeverReportedAsNotThrottled(t *testing.T) {
	now := time.Now().UTC()
	at := now.AddDate(0, 0, -2)
	raw := fmt.Sprintf(`{"calls":3,"errors":7,"denied":0,"first_call_at":%q,"last_call_at":%q,"identity_unique_id":%q,
	  "days":{%q:{"calls":3,"errors":7,"denied":0}}}`, at.Format(time.RFC3339), at.Format(time.RFC3339), mcRoleID, modelCallDayKey(at))
	var old modelCallDoc
	if err := json.Unmarshal([]byte(raw), &old); err != nil {
		t.Fatal(err)
	}
	if _, unsplit := old.errorSplit.of(old.Errors); unsplit != 7 || old.Throttled != nil {
		t.Fatalf("an old record claims a split: %+v", old.errorSplit)
	}
	doc := mergeModelCallDoc(old, usageBatch(t, now, map[string]bool{}, bedrockCall("t", now.AddDate(0, 0, -1), "ThrottlingException"),
		bedrockCall("bad", at, "ValidationException")), "us-east-1", nil)
	stored, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	var back modelCallDoc
	if err := json.Unmarshal(stored, &back); err != nil {
		t.Fatal(err)
	}
	if throttled, unsplit := back.errorSplit.of(back.Errors); back.Errors != 9 || throttled != 1 || unsplit != 7 {
		t.Fatalf("errors %d, throttled %d, not divided %d; want 9, 1, 7", back.Errors, throttled, unsplit)
	}
	c := back.windowCounts(now).Counts
	if throttled, unsplit := c.errorSplit.of(c.Errors); throttled != 1 || unsplit != 7 {
		t.Fatalf("window: throttled %d, not divided %d; want 1, 7", throttled, unsplit)
	}
}

// Days an older release counted twice: with the whole history in the window
// the total is the count, and the correction is stated.
func TestWindowNeverExceedsWhatWasRecorded(t *testing.T) {
	now := time.Now().UTC()
	first, last := now.AddDate(0, 0, -6), now.AddDate(0, 0, -1)
	doc := storedUsage(first, last, map[string]*modelCallDayBucket{
		modelCallDayKey(first): {Calls: 20, Errors: 8}, modelCallDayKey(last): {Calls: 5}})
	doc.Calls, doc.Errors, doc.Interactive = 15, 4, 15
	w := doc.windowCounts(now)
	if w.State != usageCorrected || w.Counts.Calls != 15 || w.Counts.Errors != 4 || w.Stored != 33 {
		t.Fatalf("window %+v; want the total (15 and 4), corrected from 33", w)
	}
	// The inflated days hid that a person made every call: the evidence the
	// rules read is corrected too.
	if u := doc.windowedUsage(now); u.Interactive < u.Calls+u.Denied {
		t.Fatalf("interactive %d of %d calls", u.Interactive, u.Calls)
	}

	// Days that agree with the totals are served as they are.
	doc.Days[modelCallDayKey(first)] = &modelCallDayBucket{Calls: 10, Errors: 4}
	if w := doc.windowCounts(now); w.State != usageAsRecorded || w.Counts.Calls != 15 {
		t.Fatalf("window %+v; want as recorded", w)
	}
}

// When part of the history is older than the window, which days are too high
// is not known: the count is capped, never lowered by a guess, and says so.
func TestPartlyExpiredWindowIsNotGuessed(t *testing.T) {
	now := time.Now().UTC()
	first, last := now.AddDate(0, 0, -(AgentRuntimeWindowDays+5)), now.AddDate(0, 0, -1)
	doc := storedUsage(first, last, map[string]*modelCallDayBucket{
		modelCallDayKey(first): {Calls: 20}, modelCallDayKey(last): {Calls: 6}})
	doc.Calls = 16
	w := doc.windowCounts(now)
	if w.State != usageMayBeHigh || w.Counts.Calls != 6 || w.Excess != 10 {
		t.Fatalf("window %+v; want 6 calls that may be too high", w)
	}
	// A window holding more than was ever recorded is capped at the total.
	doc.Calls = 4
	if w := doc.windowCounts(now); w.Counts.Calls != 4 || w.State != usageMayBeHigh {
		t.Fatalf("window %+v; want at most the 4 calls recorded", w)
	}
	// Days leave the window on their own date (UTC), first day included.
	edge := now.AddDate(0, 0, -(AgentRuntimeWindowDays - 1))
	doc = storedUsage(first, last, map[string]*modelCallDayBucket{modelCallDayKey(first): {Calls: 1},
		modelCallDayKey(edge.AddDate(0, 0, -1)): {Calls: 2}, modelCallDayKey(edge): {Calls: 4}})
	doc.Calls = 7
	if w := doc.windowCounts(now); w.Counts.Calls != 4 || w.State != usageAsRecorded {
		t.Fatalf("window %+v; want the 4 calls of its first day only", w)
	}
}

// The API states each outcome apart, and never a number of throttles it does
// not know.
func TestAgentOutcomesSayWhatIsKnown(t *testing.T) {
	throttled := 4
	known := awsAgentOutcomes(modelCallDayBucket{Calls: 3, Errors: 5, Denied: 1, errorSplit: errorSplit{Throttled: &throttled}})
	if known.Attempts != 9 || known.Successful != 3 || known.Denied != 1 || !known.SplitKnown ||
		known.Throttled == nil || *known.Throttled != 4 || known.OtherErrors == nil || *known.OtherErrors != 1 {
		t.Errorf("known split: %+v", known)
	}
	old := awsAgentOutcomes(modelCallDayBucket{Calls: 3, Errors: 5})
	if old.SplitKnown || old.Throttled != nil || old.OtherErrors != nil || old.ErrorsUnsplit != 5 || old.Attempts != 8 {
		t.Errorf("no split: %+v; want throttled and other_errors null", old)
	}
	part := awsAgentOutcomes(modelCallDayBucket{Errors: 9, errorSplit: errorSplit{Throttled: &throttled, Unsplit: 4}})
	if part.SplitKnown || part.Throttled == nil || *part.Throttled != 4 || *part.OtherErrors != 1 || part.ErrorsUnsplit != 4 {
		t.Errorf("part of the split: %+v", part)
	}
	if none := awsAgentOutcomes(modelCallDayBucket{Calls: 2}); !none.SplitKnown || none.Throttled == nil || *none.Throttled != 0 {
		t.Errorf("no errors at all: %+v; want zero throttles, known", none)
	}
}

// Two workloads of one agent on one role carry the same calls: merged, they
// are counted once.
func TestMergedRowsOfOneRoleCountItsCallsOnce(t *testing.T) {
	agent, role, otherRole := uuid.New(), uuid.New(), uuid.New()
	row := func(rank int, identity uuid.UUID, calls int) *AWSAgentView {
		v := c2Row(rank, &agent, models.WorkloadLambdaFunction)
		v.identityID, v.OpenFindings = &identity, 1
		v.Models.Observed["example.model"] = calls
		v.keepByIdentity()
		return v
	}
	for _, rows := range [][]*AWSAgentView{
		{row(1, role, 7), row(1, role, 7), row(1, otherRole, 2)},
		{row(1, otherRole, 2), row(1, role, 7), row(3, role, 7)}, // the lead changes last
	} {
		out := mergeByAgent(rows)
		if len(out) != 1 || out[0].Models.Observed["example.model"] != 9 || out[0].OpenFindings != 2 {
			t.Errorf("merged: %+v, %d findings; want 9 calls and 2 findings", out[0].Models.Observed, out[0].OpenFindings)
		}
	}
}

// The dry-run report names a cause only when the counts fit it, and proposes a
// change only then.
func TestUsageDayDifferenceIsClassified(t *testing.T) {
	now := time.Now().UTC()
	first, last := now.AddDate(0, 0, -20), now.AddDate(0, 0, -2)
	doc := func(first time.Time, calls, errors int, days map[string]*modelCallDayBucket) modelCallDoc {
		d := storedUsage(first, last, days)
		d.Calls, d.Errors, d.Models = calls, errors, map[string]int{"example.model": calls}
		return d
	}
	day := func(calls, errors int) *modelCallDayBucket {
		return &modelCallDayBucket{Calls: calls, Errors: errors, Models: map[string]int{"example.model": calls}}
	}
	f, l := modelCallDayKey(first), modelCallDayKey(last)
	long := now.AddDate(0, 0, -maxModelCallDays-3)
	for name, c := range map[string]struct {
		doc   modelCallDoc
		cause string // "" when nothing differs
	}{
		"agrees":                  {doc(first, 12, 3, map[string]*modelCallDayBucket{f: day(4, 3), l: day(8, 0)}), ""},
		"first batch twice":       {doc(first, 12, 3, map[string]*modelCallDayBucket{f: day(14, 6), l: day(8, 0)}), UsageCauseFirstBatchTwice},
		"extra on another day":    {doc(first, 12, 3, map[string]*modelCallDayBucket{f: day(4, 3), l: day(18, 0)}), UsageCauseOther},
		"nothing left of day one": {doc(first, 8, 0, map[string]*modelCallDayBucket{f: day(4, 0), l: day(8, 0)}), UsageCauseOther},
		"more and fewer":          {doc(first, 12, 3, map[string]*modelCallDayBucket{f: day(9, 0), l: day(8, 0)}), UsageCauseOther},
		"days hold fewer":         {doc(first, 12, 3, map[string]*modelCallDayBucket{l: day(8, 0)}), UsageCauseCannotTell},
		"older than the days":     {doc(long, 12, 3, map[string]*modelCallDayBucket{l: day(14, 3)}), UsageCauseCannotTell},
	} {
		d, differs := usageDayDifference(c.doc, now)
		if differs != (c.cause != "") || d.Cause != c.cause || (d.Proposed != nil) != (c.cause == UsageCauseFirstBatchTwice) {
			t.Errorf("%s: differs %v, cause %q, proposed %+v; want %q", name, differs, d.Cause, d.Proposed, c.cause)
		}
		if p := d.Proposed; p != nil && (p.Day != f || p.To.Calls != 4 || p.To.Errors != 3 || p.To.Models["example.model"] != 4 || p.From.Calls != 14) {
			t.Errorf("%s: proposed %+v -> %+v; want 4 calls and 3 errors on %s", name, p.From, p.To, f)
		}
	}
	// One extra call without its model: an older release put it on the first
	// or on the last day of its first read.
	one := doc(first, 12, 0, map[string]*modelCallDayBucket{f: day(4, 0), l: day(8, 0)})
	one.Days[l].Calls++
	if d, _ := usageDayDifference(one, now); d.Cause != UsageCauseCannotTell || d.Proposed != nil {
		t.Errorf("one extra call: %+v; want cannot tell", d)
	}
}
