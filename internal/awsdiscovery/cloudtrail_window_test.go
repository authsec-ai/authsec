package awsdiscovery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

// windowTrail is a CloudTrail that honours StartTime, EndTime and an
// EventSource LookupAttribute, returns events newest first in pages of
// pageSize, and remembers every input it was asked.
type windowTrail struct {
	events   []cttypes.Event
	pageSize int
	err      error
	// failFrom: every call from this one on (1-based) fails with err.
	failFrom int
	inputs   []cloudtrail.LookupEventsInput
}

func (f *windowTrail) LookupEvents(_ context.Context, in *cloudtrail.LookupEventsInput, _ ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error) {
	f.inputs = append(f.inputs, *in)
	if f.err != nil && (f.failFrom == 0 || len(f.inputs) >= f.failFrom) {
		return nil, f.err
	}
	var match []cttypes.Event
	for _, e := range f.events {
		t := aws.ToTime(e.EventTime)
		if in.StartTime != nil && t.Before(*in.StartTime) || in.EndTime != nil && t.After(*in.EndTime) {
			continue
		}
		if len(in.LookupAttributes) == 1 && in.LookupAttributes[0].AttributeKey == cttypes.LookupAttributeKeyEventSource &&
			aws.ToString(e.EventSource) != aws.ToString(in.LookupAttributes[0].AttributeValue) {
			continue
		}
		match = append(match, e)
	}
	sort.SliceStable(match, func(i, j int) bool { return aws.ToTime(match[i].EventTime).After(aws.ToTime(match[j].EventTime)) })
	size := f.pageSize
	if size == 0 {
		size = lookupEventsPerPage
	}
	start := 0
	if in.NextToken != nil {
		fmt.Sscanf(*in.NextToken, "%d", &start)
	}
	end := start + size
	out := &cloudtrail.LookupEventsOutput{}
	if end < len(match) {
		out.NextToken = aws.String(fmt.Sprint(end))
	} else {
		end = len(match)
	}
	out.Events = match[start:end]
	return out, nil
}

func (f *windowTrail) DescribeTrails(context.Context, *cloudtrail.DescribeTrailsInput, ...func(*cloudtrail.Options)) (*cloudtrail.DescribeTrailsOutput, error) {
	return &cloudtrail.DescribeTrailsOutput{}, nil
}

func (f *windowTrail) GetTrailStatus(context.Context, *cloudtrail.GetTrailStatusInput, ...func(*cloudtrail.Options)) (*cloudtrail.GetTrailStatusOutput, error) {
	return &cloudtrail.GetTrailStatusOutput{}, nil
}

var windowNow = time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)

func trailEvt(id, source, name string, at time.Time, extra map[string]any) cttypes.Event {
	rec := map[string]any{
		"eventID": id, "eventSource": source, "eventName": name, "eventType": "AwsApiCall",
		"eventTime": at.UTC().Format(time.RFC3339),
		"userIdentity": map[string]any{
			"type": "AssumedRole", "principalId": "AROAEXAMPLE:fn", "arn": "arn:aws:sts::1:assumed-role/r/fn",
			"sessionContext": map[string]any{"sessionIssuer": map[string]any{
				"type": "Role", "principalId": "AROAEXAMPLE", "arn": "arn:aws:iam::1:role/r"}},
		},
	}
	for k, v := range extra {
		rec[k] = v
	}
	raw, _ := json.Marshal(rec)
	return cttypes.Event{EventId: aws.String(id), EventSource: aws.String(source), EventName: aws.String(name),
		EventTime: aws.Time(at), CloudTrailEvent: aws.String(string(raw))}
}

func readerAt(api CloudTrailAPI) *CloudTrailReader {
	return NewCloudTrailReader(api).WithClock(func() time.Time { return windowNow })
}

// A first read covers the 90 days LookupEvents can reach and settles up to
// the delivery delay; the general pass is unfiltered, the focused pass asks
// for bedrock.amazonaws.com only.
func TestReadWindowFirstReadCoversNinetyDays(t *testing.T) {
	api := &windowTrail{events: []cttypes.Event{
		trailEvt("old", agentruntime.SourceBedrock, "Converse", windowNow.Add(-80*24*time.Hour), nil),
		trailEvt("s3", "s3.amazonaws.com", "GetObject", windowNow.Add(-time.Hour), nil),
	}}
	r := readerAt(api)

	general, err := r.ReadWindow(context.Background(), TrailWindowRequest{Stream: TrailStreamGeneral})
	if err != nil || !general.Settled || general.Partial {
		t.Fatalf("general = settled %v partial %v err %v", general.Settled, general.Partial, err)
	}
	if want := windowNow.Add(-TrailLookbackLimit + trailLookbackMargin); !general.WindowFrom.Equal(want) || !general.CoveredFrom.Equal(want) {
		t.Fatalf("window from %s covered from %s, want %s", general.WindowFrom, general.CoveredFrom, want)
	}
	if want := windowNow.Add(-TrailIngestDelay); !general.ReadTo.Equal(want) {
		t.Fatalf("read_to %s, want %s (the delivery delay)", general.ReadTo, want)
	}
	if len(general.Records) != 2 || len(api.inputs[0].LookupAttributes) != 0 {
		t.Fatalf("general read %d records with attributes %v", len(general.Records), api.inputs[0].LookupAttributes)
	}

	bedrock, err := r.ReadWindow(context.Background(), TrailWindowRequest{Stream: TrailStreamBedrock})
	if err != nil || len(bedrock.Records) != 1 || bedrock.Records[0].Event.EventID != "old" {
		t.Fatalf("bedrock pass = %d records, err %v; want the one Bedrock event", len(bedrock.Records), err)
	}
	attrs := api.inputs[1].LookupAttributes
	if len(attrs) != 1 || attrs[0].AttributeKey != cttypes.LookupAttributeKeyEventSource ||
		aws.ToString(attrs[0].AttributeValue) != "bedrock.amazonaws.com" {
		t.Fatalf("focused pass attributes = %+v", attrs)
	}
	if !bedrock.Counts(windowNow.Add(-80 * 24 * time.Hour)) {
		t.Fatal("a first read must count an event 80 days old (weekly connectors, §5.1)")
	}
}

// From a mark, both passes start TrailLateLookback before it and count from
// there (the caller dedupes by event id); the general pass no longer reads
// the legacy 48 hours again (AS-400): with no backlog the cursor says they
// were read, so the legacy window is reached. A mark older than 48 hours (a
// weekly connector) is read from, less the lookback.
func TestReadWindowFromAMark(t *testing.T) {
	since := windowNow.Add(-6 * time.Hour)
	api := &windowTrail{events: []cttypes.Event{
		trailEvt("before", "s3.amazonaws.com", "GetObject", windowNow.Add(-10*time.Hour), nil),
		trailEvt("at", "s3.amazonaws.com", "GetObject", since, nil),
		trailEvt("inside", "s3.amazonaws.com", "GetObject", windowNow.Add(-time.Hour), nil),
		trailEvt("unsettled", "s3.amazonaws.com", "GetObject", windowNow.Add(-5*time.Minute), nil),
	}}
	r := readerAt(api)
	general, err := r.ReadWindow(context.Background(), TrailWindowRequest{Stream: TrailStreamGeneral, Since: since})
	if err != nil {
		t.Fatal(err)
	}
	if !aws.ToTime(api.inputs[0].StartTime).Equal(since.Add(-TrailLateLookback)) {
		t.Fatalf("general StartTime %s, want the mark less the lookback", aws.ToTime(api.inputs[0].StartTime))
	}
	if len(general.Records) != 3 {
		t.Fatalf("read %d records, want the 3 since the window (evidence is recorded for every event read)", len(general.Records))
	}
	for id, want := range map[string]bool{"before": false, "at": true, "inside": true, "unsettled": false} {
		var at time.Time
		for _, rec := range general.Records {
			if rec.Event.EventID == id {
				at = rec.Event.EventTime
			}
		}
		if got := general.Counts(at); got != want {
			t.Errorf("Counts(%s) = %v, want %v", id, got, want)
		}
	}
	if !general.LegacyReached() || general.LegacyCount() != 3 || general.Partial || general.Behind() {
		t.Fatalf("legacy reached %v count %d", general.LegacyReached(), general.LegacyCount())
	}

	weekly := windowNow.Add(-7 * 24 * time.Hour)
	if _, err := r.ReadWindow(context.Background(), TrailWindowRequest{Stream: TrailStreamGeneral, Since: weekly}); err != nil {
		t.Fatal(err)
	}
	if !aws.ToTime(api.inputs[1].StartTime).Equal(weekly.Add(-TrailLateLookback)) {
		t.Fatalf("weekly StartTime %s, want the mark %s", aws.ToTime(api.inputs[1].StartTime), weekly)
	}
	if _, err := r.ReadWindow(context.Background(), TrailWindowRequest{Stream: TrailStreamBedrock, Since: since}); err != nil {
		t.Fatal(err)
	}
	if !aws.ToTime(api.inputs[2].StartTime).Equal(since.Add(-TrailLateLookback)) {
		t.Fatalf("bedrock StartTime %s, want the mark", aws.ToTime(api.inputs[2].StartTime))
	}
}

// The budget: what was read is kept, the window is partial from the oldest
// second reached, nothing before it is counted, the read still settles, and
// the gap is the backlog the next read continues with (AS-400).
func TestReadWindowCapIsPartial(t *testing.T) {
	budget := maxBedrockTrailPages + trailBacklogPages
	var events []cttypes.Event
	for i := 0; i < budget+5; i++ {
		events = append(events, trailEvt(fmt.Sprintf("e%d", i), agentruntime.SourceBedrock, "Converse",
			windowNow.Add(-time.Hour-time.Duration(i)*time.Minute), nil))
	}
	api := &windowTrail{events: events, pageSize: 1}
	read, err := readerAt(api).ReadWindow(context.Background(), TrailWindowRequest{Stream: TrailStreamBedrock})
	if !errors.Is(err, ErrTooManyPages) {
		t.Fatalf("err = %v, want ErrTooManyPages", err)
	}
	var backlog *TrailBacklogError
	if !errors.As(err, &backlog) || !backlog.From.Equal(read.WindowFrom) || !backlog.To.Equal(read.CoveredFrom) {
		t.Fatalf("err = %v, want the backlog [window_from, covered_from)", err)
	}
	if !read.Settled || !read.CapHit || !read.Partial || !read.Behind() || read.Pages != budget {
		t.Fatalf("settled %v cap %v partial %v behind %v pages %d", read.Settled, read.CapHit, read.Partial, read.Behind(), read.Pages)
	}
	oldest := windowNow.Add(-time.Hour - time.Duration(budget-1)*time.Minute)
	if !read.Oldest.Equal(oldest) || !read.CoveredFrom.Equal(oldest.Add(time.Second)) {
		t.Fatalf("oldest %s covered from %s; want %s and a second after", read.Oldest, read.CoveredFrom, oldest)
	}
	if read.Counts(oldest) || read.Counts(read.WindowFrom.Add(time.Hour)) {
		t.Fatal("the unread gap (and its boundary second) must never be counted")
	}
	if !read.Counts(windowNow.Add(-time.Hour)) {
		t.Fatal("the covered part must be counted")
	}
}

// A mark older than the 90-day limit leaves a gap no read can fill: partial.
func TestReadWindowLapsedMarkIsPartial(t *testing.T) {
	read, err := readerAt(&windowTrail{}).ReadWindow(context.Background(),
		TrailWindowRequest{Stream: TrailStreamBedrock, Since: windowNow.Add(-120 * 24 * time.Hour)})
	if err != nil || !read.Lapsed || !read.Partial || !read.Settled {
		t.Fatalf("lapsed %v partial %v settled %v err %v", read.Lapsed, read.Partial, read.Settled, err)
	}
	if read.WindowFrom.Before(windowNow.Add(-TrailLookbackLimit)) {
		t.Fatalf("window from %s is past the 90-day limit", read.WindowFrom)
	}
}

// A failed read claims nothing: not settled, nothing counted.
func TestReadWindowFailureClaimsNothing(t *testing.T) {
	api := &windowTrail{err: errors.New("boom")}
	read, err := readerAt(api).ReadWindow(context.Background(), TrailWindowRequest{Stream: TrailStreamGeneral})
	if err == nil || read.Settled || read.Partial || read.Counts(windowNow.Add(-time.Hour)) {
		t.Fatalf("settled %v partial %v err %v", read.Settled, read.Partial, err)
	}
	if read.LegacyReached() {
		t.Fatal("a failed read never reached the legacy window")
	}
}

// Within a scan's delivery delay of the last mark nothing new is claimed:
// read_to never moves backwards.
func TestReadWindowNeverMovesTheMarkBack(t *testing.T) {
	since := windowNow.Add(-5 * time.Minute)
	read, err := readerAt(&windowTrail{}).ReadWindow(context.Background(), TrailWindowRequest{Stream: TrailStreamBedrock, Since: since})
	if err != nil || !read.ReadTo.Equal(since) || !read.CoveredFrom.Equal(since.Add(-TrailLateLookback)) {
		t.Fatalf("read_to %s covered_from %s err %v, want read_to at the mark and the window a lookback before it", read.ReadTo, read.CoveredFrom, err)
	}
}

// Both passes return Bedrock events: one event, once.
func TestMergeTrailRecordsDedupesAcrossPasses(t *testing.T) {
	a := TrailRecordFrom(trailEvt("x", agentruntime.SourceBedrock, "Converse", windowNow, nil))
	b := TrailRecordFrom(trailEvt("y", "s3.amazonaws.com", "GetObject", windowNow, nil))
	got := MergeTrailRecords([]TrailRecord{a, b}, []TrailRecord{a})
	if len(got) != 2 {
		t.Fatalf("merged %d records, want 2", len(got))
	}
}

// Normalisation goes through agentruntime.ParseCloudTrailRecord; a record
// missing its id and name takes LookupEvents' typed fields; a completion
// record's token counts are read.
func TestTrailRecordFromNormalises(t *testing.T) {
	rec := TrailRecordFrom(trailEvt("c1", agentruntime.SourceBedrock, "ConverseStream", windowNow, map[string]any{
		"eventType":         "AwsServiceEvent",
		"requestParameters": map[string]any{"modelId": "anthropic.claude"},
		"serviceEventDetails": map[string]any{
			"usage": map[string]any{"inputTokens": 12, "outputTokens": 30},
		},
	}))
	if rec.Event.EventType != "AwsServiceEvent" || rec.Event.IsModelCall() {
		t.Fatalf("completion record = %+v; it is not a model call", rec.Event)
	}
	if rec.Tokens != 42 {
		t.Fatalf("tokens = %d, want 42", rec.Tokens)
	}
	if a := rec.Event.Attribution(); a.How != agentruntime.AttributionSessionIssuer || a.UniqueID != "AROAEXAMPLE" {
		t.Fatalf("attribution = %+v", a)
	}

	bare := TrailRecordFrom(cttypes.Event{EventId: aws.String("b1"), EventName: aws.String("DeleteObject"),
		EventSource: aws.String("s3.amazonaws.com"), EventTime: aws.Time(windowNow),
		CloudTrailEvent: aws.String(`{"errorCode":"AccessDenied"}`)})
	if bare.Event.EventID != "b1" || bare.Event.EventName != "DeleteObject" || !bare.Event.AuthorizationDenied ||
		!bare.Event.EventTime.Equal(windowNow) {
		t.Fatalf("bare record = %+v", bare.Event)
	}
	if bare.Trail.ErrorCode != "AccessDenied" {
		t.Fatalf("the legacy shape changed: %+v", bare.Trail)
	}
}

// trailCursorAfter is the cursor a store keeps after read, as
// services.trailEvidenceStore keeps it: the mark, and the backlog
// [window_from, covered_from) while partial.
func trailCursorAfter(read TrailWindowRead) (since, backlogFrom, backlogTo time.Time) {
	wf, cf := read.StoredWindow()
	if read.Partial && cf.After(wf) {
		return read.ReadTo, wf, cf
	}
	return read.ReadTo, time.Time{}, time.Time{}
}

// AS-400: a region holding more events between the mark and now than one
// read's budget is read whole over successive scans. Every event is counted
// (after the caller's dedupe by id) and none is skipped; the backlog only
// shrinks; a backlog read never counts an event a read counted before; the
// read says it is behind, and how far, until it is caught up, and then it is
// not; each read stays within its budget.
func TestReadWindowCatchesUpAcrossScans(t *testing.T) {
	budget := maxTrailPages + trailBacklogPages
	const pageSize = 5 // small pages keep the fake fast; the budget is in pages
	perRead := budget * pageSize
	n := perRead*5/2 + 37 // more than two reads' worth
	start := windowNow.Add(-30 * time.Hour)
	step := (30*time.Hour - TrailIngestDelay - time.Minute) / time.Duration(n)
	var events []cttypes.Event
	for i := 0; i < n; i++ {
		events = append(events, trailEvt(fmt.Sprintf("e%06d", i), "sts.amazonaws.com", "AssumeRole", start.Add(time.Duration(i)*step), nil))
	}
	api := &windowTrail{events: events, pageSize: pageSize}
	now := windowNow
	r := NewCloudTrailReader(api).WithClock(func() time.Time { return now })
	// The operator's history start, so the 90-day limit does not lapse the
	// first read's backlog while the test's clock moves.
	floor := start.Add(-time.Hour)

	counted := map[string]int{}
	var since, bFrom, bTo time.Time
	var lastRemaining time.Time
	caughtUp := false
	for scan := 1; scan <= 6 && !caughtUp; scan++ {
		if scan > 1 {
			// An hour later, with an hour of new events.
			now = now.Add(time.Hour)
			for i := 0; i < 120; i++ {
				at := now.Add(-time.Hour - TrailIngestDelay + time.Duration(i)*30*time.Second)
				api.events = append(api.events, trailEvt(fmt.Sprintf("s%d-%03d", scan, i), "s3.amazonaws.com", "GetObject", at, nil))
			}
		}
		calls := len(api.inputs)
		read, err := r.ReadWindow(context.Background(), TrailWindowRequest{Stream: TrailStreamGeneral,
			Since: since, Floor: floor, BacklogFrom: bFrom, BacklogTo: bTo})
		if !read.Settled {
			t.Fatalf("scan %d: not settled: %v", scan, err)
		}
		if got := len(api.inputs) - calls; got > budget || read.Pages+read.BacklogPages != got {
			t.Fatalf("scan %d: %d calls (window %d, backlog %d), budget %d", scan, got, read.Pages, read.BacklogPages, budget)
		}
		for _, rec := range read.Records {
			ev := rec.Event
			if !read.Counts(ev.EventTime) {
				continue
			}
			if read.InBacklogRead(ev.EventTime) && counted[ev.EventID] > 0 {
				t.Fatalf("scan %d: the backlog read counted %s again", scan, ev.EventID)
			}
			counted[ev.EventID]++
		}
		var backlog *TrailBacklogError
		switch {
		case read.Behind():
			if !errors.As(err, &backlog) || !errors.Is(err, ErrTooManyPages) || !read.Partial ||
				!backlog.From.Equal(read.RemainingFrom) || !backlog.To.Equal(read.RemainingTo) {
				t.Fatalf("scan %d: behind, err %v partial %v", scan, err, read.Partial)
			}
			if !lastRemaining.IsZero() && !read.RemainingTo.Before(lastRemaining) {
				t.Fatalf("scan %d: the backlog did not shrink: to %s, was %s", scan, read.RemainingTo, lastRemaining)
			}
			if read.RemainingTo.After(now.Add(-TrailLegacyWindow)) && read.LegacyReached() {
				t.Fatalf("scan %d: a backlog inside the last 48 hours cannot reach them", scan)
			}
			lastRemaining = read.RemainingTo
		default:
			if err != nil || read.Partial {
				t.Fatalf("scan %d: caught up, but err %v partial %v", scan, err, read.Partial)
			}
			if !read.LegacyReached() {
				t.Fatalf("scan %d: caught up, but the last 48 hours are not reached", scan)
			}
			caughtUp = scan > 1
		}
		since, bFrom, bTo = trailCursorAfter(read)
	}
	if !caughtUp {
		t.Fatal("never caught up in six scans")
	}
	for _, e := range api.events {
		id, at := aws.ToString(e.EventId), aws.ToTime(e.EventTime)
		if at.After(since) {
			continue // not settled yet
		}
		if counted[id] == 0 {
			t.Fatalf("event %s at %s was skipped", id, at)
		}
	}
}

// A backlog's slice is read with its own StartTime and EndTime, after the
// window; a failed backlog read keeps the backlog whole.
func TestReadWindowReadsTheBacklogSlice(t *testing.T) {
	since := windowNow.Add(-2 * time.Hour)
	bFrom, bTo := windowNow.Add(-40*time.Hour), windowNow.Add(-30*time.Hour)
	var events []cttypes.Event
	for i := 0; i < 10; i++ {
		events = append(events, trailEvt(fmt.Sprintf("b%d", i), "s3.amazonaws.com", "GetObject", bFrom.Add(time.Duration(i)*time.Hour), nil))
	}
	events = append(events, trailEvt("w", "s3.amazonaws.com", "GetObject", windowNow.Add(-time.Hour), nil))
	api := &windowTrail{events: events}
	read, err := readerAt(api).ReadWindow(context.Background(), TrailWindowRequest{Stream: TrailStreamGeneral,
		Since: since, BacklogFrom: bFrom, BacklogTo: bTo})
	if err != nil || read.Behind() || read.Partial || !read.BacklogRead || len(read.Records) != 11 {
		t.Fatalf("err %v behind %v partial %v backlog read %v records %d", err, read.Behind(), read.Partial, read.BacklogRead, len(read.Records))
	}
	if len(api.inputs) != 2 || !aws.ToTime(api.inputs[1].StartTime).Equal(bFrom) || !aws.ToTime(api.inputs[1].EndTime).Equal(bTo) {
		t.Fatalf("backlog slice asked %v..%v", aws.ToTime(api.inputs[1].StartTime), aws.ToTime(api.inputs[1].EndTime))
	}
	if !read.Counts(bFrom) || read.Counts(bTo) || !read.CountFrom().Equal(bFrom) {
		t.Fatalf("counts [from, to) of the backlog: from %v to %v count-from %s", read.Counts(bFrom), read.Counts(bTo), read.CountFrom())
	}
	if wf, cf := read.StoredWindow(); !wf.Equal(read.WindowFrom) || !cf.Equal(read.CoveredFrom) {
		t.Fatalf("caught up stores the window: %s %s", wf, cf)
	}

	failing := &windowTrail{events: events, err: errors.New("boom"), failFrom: 2}
	read, err = readerAt(failing).ReadWindow(context.Background(), TrailWindowRequest{Stream: TrailStreamGeneral,
		Since: since, BacklogFrom: bFrom, BacklogTo: bTo})
	var backlog *TrailBacklogError
	if !read.Settled || !read.Behind() || read.BacklogRead || !errors.As(err, &backlog) || backlog.Cause == nil ||
		!read.RemainingFrom.Equal(bFrom) || !read.RemainingTo.Equal(bTo) || read.Counts(bFrom) {
		t.Fatalf("settled %v behind %v backlog read %v err %v", read.Settled, read.Behind(), read.BacklogRead, err)
	}
}

// A window the budget does not finish becomes the backlog, merged with an
// older stored one; a backlog past the 90-day limit is clamped (lapsed), or
// dropped when nothing readable is left; one below the history floor is
// dropped without lapsing.
func TestReadWindowBacklogMergesAndLapses(t *testing.T) {
	budget := maxTrailPages + trailBacklogPages
	since := windowNow.Add(-3 * time.Hour)
	var events []cttypes.Event
	for i := 0; i < budget+3; i++ {
		events = append(events, trailEvt(fmt.Sprintf("w%d", i), "s3.amazonaws.com", "GetObject", windowNow.Add(-20*time.Minute-time.Duration(i)*time.Second), nil))
	}
	bFrom, bTo := windowNow.Add(-50*time.Hour), windowNow.Add(-45*time.Hour)
	read, err := readerAt(&windowTrail{events: events, pageSize: 1}).ReadWindow(context.Background(),
		TrailWindowRequest{Stream: TrailStreamGeneral, Since: since, BacklogFrom: bFrom, BacklogTo: bTo})
	if !errors.Is(err, ErrTooManyPages) || !read.CapHit || read.BacklogRead || !read.RemainingFrom.Equal(bFrom) || !read.RemainingTo.Equal(read.CoveredFrom) {
		t.Fatalf("err %v cap %v backlog read %v remaining %s..%s covered %s", err, read.CapHit, read.BacklogRead, read.RemainingFrom, read.RemainingTo, read.CoveredFrom)
	}

	limit := windowNow.Add(-TrailLookbackLimit + trailLookbackMargin).Truncate(time.Second)
	read, err = readerAt(&windowTrail{}).ReadWindow(context.Background(), TrailWindowRequest{Stream: TrailStreamGeneral,
		Since: since, BacklogFrom: windowNow.Add(-100 * 24 * time.Hour), BacklogTo: windowNow.Add(-95 * 24 * time.Hour)})
	if err != nil || read.Behind() || !read.Lapsed || !read.Partial || read.BacklogRead {
		t.Fatalf("lapsed backlog: err %v behind %v lapsed %v partial %v", err, read.Behind(), read.Lapsed, read.Partial)
	}
	api := &windowTrail{}
	read, _ = readerAt(api).ReadWindow(context.Background(), TrailWindowRequest{Stream: TrailStreamGeneral,
		Since: since, BacklogFrom: windowNow.Add(-100 * 24 * time.Hour), BacklogTo: windowNow.Add(-10 * 24 * time.Hour)})
	if !read.Lapsed || !read.BacklogRead || !read.BacklogReadFrom.Equal(limit) || !aws.ToTime(api.inputs[1].StartTime).Equal(limit) {
		t.Fatalf("clamped backlog: lapsed %v read %v from %s", read.Lapsed, read.BacklogRead, read.BacklogReadFrom)
	}
	api = &windowTrail{}
	read, err = readerAt(api).ReadWindow(context.Background(), TrailWindowRequest{Stream: TrailStreamGeneral,
		Since: since, Floor: windowNow.Add(-24 * time.Hour), BacklogFrom: bFrom, BacklogTo: bTo})
	if err != nil || read.Lapsed || read.Partial || read.BacklogRead || len(api.inputs) != 1 {
		t.Fatalf("backlog below the floor: err %v lapsed %v partial %v calls %d", err, read.Lapsed, read.Partial, len(api.inputs))
	}
}
