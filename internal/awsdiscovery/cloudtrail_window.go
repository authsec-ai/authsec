package awsdiscovery

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

// Windowed CloudTrail reads (SPEC-agent-runtime-visibility.md §5.1, P1a).
//
// RecentEvents reads a fixed 48 hours. A connector scanned weekly therefore
// never saw five of its seven days. ReadWindow reads instead from the previous
// read's high-water mark (the caller keeps it, per connector, region and
// stream: cloud_trail_cursor) less TrailLateLookback, bounded by the 90 days
// LookupEvents can look back; a first read covers the full 90 days up to its
// page cap. The overlap re-reads events already counted: the caller dedupes
// them by event id (cloud_trail_seen_event), so an event delivered late -- up
// to the lookback after the mark passed it -- is counted once, and never
// twice.
//
// What a read may CLAIM is narrower than what it read:
//
//   - read_to lags the read by TrailIngestDelay: CloudTrail delivers events
//     to LookupEvents minutes after they happen, so an interval that ended a
//     moment ago is not yet whole. Events after read_to are returned (and the
//     caller records them as evidence, idempotently by event id) but are not
//     counted until a later read settles them. An event delivered later than
//     the delay is still counted if it lands within TrailLateLookback of the
//     mark; one later than that is lost (CloudTrail documents no upper bound).
//   - LookupEvents returns the newest events first. A read that stops at its
//     page budget has covered [covered_from, read_to] and NOT [window_from,
//     covered_from): Partial, with covered_from saying how far back it got.
//     Since AS-400 that gap is a BACKLOG, not a loss: the caller stores it on
//     the cursor (window_from/covered_from while partial, the table's own
//     contract) and hands it back (TrailWindowRequest.BacklogFrom/To); the
//     next read, after its own window, spends the rest of its budget reading
//     the backlog newest first, in the time slice [from, to), and keeps what
//     it could not reach as the backlog. Nothing between the mark and now is
//     skipped; the read stays Partial, and says how far behind it is
//     (TrailBacklogError), until the backlog is read.
//   - a high-water mark (or a backlog) older than the 90-day limit leaves
//     [mark, limit) unreadable: Partial for the same reason, and that part
//     is lost (Lapsed).
//   - a read that FAILED (denied, throttled past the retries, a network
//     error) claims nothing at all: Settled is false, the caller keeps its
//     mark, and the next read starts from it again.
//
// Two streams, each with its own mark, backlog and page budget:
// TrailStreamGeneral, the unfiltered pass the scan always made (a first read
// still reaches back at least lookupWindow, the 48 hours R1b's evidence reads
// assume; from a mark it no longer re-reads them, because the cursor and its
// backlog say whether they were read, LegacyReached), and
// TrailStreamBedrock, the focused pass filtered to bedrock.amazonaws.com --
// one LookupAttribute per call is what the API allows. An event both passes
// return is deduplicated by event id (MergeTrailRecords).

// Read streams (cloud_trail_cursor.stream).
const (
	TrailStreamGeneral = "general"
	TrailStreamBedrock = "bedrock"
)

const (
	// TrailLookbackLimit is how far back LookupEvents can read: the last 90
	// days of management events.
	TrailLookbackLimit = 90 * 24 * time.Hour
	// trailLookbackMargin keeps a first read's StartTime inside the limit
	// while the read is in flight.
	trailLookbackMargin = 5 * time.Minute
	// TrailIngestDelay is how long after an event's time a read waits before
	// claiming the interval holding it. CloudTrail documents delivery "within
	// 15 minutes of an API call" on AVERAGE: it is not a bound.
	TrailIngestDelay = 15 * time.Minute
	// TrailLateLookback is how far before the previous mark a read starts
	// again, to catch events delivered after the mark passed them. Events
	// delivered later than mark + this are not counted.
	TrailLateLookback = time.Hour
	// maxBedrockTrailPages is the focused pass's own page cap: 10,000 Bedrock
	// management events per region per scan.
	maxBedrockTrailPages = 200
	// trailBacklogPages is what one read may spend, past its stream's cap, on
	// its own window's gap or on the stored backlog (AS-400): a busy account
	// catches up over successive scans instead of losing what one scan could
	// not reach. The SDK's standard retry keeps backing off LookupEvents'
	// throttle (2 calls per second per account and region).
	trailBacklogPages = 200
)

// TrailBacklogError is a settled read that left part of the readable history
// unread: [From, To) is the backlog the next read continues with. It is a
// partial read (errors.Is ErrTooManyPages), never a failure.
type TrailBacklogError struct {
	Stream string
	// Read is how many events this read returned.
	Read int
	// From, To: the backlog still unread after this read.
	From, To time.Time
	// LapsedBefore is set when part of the backlog fell past the 90-day limit
	// and can no longer be read: what was before it is lost.
	LapsedBefore time.Time
	// Cause is set when reading the backlog itself failed (it is kept whole).
	Cause error
}

func (e *TrailBacklogError) Error() string {
	msg := fmt.Sprintf("catching up: read %d %s CloudTrail events this scan; events from %s to %s (%s) are not read yet, and the next scan continues with them",
		e.Read, e.Stream, e.From.UTC().Format(time.RFC3339), e.To.UTC().Format(time.RFC3339), trailSpan(e.To.Sub(e.From)))
	if !e.LapsedBefore.IsZero() {
		msg += fmt.Sprintf("; events before %s are past the 90 days LookupEvents keeps and were not read", e.LapsedBefore.UTC().Format(time.RFC3339))
	}
	if e.Cause != nil {
		msg += fmt.Sprintf("; reading them failed this scan: %v", e.Cause)
	}
	return msg
}

// Unwrap makes a backlog a partial read for every reader of ErrTooManyPages.
func (e *TrailBacklogError) Unwrap() error { return ErrTooManyPages }

// trailSpan is a duration as a person reads it: "3d 4h", "5h 12m", "40m".
func trailSpan(d time.Duration) string {
	if d < time.Minute {
		return "under a minute"
	}
	days, hours, mins := int(d/(24*time.Hour)), int(d%(24*time.Hour)/time.Hour), int(d%time.Hour/time.Minute)
	switch {
	case days > 0:
		return fmt.Sprintf("%dd %dh", days, hours)
	case hours > 0:
		return fmt.Sprintf("%dh %dm", hours, mins)
	}
	return fmt.Sprintf("%dm", mins)
}

// TrailWindowRequest is one windowed read.
type TrailWindowRequest struct {
	// Stream is TrailStreamGeneral or TrailStreamBedrock.
	Stream string
	// Since is the previous successful read's read_to; zero for a first read.
	Since time.Time
	// Floor, when set, is the earliest time the read claims: the window
	// starts no earlier (the connector's history_from: a connector whose
	// operator chose to import no past activity starts at its monitoring
	// start, not 90 days back). Since is unchanged, so the cursor still
	// moves from it.
	Floor time.Time
	// BacklogFrom/BacklogTo: the part [from, to) an earlier read left unread
	// (the cursor's window_from/covered_from while partial). Zero: none.
	BacklogFrom, BacklogTo time.Time
}

// TrailRecord is one event as both shapes its readers use: the legacy
// TrailEvent (cloud_observation, R1b) and the normalised agentruntime.Event
// (model-call evidence, sinks). Tokens is the token count the record states,
// 0 when it states none.
type TrailRecord struct {
	Trail  TrailEvent
	Event  agentruntime.Event
	Tokens int64
}

// TrailWindowRead is what one ReadWindow call read and what it may claim.
type TrailWindowRead struct {
	Stream string
	// Records are every event returned, newest first as AWS returned them.
	Records []TrailRecord
	// LookupFrom / LookupTo are the StartTime and EndTime asked of AWS.
	LookupFrom, LookupTo time.Time
	// Since is the request's high-water mark (zero on a first read).
	Since time.Time
	// WindowFrom is where this read's claim starts: Since less
	// TrailLateLookback, or the 90-day limit when that is earlier or Since is
	// zero.
	WindowFrom time.Time
	// CoveredFrom is how far back the read actually reached inside the
	// window: WindowFrom unless the page cap stopped it first.
	CoveredFrom time.Time
	// ReadTo is the new high-water mark: LookupTo less TrailIngestDelay, never
	// before WindowFrom.
	ReadTo time.Time
	// Oldest is the oldest event time returned (zero when none was).
	Oldest time.Time
	// CapHit: the page budget stopped the window's read. Lapsed: Since (or
	// the backlog) reached past the 90-day limit. Partial: part of the
	// readable history is still unread (a backlog remains) or lapsed.
	CapHit, Lapsed, Partial bool
	Pages                   int
	// Settled is false when the window's read failed for any reason but the
	// cap: it claims nothing, and the caller must not move its mark.
	Settled bool

	// BacklogFrom/BacklogTo are the request's backlog, as asked (the store
	// checks it is still the stored one before writing).
	BacklogFrom, BacklogTo time.Time
	// BacklogRead: the read also read the backlog's time slice
	// [BacklogReadFrom, BacklogReadTo) newest first, and reached back to
	// BacklogCoveredFrom (BacklogReadFrom unless the budget stopped it).
	BacklogRead                                        bool
	BacklogReadFrom, BacklogReadTo, BacklogCoveredFrom time.Time
	BacklogPages                                       int
	// RemainingFrom/RemainingTo: what is still unread after this read, [from,
	// to): the backlog the caller stores. Zero when caught up.
	RemainingFrom, RemainingTo time.Time
	// LostTo is set when Lapsed: everything before it that was not read
	// (the mark's or the backlog's part past the 90-day limit) is lost.
	LostTo time.Time
}

// Behind reports whether a backlog remains after this read.
func (r TrailWindowRead) Behind() bool {
	return r.Settled && r.RemainingTo.After(r.RemainingFrom)
}

// StoredWindow is what the cursor stores as window_from and covered_from:
// the remaining backlog while there is one (the table's contract: partial =
// [window_from, covered_from) unread), else the window read.
func (r TrailWindowRead) StoredWindow() (windowFrom, coveredFrom time.Time) {
	if r.Behind() {
		to := r.RemainingTo
		if to.After(r.ReadTo) {
			to = r.ReadTo
		}
		from := r.RemainingFrom
		if from.After(to) {
			from = to
		}
		return from, to
	}
	return r.WindowFrom, r.CoveredFrom
}

// CountFrom is the earliest time this read counts an event at (zero when it
// counts nothing): where the caller's seen-event read must start.
func (r TrailWindowRead) CountFrom() time.Time {
	if !r.Settled {
		return time.Time{}
	}
	from := r.WindowFrom
	if r.BacklogRead && (from.IsZero() || r.BacklogCoveredFrom.Before(from)) {
		from = r.BacklogCoveredFrom
	}
	return from
}

// Counts reports whether an event at t lies in what this read settled: inside
// the covered part of the window (which starts TrailLateLookback before the
// previous mark), not after ReadTo; or inside the part of the backlog it
// read, [BacklogCoveredFrom, BacklogReadTo) -- never counted before, since a
// capped read claims only the seconds after its oldest. Events between
// WindowFrom and Since were probably counted by an earlier read: the caller
// skips the ones it has seen (by event id) and counts the rest once.
func (r TrailWindowRead) Counts(t time.Time) bool {
	if !r.Settled || t.IsZero() {
		return false
	}
	if !t.Before(r.CoveredFrom) && !t.After(r.ReadTo) {
		return true
	}
	return r.InBacklogRead(t)
}

// InBacklogRead reports whether t lies in the part of the backlog this read
// read and settled.
func (r TrailWindowRead) InBacklogRead(t time.Time) bool {
	return r.Settled && r.BacklogRead && !t.IsZero() && !t.Before(r.BacklogCoveredFrom) && t.Before(r.BacklogReadTo)
}

// ReachedBack reports whether the read covered everything from `from` to
// LookupTo: settled, and either not capped or capped only after reaching
// back to `from`. The legacy cloudtrail-events surface (R1b) asked it for
// the last lookupWindow before AS-400; LegacyReached now asks the cursor.
func (r TrailWindowRead) ReachedBack(from time.Time) bool {
	if !r.Settled {
		return false
	}
	if !r.CapHit {
		return !r.LookupFrom.After(from)
	}
	return !r.Oldest.IsZero() && r.Oldest.Before(from)
}

// TrailEvents is the read in its legacy shape.
func (r TrailWindowRead) TrailEvents() []TrailEvent {
	out := make([]TrailEvent, 0, len(r.Records))
	for _, rec := range r.Records {
		out = append(out, rec.Trail)
	}
	return out
}

// WithClock replaces the reader's clock (tests).
func (r *CloudTrailReader) WithClock(now func() time.Time) *CloudTrailReader {
	r.now = now
	return r
}

func (r *CloudTrailReader) clock() time.Time {
	if r.now != nil {
		return r.now().UTC()
	}
	return time.Now().UTC()
}

// ReadWindow reads one stream from its high-water mark, then its backlog (see
// the file comment). The error is the read's: a *TrailBacklogError (errors.Is
// ErrTooManyPages) when part of the readable history is still unread after it
// (Settled, Partial), the classified AWS error when the window's read failed
// (not Settled). What was read is returned either way.
//
// One budget per stream and read: the stream's cap plus trailBacklogPages.
// The window is read first, newest first; a window the budget does not finish
// becomes the backlog (merged with a stored one: the part between them that
// was read is read again later, and the caller dedupes by event id). Whatever
// budget the window leaves goes to the stored backlog's time slice, newest
// first, so the backlog shrinks from its recent end.
func (r *CloudTrailReader) ReadWindow(ctx context.Context, req TrailWindowRequest) (TrailWindowRead, error) {
	now := r.clock()
	read := TrailWindowRead{Stream: req.Stream, Since: req.Since.UTC(), LookupTo: now,
		BacklogFrom: req.BacklogFrom.UTC(), BacklogTo: req.BacklogTo.UTC()}
	if r.api == nil {
		return read, nil
	}

	limit := now.Add(-TrailLookbackLimit + trailLookbackMargin).Truncate(time.Second)
	switch {
	case read.Since.IsZero():
		read.WindowFrom = limit
	case read.Since.Before(limit):
		read.WindowFrom, read.Lapsed, read.LostTo = limit, true, limit
	default:
		read.WindowFrom = read.Since.Add(-TrailLateLookback)
		if read.WindowFrom.Before(limit) {
			read.WindowFrom = limit
		}
	}
	if floor := req.Floor.UTC().Truncate(time.Second); !req.Floor.IsZero() && floor.After(read.WindowFrom) {
		// Deliberately not read: not a gap, so not partial.
		read.WindowFrom, read.Lapsed, read.LostTo = floor, false, time.Time{}
	}
	read.ReadTo = now.Add(-TrailIngestDelay).Truncate(time.Second)
	if read.ReadTo.Before(read.WindowFrom) {
		read.ReadTo = read.WindowFrom
	}
	// The mark never moves back, though the window now starts before it.
	if !read.Since.IsZero() && read.ReadTo.Before(read.Since) && !read.Lapsed {
		read.ReadTo = read.Since
	}

	var attrs []cttypes.LookupAttribute
	budget := maxTrailPages + trailBacklogPages
	read.LookupFrom = read.WindowFrom
	switch req.Stream {
	case TrailStreamBedrock:
		budget = maxBedrockTrailPages + trailBacklogPages
		attrs = []cttypes.LookupAttribute{{
			AttributeKey:   cttypes.LookupAttributeKeyEventSource,
			AttributeValue: aws.String(agentruntime.SourceBedrock),
		}}
	default:
		// A first read still reaches back at least lookupWindow: R1b's action
		// evidence reads every reached cloudtrail-events surface as [scan -
		// 48 h, scan] (services/iga_gov_r1b_evidence.go). Events before
		// WindowFrom are evidence, never counted (Counts). From a mark the 48
		// hours are not read again (AS-400): the mark and its backlog say
		// whether they were read (LegacyReached), and reading them again every
		// scan spent a busy account's whole budget on events already read.
		if floor := now.Add(-lookupWindow); read.Since.IsZero() && floor.Before(read.LookupFrom) {
			read.LookupFrom = floor
		}
	}

	// 1. The window, newest first.
	win := r.lookupSlice(ctx, attrs, read.LookupFrom, now, budget)
	read.Records, read.Pages, read.Oldest = win.records, win.pages, win.oldest
	if win.err != nil {
		return read, win.err // not settled: claims nothing
	}
	read.Settled, read.CapHit = true, win.capped
	read.CoveredFrom = read.WindowFrom
	if read.CapHit {
		// The events at the oldest second read may straddle the cap: claim
		// only the seconds after it.
		frontier := read.ReadTo
		if !read.Oldest.IsZero() {
			frontier = read.Oldest.Truncate(time.Second).Add(time.Second)
		}
		if frontier.After(read.CoveredFrom) {
			read.CoveredFrom = frontier
		}
		if read.CoveredFrom.After(read.ReadTo) {
			read.CoveredFrom = read.ReadTo
		}
	}

	// 2. The backlog.
	bFrom, bTo, lapsedBefore := clampTrailBacklog(read.BacklogFrom, read.BacklogTo, limit, req.Floor)
	if !lapsedBefore.IsZero() {
		read.Lapsed = true
		lost := lapsedBefore
		if read.BacklogTo.Before(lost) {
			lost = read.BacklogTo
		}
		if lost.After(read.LostTo) {
			read.LostTo = lost
		}
	}
	var cause error
	switch {
	case read.CapHit:
		// The window's own gap is the backlog now; a stored one older than it
		// merges into it (one gap per cursor).
		read.RemainingFrom, read.RemainingTo = read.WindowFrom, read.CoveredFrom
		if bTo.After(bFrom) && bFrom.Before(read.RemainingFrom) {
			read.RemainingFrom = bFrom
		}
	case !bTo.After(bFrom):
		// No backlog: caught up.
	case budget-read.Pages <= 0:
		read.RemainingFrom, read.RemainingTo = bFrom, bTo
	default:
		back := r.lookupSlice(ctx, attrs, bFrom, bTo, budget-read.Pages)
		read.Records = append(read.Records, back.records...)
		read.BacklogPages = back.pages
		if back.err != nil {
			// Kept whole for the next read; what came back is still evidence,
			// never counted.
			cause = back.err
			read.RemainingFrom, read.RemainingTo = bFrom, bTo
			break
		}
		read.BacklogRead, read.BacklogReadFrom, read.BacklogReadTo, read.BacklogCoveredFrom = true, bFrom, bTo, bFrom
		if back.capped {
			frontier := bTo
			if !back.oldest.IsZero() {
				frontier = back.oldest.Truncate(time.Second).Add(time.Second)
			}
			if frontier.Before(bFrom) {
				frontier = bFrom
			}
			if frontier.After(bTo) {
				frontier = bTo
			}
			read.BacklogCoveredFrom = frontier
			read.RemainingFrom, read.RemainingTo = bFrom, frontier
		}
	}
	behind := read.RemainingTo.After(read.RemainingFrom)
	if !behind {
		read.RemainingFrom, read.RemainingTo = time.Time{}, time.Time{}
	}
	read.Partial = read.Lapsed || behind
	if behind {
		return read, &TrailBacklogError{Stream: req.Stream, Read: len(read.Records),
			From: read.RemainingFrom, To: read.RemainingTo, LapsedBefore: lapsedBefore, Cause: cause}
	}
	return read, nil
}

// clampTrailBacklog bounds a stored backlog [from, to) by the history floor
// (deliberately not read: dropped, not lapsed) and by the 90-day limit (what
// is before it can no longer be read: lapsedBefore is the limit). Zero times
// when nothing readable is left.
func clampTrailBacklog(from, to, limit, floor time.Time) (time.Time, time.Time, time.Time) {
	if from.IsZero() || !to.After(from) {
		return time.Time{}, time.Time{}, time.Time{}
	}
	if f := floor.UTC().Truncate(time.Second); !floor.IsZero() && f.After(from) {
		from = f
	}
	var lapsedBefore time.Time
	if from.Before(limit) {
		from, lapsedBefore = limit, limit
	}
	if !to.After(from) {
		return time.Time{}, time.Time{}, lapsedBefore
	}
	return from, to, lapsedBefore
}

// trailSlice is one time slice's pages.
type trailSlice struct {
	records []TrailRecord
	pages   int
	oldest  time.Time
	capped  bool
	err     error
}

// lookupSlice reads [from, to] newest first, at most budget pages. capped:
// the budget ran out with more to read; err: the read failed (classified).
func (r *CloudTrailReader) lookupSlice(ctx context.Context, attrs []cttypes.LookupAttribute, from, to time.Time, budget int) trailSlice {
	var s trailSlice
	in := &cloudtrail.LookupEventsInput{LookupAttributes: attrs, StartTime: aws.Time(from), EndTime: aws.Time(to)}
	for {
		if s.pages >= budget {
			s.capped = true
			return s
		}
		resp, err := r.api.LookupEvents(ctx, in)
		if err != nil {
			s.err = classify(err)
			return s
		}
		s.pages++
		for _, e := range resp.Events {
			rec := TrailRecordFrom(e)
			if t := rec.Event.EventTime; !t.IsZero() && (s.oldest.IsZero() || t.Before(s.oldest)) {
				s.oldest = t
			}
			s.records = append(s.records, rec)
		}
		if resp.NextToken == nil || *resp.NextToken == "" {
			return s
		}
		next := *in
		next.NextToken = resp.NextToken
		in = &next
	}
}

// MergeTrailRecords concatenates reads, keeping the first record of every
// event id (an event both passes returned is one event). Records with no
// event id cannot be matched and are all kept.
func MergeTrailRecords(reads ...[]TrailRecord) []TrailRecord {
	seen := map[string]bool{}
	var out []TrailRecord
	for _, recs := range reads {
		for _, rec := range recs {
			id := rec.Event.EventID
			if id == "" {
				id = rec.Trail.EventID
			}
			if id != "" {
				if seen[id] {
					continue
				}
				seen[id] = true
			}
			out = append(out, rec)
		}
	}
	return out
}

// TrailRecordFrom normalises one LookupEvents result into both shapes.
func TrailRecordFrom(e cttypes.Event) TrailRecord {
	raw := aws.ToString(e.CloudTrailEvent)
	trail := trailEventFrom(e)
	return TrailRecord{Trail: trail, Event: normaliseTrailEvent(e, raw, trail), Tokens: tokensFromRecord(raw)}
}

// normaliseTrailEvent parses the CloudTrailEvent JSON through
// agentruntime.ParseCloudTrailRecord, filling what the record omits from
// LookupEvents' own typed fields (a record CloudTrail writes always carries
// them; a truncated or test record may not). A record that is not JSON at all
// still yields an Event with the typed fields and no identity: it can be
// dispatched, never attributed.
func normaliseTrailEvent(e cttypes.Event, raw string, trail TrailEvent) agentruntime.Event {
	ev, err := agentruntime.ParseCloudTrailRecord([]byte(raw))
	if err != nil {
		var m map[string]json.RawMessage
		if json.Unmarshal([]byte(raw), &m) == nil && m != nil {
			fill := func(key, val string) {
				if _, ok := m[key]; !ok && val != "" {
					b, _ := json.Marshal(val)
					m[key] = b
				}
			}
			fill("eventID", aws.ToString(e.EventId))
			fill("eventName", aws.ToString(e.EventName))
			fill("eventSource", aws.ToString(e.EventSource))
			if e.EventTime != nil {
				fill("eventTime", e.EventTime.UTC().Format(time.RFC3339))
			}
			if b, merr := json.Marshal(m); merr == nil {
				ev, err = agentruntime.ParseCloudTrailRecord(b)
			}
		}
	}
	if err != nil {
		ev = agentruntime.Event{}
	}
	if ev.EventID == "" {
		ev.EventID = aws.ToString(e.EventId)
	}
	if ev.EventName == "" {
		ev.EventName = aws.ToString(e.EventName)
	}
	if ev.EventSource == "" {
		ev.EventSource = aws.ToString(e.EventSource)
	}
	if ev.EventTime.IsZero() && e.EventTime != nil {
		ev.EventTime = e.EventTime.UTC()
	}
	if ev.ErrorCode == "" && trail.ErrorCode != "" {
		ev.ErrorCode = trail.ErrorCode
		ev.AuthorizationDenied = AuthorizationErrorCodes[trail.ErrorCode]
	}
	return ev
}

// tokenSections are the parts of a record token counts are read from, in
// order. UNVERIFIED against a lab call (spec §5.1): Bedrock's
// stream-completion records and InvokeModel/Converse records are documented
// to carry usage in additionalEventData / serviceEventDetails /
// responseElements under these names, but no recorded fixture confirms it.
// A record stating none contributes 0, never a guess.
var tokenSections = []string{"serviceEventDetails", "additionalEventData", "responseElements"}

// tokensFromRecord is the token count one record states: totalTokens, else
// inputTokens + outputTokens (or the *TokenCount forms), at most three
// levels into the first section that states any. 0 when none does.
func tokensFromRecord(raw string) int64 {
	if raw == "" || !strings.Contains(raw, "oken") {
		return 0
	}
	var rec map[string]json.RawMessage
	if json.Unmarshal([]byte(raw), &rec) != nil {
		return 0
	}
	for _, section := range tokenSections {
		var v any
		if b, ok := rec[section]; !ok || json.Unmarshal(b, &v) != nil {
			continue
		}
		if n, ok := tokensIn(v, 0); ok {
			return n
		}
	}
	return 0
}

func tokensIn(v any, depth int) (int64, bool) {
	obj, ok := v.(map[string]any)
	if !ok || depth > 3 {
		return 0, false
	}
	num := func(keys ...string) (int64, bool) {
		for _, k := range keys {
			if f, ok := obj[k].(float64); ok && f >= 0 {
				return int64(f), true
			}
		}
		return 0, false
	}
	if n, ok := num("totalTokens", "totalTokenCount"); ok {
		return n, true
	}
	in, okIn := num("inputTokens", "inputTokenCount")
	out, okOut := num("outputTokens", "outputTokenCount")
	if okIn || okOut {
		return in + out, true
	}
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys) // deterministic when two nested objects state counts
	for _, k := range keys {
		if n, ok := tokensIn(obj[k], depth+1); ok {
			return n, true
		}
	}
	return 0, false
}

// TrailLegacyWindow is the window the cloudtrail-events surface has always
// spoken for, and the one R1b reads it as: the last 48 hours of the general
// pass.
const TrailLegacyWindow = lookupWindow

// LegacyReached reports whether the last TrailLegacyWindow is read whole: the
// read settled and no backlog remains inside it. A first read reached back to
// it itself (LookupFrom); from a mark, what is before the window was read by
// earlier reads, whose gaps are the backlog this read was handed and read or
// kept (AS-400), so only the remaining backlog can leave a hole in it.
func (r TrailWindowRead) LegacyReached() bool {
	if !r.Settled {
		return false
	}
	return !(r.Behind() && r.RemainingTo.After(r.LookupTo.Add(-lookupWindow)))
}

// LegacyCount is the number of events read from the last TrailLegacyWindow:
// the cloudtrail-events surface's count.
func (r TrailWindowRead) LegacyCount() int {
	from := r.LookupTo.Add(-lookupWindow)
	n := 0
	for _, rec := range r.Records {
		if !rec.Event.EventTime.Before(from) {
			n++
		}
	}
	return n
}
