package detect

import (
	"bytes"
	"encoding/json"
	"sort"
	"time"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

// N1 (PR #114 review §2 "Detection"): the window rules evaluate by EVENT
// time, not by arrival, remember the events that fed them, and are bounded by
// count and size instead of being wiped.
//
// DECISION N1-1 (arrival order). Each window rule keeps the events it saw as
// Entries (event time in unix milliseconds, the rule's item, the event id),
// sorted by event time. A new event is inserted where its time puts it, and
// the rule asks whether SOME window of the rule's length that contains the
// event now holds the pattern and did not before the event (crossing). So a
// poll event that arrives after the stream's, but happened earlier, completes
// the window it belongs to. A window that already held the pattern before the
// event does not fire again (the alert dedupe extends the open alert with the
// event anyway when it fires for another reason). Idempotency stays the
// caller's: an event id is evaluated once (agent_alert_event_seen) under the
// per-identity lock; an entry with the same event id and item is never added
// twice.
//
// DECISION N1-2 (window size). Every list keeps at most MaxWindowEntries
// entries (the oldest dropped first) and entries older than the caller's keep
// (24 h) are pruned; Bound then drops the oldest entries, across lists, until
// the window fits WindowBudget bytes as stored (agent_detect_state.state is
// bounded at 16384 bytes of jsonb, which takes more room than the JSON text). A window is never wiped: its scalar state and its newest
// entries always survive. A rule threshold above what a list holds counts the
// newest MaxWindowEntries entries only.
//
// DECISION N1-3 (evidence cited). A finding cites the events that made it
// fire (Finding.Cites, at most MaxCites, the newest kept): the sweep cites its
// refusals in the window, the secret sweep its listing and reads, write-delete
// its PutObject and DeleteObject, R-RHYTHM the calls of its cycles,
// R-MODEL-THEN-ACT the model call and the action, D5 its denials in the
// window, R-FAST-PIVOT the issuing call when the chain knows it. The caller
// turns each cited id into an evidence reference on the alert.

// Entry is one event a window rule remembers.
type Entry struct {
	T  int64  `json:"t"`           // event time, unix milliseconds
	K  string `json:"k,omitempty"` // the rule's item: a service, a hashed secret or object
	ID string `json:"i,omitempty"` // the event id
}

// Cite is one event a finding cites.
type Cite struct {
	EventID string
	Time    time.Time
}

// Bounds of the windows and citations.
const (
	MaxWindowEntries = 128
	MaxCites         = 50
	// WindowBudget is the largest size a window is stored as (bytes of jsonb,
	// storedSize), under agent_detect_state's 16384.
	WindowBudget = 16000
	// maxRhythmCalls is R-RHYTHM's call list (n cycles of bursts of up to 14
	// calls, ARTEX's published shape, fit).
	maxRhythmCalls = 96
)

func entryOf(e agentruntime.Event, at time.Time, k string) Entry {
	return Entry{T: at.UnixMilli(), K: k, ID: e.EventID}
}

// insertEntry adds en in event-time order; an entry with the same event id
// and item is not added twice.
func insertEntry(list []Entry, en Entry) []Entry {
	for _, x := range list {
		if en.ID != "" && x.ID == en.ID && x.K == en.K {
			return list
		}
	}
	i := sort.Search(len(list), func(i int) bool { return list[i].T > en.T })
	list = append(list, Entry{})
	copy(list[i+1:], list[i:])
	list[i] = en
	return list
}

// capEntries keeps the newest max entries.
func capEntries(list []Entry, max int) []Entry {
	if len(list) <= max {
		return list
	}
	return append([]Entry(nil), list[len(list)-max:]...)
}

// insertPlace is insertEntry for Window.Places: of one item's entries, one
// with a neighbour of the same item on each side, no more than two
// SessionPlacesWindows apart, is dropped. Every moment within the window of a
// dropped entry is still within the window of one that is kept.
func insertPlace(list []Entry, en Entry) []Entry {
	list = insertEntry(list, en)
	var same []int
	for i, x := range list {
		if x.K == en.K {
			same = append(same, i)
		}
	}
	drop := map[int]bool{}
	last := 0 // index in same of the last entry kept
	for j := 1; j+1 < len(same); j++ {
		if list[same[j+1]].T-list[same[last]].T <= 2*SessionPlacesWindow.Milliseconds() {
			drop[same[j]] = true
		} else {
			last = j
		}
	}
	kept := list[:0]
	for i, x := range list {
		if !drop[i] {
			kept = append(kept, x)
		}
	}
	return kept
}

// span is the entries with lo <= T <= hi.
func span(list []Entry, lo, hi int64) []Entry {
	var out []Entry
	for _, x := range list {
		if x.T >= lo && x.T <= hi {
			out = append(out, x)
		}
	}
	return out
}

// distinctKeys are the sorted distinct items of entries.
func distinctKeys(list []Entry) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range list {
		if !seen[x.K] {
			seen[x.K] = true
			out = append(out, x.K)
		}
	}
	sort.Strings(out)
	return out
}

// crossing reports whether adding en (already in list) completed a window:
// some span [s, s+win] containing en.T holds at least n distinct items with
// en and fewer without it, while no span containing en.T held n before it.
// in is the first such span's entries.
func crossing(list []Entry, en Entry, win int64, n int) (in []Entry, ok bool) {
	for _, s := range list {
		if s.T > en.T || en.T-s.T > win {
			continue
		}
		sp := span(list, s.T, s.T+win)
		keys := map[string]int{}
		for _, x := range sp {
			keys[x.K]++
		}
		after, before := len(keys), len(keys)
		if keys[en.K] == 1 {
			before--
		}
		if before >= n {
			return nil, false
		}
		if after >= n && in == nil {
			in = sp
		}
	}
	return in, in != nil
}

// cite records entries as the events finding id cites.
func (r *ruleRun) cite(id ID, entries ...Entry) {
	if r.cites == nil {
		r.cites = map[ID][]Cite{}
	}
	seen := map[string]bool{}
	for _, c := range r.cites[id] {
		seen[c.EventID] = true
	}
	for _, x := range entries {
		if x.ID == "" || seen[x.ID] {
			continue
		}
		seen[x.ID] = true
		r.cites[id] = append(r.cites[id], Cite{EventID: x.ID, Time: time.UnixMilli(x.T).UTC()})
	}
	if c := r.cites[id]; len(c) > MaxCites {
		sort.SliceStable(c, func(i, j int) bool { return c[i].Time.Before(c[j].Time) })
		r.cites[id] = append([]Cite(nil), c[len(c)-MaxCites:]...)
	}
}

// citeEvent records the event under evaluation as cited by id.
func (r *ruleRun) citeEvent(id ID) { r.cite(id, entryOf(r.e, r.at, "")) }

// attachCites copies the rule run's citations onto the findings.
func (r *ruleRun) attachCites(out []Finding) {
	for i := range out {
		if c, ok := r.cites[out[i].Detection]; ok {
			out[i].Cites = append([]Cite(nil), c...)
			sort.SliceStable(out[i].Cites, func(a, b int) bool { return out[i].Cites[a].Time.Before(out[i].Cites[b].Time) })
		}
	}
}

// upgrade turns a window stored before N1 (one timestamp per item, unix
// seconds) into entries without event ids.
func (w *Window) upgrade() {
	for s, t := range w.Denied {
		w.Refused = insertEntry(w.Refused, Entry{T: t * 1000, K: s})
	}
	for h, t := range w.Reads {
		w.Secrets = insertEntry(w.Secrets, Entry{T: t * 1000, K: h})
	}
	if w.ListAt > 0 && len(w.Lists) == 0 {
		w.Lists = []Entry{{T: w.ListAt * 1000}}
	}
	for h, t := range w.Puts {
		w.Objects = insertEntry(w.Objects, Entry{T: t * 1000, K: "p:" + h})
	}
	w.Denied, w.Reads, w.Puts = nil, nil, nil
}

func (w *Window) lists() []*[]Entry {
	return []*[]Entry{&w.Refused, &w.Lists, &w.Secrets, &w.Objects, &w.Calls, &w.Denials, &w.Places}
}

// pruneEntries drops entries older than cut (unix seconds).
func (w *Window) pruneEntries(cut int64) {
	for _, l := range w.lists() {
		kept := (*l)[:0]
		for _, x := range *l {
			if x.T >= cut*1000 {
				kept = append(kept, x)
			}
		}
		if len(kept) == 0 {
			*l = nil
		} else {
			*l = kept
		}
	}
}

// storedSize is the most bytes PostgreSQL stores a JSON document in as jsonb
// (pg_column_size, uncompressed): a 4-byte length, and per container a 4-byte
// header with 4 bytes for each element, key and value. Strings take their
// bytes; a number is a numeric (6 bytes and 2 per 4 decimal digits); numbers
// and containers are aligned to 4 bytes, counted here as the full 3.
func storedSize(raw []byte) int {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return len(raw)
	}
	return 4 + jsonbSize(v)
}

func jsonbSize(v any) int {
	switch x := v.(type) {
	case string:
		return len(x)
	case json.Number:
		return 3 + 6 + 2*(len(x)/4+2)
	case []any:
		n := 3 + 4 + 4*len(x)
		for _, e := range x {
			n += jsonbSize(e)
		}
		return n
	case map[string]any:
		n := 3 + 4 + 8*len(x)
		for k, e := range x {
			n += len(k) + jsonbSize(e)
		}
		return n
	}
	return 0 // null, true, false: held in the 4 bytes counted above
}

// Bound caps every list at MaxWindowEntries and then drops the oldest entries
// across lists until the window is stored in at most maxBytes (DECISION N1-2).
// R-KEY-NEW-PLACE's attempt map (Window.Tried, F2-4) is trimmed with the
// legacy maps: an attempt dropped here may raise the rule once more.
// It returns how many entries it dropped; the scalar state is never dropped.
func (w *Window) Bound(maxBytes int) int {
	dropped := 0
	for _, l := range w.lists() {
		if n := len(*l); n > MaxWindowEntries {
			dropped += n - MaxWindowEntries
			*l = capEntries(*l, MaxWindowEntries)
		}
	}
	for i := 0; i < 64; i++ {
		raw, err := json.Marshal(w)
		if err != nil || storedSize(raw) <= maxBytes {
			return dropped
		}
		var ts []int64
		for _, l := range w.lists() {
			for _, x := range *l {
				ts = append(ts, x.T)
			}
		}
		for _, m := range []map[string]int64{w.Denied, w.Reads, w.Puts, w.Tried} {
			for _, t := range m {
				ts = append(ts, t*1000)
			}
		}
		if len(ts) == 0 {
			return dropped
		}
		sort.Slice(ts, func(a, b int) bool { return ts[a] < ts[b] })
		k := len(ts) / 8
		if k < 1 {
			k = 1
		}
		// Entries as old as the cut go only as far as k: CloudTrail's times are
		// whole seconds, so a burst can share one.
		cut, ties := ts[k-1], 0
		for i := k - 1; i >= 0 && ts[i] == cut; i-- {
			ties++
		}
		drop := func(t int64) bool {
			if t != cut {
				return t < cut
			}
			ties--
			return ties >= 0
		}
		for _, l := range w.lists() {
			kept := (*l)[:0]
			for _, x := range *l {
				if drop(x.T) {
					dropped++
				} else {
					kept = append(kept, x)
				}
			}
			*l = kept
		}
		for _, m := range []map[string]int64{w.Denied, w.Reads, w.Puts, w.Tried} {
			for key, t := range m {
				if drop(t * 1000) {
					delete(m, key)
					dropped++
				}
			}
		}
	}
	return dropped
}

/* ------------------------------------------------------------------------- */
/*                                  R-RHYTHM                                  */
/* ------------------------------------------------------------------------- */

// Rhythm's shape (SPEC-authsec-iga-backend §3 and §6.5.3): calls at most
// rhythmBurstGap apart form a burst (ONE call is a burst: ARTEX's 48 s
// polling is one call per cycle); the pause between two bursts (end of one
// to start of the next) counts when it is 20-60 s; n consecutive counted
// pauses whose spread (longest - shortest) is at most rhythmSpread are n
// cycles.
const (
	rhythmBurstGap = 2000
	rhythmPauseMin = 20000
	rhythmPauseMax = 60000
	rhythmSpread   = 10000
)

type rhythmBurst struct{ first, last int }

// rhythmRun finds n or more regular cycles among calls (sorted by time) whose
// bursts include the call at time t. It returns the calls of those cycles and
// the pauses (ms), or nil.
func rhythmRun(calls []Entry, t int64, n int) ([]Entry, []int64) {
	if len(calls) < 2 || n < 1 {
		return nil, nil
	}
	var bs []rhythmBurst
	for i, c := range calls {
		if len(bs) > 0 && c.T-calls[bs[len(bs)-1].last].T <= rhythmBurstGap {
			bs[len(bs)-1].last = i
			continue
		}
		bs = append(bs, rhythmBurst{first: i, last: i})
	}
	pause := func(i int) int64 { return calls[bs[i+1].first].T - calls[bs[i].last].T }
	// The burst that holds t.
	at := -1
	for i, b := range bs {
		if calls[b.first].T <= t && t <= calls[b.last].T {
			at = i
		}
	}
	if at < 0 {
		return nil, nil
	}
	for i := 0; i+1 < len(bs); i++ {
		lo, hi := int64(1<<62), int64(-1)
		j := i
		for ; j+1 < len(bs); j++ {
			p := pause(j)
			if p < rhythmPauseMin || p > rhythmPauseMax {
				break
			}
			nlo, nhi := lo, hi
			if p < nlo {
				nlo = p
			}
			if p > nhi {
				nhi = p
			}
			if nhi-nlo > rhythmSpread {
				break
			}
			lo, hi = nlo, nhi
		}
		// Pauses i..j-1 are regular: bursts i..j are j-i cycles.
		if j-i >= n && i <= at && at <= j {
			var ps []int64
			for k := i; k < j; k++ {
				ps = append(ps, pause(k))
			}
			return append([]Entry(nil), calls[bs[i].first:bs[j].last+1]...), ps
		}
	}
	return nil, nil
}
