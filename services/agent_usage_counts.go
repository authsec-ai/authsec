package services

import (
	"time"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

// How an identity's model calls are counted (agent_runtime_evidence.go stores
// them; agent_inventory_aws.go serves them).
//
// `errors` is every failed call AWS did not refuse for authorization, as it
// always was, throttles included. errorSplit says how many of those were
// throttled, for the records counted since the split is kept. Errors counted
// before cannot be divided: CloudTrail's records are not stored with the
// counts, so they stay "not divided", never "not throttled".

// errorSplit is how a count of errors divides. It is stored beside the count
// (the document's and each day's).
type errorSplit struct {
	// Throttled is nil in counts written before the split was kept.
	Throttled *int `json:"throttled,omitempty"`
	// Unsplit are the errors counted before the split was kept.
	Unsplit int `json:"errors_unsplit,omitempty"`
}

// of is the split of errors: throttled ones, and those that can't be divided.
func (s errorSplit) of(errors int) (throttled, unsplit int) {
	if s.Throttled == nil {
		return 0, errors
	}
	return *s.Throttled, s.Unsplit
}

// plus is the split of errors + more. The result never shares a pointer.
func (s errorSplit) plus(errors int, o errorSplit, more int) errorSplit {
	if errors+more == 0 {
		return errorSplit{}
	}
	t1, u1 := s.of(errors)
	t2, u2 := o.of(more)
	t := t1 + t2
	return errorSplit{Throttled: &t, Unsplit: u1 + u2}
}

// count adds one classified error to a split that so far divides `errors`.
func (s errorSplit) count(errors int, throttled bool) errorSplit {
	n := 0
	if throttled {
		n = 1
	}
	return s.plus(errors, errorSplit{Throttled: &n}, 1)
}

// add adds o to b.
func (b *modelCallDayBucket) add(o *modelCallDayBucket) {
	b.errorSplit = b.errorSplit.plus(b.Errors, o.errorSplit, o.Errors)
	b.Calls += o.Calls
	b.Errors += o.Errors
	b.Denied += o.Denied
	b.Interactive += o.Interactive
	b.OffAWS += o.OffAWS
	b.Models = mergeModelCallCounts(b.Models, o.Models)
	b.OtherServices = mergeModelCallCounts(b.OtherServices, o.OtherServices)
}

func (b *modelCallDayBucket) attempts() int { return b.Calls + b.Errors + b.Denied }

// totals is the document's cumulative evidence as one bucket (its own maps).
func (d modelCallDoc) totals() modelCallDayBucket {
	var b modelCallDayBucket
	b.add(&modelCallDayBucket{Calls: d.Calls, Errors: d.Errors, Denied: d.Denied, errorSplit: d.errorSplit,
		Interactive: d.Interactive, OffAWS: d.OffAWS, Models: d.Models, OtherServices: d.OtherServices})
	return b
}

// How far a windowed count can be trusted.
const (
	usageAsRecorded = "as_recorded"
	// usageCorrected: the stored days held more than the identity's total;
	// every recorded call lies in the window, so the total was used.
	usageCorrected = "corrected"
	// usageMayBeHigh: the stored days hold more than the total and part of the
	// history lies before the window, so which days are too high is unknown.
	usageMayBeHigh = "may_be_high"
	// usageAtLeast: the record holds no days, so only the newest call is known
	// to lie in the window.
	usageAtLeast = "at_least"
)

// usageWindow is an identity's evidence over the last AgentRuntimeWindowDays
// UTC days.
type usageWindow struct {
	From, To time.Time
	Counts   modelCallDayBucket
	State    string
	// Stored is the number of attempts the stored days add up to; Excess is how
	// many more attempts all stored days hold than the identity's total.
	Stored, Excess int
}

// windowCounts sums the days in the window and bounds them by the totals.
//
// An older release counted an identity's first records twice in the days, not
// in the totals. The total is therefore the bound: no window holds more calls
// than were ever recorded. When the first call is inside the window the whole
// history is, so the count is the total exactly. When it is not, the count is
// only capped, and may_be_high says the days are known to hold too many: which
// of them does is not recorded, so it is not guessed. Pure.
func (d modelCallDoc) windowCounts(now time.Time) usageWindow {
	today := now.UTC().Truncate(24 * time.Hour)
	w := usageWindow{From: today.AddDate(0, 0, -(AgentRuntimeWindowDays - 1)), To: now.UTC(), State: usageAsRecorded}
	days := d.Days
	if len(days) == 0 {
		days = d.legacyDays(now)
	}
	cutoff := modelCallDayKey(w.From)
	all := 0
	for day, b := range days {
		if b == nil {
			continue
		}
		all += b.attempts()
		if day >= cutoff {
			w.Counts.add(b)
		}
	}
	total := d.totals()
	w.Stored = w.Counts.attempts()
	w.Excess = max(0, all-total.attempts())
	other := capCounts(w.Counts.OtherServices, total.OtherServices)
	if d.FirstCallAt != nil && modelCallDayKey(*d.FirstCallAt) >= cutoff {
		if w.Counts.Calls != total.Calls || w.Counts.Errors != total.Errors || w.Counts.Denied != total.Denied {
			w.State = usageCorrected
		}
		w.Counts = total
		// Other services may have been called before the first model call.
		w.Counts.OtherServices = other
		return w
	}
	switch {
	case w.Stored == 0:
	case len(d.Days) == 0:
		w.State = usageAtLeast
	case w.Excess > 0:
		w.State = usageMayBeHigh
	}
	w.Counts.OtherServices = other
	w.Counts.capAt(&total)
	return w
}

// capAt lowers every model-call count of b to the total's.
func (b *modelCallDayBucket) capAt(total *modelCallDayBucket) {
	errors := min(b.Errors, total.Errors)
	if t, u := b.errorSplit.of(b.Errors); errors > 0 {
		// Errors over the cap are taken from the undivided ones first: dividing
		// them is the claim that needs evidence.
		tt, _ := total.errorSplit.of(total.Errors)
		t = min(t, tt, errors)
		b.errorSplit = errorSplit{Throttled: &t, Unsplit: min(u, errors-t)}
	} else {
		b.errorSplit = errorSplit{}
	}
	b.Calls, b.Errors, b.Denied = min(b.Calls, total.Calls), errors, min(b.Denied, total.Denied)
	b.Interactive, b.OffAWS = min(b.Interactive, total.Interactive), min(b.OffAWS, total.OffAWS)
	b.Models = capCounts(b.Models, total.Models)
}

// capCounts is counts with each key lowered to its total (a new map).
func capCounts(counts, total map[string]int) map[string]int {
	var out map[string]int
	for k, n := range counts {
		if n = min(n, total[k]); n > 0 {
			out = addModelCallCount(out, k, n)
		}
	}
	return out
}

// windowedUsage is the document's evidence over the last
// AgentRuntimeWindowDays days up to now (windowCounts), with the cumulative
// fields (tokens, first/last call, coverage, session names) kept. Pure.
func (d modelCallDoc) windowedUsage(now time.Time) agentruntime.ModelCallUsage {
	u, c := d.ModelCallUsage, d.windowCounts(now).Counts
	u.Calls, u.Errors, u.Denied = c.Calls, c.Errors, c.Denied
	u.Interactive, u.OffAWS = c.Interactive, c.OffAWS
	u.Models, u.OtherServices = c.Models, c.OtherServices
	return u
}
