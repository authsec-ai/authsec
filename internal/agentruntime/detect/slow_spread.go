package detect

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// R-SLOW-SPREAD reads weeks of stored events, not one event: the sweeps and
// bursts above look at minutes, so somebody who tries one more service a day
// passes under them. services/agent_slow_spread.go runs it daily; Evaluate
// never raises it.
const (
	// SlowSpreadWindow is the stretch the new services are counted in.
	SlowSpreadWindow = 14 * 24 * time.Hour
	// SlowSpreadHistory is what comes before the window: a service first used
	// in it, or earlier than the read, is not new.
	SlowSpreadHistory = 30 * 24 * time.Hour
	// SlowSpreadServices is how many new services make a finding, and
	// SlowSpreadDays over how many different days (UTC) they must have come.
	// One day counts for SlowSpreadPerDay at most: a deployment brings several
	// at once.
	SlowSpreadServices = 6
	SlowSpreadDays     = 3
	SlowSpreadPerDay   = 3
)

// ServiceFirst is when an identity first called a service (succeeded or
// refused), as far back as the history read goes.
type ServiceFirst struct {
	Service string // the event source
	First   time.Time
}

// SlowSpread returns the services an identity started to call in the window
// before now, oldest first, when they are a slow spread; else nil. since is
// the last event an earlier alert of the rule counted (zero: none): each alert
// needs new services of its own.
//
// It says nothing about an identity whose own history does not reach a
// window's length before the window (what is new for it is not known), nor
// about one that kept picking up services before (half as many or more in the
// window before): a person or a tool that always tries something else.
func SlowSpread(firsts []ServiceFirst, now, since time.Time) []ServiceFirst {
	start := now.Add(-SlowSpreadWindow)
	before := start.Add(-SlowSpreadWindow)
	var fresh []ServiceFirst
	days := map[string]int{}
	known, earlier, counted := false, 0, 0
	for _, f := range firsts {
		switch {
		case f.First.After(now):
		case !f.First.Before(start):
			if f.First.After(since) {
				fresh = append(fresh, f)
				d := f.First.UTC().Format("2006-01-02")
				if days[d]++; days[d] <= SlowSpreadPerDay {
					counted++
				}
			}
		case !f.First.Before(before):
			earlier++
		default:
			known = true
		}
	}
	if !known || 2*earlier >= SlowSpreadServices || counted < SlowSpreadServices || len(days) < SlowSpreadDays {
		return nil
	}
	sort.Slice(fresh, func(i, j int) bool {
		if !fresh[i].First.Equal(fresh[j].First) {
			return fresh[i].First.Before(fresh[j].First)
		}
		return fresh[i].Service < fresh[j].Service
	})
	return fresh
}

// SlowSpreadVerb is what the identity had not done in service before. Only
// AWS's history has the reads too.
func SlowSpreadVerb(service string) string {
	if strings.HasPrefix(service, "azure:") || strings.HasPrefix(service, "gcp:") {
		return "changed"
	}
	return "called"
}

// SlowSpreadDetail is the finding's detail for what SlowSpread returned.
func SlowSpreadDetail(fresh []ServiceFirst) string {
	names := make([]string, 0, len(fresh))
	for _, f := range fresh {
		names = append(names, strings.NewReplacer("azure:", "", "gcp:", "", ".googleapis.com", "").Replace(strings.TrimSuffix(f.Service, ".amazonaws.com")))
	}
	more := ""
	if len(names) > 20 {
		more, names = fmt.Sprintf(" and %d more", len(names)-20), names[:20]
	}
	// Calendar days (UTC), as they are counted.
	day := func(t time.Time) time.Time { return t.UTC().Truncate(24 * time.Hour) }
	days := int(day(fresh[len(fresh)-1].First).Sub(day(fresh[0].First))/(24*time.Hour)) + 1
	return fmt.Sprintf("%d services not %s in the 30 days before, one after another over %d days: %s%s", len(fresh), SlowSpreadVerb(fresh[0].Service), days, strings.Join(names, ", "), more)
}
