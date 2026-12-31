package awsdiscovery

import (
	"context"
	"sort"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
)

// TrailEventRef names one event an earlier read returned.
type TrailEventRef struct {
	ID   string
	Time time.Time
}

// TrailRefsRead is what ReadEvents got. An event in neither list was not
// reached: the budget ran out, or Err stopped the read.
type TrailRefsRead struct {
	Records []TrailRecord
	Gone    []string // asked for, and CloudTrail did not return it
	Pages   int
	Err     error
}

// trailRefsGap is how far apart two events may be and still be read together.
const trailRefsGap = 5 * time.Minute

// ReadEvents reads named events again, in at most budget pages. Events close
// in time are read as one time slice while that costs no more than asking for
// each by its id, which is what the rest get. The groups are read in the order
// their first event has in want.
func (r *CloudTrailReader) ReadEvents(ctx context.Context, want []TrailEventRef, budget int) TrailRefsRead {
	var out TrailRefsRead
	for _, group := range trailRefGroups(want) {
		missing := map[string]bool{}
		for _, ref := range group {
			missing[ref.ID] = true
		}
		take := func(s trailSlice) {
			out.Pages += s.pages
			for _, rec := range s.records {
				if missing[rec.Event.EventID] {
					delete(missing, rec.Event.EventID)
					out.Records = append(out.Records, rec)
				}
			}
		}
		whole := false
		if n := min(len(group), budget-out.Pages); len(group) > 1 && n > 0 {
			s := r.lookupSlice(ctx, nil, group[0].Time.Add(-time.Second), group[len(group)-1].Time.Add(time.Second), n)
			take(s)
			if s.err != nil {
				out.Err = s.err
				return out
			}
			whole = !s.capped
		}
		for _, ref := range group {
			if !missing[ref.ID] {
				continue
			}
			if !whole {
				if out.Pages >= budget {
					return out
				}
				s := r.lookupSlice(ctx, []cttypes.LookupAttribute{{AttributeKey: cttypes.LookupAttributeKeyEventId, AttributeValue: aws.String(ref.ID)}},
					ref.Time.Add(-time.Second), ref.Time.Add(time.Second), 1)
				take(s)
				if s.err != nil {
					out.Err = s.err
					return out
				}
				if !missing[ref.ID] || s.capped {
					continue
				}
			}
			out.Gone = append(out.Gone, ref.ID)
		}
	}
	return out
}

// trailRefGroups splits want into runs of events at most trailRefsGap apart,
// each oldest first, in the order want first names one of them.
func trailRefGroups(want []TrailEventRef) [][]TrailEventRef {
	first := make(map[string]int, len(want))
	refs := make([]TrailEventRef, 0, len(want))
	for i, ref := range want {
		if _, dup := first[ref.ID]; !dup {
			first[ref.ID] = i
			refs = append(refs, ref)
		}
	}
	sort.SliceStable(refs, func(i, j int) bool { return refs[i].Time.Before(refs[j].Time) })
	var groups [][]TrailEventRef
	for i, ref := range refs {
		if i == 0 || ref.Time.Sub(refs[i-1].Time) > trailRefsGap {
			groups = append(groups, nil)
		}
		groups[len(groups)-1] = append(groups[len(groups)-1], ref)
	}
	rank := func(g []TrailEventRef) int {
		best := first[g[0].ID]
		for _, ref := range g[1:] {
			best = min(best, first[ref.ID])
		}
		return best
	}
	sort.SliceStable(groups, func(i, j int) bool { return rank(groups[i]) < rank(groups[j]) })
	return groups
}
