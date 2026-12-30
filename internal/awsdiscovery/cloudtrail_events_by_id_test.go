package awsdiscovery

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
)

func TestReadEventsAgain(t *testing.T) {
	at := func(minutes int) time.Time { return windowNow.Add(time.Duration(minutes) * time.Minute) }
	ref := func(id string, minutes int) TrailEventRef { return TrailEventRef{ID: id, Time: at(minutes)} }
	near := []cttypes.Event{trailEvt("a", "s3.amazonaws.com", "GetObject", at(-600), nil), trailEvt("b", "s3.amazonaws.com", "GetObject", at(-598), nil),
		trailEvt("not-asked", "s3.amazonaws.com", "GetObject", at(-599), nil)}
	far := trailEvt("c", "s3.amazonaws.com", "GetObject", at(-100), nil)
	busy := slices.Clone(near)
	for range 20 {
		busy = append(busy, trailEvt("other", "s3.amazonaws.com", "GetObject", at(-599), nil))
	}
	for name, c := range map[string]struct {
		api    *windowTrail
		want   []TrailEventRef
		budget int
		got    []string
		gone   []string
		calls  int // and pages, unless one failed
		failed bool
	}{
		"nothing to read": {&windowTrail{}, nil, 9, nil, nil, 0, false},
		// a and b are one slice, which CloudTrail returns newest first; c is asked for on its own.
		"close ones are one read": {&windowTrail{events: append(slices.Clone(near), far)}, []TrailEventRef{ref("c", -100), ref("a", -600), ref("b", -598)},
			9, []string{"c", "b", "a"}, nil, 2, false},
		// The slice holds more pages than events asked for: each by its id.
		"a busy slice":      {&windowTrail{events: busy, pageSize: 5}, []TrailEventRef{ref("a", -600), ref("b", -598)}, 9, []string{"b", "a"}, nil, 3, false},
		"no longer there":   {&windowTrail{events: near}, []TrailEventRef{ref("a", -600), ref("x", -599), ref("y", -100)}, 9, []string{"a"}, []string{"x", "y"}, 2, false},
		"the budget is out": {&windowTrail{events: append(slices.Clone(near), far)}, []TrailEventRef{ref("c", -100), ref("a", -600)}, 1, []string{"c"}, nil, 1, false},
		"asked twice":       {&windowTrail{events: near}, []TrailEventRef{ref("a", -600), ref("a", -600)}, 9, []string{"a"}, nil, 1, false},
		"the read fails": {&windowTrail{events: append(slices.Clone(near), far), err: errors.New("throttled"), failFrom: 2},
			[]TrailEventRef{ref("c", -100), ref("a", -600)}, 9, []string{"c"}, nil, 2, true},
	} {
		out := readerAt(c.api).ReadEvents(context.Background(), c.want, c.budget)
		var got []string
		for _, r := range out.Records {
			got = append(got, r.Event.EventID)
		}
		pages := c.calls
		if c.failed {
			pages--
		}
		if !slices.Equal(got, c.got) || !slices.Equal(out.Gone, c.gone) || len(c.api.inputs) != c.calls || out.Pages != pages || (out.Err != nil) != c.failed {
			t.Errorf("%s: got %v, gone %v, %d calls, %d pages, %v; want %v, %v, %d calls", name, got, out.Gone, len(c.api.inputs), out.Pages, out.Err,
				c.got, c.gone, c.calls)
		}
	}
}
