package services

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

// AS-482: what one consumer cannot take holds back no other event, and the
// number of tries is bounded.
func TestDeliveryLeavesOnlyWhatFails(t *testing.T) {
	batch := func(n int) (out []agentruntime.Event) {
		for i := range n {
			out = append(out, agentruntime.Event{EventID: fmt.Sprint("e", i)})
		}
		return out
	}
	holds := func(events []agentruntime.Event, id string) bool { return slices.Contains(agentEventIDs(events), id) }
	calls := 0
	for name, c := range map[string]struct {
		events   int
		dispatch func([]agentruntime.Event) error
		left     []string
		calls    int
	}{
		"all taken": {9, func([]agentruntime.Event) error { return nil }, []string{}, 1},
		"a passing fault": {9, func([]agentruntime.Event) error {
			if calls == 1 {
				return errors.New("connection lost")
			}
			return nil
		}, []string{}, 2},
		"the consumer names what it left": {9, func(ev []agentruntime.Event) error {
			var u agentruntime.UnfinishedError
			for _, e := range ev {
				if e.EventID == "e4" {
					u.Add(errors.New("no"), []agentruntime.Event{e})
				}
			}
			return u.OrNil()
		}, []string{"e4"}, 2},
		"it names nothing": {8, func(ev []agentruntime.Event) error {
			if holds(ev, "e5") {
				return errors.New("no")
			}
			return nil
		}, []string{"e5"}, 8},
		"it panics": {2, func(ev []agentruntime.Event) error {
			if holds(ev, "e0") {
				panic("no")
			}
			return nil
		}, []string{"e0"}, 4},
		"it is down": {200, func([]agentruntime.Event) error { return errors.New("down") }, agentEventIDs(batch(200)), 1 + redeliveryTries},
	} {
		calls = 0
		left, err := newDelivery(uuid.New(), uuid.New(), func(_ context.Context, _, _ uuid.UUID, ev []agentruntime.Event) error {
			calls++
			return c.dispatch(ev)
		}).deliver(context.Background(), batch(c.events))
		if !slices.Equal(agentEventIDs(left), c.left) || (err != nil) != (len(c.left) > 0) || calls != c.calls {
			t.Errorf("%s: left %v after %d calls (%v), want %v after %d", name, agentEventIDs(left), calls, err, c.left, c.calls)
		}
	}
	// A scan that is ending tries once.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	calls = 0
	left, err := newDelivery(uuid.New(), uuid.New(), func(context.Context, uuid.UUID, uuid.UUID, []agentruntime.Event) error {
		calls++
		return context.Canceled
	}).deliver(ctx, batch(3))
	if len(left) != 3 || calls != 1 || !errors.Is(err, context.Canceled) {
		t.Errorf("ending: %d left after %d calls, %v", len(left), calls, err)
	}
}
