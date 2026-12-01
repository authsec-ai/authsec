package opsafety

import (
	"context"
	"errors"
	"testing"
)

// TestGuardFencesAndCancelsOnlyWhenNoWriteInFlight pins DECISION L3-2.
func TestGuardFencesAndCancelsOnlyWhenNoWriteInFlight(t *testing.T) {
	ctx, g := WithGuard(context.Background())
	end, err := BeginExternal(ctx)
	if err != nil || !g.Began() {
		t.Fatalf("begin: %v began=%v", err, g.Began())
	}
	g.Expire()
	if ctx.Err() != nil {
		t.Fatal("the context was cancelled while an external write was in flight")
	}
	if _, err := BeginExternal(ctx); !errors.Is(err, ErrRequestExpired) {
		t.Fatalf("a new external write after the deadline: %v", err)
	}
	end()
	end() // idempotent
	if ctx.Err() == nil {
		t.Fatal("the context was not cancelled once the write ended")
	}
	// No write in flight: cancelled at once.
	ctx2, g2 := WithGuard(context.Background())
	g2.Expire()
	if ctx2.Err() == nil || !g2.Expired() || g2.Began() {
		t.Fatal("an idle request is cancelled at its deadline")
	}
	// No guard: no-ops.
	if end, err := BeginExternal(context.Background()); err != nil || end == nil {
		t.Fatal("no guard must be a no-op")
	}
	if c3, g3 := Ensure(ctx); c3 != ctx || g3 != g {
		t.Fatal("Ensure keeps an existing guard")
	}
}
