// Package opsafety is the request-scoped write guard of write recovery
// (SPEC-authsec-iga-backend.md §5.4 item 1; review of PR #114 §1.5): it lets
// the request timeout fence a request instead of answering while the handler
// keeps writing, and lets write recovery tell a refusal that happened before
// any external write from an answer whose outcome is unknown.
//
// DECISION L3-2 (the request timeout): at the deadline the timeout
// middleware calls Expire. From then on no NEW external write may start
// (BeginExternal returns ErrRequestExpired), and the request's context is
// cancelled as soon as no external write is in flight -- never in the middle
// of one, which would itself make its outcome unknown. The middleware then
// waits for the handler and lets the handler's own answer stand; only a
// handler that does not return within the grace gets the 408. Write recovery
// records every request that reached its deadline as outcome_unknown (it may
// have written before the deadline), never as re-runnable.
//
// A code path that makes an external write (AWS, GitHub, a provider API)
// on a request calls BeginExternal before the call and the returned end after
// it. Outside a request (jobs, workers) there is no guard and both are no-ops.
package opsafety

import (
	"context"
	"errors"
	"sync"
)

// ErrRequestExpired: the request reached its deadline; no external write may
// start any more.
var ErrRequestExpired = errors.New("the request reached its deadline: no new external write is started")

// Guard is one request's write guard.
type Guard struct {
	mu       sync.Mutex
	cancel   context.CancelFunc
	expired  bool
	began    bool
	inflight int
}

type guardKey struct{}

// WithGuard returns ctx carrying a new guard and a context the guard cancels
// when the request expires with no external write in flight.
func WithGuard(ctx context.Context) (context.Context, *Guard) {
	cctx, cancel := context.WithCancel(ctx)
	g := &Guard{cancel: cancel}
	return context.WithValue(cctx, guardKey{}, g), g
}

// Ensure returns ctx's guard, installing one when there is none.
func Ensure(ctx context.Context) (context.Context, *Guard) {
	if g := From(ctx); g != nil {
		return ctx, g
	}
	return WithGuard(ctx)
}

// From returns ctx's guard (nil outside a guarded request).
func From(ctx context.Context) *Guard {
	if ctx == nil {
		return nil
	}
	g, _ := ctx.Value(guardKey{}).(*Guard)
	return g
}

// BeginExternal marks the start of an external write on ctx's request. It
// refuses (ErrRequestExpired) once the request expired. end must be called
// when the call returned. Without a guard it is a no-op.
func BeginExternal(ctx context.Context) (end func(), err error) {
	g := From(ctx)
	if g == nil {
		return func() {}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.expired {
		return func() {}, ErrRequestExpired
	}
	g.began = true
	g.inflight++
	var once sync.Once
	return func() {
		once.Do(func() {
			g.mu.Lock()
			defer g.mu.Unlock()
			g.inflight--
			if g.expired && g.inflight == 0 {
				g.cancel()
			}
		})
	}, nil
}

// Expire fences the request (DECISION L3-2): no new external write starts,
// and the context is cancelled now, or when the last write in flight ends.
func (g *Guard) Expire() {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.expired = true
	if g.inflight == 0 {
		g.cancel()
	}
}

// Expired reports whether the request reached its deadline.
func (g *Guard) Expired() bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.expired
}

// Began reports whether any external write was started on the request.
func (g *Guard) Began() bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.began
}

// Release cancels the guard's context (the request is over).
func (g *Guard) Release() {
	if g != nil {
		g.cancel()
	}
}
