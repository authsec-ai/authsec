package services

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/authsec-ai/authsec/models"
)

// With every refresh slot taken, a request stops waiting when it is cancelled,
// and any request after a bounded time.
func TestRefreshSlotWaitEnds(t *testing.T) {
	for range cap(refreshSlots) {
		refreshSlots <- struct{}{}
	}
	old := refreshSlotWait
	t.Cleanup(func() {
		refreshSlotWait = old
		for range cap(refreshSlots) {
			<-refreshSlots
		}
	})
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	for name, c := range map[string]struct {
		ctx  context.Context
		wait time.Duration
	}{
		"cancelled": {gone, time.Hour},
		"too long":  {context.Background(), 10 * time.Millisecond},
	} {
		refreshSlotWait = c.wait
		done := make(chan error, 1)
		go func() {
			done <- (&ConnectorOAuthService{}).Refresh(c.ctx, &models.ConnectorConnection{RefreshTokenPresent: true, VaultPath: "none"})
		}()
		select {
		case err := <-done:
			if !errors.Is(err, ErrRefreshBusy) {
				t.Errorf("%s: %v", name, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: still waiting for a slot", name)
		}
	}
}
