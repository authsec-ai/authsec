package services

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/authsec-ai/authsec/internal/agentruntime/awsranges"
)

// N1-9: the ranges worker retries a failed load after a minute, doubling,
// instead of waiting a day, and goes back to daily after a success.
func TestN1RangesWorkerRetriesWithBackoff(t *testing.T) {
	awsranges.ResetFailures()
	t.Cleanup(awsranges.ResetFailures)
	results := []error{errors.New("timeout"), errors.New("timeout"), errors.New("HTTP 503"), nil}
	var waits []time.Duration
	calls := 0
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	runAWSRangesLoop(context.Background(), func(context.Context, time.Time) error {
		err := results[calls]
		calls++
		if err == nil {
			awsranges.ResetFailures() // as Install does on a successful Refresh
		}
		return err
	}, func() time.Time { return now }, func(_ context.Context, d time.Duration) bool {
		waits = append(waits, d)
		if len(waits) == 3 {
			if st, _ := awsranges.State(now); st != "unavailable" {
				t.Errorf("after three failures with nothing loaded: %s", st)
			}
		}
		return len(waits) < len(results)
	})
	want := []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 24 * time.Hour}
	if len(waits) != len(want) {
		t.Fatalf("waits %v", waits)
	}
	for i := range want {
		if waits[i] != want[i] {
			t.Errorf("wait %d = %s, want %s", i, waits[i], want[i])
		}
	}
}
