package awsranges

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// N1-9: a failed load is reported on coverage (unavailable before any load,
// degraded once a loaded copy goes unrefreshed while refreshes fail) and
// retried with a growing, capped delay.
func TestN1FailureStateAndRetryDelay(t *testing.T) {
	Install(nil)
	ResetFailures()
	t.Cleanup(func() { Install(nil); ResetFailures() })
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	RecordFailure(errors.New("dial tcp: i/o timeout"), now, now.Add(RetryDelay(1)))
	st, reason := State(now)
	if st != "unavailable" || !strings.Contains(reason, "failed 1 time") || !strings.Contains(reason, "i/o timeout") ||
		!strings.Contains(reason, "next try") {
		t.Errorf("never loaded, failing: %s %q", st, reason)
	}
	set, err := Parse([]byte(`{"syncToken":"1","createDate":"x","prefixes":[{"ip_prefix":"3.0.0.0/15"}],"ipv6_prefixes":[]}`), now.Add(-72*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	Install(set) // clears the failures
	if st, _ := State(now); st != "available" {
		t.Errorf("loaded 3 days ago, no failure: %s", st)
	}
	RecordFailure(errors.New("HTTP 503"), now, now.Add(time.Minute))
	if st, reason := State(now); st != "degraded" || !strings.Contains(reason, "refreshing them is failing") {
		t.Errorf("loaded 3 days ago, refresh failing: %s %q", st, reason)
	}
	for n, want := range map[int]time.Duration{1: time.Minute, 2: 2 * time.Minute, 4: 8 * time.Minute, 7: time.Hour, 30: time.Hour} {
		if got := RetryDelay(n); got != want {
			t.Errorf("RetryDelay(%d) = %s, want %s", n, got, want)
		}
	}
}
