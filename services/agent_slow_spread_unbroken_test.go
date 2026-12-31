package services

import (
	"testing"
	"time"
)

func TestSlowSpreadUnbroken(t *testing.T) {
	start := time.Date(2026, 6, 30, 15, 0, 0, 0, time.UTC)
	from := start.Add(-30 * 24 * time.Hour)
	day := func(d int) time.Time { return time.Date(2026, 5, 31+d, 0, 0, 0, 0, time.UTC) }
	every := func(first, last, step int) (out []time.Time) {
		for d := first; d <= last; d += step {
			out = append(out, day(d))
		}
		return out
	}
	for name, c := range map[string]struct {
		days []time.Time
		want bool
	}{
		"every day":             {every(0, 30, 1), true},
		"every third day":       {every(3, 27, 3), true},
		"every fourth day":      {every(0, 28, 4), false},
		"nothing":               {nil, false},
		"started late":          {every(4, 30, 1), false},
		"stopped early":         {every(0, 26, 1), false},
		"stopped in the middle": {append(every(0, 10, 1), every(14, 30, 1)...), false},
	} {
		if got := slowSpreadUnbroken(c.days, from, start); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
