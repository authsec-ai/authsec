package detect

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestSlowSpread(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	ago := func(d float64) time.Time { return now.Add(-time.Duration(d * 24 * float64(time.Hour))) }
	// svcs is one service first called at each of the given days ago.
	svcs := func(prefix string, days ...float64) (out []ServiceFirst) {
		for i, d := range days {
			out = append(out, ServiceFirst{fmt.Sprintf("%s%d.amazonaws.com", prefix, i), ago(d)})
		}
		return out
	}
	known := svcs("known", 40, 39)
	for _, c := range []struct {
		name  string
		in    []ServiceFirst
		since time.Time
		want  int
	}{
		{"one service every other day", svcs("new", 12, 10, 8, 6, 4, 2), time.Time{}, 6},
		{"three days are enough", svcs("new", 9, 9, 9, 5, 5, 1), time.Time{}, 6},
		{"five services", svcs("new", 12, 10, 8, 6, 4), time.Time{}, 0},
		{"a deployment: two days", svcs("new", 5, 5, 5, 5, 4, 4, 4), time.Time{}, 0},
		{"a deployment, then one on each of two days", svcs("new", 9, 9, 9, 9, 5, 1), time.Time{}, 0},
		{"a deployment inside a spread", svcs("new", 12, 9, 9, 9, 9, 5, 1), time.Time{}, 7},
		{"on the window's edge", svcs("new", 14, 10, 8, 6, 4, 2), time.Time{}, 6},
		{"one is older than the window", svcs("new", 14.01, 10, 8, 6, 4, 2), time.Time{}, 0},
		{"always trying something else", append(svcs("prev", 25, 20, 16), svcs("new", 12, 10, 8, 6, 4, 2)...), time.Time{}, 0},
		{"a little growth before", append(svcs("prev", 25, 20), svcs("new", 12, 10, 8, 6, 4, 2)...), time.Time{}, 6},
		{"counted by an earlier alert", svcs("new", 12, 10, 8, 6, 4, 2), ago(2), 0},
		{"six more since that alert", svcs("new", 13, 12, 6, 5, 4, 3, 2, 1), ago(12), 6},
		{"after now", svcs("new", 12, 10, 8, 6, 4, -1), time.Time{}, 0},
	} {
		if got := SlowSpread(append(append([]ServiceFirst(nil), c.in...), known...), now, c.since); len(got) != c.want {
			t.Errorf("%s: %d services, want %d", c.name, len(got), c.want)
		}
	}
	// Its history must reach a window's length before the window.
	late := svcs("new", 12, 10, 8, 6, 4, 2)
	if got := SlowSpread(append(svcs("known", 27), late...), now, time.Time{}); got != nil {
		t.Errorf("an identity known for 13 days before the window: %v", got)
	}
	if got := SlowSpread(late, now, time.Time{}); got != nil {
		t.Errorf("an identity with no history: %v", got)
	}

	got := SlowSpread(append(known, svcs("new", 2, 4, 6, 8, 10, 12)...), now, time.Time{})
	d := SlowSpreadDetail(got)
	if got[0].Service != "new5.amazonaws.com" || d != "6 services not called in the 30 days before, one after another over 11 days: new5, new4, new3, new2, new1, new0" {
		t.Errorf("detail %q", d)
	}
	// Azure's history holds only changes, so it can't say "called".
	if d := SlowSpreadDetail([]ServiceFirst{{Service: "azure:microsoft.web", First: now}}); d != "1 services not changed in the 30 days before, one after another over 1 days: microsoft.web" {
		t.Errorf("detail %q", d)
	}
	at := func(d, h, m int) time.Time { return time.Date(2026, 12, d, h, m, 0, 0, time.UTC) }
	short := []ServiceFirst{{"a", at(20, 23, 58)}, {"b", at(20, 23, 59)}, {"c", at(21, 12, 0)}, {"d", at(21, 13, 0)}, {"e", at(22, 0, 1)}, {"f", at(22, 0, 2)}}
	if got := SlowSpread(append(short, known...), now, time.Time{}); len(got) != 6 || !strings.Contains(SlowSpreadDetail(got), "over 3 days") {
		t.Errorf("three days in a little over 24 hours: %v", got)
	}
	var many []ServiceFirst
	for i := 0; i < 30; i++ {
		many = append(many, ServiceFirst{fmt.Sprintf("s%02d.amazonaws.com", i), ago(float64(13) - float64(i)/3)})
	}
	if d := SlowSpreadDetail(many); !strings.HasSuffix(d, "s19 and 10 more") {
		t.Errorf("detail of many %q", d)
	}
}
