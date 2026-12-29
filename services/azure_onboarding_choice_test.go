package services

import (
	"testing"

	"github.com/authsec-ai/authsec/internal/azure"
)

// None chosen is none: it used to be every subscription, each given Reader (AS-491).
func TestSelectSubscriptionsNoneIsNotAll(t *testing.T) {
	const a, b, unseen = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222", "33333333-3333-3333-3333-333333333333"
	visible := []azure.Subscription{{SubscriptionID: a}, {SubscriptionID: b}}
	for name, tc := range map[string]struct {
		ids  []string
		want int
		fail bool
	}{
		"none":             {ids: []string{}},
		"only blank ids":   {ids: []string{" ", ""}},
		"one":              {ids: []string{b}, want: 1},
		"one it can't see": {ids: []string{unseen}, fail: true},
	} {
		wanted, err := normalizeSubscriptionIDs(tc.ids)
		if err != nil {
			t.Fatal(err)
		}
		got, err := selectSubscriptions(visible, wanted)
		if len(got) != tc.want || (err != nil) != tc.fail {
			t.Errorf("%s: %d chosen, %v", name, len(got), err)
		}
	}
}
