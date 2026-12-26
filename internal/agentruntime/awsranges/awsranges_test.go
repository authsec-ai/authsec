package awsranges

import (
	"net/netip"
	"testing"
	"time"
)

func TestRangesParseContainsAndState(t *testing.T) {
	Install(nil)
	t.Cleanup(func() { Install(nil) })
	now := time.Date(2026, 11, 27, 0, 0, 0, 0, time.UTC)
	if st, _ := State(now); st != "unavailable" {
		t.Errorf("no ranges: %s", st)
	}
	doc := []byte(`{"syncToken":"1","createDate":"2026-11-26-00-00-00","prefixes":[{"ip_prefix":"3.5.140.0/22","region":"ap-northeast-2"},{"ip_prefix":"bad"}],
	  "ipv6_prefixes":[{"ipv6_prefix":"2600:1f00::/24"}]}`)
	s, err := Parse(doc, now)
	if err != nil || s.Len() != 2 {
		t.Fatalf("parse: %v %d", err, s.Len())
	}
	Install(s)
	if !s.Contains(netip.MustParseAddr("3.5.141.9")) || s.Contains(netip.MustParseAddr("203.0.113.5")) {
		t.Error("Contains")
	}
	for ip, want := range map[string]bool{"3.5.141.9": true, "10.1.2.3": true, "ec2.amazonaws.com": true, "AWS Internal": true,
		"203.0.113.5": false, "100.64.1.1": true} {
		if inside, ok := InsideAWSOrPrivate(s, ip); !ok || inside != want {
			t.Errorf("%s: inside %v ok %v", ip, inside, ok)
		}
	}
	for ip, want := range map[string]string{"3.5.141.9": "ap-northeast-2", "203.0.113.5": "", "10.1.2.3": "", "ec2.amazonaws.com": ""} {
		if got := s.RegionOf(ip); got != want {
			t.Errorf("%s: region %q, want %q", ip, got, want)
		}
	}
	if st, _ := State(now.Add(time.Hour)); st != "available" {
		t.Errorf("fresh: %s", st)
	}
	if st, _ := State(now.Add(8 * 24 * time.Hour)); st != "degraded" {
		t.Errorf("stale: %s", st)
	}
	if _, err := Parse([]byte(`{"prefixes":[]}`), now); err == nil {
		t.Error("an empty document")
	}
}
