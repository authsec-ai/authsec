// Package awsranges holds AWS's published IP ranges (ip-ranges.json) for
// R-OFF-AWS-ROLE-CREDS (SPEC-authsec-iga-backend §5.2, §6.5): EC2 or ECS
// role session credentials used from an address outside every AWS range.
//
// The ranges live in memory, refreshed from AWS's fixed URL by a worker
// (Refresh). Until one load succeeds the rule is unavailable; once the last
// load is older than StaleAfter (7 days) it is degraded (the telemetry
// contract's "Ranges stale > 7 days" row). Nothing here is per workspace:
// the ranges are AWS's public data.
package awsranges

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

// URL is AWS's published ranges document.
const URL = "https://ip-ranges.amazonaws.com/ip-ranges.json"

// StaleAfter is the age past which the loaded ranges are degraded.
const StaleAfter = 7 * 24 * time.Hour

// Set is one loaded copy of the ranges.
type Set struct {
	prefixes   []netip.Prefix
	regions    map[netip.Prefix]string
	SyncToken  string
	CreateDate string
	LoadedAt   time.Time
}

// Contains reports whether ip is inside an AWS range.
func (s *Set) Contains(ip netip.Addr) bool {
	if s == nil {
		return false
	}
	for _, p := range s.prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// RegionOf is the AWS region whose range holds sourceIP, by the narrowest range
// that has one; "" for an address outside AWS or in no one region's range.
func (s *Set) RegionOf(sourceIP string) string {
	ip, err := netip.ParseAddr(sourceIP)
	if s == nil || err != nil {
		return ""
	}
	region, bits := "", -1
	for p, r := range s.regions {
		if p.Bits() > bits && p.Contains(ip) {
			region, bits = r, p.Bits()
		}
	}
	return region
}

// Len is the number of prefixes.
func (s *Set) Len() int {
	if s == nil {
		return 0
	}
	return len(s.prefixes)
}

type document struct {
	SyncToken  string `json:"syncToken"`
	CreateDate string `json:"createDate"`
	Prefixes   []struct {
		IPPrefix string `json:"ip_prefix"`
		Region   string `json:"region"`
	} `json:"prefixes"`
	IPv6Prefixes []struct {
		IPv6Prefix string `json:"ipv6_prefix"`
		Region     string `json:"region"`
	} `json:"ipv6_prefixes"`
}

// Parse reads an ip-ranges.json document loaded at loadedAt.
func Parse(raw []byte, loadedAt time.Time) (*Set, error) {
	var d document
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, fmt.Errorf("aws ip ranges: %w", err)
	}
	s := &Set{SyncToken: d.SyncToken, CreateDate: d.CreateDate, LoadedAt: loadedAt.UTC(), regions: map[netip.Prefix]string{}}
	seen := map[netip.Prefix]bool{}
	add := func(v, region string) {
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return
		}
		if region != "" && region != "GLOBAL" {
			s.regions[p.Masked()] = region
		}
		if seen[p.Masked()] {
			return
		}
		seen[p.Masked()] = true
		s.prefixes = append(s.prefixes, p.Masked())
	}
	for _, p := range d.Prefixes {
		add(p.IPPrefix, p.Region)
	}
	for _, p := range d.IPv6Prefixes {
		add(p.IPv6Prefix, p.Region)
	}
	if len(s.prefixes) == 0 {
		return nil, errors.New("aws ip ranges: no prefixes")
	}
	return s, nil
}

var current struct {
	sync.RWMutex
	set *Set
}

// Install makes s the current ranges (Refresh; tests) and clears the
// failure record.
func Install(s *Set) {
	current.Lock()
	current.set = s
	current.Unlock()
	failure.Lock()
	failure.count, failure.err, failure.at, failure.next = 0, "", time.Time{}, time.Time{}
	failure.Unlock()
}

// failure is this server's record of failed loads since the last success
// (DECISION N1-9: a replica whose load fails says so on coverage and retries,
// instead of staying silent until its next daily load).
var failure struct {
	sync.Mutex
	count    int
	err      string
	at, next time.Time
}

// RecordFailure notes a failed load at `at` and when the next try is due.
func RecordFailure(err error, at, next time.Time) {
	failure.Lock()
	defer failure.Unlock()
	failure.count++
	failure.at, failure.next = at, next
	failure.err = ""
	if err != nil {
		failure.err = err.Error()
		if len(failure.err) > 200 {
			failure.err = failure.err[:200]
		}
	}
}

// ResetFailures clears the failure record (tests).
func ResetFailures() {
	failure.Lock()
	failure.count, failure.err, failure.at, failure.next = 0, "", time.Time{}, time.Time{}
	failure.Unlock()
}

// RefreshFailing is how long a loaded copy may go without a successful
// refresh while refreshes fail before the rule reads degraded (two missed
// daily loads).
const RefreshFailing = 48 * time.Hour

// RetryDelay is the wait after the n-th consecutive failed load (n >= 1):
// one minute, doubling, at most an hour.
func RetryDelay(n int) time.Duration {
	d := time.Minute
	for i := 1; i < n && d < time.Hour; i++ {
		d *= 2
	}
	if d > time.Hour {
		d = time.Hour
	}
	return d
}

// Current is the loaded ranges, or nil when none loaded.
func Current() *Set {
	current.RLock()
	defer current.RUnlock()
	return current.set
}

// State is the rule input's state at now: "unavailable" (never loaded),
// "degraded" (older than StaleAfter) or "available", with the reason.
func State(now time.Time) (string, string) {
	s := Current()
	failure.Lock()
	n, msg, at, next := failure.count, failure.err, failure.at, failure.next
	failure.Unlock()
	failing := ""
	if n > 0 {
		failing = fmt.Sprintf(" Loading them failed %d time(s), last at %s (%s); the next try is at %s.", n,
			at.UTC().Format(time.RFC3339), msg, next.UTC().Format(time.RFC3339))
	}
	switch {
	case s == nil:
		return "unavailable", "AWS IP ranges have not been loaded on this server." + failing
	case n > 0 && now.Sub(s.LoadedAt) > RefreshFailing:
		return "degraded", fmt.Sprintf("AWS IP ranges were last loaded %s ago and refreshing them is failing.%s",
			now.Sub(s.LoadedAt).Truncate(time.Hour), failing)
	case now.Sub(s.LoadedAt) > StaleAfter:
		return "degraded", fmt.Sprintf("AWS IP ranges were last loaded %s ago (older than 7 days).", now.Sub(s.LoadedAt).Truncate(time.Hour))
	}
	return "available", ""
}

// Refresh loads the ranges from url with client and installs them.
func Refresh(ctx context.Context, client *http.Client, url string, now time.Time) (*Set, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("aws ip ranges: HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, err
	}
	s, err := Parse(raw, now)
	if err != nil {
		return nil, err
	}
	Install(s)
	return s, nil
}

// InsideAWSOrPrivate reports whether a CloudTrail sourceIPAddress is inside
// AWS: an AWS service name ("ec2.amazonaws.com", "AWS Internal"), a private,
// loopback or link-local address (a VPC), or an address in an AWS range. ok
// is false when the value is neither a service name nor an address.
func InsideAWSOrPrivate(s *Set, sourceIP string) (inside, ok bool) {
	ip, err := netip.ParseAddr(sourceIP)
	if err != nil {
		if net.ParseIP(sourceIP) == nil && sourceIP != "" {
			// A service name: inside AWS.
			return true, true
		}
		return false, false
	}
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return true, true
	}
	if ip.Is4() {
		// 100.64.0.0/10 (carrier-grade NAT) is used inside AWS networks.
		if cg := netip.MustParsePrefix("100.64.0.0/10"); cg.Contains(ip) {
			return true, true
		}
	}
	return s.Contains(ip), true
}
