package detect

import (
	"fmt"
	"testing"
	"time"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

const (
	dormKey = "AKIADORMANT000000001"
	tmpKey  = "ASIATEMPORARY0000001"
)

// quietSince is a baseline whose key last succeeded days before c4Now, stored
// as the loader hands it over (key_net and key_ua rows, and a key_observed row
// whose last_seen says nothing about use).
func quietSince(days float64) *Baseline {
	b := NewBaseline(c4Now.Add(-200 * 24 * time.Hour))
	used := c4Now.Add(-time.Duration(days * float64(24*time.Hour)))
	first := c4Now.Add(-200 * 24 * time.Hour)
	b.KnowKeyRow(KindKeyObserved, dormKey, first, first)
	b.KnowKeyRow(KindKeyNet, dormKey+"|192.0.2.0/24", first, used)
	b.KnowKeyRow(KindKeyUA, dormKey+"|boto3", first, used.Add(-time.Hour))
	return b
}

func keyCall(at time.Time) agentruntime.Event {
	e := cev("ec2.amazonaws.com", "DescribeInstances", at)
	e.AccessKeyID, e.SourceIP, e.UserAgent = dormKey, "192.0.2.7", "Boto3/1.34"
	return e
}

func count(fs []Finding, id ID) (n int) {
	for _, f := range fs {
		if f.Detection == id {
			n++
		}
	}
	return n
}

func TestDormantKey(t *testing.T) {
	day := 24 * time.Hour
	with := func(f func(*agentruntime.Event)) agentruntime.Event {
		e := keyCall(c4Now)
		f(&e)
		return e
	}
	for _, c := range []struct {
		name string
		days float64
		x    EvalContext
		e    agentruntime.Event
		want bool
	}{
		{"unused for 45 days", 45, EvalContext{}, keyCall(c4Now), true},
		{"refused after 60 days", 60, EvalContext{}, cdenied(keyCall(c4Now)), true},
		{"read in full", 60, EvalContext{Unread: func(time.Time) bool { return false }}, keyCall(c4Now), true},
		{"used 44 days ago", 44.9, EvalContext{}, keyCall(c4Now), false},
		{"CloudTrail not all read", 60, EvalContext{Unread: func(from time.Time) bool { return from.Equal(c4Now.Add(-DormantKeyAfter)) }}, keyCall(c4Now), false},
		{"made by a service", 60, EvalContext{}, with(func(e *agentruntime.Event) { e.InvokedBy = "cloudformation.amazonaws.com" }), false},
		{"a temporary key", 60, EvalContext{}, with(func(e *agentruntime.Event) { e.AccessKeyID = tmpKey }), false},
		{"a key never used", 60, EvalContext{}, with(func(e *agentruntime.Event) { e.AccessKeyID = "AKIAOTHER00000000001" }), false},
	} {
		b := quietSince(c.days)
		b.KnowKeyRow(KindKeyNet, tmpKey+"|192.0.2.0/24", c4Now.Add(-100*day), c4Now.Add(-100*day))
		fs := crun(b, c.x, c.e)
		if chas(fs, RDormantKey) != c.want {
			t.Errorf("%s: %+v, want fired %v", c.name, fs, c.want)
		}
	}

	fs := crun(quietSince(60), EvalContext{}, keyCall(c4Now))
	f := fs[0]
	want := "succeeded: long-term key " + dormKey + " called ec2:DescribeInstances after 60 days with no successful use AuthSec saw (last one " +
		c4Now.Add(-60*day).Format("2006-01-02") + ")"
	if f.Severity != SeverityMedium || f.Detail != want {
		t.Errorf("%s %q", f.Severity, f.Detail)
	}

	for _, c := range []struct {
		name string
		evs  []agentruntime.Event
		want int
	}{
		{"once, then in use", []agentruntime.Event{keyCall(c4Now), keyCall(c4Now.Add(time.Minute))}, 1},
		{"a run of refusals", []agentruntime.Event{cdenied(keyCall(c4Now)), cdenied(keyCall(c4Now.Add(time.Second))),
			cdenied(keyCall(c4Now.Add(3 * day))), keyCall(c4Now.Add(5 * day))}, 1},
		{"tried every 30 days", []agentruntime.Event{cdenied(keyCall(c4Now)), cdenied(keyCall(c4Now.Add(30 * day))),
			cdenied(keyCall(c4Now.Add(60 * day)))}, 1},
		{"tried again 45 days later", []agentruntime.Event{cdenied(keyCall(c4Now)), cdenied(keyCall(c4Now.Add(45 * day)))}, 2},
		{"monthly use after waking", []agentruntime.Event{keyCall(c4Now), keyCall(c4Now.Add(30 * day)), keyCall(c4Now.Add(60 * day))}, 1},
		{"used again, then dormant again", []agentruntime.Event{keyCall(c4Now), keyCall(c4Now.Add(46 * day))}, 2},
		// c4Now is 60 days after the stored use.
		{"a late older event", []agentruntime.Event{keyCall(c4Now), keyCall(c4Now.Add(-59 * day))}, 1},
		{"a late event older than the stored use", []agentruntime.Event{keyCall(c4Now.Add(-100 * day))}, 0},
		{"a late older event does not move the use back", []agentruntime.Event{keyCall(c4Now.Add(-59 * day)),
			keyCall(c4Now.Add(-100 * day)), keyCall(c4Now.Add(-20 * day))}, 0},
		{"a late older success after a refusal", []agentruntime.Event{cdenied(keyCall(c4Now)), keyCall(c4Now.Add(-time.Hour))}, 1},
		{"a late older refusal does not move the mark back", []agentruntime.Event{cdenied(keyCall(c4Now)),
			cdenied(keyCall(c4Now.Add(-10 * day))), cdenied(keyCall(c4Now.Add(40 * day)))}, 1},
	} {
		if n := count(crun(quietSince(60), EvalContext{}, c.evs...), RDormantKey); n != c.want {
			t.Errorf("%s: fired %d times, want %d", c.name, n, c.want)
		}
	}

	// A success in this batch is a use: 44 days unused, used, then 2 days on.
	if n := count(crun(quietSince(44), EvalContext{}, keyCall(c4Now), keyCall(c4Now.Add(2*day))), RDormantKey); n != 0 {
		t.Errorf("in use: fired %d times", n)
	}

	// The mark is stored with the baseline, and read back.
	b := quietSince(60)
	crun(b, EvalContext{}, cdenied(keyCall(c4Now)))
	next := quietSince(60)
	for _, c := range b.Changes() {
		if c.Kind == KindKeyObserved {
			next.KnowKeyRow(c.Kind, c.Key, c.First, c.Last)
		}
	}
	if fs := crun(next, EvalContext{}, cdenied(keyCall(c4Now.Add(2*day)))); chas(fs, RDormantKey) {
		t.Errorf("after a reload: %+v", fs)
	}
	// A stretch not read sets no mark: once read, the rule can still speak.
	b = quietSince(60)
	crun(b, EvalContext{Unread: func(time.Time) bool { return true }}, cdenied(keyCall(c4Now)))
	if fs := crun(b, EvalContext{}, cdenied(keyCall(c4Now.Add(time.Minute)))); !chas(fs, RDormantKey) {
		t.Errorf("after the backlog: %+v", fs)
	}
}

// place is a call of the temporary key from ip with client ua, at after c4Now.
func place(ip, ua string, after time.Duration, kv ...func(*agentruntime.Event)) agentruntime.Event {
	e := cev("s3.amazonaws.com", "ListBuckets", c4Now.Add(after))
	e.AccessKeyID, e.SourceIP, e.UserAgent = tmpKey, ip, ua
	for _, f := range kv {
		f(&e)
	}
	return e
}

func TestSessionTwoPlaces(t *testing.T) {
	const (
		home, away = "192.0.2.7", "198.51.100.9"
		cli, sdk   = "aws-cli/2.15 Python/3.11", "Boto3/1.34"
	)
	first := place(home, cli, 0)
	second := func(f ...func(*agentruntime.Event)) agentruntime.Event { return place(away, sdk, 2*time.Minute, f...) }
	for _, c := range []struct {
		name string
		x    EvalContext
		evs  []agentruntime.Event
		want int
	}{
		{"two places", EvalContext{}, []agentruntime.Event{first, second()}, 1},
		{"15 minutes apart", EvalContext{}, []agentruntime.Event{first, place(away, sdk, 15*time.Minute)}, 1},
		{"refused from the second", EvalContext{}, []agentruntime.Event{first, cdenied(second())}, 1},
		{"the earlier call arrives last", EvalContext{}, []agentruntime.Event{second(), first}, 1},
		{"once", EvalContext{}, []agentruntime.Event{first, second(), first, place(home, cli, 3*time.Minute), place(away, sdk, 4*time.Minute)}, 1},
		{"a third place between", EvalContext{}, []agentruntime.Event{first, place(home, sdk, time.Minute), second()}, 1},

		{"over 15 minutes", EvalContext{}, []agentruntime.Event{first, place(away, sdk, 15*time.Minute+time.Second)}, 0},
		{"over 15 minutes, the earlier one last", EvalContext{}, []agentruntime.Event{place(away, sdk, 16*time.Minute), first}, 0},
		{"a new network alone", EvalContext{}, []agentruntime.Event{first, place(away, cli, time.Minute)}, 0},
		{"a new client alone", EvalContext{}, []agentruntime.Event{first, place(home, sdk, time.Minute)}, 0},
		{"the same /24", EvalContext{}, []agentruntime.Event{first, place("192.0.2.200", sdk, time.Minute)}, 0},
		{"one host with IPv4 and IPv6", EvalContext{}, []agentruntime.Event{first, place("2001:db8:1::7", sdk, time.Minute)}, 0},
		{"two IPv6 networks", EvalContext{}, []agentruntime.Event{place("2001:db8:1::7", cli, 0), place("2001:db8:2::7", sdk, time.Minute)}, 1},
		{"two keys", EvalContext{}, []agentruntime.Event{first, second(func(e *agentruntime.Event) { e.AccessKeyID = "ASIAOTHER00000000001" })}, 0},
		{"a long-term key", EvalContext{}, []agentruntime.Event{place(home, cli, 0, akia), second(akia)}, 0},
		{"made by a service", EvalContext{}, []agentruntime.Event{first, second(func(e *agentruntime.Event) { e.InvokedBy = "athena.amazonaws.com" })}, 0},
		{"a service's address", EvalContext{}, []agentruntime.Event{first, place("lambda.amazonaws.com", sdk, time.Minute)}, 0},
		{"a service's client", EvalContext{}, []agentruntime.Event{first, place(away, "cloudformation.amazonaws.com", time.Minute)}, 0},
		{"AWS Internal client", EvalContext{}, []agentruntime.Event{first, place(away, "AWS Internal", time.Minute)}, 0},
		{"no client", EvalContext{}, []agentruntime.Event{first, place(away, "", time.Minute)}, 0},
		{"through a VPC endpoint", EvalContext{}, []agentruntime.Event{first, second(func(e *agentruntime.Event) { e.VPCEndpointID = "vpce-1" })}, 0},
		{"the console", EvalContext{}, []agentruntime.Event{first, second(func(e *agentruntime.Event) { e.FromConsole = true })}, 0},
		{"GitHub Actions", EvalContext{}, []agentruntime.Event{first, second(func(e *agentruntime.Event) {
			e.WebIDProvider = "arn:aws:iam::111111111111:oidc-provider/" + GitHubOIDCProvider
		})}, 0},
		{"an object read signed in its header", EvalContext{}, []agentruntime.Event{first, second(object("AuthHeader"))}, 1},
		{"a presigned URL a browser opens", EvalContext{}, []agentruntime.Event{first, second(object("QueryString"))}, 0},
		{"an object call that does not say how it was signed", EvalContext{}, []agentruntime.Event{first, second(object(""))}, 0},
		{"a presigned URL is not remembered", EvalContext{}, []agentruntime.Event{second(object("QueryString")), first}, 0},
		{"EKS or Vault signing a workload in", EvalContext{}, []agentruntime.Event{first, second(func(e *agentruntime.Event) {
			e.EventSource, e.EventName = "sts.amazonaws.com", "GetCallerIdentity"
		})}, 0},
		{"a left-out call is not remembered", EvalContext{}, []agentruntime.Event{second(func(e *agentruntime.Event) { e.VPCEndpointID = "vpce-1" }), first}, 0},
		{"AuthSec's own role", EvalContext{AuthSecOwn: true, AuthSecActuator: false}, []agentruntime.Event{cdenied(first), cdenied(second())}, 0},
		// Own roles' unexpected calls are evaluated, and still not reported here.
		{"AuthSec's own role writing", EvalContext{AuthSecOwn: true}, []agentruntime.Event{
			place(home, cli, 0, named("CreateBucket")), second(named("CreateBucket"))}, 0},
	} {
		if n := count(crun(NewBaseline(c4Now), c.x, c.evs...), RSessionPlaces); n != c.want {
			t.Errorf("%s: fired %d times, want %d", c.name, n, c.want)
		}
	}

	fs := crun(NewBaseline(c4Now), EvalContext{}, second(), first)
	if len(fs) != 1 || fs[0].Severity != SeverityMedium || len(fs[0].Cites) != 2 || fs[0].Cites[0].EventID != first.EventID ||
		fs[0].Cites[1].EventID != second().EventID {
		t.Fatalf("%+v", fs)
	}
	want := "succeeded: temporary credential " + tmpKey + " used from network 192.0.2.0/24 (IP 192.0.2.7) with client aws-cli, " +
		"and 120s apart from network 198.51.100.0/24 with client boto3 (s3:ListBuckets)"
	if fs[0].Detail != want {
		t.Errorf("%q", fs[0].Detail)
	}

	// A call R-OFF-AWS-ROLE-CREDS raised is not reported twice; the place is
	// remembered.
	outside := EvalContext{Outside: func(ip string) (bool, bool) { return ip == away, true }}
	onInstance := func(e *agentruntime.Event) { e.SessionName = "i-0123456789abcdef0" }
	b := NewBaseline(c4Now)
	fs = crun(b, outside, place(home, cli, 0, onInstance), second(onInstance))
	if !chas(fs, ROffAWSRoleCreds) || chas(fs, RSessionPlaces) {
		t.Errorf("off AWS: %+v", fs)
	}
	if fs := crun(b, outside, place(home, cli, 3*time.Minute, onInstance)); !chas(fs, RSessionPlaces) {
		t.Errorf("the instance, afterwards: %+v", fs)
	}
	// The same for R-FAST-PIVOT.
	chain := NewChain()
	chain.Issued[tmpKey] = Issued{At: c4Now.Add(2 * time.Minute), IssueIP: home, IssueUA: "boto3", Via: "sts"}
	b = NewBaseline(c4Now)
	b.LoadWindow("key:"+tmpKey, &Window{Places: []Entry{{T: c4Now.UnixMilli(), K: "192.0.2.0/24 aws-cli", ID: "a"}}})
	fs = crun(b, EvalContext{Chain: chain}, second())
	if !chas(fs, RFastPivot) || chas(fs, RSessionPlaces) {
		t.Errorf("fast pivot: %+v", fs)
	}
}

// The places are bounded and pruned with the window's other lists.
func TestSessionPlacesPruned(t *testing.T) {
	w := &Window{Places: []Entry{{T: c4Now.UnixMilli(), K: "192.0.2.0/24 aws-cli", ID: "a"}}}
	if n := w.Bound(10); n != 1 || len(w.Places) != 0 {
		t.Errorf("bound: dropped %d, %+v", n, w.Places)
	}
	w = &Window{Places: []Entry{{T: c4Now.UnixMilli(), K: "192.0.2.0/24 aws-cli", ID: "a"}}}
	if w.Prune(c4Now.Add(25*time.Hour), 24*time.Hour); w.Places != nil {
		t.Errorf("pruned: %+v", w.Places)
	}
}

// A busy session stays small, and every moment it covered is still covered.
func TestSessionPlacesBounded(t *testing.T) {
	b := NewBaseline(c4Now)
	for i := range 600 {
		crun(b, EvalContext{}, place("192.0.2.7", "aws-cli/2", time.Duration(i)*time.Minute))
	}
	got := b.window("key:" + tmpKey).Places
	if len(got) > maxPlaceEntries {
		t.Fatalf("%d entries", len(got))
	}
	for i := 1; i < len(got); i++ {
		if gap := time.Duration(got[i].T-got[i-1].T) * time.Millisecond; gap > 2*SessionPlacesWindow {
			t.Fatalf("gap %s", gap)
		}
	}
	// Ten hours in: the start is still there.
	if fs := crun(b, EvalContext{}, place("198.51.100.9", "Boto3/1", 100*time.Minute)); !chas(fs, RSessionPlaces) {
		t.Errorf("a late call from elsewhere: %+v", fs)
	}
	// However many places, the list is capped.
	b = NewBaseline(c4Now)
	for i := range 100 {
		crun(b, EvalContext{}, place(fmt.Sprintf("10.0.%d.1", i), "aws-cli/2", time.Duration(i)*time.Second))
	}
	if n := len(b.window("key:" + tmpKey).Places); n != maxPlaceEntries {
		t.Errorf("%d entries", n)
	}
}

func akia(e *agentruntime.Event) { e.AccessKeyID = dormKey }

func named(n string) func(*agentruntime.Event) {
	return func(e *agentruntime.Event) { e.EventName = n }
}

// object is an s3 object read signed by method ("": the record does not say).
func object(method string) func(*agentruntime.Event) {
	return func(e *agentruntime.Event) {
		e.EventName, e.EventCategory = "GetObject", "Data"
		if method != "" {
			*e = cfacts(*e, agentruntime.FactAuthMethod, method)
		}
	}
}
