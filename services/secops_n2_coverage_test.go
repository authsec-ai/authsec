package services

import (
	"strings"
	"testing"

	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
)

// SecOps N2 (PR #114 review §2): each rule's coverage needs its exact
// sources. R-SECRET-SWEEP reads unavailable (never degraded) without its own
// read-only calls, and a stream that forwards only its selection
// (ForwardAllManagementEvents 'false') leaves the rules reading EC2, RDS,
// SNS, SQS, RAM, ECS and CloudFormation calls degraded with the reason,
// unless a scan's CloudTrail read covers the connection.
func TestN2RuleCoverageExactSources(t *testing.T) {
	ok := needState{detect.CoverageAvailable, ""}
	all := func() ruleCoverageFacts {
		return ruleCoverageFacts{needs: map[string]needState{detect.NeedTrail: ok, detect.NeedReadOnly: ok, detect.NeedSecretReads: ok,
			detect.NeedLogSearch: ok, detect.NeedCognito: ok, detect.NeedS3Data: ok, detect.NeedModelCalls: ok, detect.NeedGuardDuty: ok,
			detect.NeedAWSRanges: ok}}
	}
	every := func(t *testing.T, m map[detect.ID]RuleCoverage, want string) {
		t.Helper()
		for _, id := range detect.All {
			if m[id].State != want {
				t.Errorf("%s: %s (%s), want %s", id, m[id].State, m[id].Reason, want)
			}
		}
	}

	// Item 1: R-SECRET-SWEEP without its calls is unavailable, never degraded.
	f := all()
	f.needs[detect.NeedSecretReads] = needState{detect.CoverageUnavailable, "no secret reads"}
	m := ruleCoverageFrom(f, detect.CoverageAvailable, "")
	if m[detect.RSecretSweep].State != detect.CoverageUnavailable || m[detect.RSecretSweep].Reason != "no secret reads" {
		t.Errorf("R-SECRET-SWEEP without its reads: %+v", m[detect.RSecretSweep])
	}
	// Any other read-only event does not stand in for them (the old check).
	f = all()
	f.needs[detect.NeedReadOnly] = needState{detect.CoverageUnavailable, "no read-only"}
	m = ruleCoverageFrom(f, detect.CoverageAvailable, "")
	if m[detect.RRefusedSweep].State != detect.CoverageDegraded || m[detect.RSecretSweep].State != detect.CoverageAvailable {
		t.Errorf("read-only missing: refused %s, secret %s", m[detect.RRefusedSweep].State, m[detect.RSecretSweep].State)
	}

	// Item 2: one connection, stream receiving, selection only, no scan read.
	sel := all()
	sel.feeds = []trailFeed{{Account: "111111111111", Stream: true}}
	m = ruleCoverageFrom(sel, detect.CoverageAvailable, "")
	degraded := map[detect.ID]string{detect.D3: "EC2 instance profiles", detect.D5: "authorization refusals",
		detect.D7:            "sign-ins through an identity provider",
		detect.RRefusedSweep: "authorization refusals", detect.RXAccount: "sharing calls (EC2", detect.RRhythm: "calls to services",
		detect.RFastPivot: "calls to services", detect.RKeyNewPlace: "calls to services", detect.ROffAWSRoleCreds: "calls to services",
		detect.RModelThenAct: "calls to services", detect.RIndicator: "calls to services", detect.RCognitoChain: "calls to services",
		detect.RUnusualAction: "calls to services", detect.RDormantKey: "calls to services", detect.RSessionPlaces: "calls to services", detect.RSlowSpread: "calls to services",
		detect.ROutsidePolicy: "calls to services"}
	for id, what := range degraded {
		c := m[id]
		if c.State != detect.CoverageDegraded || !strings.Contains(c.Reason, what) || !strings.Contains(c.Reason, "ForwardAllManagementEvents") ||
			!strings.Contains(c.Reason, "111111111111") {
			t.Errorf("%s with the selection only: %s (%s)", id, c.State, c.Reason)
		}
	}
	for _, s := range []string{"RDS", "SNS", "SQS", "RAM"} {
		if !strings.Contains(m[detect.RXAccount].Reason, "sharing calls ("+s) {
			t.Errorf("R-XACCOUNT reason misses %s: %s", s, m[detect.RXAccount].Reason)
		}
	}
	for _, s := range []string{"ECS", "CloudFormation"} {
		if !strings.Contains(m[detect.D3].Reason, s) {
			t.Errorf("D3 reason misses %s: %s", s, m[detect.D3].Reason)
		}
	}
	for _, id := range []detect.ID{detect.D1, detect.D2, detect.D4, detect.RSecretSweep, detect.RLogSecretSearch,
		detect.RAnonS3, detect.RWriteDelete, detect.RGuardDuty} {
		if m[id].State != detect.CoverageAvailable {
			t.Errorf("%s is in the selection: %s (%s)", id, m[id].State, m[id].Reason)
		}
	}
	// The stream observed forwarding every management event, or a scan read:
	// every rule available again.
	sel.feeds = []trailFeed{{Account: "111111111111", Stream: true, ForwardAll: true}}
	every(t, ruleCoverageFrom(sel, detect.CoverageAvailable, ""), detect.CoverageAvailable)
	sel.feeds = []trailFeed{{Account: "111111111111", Stream: true, Poll: true}}
	every(t, ruleCoverageFrom(sel, detect.CoverageAvailable, ""), detect.CoverageAvailable)
	// Two connections, one with the selection only: degraded naming it.
	sel.feeds = []trailFeed{{Account: "111111111111", Stream: true, ForwardAll: true}, {Account: "222222222222", Stream: true}}
	m = ruleCoverageFrom(sel, detect.CoverageAvailable, "")
	if c := m[detect.RXAccount]; c.State != detect.CoverageDegraded || !strings.Contains(c.Reason, "222222222222") ||
		strings.Contains(c.Reason, "111111111111") {
		t.Errorf("R-XACCOUNT over two connections: %s (%s)", c.State, c.Reason)
	}

	// The selection is read from the embedded template.
	if _, err := awsdiscovery.StreamSelection(); err != nil {
		t.Fatalf("stream selection: %v", err)
	}
	for _, c := range []struct {
		src   string
		names []string
		write bool
		want  bool
	}{
		{"secretsmanager.amazonaws.com", []string{"ListSecrets", "GetSecretValue"}, false, true},
		{"ssm.amazonaws.com", []string{"DescribeParameters", "GetParameters"}, false, true},
		{"ssm.amazonaws.com", []string{"GetParameterHistory"}, false, false},
		{"s3.amazonaws.com", []string{"PutBucketPolicy"}, true, true},
		{"s3.amazonaws.com", []string{"ListBuckets"}, false, false},
		{"ec2.amazonaws.com", []string{"RunInstances"}, true, false},
		{"ram.amazonaws.com", []string{"CreateResourceShare"}, true, false},
		{"logs.amazonaws.com", []string{"FilterLogEvents"}, false, true},
		{"logs.amazonaws.com", []string{"PutLogEvents"}, true, false},
	} {
		if got := awsdiscovery.StreamSelectedForwards(c.src, c.names, c.write); got != c.want {
			t.Errorf("selection forwards %s %v (write %v): %v, want %v", c.src, c.names, c.write, got, c.want)
		}
	}
	if q, args, ok := streamSelectionSQL(); !ok || !strings.Contains(q, "event_source IN ?") || len(args) == 0 {
		t.Errorf("selection SQL: %q %v", q, args)
	}
}
