package services

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
)

// SecOps A2 unit checks (no database): the source states and the trail
// judgement (DECISIONS A2-2, A2-3, A2-8), the overview's rules part, the
// fail-closed capabilities, and null reasons.

func a2Conn(stream *agentEventStreamRow, poll, gd *time.Time) awsSourceConnector {
	return awsSourceConnector{ID: uuid.New(), AccountID: "111111111111", Status: "active", stream: stream, pollAt: poll, gdAt: gd}
}

func a2At(t time.Time) *time.Time { return &t }

func TestA2SourceStatesAndTrail(t *testing.T) {
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	recent := a2At(now.Add(-5 * time.Minute))
	active := &agentEventStreamRow{CreatedAt: now.Add(-48 * time.Hour), LastReceivedAt: recent}
	revoked := &agentEventStreamRow{CreatedAt: now.Add(-48 * time.Hour), LastReceivedAt: recent, RevokedAt: a2At(now.Add(-time.Minute))}

	// Active and receiving: the stream feeds the trail; GuardDuty receiving.
	c := a2Conn(active, nil, recent)
	if c.streamSource(now).State != StreamRegionReceiving || c.trail(now) != CoverageTrailStream ||
		c.guardDutySource(now).State != StreamRegionReceiving {
		t.Fatalf("active: stream %v trail %v gd %v", c.streamSource(now), c.trail(now), c.guardDutySource(now))
	}
	// Revoked: the stream and GuardDuty are silent from the revocation, even
	// with a fresh receipt (A2-2, A2-8); nothing feeds the trail.
	c = a2Conn(revoked, nil, recent)
	s, g := c.streamSource(now), c.guardDutySource(now)
	if s.State != StreamRegionSilent || s.SilentSince == nil || !s.SilentSince.Equal(*revoked.RevokedAt) ||
		g.State != StreamRegionSilent || g.SilentSince == nil || c.trail(now) != CoverageTrailNone {
		t.Fatalf("revoked: stream %+v gd %+v trail %v", s, g, c.trail(now))
	}
	// Revoked, but a scan read CloudTrail within 8 days: the poll feeds it.
	c = a2Conn(revoked, a2At(now.Add(-24*time.Hour)), nil)
	if c.trail(now) != CoverageTrailPoll {
		t.Fatalf("revoked with a scan read: trail %v", c.trail(now))
	}
	// A revoked stream that never delivered is never_seen, not silent.
	c = a2Conn(&agentEventStreamRow{CreatedAt: now.Add(-time.Hour), RevokedAt: a2At(now)}, nil, nil)
	if st := c.streamSource(now).State; st != StreamRegionNeverSeen {
		t.Fatalf("never delivered, revoked: %v", st)
	}
	// No stream at all: never_seen; GuardDuty's old receipt cannot be
	// receiving without a stream.
	c = a2Conn(nil, nil, recent)
	if c.streamSource(now).State != StreamRegionNeverSeen || c.guardDutySource(now).State != StreamRegionSilent {
		t.Fatalf("no stream: %v %v", c.streamSource(now), c.guardDutySource(now))
	}
	// Silent after silent_after without a receipt.
	c = a2Conn(&agentEventStreamRow{CreatedAt: now.Add(-48 * time.Hour), LastReceivedAt: a2At(now.Add(-3 * time.Hour)),
		SilentAfterSeconds: 3600}, nil, nil)
	if s := c.streamSource(now); s.State != StreamRegionSilent || s.SilentAfterMinutes != 60 {
		t.Fatalf("quiet stream: %+v", s)
	}
}

func TestA2TrailNeedOverConnections(t *testing.T) {
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	fed := a2Conn(&agentEventStreamRow{CreatedAt: now.Add(-time.Hour), LastReceivedAt: a2At(now.Add(-time.Minute))}, nil, nil)
	unfed := a2Conn(nil, nil, nil)
	unfed.AccountID = "222222222222"
	if st, r := trailNeed(nil, now); st != detect.CoverageUnavailable || r == "" {
		t.Fatalf("no connection: %v %q", st, r)
	}
	if st, r := trailNeed([]awsSourceConnector{fed}, now); st != detect.CoverageAvailable || r != "" {
		t.Fatalf("all fed: %v %q", st, r)
	}
	if st, r := trailNeed([]awsSourceConnector{fed, unfed}, now); st != detect.CoverageDegraded || !strings.Contains(r, "222222222222") {
		t.Fatalf("some fed: %v %q", st, r)
	}
	if st, _ := trailNeed([]awsSourceConnector{unfed}, now); st != detect.CoverageUnavailable {
		t.Fatalf("none fed: %v", st)
	}
}

// A revoked stream's region is silent since the revocation (C1 reads it
// silent with no time).
func TestA2RevokedRegionSilentSince(t *testing.T) {
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	rev := now.Add(-time.Minute)
	c := a2Conn(&agentEventStreamRow{CreatedAt: now.Add(-time.Hour), LastReceivedAt: a2At(now.Add(-2 * time.Minute)), RevokedAt: &rev},
		nil, a2At(now.Add(-2*time.Minute)))
	c.regionHB = []heartbeatRow{
		{SourceKind: "aws_stream", SourceRef: HeartbeatRef(c.ID) + "/region/us-east-1", LastReceivedAt: a2At(now.Add(-2 * time.Minute))},
		{SourceKind: DeliveryAWSGuardDuty, SourceRef: HeartbeatRef(c.ID) + "/region/us-east-1", LastReceivedAt: a2At(now.Add(-2 * time.Minute))},
	}
	out := buildCoverageConnector(c, nil, now)
	if out.Stream != AgentEventStreamRevoked || out.Trail != CoverageTrailNone || len(out.Regions) != 1 {
		t.Fatalf("connector: %+v", out)
	}
	for _, s := range out.Regions[0].Sources {
		switch s.Source {
		case CoverageSourceStream, CoverageSourceGuardDuty:
			if s.State != StreamRegionSilent || s.SilentSince == nil || !s.SilentSince.Equal(rev) {
				t.Errorf("region %s: %+v", s.Source, s)
			}
		case CoverageSourcePoll:
			if s.State != StreamRegionNeverSeen {
				t.Errorf("region poll: %+v", s)
			}
		}
	}
}

func TestA2OverviewRulesPart(t *testing.T) {
	rules := []RuleCoverage{
		{ID: "D1", Name: "one", State: detect.CoverageAvailable},
		{ID: "D2", Name: "two", State: detect.CoverageDegraded, Reason: "some"},
		{ID: "D3", Name: "three", State: detect.CoverageUnavailable, Reason: "none"},
	}
	out := overviewRules(rules)
	items := out["items"].([]OverviewRule)
	if out["unavailable"] != int64(1) || out["degraded"] != int64(1) || len(items) != 2 || items[0].ID != "D3" || items[1].ID != "D2" {
		t.Fatalf("rules part: %+v", out)
	}
}

// Without a database every part fails closed with its reason and code, and
// nothing is counted (DECISION A2-4).
func TestA2OverviewFailsClosed(t *testing.T) {
	view, down, err := Overview(t.Context(), nil, uuid.New(), uuid.Nil, time.Now())
	if err != nil || !down {
		t.Fatalf("down=%v err=%v", down, err)
	}
	for _, p := range OverviewParts {
		m, ok := view[p].(map[string]any)
		if !ok || m["available"] != false || m["reason"] == nil || m["code"] == "" || len(m) != 3 {
			t.Errorf("part %s: %v", p, view[p])
		}
	}
	caps := OverviewCapabilities(nil)
	if caps["available"] != false || caps["reason"] == nil {
		t.Fatalf("capabilities: %v", caps)
	}
	if c := ApprovalsCapabilities(nil); c["available"] != false || c["reason"] == nil {
		t.Fatalf("approvals capabilities: %v", c)
	}
	if c := CoverageReportCapabilities(nil); c["available"] != false || c["reason"] == nil {
		t.Fatalf("coverage capabilities: %v", c)
	}
	if c := DetectionRulesCapabilities(t.Context(), nil, uuid.New()); c["available"] != false || c["reason"] == nil {
		t.Fatalf("detection_rules capabilities: %v", c)
	}
	var ge *GovError
	if e, ok := ErrOverviewUnavailable(view).(*GovError); !ok || e.Status != 503 {
		t.Fatalf("503: %v", e)
	} else {
		ge = e
	}
	if raw, _ := json.Marshal(ge.Body()); !strings.Contains(string(raw), GovCodeOverviewUnavailable) {
		t.Fatalf("503 body: %s", raw)
	}
}

// An available rule's reason is null, never "" (contract: string or null).
func TestA2RuleCoverageReasonNull(t *testing.T) {
	raw, _ := json.Marshal(RuleCoverage{ID: "D1", State: detect.CoverageAvailable})
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	if v, ok := m["reason"]; !ok || v != nil {
		t.Fatalf("reason: %s", raw)
	}
	if f, ok := m["fields"].([]any); !ok || f == nil {
		t.Fatalf("fields must be an array: %s", raw)
	}
	raw, _ = json.Marshal(RuleCoverage{ID: "D3", State: detect.CoverageUnavailable, Reason: "no trail"})
	_ = json.Unmarshal(raw, &m)
	if m["reason"] != "no trail" {
		t.Fatalf("reason: %s", raw)
	}
}
