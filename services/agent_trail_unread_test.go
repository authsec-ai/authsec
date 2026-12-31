package services

import (
	"testing"
	"time"
)

// R-DORMANT-KEY takes silence as proof only for CloudTrail that was read.
func TestAgentTrailUnread(t *testing.T) {
	at := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	from := at.Add(-45 * 24 * time.Hour)
	read := agentTrailRead{CoveredFrom: at.Add(-7 * 24 * time.Hour), ReadTo: at}
	behind := agentTrailRead{CoveredFrom: at.Add(-24 * time.Hour), ReadTo: at, Partial: true}
	for _, c := range []struct {
		name  string
		reads []agentTrailRead
		want  bool
	}{
		{"never scanned", nil, false},
		{"read", []agentTrailRead{read}, false},
		{"behind", []agentTrailRead{read, behind}, true},
		{"cut short before the period", []agentTrailRead{{CoveredFrom: from.Add(-time.Hour), ReadTo: at, Partial: true}}, false},
		{"not read for the whole period", []agentTrailRead{read, {CoveredFrom: from.Add(-48 * time.Hour), ReadTo: from.Add(-time.Hour)}}, true},
	} {
		if got := (&agentDetectEnv{trailReads: c.reads}).unread(from); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}
