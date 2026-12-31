package services

import (
	"context"
	"slices"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	"github.com/authsec-ai/authsec/internal/tenancy"
)

/* agent_rule_runs.go: when each detection rule last ran and last matched. A
   rule has no schedule: the alert sink runs it on every call that arrives, so
   its last run is the newest call of the kind it reads that the sink
   processed (agent_alert_event_seen, kept RuleRunsKept). Nothing is stored
   for this. */

// RuleRunsKept is how far back a rule's last run is known.
const RuleRunsKept = time.Duration(detect.BaselineHours+24) * time.Hour

// RuleRun is one rule's last run. LastRunAt nil: none in RuleRunsKept, which
// for a rule that was off, or whose calls never arrived, is the plain truth.
// LastMatchAt is the newest call one of its alerts rests on; nil: no alert of
// it is kept.
type RuleRun struct {
	LastRunAt   *time.Time `json:"last_run_at"`
	LastMatchAt *time.Time `json:"last_match_at"`
}

// ruleSeenCalls are processed calls of one kind and when the newest was.
type ruleSeenCalls struct {
	EventSource string
	EventName   string
	Refused     bool
	SeenAt      time.Time
}

// s3DataNeed is what R-ANON-S3 and R-WRITE-DELETE read: S3 data events, which
// the contract names by their trail setting (NeedS3Data), not by call.
var s3DataNeed = detect.EventNeed{Source: "s3.amazonaws.com", Names: []string{"GetObject", "HeadObject", "ListObjects", "ListObjectsV2",
	"ListBucket", "GetObjectAcl", "GetBucketAcl", "ListObjectVersions", "PutObject", "DeleteObject", "DeleteObjects"}}

func (c ruleSeenCalls) readBy(n detect.EventNeed) bool {
	return (n.Source == detect.AnySource || n.Source == c.EventSource) &&
		(len(n.Names) == 0 || slices.Contains(n.Names, c.EventName)) && (!n.Refusals || c.Refused)
}

func laterOf(a *time.Time, b time.Time) *time.Time {
	if b.IsZero() || (a != nil && !b.After(*a)) {
		return a
	}
	b = b.UTC()
	return &b
}

// ruleRunsFrom is each rule's last run: seen are the processed calls by kind,
// newest the newest call processed of any kind (its record may not be kept),
// finding the newest GuardDuty finding received.
func ruleRunsFrom(seen []ruleSeenCalls, newest, finding time.Time) map[detect.ID]RuleRun {
	out := map[detect.ID]RuleRun{}
	for _, t := range detect.TelemetryContract {
		var last *time.Time
		needs := t.Events
		if slices.Contains(t.Needs, detect.NeedS3Data) {
			needs = append(slices.Clone(needs), s3DataNeed)
		}
		if slices.Contains(t.Needs, detect.NeedGuardDuty) {
			last = laterOf(last, finding)
		}
		for _, n := range needs {
			if n.Source == detect.AnySource && !n.Refusals {
				last = laterOf(last, newest)
				continue
			}
			for _, c := range seen {
				if c.readBy(n) {
					last = laterOf(last, c.SeenAt)
				}
			}
		}
		for _, id := range t.Rules {
			out[id] = RuleRun{LastRunAt: last}
		}
	}
	return out
}

// RuleRuns is GET /coverage/rules' runs: every rule's last run and last match
// for ws. A rule that is off has no run, and one switched back on has none
// from before that.
func RuleRuns(ctx context.Context, db *gorm.DB, ws uuid.UUID, now time.Time) (map[detect.ID]RuleRun, error) {
	since := now.Add(-RuleRunsKept)
	var out map[detect.ID]RuleRun
	err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		var seen []ruleSeenCalls
		if err := tx.Raw(`SELECT e.event_source, e.event_name, e.outcome = 'denied' AS refused, max(s.seen_at) AS seen_at
		                    FROM agent_alert_event_seen s
		                    JOIN agent_evidence_event e ON e.workspace_id = s.workspace_id AND e.provider = 'aws' AND e.event_id = s.event_id
		                   WHERE s.workspace_id = ? AND s.seen_at >= ? GROUP BY 1, 2, 3`, ws, since).Scan(&seen).Error; err != nil {
			return err
		}
		var at struct{ Newest, Finding *time.Time }
		if err := tx.Raw(`SELECT (SELECT max(seen_at) FROM agent_alert_event_seen WHERE workspace_id = ? AND seen_at >= ?) AS newest,
		                         (SELECT max(received_at) FROM agent_guardduty_finding WHERE workspace_id = ? AND received_at >= ?) AS finding`,
			ws, since, ws, since).Scan(&at).Error; err != nil {
			return err
		}
		out = ruleRunsFrom(seen, timeOr(at.Newest), timeOr(at.Finding))
		var matched []struct {
			Detection string
			LastSeen  time.Time
		}
		if err := tx.Raw(`SELECT detection, max(last_seen) AS last_seen FROM agent_alert WHERE workspace_id = ? GROUP BY 1`, ws).Scan(&matched).Error; err != nil {
			return err
		}
		for _, m := range matched {
			if r, ok := out[detect.ID(m.Detection)]; ok {
				r.LastMatchAt = laterOf(nil, m.LastSeen)
				// A match is a run, whether or not its call was kept apart.
				if m.LastSeen.After(since) {
					r.LastRunAt = laterOf(r.LastRunAt, m.LastSeen)
				}
				out[detect.ID(m.Detection)] = r
			}
		}
		return ruleRunsWhileOn(tx, ws, out)
	})
	return out, err
}

// ruleRunsWhileOn drops the runs a rule can't have made: any while it is off,
// and those from before it was last switched back on.
func ruleRunsWhileOn(tx *gorm.DB, ws uuid.UUID, runs map[detect.ID]RuleRun) error {
	st, err := readAgentAlertSettings(tx, ws)
	if err != nil {
		return err
	}
	var off []struct {
		Rule  string
		Until time.Time
	}
	if err := tx.Raw(`SELECT d.key AS rule, max(v.superseded_at) AS until
	                    FROM agent_detection_rule_version v CROSS JOIN LATERAL jsonb_each(v.detections) d
	                   WHERE v.workspace_id = ? AND v.activated_at IS NOT NULL AND v.superseded_at IS NOT NULL
	                     AND d.value->>'enabled' = 'false' GROUP BY 1`, ws).Scan(&off).Error; err != nil {
		return err
	}
	until := map[string]time.Time{}
	for _, o := range off {
		until[o.Rule] = o.Until
	}
	for id, r := range runs {
		if !st.Detections[string(id)].Enabled || (r.LastRunAt != nil && r.LastRunAt.Before(until[string(id)])) {
			r.LastRunAt = nil
			runs[id] = r
		}
	}
	return nil
}

func timeOr(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return *t
}
