package services

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

// Tracking replay (Ritam-IGA-Tracking-and-Alerts §3, S11, S15, S16):
// GET /agent-runtime/tracking/replay rebuilds, from retained evidence, a
// chronological view of one identity, one session (or access key) or one
// case: every event in event order (stable tie-break by the evidence id)
// with its receipt order, its decisions (the persisted shadow decisions of
// agent_tracking_decision when that table exists, else the read-time
// tracking/1 candidate), the revisions between them, the run link, the
// coverage gaps of the window and what retention may have removed.
//
// Read only, by construction: every statement runs in a READ ONLY
// transaction under row-level security (tenancy.InWorkspaceRead), so a
// replay cannot write an alert, a case, a baseline, a decision, a risk state
// or a notification. It calls no detection, no correlation and no sink.
// Replaying the same closed case twice returns the same events, decisions
// and recorded verdict (digest over them).

// Replay limits.
const (
	trackingReplayDefaultLimit = 500
	trackingReplayMaxLimit     = 1000
	trackingReplayDefaultSpan  = 7 * 24 * time.Hour
	trackingReplayMaxSpan      = 400 * 24 * time.Hour
	// trackingReplayLate: received this long after it happened is late.
	trackingReplayLate = time.Hour
)

// Replay bases.
const (
	TrackingReplayExact         = "exact"
	TrackingReplayReconstructed = "reconstructed"
)

// TrackingDecisionsUnavailable is the decisions state before migration 475.
const TrackingDecisionsUnavailable = "decisions_unavailable"

// trackingDecisionGate: Agent A's persisted shadow decisions (migration 475).
// Read only, through SQL that names only workspace_id and event_id; each row
// is read whole (to_jsonb) and parsed loosely.
var trackingDecisionGate = &agentSchemaGate{head: "475",
	relations: []string{"agent_tracking_decision"},
	columns: [][2]string{{"agent_tracking_decision", "event_id"}, {"agent_tracking_decision", "revision"},
		{"agent_tracking_decision", "policy_version"}}}

// TrackingReplayQuery selects what to replay: exactly one of IdentityID,
// Session ("sess:<issuer>/<name>@<issued>" or "key:<access key id>") and
// CaseID.
type TrackingReplayQuery struct {
	IdentityID *uuid.UUID
	Session    string
	CaseID     *uuid.UUID
	From, To   *time.Time
	Cursor     string
	Limit      int
	// WouldHaveAlerted: only historical events whose persisted decision
	// would have alerted had they been live (tracking/2 Q2).
	WouldHaveAlerted bool
	// HasExistingFinding: only events an alert cites; View "combined":
	// either (round 2 Q6). Each event is marked (marks).
	HasExistingFinding bool
	View               string
}

// TrackingDecision is one persisted shadow decision (A's row, read only).
type TrackingDecision struct {
	ID              string          `json:"id"`
	Provider        string          `json:"provider,omitempty"`
	EventID         string          `json:"event_id"`
	PolicyVersion   string          `json:"policy_version"`
	Revision        int             `json:"revision"`
	Mode            string          `json:"mode,omitempty"`
	Disposition     string          `json:"disposition"`
	Severity        *string         `json:"severity"`
	Impact          string          `json:"impact,omitempty"`
	Suspicion       string          `json:"suspicion,omitempty"`
	EvidenceQuality string          `json:"evidence_quality,omitempty"`
	Reasons         []string        `json:"reasons"`
	EvidenceRefs    []string        `json:"evidence_refs"`
	DecidedAt       *time.Time      `json:"decided_at"`
	Historical      bool            `json:"historical"`
	Test            bool            `json:"test"`
	Observed        json.RawMessage `json:"observed,omitempty"`
	Context         json.RawMessage `json:"context,omitempty"`
}

// TrackingRevision explains one revision against the one before it.
type TrackingRevision struct {
	Revision       int        `json:"revision"`
	PolicyVersion  string     `json:"policy_version"`
	DecidedAt      *time.Time `json:"decided_at"`
	Disposition    string     `json:"disposition"`
	Severity       *string    `json:"severity"`
	Changed        []string   `json:"changed"`
	AddedReasons   []string   `json:"added_reasons"`
	RemovedReasons []string   `json:"removed_reasons"`
}

// TrackingReplayEvent is one event of a replay.
type TrackingReplayEvent struct {
	// Seq is the event's place in event order; ReceiptSeq in the order
	// AuthSec first received the page's events.
	Seq        int `json:"seq"`
	ReceiptSeq int `json:"receipt_seq"`
	TrackingItem
	RawHash string `json:"raw_hash"`
	// Late: received an hour or more after it happened, or after an event
	// of this page that happened later (ArrivedAfterLater counts those).
	Late              bool   `json:"late"`
	ArrivedAfterLater int    `json:"arrived_after_later_events"`
	Historical        bool   `json:"historical"`
	HistoricalBasis   string `json:"historical_basis,omitempty"`
	// Decisions are the persisted revisions, oldest first; Revisions
	// explain each against the one before.
	Decisions []TrackingDecision `json:"decisions"`
	Revisions []TrackingRevision `json:"revisions"`
	// Basis: exact (a persisted decision of its time) or reconstructed (the
	// read-time candidate, from today's classification and alerts).
	Basis        string   `json:"basis"`
	BasisReasons []string `json:"basis_reasons"`
}

// TrackingRetention says what the window may have lost to retention.
type TrackingRetention struct {
	Days map[string]int `json:"retention_days"`
	// Cutoff is the shortest class's cutoff (receipt time); events received
	// before it may have been purged unless pinned or kept by a longer class.
	Cutoff         time.Time `json:"cutoff"`
	MayHaveExpired bool      `json:"may_have_expired"`
}

// TrackingCoverageRegion is one region of a connector over the window.
type TrackingCoverageRegion struct {
	ConnectorID uuid.UUID `json:"connector_id"`
	Region      string    `json:"region"`
	Expected    bool      `json:"expected"`
	// State: gap (part of the window was not read, whether or not events
	// arrived), receiving (read for the whole window, events in it),
	// read_empty (read for the whole window, none found). Never "quiet": a
	// gap is not evidence of silence.
	State   string   `json:"state"`
	Events  int64    `json:"events_in_window"`
	Sources []string `json:"sources"`
	Gaps    []string `json:"gaps"`
}

// TrackingCoverage is the window's coverage, from what AuthSec read.
type TrackingCoverage struct {
	State   string                   `json:"state"` // complete, partial, none, unknown
	Regions []TrackingCoverageRegion `json:"regions"`
	Note    string                   `json:"note"`
}

// TrackingReplayVerdict is a case's verdict as recorded (never recomputed).
type TrackingReplayVerdict struct {
	CaseID        uuid.UUID                 `json:"case_id"`
	Number        int                       `json:"number"`
	State         string                    `json:"state"`
	Outcome       *string                   `json:"outcome"`
	Severity      string                    `json:"severity"`
	ClosedAt      *time.Time                `json:"closed_at"`
	ClassifiedAt  *time.Time                `json:"classified_at"`
	ReopenedCount int                       `json:"reopened_count"`
	Alerts        []TrackingReplayCaseAlert `json:"alerts"`
}

// TrackingReplayCaseAlert is one alert of the case as recorded.
type TrackingReplayCaseAlert struct {
	ID           uuid.UUID `json:"id"`
	Detection    string    `json:"detection"`
	Severity     string    `json:"severity"`
	State        string    `json:"state"`
	Outcome      *string   `json:"outcome"`
	Historical   bool      `json:"historical"`
	JoinStrength string    `json:"join_strength"`
}

// TrackingWeakLink is a link the replay shows but does not rely on.
type TrackingWeakLink struct {
	Kind     string `json:"kind"` // run_link, case_membership
	Ref      string `json:"ref"`
	Strength string `json:"strength"`
}

// TrackingReplay is the answer of GET /agent-runtime/tracking/replay.
type TrackingReplay struct {
	Mode          string                 `json:"mode"` // replay
	ReadOnly      bool                   `json:"read_only"`
	PolicyVersion string                 `json:"policy_version"`
	Selector      map[string]string      `json:"selector"`
	From          time.Time              `json:"from"`
	To            time.Time              `json:"to"`
	Basis         string                 `json:"basis"`
	Decisions     string                 `json:"decisions"` // persisted, decisions_unavailable
	Events        []TrackingReplayEvent  `json:"events"`
	Incomplete    bool                   `json:"incomplete"`
	NextCursor    string                 `json:"next_cursor"`
	Retention     TrackingRetention      `json:"retention"`
	Coverage      TrackingCoverage       `json:"coverage"`
	WeakLinks     []TrackingWeakLink     `json:"weak_links"`
	Verdict       *TrackingReplayVerdict `json:"verdict"`
	Notifications string                 `json:"notifications"` // none: a replay never notifies
	// Digest is sha256 over the events, their decisions and the verdict:
	// equal on two replays of the same evidence.
	Digest string `json:"digest"`
	// Reason is set when the selection cannot hold events.
	Reason *string `json:"reason"`
}

// trackingGates are the schema states a tracking read needs.
type trackingGates struct {
	paths, alerts, broker, decisions, work, owed bool
	began                                        *time.Time // when decisions could first be stored
	beganErr                                     error      // it could not be read: a state read then fails
}

func trackingGatesOf(db *gorm.DB) trackingGates {
	var g trackingGates
	// TENANT-EXEMPT: the 470 schema check reads the Postgres catalog only.
	g.paths, _ = agentEvidencePathsGate.status(db)
	// TENANT-EXEMPT: the alert schema check reads the Postgres catalog only.
	g.alerts, _ = agentAlertsGate.status(db)
	// TENANT-EXEMPT: the R3 broker schema check reads the Postgres catalog only.
	g.broker, _ = trackingBrokerGate.status(db)
	// TENANT-EXEMPT: the 475 schema check reads the Postgres catalog only.
	g.decisions, _ = trackingDecisionGate.status(db)
	// TENANT-EXEMPT: the 556 schema check reads the Postgres catalog only.
	g.work, _ = agentTrackingWorkGate.status(db)
	// TENANT-EXEMPT: the 572 schema check reads the Postgres catalog only.
	g.owed, _ = pollPendingGate.status(db)
	// TENANT-EXEMPT: platform state only (the schema version's record).
	g.began, g.beganErr = trackingDecisionsBegan(db)
	return g
}

// trackingReadItems builds the tracking items of rows (classification,
// citing alerts, run link) and reads their persisted decisions, in tx.
func trackingReadItems(tx *gorm.DB, ws uuid.UUID, rows []trackingRow, g trackingGates) ([]TrackingItem, map[string][]TrackingDecision, error) {
	classes := map[string]trackingClass{}
	observed := map[string][]TrackingObservedAlert{}
	var targets, ids []string
	var oldest time.Time
	for i := range rows {
		if t := recordTarget(rows[i].Body).Target; t != "" {
			targets = append(targets, t)
		}
		ids = append(ids, rows[i].EventID)
		if oldest.IsZero() || rows[i].EventTime.Before(oldest) {
			oldest = rows[i].EventTime
		}
	}
	// AS-386: a secret read by name, resolved against the inventory.
	named, more, err := trackingNameMatchedRecords(tx, ws, rows)
	if err != nil {
		return nil, nil, err
	}
	targets = append(targets, more...)
	if len(targets) > 0 {
		if classes, err = trackingClassesOf(tx, ws, targets); err != nil {
			return nil, nil, err
		}
	}
	if g.alerts && len(ids) > 0 {
		var obs []TrackingObservedAlert
		if err := tx.Raw(`SELECT a.id, a.detection, a.severity, a.state, ref->>'event_id' AS event_id
		                    FROM agent_alert a, jsonb_array_elements(
		                         CASE WHEN jsonb_typeof(a.evidence) = 'array' THEN a.evidence ELSE '[]'::jsonb END) ref
		                   WHERE a.workspace_id = ? AND a.last_seen >= ? AND ref->>'event_id' = ANY(?)
		                   ORDER BY a.id`,
			ws, oldest.Add(-time.Hour), pq.Array(ids)).Scan(&obs).Error; err != nil {
			return nil, nil, err
		}
		for _, o := range obs {
			observed[o.EventID] = append(observed[o.EventID], o)
		}
	}
	items := make([]TrackingItem, 0, len(rows))
	links := map[uuid.UUID]trackingLinkRecord{}
	for _, r := range rows {
		items = append(items, trackingItemOfNamed(r, named, classes, observed[r.EventID], g.alerts))
		links[r.ID] = trackingLinkRecordOf(r.Body)
	}
	if err := applyTrackingLinks(tx, ws, items, links, g.broker); err != nil {
		return nil, nil, err
	}
	states, err := trackingStatesOf(tx, ws, trackingRowIDs(rows), g, time.Now().UTC())
	if err != nil {
		return nil, nil, err
	}
	for i := range items {
		items[i].applyReadTimeLink()
		items[i].setDecisionState(states[items[i].EventRef])
	}
	decisions := map[string][]TrackingDecision{}
	if g.decisions && len(ids) > 0 {
		var raw []string
		if err := tx.Raw(`SELECT to_jsonb(d)::text FROM agent_tracking_decision d
		                   WHERE d.workspace_id = ? AND d.event_id = ANY(?)`, ws, pq.Array(ids)).Scan(&raw).Error; err != nil {
			return nil, nil, err
		}
		for _, r := range raw {
			var d TrackingDecision
			if json.Unmarshal([]byte(r), &d) != nil || d.EventID == "" {
				continue
			}
			if d.DecidedAt != nil {
				t := d.DecidedAt.UTC()
				d.DecidedAt = &t
			}
			decisions[d.EventID] = append(decisions[d.EventID], d)
		}
		for k := range decisions {
			ds := decisions[k]
			sort.SliceStable(ds, func(i, j int) bool {
				if ds[i].PolicyVersion != ds[j].PolicyVersion {
					return ds[i].PolicyVersion < ds[j].PolicyVersion
				}
				return ds[i].Revision < ds[j].Revision
			})
		}
	}
	return items, decisions, nil
}

// trackingRevisions explains each revision against the one before it.
func trackingRevisions(ds []TrackingDecision) []TrackingRevision {
	out := []TrackingRevision{}
	for i, d := range ds {
		r := TrackingRevision{Revision: d.Revision, PolicyVersion: d.PolicyVersion, DecidedAt: d.DecidedAt,
			Disposition: d.Disposition, Severity: d.Severity, Changed: []string{}, AddedReasons: []string{}, RemovedReasons: []string{}}
		if i == 0 {
			r.Changed = append(r.Changed, "first_decision")
			r.AddedReasons = append(r.AddedReasons, d.Reasons...)
			out = append(out, r)
			continue
		}
		p := ds[i-1]
		if p.PolicyVersion != d.PolicyVersion {
			r.Changed = append(r.Changed, "policy_version")
		}
		if p.Disposition != d.Disposition {
			r.Changed = append(r.Changed, "disposition")
		}
		if strOr(p.Severity) != strOr(d.Severity) {
			r.Changed = append(r.Changed, "severity")
		}
		if p.Impact != d.Impact {
			r.Changed = append(r.Changed, "impact")
		}
		if p.Suspicion != d.Suspicion {
			r.Changed = append(r.Changed, "suspicion")
		}
		if p.EvidenceQuality != d.EvidenceQuality {
			r.Changed = append(r.Changed, "evidence_quality")
		}
		if string(p.Context) != string(d.Context) {
			r.Changed = append(r.Changed, "context")
		}
		was := map[string]bool{}
		for _, x := range p.Reasons {
			was[x] = true
		}
		now := map[string]bool{}
		for _, x := range d.Reasons {
			now[x] = true
			if !was[x] {
				r.AddedReasons = append(r.AddedReasons, x)
			}
		}
		for _, x := range p.Reasons {
			if !now[x] {
				r.RemovedReasons = append(r.RemovedReasons, x)
			}
		}
		out = append(out, r)
	}
	return out
}

// trackingSessionFormat is the session selector's documented format.
const trackingSessionFormat = `session must be "sess:<issuer>/<name>@<issue time>" (issuer = the role ARN, ` +
	`e.g. sess:arn:aws:iam::123456789012:role/MyRole/my-session@2026-12-21T12:20:01Z) or "key:<access key id>"; ` +
	`or give session_issuer (the role ARN), session_name and session_created_at (RFC 3339) as three parameters.`

// TrackingSessionSelector builds the replay's session key from the three
// friendlier parameters (the role ARN, the session name and the session's
// creation time, any RFC 3339 offset; stored records keep it in UTC to the
// second). given is false when none is set; all three are required together.
func TrackingSessionSelector(issuer, name, created string) (key string, given bool, err error) {
	issuer, name, created = strings.TrimSpace(issuer), strings.TrimSpace(name), strings.TrimSpace(created)
	if issuer == "" && name == "" && created == "" {
		return "", false, nil
	}
	if issuer == "" || name == "" || created == "" {
		return "", true, GovBadParam("session", "session_issuer, session_name and session_created_at go together. "+trackingSessionFormat)
	}
	if len(issuer)+len(name) > 2048 || !strings.HasPrefix(issuer, "arn:") || strings.ContainsAny(name, "/@") {
		return "", true, GovBadParam("session", trackingSessionFormat)
	}
	t, perr := time.Parse(time.RFC3339, created)
	if perr != nil {
		return "", true, GovBadParam("session_created_at", "session_created_at must be an RFC 3339 time. "+trackingSessionFormat)
	}
	return "sess:" + issuer + "/" + name + "@" + t.UTC().Truncate(time.Second).Format(time.RFC3339), true, nil
}

func strOr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// Replay is GET /agent-runtime/tracking/replay.
func (s *AgentEvidenceService) Replay(ctx context.Context, ws uuid.UUID, q TrackingReplayQuery) (*TrackingReplay, error) {
	n := 0
	for _, set := range []bool{q.IdentityID != nil, strings.TrimSpace(q.Session) != "", q.CaseID != nil} {
		if set {
			n++
		}
	}
	if n != 1 {
		return nil, GovBadParam("identity_id", "Name exactly one of identity_id, session and case_id.")
	}
	if q.From != nil && q.To != nil && q.To.Before(*q.From) {
		return nil, GovBadParam("to", "to must not be before from.")
	}
	if q.Limit <= 0 {
		q.Limit = trackingReplayDefaultLimit
	}
	if q.Limit > trackingReplayMaxLimit {
		q.Limit = trackingReplayMaxLimit
	}
	var cAt *time.Time
	var cID uuid.UUID
	if q.Cursor != "" {
		t, id, err := decodeAgentAlertCursor(q.Cursor)
		if err != nil {
			return nil, GovBadParam("cursor", "The cursor is not valid.")
		}
		cAt, cID = &t, id
	}
	if q.CaseID != nil {
		// TENANT-EXEMPT: the case schema check reads the Postgres catalog only.
		if err := RequireAgentCases(s.db); err != nil {
			return nil, err
		}
	}
	now := s.now().UTC()
	// TENANT-EXEMPT: schema checks read the Postgres catalog only.
	g := trackingGatesOf(s.db)
	out := &TrackingReplay{Mode: "replay", ReadOnly: true, PolicyVersion: TrackingPolicyVersion, Selector: map[string]string{},
		Decisions: "persisted", Events: []TrackingReplayEvent{}, WeakLinks: []TrackingWeakLink{}, Notifications: "none"}
	if !g.decisions {
		out.Decisions = TrackingDecisionsUnavailable
	}
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		var where string
		var args []any
		var from, to time.Time
		var connectors []uuid.UUID
		switch {
		case q.CaseID != nil:
			out.Selector["case_id"] = q.CaseID.String()
			sc, members, err := agentCaseScope(tx, ws, *q.CaseID)
			if err != nil {
				return err
			}
			v, err := trackingCaseVerdict(tx, ws, *q.CaseID, members)
			if err != nil {
				return err
			}
			out.Verdict = v
			for _, a := range members {
				connectors = append(connectors, a.ConnectorID)
			}
			for _, c := range sc.calls {
				if c.ConnectorID != nil {
					connectors = append(connectors, *c.ConnectorID)
				}
			}
			for _, a := range v.Alerts {
				if a.JoinStrength != "strong" {
					out.WeakLinks = append(out.WeakLinks, TrackingWeakLink{Kind: "case_membership", Ref: a.ID.String(), Strength: a.JoinStrength})
				}
			}
			// Replay selects by credential only: the credential reason
			// (DECISION C5-6a).
			if sc.credReason != nil {
				out.Reason = sc.credReason
			}
			if sc.From != nil {
				from, to = *sc.From, *sc.To
			}
			where, args = agentCaseCredentialWhere(sc)
		case q.IdentityID != nil:
			out.Selector["identity_id"] = q.IdentityID.String()
			var ids []struct {
				NativeID    string
				ConnectorID *uuid.UUID
			}
			if err := tx.Raw(`SELECT native_id, connector_id FROM cloud_identity WHERE workspace_id = ? AND id = ?`,
				ws, *q.IdentityID).Scan(&ids).Error; err != nil {
				return err
			}
			if len(ids) == 0 || ids[0].NativeID == "" {
				return GovNotFound()
			}
			if ids[0].ConnectorID != nil {
				connectors = append(connectors, *ids[0].ConnectorID)
			}
			where, args = `(principal = ? OR session_issuer = ?)`, []any{ids[0].NativeID, ids[0].NativeID}
		default:
			key := strings.TrimSpace(q.Session)
			out.Selector["session"] = key
			if id, ok := strings.CutPrefix(key, "key:"); ok && strings.TrimSpace(id) != "" {
				where, args = `access_key_id = ?`, []any{strings.TrimSpace(id)}
				break
			}
			issuer, name, issued, ok := ParseAgentCaseSession(key)
			if !ok || name == "" || issued == "" {
				return GovBadParam("session", trackingSessionFormat)
			}
			where, args = `(session_issuer = ? AND session_name = ? AND body->>'session_created_at' = ?)`, []any{issuer, name, issued}
			if t, err := time.Parse(time.RFC3339, issued); err == nil {
				// A role session lasts at most 12 hours.
				from, to = t.UTC(), t.UTC().Add(12*time.Hour+AgentCaseTimelinePad)
			}
		}
		if q.From != nil {
			from = q.From.UTC()
		}
		if q.To != nil {
			to = q.To.UTC()
		}
		if to.IsZero() {
			to = now
		}
		if from.IsZero() {
			from = to.Add(-trackingReplayDefaultSpan)
		}
		if to.Sub(from) > trackingReplayMaxSpan {
			return GovBadParam("from", "The window must be at most 400 days.")
		}
		out.From, out.To = from, to
		ret, err := readEvidenceRetention(tx, ws)
		if err != nil {
			return err
		}
		out.Retention = trackingRetentionOf(ret, from, now)
		if where == "" {
			out.Basis = TrackingReplayExact
			out.Coverage = TrackingCoverage{State: "unknown", Regions: []TrackingCoverageRegion{},
				Note: "The selection names no credential, so no event can be selected."}
			return nil
		}
		cols := agentEvidenceColumns
		if g.paths {
			cols += `, delivery_paths`
		}
		sq := `SELECT ` + cols + ` FROM agent_evidence_event WHERE workspace_id = ? AND event_time >= ? AND event_time <= ? AND ` + where
		sargs := append([]any{ws, from, to}, args...)
		if cAt != nil {
			sq += ` AND (event_time, id) > (?, ?)`
			sargs = append(sargs, *cAt, cID)
		}
		if q.WouldHaveAlerted || q.HasExistingFinding || q.View != "" {
			if q.WouldHaveAlerted {
				out.Selector["would_have_alerted"] = "true"
			}
			if q.HasExistingFinding {
				out.Selector["has_existing_finding"] = "true"
			}
			if q.View != "" {
				out.Selector["view"] = q.View
			}
			hist, ok := trackingHistoryFilterSQL("agent_evidence_event", q.WouldHaveAlerted, q.HasExistingFinding, q.View, g.decisions, g.alerts)
			if !ok {
				return trackingFilterUnavailable()
			}
			sq += hist
		}
		sq += ` ORDER BY event_time, id LIMIT ?`
		sargs = append(sargs, q.Limit+1)
		var rows []trackingRow
		if err := tx.Raw(sq, sargs...).Scan(&rows).Error; err != nil {
			return err
		}
		if len(rows) > q.Limit {
			rows = rows[:q.Limit]
			last := rows[len(rows)-1]
			out.Incomplete, out.NextCursor = true, encodeAgentAlertCursor(last.EventTime, last.ID)
		}
		items, decisions, err := trackingReadItems(tx, ws, rows, g)
		if err != nil {
			return err
		}
		for _, r := range rows {
			if r.ConnectorID != nil {
				connectors = append(connectors, *r.ConnectorID)
			}
		}
		since, err := trackingMonitoringSince(tx, ws, connectors)
		if err != nil {
			return err
		}
		out.Events = trackingReplayEvents(rows, items, decisions, since, g.decisions)
		out.Basis = TrackingReplayExact
		for _, e := range out.Events {
			if e.Basis != TrackingReplayExact {
				out.Basis = TrackingReplayReconstructed
			}
			if e.LinkStrength == TrackingLinkSuggested {
				out.WeakLinks = append(out.WeakLinks, TrackingWeakLink{Kind: "run_link", Ref: e.EventRef.String(), Strength: e.LinkStrength})
			}
		}
		out.Coverage, err = trackingCoverageOf(tx, ws, connectors, from, to)
		return err
	})
	if err != nil {
		return nil, err
	}
	out.Digest = trackingReplayDigest(out)
	return out, nil
}

// trackingRetentionOf: the shortest class's cutoff, and whether the window
// starts before it.
func trackingRetentionOf(ret AgentEvidenceRetention, from, now time.Time) TrackingRetention {
	min := 0
	for _, d := range ret.Days {
		if min == 0 || d < min {
			min = d
		}
	}
	cut := now.Add(-time.Duration(min) * 24 * time.Hour)
	return TrackingRetention{Days: ret.Days, Cutoff: cut, MayHaveExpired: from.Before(cut)}
}

// trackingMonitoringSince reads each AWS connector's monitoring start.
func trackingMonitoringSince(tx *gorm.DB, ws uuid.UUID, ids []uuid.UUID) (map[uuid.UUID]time.Time, error) {
	out := map[uuid.UUID]time.Time{}
	ids = trackingUniqueIDs(ids)
	if len(ids) == 0 {
		return out, nil
	}
	var cs []models.CloudConnector
	if err := tx.Select("id", "workspace_id", "provider", "attrs").
		Where("workspace_id = ? AND id IN ? AND provider = ?", ws, ids, models.CloudProviderAWS).Find(&cs).Error; err != nil {
		return nil, err
	}
	for i := range cs {
		if t := cs[i].AWSAttrs().MonitoringSince; t != nil {
			out[cs[i].ID] = t.UTC()
		}
	}
	return out, nil
}

func trackingUniqueIDs(ids []uuid.UUID) []uuid.UUID {
	seen := map[uuid.UUID]bool{}
	out := []uuid.UUID{}
	for _, id := range ids {
		if id != uuid.Nil && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

// trackingReplayEvents orders the page's events (pure).
func trackingReplayEvents(rows []trackingRow, items []TrackingItem, decisions map[string][]TrackingDecision,
	since map[uuid.UUID]time.Time, decisionsRead bool) []TrackingReplayEvent {
	out := make([]TrackingReplayEvent, len(rows))
	byReceipt := make([]int, len(rows))
	for i := range rows {
		byReceipt[i] = i
	}
	sort.SliceStable(byReceipt, func(a, b int) bool {
		ra, rb := rows[byReceipt[a]], rows[byReceipt[b]]
		if !ra.ReceivedAt.Equal(rb.ReceivedAt) {
			return ra.ReceivedAt.Before(rb.ReceivedAt)
		}
		return ra.ID.String() < rb.ID.String()
	})
	receipt := make([]int, len(rows))
	for pos, i := range byReceipt {
		receipt[i] = pos + 1
	}
	for i, r := range rows {
		e := TrackingReplayEvent{Seq: i + 1, ReceiptSeq: receipt[i], TrackingItem: items[i], RawHash: r.RawHash,
			Decisions: []TrackingDecision{}, Revisions: []TrackingRevision{}, BasisReasons: []string{}}
		for j, o := range rows {
			if o.EventTime.After(r.EventTime) && o.ReceivedAt.Before(r.ReceivedAt) && j != i {
				e.ArrivedAfterLater++
			}
		}
		e.Late = e.ArrivedAfterLater > 0 || r.ReceivedAt.Sub(r.EventTime) >= trackingReplayLate
		switch {
		case r.Source == agentruntime.DeliveryTrailBackfill:
			e.Historical, e.HistoricalBasis = true, "trail_backfill_import"
		case r.ConnectorID != nil && !since[*r.ConnectorID].IsZero() && r.EventTime.Before(since[*r.ConnectorID]):
			e.Historical, e.HistoricalBasis = true, "before_monitoring_since"
		}
		retro := false
		if ds := decisions[r.EventID]; len(ds) > 0 {
			last := ds[len(ds)-1]
			retro = trackingContextWouldHaveAlerted(last.Historical, last.Context)
		}
		e.Marks = trackingMarks(e.Observed, retro)
		if ds := decisions[r.EventID]; len(ds) > 0 {
			e.Decisions = ds
			e.Revisions = trackingRevisions(ds)
			e.Basis = TrackingReplayExact
			e.BasisReasons = append(e.BasisReasons, "persisted_decision")
			if last := ds[len(ds)-1]; last.Disposition != e.Candidate.Disposition {
				e.BasisReasons = append(e.BasisReasons, "read_time_candidate_differs")
			}
		} else {
			e.Basis = TrackingReplayReconstructed
			if decisionsRead {
				e.BasisReasons = append(e.BasisReasons, "no_persisted_decision")
			} else {
				e.BasisReasons = append(e.BasisReasons, TrackingDecisionsUnavailable)
			}
			if e.Target.Ref != nil {
				e.BasisReasons = append(e.BasisReasons, "classification_read_today")
			}
			if e.Target.Basis == "not_recorded" {
				e.BasisReasons = append(e.BasisReasons, "target_not_recorded")
			}
		}
		out[i] = e
	}
	return out
}

// trackingCaseVerdict reads the case's verdict and its alerts as recorded.
func trackingCaseVerdict(tx *gorm.DB, ws, id uuid.UUID, members []AgentCaseAlert) (*TrackingReplayVerdict, error) {
	c, err := getAgentCase(tx, ws, id)
	if err != nil {
		return nil, err
	}
	v := &TrackingReplayVerdict{CaseID: c.ID, Number: c.Number, State: c.State, Outcome: c.Outcome, Severity: c.Severity,
		ClosedAt: utcPtr(c.ClosedAt), ClassifiedAt: utcPtr(c.ClassifiedAt), ReopenedCount: c.ReopenedCount, Alerts: []TrackingReplayCaseAlert{}}
	var joins []struct {
		AlertID      uuid.UUID
		JoinStrength *string
	}
	if err := tx.Raw(`SELECT alert_id, join_strength FROM agent_case_alert WHERE workspace_id = ? AND case_id = ?`, ws, id).
		Scan(&joins).Error; err != nil {
		return nil, err
	}
	join := map[uuid.UUID]string{}
	for _, j := range joins {
		join[j.AlertID] = AgentCaseJoinUnrecorded
		if j.JoinStrength != nil {
			join[j.AlertID] = *j.JoinStrength
		}
	}
	for _, a := range members {
		v.Alerts = append(v.Alerts, TrackingReplayCaseAlert{ID: a.ID, Detection: a.Detection, Severity: a.Severity, State: a.State,
			Outcome: a.Outcome, Historical: a.Historical, JoinStrength: join[a.ID]})
	}
	sort.Slice(v.Alerts, func(i, j int) bool { return v.Alerts[i].ID.String() < v.Alerts[j].ID.String() })
	return v, nil
}

// trackingCoverageOf judges every region of the connectors over [from, to]
// from what AuthSec received and read (S15). A region that could not be read
// or did not deliver is a gap, never quiet.
func trackingCoverageOf(tx *gorm.DB, ws uuid.UUID, ids []uuid.UUID, from, to time.Time) (TrackingCoverage, error) {
	out := TrackingCoverage{State: "unknown", Regions: []TrackingCoverageRegion{},
		Note: "Per region over the window: receiving (events arrived), read_empty (CloudTrail was read for the whole window " +
			"and held none), gap (not read, read failed, partly read, or the stream never or no longer delivered). " +
			"A gap is not a quiet region: nothing is inferred about what happened there."}
	ids = trackingUniqueIDs(ids)
	if len(ids) == 0 {
		return out, nil
	}
	var cs []models.CloudConnector
	if err := tx.Select("id", "workspace_id", "provider", "attrs").
		Where("workspace_id = ? AND id IN ? AND provider = ?", ws, ids, models.CloudProviderAWS).Order("id").Find(&cs).Error; err != nil {
		return out, err
	}
	covered, gaps := 0, 0
	for i := range cs {
		c := &cs[i]
		var counts []struct {
			Region string
			Source string
			N      int64
		}
		if err := tx.Raw(`SELECT region, source, count(*) AS n FROM agent_evidence_event
		                   WHERE workspace_id = ? AND connector_id = ? AND event_time >= ? AND event_time <= ? AND region <> ''
		                   GROUP BY region, source`, ws, c.ID, from, to).Scan(&counts).Error; err != nil {
			return out, err
		}
		var cursors []struct {
			Region      string
			CoveredFrom time.Time
			ReadTo      time.Time
			Partial     bool
			Failed      bool
		}
		// last_error is never returned: only whether the last attempt failed.
		if err := tx.Raw(`SELECT region, covered_from, read_to, partial, (last_error <> '') AS failed FROM cloud_trail_cursor
		                   WHERE workspace_id = ? AND connector_id = ? AND stream = 'general'`, ws, c.ID).Scan(&cursors).Error; err != nil {
			return out, err
		}
		var stream []struct{ ConnectorID uuid.UUID }
		if err := tx.Raw(`SELECT connector_id FROM agent_event_stream WHERE workspace_id = ? AND connector_id = ? AND revoked_at IS NULL`,
			ws, c.ID).Scan(&stream).Error; err != nil {
			return out, err
		}
		var hbs []struct {
			SourceRef   string
			SilentSince *time.Time
		}
		if err := tx.Raw(`SELECT source_ref, silent_since FROM source_heartbeat
		                   WHERE workspace_id = ? AND connector_id = ? AND source_kind = ? AND source_ref LIKE ?`,
			ws, c.ID, agentruntime.DeliveryAWSStream, HeartbeatRef(c.ID)+"/region/%").Scan(&hbs).Error; err != nil {
			return out, err
		}
		expected := map[string]bool{}
		for _, r := range expectedStreamRegions(c.AWSAttrs().Regions) {
			expected[r] = true
		}
		all := map[string]*TrackingCoverageRegion{}
		get := func(r string) *TrackingCoverageRegion {
			if all[r] == nil {
				all[r] = &TrackingCoverageRegion{ConnectorID: c.ID, Region: r, Expected: expected[r], Sources: []string{}, Gaps: []string{}}
			}
			return all[r]
		}
		for r := range expected {
			get(r)
		}
		for _, n := range counts {
			x := get(n.Region)
			x.Events += n.N
			x.Sources = append(x.Sources, n.Source)
		}
		polled := map[string]bool{}
		for _, cu := range cursors {
			x := get(cu.Region)
			polled[cu.Region] = true
			switch {
			case cu.Failed && cu.ReadTo.Before(to):
				x.Gaps = append(x.Gaps, "read_failed")
			case cu.ReadTo.Before(to):
				x.Gaps = append(x.Gaps, "not_read_yet")
			}
			if cu.CoveredFrom.After(from) {
				x.Gaps = append(x.Gaps, "window_start_not_read")
			}
			if cu.Partial {
				x.Gaps = append(x.Gaps, "partial_read")
			}
		}
		streamOn := len(stream) > 0
		heard := map[string]*time.Time{}
		for _, h := range hbs {
			if i := strings.LastIndex(h.SourceRef, "/region/"); i >= 0 {
				heard[h.SourceRef[i+len("/region/"):]] = h.SilentSince
			}
		}
		for r, x := range all {
			if !polled[r] {
				x.Gaps = append(x.Gaps, "not_polled")
			}
			if streamOn {
				silent, ok := heard[r]
				switch {
				case !ok:
					x.Gaps = append(x.Gaps, "stream_never_seen")
				case silent != nil && silent.Before(to):
					x.Gaps = append(x.Gaps, "stream_silent")
				}
			}
			sort.Strings(x.Sources)
			x.State = trackingRegionState(x.Events, x.Gaps)
			if x.State == "gap" {
				gaps++
			}
			if x.State != "gap" || x.Events > 0 {
				covered++
			}
		}
		names := make([]string, 0, len(all))
		for r := range all {
			names = append(names, r)
		}
		sort.Strings(names)
		for _, r := range names {
			out.Regions = append(out.Regions, *all[r])
		}
	}
	switch {
	case len(out.Regions) == 0:
	case gaps == 0:
		out.State = "complete"
	case covered == 0:
		out.State = "none"
	default:
		out.State = "partial"
	}
	return out, nil
}

// trackingRegionState is a region's state over the window. Events that did
// arrive never prove that the rest was read: only a finished CloudTrail read
// of the whole window does, so a silent stream alone is not a gap.
func trackingRegionState(events int64, gaps []string) string {
	switch {
	case hasAnyGap(gaps, "not_polled", "read_failed", "not_read_yet", "window_start_not_read", "partial_read"):
		return "gap"
	case events > 0:
		return "receiving"
	}
	return "read_empty"
}

func hasAnyGap(gaps []string, any ...string) bool {
	for _, g := range gaps {
		for _, a := range any {
			if g == a {
				return true
			}
		}
	}
	return false
}

// trackingReplayDigest is sha256 over what a replay must reproduce: the
// events (evidence id, event id, raw hash, candidate, run link, decisions)
// and the recorded verdict. Retention and coverage, which move with time,
// are left out.
func trackingReplayDigest(r *TrackingReplay) string {
	type ev struct {
		Ref       uuid.UUID          `json:"r"`
		EventID   string             `json:"e"`
		Hash      string             `json:"h"`
		Candidate TrackingCandidate  `json:"c"`
		RunRef    *string            `json:"l"`
		Strength  string             `json:"s"`
		Decisions []TrackingDecision `json:"d"`
	}
	evs := make([]ev, 0, len(r.Events))
	for _, e := range r.Events {
		evs = append(evs, ev{e.EventRef, e.EventID, e.RawHash, e.Candidate, e.RunRef, e.LinkStrength, e.Decisions})
	}
	raw, _ := json.Marshal(map[string]any{"events": evs, "verdict": r.Verdict, "selector": r.Selector,
		"from": r.From, "to": r.To, "cursor": r.NextCursor})
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}
