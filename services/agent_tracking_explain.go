package services

import (
	"context"
	"encoding/json"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/awsactions"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

/* agent_tracking_explain.go: the incident explanation of one tracked event
   (P0 of Aditya's round-2 decisions, AS-346). Read only.

   GET /agent-runtime/tracking/events/:event_ref/explain answers, for one
   stored event, the questions an analyst asks of it, each as statements
   marked

     observed     read from a stored record: the evidence record, a stored
                  decision, the inventory row as stored, an alert or a case
     inferred     derived from stored records by a rule written here (an
                  explicit Deny read from the configured policies, a
                  read-time candidate); it may be wrong, and says on what it
                  rests
     unavailable  AuthSec does not hold the evidence; the reason says why

   with the refs of the records it rests on ("evidence:<id>",
   "decision:<id>", "alert:<id>", "case:<id>", "cloud_identity:<id>",
   "cloud_resource:<id>", "cloud_policy:<id>", "broker_session:<id>").

   Never returned: AWS's error message (only the error code is stored), a
   policy document (only its row, name, kind and the statement's index), a
   secret or a request body. Missing evidence is never read as proof of
   safety: no event after the attempt is "none received" only when the
   window's coverage is complete, else unavailable.

   Every statement runs in one READ ONLY transaction under row-level
   security for the token's workspace (tenancy.InWorkspaceRead): another
   workspace's event is 404, and nothing is written, alerted or notified. */

// Explanation statuses.
const (
	TrackingObservedFact = "observed"
	TrackingInferredFact = "inferred"
	TrackingUnavailable  = "unavailable"
)

const (
	trackingExplainDefaultWindow = 30 * time.Minute
	trackingExplainNeighbours    = 100
)

// TrackingExplainQuery selects the event and the window around it.
type TrackingExplainQuery struct {
	EventRef uuid.UUID
	// Window before and after the event (default 30 minutes).
	Window time.Duration
}

// TrackingExplainStatement is one statement of the explanation.
type TrackingExplainStatement struct {
	// Question: initiator, session, before, target, denial, severity,
	// earlier_call, missing_for_high, after, coverage, alerts.
	Question string `json:"question"`
	Status   string `json:"status"` // observed, inferred, unavailable
	// Basis is a stable code for what the statement rests on (or, when
	// unavailable, why).
	Basis        string         `json:"basis"`
	Statement    string         `json:"statement"`
	Facts        map[string]any `json:"facts,omitempty"`
	EvidenceRefs []string       `json:"evidence_refs"`
}

// TrackingExplainEvent is one neighbouring event (before or after).
type TrackingExplainEvent struct {
	EventRef      uuid.UUID `json:"event_ref"`
	EventTime     time.Time `json:"event_time"`
	OffsetSeconds int64     `json:"offset_seconds"`
	Action        string    `json:"action"`
	Outcome       string    `json:"outcome"`
	ErrorCode     string    `json:"error_code,omitempty"`
	Target        *string   `json:"target"`
	// SameSession: the same role session (issuer, name, creation time);
	// false: the same principal in another session or none.
	SameSession bool `json:"same_session"`
}

// TrackingExplanation is the answer of the explain route.
type TrackingExplanation struct {
	Mode          string       `json:"mode"` // explain
	ReadOnly      bool         `json:"read_only"`
	PolicyVersion string       `json:"policy_version"`
	Event         TrackingItem `json:"event"`
	// SuggestedTitle is the title proposed for an incident opened on the call
	// (agentCaseCallTitle).
	SuggestedTitle string `json:"suggested_title"`

	WindowMinutes int                        `json:"window_minutes"`
	From          time.Time                  `json:"from"`
	To            time.Time                  `json:"to"`
	Statements    []TrackingExplainStatement `json:"statements"`
	Before        []TrackingExplainEvent     `json:"before"`
	After         []TrackingExplainEvent     `json:"after"`
	// BeforeTruncated and AfterTruncated: there are more calls in the window
	// than listed; the nearest ones are.
	BeforeTruncated bool               `json:"before_truncated"`
	AfterTruncated  bool               `json:"after_truncated"`
	Decisions       []TrackingDecision `json:"decisions"`
	DecisionState   string             `json:"decisions_state"` // persisted, none, decisions_unavailable
	Coverage        TrackingCoverage   `json:"coverage"`
	Legend          map[string]string  `json:"legend"`
	Notifications   string             `json:"notifications"` // none
}

// trackingExplainIdentity is the inventory row of the acting identity.
type trackingExplainIdentity struct {
	ID       uuid.UUID `gorm:"column:id"`
	Kind     string    `gorm:"column:kind"`
	Name     string    `gorm:"column:name"`
	NativeID string    `gorm:"column:native_id"`
}

// trackingExplainPolicy is one configured policy of the identity, read in
// memory only (the document never leaves this file).
type trackingExplainPolicy struct {
	ID         uuid.UUID       `gorm:"column:id"`
	Name       string          `gorm:"column:name"`
	PolicyKind string          `gorm:"column:policy_kind"`
	Attachment string          `gorm:"column:attachment_kind"`
	Document   json.RawMessage `gorm:"column:document"`
	Unreadable bool            `gorm:"column:unreadable"`
	FirstSeen  time.Time       `gorm:"column:first_seen_at"`
	LastSeen   time.Time       `gorm:"column:last_seen_at"`
}

// trackingPolicyMatch is one statement of a policy that applies.
type trackingPolicyMatch struct {
	Policy      *trackingExplainPolicy
	Index       int
	Conditional bool
}

// trackingPolicyReading is what the configured policies say of one action
// on one resource. Conditions are never evaluated: a conditional statement
// is reported as such.
type trackingPolicyReading struct {
	Deny, CondDeny, Allow, CondAllow []trackingPolicyMatch
	BoundaryPresent, BoundaryAllows  bool
	Unreadable                       int
	Policies                         int
}

// trackingStringList reads an IAM string-or-array field.
func trackingStringList(raw json.RawMessage) ([]string, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return []string{one}, true
	}
	var many []string
	if json.Unmarshal(raw, &many) == nil {
		return many, true
	}
	return nil, false
}

// trackingReadPolicies applies docs to action ("svc:Name") on resource (an
// ARN). Pure.
func trackingReadPolicies(docs []trackingExplainPolicy, action, resource string) trackingPolicyReading {
	var out trackingPolicyReading
	for i := range docs {
		p := &docs[i]
		out.Policies++
		boundary := p.Attachment == "boundary"
		if boundary {
			out.BoundaryPresent = true
		}
		if p.Unreadable || len(p.Document) == 0 {
			out.Unreadable++
			continue
		}
		var doc struct {
			Statement json.RawMessage `json:"Statement"`
		}
		if json.Unmarshal(p.Document, &doc) != nil {
			out.Unreadable++
			continue
		}
		var stmts []map[string]json.RawMessage
		if json.Unmarshal(doc.Statement, &stmts) != nil {
			var one map[string]json.RawMessage
			if json.Unmarshal(doc.Statement, &one) != nil {
				out.Unreadable++
				continue
			}
			stmts = []map[string]json.RawMessage{one}
		}
		for si, st := range stmts {
			var effect string
			_ = json.Unmarshal(st["Effect"], &effect)
			actOK := false
			if acts, ok := trackingStringList(st["Action"]); ok {
				for _, a := range acts {
					if a == "*" || awsactions.Matches(a, action) {
						actOK = true
						break
					}
				}
			} else if nacts, ok := trackingStringList(st["NotAction"]); ok {
				actOK = true
				for _, a := range nacts {
					if a == "*" || awsactions.Matches(a, action) {
						actOK = false
						break
					}
				}
			}
			resOK := false
			if res, ok := trackingStringList(st["Resource"]); ok {
				for _, r := range res {
					if r == "*" || awsactions.MatchARN(r, resource) {
						resOK = true
						break
					}
				}
			} else if nres, ok := trackingStringList(st["NotResource"]); ok {
				resOK = true
				for _, r := range nres {
					if r == "*" || awsactions.MatchARN(r, resource) {
						resOK = false
						break
					}
				}
			}
			if !actOK || !resOK {
				continue
			}
			cond := len(st["Condition"]) > 0 && string(st["Condition"]) != "null" && string(st["Condition"]) != "{}"
			m := trackingPolicyMatch{Policy: p, Index: si, Conditional: cond}
			switch {
			case strings.EqualFold(effect, "Deny") && cond:
				out.CondDeny = append(out.CondDeny, m)
			case strings.EqualFold(effect, "Deny"):
				out.Deny = append(out.Deny, m)
			case strings.EqualFold(effect, "Allow") && boundary:
				out.BoundaryAllows = true
			case strings.EqualFold(effect, "Allow") && cond:
				out.CondAllow = append(out.CondAllow, m)
			case strings.EqualFold(effect, "Allow"):
				out.Allow = append(out.Allow, m)
			}
		}
	}
	return out
}

// Explain is GET /agent-runtime/tracking/events/:event_ref/explain.
func (s *AgentEvidenceService) Explain(ctx context.Context, ws uuid.UUID, q TrackingExplainQuery) (*TrackingExplanation, error) {
	if q.Window <= 0 {
		q.Window = trackingExplainDefaultWindow
	}
	// TENANT-EXEMPT: schema checks read the Postgres catalog only.
	g := trackingGatesOf(s.db)
	// TENANT-EXEMPT: the case schema check reads the Postgres catalog only.
	casesOK := RequireAgentCases(s.db) == nil
	out := &TrackingExplanation{Mode: "explain", ReadOnly: true, PolicyVersion: TrackingPolicyVersion,
		WindowMinutes: int(q.Window / time.Minute), Statements: []TrackingExplainStatement{},
		Before: []TrackingExplainEvent{}, After: []TrackingExplainEvent{}, Decisions: []TrackingDecision{},
		DecisionState: "none", Notifications: "none",
		Legend: map[string]string{
			TrackingObservedFact: "read from a stored record (evidence, a stored decision, the inventory as stored, an alert or a case)",
			TrackingInferredFact: "derived from stored records by a stated rule; it may be wrong and names what it rests on",
			TrackingUnavailable:  "AuthSec does not hold the evidence; never read as proof of safety",
		}}
	if !g.decisions {
		out.DecisionState = TrackingDecisionsUnavailable
	}
	in := trackingExplainInput{window: q.Window}
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		cols := agentEvidenceColumns
		if g.paths {
			cols += `, delivery_paths`
		}
		var rows []trackingRow
		if err := tx.Raw(`SELECT `+cols+` FROM agent_evidence_event WHERE workspace_id = ? AND id = ? AND `+
			notPurgedConnectorSQL("agent_evidence_event", "connector_id"), ws, q.EventRef).Scan(&rows).Error; err != nil {
			return err
		}
		if len(rows) == 0 {
			return GovNotFound()
		}
		r := rows[0]
		in.row = r
		in.rec = recordTarget(r.Body)
		items, decisions, err := trackingReadItems(tx, ws, rows, g)
		if err != nil {
			return err
		}
		in.item = items[0]
		in.decisions = decisions[r.EventID]
		if g.decisions {
			persisted, err := trackingPersisted(tx, ws, r.Provider, []string{r.EventID})
			if err != nil {
				return err
			}
			if d, ok := persisted[r.EventID]; ok {
				in.item.applyPersisted(d)
				in.persisted = &d
			}
		}

		target := ""
		if in.item.Target.Ref != nil {
			target = *in.item.Target.Ref
		}
		if out.SuggestedTitle, err = proposeCallTitle(tx, ws, r.AgentEvidenceEvent, target); err != nil {
			return err
		}
		if in.persisted != nil && r.Outcome == "denied" && target != "" {
			if in.earlier, err = trackingEarlierDenials(tx, ws, r.AgentEvidenceEvent, target); err != nil {
				return err
			}
		}

		// The acting identity, as inventoried.
		var ids []trackingExplainIdentity
		var natives []string
		for _, n := range []string{r.SessionIssuer, r.Principal} {
			if n != "" {
				natives = append(natives, n)
			}
		}
		var idFilter uuid.UUID
		if in.persisted != nil && in.persisted.IdentityID != nil {
			idFilter = *in.persisted.IdentityID
		}
		if len(natives) > 0 || idFilter != uuid.Nil {
			if err := tx.Raw(`SELECT id, kind, name, native_id FROM cloud_identity
			                   WHERE workspace_id = ? AND (id = ? OR native_id = ANY(?))
			                   ORDER BY (id = ?) DESC, (native_id = ?) DESC, id LIMIT 1`,
				ws, idFilter, pq.Array(natives), idFilter, r.SessionIssuer).Scan(&ids).Error; err != nil {
				return err
			}
		}
		if len(ids) > 0 {
			in.identity = &ids[0]
		}

		// The window: the same session, else the same principal.
		from, to := r.EventTime.Add(-q.Window), r.EventTime.Add(q.Window)
		out.From, out.To = from.UTC(), to.UTC()
		in.sessionKnown = r.SessionIssuer != "" && r.SessionName != "" && in.rec.SessionCreatedAt != ""
		nq := `SELECT ` + agentEvidenceColumns + ` FROM agent_evidence_event WHERE workspace_id = ? AND `
		args := []any{ws}
		if in.sessionKnown {
			nq += `session_issuer = ? AND session_name = ? AND body->>'session_created_at' = ?`
			args = append(args, r.SessionIssuer, r.SessionName, in.rec.SessionCreatedAt)
		} else if r.Principal != "" {
			nq += `principal = ?`
			args = append(args, r.Principal)
		} else {
			nq += `false`
		}
		// Each direction is read outward from the event, so a busy minute
		// before it never leaves out what came right before, or all that
		// came after (AS-473). One row over the limit says there are more.
		read := func(where string, bound time.Time) ([]AgentEvidenceEvent, bool, error) {
			var nb []AgentEvidenceEvent
			err := tx.Raw(nq+where, append(slices.Clone(args), bound, r.EventTime, r.ID, trackingExplainNeighbours+1)...).Scan(&nb).Error
			if len(nb) > trackingExplainNeighbours {
				return nb[:trackingExplainNeighbours], true, err
			}
			return nb, false, err
		}
		before, more, err := read(` AND event_time >= ? AND (event_time, id) < (?, ?) ORDER BY event_time DESC, id DESC LIMIT ?`, from)
		if err != nil {
			return err
		}
		slices.Reverse(before)
		after, moreAfter, err := read(` AND event_time <= ? AND (event_time, id) > (?, ?) ORDER BY event_time, id LIMIT ?`, to)
		if err != nil {
			return err
		}
		in.neighbours = append(before, after...)
		out.BeforeTruncated, out.AfterTruncated = more, moreAfter
		in.truncated = map[string]bool{"before": more, "after": moreAfter}
		if in.sessionKnown {
			// The same role in other sessions over the window: counted only.
			if err := tx.Raw(`SELECT count(*) FROM agent_evidence_event
			                   WHERE workspace_id = ? AND event_time >= ? AND event_time <= ? AND session_issuer = ?
			                     AND NOT (session_name = ? AND coalesce(body->>'session_created_at', '') = ?)`,
				ws, from, to, r.SessionIssuer, r.SessionName, in.rec.SessionCreatedAt).Scan(&in.otherSessions).Error; err != nil {
				return err
			}
		}

		// The target's inventory row (for its ref).
		if t := in.item.Target.Ref; t != nil {
			var rid []uuid.UUID
			if err := tx.Raw(`SELECT r.id FROM cloud_resource r WHERE r.workspace_id = ? AND r.native_id = ? AND `+
				notRemovedConnectorSQL("r", "connector_id")+` ORDER BY r.id LIMIT 1`, ws, *t).Scan(&rid).Error; err != nil {
				return err
			}
			if len(rid) > 0 {
				in.resourceID = &rid[0]
			}
		}

		// The identity's configured policies (attached, inline, its boundary,
		// and those of the groups an IAM user is in), for a denial with a
		// known target only.
		if r.Outcome == "denied" && in.identity != nil && in.item.Target.Ref != nil {
			holders := []uuid.UUID{in.identity.ID}
			if in.identity.Kind == models.CloudIdentityIAMUser {
				var groups []uuid.UUID
				if err := tx.Raw(`SELECT m.group_identity_id FROM cloud_group_membership m
				                   WHERE m.workspace_id = ? AND m.user_identity_id = ? AND `+notRemovedConnectorSQL("m", "connector_id"),
					ws, in.identity.ID).Scan(&groups).Error; err != nil {
					return err
				}
				holders = append(holders, groups...)
			}
			if err := tx.Raw(`SELECT p.id, p.name, p.policy_kind, a.attachment_kind, p.document,
			                         (p.document IS NULL OR p.document_error <> '') AS unreadable, p.first_seen_at, p.last_seen_at
			                    FROM cloud_policy_attachment a
			                    JOIN cloud_policy p ON p.workspace_id = a.workspace_id AND p.id = a.policy_row_id
			                   WHERE a.workspace_id = ? AND a.principal_identity_id = ANY(?) AND `+
				notRemovedConnectorSQL("p", "connector_id")+`
			                     AND (a.attachment_kind <> 'boundary' OR a.principal_identity_id = ?)
			                  UNION
			                  SELECT p.id, p.name, p.policy_kind, 'inline' AS attachment_kind, p.document,
			                         (p.document IS NULL OR p.document_error <> '') AS unreadable, p.first_seen_at, p.last_seen_at
			                    FROM cloud_policy p
			                   WHERE p.workspace_id = ? AND p.policy_kind = 'inline' AND p.holder_identity_id = ANY(?) AND `+
				notRemovedConnectorSQL("p", "connector_id"),
				ws, pq.Array(holders), in.identity.ID, ws, pq.Array(holders)).Scan(&in.policies).Error; err != nil {
				return err
			}
			seen := map[uuid.UUID]bool{}
			uniq := in.policies[:0]
			for _, p := range in.policies {
				if !seen[p.ID] {
					seen[p.ID] = true
					uniq = append(uniq, p)
				}
			}
			in.policies = uniq
			sort.Slice(in.policies, func(i, j int) bool { return in.policies[i].ID.String() < in.policies[j].ID.String() })
			in.policiesRead = true
			if in.policiesUnread, err = trackingPoliciesUnread(tx, ws, *in.identity); err != nil {
				return err
			}
		}

		// The cases that hold it as evidence: a citing alert's, or one a
		// person opened on the call itself.
		if casesOK {
			held, err := agentCasesHoldingCall(tx, ws, r.Source, r.EventID, "")
			if err != nil {
				return err
			}
			for _, h := range held {
				in.cases = append(in.cases, h.ID)
			}
		}
		if casesOK && len(in.item.Observed) > 0 {
			var aids []uuid.UUID
			for _, o := range in.item.Observed {
				aids = append(aids, o.ID)
			}
			var citing []uuid.UUID
			if err := tx.Raw(`SELECT DISTINCT case_id FROM agent_case_alert WHERE workspace_id = ? AND alert_id = ANY(?) ORDER BY case_id`,
				ws, pq.Array(aids)).Scan(&citing).Error; err != nil {
				return err
			}
			for _, id := range citing {
				if !slices.Contains(in.cases, id) {
					in.cases = append(in.cases, id)
				}
			}
		}

		var conns []uuid.UUID
		if r.ConnectorID != nil {
			conns = append(conns, *r.ConnectorID)
		}
		out.Coverage, err = trackingCoverageOf(tx, ws, conns, from, to)
		return err
	})
	if err != nil {
		return nil, err
	}
	out.Event = in.item
	if len(in.decisions) > 0 {
		out.Decisions = in.decisions
		out.DecisionState = "persisted"
	}
	in.coverage = out.Coverage
	out.Before, out.After = trackingExplainNeighboursOf(in)
	out.Statements = trackingExplainStatements(in, out.Before, out.After)
	return out, nil
}

// trackingExplainInput is everything the statements read (in memory).
type trackingExplainInput struct {
	row          trackingRow
	rec          agentruntime.EvidenceRecord
	item         TrackingItem
	decisions    []TrackingDecision
	persisted    *trackingDecisionRow
	earlier      []trackingEarlierDenial
	identity     *trackingExplainIdentity
	sessionKnown bool
	neighbours   []AgentEvidenceEvent
	// truncated: per direction ("before", "after"), more calls than were read.
	truncated     map[string]bool
	otherSessions int64
	resourceID    *uuid.UUID
	policies      []trackingExplainPolicy
	policiesRead  bool
	// policiesUnread: the reads of the last published scan the caller's
	// policies come from, and that it didn't finish. With any, a policy that
	// isn't there may only not have been read.
	policiesUnread []string
	cases          []uuid.UUID
	coverage       TrackingCoverage
	window         time.Duration
}

// trackingPoliciesUnread names the surfaces an identity's policies are read
// from that its integration's last published scan did not fully read, sorted;
// none when it read them all. With no such scan, or one that states no
// coverage, none of them is known to have been read.
func trackingPoliciesUnread(tx *gorm.DB, ws uuid.UUID, id trackingExplainIdentity) ([]string, error) {
	var runs []struct{ Coverage []byte }
	if err := tx.Raw(`SELECT r.coverage FROM cloud_scan_run r
	                    JOIN cloud_identity i ON i.workspace_id = r.workspace_id AND i.connector_id = r.connector_id
	                   WHERE r.workspace_id = ? AND i.id = ? AND r.status = ?
	                   ORDER BY r.generation DESC LIMIT 1`, ws, id.ID, models.CloudScanRunPublished).Scan(&runs).Error; err != nil {
		return nil, err
	}
	bears := []string{models.SurfaceIAMPolicies, models.SurfacePolicyDocuments, models.SurfacePermissionScan}
	switch id.Kind {
	case models.CloudIdentityIAMRole:
		bears = append(bears, models.SurfaceIAMRoles)
	case models.CloudIdentityIAMUser:
		bears = append(bears, models.SurfaceIAMUsers, models.SurfaceIAMGroups)
	}
	var cov models.ScanCoverage
	if len(runs) > 0 {
		cov = models.DecodeScanCoverage(runs[0].Coverage)
	}
	if len(cov.Surfaces) == 0 {
		slices.Sort(bears)
		return bears, nil
	}
	missed := cov.IntendedIncomplete()
	var out []string
	for _, surface := range bears {
		if _, ok := missed[surface]; ok {
			out = append(out, surface)
		}
	}
	slices.Sort(out)
	return out, nil
}

// trackingEarlierDenial is an earlier denial of the same operation on the same
// target for the same caller, with the decision stored for it (nil: none).
type trackingEarlierDenial struct {
	event   AgentEvidenceEvent
	decided *trackingDecisionRow
}

// Earlier denials compared with this one: the latest few in the evidence's
// first month back.
const (
	trackingEarlierWindow = 30 * 24 * time.Hour
	trackingEarlierMax    = 20
)

// trackingEarlierDenials reads them, newest first.
func trackingEarlierDenials(tx *gorm.DB, ws uuid.UUID, r AgentEvidenceEvent, target string) ([]trackingEarlierDenial, error) {
	caller, value := "session_issuer", r.SessionIssuer
	if value == "" {
		caller, value = "principal", r.Principal
	}
	if value == "" {
		return nil, nil
	}
	var rows []AgentEvidenceEvent
	if err := tx.Raw(`SELECT `+agentEvidenceColumns+` FROM agent_evidence_event
	                   WHERE workspace_id = ? AND provider = ? AND `+caller+` = ? AND event_source = ? AND event_name = ?
	                     AND outcome = 'denied' AND body->>'target' = ? AND event_time < ? AND event_time >= ?
	                     AND `+notPurgedConnectorSQL("agent_evidence_event", "connector_id")+`
	                   ORDER BY event_time DESC, id DESC LIMIT ?`,
		ws, r.Provider, value, r.EventSource, r.EventName, target, r.EventTime, r.EventTime.Add(-trackingEarlierWindow), trackingEarlierMax).
		Scan(&rows).Error; err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(rows))
	for _, e := range rows {
		ids = append(ids, e.EventID)
	}
	decided, err := trackingPersisted(tx, ws, r.Provider, ids)
	if err != nil {
		return nil, err
	}
	out := make([]trackingEarlierDenial, 0, len(rows))
	for _, e := range rows {
		x := trackingEarlierDenial{event: e}
		if d, ok := decided[e.EventID]; ok {
			x.decided = &d
		}
		out = append(out, x)
	}
	return out, nil
}
