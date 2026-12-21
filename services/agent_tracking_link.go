package services

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/awsactions"
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/igagov"
	"github.com/authsec-ai/authsec/models"
)

// Run link (tracking, Ritam-IGA-Tracking-and-Alerts §3, S04/S05; graded by
// decisions Q6, Q7 and Q8 of 2026-12-21): what ties one AWS call to the
// agent run that made it. Read only.
//
// The one source AuthSec itself sets is the R3 runtime broker
// (services/iga_gov_r3_runtime.go BrokerSession): for an allowed tool with an
// AWS scope it calls sts:AssumeRole on the customer's bound broker role with
//
//	RoleSessionName  "authsec-rt-<16 hex of the R3 decision id>"
//	SourceIdentity   "authsec-<human>-a<agent hash>" (awsbroker)
//	session policy   the tool's AWS scope (igagov.SessionPolicy)
//
// and records the session (iga_gov_runtime_broker_session) before STS is
// called. CloudTrail names the session in every call it signs: the session
// issuer (the broker role), the session name, its creation time and the
// SourceIdentity, which the holder cannot change and which survives role
// chaining.
//
// Concepts stay distinct (Q6): agent_id (the logical agent, the broker
// session's agent ref), decision_id (one R3 authorisation decision),
// broker_session_id (one credential session), run_id (one execution) and
// event_id (one AWS operation).
//
// Sessions and executions: a broker session is minted for exactly ONE R3
// decision (one allowed tool call; UNIQUE (workspace_id, decision_id), the
// decision spent before STS), so a session is never shared across
// decisions. Nothing establishes that a decision belongs to one execution:
// the decide request's session_id and the gateway's X-AuthSec-Run-Id are
// agent-asserted, and the credentials the broker returns may be used by
// whoever holds them for up to an hour. So no trusted execution id exists,
// run_id is always null, and a link is at best "supporting" with the reason
// execution_not_established.
//
// link strength (Q6 table):
//
//	strong        a verified session (below) on a DEDICATED binding whose
//	              trust was verified exclusive around the session's
//	              creation (Q8), AND a trusted execution id. Not reachable
//	              today (execution_not_established).
//	supporting    a verified session: issuer, session name, creation time
//	              inside AuthSec's issuance window, call inside the session's
//	              life, and the record's SourceIdentity equal to the one
//	              AuthSec set. run_ref names the R3 decision; scope is the
//	              session policy. Reasons say what keeps it from strong.
//	weak          the same session by issuer and name, but the record does
//	              not carry what proves it (records written before they were
//	              kept); or only the SourceIdentity matches (a chained
//	              session) within the session's life plus the sequence
//	              window; or only the same broker role within the sequence
//	              window of a session (same_role_nearby_time, never a
//	              run_ref: S05 stays separate).
//	insufficient  nothing AuthSec issued names the call (insufficient_linkage),
//	              a lookalike (lookalike_session: a session that matches by
//	              name but contradicts AuthSec's record), or two sessions fit
//	              (ambiguous_sessions).
//
// Windows (Q7): the 10-minute sequence window only widens WEAK suggestions;
// a verified session keeps its link for the session's whole recorded life,
// however long. A window never establishes identity or execution by itself.
// The same AWS account alone links nothing.

// Link strengths (Q6).
const (
	TrackingLinkStrong       = "strong"
	TrackingLinkSupporting   = "supporting"
	TrackingLinkWeak         = "weak"
	TrackingLinkInsufficient = "insufficient"
	// TrackingLinkSuggested is tracking/1's name for a weak link (kept for
	// the replay's weak-link list).
	TrackingLinkSuggested = TrackingLinkWeak
)

// TrackingLinkWindowsVersion versions the link windows below: bump it when
// a window's meaning or length changes.
const TrackingLinkWindowsVersion = "link-windows/1"

// trackingLinkWindows are the correlation windows (Q7; internal settings,
// never a customer switch). Only Sequence is used by the run link.
var trackingLinkWindows = struct {
	Sequence time.Duration // short behavioural sequence (weak suggestions)
	Recent   time.Duration // recent identity-level activity
	Context  time.Duration // longer-term behavioural context
}{Sequence: 10 * time.Minute, Recent: 24 * time.Hour, Context: 7 * 24 * time.Hour}

// trackingIssueSkew is the clock allowance between AuthSec's issuance record
// and CloudTrail's session creation time.
const trackingIssueSkew = time.Minute

// TrackingRunLink is how an event was tied to an agent run.
type TrackingRunLink struct {
	Source string `json:"source"` // authsec_broker_session
	// Strength is strong, supporting, weak or insufficient (Q6).
	Strength string `json:"strength"`
	// Reason is the main reason the link is not stronger ("" when strong).
	Reason string   `json:"reason,omitempty"`
	Basis  []string `json:"basis"` // what matched
	// Reasons say why the link is not stronger.
	Reasons         []string   `json:"reasons"`
	AgentID         string     `json:"agent_id,omitempty"`
	DecisionID      *uuid.UUID `json:"decision_id,omitempty"`
	BrokerSessionID *uuid.UUID `json:"broker_session_id,omitempty"`
	// RunID is one execution's id: null unless a trusted execution id
	// exists, which nothing provides today. Never derived.
	RunID   *string `json:"run_id"`
	EventID string  `json:"event_id,omitempty"`
	// AgentRef is AgentID under tracking/1's name.
	AgentRef    string     `json:"agent_ref,omitempty"`
	HumanUserID *uuid.UUID `json:"human_user_id,omitempty"`
	Tool        string     `json:"tool,omitempty"`
	// BindingKind and TrustState are the broker role's (migration 500).
	BindingKind string `json:"binding_kind,omitempty"`
	TrustState  string `json:"trust_state,omitempty"`
	// Execution is "not_established" (see above).
	Execution string `json:"execution"`
	Windows   string `json:"windows_version"`
	// VerifiedAgainstAWS is false: the broker has not been run against an
	// AWS account (awsbroker is UNVERIFIED).
	VerifiedAgainstAWS bool `json:"verified_against_aws"`
	// Scope is the call judged against the brokered session policy, for a
	// strong or supporting link (trackingRunLinkOf; the read path puts it
	// on the item).
	Scope *TrackingScope `json:"-"`
}

// trackingBrokerGate: the R3 broker tables (migration 062); absent, no run
// link source exists on this server.
var trackingBrokerGate = &agentSchemaGate{head: "062",
	relations: []string{"iga_gov_runtime_broker_session", "iga_gov_runtime_decision", "iga_gov_runtime_version"}}

// trackingLinkIn is what the link reads of one call.
type trackingLinkIn struct {
	Issuer, Name   string
	EventTime      time.Time
	Created        *time.Time
	SourceIdentity string
}

// trackingTrust is a broker role's trust as the link reads it.
type trackingTrust struct {
	Kind, State string
	From, To    *time.Time
}

// trackingExecutionOf is the trusted execution id of a session's run, and
// whether one exists. None does: see the file comment.
func trackingExecutionOf(*models.IGAGovRuntimeBrokerSession) (*string, bool) { return nil, false }

// trackingGrade grades a verified session (pure): strong only with a
// dedicated binding, a trust verified exclusive around the session's
// creation and a trusted execution id.
func trackingGrade(l *TrackingRunLink, s *models.IGAGovRuntimeBrokerSession, t trackingTrust, found bool) string {
	var why []string
	if found {
		l.BindingKind, l.TrustState = t.Kind, t.State
	}
	// Covered: the session was created inside the last interval over which
	// the trust was read exclusive at both ends (same document). That holds
	// after a later drift too: the drift is dated, the session is not.
	covered := found && t.From != nil && t.To != nil && !s.CreatedAt.Before(*t.From) && !s.CreatedAt.After(*t.To)
	switch {
	case covered:
	case !found || t.State == "" || t.State == awsdiscovery.BrokerTrustUnverified || t.State == awsdiscovery.BrokerTrustRequirementsUnmet:
		why = append(why, "trust_not_verified")
	case t.State == awsdiscovery.BrokerTrustNonExclusive:
		why = append(why, "trust_not_exclusive")
	default:
		why = append(why, "trust_not_verified_at_session")
	}
	if !found || t.Kind != BrokerBindingDedicated {
		why = append(why, "binding_not_dedicated")
	}
	if run, ok := trackingExecutionOf(s); ok {
		l.RunID = run
	} else {
		why = append(why, "execution_not_established")
	}
	l.Reasons = append(l.Reasons, why...)
	if len(why) == 0 {
		return TrackingLinkStrong
	}
	return TrackingLinkSupporting
}

// trackingLinkFor is the run link of one call, from the broker sessions and
// roles read for it (pure). The returned session is the one run_ref names
// (nil for a link that names no run).
func trackingLinkFor(in trackingLinkIn, sessions []models.IGAGovRuntimeBrokerSession, roles map[uuid.UUID]trackingTrust) (string, *TrackingRunLink, *models.IGAGovRuntimeBrokerSession) {
	issuer, name, created := in.Issuer, in.Name, in.Created
	link := func(s *models.IGAGovRuntimeBrokerSession) *TrackingRunLink {
		l := &TrackingRunLink{Source: "authsec_broker_session", Basis: []string{}, Reasons: []string{},
			Execution: "not_established", Windows: TrackingLinkWindowsVersion}
		if s != nil {
			id, did, h := s.ID, s.DecisionID, s.HumanUserID
			l.BrokerSessionID, l.DecisionID, l.HumanUserID, l.AgentRef, l.AgentID = &id, &did, &h, s.AgentRef, s.AgentRef
		}
		return l
	}
	done := func(strength string, l *TrackingRunLink, s *models.IGAGovRuntimeBrokerSession) (string, *TrackingRunLink, *models.IGAGovRuntimeBrokerSession) {
		if l != nil {
			l.Strength = strength
			if len(l.Reasons) > 0 {
				l.Reason = l.Reasons[0]
			}
		}
		return strength, l, s
	}
	lookalike := false
	type match struct {
		verified bool
		link     *TrackingRunLink
		s        *models.IGAGovRuntimeBrokerSession
	}
	var matches []match
	if issuer != "" && name != "" {
		for i := range sessions {
			s := &sessions[i]
			if s.RoleARN != issuer || s.SessionName != name {
				continue
			}
			l := link(s)
			l.Basis = append(l.Basis, "session_issuer", "session_name")
			verified := true
			if s.State != "issued" {
				l.Reasons = append(l.Reasons, "broker_session_not_recorded_issued")
				verified = false
			}
			if created == nil {
				l.Reasons = append(l.Reasons, "session_created_at_not_kept")
				verified = false
			} else if created.Before(s.CreatedAt.Add(-trackingIssueSkew)) || created.After(s.UpdatedAt.Add(trackingIssueSkew)) {
				lookalike = true
				continue
			} else {
				l.Basis = append(l.Basis, "session_created_in_issuance")
			}
			if s.ExpiresAt != nil && in.EventTime.After(s.ExpiresAt.Add(trackingIssueSkew)) {
				lookalike = true
				continue
			}
			if in.EventTime.Before(s.CreatedAt.Add(-trackingIssueSkew)) {
				lookalike = true
				continue
			}
			switch {
			case in.SourceIdentity == "":
				l.Reasons = append(l.Reasons, "source_identity_not_kept")
				verified = false
			case in.SourceIdentity != s.SourceIdentity:
				lookalike = true
				continue
			default:
				l.Basis = append(l.Basis, "source_identity")
			}
			matches = append(matches, match{verified, l, s})
		}
	}
	switch {
	case len(matches) == 1:
		m := matches[0]
		if !m.verified {
			return done(TrackingLinkWeak, m.link, m.s)
		}
		t, ok := roles[m.s.BrokerRoleID]
		return done(trackingGrade(m.link, m.s, t, ok), m.link, m.s)
	case len(matches) > 1:
		// Two of AuthSec's sessions fit the call: name none of them.
		l := link(nil)
		l.Basis = append(l.Basis, "session_issuer", "session_name")
		l.Reasons = append(l.Reasons, "ambiguous_sessions")
		return done(TrackingLinkInsufficient, l, nil)
	}
	if in.SourceIdentity != "" {
		// A chained session: the SourceIdentity AuthSec set, another issuer
		// or name. Most recent issuance before the call.
		var best *models.IGAGovRuntimeBrokerSession
		for i := range sessions {
			s := &sessions[i]
			if s.SourceIdentity != in.SourceIdentity || s.State != "issued" || in.EventTime.Before(s.CreatedAt) {
				continue
			}
			if s.ExpiresAt == nil || in.EventTime.After(s.ExpiresAt.Add(trackingLinkWindows.Sequence)) {
				continue
			}
			if best == nil || s.CreatedAt.After(best.CreatedAt) {
				best = s
			}
		}
		if best != nil {
			l := link(best)
			l.Basis = append(l.Basis, "source_identity")
			l.Reasons = append(l.Reasons, "chained_session", "same_human_and_agent_not_same_run")
			return done(TrackingLinkWeak, l, best)
		}
	}
	if lookalike {
		l := link(nil)
		l.Reasons = append(l.Reasons, "lookalike_session")
		return done(TrackingLinkInsufficient, l, nil)
	}
	if issuer != "" {
		// Same broker role and nearby timestamps (Q6: weak): a suggestion
		// only, never a run_ref -- S05's different runs stay separate.
		var near []*models.IGAGovRuntimeBrokerSession
		for i := range sessions {
			s := &sessions[i]
			if s.RoleARN != issuer || s.State != "issued" {
				continue
			}
			end := s.CreatedAt.Add(time.Duration(s.DurationSeconds) * time.Second)
			if s.ExpiresAt != nil {
				end = *s.ExpiresAt
			}
			if in.EventTime.Before(s.CreatedAt.Add(-trackingLinkWindows.Sequence)) || in.EventTime.After(end.Add(trackingLinkWindows.Sequence)) {
				continue
			}
			near = append(near, s)
		}
		if len(near) > 0 {
			var l *TrackingRunLink
			if len(near) == 1 {
				l = link(near[0])
			} else {
				l = link(nil)
			}
			l.Basis = append(l.Basis, "session_issuer", "time_window")
			l.Reasons = append(l.Reasons, "same_role_nearby_time", "different_session_not_same_run")
			return done(TrackingLinkWeak, l, nil)
		}
	}
	return TrackingLinkInsufficient, nil, nil
}

// trackingLinkRecord is what the link reads from a stored record.
type trackingLinkRecord struct {
	SessionCreatedAt string `json:"session_created_at"`
	SourceIdentity   string `json:"source_identity"`
}

// trackingLinkInOf is the link input of a read item and its record.
func trackingLinkInOf(it TrackingItem, rec trackingLinkRecord) trackingLinkIn {
	in := trackingLinkIn{Issuer: it.Principal.SessionIssuer, Name: it.Principal.SessionName, EventTime: it.EventTime,
		SourceIdentity: rec.SourceIdentity}
	if rec.SessionCreatedAt != "" {
		if t, err := time.Parse(time.RFC3339, rec.SessionCreatedAt); err == nil {
			t = t.UTC()
			in.Created = &t
		}
	}
	return in
}

// trackingLinkSessions reads the broker sessions the calls could name, and
// the trust of their roles (migration 500; absent, every role reads as
// unverified), under the caller's RLS transaction.
func trackingLinkSessions(tx *gorm.DB, ws uuid.UUID, ins []trackingLinkIn) ([]models.IGAGovRuntimeBrokerSession, map[uuid.UUID]trackingTrust, error) {
	var issuers, ids []string
	var oldest, newest time.Time
	for _, in := range ins {
		if in.Issuer != "" {
			issuers = append(issuers, in.Issuer)
		}
		if in.SourceIdentity != "" {
			ids = append(ids, in.SourceIdentity)
		}
		if oldest.IsZero() || in.EventTime.Before(oldest) {
			oldest = in.EventTime
		}
		if in.EventTime.After(newest) {
			newest = in.EventTime
		}
	}
	var sessions []models.IGAGovRuntimeBrokerSession
	roles := map[uuid.UUID]trackingTrust{}
	if len(issuers) == 0 && len(ids) == 0 {
		return sessions, roles, nil
	}
	w := trackingLinkWindows.Sequence
	q := tx.Model(&models.IGAGovRuntimeBrokerSession{}).Where("workspace_id = ?", ws).
		Where("created_at <= ? AND (expires_at IS NULL OR expires_at >= ?)", newest.Add(w), oldest.Add(-w))
	switch {
	case len(issuers) > 0 && len(ids) > 0:
		q = q.Where("role_arn IN ? OR source_identity IN ?", issuers, ids)
	case len(issuers) > 0:
		q = q.Where("role_arn IN ?", issuers)
	default:
		q = q.Where("source_identity IN ?", ids)
	}
	if err := q.Order("created_at, id").Limit(5000).Find(&sessions).Error; err != nil {
		return nil, nil, err
	}
	if len(sessions) == 0 {
		return sessions, roles, nil
	}
	// TENANT-EXEMPT: the trust schema check reads the Postgres catalog only.
	if ok, _ := brokerTrustGate.status(tx); !ok {
		return sessions, roles, nil
	}
	seen := map[uuid.UUID]bool{}
	var rids []uuid.UUID
	for _, s := range sessions {
		if !seen[s.BrokerRoleID] {
			seen[s.BrokerRoleID] = true
			rids = append(rids, s.BrokerRoleID)
		}
	}
	var rs []models.IGAGovRuntimeBrokerRole
	if err := tx.Where("workspace_id = ? AND id IN ?", ws, rids).Find(&rs).Error; err != nil {
		return nil, nil, err
	}
	for _, r := range rs {
		roles[r.ID] = trackingTrust{Kind: r.BindingKind, State: r.TrustState, From: r.TrustExclusiveFrom, To: r.TrustExclusiveTo}
	}
	return sessions, roles, nil
}

// applyTrackingLinks fills run_ref, link_strength, run_link and (for a
// strong or supporting link) the brokered scope of items, reading the broker
// sessions their calls could name, under the caller's RLS transaction.
// available is false when no run link source exists on this server.
func applyTrackingLinks(tx *gorm.DB, ws uuid.UUID, items []TrackingItem, bodies map[uuid.UUID]trackingLinkRecord, available bool) error {
	if !available {
		for i := range items {
			items[i].LinkStrength = TrackingLinkInsufficient
			items[i].Missing["run_ref"] = "no_run_link_source"
		}
		return nil
	}
	ins := make([]trackingLinkIn, len(items))
	for i, it := range items {
		ins[i] = trackingLinkInOf(it, bodies[it.EventRef])
	}
	sessions, roles, err := trackingLinkSessions(tx, ws, ins)
	if err != nil {
		return err
	}
	type scoped struct {
		aws  *igagov.RuntimeAWS
		tool string
	}
	scopes := map[uuid.UUID]scoped{}
	for i := range items {
		it := &items[i]
		strength, l, s := trackingLinkFor(ins[i], sessions, roles)
		it.LinkStrength, it.RunLink = strength, l
		if l != nil {
			l.EventID = it.EventID
		}
		if s == nil {
			it.Missing["run_ref"] = "insufficient_linkage"
			continue
		}
		ref := "runtime_decision:" + s.DecisionID.String()
		it.RunRef = &ref
		delete(it.Missing, "run_ref")
		if strength != TrackingLinkStrong && strength != TrackingLinkSupporting {
			continue
		}
		sc, ok := scopes[s.DecisionID]
		if !ok {
			aws, tool, err := trackingBrokeredScope(tx, ws, s.DecisionID)
			if err != nil {
				return err
			}
			sc = scoped{aws: aws, tool: tool}
			scopes[s.DecisionID] = sc
		}
		l.Tool = sc.tool
		it.Scope = trackingScopeOf(*it, sc.aws)
		if it.Scope.Value != "unknown" {
			delete(it.Missing, "scope")
		} else {
			it.Missing["scope"] = it.Scope.Basis
		}
	}
	return nil
}

// trackingRunLinkOf is the run link of one live event (Agent D's decision
// pipeline, S04), under the caller's workspace transaction. Strength is
// "insufficient" with Reason insufficient_linkage when nothing AuthSec
// issued names the call, and no_run_link_source when the R3 broker schema is
// absent. A decision id alone is never strong; run_id is never derived.
func trackingRunLinkOf(tx *gorm.DB, ws uuid.UUID, e agentruntime.Event) (TrackingRunLink, error) {
	out := TrackingRunLink{Source: "authsec_broker_session", Strength: TrackingLinkInsufficient, Reason: "insufficient_linkage",
		Basis: []string{}, Reasons: []string{"insufficient_linkage"}, EventID: e.EventID, Execution: "not_established",
		Windows: TrackingLinkWindowsVersion}
	// TENANT-EXEMPT: the R3 broker schema check reads the Postgres catalog only.
	if ok, _ := trackingBrokerGate.status(tx); !ok {
		out.Reason, out.Reasons = "no_run_link_source", []string{"no_run_link_source"}
		return out, nil
	}
	in := trackingLinkIn{Issuer: e.SessionIssuerARN, Name: e.SessionName, EventTime: e.EventTime.UTC(),
		SourceIdentity: strings.TrimSpace(e.SourceIdentity)}
	if e.SessionCreatedAt != nil {
		t := e.SessionCreatedAt.UTC()
		in.Created = &t
	}
	sessions, roles, err := trackingLinkSessions(tx, ws, []trackingLinkIn{in})
	if err != nil {
		return out, err
	}
	strength, l, s := trackingLinkFor(in, sessions, roles)
	if l == nil {
		return out, nil
	}
	l.EventID = e.EventID
	if s != nil && (strength == TrackingLinkStrong || strength == TrackingLinkSupporting) {
		aws, tool, err := trackingBrokeredScope(tx, ws, s.DecisionID)
		if err != nil {
			return out, err
		}
		it := TrackingItem{Action: actionOf(e.EventSource, e.EventName)}
		if e.Target != "" {
			t := e.Target
			it.Target.Ref = &t
		}
		sc := trackingScopeOf(it, aws)
		l.Tool, l.Scope = tool, &sc
	}
	return *l, nil
}

// trackingBrokeredScope reads the AWS scope the decision's session was
// narrowed to (the tool's scope in the decided policy version).
func trackingBrokeredScope(tx *gorm.DB, ws, decisionID uuid.UUID) (*igagov.RuntimeAWS, string, error) {
	var ds []models.IGAGovRuntimeDecision
	if err := tx.Where("workspace_id = ? AND id = ?", ws, decisionID).Limit(1).Find(&ds).Error; err != nil {
		return nil, "", err
	}
	if len(ds) == 0 || ds[0].VersionID == nil {
		return nil, "", nil
	}
	var vs []models.IGAGovRuntimeVersion
	if err := tx.Where("workspace_id = ? AND id = ?", ws, *ds[0].VersionID).Limit(1).Find(&vs).Error; err != nil {
		return nil, "", err
	}
	if len(vs) == 0 {
		return nil, ds[0].Tool, nil
	}
	in, _, _, err := igagov.ParseRuntimeIntent(vs[0].Intent)
	if err != nil {
		return nil, ds[0].Tool, nil
	}
	for i := range in.Tools {
		if in.Tools[i].Tool == ds[0].Tool {
			return in.Tools[i].AWS, ds[0].Tool, nil
		}
	}
	return nil, ds[0].Tool, nil
}

// trackingScopeOf judges the call against the brokered session policy: one
// Allow statement of actions and resources. out_of_scope only when both the
// action and (for a resource miss) the target are known.
func trackingScopeOf(it TrackingItem, aws *igagov.RuntimeAWS) TrackingScope {
	if aws == nil {
		return TrackingScope{Value: "unknown", Basis: "brokered_scope_unreadable"}
	}
	action := false
	for _, p := range aws.Actions {
		if awsactions.Matches(p, it.Action) {
			action = true
			break
		}
	}
	if !action {
		return TrackingScope{Value: "out_of_scope", Basis: "brokered_session_policy_action"}
	}
	if it.Target.Ref == nil {
		return TrackingScope{Value: "unknown", Basis: "brokered_session_policy_target_unknown"}
	}
	for _, p := range aws.Resources {
		if p == "*" || awsactions.MatchARN(p, *it.Target.Ref) {
			return TrackingScope{Value: "in_scope", Basis: "brokered_session_policy"}
		}
	}
	return TrackingScope{Value: "out_of_scope", Basis: "brokered_session_policy_resource"}
}

// trackingLinkRecordOf reads the link fields of a stored record body.
func trackingLinkRecordOf(body []byte) trackingLinkRecord {
	var r trackingLinkRecord
	_ = json.Unmarshal(body, &r)
	r.SourceIdentity = strings.TrimSpace(r.SourceIdentity)
	return r
}
