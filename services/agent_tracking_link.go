package services

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/awsactions"
	"github.com/authsec-ai/authsec/internal/igagov"
	"github.com/authsec-ai/authsec/models"
)

// Run link (tracking, Ritam-IGA-Tracking-and-Alerts §3, S04/S05): what ties
// one AWS call to the agent run that made it. Read only.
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
// link_strength:
//
//	verified   issuer, session name, creation time inside AuthSec's issuance
//	           window, call inside the session's life, and the record's
//	           SourceIdentity equal to the one AuthSec set. run_ref names the
//	           R3 decision; scope is the session policy.
//	suggested  the same session by issuer and name but the record does not
//	           carry what proves it (no SourceIdentity or creation time kept:
//	           records written before they were kept), or only the
//	           SourceIdentity matches (a chained session) within the session's
//	           life plus trackingLinkWindow.
//	none       nothing AuthSec issued names the call; missing.run_ref says
//	           insufficient_linkage. A session that matches by name but
//	           contradicts AuthSec's record (another SourceIdentity, a
//	           creation time outside the issuance) is a lookalike: none, with
//	           reason lookalike_session.
//
// A shared role, a session label or time proximity alone never links
// anything above suggested. The agent gateway's run id (X-AuthSec-Run-Id) is
// agent-asserted and never reaches AWS, so it links no AWS call.

// trackingLinkWindow is how long after a brokered session's expiry a chained
// session's call may still be suggested (event time; to confirm with Aditya).
const trackingLinkWindow = 10 * time.Minute

// trackingIssueSkew is the clock allowance between AuthSec's issuance record
// and CloudTrail's session creation time.
const trackingIssueSkew = time.Minute

// Link strengths.
const (
	TrackingLinkVerified  = "verified"
	TrackingLinkSuggested = "suggested"
	TrackingLinkNone      = "none"
)

// TrackingRunLink is how an event was tied to an agent run.
type TrackingRunLink struct {
	Source string   `json:"source"` // authsec_broker_session
	Basis  []string `json:"basis"`  // what matched
	// Reasons say why the link is not stronger.
	Reasons         []string   `json:"reasons"`
	BrokerSessionID *uuid.UUID `json:"broker_session_id,omitempty"`
	DecisionID      *uuid.UUID `json:"decision_id,omitempty"`
	AgentRef        string     `json:"agent_ref,omitempty"`
	HumanUserID     *uuid.UUID `json:"human_user_id,omitempty"`
	Tool            string     `json:"tool,omitempty"`
	// VerifiedAgainstAWS is false: the broker has not been run against an
	// AWS account (awsbroker is UNVERIFIED).
	VerifiedAgainstAWS bool `json:"verified_against_aws"`
}

// trackingBrokerGate: the R3 broker tables (migration 062); absent, no run
// link source exists on this server.
var trackingBrokerGate = &agentSchemaGate{head: "062",
	relations: []string{"iga_gov_runtime_broker_session", "iga_gov_runtime_decision", "iga_gov_runtime_version"}}

// trackingLinkFor is the run link of one item, from the broker sessions
// read for its page (pure).
func trackingLinkFor(it TrackingItem, rec trackingLinkRecord, sessions []models.IGAGovRuntimeBrokerSession) (string, *TrackingRunLink, *models.IGAGovRuntimeBrokerSession) {
	issuer, name := it.Principal.SessionIssuer, it.Principal.SessionName
	var created *time.Time
	if rec.SessionCreatedAt != "" {
		if t, err := time.Parse(time.RFC3339, rec.SessionCreatedAt); err == nil {
			t = t.UTC()
			created = &t
		}
	}
	link := func(s *models.IGAGovRuntimeBrokerSession) *TrackingRunLink {
		l := &TrackingRunLink{Source: "authsec_broker_session", Basis: []string{}, Reasons: []string{}}
		if s != nil {
			id, did, h := s.ID, s.DecisionID, s.HumanUserID
			l.BrokerSessionID, l.DecisionID, l.HumanUserID, l.AgentRef = &id, &did, &h, s.AgentRef
		}
		return l
	}
	lookalike := false
	type match struct {
		strength string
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
			strong := true
			if s.State != "issued" {
				l.Reasons = append(l.Reasons, "broker_session_not_recorded_issued")
				strong = false
			}
			if created == nil {
				l.Reasons = append(l.Reasons, "session_created_at_not_kept")
				strong = false
			} else if created.Before(s.CreatedAt.Add(-trackingIssueSkew)) || created.After(s.UpdatedAt.Add(trackingIssueSkew)) {
				lookalike = true
				continue
			} else {
				l.Basis = append(l.Basis, "session_created_in_issuance")
			}
			if s.ExpiresAt != nil && it.EventTime.After(s.ExpiresAt.Add(trackingIssueSkew)) {
				lookalike = true
				continue
			}
			if it.EventTime.Before(s.CreatedAt.Add(-trackingIssueSkew)) {
				lookalike = true
				continue
			}
			switch {
			case rec.SourceIdentity == "":
				l.Reasons = append(l.Reasons, "source_identity_not_kept")
				strong = false
			case rec.SourceIdentity != s.SourceIdentity:
				lookalike = true
				continue
			default:
				l.Basis = append(l.Basis, "source_identity")
			}
			if strong {
				matches = append(matches, match{TrackingLinkVerified, l, s})
			} else {
				matches = append(matches, match{TrackingLinkSuggested, l, s})
			}
		}
	}
	switch {
	case len(matches) == 1:
		return matches[0].strength, matches[0].link, matches[0].s
	case len(matches) > 1:
		// Two of AuthSec's sessions fit the call: name none of them.
		l := link(nil)
		l.Basis = append(l.Basis, "session_issuer", "session_name")
		l.Reasons = append(l.Reasons, "ambiguous_sessions")
		return TrackingLinkNone, l, nil
	}
	if rec.SourceIdentity != "" {
		// A chained session: the SourceIdentity AuthSec set, another issuer
		// or name. Most recent issuance before the call.
		var best *models.IGAGovRuntimeBrokerSession
		for i := range sessions {
			s := &sessions[i]
			if s.SourceIdentity != rec.SourceIdentity || s.State != "issued" || it.EventTime.Before(s.CreatedAt) {
				continue
			}
			if s.ExpiresAt == nil || it.EventTime.After(s.ExpiresAt.Add(trackingLinkWindow)) {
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
			return TrackingLinkSuggested, l, best
		}
	}
	if lookalike {
		l := link(nil)
		l.Reasons = append(l.Reasons, "lookalike_session")
		return TrackingLinkNone, l, nil
	}
	return TrackingLinkNone, nil, nil
}

// trackingLinkRecord is what the link reads from a stored record.
type trackingLinkRecord struct {
	SessionCreatedAt string `json:"session_created_at"`
	SourceIdentity   string `json:"source_identity"`
}

// applyTrackingLinks fills run_ref, link_strength, run_link and (for a
// verified link) the brokered scope of items, reading the broker sessions
// their calls could name, under the caller's RLS transaction. available is
// false when no run link source exists on this server.
func applyTrackingLinks(tx *gorm.DB, ws uuid.UUID, items []TrackingItem, bodies map[uuid.UUID]trackingLinkRecord, available bool) error {
	if !available {
		for i := range items {
			items[i].LinkStrength = TrackingLinkNone
			items[i].Missing["run_ref"] = "no_run_link_source"
		}
		return nil
	}
	var issuers, ids []string
	var oldest, newest time.Time
	for _, it := range items {
		if it.Principal.SessionIssuer != "" {
			issuers = append(issuers, it.Principal.SessionIssuer)
		}
		if b := bodies[it.EventRef]; b.SourceIdentity != "" {
			ids = append(ids, b.SourceIdentity)
		}
		if oldest.IsZero() || it.EventTime.Before(oldest) {
			oldest = it.EventTime
		}
		if it.EventTime.After(newest) {
			newest = it.EventTime
		}
	}
	var sessions []models.IGAGovRuntimeBrokerSession
	if len(issuers) > 0 || len(ids) > 0 {
		q := tx.Model(&models.IGAGovRuntimeBrokerSession{}).Where("workspace_id = ?", ws).
			Where("created_at <= ? AND (expires_at IS NULL OR expires_at >= ?)", newest.Add(trackingIssueSkew), oldest.Add(-trackingLinkWindow))
		switch {
		case len(issuers) > 0 && len(ids) > 0:
			q = q.Where("role_arn IN ? OR source_identity IN ?", issuers, ids)
		case len(issuers) > 0:
			q = q.Where("role_arn IN ?", issuers)
		default:
			q = q.Where("source_identity IN ?", ids)
		}
		if err := q.Order("created_at, id").Limit(5000).Find(&sessions).Error; err != nil {
			return err
		}
	}
	type scoped struct {
		aws  *igagov.RuntimeAWS
		tool string
	}
	scopes := map[uuid.UUID]scoped{}
	for i := range items {
		it := &items[i]
		strength, l, s := trackingLinkFor(*it, bodies[it.EventRef], sessions)
		it.LinkStrength, it.RunLink = strength, l
		if s == nil {
			it.Missing["run_ref"] = "insufficient_linkage"
			continue
		}
		ref := "runtime_decision:" + s.DecisionID.String()
		it.RunRef = &ref
		delete(it.Missing, "run_ref")
		if strength != TrackingLinkVerified {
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
