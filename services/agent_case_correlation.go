package services

import (
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
)

// Case correlation with confidence (SecOps C5, SPEC-authsec-iga-backend.md
// §6.6; migration 285). Before C5 an alert joined the most recently active
// open case sharing ANY indicator (its identity or a workload), so a shared
// role or workload merged unrelated activity. Now each indicator has a
// strength:
//
//   - strong: the same access key id (any key either alert cites: the C4
//     access_key_ids), or the same session (issuer, session name and issue
//     time, the C4 "sess:" session key);
//   - medium: the same identity with the same source IP or the same
//     user-agent family (DECISION N3-1: also when the two alerts name
//     different credentials, e.g. the same role re-assumed from the same
//     address; such a tie says so, "other_credential");
//   - weak: the same identity (role or user) or the same workload only.
//
// Joining: only strong joins automatically. Medium never joins by itself
// (§6.6 as revised): the alert opens its own case and the tie is recorded as
// a suggested link between the other case and the alert
// (agent_case_suggestion, migration 286, with the matched indicators as its
// reason), which an operator accepts (the alert joins that case,
// join_strength 'medium', added_by the operator) or rejects (never suggested
// again for the pair). Weak never joins: the alert opens its own case, linked
// "related" to the other (agent_case_link.reason = 'weak_indicator'). Every
// membership records
// the indicators that matched (agent_case_alert.matched), so the case shows
// why each alert is in it. The success-after-attempts split stays (a success
// joining an attempts-only case opens a new one, linked related, reason
// success_after_attempts). One attacker can therefore produce several linked
// cases: the product never claims "one case per attacker".
//
// DECISIONS (C5):
//   - C5-1: an alert is one credential's. upsertAgentAlert extends an open
//     alert of (identity, rule) only with events of the same strong session
//     key (key:<id> or a complete sess:<issuer>/<name>@<time>); another
//     session of the same role opens its own alert. Otherwise a role's two
//     sessions firing the same rule would share an alert, and through its
//     access_key_ids, a case. Over the rate cap (C4-12) an event of another
//     session is still counted on the newest alert, but its key and address
//     are not added to that alert's credentials.
//     AS-390 (migration 555) amends this for a recognised workload's runs:
//     the same detection on the same target by later runs (new credentials)
//     of the identity's one workload extends one alert, every run's key in
//     its access_key_ids (agent_alert_workload_grouping.go).
//   - C5-2 (revised by N3-1): two alerts that each name a credential (an
//     access key or a complete session) and share none are different
//     sessions: they never JOIN on identity, address or user agent. They are
//     still tied medium -- a suggested link an operator decides, never a
//     join -- when they share the identity and a source IP or user-agent
//     family within the window (the same role re-assumed from the same
//     address is the attacker's next session as often as not); the matched
//     indicators then carry "other_credential" so the reason says the
//     credentials differ. An AWS service address (a host name such as
//     lambda.amazonaws.com, not an IP) and the "aws internal" user-agent
//     family are what every service-invoked session of a role shares, so
//     between different credentials they tie nothing (weak). A CI session
//     and an attacker's session of one role from different addresses and
//     tools stay weak, as before.
//   - C5-3: a session key is strong only when complete: "key:<id>", or
//     "sess:<issuer>/<name>@<issue time>" with a name and an issue time. A
//     principal ARN alone ("principal:", "unknown") is the identity: weak.
//   - C5-4: the most recently active strong candidate is joined; without
//     one, the alert opens a case that is suggested to at most
//     agentCaseWeakLinks medium candidates and linked "related" to at most
//     agentCaseWeakLinks weak ones (the most recently active).
//   - C5-5 (revised by N3-3): the case's confidence is the weakest basis
//     among its alerts: "operator" if any alert is in it by a person's
//     plain decision (a move, a case opened from alerts, a split:
//     join_strength 'manual'), medium if any joined through an accepted
//     medium suggestion, unrecorded if any was placed before 285, else
//     strong. The PR #114 review found the plain move ignored: a case an
//     operator assembled read "strong". Each such alert's why names the
//     operator's decision, who made it and what the alert shares with the
//     case (matched, computed when it is moved in).
//   - C5-9: a suggestion is per (case, alert) pair and decided once; a
//     rejected pair is never suggested again (UNIQUE in 286). Accepting moves
//     the alert from the case it opened; a case the move leaves empty is
//     closed as a duplicate of the accepting case by the operator.
//
// DECISIONS (AS-272, 2026-12-17). One connector's expected activity -- the
// EventBridge service-linked role reading its connection secret, a new
// session every time -- opened a case per alert and a clique of suggested
// links among them:
//   - D-272-1: a user-agent family that is an AWS service's host name
//     ("apidestinations.events.amazonaws.com", what CloudTrail records when
//     a service makes the call) ties two different credentials no more than
//     "aws internal" does (N3-1's reason: every service-invoked session
//     shares it). Between such alerts the tie is weak.
//   - D-272-2: one kind, one tie. Among the candidate cases that already
//     hold an alert of the new alert's own kind (same identity, same
//     detection), the new case is suggested to (medium) or linked to (weak)
//     the most recently active one only, never to each of them: N repeats
//     of one kind make a chain of N-1 ties, not up to 5N. Candidates of
//     other kinds keep C5-4's cap.
//   - D-272-3: no repeats. A case an operator already refused a suggestion
//     into for this kind (a rejected suggestion of an alert with the same
//     identity and detection) is not suggested again for it.
//   - Joining is unchanged: only a strong indicator (the same access key or
//     complete session) joins; the same identity and detection alone is
//     weak and never joins (C5). Repeats of one credential within the
//     dedupe window are already one alert (C5-1), hence one case.

// Join strengths (agent_case_alert.join_strength) and indicator strengths.
const (
	AgentCaseJoinOpened = "opened"
	AgentCaseJoinStrong = "strong"
	AgentCaseJoinMedium = "medium"
	AgentCaseJoinManual = "manual"
	// AgentCaseJoinUnrecorded is how a membership placed before 285 reads.
	AgentCaseJoinUnrecorded = "unrecorded"

	AgentCaseStrengthStrong = "strong"
	AgentCaseStrengthMedium = "medium"
	AgentCaseStrengthWeak   = "weak"

	// Link reasons (agent_case_link.reason).
	AgentCaseLinkReasonSuccessAfterAttempts = "success_after_attempts"
	AgentCaseLinkReasonWeakIndicator        = "weak_indicator"

	// Case confidence values (DECISION C5-5).
	AgentCaseConfidenceStrong     = "strong"
	AgentCaseConfidenceMedium     = "medium"
	AgentCaseConfidenceUnrecorded = "unrecorded"
	// AgentCaseConfidenceOperator: an alert is in the case by a person's
	// decision alone (DECISION N3-3).
	AgentCaseConfidenceOperator = "operator"

	agentCaseWeakLinks = 5
)

// Indicator prefixes (agent_case_alert.indicators and .matched).
const (
	agentCaseIndIdentity  = "identity:"
	agentCaseIndWorkload  = "workload:"
	agentCaseIndAccessKey = "access_key:"
	agentCaseIndSession   = "session:"
	agentCaseIndIP        = "ip:"
	agentCaseIndUA        = "ua:"
	// agentCaseIndCall: the alert cites the very call a person opened the case
	// on (.matched only; no alert is indexed by it).
	agentCaseIndCall = "call:"
	// agentCaseIndOtherCredential marks a medium tie between two alerts that
	// name different credentials (DECISION N3-1).
	agentCaseIndOtherCredential = "other_credential"
)

// agentCaseBridgesCredentials reports whether a shared source address may
// tie two different credentials (DECISION N3-1): a literal IP address
// only; an AWS service's host name is what every service-invoked session
// shares.
func agentCaseBridgesCredentials(ip string) bool { return net.ParseIP(strings.TrimSpace(ip)) != nil }

// AgentCaseStrongSession reports whether a C4 session key names one
// credential (DECISION C5-3): "key:<id>", or "sess:<issuer>/<name>@<time>"
// with a session name and an issue time.
func AgentCaseStrongSession(key string) bool {
	if id, ok := strings.CutPrefix(key, "key:"); ok {
		return strings.TrimSpace(id) != ""
	}
	_, name, issued, ok := ParseAgentCaseSession(key)
	return ok && name != "" && issued != ""
}

// ParseAgentCaseSession splits a C4 "sess:<issuer>/<name>@<issue time>" key
// (detect.SessionKey). Session names cannot hold "/"; the issue time (RFC
// 3339) holds no "@", so the last "@" ends the name.
func ParseAgentCaseSession(key string) (issuer, name, issued string, ok bool) {
	rest, ok := strings.CutPrefix(key, "sess:")
	if !ok {
		return "", "", "", false
	}
	at := strings.LastIndex(rest, "@")
	if at < 0 {
		return "", "", "", false
	}
	head, issued := rest[:at], rest[at+1:]
	slash := strings.LastIndex(head, "/")
	if slash <= 0 {
		return "", "", "", false
	}
	return head[:slash], head[slash+1:], issued, true
}

// agentCaseSignals is what correlation reads of one alert.
type agentCaseSignals struct {
	identity  uuid.UUID
	workloads []uuid.UUID
	keys      []string // every access key id the alert cites
	session   string   // the complete "sess:" key, if any (keys cover "key:")
	ips       []string
	uaFamily  string
	detection string // the alert's rule: with identity, its kind (D-272-2)
}

// credentialed reports whether the alert names a credential.
func (s agentCaseSignals) credentialed() bool { return len(s.keys) > 0 || s.session != "" }

// signalsOf reads an alert's signals from its stored columns.
func agentCaseSignalsOf(identity uuid.UUID, workloads json.RawMessage, keyID string, keyIDs []string, sessionKey,
	sourceIP string, sourceIPs []string, userAgent string) agentCaseSignals {
	s := agentCaseSignals{identity: identity}
	if len(workloads) > 0 {
		_ = json.Unmarshal(workloads, &s.workloads) // unreadable: none
	}
	s.keys = agentCaseSet(append([]string{keyID}, keyIDs...))
	if k, ok := strings.CutPrefix(sessionKey, "key:"); ok {
		s.keys = agentCaseSet(append(s.keys, k))
	} else if AgentCaseStrongSession(sessionKey) {
		s.session = sessionKey
	}
	s.ips = agentCaseSet(append([]string{sourceIP}, sourceIPs...))
	s.uaFamily = detect.UAFamily(userAgent)
	return s
}

// agentCaseSet trims, drops empties and dedupes, sorted.
func agentCaseSet(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func agentCaseShared(a, b []string) []string {
	in := map[string]bool{}
	for _, v := range a {
		in[v] = true
	}
	var out []string
	for _, v := range b {
		if in[v] {
			out = append(out, v)
		}
	}
	return out
}

// indicators is what agent_case_alert.indicators stores for an alert: every
// indicator it carries, so candidate cases are found by the GIN index.
func (s agentCaseSignals) indicators() []string {
	out := AgentCaseIndicators(s.identity, s.workloads)
	for _, k := range s.keys {
		out = append(out, agentCaseIndAccessKey+k)
	}
	if s.session != "" {
		out = append(out, agentCaseIndSession+strings.TrimPrefix(s.session, "sess:"))
	}
	return agentCaseSet(out)
}

// AgentCaseMatch is how strongly two alerts are tied, and by what.
type AgentCaseMatch struct {
	Strength string   // strong | medium | weak | "" (nothing shared)
	Matched  []string // the indicators that tie them
}

// matchAgentCaseSignals classifies how a new alert (a) is tied to a member
// alert (m) of a case.
func matchAgentCaseSignals(a, m agentCaseSignals) AgentCaseMatch {
	var strong []string
	for _, k := range agentCaseShared(a.keys, m.keys) {
		strong = append(strong, agentCaseIndAccessKey+k)
	}
	if a.session != "" && a.session == m.session {
		strong = append(strong, agentCaseIndSession+strings.TrimPrefix(a.session, "sess:"))
	}
	if len(strong) > 0 {
		return AgentCaseMatch{Strength: AgentCaseStrengthStrong, Matched: strong}
	}
	sameIdentity := a.identity != uuid.Nil && a.identity == m.identity
	if sameIdentity {
		// DECISION N3-1 (C5-2 revised): two named, different credentials
		// are still tied medium -- suggested, never joined -- by a shared
		// IP address or user-agent family, but not by what every
		// service-invoked session shares.
		other := a.credentialed() && m.credentialed()
		var medium []string
		for _, ip := range agentCaseShared(a.ips, m.ips) {
			if !other || agentCaseBridgesCredentials(ip) {
				medium = append(medium, agentCaseIndIP+ip)
			}
		}
		if a.uaFamily != "" && a.uaFamily == m.uaFamily && !(other && agentCaseServiceUA(a.uaFamily)) {
			medium = append(medium, agentCaseIndUA+a.uaFamily)
		}
		if len(medium) > 0 {
			matched := append([]string{agentCaseIndIdentity + a.identity.String()}, medium...)
			if other {
				matched = append(matched, agentCaseIndOtherCredential)
			}
			return AgentCaseMatch{Strength: AgentCaseStrengthMedium, Matched: matched}
		}
	}
	var weak []string
	if sameIdentity {
		weak = append(weak, agentCaseIndIdentity+a.identity.String())
	}
	wa, wm := make([]string, 0, len(a.workloads)), make([]string, 0, len(m.workloads))
	for _, w := range a.workloads {
		if w != uuid.Nil {
			wa = append(wa, w.String())
		}
	}
	for _, w := range m.workloads {
		wm = append(wm, w.String())
	}
	for _, w := range agentCaseShared(agentCaseSet(wa), agentCaseSet(wm)) {
		weak = append(weak, agentCaseIndWorkload+w)
	}
	if len(weak) > 0 {
		return AgentCaseMatch{Strength: AgentCaseStrengthWeak, Matched: weak}
	}
	return AgentCaseMatch{}
}

// agentCaseServiceUA reports whether a user-agent family is what an AWS
// service records as the caller's user agent when it makes the call itself:
// "aws internal" or a service host name (D-272-1).
func agentCaseServiceUA(f string) bool {
	return f == "aws internal" || strings.HasSuffix(f, ".amazonaws.com") || strings.HasSuffix(f, ".amazonaws.com.cn")
}

// sameKind reports whether two alerts are of one kind: the same identity
// and the same detection (D-272-2).
func (s agentCaseSignals) sameKind(m agentCaseSignals) bool {
	return s.identity != uuid.Nil && s.identity == m.identity && s.detection != "" && s.detection == m.detection
}

func agentCaseStrengthRank(s string) int {
	switch s {
	case AgentCaseStrengthStrong:
		return 3
	case AgentCaseStrengthMedium:
		return 2
	case AgentCaseStrengthWeak:
		return 1
	}
	return 0
}

// AgentCaseWhy is the sentence the case shows for why an alert is in it.
func AgentCaseWhy(joinStrength string, matched []string) string {
	switch joinStrength {
	case AgentCaseJoinOpened:
		return "This alert opened the incident."
	case AgentCaseJoinManual:
		// DECISION N3-3: a person's move is an operator decision; matched
		// holds what the alert shared with the case when it was moved in.
		if what := agentCaseMatchedWords(matched); what != "" {
			return "A person added this alert to the incident (it shares " + what + " with the incident's other alerts)."
		}
		return "A person added this alert to the incident; AuthSec found nothing tying it to the incident's other alerts."
	case "", AgentCaseJoinUnrecorded:
		return "Added before AuthSec recorded why: it shares an identity or workload with the incident's other alerts."
	}
	what := agentCaseMatchedWords(matched)
	if what == "" {
		what = "what they share wasn't recorded"
	}
	if joinStrength == AgentCaseJoinMedium {
		return fmt.Sprintf("A link AuthSec suggested and a person accepted: %s.", what)
	}
	return fmt.Sprintf("Added by AuthSec: %s.", what)
}

// AgentCaseMemberWhy is AgentCaseWhy naming the person who decided (an
// operator's move or accepted suggestion; addedBy is agent_case_alert.added_by).
func AgentCaseMemberWhy(joinStrength string, matched []string, addedBy string) string {
	why := AgentCaseWhy(joinStrength, matched)
	if (joinStrength == AgentCaseJoinManual || joinStrength == AgentCaseJoinMedium) && addedBy != "" && addedBy != agentCaseSystem {
		why = strings.TrimSuffix(why, ".") + " (decided by " + addedBy + ")."
	}
	return why
}

// agentCaseMatchedWords puts matched indicators in words.
func agentCaseMatchedWords(matched []string) string {
	var parts []string
	for _, m := range matched {
		switch {
		case strings.HasPrefix(m, agentCaseIndAccessKey):
			parts = append(parts, "the same access key "+strings.TrimPrefix(m, agentCaseIndAccessKey))
		case strings.HasPrefix(m, agentCaseIndCall):
			parts = append(parts, "it cites the call this incident was opened on")
		case strings.HasPrefix(m, agentCaseIndSession):
			parts = append(parts, "the same session "+strings.TrimPrefix(m, agentCaseIndSession))
		case strings.HasPrefix(m, agentCaseIndIdentity):
			parts = append(parts, "the same identity")
		case strings.HasPrefix(m, agentCaseIndIP):
			parts = append(parts, "the same source IP "+strings.TrimPrefix(m, agentCaseIndIP))
		case strings.HasPrefix(m, agentCaseIndUA):
			parts = append(parts, "the same user-agent family "+strings.TrimPrefix(m, agentCaseIndUA))
		case strings.HasPrefix(m, agentCaseIndWorkload):
			parts = append(parts, "the same workload")
		case m == agentCaseIndOtherCredential:
			parts = append(parts, "though from a different credential")
		}
	}
	return strings.Join(parts, ", ")
}

// agentCaseManualTies is what an alert a person moves into caseID shares
// with the case's other alerts (its strongest tie's indicators; none:
// empty), so the membership records why it may belong (DECISION N3-3).
func agentCaseManualTies(tx *gorm.DB, ws, caseID uuid.UUID, a agentCaseSignals, alertID uuid.UUID) ([]string, error) {
	var members []agentCaseMemberSignals
	if err := tx.Raw(`SELECT ca.case_id, a.id AS alert_id, a.identity_id, a.workload_ids, a.access_key_id, a.access_key_ids,
	                         a.session_key, a.source_ip, a.source_ips, a.user_agent, a.detection
	                    FROM agent_case_alert ca
	                    JOIN agent_alert a ON a.workspace_id = ca.workspace_id AND a.id = ca.alert_id
	                   WHERE ca.workspace_id = ? AND ca.case_id = ? AND ca.alert_id <> ?`, ws, caseID, alertID).Scan(&members).Error; err != nil {
		return nil, err
	}
	ms := bestAgentCaseMatches(a, []agentCaseCandidate{{ID: caseID}}, members)
	if len(ms) == 0 {
		return []string{}, nil
	}
	return ms[0].Matched, nil
}

// agentCaseMemberSignals is one member alert of a candidate case.
type agentCaseMemberSignals struct {
	CaseID       uuid.UUID
	AlertID      uuid.UUID
	IdentityID   uuid.UUID
	WorkloadIDs  json.RawMessage
	AccessKeyID  string
	AccessKeyIDs pq.StringArray `gorm:"type:text[]"`
	SessionKey   string
	SourceIP     string
	SourceIPs    pq.StringArray `gorm:"type:text[]"`
	UserAgent    string
	Detection    string
}

func (m agentCaseMemberSignals) signals() agentCaseSignals {
	s := agentCaseSignalsOf(m.IdentityID, m.WorkloadIDs, m.AccessKeyID, m.AccessKeyIDs, m.SessionKey, m.SourceIP, m.SourceIPs, m.UserAgent)
	s.detection = m.Detection
	return s
}

// agentCaseCandidateMatch is a candidate case with its best tie to the alert.
type agentCaseCandidateMatch struct {
	agentCaseCandidate
	AgentCaseMatch
	// SameKind: the case holds an alert of the new alert's kind (D-272-2).
	SameKind bool
}

// bestAgentCaseMatches classifies each candidate (already ordered most
// recently active first) by its strongest member tie; the matched indicators
// are those of every member tied at that strength.
func bestAgentCaseMatches(a agentCaseSignals, cands []agentCaseCandidate, members []agentCaseMemberSignals) []agentCaseCandidateMatch {
	byCase := map[uuid.UUID][]agentCaseMemberSignals{}
	for _, m := range members {
		byCase[m.CaseID] = append(byCase[m.CaseID], m)
	}
	out := make([]agentCaseCandidateMatch, 0, len(cands))
	for _, c := range cands {
		best := AgentCaseMatch{}
		same := false
		for _, m := range byCase[c.ID] {
			ms := m.signals()
			same = same || a.sameKind(ms)
			got := matchAgentCaseSignals(a, ms)
			switch r, b := agentCaseStrengthRank(got.Strength), agentCaseStrengthRank(best.Strength); {
			case r > b:
				best = got
			case r == b && r > 0:
				best.Matched = agentCaseSet(append(best.Matched, got.Matched...))
			}
		}
		if best.Strength == "" {
			continue
		}
		best.Matched = agentCaseSet(best.Matched)
		out = append(out, agentCaseCandidateMatch{agentCaseCandidate: c, AgentCaseMatch: best, SameKind: same})
	}
	return out
}

// chooseAgentCaseMatch picks the case an alert joins (DECISION C5-4): the
// most recently active strong candidate. Without one, the medium candidates
// the new case is suggested to and the weak ones it links to: of the
// candidates holding the alert's own kind, only the most recently active
// (D-272-2); refused lists the cases an operator already refused this kind
// into, which are not suggested again (D-272-3).
func chooseAgentCaseMatch(ms []agentCaseCandidateMatch, refused map[uuid.UUID]bool) (join *agentCaseCandidateMatch, medium, weak []agentCaseCandidateMatch) {
	for i := range ms {
		if ms[i].Strength == AgentCaseStrengthStrong {
			return &ms[i], nil, nil
		}
	}
	// ms is ordered most recently active first, so the first of a kind wins.
	kindTied := false
	for _, m := range ms {
		if m.Strength != AgentCaseStrengthMedium && m.Strength != AgentCaseStrengthWeak {
			continue
		}
		if m.Strength == AgentCaseStrengthMedium && refused[m.ID] {
			continue
		}
		if m.SameKind {
			if kindTied {
				continue
			}
			kindTied = true
		}
		switch {
		case m.Strength == AgentCaseStrengthMedium && len(medium) < agentCaseWeakLinks:
			medium = append(medium, m)
		case m.Strength == AgentCaseStrengthWeak && len(weak) < agentCaseWeakLinks:
			weak = append(weak, m)
		}
	}
	return nil, medium, weak
}

// agentCaseRefusedForKind lists the cases among ids into which an operator
// rejected a suggestion of an alert of this kind (identity and detection;
// D-272-3).
func agentCaseRefusedForKind(tx *gorm.DB, ws, identity uuid.UUID, detection string, ids []uuid.UUID) (map[uuid.UUID]bool, error) {
	out := map[uuid.UUID]bool{}
	if identity == uuid.Nil || detection == "" || len(ids) == 0 {
		return out, nil
	}
	var rows []uuid.UUID
	if err := tx.Raw(`SELECT DISTINCT s.case_id FROM agent_case_suggestion s
	                    JOIN agent_alert x ON x.workspace_id = s.workspace_id AND x.id = s.alert_id
	                   WHERE s.workspace_id = ? AND s.state = 'rejected' AND s.case_id IN ?
	                     AND x.identity_id = ? AND x.detection = ?`, ws, ids, identity, detection).Scan(&rows).Error; err != nil {
		return nil, err
	}
	for _, id := range rows {
		out[id] = true
	}
	return out, nil
}
