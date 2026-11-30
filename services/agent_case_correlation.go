package services

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/google/uuid"
	"github.com/lib/pq"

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
//     user-agent family, when the two alerts do not name DIFFERENT
//     credentials (DECISION C5-2);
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
//   - C5-2: two alerts that each name a credential (an access key or a
//     complete session) and share none are different sessions: they never
//     join on identity, address or user agent. Medium therefore applies when
//     at least one of them names no credential (a console sign-in, a finding
//     without a key, an alert raised before C4).
//   - C5-3: a session key is strong only when complete: "key:<id>", or
//     "sess:<issuer>/<name>@<issue time>" with a name and an issue time. A
//     principal ARN alone ("principal:", "unknown") is the identity: weak.
//   - C5-4: the most recently active strong candidate is joined; without
//     one, the alert opens a case that is suggested to at most
//     agentCaseWeakLinks medium candidates and linked "related" to at most
//     agentCaseWeakLinks weak ones (the most recently active).
//   - C5-5: the case's confidence is the weakest join among its alerts:
//     medium if any alert joined through an accepted medium suggestion,
//     unrecorded if any alert was placed before 285 (none medium), else
//     strong. A person's plain move is the person's decision and does not
//     lower it.
//   - C5-9: a suggestion is per (case, alert) pair and decided once; a
//     rejected pair is never suggested again (UNIQUE in 286). Accepting moves
//     the alert from the case it opened; a case the move leaves empty is
//     closed as a duplicate of the accepting case by the operator.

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
)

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
	// DECISION C5-2: two named, different credentials never join on medium.
	if sameIdentity && !(a.credentialed() && m.credentialed()) {
		var medium []string
		for _, ip := range agentCaseShared(a.ips, m.ips) {
			medium = append(medium, agentCaseIndIP+ip)
		}
		if a.uaFamily != "" && a.uaFamily == m.uaFamily {
			medium = append(medium, agentCaseIndUA+a.uaFamily)
		}
		if len(medium) > 0 {
			return AgentCaseMatch{Strength: AgentCaseStrengthMedium,
				Matched: append([]string{agentCaseIndIdentity + a.identity.String()}, medium...)}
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
		return "This alert opened the case."
	case AgentCaseJoinManual:
		return "A person put this alert in the case."
	case "", AgentCaseJoinUnrecorded:
		return "Placed before correlation strength was recorded (shared identity or workload)."
	}
	var parts []string
	for _, m := range matched {
		switch {
		case strings.HasPrefix(m, agentCaseIndAccessKey):
			parts = append(parts, "the same access key "+strings.TrimPrefix(m, agentCaseIndAccessKey))
		case strings.HasPrefix(m, agentCaseIndSession):
			parts = append(parts, "the same session "+strings.TrimPrefix(m, agentCaseIndSession))
		case strings.HasPrefix(m, agentCaseIndIdentity):
			parts = append(parts, "the same identity")
		case strings.HasPrefix(m, agentCaseIndIP):
			parts = append(parts, "the same source IP "+strings.TrimPrefix(m, agentCaseIndIP))
		case strings.HasPrefix(m, agentCaseIndUA):
			parts = append(parts, "the same user-agent family "+strings.TrimPrefix(m, agentCaseIndUA))
		}
	}
	what := strings.Join(parts, ", ")
	if what == "" {
		what = "a shared indicator"
	}
	if joinStrength == AgentCaseJoinMedium {
		return fmt.Sprintf("Joined with medium confidence, a suggested link an operator accepted: %s.", what)
	}
	return fmt.Sprintf("Joined on a strong indicator: %s.", what)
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
}

func (m agentCaseMemberSignals) signals() agentCaseSignals {
	return agentCaseSignalsOf(m.IdentityID, m.WorkloadIDs, m.AccessKeyID, m.AccessKeyIDs, m.SessionKey, m.SourceIP, m.SourceIPs, m.UserAgent)
}

// agentCaseCandidateMatch is a candidate case with its best tie to the alert.
type agentCaseCandidateMatch struct {
	agentCaseCandidate
	AgentCaseMatch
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
		for _, m := range byCase[c.ID] {
			got := matchAgentCaseSignals(a, m.signals())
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
		out = append(out, agentCaseCandidateMatch{agentCaseCandidate: c, AgentCaseMatch: best})
	}
	return out
}

// chooseAgentCaseMatch picks the case an alert joins (DECISION C5-4): the
// most recently active strong candidate. Without one, the medium candidates
// the new case is suggested to and the weak ones it links to.
func chooseAgentCaseMatch(ms []agentCaseCandidateMatch) (join *agentCaseCandidateMatch, medium, weak []agentCaseCandidateMatch) {
	for i := range ms {
		if ms[i].Strength == AgentCaseStrengthStrong {
			return &ms[i], nil, nil
		}
	}
	for _, m := range ms {
		switch {
		case m.Strength == AgentCaseStrengthMedium && len(medium) < agentCaseWeakLinks:
			medium = append(medium, m)
		case m.Strength == AgentCaseStrengthWeak && len(weak) < agentCaseWeakLinks:
			weak = append(weak, m)
		}
	}
	return nil, medium, weak
}
