package agentcontain

import (
	"sort"
	"strings"
	"time"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

// Scoped proof (SPEC-authsec-iga-backend §7.1, SecOps C7). A refused call is
// not proof on its own: it may have been refused anyway, aimed at another
// action, or signed by another session. A stop names its SCOPE and its proof
// must exercise that scope:
//
//	key              one AKIA key. Applied when ListAccessKeys reads it
//	                 Inactive. Verified when that read-back holds AND no call
//	                 signed by the key succeeded after the cutoff until the
//	                 next read-back, with CloudTrail received up to that
//	                 read-back (KeyReadbackProof): AWS may not log a call
//	                 refused for an invalid key, so no refusal is required.
//	                 Inconclusive when the read-back fails; a success after
//	                 the cutoff means the stop failed (Late).
//	sessions_before  one role's or user's sessions issued before T (the
//	                 stop's request time, the policy's aws:TokenIssueTime).
//	                 Verified when a call of such a session (its issue time
//	                 from the session context) is refused after the cutoff,
//	                 for an action THAT SESSION last performed successfully
//	                 before the stop (ScopedProof). Inconclusive when no such
//	                 session acts before token_expiry_at.
//	identity         every session of one role (or the user). Verified when a
//	                 call by the identity is refused after the cutoff, the
//	                 error names an explicit deny where AWS reports a reason,
//	                 and the identity last performed that action successfully
//	                 before the stop. Inconclusive when no attributable call
//	                 is seen before the stated window ends (VerifyGiveUp).
//
// Rules for every stop: only events matching the scope count (same key or
// session, after the cutoff = the applied time plus the measured skew, an
// action the stop covers); an action that was failing before the stop never
// counts; every proof cites the evidence ids.
//
// DECISION C7-1 (measured skew): the cutoff is contained_at plus
// ProofAllowance(measured), where measured is the p95 of the connector's
// evidence skew (received_at - event_time) over the day before the stop,
// never less than VerifyGrace (IAM propagation) and never more than
// MaxProofAllowance. It is fixed when the stop is contained
// (agent_containment.proof_cutoff_at, proof_skew_ms) so a later skew never
// moves which events count.
//
// DECISION C7-3 (what a refusal must say): the refusal's errorMessage is
// classified (ClassifyRefusal). It proves the stop when it names one of the
// stop's own policies, when it reports an explicit deny in an identity-based
// policy without naming the policy, or when it reports no reason at all
// (AWS does not report one for every service) -- the last two only together
// with the action's earlier success by the same identity or session. A
// message that names another policy, an implicit deny, or another control
// (SCP, RCP, permissions boundary, session policy, resource policy) never
// proves the stop. The basis is recorded (agent_containment.proof_basis).
//
// DECISION C7-4 (failing before): an action counts only when its LATEST
// attempt by the same subject (identity, or session) before the stop was
// requested succeeded. No earlier attempt (another action), or a latest
// attempt that was refused or errored (already failing), never counts.

// MaxProofAllowance bounds the measured skew added to a stop's cutoff.
const MaxProofAllowance = time.Hour

// ProofAllowance is the time after the change before an event counts for or
// against a stop: the measured skew (ms), at least VerifyGrace, at most
// MaxProofAllowance.
func ProofAllowance(measuredSkewMs int64) time.Duration {
	d := time.Duration(measuredSkewMs) * time.Millisecond
	if d < VerifyGrace {
		d = VerifyGrace
	}
	if d > MaxProofAllowance {
		d = MaxProofAllowance
	}
	return d
}

// Proof bases (agent_containment.proof_basis).
const (
	BasisNamedPolicy       = "refusal_named_policy"
	BasisExplicitDeny      = "refusal_explicit_deny"
	BasisReasonNotReported = "refusal_reason_not_reported"
	BasisReadback          = "readback_no_success"
	BasisProbe             = "probe"
)

// Refusal classes (ClassifyRefusal).
const (
	RefusalNamedOurs     = "named_ours"    // names one of the stop's policies
	RefusalNamedOther    = "named_other"   // names another policy ARN
	RefusalExplicitDeny  = "explicit_deny" // explicit deny in an identity-based policy, unnamed
	RefusalOtherControl  = "other_control" // SCP, RCP, boundary, session or resource policy
	RefusalImplicit      = "implicit_deny" // no policy allows it
	RefusalNotReported   = "not_reported"  // the message gives no reason
	refusalPolicyARNPart = ":policy/"
)

// ClassifyRefusal classifies an authorization refusal's message against the
// stop's own policy names (DECISION C7-3). policy is the matched name for
// RefusalNamedOurs.
func ClassifyRefusal(msg string, names []string) (class, policy string) {
	for _, n := range names {
		if n != "" && namesPolicy(msg, n) {
			return RefusalNamedOurs, n
		}
	}
	m := strings.ToLower(msg)
	switch {
	case strings.Contains(m, refusalPolicyARNPart):
		return RefusalNamedOther, ""
	case strings.Contains(m, "service control policy"), strings.Contains(m, "resource control policy"),
		strings.Contains(m, "permissions boundary"), strings.Contains(m, "session policy"),
		strings.Contains(m, "resource-based policy"), strings.Contains(m, "vpc endpoint policy"):
		// An explicit deny or a missing allow in another control.
		return RefusalOtherControl, ""
	case strings.Contains(m, "explicit deny"):
		return RefusalExplicitDeny, ""
	case strings.Contains(m, "no identity-based policy allows"), strings.Contains(m, "implicit deny"),
		strings.Contains(m, "because no "):
		return RefusalImplicit, ""
	}
	return RefusalNotReported, ""
}

// refusalBasis is the proof basis of a counting class ("" when the class
// never proves).
func refusalBasis(class string) string {
	switch class {
	case RefusalNamedOurs:
		return BasisNamedPolicy
	case RefusalExplicitDeny:
		return BasisExplicitDeny
	case RefusalNotReported:
		return BasisReasonNotReported
	}
	return ""
}

// ScopedLevel reports whether a level's proof follows the §7.1 scope rules
// with the action's earlier outcome (identity, sessions_before), rather than
// the named-policy refusal alone (Proof).
func ScopedLevel(level string) bool {
	return level == LevelIdentity || level == LevelSessionsBefore
}

// ReadbackProvable reports a level proven by read-back and the absence of a
// successful call (the key level), not by a refusal.
func ReadbackProvable(level string) bool { return level == LevelKey }

// ProofSubject is the subject of a prior-outcome lookup: whose earlier attempts of the action
// count (the identity, or exactly one session).
type ProofSubject struct {
	// IdentityARN is the attributed principal (an assumed role's role ARN, an
	// IAM user's ARN).
	IdentityARN string `json:"identity_arn"`
	// AccessKeyID: the session's temporary key (ASIA...) when the record has
	// one; "" for the identity.
	AccessKeyID string `json:"access_key_id,omitempty"`
	// SessionIssuer, SessionName, SessionCreatedAt name the session when no
	// key is recorded.
	SessionIssuer    string     `json:"session_issuer,omitempty"`
	SessionName      string     `json:"session_name,omitempty"`
	SessionCreatedAt *time.Time `json:"session_created_at,omitempty"`
}

// Session reports a session subject (vs the whole identity).
func (s ProofSubject) Session() bool { return s.AccessKeyID != "" || s.SessionCreatedAt != nil }

// Prior is the latest attempt of an action by a subject before the stop.
type Prior struct {
	EventID string    `json:"event_id"`
	At      time.Time `json:"at"`
	Outcome string    `json:"outcome"` // success | denied | error
}

// PriorQuery is one lookup: the latest attempt of (EventSource, EventName) by
// Subject strictly before Before.
type PriorQuery struct {
	Subject     ProofSubject
	EventSource string
	EventName   string
	Before      time.Time
}

// PriorLookup answers a PriorQuery (the service reads the evidence store);
// ok=false when no earlier attempt is recorded.
type PriorLookup func(q PriorQuery) (p Prior, ok bool, err error)

// IssuedBeforeT is the sessions_before (and chain revocation) cutoff T: the
// stop's request time, truncated to the second as the policy's
// aws:TokenIssueTime condition is written (Run.Cutoff). Zero falls back to
// ContainedAt.
func (c Contained) IssuedBeforeT() time.Time {
	if !c.IssuedBefore.IsZero() {
		return c.IssuedBefore
	}
	return c.ContainedAt
}

// ScopeCovers reports whether an API call by the contained identity is one
// the stop covers (its scope): the key (key), a session issued before T
// (sessions_before), any call a deny can block (identity).
func (c Contained) ScopeCovers(e agentruntime.Event) bool {
	if !e.IsAPICall() || DenyImmune(e) || !c.MatchesIdentity(e) {
		return false
	}
	switch c.Level {
	case LevelKey:
		return c.Target != "" && e.AccessKeyID == c.Target
	case LevelSessionsBefore:
		return e.SessionCreatedAt != nil && e.SessionCreatedAt.Before(c.IssuedBeforeT())
	case LevelIdentity:
		return true
	}
	return false
}

// SubjectOf is whose earlier attempts count for e: the session itself at the
// sessions_before level (§7.1: "an action that session performed
// successfully before"), the identity otherwise.
func (c Contained) SubjectOf(e agentruntime.Event) ProofSubject {
	s := ProofSubject{IdentityARN: e.Attribution().ARN}
	if s.IdentityARN == "" {
		s.IdentityARN = c.IdentityARN
	}
	if c.Level != LevelSessionsBefore {
		return s
	}
	if e.AccessKeyID != "" {
		s.AccessKeyID = e.AccessKeyID
		return s
	}
	s.SessionIssuer, s.SessionName, s.SessionCreatedAt = e.SessionIssuerARN, e.SessionName, e.SessionCreatedAt
	return s
}

// MaxScopedCandidates bounds the refusals one batch evaluates per stop (each
// costs an evidence lookup); the earliest are evaluated first.
const MaxScopedCandidates = 25

// Rejected is a refusal in the stop's identity that did not prove it, and why.
type Rejected struct {
	EventID string `json:"event_id"`
	Why     string `json:"why"`
}

// Why codes of Rejected.
const (
	RejectOutOfScope      = "out_of_scope"          // another key or a session issued after T
	RejectBeforeCutoff    = "before_cutoff"         // inside the skew allowance
	RejectClass           = "refusal_not_this_stop" // names another policy, an implicit deny or another control
	RejectNoPrior         = "action_not_seen_before"
	RejectFailingBefore   = "action_failing_before"
	RejectPriorUnreadable = "prior_unreadable"
)

// ScopedProof returns the earliest refusal that proves an identity or
// sessions_before stop for its scope (DECISIONS C7-3, C7-4), with the
// refusals it set aside. nil when none proves it. A lookup error sets the
// candidate aside (fail closed) and is returned when nothing proves it.
func ScopedProof(c Contained, events []agentruntime.Event, prior PriorLookup) (*ProofEvent, []Rejected, error) {
	if !ScopedLevel(c.Level) || prior == nil {
		return nil, nil, nil
	}
	names := c.ProofPolicyNames()
	cut := c.CutOff()
	var cands []agentruntime.Event
	var rejected []Rejected
	for _, e := range events {
		if !e.IsAPICall() || !e.AuthorizationDenied || !c.MatchesIdentity(e) {
			continue
		}
		if !c.ScopeCovers(e) {
			rejected = append(rejected, Rejected{EventID: e.EventID, Why: RejectOutOfScope})
			continue
		}
		if !e.EventTime.After(cut) {
			rejected = append(rejected, Rejected{EventID: e.EventID, Why: RejectBeforeCutoff})
			continue
		}
		cands = append(cands, e)
	}
	sort.SliceStable(cands, func(i, j int) bool {
		if !cands[i].EventTime.Equal(cands[j].EventTime) {
			return cands[i].EventTime.Before(cands[j].EventTime)
		}
		return cands[i].EventID < cands[j].EventID
	})
	if len(cands) > MaxScopedCandidates {
		cands = cands[:MaxScopedCandidates]
	}
	var firstErr error
	before := c.IssuedBeforeT()
	for _, e := range cands {
		class, policy := ClassifyRefusal(e.ErrorMessage, names)
		basis := refusalBasis(class)
		if basis == "" {
			rejected = append(rejected, Rejected{EventID: e.EventID, Why: RejectClass + ":" + class})
			continue
		}
		p, ok, err := prior(PriorQuery{Subject: c.SubjectOf(e), EventSource: e.EventSource, EventName: e.EventName, Before: before})
		switch {
		case err != nil:
			if firstErr == nil {
				firstErr = err
			}
			rejected = append(rejected, Rejected{EventID: e.EventID, Why: RejectPriorUnreadable})
			continue
		case !ok:
			rejected = append(rejected, Rejected{EventID: e.EventID, Why: RejectNoPrior})
			continue
		case p.Outcome != "success":
			rejected = append(rejected, Rejected{EventID: e.EventID, Why: RejectFailingBefore})
			continue
		}
		return &ProofEvent{EventID: e.EventID, EventTime: e.EventTime, EventSource: e.EventSource, EventName: e.EventName,
			ErrorCode: e.ErrorCode, Policy: policy, SessionName: e.SessionName, Region: e.Region, Basis: basis,
			PriorEventID: p.EventID, PriorAt: &p.At, EvidenceIDs: []string{e.EventID, p.EventID}}, rejected, nil
	}
	return nil, rejected, firstErr
}

// WindowEnd is when a stop with no proof is declared inconclusive: the
// sessions_before stop waits for the sessions it refuses to act until
// token_expiry_at; every other level VerifyGiveUp after it was contained
// (the stated window).
func (c Contained) WindowEnd() time.Time {
	if c.Level == LevelSessionsBefore && c.TokenExpiry != nil {
		return *c.TokenExpiry
	}
	return c.ContainedAt.Add(VerifyGiveUp)
}

// KeyReadback is one read-back of a key stop and what CloudTrail showed up to
// it.
type KeyReadback struct {
	// At is the read-back's time; Holds: the key read Inactive.
	At    time.Time
	Holds bool
	// From is the window's start: the cutoff, or the cutoff after the last
	// re-application of a key found Active again.
	From time.Time
	// Covered: CloudTrail events up to At were received for the account
	// (every region read, or the event stream past At).
	Covered bool
	// Successes are successful calls signed by the key after From (Late).
	Successes int
	// Seen are the evidence ids of calls signed by the key after From
	// (refused ones: AWS may log them), cited by the proof.
	Seen []string
}

// KeyReadbackProof decides a key stop at one read-back: proven when the
// read-back holds, the read-back is past the window's start, CloudTrail was
// received up to it and no call signed by the key succeeded in the window.
// why says what is missing when it is not.
func KeyReadbackProof(r KeyReadback) (proven bool, why string) {
	switch {
	case !r.Holds:
		return false, "the read-back did not find the key Inactive"
	case !r.At.After(r.From):
		return false, "the read-back is not past the cutoff (change time plus measured skew)"
	case r.Successes > 0:
		return false, "a call signed by the key succeeded after the cutoff: the stop failed"
	case !r.Covered:
		return false, "CloudTrail events up to the read-back have not been received yet"
	}
	return true, ""
}

// ProofNotFailingBefore is Proof for the levels proven by a refusal naming
// the stop's own policy (model, chain, source_identity) with the rule every
// stop follows (§7.1, DECISION C7-4): a refused action whose latest attempt
// by the same identity before the stop was already refused or errored never
// counts. An earlier success, when recorded, is cited; it is not required at
// these levels (the spec's success-before rule is the identity and
// sessions_before rows'). A lookup error sets the refusal aside.
func ProofNotFailingBefore(c Contained, events []agentruntime.Event, prior PriorLookup) (*ProofEvent, []Rejected, error) {
	var cands []agentruntime.Event
	for _, e := range events {
		if Proof(c, []agentruntime.Event{e}) != nil {
			cands = append(cands, e)
		}
	}
	sort.SliceStable(cands, func(i, j int) bool {
		if !cands[i].EventTime.Equal(cands[j].EventTime) {
			return cands[i].EventTime.Before(cands[j].EventTime)
		}
		return cands[i].EventID < cands[j].EventID
	})
	if len(cands) > MaxScopedCandidates {
		cands = cands[:MaxScopedCandidates]
	}
	var rejected []Rejected
	var firstErr error
	for _, e := range cands {
		p := Proof(c, []agentruntime.Event{e})
		if prior != nil {
			pr, ok, err := prior(PriorQuery{Subject: c.SubjectOf(e), EventSource: e.EventSource, EventName: e.EventName, Before: c.IssuedBeforeT()})
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				rejected = append(rejected, Rejected{EventID: e.EventID, Why: RejectPriorUnreadable})
				continue
			}
			if ok && pr.Outcome != "success" {
				rejected = append(rejected, Rejected{EventID: e.EventID, Why: RejectFailingBefore})
				continue
			}
			if ok {
				at := pr.At
				p.PriorEventID, p.PriorAt = pr.EventID, &at
				p.EvidenceIDs = append(p.EvidenceIDs, pr.EventID)
			}
		}
		return p, rejected, nil
	}
	return nil, rejected, firstErr
}
