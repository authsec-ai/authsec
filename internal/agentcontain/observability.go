package agentcontain

import (
	"sort"
	"strings"
	"time"
)

// Scope observability (AS-405). C7's rule 3 lets a refusal prove a stop only
// for an action the stopped scope last performed SUCCESSFULLY before the stop
// (ScopedProof, DECISION C7-4). A scope whose recorded activity before the
// stop has no such action can never be proven by a refusal: everything it did
// was a call AuthSec does not receive (a data event the trail does not log,
// or one the event stream does not forward, such as DynamoDB GetItem), or it
// was never seen succeeding. Waiting for its window to end and then calling
// it "inconclusive" said nothing true; the stop is cannot_verify with
// reason_code scope_activity_not_observable, and says which actions and what
// would make it verifiable.
//
// The rule itself is unchanged: a refusal is still needed to prove a stop. A
// qualifying refusal seen later (late evidence of an earlier success, or data
// events now forwarded) still proves it; the note is removed then.
//
// DECISION AS-405-1: judged for the identity and sessions_before levels (the
// scope is every call of the identity, or of its sessions issued before T:
// every call recorded before T is one), once events after the cutoff were
// received (so the record of the activity before T is complete), over the
// prior lookup's window (30 days, the evidence store's default retention).
// For sessions_before this is a necessary condition: the proof still needs a
// success of the refused action by the SAME session.

// ReasonScopeNotObservable is verification.unverifiable.reason_code when no
// action of the stopped scope can be observed as a refusal.
const ReasonScopeNotObservable = "scope_activity_not_observable"

// What would make a not-observable scope verifiable (ScopeObservability.Needs).
const (
	NeedDataEvents     = "data_events_logged_and_forwarded"
	NeedManagementCall = "management_call_made_before"
)

// Why an action of the scope cannot be observed as a refusal
// (ScopeAction.Why).
const (
	// ActionLastNotSuccess: its latest attempt before the stop was refused or
	// failed (C7-4: a refusal of it proves nothing).
	ActionLastNotSuccess = "last_attempt_not_success"
	// ActionRefusedNeverSucceeded: refused after the stop, but never seen
	// succeeding before it.
	ActionRefusedNeverSucceeded = "refused_never_seen_succeeding"
)

// ScopeObservabilityLevel reports a level whose observability is judged
// (DECISION AS-405-1).
func ScopeObservabilityLevel(level string) bool {
	return level == LevelIdentity || level == LevelSessionsBefore
}

// ScopeAction is one action of the stopped scope AuthSec recorded, that a
// refusal of cannot prove the stop.
type ScopeAction struct {
	EventSource string `json:"event_source"`
	EventName   string `json:"event_name"`
	// Category is CloudTrail's eventCategory: Management or Data ("" when
	// the record does not say).
	Category    string     `json:"category"`
	DataEvent   bool       `json:"data_event"`
	LastOutcome string     `json:"last_outcome,omitempty"`
	LastAt      *time.Time `json:"last_at,omitempty"`
	Why         string     `json:"why"`
}

// ScopeObservability is verification.scope_observability.
type ScopeObservability struct {
	Observable bool      `json:"observable"`
	CheckedAt  time.Time `json:"checked_at"`
	// Before is T; From the start of the window read.
	Before time.Time `json:"before"`
	From   time.Time `json:"from"`
	// ReasonCode is ReasonScopeNotObservable when not observable.
	ReasonCode string `json:"reason_code,omitempty"`
	// Actions are the scope's recorded actions none of which a refusal can
	// prove the stop by (at most MaxScopeActions).
	Actions []ScopeAction `json:"actions"`
	// Needs say what would make the stop verifiable.
	Needs       []string `json:"needs,omitempty"`
	Explanation string   `json:"explanation,omitempty"`
}

// MaxScopeActions bounds the actions a stop lists.
const MaxScopeActions = 10

// ScopeLookbackDays is the window the observability reads, in days (the
// prior lookup's).
const ScopeLookbackDays = 30

// JudgeScopeObservability builds the record from what the evidence store
// shows: observableActions is how many actions the scope last performed
// successfully before T; actions are the ones that cannot prove it.
func JudgeScopeObservability(observableActions int, actions []ScopeAction, before, from, now time.Time) ScopeObservability {
	o := ScopeObservability{Observable: observableActions > 0, CheckedAt: now.UTC(), Before: before.UTC(), From: from.UTC(),
		Actions: []ScopeAction{}}
	if o.Observable {
		return o
	}
	seen := map[string]bool{}
	for _, a := range actions {
		k := a.EventSource + "|" + a.EventName + "|" + a.Why
		if seen[k] {
			continue
		}
		seen[k] = true
		a.DataEvent = strings.EqualFold(a.Category, "Data")
		o.Actions = append(o.Actions, a)
	}
	sort.SliceStable(o.Actions, func(i, j int) bool {
		if o.Actions[i].Why != o.Actions[j].Why {
			return o.Actions[i].Why > o.Actions[j].Why // refused after the stop first
		}
		if o.Actions[i].EventSource != o.Actions[j].EventSource {
			return o.Actions[i].EventSource < o.Actions[j].EventSource
		}
		return o.Actions[i].EventName < o.Actions[j].EventName
	})
	if len(o.Actions) > MaxScopeActions {
		o.Actions = o.Actions[:MaxScopeActions]
	}
	o.ReasonCode = ReasonScopeNotObservable
	o.Needs = []string{NeedDataEvents, NeedManagementCall}
	o.Explanation = explainNotObservable(o.Actions)
	return o
}

func actionName(a ScopeAction) string {
	svc := strings.TrimSuffix(a.EventSource, ".amazonaws.com")
	return svc + ":" + a.EventName
}

func explainNotObservable(actions []ScopeAction) string {
	var b strings.Builder
	b.WriteString("The stop is applied, but no refusal is observable for this scope, so it is not proven by activity. ")
	b.WriteString("A refusal proves a stop only for an action the scope was seen doing successfully before it, and no call by this scope in the ")
	b.WriteString("30 days before the stop was recorded succeeding.")
	var data, failing, refused []string
	for _, a := range actions {
		switch {
		case a.Why == ActionRefusedNeverSucceeded:
			refused = append(refused, actionName(a))
		case a.DataEvent:
			data = append(data, actionName(a))
		default:
			failing = append(failing, actionName(a))
		}
	}
	if len(refused) > 0 {
		b.WriteString(" Refused after the stop but never seen succeeding before it: " + strings.Join(refused, ", ") + ".")
	}
	if len(data) > 0 {
		b.WriteString(" Data events whose last attempt before the stop did not succeed: " + strings.Join(data, ", ") + ".")
	}
	if len(failing) > 0 {
		b.WriteString(" Already refused or failing before the stop: " + strings.Join(failing, ", ") + ".")
	}
	if len(actions) == 0 {
		b.WriteString(" No call by this scope was recorded at all: what it does (for example DynamoDB GetItem or S3 GetObject) may be data events, which the trail AuthSec reads does not log unless data events are configured, and which the event stream does not forward for every resource type.")
	}
	b.WriteString(" It becomes verifiable when data events for the resource type it uses are logged and forwarded to AuthSec, or when it makes a management call it was seen making successfully before.")
	return b.String()
}
