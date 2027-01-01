// Package detect holds the agent runtime detections D1-D8
// (SPEC-agent-runtime-visibility.md §5.7, with §10's D1 change): pure
// functions over one normalised CloudTrail event and the per-identity
// baseline the caller loads and persists. Nothing here reads a database, a
// clock or the network; the caller passes "now".
//
// The caller evaluates EVERY principal an event resolves to (SPEC-authsec-
// iga-backend §6.5.1: the AI-only gate is gone; labels are context), passes
// what it knows about the subject in an EvalContext (EvaluateCtx),
// deduplicates findings into alerts and delivers them
// (services/agent_runtime_alerts.go). D6 and D8 stay AI-only: they are about
// model use. Every other rule runs for every principal, D1 included
// (DECISION N1-5, review §2: §6.5.1 removes the AI-only gate; a secret read
// by any principal is evidence, and the alert's label says whether the
// subject is an agent).
//
// The R-* rules (rules.go) are §6.5.3's; their state per key or session lives
// in Baseline windows (persisted by the caller in agent_detect_state).
//
// Learning (the "first run must not flood" rule). The "never seen"
// detections -- D6's new model, D7's new role and D8's new source IP or
// region -- learn SILENTLY while the identity is in its learning period:
// LearningPeriod (default 24 h) of wall-clock time from when AuthSec first
// observed the identity (Baseline.ObservedSince). A first scan that reads 90
// days of history therefore only builds the baseline; from the next day on,
// something never seen raises a finding. D6's volume spike needs no learning
// period: it fires only once BaselineMinHours of hourly history exist. D1-D5
// are not about novelty and always evaluate. DECISION N1-4: the learning
// period is D6-D8's only (§6.4); the widened D3, R-XACCOUNT and
// R-MODEL-THEN-ACT have none (R-KEY-NEW-PLACE keeps its per-key one: a key's
// first call has no place to compare with). D7 is not silent for a role the
// caller knows is an administrator (EvalContext.AdminRole, AS-447): the first
// day is no reason to miss that one. A sign-in through an identity provider has
// no identity to learn, so D7 reads it for administrator roles alone
// (EvalContext.FederatedAdmin, AS-458). R-UNUSUAL-ACTION waits longer, seven
// days (UnusualActionLearning): it is about what an agent usually does, and a
// day does not show that.
package detect

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

// ID is a detection id (spec §5.7). The API filters and settings use these.
type ID string

// Detections.
const (
	D1 ID = "D1" // reads a secret
	D2 ID = "D2" // creates credentials
	D3 ID = "D3" // changes IAM
	D4 ID = "D4" // weakens logging
	D5 ID = "D5" // acts outside its grant (burst of denials)
	D6 ID = "D6" // new model or volume spike
	D7 ID = "D7" // new role assumption
	D8 ID = "D8" // model call from an unexpected place

	// COV01 is the coverage alert "a source fell silent" (SPEC-secops W1).
	// It is raised by the coverage worker, never by Evaluate, so it is not in
	// All (which the per-event detections and their settings range over).
	COV01 ID = "COV-01"

	// USAGE02 (outside use: a provider key used in a minute neither the
	// gateway nor any estate lookup or flow explains) and USAGE03 (bypass:
	// estate traffic to a provider in a minute the gateway saw no call) are
	// raised by the usage reconciliation (SPEC-secops W6), never by
	// Evaluate, so they are not in All. Both are signals (W3 clustering).
	USAGE02 ID = "USAGE-02"
	USAGE03 ID = "USAGE-03"
)

// SecOps C4 rules (SPEC-authsec-iga-backend §6.5.3; rules.go).
const (
	RRefusedSweep    ID = "R-REFUSED-SWEEP"
	RLogSecretSearch ID = "R-LOG-SECRET-SEARCH"
	RSecretSweep     ID = "R-SECRET-SWEEP"
	RCognitoChain    ID = "R-COGNITO-CHAIN"
	RAnonS3          ID = "R-ANON-S3"
	RWriteDelete     ID = "R-WRITE-DELETE"
	RRhythm          ID = "R-RHYTHM"
	RFastPivot       ID = "R-FAST-PIVOT"
	RKeyNewPlace     ID = "R-KEY-NEW-PLACE"
	ROffAWSRoleCreds ID = "R-OFF-AWS-ROLE-CREDS"
	RXAccount        ID = "R-XACCOUNT"
	RModelThenAct    ID = "R-MODEL-THEN-ACT"
	RUnusualAction   ID = "R-UNUSUAL-ACTION"
	RDormantKey      ID = "R-DORMANT-KEY"
	RSessionPlaces   ID = "R-SESSION-TWO-PLACES"
	// RSlowSpread is raised by the daily history analysis
	// (services/agent_slow_spread.go), never by Evaluate.
	RSlowSpread ID = "R-SLOW-SPREAD"
	// ROutsidePolicy reads the policy a workspace declared for the identity
	// (declared_policy.go); without one it says nothing.
	ROutsidePolicy ID = "R-OUTSIDE-POLICY"
	RIndicator     ID = "R-INDICATOR"
	// RGuardDuty is raised by the GuardDuty ingest
	// (services/agent_guardduty.go), never by Evaluate; it is in All so the
	// rule settings (switch, severity) cover it.
	RGuardDuty ID = "R-GUARDDUTY"
)

// All lists every detection the rule settings range over, in order.
var All = []ID{D1, D2, D3, D4, D5, D6, D7, D8, RRefusedSweep, RLogSecretSearch, RSecretSweep, RCognitoChain,
	RAnonS3, RWriteDelete, RRhythm, RFastPivot, RKeyNewPlace, ROffAWSRoleCreds, RXAccount, RModelThenAct,
	RUnusualAction, RDormantKey, RSessionPlaces, RSlowSpread, ROutsidePolicy, RIndicator, RGuardDuty}

// AIOnly reports whether id runs only for AI-labelled subjects (D6, D8:
// model use; R-UNUSUAL-ACTION: an agent leaving its pattern). D1 runs for every principal (DECISION N1-5).
func AIOnly(id ID) bool { return id == D6 || id == D8 || id == RUnusualAction }

// Valid reports whether id is a known detection.
func Valid(id ID) bool {
	for _, d := range All {
		if d == id {
			return true
		}
	}
	return false
}

// Severities. Only D4 raises SeverityLow itself (a logging change that keeps
// management events, WeakensLogging); a workspace's rules may set it as a
// detection's severity (services' alert settings), and an iac automation
// declaration lowers D3 to it (automation.go).
const (
	SeverityHigh   = "high"
	SeverityMedium = "medium"
	SeverityLow    = "low"
)

// SeverityRank orders severities (higher is worse); unknown is 0.
func SeverityRank(s string) int {
	switch s {
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	}
	return 0
}

// ValidSeverity reports whether s is a known severity.
func ValidSeverity(s string) bool { return SeverityRank(s) > 0 }

// DefaultSeverity is the highest severity id raises on its own (D1 and D4
// raise medium for some calls, high for others; R-GUARDDUTY takes the
// finding's, at most high).
func DefaultSeverity(id ID) string {
	switch id {
	case D1, D2, D3, D4, RRefusedSweep, RLogSecretSearch, RSecretSweep, RCognitoChain, RFastPivot,
		ROffAWSRoleCreds, RXAccount, RModelThenAct, ROutsidePolicy, RIndicator, RGuardDuty:
		return SeverityHigh
	}
	return SeverityMedium
}

// HarmfulOnSuccess reports whether id records a harmful outcome that
// SUCCEEDED: D1 (a secret was read), D2 (credentials were created), D3 (IAM
// was changed), D4 (logging was weakened) and D7 (a new role was assumed)
// fire only on a call that succeeded (Evaluate's success gate), so every
// event they cite is a success. D5 counts refused calls (attempts); D6 and
// D8 flag unusual but permitted model use, not a harmful outcome.
//
// DECISION L2-1 (PR #114 review §1.3; replaces SecOps P6's "never
// suppressed"): these detections may be suppressed, but only by a SCOPED
// suppression (a literal-account principal pattern narrowed by a session
// name, user-agent product or OIDC provider; or one Azure or Google Cloud caller
// and one operation), approved by a second person
// with no break-glass, for at most 30 days; the suppressed hits are still
// stored and counted. The daily cap applies to them as to every rule.
//
// C4 adds R-SECRET-SWEEP (secrets were read), R-XACCOUNT (a role in another
// account was assumed, or a resource shared out), R-MODEL-THEN-ACT (the
// sensitive action succeeded) and R-COGNITO-CHAIN (the sign-up's credentials
// made calls that succeeded): each fires only on a successful call.
func HarmfulOnSuccess(id ID) bool {
	switch id {
	case D1, D2, D3, D4, D7, RSecretSweep, RXAccount, RModelThenAct, RCognitoChain:
		return true
	}
	return false
}

// SucceededHarm reports whether finding f on event e records a harmful
// outcome that succeeded: a HarmfulOnSuccess detection on a call that
// returned no error.
func SucceededHarm(f Finding, e agentruntime.Event) bool {
	return HarmfulOnSuccess(f.Detection) && e.ErrorCode == "" && !e.AuthorizationDenied
}

// Name is a detection's short title, as the console and Slack show it.
func Name(id ID) string {
	switch id {
	case D1:
		return "Read a secret"
	case D2:
		return "Created credentials"
	case D3:
		return "Changed IAM"
	case D4:
		return "Weakened logging"
	case D5:
		// D5 counts refused calls only (§3: "attempted and refused").
		return "Attempted outside its grant and refused"
	case D6:
		return "New model or volume spike"
	case D7:
		return "New role assumption"
	case D8:
		return "Model call from an unexpected place"
	case RRefusedSweep:
		return "Swept services: attempted and refused"
	case RLogSecretSearch:
		return "Searched logs for secrets"
	case RSecretSweep:
		return "Listed secrets, then read several"
	case RCognitoChain:
		return "New Cognito sign-up's credentials made AWS calls"
	case RAnonS3:
		return "Anonymous S3 read"
	case RWriteDelete:
		return "Wrote then deleted the same object"
	case RRhythm:
		return "Machine-paced calls"
	case RFastPivot:
		return "New credential used within minutes from a new place"
	case RKeyNewPlace:
		return "Long-term key used from a new place"
	case ROffAWSRoleCreds:
		return "Instance or task role credentials used outside AWS"
	case RXAccount:
		return "Cross-account access"
	case RModelThenAct:
		return "Model call followed by a new sensitive action"
	case RUnusualAction:
		return "Agent acted outside its usual pattern"
	case RDormantKey:
		return "Unused credential active again"
	case RSessionPlaces:
		return "Temporary credential used from two places"
	case RSlowSpread:
		return "Slow spread to new services"
	case ROutsidePolicy:
		return "Acted outside its declared policy"
	case RIndicator:
		return "Matched a known attacker indicator"
	case RGuardDuty:
		return "GuardDuty finding"
	case COV01:
		return "Source silent"
	case USAGE02:
		return "Provider key used outside AuthSec's view"
	case USAGE03:
		return "Model provider looked up or reached outside AuthSec's gateway"
	}
	return string(id)
}

// FactWithDecryption is the RequestFacts key the shared parser fills with
// "true" or "false" from ssm's requestParameters.withDecryption
// (agentruntime.FactWithDecryption).
const FactWithDecryption = agentruntime.FactWithDecryption

// Config is one workspace's detection configuration.
type Config struct {
	// Disabled detections raise nothing; their baselines still learn.
	Disabled map[ID]bool
	// D5: DenialBurst denials within DenialWindow (spec §10 Q7: 10 in 5 min).
	DenialBurst  int
	DenialWindow time.Duration
	// D6: last hour's model calls > SpikeFactor x the 7-day hourly mean
	// (Q7: k = 5). The mean is floored at SpikeFloor so a near-idle identity
	// does not alert on its second call; at least BaselineMinHours of history
	// must exist ("when a baseline exists").
	SpikeFactor      float64
	SpikeFloor       float64
	BaselineMinHours int
	// LearningPeriod: see the package comment.
	LearningPeriod time.Duration
	// Thresholds of the C4 rules (n and minutes), by rule; absent = the
	// rule's default (ParamSpecs).
	Thresholds map[ID]Threshold
}

// Threshold is one rule's n (a count) and minutes (a window).
type Threshold struct {
	N       int
	Minutes int
}

// ParamSpec says which thresholds a rule takes and their defaults
// (SPEC-authsec-iga-backend §6.5.3 table).
type ParamSpec struct {
	N, Minutes, K    bool
	DefN, DefMinutes int
	DefK             float64
	MaxN, MaxMinutes int
}

// ParamSpecs are the rules that take thresholds. A rule not listed takes
// none. For every listed rule a higher n or a shorter window matches less
// (agentAlertLoosening treats both as loosening).
var ParamSpecs = map[ID]ParamSpec{
	D5:            {N: true, Minutes: true, DefN: DefaultDenialBurst, DefMinutes: int(DefaultDenialWindow / time.Minute), MaxN: 1000, MaxMinutes: 1440},
	D6:            {K: true, DefK: DefaultSpikeFactor},
	RRefusedSweep: {N: true, Minutes: true, DefN: 5, DefMinutes: 10, MaxN: 100, MaxMinutes: 1440},
	RSecretSweep:  {N: true, Minutes: true, DefN: 3, DefMinutes: 15, MaxN: 1000, MaxMinutes: 1440},
	RCognitoChain: {Minutes: true, DefMinutes: 30, MaxMinutes: 1440},
	RWriteDelete:  {Minutes: true, DefMinutes: 5, MaxMinutes: 1440},
	RRhythm:       {N: true, DefN: 3, MaxN: 100},
	RFastPivot:    {Minutes: true, DefMinutes: 2, MaxMinutes: 60},
	RModelThenAct: {Minutes: true, DefMinutes: 10, MaxMinutes: 1440},
}

// threshold is id's effective threshold under c.
func (c Config) threshold(id ID) Threshold {
	spec := ParamSpecs[id]
	t := c.Thresholds[id]
	if t.N < 1 {
		t.N = spec.DefN
	}
	if t.Minutes < 1 {
		t.Minutes = spec.DefMinutes
	}
	return t
}

func (c Config) window(id ID) time.Duration {
	return time.Duration(c.threshold(id).Minutes) * time.Minute
}

// Defaults (spec §10, Q7).
const (
	DefaultDenialBurst      = 10
	DefaultDenialWindow     = 5 * time.Minute
	DefaultSpikeFactor      = 5.0
	DefaultSpikeFloor       = 1.0
	DefaultBaselineMinHours = 24
	DefaultLearningPeriod   = 24 * time.Hour
	// BaselineHours is D6's baseline span: 7 days of hourly buckets.
	BaselineHours = 7 * 24
)

// DefaultConfig is every detection on with the defaults.
func DefaultConfig() Config {
	return Config{
		Disabled:    map[ID]bool{},
		DenialBurst: DefaultDenialBurst, DenialWindow: DefaultDenialWindow,
		SpikeFactor: DefaultSpikeFactor, SpikeFloor: DefaultSpikeFloor,
		BaselineMinHours: DefaultBaselineMinHours, LearningPeriod: DefaultLearningPeriod,
	}
}

// Enabled reports whether id raises findings.
func (c Config) Enabled(id ID) bool { return !c.Disabled[id] }

func (c Config) normalised() Config {
	d := DefaultConfig()
	if c.DenialBurst < 1 {
		c.DenialBurst = d.DenialBurst
	}
	if c.DenialWindow < time.Minute {
		c.DenialWindow = d.DenialWindow
	}
	if c.SpikeFactor <= 0 {
		c.SpikeFactor = d.SpikeFactor
	}
	if c.SpikeFloor <= 0 {
		c.SpikeFloor = d.SpikeFloor
	}
	if c.BaselineMinHours < 1 {
		c.BaselineMinHours = d.BaselineMinHours
	}
	if c.LearningPeriod < 0 {
		c.LearningPeriod = d.LearningPeriod
	}
	return c
}

/* ------------------------------------------------------------------------- */
/*                                  Baseline                                  */
/* ------------------------------------------------------------------------- */

// Baseline kinds (agent_alert_baseline.kind).
const (
	KindModel  = "model"  // model ids called (D6)
	KindRole   = "role"   // role ARNs assumed (D7)
	KindIP     = "ip"     // source IPs of model calls (D8)
	KindRegion = "region" // regions of model calls (D8)
	KindHourly = "hourly" // model calls per clock hour; key HourKey (D6 spike)
	KindDenied = "denied" // authorization denials per minute; key MinuteKey (D5)
	// KindObserved is one row per identity (key ""): first_seen is when
	// AuthSec first observed it -- the start of its learning period.
	KindObserved = "observed"

	// Per-identity (and so per-agent) baselines of SPEC-authsec-iga-backend
	// §6.4: first-seen action ("service:Name"), resource, destination
	// ("account/region"), IP, network (the ASN stand-in, NetworkOf) and
	// user-agent family (UAFamily); only successful calls the principal made
	// itself teach them.
	KindAction   = "action"
	KindResource = "resource"
	KindDest     = "dest"
	KindIPAny    = "ip_any"
	KindNet      = "net"
	KindUA       = "ua"
	// Per long-term key ("AKIA..|<value>"): network and user-agent family,
	// and when AuthSec first observed the key (key = the key id).
	KindKeyNet = "key_net"
	KindKeyUA  = "key_ua"
	// A key_observed row "AKIA..|woke" (keyWokeSuffix) is R-DORMANT-KEY's mark:
	// its last_seen is the latest call the unused key made.
	KindKeyObserved = "key_observed"
	// KindXAccount: other accounts this identity reached ("assume:<acct>",
	// "from:<acct>", "into:<acct>") for R-XACCOUNT.
	KindXAccount = "xacct"
	// KindPassRole: roles this identity passed to a service (D3 widened).
	KindPassRole = "passrole"
)

// SeenKinds are the baseline kinds that are sets of seen keys.
var SeenKinds = []string{KindModel, KindRole, KindIP, KindRegion, KindAction, KindResource, KindDest, KindIPAny,
	KindNet, KindUA, KindKeyNet, KindKeyUA, KindXAccount, KindPassRole}

// HourKey is the hourly bucket key of t.
func HourKey(t time.Time) string { return t.UTC().Truncate(time.Hour).Format(time.RFC3339) }

// MinuteKey is the per-minute bucket key of t.
func MinuteKey(t time.Time) string { return t.UTC().Truncate(time.Minute).Format(time.RFC3339) }

// Change is one baseline row to upsert: count += Delta, first_seen =
// least(First), last_seen = greatest(Last).
type Change struct {
	Kind, Key   string
	First, Last time.Time
	Delta       int
}

// Baseline is one identity's learned state. Load it with Know / LoadBucket,
// evaluate events in time order, then persist Changes.
type Baseline struct {
	// ObservedSince is when AuthSec first observed the identity (wall
	// clock). Zero means "now": the identity is new and learning.
	ObservedSince time.Time

	seen    map[string]map[string]bool
	hourly  map[int64]int // unix hour -> model calls
	denied  map[int64]int // unix minute -> denials
	changes map[[2]string]*Change

	// keyObserved: when AuthSec first observed each long-term key.
	keyObserved map[string]time.Time
	// keyUsed: each long-term key's latest successful use, by event time;
	// keyWoke: the latest call of a key while it was unused (R-DORMANT-KEY).
	keyUsed, keyWoke map[string]time.Time
	// windows: the R-* rules' state per key or session (SessionKey) and for
	// the identity as a whole ("*"); dirty marks the ones to persist.
	windows map[string]*Window
	dirty   map[string]bool
}

// NewBaseline is an empty baseline for an identity first observed at
// observedSince.
func NewBaseline(observedSince time.Time) *Baseline {
	return &Baseline{ObservedSince: observedSince, seen: map[string]map[string]bool{},
		hourly: map[int64]int{}, denied: map[int64]int{}, changes: map[[2]string]*Change{},
		keyObserved: map[string]time.Time{}, keyUsed: map[string]time.Time{}, keyWoke: map[string]time.Time{}, windows: map[string]*Window{}, dirty: map[string]bool{}}
}

// KnowKey records when a long-term key was first observed (stored
// key_observed row).
func (b *Baseline) KnowKey(key string, first time.Time) { b.keyObserved[key] = first }

// keyWokeSuffix ends the key_observed row that holds R-DORMANT-KEY's mark.
const keyWokeSuffix = "|woke"

// KnowKeyRow records what a stored key_net, key_ua or key_observed row says
// about its key: a successful use (the latest of the key's key_net and key_ua
// rows; the plain key_observed row's last_seen is not moved by later uses) or
// R-DORMANT-KEY's mark.
func (b *Baseline) KnowKeyRow(kind, row string, first, last time.Time) {
	key, rest, _ := strings.Cut(row, "|")
	switch {
	case kind == KindKeyNet || kind == KindKeyUA:
		later(b.keyUsed, key, last)
		b.Know(kind, row)
	case "|"+rest == keyWokeSuffix:
		later(b.keyWoke, key, last)
	default:
		b.KnowKey(row, first)
	}
}

// later moves m[key] forward to at, never back.
func later(m map[string]time.Time, key string, at time.Time) {
	if at.After(m[key]) {
		m[key] = at
	}
}

// keyLearning reports whether key is in its learning period at now, noting
// its first observation when it is new.
func (b *Baseline) keyLearning(cfg Config, key string, at, now time.Time) bool {
	return now.Sub(b.firstObserved(key, at, now)) < cfg.normalised().LearningPeriod
}

// firstObserved is when AuthSec first observed key (a long-term key, or an
// Azure subscription's activity log), noting it when it is new.
func (b *Baseline) firstObserved(key string, at, now time.Time) time.Time {
	first, ok := b.keyObserved[key]
	if !ok {
		first = now
		b.keyObserved[key] = first
		b.changes[[2]string{KindKeyObserved, key}] = &Change{Kind: KindKeyObserved, Key: key, First: now, Last: at}
	}
	return first
}

// Know records a stored "seen" key (model, role, ip, region).
func (b *Baseline) Know(kind, key string) {
	if b.seen[kind] == nil {
		b.seen[kind] = map[string]bool{}
	}
	b.seen[kind][key] = true
}

// Seen reports whether key of kind is known.
func (b *Baseline) Seen(kind, key string) bool { return b.seen[kind][key] }

// LoadBucket records a stored hourly or denied bucket count. Unknown kinds
// and unparsable keys are ignored.
func (b *Baseline) LoadBucket(kind, key string, count int) {
	t, err := time.Parse(time.RFC3339, key)
	if err != nil {
		return
	}
	switch kind {
	case KindHourly:
		b.hourly[t.Unix()/3600] += count
	case KindDenied:
		b.denied[t.Unix()/60] += count
	}
}

// Changes are the rows to persist, ordered by kind and key.
func (b *Baseline) Changes() []Change {
	out := make([]Change, 0, len(b.changes))
	for _, c := range b.changes {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Key < out[j].Key
	})
	return out
}

func (b *Baseline) note(kind, key string, at time.Time) {
	k := [2]string{kind, key}
	c, ok := b.changes[k]
	if !ok {
		c = &Change{Kind: kind, Key: key, First: at, Last: at}
		b.changes[k] = c
	}
	if at.Before(c.First) {
		c.First = at
	}
	if at.After(c.Last) {
		c.Last = at
	}
	c.Delta++
}

// learn records key as seen and reports whether it was new.
func (b *Baseline) learn(kind, key string, at time.Time) bool {
	isNew := !b.Seen(kind, key)
	b.Know(kind, key)
	b.note(kind, key, at)
	return isNew
}

// Learning reports whether the identity is in its learning period at now.
func (b *Baseline) Learning(cfg Config, now time.Time) bool {
	if b.ObservedSince.IsZero() {
		return true
	}
	return now.Sub(b.ObservedSince) < cfg.normalised().LearningPeriod
}

// hourlyMean is the mean model calls per hour over the BaselineHours before
// hour cur, from the earliest stored bucket in that span; ok is false when
// fewer than minHours of history exist.
func (b *Baseline) hourlyMean(cur int64, minHours int) (mean float64, ok bool) {
	earliest := cur
	sum := 0
	for h, n := range b.hourly {
		if h >= cur || h < cur-BaselineHours {
			continue
		}
		sum += n
		if h < earliest {
			earliest = h
		}
	}
	hours := cur - earliest
	if hours < int64(minHours) || sum == 0 {
		return 0, false
	}
	return float64(sum) / float64(hours), true
}

// denialCrossing finds a window of minutes that holds minute cur and now
// holds n denials, while no window holding cur held n before this one (one
// denial was just added at cur). end is that window's last minute. A window
// whose every denial is in own (AuthSec's setup role, OwnSetupRefusal) does
// not count; one other denial in it makes it count whole. isOwn: the denial
// just added is one of own.
func (b *Baseline) denialCrossing(cur int64, minutes, n int, own map[int64]int, isOwn bool) (end int64, count int, ok bool) {
	w := int64(minutes)
	c := b.deniedInWindow(cur, minutes)
	other := c
	for m := cur - w + 1; m <= cur; m++ {
		other -= own[m]
	}
	added := 1
	if isOwn {
		added = 0
	}
	for last := cur; last <= cur+w-1; last++ {
		if last > cur {
			c += b.denied[last] - b.denied[last-w]
			other += (b.denied[last] - own[last]) - (b.denied[last-w] - own[last-w])
		}
		if c-1 >= n && other-added > 0 {
			return 0, 0, false
		}
		if c >= n && other > 0 && !ok {
			end, count, ok = last, c, true
		}
	}
	return end, count, ok
}

func (b *Baseline) deniedInWindow(cur int64, minutes int) int {
	n := 0
	for m := cur - int64(minutes) + 1; m <= cur; m++ {
		n += b.denied[m]
	}
	return n
}

/* ------------------------------------------------------------------------- */
/*                                  Evaluate                                  */
/* ------------------------------------------------------------------------- */

// Finding is one detection raised by one event.
type Finding struct {
	Detection ID
	Severity  string
	// Cites are the events that made the finding fire, oldest first, at most
	// MaxCites (N1-3); empty for a finding of the one event evaluated.
	Cites []Cite
	// Detail says what matched: the API name, the new model id, role ARN,
	// source IP or region, or the counts of a burst or spike. It never
	// carries a secret value (events carry none) nor a secret's name.
	Detail string
	// Automation is the automation the event's record names
	// (RecognizeAutomation): context only, never a severity change.
	Automation string
	// DeclaredBy is the automation declaration that changed this finding
	// (lowered its severity, or made it Quiet).
	DeclaredBy string
	// Quiet: a declaration says this is the identity's normal automation
	// (D3 of an iac declaration with effect quiet; R-SECRET-SWEEP of a
	// secrets_sync declaration at its normal cadence). The caller opens no
	// alert and counts the hit on the declaration.
	Quiet bool
}

// Evaluate runs every detection on e for an AI-labelled identity (the
// pre-C4 behaviour: EvaluateCtx with AI set). Call it in event-time order.
func Evaluate(cfg Config, b *Baseline, e agentruntime.Event, now time.Time) []Finding {
	return EvaluateCtx(cfg, b, e, now, EvalContext{AI: true})
}

// EvaluateCtx runs every detection on e for one principal, updating b
// (learning, counters and rule windows) whether or not a detection is
// enabled. Call it in event-time order. now is the wall clock (learning
// periods only). x says what the caller knows about the subject.
func EvaluateCtx(cfg Config, b *Baseline, e agentruntime.Event, now time.Time, x EvalContext) []Finding {
	cfg = cfg.normalised()
	var out []Finding
	auto := RecognizeAutomation(e)
	// sweepQuiet is set by R-SECRET-SWEEP when a secrets_sync declaration
	// covers the sweep at its normal cadence.
	var sweepQuiet *Automation
	// d1Quiet is set when a secrets_sync declaration covers this secret
	// read (see the D1 call below).
	var d1Quiet *Automation
	add := func(id ID, sev, detail string) {
		if !cfg.Enabled(id) || (AIOnly(id) && !x.AI) {
			return
		}
		f := Finding{Detection: id, Severity: sev, Detail: detail, Automation: auto}
		switch {
		case id == D3:
			if d := declared(x.Automations, DeclIaC, e); d != nil {
				f.DeclaredBy = d.ID
				if d.D3Effect == EffectQuiet {
					f.Quiet = true
				} else {
					f.Severity = SeverityLow
				}
			}
		case id == RSecretSweep && sweepQuiet != nil:
			f.DeclaredBy, f.Quiet = sweepQuiet.ID, true
		case id == D1 && d1Quiet != nil:
			f.DeclaredBy, f.Quiet = d1Quiet.ID, true
		}
		out = append(out, f)
	}
	// DECISION C4-3 as narrowed 2026-12-14 (OwnExpected): what AuthSec's own
	// roles do by design raises nothing and teaches no baseline; anything
	// else they do is evaluated like any principal's, its findings marked.
	if x.AuthSecOwn {
		if OwnExpected(e, x.AuthSecActuator) {
			return nil
		}
		base := add
		add = func(id ID, sev, detail string) { base(id, sev, OwnUnexpectedDetail+detail) }
	}
	learning := b.Learning(cfg, now)
	at := e.EventTime.UTC()
	success := e.ErrorCode == "" && e.IsAPICall()
	self := e.InvokedBy == ""
	r := &ruleRun{cfg: cfg, b: b, e: e, now: now, at: at, x: x, learning: learning, add: add, success: success, self: self,
		sweepQuiet: &sweepQuiet}

	// Baselines (§6.4) first: the first-seen rules below read whether this
	// call is new.
	r.learnPlaces()

	if success {
		if sev, ok := SecretRead(e); ok {
			// L2 x N1-5: D1 runs for every principal, so a declared
			// secrets_sync identity (External Secrets and the like) reading
			// a secret or parameter it has read before is its normal job:
			// quiet, counted on the declaration (as R-SECRET-SWEEP at its
			// normal cadence). A secret it never read before still alerts.
			if d := declared(x.Automations, DeclSecretsSync, e); d != nil && resourceKey(e) != "" && !r.newResource {
				d1Quiet = d
			}
			if !x.ownProvisioning(e) {
				add(D1, sev, api(e))
			}
		}
		if CreatesCredentials(e) {
			add(D2, SeverityHigh, api(e))
		}
		if UnauthenticatedCognitoCredentials(e) {
			add(D2, SeverityHigh, api(e)+" for an unauthenticated identity")
		}
		if ChangesIAM(e) && (x.OwnSetupWrite == nil || !x.OwnSetupWrite(e)) && !x.ownProvisioning(e) {
			add(D3, SeverityHigh, api(e))
		}
		r.widenedD3()
		if sev, ok := WeakensLogging(e); ok && !x.ownProvisioning(e) {
			add(D4, sev, api(e))
		}
		if e.IsModelCall() {
			// D6: a model id never seen for the identity.
			if model := strings.TrimSpace(e.RequestFacts[agentruntime.FactModelID]); model != "" {
				if b.learn(KindModel, model, at) && !learning {
					add(D6, SeverityMedium, "first call to model "+model)
				}
			}
			// D6: volume spike over the 7-day hourly baseline. Fires when
			// the hour's count crosses the threshold, once per hour.
			cur := at.Unix() / 3600
			prev := b.hourly[cur]
			b.hourly[cur] = prev + 1
			b.note(KindHourly, HourKey(at), at.Truncate(time.Hour))
			if mean, ok := b.hourlyMean(cur, cfg.BaselineMinHours); ok {
				floor := mean
				if floor < cfg.SpikeFloor {
					floor = cfg.SpikeFloor
				}
				thr := cfg.SpikeFactor * floor
				if float64(prev) <= thr && float64(prev+1) > thr {
					add(D6, SeverityMedium, fmt.Sprintf("%d model calls this hour, over %.4g x the 7-day hourly mean of %.2f", prev+1, cfg.SpikeFactor, mean))
				}
			}
			// D8: a source IP or region never seen for the identity. AWS
			// service source addresses and calls made by a service on the
			// identity's behalf say nothing about where it runs.
			if e.InvokedBy == "" {
				var where []string
				if ip := strings.TrimSpace(e.SourceIP); ip != "" && !IsAWSServiceSource(ip) {
					if b.learn(KindIP, ip, at) && !learning {
						where = append(where, "source IP "+ip)
					}
				}
				if region := strings.TrimSpace(e.Region); region != "" {
					if b.learn(KindRegion, region, at) && !learning {
						where = append(where, "region "+region)
					}
				}
				if len(where) > 0 {
					add(D8, SeverityMedium, "model call from new "+strings.Join(where, " and "))
				}
			}
		}
		// D7: sts:AssumeRole into a role this identity never assumed. AuthSec
		// opening its own role raises nothing and teaches nothing, so a call
		// that does not match it is still the first of its kind.
		if !x.ownRoleOpened(e) && e.EventSource == "sts.amazonaws.com" && e.EventName == "AssumeRole" {
			if role := strings.TrimSpace(e.RequestFacts[agentruntime.FactRoleARN]); role != "" {
				if b.learn(KindRole, role, at) {
					switch {
					case !learning:
						add(D7, SeverityMedium, "assumed "+role)
					case x.adminRoleOpened(e):
						add(D7, SeverityMedium, "assumed "+role+AdminRoleDetail)
					}
				}
			}
		}
		if x.FederatedAdmin != nil && x.FederatedAdmin(e) {
			add(D7, SeverityMedium, "assumed "+strings.TrimSpace(e.RequestFacts[agentruntime.FactRoleARN])+FederatedAdminDetail)
		}
	}

	// D2, D3 and D4 for Azure (azure.go).
	if id, sev, detail, ok := azureChange(e, x); ok {
		add(id, sev, detail)
	}

	// And for Google Cloud (gcp.go).
	if id, sev, detail, ok := gcpChange(e); ok {
		add(id, sev, detail)
	}
	if gcpAuditReduced(e) {
		add(D4, SeverityHigh, strings.TrimSpace(e.EventName)+GCPAuditReducedDetail)
	}

	// D5: N authorization denials within M minutes. Fires when the window's
	// count reaches N.
	if e.AuthorizationDenied {
		cur := at.Unix() / 60
		b.denied[cur]++
		b.note(KindDenied, MinuteKey(at), at.Truncate(time.Minute))
		minutes := int(cfg.DenialWindow / time.Minute)
		// By event time (DECISION N1-1): any window of the rule's length
		// that holds this denial, so a late, earlier denial completes it.
		w := b.window(IdentityWindow)
		w.Denials = insertEntry(w.Denials, entryOf(e, at, ""))
		own := x.OwnSetupRefusal != nil && x.OwnSetupRefusal(e)
		if own {
			if w.OwnDenied == nil {
				w.OwnDenied = map[int64]int{}
			}
			w.OwnDenied[cur]++
		}
		if end, n, ok := b.denialCrossing(cur, minutes, cfg.DenialBurst, w.OwnDenied, own); ok {
			r.cite(D5, span(w.Denials, (end-int64(minutes)+1)*60_000, (end+1)*60_000-1)...)
			add(D5, SeverityMedium, fmt.Sprintf("%d authorization denials within %d minutes (including %s)", n, minutes, api(e)))
		}
		w.Denials = capEntries(w.Denials, MaxCites)
	}

	// The C4 rules (rules.go).
	r.run()
	r.sessionPlaces(out)
	r.unusualAction(out)
	r.azureBehaviour(out)
	r.gcpBehaviour(out)
	r.outsidePolicy()
	r.attachCites(out)
	return out
}

// api is "service:EventName" ("secretsmanager:GetSecretValue").
func api(e agentruntime.Event) string {
	svc := strings.TrimSuffix(e.EventSource, ".amazonaws.com")
	if svc == "" {
		return e.EventName
	}
	return svc + ":" + e.EventName
}

// IsAWSServiceSource reports whether a sourceIPAddress names an AWS service
// ("lambda.amazonaws.com", "AWS Internal") rather than an address.
func IsAWSServiceSource(ip string) bool {
	ip = strings.ToLower(strings.TrimSpace(ip))
	return strings.HasSuffix(ip, ".amazonaws.com") || ip == "aws internal"
}

// SecretRead is D1 (spec §5.7 with §10's change): Secrets Manager
// GetSecretValue / BatchGetSecretValue (high); SSM GetParameter,
// GetParameters, GetParametersByPath only with
// with_decryption=true (medium); KMS Decrypt (medium) ONLY when the principal
// called it directly (no invokedBy: service-made decrypts accompany a read
// already alerted on) and its encryption context names a secret or parameter.
//
// DECISION (lab 2026-11-05): a plain GetParameter reads configuration (217
// of them made one alert), not a secret: only a decrypting read returns a
// SecureString's value. A record that does not state withDecryption is
// treated as not decrypting and raises nothing (AWS's own default is
// false); a SecureString read always passes withDecryption=true.
func SecretRead(e agentruntime.Event) (severity string, ok bool) {
	switch e.EventSource {
	case "secretsmanager.amazonaws.com":
		if e.EventName == "GetSecretValue" || e.EventName == "BatchGetSecretValue" {
			return SeverityHigh, true
		}
	case "ssm.amazonaws.com":
		switch e.EventName {
		case "GetParameter", "GetParameters", "GetParametersByPath":
			if !strings.EqualFold(strings.TrimSpace(e.RequestFacts[FactWithDecryption]), "true") {
				return "", false
			}
			return SeverityMedium, true
		}
	case "kms.amazonaws.com":
		if e.EventName == "Decrypt" {
			if strings.TrimSpace(e.InvokedBy) != "" || e.RequestFacts[agentruntime.FactSecretContext] != "true" {
				return "", false
			}
			return SeverityMedium, true
		}
	}
	return "", false
}

var credentialCalls = map[string]map[string]bool{
	"iam.amazonaws.com": {"CreateAccessKey": true, "CreateLoginProfile": true, "UpdateLoginProfile": true},
	"sts.amazonaws.com": {"GetFederationToken": true},
}

// CreatesCredentials is D2.
func CreatesCredentials(e agentruntime.Event) bool {
	return credentialCalls[e.EventSource][e.EventName]
}

var iamChangeCalls = map[string]bool{
	"AttachRolePolicy": true, "AttachUserPolicy": true, "AttachGroupPolicy": true,
	"PutRolePolicy": true, "PutUserPolicy": true, "PutGroupPolicy": true,
	"UpdateAssumeRolePolicy": true, "CreateRole": true, "CreatePolicyVersion": true,
	"SetDefaultPolicyVersion": true, "AddRoleToInstanceProfile": true,
	// SPEC-authsec-iga-backend §6.5.2: new IAM users and groups and their
	// passwords always raise D3.
	"CreateUser": true, "CreateGroup": true, "AddUserToGroup": true, "CreateLoginProfile": true,
}

// ChangesIAM is D3's IAM part (always raised). The Lambda and PassRole-use
// part is ruleRun.widenedD3 (raised on the identity's first such call).
func ChangesIAM(e agentruntime.Event) bool {
	return e.EventSource == "iam.amazonaws.com" && iamChangeCalls[e.EventName]
}

// UnauthenticatedCognitoCredentials is D2's widening (§6.5.2):
// cognito-identity GetCredentialsForIdentity for an identity that is
// POSITIVELY unauthenticated: the record states an empty logins map
// (FactCognitoLogins "false"). A record without logins sets no fact and
// raises nothing (L2, review §5: otherwise every app login would fire if
// CloudTrail leaves logins out). UNVERIFIED (§5.2 confirm row).
func UnauthenticatedCognitoCredentials(e agentruntime.Event) bool {
	return e.EventSource == "cognito-identity.amazonaws.com" && e.EventName == "GetCredentialsForIdentity" &&
		e.RequestFacts[agentruntime.FactCognitoLogins] == "false"
}

var loggingCalls = map[string]map[string]string{
	"cloudtrail.amazonaws.com": {"StopLogging": SeverityHigh, "DeleteTrail": SeverityHigh, "PutEventSelectors": SeverityHigh,
		"PutAdvancedEventSelectors": SeverityHigh, "UpdateTrail": SeverityHigh,
		// CloudTrail Lake: an event data store that stops ingesting or goes.
		"StopEventDataStoreIngestion": SeverityHigh, "DeleteEventDataStore": SeverityHigh},
	"bedrock.amazonaws.com": {"DeleteModelInvocationLoggingConfiguration": SeverityHigh},
	"logs.amazonaws.com":    {"DeleteLogGroup": SeverityMedium},
}

// WeakensLogging is D4 with its severity.
//
// A configuration call (UpdateTrail, PutEventSelectors,
// PutAdvancedEventSelectors) is judged by what its request sets
// (agentruntime.FactLoggingEffect, parse_facts.go): a change that only
// strengthens logging (log file validation on, multi-region on, a
// CloudWatch Logs copy added) raises nothing; selectors that keep every
// management event are low (a data-event selector may have been removed,
// which the request alone cannot show); anything that narrows or redirects
// logging, and any request the parser could not judge, keeps its severity.
func WeakensLogging(e agentruntime.Event) (severity string, ok bool) {
	sev, ok := loggingCalls[e.EventSource][e.EventName]
	if !ok {
		return "", false
	}
	switch e.RequestFacts[agentruntime.FactLoggingEffect] {
	case agentruntime.LoggingEffectStrengthens:
		return "", false
	case agentruntime.LoggingEffectKeepsManagement:
		return SeverityLow, true
	}
	return sev, true
}
