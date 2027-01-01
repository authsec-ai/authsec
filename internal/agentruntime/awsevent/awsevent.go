// Package awsevent is the aws_event/1 feature contract (65 features; Aman's
// SPEC-aws-event-triage.md §5.1-5.2 as copied to wt/SPEC-aws-event-1-features.md;
// AS-360..364): the ONE computation of an AWS event's model features, used by
// the training export now and by runtime inference later. Nothing else may
// compute these features: a model is trained on exactly what it is served.
//
// Two steps, exactly as the contract says:
//
//   - Observe computes features 0-49 BEFORE detect.EvaluateCtx runs on the
//     event (the identity's baseline has not learned the event yet);
//   - Complete computes features 50-64 AFTER it, from that event's findings.
//
// NaN means "unknown / not read", never "none" or 0: a feature that cannot be
// computed is NaN (exported as JSON null, stored as NULL). Booleans are 1/0.
//
// Event-time correctness: no feature reads information from after the event.
// res.crown_jewel counts only a crown-jewel classification established at or
// before the event's time (CrownJewelSet); one AuthSec cannot place before
// the event is NaN, never today's value (a deviation from the spec's text,
// which reads the set as it stands when Observe runs).
//
// Pure: no I/O, no clock (now is an argument), no globals besides the
// classifier detect installs at start-up. Safe for concurrent use.
package awsevent

import (
	"crypto/sha256"
	"encoding/hex"
	"hash/fnv"
	"math"
	"regexp"
	"strings"
	"time"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
)

// Version is the feature contract's version. A change of meaning, order or
// list is aws_event/2.
const Version = "aws_event/1"

// Names are the features in contract order (0-based index = position in x).
var Names = []string{
	// who (0-20)
	"who.role", "who.user", "who.root", "who.aws_service", "who.federated", "who.unresolved",
	"who.authsec_own", "who.authsec_actuator", "who.ai_level", "who.dormant_ai", "who.compute",
	"who.shared_role", "who.console", "who.long_term_key", "who.age_days", "who.learning",
	"who.cross_account", "who.anonymous", "who.via_service", "who.automation_seen", "who.automation_declared",
	// act (21-34)
	"act.read", "act.class_permissions", "act.class_credentials", "act.class_delete", "act.class_write",
	"act.model_call", "act.secret_read", "act.creates_credentials", "act.changes_iam", "act.weakens_logging",
	"act.assume_role", "act.data_event", "act.log_search", "act.service_event",
	// out (35-36)
	"out.denied", "out.error",
	// new (37-42)
	"new.action", "new.service", "new.resource", "new.dest", "new.net", "new.ua",
	// base, rate (43-45)
	"base.actions_known", "base.resources_known", "rate.denied_15m",
	// res (46-49)
	"res.secret_or_param", "res.sensitive_name", "res.crown_jewel", "res.other_account",
	// rule (50-63)
	"rule.count", "rule.max_severity", "rule.harmful_success", "rule.suppressed", "rule.quiet",
	"rule.secret", "rule.credentials", "rule.iam", "rule.logging", "rule.denials", "rule.model",
	"rule.reach", "rule.pattern", "rule.intel",
	// ctx (64)
	"ctx.historical",
}

// Indices the callers need.
const (
	IdxDenied     = 35
	IdxCrownJewel = 48
	IdxRuleCount  = 50
	IdxAILevel    = 8
	IdxDormantAI  = 9
	// ObserveEnd is the first index Complete computes.
	ObserveEnd = 50
)

// Classes are the label classes, lowest first (D-5).
var Classes = []string{"routine", "notable", "suspicious"}

// Dim is the vector length (65).
func Dim() int { return len(Names) }

// Checksum is the hex SHA-256 of Names joined with "\n" (no trailing
// newline): the convention of tracking_features/1.
func Checksum() string {
	h := sha256.Sum256([]byte(strings.Join(Names, "\n")))
	return hex.EncodeToString(h[:])
}

// Group is the part of a name before its first dot.
func Group(name string) string {
	if i := strings.IndexByte(name, '.'); i >= 0 {
		return name[:i]
	}
	return name
}

// Vector is one event's features, len Dim(); NaN = unknown.
type Vector []float32

// NaN is the unknown value.
var NaN = float32(math.NaN())

// IsNaN reports whether v is unknown.
func IsNaN(v float32) bool { return v != v }

func bit(b bool) float32 {
	if b {
		return 1
	}
	return 0
}

func clamp(v, lo, hi float64) float32 {
	return float32(math.Max(lo, math.Min(hi, v)))
}

// New is a vector of unknowns.
func New() Vector {
	v := make(Vector, len(Names))
	for i := range v {
		v[i] = NaN
	}
	return v
}

/* ------------------------------------------------------------------------- */
/*                               Crown jewels                                 */
/* ------------------------------------------------------------------------- */

// Tri is a three-valued answer.
type Tri int8

const (
	No Tri = iota
	Yes
	Unknown
)

// CrownJewelSet answers, for a lower-cased ARN, whether it was one of the
// workspace's crown jewels AT time at: Yes when its crown-jewel
// classification was established at or before at; Unknown when it is a crown
// jewel today but that cannot be placed at or before at (classified later, or
// when is not recorded); No when it is not a crown jewel today. A resource
// untagged after the event reads No: AuthSec keeps no classification history
// (docs/aws-event-1-availability.md).
type CrownJewelSet interface {
	CrownJewelAt(arn string, at time.Time) Tri
}

// CrownJewelValue is res.crown_jewel: 1 when any candidate ARN was a crown
// jewel at the event's time, NaN when the set is unavailable (nil), the event
// names no ARN, or a candidate's classification cannot be placed before the
// event (and none is Yes); else 0.
func CrownJewelValue(set CrownJewelSet, e agentruntime.Event) float32 {
	arns := CrownJewelCandidates(e)
	if set == nil || len(arns) == 0 {
		return NaN
	}
	at := e.EventTime.UTC()
	unknown := false
	for _, a := range arns {
		switch set.CrownJewelAt(a, at) {
		case Yes:
			return 1
		case Unknown:
			unknown = true
		}
	}
	if unknown {
		return NaN
	}
	return 0
}

/* ------------------------------------------------------------------------- */
/*                                Candidates                                  */
/* ------------------------------------------------------------------------- */

// candidateFacts are the request facts res.* reads, in the contract's order.
var candidateFacts = []string{agentruntime.FactSecretID, agentruntime.FactParameter, agentruntime.FactBucket,
	agentruntime.FactFunction, agentruntime.FactLogGroup, agentruntime.FactRoleARN, agentruntime.FactUserName,
	agentruntime.FactPolicyARN}

// commaJoined facts may name several values.
var commaJoined = map[string]bool{agentruntime.FactParameter: true, agentruntime.FactLogGroup: true}

// Candidates are the candidate strings of res.*: the named facts (the
// comma-joined ones split), then every resources[] entry, then the event's
// recovered target when it is not already among them; empty strings dropped,
// order kept.
//
// The target (Event.Target, agentruntime/target.go) is instrumentation
// (AS-361): the one resource an SSM parameter or Secrets Manager secret read
// acted on, validated from the event's own record (resources[], a request
// field, or for a denial the error message's ARN). It is evidence the event
// carries, and the only ARN a read naming its parameter by name, or a
// denial, has: without it res.crown_jewel and res.other_account are NaN on
// exactly the denied reads they exist for.
func Candidates(e agentruntime.Event) []string {
	var out []string
	add := func(s string) {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	for _, k := range candidateFacts {
		v := e.RequestFacts[k]
		if commaJoined[k] {
			for _, p := range strings.Split(v, ",") {
				add(p)
			}
			continue
		}
		add(v)
	}
	for _, r := range e.Resources {
		add(r)
	}
	if t := strings.TrimSpace(e.Target); t != "" {
		for _, c := range out {
			if strings.EqualFold(c, t) {
				return out
			}
		}
		add(t)
	}
	return out
}

// CandidateARNs are the candidates that are ARNs, lower-cased.
func CandidateARNs(e agentruntime.Event) []string {
	var out []string
	for _, c := range Candidates(e) {
		if l := strings.ToLower(c); strings.HasPrefix(l, "arn:") {
			out = append(out, l)
		}
	}
	return out
}

// CrownJewelCandidates are the ARNs res.crown_jewel looks up: the candidate
// ARNs (lower-cased, the recovered target among them).
func CrownJewelCandidates(e agentruntime.Event) []string { return CandidateARNs(e) }

// sensitiveName is the contract's name regex (on lower-cased candidates).
var sensitiveName = regexp.MustCompile(`(payroll|salar(y|ies)|compensation|passport|password|passwd|private[-_]?key|credential|financ|bank|(^|[^a-z0-9])(ssn|pii|hr)([^a-z0-9]|$))`)

// nameOf is the part of a candidate the regex reads: an ARN's part after its
// fifth ':' (its resource), anything else as it is; lower-cased.
func nameOf(c string) string {
	l := strings.ToLower(c)
	if strings.HasPrefix(l, "arn:") {
		if p := strings.SplitN(l, ":", 6); len(p) == 6 {
			return p[5]
		}
		return ""
	}
	return l
}

// arnAccount is an ARN's account field ("" when it has none).
func arnAccount(arn string) string {
	if p := strings.SplitN(arn, ":", 6); len(p) >= 5 {
		return p[4]
	}
	return ""
}

/* ------------------------------------------------------------------------- */
/*                                  Observe                                   */
/* ------------------------------------------------------------------------- */

// aiLevel is who.ai_level of a subject label.
func aiLevel(label string) float32 {
	switch label {
	case agentruntime.LabelPossibleAIWorkload:
		return 1
	case agentruntime.LabelAIWorkload:
		return 2
	case agentruntime.LabelSuggestedAgent:
		return 3
	case agentruntime.LabelAgent:
		return 4
	}
	return 0
}

func service(e agentruntime.Event) string { return strings.TrimSuffix(e.EventSource, ".amazonaws.com") }

// Observe computes features 0-49 of e for the identity whose baseline is b,
// BEFORE detect.EvaluateCtx(cfg, b, e, now, x) teaches b the event; 50-64 are
// left NaN for Complete. It only reads b. cj resolves res.crown_jewel (nil:
// NaN, filled later with CrownJewelValue by a caller that reads the set
// outside the alert transaction). A nil b leaves every baseline feature NaN.
func Observe(e agentruntime.Event, b *detect.Baseline, x detect.EvalContext, subj agentruntime.Subject,
	cfg detect.Config, now time.Time, cj CrownJewelSet) Vector {
	v := New()
	at := e.EventTime.UTC()

	// who
	pt := e.PrincipalType
	v[0], v[1], v[2], v[3] = bit(pt == "AssumedRole"), bit(pt == "IAMUser"), bit(pt == "Root"), bit(pt == "AWSService")
	v[4] = bit(pt == "WebIdentityUser" || pt == "FederatedUser" || pt == "SAMLUser" || e.WebIDProvider != "")
	v[5], v[6], v[7] = bit(x.Unresolved), bit(x.AuthSecOwn), bit(x.AuthSecActuator)
	v[8], v[9], v[10], v[11] = aiLevel(subj.Label), bit(subj.DormantAI), bit(x.Compute), bit(subj.SharedRole)
	v[12] = bit(e.FromConsole)
	if e.AccessKeyID != "" {
		v[13] = bit(strings.HasPrefix(e.AccessKeyID, "AKIA"))
	}
	if b != nil {
		if !b.ObservedSince.IsZero() {
			v[14] = clamp(at.Sub(b.ObservedSince.UTC()).Hours()/24, 0, 3650)
		}
		v[15] = bit(b.Learning(cfg, now))
	}
	if e.PrincipalAccountID != "" && e.AccountID != "" && !strings.EqualFold(e.PrincipalAccountID, "anonymous") {
		v[16] = bit(e.PrincipalAccountID != e.AccountID)
	}
	v[17] = bit(detect.IsAnonymous(e))
	v[18] = bit(e.InvokedBy != "")
	v[19] = bit(detect.RecognizeAutomation(e) != "")
	v[20] = bit(detect.DeclaredAny(x.Automations, e))

	// act
	v[21] = bit(detect.IsReadCall(e))
	class := detect.ClassOf(x, e)
	v[22], v[23] = bit(class == detect.ClassPermissions), bit(class == detect.ClassCredentials)
	v[24], v[25] = bit(class == detect.ClassDelete), bit(class == detect.ClassWrite)
	v[26] = bit(e.IsModelCall())
	_, secret := detect.SecretRead(e)
	v[27] = bit(secret)
	v[28] = bit(detect.CreatesCredentials(e) || detect.UnauthenticatedCognitoCredentials(e))
	v[29] = bit(detect.ChangesIAM(e))
	_, weakens := detect.WeakensLogging(e)
	v[30] = bit(weakens)
	v[31] = bit(e.EventSource == "sts.amazonaws.com" && strings.HasPrefix(e.EventName, "AssumeRole"))
	if e.EventCategory != "" {
		v[32] = bit(e.EventCategory == "Data")
	}
	v[33] = bit(agentruntime.IsLogSearch(e))
	v[34] = bit(!e.IsAPICall())

	// out
	v[35] = bit(e.AuthorizationDenied)
	v[36] = bit(e.ErrorCode != "" && !e.AuthorizationDenied)

	// new, base, rate: the baseline as it was before the event.
	if b != nil {
		v[37] = bit(!b.Seen(detect.KindAction, detect.API(e)))
		if svc := service(e); svc != "" {
			v[38] = bit(!b.SeenService(svc))
		}
		if k := detect.ResourceKey(e); k != "" {
			v[39] = bit(!b.Seen(detect.KindResource, k))
		}
		if e.AccountID != "" {
			v[40] = bit(!b.Seen(detect.KindDest, e.AccountID+"/"+e.Region))
		}
		if n := detect.NetworkOf(e.SourceIP); n != "" {
			v[41] = bit(!b.Seen(detect.KindNet, n))
		}
		if f := detect.UAFamily(e.UserAgent); f != "" {
			v[42] = bit(!b.Seen(detect.KindUA, f))
		}
		v[43] = float32(math.Log1p(float64(b.SeenCount(detect.KindAction))))
		v[44] = float32(math.Log1p(float64(b.SeenCount(detect.KindResource))))
		d := b.DeniedInWindow(at, 15)
		if e.AuthorizationDenied {
			d++
		}
		v[45] = clamp(float64(d), 0, 50)
	}

	// res
	f := e.RequestFacts
	v[46] = bit(f[agentruntime.FactSecretID] != "" || f[agentruntime.FactParameter] != "")
	cands := Candidates(e)
	if len(cands) > 0 {
		hit := false
		for _, c := range cands {
			if n := nameOf(c); n != "" && sensitiveName.MatchString(n) {
				hit = true
				break
			}
		}
		v[47] = bit(hit)
	}
	v[48] = CrownJewelValue(cj, e)
	if e.AccountID != "" {
		seen, other := false, false
		for _, a := range CandidateARNs(e) {
			if acct := arnAccount(a); acct != "" {
				seen = true
				other = other || acct != e.AccountID
			}
		}
		if seen {
			v[49] = bit(other)
		}
	}
	return v
}

/* ------------------------------------------------------------------------- */
/*                                  Complete                                  */
/* ------------------------------------------------------------------------- */

// Detection groups of rule.secret .. rule.intel (55-63).
var ruleGroups = [][]detect.ID{
	{detect.D1, detect.RSecretSweep, detect.RLogSecretSearch},
	{detect.D2, detect.RCognitoChain, detect.ROffAWSRoleCreds, detect.RKeyNewPlace,
		detect.RDormantKey, detect.RSessionPlaces},
	{detect.D3},
	{detect.D4},
	{detect.D5, detect.RRefusedSweep, detect.RSlowSpread},
	{detect.D6, detect.D8, detect.RModelThenAct},
	{detect.D7, detect.RXAccount, detect.RAnonS3},
	{detect.RWriteDelete, detect.RRhythm, detect.RFastPivot, detect.RUnusualAction, detect.ROutsidePolicy},
	{detect.RIndicator, detect.RGuardDuty},
}

// Complete computes features 50-64 of e into v (from Observe) AFTER
// detect.EvaluateCtx, from the event's findings fs. suppressed reports
// whether a finding fell under a suppression (nil: none did). historical: the
// event is from before monitoring started.
func Complete(v Vector, e agentruntime.Event, fs []detect.Finding, suppressed func(detect.Finding) bool, historical bool) {
	if len(v) != len(Names) {
		return
	}
	top, harm, sup, quiet := 0, false, false, false
	in := map[detect.ID]bool{}
	for _, f := range fs {
		top = max(top, detect.SeverityRank(f.Severity))
		harm = harm || detect.SucceededHarm(f, e)
		sup = sup || (suppressed != nil && suppressed(f))
		quiet = quiet || f.Quiet
		in[f.Detection] = true
	}
	v[50] = clamp(float64(len(fs)), 0, 10)
	v[51] = float32(top)
	v[52], v[53], v[54] = bit(harm), bit(sup), bit(quiet)
	for i, g := range ruleGroups {
		hit := false
		for _, id := range g {
			hit = hit || in[id]
		}
		v[55+i] = bit(hit)
	}
	v[64] = bit(historical)
}

/* ------------------------------------------------------------------------- */
/*                         Bucket, rules-1, keep reason                       */
/* ------------------------------------------------------------------------- */

// Buckets (§6.1), in the order they are checked.
const (
	BucketAuthSecSystem = "authsec_system"
	BucketAWSService    = "aws_service"
	BucketAutomation    = "automation"
	BucketDenied        = "denied"
	BucketChange        = "change"
	BucketActivity      = "activity"
)

// Buckets are the valid bucket values.
var Buckets = []string{BucketAuthSecSystem, BucketAWSService, BucketAutomation, BucketDenied, BucketChange, BucketActivity}

// Bucket is e's bucket (§6.1), the first that holds. It reads facts that are
// not features (OwnExpected), so it is computed with them, live, and stored.
func Bucket(e agentruntime.Event, x detect.EvalContext) string {
	success := e.ErrorCode == "" && e.IsAPICall()
	switch {
	case x.AuthSecOwn && detect.OwnExpected(e, x.AuthSecActuator):
		return BucketAuthSecSystem
	case e.InvokedBy != "" || e.PrincipalType == "AWSService":
		return BucketAWSService
	case detect.DeclaredAny(x.Automations, e) || detect.RecognizeAutomation(e) != "":
		return BucketAutomation
	case e.AuthorizationDenied:
		return BucketDenied
	case success && !detect.IsReadCall(e) && !e.IsModelCall() && e.EventCategory != "Data":
		return BucketChange
	}
	return BucketActivity
}

// The rules-1 scorer (§6.2): a baseline prediction beside the features,
// never a feature.
const (
	Scorer  = "rules"
	ModelID = "rules-1"
)

// Levels.
const (
	LevelRecord      = "record"
	LevelReview      = "review"
	LevelInvestigate = "investigate"
)

// Score is rules-1's result for one event.
type Score struct {
	P         float64
	Level     string
	Attention float64 // clamp(P, 0, 12) / 12, rounded to 4 decimals
}

// Rules1 scores v (NaN read as 0) in bucket (§6.2). authsec_system scores 0.
func Rules1(v Vector, bucket string) Score {
	if len(v) != len(Names) || bucket == BucketAuthSecSystem {
		return Score{Level: LevelRecord}
	}
	f := func(i int) float64 {
		if IsNaN(v[i]) {
			return 0
		}
		return float64(v[i])
	}
	is := func(b bool) float64 {
		if b {
			return 1
		}
		return 0
	}
	nl := 1 - f(15)
	p := 2*f(51) + 3*f(52) + 3*f(48) + 2*f(47) +
		2*is(f(35) == 1 && (f(47) == 1 || f(48) == 1)) +
		is(f(39) == 1)*nl + is(f(37) == 1)*nl + is(f(41) == 1)*nl +
		2*f(28) + 2*f(30) + f(5) +
		is(f(8) >= 2 && f(21) == 0) + is(f(45) >= 3) -
		2*f(18) - 2*is(f(19) == 1 && f(20) == 0) - 4*f(20) - 6*f(53) - 9*f(54)
	s := Score{P: p, Level: LevelRecord, Attention: math.Round(math.Max(0, math.Min(12, p))/12*1e4) / 1e4}
	switch {
	case p >= 9:
		s.Level = LevelInvestigate
	case p >= 4:
		s.Level = LevelReview
	}
	return s
}

// Keep reasons (§6.6), in order, and the lab export's full inclusion.
const (
	KeptAttention     = "attention"
	KeptFinding       = "finding"
	KeptDenied        = "denied"
	KeptAISubject     = "ai_subject"
	KeptSample        = "sample"
	KeptFullInclusion = "full_inclusion"
)

// KeptBecause is the first keep reason (§6.6) that holds: "attention" (level
// != record), "finding" (rule.count > 0), "denied", "ai_subject" (ai_level >=
// 2 or dormant AI), "sample" (the real 2% hit: fnv32a(eventID) % 50 == 0).
// None holds: "full_inclusion" -- the row is exported only because the
// export includes every event of the window (sampling "all"), never
// "sample", so it cannot be read as a random sample (Aditya, 2026-12-22).
func KeptBecause(v Vector, level, eventID string) string {
	switch {
	case len(v) != len(Names):
		return KeptFullInclusion
	case level != "" && level != LevelRecord:
		return KeptAttention
	case !IsNaN(v[IdxRuleCount]) && v[IdxRuleCount] > 0:
		return KeptFinding
	case v[IdxDenied] == 1:
		return KeptDenied
	case (!IsNaN(v[IdxAILevel]) && v[IdxAILevel] >= 2) || v[IdxDormantAI] == 1:
		return KeptAISubject
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(eventID))
	if h.Sum32()%50 == 0 {
		return KeptSample
	}
	return KeptFullInclusion
}
