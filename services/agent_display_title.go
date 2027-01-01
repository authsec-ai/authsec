package services

import (
	"encoding/json"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
)

// Display titles: what an alert or a case is called where a person reads it
// (the queue, a preview, the alert, the case, an export). Written when it is
// read, from the evidence records the alert or case cites, by the one function
// here, so every place says the same and a better sentence reaches old rows.
//
//   - The stored title is never changed. It is served beside this one.
//   - A title a person gave a case always wins (source "analyst"). Nothing
//     records whether a title was typed, so a person's case keeps its stored
//     title unless that is exactly what the writer of the time would have put
//     there itself (displayDefaulted).
//   - Without the evidence the stored title stands (source "stored").
//   - It may name a secret or a parameter, which a stored alert title never
//     does: it is for the console and a case's own export, and must not be sent
//     to Slack, a SIEM or a ticket.

// Where a display title came from.
const (
	TitleSourceAnalyst   = "analyst"
	TitleSourceGenerated = "generated"
	TitleSourceStored    = "stored"
)

// displayTitle is a title with its source.
type displayTitle struct{ text, source string }

/* ------------------------------ consequences ------------------------------ */

// displaySaid is what a call did: as something that happened, and as
// something tried ("Attempt to <tried>").
type displaySaid struct{ done, tried string }

// displayRule says what a call it knows did; ok is false for any other call.
type displayRule func(e agentruntime.Event) (displaySaid, bool)

// displayRules, worst consequence first: the first that knows any of a case's
// calls names the case.
var displayRules = []displayRule{
	func(e agentruntime.Event) (displaySaid, bool) {
		if !trackingAWSAdministratorAccess(e.RequestFacts[agentruntime.FactPolicyARN]) {
			return displaySaid{}, false
		}
		return displayAttached(e)
	},
	displayTrail("StopLogging", func(trail string) displaySaid {
		return displaySaid{"CloudTrail logging stopped on " + trail, "stop CloudTrail logging on " + trail}
	}),
	displayTrail("DeleteTrail", func(trail string) displaySaid {
		return displaySaid{"CloudTrail trail " + trail + " deleted", "delete CloudTrail trail " + trail}
	}),
	func(e agentruntime.Event) (displaySaid, bool) {
		if e.EventSource != "guardduty.amazonaws.com" || e.EventName != "DeleteDetector" {
			return displaySaid{}, false
		}
		return displaySaid{"GuardDuty detector deleted in " + e.Region, "delete the GuardDuty detector in " + e.Region}, true
	},
	displayIssued("CreateAccessKey", "Access key", "an access key"),
	displayIssued("CreateLoginProfile", "Console password", "a console password"),
	displayIAM("UpdateAssumeRolePolicy", func(_, who string) displaySaid {
		return displaySaid{"Trust policy of " + who + " changed", "change the trust policy of " + who}
	}),
	displayAttached,
	displayInline,
	displayIAM("CreateRole", displayCreated),
	displayIAM("CreateUser", displayCreated),
}

// displayRuleCalls are the calls displayRules, displayAnonymousReads and
// displayLogSearches know:
// what a page reads of a case's evidence besides each alert's own call.
var displayRuleCalls = pq.StringArray{"AttachRolePolicy", "AttachUserPolicy", "AttachGroupPolicy", "StopLogging", "DeleteTrail", "DeleteDetector",
	"CreateAccessKey", "CreateLoginProfile", "UpdateAssumeRolePolicy", "PutRolePolicy", "PutUserPolicy", "PutGroupPolicy", "CreateRole", "CreateUser", "GetObject",
	"FilterLogEvents", "StartQuery", "StartLiveTail"}

// displayPrincipal is what an IAM call changed: its kind ("role", "user",
// "group") and name. A group's name isn't kept. "" for another call.
func displayPrincipal(e agentruntime.Event) (kind, name string) {
	if e.EventSource != "iam.amazonaws.com" {
		return "", ""
	}
	switch f := e.RequestFacts; {
	case f[agentruntime.FactRoleName] != "":
		return "role", f[agentruntime.FactRoleName]
	case f[agentruntime.FactUserName] != "":
		return "user", f[agentruntime.FactUserName]
	case strings.HasSuffix(e.EventName, "GroupPolicy"):
		return "group", ""
	}
	return "", ""
}

// displayAttached: a managed policy attached.
func displayAttached(e agentruntime.Event) (displaySaid, bool) {
	policy := agentTitleShortName(e.RequestFacts[agentruntime.FactPolicyARN])
	kind, to := displayPrincipal(e)
	if !strings.HasPrefix(e.EventName, "Attach") || policy == "" || kind == "" {
		return displaySaid{}, false
	}
	to = firstNonEmpty(to, "a "+kind)
	return displaySaid{policy + " attached to " + to, "attach " + policy + " to " + to}, true
}

// displayInline: an inline policy written. It leads with who was changed, not
// with who called, and names the policy where the record kept its name. What
// it allows, and whether it replaced another, the call alone doesn't say.
func displayInline(e agentruntime.Event) (displaySaid, bool) {
	kind, who := displayPrincipal(e)
	if !strings.HasPrefix(e.EventName, "Put") || !strings.HasSuffix(e.EventName, "Policy") || kind == "" {
		return displaySaid{}, false
	}
	who = strings.TrimSpace(kind + " " + who)
	policy := strings.TrimSpace("inline policy " + e.RequestFacts[agentruntime.FactPolicyName])
	tried := "write " + policy + " on " + who
	if policy == "inline policy" {
		tried = "write an inline policy on " + who
	}
	return displaySaid{capitalised(who) + ": " + policy + " written", tried}, true
}

func displayCreated(kind, who string) displaySaid {
	return displaySaid{capitalised(kind) + " " + who + " created", "create " + kind + " " + who}
}

func displayIAM(name string, say func(kind, who string) displaySaid) displayRule {
	return func(e agentruntime.Event) (displaySaid, bool) {
		kind, who := displayPrincipal(e)
		if e.EventName != name || who == "" {
			return displaySaid{}, false
		}
		return say(kind, who), true
	}
}

// displayIssued: a credential made for someone else. One a user makes for
// themselves is ordinary rotation.
func displayIssued(name, thing, one string) displayRule {
	return func(e agentruntime.Event) (displaySaid, bool) {
		user := e.RequestFacts[agentruntime.FactUserName]
		if e.EventSource != "iam.amazonaws.com" || e.EventName != name || user == "" || agentTitleUserName(e) == user {
			return displaySaid{}, false
		}
		return displaySaid{thing + " created for " + user, "create " + one + " for " + user}, true
	}
}

func displayTrail(name string, say func(trail string) displaySaid) displayRule {
	return func(e agentruntime.Event) (displaySaid, bool) {
		trail := agentTitleShortName(e.RequestFacts[agentruntime.FactTrailName])
		if e.EventSource != "cloudtrail.amazonaws.com" || e.EventName != name || trail == "" {
			return displaySaid{}, false
		}
		return say(trail), true
	}
}

// say is the rule's sentence for how AWS answered e: a call AWS refused, or
// that failed, is never said as done.
func (s displaySaid) say(e agentruntime.Event) string {
	via := ""
	if byCloudFormation(e) {
		via = " through CloudFormation"
	}
	switch agentruntime.EventOutcome(e) {
	case "denied":
		return "Attempt to " + s.tried + via + ", denied by AWS"
	case "error":
		return "Attempt to " + s.tried + via + ", failed"
	}
	return s.done + via
}

// displayConsequence names calls by the worst thing any of them did; what
// succeeded goes before what was only tried. calls are oldest first.
func displayConsequence(calls []agentruntime.Event) string {
	var done []agentruntime.Event
	for _, e := range calls {
		if agentruntime.EventOutcome(e) == "success" {
			done = append(done, e)
		}
	}
	if len(done) > 0 {
		calls = done
	}
	for _, rule := range displayRules {
		for _, e := range calls {
			if s, ok := rule(e); ok {
				return s.say(e)
			}
		}
	}
	return ""
}

/* ------------------------------- one call --------------------------------- */

// displayAddsContext are the rules whose finding is more than its own call: how
// many, from where, or right after what. An alert of one keeps that.
var displayAddsContext = map[detect.ID]bool{detect.D2: true, detect.D5: true, detect.D6: true, detect.D8: true,
	detect.RRefusedSweep: true, detect.RSecretSweep: true, detect.RCognitoChain: true, detect.RWriteDelete: true, detect.RRhythm: true,
	detect.RFastPivot: true, detect.RKeyNewPlace: true, detect.ROffAWSRoleCreds: true, detect.RXAccount: true, detect.RModelThenAct: true,
	detect.RUnusualAction: true, detect.RDormantKey: true, detect.RSessionPlaces: true, detect.RSlowSpread: true, detect.ROutsidePolicy: true, detect.RIndicator: true, detect.RGuardDuty: true}

// displayFinding says what an alert's finding found, without who: the queue
// and the alert name the caller beside it. background: AuthSec judged it a read
// the AWS console makes by itself.
func displayFinding(f detect.Finding, e agentruntime.Event, background bool) string {
	in := agentTitleInput{Finding: f, Event: agentruntime.RedactEvent(e), NameSecrets: true, Facts: agentTitleFacts{Background: background}}
	predicate := agentTitlePredicate(in)
	if many := displayMany(predicate); many != "" {
		return many
	}
	switch acct := agentTitlePrincipalAccount(e); {
	case f.Detection == detect.RGuardDuty:
		return displayGuardDuty(e, f.Detail)
	case f.Detection == detect.RKeyNewPlace && strings.HasPrefix(e.AccessKeyID, "AKIA"):
		return displayPlain(agentTitleKeyNewPlace(in, agentTitleActorOf(in)))
	case e.EventSource == "sts.amazonaws.com" && e.EventName == "AssumeRole" && agentruntime.EventOutcome(e) == "success" &&
		acct != "" && e.AccountID != "" && acct != e.AccountID && e.RequestFacts[agentruntime.FactRoleARN] != "":
		return "AWS account " + acct + " assumed role " + agentTitleShortName(e.RequestFacts[agentruntime.FactRoleARN])
	case !displayAddsContext[f.Detection]:
		if s := firstNonEmpty(displayConsequence([]agentruntime.Event{e}), displaySecrets(displaySecretNames(e))); s != "" {
			return s
		}
	}
	// What the finding adds to the call: a new place, a first time.
	did := agentTitleDid(in.Event, background)
	adds, _ := strings.CutPrefix(predicate, did)
	if agentruntime.EventOutcome(e) != "success" {
		adds = strings.TrimSuffix(adds, " for the first time")
	}
	adds = strings.Replace(adds, "with a credential issued minutes earlier, from a place its issuer never used",
		"with a new credential from a new place", 1)
	switch refused, denied := strings.CutPrefix(did, "was refused "); {
	case !strings.HasPrefix(predicate, did):
		return displayPlain(predicate) // the finding says more than one call
	case e.IsModelCall():
		if agentruntime.EventOutcome(e) != "success" && strings.HasPrefix(adds, " ") {
			adds = "," + adds
		}
		return displayPlain(displayModelCall(e) + adds)
	case denied:
		// A refusal is AWS's answer, not something the caller did.
		return displayPlain("denied: " + refused + adds)
	}
	// The API's own name stays in the evidence.
	did = strings.TrimSuffix(did, " ("+agentTitleQuote(e.EventName)+")") + adds
	if e.ActorKind() == agentruntime.ActorAnonymous && agentruntime.EventOutcome(e) == "success" {
		did = agentActorAnonymous + " " + did // nobody else is named beside it
	}
	return displayPlain(did)
}

// displayMany says a finding of many calls by its count: the latest one, which
// predicate also names, is the evidence's to show. "" for a single call's.
func displayMany(predicate string) string {
	many, _, ok := strings.Cut(predicate, ", most recently ")
	if !ok {
		return ""
	}
	if s, ok := strings.CutPrefix(many, "was refused across "); ok {
		return displayPlain("AWS API calls to " + strings.Replace(s, " services in ", " services denied in ", 1))
	}
	if s, ok := strings.CutPrefix(many, "was refused "); ok {
		return displayPlain(strings.Replace(s, " calls in ", " AWS API calls denied in ", 1))
	}
	s, _, _ := strings.Cut(strings.TrimPrefix(many, "made "), " (")
	return displayPlain(s)
}

// displayMoved says a model call seen from several new addresses by how many: e
// is only the first. "" for one address, and when a region was new too.
func displayMoved(a displayCaseAlert, refs []AgentAlertEventRef, e agentruntime.Event) string {
	if a.Detection != string(detect.D8) || !e.IsModelCall() {
		return ""
	}
	seen := map[string]bool{}
	for _, r := range refs {
		if r.Detail != "model call from new source IP "+r.IP {
			return ""
		}
		seen[r.IP] = true
	}
	if len(seen) < 2 {
		return ""
	}
	did := displayModelCall(e)
	if a.OverCapCount > 0 {
		did = "Bedrock called" // the day's further findings, whichever model
	}
	n := strconv.Itoa(len(seen))
	if a.EventCount > len(refs) {
		n += " or more"
	}
	return displayPlain(did + " from " + n + " new source IPs")
}

// displayLogGroups is what an alert that covers searches of several log groups
// searched, by how many ("12 log groups for credential-like text"), and one of
// those calls: the alert's first names only one group. Counted from the records
// it cites, held in records; searches AWS refused count only when none was let
// through. "" for one group.
func displayLogGroups(detection string, events int, refs []AgentAlertEventRef, records map[string]agentruntime.Event) (string, agentruntime.Event) {
	var one agentruntime.Event
	if detection != string(detect.RLogSecretSearch) {
		return "", one
	}
	all, done := events <= len(refs), false
	calls := make([]agentruntime.Event, 0, len(refs))
	for _, r := range refs {
		e, held := records[r.EventID]
		all = all && held
		if held && agentruntime.IsLogSearch(e) {
			calls, done = append(calls, e), done || agentruntime.EventOutcome(e) == "success"
		}
	}
	groups, sought := map[string]bool{}, map[string]bool{}
	for _, e := range calls {
		if done && agentruntime.EventOutcome(e) != "success" {
			continue
		}
		named := e.RequestFacts[agentruntime.FactLogGroup]
		all = all && named != ""
		for _, g := range strings.Split(named, ",") {
			if g = strings.TrimSpace(g); g != "" {
				groups[firstNonEmpty(logGroupARN(g, e.Region, e.AccountID), g)] = true
			}
		}
		one, sought[agentTitleSearchedFor(e)] = e, true
	}
	if len(groups) < 2 {
		return "", one
	}
	what := "sensitive text"
	if s := agentTitleSearchedFor(one); len(sought) == 1 && s != "" {
		what = s
	}
	n := strconv.Itoa(len(groups))
	if !all {
		n += " or more"
	}
	return n + " log groups for " + what, one
}

// displayLogSearches is displayLogGroups as a display title.
func displayLogSearches(a displayCaseAlert, refs []AgentAlertEventRef, records map[string]agentruntime.Event) string {
	groups, e := displayLogGroups(a.Detection, a.EventCount, refs, records)
	if groups == "" {
		return ""
	}
	return displayPlain(displaySaid{"searched " + groups, "search " + groups}.say(e))
}

// displayGuardDuty is a GuardDuty finding by its own title, else its type.
func displayGuardDuty(e agentruntime.Event, detail string) string {
	if _, rest, ok := strings.Cut(detail, "): "); ok {
		if t, _, _ := strings.Cut(rest, "; API "); strings.TrimSpace(t) != "" {
			return "GuardDuty: " + strings.TrimSpace(t)
		}
	}
	return "GuardDuty reported " + e.EventName
}

// displayModelCall is a Bedrock inference call: only one that succeeded reads
// as use. The model is named when the record holds a real id.
func displayModelCall(e agentruntime.Event) string {
	thing := map[string]string{"InvokeAgent": "Bedrock agent", "InvokeInlineAgent": "Bedrock agent", "InvokeFlow": "Bedrock flow"}[e.EventName]
	if thing == "" {
		thing = "Bedrock model"
	}
	id := displayModelID(e)
	s := thing + " request denied"
	switch agentruntime.EventOutcome(e) {
	case "success":
		return strings.TrimSpace(thing+" "+id) + " called"
	case "error":
		s = thing + " request failed"
	}
	if id != "" {
		s += ": " + id
	}
	return s
}

// displayModelID is the model or inference profile a call names, in full with
// its version ("us.amazon.nova-lite-v1:0"), from an id or an ARN; "" when what
// the record holds can't be one (nothing, a redacted value, a bare version).
func displayModelID(e agentruntime.Event) string {
	id := agentTitleShortName(e.RequestFacts[agentruntime.FactModelID])
	if strings.HasPrefix(id, "arn:") || !strings.ContainsFunc(id, unicode.IsLetter) {
		return ""
	}
	for _, r := range id {
		if r > unicode.MaxASCII || !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune(".:-_/", r) {
			return ""
		}
	}
	return id
}

// displaySecretNames are the Secrets Manager secrets a call read.
func displaySecretNames(e agentruntime.Event) []string {
	if e.EventSource != "secretsmanager.amazonaws.com" || !strings.HasSuffix(e.EventName, "GetSecretValue") || agentruntime.EventOutcome(e) != "success" {
		return nil
	}
	var out []string
	for _, id := range strings.Split(e.RequestFacts[agentruntime.FactSecretID], ",") {
		if n := agentTitleSecretName(strings.TrimSpace(id)); n != "" && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// displaySecrets names them in one order, whichever was read first: incidents
// that read the same secrets read alike.
func displaySecrets(names []string) string {
	names = slices.Sorted(slices.Values(names))
	switch len(names) {
	case 0:
		return ""
	case 1:
		return "Secret " + names[0] + " read"
	case 2:
		return "Secrets " + names[0] + " and " + names[1] + " read"
	}
	return "Secrets " + names[0] + ", " + names[1] + " and others read"
}

/* ----------------------------- anonymous reads ---------------------------- */

// displayObjectNameMax cuts an S3 object's file name in a title.
const displayObjectNameMax = 60

// displayAnonymousReads says what callers that were not signed in read from S3,
// from the calls the alerts cite: the reads that succeeded, never the refused
// ones beside them. "" when none of calls is one, or when something else did
// succeed. It says nothing of why the object could be read.
func displayAnonymousReads(alerts []displayCaseAlert, calls []agentruntime.Event) string {
	cited := map[string]bool{}
	var reads, done int
	objects, first, named := map[[2]string]bool{}, "", true
	for _, e := range calls {
		if e.EventSource != "s3.amazonaws.com" || e.EventName != "GetObject" || e.ActorKind() != agentruntime.ActorAnonymous || cited[e.EventID] {
			continue
		}
		cited[e.EventID] = true
		reads++
		if agentruntime.EventOutcome(e) != "success" {
			continue
		}
		done++
		bucket, key := e.RequestFacts[agentruntime.FactBucket], e.RequestFacts[agentruntime.FactObjectKey]
		name := displayObjectName(key)
		named = named && bucket != "" && name != ""
		first = firstNonEmpty(first, name)
		objects[[2]string{bucket, key}] = true
	}
	if reads == 0 {
		return ""
	}
	// All of them only when every finding still has its reference and every
	// cited read its record.
	all, otherDone := true, false
	for _, a := range alerts {
		refs := agentAlertRefs(json.RawMessage(a.Evidence))
		all = all && a.EventCount <= len(refs)
		for _, r := range refs {
			read := r.Source == "s3.amazonaws.com" && r.Name == "GetObject"
			all = all && (!read || cited[r.EventID])
			otherDone = otherDone || r.Result == "succeeded" && !(read && cited[r.EventID])
		}
		otherDone = otherDone || a.EventCount > len(refs) && a.EvidenceResult == "succeeded"
	}
	switch {
	case done == 0 && otherDone:
		return ""
	case done == 0:
		return "Attempt by an anonymous caller to read S3 objects"
	case done > 1 && !named:
		return agentActorAnonymous + " read S3 objects" // nothing tells them apart
	case len(objects) > 1 && all:
		return agentActorAnonymous + " read " + strconv.Itoa(len(objects)) + " S3 objects"
	case len(objects) > 1:
		return agentActorAnonymous + " read S3 objects"
	}
	s := agentActorAnonymous + " read " + firstNonEmpty(first, "an S3 object")
	switch {
	case !all || done == 1:
		return s
	case done == 2:
		return s + " twice"
	}
	return s + " " + strconv.Itoa(done) + " times"
}

// displayObjectName is the file name of an S3 object's key, cut in the middle
// so its ending stays; "" when the key is missing or partly redacted.
func displayObjectName(key string) string {
	if strings.Contains(key, "[redacted]") {
		return ""
	}
	key = strings.TrimRight(key, "/")
	name := []rune(strings.TrimSpace(key[strings.LastIndexByte(key, '/')+1:]))
	if len(name) > displayObjectNameMax {
		const end = 16
		return string(name[:displayObjectNameMax-end-1]) + "…" + string(name[len(name)-end:])
	}
	return string(name)
}

// displayPlain is a title in the grammar's words, as a sentence: no code marks.
func displayPlain(s string) string {
	return truncateRunes(capitalised(strings.ReplaceAll(s, "`", "")), agentAlertTitleMax)
}

func capitalised(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	if n == 0 {
		return s
	}
	return string(unicode.ToUpper(r)) + s[n:]
}

/* --------------------------------- alerts --------------------------------- */

// agentAlertOwnRef is the call an alert is about: the one its finding was
// raised on (it carries the finding's detail). One that succeeded goes before
// an attempt, as the stored title's does. nil without evidence.
func agentAlertOwnRef(refs []AgentAlertEventRef) *AgentAlertEventRef {
	var own *AgentAlertEventRef
	for i := range refs {
		if refs[i].Detail == "" {
			continue
		}
		if refs[i].Result == "succeeded" {
			return &refs[i]
		}
		if own == nil {
			own = &refs[i]
		}
	}
	if own == nil && len(refs) > 0 {
		own = &refs[len(refs)-1]
	}
	return own
}

// displayAlert is alert a's display title from records (by event id).
func displayAlert(a displayCaseAlert, records map[string]agentruntime.Event) displayTitle {
	if a.usage != nil {
		return displayTitle{a.usage.title(), TitleSourceGenerated}
	}
	stored, refs := a.Title, agentAlertRefs(json.RawMessage(a.Evidence))
	own := agentAlertOwnRef(refs)
	if own == nil {
		return displayTitle{stored, TitleSourceStored}
	}
	if a.Detection == string(detect.RAnonS3) {
		var calls []agentruntime.Event
		for _, r := range refs {
			if e, ok := records[r.EventID]; ok {
				calls = append(calls, e)
			}
		}
		if s := displayAnonymousReads([]displayCaseAlert{a}, calls); s != "" {
			return displayTitle{s, TitleSourceGenerated}
		}
	}
	f := detect.Finding{Detection: detect.ID(a.Detection), Detail: own.Detail}
	e, held := records[own.EventID]
	if !held {
		// The record is gone; the reference still says which call it was and
		// how AWS answered. That is enough for a count, a GuardDuty finding
		// and an inference call without its model, and for nothing else.
		e = agentruntime.Event{EventID: own.EventID, EventSource: own.Source, EventName: own.Name, ErrorCode: own.Error,
			AuthorizationDenied: awsdiscovery.AuthorizationErrorCodes[own.Error]}
		counted := displayMany(agentTitlePredicate(agentTitleInput{Finding: f, Event: e})) != ""
		if !counted && !e.IsModelCall() && (f.Detection != detect.RGuardDuty || own.Detail == "") {
			return displayTitle{stored, TitleSourceStored}
		}
	}
	if s := firstNonEmpty(displayMoved(a, refs, e), displayLogSearches(a, refs, records), displayFinding(f, e, strings.Contains(stored, agentTitleBackground))); s != "" {
		return displayTitle{s, TitleSourceGenerated}
	}
	return displayTitle{stored, TitleSourceStored}
}

// displayRecords reads the evidence records of ids: those in own, and any
// other that displayRules knows. One read, whatever the page's size.
func displayRecords(tx *gorm.DB, ws uuid.UUID, ids, own []string) (map[string]agentruntime.Event, error) {
	out := map[string]agentruntime.Event{}
	if len(ids) == 0 {
		return out, nil
	}
	var rows []struct {
		EventID string
		Body    json.RawMessage
	}
	if err := tx.Raw(`SELECT DISTINCT ON (event_id) event_id, body FROM agent_evidence_event
	                   WHERE workspace_id = ? AND provider IN ('aws', 'azure', 'gcp', 'k8s', 'gateway') AND event_id = ANY(?)
	                     AND (event_id = ANY(?) OR event_name = ANY(?))
	                   ORDER BY event_id, received_at DESC`,
		ws, pq.StringArray(ids), pq.StringArray(own), displayRuleCalls).Scan(&rows).Error; err != nil {
		return nil, err
	}
	for _, r := range rows {
		if e, ok := trackingEventOfRecord(r.Body); ok {
			out[r.EventID] = e
		}
	}
	return out, nil
}

// setAgentAlertDisplayTitles puts a display title on each of rows, in one read
// (and those of usage records, for the alerts that cite them). Without the
// inventory, for an export, nothing it says comes from there.
func setAgentAlertDisplayTitles(tx *gorm.DB, ws uuid.UUID, rows []*AgentAlert, inventory bool) error {
	var all, own []string
	usage := make([]*usageSubject, len(rows))
	for i, a := range rows {
		usage[i] = usageSubjectOf(a.Detection, a.WorkloadIDs, a.Evidence)
		refs := agentAlertRefs(a.Evidence)
		if r := agentAlertOwnRef(refs); r != nil {
			all, own = append(all, r.EventID), append(own, r.EventID)
		}
		if a.Detection == string(detect.RAnonS3) || a.Detection == string(detect.RLogSecretSearch) {
			for _, r := range refs {
				all = append(all, r.EventID)
			}
		}
	}
	records, err := displayRecords(tx, ws, agentCaseSet(all), agentCaseSet(own))
	if err != nil {
		return err
	}
	if err := readUsageSubjects(tx, ws, usage, inventory); err != nil {
		return err
	}
	for i, a := range rows {
		t := displayAlert(displayCaseAlert{Detection: a.Detection, Title: a.Title, EventCount: a.EventCount, OverCapCount: a.OverCapCount, EvidenceResult: a.EvidenceResult,
			Evidence: string(a.Evidence), usage: usage[i]}, records)
		a.DisplayTitle, a.TitleSource = t.text, t.source
		if usage[i] != nil && inventory {
			a.SubjectName = usage[i].who()
		}
	}
	return nil
}

/* ---------------------------------- cases --------------------------------- */

// displayCaseAlert is an alert of a case, as its title needs it.
type displayCaseAlert struct {
	CaseID    uuid.UUID `gorm:"column:case_id"`
	Detection string    `gorm:"column:detection"`
	Severity  string    `gorm:"column:severity"`
	Title     string    `gorm:"column:title"`
	LastSeen  time.Time `gorm:"column:last_seen"`
	Evidence  string    `gorm:"column:evidence"`
	// How many findings it counts, and whether any of them succeeded.
	EventCount     int    `gorm:"column:event_count"`
	OverCapCount   int    `gorm:"column:over_cap_count"`
	EvidenceResult string `gorm:"column:evidence_result"`
	WorkloadIDs    string `gorm:"column:workload_ids"`
	// usage is what a USAGE-03 alert is about; nil for any other.
	usage *usageSubject
}

// displayPin is an event pinned to a case; Own marks a person's, the call they
// opened it on.
type displayPin struct {
	CaseID  uuid.UUID `gorm:"column:case_id"`
	EventID string    `gorm:"column:event_id"`
	Own     bool      `gorm:"column:own"`
}

// displaySet is what the titles of a page of cases are written from.
type displaySet struct {
	alerts  []displayCaseAlert
	pins    []displayPin
	cited   map[uuid.UUID][]string             // event ids, by case
	later   map[uuid.UUID][]agentruntime.Event // displayLaterChanges
	records map[string]agentruntime.Event      // by event id
}

// readDisplaySet reads it in four statements for a page of any size, and two
// more when one of its alerts is about usage records (readUsageSubjects).
func readDisplaySet(tx *gorm.DB, ws uuid.UUID, cases []uuid.UUID, inventory bool) (*displaySet, error) {
	d := &displaySet{cited: map[uuid.UUID][]string{}}
	if len(cases) == 0 {
		return d, nil
	}
	if err := tx.Raw(`SELECT ca.case_id, a.detection, a.severity, a.title, a.last_seen, a.event_count, a.over_cap_count, a.evidence_result,
	                         a.evidence::text AS evidence, a.workload_ids::text AS workload_ids
	                    FROM agent_case_alert ca JOIN agent_alert a ON a.workspace_id = ca.workspace_id AND a.id = ca.alert_id
	                   WHERE ca.workspace_id = ? AND ca.case_id IN ? ORDER BY a.first_seen, a.id`, ws, cases).Scan(&d.alerts).Error; err != nil {
		return nil, err
	}
	if err := tx.Raw(`SELECT case_id, event_id, bool_or(alert_id IS NULL) AS own FROM agent_case_evidence
	                   WHERE workspace_id = ? AND case_id IN ? GROUP BY case_id, event_id ORDER BY case_id, event_id`, ws, cases).Scan(&d.pins).Error; err != nil {
		return nil, err
	}
	var all, own []string
	cite := func(id uuid.UUID, event string, mine bool) {
		d.cited[id], all = append(d.cited[id], event), append(all, event)
		if mine {
			own = append(own, event)
		}
	}
	usage := make([]*usageSubject, len(d.alerts))
	for n := range d.alerts {
		a := &d.alerts[n]
		a.usage = usageSubjectOf(a.Detection, json.RawMessage(a.WorkloadIDs), json.RawMessage(a.Evidence))
		usage[n] = a.usage
		refs := agentAlertRefs(json.RawMessage(a.Evidence))
		for i := range refs {
			cite(a.CaseID, refs[i].EventID, &refs[i] == agentAlertOwnRef(refs))
		}
	}
	if err := readUsageSubjects(tx, ws, usage, inventory); err != nil {
		return nil, err
	}
	for _, p := range d.pins {
		cite(p.CaseID, p.EventID, p.Own)
	}
	var err error
	if d.records, err = displayRecords(tx, ws, agentCaseSet(all), agentCaseSet(own)); err != nil {
		return nil, err
	}
	d.later, err = displayLaterChanges(tx, ws, d.alerts, d.cited, d.records)
	return d, err
}

// calls are case id's own calls, oldest first: those it cites, and later
// changes to what they named.
func (d *displaySet) calls(id uuid.UUID) []agentruntime.Event {
	out := slices.Clone(d.later[id])
	for _, ev := range agentCaseSet(d.cited[id]) {
		if e, ok := d.records[ev]; ok {
			out = append(out, e)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].EventTime.Before(out[j].EventTime) })
	return out
}

// title is case c's display title.
func (d *displaySet) title(c AgentCase) displayTitle {
	var mine []displayCaseAlert
	for _, a := range d.alerts {
		if a.CaseID == c.ID {
			mine = append(mine, a)
		}
	}
	var opened []agentruntime.Event
	for _, p := range d.pins {
		if e, ok := d.records[p.EventID]; ok && p.CaseID == c.ID && p.Own {
			opened = append(opened, e)
		}
	}
	if c.OpenedBy != agentCaseSystem && !displayDefaulted(c.Title, mine, opened) {
		return displayTitle{c.Title, TitleSourceAnalyst}
	}
	// A person opened it on one call, and what that call was is its name.
	if len(mine) == 0 {
		switch {
		case len(opened) == 0:
			return displayTitle{c.Title, TitleSourceStored}
		case slices.Contains(agentCaseCallTitlesBefore(opened[0]), c.Title):
			return displayTitle{agentCaseCallTitles(opened[0])[0], TitleSourceGenerated}
		}
		return displayTitle{c.Title, TitleSourceGenerated}
	}
	calls := d.calls(c.ID)
	if s := firstNonEmpty(displayConsequence(calls), displayAnonymousReads(mine, calls), displaySecrets(c.SecretsRead)); s != "" {
		return displayTitle{s, TitleSourceGenerated}
	}
	lead := mine[0]
	for _, a := range mine[1:] {
		// The earliest of the most severe, as the case's summary picks it.
		if detect.SeverityRank(a.Severity) > detect.SeverityRank(lead.Severity) {
			lead = a
		}
	}
	t := displayAlert(lead, d.records)
	if t.source == TitleSourceStored {
		t.text = c.Title
	}
	return t
}

// displayDefaulted reports whether the title of a case a person opened is
// exactly what AuthSec would have put there: the title of an alert it holds,
// or the title proposed for the call it was opened on, now or before.
func displayDefaulted(title string, alerts []displayCaseAlert, opened []agentruntime.Event) bool {
	for _, a := range alerts {
		if title == truncateRunes(strings.TrimSpace(a.Title), agentCaseMaxTitle) {
			return true
		}
	}
	for _, e := range opened {
		if slices.Contains(agentCaseCallTitlesBefore(e), title) || slices.Contains(agentCaseCallTitles(e), title) {
			return true
		}
	}
	return false
}

// displayLaterChanges are calls no alert cites that belong to a case all the
// same: a later change, with the same key, to the very role or user a cited
// call named (a role made, then given administrator access). Sharing a session
// or an identity alone is never enough. Bounded by the case's window.
func displayLaterChanges(tx *gorm.DB, ws uuid.UUID, alerts []displayCaseAlert, cited map[uuid.UUID][]string,
	records map[string]agentruntime.Event) (map[uuid.UUID][]agentruntime.Event, error) {
	until := map[uuid.UUID]time.Time{}
	for _, a := range alerts {
		if t := a.LastSeen.Add(AgentCaseTimelinePad); t.After(until[a.CaseID]) {
			until[a.CaseID] = t
		}
	}
	var caseIDs, keys, accounts, roles, users, from, to pq.StringArray
	for id, events := range cited {
		for _, ev := range agentCaseSet(events) {
			e, ok := records[ev]
			role, user := e.RequestFacts[agentruntime.FactRoleName], e.RequestFacts[agentruntime.FactUserName]
			if !ok || e.EventSource != "iam.amazonaws.com" || e.AccessKeyID == "" || e.AccountID == "" || (role == "" && user == "") {
				continue
			}
			caseIDs, keys, accounts = append(caseIDs, id.String()), append(keys, e.AccessKeyID), append(accounts, e.AccountID)
			roles, users = append(roles, role), append(users, user)
			from, to = append(from, e.EventTime.Format(time.RFC3339Nano)), append(to, until[id].Format(time.RFC3339Nano))
		}
	}
	out := map[uuid.UUID][]agentruntime.Event{}
	if len(caseIDs) == 0 {
		return out, nil
	}
	var rows []struct {
		CaseID uuid.UUID
		Body   json.RawMessage
	}
	if err := tx.Raw(`SELECT DISTINCT ON (t.case_id, e.id) t.case_id, e.body
	                    FROM unnest(?::uuid[], ?::text[], ?::text[], ?::text[], ?::text[], ?::timestamptz[], ?::timestamptz[])
	                           AS t(case_id, key, account, role_name, user_name, since, until)
	                    JOIN agent_evidence_event e ON e.workspace_id = ? AND e.access_key_id = t.key AND e.account_id = t.account
	                     AND e.event_time > t.since AND e.event_time <= t.until
	                     AND e.event_source = 'iam.amazonaws.com' AND e.event_name = ANY(?)
	                     AND ((t.role_name <> '' AND e.body->'facts'->>'role_name' = t.role_name)
	                       OR (t.user_name <> '' AND e.body->'facts'->>'user_name' = t.user_name))
	                   ORDER BY t.case_id, e.id LIMIT 1000`,
		caseIDs, keys, accounts, roles, users, from, to, ws, displayRuleCalls).Scan(&rows).Error; err != nil {
		return nil, err
	}
	for _, r := range rows {
		if e, ok := agentEventFromRecord(r.Body); ok {
			out[r.CaseID] = append(out[r.CaseID], e)
		}
	}
	return out, nil
}

// setAgentCaseTitles sets rows' secrets_read and display titles, and returns
// what they were written from. inventory is setAgentAlertDisplayTitles'.
func setAgentCaseTitles(tx *gorm.DB, ws uuid.UUID, rows []AgentCase, inventory bool) (*displaySet, error) {
	if err := setAgentCaseSecretsRead(tx, ws, rows); err != nil {
		return nil, err
	}
	d, err := readDisplaySet(tx, ws, agentCaseIDs(rows), inventory)
	if err != nil {
		return nil, err
	}
	for i := range rows {
		t := d.title(rows[i])
		rows[i].DisplayTitle, rows[i].TitleSource = t.text, t.source
	}
	return d, nil
}

func agentAlertPtrs(rows []AgentAlert) []*AgentAlert {
	out := make([]*AgentAlert, len(rows))
	for i := range rows {
		out[i] = &rows[i]
	}
	return out
}

// setAgentCaseViewTitles puts display titles on a case's view: the case, its
// alerts, and the alerts suggested for it. An export has no secrets_read of its
// own (its records name them).
func setAgentCaseViewTitles(tx *gorm.DB, ws uuid.UUID, v *AgentCaseView, forExport bool) error {
	row := []AgentCase{v.AgentCase}
	d, err := setAgentCaseTitles(tx, ws, row, !forExport)
	if err != nil {
		return err
	}
	v.display = d
	v.DisplayTitle, v.TitleSource = row[0].DisplayTitle, row[0].TitleSource
	if !forExport {
		v.SecretsRead = row[0].SecretsRead
	}
	alerts := make([]*AgentAlert, 0, len(v.Alerts))
	for i := range v.Alerts {
		alerts = append(alerts, &v.Alerts[i].AgentAlert)
	}
	if err := setAgentAlertDisplayTitles(tx, ws, alerts, !forExport); err != nil {
		return err
	}
	for i := range v.Attribution.Identities {
		id := &v.Attribution.Identities[i]
		for _, a := range alerts { // the alert's name for a workload, read above
			if id.ActorKind == agentruntime.ActorWorkload && a.IdentityID == id.IdentityID && a.Detection == string(detect.USAGE03) {
				id.SubjectName = a.SubjectName
			}
		}
	}
	return setSuggestedAlertTitles(tx, ws, v.Suggestions, !forExport)
}

// setSuggestedAlertTitles puts the display title of its alert on each suggestion.
func setSuggestedAlertTitles(tx *gorm.DB, ws uuid.UUID, rows []AgentCaseSuggestion, inventory bool) error {
	ids := make([]uuid.UUID, 0, len(rows))
	for _, s := range rows {
		ids = append(ids, s.AlertID)
	}
	titles, err := displayAlertTitles(tx, ws, ids, inventory)
	if err != nil {
		return err
	}
	for i := range rows {
		rows[i].AlertDisplayTitle = titles[rows[i].AlertID].text
	}
	return nil
}

// setAccessKeyAlertTitles puts display titles on the alerts that cite a key.
func setAccessKeyAlertTitles(tx *gorm.DB, ws uuid.UUID, rows []AccessKeyAlert) error {
	ids := make([]uuid.UUID, 0, len(rows))
	for _, a := range rows {
		ids = append(ids, a.ID)
	}
	titles, err := displayAlertTitles(tx, ws, ids, true)
	if err != nil {
		return err
	}
	for i := range rows {
		t := titles[rows[i].ID]
		rows[i].DisplayTitle, rows[i].TitleSource = t.text, t.source
	}
	return nil
}

// displayAlertTitles are the display titles of alerts known by id.
func displayAlertTitles(tx *gorm.DB, ws uuid.UUID, ids []uuid.UUID, inventory bool) (map[uuid.UUID]displayTitle, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	var alerts []AgentAlert
	if err := tx.Raw(`SELECT id, detection, title, event_count, evidence_result, evidence, workload_ids FROM agent_alert WHERE workspace_id = ? AND id IN ?`,
		ws, ids).Scan(&alerts).Error; err != nil {
		return nil, err
	}
	if err := setAgentAlertDisplayTitles(tx, ws, agentAlertPtrs(alerts), inventory); err != nil {
		return nil, err
	}
	titles := make(map[uuid.UUID]displayTitle, len(alerts))
	for _, a := range alerts {
		titles[a.ID] = displayTitle{a.DisplayTitle, a.TitleSource}
	}
	return titles, nil
}
