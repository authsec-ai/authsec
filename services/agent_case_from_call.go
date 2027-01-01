package services

import (
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

// A case a person opens from a recorded call no alert cites (POST /cases with
// event_ref). The call is pinned to the case as that person's evidence
// (agent_case_evidence with no alert_id), so it outlives retention, and the
// case reads its caller, keys and window from it. No alert is made: nothing
// fired, and the case says so by holding none.

// agentCasePinnedCall is a call pinned to a case by a person, with the
// inventory identity that made it (nil when the inventory holds none).
type agentCasePinnedCall struct {
	AgentEvidenceEvent
	SessionCreatedAt string     `gorm:"column:session_created_at"`
	PrincipalType    string     `gorm:"column:principal_type"`
	PrincipalARN     string     `gorm:"column:principal_arn"`
	PrincipalAccount string     `gorm:"column:principal_account"`
	PrincipalID      string     `gorm:"column:principal_id"`
	IdentityID       *uuid.UUID `gorm:"column:identity_id"`
	IdentityName     string     `gorm:"column:identity_name"`
	IdentityARN      string     `gorm:"column:identity_arn"`
	PinnedAt         time.Time  `gorm:"column:pinned_at"`
}

// agentCasePinSQL joins a person's pins p (no alert) to their events e.
const agentCasePinSQL = `agent_case_evidence p
	 JOIN agent_evidence_event e ON e.workspace_id = p.workspace_id AND e.provider IN ('aws', 'azure', 'gcp', 'k8s', 'gateway')
	  AND e.event_id = p.event_id AND e.source = p.source AND p.alert_id IS NULL`

// agentCasePinCallerSQL adds the inventory identities ci a pinned call e names
// as its caller.
const agentCasePinCallerSQL = agentCasePinSQL + `
	 JOIN cloud_identity ci ON ci.workspace_id = e.workspace_id AND ci.native_id <> '' AND ci.native_id IN (e.session_issuer, e.principal)`

// readAgentCasePinnedCalls reads the calls a person pinned to case id, oldest
// first, in a transaction under RLS for ws.
func readAgentCasePinnedCalls(tx *gorm.DB, ws, id uuid.UUID) ([]agentCasePinnedCall, error) {
	var out []agentCasePinnedCall
	err := tx.Raw(`SELECT e.*, p.pinned_at, COALESCE(e.body->>'session_created_at', '') AS session_created_at,
	                      COALESCE(e.body->>'principal_type', '') AS principal_type,
	                      COALESCE(e.body->>'principal_arn', '') AS principal_arn,
	                      COALESCE(e.body->>'principal_account_id', '') AS principal_account,
	                      COALESCE(e.body->>'principal_id', '') AS principal_id,
	                      i.id AS identity_id, COALESCE(i.name, '') AS identity_name, COALESCE(i.native_id, '') AS identity_arn
	                 FROM `+agentCasePinSQL+`
	                 LEFT JOIN LATERAL (SELECT ci.id, ci.name, ci.native_id FROM cloud_identity ci
	                                     WHERE ci.workspace_id = e.workspace_id AND ci.native_id <> ''
	                                       AND ci.native_id IN (e.session_issuer, e.principal)
	                                     ORDER BY (ci.connector_id = e.connector_id) DESC NULLS LAST,
	                                              (ci.native_id = e.session_issuer) DESC, ci.id LIMIT 1) i ON true
	                WHERE p.workspace_id = ? AND p.case_id = ?
	                ORDER BY e.event_time, e.id`, ws, id).Scan(&out).Error
	return out, err
}

// session is the call's complete session, when the record names one.
func (c agentCasePinnedCall) session() (AgentCaseSession, bool) {
	if c.SessionIssuer == "" || c.SessionName == "" || c.SessionCreatedAt == "" {
		return AgentCaseSession{}, false
	}
	return AgentCaseSession{Key: "sess:" + c.SessionIssuer + "/" + c.SessionName + "@" + c.SessionCreatedAt,
		Issuer: c.SessionIssuer, Name: c.SessionName, IssuedAt: c.SessionCreatedAt}, true
}

// caller is who the record says made the call: the inventory identity, else
// the principal as recorded, labelled unresolved. ok is false when the record
// names no principal.
func (c agentCasePinnedCall) caller(ws uuid.UUID) (AgentCaseIdentity, bool) {
	if c.IdentityID != nil {
		return AgentCaseIdentity{IdentityID: *c.IdentityID, PrincipalType: c.PrincipalType, PrincipalARN: c.IdentityARN,
			SubjectName: c.IdentityName, SubjectLabel: AgentAlertLabelIdentity}, true
	}
	name := ""
	for _, n := range []string{c.SessionIssuer, c.PrincipalARN, c.Principal} {
		if n != "" {
			name = n
			break
		}
	}
	if (c.Provider == agentruntime.ProviderAzure || c.Provider == agentruntime.ProviderGCP) && c.PrincipalID != "" {
		name = "" // named by its directory object id or email, as its alerts are
	}
	if name == "" {
		// Not signed in, or named only by its account: the subject its alerts
		// would have (unresolvedPrincipalKey), so both are one identity.
		key, called, ok := unresolvedPrincipalKey(agentruntime.Event{Provider: c.Provider, PrincipalType: c.PrincipalType, PrincipalARN: c.PrincipalARN,
			PrincipalAccountID: c.PrincipalAccount, PrincipalID: c.PrincipalID, AccountID: c.AccountID, AccessKeyID: c.AccessKeyID})
		if !ok {
			return AgentCaseIdentity{}, false
		}
		return AgentCaseIdentity{IdentityID: unresolvedSubject(ws, uuid.Nil, key, called).IdentityID, PrincipalType: c.PrincipalType,
			SubjectName: called, SubjectLabel: AgentAlertLabelUnresolved}, true
	}
	sub := unresolvedSubject(ws, uuid.Nil, "arn:"+name, name)
	return AgentCaseIdentity{IdentityID: sub.IdentityID, PrincipalType: c.PrincipalType, PrincipalARN: name, SubjectName: name,
		SubjectLabel: AgentAlertLabelUnresolved}, true
}

// withCalls adds who made the pinned calls to what the case's alerts name.
func (a AgentCaseAttribution) withCalls(ws uuid.UUID, calls []agentCasePinnedCall) AgentCaseAttribution {
	if len(calls) == 0 {
		return a
	}
	sessions, idents := map[string]bool{}, map[uuid.UUID]bool{}
	for _, s := range a.Sessions {
		sessions[s.Key] = true
	}
	for _, i := range a.Identities {
		idents[i.IdentityID] = true
	}
	for _, c := range calls {
		a.AccessKeys = append(a.AccessKeys, c.AccessKeyID)
		a.SourceIPs = append(a.SourceIPs, c.SourceIP)
		a.UserAgents = append(a.UserAgents, c.UserAgent)
		if s, ok := c.session(); ok && !sessions[s.Key] {
			sessions[s.Key] = true
			a.Sessions = append(a.Sessions, s)
		}
		if id, ok := c.caller(ws); ok && !idents[id.IdentityID] {
			idents[id.IdentityID] = true
			a.Identities = append(a.Identities, id)
		}
	}
	a.AccessKeys, a.SourceIPs, a.UserAgents = agentCaseSet(a.AccessKeys), agentCaseSet(a.SourceIPs), agentCaseSet(a.UserAgents)
	return a
}

// addCalls lets a stop from a case act on the callers of its pinned calls, as
// it does on those its alerts cite.
func (src *stopSource) addCalls(calls []agentCasePinnedCall) {
	for _, c := range calls {
		if c.IdentityID == nil {
			ref := c.ID
			src.unknown = append(src.unknown, StopScopeUnknown{EventRef: &ref, PrincipalARN: c.Principal, AccessKeyID: c.AccessKeyID})
			continue
		}
		id := *c.IdentityID
		if src.keys[id] == nil {
			src.keys[id], src.sessions[id] = map[string]bool{}, map[string]bool{}
		}
		if strings.HasPrefix(c.AccessKeyID, "AKIA") {
			src.keys[id][c.AccessKeyID] = true
		} else if strings.HasPrefix(c.AccessKeyID, "ASIA") {
			src.sessions[id]["key:"+c.AccessKeyID] = true
		} else if s, ok := c.session(); ok {
			src.sessions[id][s.Key] = true
		}
	}
}

// validateFromCall checks a create that names a call instead of alerts.
func (in AgentCaseCreate) validateFromCall() error {
	if len(in.AlertIDs) > 0 {
		return GovBadParam("event_ref", "Name alert_ids or event_ref, not both.")
	}
	if in.Severity != "" && agentCaseSeverityRank(in.Severity) == 0 {
		return GovBadParam("severity", "severity must be high, medium or low.")
	}
	if utf8.RuneCountInString(in.Note) > agentCaseMaxNote {
		return GovBadParam("note", "note must be at most 10000 characters.")
	}
	return nil
}

// callForNewCase reads the call a new case starts from. It must be the
// workspace's (else 404), cited by no alert, and pinned to no open case:
// either way it already has an incident, which the 409 names.
// target is the resource the call named, "" when it isn't known.
func callForNewCase(tx *gorm.DB, ws, ref uuid.UUID, g trackingGates) (ev *AgentEvidenceEvent, target string, err error) {
	var evs []AgentEvidenceEvent
	if err := tx.Raw(`SELECT `+agentEvidenceColumns+` FROM agent_evidence_event WHERE workspace_id = ? AND id = ?`, ws, ref).
		Scan(&evs).Error; err != nil {
		return nil, "", err
	}
	if len(evs) == 0 {
		return nil, "", GovNotFound()
	}
	items, _, err := trackingReadItems(tx, ws, []trackingRow{{AgentEvidenceEvent: evs[0]}}, g)
	if err != nil {
		return nil, "", err
	}
	if len(items) == 1 && len(items[0].Observed) > 0 {
		return nil, "", callHasAlert(tx, ws, items[0].Observed)
	}
	held, err := agentCasesHoldingCall(tx, ws, evs[0].Source, evs[0].EventID, AgentCaseOpen)
	if err != nil {
		return nil, "", err
	}
	if len(held) > 0 {
		return nil, "", errCallInOpenCase(held[0])
	}
	if len(items) == 1 && items[0].Target.Ref != nil {
		target = *items[0].Target.Ref
	}
	return &evs[0], target, nil
}

// agentCaseRef names a case.
type agentCaseRef struct {
	ID     uuid.UUID
	Number int
}

func errCallInOpenCase(c agentCaseRef) error {
	return govErr(http.StatusConflict, "call_in_open_case", "An open incident already holds this call.",
		map[string]any{"case_id": c.ID, "case_number": c.Number})
}

// agentCasesHoldingCall are the cases with this event as evidence, open ones
// first, in one state only when state is given.
func agentCasesHoldingCall(tx *gorm.DB, ws uuid.UUID, source, eventID, state string) ([]agentCaseRef, error) {
	var out []agentCaseRef
	err := tx.Raw(`SELECT DISTINCT c.id, c.number, (c.state = 'open') AS open FROM agent_case c
	                 JOIN agent_case_evidence p ON p.workspace_id = c.workspace_id AND p.case_id = c.id
	                WHERE c.workspace_id = ? AND (? = '' OR c.state = ?) AND p.source IN (?, ?) AND p.event_id = ?
	                ORDER BY open DESC, c.number`, ws, state, state, source, AgentCaseEvidenceSourceCloudTrail, eventID).Scan(&out).Error
	return out, err
}

// refuseCallsHeldElsewhere is the 409 when another open case holds a call a
// person pinned to case id: a call has one open case, also after a reopen.
func refuseCallsHeldElsewhere(tx *gorm.DB, ws, id uuid.UUID) error {
	calls, err := readAgentCasePinnedCalls(tx, ws, id)
	if err != nil {
		return err
	}
	for _, c := range calls {
		held, err := agentCasesHoldingCall(tx, ws, c.Source, c.EventID, AgentCaseOpen)
		if err != nil {
			return err
		}
		for _, h := range held {
			if h.ID != id {
				return errCallInOpenCase(h)
			}
		}
	}
	return nil
}

// openCaseOfPinnedCall is the open case a person opened on a call this alert
// cites, and that call's event id (uuid.Nil when none). The alert is about that
// very call, so it belongs there: a second case would split one call in two.
func openCaseOfPinnedCall(tx *gorm.DB, ws uuid.UUID, a agentCaseAlertRow) (uuid.UUID, string, error) {
	var events []string
	for _, r := range agentAlertRefs(a.Evidence) {
		if r.EventID != "" {
			events = append(events, r.EventID)
		}
	}
	if len(events) == 0 {
		return uuid.Nil, "", nil
	}
	var rows []struct {
		ID      uuid.UUID
		EventID string
	}
	if err := tx.Raw(`SELECT c.id, p.event_id FROM agent_case c
	                    JOIN agent_case_evidence p ON p.workspace_id = c.workspace_id AND p.case_id = c.id AND p.alert_id IS NULL
	                   WHERE c.workspace_id = ? AND c.state = ? AND p.event_id = ANY(?::text[])
	                   ORDER BY c.number LIMIT 1`, ws, AgentCaseOpen, pq.StringArray(events)).Scan(&rows).Error; err != nil {
		return uuid.Nil, "", err
	}
	if len(rows) == 0 {
		return uuid.Nil, "", nil
	}
	return rows[0].ID, rows[0].EventID, nil
}

// agentCasePinnedWorkloads are the workloads that run as the callers of calls.
func agentCasePinnedWorkloads(tx *gorm.DB, ws uuid.UUID, calls []agentCasePinnedCall) ([]string, error) {
	var idents []uuid.UUID
	for _, c := range calls {
		if c.IdentityID != nil {
			idents = append(idents, *c.IdentityID)
		}
	}
	if len(idents) == 0 {
		return nil, nil
	}
	var out []string
	err := tx.Raw(`SELECT id::text FROM cloud_workload WHERE workspace_id = ? AND identity_id IN ? ORDER BY id LIMIT 500`, ws, idents).Scan(&out).Error
	return out, err
}

// callHasAlert is the refusal for a call alerts already cite, naming the case
// one of them is in, if any.
func callHasAlert(tx *gorm.DB, ws uuid.UUID, cited []TrackingObservedAlert) error {
	ids := make([]string, 0, len(cited))
	for _, a := range cited {
		ids = append(ids, a.ID.String())
	}
	detail := map[string]any{"alert_id": cited[0].ID}
	var in []struct {
		ID     uuid.UUID
		Number int
	}
	if err := tx.Raw(`SELECT c.id, c.number FROM agent_case c
	                    JOIN agent_case_alert ca ON ca.workspace_id = c.workspace_id AND ca.case_id = c.id
	                   WHERE c.workspace_id = ? AND ca.alert_id = ANY(?::uuid[])
	                   ORDER BY (c.state = 'open') DESC, c.number LIMIT 1`, ws, pq.StringArray(ids)).Scan(&in).Error; err != nil {
		return err
	}
	if len(in) > 0 {
		detail["case_id"], detail["case_number"] = in[0].ID, in[0].Number
	}
	return govErr(http.StatusConflict, "call_has_alert", "An alert already cites this call.", detail)
}

/* ---------------------------- the proposed title -------------------------- */

// proposeCallTitle is the title proposed for a case opened on the call ev,
// whose target is the ARN target ("" when it isn't known): "app-role
// attempted to read ledger". A record that can't be read is named by its
// operation alone.
func proposeCallTitle(tx *gorm.DB, ws uuid.UUID, ev AgentEvidenceEvent, target string) (string, error) {
	e, ok := agentEventFromRecord(ev.Body)
	if !ok {
		return ev.EventName, nil
	}
	name, err := shortCallTarget(tx, ws, target)
	if err != nil {
		return "", err
	}
	return agentCaseCallTitle(e, name), nil
}

// agentCaseCallTitle says who made one call, what it was and how AWS answered:
// "<who> read <target>" only for a call that succeeded, "<who> attempted to
// read <target>" for one AWS refused, "<who> tried to read <target>; the call
// failed" for any other error. target is the parameter or secret it named; one
// that isn't known is "a parameter" or "a secret".
func agentCaseCallTitle(e agentruntime.Event, target string) string {
	act, object := agentTitleActionOf(agentTitleUnnamedSecrets(e))
	if target != "" {
		object = target
	}
	if e.IsModelCall() {
		object = "a Bedrock model"
		if id := displayModelID(e); id != "" {
			object = "model " + id
		}
	}
	if act.generic {
		act.past, act.inf = "called "+agentTitleAPI(e), "call "+agentTitleAPI(e)
		if strings.HasPrefix(object, "the account's ") {
			object = "" // only the operation's name again
		}
		object = strings.TrimSpace(agentTitleOn(object))
	}
	did, end := act.past, ""
	switch agentruntime.EventOutcome(e) {
	case "denied":
		did = "attempted to " + act.inf
	case "error":
		did, end = "tried to "+act.inf, "; the call failed"
	}
	return truncateRunes(strings.TrimSpace(strings.ReplaceAll(callTitleActor(e)+" "+did+" "+object, "`", ""))+end, agentCaseMaxTitle)
}

// callTitleActor is who made a call, by the shortest name that is still theirs:
// the role or user as named in IAM, or the person of a single sign-on session.
func callTitleActor(e agentruntime.Event) string {
	role, user := agentTitleRoleName(e), agentTitleUserName(e)
	switch {
	case strings.HasPrefix(role, "AWSReservedSSO_") && e.SessionName != "":
		return e.SessionName
	case role != "" || user != "":
		return firstNonEmpty(role, user)
	}
	a := agentTitleTypeActor(e, agentruntime.Subject{}, "", "")
	if a.kind == agentActorPrincipal && a.name == "" {
		return firstNonEmpty(e.InvokedBy, "An unknown caller")
	}
	return strings.TrimSpace(a.kind + " " + a.name)
}

// callTargetName is the full name of the parameter or secret arn names, ""
// for anything else.
func callTargetName(arn string) string {
	if name, ok := agentruntime.SecretNameOfARN(arn); ok {
		return name
	}
	_, name, ok := strings.Cut(arn, ":parameter/")
	if !ok || !strings.Contains(arn, ":ssm:") {
		return ""
	}
	if strings.Contains(name, "/") {
		return "/" + name // a hierarchy's name starts with "/", which its ARN has once
	}
	return name
}

// callTargetsRead bounds the inventory names compared for one short name.
const callTargetsRead = 500

// shortCallTarget is the last part of the name of the parameter or secret arn
// names ("ledger" for "/acme/ledger") when the inventory holds arn and no
// other parameter or secret whose name ends the same; else its full name, so a
// title never points at two things.
func shortCallTarget(tx *gorm.DB, ws uuid.UUID, arn string) (string, error) {
	full := callTargetName(arn)
	leaf := full[strings.LastIndexByte(full, '/')+1:]
	if leaf == "" || leaf == full {
		return full, nil
	}
	var refs []string
	if err := tx.Raw(`SELECT r.native_id FROM cloud_resource r
	                   WHERE r.workspace_id = ? AND r.kind IN ('ssm_parameter', 'secretsmanager_secret') AND strpos(r.native_id, ?) > 0
	                     AND `+notRemovedConnectorSQL("r", "connector_id")+` ORDER BY r.id LIMIT ?`, ws, leaf, callTargetsRead).Scan(&refs).Error; err != nil {
		return "", err
	}
	if len(refs) == callTargetsRead || !slices.Contains(refs, arn) {
		return full, nil
	}
	for _, r := range refs {
		if n := callTargetName(r); n != full && n[strings.LastIndexByte(n, '/')+1:] == leaf {
			return full, nil
		}
	}
	return leaf, nil
}

// agentCaseCallTitles are the titles AuthSec proposes for the call e: with its
// target's full name, and with the short one.
func agentCaseCallTitles(e agentruntime.Event) []string {
	full := callTargetName(e.Target)
	return []string{agentCaseCallTitle(e, full), agentCaseCallTitle(e, full[strings.LastIndexByte(full, '/')+1:])}
}

// agentCaseCallTitlesBefore are the titles earlier releases proposed for the
// call e: "GetParameter by payments-api", and the console's with the service.
func agentCaseCallTitlesBefore(e agentruntime.Event) []string {
	who := firstNonEmpty(e.SessionIssuerARN, e.PrincipalARN)
	if who = who[strings.LastIndexByte(who, '/')+1:]; who == "" {
		return []string{e.EventName, agentTitleAPI(e)}
	}
	return []string{e.EventName + " by " + who, agentTitleAPI(e) + " by " + who}
}

// openFromCall opens a case on the call in.EventRef names, pins the call to it
// and writes the opening note, in the caller's transaction.
func (s *AgentCaseService) openFromCall(tx *gorm.DB, ws, actor uuid.UUID, in AgentCaseCreate, g trackingGates, now time.Time) (uuid.UUID, error) {
	ev, target, err := callForNewCase(tx, ws, *in.EventRef, g)
	if err != nil {
		return uuid.Nil, err
	}
	title := in.Title
	if strings.TrimSpace(title) == "" {
		if title, err = proposeCallTitle(tx, ws, *ev, target); err != nil {
			return uuid.Nil, err
		}
	}
	act := agentCaseUserActor(actor)
	id, _, err := openAgentCase(tx, ws, title, in.Severity, in.ExerciseID, act, now, map[string]any{"event_ref": ev.ID})
	if err != nil {
		return uuid.Nil, err
	}
	if err := tx.Exec(`INSERT INTO agent_case_evidence (workspace_id, case_id, source, event_id, pinned_by, pinned_at)
	                   VALUES (?, ?, ?, ?, ?, ?)`, ws, id, ev.Source, ev.EventID, act.by, now).Error; err != nil {
		return uuid.Nil, err
	}
	if err := agentCaseEvidencePinner.Pin(tx, ws, id, []AgentCaseEvidenceRef{{Source: ev.Source, EventID: ev.EventID}}); err != nil {
		return uuid.Nil, err
	}
	if note := strings.TrimSpace(in.Note); note != "" {
		if _, err := insertAgentCaseNote(tx, ws, id, actor, note, now); err != nil {
			return uuid.Nil, err
		}
	}
	return id, nil
}
