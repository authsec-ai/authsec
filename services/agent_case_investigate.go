package services

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/igagraph"
	"github.com/authsec-ai/authsec/internal/igaread"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

// Investigate a case (SecOps C5, SPEC-authsec-iga-backend.md §6.6 items 4-6):
// who did it (the case's keys, sessions, identities, addresses and user
// agents), the timeline (the §5.1 evidence records of the case's keys and
// sessions over its window, each with its outcome and the rules of the case's
// alerts that cite it, refused calls included), what is still reachable by
// configured path (C3 reach for the case's identities and keys, with the
// stops still active on them) and the export (records, alerts, stops with
// their proof state, fixes, and the hash).
//
// DECISIONS (C5):
//   - C5-6: the timeline window is the case's activity [first alert's first
//     event, last alert's last event] widened by AgentCaseTimelinePad on each
//     side, so the calls that led up to the first alert show. Records match
//     a case key by access_key_id, a complete session by issuer, name and
//     issue time (the record's session_created_at). A case whose alerts name
//     no credential has an empty timeline (scope.reason says so): identity
//     alone is not the attacker (§6.6 weak).
//   - C5-6a: every call one of the case's alerts cites (its evidence refs and
//     the case's pins with an alert) is always in the timeline, whatever
//     session or key made it, as a person's pinned calls are. A rule that
//     counts across an identity's sessions (D5's denials) cites calls the
//     alerts' own credentials do not name; the timeline used to drop them.
//     Only the cited records are added: the scope's keys and sessions (and
//     so case correlation) are unchanged.
//   - C5-7: reach identities come from the case's evidence and alerts: an IAM
//     user by its ARN, a role session by its issuer (the role) ARN, matched
//     to the published graph's identity by its source key. A long-term key
//     (AKIA) is reached through C3's AccessKeyReach; a session key (ASIA) is
//     its role's. An identity or key the graph does not hold is listed as
//     not_in_inventory, never dropped.
//   - C5-8: the export carries the timeline's records (the redacted §5.1
//     record and its hash, never a raw body), at most AgentCaseExportRecords
//     of them (records_truncated says when more exist), plus attribution and
//     fixes; its format is authsec.agent_case.v2.

const (
	// AgentCaseTimelinePad widens the case window (DECISION C5-6).
	AgentCaseTimelinePad = time.Hour
	// AgentCaseExportRecords bounds the timeline an export carries.
	AgentCaseExportRecords = 5000

	agentCaseTimelineMaxKeys     = 100
	agentCaseTimelineMaxSessions = 50
	// agentCaseTimelineMaxCited bounds the cited calls a timeline adds
	// (each alert's evidence is bounded by detect.MaxCites already).
	agentCaseTimelineMaxCited = 500
	agentCaseReachMaxSubjects = 10
	agentCaseTimelineDefault  = 100
	agentCaseTimelineMax      = 500
)

/* ------------------------------------------------------------------------- */
/*                                Attribution                                 */
/* ------------------------------------------------------------------------- */

// AgentCaseSession is one complete session a case's alerts name.
type AgentCaseSession struct {
	Key      string `json:"key"`
	Issuer   string `json:"issuer"`
	Name     string `json:"name"`
	IssuedAt string `json:"issued_at"`
}

// AgentCaseIdentity is one identity a case's alerts were raised on.
type AgentCaseIdentity struct {
	IdentityID    uuid.UUID `json:"identity_id"`
	PrincipalType string    `json:"principal_type"`
	PrincipalARN  string    `json:"principal_arn"`
	SubjectName   string    `json:"subject_name"`
	SubjectLabel  string    `json:"subject_label"`
	// ActorKind is who that was, normalized (agentruntime.ActorKindOf):
	// PrincipalType is "AWSAccount" for an anonymous caller and for another
	// account's alike. AccountID is that other account, when it was one.
	ActorKind string `json:"actor_kind"`
	AccountID string `json:"account_id,omitempty"`
	// WorkloadID is the inventory's compute it was, when its traffic and not a
	// call is the evidence (actor_kind "workload") and it was only one: then
	// IdentityID names no identity.
	WorkloadID *uuid.UUID `json:"workload_id,omitempty"`
	// Lifecycle is where AuthSec's inventory has the identity NOW, read when
	// the case is read and never stored on it (a case is never changed by
	// it): the published graph's node lifecycle (active, retired,
	// tombstoned), else active when the scan inventory holds it, else
	// unknown (no record is not proof of deletion). RetiredReason and
	// RetiredAt (the time of the scan pass that retired it, from the graph's
	// lifecycle history; absent when that history has none) are set for a
	// retired or tombstoned identity. GET
	// /cases/:id only: an export leaves them out, so its hash does not move
	// with the inventory.
	Lifecycle     string     `json:"lifecycle,omitempty"`
	RetiredReason string     `json:"retired_reason,omitempty"`
	RetiredAt     *time.Time `json:"retired_at,omitempty"`
	// Deletion is AWS's own record of its deletion, when AuthSec holds one:
	// RetiredAt is only when a scan noticed. GET /cases/:id only.
	Deletion *igaread.IdentityDeletion `json:"deletion,omitempty"`
	// lastSeen is when a scan last found it, for a retired identity.
	lastSeen time.Time
	// resourceAccount is the AWS account its calls were made in.
	resourceAccount string
}

// AgentCaseSubjectUnknown is an identity's lifecycle when AuthSec holds no
// record of it (AgentCaseIdentity.Lifecycle).
const AgentCaseSubjectUnknown = "unknown"

// agentCaseSubjectLifecycle sets each identity's current lifecycle, by its
// ARN's node in the published graph (the active one first, as reach picks
// it), else by its row in the scan inventory. Read through IGA's GORM models:
// cases are SecOps code and name no IGA table in SQL.
func agentCaseSubjectLifecycle(tx *gorm.DB, ws uuid.UUID, idents []AgentCaseIdentity) error {
	if len(idents) == 0 {
		return nil
	}
	nodes := map[string]models.IGAIdentityAccount{} // by source key
	retiredAt := map[uuid.UUID]time.Time{}
	if tx.Migrator().HasTable(&models.IGAIdentityAccount{}) {
		var keys []string
		for _, id := range idents {
			if strings.HasPrefix(id.PrincipalARN, "arn:") {
				keys = append(keys, igagraph.IdentityARNKey(id.PrincipalARN))
			}
		}
		var rows []models.IGAIdentityAccount
		if len(keys) > 0 {
			if err := tx.Select("id", "source_key", "lifecycle", "retired_reason", "last_seen_at").
				Where("workspace_id = ? AND provider = 'aws' AND source_key IN ?", ws, keys).
				Order("(lifecycle = 'active') DESC, last_seen_at DESC").Find(&rows).Error; err != nil {
				return err
			}
		}
		var retired []uuid.UUID
		for _, n := range rows {
			if _, seen := nodes[n.SourceKey]; !seen {
				nodes[n.SourceKey] = n
				if agentCaseNodeGone(n.Lifecycle) {
					retired = append(retired, n.ID)
				}
			}
		}
		if len(retired) > 0 && tx.Migrator().HasTable(&models.IGALifecycleEvent{}) {
			var events []models.IGALifecycleEvent
			if err := tx.Select("identity_account_id", "occurred_at").
				Where("workspace_id = ? AND event = ? AND identity_account_id IN ?", ws, models.LifecycleRetired, retired).
				Find(&events).Error; err != nil {
				return err
			}
			for _, e := range events {
				if e.IdentityAccountID != nil && e.OccurredAt.After(retiredAt[*e.IdentityAccountID]) {
					retiredAt[*e.IdentityAccountID] = e.OccurredAt
				}
			}
		}
	}
	var inv []uuid.UUID
	for _, id := range idents {
		inv = append(inv, id.IdentityID)
	}
	var held []uuid.UUID
	if err := tx.Model(&models.CloudIdentity{}).Where("workspace_id = ? AND id IN ?", ws, inv).
		Pluck("id", &held).Error; err != nil {
		return err
	}
	inInventory := map[uuid.UUID]bool{}
	for _, h := range held {
		inInventory[h] = true
	}
	for i := range idents {
		id := &idents[i]
		id.Lifecycle = AgentCaseSubjectUnknown
		n, ok := nodes[igagraph.IdentityARNKey(id.PrincipalARN)]
		switch {
		case ok && strings.HasPrefix(id.PrincipalARN, "arn:"):
			id.Lifecycle = n.Lifecycle
			if agentCaseNodeGone(n.Lifecycle) {
				id.RetiredReason, id.lastSeen = n.RetiredReason, n.LastSeenAt
				if at, found := retiredAt[n.ID]; found {
					utc := at.UTC()
					id.RetiredAt = &utc
				}
			}
		case inInventory[id.IdentityID]:
			id.Lifecycle = models.IGALifecycleActive
		}
	}
	return nil
}

// agentCaseNodeGone reports whether a graph node's lifecycle says it left the
// inventory (retired or tombstoned).
func agentCaseNodeGone(lifecycle string) bool {
	return lifecycle == models.IGALifecycleRetired || lifecycle == models.IGALifecycleTombstoned
}

// AgentCaseAttribution is who did it: what the case's alerts name. The user
// agents are the alerts' (redacted at the parser, C4).
type AgentCaseAttribution struct {
	AccessKeys []string            `json:"access_keys"`
	Sessions   []AgentCaseSession  `json:"sessions"`
	Identities []AgentCaseIdentity `json:"identities"`
	SourceIPs  []string            `json:"source_ips"`
	UserAgents []string            `json:"user_agents"`
}

// agentCaseAttributionOf gathers the attribution of a case's alerts.
func agentCaseAttributionOf(alerts []AgentCaseAlert) AgentCaseAttribution {
	var keys, ips, uas []string
	sessions := map[string]AgentCaseSession{}
	idents := map[string]AgentCaseIdentity{}
	for _, a := range alerts {
		keys = append(keys, a.AccessKeyID)
		keys = append(keys, a.AccessKeyIDs...)
		if k, ok := strings.CutPrefix(a.SessionKey, "key:"); ok {
			keys = append(keys, k)
		} else if AgentCaseStrongSession(a.SessionKey) {
			iss, name, at, _ := ParseAgentCaseSession(a.SessionKey)
			sessions[a.SessionKey] = AgentCaseSession{Key: a.SessionKey, Issuer: iss, Name: name, IssuedAt: at}
		}
		ips = append(ips, a.SourceIP)
		ips = append(ips, a.SourceIPs...)
		uas = append(uas, a.UserAgent)
		if a.IdentityID != uuid.Nil {
			k := agentCaseIdentityKey(a.IdentityID, a.PrincipalARN)
			if _, ok := idents[k]; !ok {
				i := AgentCaseIdentity{IdentityID: a.IdentityID, PrincipalType: a.PrincipalType, PrincipalARN: a.PrincipalARN,
					SubjectName: a.SubjectName, SubjectLabel: a.SubjectLabel}
				if u := usageSubjectOf(a.Detection, a.WorkloadIDs, nil); u != nil {
					i.ActorKind = agentruntime.ActorWorkload
					if len(u.workloads) == 1 {
						i.WorkloadID = &u.workloads[0]
					}
				}
				idents[k] = i
			}
		}
	}
	out := AgentCaseAttribution{AccessKeys: agentCaseSet(keys), SourceIPs: agentCaseSet(ips), UserAgents: agentCaseSet(uas),
		Sessions: []AgentCaseSession{}, Identities: []AgentCaseIdentity{}}
	for _, s := range sessions {
		out.Sessions = append(out.Sessions, s)
	}
	sort.Slice(out.Sessions, func(i, j int) bool { return out.Sessions[i].Key < out.Sessions[j].Key })
	for _, id := range idents {
		out.Identities = append(out.Identities, id)
	}
	sort.Slice(out.Identities, func(i, j int) bool {
		if out.Identities[i].IdentityID != out.Identities[j].IdentityID {
			return out.Identities[i].IdentityID.String() < out.Identities[j].IdentityID.String()
		}
		return out.Identities[i].PrincipalARN < out.Identities[j].PrincipalARN
	})
	return out
}

// readAgentCaseAttribution is who the case names: what its alerts and pinned
// calls name, and the keys its cited calls used. An alert records one key,
// while a rule can cite an identity's calls across its sessions: following
// only the alert's key reported no later activity while the others went on.
// A cited call counts only when an alert's own identity made it, so the key
// that issued a new credential is not followed as the new one's.
func readAgentCaseAttribution(tx *gorm.DB, ws uuid.UUID, alerts []AgentCaseAlert, calls []agentCasePinnedCall) (AgentCaseAttribution, error) {
	att := agentCaseAttributionOf(alerts).withCalls(ws, calls)
	if err := att.setActorKinds(tx, ws, alerts); err != nil {
		return att, err
	}
	var events, principals, conns []string
	for _, a := range alerts {
		if a.PrincipalARN == "" || a.ConnectorID == uuid.Nil {
			continue
		}
		for _, r := range agentAlertRefs(a.Evidence) {
			if id := strings.TrimSpace(r.EventID); id != "" && r.AccessKeyID != "" && r.AccessKeyID != a.AccessKeyID {
				events = append(events, id)
				principals, conns = append(principals, a.PrincipalARN), append(conns, a.ConnectorID.String())
			}
		}
	}
	if len(events) == 0 {
		return att, nil
	}
	var keys []string
	if err := tx.Raw(`SELECT DISTINCT e.access_key_id
	                    FROM agent_evidence_event e
	                    JOIN unnest(?::text[], ?::text[], ?::uuid[]) AS cited(event_id, principal, connector_id)
	                      ON cited.event_id = e.event_id AND cited.connector_id = e.connector_id
	                     AND cited.principal IN (e.session_issuer, e.principal)
	                   WHERE e.workspace_id = ? AND e.provider = 'aws' AND e.access_key_id <> ''`,
		pq.StringArray(events), pq.StringArray(principals), pq.StringArray(conns), ws).Scan(&keys).Error; err != nil {
		return att, err
	}
	att.AccessKeys = agentCaseSet(append(att.AccessKeys, keys...))
	return att, nil
}

/* ------------------------------------------------------------------------- */
/*                                   Fixes                                    */
/* ------------------------------------------------------------------------- */

// AgentCaseFix is one remediation requested for the case (W8). Only the
// request's identifiers and states: never target_detail or the change text.
type AgentCaseFix struct {
	ID             uuid.UUID  `json:"id" gorm:"column:id"`
	Kind           string     `json:"kind" gorm:"column:kind"`
	TargetProvider string     `json:"target_provider" gorm:"column:target_provider"`
	TargetKind     string     `json:"target_kind" gorm:"column:target_kind"`
	TargetRef      string     `json:"target_ref" gorm:"column:target_ref"`
	State          string     `json:"state" gorm:"column:state"`
	StateReason    string     `json:"state_reason" gorm:"column:state_reason"`
	Mode           string     `json:"mode" gorm:"column:mode"`
	CreatedAt      time.Time  `json:"created_at" gorm:"column:created_at"`
	AppliedAt      *time.Time `json:"applied_at" gorm:"column:applied_at"`
	ProvenAt       *time.Time `json:"proven_at" gorm:"column:proven_at"`
}

// readAgentCaseFixes lists the case's remediations (230, when present).
func readAgentCaseFixes(tx *gorm.DB, ws, caseID uuid.UUID) ([]AgentCaseFix, error) {
	out := []AgentCaseFix{}
	var present bool
	if err := tx.Raw(`SELECT to_regclass('public.agent_remediation') IS NOT NULL`).Scan(&present).Error; err != nil || !present {
		return out, err
	}
	if err := tx.Raw(`SELECT id, kind, target_provider, target_kind, target_ref, state, state_reason, mode, created_at, applied_at, proven_at
	                    FROM agent_remediation WHERE workspace_id = ? AND case_id = ?
	                   ORDER BY created_at, id LIMIT 200`, ws, caseID).Scan(&out).Error; err != nil {
		return nil, err
	}
	if out == nil {
		out = []AgentCaseFix{}
	}
	return out, nil
}

/* ------------------------------------------------------------------------- */
/*                                  Timeline                                  */
/* ------------------------------------------------------------------------- */

// AgentCaseTimelineScope is what a case's timeline covers.
type AgentCaseTimelineScope struct {
	AccessKeys []string           `json:"access_keys"`
	Sessions   []AgentCaseSession `json:"sessions"`
	From       *time.Time         `json:"from"`
	To         *time.Time         `json:"to"`
	// Reason is set when the timeline is empty by construction.
	Reason *string `json:"reason"`
	// calls are the calls a person pinned to the case: always in the timeline.
	calls []agentCasePinnedCall
	// cites maps each event id the case's alerts cite to those alerts
	// (agentCaseCitations); cited (its ids, sorted) are always in the timeline
	// (DECISION C5-6a, at most agentCaseTimelineMaxCited of them), matched
	// only on the alerts' connectors.
	cites          map[string][]AgentCaseAlert
	cited          []string
	citeConnectors []uuid.UUID
	// credReason is the reason the scope's credentials select nothing (the
	// case holds no alert, or its alerts name no key or complete session and
	// no call is pinned), whatever the alerts cite: readers that select by
	// credential only (impact activity, replay) keep reporting it.
	credReason *string
}

// agentCaseNoCredentialReason is the reason a case's alerts select no record
// by credential.
const agentCaseNoCredentialReason = "The incident's alerts name no access key or complete session, so there is nothing to search by."

// AgentCaseTimelineEntry is one §5.1 record of the timeline: the stored,
// redacted record (body, raw_hash over it) with its typed columns, the call's
// result (succeeded, refused or failed) and the rules of the case's alerts
// citing it.
type AgentCaseTimelineEntry struct {
	AgentEvidenceEvent
	// HashAlgorithm says how raw_hash re-computes from body, by
	// record_version (agentruntime.RecordHashAlgorithm; SecOps N2):
	// sha256/canonical-json (3: sha256 of the body as exported, or of
	// agentruntime.CanonicalJSON of any copy), sha256/go-struct-json-v2 (2)
	// or sha256/raw-record-v1 (1: over the raw record, not kept).
	HashAlgorithm string      `json:"hash_algorithm"`
	Result        string      `json:"result"`
	Rules         []string    `json:"rules"`
	AlertIDs      []uuid.UUID `json:"alert_ids"`
	// Pinned: a person opened the case from this call; no alert cites it.
	Pinned bool `json:"pinned"`
}

// agentCaseCallResult maps a record's outcome (agentruntime.EventOutcome).
func agentCaseCallResult(outcome, errorCode string) string {
	switch outcome {
	case "denied":
		return "refused"
	case "error":
		return "failed"
	case "success":
		return "succeeded"
	}
	if errorCode != "" {
		return "failed"
	}
	return "succeeded"
}

// agentCaseScope reads a case's timeline scope (the case must be ws's).
func agentCaseScope(tx *gorm.DB, ws, id uuid.UUID) (*AgentCaseTimelineScope, []AgentCaseAlert, error) {
	if _, err := getAgentCase(tx, ws, id); err != nil {
		return nil, nil, err
	}
	var alerts []AgentAlert
	if err := tx.Raw(`SELECT `+agentAlertColumns+` FROM agent_alert
	                   WHERE workspace_id = ? AND id IN (SELECT alert_id FROM agent_case_alert WHERE workspace_id = ? AND case_id = ?)
	                   ORDER BY created_at, id`, ws, ws, id).Scan(&alerts).Error; err != nil {
		return nil, nil, err
	}
	members := make([]AgentCaseAlert, 0, len(alerts))
	for _, a := range alerts {
		members = append(members, AgentCaseAlert{AgentAlert: a})
	}
	calls, err := readAgentCasePinnedCalls(tx, ws, id)
	if err != nil {
		return nil, nil, err
	}
	att, err := readAgentCaseAttribution(tx, ws, members, calls)
	if err != nil {
		return nil, nil, err
	}
	sc := &AgentCaseTimelineScope{AccessKeys: att.AccessKeys, Sessions: att.Sessions, calls: calls}
	if len(sc.AccessKeys) > agentCaseTimelineMaxKeys {
		sc.AccessKeys = sc.AccessKeys[:agentCaseTimelineMaxKeys]
	}
	if len(sc.Sessions) > agentCaseTimelineMaxSessions {
		sc.Sessions = sc.Sessions[:agentCaseTimelineMaxSessions]
	}
	var first, last time.Time
	for _, a := range alerts {
		if first.IsZero() || a.FirstSeen.Before(first) {
			first = a.FirstSeen
		}
		if a.LastSeen.After(last) {
			last = a.LastSeen
		}
	}
	for _, c := range calls {
		if first.IsZero() || c.EventTime.Before(first) {
			first = c.EventTime
		}
		if c.EventTime.After(last) {
			last = c.EventTime
		}
	}
	// The calls the alerts cite (DECISION C5-6a), and their times as the
	// evidence refs state them, so the window shows them too.
	if sc.cites, err = agentCaseCitations(tx, ws, id, members); err != nil {
		return nil, nil, err
	}
	for ev := range sc.cites {
		sc.cited = append(sc.cited, ev)
	}
	sort.Strings(sc.cited)
	conns := map[uuid.UUID]bool{}
	for _, a := range members {
		if a.ConnectorID != uuid.Nil && !conns[a.ConnectorID] {
			conns[a.ConnectorID] = true
			sc.citeConnectors = append(sc.citeConnectors, a.ConnectorID)
		}
		var refs []AgentAlertEventRef
		if len(a.Evidence) == 0 || json.Unmarshal(a.Evidence, &refs) != nil {
			continue
		}
		for _, r := range refs {
			if r.Time.IsZero() || strings.TrimSpace(r.EventID) == "" {
				continue
			}
			if first.IsZero() || r.Time.Before(first) {
				first = r.Time
			}
			if r.Time.After(last) {
				last = r.Time
			}
		}
	}
	switch {
	case len(calls) > 0:
	case len(alerts) == 0:
		r := "The incident has no alert."
		sc.credReason = &r
	case len(sc.AccessKeys) == 0 && len(sc.Sessions) == 0:
		r := agentCaseNoCredentialReason
		sc.credReason = &r
	}
	// Cited calls are in the timeline even when no credential selects a
	// record, as pinned calls are.
	if sc.credReason != nil && (len(sc.cited) == 0 || len(sc.citeConnectors) == 0) {
		sc.Reason = sc.credReason
	}
	if !first.IsZero() {
		f, t := first.Add(-AgentCaseTimelinePad).UTC(), last.Add(AgentCaseTimelinePad).UTC()
		sc.From, sc.To = &f, &t
	}
	return sc, members, nil
}

// agentCaseScopeWhere is the WHERE clause (after workspace_id) selecting the
// scope's records, or "" when the scope selects none.
func agentCaseScopeWhere(sc *AgentCaseTimelineScope) (string, []any) {
	if sc.Reason != nil || sc.From == nil {
		return "", nil
	}
	cred, args := agentCaseCredentialWhere(sc)
	// always: the case's own calls, outside the window and credentials.
	always, alwaysArgs := agentCaseOwnWhere(sc, agentCaseTimelineMaxCited)
	switch {
	case cred == "" && always == "":
		return "", nil
	case cred == "":
		return ` AND (` + always + `)`, alwaysArgs
	}
	where, args := ` event_time >= ? AND event_time <= ? AND `+cred, append([]any{*sc.From, *sc.To}, args...)
	if always == "" {
		return ` AND` + where, args
	}
	return ` AND ((` + where + `) OR ` + always + `)`, append(args, alwaysArgs...)
}

// agentCaseEvidenceWhere is agentCaseScopeWhere for the case's own calls only:
// every call its alerts cite and every pinned call, whatever else its keys did.
func agentCaseEvidenceWhere(sc *AgentCaseTimelineScope) (string, []any) {
	own, args := agentCaseOwnWhere(sc, len(sc.cited))
	if sc.Reason != nil || own == "" {
		return "", nil
	}
	return ` AND (` + own + `)`, args
}

// agentCaseOwnWhere is the ORed conditions selecting the pinned calls (by
// record id) and at most maxCited cited calls (by event id, on the citing
// alerts' connectors only, so another provider's or account's id can never
// match), or "" when the case has neither.
func agentCaseOwnWhere(sc *AgentCaseTimelineScope, maxCited int) (string, []any) {
	var or []string
	var args []any
	if len(sc.calls) > 0 {
		pinned := make([]string, 0, len(sc.calls))
		for _, c := range sc.calls {
			pinned = append(pinned, c.ID.String())
		}
		or = append(or, `id = ANY(?::uuid[])`)
		args = append(args, pq.StringArray(pinned))
	}
	if cited := sc.cited[:min(len(sc.cited), maxCited)]; len(cited) > 0 && len(sc.citeConnectors) > 0 {
		conns := make([]string, 0, len(sc.citeConnectors))
		for _, c := range sc.citeConnectors {
			conns = append(conns, c.String())
		}
		// provider IN (...) lets the (workspace_id, provider, event_id)
		// unique key serve the lookup, as agentCasePinSQL's join does.
		or = append(or, `(provider IN ('aws', 'azure', 'gcp', 'k8s', 'gateway') AND event_id = ANY(?::text[]) AND connector_id = ANY(?::uuid[]))`)
		args = append(args, pq.StringArray(cited), pq.StringArray(conns))
	}
	return strings.Join(or, " OR "), args
}

// agentCaseCredentialWhere is the parenthesised condition selecting the
// records of the scope's keys and complete sessions ("" when it names none).
func agentCaseCredentialWhere(sc *AgentCaseTimelineScope) (string, []any) {
	var or []string
	var args []any
	if len(sc.AccessKeys) > 0 {
		or = append(or, `access_key_id = ANY(?::text[])`)
		args = append(args, pq.StringArray(sc.AccessKeys))
	}
	for _, s := range sc.Sessions {
		or = append(or, `(session_issuer = ? AND session_name = ? AND body->>'session_created_at' = ?)`)
		args = append(args, s.Issuer, s.Name, s.IssuedAt)
	}
	if len(or) == 0 {
		return "", nil
	}
	return `(` + strings.Join(or, " OR ") + `)`, args
}

// agentCaseCitations maps each API call's event id to the case's alerts citing
// it (the alerts' current evidence and the case's pins, which outlive
// trimming). What they cite besides calls is AgentCaseView.EvidenceRecords.
func agentCaseCitations(tx *gorm.DB, ws, caseID uuid.UUID, alerts []AgentCaseAlert) (map[string][]AgentCaseAlert, error) {
	byAlert := map[uuid.UUID]AgentCaseAlert{}
	for _, a := range alerts {
		byAlert[a.ID] = a
	}
	cites := map[string]map[uuid.UUID]bool{}
	add := func(r AgentAlertEventRef, alert uuid.UUID) {
		ev := strings.TrimSpace(r.EventID)
		if _, ok := byAlert[alert]; !ok || ev == "" || r.kind() != AgentCaseEvidenceSourceCloudTrail {
			return
		}
		if cites[ev] == nil {
			cites[ev] = map[uuid.UUID]bool{}
		}
		cites[ev][alert] = true
	}
	for _, a := range alerts {
		var refs []AgentAlertEventRef
		if len(a.Evidence) > 0 && json.Unmarshal(a.Evidence, &refs) == nil {
			for _, r := range refs {
				add(r, a.ID)
			}
		}
	}
	var pins []AgentCaseEvidence
	if err := tx.Raw(`SELECT event_id, alert_id, alert_event_ref FROM agent_case_evidence
	                   WHERE workspace_id = ? AND case_id = ? AND alert_id IS NOT NULL`, ws, caseID).Scan(&pins).Error; err != nil {
		return nil, err
	}
	for _, p := range pins {
		add(p.ref(), *p.AlertID)
	}
	out := map[string][]AgentCaseAlert{}
	for ev, set := range cites {
		for id := range set {
			out[ev] = append(out[ev], byAlert[id])
		}
		sort.Slice(out[ev], func(i, j int) bool { return out[ev][i].ID.String() < out[ev][j].ID.String() })
	}
	return out, nil
}

func agentCaseTimelineEntry(r AgentEvidenceEvent, cites map[string][]AgentCaseAlert) AgentCaseTimelineEntry {
	e := AgentCaseTimelineEntry{AgentEvidenceEvent: r, Result: agentCaseCallResult(r.Outcome, r.ErrorCode),
		HashAlgorithm: agentruntime.RecordHashAlgorithm(r.RecordVersion), Rules: []string{}, AlertIDs: []uuid.UUID{}}
	var rules []string
	for _, a := range cites[r.EventID] {
		rules = append(rules, a.Detection)
		e.AlertIDs = append(e.AlertIDs, a.ID)
	}
	e.Rules = agentCaseSet(rules)
	return e
}

// agentCasePage is which of a case's records to read: up to Limit after the
// cursor, oldest first; EvidenceOnly leaves out what its keys did besides.
type agentCasePage struct {
	At           *time.Time
	ID           uuid.UUID
	Limit        int
	EvidenceOnly bool
}

// readAgentCaseTimeline reads one page of the case's records in a transaction
// under RLS for ws; more reports whether others follow.
func readAgentCaseTimeline(tx *gorm.DB, ws, id uuid.UUID, page agentCasePage) (
	[]AgentCaseTimelineEntry, *AgentCaseTimelineScope, bool, error) {
	sc, _, err := agentCaseScope(tx, ws, id)
	if err != nil {
		return nil, nil, false, err
	}
	out := []AgentCaseTimelineEntry{}
	where, args := agentCaseScopeWhere(sc)
	if page.EvidenceOnly {
		where, args = agentCaseEvidenceWhere(sc)
	}
	if where == "" {
		return out, sc, false, nil
	}
	q := `SELECT ` + agentEvidenceColumns + ` FROM agent_evidence_event WHERE workspace_id = ?` + where
	args = append([]any{ws}, args...)
	if page.At != nil {
		q += ` AND (event_time, id) > (?, ?)`
		args = append(args, *page.At, page.ID)
	}
	q += ` ORDER BY event_time, id LIMIT ?`
	args = append(args, page.Limit+1)
	var rows []AgentEvidenceEvent
	if err := tx.Raw(q, args...).Scan(&rows).Error; err != nil {
		return nil, nil, false, err
	}
	more := len(rows) > page.Limit
	if more {
		rows = rows[:page.Limit]
	}
	cites := sc.cites
	pinned := map[uuid.UUID]bool{}
	for _, c := range sc.calls {
		pinned[c.ID] = true
	}
	for _, r := range rows {
		e := agentCaseTimelineEntry(r, cites)
		e.Pinned = pinned[r.ID]
		out = append(out, e)
	}
	return out, sc, more, nil
}

// Timeline is GET /cases/:id/timeline: the case's §5.1 records in the order
// they were made, keyset-paginated (limit 1..500, default 100).
func (s *AgentCaseService) Timeline(ctx context.Context, ws, id uuid.UUID, cursor string, limit int) (
	[]AgentCaseTimelineEntry, *AgentCaseTimelineScope, string, error) {
	return s.readTimeline(ctx, ws, id, cursor, agentCasePage{Limit: limit})
}

// Evidence is Timeline for the case's own calls only (?scope=evidence): what
// its alerts cite and what a person pinned. A case is accounted for from one
// read, however much its keys and sessions did besides.
func (s *AgentCaseService) Evidence(ctx context.Context, ws, id uuid.UUID, cursor string, limit int) (
	[]AgentCaseTimelineEntry, *AgentCaseTimelineScope, string, error) {
	return s.readTimeline(ctx, ws, id, cursor, agentCasePage{Limit: limit, EvidenceOnly: true})
}

func (s *AgentCaseService) readTimeline(ctx context.Context, ws, id uuid.UUID, cursor string, page agentCasePage) (
	[]AgentCaseTimelineEntry, *AgentCaseTimelineScope, string, error) {
	if page.Limit <= 0 {
		page.Limit = agentCaseTimelineDefault
	}
	page.Limit = min(page.Limit, agentCaseTimelineMax)
	if cursor != "" {
		t, i, err := decodeAgentAlertCursor(cursor)
		if err != nil {
			return nil, nil, "", GovBadParam("cursor", "The cursor is not valid.")
		}
		page.At, page.ID = &t, i
	}
	var rows []AgentCaseTimelineEntry
	var sc *AgentCaseTimelineScope
	var more bool
	if err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		var err error
		rows, sc, more, err = readAgentCaseTimeline(tx, ws, id, page)
		return err
	}); err != nil {
		return nil, nil, "", err
	}
	next := ""
	if more && len(rows) > 0 {
		last := rows[len(rows)-1]
		next = encodeAgentAlertCursor(last.EventTime, last.ID)
	}
	return rows, sc, next, nil
}

/* ------------------------------------------------------------------------- */
/*                               Still reachable                              */
/* ------------------------------------------------------------------------- */

// Reach subject states.
const (
	AgentCaseReachConfigured     = "configured_path"
	AgentCaseReachNotInInventory = "not_in_inventory"
	AgentCaseReachUnavailable    = "unavailable"
	AgentCaseReachSessionKey     = "session_key"
)

// AgentCaseReachSubject is one identity or key of the case and what it can
// reach by configured path (C3), or why that is not shown.
type AgentCaseReachSubject struct {
	Kind   string `json:"kind"` // identity | access_key
	Ref    string `json:"ref"`  // the identity's ARN, or the key id
	State  string `json:"state"`
	Reason string `json:"reason"`
	// Identity is the graph identity reach walked from (identity:<uuid>).
	Identity string             `json:"identity"`
	Reach    *igaread.ReachView `json:"reach"`
	// Stops are the active stops on this subject (the case's stops not
	// released, on its identity or, for a key, naming the key).
	Stops []AgentCaseStop `json:"stops"`
}

// AgentCaseReach is GET /cases/:id/reach: "still reachable", by configured
// path, never proven access.
type AgentCaseReach struct {
	CaseID      uuid.UUID               `json:"case_id"`
	Claim       string                  `json:"claim"`
	ClaimText   string                  `json:"claim_text"`
	Subjects    []AgentCaseReachSubject `json:"subjects"`
	ActiveStops []AgentCaseStop         `json:"active_stops"`
	// Truncated: the case names more identities and keys than one reach
	// answer walks (agentCaseReachMaxSubjects).
	Truncated bool `json:"truncated"`
}

// agentCaseStopActive reports whether a stop still acts (not released).
func agentCaseStopActive(s AgentCaseStop) bool {
	return s.ReleasedAt == nil && s.State != "released" && s.State != "failed"
}

type agentCaseReachTarget struct {
	kind, ref string
	identity  uuid.UUID // the graph identity (identity targets)
}

// agentCaseReachTargets lists the case's long-term keys and its identities'
// graph ids (DECISION C5-7), in a transaction under RLS for ws.
func agentCaseReachTargets(tx *gorm.DB, ws, id uuid.UUID) ([]agentCaseReachTarget, []AgentCaseStop, []AgentCaseAlert, error) {
	sc, alerts, err := agentCaseScope(tx, ws, id)
	if err != nil {
		return nil, nil, nil, err
	}
	stops, err := readAgentCaseStops(tx, ws, id, alerts)
	if err != nil {
		return nil, nil, nil, err
	}
	arns := map[string]bool{}
	for _, a := range alerts {
		if a.PrincipalType == "IAMUser" && strings.HasPrefix(a.PrincipalARN, "arn:") {
			arns[a.PrincipalARN] = true
		}
	}
	if where, args := agentCaseScopeWhere(sc); where != "" {
		var rows []struct {
			PrincipalType string
			PrincipalARN  string
			SessionIssuer string
		}
		if err := tx.Raw(`SELECT DISTINCT body->>'principal_type' AS principal_type, body->>'principal_arn' AS principal_arn, session_issuer
		                    FROM agent_evidence_event WHERE workspace_id = ?`+where+` LIMIT 100`,
			append([]any{ws}, args...)...).Scan(&rows).Error; err != nil {
			return nil, nil, nil, err
		}
		for _, r := range rows {
			switch {
			case r.SessionIssuer != "":
				arns[r.SessionIssuer] = true
			case r.PrincipalType == "IAMUser" && r.PrincipalARN != "":
				arns[r.PrincipalARN] = true
			}
		}
	}
	for _, s := range sc.Sessions {
		arns[s.Issuer] = true
	}
	var targets []agentCaseReachTarget
	list := make([]string, 0, len(arns))
	for a := range arns {
		list = append(list, a)
	}
	sort.Strings(list)
	for _, arn := range list {
		var ids []uuid.UUID
		// The graph identity through IGA's own model: cases are SecOps code
		// and name no IGA table in SQL (scripts/ci-iga-isolation-check.sh).
		if err := tx.Model(&models.IGAIdentityAccount{}).
			Where("workspace_id = ? AND provider = 'aws' AND source_key = ?", ws, igagraph.IdentityARNKey(arn)).
			Order("(lifecycle = 'active') DESC, last_seen_at DESC").Limit(1).
			Pluck("id", &ids).Error; err != nil {
			return nil, nil, nil, err
		}
		t := agentCaseReachTarget{kind: "identity", ref: arn}
		if len(ids) == 1 {
			t.identity = ids[0]
		}
		targets = append(targets, t)
	}
	for _, k := range sc.AccessKeys {
		targets = append(targets, agentCaseReachTarget{kind: "access_key", ref: k})
	}
	return orderAgentCaseReachTargets(targets), stops, alerts, nil
}

// orderAgentCaseReachTargets puts what reach can walk first: long-term keys
// (a key walks its user, which is then not walked twice), then identities,
// then temporary session keys (whose reach is their role's, shown under the
// role). The answer walks at most
// agentCaseReachMaxSubjects: a case citing many session keys of one role
// must not cut the role itself off (AS-530: a Lambda's 50 session keys hid
// its role, and the console read "no matching identity").
func orderAgentCaseReachTargets(targets []agentCaseReachTarget) []agentCaseReachTarget {
	rank := func(t agentCaseReachTarget) int {
		switch {
		case t.kind == "access_key" && strings.HasPrefix(t.ref, "AKIA"):
			return 0
		case t.kind == "identity":
			return 1
		default:
			return 2
		}
	}
	sort.SliceStable(targets, func(i, j int) bool { return rank(targets[i]) < rank(targets[j]) })
	return targets
}

// Reach is GET /cases/:id/reach: C3 reach (configured path) for the case's
// long-term keys and identities, with the stops still active on them.
// Another workspace's case is 404.
func (s *AgentCaseService) Reach(ctx context.Context, ws, id uuid.UUID) (*AgentCaseReach, error) {
	var targets []agentCaseReachTarget
	var stops []AgentCaseStop
	var alerts []AgentCaseAlert
	if err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		var err error
		targets, stops, alerts, err = agentCaseReachTargets(tx, ws, id)
		return err
	}); err != nil {
		return nil, err
	}
	out := &AgentCaseReach{CaseID: id, Claim: igaread.ReachClaim, ClaimText: igaread.ReachClaimText,
		Subjects: []AgentCaseReachSubject{}, ActiveStops: []AgentCaseStop{}}
	for _, st := range stops {
		if agentCaseStopActive(st) {
			out.ActiveStops = append(out.ActiveStops, st)
		}
	}
	if len(targets) > agentCaseReachMaxSubjects {
		targets, out.Truncated = targets[:agentCaseReachMaxSubjects], true
	}
	// Identities whose ARN the case's alerts name, by ARN (their alert
	// identity ids are the stops' identity ids).
	alertIdentityByARN := map[string]map[uuid.UUID]bool{}
	for _, a := range alerts {
		if alertIdentityByARN[a.PrincipalARN] == nil {
			alertIdentityByARN[a.PrincipalARN] = map[uuid.UUID]bool{}
		}
		alertIdentityByARN[a.PrincipalARN][a.IdentityID] = true
	}
	reached := map[string]bool{} // graph identity refs already walked through a key
	for _, t := range targets {
		sub := AgentCaseReachSubject{Kind: t.kind, Ref: t.ref, Stops: []AgentCaseStop{}}
		var view *igaread.ReachView
		var err error
		switch {
		case t.kind == "access_key" && !strings.HasPrefix(t.ref, "AKIA"):
			sub.State, sub.Reason = AgentCaseReachSessionKey,
				"A temporary session key: what it reaches is its role's, listed under the role."
		case t.kind == "access_key":
			// TENANT-EXEMPT: not a statement here: C3's reach reads one published graph snapshot under RLS for ws (igaread.Reader.Read).
			view, err = AccessKeyReach(ctx, s.db, ws, t.ref, igaread.ReachOptions{})
		case t.identity == uuid.Nil:
			sub.State, sub.Reason = AgentCaseReachNotInInventory, "The published graph holds no identity with this ARN."
		case reached[igaread.R(igaread.RefIdentity, t.identity)]:
			continue // already walked through its key
		default:
			// TENANT-EXEMPT: not a statement here: C3's reach reads one published graph snapshot under RLS for ws (igaread.Reader.Read).
			view, err = IdentityReach(ctx, s.db, ws, t.identity, igaread.ReachOptions{})
		}
		var ge *igaread.Error
		switch {
		case err != nil && !errors.As(err, &ge):
			return nil, err
		case err != nil && ge.Status == 404:
			sub.State, sub.Reason = AgentCaseReachNotInInventory, "AuthSec has not inventoried this "+strings.ReplaceAll(t.kind, "_", " ")+"."
		case err != nil:
			sub.State, sub.Reason = AgentCaseReachUnavailable, ge.Message
		case view != nil:
			sub.State, sub.Reach = AgentCaseReachConfigured, view
			sub.Identity = view.Identity.Ref
			reached[view.Identity.Ref] = true
		}
		for _, st := range out.ActiveStops {
			switch {
			case t.kind == "access_key" && st.Level == "key" && st.Target == t.ref:
				sub.Stops = append(sub.Stops, st)
			case t.kind == "identity" && (st.IdentityARN == t.ref || alertIdentityByARN[t.ref][st.IdentityID]):
				sub.Stops = append(sub.Stops, st)
			}
		}
		out.Subjects = append(out.Subjects, sub)
	}
	return out, nil
}
