package services

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	"github.com/authsec-ai/authsec/models"
)

/* agent_runtime_credential_findings.go: two findings about IAM users'
   long-term access keys (SPEC-agent-runtime-visibility.md §5.5), drafted by
   the inference pass (applyFindings) for EVERY IAM user of the connector, AI
   workload or not, and resolved by it like the other inference kinds:

     orphaned_machine_identity -- an IAM user with at least one active access
         key (cloud_secret), no console password (the newest credential-report
         observation of the user, cloud_observation surface
         iam_credential_report, says password_enabled false; with none the
         password is unknown and nothing is raised) and no tag whose key
         contains "owner", case-insensitive (cloud_identity attrs.tags).
         Severity high when the user made model calls in the evaluation
         window, else medium.
     user_key_in_workload -- a long-term key (AKIA..., userIdentity type
         IAMUser) whose CloudTrail records in the evaluation window, as the
         evidence store keeps them (agent_evidence_event: every event of the
         connector, from the scan poll, the stream and backfills), show it
         running inside AWS compute (workloadHint). Severity high when the
         user also has a console password (a person's key) or made model
         calls in the window, else medium.

   Both are posture facts read from tags, the credential report and
   CloudTrail. Ownership management is off by decision (2026-10-13: the
   workspace admin owns everything): "no owner" is the absence of an owner
   TAG, and neither finding asks, assigns or routes to anyone.

   Never claimed: which secrets hold a key or who may read them (AuthSec
   never reads a secret value, so a key pasted into a secret cannot be traced
   to it), and where a key ran beyond the hints its records carry. */

// The two kinds.
const (
	FindingOrphanedMachineIdentity = "orphaned_machine_identity"
	FindingUserKeyInWorkload       = "user_key_in_workload"
)

// Where a key's calls show it ran (workload_hints[].family).
const (
	keyHintLambda     = "aws_lambda"
	keyHintECSFargate = "aws_ecs_fargate"
	keyHintECS        = "aws_ecs"
	keyHintAgentCore  = "bedrock_agentcore"
	keyHintAWSService = "aws_service"
)

const (
	// maxKeyCallGroups caps the (user, key, user agent, source) groups one
	// pass reads.
	maxKeyCallGroups = 5000
	// maxKeyHintSamples caps the user-agent families and sources a hint lists.
	maxKeyHintSamples = 5
	// keyNotTraced is said wherever a key's storage could be asked about.
	keyNotTraced = "AuthSec never reads secret values: which secrets hold this key, and who may read them, is not known."
)

// keyWorkloadEvidenceGate: the evidence store with its typed columns (270).
var keyWorkloadEvidenceGate = &agentSchemaGate{head: "270", relations: []string{"agent_evidence_event"},
	columns: [][2]string{{"agent_evidence_event", "access_key_id"}, {"agent_evidence_event", "user_agent"},
		{"agent_evidence_event", "source_ip"}}}

// credentialFindings is what the pass drafted, and whether the key-in-workload
// evidence could be read (if not, open findings of that kind stay open).
type credentialFindings struct {
	drafts                []findingDraft
	workloadEvidenceKnown bool
}

// workloadHint is the AWS compute a call's user agent or source names, "" for
// none: the SDK's execution-environment token (AWS_EXECUTION_ENV:
// exec-env/AWS_Lambda_<runtime>, exec-env/AWS_ECS_FARGATE, exec-env/AWS_ECS_EC2),
// a bedrock-agentcore product or execution-environment token (UNVERIFIED
// against a lab record; the SDK's api/ token and the CLI's command/ token name
// the API called, not where the caller runs, and are not hints), or a source
// address that is an AWS service name on a call no service made on the
// caller's behalf (invokedBy empty). Pure.
func workloadHint(userAgent, sourceIP, invokedBy string) string {
	for _, tok := range strings.Fields(strings.ToLower(userAgent)) {
		switch {
		case strings.HasPrefix(tok, "exec-env/aws_lambda"):
			return keyHintLambda
		case strings.HasPrefix(tok, "exec-env/aws_ecs_fargate"):
			return keyHintECSFargate
		case strings.HasPrefix(tok, "exec-env/aws_ecs"):
			return keyHintECS
		case strings.HasPrefix(tok, "exec-env/") && strings.Contains(tok, "agentcore"),
			strings.HasPrefix(tok, "bedrock-agentcore") && !strings.Contains(tok, "toolkit"):
			return keyHintAgentCore
		}
	}
	src := strings.ToLower(strings.TrimSpace(sourceIP))
	if strings.TrimSpace(invokedBy) == "" && strings.HasSuffix(src, ".amazonaws.com") {
		return keyHintAWSService
	}
	return ""
}

// ownerTag is the first tag key (sorted) naming an owner, "" when none. Pure.
func ownerTag(tags map[string]string) string {
	keys := make([]string, 0, len(tags))
	for k := range tags {
		if strings.Contains(strings.ToLower(k), "owner") {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		return ""
	}
	return keys[0]
}

// agentRuntimeWindowStart is the first instant of the evaluation window: the
// start of the UTC day AgentRuntimeWindowDays-1 days ago, as windowedUsage
// counts it.
func agentRuntimeWindowStart(now time.Time) time.Time {
	d := now.UTC().AddDate(0, 0, -(AgentRuntimeWindowDays - 1))
	return time.Date(d.Year(), d.Month(), d.Day(), 0, 0, 0, 0, time.UTC)
}

// passwordState is a user's console password as the newest credential report
// observation states it.
type passwordState struct {
	Enabled  bool
	LastUsed *time.Time
	At       time.Time
}

// loadPasswordStates reads the newest credential-report observation of each
// user (the IAM scan records one per user, iam:GetCredentialReport). A user
// with none, or one that does not state password_enabled, is absent: unknown.
func loadPasswordStates(tx *gorm.DB, ws, conn uuid.UUID, ids []uuid.UUID) (map[uuid.UUID]passwordState, error) {
	out := map[uuid.UUID]passwordState{}
	if len(ids) == 0 {
		return out, nil
	}
	var rows []struct {
		IdentityID     uuid.UUID
		SanitizedFacts json.RawMessage
		At             time.Time
	}
	if err := tx.Raw(`SELECT DISTINCT ON (identity_id) identity_id, sanitized_facts,
	        COALESCE(last_confirmed_at, observed_at) AS at
	    FROM cloud_observation
	   WHERE workspace_id = ? AND connector_id = ? AND surface = ? AND identity_id IN ?
	   ORDER BY identity_id, COALESCE(last_confirmed_at, observed_at) DESC, observed_at DESC`,
		ws, conn, models.SurfaceIAMCredentialReport, ids).Scan(&rows).Error; err != nil {
		return nil, fmt.Errorf("read credential report: %w", err)
	}
	for _, r := range rows {
		var facts struct {
			PasswordEnabled  *bool      `json:"password_enabled"`
			PasswordLastUsed *time.Time `json:"password_last_used"`
		}
		if json.Unmarshal(r.SanitizedFacts, &facts) != nil || facts.PasswordEnabled == nil {
			continue
		}
		out[r.IdentityID] = passwordState{Enabled: *facts.PasswordEnabled, LastUsed: facts.PasswordLastUsed, At: r.At}
	}
	return out, nil
}

// keyCallGroup is one (user, key, user agent, source) of a long-term key's
// stored records in the window.
type keyCallGroup struct {
	Principal   string
	AccessKeyID string
	UserAgent   string
	SourceIP    string
	InvokedBy   string
	Events      int
	Succeeded   int
	FirstSeen   time.Time
	LastSeen    time.Time
}

// loadKeyCallGroups reads the window's records of long-term IAM user keys
// that could carry a workload hint (workloadHint decides). The key range and
// "<> ”" let it walk the evidence-by-key index (270) over AKIA keys only; it
// runs after every scan and at most once a minute per connector on the stream
// (agent_runtime_live.go).
func loadKeyCallGroups(tx *gorm.DB, ws, conn uuid.UUID, from, now time.Time) ([]keyCallGroup, error) {
	var rows []keyCallGroup
	if err := tx.Raw(`SELECT principal, access_key_id, user_agent, source_ip,
	        COALESCE(body->>'invoked_by', '') AS invoked_by, count(*) AS events,
	        count(*) FILTER (WHERE outcome = 'success') AS succeeded,
	        min(event_time) AS first_seen, max(event_time) AS last_seen
	    FROM agent_evidence_event
	   WHERE workspace_id = ? AND access_key_id <> '' AND access_key_id >= 'AKIA' AND access_key_id < 'AKIB'
	     AND access_key_id LIKE 'AKIA%' AND event_time >= ? AND event_time <= ?
	     AND connector_id = ? AND provider = 'aws' AND principal_kind = 'IAMUser'
	     AND (user_agent ILIKE '%exec-env/%' OR user_agent ILIKE '%agentcore%' OR source_ip ILIKE '%.amazonaws.com')
	   GROUP BY principal, access_key_id, user_agent, source_ip, COALESCE(body->>'invoked_by', '')
	   ORDER BY principal, access_key_id, max(event_time) DESC
	   LIMIT ?`, ws, from, now.Add(time.Hour), conn, maxKeyCallGroups).Scan(&rows).Error; err != nil {
		return nil, fmt.Errorf("read key records: %w", err)
	}
	return rows, nil
}

// keyHint is one kind of AWS compute a user's keys ran in.
type keyHint struct {
	Family    string
	Keys      []string
	Events    int
	Succeeded int
	FirstSeen time.Time
	LastSeen  time.Time
	UAs       []string
	Sources   []string
}

func (h *keyHint) add(g keyCallGroup) {
	h.Keys = arAppendUnique(h.Keys, g.AccessKeyID)
	h.Events += g.Events
	h.Succeeded += g.Succeeded
	if h.FirstSeen.IsZero() || g.FirstSeen.Before(h.FirstSeen) {
		h.FirstSeen = g.FirstSeen
	}
	if g.LastSeen.After(h.LastSeen) {
		h.LastSeen = g.LastSeen
	}
	if f := detect.UAFamily(g.UserAgent); f != "" && len(h.UAs) < maxKeyHintSamples {
		h.UAs = arAppendUnique(h.UAs, f)
	}
	if g.SourceIP != "" && len(h.Sources) < maxKeyHintSamples {
		h.Sources = arAppendUnique(h.Sources, g.SourceIP)
	}
}

func (h *keyHint) facts() map[string]any {
	sort.Strings(h.Keys)
	return map[string]any{"family": h.Family, "access_key_ids": h.Keys, "events": h.Events, "succeeded": h.Succeeded,
		"first_seen": h.FirstSeen.UTC(), "last_seen": h.LastSeen.UTC(),
		"user_agent_families": nonNilStrings(h.UAs), "sources": nonNilStrings(h.Sources)}
}

// keyHintsByUser folds the groups into each user's hints, by user ARN, in
// family order. Pure.
func keyHintsByUser(groups []keyCallGroup) map[string][]*keyHint {
	by := map[string]map[string]*keyHint{}
	for _, g := range groups {
		fam := workloadHint(g.UserAgent, g.SourceIP, g.InvokedBy)
		if fam == "" || g.Principal == "" {
			continue
		}
		if by[g.Principal] == nil {
			by[g.Principal] = map[string]*keyHint{}
		}
		h := by[g.Principal][fam]
		if h == nil {
			h = &keyHint{Family: fam}
			by[g.Principal][fam] = h
		}
		h.add(g)
	}
	out := map[string][]*keyHint{}
	for p, fams := range by {
		for _, h := range fams {
			out[p] = append(out[p], h)
		}
		sort.Slice(out[p], func(i, j int) bool { return out[p][i].Family < out[p][j].Family })
	}
	return out
}

// credentialFindingDrafts drafts both kinds for the connector's IAM users.
func credentialFindingDrafts(tx *gorm.DB, ws, conn uuid.UUID, ais []*AIWorkload, now time.Time) (credentialFindings, error) {
	var res credentialFindings
	var users []*arIdentity
	if err := tx.Table("cloud_identity").Select("id, connector_id, kind, native_id, name, attrs").
		Where("workspace_id = ? AND connector_id = ? AND kind = ?", ws, conn, models.CloudIdentityIAMUser).
		Order("native_id").Scan(&users).Error; err != nil {
		return res, fmt.Errorf("read users: %w", err)
	}
	ids := make([]uuid.UUID, 0, len(users))
	for _, u := range users {
		ids = append(ids, u.ID)
	}
	keys, err := loadAccessKeys(tx, ws, ids)
	if err != nil {
		return res, err
	}
	passwords, err := loadPasswordStates(tx, ws, conn, ids)
	if err != nil {
		return res, err
	}
	hints := map[string][]*keyHint{}
	if ok, _ := keyWorkloadEvidenceGate.status(tx); ok {
		res.workloadEvidenceKnown = true
		groups, err := loadKeyCallGroups(tx, ws, conn, agentRuntimeWindowStart(now), now)
		if err != nil {
			return res, err
		}
		hints = keyHintsByUser(groups)
	}
	aiBy := map[uuid.UUID]*AIWorkload{}
	for _, ai := range ais {
		if isAIWorkload(ai.win) {
			aiBy[ai.Identity.ID] = ai
		}
	}
	for _, u := range users {
		pw, pwKnown := passwords[u.ID]
		in := userKeyInput{user: u, keys: keys[u.ID], ai: aiBy[u.ID], hints: hints[u.NativeID]}
		if pwKnown {
			in.password = &pw
		}
		if d, ok := userKeyInWorkloadDraft(in, agentRuntimeWindowStart(now), now); ok {
			res.drafts = append(res.drafts, d)
		}
		if d, ok := orphanedMachineIdentityDraft(in, now); ok {
			res.drafts = append(res.drafts, d)
		}
	}
	return res, nil
}

// userKeyInput is what both drafts read about one IAM user.
type userKeyInput struct {
	user     *arIdentity
	keys     []accessKeyRow
	password *passwordState // nil: unknown
	ai       *AIWorkload    // nil: no model calls in the window
	hints    []*keyHint
}

func (in userKeyInput) passwordFacts(ev map[string]any) {
	ev["console_password"] = nil
	ev["password_last_used"] = nil
	ev["credential_report_at"] = nil
	if in.password != nil {
		ev["console_password"] = in.password.Enabled
		ev["password_last_used"] = in.password.LastUsed
		ev["credential_report_at"] = in.password.At
	}
}

// orphanedMachineIdentityDraft: an active key, no console password, no owner
// tag. Pure.
func orphanedMachineIdentityDraft(in userKeyInput, now time.Time) (findingDraft, bool) {
	active := 0
	for _, k := range in.keys {
		if k.active() {
			active++
		}
	}
	ci := models.CloudIdentity{Attrs: in.user.Attrs}
	tags := ci.AWSAttrs().Tags
	if active == 0 || in.password == nil || in.password.Enabled || ownerTag(tags) != "" {
		return findingDraft{}, false
	}
	severity := detect.SeverityMedium
	if in.ai != nil {
		severity = detect.SeverityHigh
	}
	ev := map[string]any{"title": "Machine user with a live key and no owner", "severity": severity,
		"access_keys": accessKeyFacts(in.keys, now), "active_keys": active, "owner_tag": nil,
		"used_by_ai_workload": in.ai != nil, "key_in_workload": len(in.hints) > 0,
		"key_storage": keyNotTraced,
		"basis":       "IAM tags and the credential report. Ownership management is off: no owner is asked for or assigned."}
	in.passwordFacts(ev)
	if in.ai != nil {
		ev["model_calls"] = modelCallFacts(in.ai)
	}
	id := in.user.ID
	return findingDraft{Kind: FindingOrphanedMachineIdentity, SubjectKey: in.user.subjectKey(), IdentityID: &id,
		Subject: identitySubject(in.user), Evidence: ev}, true
}

// userKeyInWorkloadDraft: a long-term key of the user ran inside AWS compute
// in the window. Pure.
func userKeyInWorkloadDraft(in userKeyInput, from, now time.Time) (findingDraft, bool) {
	if len(in.hints) == 0 {
		return findingDraft{}, false
	}
	person := in.password != nil && in.password.Enabled
	severity := detect.SeverityMedium
	if person || in.ai != nil {
		severity = detect.SeverityHigh
	}
	title := "A user's long-term key runs inside a workload"
	if person {
		title = "A person's key runs inside a workload"
	}
	seen := map[string]bool{}
	hints := []map[string]any{}
	var events int
	var first, last time.Time
	for _, h := range in.hints {
		for _, k := range h.Keys {
			seen[k] = true
		}
		events += h.Events
		if first.IsZero() || h.FirstSeen.Before(first) {
			first = h.FirstSeen
		}
		if h.LastSeen.After(last) {
			last = h.LastSeen
		}
		hints = append(hints, h.facts())
	}
	var keys []accessKeyRow
	for _, k := range in.keys {
		if seen[k.NativeID] {
			keys = append(keys, k)
		}
	}
	ev := map[string]any{"title": title, "severity": severity, "person_key": person, "workload_hints": hints,
		"access_keys": accessKeyFacts(keys, now), "events": events, "first_seen": first.UTC(), "last_seen": last.UTC(),
		"window_days": AgentRuntimeWindowDays, "window_from": from, "key_storage": keyNotTraced,
		"basis": "The key's CloudTrail records in the window: their user agent and source address."}
	in.passwordFacts(ev)
	if in.ai != nil {
		ev["model_calls"] = modelCallFacts(in.ai)
	}
	id := in.user.ID
	return findingDraft{Kind: FindingUserKeyInWorkload, SubjectKey: in.user.subjectKey(), IdentityID: &id,
		Subject: identitySubject(in.user), Evidence: ev}, true
}
