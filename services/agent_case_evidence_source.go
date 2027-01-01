package services

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"
)

/* agent_case_evidence_source.go: what kind of record a case's evidence is, and
   the reader of each kind that is not an API call.

   An alert's references name API calls, GuardDuty findings, usage records (a
   provider key or workload in one minute) and silent event sources. Pins made
   before this file call all of them "cloudtrail". The reference itself always
   said which it was, so the kind is read from it and a stored pin is never
   rewritten: AgentCaseEvidence.Source stays as recorded, Kind is what it is. */

const (
	// AgentCaseEvidenceSourceUsage is a model_usage_reconciliation row.
	AgentCaseEvidenceSourceUsage = "usage_reconciliation"
	// AgentCaseEvidenceSourceGuardDuty is an agent_guardduty_finding row.
	AgentCaseEvidenceSourceGuardDuty = "guardduty"
	// AgentCaseEvidenceSourceHealth is a silent event source: the reference is
	// all there is of it.
	AgentCaseEvidenceSourceHealth = "source_health"
)

// kind is the evidence kind r names. The identifiers cannot collide: a
// CloudTrail event id is a UUID.
func (r AgentAlertEventRef) kind() string {
	switch {
	case r.Source == AgentCaseEvidenceSourceUsage:
		return AgentCaseEvidenceSourceUsage
	case strings.HasPrefix(r.EventID, "guardduty:"):
		return AgentCaseEvidenceSourceGuardDuty
	case strings.TrimSpace(r.EventID) == "" && r.Name == "source_silent":
		return AgentCaseEvidenceSourceHealth
	}
	return AgentCaseEvidenceSourceCloudTrail
}

// agentCaseCitedCallSQL holds for a row of agentCaseCitedSQL (cited) that names
// an API call: AgentAlertEventRef.kind over the identifier alone.
const agentCaseCitedCallSQL = `(COALESCE(cited.event_id, '') <> '' AND cited.event_id NOT LIKE 'usage:%' AND cited.event_id NOT LIKE 'guardduty:%')`

func usageEvidenceID(provider, keyRef string, minute time.Time) string {
	return "usage:" + provider + ":" + keyRef + ":" + minute.UTC().Format(time.RFC3339)
}

// usageEvidenceIDSQL is usageEvidenceID of model_usage_reconciliation row r,
// cut as a pin's event_id is.
const usageEvidenceIDSQL = `left('usage:' || r.provider || ':' || r.key_ref || ':' || to_char(r.minute AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'), 256)`

// usageCitedByCaseSQL holds for a usage record a case rests on: pinned (under
// either label) or cited by one of its alerts now. It outlives retention.
const usageCitedByCaseSQL = `(EXISTS (SELECT 1 FROM agent_case_evidence p
	                WHERE p.workspace_id = r.workspace_id AND p.source IN ('` + AgentCaseEvidenceSourceUsage + `', '` + AgentCaseEvidenceSourceCloudTrail + `')
	                  AND p.event_id = ` + usageEvidenceIDSQL + `)
	OR EXISTS (SELECT 1 FROM agent_case_alert ca JOIN agent_alert a ON a.workspace_id = ca.workspace_id AND a.id = ca.alert_id
	                WHERE ca.workspace_id = r.workspace_id AND ca.alert_id = r.alert_id
	                  AND a.evidence @> jsonb_build_array(jsonb_build_object('event_id', ` + usageEvidenceIDSQL + `))))`

// The state of a cited record that is not an API call.
const (
	AgentCaseRecordHeld        = "held"        // stored as it was cited
	AgentCaseRecordUpdated     = "updated"     // stored, but it says something else now than when it was cited
	AgentCaseRecordExpired     = "expired"     // older than its retention and no longer stored
	AgentCaseRecordMissing     = "missing"     // should be stored and is not
	AgentCaseRecordUnavailable = "unavailable" // its store cannot be read on this deployment
	AgentCaseRecordReference   = "reference"   // the reference is the whole record
)

// AgentCaseRecord is one thing the case's alerts cite that is not an API call.
type AgentCaseRecord struct {
	Kind     string      `json:"kind"`
	EventID  string      `json:"event_id"`
	Time     time.Time   `json:"time"`
	AlertIDs []uuid.UUID `json:"alert_ids"`
	// CitedAs and Detail are what the alert recorded.
	CitedAs string                  `json:"cited_as"`
	Detail  string                  `json:"detail"`
	State   string                  `json:"state"`
	Usage   *UsageReconciliationRow `json:"usage,omitempty"`
	Finding *GuardDutyFindingRow    `json:"finding,omitempty"`
}

// AgentCaseAlertTotals is how one alert's numbers relate. Occurrences is how
// often its rule fired: a rule can fire once on ten calls, or 185 times and
// keep 50 references.
type AgentCaseAlertTotals struct {
	AlertID     uuid.UUID `json:"alert_id"`
	Occurrences int       `json:"occurrences"`
	Citations   int       `json:"citations"`
	// LimitReached: the alert keeps no more references than it has. It holds
	// the first KeptFirst and the latest KeptLatest; those between are not
	// cited, and lie after OmittedAfter and before OmittedBefore.
	LimitReached  bool       `json:"limit_reached"`
	KeptFirst     int        `json:"kept_first"`
	KeptLatest    int        `json:"kept_latest"`
	OmittedAfter  *time.Time `json:"omitted_after,omitempty"`
	OmittedBefore *time.Time `json:"omitted_before,omitempty"`
}

// AgentCaseEvidenceTotals keeps apart numbers that look alike. What the case's
// keys did besides (the timeline, impact) is none of them.
type AgentCaseEvidenceTotals struct {
	// Citations counts a call once for each alert citing it; Calls and Records
	// count it once.
	Citations int `json:"citations"`
	Calls     int `json:"calls"`
	// CallsHeld of Calls are in the evidence store; the rest expired or were
	// never kept.
	CallsHeld int                    `json:"calls_held"`
	Records   int                    `json:"records"`
	Alerts    []AgentCaseAlertTotals `json:"alerts"`
}

// agentCaseReferences is everything a case cites, once each.
type agentCaseReferences struct {
	calls   map[string]bool // API calls, by event id
	records []*AgentCaseRecord
	refs    []AgentAlertEventRef // records' references, same order
	totals  AgentCaseEvidenceTotals
}

// agentCaseReferencesOf reads the references the alerts hold now and those
// pinned, which outlive trimming.
func agentCaseReferencesOf(alerts []AgentCaseAlert, pins []AgentCaseEvidence) *agentCaseReferences {
	out := &agentCaseReferences{calls: map[string]bool{}, totals: AgentCaseEvidenceTotals{Alerts: []AgentCaseAlertTotals{}}}
	byID := map[string]int{}
	cited := map[uuid.UUID]map[string]bool{}
	add := func(r AgentAlertEventRef, alert uuid.UUID) {
		kind, id := r.kind(), strings.TrimSpace(r.EventID)
		key := kind + "\x1f" + id
		if id == "" {
			if kind != AgentCaseEvidenceSourceHealth {
				return
			}
			key += r.Source + "\x1f" + r.Time.UTC().Format(time.RFC3339Nano)
		}
		if set, in := cited[alert]; in {
			if set[key] {
				return
			}
			set[key] = true
			out.totals.Citations++
		}
		if kind == AgentCaseEvidenceSourceCloudTrail {
			out.calls[id] = true
			return
		}
		at, ok := byID[key]
		if !ok {
			at = len(out.records)
			byID[key] = at
			out.records = append(out.records, &AgentCaseRecord{Kind: kind, EventID: id, Time: r.Time.UTC(), AlertIDs: []uuid.UUID{},
				CitedAs: r.Name, Detail: r.Detail})
			out.refs = append(out.refs, r)
		}
		if _, in := cited[alert]; in {
			out.records[at].AlertIDs = append(out.records[at].AlertIDs, alert)
		}
	}
	for _, a := range alerts {
		cited[a.ID] = map[string]bool{}
	}
	for _, a := range alerts {
		refs := agentAlertRefs(a.Evidence)
		for _, r := range refs {
			add(r, a.ID)
		}
		out.totals.Alerts = append(out.totals.Alerts, agentCaseAlertTotalsOf(a.AgentAlert, refs))
	}
	for _, p := range pins {
		var alert uuid.UUID
		if p.AlertID != nil {
			alert = *p.AlertID
		}
		add(p.ref(), alert)
	}
	for i := range out.totals.Alerts {
		t := &out.totals.Alerts[i]
		t.Citations = len(cited[t.AlertID])
	}
	out.totals.Calls, out.totals.Records = len(out.calls), len(out.records)
	return out
}

// ref is the reference a pin copied; a call a person pinned copies none.
func (p AgentCaseEvidence) ref() AgentAlertEventRef {
	var r AgentAlertEventRef
	if len(p.AlertEventRef) > 0 {
		_ = json.Unmarshal(p.AlertEventRef, &r)
	}
	if r.EventID == "" {
		r.EventID = p.EventID
	}
	return r
}

func agentCaseAlertTotalsOf(a AgentAlert, refs []AgentAlertEventRef) AgentCaseAlertTotals {
	t := AgentCaseAlertTotals{AlertID: a.ID, Occurrences: a.EventCount, KeptFirst: agentAlertEvidenceHead, KeptLatest: agentAlertEvidenceTail}
	limit := agentAlertEvidenceHead + agentAlertEvidenceTail
	usage := len(refs) > 0 && refs[0].kind() == AgentCaseEvidenceSourceUsage
	if usage { // raiseUsageAlert stops adding at the limit
		t.KeptFirst, t.KeptLatest = usageAlertEvidenceMax, 0
		limit = usageAlertEvidenceMax
	}
	t.LimitReached = len(refs) >= limit
	switch {
	// At the limit and no match past what is cited: whether a call was left
	// out isn't known (one match can rest on several calls), so no range is.
	case !t.LimitReached || int(a.EventCount) <= len(refs):
	case usage:
		t.OmittedAfter = &refs[len(refs)-1].Time
	default:
		t.OmittedAfter, t.OmittedBefore = &refs[agentAlertEvidenceHead-1].Time, &refs[agentAlertEvidenceHead].Time
	}
	return t
}

// readAgentCaseReferences resolves what a case cites: each kind by its own
// reader, in ws alone. now decides whether an absent record has expired.
func readAgentCaseReferences(tx *gorm.DB, ws uuid.UUID, alerts []AgentCaseAlert, pins []AgentCaseEvidence, now time.Time) (
	[]AgentCaseRecord, *AgentCaseEvidenceTotals, error) {
	c := agentCaseReferencesOf(alerts, pins)
	if err := c.readUsage(tx, ws, now); err != nil {
		return nil, nil, err
	}
	if err := c.readFindings(tx, ws); err != nil {
		return nil, nil, err
	}
	if err := c.countHeld(tx, ws); err != nil {
		return nil, nil, err
	}
	out := make([]AgentCaseRecord, 0, len(c.records))
	for _, r := range c.records {
		if r.Kind == AgentCaseEvidenceSourceHealth {
			r.State = AgentCaseRecordReference
		}
		out = append(out, *r)
	}
	slices.SortStableFunc(out, func(a, b AgentCaseRecord) int { return a.Time.Compare(b.Time) })
	return out, &c.totals, nil
}

// of lists the indexes of c's records of one kind.
func (c *agentCaseReferences) of(kind string) []int {
	var out []int
	for i, r := range c.records {
		if r.Kind == kind {
			out = append(out, i)
		}
	}
	return out
}

func (c *agentCaseReferences) countHeld(tx *gorm.DB, ws uuid.UUID) error {
	if len(c.calls) == 0 {
		return nil
	}
	if ok, _ := AgentEvidenceStatus(tx); !ok {
		return nil
	}
	ids := make([]string, 0, len(c.calls))
	for id := range c.calls {
		ids = append(ids, id)
	}
	return tx.Raw(`SELECT count(DISTINCT event_id) FROM agent_evidence_event
	                WHERE workspace_id = ? AND provider IN ('aws', 'azure', 'gcp', 'k8s', 'gateway') AND event_id = ANY(?::text[])`,
		ws, pq.StringArray(ids)).Scan(&c.totals.CallsHeld).Error
}

// usageKeyOf is the provider and key a usage reference names. The key may hold
// colons, so it is what lies between the provider and the minute.
func usageKeyOf(r AgentAlertEventRef) (provider, key string, ok bool) {
	rest, ok := strings.CutPrefix(r.EventID, "usage:")
	if !ok {
		return "", "", false
	}
	if provider, rest, ok = strings.Cut(rest, ":"); !ok {
		return "", "", false
	}
	for _, at := range []time.Time{r.Time.UTC(), r.Time} {
		if key, ok = strings.CutSuffix(rest, at.Format(time.RFC3339)); ok {
			return provider, strings.TrimSuffix(key, ":"), true
		}
	}
	return "", "", false
}

// usageRowsOf is the usage record each of refs cites, by the reference's event
// id; one that isn't held, or isn't of a usage record, has none.
func usageRowsOf(tx *gorm.DB, ws uuid.UUID, refs []AgentAlertEventRef) (map[string]*UsageReconciliationRow, error) {
	var providers, keys, minutes []string
	cited := map[string][]string{} // event ids, by the id of the row they name
	for _, r := range refs {
		if p, k, ok := usageKeyOf(r); ok {
			k = truncate(k, 200)
			providers, keys, minutes = append(providers, p), append(keys, k), append(minutes, r.Time.UTC().Format(time.RFC3339))
			row := usageEvidenceID(p, k, r.Time.UTC())
			cited[row] = append(cited[row], r.EventID)
		}
	}
	held := map[string]*UsageReconciliationRow{}
	if len(providers) == 0 || !tx.Migrator().HasTable("model_usage_reconciliation") {
		return held, nil
	}
	var rows []UsageReconciliationRow
	if err := tx.Raw(`SELECT r.id, r.provider, r.key_ref, r.connection_id, r.minute, r.label, r.gateway_calls, r.provider_requests,
	                         r.input_tokens, r.output_tokens, r.dns_lookups, r.flow_bytes, r.workload_ids::text AS workload_ids,
	                         r.evidence::text AS evidence, r.alert_id
	                    FROM model_usage_reconciliation r
	                    JOIN (SELECT DISTINCT * FROM unnest(?::text[], ?::text[], ?::text[])) AS c(provider, key_ref, minute)
	                      ON c.provider = r.provider AND c.key_ref = r.key_ref AND c.minute::timestamptz = r.minute
	                   WHERE r.workspace_id = ?`,
		pq.StringArray(providers), pq.StringArray(keys), pq.StringArray(minutes), ws).Scan(&rows).Error; err != nil {
		return nil, err
	}
	for i := range rows {
		for _, id := range cited[usageEvidenceID(rows[i].Provider, rows[i].KeyRef, rows[i].Minute)] {
			held[id] = &rows[i]
		}
	}
	return held, nil
}

func (c *agentCaseReferences) readUsage(tx *gorm.DB, ws uuid.UUID, now time.Time) error {
	at := c.of(AgentCaseEvidenceSourceUsage)
	if len(at) == 0 {
		return nil
	}
	if !tx.Migrator().HasTable("model_usage_reconciliation") {
		for _, i := range at {
			c.records[i].State = AgentCaseRecordUnavailable
		}
		return nil
	}
	refs := make([]AgentAlertEventRef, 0, len(at))
	for _, i := range at {
		refs = append(refs, c.refs[i])
	}
	held, err := usageRowsOf(tx, ws, refs)
	if err != nil {
		return err
	}
	for _, i := range at {
		r := c.records[i]
		switch row := held[c.refs[i].EventID]; {
		case row != nil:
			r.Usage, r.State = row, AgentCaseRecordHeld
			if row.Label != r.CitedAs {
				r.State = AgentCaseRecordUpdated
			}
		case r.Time.Before(now.Add(-usageMinuteRetention)):
			r.State = AgentCaseRecordExpired
		default:
			r.State = AgentCaseRecordMissing
		}
	}
	return nil
}

// readFindings: one row per finding holds GuardDuty's latest update of it.
func (c *agentCaseReferences) readFindings(tx *gorm.DB, ws uuid.UUID) error {
	at := c.of(AgentCaseEvidenceSourceGuardDuty)
	if len(at) == 0 {
		return nil
	}
	if !tx.Migrator().HasTable("agent_guardduty_finding") {
		for _, i := range at {
			c.records[i].State = AgentCaseRecordUnavailable
		}
		return nil
	}
	idOf := func(r *AgentCaseRecord) string { // guardduty:<finding id>:<updated at>
		id, _, _ := strings.Cut(strings.TrimPrefix(r.EventID, "guardduty:"), ":")
		return id
	}
	var ids []string
	for _, i := range at {
		ids = append(ids, idOf(c.records[i]))
	}
	var rows []GuardDutyFindingRow
	if err := tx.Raw(`SELECT `+guardDutyColumnsOf(tx)+` FROM agent_guardduty_finding WHERE workspace_id = ? AND finding_id = ANY(?::text[])`,
		ws, pq.StringArray(ids)).Scan(&rows).Error; err != nil {
		return err
	}
	held := map[string]*GuardDutyFindingRow{}
	for i := range rows {
		held[rows[i].FindingID] = &rows[i]
	}
	for _, i := range at {
		r := c.records[i]
		row := held[idOf(r)]
		if row == nil {
			r.State = AgentCaseRecordMissing
			continue
		}
		r.Finding, r.State = row, AgentCaseRecordHeld
		if row.AWSUpdatedAt.Sub(r.Time).Abs() >= time.Millisecond {
			r.State = AgentCaseRecordUpdated
		}
	}
	return nil
}
