package services

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
)

// "Still happening" is attributed by the server (SPEC-authsec-iga-backend.md
// §5.4 item 6, SecOps batch 3 track a4-console). GET /alerts/:id carries an
// "attribution" block (additive; the list does not):
//
//	subject      the key or session the alert is about (C4's session key:
//	             access_key | session | principal | unknown), never a
//	             credential value (an access key id is an identifier)
//	correlation  the alert's case and why it joined it (C5: join strength,
//	             matched indicators, the sentence), and the case's links
//	             with their reason; null when the alert is in no case
//	window       first_seen .. last_seen of the alert
//	coverage     the coverage of that window: the rule's coverage when the
//	             alert opened, every silence of the connector's sources that
//	             overlaps the window (COV-01) and the gap backfills that
//	             refill it; state available | degraded | unavailable (a
//	             state, never a percentage)
//	calls        the subject's calls in the window, counted separately:
//	             succeeded, refused (an authorization denial), failed (any
//	             other error); after_window the same after last_seen up to
//	             now ("still happening"). basis evidence_store (C4's typed
//	             columns of agent_evidence_event, every call of the subject)
//	             or alert_evidence (the alert's cited references only, when
//	             the store or the subject cannot be used; complete false).
//
// DECISION A4-10: the counts are of distinct CloudTrail event ids of the
// subject on the alert's connector in the window, whatever rule they raised;
// "refused" is outcome denied, "failed" outcome error. The subject is never
// widened: a session is its issuer and name (one role's other sessions stay
// out, §8 "Case correlation"), a key is the key.

// Subject kinds.
const (
	AlertSubjectAccessKey = "access_key"
	AlertSubjectSession   = "session"
	AlertSubjectPrincipal = "principal"
	AlertSubjectUnknown   = "unknown"
)

// AgentAlertAttribution is the alert detail's attribution block.
type AgentAlertAttribution struct {
	Subject     AgentAlertSubject        `json:"subject"`
	Correlation *AgentAlertCorrelation   `json:"correlation"`
	Window      AgentAlertWindow         `json:"window"`
	Coverage    AgentAlertWindowCoverage `json:"coverage"`
	Calls       AgentAlertCallCounts     `json:"calls"`
}

// AgentAlertSubject is the attributed key or session.
type AgentAlertSubject struct {
	Kind          string     `json:"kind"`
	SessionKey    string     `json:"session_key"`
	AccessKeyID   *string    `json:"access_key_id"`
	SessionIssuer *string    `json:"session_issuer"`
	SessionName   *string    `json:"session_name"`
	SessionIssued *time.Time `json:"session_issued_at"`
	PrincipalARN  *string    `json:"principal_arn"`
}

// AgentAlertCorrelation is why the alert is in its case.
type AgentAlertCorrelation struct {
	CaseID       uuid.UUID             `json:"case_id"`
	JoinStrength *string               `json:"join_strength"`
	Matched      []string              `json:"matched"`
	Indicators   []string              `json:"indicators"`
	Reason       string                `json:"reason"`
	Links        []AgentAlertCaseLinkR `json:"links"`
}

// AgentAlertCaseLinkR is one link of the alert's case, with its reason.
type AgentAlertCaseLinkR struct {
	OtherCaseID uuid.UUID `json:"other_case_id"`
	Relation    string    `json:"relation"`
	Reason      *string   `json:"reason"`
	Indicators  []string  `json:"indicators"`
}

// AgentAlertWindow is the alert's time window.
type AgentAlertWindow struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
}

// AgentAlertWindowCoverage is the coverage of the window.
type AgentAlertWindowCoverage struct {
	State  string  `json:"state"`
	Reason *string `json:"reason"`
	// AtOpen is the rule's coverage when the alert opened (C4).
	AtOpen   AgentAlertCoverageAt    `json:"at_open"`
	Silences []AgentAlertSilence     `json:"silences"`
	Gaps     []AgentAlertGapBackfill `json:"gaps"`
	Basis    string                  `json:"basis"`
}

// AgentAlertCoverageAt is a coverage state with its reason.
type AgentAlertCoverageAt struct {
	State  string  `json:"state"`
	Reason *string `json:"reason"`
}

// AgentAlertSilence is a silence of a source of the connector overlapping
// the window (its COV-01 alert).
type AgentAlertSilence struct {
	AlertID uuid.UUID  `json:"alert_id"`
	Source  string     `json:"source"`
	From    time.Time  `json:"from"`
	To      *time.Time `json:"to"`
}

// AgentAlertGapBackfill is a gap backfill overlapping the window.
type AgentAlertGapBackfill struct {
	ID    uuid.UUID `json:"id"`
	From  time.Time `json:"from"`
	To    time.Time `json:"to"`
	State string    `json:"state"`
}

// AgentAlertCallCounts are the subject's calls.
type AgentAlertCallCounts struct {
	Succeeded   int64              `json:"succeeded"`
	Refused     int64              `json:"refused"`
	Failed      int64              `json:"failed"`
	Total       int64              `json:"total"`
	AfterWindow *AgentAlertCallSum `json:"after_window"`
	Basis       string             `json:"basis"`
	Complete    bool               `json:"complete"`
}

// AgentAlertCallSum is a count of calls after the window.
type AgentAlertCallSum struct {
	Succeeded int64      `json:"succeeded"`
	Refused   int64      `json:"refused"`
	Failed    int64      `json:"failed"`
	LastAt    *time.Time `json:"last_at"`
}

// Schema the attribution reads beyond the alert (each part degrades on its
// own: a missing part is reported, never a 500).
var (
	attributionEvidenceGate = &agentSchemaGate{head: "270", relations: []string{"agent_evidence_event"},
		columns: [][2]string{{"agent_evidence_event", "access_key_id"}, {"agent_evidence_event", "session_issuer"},
			{"agent_evidence_event", "session_name"}, {"agent_evidence_event", "outcome"}}}
	attributionCasesGate = &agentSchemaGate{head: "285", relations: []string{"agent_case_alert", "agent_case_link"},
		columns: [][2]string{{"agent_case_alert", "join_strength"}, {"agent_case_alert", "matched"},
			{"agent_case_link", "reason"}, {"agent_case_link", "indicators"}}}
	attributionBackfillGate = &agentSchemaGate{head: "251", relations: []string{"agent_trail_backfill"},
		columns: [][2]string{{"agent_trail_backfill", "cause"}}}
)

// AlertSubjectOf parses the alert's attributed subject (pure).
func AlertSubjectOf(a AgentAlert) AgentAlertSubject {
	s := AgentAlertSubject{Kind: AlertSubjectUnknown, SessionKey: a.SessionKey}
	key := strings.TrimSpace(a.SessionKey)
	switch {
	case strings.HasPrefix(key, "key:") && len(key) > 4:
		id := key[4:]
		s.Kind, s.AccessKeyID = AlertSubjectAccessKey, &id
	case strings.HasPrefix(key, "sess:"):
		rest := key[5:]
		at := ""
		if i := strings.LastIndex(rest, "@"); i >= 0 {
			rest, at = rest[:i], rest[i+1:]
		}
		if i := strings.LastIndex(rest, "/"); i > 0 {
			issuer, name := rest[:i], rest[i+1:]
			s.Kind, s.SessionIssuer, s.SessionName = AlertSubjectSession, &issuer, &name
			if t, err := time.Parse(time.RFC3339, at); err == nil {
				t = t.UTC()
				s.SessionIssued = &t
			}
		}
	case strings.HasPrefix(key, "principal:") && len(key) > 10:
		arn := key[10:]
		s.Kind, s.PrincipalARN = AlertSubjectPrincipal, &arn
	case a.AccessKeyID != "":
		id := a.AccessKeyID
		s.Kind, s.AccessKeyID = AlertSubjectAccessKey, &id
	case a.PrincipalARN != "":
		arn := a.PrincipalARN
		s.Kind, s.PrincipalARN = AlertSubjectPrincipal, &arn
	}
	if s.PrincipalARN == nil && a.PrincipalARN != "" {
		arn := a.PrincipalARN
		s.PrincipalARN = &arn
	}
	return s
}

// countsFromRefs counts the alert's own cited references (the fallback).
func countsFromRefs(evidence json.RawMessage) AgentAlertCallCounts {
	var refs []AgentAlertEventRef
	_ = json.Unmarshal(evidence, &refs)
	out := AgentAlertCallCounts{Basis: "alert_evidence"}
	seen := map[string]bool{}
	for _, r := range refs {
		if r.EventID != "" {
			if seen[r.EventID] {
				continue
			}
			seen[r.EventID] = true
		}
		switch {
		case r.Result == "reported":
			continue
		case r.Error == "" && r.Result != "attempted":
			out.Succeeded++
		case refusedErrorCode(r.Error):
			out.Refused++
		default:
			out.Failed++
		}
	}
	out.Total = out.Succeeded + out.Refused + out.Failed
	return out
}

// refusedErrorCode: an error code that is an authorization denial.
func refusedErrorCode(code string) bool {
	c := strings.ToLower(code)
	return strings.Contains(c, "denied") || strings.Contains(c, "unauthorized") || strings.Contains(c, "forbidden")
}

type attrCaseRow struct {
	CaseID       uuid.UUID
	JoinStrength *string
	Matched      pq.StringArray `gorm:"type:text[]"`
	Indicators   pq.StringArray `gorm:"type:text[]"`
	AddedBy      string
}

type attrLinkRow struct {
	OtherCaseID uuid.UUID
	Relation    string
	Reason      *string
	Indicators  pq.StringArray `gorm:"type:text[]"`
}

type attrCountRow struct {
	Succeeded int64
	Refused   int64
	Failed    int64
	LastAt    *time.Time
}

// alertAttribution builds the block inside the detail's workspace
// transaction (tx is under RLS for ws).
func alertAttribution(tx, catalog *gorm.DB, ws uuid.UUID, a AgentAlert, now time.Time) (*AgentAlertAttribution, error) {
	out := &AgentAlertAttribution{
		Subject: AlertSubjectOf(a),
		Window:  AgentAlertWindow{From: a.FirstSeen.UTC(), To: a.LastSeen.UTC()},
	}

	// Correlation (C5).
	if ok, _ := attributionCasesGate.status(catalog); ok {
		var rows []attrCaseRow
		if err := tx.Raw(`SELECT case_id, join_strength, matched, indicators, added_by FROM agent_case_alert
			WHERE workspace_id = ? AND alert_id = ?`, ws, a.ID).Scan(&rows).Error; err != nil {
			return nil, err
		}
		if len(rows) == 1 {
			r := rows[0]
			js := ""
			if r.JoinStrength != nil {
				js = *r.JoinStrength
			}
			corr := &AgentAlertCorrelation{CaseID: r.CaseID, JoinStrength: r.JoinStrength,
				Matched: nonNilStrings(r.Matched), Indicators: nonNilStrings(r.Indicators),
				Reason: AgentCaseMemberWhy(js, r.Matched, r.AddedBy), Links: []AgentAlertCaseLinkR{}}
			var links []attrLinkRow
			if err := tx.Raw(`SELECT CASE WHEN case_id = ? THEN other_case_id ELSE case_id END AS other_case_id, relation, reason, indicators
				FROM agent_case_link WHERE workspace_id = ? AND (case_id = ? OR other_case_id = ?) ORDER BY created_at, id`,
				r.CaseID, ws, r.CaseID, r.CaseID).Scan(&links).Error; err != nil {
				return nil, err
			}
			for _, l := range links {
				corr.Links = append(corr.Links, AgentAlertCaseLinkR{OtherCaseID: l.OtherCaseID, Relation: l.Relation,
					Reason: l.Reason, Indicators: nonNilStrings(l.Indicators)})
			}
			out.Correlation = corr
		}
	}

	// Coverage of the window.
	cov := AgentAlertWindowCoverage{AtOpen: AgentAlertCoverageAt{State: a.CoverageState, Reason: setupStr(a.CoverageReason)},
		Silences: []AgentAlertSilence{}, Gaps: []AgentAlertGapBackfill{}, Basis: "rule_coverage_at_open+source_silences"}
	if cov.AtOpen.State == "" {
		cov.AtOpen.State = "available"
	}
	if a.ConnectorID != uuid.Nil && a.Detection != string(detect.COV01) {
		type silRow struct {
			ID         uuid.UUID
			DedupeKey  string
			FirstSeen  time.Time
			ResolvedAt *time.Time
		}
		var sils []silRow
		if err := tx.Raw(`SELECT id, dedupe_key, first_seen, resolved_at FROM agent_alert
			WHERE workspace_id = ? AND connector_id = ? AND detection = ? AND first_seen <= ?
			  AND (resolved_at IS NULL OR resolved_at >= ?) ORDER BY first_seen, id LIMIT 50`,
			ws, a.ConnectorID, string(detect.COV01), a.LastSeen, a.FirstSeen).Scan(&sils).Error; err != nil {
			return nil, err
		}
		for _, s := range sils {
			cov.Silences = append(cov.Silences, AgentAlertSilence{AlertID: s.ID, Source: s.DedupeKey,
				From: s.FirstSeen.UTC(), To: utcPtr(s.ResolvedAt)})
		}
		if ok, _ := attributionBackfillGate.status(catalog); ok {
			if err := tx.Raw(`SELECT id, window_from AS "from", window_to AS "to", state FROM agent_trail_backfill
				WHERE workspace_id = ? AND connector_id = ? AND cause = 'gap' AND window_from <= ? AND window_to >= ?
				ORDER BY window_from, id LIMIT 50`, ws, a.ConnectorID, a.LastSeen, a.FirstSeen).Scan(&cov.Gaps).Error; err != nil {
				return nil, err
			}
		}
	}
	cov.State, cov.Reason = windowCoverageState(cov)
	out.Coverage = cov

	// Calls of the subject.
	pred, args := alertSubjectPredicate(out.Subject)
	evOK, _ := attributionEvidenceGate.status(catalog)
	if !evOK || pred == "" {
		out.Calls = countsFromRefs(a.Evidence)
		return out, nil
	}
	conn := ""
	base := []any{ws}
	if a.ConnectorID != uuid.Nil {
		conn = " AND connector_id = ?"
		base = append(base, a.ConnectorID)
	}
	q := `SELECT count(DISTINCT event_id) FILTER (WHERE outcome = 'success') AS succeeded,
		         count(DISTINCT event_id) FILTER (WHERE outcome = 'denied')  AS refused,
		         count(DISTINCT event_id) FILTER (WHERE outcome = 'error')   AS failed,
		         max(event_time) AS last_at
		    FROM agent_evidence_event
		   WHERE workspace_id = ? AND provider = 'aws'` + conn + ` AND ` + pred + ` AND event_time >= ? AND event_time <= ?`
	var in attrCountRow
	if err := tx.Raw(q, append(append(append([]any{}, base...), args...), a.FirstSeen, a.LastSeen)...).Scan(&in).Error; err != nil {
		return nil, err
	}
	var after attrCountRow
	if err := tx.Raw(q, append(append(append([]any{}, base...), args...), a.LastSeen.Add(time.Microsecond), now)...).Scan(&after).Error; err != nil {
		return nil, err
	}
	out.Calls = AgentAlertCallCounts{Succeeded: in.Succeeded, Refused: in.Refused, Failed: in.Failed,
		Total: in.Succeeded + in.Refused + in.Failed, Basis: "evidence_store", Complete: true,
		AfterWindow: &AgentAlertCallSum{Succeeded: after.Succeeded, Refused: after.Refused, Failed: after.Failed, LastAt: utcPtr(after.LastAt)}}
	return out, nil
}

// subjectPredicate is the evidence filter of a subject ("" when the subject
// cannot be matched in the store).
func alertSubjectPredicate(s AgentAlertSubject) (string, []any) {
	switch s.Kind {
	case AlertSubjectAccessKey:
		return "access_key_id = ?", []any{*s.AccessKeyID}
	case AlertSubjectSession:
		return "session_issuer = ? AND session_name = ?", []any{*s.SessionIssuer, *s.SessionName}
	case AlertSubjectPrincipal:
		return "principal = ?", []any{*s.PrincipalARN}
	}
	return "", nil
}

// windowCoverageState decides the window's coverage (pure): unavailable when
// the rule was unavailable at open; degraded when the rule was degraded or a
// source was silent during the window and no finished gap backfill covers
// that silence; else available.
func windowCoverageState(c AgentAlertWindowCoverage) (string, *string) {
	if c.AtOpen.State == "unavailable" {
		return "unavailable", c.AtOpen.Reason
	}
	for _, s := range c.Silences {
		if !silenceRefilled(s, c.Gaps) {
			return "degraded", setupStr("a source of this connector was silent during the window (" + s.Source + ") and no finished backfill refills it")
		}
	}
	if c.AtOpen.State == "degraded" {
		return "degraded", c.AtOpen.Reason
	}
	return "available", nil
}

func silenceRefilled(s AgentAlertSilence, gaps []AgentAlertGapBackfill) bool {
	for _, g := range gaps {
		if g.State == "done" && !g.From.After(s.From) && (s.To != nil && !g.To.Before(*s.To)) {
			return true
		}
	}
	return false
}
