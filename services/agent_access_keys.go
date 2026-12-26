package services

import (
	"context"
	"encoding/base64"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/tenancy"
)

// Evidence by key and session (SPEC-authsec-iga-backend §6.4; SecOps C4).
//
// Every call is in agent_evidence_event once (idempotent by provider event
// id, whichever path delivered it), with its access key, session issuer and
// name, source IP, user agent and error code as typed, indexed columns
// (migration 270). The reads here group and order those rows; nothing is
// written, so the aggregation is exactly as idempotent as the evidence sink:
//
//	GET /agent-runtime/access-keys            keys seen, newest activity first
//	GET /agent-runtime/access-keys/:key       one key: totals, sessions, alerts, GuardDuty findings
//	GET /agent-runtime/evidence/calls         one key's or one session's calls in time order
//
// Grouping alerts by attacker key reads agent_alert.access_key_ids (GIN
// index), which the alert sink fills from the cited calls.

// Limits of the key reads.
const (
	accessKeyDefaultDays = 30
	accessKeyMaxDays     = 90
	accessKeyListMax     = 200
	accessKeyArrayCap    = 20
)

// AccessKeySummary is one access key's activity in the window.
type AccessKeySummary struct {
	AccessKeyID   string         `json:"access_key_id" gorm:"column:access_key_id"`
	KeyKind       string         `json:"key_kind" gorm:"-"`
	FirstSeen     time.Time      `json:"first_seen" gorm:"column:first_seen"`
	LastSeen      time.Time      `json:"last_seen" gorm:"column:last_seen"`
	Principal     string         `json:"principal" gorm:"column:principal"`
	PrincipalKind string         `json:"principal_kind" gorm:"column:principal_kind"`
	SessionIssuer string         `json:"session_issuer" gorm:"column:session_issuer"`
	Events        int64          `json:"events" gorm:"column:events"`
	Errors        int64          `json:"errors" gorm:"column:errors"`
	Denied        int64          `json:"denied" gorm:"column:denied"`
	Actions       int64          `json:"actions" gorm:"column:actions"`
	SourceIPs     pq.StringArray `json:"source_ips" gorm:"column:source_ips;type:text[]"`
	UserAgents    pq.StringArray `json:"user_agents" gorm:"column:user_agents;type:text[]"`
	Regions       pq.StringArray `json:"regions" gorm:"column:regions;type:text[]"`
	Accounts      pq.StringArray `json:"accounts" gorm:"column:accounts;type:text[]"`
	OpenAlerts    int64          `json:"open_alerts" gorm:"column:open_alerts"`
	IdentityID    *uuid.UUID     `json:"identity_id" gorm:"column:identity_id"`
}

// AccessKeyKind is "long_term" (AKIA), "temporary" (ASIA) or "other".
func AccessKeyKind(key string) string {
	switch {
	case strings.HasPrefix(key, "AKIA"):
		return "long_term"
	case strings.HasPrefix(key, "ASIA"):
		return "temporary"
	}
	return "other"
}

// AccessKeyFilter filters GET /access-keys.
type AccessKeyFilter struct {
	Days      int    // window in days, 1..90 (0 = 30)
	Principal string // the attributed principal
	Kind      string // long_term | temporary | ""
	SourceIP  string
}

const accessKeyAggregate = `SELECT access_key_id, min(event_time) AS first_seen, max(event_time) AS last_seen, count(*) AS events,
	    count(*) FILTER (WHERE outcome = 'error') AS errors, count(*) FILTER (WHERE outcome = 'denied') AS denied,
	    count(DISTINCT event_source || ':' || event_name) AS actions,
	    (array_agg(principal ORDER BY event_time DESC))[1] AS principal,
	    (array_agg(principal_kind ORDER BY event_time DESC))[1] AS principal_kind,
	    (array_agg(session_issuer ORDER BY event_time DESC))[1] AS session_issuer,
	    (array_agg(DISTINCT source_ip) FILTER (WHERE source_ip <> ''))[1:20] AS source_ips,
	    (array_agg(DISTINCT user_agent) FILTER (WHERE user_agent <> ''))[1:20] AS user_agents,
	    (array_agg(DISTINCT region) FILTER (WHERE region <> ''))[1:20] AS regions,
	    (array_agg(DISTINCT account_id) FILTER (WHERE account_id <> ''))[1:20] AS accounts
	  FROM agent_evidence_event
	 WHERE workspace_id = ? AND access_key_id <> '' AND event_time >= ?`

func accessKeyDays(d int) (int, error) {
	switch {
	case d == 0:
		return accessKeyDefaultDays, nil
	case d < 1 || d > accessKeyMaxDays:
		return 0, GovBadParam("days", "days must be between 1 and 90.")
	}
	return d, nil
}

// decorateAccessKeys fills each summary's kind, open alerts and identity.
func decorateAccessKeys(tx *gorm.DB, ws uuid.UUID, rows []AccessKeySummary) error {
	for i := range rows {
		r := &rows[i]
		r.KeyKind = AccessKeyKind(r.AccessKeyID)
		if r.SourceIPs == nil {
			r.SourceIPs = pq.StringArray{}
		}
		if r.UserAgents == nil {
			r.UserAgents = pq.StringArray{}
		}
		if r.Regions == nil {
			r.Regions = pq.StringArray{}
		}
		if r.Accounts == nil {
			r.Accounts = pq.StringArray{}
		}
		if err := tx.Raw(`SELECT count(*) FROM agent_alert WHERE workspace_id = ? AND access_key_ids @> ARRAY[?]::text[]
		                    AND state IN ('open', 'reopened', 'acknowledged') AND NOT historical`, ws, r.AccessKeyID).Scan(&r.OpenAlerts).Error; err != nil {
			return err
		}
		if r.Principal != "" {
			var ids []uuid.UUID
			if err := tx.Raw(`SELECT id FROM cloud_identity WHERE workspace_id = ? AND native_id = ? ORDER BY id LIMIT 1`,
				ws, r.Principal).Scan(&ids).Error; err != nil {
				return err
			}
			if len(ids) == 1 {
				r.IdentityID = &ids[0]
			}
		}
	}
	return nil
}

// ListAccessKeys is GET /access-keys: the keys seen in the window, newest
// activity first, limit 1..200 (default 50), keyset-paginated.
func ListAccessKeys(ctx context.Context, db *gorm.DB, ws uuid.UUID, f AccessKeyFilter, cursor string, limit int) ([]AccessKeySummary, string, error) {
	days, err := accessKeyDays(f.Days)
	if err != nil {
		return nil, "", err
	}
	switch f.Kind {
	case "", "long_term", "temporary":
	default:
		return nil, "", GovBadParam("kind", "kind must be long_term or temporary.")
	}
	if len(f.Principal) > 2048 || len(f.SourceIP) > 512 {
		return nil, "", GovBadParam("principal", "a filter value is too long.")
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > accessKeyListMax {
		limit = accessKeyListMax
	}
	q := accessKeyAggregate
	args := []any{ws, time.Now().UTC().AddDate(0, 0, -days)}
	if f.Principal != "" {
		q += ` AND principal = ?`
		args = append(args, f.Principal)
	}
	switch f.Kind {
	case "long_term":
		q += ` AND access_key_id LIKE 'AKIA%'`
	case "temporary":
		q += ` AND access_key_id LIKE 'ASIA%'`
	}
	if f.SourceIP != "" {
		q += ` AND access_key_id IN (SELECT access_key_id FROM agent_evidence_event WHERE workspace_id = ? AND source_ip = ? AND event_time >= ?)`
		args = append(args, ws, f.SourceIP, args[1])
	}
	q += ` GROUP BY access_key_id`
	if cursor != "" {
		t, key, err := decodeAccessKeyCursor(cursor)
		if err != nil {
			return nil, "", GovBadParam("cursor", "The cursor is not valid.")
		}
		q += ` HAVING (max(event_time), access_key_id) < (?, ?)`
		args = append(args, t, key)
	}
	q += ` ORDER BY max(event_time) DESC, access_key_id DESC LIMIT ?`
	args = append(args, limit+1)
	var rows []AccessKeySummary
	if err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		if err := tx.Raw(q, args...).Scan(&rows).Error; err != nil {
			return err
		}
		if len(rows) > limit {
			rows = rows[:limit+1]
		}
		return decorateAccessKeys(tx, ws, rows)
	}); err != nil {
		return nil, "", err
	}
	next := ""
	if len(rows) > limit {
		rows = rows[:limit]
		last := rows[len(rows)-1]
		next = encodeAgentAlertCursorString(last.LastSeen, last.AccessKeyID)
	}
	if rows == nil {
		rows = []AccessKeySummary{}
	}
	return rows, next, nil
}

// AccessKeySession is one session a key was used in.
type AccessKeySession struct {
	SessionIssuer string    `json:"session_issuer" gorm:"column:session_issuer"`
	SessionName   string    `json:"session_name" gorm:"column:session_name"`
	FirstSeen     time.Time `json:"first_seen" gorm:"column:first_seen"`
	LastSeen      time.Time `json:"last_seen" gorm:"column:last_seen"`
	Events        int64     `json:"events" gorm:"column:events"`
}

// AccessKeyAlert is an alert citing a key.
type AccessKeyAlert struct {
	ID             uuid.UUID `json:"id" gorm:"column:id"`
	Detection      string    `json:"detection" gorm:"column:detection"`
	Severity       string    `json:"severity" gorm:"column:severity"`
	State          string    `json:"state" gorm:"column:state"`
	Title          string    `json:"title" gorm:"column:title"`
	DisplayTitle   string    `json:"display_title,omitempty" gorm:"-"` // agent_display_title.go
	TitleSource    string    `json:"title_source,omitempty" gorm:"-"`
	EvidenceResult string    `json:"evidence_result" gorm:"column:evidence_result"`
	FirstSeen      time.Time `json:"first_seen" gorm:"column:first_seen"`
	LastSeen       time.Time `json:"last_seen" gorm:"column:last_seen"`
}

// AccessKeyDetail is GET /access-keys/:key.
type AccessKeyDetail struct {
	AccessKeySummary
	// Compromise is the key's "suspected compromised" flag (SecOps F1).
	Compromise LeakedKeyCompromise   `json:"compromise"`
	Sessions   []AccessKeySession    `json:"sessions"`
	Alerts     []AccessKeyAlert      `json:"alerts"`
	GuardDuty  []GuardDutyFindingRow `json:"guardduty_findings"`
}

// GetAccessKey is GET /access-keys/:key over the last days (1..90, 0 = 90).
// A key with no evidence, alert or finding in ws is not found.
func GetAccessKey(ctx context.Context, db *gorm.DB, ws uuid.UUID, key string, days int) (*AccessKeyDetail, error) {
	key = strings.TrimSpace(key)
	if key == "" || len(key) > 128 {
		return nil, GovNotFound()
	}
	if days == 0 {
		days = accessKeyMaxDays
	}
	days, err := accessKeyDays(days)
	if err != nil {
		return nil, err
	}
	since := time.Now().UTC().AddDate(0, 0, -days)
	var out *AccessKeyDetail
	err = tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		var rows []AccessKeySummary
		if err := tx.Raw(accessKeyAggregate+` AND access_key_id = ? GROUP BY access_key_id`, ws, since, key).Scan(&rows).Error; err != nil {
			return err
		}
		d := &AccessKeyDetail{Sessions: []AccessKeySession{}, Alerts: []AccessKeyAlert{}}
		if len(rows) == 1 {
			if err := decorateAccessKeys(tx, ws, rows); err != nil {
				return err
			}
			d.AccessKeySummary = rows[0]
		} else {
			d.AccessKeySummary = AccessKeySummary{AccessKeyID: key, KeyKind: AccessKeyKind(key), SourceIPs: pq.StringArray{},
				UserAgents: pq.StringArray{}, Regions: pq.StringArray{}, Accounts: pq.StringArray{}}
		}
		if err := tx.Raw(`SELECT session_issuer, session_name, min(event_time) AS first_seen, max(event_time) AS last_seen,
		                         count(*) AS events
		                    FROM agent_evidence_event WHERE workspace_id = ? AND access_key_id = ? AND event_time >= ?
		                   GROUP BY session_issuer, session_name ORDER BY max(event_time) DESC LIMIT 50`, ws, key, since).
			Scan(&d.Sessions).Error; err != nil {
			return err
		}
		if err := tx.Raw(`SELECT id, detection, severity, state, title, evidence_result, first_seen, last_seen FROM agent_alert
		                   WHERE workspace_id = ? AND access_key_ids @> ARRAY[?]::text[] ORDER BY last_seen DESC LIMIT 100`, ws, key).
			Scan(&d.Alerts).Error; err != nil {
			return err
		}
		if err := setAccessKeyAlertTitles(tx, ws, d.Alerts); err != nil {
			return err
		}
		if err := tx.Raw(`SELECT `+guardDutyColumnsOf(tx)+` FROM agent_guardduty_finding WHERE workspace_id = ? AND access_key_id = ?
		                   ORDER BY aws_updated_at DESC LIMIT 50`, ws, key).Scan(&d.GuardDuty).Error; err != nil {
			return err
		}
		if d.Sessions == nil {
			d.Sessions = []AccessKeySession{}
		}
		if d.Alerts == nil {
			d.Alerts = []AccessKeyAlert{}
		}
		if d.GuardDuty == nil {
			d.GuardDuty = []GuardDutyFindingRow{}
		}
		labelGuardDutyRows(d.GuardDuty)
		if len(rows) == 0 && len(d.Alerts) == 0 && len(d.GuardDuty) == 0 {
			return GovNotFound()
		}
		c, err := KeyCompromiseTx(tx, ws, key)
		if err != nil {
			return err
		}
		d.Compromise = c
		out = d
		return nil
	})
	return out, err
}

// EvidenceCallsFilter selects one key's or one session's calls.
type EvidenceCallsFilter struct {
	AccessKeyID   string
	SessionIssuer string
	SessionName   string
	From, To      *time.Time
}

// ListEvidenceCalls is GET /evidence/calls: the calls of one access key, or
// of one session (issuer and name), OLDEST first (the order they were made),
// limit 1..500 (default 100), keyset-paginated.
func (s *AgentEvidenceService) ListEvidenceCalls(ctx context.Context, ws uuid.UUID, f EvidenceCallsFilter, cursor string, limit int) ([]AgentEvidenceEvent, string, error) {
	f.AccessKeyID, f.SessionIssuer = strings.TrimSpace(f.AccessKeyID), strings.TrimSpace(f.SessionIssuer)
	switch {
	case f.AccessKeyID == "" && f.SessionIssuer == "":
		return nil, "", GovBadParam("access_key_id", "access_key_id, or session_issuer (with session_name), is required.")
	case len(f.AccessKeyID) > 128 || len(f.SessionIssuer) > 2048 || len(f.SessionName) > 512:
		return nil, "", GovBadParam("access_key_id", "a filter value is too long.")
	case f.From != nil && f.To != nil && f.To.Before(*f.From):
		return nil, "", GovBadParam("to", "to must not be before from.")
	}
	if limit <= 0 {
		limit = agentEvidenceDefaultListLimit
	}
	if limit > agentEvidenceMaxListLimit {
		limit = agentEvidenceMaxListLimit
	}
	q := `SELECT ` + agentEvidenceColumns + ` FROM agent_evidence_event WHERE workspace_id = ?`
	args := []any{ws}
	if f.AccessKeyID != "" {
		q += ` AND access_key_id = ?`
		args = append(args, f.AccessKeyID)
	}
	if f.SessionIssuer != "" {
		q += ` AND session_issuer = ? AND session_name = ?`
		args = append(args, f.SessionIssuer, f.SessionName)
	}
	if f.From != nil {
		q += ` AND event_time >= ?`
		args = append(args, f.From.UTC())
	}
	if f.To != nil {
		q += ` AND event_time < ?`
		args = append(args, f.To.UTC())
	}
	if cursor != "" {
		t, id, err := decodeAgentAlertCursor(cursor)
		if err != nil {
			return nil, "", GovBadParam("cursor", "The cursor is not valid.")
		}
		q += ` AND (event_time, id) > (?, ?)`
		args = append(args, t, id)
	}
	q += ` ORDER BY event_time, id LIMIT ?`
	args = append(args, limit+1)
	var rows []AgentEvidenceEvent
	if err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		return tx.Raw(q, args...).Scan(&rows).Error
	}); err != nil {
		return nil, "", err
	}
	next := ""
	if len(rows) > limit {
		rows = rows[:limit]
		last := rows[len(rows)-1]
		next = encodeAgentAlertCursor(last.EventTime, last.ID)
	}
	if rows == nil {
		rows = []AgentEvidenceEvent{}
	}
	return rows, next, nil
}

// encodeAgentAlertCursorString / decodeAccessKeyCursor page keys by
// (last_seen, key).
func encodeAgentAlertCursorString(t time.Time, key string) string {
	return encodeOpaqueCursor(t.UTC().Format(time.RFC3339Nano) + "|" + key)
}

func encodeOpaqueCursor(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func decodeOpaqueCursor(c string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(c)
	return string(raw), err
}

func decodeAccessKeyCursor(c string) (time.Time, string, error) {
	raw, err := decodeOpaqueCursor(c)
	if err != nil {
		return time.Time{}, "", err
	}
	ts, key, ok := strings.Cut(raw, "|")
	if !ok || key == "" {
		return time.Time{}, "", GovBadParam("cursor", "The cursor is not valid.")
	}
	t, err := time.Parse(time.RFC3339Nano, ts)
	return t, key, err
}
