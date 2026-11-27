package services

import (
	"encoding/json"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// Log groups SEARCHED FOR SECRETS (SPEC-authsec-iga-backend.md §6.3, §3
// claim boundaries): an identity ran a log search with a credential-,
// password- or financial-like query class (rule R-LOG-SECRET-SEARCH, built
// by track C4 on the §5.1 evidence record). The exposure is the observed
// attacker interest in that log group, labelled as such. AuthSec never reads
// log content (no FilterLogEvents or GetLogEvents in any AuthSec role) and
// never claims a secret is in the log group.
//
// The alerts come from C4, read through LogSecretSearchSource. The default
// source reads agent_alert rows whose detection is R-LOG-SECRET-SEARCH and
// takes the log group from their evidence (log_group_arn / log_group /
// request_facts.log_group_arn). C4's alerts cite event ids only, so batch 3
// installs C4LogSecretSearchSource (secops_b3_logsearch.go), which reads the
// log group from the cited evidence records; this default stays for a
// server without the wiring, and finds nothing where the rule id is not
// admitted (/capabilities says so).

// LogSecretSearchRule is the rule id of C4's detection.
const LogSecretSearchRule = "R-LOG-SECRET-SEARCH"

// LogSecretSearchObservation is one alert's log search.
type LogSecretSearchObservation struct {
	AlertID      uuid.UUID  `json:"alert_id"`
	LogGroupARN  string     `json:"log_group_arn"`
	AccountID    string     `json:"account_id"`
	Region       string     `json:"region"`
	IdentityID   *uuid.UUID `json:"identity_id,omitempty"`
	ConnectorID  *uuid.UUID `json:"connector_id,omitempty"`
	Principal    string     `json:"principal,omitempty"`
	Searches     int        `json:"searches"`
	Outcome      string     `json:"outcome"` // succeeded | attempted
	QueryClasses []string   `json:"query_classes"`
	FirstSeen    time.Time  `json:"first_seen"`
	LastSeen     time.Time  `json:"last_seen"`
}

// LogSecretSearchSource reads the observations of ws since a time.
type LogSecretSearchSource interface {
	Name() string
	// Available is false (with the reason) when the source cannot run here.
	Available(tx *gorm.DB) (bool, string)
	Observations(tx *gorm.DB, ws uuid.UUID, since time.Time) ([]LogSecretSearchObservation, error)
}

var logSearchSrc = struct {
	sync.RWMutex
	src LogSecretSearchSource
}{}

// SetLogSecretSearchSource installs a source (C4's; tests). nil restores the
// default. It returns the undo.
func SetLogSecretSearchSource(s LogSecretSearchSource) (restore func()) {
	logSearchSrc.Lock()
	prev := logSearchSrc.src
	logSearchSrc.src = s
	logSearchSrc.Unlock()
	return func() { SetLogSecretSearchSource(prev) }
}

func logSecretSearchSource() LogSecretSearchSource {
	logSearchSrc.RLock()
	defer logSearchSrc.RUnlock()
	if logSearchSrc.src != nil {
		return logSearchSrc.src
	}
	return alertLogSearchSource{}
}

type alertLogSearchSource struct{}

func (alertLogSearchSource) Name() string { return "agent_alert:" + LogSecretSearchRule }

func (alertLogSearchSource) Available(tx *gorm.DB) (bool, string) {
	if !remHasRelation(tx, "agent_alert") {
		return false, "agent_alert (migration 150) is not on this server"
	}
	var def string
	// TENANT-EXEMPT: reads the Postgres catalog only (the CHECK of agent_alert.detection), no workspace data.
	_ = tx.Raw(`SELECT COALESCE(string_agg(pg_get_constraintdef(c.oid), ' '), '') FROM pg_constraint c
	    WHERE c.conrelid = to_regclass('public.agent_alert') AND c.contype = 'c' AND pg_get_constraintdef(c.oid) LIKE '%detection%'`).Scan(&def).Error
	if def != "" && !strings.Contains(def, LogSecretSearchRule) {
		return false, "rule " + LogSecretSearchRule + " is not available on this server (agent_alert.detection does not admit it; track C4)"
	}
	return true, ""
}

func (s alertLogSearchSource) Observations(tx *gorm.DB, ws uuid.UUID, since time.Time) ([]LogSecretSearchObservation, error) {
	if ok, _ := s.Available(tx); !ok {
		return nil, nil
	}
	var rows []struct {
		ID          uuid.UUID
		ConnectorID uuid.UUID
		IdentityID  uuid.UUID
		SubjectName string
		EventCount  int
		Evidence    string
		FirstSeen   time.Time
		LastSeen    time.Time
	}
	if err := tx.Raw(`SELECT id, connector_id, identity_id, subject_name, event_count, evidence::text AS evidence, first_seen, last_seen
	    FROM agent_alert WHERE workspace_id = ? AND detection = ? AND last_seen >= ? ORDER BY last_seen DESC, id LIMIT 1000`,
		ws, LogSecretSearchRule, since).Scan(&rows).Error; err != nil {
		return nil, err
	}
	var out []LogSecretSearchObservation
	for _, r := range rows {
		for _, o := range logSearchFromEvidence(r.Evidence) {
			id, conn := r.IdentityID, r.ConnectorID
			o.AlertID, o.IdentityID, o.ConnectorID, o.Principal = r.ID, &id, &conn, r.SubjectName
			o.FirstSeen, o.LastSeen = r.FirstSeen.UTC(), r.LastSeen.UTC()
			if o.Searches == 0 {
				o.Searches = r.EventCount
			}
			out = append(out, o)
		}
	}
	return out, nil
}

// logSearchFromEvidence reads the log groups an alert's evidence names. It
// never reads a search pattern (§5.1: a pattern can itself be a credential).
func logSearchFromEvidence(raw string) []LogSecretSearchObservation {
	var items []map[string]any
	if json.Unmarshal([]byte(raw), &items) != nil {
		var one map[string]any
		if json.Unmarshal([]byte(raw), &one) != nil {
			return nil
		}
		items = []map[string]any{one}
	}
	by := map[string]*LogSecretSearchObservation{}
	for _, it := range items {
		facts, _ := it["request_facts"].(map[string]any)
		get := func(keys ...string) string {
			for _, k := range keys {
				if s, ok := it[k].(string); ok && s != "" {
					return s
				}
				if facts != nil {
					if s, ok := facts[k].(string); ok && s != "" {
						return s
					}
				}
			}
			return ""
		}
		lg := get("log_group_arn", "log_group", "logGroupArn", "logGroupName")
		if lg == "" {
			continue
		}
		o := by[lg]
		if o == nil {
			o = &LogSecretSearchObservation{LogGroupARN: lg, AccountID: get("account_id"), Region: get("region"), Outcome: "attempted"}
			by[lg] = o
		}
		o.Searches++
		if outc := get("outcome"); outc == "success" || outc == "succeeded" {
			o.Outcome = "succeeded"
		}
		if qc := get("query_class"); qc != "" && qc != "other" {
			o.QueryClasses = mergeClasses(o.QueryClasses, []string{qc})
		}
		if o.Region == "" || o.AccountID == "" {
			if p := strings.SplitN(lg, ":", 6); len(p) == 6 && p[2] == "logs" {
				if o.Region == "" {
					o.Region = p[3]
				}
				if o.AccountID == "" {
					o.AccountID = p[4]
				}
			}
		}
	}
	keys := make([]string, 0, len(by))
	for k := range by {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]LogSecretSearchObservation, 0, len(keys))
	for _, k := range keys {
		o := by[k]
		if o.QueryClasses == nil {
			o.QueryClasses = []string{}
		}
		out = append(out, *o)
	}
	return out
}
