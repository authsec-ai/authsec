package services

// C4's R-LOG-SECRET-SEARCH alerts as C6's log-group exposure source (batch 3
// wiring, installed by installSecOpsBatch3Wiring in secops_b3_wiring.go). A
// separate file from the reach source: this one reads only the agent
// runtime's tables, never the IGA graph.

import (
	"encoding/json"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

/* ------------------------------- log searches ------------------------------ */

// C4LogSecretSearchSource is C6's LogSecretSearchSource over C4's
// R-LOG-SECRET-SEARCH alerts and the evidence records they cite.
type C4LogSecretSearchSource struct{}

// Name implements LogSecretSearchSource.
func (C4LogSecretSearchSource) Name() string {
	return "agent_alert:" + LogSecretSearchRule + "+agent_evidence_event"
}

// Available implements LogSecretSearchSource: C4's detection check admits
// the rule (271) and the evidence store exists (170).
func (C4LogSecretSearchSource) Available(tx *gorm.DB) (bool, string) {
	if ok, reason := (alertLogSearchSource{}).Available(tx); !ok {
		return false, reason
	}
	if !remHasRelation(tx, "agent_evidence_event") {
		return false, "agent_evidence_event (migration 170) is not on this server"
	}
	return true, ""
}

// Observations implements LogSecretSearchSource.
func (s C4LogSecretSearchSource) Observations(tx *gorm.DB, ws uuid.UUID, since time.Time) ([]LogSecretSearchObservation, error) {
	if ok, _ := s.Available(tx); !ok {
		return nil, nil
	}
	var alerts []struct {
		ID          uuid.UUID
		ConnectorID uuid.UUID
		IdentityID  uuid.UUID
		SubjectName string
		Evidence    string
		FirstSeen   time.Time
		LastSeen    time.Time
	}
	if err := tx.Raw(`SELECT id, connector_id, identity_id, subject_name, evidence::text AS evidence, first_seen, last_seen
	    FROM agent_alert WHERE workspace_id = ? AND detection = ? AND last_seen >= ? ORDER BY last_seen DESC, id LIMIT 1000`,
		ws, LogSecretSearchRule, since).Scan(&alerts).Error; err != nil {
		return nil, err
	}
	var out []LogSecretSearchObservation
	for _, a := range alerts {
		var refs []AgentAlertEventRef
		if json.Unmarshal([]byte(a.Evidence), &refs) != nil {
			continue
		}
		ids := make([]string, 0, len(refs))
		for _, r := range refs {
			if r.EventID != "" {
				ids = append(ids, r.EventID)
			}
		}
		if len(ids) == 0 {
			continue
		}
		var bodies []struct{ Body string }
		if err := tx.Raw(`SELECT body::text AS body FROM agent_evidence_event
		    WHERE workspace_id = ? AND provider = 'aws' AND event_id IN ? ORDER BY event_time, id`, ws, ids).Scan(&bodies).Error; err != nil {
			return nil, err
		}
		by := map[string]*LogSecretSearchObservation{}
		for _, b := range bodies {
			var rec agentruntime.EvidenceRecord
			if json.Unmarshal([]byte(b.Body), &rec) != nil {
				continue
			}
			qc := rec.Facts[agentruntime.FactQueryClass]
			if qc == "" || qc == agentruntime.QueryClassOther {
				continue
			}
			for _, g := range strings.Split(rec.Facts[agentruntime.FactLogGroup], ",") {
				arn := logGroupARN(strings.TrimSpace(g), rec.Region, rec.AccountID)
				if arn == "" {
					continue
				}
				o := by[arn]
				if o == nil {
					id, conn := a.IdentityID, a.ConnectorID
					o = &LogSecretSearchObservation{AlertID: a.ID, LogGroupARN: arn, AccountID: rec.AccountID, Region: rec.Region,
						IdentityID: &id, ConnectorID: &conn, Principal: a.SubjectName, Outcome: "attempted",
						QueryClasses: []string{}, FirstSeen: a.FirstSeen.UTC(), LastSeen: a.LastSeen.UTC()}
					by[arn] = o
				}
				o.Searches++
				if rec.Outcome == "success" {
					o.Outcome = "succeeded"
				}
				o.QueryClasses = mergeClasses(o.QueryClasses, []string{qc})
			}
		}
		keys := make([]string, 0, len(by))
		for k := range by {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			out = append(out, *by[k])
		}
	}
	return out, nil
}

// logGroupARN is the log group's ARN: as given when it is one, else built
// from its name and the record's region and account ("" without them).
func logGroupARN(group, region, account string) string {
	switch {
	case group == "":
		return ""
	case strings.HasPrefix(group, "arn:"):
		return strings.TrimSuffix(group, ":*")
	case region == "" || account == "":
		return ""
	}
	return "arn:aws:logs:" + region + ":" + account + ":log-group:" + group
}
