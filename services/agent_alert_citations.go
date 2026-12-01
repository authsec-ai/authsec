package services

import (
	"encoding/json"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
)

// What an alert cites and how its title states it (PR #114 review §2, N1).
//
// DECISION N1-3: an alert cites every event that made its rule fire
// (detect.Finding.Cites, at most detect.MaxCites): the event under evaluation
// as before (with the finding's detail), and each earlier cited event read
// back from the evidence store (agent_evidence_event, which the evidence sink
// fills first, cmd/main.go). An id the store does not hold (evidence older
// than its retention) is still cited, with its time. References already on
// the alert are not repeated.
//
// Every statement runs on the caller's transaction under row-level security
// for the alert's workspace (tenancy.InWorkspace in processIdentity).

// agentAlertCitedRefs are the evidence references of hit h, oldest first.
func agentAlertCitedRefs(tx *gorm.DB, ws uuid.UUID, h agentAlertHit) ([]AgentAlertEventRef, error) {
	own := agentAlertRef(h)
	if len(h.f.Cites) == 0 {
		return []AgentAlertEventRef{own}, nil
	}
	var ids []string
	for _, c := range h.f.Cites {
		if c.EventID != "" && c.EventID != h.e.EventID {
			ids = append(ids, truncate(c.EventID, 256))
		}
	}
	type row struct {
		EventID     string
		EventTime   time.Time
		EventSource string
		EventName   string
		Region      string
		Outcome     string
		AccessKeyID string
		SourceIP    string
		ErrorCode   string
	}
	stored := map[string]row{}
	if len(ids) > 0 {
		var rows []row
		if err := tx.Raw(`SELECT DISTINCT ON (event_id) event_id, event_time, event_source, event_name, region, outcome,
		                         access_key_id, source_ip, error_code
		                    FROM agent_evidence_event
		                   WHERE workspace_id = ? AND provider = 'aws' AND event_id = ANY(?)
		                   ORDER BY event_id, received_at`, ws, pq.StringArray(ids)).Scan(&rows).Error; err != nil {
			return nil, err
		}
		for _, r := range rows {
			stored[r.EventID] = r
		}
	}
	out := []AgentAlertEventRef{own}
	seen := map[string]bool{own.EventID: true}
	for _, c := range h.f.Cites {
		if c.EventID == "" || seen[c.EventID] {
			continue
		}
		seen[c.EventID] = true
		ref := AgentAlertEventRef{EventID: c.EventID, Time: c.Time.UTC()}
		if r, ok := stored[c.EventID]; ok {
			result := "succeeded"
			if r.Outcome != "success" {
				result = "attempted"
			}
			ref = AgentAlertEventRef{EventID: r.EventID, Time: r.EventTime.UTC(), Source: r.EventSource, Name: r.EventName,
				IP: r.SourceIP, Region: r.Region, Error: r.ErrorCode, AccessKeyID: r.AccessKeyID, Result: result}
		}
		out = append(out, ref)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	return out, nil
}

// appendAgentAlertEvidenceRefs appends refs to raw, skipping event ids raw
// already cites, and keeps the first agentAlertEvidenceHead and the latest
// agentAlertEvidenceTail references.
func appendAgentAlertEvidenceRefs(raw json.RawMessage, refs []AgentAlertEventRef) (json.RawMessage, error) {
	var have []AgentAlertEventRef
	if len(raw) > 0 && json.Unmarshal(raw, &have) != nil {
		have = nil // unreadable evidence is replaced, never fatal
	}
	seen := map[string]bool{}
	for _, r := range have {
		seen[r.EventID] = true
	}
	for _, r := range refs {
		if r.EventID != "" && seen[r.EventID] {
			continue
		}
		seen[r.EventID] = true
		have = append(have, r)
	}
	if max := agentAlertEvidenceHead + agentAlertEvidenceTail; len(have) > max {
		have = append(have[:agentAlertEvidenceHead:agentAlertEvidenceHead], have[len(have)-agentAlertEvidenceTail:]...)
	}
	return json.Marshal(have)
}

// agentAlertClaimTitle is agentAlertTitle with the rule named by what the
// cited call shows (detect.ClaimName, DECISION N1-6).
func agentAlertClaimTitle(subj agentruntime.Subject, d detect.ID, e agentruntime.Event) string {
	t := agentAlertTitle(subj, d, e)
	if c, plain := detect.ClaimName(d, e), detect.Name(d); c != plain && strings.HasPrefix(t, plain) {
		t = truncate(c+strings.TrimPrefix(t, plain), 300)
	}
	return t
}

// agentAlertClaimSucceeded gives an alert titled by an attempt its plain rule
// name once a call that succeeded extends it (the claim is then true).
func agentAlertClaimSucceeded(tx *gorm.DB, ws, id uuid.UUID, h agentAlertHit) error {
	if agentEvidenceResult(h.e) != "succeeded" {
		return nil
	}
	plain := detect.Name(h.f.Detection)
	for _, q := range detect.AttemptNames(h.f.Detection) {
		if err := tx.Exec(`UPDATE agent_alert SET title = left(? || substr(title, ?), 300)
		                    WHERE workspace_id = ? AND id = ? AND starts_with(title, ?)`,
			plain, len(q)+1, ws, id, q).Error; err != nil {
			return err
		}
	}
	return nil
}
