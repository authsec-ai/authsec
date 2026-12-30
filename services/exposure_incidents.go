package services

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/awsremediate"
	"github.com/authsec-ai/authsec/internal/tenancy"
)

// The incidents a finding's resource is in (GET /exposures/:id/incidents,
// AS-511): those whose alerts cite a call on that exact resource, never one
// whose title or text happens to contain its name.

const exposureIncidentsShown = 20

// ExposureIncident is one incident with its calls on the finding's resource.
type ExposureIncident struct {
	ID       uuid.UUID `json:"id"`
	Number   int       `json:"number"`
	Title    string    `json:"title"`
	State    string    `json:"state"`
	Severity string    `json:"severity"`
	// Calls are the ones the incident's alerts cite: an alert cites at most 50
	// of the calls it is about, so there can be more in the logs.
	Calls     int       `json:"calls"`
	Succeeded int       `json:"succeeded"`
	Refused   int       `json:"refused"`
	FirstCall time.Time `json:"first_call"`
	LastCall  time.Time `json:"last_call"`
}

// ExposureIncidents is every such incident: Total counts them all, Incidents
// are the open ones first, then the most recent.
type ExposureIncidents struct {
	Total     int                `json:"total"`
	Open      int                `json:"open"`
	Incidents []ExposureIncident `json:"incidents"`
	// Alerts raised the finding itself (a searched log group): what to open to
	// see who did it, and to stop them.
	Alerts []ExposureAlert `json:"alerts"`
}

// ExposureAlert is an alert a finding rests on.
type ExposureAlert struct {
	ID         uuid.UUID  `json:"id"`
	Title      string     `json:"title"`
	State      string     `json:"state"`
	IdentityID *uuid.UUID `json:"identity_id"` // null: the caller isn't in the inventory
	Subject    string     `json:"subject"`
	LastSeen   time.Time  `json:"last_seen"`
	CaseID     *uuid.UUID `json:"case_id"`
}

// exposureCallsSQL is the condition on agent_evidence_event rows for the calls
// on v's resource; ok false when its calls aren't told apart by a field.
func exposureCallsSQL(v *ExposureView) (string, []any, bool) {
	pool := func(source, fact string) (string, []any, bool) {
		_, id := awsremediate.CognitoPoolID(v.ResourceRef)
		return `event_source = ? AND body->'facts'->>? IN ?`, []any{source, fact, []string{id, agentruntime.RedactFree(id)}}, id != ""
	}
	switch v.Kind {
	case ExposurePublicS3:
		return trackingResourceSQL(v.ResourceRef)
	case ExposureCognitoUnauth:
		return pool(awsremediate.SourceCognitoIdentity, agentruntime.FactIdentityPoolID)
	case ExposureCognitoSelfSign:
		return pool(awsremediate.SourceCognitoIDP, agentruntime.FactUserPoolID)
	case ExposureOldAccessKey:
		var ev struct {
			AccessKeyID string `json:"access_key_id"`
		}
		if json.Unmarshal(v.Evidence, &ev) != nil || ev.AccessKeyID == "" {
			return "", nil, false
		}
		return `provider = 'aws' AND access_key_id = ?`, []any{agentruntime.RedactMarkers(ev.AccessKeyID)}, true
	}
	return "", nil, false
}

// GetExposureIncidents reads them; another workspace's finding is 404.
func GetExposureIncidents(ctx context.Context, db *gorm.DB, ws, id uuid.UUID) (*ExposureIncidents, error) {
	if err := RequireExposures(db); err != nil {
		return nil, err
	}
	out := &ExposureIncidents{Incidents: []ExposureIncident{}, Alerts: []ExposureAlert{}}
	err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		v, err := readExposure(tx, ws, id, false)
		if err != nil {
			return err
		}
		// TENANT-EXEMPT: the evidence and case schema checks read the Postgres catalog only.
		if ok, _ := AgentEvidenceStatus(tx); !ok {
			return nil
		}
		where, args, ok := exposureCallsSQL(v)
		if v.Kind == ExposureLogSearched {
			ids := exposureAlertIDs(v)
			if out.Alerts, err = readExposureAlerts(tx, ws, ids); err != nil {
				return err
			}
			where, args, ok = `case_id IN (SELECT ca.case_id FROM agent_case_alert ca WHERE ca.workspace_id = ? AND ca.alert_id = ANY(?::uuid[]))`,
				[]any{ws, uuidStrings(ids)}, len(ids) > 0
		}
		if !ok {
			return nil
		}
		return out.read(tx, ws, where, args)
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (o *ExposureIncidents) read(tx *gorm.DB, ws uuid.UUID, where string, args []any) error {
	var rows []struct {
		AgentCase
		Calls     int
		Succeeded int
		Refused   int
		FirstCall time.Time
		LastCall  time.Time
		Total     int
		OpenTotal int
	}
	if err := tx.Raw(`SELECT c.*, n.calls, n.succeeded, n.refused, n.first_call, n.last_call, count(*) OVER () AS total,
	        count(*) FILTER (WHERE c.state = 'open') OVER () AS open_total
	    FROM (SELECT t.case_id, count(*) AS calls, count(*) FILTER (WHERE t.outcome = 'success') AS succeeded,
	                 count(*) FILTER (WHERE t.outcome = 'denied') AS refused, min(t.event_time) AS first_call, max(t.event_time) AS last_call
	            FROM (SELECT cited.case_id, e.* FROM (`+agentCaseCitedSQL+`) cited`+agentCaseEventJoinSQL+`) t
	           WHERE `+where+` GROUP BY t.case_id) n
	    JOIN agent_case c ON c.workspace_id = ? AND c.id = n.case_id
	   WHERE `+caseCurrentSQL("c", "id")+`
	   ORDER BY (c.state = 'open') DESC, n.last_call DESC, c.id LIMIT ?`,
		append(append([]any{ws, ws, ws}, args...), ws, exposureIncidentsShown)...).Scan(&rows).Error; err != nil {
		return fmt.Errorf("read a finding's incidents: %w", err)
	}
	if len(rows) == 0 {
		return nil
	}
	cases := make([]AgentCase, len(rows))
	for i, r := range rows {
		cases[i] = r.AgentCase
	}
	if _, err := setAgentCaseTitles(tx, ws, cases, true); err != nil {
		return err
	}
	o.Total, o.Open = rows[0].Total, rows[0].OpenTotal
	for i, r := range rows {
		o.Incidents = append(o.Incidents, ExposureIncident{ID: r.ID, Number: r.Number, Title: nonEmptyStr(cases[i].DisplayTitle, r.Title), State: r.State,
			Severity: r.Severity, Calls: r.Calls, Succeeded: r.Succeeded, Refused: r.Refused, FirstCall: r.FirstCall.UTC(), LastCall: r.LastCall.UTC()})
	}
	return nil
}

func exposureAlertIDs(v *ExposureView) []uuid.UUID {
	var ev struct {
		AlertIDs []string `json:"alert_ids"`
	}
	_ = json.Unmarshal(v.Evidence, &ev)
	var out []uuid.UUID
	for _, s := range ev.AlertIDs {
		if id, err := uuid.Parse(strings.TrimSpace(s)); err == nil {
			out = append(out, id)
		}
	}
	return out
}

func readExposureAlerts(tx *gorm.DB, ws uuid.UUID, ids []uuid.UUID) ([]ExposureAlert, error) {
	out := []ExposureAlert{}
	if len(ids) == 0 {
		return out, nil
	}
	var rows []struct {
		AgentAlert
		KnownIdentity *uuid.UUID
		CaseID        *uuid.UUID
	}
	if err := tx.Raw(`SELECT a.*, (SELECT ci.id FROM cloud_identity ci WHERE ci.workspace_id = a.workspace_id AND ci.id = a.identity_id) AS known_identity,
	        (SELECT ca.case_id FROM agent_case_alert ca WHERE ca.workspace_id = a.workspace_id AND ca.alert_id = a.id LIMIT 1) AS case_id
	    FROM agent_alert a WHERE a.workspace_id = ? AND a.id = ANY(?::uuid[]) ORDER BY a.last_seen DESC, a.id LIMIT ?`,
		ws, uuidStrings(ids), exposureIncidentsShown).Scan(&rows).Error; err != nil {
		return nil, fmt.Errorf("read a finding's alerts: %w", err)
	}
	titled := make([]*AgentAlert, len(rows))
	for i := range rows {
		titled[i] = &rows[i].AgentAlert
	}
	if err := setAgentAlertDisplayTitles(tx, ws, titled, true); err != nil {
		return nil, err
	}
	for i := range rows {
		a := &rows[i].AgentAlert
		out = append(out, ExposureAlert{ID: a.ID, Title: nonEmptyStr(a.DisplayTitle, a.Title), State: a.State, IdentityID: rows[i].KnownIdentity,
			Subject: a.SubjectName, LastSeen: a.LastSeen.UTC(), CaseID: rows[i].CaseID})
	}
	return out, nil
}
