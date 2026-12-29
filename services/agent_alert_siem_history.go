package services

import (
	"context"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/tenancy"
)

/* agent_alert_siem_history.go: what happened to the alerts sent to a SIEM
   endpoint, read from the delivery rows the worker keeps
   (agent_runtime_alert_delivery.go). A row lives as long as its alert: once
   retention deletes the alert, its delivery is gone too, so this is the
   history of the alerts still kept, never of all time. A test delivery is
   not recorded. */

// AgentAlertSIEMDeliveries counts an endpoint's deliveries by where they
// ended, and says when one last arrived and why the newest failed one did.
type AgentAlertSIEMDeliveries struct {
	Sent       int        `json:"sent"`
	Waiting    int        `json:"waiting"`
	Failed     int        `json:"failed"`
	LastSentAt *time.Time `json:"last_sent_at"`
	// LastError is the newest failed or retried delivery's ("" none).
	LastError string `json:"last_error"`
}

// AgentAlertSIEMDelivery is one alert's delivery to one endpoint. Status is
// pending (NextAttemptAt says when it is tried next), sent or failed.
type AgentAlertSIEMDelivery struct {
	ID            uuid.UUID  `json:"id" gorm:"column:id"`
	AlertID       uuid.UUID  `json:"alert_id" gorm:"column:alert_id"`
	AlertTitle    string     `json:"alert_title" gorm:"column:alert_title"`
	Severity      string     `json:"severity" gorm:"column:severity"`
	Status        string     `json:"status" gorm:"column:status"`
	Attempts      int        `json:"attempts" gorm:"column:attempt"`
	Error         string     `json:"error" gorm:"column:last_error"`
	QueuedAt      time.Time  `json:"queued_at" gorm:"column:created_at"`
	SentAt        *time.Time `json:"sent_at" gorm:"column:sent_at"`
	NextAttemptAt *time.Time `json:"next_attempt_at" gorm:"column:next_attempt_at"`
}

// agentAlertSIEMSummaries is every endpoint's counts, in one read.
func agentAlertSIEMSummaries(tx *gorm.DB, ws uuid.UUID) (map[uuid.UUID]AgentAlertSIEMDeliveries, error) {
	var rows []struct {
		EndpointID uuid.UUID
		AgentAlertSIEMDeliveries
	}
	if err := tx.Raw(`SELECT endpoint_id, count(*) FILTER (WHERE status = 'sent') AS sent,
	                         count(*) FILTER (WHERE status = 'pending') AS waiting,
	                         count(*) FILTER (WHERE status = 'failed') AS failed, max(sent_at) AS last_sent_at,
	                         COALESCE((array_agg(last_error ORDER BY created_at DESC, id DESC) FILTER (WHERE last_error <> ''))[1], '') AS last_error
	                    FROM agent_alert_delivery WHERE workspace_id = ? AND channel = 'siem' GROUP BY endpoint_id`, ws).Scan(&rows).Error; err != nil {
		return nil, err
	}
	out := make(map[uuid.UUID]AgentAlertSIEMDeliveries, len(rows))
	for _, r := range rows {
		r.LastSentAt = utcPtr(r.LastSentAt)
		out[r.EndpointID] = r.AgentAlertSIEMDeliveries
	}
	return out, nil
}

// ListSIEMDeliveries is GET /siem-endpoints/:id/deliveries: newest first, one
// page from cursor, limit 1..200. An endpoint of another workspace, or a
// deleted one, is not found.
func (s *AgentAlertService) ListSIEMDeliveries(ctx context.Context, ws, endpoint uuid.UUID, cursor string, limit int) ([]AgentAlertSIEMDelivery, string, error) {
	if limit <= 0 {
		limit = 50
	}
	limit = min(limit, MaxGovPage)
	page, args := "", []any{ws, endpoint}
	if cursor != "" {
		at, id, err := decodeAgentAlertCursor(cursor)
		if err != nil {
			return nil, "", GovBadParam("cursor", "The cursor is not valid.")
		}
		page, args = ` AND (d.created_at, d.id) < (?, ?)`, append(args, at, id)
	}
	rows := []AgentAlertSIEMDelivery{}
	if err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		ok, err := existsTx(tx, `SELECT 1 FROM agent_alert_siem_endpoint WHERE workspace_id = ? AND id = ? AND deleted_at IS NULL`, ws, endpoint)
		if err != nil {
			return err
		}
		if !ok {
			return errAgentAlertNotFound()
		}
		return tx.Raw(`SELECT d.id, d.alert_id, a.title AS alert_title, a.severity, d.status, d.attempt, d.last_error, d.created_at, d.sent_at,
		                      CASE WHEN d.status = 'pending' THEN d.next_attempt_at END AS next_attempt_at
		                 FROM agent_alert_delivery d JOIN agent_alert a ON a.workspace_id = d.workspace_id AND a.id = d.alert_id
		                WHERE d.workspace_id = ? AND d.channel = 'siem' AND d.endpoint_id = ?`+page+`
		                ORDER BY d.created_at DESC, d.id DESC LIMIT ?`, append(args, limit+1)...).Scan(&rows).Error
	}); err != nil {
		return nil, "", err
	}
	next := ""
	if len(rows) > limit {
		rows = rows[:limit]
		next = encodeAgentAlertCursor(rows[limit-1].QueuedAt, rows[limit-1].ID)
	}
	for i := range rows {
		r := &rows[i]
		r.QueuedAt, r.SentAt, r.NextAttemptAt = r.QueuedAt.UTC(), utcPtr(r.SentAt), utcPtr(r.NextAttemptAt)
	}
	return rows, next, nil
}
