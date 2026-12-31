package services

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

// connectorTrailHistoryFloor is the earliest event the connector's CloudTrail
// reads take: attrs.history_from, the monitoring start less the past activity
// the operator chose to import (models.AWSConnectorAttrs.HistoryFrom). Zero
// when none is recorded (a connector connected before the choice existed:
// the reads take what CloudTrail keeps, as before). A failed read is zero
// too: the default, never a gap. Its one statement runs under row-level
// security for ws.
func connectorTrailHistoryFloor(ctx context.Context, conn *gorm.DB, ws, connectorID uuid.UUID) time.Time {
	if conn == nil {
		return time.Time{}
	}
	var rows []struct{ Attrs json.RawMessage }
	if err := tenancy.InWorkspaceRead(ctx, conn, ws, func(tx *gorm.DB) error {
		return tx.Raw(`SELECT attrs FROM cloud_connector WHERE workspace_id = ? AND id = ?`, ws, connectorID).Scan(&rows).Error
	}); err != nil || len(rows) != 1 {
		return time.Time{}
	}
	c := models.CloudConnector{Attrs: rows[0].Attrs}
	if from := c.AWSAttrs().HistoryFrom; from != nil {
		return from.UTC()
	}
	return time.Time{}
}
