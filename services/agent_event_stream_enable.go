package services

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/integrationlifecycle"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

// Stream setup that never rotates by accident (SPEC-authsec-iga-backend.md
// §5.4 item 5, SecOps batch 3 track a4-console).
//
//	POST .../event-stream/enable   Enable: idempotent. The first enable (no
//	                               stream, or a revoked one) sets a secret and
//	                               returns it once; on an active stream it
//	                               changes nothing (silent_after_minutes
//	                               aside) and returns no secret.
//	POST .../event-stream/rotate   Rotate: explicit. Only an active stream; a
//	                               new secret, returned once; the old one stops
//	                               working at once.
//	POST .../event-stream          Unchanged for today's console (§5.0): enable
//	                               when there is no active stream, else rotate.
//	                               Deprecated (DECISION A4-6).
//
// DECISION A4-6 (the old POST): today's console calls the old POST from two
// places only -- "Turn on" (no active stream) and behind its own "Rotate the
// secret?" confirmation -- and reads data.secret and data.rotated from it. It
// keeps its behaviour and shape so that console keeps working; it answers a
// Deprecation header and meta.deprecated naming the two new routes. The new
// console never calls it. Enable and rotate are separate statements, each
// decided in its own row-locking statement, so two concurrent enables set one
// secret (the second sees an active stream and gets none), and a retried
// enable never rotates.

// ErrAgentEventStreamNotEnabled: rotate on a connector without an active
// stream.
var ErrAgentEventStreamNotEnabled = errors.New("the event stream is not enabled for this connector; enable it first")

// Enable turns the stream on when it is not (no row, or revoked) and returns
// the new secret; on an active stream it returns the view, no secret and
// enabled=false. silentAfter (non-nil) is applied either way.
func (s *AgentRuntimeIngestService) Enable(ctx context.Context, ws, connectorID uuid.UUID,
	actor string, silentAfter *time.Duration) (AgentEventStreamView, string, bool, error) {
	if silentAfter != nil && (*silentAfter < AgentEventMinSilentAfter || *silentAfter > AgentEventMaxSilentAfter) {
		return AgentEventStreamView{}, "", false, ErrAgentEventSilentAfter
	}
	secret, err := GenerateAgentEventSecret()
	if err != nil {
		return AgentEventStreamView{}, "", false, err
	}
	var (
		conn    awsConnectorRef
		row     *agentEventStreamRow
		enabled bool
	)
	err = tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		var err error
		if conn, err = loadAWSConnector(tx, ws, connectorID); err != nil {
			return err
		}
		if conn.Status == models.CloudConnectorRevoked {
			// The lifecycle's 409 (integration_removing / _removed / _purging).
			return lifecycleRefusalTx(tx, ws, connectorID, integrationlifecycle.ActionSetup)
		}
		secs := int64(AgentEventDefaultSilentAfter / time.Second)
		if silentAfter != nil {
			secs = int64(*silentAfter / time.Second)
		}
		// A revoked stream is enabled again with a new secret; an active one
		// is left alone (the WHERE of the upsert), atomically.
		res := tx.Exec(`INSERT INTO agent_event_stream
			    (connector_id, workspace_id, secret_hash, secret_prefix, created_by, silent_after)
			VALUES (?, ?, ?, ?, ?, make_interval(secs => ?))
			ON CONFLICT (connector_id) DO UPDATE SET
			    secret_hash   = EXCLUDED.secret_hash,
			    secret_prefix = EXCLUDED.secret_prefix,
			    silent_after  = CASE WHEN ? THEN EXCLUDED.silent_after ELSE agent_event_stream.silent_after END,
			    rotated_at    = now(),
			    revoked_at    = NULL
			WHERE agent_event_stream.workspace_id = EXCLUDED.workspace_id
			  AND agent_event_stream.revoked_at IS NOT NULL`,
			connectorID, ws, HashAgentEventSecret(secret), secret[:agentEventSecretShown],
			strings.TrimSpace(actor), float64(secs), silentAfter != nil)
		if res.Error != nil {
			return res.Error
		}
		enabled = res.RowsAffected == 1
		if !enabled && silentAfter != nil {
			if err := tx.Exec(`UPDATE agent_event_stream SET silent_after = make_interval(secs => ?)
				WHERE workspace_id = ? AND connector_id = ?`, float64(secs), ws, connectorID).Error; err != nil {
				return err
			}
		}
		row, err = readStreamRow(tx, ws, connectorID)
		return err
	})
	if err != nil {
		return AgentEventStreamView{}, "", false, err
	}
	if row == nil {
		return AgentEventStreamView{}, "", false, errors.New("event stream row missing after write")
	}
	if !enabled {
		secret = ""
	}
	return s.view(conn, row), secret, enabled, nil
}

// Rotate sets a new secret on an active stream and returns it once.
// ErrAgentEventStreamNotEnabled without an active stream.
func (s *AgentRuntimeIngestService) Rotate(ctx context.Context, ws, connectorID uuid.UUID) (AgentEventStreamView, string, error) {
	secret, err := GenerateAgentEventSecret()
	if err != nil {
		return AgentEventStreamView{}, "", err
	}
	var (
		conn awsConnectorRef
		row  *agentEventStreamRow
	)
	err = tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		var err error
		if conn, err = loadAWSConnector(tx, ws, connectorID); err != nil {
			return err
		}
		if conn.Status == models.CloudConnectorRevoked {
			// The lifecycle's 409 (integration_removing / _removed / _purging).
			return lifecycleRefusalTx(tx, ws, connectorID, integrationlifecycle.ActionSetup)
		}
		res := tx.Exec(`UPDATE agent_event_stream SET secret_hash = ?, secret_prefix = ?, rotated_at = now()
			WHERE workspace_id = ? AND connector_id = ? AND revoked_at IS NULL`,
			HashAgentEventSecret(secret), secret[:agentEventSecretShown], ws, connectorID)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			return ErrAgentEventStreamNotEnabled
		}
		row, err = readStreamRow(tx, ws, connectorID)
		return err
	})
	if err != nil {
		return AgentEventStreamView{}, "", err
	}
	if row == nil {
		return AgentEventStreamView{}, "", errors.New("event stream row missing after write")
	}
	return s.view(conn, row), secret, nil
}
