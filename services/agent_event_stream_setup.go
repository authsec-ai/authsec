package services

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
	repositories "github.com/authsec-ai/authsec/repository"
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
			return ErrAWSConnectorRevoked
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
			return ErrAWSConnectorRevoked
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

/* ------------------------------ setup state ------------------------------ */

// Setup stages, in the order the connect flow takes them.
const (
	SetupStageRoleVerified   = "role_verified"
	SetupStageFirstScan      = "first_scan"
	SetupStageGraphPublished = "graph_published"
	SetupStageStackLaunched  = "stack_launched"
	SetupStageEventsReceived = "events_received"
)

// Setup stage states.
const (
	SetupDone       = "done"
	SetupPending    = "pending"     // not yet; nothing went wrong
	SetupInProgress = "in_progress" // running now (a scan, a projection)
	SetupPartial    = "partial"     // some expected regions, not all
	SetupFailed     = "failed"      // the last attempt failed (reason says why)
	SetupSilent     = "silent"      // it delivered once and stopped
	SetupUnknown    = "unknown"     // AuthSec cannot see this stage (reason says why)
)

// SetupStages is every stage, in order.
var SetupStages = []string{SetupStageRoleVerified, SetupStageFirstScan, SetupStageGraphPublished,
	SetupStageStackLaunched, SetupStageEventsReceived}

// EventStreamSetup is GET .../event-stream's setup block: one entry per
// stage, each with its scope (account: the stage is one fact for the whole
// account; region: per expected region, in regions).
type EventStreamSetup struct {
	Stages []EventStreamSetupStage `json:"stages"`
	// Next is the first stage not done ("" when every stage is done).
	Next string `json:"next"`
}

// EventStreamSetupStage is one stage.
type EventStreamSetupStage struct {
	Stage  string     `json:"stage"`
	Scope  string     `json:"scope"` // account | region
	State  string     `json:"state"`
	At     *time.Time `json:"at"`
	Reason *string    `json:"reason"`
	// Basis says what the state is read from.
	Basis string `json:"basis"`
	// Ref: the scan run id (first_scan) or the graph revision (graph_published).
	Ref *string `json:"ref"`
	// Regions: the region-scoped stages' state per region (expected
	// regions first, then any other region that delivered).
	Regions []EventStreamSetupRegion `json:"regions"`
}

// EventStreamSetupRegion is one region of a region-scoped stage.
type EventStreamSetupRegion struct {
	Region   string     `json:"region"`
	Expected bool       `json:"expected"`
	State    string     `json:"state"`
	At       *time.Time `json:"at"`
}

type setupConnRow struct {
	Status        string
	VerifiedAt    *time.Time
	LastError     string
	LastErrorCode string
}

type setupScanRow struct {
	FirstPublishedAt *time.Time
	FirstRunID       *string
	LatestStatus     string
	LatestError      string
	LatestAt         *time.Time
}

type setupGraphRow struct {
	Rev         *int64
	PublishedAt *time.Time
}

// Setup returns the connector's setup state per stage and region. delivery
// is the stream's delivery (Delivery), read by the caller for the same GET.
func (s *AgentRuntimeIngestService) Setup(ctx context.Context, ws, connectorID uuid.UUID, view AgentEventStreamView,
	delivery StreamDelivery) (EventStreamSetup, error) {
	var (
		conn  setupConnRow
		scan  setupScanRow
		graph setupGraphRow
	)
	// TENANT-EXEMPT: catalog reads only (is the graph publication table there).
	graphSchema, _ := repositories.HasRelation(s.db, "iga_publication")
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		if err := tx.Raw(`SELECT status, verified_at, last_error, last_error_code FROM cloud_connector
			WHERE workspace_id = ? AND id = ? AND provider = ?`, ws, connectorID, models.CloudProviderAWS).Scan(&conn).Error; err != nil {
			return err
		}
		if conn.Status == "" {
			return repositories.ErrCloudConnectorNotFound
		}
		if err := tx.Raw(`SELECT
			  (SELECT min(published_at) FROM cloud_scan_run WHERE workspace_id = ? AND connector_id = ? AND status = 'published') AS first_published_at,
			  (SELECT id::text FROM cloud_scan_run WHERE workspace_id = ? AND connector_id = ? AND status = 'published'
			    ORDER BY published_at ASC LIMIT 1) AS first_run_id,
			  coalesce((SELECT status FROM cloud_scan_run WHERE workspace_id = ? AND connector_id = ?
			    ORDER BY requested_at DESC LIMIT 1), '') AS latest_status,
			  coalesce((SELECT last_error FROM cloud_scan_run WHERE workspace_id = ? AND connector_id = ?
			    ORDER BY requested_at DESC LIMIT 1), '') AS latest_error,
			  (SELECT updated_at FROM cloud_scan_run WHERE workspace_id = ? AND connector_id = ?
			    ORDER BY requested_at DESC LIMIT 1) AS latest_at`,
			ws, connectorID, ws, connectorID, ws, connectorID, ws, connectorID, ws, connectorID).Scan(&scan).Error; err != nil {
			return err
		}
		if !graphSchema {
			return nil
		}
		return tx.Raw(`SELECT max(p.rev) AS rev, max(p.published_at) AS published_at
			  FROM iga_publication p JOIN cloud_scan_run r ON r.workspace_id = p.workspace_id AND r.id = p.scan_run_id
			 WHERE p.workspace_id = ? AND r.connector_id = ?`, ws, connectorID).Scan(&graph).Error
	})
	if err != nil {
		return EventStreamSetup{}, err
	}
	return buildEventStreamSetup(conn, scan, graph, graphSchema, view, delivery), nil
}

func setupStr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// buildEventStreamSetup decides each stage from what was read (pure, so it
// is tested without a database).
func buildEventStreamSetup(conn setupConnRow, scan setupScanRow, graph setupGraphRow, graphSchema bool,
	view AgentEventStreamView, delivery StreamDelivery) EventStreamSetup {
	stages := make([]EventStreamSetupStage, 0, len(SetupStages))

	// Role verified: the connector's own proof (cloud_connector.verified_at).
	role := EventStreamSetupStage{Stage: SetupStageRoleVerified, Scope: "account", Basis: "cloud_connector.verified_at",
		Regions: []EventStreamSetupRegion{}}
	switch {
	case conn.Status == models.CloudConnectorRevoked:
		role.State, role.Reason = SetupFailed, setupStr("the connector is revoked")
	case conn.Status == models.CloudConnectorActive && conn.VerifiedAt != nil:
		role.State, role.At = SetupDone, utcPtr(conn.VerifiedAt)
	case conn.LastErrorCode != "" || conn.LastError != "":
		role.State = SetupFailed
		role.Reason = setupStr(strings.Trim(conn.LastErrorCode+": "+truncate(conn.LastError, 300), ": "))
	default:
		role.State = SetupPending
	}
	stages = append(stages, role)

	// First scan: the first published scan run of the connector.
	fs := EventStreamSetupStage{Stage: SetupStageFirstScan, Scope: "account", Basis: "cloud_scan_run", Regions: []EventStreamSetupRegion{}}
	switch {
	case scan.FirstPublishedAt != nil:
		fs.State, fs.At, fs.Ref = SetupDone, utcPtr(scan.FirstPublishedAt), scan.FirstRunID
	case scan.LatestStatus == "queued" || scan.LatestStatus == "running":
		fs.State, fs.At = SetupInProgress, utcPtr(scan.LatestAt)
	case scan.LatestStatus == "failed" || scan.LatestStatus == "abandoned":
		fs.State, fs.At = SetupFailed, utcPtr(scan.LatestAt)
		fs.Reason = setupStr(truncate(scan.LatestError, 300))
		if fs.Reason == nil {
			fs.Reason = setupStr("the last scan " + scan.LatestStatus)
		}
	default:
		fs.State = SetupPending
	}
	stages = append(stages, fs)

	// Graph published: a graph revision built from one of the connector's
	// scans.
	gp := EventStreamSetupStage{Stage: SetupStageGraphPublished, Scope: "account", Basis: "iga_publication", Regions: []EventStreamSetupRegion{}}
	switch {
	case !graphSchema:
		gp.State, gp.Reason = SetupUnknown, setupStr("the graph schema is not on this server (scans run without the graph)")
	case graph.PublishedAt != nil:
		gp.State, gp.At = SetupDone, utcPtr(graph.PublishedAt)
		if graph.Rev != nil {
			gp.Ref = setupStr(strconv.FormatInt(*graph.Rev, 10))
		}
	case scan.FirstPublishedAt != nil:
		gp.State = SetupInProgress
	default:
		gp.State = SetupPending
	}
	stages = append(stages, gp)

	// Stack launched and events received, per region. The stack calls
	// AuthSec back in no way of its own: a region's stack is known to be
	// launched once it delivered (basis first_delivery); before that the
	// state is unknown, never "not launched".
	stack := EventStreamSetupStage{Stage: SetupStageStackLaunched, Scope: "region", Basis: "first_delivery"}
	events := EventStreamSetupStage{Stage: SetupStageEventsReceived, Scope: "region", Basis: "source_heartbeat"}
	stack.Regions, events.Regions = []EventStreamSetupRegion{}, []EventStreamSetupRegion{}
	var expected, launched, receiving, silent int
	for _, r := range delivery.Regions {
		sr := EventStreamSetupRegion{Region: r.Region, Expected: r.Expected}
		er := EventStreamSetupRegion{Region: r.Region, Expected: r.Expected}
		switch r.State {
		case StreamRegionReceiving:
			sr.State, sr.At = SetupDone, r.LastReceivedAt
			er.State, er.At = SetupDone, r.LastReceivedAt
		case StreamRegionSilent:
			sr.State, sr.At = SetupDone, r.LastReceivedAt
			er.State, er.At = SetupSilent, r.SilentSince
		default:
			sr.State, er.State = SetupUnknown, SetupPending
		}
		if r.Expected {
			expected++
			if sr.State == SetupDone {
				launched++
			}
			switch er.State {
			case SetupDone:
				receiving++
			case SetupSilent:
				silent++
			}
		}
		stack.Regions = append(stack.Regions, sr)
		events.Regions = append(events.Regions, er)
	}
	switch {
	case view.State != AgentEventStreamActive:
		stack.State, stack.Reason = SetupPending, setupStr("the event stream is not enabled")
		events.State, events.Reason = SetupPending, setupStr("the event stream is not enabled")
	case !delivery.Available:
		stack.State, stack.Reason = SetupUnknown, setupStr(delivery.Reason)
		events.State, events.Reason = SetupUnknown, setupStr(delivery.Reason)
	default:
		stack.State = setupRollup(launched, expected, SetupUnknown)
		if stack.State == SetupUnknown {
			stack.Reason = setupStr("no region has delivered yet; a stack is seen only by its first delivery")
		}
		events.State = setupRollup(receiving, expected, SetupPending)
		if events.State != SetupDone && silent > 0 && receiving == 0 {
			events.State = SetupSilent
		}
	}
	stages = append(stages, stack, events)

	out := EventStreamSetup{Stages: stages}
	for _, st := range stages {
		if st.State != SetupDone {
			out.Next = st.Stage
			break
		}
	}
	return out
}

// rollup is done when every expected region is, partial when some are, none
// otherwise.
func setupRollup(n, of int, none string) string {
	switch {
	case of > 0 && n == of:
		return SetupDone
	case n > 0:
		return SetupPartial
	}
	return none
}
