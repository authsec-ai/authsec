package services

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
	repositories "github.com/authsec-ai/authsec/repository"
)

// The setup state of GET .../event-stream (SPEC-authsec-iga-backend.md §5.4
// item 5; enable and rotate are in agent_event_stream_enable.go). This file
// reads the graph's publication table, so the IGA isolation check scans it:
// it reads cloud_connector and cloud_scan_run (shared, allowed) and
// iga_publication, and writes nothing.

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

// SetupStages is every stage buildEventStreamSetup decides, in order.
// GET .../event-stream adds the monitoring stages (SetupStagesAll,
// agent_event_stream_readiness.go) between stack_launched and
// events_received.
var SetupStages = []string{SetupStageRoleVerified, SetupStageFirstScan, SetupStageGraphPublished,
	SetupStageStackLaunched, SetupStageEventsReceived}

// EventStreamSetup is GET .../event-stream's setup block: one entry per
// stage, each with its scope (account: the stage is one fact for the whole
// account; region: per expected region, in regions).
type EventStreamSetup struct {
	Stages []EventStreamSetupStage `json:"stages"`
	// Next is the first stage not done ("" when every stage is done).
	Next string `json:"next"`
	// Blocker is what Next is about: its stage, reason code, action and the
	// regions it holds (null when Next is ""). AWS unified onboarding P1.
	Blocker *SetupBlocker `json:"blocker"`
}

// SetupBlocker is the next stage's reason and action.
type SetupBlocker struct {
	Stage      string   `json:"stage"`
	State      string   `json:"state"`
	ReasonCode *string  `json:"reason_code"`
	Action     *string  `json:"action"`
	Regions    []string `json:"regions"`
	Message    *string  `json:"message"`
}

// EventStreamSetupStage is one stage.
type EventStreamSetupStage struct {
	Stage  string     `json:"stage"`
	Scope  string     `json:"scope"` // account | region
	State  string     `json:"state"`
	At     *time.Time `json:"at"`
	Reason *string    `json:"reason"`
	// ReasonCode and Action: the stable code of Reason and what to do about
	// it (wt/CONTRACT-aws-readiness.md §3); null when nothing is to be done.
	ReasonCode *string `json:"reason_code"`
	Action     *string `json:"action"`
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
	Region     string     `json:"region"`
	Expected   bool       `json:"expected"`
	State      string     `json:"state"`
	At         *time.Time `json:"at"`
	ReasonCode *string    `json:"reason_code"`
	Action     *string    `json:"action"`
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

// Setup returns the connector's setup state per stage and region, the
// monitoring stages included (SetupAndReadiness, from the cached read).
// delivery is the stream's delivery (Delivery), read by the caller for the
// same GET.
func (s *AgentRuntimeIngestService) Setup(ctx context.Context, ws, connectorID uuid.UUID, view AgentEventStreamView,
	delivery StreamDelivery) (EventStreamSetup, error) {
	setup, _, _, err := s.SetupAndReadiness(ctx, ws, connectorID, view, delivery, false)
	return setup, err
}

// setupBase is the stages buildEventStreamSetup decides with the stack
// reads applied, and the stack reads.
func (s *AgentRuntimeIngestService) setupBase(ctx context.Context, ws, connectorID uuid.UUID, view AgentEventStreamView,
	delivery StreamDelivery) (EventStreamSetup, map[string]stackRead, error) {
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
		return EventStreamSetup{}, nil, err
	}
	setup := buildEventStreamSetup(conn, scan, graph, graphSchema, view, delivery)
	// Stack launched from CloudFormation (DECISION F4-12).
	stacks := readEventStreamStacks(ctx, ws, connectorID, view, delivery)
	return withStackReads(setup, view, delivery, stacks), stacks, nil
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
