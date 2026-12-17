package services

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsmw "github.com/aws/aws-sdk-go-v2/aws/middleware"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/internal/vault"
)

/* aws_connection_check.go: "Test connection" for an AWS integration (P3
   health, AS-291; wt/CONTRACT-aws-health.md §H.5).

   DECISION P3H-1: two parts, labelled separately. (a) The destination check
   is SYNTHETIC: P1's monitoring probe re-reads (rate limited) each expected
   region's rule, target, API destination and connection; it proves
   configuration only. (b) The end-to-end test makes one real management
   read: AuthSec assumes the connector's discovery role with the session name
   authsec-test-<8 hex of the test id> and calls iam:GetAccountSummary
   (SecurityAudit grants it; CloudTrail records it in us-east-1). The stream
   ingest marks the test received when an event of THIS connector arrives
   with that session name, that event name and the discovery role as session
   issuer, and processed once the event's sinks returned (then passed).
   DECISION P3H-2: the read is AuthSec's own expected read (DECISION C4-3,
   detect.OwnExpected): it raises no alert, and nothing about it is excluded
   from detection by name -- the discovery role is an own role.
   DECISION P3H-3: no worker. A running test whose deadline (15 min) passed
   is timed out when it is read or when the next test starts; the optional
   "recorded by AWS" stage (cloudtrail:LookupEvents, Username = the session
   name) is checked while the test is read, at most once a minute.
   DECISION P3H-4: one running test per connector (a partial unique index). */

// Connection test states.
const (
	ConnTestRunning  = "running"
	ConnTestPassed   = "passed"
	ConnTestFailed   = "failed"
	ConnTestTimedOut = "timed_out"
)

// Connection test constants.
const (
	ConnTestSessionPrefix = "authsec-test-"
	ConnTestEventName     = "GetAccountSummary"
	ConnTestEventSource   = "iam.amazonaws.com"
	connTestDeadline      = 15 * time.Minute
	connTestLookupEvery   = time.Minute
	connTestAWSBudget     = 15 * time.Second
)

// Connection test error codes.
const (
	ConnTestCodeRunning     = "connection_test_running"
	ConnTestCodeUnavailable = "connection_test_unavailable"
	ConnTestCodeNoStream    = "event_stream_not_enabled"
)

/* ---------------------------------- gate ---------------------------------- */

var connTestGate = &agentSchemaGate{head: "455", relations: []string{"aws_connection_test"}}

// ConnectionTestStatus is whether the test can run (migration 455).
func ConnectionTestStatus(db *gorm.DB) (bool, string) { return connTestGate.status(db) }

/* --------------------------------- prober --------------------------------- */

// ConnectionTestProber makes the end-to-end test's AWS calls.
type ConnectionTestProber interface {
	// Generate assumes the connector's discovery role with sessionName and
	// makes one iam:GetAccountSummary. It returns the role it assumed and
	// AWS's request id.
	Generate(ctx context.Context, ws, connectorID uuid.UUID, sessionName string) (roleARN, requestID string, err error)
	// Recorded looks the call up in CloudTrail (LookupEvents, Username =
	// sessionName); "" while CloudTrail does not show it yet.
	Recorded(ctx context.Context, ws, connectorID uuid.UUID, sessionName string, since time.Time) (eventID string, err error)
}

// ErrConnTestAssume: the discovery role could not be assumed.
var ErrConnTestAssume = errors.New("the discovery role could not be assumed")

var connTestProberDeps struct {
	sync.RWMutex
	p ConnectionTestProber
}

// SetConnectionTestProber installs the prober (nil: none) and returns the undo.
func SetConnectionTestProber(p ConnectionTestProber) (restore func()) {
	connTestProberDeps.Lock()
	prev := connTestProberDeps.p
	connTestProberDeps.p = p
	connTestProberDeps.Unlock()
	return func() { SetConnectionTestProber(prev) }
}

func connectionTestProber() ConnectionTestProber {
	connTestProberDeps.RLock()
	defer connTestProberDeps.RUnlock()
	return connTestProberDeps.p
}

// InstallConnectionTestProber wires production: the discovery role through
// the onboarding service (ExternalIds in Vault). cmd/main.go calls it once.
func InstallConnectionTestProber(db *gorm.DB) {
	addr, tok := os.Getenv("VAULT_ADDR"), os.Getenv("VAULT_TOKEN")
	if addr == "" || tok == "" {
		log.Printf("[connection-test] VAULT_ADDR/VAULT_TOKEN not set: the end-to-end test cannot reach AWS")
		return
	}
	vc, err := vault.NewClient(addr, tok)
	if err != nil {
		log.Printf("[connection-test] vault client: %v; the end-to-end test cannot reach AWS", err)
		return
	}
	if connectionTestProber() == nil {
		SetConnectionTestProber(&liveConnTestProber{onb: NewAWSOnboardingService(db, vc)})
	}
}

type liveConnTestProber struct{ onb *AWSOnboardingService }

func (p *liveConnTestProber) config(ctx context.Context, ws, id uuid.UUID, session string) (aws.Config, string, error) {
	_, req, err := p.onb.assumeRequestFor(ws, id)
	if err != nil {
		return aws.Config{}, "", err
	}
	req.SessionName = session
	// IAM and its CloudTrail records are global; their events arrive in us-east-1.
	req.Region = "us-east-1"
	provider, ok := p.onb.verifier.(awsdiscovery.ConfigProvider)
	if !ok {
		return aws.Config{}, "", errors.New("this AWS verifier cannot produce a session config")
	}
	cfg, err := provider.Config(ctx, req)
	if err != nil {
		return aws.Config{}, req.RoleARN, fmt.Errorf("%w: %v", ErrConnTestAssume, err)
	}
	return cfg, req.RoleARN, nil
}

func (p *liveConnTestProber) Generate(ctx context.Context, ws, id uuid.UUID, session string) (string, string, error) {
	cfg, role, err := p.config(ctx, ws, id, session)
	if err != nil {
		return role, "", err
	}
	out, err := iam.NewFromConfig(cfg).GetAccountSummary(ctx, &iam.GetAccountSummaryInput{})
	if err != nil {
		if strings.Contains(err.Error(), "AssumeRole") {
			return role, "", fmt.Errorf("%w: %v", ErrConnTestAssume, err)
		}
		return role, "", err
	}
	rid, _ := awsmw.GetRequestIDMetadata(out.ResultMetadata)
	return role, rid, nil
}

func (p *liveConnTestProber) Recorded(ctx context.Context, ws, id uuid.UUID, session string, since time.Time) (string, error) {
	cfg, _, err := p.config(ctx, ws, id, session)
	if err != nil {
		return "", err
	}
	start := since.Add(-time.Minute)
	out, err := cloudtrail.NewFromConfig(cfg).LookupEvents(ctx, &cloudtrail.LookupEventsInput{
		LookupAttributes: []cttypes.LookupAttribute{{AttributeKey: cttypes.LookupAttributeKeyUsername, AttributeValue: aws.String(session)}},
		StartTime:        &start, MaxResults: aws.Int32(10)})
	if err != nil {
		return "", err
	}
	for _, e := range out.Events {
		if aws.ToString(e.EventName) == ConnTestEventName {
			return aws.ToString(e.EventId), nil
		}
	}
	return "", nil
}

/* ---------------------------------- view ---------------------------------- */

// ConnTestStage is one end-to-end stage.
type ConnTestStage struct {
	Stage    string         `json:"stage"`
	State    string         `json:"state"` // done | pending | not_checked | failed
	At       *time.Time     `json:"at"`
	Optional bool           `json:"optional,omitempty"`
	Evidence map[string]any `json:"evidence"`
}

// ConnTestDestinationRegion is one region of the destination check.
type ConnTestDestinationRegion struct {
	Region           string  `json:"region"`
	Status           string  `json:"status"`
	Reason           *string `json:"reason"`
	RuleState        *string `json:"rule_state"`
	TargetOK         bool    `json:"target_ok"`
	DestinationState *string `json:"destination_state"`
	ConnectionState  *string `json:"connection_state"`
}

// ConnTestDestinationCheck is part (a), synthetic.
type ConnTestDestinationCheck struct {
	Label   string                      `json:"label"`  // synthetic
	Proves  string                      `json:"proves"` // configuration
	Result  string                      `json:"result"` // passed | failed | unable_to_verify
	ReadAt  *time.Time                  `json:"read_at"`
	Note    *string                     `json:"note"`
	Regions []ConnTestDestinationRegion `json:"regions"`
}

// ConnTestError is why the end-to-end part did not pass.
type ConnTestError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// ConnTestEndToEnd is part (b).
type ConnTestEndToEnd struct {
	Label  string          `json:"label"`  // end_to_end
	Proves string          `json:"proves"` // delivery
	Result string          `json:"result"`
	Stages []ConnTestStage `json:"stages"`
	Error  *ConnTestError  `json:"error"`
}

// ConnectionTestView is a test as the API shows it.
type ConnectionTestView struct {
	ID               uuid.UUID                `json:"id"`
	ConnectorID      uuid.UUID                `json:"connector_id"`
	Status           string                   `json:"status"`
	CreatedAt        time.Time                `json:"created_at"`
	CreatedBy        string                   `json:"created_by"`
	DeadlineAt       time.Time                `json:"deadline_at"`
	FinishedAt       *time.Time               `json:"finished_at"`
	SessionName      string                   `json:"session_name"`
	DestinationCheck ConnTestDestinationCheck `json:"destination_check"`
	EndToEnd         ConnTestEndToEnd         `json:"end_to_end"`
}

type connTestRow struct {
	ID               uuid.UUID       `gorm:"column:id"`
	WorkspaceID      uuid.UUID       `gorm:"column:workspace_id"`
	ConnectorID      uuid.UUID       `gorm:"column:connector_id"`
	CreatedBy        string          `gorm:"column:created_by"`
	Status           string          `gorm:"column:status"`
	SessionName      string          `gorm:"column:session_name"`
	RoleARN          string          `gorm:"column:role_arn"`
	EventName        string          `gorm:"column:event_name"`
	AWSRequestID     string          `gorm:"column:aws_request_id"`
	GeneratedAt      *time.Time      `gorm:"column:generated_at"`
	RecordedAt       *time.Time      `gorm:"column:recorded_at"`
	RecordedEventID  string          `gorm:"column:recorded_event_id"`
	LookupCheckedAt  *time.Time      `gorm:"column:lookup_checked_at"`
	ReceivedAt       *time.Time      `gorm:"column:received_at"`
	ReceivedEventID  string          `gorm:"column:received_event_id"`
	ReceivedRegion   string          `gorm:"column:received_region"`
	ProcessedAt      *time.Time      `gorm:"column:processed_at"`
	DestinationCheck json.RawMessage `gorm:"column:destination_check"`
	ErrorCode        string          `gorm:"column:error_code"`
	ErrorMessage     string          `gorm:"column:error_message"`
	DeadlineAt       time.Time       `gorm:"column:deadline_at"`
	FinishedAt       *time.Time      `gorm:"column:finished_at"`
	CreatedAt        time.Time       `gorm:"column:created_at"`
}

const connTestCols = `id, workspace_id, connector_id, created_by, status, session_name, role_arn, event_name, aws_request_id,
	generated_at, recorded_at, recorded_event_id, lookup_checked_at, received_at, received_event_id, received_region,
	processed_at, destination_check, error_code, error_message, deadline_at, finished_at, created_at`

// ConnTestSessionName is a test's session name.
func ConnTestSessionName(id uuid.UUID) string {
	return ConnTestSessionPrefix + strings.ReplaceAll(id.String(), "-", "")[:8]
}

func stageAt(t *time.Time, ev map[string]any, stage string) ConnTestStage {
	st := ConnTestStage{Stage: stage, State: "pending", Evidence: map[string]any{}}
	if t != nil {
		at := t.UTC()
		st.State, st.At = "done", &at
		for k, v := range ev {
			st.Evidence[k] = v
		}
	}
	return st
}

func (r connTestRow) view() ConnectionTestView {
	v := ConnectionTestView{ID: r.ID, ConnectorID: r.ConnectorID, Status: r.Status, CreatedAt: r.CreatedAt.UTC(),
		CreatedBy: r.CreatedBy, DeadlineAt: r.DeadlineAt.UTC(), FinishedAt: r.FinishedAt, SessionName: r.SessionName}
	_ = json.Unmarshal(r.DestinationCheck, &v.DestinationCheck)
	if v.DestinationCheck.Label == "" {
		v.DestinationCheck = ConnTestDestinationCheck{Label: "synthetic", Proves: "configuration", Result: CompUnable,
			Regions: []ConnTestDestinationRegion{}}
	}
	gen := stageAt(r.GeneratedAt, map[string]any{"event_source": ConnTestEventSource, "event_name": r.EventName,
		"session_name": r.SessionName, "aws_request_id": r.AWSRequestID}, "generated")
	if r.GeneratedAt == nil && r.Status == ConnTestFailed {
		gen.State = "failed"
	}
	rec := stageAt(r.RecordedAt, map[string]any{"event_id": r.RecordedEventID, "basis": "cloudtrail:LookupEvents"}, "recorded_by_aws")
	rec.Optional = true
	if r.RecordedAt == nil && r.LookupCheckedAt == nil {
		rec.State = "not_checked"
	}
	ev := map[string]any{"event_id": r.ReceivedEventID, "region": r.ReceivedRegion}
	v.EndToEnd = ConnTestEndToEnd{Label: "end_to_end", Proves: "delivery", Result: r.Status, Stages: []ConnTestStage{
		gen, rec,
		stageAt(r.ReceivedAt, map[string]any{"basis": "receipt"}, "matched_and_delivered"),
		stageAt(r.ReceivedAt, ev, "received"),
		stageAt(r.ProcessedAt, map[string]any{"basis": "sinks returned"}, "processed"),
	}}
	if r.ErrorCode != "" {
		v.EndToEnd.Error = &ConnTestError{Code: r.ErrorCode, Message: r.ErrorMessage}
	}
	return v
}

/* --------------------------------- service -------------------------------- */

func connTestErr(status int, code, msg string, detail map[string]any) *GovError {
	return &GovError{Status: status, Code: code, Message: msg, Detail: detail}
}

// destinationCheck is part (a) from P1's readiness (synthetic).
func destinationCheck(r MonitoringReadiness) ConnTestDestinationCheck {
	out := ConnTestDestinationCheck{Label: "synthetic", Proves: "configuration", ReadAt: r.ReadAt, Regions: []ConnTestDestinationRegion{}}
	out.RefreshNote(r.RefreshRefused)
	eb := r.Components.EventBridge
	ready, unable := 0, 0
	for _, reg := range eb.Regions {
		d := ConnTestDestinationRegion{Region: reg.Region, Status: reg.Status, Reason: reg.ReasonCode}
		if reg.Rule != nil {
			d.RuleState, d.TargetOK = setupStr(reg.Rule.State), reg.Rule.TargetOK
		}
		if reg.Destination != nil {
			d.DestinationState, d.ConnectionState = setupStr(reg.Destination.State), setupStr(reg.Destination.ConnectionState)
		}
		switch reg.Status {
		case CompReady:
			ready++
		case CompUnable:
			unable++
		}
		out.Regions = append(out.Regions, d)
	}
	switch {
	case len(eb.Regions) > 0 && ready == len(eb.Regions):
		out.Result = "passed"
	case len(eb.Regions) == 0 || unable+ready == len(eb.Regions):
		out.Result = CompUnable
	default:
		out.Result = "failed"
	}
	return out
}

// RefreshNote records why the check used a cached read.
func (c *ConnTestDestinationCheck) RefreshNote(refused *string) {
	if refused != nil && *refused != "" {
		n := "the read is cached: " + *refused
		c.Note = &n
	}
}

// StartConnectionTest runs POST .../health/test: the destination check, then
// the end-to-end call; the ingest completes the test when the event arrives.
func (s *AgentRuntimeIngestService) StartConnectionTest(ctx context.Context, ws, connectorID uuid.UUID, actor string) (*ConnectionTestView, error) {
	if ok, reason := ConnectionTestStatus(s.db); !ok {
		return nil, connTestErr(http.StatusServiceUnavailable, ConnTestCodeUnavailable, "Test connection is not available on this server.",
			map[string]any{"reason": reason})
	}
	view, err := s.Get(ctx, ws, connectorID)
	if err != nil {
		return nil, err
	}
	if view.State != AgentEventStreamActive {
		return nil, connTestErr(http.StatusConflict, ConnTestCodeNoStream,
			"Live monitoring is not enabled for this integration, so no event can be delivered; enable the event stream first.", nil)
	}
	now := s.now().UTC()
	id := uuid.New()
	row := connTestRow{ID: id, WorkspaceID: ws, ConnectorID: connectorID, CreatedBy: truncate(actor, 256), Status: ConnTestRunning,
		SessionName: ConnTestSessionName(id), EventName: ConnTestEventName, DeadlineAt: now.Add(connTestDeadline), CreatedAt: now}
	err = tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		if err := expireConnTests(tx, ws, connectorID, now); err != nil {
			return err
		}
		// TENANT-EXEMPT: runs inside the caller's tenancy.InWorkspace/InWorkspaceRead transaction (RLS, app.workspace_id set); workspace_id and connector bound.
		return tx.Exec(`INSERT INTO aws_connection_test (id, workspace_id, connector_id, created_by, status, session_name, event_name,
		                  deadline_at, created_at, updated_at) VALUES (?, ?, ?, ?, 'running', ?, ?, ?, ?, ?)`,
			row.ID, ws, connectorID, row.CreatedBy, row.SessionName, row.EventName, row.DeadlineAt, now, now).Error
	})
	if err != nil {
		if isUniqueViolation(err, "uq_aws_connection_test_running") {
			running, _ := s.runningConnTest(ctx, ws, connectorID)
			detail := map[string]any{}
			if running != uuid.Nil {
				detail["test_id"] = running
			}
			return nil, connTestErr(http.StatusConflict, ConnTestCodeRunning, "A connection test is already running for this integration.", detail)
		}
		return nil, err
	}

	// (a) Synthetic destination check (P1's probe, refresh rate limited).
	dc := ConnTestDestinationCheck{Label: "synthetic", Proves: "configuration", Result: CompUnable, Regions: []ConnTestDestinationRegion{}}
	if delivery, derr := s.Delivery(ctx, ws, connectorID); derr == nil {
		if _, readiness, _, rerr := s.SetupAndReadiness(ctx, ws, connectorID, view, delivery, true); rerr == nil {
			dc = destinationCheck(readiness)
		}
	}
	dcJSON, _ := json.Marshal(dc)

	// (b) The end-to-end call.
	var roleARN, requestID, code, msg string
	var genAt *time.Time
	if p := connectionTestProber(); p == nil {
		code, msg = "aws_unavailable", "This AuthSec deployment cannot reach AWS (no secrets store), so no test activity was generated."
	} else {
		actx, cancel := context.WithTimeout(ctx, connTestAWSBudget)
		var gerr error
		roleARN, requestID, gerr = p.Generate(actx, ws, connectorID, row.SessionName)
		cancel()
		switch {
		case errors.Is(gerr, ErrConnTestAssume):
			code, msg = "assume_failed", "AuthSec could not assume the discovery role, so no test activity was generated."
		case gerr != nil:
			code, msg = "call_failed", "The test call iam:GetAccountSummary failed: "+truncate(gerr.Error(), 300)
		default:
			t := s.now().UTC()
			genAt = &t
		}
	}
	err = tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		// TENANT-EXEMPT: runs inside the caller's tenancy.InWorkspace/InWorkspaceRead transaction (RLS, app.workspace_id set); workspace_id and connector bound.
		q := `UPDATE aws_connection_test SET destination_check = ?::jsonb, role_arn = ?, aws_request_id = ?, generated_at = ?, updated_at = now()`
		args := []any{string(dcJSON), truncate(roleARN, 2048), truncate(requestID, 128), genAt}
		if code != "" {
			q += `, status = 'failed', error_code = ?, error_message = ?, finished_at = now()`
			args = append(args, code, truncate(msg, 2000))
		}
		q += ` WHERE workspace_id = ? AND id = ? AND status = 'running'`
		args = append(args, ws, id)
		return tx.Exec(q, args...).Error
	})
	if err != nil {
		return nil, err
	}
	return s.ConnectionTest(ctx, ws, connectorID, id)
}

// expireConnTests times out the connector's running tests past their deadline.
func expireConnTests(tx *gorm.DB, ws, connectorID uuid.UUID, now time.Time) error {
	// TENANT-EXEMPT: runs inside the caller's tenancy.InWorkspace/InWorkspaceRead transaction (RLS, app.workspace_id set); workspace_id and connector bound.
	return tx.Exec(`UPDATE aws_connection_test SET status = 'timed_out', finished_at = ?, updated_at = ?,
	                  error_code = 'not_received',
	                  error_message = CASE WHEN received_at IS NULL
	                      THEN 'The test event did not reach AuthSec within 15 minutes. Check the destination check and the delivery diagnostics.'
	                      ELSE 'The test event arrived but was not processed within 15 minutes.' END
	                WHERE workspace_id = ? AND connector_id = ? AND status = 'running' AND deadline_at < ?`,
		now, now, ws, connectorID, now).Error
}

func (s *AgentRuntimeIngestService) runningConnTest(ctx context.Context, ws, connectorID uuid.UUID) (uuid.UUID, error) {
	var ids []uuid.UUID
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		// TENANT-EXEMPT: runs inside the caller's tenancy.InWorkspace/InWorkspaceRead transaction (RLS, app.workspace_id set); workspace_id and connector bound.
		return tx.Raw(`SELECT id FROM aws_connection_test WHERE workspace_id = ? AND connector_id = ? AND status = 'running' LIMIT 1`,
			ws, connectorID).Scan(&ids).Error
	})
	if err != nil || len(ids) == 0 {
		return uuid.Nil, err
	}
	return ids[0], nil
}

// ConnectionTest is GET .../health/test/:tid. A running test past its
// deadline is timed out here; while it runs, the optional "recorded by AWS"
// stage is checked at most once a minute.
func (s *AgentRuntimeIngestService) ConnectionTest(ctx context.Context, ws, connectorID, testID uuid.UUID) (*ConnectionTestView, error) {
	if ok, reason := ConnectionTestStatus(s.db); !ok {
		return nil, connTestErr(http.StatusServiceUnavailable, ConnTestCodeUnavailable, "Test connection is not available on this server.",
			map[string]any{"reason": reason})
	}
	if _, err := s.Get(ctx, ws, connectorID); err != nil {
		return nil, err
	}
	now := s.now().UTC()
	var rows []connTestRow
	err := tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		if err := expireConnTests(tx, ws, connectorID, now); err != nil {
			return err
		}
		// TENANT-EXEMPT: runs inside the caller's tenancy.InWorkspace/InWorkspaceRead transaction (RLS, app.workspace_id set); workspace_id and connector bound.
		return tx.Raw(`SELECT `+connTestCols+` FROM aws_connection_test WHERE workspace_id = ? AND connector_id = ? AND id = ?`,
			ws, connectorID, testID).Scan(&rows).Error
	})
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, GovNotFound()
	}
	r := rows[0]
	if p := connectionTestProber(); p != nil && r.Status == ConnTestRunning && r.GeneratedAt != nil && r.RecordedAt == nil &&
		(r.LookupCheckedAt == nil || now.Sub(*r.LookupCheckedAt) >= connTestLookupEvery) {
		actx, cancel := context.WithTimeout(ctx, 8*time.Second)
		eventID, lerr := p.Recorded(actx, ws, connectorID, r.SessionName, *r.GeneratedAt)
		cancel()
		if lerr != nil {
			log.Printf("[connection-test] lookup workspace=%s connector=%s test=%s outcome=failed err=%v", ws, connectorID, r.ID, lerr)
		}
		var recAt *time.Time
		if eventID != "" {
			recAt = &now
			r.RecordedAt, r.RecordedEventID = recAt, truncate(eventID, 256)
		}
		r.LookupCheckedAt = &now
		_ = tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
			// TENANT-EXEMPT: runs inside the caller's tenancy.InWorkspace/InWorkspaceRead transaction (RLS, app.workspace_id set); workspace_id and connector bound.
			return tx.Exec(`UPDATE aws_connection_test SET lookup_checked_at = ?, recorded_at = COALESCE(recorded_at, ?),
			                  recorded_event_id = CASE WHEN recorded_event_id = '' THEN ? ELSE recorded_event_id END, updated_at = now()
			                WHERE workspace_id = ? AND id = ?`, now, recAt, r.RecordedEventID, ws, r.ID).Error
		})
	}
	v := r.view()
	return &v, nil
}

// ConnectionTests lists the connector's 10 newest tests.
func (s *AgentRuntimeIngestService) ConnectionTests(ctx context.Context, ws, connectorID uuid.UUID) ([]ConnectionTestView, error) {
	if ok, reason := ConnectionTestStatus(s.db); !ok {
		return nil, connTestErr(http.StatusServiceUnavailable, ConnTestCodeUnavailable, "Test connection is not available on this server.",
			map[string]any{"reason": reason})
	}
	if _, err := s.Get(ctx, ws, connectorID); err != nil {
		return nil, err
	}
	rows, err := s.recentConnTests(ctx, ws, connectorID, 10)
	if err != nil {
		return nil, err
	}
	out := make([]ConnectionTestView, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.view())
	}
	return out, nil
}

func (s *AgentRuntimeIngestService) recentConnTests(ctx context.Context, ws, connectorID uuid.UUID, limit int) ([]connTestRow, error) {
	now := s.now().UTC()
	var rows []connTestRow
	err := tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		if err := expireConnTests(tx, ws, connectorID, now); err != nil {
			return err
		}
		// TENANT-EXEMPT: runs inside the caller's tenancy.InWorkspace/InWorkspaceRead transaction (RLS, app.workspace_id set); workspace_id and connector bound.
		return tx.Raw(`SELECT `+connTestCols+` FROM aws_connection_test WHERE workspace_id = ? AND connector_id = ?
		               ORDER BY created_at DESC, id DESC LIMIT ?`, ws, connectorID, limit).Scan(&rows).Error
	})
	return rows, err
}

/* --------------------------------- ingest --------------------------------- */

// connTestEvents are the events that may be a test's: the test call, made
// in an authsec-test-* session.
func connTestEvents(events []agentruntime.Event) []agentruntime.Event {
	var out []agentruntime.Event
	for _, e := range events {
		if e.EventName == ConnTestEventName && e.EventSource == ConnTestEventSource &&
			strings.HasPrefix(e.SessionName, ConnTestSessionPrefix) && e.SessionIssuerARN != "" {
			out = append(out, e)
		}
	}
	return out
}

// markConnectionTests records, for the stream ingest, that a running test's
// event arrived (processed=false, before the sinks) or was processed (after
// they returned; the test passes). Only an event of the test's own
// connector, session name and discovery role counts. Best effort: a failure
// is logged and never fails the delivery.
func (s *AgentRuntimeIngestService) markConnectionTests(ctx context.Context, ws, connectorID uuid.UUID, events []agentruntime.Event, processed bool) {
	cand := connTestEvents(events)
	if len(cand) == 0 {
		return
	}
	// TENANT-EXEMPT: the 455 schema check reads the Postgres catalog only.
	if ok, _ := ConnectionTestStatus(s.db); !ok {
		return
	}
	now := s.now().UTC()
	err := tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		for _, e := range cand {
			// TENANT-EXEMPT: runs inside the caller's tenancy.InWorkspace/InWorkspaceRead transaction (RLS, app.workspace_id set); workspace_id and connector bound.
			q := `UPDATE aws_connection_test SET received_at = COALESCE(received_at, ?),
			        received_event_id = CASE WHEN received_event_id = '' THEN ? ELSE received_event_id END,
			        received_region = CASE WHEN received_region = '' THEN ? ELSE received_region END, updated_at = ?`
			args := []any{now, truncate(e.EventID, 256), truncate(e.Region, 64), now}
			if processed {
				q += `, processed_at = ?, status = 'passed', finished_at = ?`
				args = append(args, now, now)
			}
			q += ` WHERE workspace_id = ? AND connector_id = ? AND session_name = ? AND status = 'running'
			         AND role_arn <> '' AND lower(role_arn) = lower(?)`
			args = append(args, ws, connectorID, e.SessionName, e.SessionIssuerARN)
			if err := tx.Exec(q, args...).Error; err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		log.Printf("[connection-test] mark workspace=%s connector=%s processed=%t outcome=failed err=%v", ws, connectorID, processed, err)
	}
}
