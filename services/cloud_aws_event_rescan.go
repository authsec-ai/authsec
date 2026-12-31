package services

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"golang.org/x/time/rate"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
	repositories "github.com/authsec-ai/authsec/repository"
)

// Event-triggered AWS rescans (SPEC-aws-scheduled-scans.md, "Trigger and audit").
//
// A CloudTrail management event that the live stream delivers (POST
// /authsec/ingest/aws/events), that succeeded, and that changes something an
// AWS scan inventories asks for a scan of its connector. The event is a hint
// and the scan confirms: nothing here edits the inventory, trusts what the
// event says, or changes a case. It queues the same cloud_scan_run "Scan now"
// and the scheduler queue (trigger "event"), and the scan worker runs it.
//
// Per connector:
//   - debounced: at most one event-triggered scan per EventScanDebounce, with
//     one trailing request for the events that arrive meanwhile;
//   - never while a scan is queued or running. A queued run, or a run that
//     started after the change, already covers it; a run that started before
//     it is waited out and the request tried again;
//   - within the scheduler's own limits: the connector is active; a schedule
//     the scheduler paused after repeated failures, or schedPauseAfter failed
//     runs in a row, stop it; and at most schedBatch triggered scans are queued
//     per schedTick in a process, the scheduler's own throughput;
//   - only the stream triggers. The poller reads CloudTrail inside a scan and
//     the trail backfill reads history: either would make every scan ask for
//     the next one.
//
// The trigger (event name, time, caller) is recorded in the audit row written
// in the enqueue's own transaction (action scan.event_triggered, resource the
// run): cloud_scan_run has no column for it, and GET .../scan-runs reads it
// back from there (EventScanTriggers). Pending requests live in this process;
// a restart re-derives them (RecoverEventScans, DECISION PV-7) from the
// stream's evidence of the last EventScanRecoverWindow, which every delivery
// records before it asks: a request whose change a later scan already read
// settles as "covered", so recovering twice queues nothing twice.

const (
	// CloudScanTriggerEvent is cloud_scan_run.trigger for a scan an AWS event
	// asked for (beside models.CloudScanTriggerManual and Scheduled).
	CloudScanTriggerEvent = "event"

	// EventScanDebounce is the least time between two event-triggered scans
	// of one connector.
	EventScanDebounce = 15 * time.Minute

	// eventScanLiveRetry is how soon a request waiting on a running scan, or
	// on a failed attempt, is tried again.
	eventScanLiveRetry = 5 * time.Minute
	// eventScanSettle: a scan that started this long after the change's event
	// time reads it (IAM is eventually consistent for seconds).
	eventScanSettle = time.Minute
	// eventScanAttemptTimeout bounds one attempt's transaction.
	eventScanAttemptTimeout = 30 * time.Second
	// eventScanMaxErrors failed attempts in a row drop a request.
	eventScanMaxErrors = 3
	// eventScanMaxPending bounds the connectors waiting in one process.
	eventScanMaxPending = 10000

	eventScanAuditAction   = "scan.event_triggered"
	eventScanAuditResource = "cloud_scan_run"
)

// inventoryChangeEvents are the CloudTrail management events, by event source,
// that change what an AWS scan inventories: identities and their policies,
// tags and keys; Lambda functions; S3 buckets and their policies and public
// access; DynamoDB tables; Secrets Manager secrets; ECS services and task
// definitions; Bedrock agents; AgentCore runtimes and gateways; Cognito
// identity pool roles. Only a successful call triggers (InventoryChangeEvent).
// Lambda's names carry an API version suffix in CloudTrail
// ("CreateFunction20150331"), stripped before the lookup. S3's public access
// block is logged as PutBucketPublicAccessBlock. DynamoDB, ECS and AgentCore
// arrive only when the stream stack forwards every management event (its
// ForwardAllManagementEvents, on by default); AgentCore's control-plane event
// source is UNVERIFIED against a lab record.
var inventoryChangeEvents = map[string][]string{
	"iam.amazonaws.com": {
		"CreateUser", "DeleteUser", "UpdateUser",
		"CreateRole", "DeleteRole", "UpdateRole", "UpdateRoleDescription",
		"CreateGroup", "DeleteGroup", "UpdateGroup",
		"CreatePolicy", "DeletePolicy",
		"CreatePolicyVersion", "DeletePolicyVersion", "SetDefaultPolicyVersion",
		"CreateAccessKey", "DeleteAccessKey", "UpdateAccessKey",
		"CreateLoginProfile", "DeleteLoginProfile", "UpdateLoginProfile",
		"AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy",
		"DetachUserPolicy", "DetachRolePolicy", "DetachGroupPolicy",
		"PutUserPolicy", "PutRolePolicy", "PutGroupPolicy",
		"DeleteUserPolicy", "DeleteRolePolicy", "DeleteGroupPolicy",
		"PutUserPermissionsBoundary", "PutRolePermissionsBoundary",
		"DeleteUserPermissionsBoundary", "DeleteRolePermissionsBoundary",
		"AddUserToGroup", "RemoveUserFromGroup",
		"TagRole", "TagUser", "UntagRole", "UntagUser",
		"UpdateAssumeRolePolicy",
	},
	"lambda.amazonaws.com": {"CreateFunction", "DeleteFunction", "UpdateFunctionConfiguration"},
	"s3.amazonaws.com": {
		"CreateBucket", "DeleteBucket", "PutBucketPolicy", "DeleteBucketPolicy",
		"PutBucketPublicAccessBlock", "DeleteBucketPublicAccessBlock",
		"PutBucketTagging", "DeleteBucketTagging",
	},
	"dynamodb.amazonaws.com":          {"CreateTable", "DeleteTable", "TagResource", "UntagResource"},
	"secretsmanager.amazonaws.com":    {"CreateSecret", "DeleteSecret", "PutResourcePolicy", "DeleteResourcePolicy", "TagResource", "UntagResource"},
	"ecs.amazonaws.com":               {"CreateService", "DeleteService", "UpdateService", "RegisterTaskDefinition"},
	"bedrock.amazonaws.com":           {"CreateAgent", "DeleteAgent", "UpdateAgent"},
	"bedrock-agentcore.amazonaws.com": {"CreateAgentRuntime", "DeleteAgentRuntime", "CreateGateway", "DeleteGateway"},
	"cognito-identity.amazonaws.com":  {"SetIdentityPoolRoles", "CreateIdentityPool", "DeleteIdentityPool", "UpdateIdentityPool"},
	// Deletions a scan must see to drop what it inventoried (PURGE-REQUIREMENT
	// §1, AS-234): instances, task definitions, instance profiles, identity
	// providers, user pools, keys scheduled for deletion, parameters, queues
	// and topics.
	"ec2.amazonaws.com":         {"RunInstances", "TerminateInstances", "AssociateIamInstanceProfile", "DisassociateIamInstanceProfile", "ReplaceIamInstanceProfileAssociation"},
	"cognito-idp.amazonaws.com": {"CreateUserPool", "DeleteUserPool", "UpdateUserPool"},
	"kms.amazonaws.com":         {"ScheduleKeyDeletion", "CancelKeyDeletion", "PutKeyPolicy"},
	"ssm.amazonaws.com":         {"DeleteParameter", "DeleteParameters"},
	"sqs.amazonaws.com":         {"CreateQueue", "DeleteQueue", "SetQueueAttributes"},
	"sns.amazonaws.com":         {"CreateTopic", "DeleteTopic", "SetTopicAttributes"},
}

func init() {
	inventoryChangeEvents["iam.amazonaws.com"] = append(inventoryChangeEvents["iam.amazonaws.com"],
		"CreateInstanceProfile", "DeleteInstanceProfile", "AddRoleToInstanceProfile", "RemoveRoleFromInstanceProfile",
		"CreateOpenIDConnectProvider", "DeleteOpenIDConnectProvider", "CreateSAMLProvider", "DeleteSAMLProvider")
	inventoryChangeEvents["ecs.amazonaws.com"] = append(inventoryChangeEvents["ecs.amazonaws.com"],
		"DeregisterTaskDefinition", "DeleteTaskDefinitions")
	for src, names := range inventoryChangeEvents {
		for _, n := range names {
			inventoryChangeSet[src+"|"+n] = true
		}
	}
}

var inventoryChangeSet = func() map[string]bool {
	m := map[string]bool{}
	for src, names := range inventoryChangeEvents {
		for _, n := range names {
			m[src+"|"+n] = true
		}
	}
	return m
}()

var lambdaEventVersion = regexp.MustCompile(`\d{8}(v\d+)?$`)

// InventoryChangeEvent reports whether e is a successful management call that
// changes something an AWS scan inventories (inventoryChangeEvents).
func InventoryChangeEvent(e agentruntime.Event) bool {
	if e.ErrorCode != "" || !e.IsAPICall() || (e.EventCategory != "" && e.EventCategory != "Management") {
		return false
	}
	name := e.EventName
	if e.EventSource == "lambda.amazonaws.com" {
		name = lambdaEventVersion.ReplaceAllString(name, "")
	}
	return inventoryChangeSet[e.EventSource+"|"+name]
}

// EventScanTrigger is the change that started an event-triggered scan: the
// newest qualifying event of the request, and how many it answers.
type EventScanTrigger struct {
	EventID     string    `json:"event_id"`
	EventSource string    `json:"event_source"`
	EventName   string    `json:"event_name"`
	EventTime   time.Time `json:"event_time"`
	Region      string    `json:"region"`
	// By is the caller: its ARN (credential-shaped text in an assumed role's
	// session name removed, as on alerts: agentruntime.RedactPrincipalARN),
	// else the service that called, else its identity type.
	By     string `json:"by"`
	Events int    `json:"events"`
}

func eventScanTriggerOf(e agentruntime.Event) EventScanTrigger {
	by := agentruntime.RedactPrincipalARN(e.PrincipalARN)
	if by == "" {
		by = e.InvokedBy
	}
	if by == "" {
		by = e.PrincipalType
	}
	return EventScanTrigger{EventID: e.EventID, EventSource: e.EventSource, EventName: e.EventName,
		EventTime: e.EventTime.UTC(), Region: e.Region, By: by}
}

// eventScanPending is one connector's waiting request.
type eventScanPending struct {
	ws   uuid.UUID
	trig EventScanTrigger
	// cutoff: a scan that started at or after it read every pending change
	// (the later of each event's time plus eventScanSettle and its receipt).
	cutoff time.Time
	seq    uint64 // bumped by every request; an attempt clears only what it saw
	errors int    // failed attempts in a row
}

// EventRescanner turns inventory-changing events into debounced scan requests.
type EventRescanner struct {
	db    *gorm.DB
	now   func() time.Time
	limit *rate.Limiter

	mu      sync.Mutex
	pending map[uuid.UUID]*eventScanPending
}

// NewEventRescanner builds a rescanner over db.
func NewEventRescanner(db *gorm.DB) *EventRescanner {
	return &EventRescanner{db: db, now: time.Now, pending: map[uuid.UUID]*eventScanPending{},
		limit: rate.NewLimiter(rate.Every(schedTick/schedBatch), schedBatch)}
}

var eventRescanner atomic.Pointer[EventRescanner]

// InstallEventRescan turns on event-triggered scans in this process
// (cmd/main.go, with the scan worker and the scheduler that run them), and
// re-derives the requests a restart forgot (RecoverEventScans).
func InstallEventRescan(db *gorm.DB) {
	r := NewEventRescanner(db)
	eventRescanner.Store(r)
	go func() {
		if n, err := r.RecoverEventScans(context.Background()); err != nil {
			log.Printf("[aws-event-scan] stage=recover outcome=error err=%v", err)
		} else if n > 0 {
			log.Printf("[aws-event-scan] stage=recover outcome=requested connectors=%d", n)
		}
	}()
}

// EventScanRecoverWindow is how far back a restart looks for stream events
// whose rescan may not have been queued.
const EventScanRecoverWindow = 24 * time.Hour

// eventScanRecoverMax bounds the events read back per workspace.
const eventScanRecoverMax = 2000

// RecoverEventScans asks again, for every active AWS connector, for the
// rescans the stream's inventory changes of the last EventScanRecoverWindow
// asked for. try() settles each: a scan that started after the change covers
// it, so only a change no scan has read yet queues one. It returns how many
// connectors were asked for.
func (r *EventRescanner) RecoverEventScans(ctx context.Context) (int, error) {
	// TENANT-EXEMPT: the workspace registry read (workspace ids only); every per-workspace read below runs under RLS.
	wss, err := listWorkspaceIDs(ctx, r.db)
	if err != nil {
		return 0, err
	}
	names := map[string]bool{}
	for _, list := range inventoryChangeEvents {
		for _, n := range list {
			names[n] = true
		}
	}
	nameList := make([]string, 0, len(names))
	for n := range names {
		nameList = append(nameList, n)
	}
	since := r.now().UTC().Add(-EventScanRecoverWindow)
	asked := 0
	for _, ws := range wss {
		var rows []struct {
			ConnectorID uuid.UUID
			EventID     string
			EventSource string
			EventName   string
			EventTime   time.Time
			Region      string
			Principal   string
		}
		err := tenancy.InWorkspaceRead(ctx, r.db, ws, func(tx *gorm.DB) error {
			return tx.Raw(`SELECT e.connector_id, e.event_id, e.event_source, e.event_name, e.event_time, e.region, e.principal
			                 FROM agent_evidence_event e
			                 JOIN cloud_connector c ON c.workspace_id = e.workspace_id AND c.id = e.connector_id
			                WHERE e.workspace_id = ? AND e.source = ? AND e.event_time >= ? AND COALESCE(e.error_code, '') = ''
			                  AND e.event_name IN ? AND c.provider = ? AND c.status = ?
			                ORDER BY e.event_time DESC LIMIT ?`,
				ws, agentruntime.DeliveryAWSStream, since, nameList, models.CloudProviderAWS, models.CloudConnectorActive,
				eventScanRecoverMax).Scan(&rows).Error
		})
		if err != nil {
			return asked, err
		}
		by := map[uuid.UUID][]agentruntime.Event{}
		for _, x := range rows {
			e := agentruntime.Event{EventID: x.EventID, EventSource: x.EventSource, EventName: x.EventName,
				EventTime: x.EventTime, Region: x.Region, PrincipalARN: x.Principal, EventCategory: "Management"}
			if InventoryChangeEvent(e) {
				by[x.ConnectorID] = append(by[x.ConnectorID], e)
			}
		}
		for conn, events := range by {
			r.Request(ws, conn, events)
			asked++
		}
	}
	return asked, nil
}

// requestEventScan hands a stream delivery's new events to the installed
// rescanner; nothing without one. It never blocks or fails the delivery.
func requestEventScan(ws, connectorID uuid.UUID, events []agentruntime.Event) {
	if r := eventRescanner.Load(); r != nil {
		r.Request(ws, connectorID, events)
	}
}

// Request records the inventory changes among events and, unless an attempt
// for the connector is already running or waiting, starts one.
func (r *EventRescanner) Request(ws, connectorID uuid.UUID, events []agentruntime.Event) {
	now := r.now().UTC()
	var trig *EventScanTrigger
	var cutoff time.Time
	n := 0
	for _, e := range events {
		if !InventoryChangeEvent(e) {
			continue
		}
		n++
		c := now
		if !e.EventTime.IsZero() && e.EventTime.Add(eventScanSettle).Before(c) {
			c = e.EventTime.Add(eventScanSettle).UTC()
		}
		if c.After(cutoff) {
			cutoff = c
		}
		if trig == nil || e.EventTime.After(trig.EventTime) {
			t := eventScanTriggerOf(e)
			trig = &t
		}
	}
	if n == 0 || ws == uuid.Nil || connectorID == uuid.Nil {
		return
	}
	r.mu.Lock()
	p, waiting := r.pending[connectorID]
	if !waiting {
		if len(r.pending) >= eventScanMaxPending {
			r.mu.Unlock()
			log.Printf("[aws-event-scan] stage=request outcome=dropped_full workspace=%s connector=%s", ws, connectorID)
			return
		}
		p = &eventScanPending{ws: ws}
		r.pending[connectorID] = p
	}
	events0 := p.trig.Events
	if p.trig.EventName == "" || !trig.EventTime.Before(p.trig.EventTime) {
		p.trig = *trig
	}
	p.trig.Events = events0 + n
	if cutoff.After(p.cutoff) {
		p.cutoff = cutoff
	}
	p.seq++
	r.mu.Unlock()
	if !waiting {
		go r.attempt(connectorID)
	}
}

// attempt tries the connector's request once and then clears it, or tries
// again when try says to wait.
func (r *EventRescanner) attempt(connectorID uuid.UUID) {
	r.mu.Lock()
	p := r.pending[connectorID]
	if p == nil {
		r.mu.Unlock()
		return
	}
	snap := *p
	r.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), eventScanAttemptTimeout)
	outcome, wait, err := r.try(ctx, connectorID, snap)
	cancel()

	lg := "workspace=" + snap.ws.String() + " connector=" + connectorID.String()
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		p.errors++
		if p.errors >= eventScanMaxErrors {
			delete(r.pending, connectorID)
			log.Printf("[aws-event-scan] stage=attempt outcome=dropped_errors %s err=%v", lg, err)
			return
		}
		log.Printf("[aws-event-scan] stage=attempt outcome=error %s retry_in=%s err=%v", lg, eventScanLiveRetry, err)
		wait = eventScanLiveRetry
	} else {
		p.errors = 0
	}
	if wait > 0 {
		if err == nil {
			log.Printf("[aws-event-scan] stage=attempt outcome=%s %s retry_in=%s", outcome, lg, wait.Round(time.Second))
		}
		time.AfterFunc(wait, func() { r.attempt(connectorID) })
		return
	}
	if outcome != "queued" {
		log.Printf("[aws-event-scan] stage=attempt outcome=%s %s event=%s:%s", outcome, lg, snap.trig.EventSource, snap.trig.EventName)
	}
	if p.seq == snap.seq {
		delete(r.pending, connectorID)
		return
	}
	// Events arrived during the attempt: one more, which a scan just queued
	// covers, and the debounce otherwise holds back.
	go r.attempt(connectorID)
}

// try decides, in one workspace transaction, whether the request queues a
// scan now: outcome says what happened, and wait > 0 asks to be tried again.
func (r *EventRescanner) try(ctx context.Context, connectorID uuid.UUID, p eventScanPending) (string, time.Duration, error) {
	ws := p.ws
	var (
		outcome string
		wait    time.Duration
		runID   uuid.UUID
	)
	err := tenancy.InWorkspace(ctx, r.db, ws, func(tx *gorm.DB) error {
		outcome, wait, runID = "", 0, uuid.Nil
		now := r.now().UTC()
		conn, err := loadAWSConnector(tx, ws, connectorID)
		if errors.Is(err, repositories.ErrCloudConnectorNotFound) {
			outcome = "connector_gone"
			return nil
		}
		if err != nil {
			return err
		}
		if conn.Status != models.CloudConnectorActive {
			outcome = "connector_not_active"
			return nil
		}
		sched, err := repositories.NewCloudScanScheduleRepository(tx).Get(tx, ws, connectorID)
		if err != nil && !errors.Is(err, repositories.ErrCloudScanScheduleNotFound) {
			return err
		}
		if sched != nil && sched.PausedReason != "" {
			outcome = "schedule_paused"
			return nil
		}
		var covered int64
		if err := tx.Model(&models.CloudScanRun{}).
			Where("workspace_id = ? AND connector_id = ? AND (status = ? OR (status IN ? AND started_at >= ?))",
				ws, connectorID, models.CloudScanRunQueued,
				[]string{models.CloudScanRunRunning, models.CloudScanRunPublished}, p.cutoff).
			Count(&covered).Error; err != nil {
			return err
		}
		if covered > 0 {
			outcome = "covered"
			return nil
		}
		var recent []models.CloudScanRun
		if err := tx.Where("workspace_id = ? AND connector_id = ?", ws, connectorID).
			Order("requested_at DESC").Limit(schedPauseAfter).Find(&recent).Error; err != nil {
			return err
		}
		if len(recent) > 0 && recent[0].Live() {
			outcome, wait = "scan_running", eventScanLiveRetry
			return nil
		}
		if shouldPause(recent) {
			outcome = "repeated_failures"
			return nil
		}
		var last []time.Time
		if err := tx.Model(&models.CloudScanRun{}).
			Where(`workspace_id = ? AND connector_id = ? AND "trigger" = ? AND requested_at > ?`,
				ws, connectorID, CloudScanTriggerEvent, now.Add(-EventScanDebounce)).
			Order("requested_at DESC").Limit(1).Pluck("requested_at", &last).Error; err != nil {
			return err
		}
		if len(last) == 1 {
			outcome, wait = "debounced", max(last[0].Add(EventScanDebounce).Sub(now), time.Second)
			return nil
		}
		if !r.limit.Allow() {
			outcome, wait = "rate_limited", schedTick
			return nil
		}
		run, err := repositories.NewCloudScanRunRepository(tx).Enqueue(ws, connectorID, CloudScanTriggerEvent)
		if err != nil {
			return err
		}
		runID = run.ID
		detail := map[string]any{"run_id": run.ID, "connector_id": connectorID}
		raw, _ := json.Marshal(p.trig)
		_ = json.Unmarshal(raw, &detail)
		if err := writeAudit(tx, ws, AuditActor{}, eventScanAuditAction, eventScanAuditResource, run.ID.String(),
			http.StatusAccepted, nil, detail); err != nil {
			return err
		}
		outcome = "queued"
		return nil
	})
	if errors.Is(err, repositories.ErrScanAlreadyLive) {
		// Another request queued one between the read and the insert.
		return "scan_running", eventScanLiveRetry, nil
	}
	if err != nil {
		return "", 0, err
	}
	if outcome == "queued" {
		log.Printf("[aws-event-scan] stage=enqueue outcome=queued workspace=%s connector=%s run=%s event=%s:%s event_time=%s by=%q events=%d",
			ws, connectorID, runID, p.trig.EventSource, p.trig.EventName, p.trig.EventTime.Format(time.RFC3339), p.trig.By, p.trig.Events)
	}
	return outcome, wait, nil
}

// EventScanTriggers reads what started each of runIDs that an event asked
// for, from the audit row its enqueue wrote. A run with none (another
// trigger, or the row gone with audit retention) is absent from the map.
func EventScanTriggers(ctx context.Context, db *gorm.DB, ws uuid.UUID, runIDs []uuid.UUID) (map[uuid.UUID]EventScanTrigger, error) {
	out := map[uuid.UUID]EventScanTrigger{}
	if len(runIDs) == 0 {
		return out, nil
	}
	ids := make([]string, 0, len(runIDs))
	for _, id := range runIDs {
		ids = append(ids, id.String())
	}
	var rows []struct {
		ResourceID string
		NewValues  string
	}
	if err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		return tx.Raw(`SELECT resource_id, new_values::text AS new_values FROM audit_events
		                WHERE workspace_id = ? AND action = ? AND resource = ? AND resource_id IN ? AND new_values IS NOT NULL`,
			ws.String(), eventScanAuditAction, eventScanAuditResource, ids).Scan(&rows).Error
	}); err != nil {
		return nil, err
	}
	for _, row := range rows {
		id, err := uuid.Parse(row.ResourceID)
		if err != nil {
			continue
		}
		var t EventScanTrigger
		if json.Unmarshal([]byte(row.NewValues), &t) != nil || t.EventName == "" {
			continue
		}
		out[id] = t
	}
	return out, nil
}
